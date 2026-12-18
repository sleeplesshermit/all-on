package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseDest(t *testing.T) {
	for _, tc := range []struct {
		in      string
		wantErr bool
	}{
		{"100.64.0.1:18090", false},
		{"example.internal:8080", false},
		{"[::1]:443", false},
		{"noport", true},
		{"host:0", true},
		{"host:65536", true},
		{"host:abc", true},
		{":8080", true},
		{"", true},
	} {
		_, _, err := parseDest(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseDest(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
		}
	}
}

func TestValidateForward(t *testing.T) {
	taken := map[int]string{9091: "slot 2 SOCKS port", 18091: "slot 2 forward"}
	for _, tc := range []struct {
		cfg     ForwardConfig
		wantErr bool
	}{
		{ForwardConfig{Enabled: false}, false},
		{ForwardConfig{Enabled: true, LocalPort: 18090, Dest: "100.64.0.1:18090"}, false},
		{ForwardConfig{Enabled: true, LocalPort: 0, Dest: "h:1"}, true},
		{ForwardConfig{Enabled: true, LocalPort: 70000, Dest: "h:1"}, true},
		{ForwardConfig{Enabled: true, LocalPort: 9090, Dest: "h:1"}, true},  // own SOCKS port
		{ForwardConfig{Enabled: true, LocalPort: 9091, Dest: "h:1"}, true},  // other slot SOCKS
		{ForwardConfig{Enabled: true, LocalPort: 18091, Dest: "h:1"}, true}, // other forward
		{ForwardConfig{Enabled: true, LocalPort: 18090, Dest: "bad"}, true},
		// Loopback destinations: core routes localhost direct, never
		// reaches the exit; same port loops into this very listener.
		{ForwardConfig{Enabled: true, LocalPort: 18090, Dest: "127.0.0.1:18090"}, true},
		{ForwardConfig{Enabled: true, LocalPort: 18090, Dest: "127.0.0.1:8080"}, true},
		{ForwardConfig{Enabled: true, LocalPort: 18090, Dest: "127.1.2.3:8080"}, true},
		{ForwardConfig{Enabled: true, LocalPort: 18090, Dest: "localhost:18090"}, true},
		{ForwardConfig{Enabled: true, LocalPort: 18090, Dest: "LOCALHOST:8080"}, true},
		{ForwardConfig{Enabled: true, LocalPort: 18090, Dest: "[::1]:18090"}, true},
		{ForwardConfig{Enabled: true, LocalPort: 18090, Dest: "192.168.1.10:8080"}, false},
	} {
		err := validateForward(tc.cfg, 9090, taken)
		if (err != nil) != tc.wantErr {
			t.Errorf("validateForward(%+v) err=%v wantErr=%v", tc.cfg, err, tc.wantErr)
		}
	}
}

// fakeSocks is shared with auto_test.go.

func echoServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestForwardIntegration(t *testing.T) {
	dir = t.TempDir() // appendLog target
	socksPort := fakeSocks(t)
	echoPort := echoServer(t)
	// Pick a free local port for the forward listener.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	localPort := probe.Addr().(*net.TCPAddr).Port
	probe.Close()

	cfg := ForwardConfig{Enabled: true, LocalPort: localPort, Dest: fmt.Sprintf("127.0.0.1:%d", echoPort)}
	f, err := startForwarder(0, cfg, socksPort)
	if err != nil {
		t.Fatal(err)
	}
	defer f.stop()

	// Two concurrent connections, like media-player range requests.
	for _, msg := range []string{"hello-forward", "second-connection-payload"} {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", localPort), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != msg {
			t.Fatalf("echo mismatch: got %q want %q", buf, msg)
		}
		conn.Close()
	}
}

func TestForwardBindError(t *testing.T) {
	dir = t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	_, err = startForwarder(0, ForwardConfig{Enabled: true, LocalPort: port, Dest: "127.0.0.1:9"}, 1)
	if err == nil {
		t.Fatal("expected bind error for taken port")
	}
}

func TestDialLocalSocksRetry(t *testing.T) {
	orig := dialTCP
	defer func() { dialTCP = orig }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	// Two WSAEADDRINUSE failures, then success.
	attempts := 0
	dialTCP = func(addr string, timeout time.Duration) (net.Conn, error) {
		attempts++
		if attempts < 3 {
			return nil, errors.New("dial tcp 127.0.0.1:9095: connectex: Only one usage of each socket address (protocol/network address/port) is normally permitted.")
		}
		return orig(ln.Addr().String(), timeout)
	}
	conn, err := dialLocalSocks(9095, time.Second)
	if err != nil {
		t.Fatalf("expected success after retries, got %v", err)
	}
	conn.Close()
	if attempts != 3 {
		t.Fatalf("attempts=%d want 3", attempts)
	}

	// Non-address-in-use errors are not retried.
	attempts = 0
	dialTCP = func(addr string, timeout time.Duration) (net.Conn, error) {
		attempts++
		return nil, errors.New("connection refused")
	}
	if _, err := dialLocalSocks(9095, time.Second); err == nil {
		t.Fatal("expected error")
	}
	if attempts != 1 {
		t.Fatalf("attempts=%d want 1 (no retry)", attempts)
	}
}
