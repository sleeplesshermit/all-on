package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

// Regression for v1.2.0 false-dead: auto-test used only
// http://1.1.1.1/cdn-cgi/trace, which answers 301 (not 200), so every
// node was marked dead while Check-exit-IP fell back and succeeded.
func TestEchoEndpointsNoPlainHTTPTrace(t *testing.T) {
	os.Unsetenv("ALLON_ECHO")
	eps := echoEndpoints()
	if len(eps) < 3 {
		t.Fatalf("want >=3 echo endpoints with fallbacks, got %d", len(eps))
	}
	for _, e := range eps {
		if e.trace && !e.useTLS {
			t.Fatalf("trace endpoint %s:%d must use TLS (plain HTTP returns 301)", e.host, e.port)
		}
	}
	if eps[0].host != "1.1.1.1" || eps[0].port != 443 || !eps[0].useTLS {
		t.Fatalf("first endpoint should be https 1.1.1.1 trace, got %+v", eps[0])
	}
}

func TestPickFastestAllDeadKeepsCurrent(t *testing.T) {
	if pick := pickFastest([]int{-1, -1, -1}, 1); pick != -1 {
		t.Fatalf("all dead: pick=%d, want -1 (caller keeps current pick)", pick)
	}
	if pick := pickFastest([]int{-1, 300, 100}, 1); pick != 2 {
		t.Fatalf("fastest alive: pick=%d, want 2", pick)
	}
}

// fakeSocks is a minimal SOCKS5 server dialing the requested target.
func fakeSocks(t *testing.T) int {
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
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 262)
				if _, err := io.ReadFull(c, buf[:2]); err != nil {
					return
				}
				io.ReadFull(c, buf[:int(buf[1])])
				c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				var host string
				switch buf[3] {
				case 1:
					io.ReadFull(c, buf[:4])
					host = net.IP(buf[:4]).String()
				case 3:
					io.ReadFull(c, buf[:1])
					io.ReadFull(c, buf[:int(buf[0])])
					host = string(buf[:int(buf[0])])
				default:
					return
				}
				io.ReadFull(c, buf[:2])
				port := binary.BigEndian.Uint16(buf[:2])
				up, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(port)), 3*time.Second)
				if err != nil {
					c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				go io.Copy(up, c)
				io.Copy(c, up)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestProbeEchoAliveAndDead(t *testing.T) {
	// local echo server
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "203.0.113.7")
	}))
	t.Setenv("ALLON_ECHO", fmt.Sprintf("127.0.0.1:%d/", ln.Addr().(*net.TCPAddr).Port))

	socksPort := fakeSocks(t)
	ip, _, err := probeEcho(socksPort, 5*time.Second)
	if err != nil || ip != "203.0.113.7" {
		t.Fatalf("alive probe: ip=%q err=%v", ip, err)
	}
	// dead: nothing listening on this socks port
	deadPort := freePort()
	if _, _, err := probeEcho(deadPort, 3*time.Second); err == nil {
		t.Fatal("dead probe unexpectedly succeeded")
	}
}
