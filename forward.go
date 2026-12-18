package main

// Per-slot TCP port-forward (v1.5): listen on 127.0.0.1:<localPort> and
// relay each connection to a fixed destination THROUGH the slot's SOCKS5
// port, so traffic rides the slot node's transport. For apps with no
// proxy setting (e.g. a media player doing WebDAV): they connect to what
// looks like a local server; the forwarding decision is made here.

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ForwardConfig is persisted per slot; absent in old gatling.json files
// means disabled (zero value), so migration is automatic.
type ForwardConfig struct {
	Enabled   bool   `json:"enabled,omitempty"`
	LocalPort int    `json:"localPort,omitempty"`
	Dest      string `json:"dest,omitempty"` // host:port, dialed via the slot node
}

// parseDest validates a host:port destination.
func parseDest(dest string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(dest))
	if err != nil {
		return "", 0, fmt.Errorf("destination must be host:port: %v", err)
	}
	if host == "" {
		return "", 0, fmt.Errorf("destination host is empty")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("destination port %q out of range 1-65535", portStr)
	}
	return host, port, nil
}

// isLoopbackHost reports whether host is localhost / 127.0.0.0/8 / ::1.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// validateForward checks one slot's forward against its own SOCKS port
// and the other slots' ports/forwards. others maps taken port -> owner.
func validateForward(cfg ForwardConfig, slotPort int, others map[int]string) error {
	if !cfg.Enabled {
		return nil
	}
	if cfg.LocalPort < 1 || cfg.LocalPort > 65535 {
		return fmt.Errorf("forward local port %d out of range 1-65535", cfg.LocalPort)
	}
	if cfg.LocalPort == slotPort {
		return fmt.Errorf("forward local port %d collides with this slot's SOCKS port", cfg.LocalPort)
	}
	if owner, taken := others[cfg.LocalPort]; taken {
		return fmt.Errorf("forward local port %d collides with %s", cfg.LocalPort, owner)
	}
	host, port, err := parseDest(cfg.Dest)
	if err != nil {
		return err
	}
	// The core routes loopback destinations direct, not through the
	// node, so a loopback destination never reaches the exit — and
	// with dest port == local port it dials this very listener,
	// looping until sockets run out (observed live: 11k connections).
	if isLoopbackHost(host) {
		if port == cfg.LocalPort {
			return fmt.Errorf("destination loops back into this forward: the core routes localhost direct, not through the node — use the exit's tailnet/LAN/public address instead")
		}
		return fmt.Errorf("loopback destination never reaches the exit: the core routes localhost direct, not through the node — use the exit's tailnet/LAN/public address instead")
	}
	return nil
}

// dialTCP is a seam for tests.
var dialTCP = func(addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, Control: reuseControl}
	return d.Dial("tcp", addr)
}

func isAddrInUse(err error) bool {
	s := err.Error()
	return strings.Contains(s, "Only one usage") || // WSAEADDRINUSE (10048)
		strings.Contains(s, "address already in use")
}

// dialLocalSocks connects to the slot's local SOCKS port, retrying on
// Windows WSAEADDRINUSE: after heavy churn (media-player range
// requests, browser traffic through the same slot) TIME_WAIT pileup
// to the same destination port makes connect() fail transiently.
func dialLocalSocks(socksPort int, timeout time.Duration) (net.Conn, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", socksPort)
	backoff := 200 * time.Millisecond
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		var conn net.Conn
		conn, err = dialTCP(addr, timeout)
		if err == nil {
			return conn, nil
		}
		if !isAddrInUse(err) {
			break
		}
		if attempt < 4 {
			time.Sleep(backoff)
			backoff *= 2
			if backoff > 2*time.Second {
				backoff = 2 * time.Second
			}
		}
	}
	return nil, fmt.Errorf("connect local socks %s (slot on?): %w", addr, err)
}

// socksDial opens a TCP connection to host:port through the SOCKS5
// server at 127.0.0.1:socksPort (no auth, as Concord serves it).
func socksDial(socksPort int, host string, port int, timeout time.Duration) (net.Conn, error) {
	conn, err := dialLocalSocks(socksPort, timeout)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(timeout))
	fail := func(err error) (net.Conn, error) { conn.Close(); return nil, err }
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return fail(fmt.Errorf("socks greeting write: %w", err))
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return fail(fmt.Errorf("socks greeting read: %w", err))
	}
	if buf[0] != 5 || buf[1] != 0 {
		return fail(fmt.Errorf("socks greeting rejected %v", buf))
	}
	var req []byte
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		req = append([]byte{5, 1, 0, 1}, ip.To4()...)
	} else if ip != nil {
		req = append([]byte{5, 1, 0, 4}, ip.To16()...)
	} else {
		if len(host) > 255 {
			return fail(fmt.Errorf("destination hostname too long"))
		}
		req = append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		return fail(fmt.Errorf("socks connect write: %w", err))
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fail(fmt.Errorf("socks connect read (node/core dropped connection): %w", err))
	}
	if head[1] != 0 {
		return fail(fmt.Errorf("socks connect refused by core, reply code %d", head[1]))
	}
	switch head[3] {
	case 1:
		_, err = io.CopyN(io.Discard, conn, 4+2)
	case 3:
		l := make([]byte, 1)
		if _, err = io.ReadFull(conn, l); err == nil {
			_, err = io.CopyN(io.Discard, conn, int64(l[0])+2)
		}
	case 4:
		_, err = io.CopyN(io.Discard, conn, 16+2)
	default:
		err = fmt.Errorf("socks reply bad address type %d", head[3])
	}
	if err != nil {
		return fail(err)
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

// maxForwardConns caps concurrent relays per forward — insurance
// against connection loops/churn exhausting local sockets.
const maxForwardConns = 128

// forwarder is one running forward listener.
type forwarder struct {
	key   string // config identity; unchanged key = keep running
	ln    net.Listener
	sem   chan struct{}
	wg    sync.WaitGroup
	mu    sync.Mutex
	conns map[net.Conn]bool
}

func (f *forwarder) track(c net.Conn) {
	f.mu.Lock()
	f.conns[c] = true
	f.mu.Unlock()
}
func (f *forwarder) untrack(c net.Conn) {
	f.mu.Lock()
	delete(f.conns, c)
	f.mu.Unlock()
}

func (f *forwarder) stop() {
	f.ln.Close()
	f.mu.Lock()
	for c := range f.conns {
		c.Close() // end live relays; config changed under them
	}
	f.mu.Unlock()
	f.wg.Wait()
}

// startForwarder binds 127.0.0.1:cfg.LocalPort and relays through
// socksPort to cfg.Dest. Bind errors are returned, not fatal.
func startForwarder(slotIdx int, cfg ForwardConfig, socksPort int) (*forwarder, error) {
	host, port, err := parseDest(cfg.Dest)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.LocalPort))
	if err != nil {
		return nil, fmt.Errorf("forward listen 127.0.0.1:%d: %w", cfg.LocalPort, err)
	}
	f := &forwarder{key: forwardKey(cfg, socksPort), ln: ln, sem: make(chan struct{}, maxForwardConns), conns: map[net.Conn]bool{}}
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			client, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			select {
			case f.sem <- struct{}{}:
			default:
				appendLog(fmt.Sprintf("forward 127.0.0.1:%d: connection cap %d reached, dropping connection", cfg.LocalPort, maxForwardConns))
				client.Close()
				continue
			}
			f.track(client)
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				defer func() { <-f.sem }()
				defer f.untrack(client)
				relayForward(slotIdx, client, socksPort, host, port)
			}()
		}
	}()
	return f, nil
}

func forwardKey(cfg ForwardConfig, socksPort int) string {
	return fmt.Sprintf("%d|%s|%d", cfg.LocalPort, cfg.Dest, socksPort)
}

// relayForward dials the destination via SOCKS and copies both ways,
// propagating half-close so range-request style traffic ends cleanly.
func relayForward(slotIdx int, client net.Conn, socksPort int, host string, port int) {
	defer client.Close()
	upstream, err := socksDial(socksPort, host, port, 30*time.Second)
	noteForwardDialResult(slotIdx, socksPort, err)
	if err != nil {
		appendLog(fmt.Sprintf("forward dial %s:%d via socks %d FAILED: %v", host, port, socksPort, err))
		return
	}
	defer upstream.Close()
	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyHalf(upstream, client)
	go copyHalf(client, upstream)
	<-done
	// One side finished; give the other a brief chance to drain, then
	// the deferred closes end it.
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

// ---- runtime registry, reconciled with state on every apply ----

var (
	forwards    [numSlots]*forwarder
	forwardErrs [numSlots]string
)

// syncForwardsLocked starts/stops forwards to match state. Caller holds mu.
// A forward runs only while its slot is enabled with a node (its SOCKS
// port must exist). Errors land in forwardErrs for the UI, never crash.
func syncForwardsLocked() {
	// Ports taken by slots and by earlier forwards, for collision checks.
	taken := map[int]string{}
	for i, s := range state.Slots {
		taken[s.Port] = fmt.Sprintf("slot %d SOCKS port", i+1)
	}
	for i := range state.Slots {
		slot := state.Slots[i]
		want := slot.Enabled && len(slot.Nodes) > 0 && slot.Forward.Enabled
		if want {
			if err := validateForward(slot.Forward, slot.Port, taken); err != nil {
				forwardErrs[i] = err.Error()
				want = false
			} else {
				taken[slot.Forward.LocalPort] = fmt.Sprintf("slot %d forward", i+1)
			}
		}
		key := ""
		if want {
			key = forwardKey(slot.Forward, slot.Port)
		}
		if forwards[i] != nil && forwards[i].key == key {
			continue // already running with this exact config
		}
		if forwards[i] != nil {
			forwards[i].stop()
			forwards[i] = nil
			appendLog(fmt.Sprintf("slot %d forward stopped", i+1))
		}
		if !want {
			if slot.Forward.Enabled && forwardErrs[i] == "" && slot.Enabled && len(slot.Nodes) == 0 {
				forwardErrs[i] = "forward waiting: slot has no node"
			} else if !slot.Forward.Enabled {
				forwardErrs[i] = ""
			}
			continue
		}
		f, err := startForwarder(i, slot.Forward, slot.Port)
		if err != nil {
			forwardErrs[i] = err.Error()
			appendLog(fmt.Sprintf("slot %d forward FAILED: %v", i+1, err))
			continue
		}
		forwards[i] = f
		forwardErrs[i] = ""
		appendLog(fmt.Sprintf("slot %d forward on: 127.0.0.1:%d -> %s via socks %d", i+1, slot.Forward.LocalPort, slot.Forward.Dest, slot.Port))
	}
}

func stopForwardsLocked() {
	for i := range forwards {
		if forwards[i] != nil {
			forwards[i].stop()
			forwards[i] = nil
		}
	}
}
