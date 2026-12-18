package main

// Auto-rotate a slot's SOCKS port on Windows socket pileup (v1.5.2).
// Field lesson 2026-12-19: TIME_WAIT pileup against one destination
// port makes forward dials to the slot's SOCKS port fail with
// WSAEADDRINUSE even after retries; manually bumping the slot port
// (9095→9097) fixed it instantly because the exhausted sockets were
// all tied to the old destination port. This automates that bump:
// repeated address-in-use forward-dial failures rotate the slot to a
// free nearby port, persist it, and reapply. Guarded against loops.

import (
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	rotateFailThreshold = 3                // exhausted dials …
	rotateFailWindow    = 60 * time.Second // … within this window trigger
	rotateMaxPerWindow  = 3                // rotations …
	rotateWindow        = 10 * time.Minute // … per this window, then stop
)

type rotateTracker struct {
	failures  []time.Time
	rotations []time.Time
	rotating  bool
	note      string // surfaced on the slot card
}

var (
	rotateMu       sync.Mutex
	rotateTrackers [numSlots]rotateTracker
)

// pruneTimes drops timestamps outside the window ending at now.
func pruneTimes(ts []time.Time, now time.Time, window time.Duration) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if now.Sub(t) <= window {
			out = append(out, t)
		}
	}
	return out
}

// noteForwardDialResult records one forward dial outcome for a slot.
// Address-in-use failures count toward rotation; a success clears the
// failure streak. Called from relay goroutines (no locks held).
func noteForwardDialResult(slotIdx int, socksPort int, err error) {
	if slotIdx < 0 || slotIdx >= numSlots {
		return
	}
	now := time.Now()
	rotateMu.Lock()
	tr := &rotateTrackers[slotIdx]
	if err == nil {
		tr.failures = nil
		rotateMu.Unlock()
		return
	}
	if !isAddrInUse(err) {
		rotateMu.Unlock()
		return
	}
	tr.failures = append(pruneTimes(tr.failures, now, rotateFailWindow), now)
	tr.rotations = pruneTimes(tr.rotations, now, rotateWindow)
	trigger := len(tr.failures) >= rotateFailThreshold && !tr.rotating
	capped := len(tr.rotations) >= rotateMaxPerWindow
	if trigger && capped {
		tr.note = fmt.Sprintf("socket pileup on port %d persists; auto-rotate stopped after %d rotations in %s — bump the slot port manually or restart the PC network stack", socksPort, rotateMaxPerWindow, rotateWindow)
		tr.failures = nil
		rotateMu.Unlock()
		appendLog(fmt.Sprintf("slot %d port auto-rotate CAPPED: %d rotations in %s, giving up", slotIdx+1, rotateMaxPerWindow, rotateWindow))
		return
	}
	if trigger {
		tr.rotating = true
		tr.failures = nil
	}
	rotateMu.Unlock()
	if trigger {
		go rotateSlotPort(slotIdx, socksPort)
	}
}

// portFree probes whether 127.0.0.1:port can be bound right now.
// Seam for tests.
var portFree = func(port int) bool {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// pickRotationPort finds a free port near oldPort, skipping taken
// ports (other slots, forwards, UI). Scans old+1..old+100, then
// old-1..old-100 (staying in 1024-65535). Returns 0 if none.
func pickRotationPort(oldPort int, taken map[int]bool) int {
	for d := 1; d <= 200; d++ {
		// Prefer upward (9095→9097 style), then downward.
		p := oldPort + d
		if d > 100 {
			p = oldPort - (d - 100)
		}
		{
			if p < 1024 || p > 65535 || taken[p] {
				continue
			}
			if portFree(p) {
				return p
			}
		}
	}
	return 0
}

// rotateSlotPort moves one slot to a fresh SOCKS port and reapplies.
// Runs in its own goroutine; takes mu like a UI apply. No-op if the
// slot's port already changed (user beat us to it) or slot disabled.
func rotateSlotPort(slotIdx int, oldPort int) {
	defer func() {
		rotateMu.Lock()
		rotateTrackers[slotIdx].rotating = false
		rotateMu.Unlock()
	}()
	mu.Lock()
	defer mu.Unlock()
	slot := &state.Slots[slotIdx]
	if slot.Port != oldPort || !slot.Enabled {
		appendLog(fmt.Sprintf("slot %d port auto-rotate skipped: port/enabled changed meanwhile", slotIdx+1))
		return
	}
	taken := map[int]bool{uiPort: true}
	for i, s := range state.Slots {
		if i != slotIdx {
			taken[s.Port] = true
		}
		if s.Forward.Enabled && s.Forward.LocalPort > 0 {
			taken[s.Forward.LocalPort] = true
		}
	}
	newPort := pickRotationPort(oldPort, taken)
	if newPort == 0 {
		rotateMu.Lock()
		rotateTrackers[slotIdx].note = fmt.Sprintf("socket pileup on port %d; auto-rotate found no free nearby port", oldPort)
		rotateMu.Unlock()
		appendLog(fmt.Sprintf("slot %d port auto-rotate FAILED: no free port near %d", slotIdx+1, oldPort))
		return
	}
	slot.Port = newPort
	note := fmt.Sprintf("port auto-rotated %d→%d (socket pileup)", oldPort, newPort)
	rotateMu.Lock()
	rotateTrackers[slotIdx].note = note
	rotateTrackers[slotIdx].rotations = append(rotateTrackers[slotIdx].rotations, time.Now())
	rotateMu.Unlock()
	appendLog(fmt.Sprintf("slot %d %s; reapplying", slotIdx+1, note))
	saveState()
	applyLocked() // core listener + forwarder restart on the new port
}

func slotPortNote(i int) string {
	rotateMu.Lock()
	defer rotateMu.Unlock()
	return rotateTrackers[i].note
}
