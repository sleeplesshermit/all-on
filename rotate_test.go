package main

import (
	"errors"
	"testing"
	"time"
)

func resetTrackers() {
	rotateMu.Lock()
	rotateTrackers = [numSlots]rotateTracker{}
	rotateMu.Unlock()
}

func TestPickRotationPort(t *testing.T) {
	orig := portFree
	defer func() { portFree = orig }()
	portFree = func(p int) bool { return p != 9096 && p != 9094 }
	taken := map[int]bool{9097: true, 18090: true}
	if got := pickRotationPort(9095, taken); got != 9098 {
		t.Fatalf("pickRotationPort=%d want 9098 (9096 busy, 9097 taken, 9094 busy)", got)
	}
	portFree = func(p int) bool { return false }
	if got := pickRotationPort(9095, taken); got != 0 {
		t.Fatalf("pickRotationPort=%d want 0 when nothing free", got)
	}
	portFree = func(p int) bool { return true }
	if got := pickRotationPort(65535, map[int]bool{}); got != 65534 {
		t.Fatalf("pickRotationPort at top=%d want 65534", got)
	}
}

func TestRotateTriggerAndCap(t *testing.T) {
	dir = t.TempDir()
	resetTrackers()
	defer resetTrackers()
	addrErr := errors.New("connect local socks 127.0.0.1:9095 (slot on?): dial tcp: connectex: Only one usage of each socket address")

	// Non-address-in-use errors never count.
	noteForwardDialResult(0, 9095, errors.New("connection refused"))
	// Two failures: below threshold, no rotation goroutine.
	noteForwardDialResult(0, 9095, addrErr)
	noteForwardDialResult(0, 9095, addrErr)
	rotateMu.Lock()
	if rotateTrackers[0].rotating || len(rotateTrackers[0].failures) != 2 {
		t.Fatalf("below threshold: rotating=%v failures=%d", rotateTrackers[0].rotating, len(rotateTrackers[0].failures))
	}
	rotateMu.Unlock()

	// Success clears the streak.
	noteForwardDialResult(0, 9095, nil)
	rotateMu.Lock()
	if len(rotateTrackers[0].failures) != 0 {
		t.Fatal("success did not clear failure streak")
	}
	rotateMu.Unlock()

	// Cap: 3 recent rotations -> trigger sets note, does not rotate.
	rotateMu.Lock()
	now := time.Now()
	rotateTrackers[0].rotations = []time.Time{now, now, now}
	rotateMu.Unlock()
	for i := 0; i < rotateFailThreshold; i++ {
		noteForwardDialResult(0, 9095, addrErr)
	}
	rotateMu.Lock()
	note, rotating := rotateTrackers[0].note, rotateTrackers[0].rotating
	rotateMu.Unlock()
	if rotating {
		t.Fatal("rotation started despite cap")
	}
	if note == "" {
		t.Fatal("cap note not surfaced")
	}
}

func TestPruneTimes(t *testing.T) {
	now := time.Now()
	ts := []time.Time{now.Add(-2 * time.Minute), now.Add(-30 * time.Second), now}
	got := pruneTimes(ts, now, time.Minute)
	if len(got) != 2 {
		t.Fatalf("pruneTimes kept %d want 2", len(got))
	}
}
