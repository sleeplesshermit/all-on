package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateAllOnState(t *testing.T) {
	dir = t.TempDir()
	legacy := `{"slots":[{"input":"vless://x","port":9090,"enabled":true},{"input":"","port":9098,"enabled":false},{"input":"","port":9093,"enabled":true},{"input":"","port":9095,"enabled":true},{"input":"","port":9005,"enabled":false}]}`
	if err := os.WriteFile(filepath.Join(dir, "allon.json"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	state = State{}
	loadState()
	if state.Slots[0].Port != 9090 || state.Slots[0].Input != "vless://x" || !state.Slots[0].Enabled {
		t.Fatalf("slot1 not preserved: %+v", state.Slots[0])
	}
	if state.Slots[3].Port != 9095 {
		t.Fatalf("slot4 port changed: %d", state.Slots[3].Port)
	}
	// 6th slot: first free >=9090 -> 9091 (9090 taken, 9095 taken)
	if state.Slots[5].Port != 9091 {
		t.Fatalf("slot6 port = %d, want 9091", state.Slots[5].Port)
	}
	saveState()
	if _, err := os.Stat(filepath.Join(dir, "gatling.json")); err != nil {
		t.Fatalf("gatling.json not written: %v", err)
	}
}

func TestFreshDefaults(t *testing.T) {
	dir = t.TempDir()
	state = State{}
	loadState()
	for i := 0; i < numSlots; i++ {
		if state.Slots[i].Port != 9090+i {
			t.Fatalf("slot %d port %d want %d", i, state.Slots[i].Port, 9090+i)
		}
	}
}
