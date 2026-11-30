package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func resetIdentityCache() {
	idMu.Lock()
	idCached = nil
	idMu.Unlock()
}

// The identity is stable across restarts (instance number stored), changes
// on ResetInstance (the server found a clone) and does not depend on the
// computer name.
func TestIdentityStableAndReset(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NM_AGENT_DIR", dir)
	instanceInRegistry = false
	resetIdentityCache()
	defer func() { instanceInRegistry = true; resetIdentityCache() }()
	id1 := EnsureIdentity()
	if len(id1.MachineID) != 32 || len(id1.InstanceID) != 32 {
		t.Fatalf("identity: %+v", id1)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "instance.id")); err != nil || string(b) != id1.InstanceID {
		t.Fatalf("instance number must be stored: %v %q", err, b)
	}
	resetIdentityCache() // a restart of the service
	if id2 := EnsureIdentity(); id2.MachineID != id1.MachineID {
		t.Fatal("the identity must survive a restart")
	}
	id3 := ResetInstance()
	if id3.MachineID == id1.MachineID || id3.InstanceID == id1.InstanceID {
		t.Fatal("ResetInstance must give a new identity")
	}
	resetIdentityCache()
	if id4 := EnsureIdentity(); id4.MachineID != id3.MachineID {
		t.Fatal("the new identity must be stored")
	}
	// the hardware is part of the identity: another board, another ID
	if makeIdentity("A-UUID", "g", "i").MachineID == makeIdentity("B-UUID", "g", "i").MachineID {
		t.Fatal("hardware UUID must change the identity")
	}
	r := (&Collector{}).CollectLight("SRV-DC01")
	if r.MachineID != id3.MachineID {
		t.Fatal("reports carry the identity")
	}
}
