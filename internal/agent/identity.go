package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Agent identity (1.0.18). Before, Zentrix CSL told agents apart only by
// «key + computer name»: two servers with the same name (SRV-DC01 at two
// clients, a VM cloned from a template) merged into one row whose data and
// address jumped between them. Now every report carries MachineID:
//
//	sha256("nm1|" + SMBIOS system UUID + "|" + Windows MachineGuid + "|" + InstanceID)
//
//   - the SMBIOS UUID is the UUID of the motherboard / of the virtual
//     machine's BIOS (every Hyper-V/VMware VM has its own);
//   - MachineGuid is created by Windows at installation (sysprep renews it);
//   - InstanceID is a random number of this agent installation, kept in the
//     registry (HKLM\SOFTWARE\NetMonitor Agent) and in <Dir>\instance.id;
//     the uninstaller leaves the registry value, so a reinstall keeps the
//     identity and the history. When the server sees two different computers
//     with the same MachineID (a clone made together with the installed
//     agent) it answers ResetID and the clone draws a new InstanceID.
//
// The computer name is not part of it: renaming a server keeps its history.

const regAgentKey = `SOFTWARE\NetMonitor Agent`

// instanceInRegistry: tests keep the instance number in the temporary data
// folder only (the Windows CI must not depend on the machine's registry).
var instanceInRegistry = true

var (
	idMu     sync.Mutex
	idCached *Identity
)

// Identity of this computer for Zentrix CSL.
type Identity struct {
	MachineID    string // what the server keys the agent by
	HardwareUUID string // SMBIOS system UUID ("" when unavailable / a placeholder)
	MachineGuid  string
	InstanceID   string
}

func instancePath() string { return filepath.Join(Dir(), "instance.id") }

func loadInstance() string {
	if instanceInRegistry {
		if v, err := winapi.RegGetString(winapi.HKEY_LOCAL_MACHINE, regAgentKey, "InstanceID"); err == nil && validInstance(v) {
			return strings.TrimSpace(v)
		}
	}
	if b, err := os.ReadFile(instancePath()); err == nil && validInstance(string(b)) {
		return strings.TrimSpace(string(b))
	}
	return ""
}

func validInstance(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 32 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// storeInstance writes the instance number to the registry and the data
// folder; ok when at least one of them succeeded.
func storeInstance(v string) bool {
	ok := instanceInRegistry && winapi.RegSetString(winapi.HKEY_LOCAL_MACHINE, regAgentKey, "InstanceID", v) == nil
	os.MkdirAll(Dir(), 0o700)
	if os.WriteFile(instancePath(), []byte(v), 0o600) == nil {
		ok = true
	}
	return ok
}

func newInstance() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func machineGuid() string {
	if v, err := winapi.RegGetString(winapi.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, "MachineGuid"); err == nil {
		return strings.ToLower(strings.TrimSpace(v))
	}
	if b, err := os.ReadFile("/etc/machine-id"); err == nil { // development on Linux
		return strings.TrimSpace(string(b))
	}
	return ""
}

func makeIdentity(hw, guid, inst string) *Identity {
	sum := sha256.Sum256([]byte("nm1|" + strings.ToUpper(hw) + "|" + strings.ToLower(guid) + "|" + inst))
	return &Identity{MachineID: hex.EncodeToString(sum[:16]), HardwareUUID: hw, MachineGuid: guid, InstanceID: inst}
}

// EnsureIdentity creates the instance number if there is none yet (called by
// «install»/«config» as administrator before the service starts, so that the
// service and the installer's «check» use the same one) and returns the
// identity. Without a stored instance (no rights to write) the identity is
// still stable: the hardware UUID and MachineGuid alone.
func EnsureIdentity() Identity {
	idMu.Lock()
	defer idMu.Unlock()
	if idCached != nil {
		return *idCached
	}
	inst := loadInstance()
	if inst == "" {
		if v := newInstance(); storeInstance(v) {
			inst = v
		}
	}
	idCached = makeIdentity(winapi.SystemUUID(), machineGuid(), inst)
	return *idCached
}

// PeekIdentity: the identity without creating an instance number («status»
// may run without administrator rights).
func PeekIdentity() Identity {
	idMu.Lock()
	defer idMu.Unlock()
	if idCached != nil {
		return *idCached
	}
	return *makeIdentity(winapi.SystemUUID(), machineGuid(), loadInstance())
}

// ResetInstance draws a new instance number: the server found another
// computer reporting with the same MachineID (a clone).
func ResetInstance() Identity {
	idMu.Lock()
	defer idMu.Unlock()
	v := newInstance()
	if !storeInstance(v) {
		v = ""
	}
	idCached = makeIdentity(winapi.SystemUUID(), machineGuid(), v)
	return *idCached
}
