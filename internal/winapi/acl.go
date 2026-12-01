package winapi

import (
	"regexp"
	"strings"
)

// Folder permissions of the agent (security audit A-12). C:\ProgramData lets
// every user read its sub-folders and create files in them, so a folder made
// there by a service inherits «Users: read + create files»: an ordinary user of
// a client server could read the agent key and plant files that the agent,
// running as SYSTEM, later trusts. LockDirSDDL is what the folder gets instead:
// owner Administrators, only SYSTEM and Administrators, no inheritance.
const LockDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

var (
	sddlOwnerRe = regexp.MustCompile(`O:([A-Z]{2}|S-[0-9-]+)`)
	sddlDaclRe  = regexp.MustCompile(`D:([A-Z]*)((?:\([^)]*\))*)`)
	sddlAceRe   = regexp.MustCompile(`\(([^)]*)\)`)
)

// SDDLOwner returns the owner of an SDDL string ("BA", "SY", "S-1-5-21-…").
func SDDLOwner(sddl string) string {
	if m := sddlOwnerRe.FindStringSubmatch(sddl); m != nil {
		return m[1]
	}
	return ""
}

// TrustedOwner: SYSTEM, Administrators, TrustedInstaller and other services.
func TrustedOwner(sid string) bool {
	switch sid {
	case "SY", "BA", "S-1-5-18", "S-1-5-32-544":
		return true
	}
	return strings.HasPrefix(sid, "S-1-5-80-")
}

// SDDLLocked: the DACL is protected (not inherited from C:\ProgramData) and
// only SYSTEM / Administrators have access.
func SDDLLocked(sddl string) bool {
	m := sddlDaclRe.FindStringSubmatch(sddl)
	if m == nil || !strings.Contains(m[1], "P") {
		return false
	}
	aces := sddlAceRe.FindAllStringSubmatch(m[2], -1)
	if len(aces) == 0 {
		return false
	}
	for _, a := range aces {
		f := strings.Split(a[1], ";")
		if len(f) < 6 {
			return false
		}
		if f[0] == "D" || f[0] == "OD" { // deny entries take nothing away from SYSTEM / Administrators
			continue
		}
		if !TrustedOwner(f[5]) || strings.HasPrefix(f[5], "S-1-5-80-") {
			return false
		}
	}
	return true
}
