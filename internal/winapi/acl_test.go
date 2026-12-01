package winapi

import "testing"

func TestSDDL(t *testing.T) {
	// what icacls showed on a real server (inherited from C:\ProgramData)
	inherited := "O:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIIOID;FA;;;CO)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)"
	if SDDLLocked(inherited) {
		t.Fatal("inherited ProgramData permissions must not count as locked")
	}
	for _, ok := range []string{LockDirSDDL, "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "O:SYD:P(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)"} {
		if !SDDLLocked(ok) {
			t.Errorf("%s must be locked", ok)
		}
	}
	for _, bad := range []string{"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BU)", "O:BAD:P(A;OICI;FA;;;SY)(A;;FR;;;S-1-5-21-1-2-3-1001)", "O:BAD:P", "", "O:BAD:(A;OICI;FA;;;SY)"} {
		if SDDLLocked(bad) {
			t.Errorf("%q must not be locked", bad)
		}
	}
	if SDDLOwner(inherited) != "SY" || SDDLOwner("O:S-1-5-21-11-22-33-1001G:DUD:P") != "S-1-5-21-11-22-33-1001" {
		t.Fatal("owner")
	}
	if !TrustedOwner("BA") || !TrustedOwner("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464") || TrustedOwner("S-1-5-21-1-2-3-1001") || TrustedOwner("BU") {
		t.Fatal("trusted owners")
	}
}
