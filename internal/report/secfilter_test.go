package report

import "testing"

func TestSecFilterMatch(t *testing.T) {
	cases := []struct {
		f      SecFilter
		kind   string
		fields []string
		want   bool
	}{
		{SecFilter{Kind: "service", Match: "MpKsl*"}, "service", []string{"MpKslDrv: x.sys"}, true},
		{SecFilter{Kind: "service", Match: "MpKsl*"}, "service", []string{"xMpKsl"}, false},
		{SecFilter{Kind: "service", Match: "mpksl"}, "service", []string{"MpKslDrv"}, true}, // a part
		{SecFilter{Kind: "service", Match: "mpksl"}, "lockout", []string{"MpKslDrv"}, false},
		{SecFilter{Kind: "brute", Match: "192.168.1.*"}, "brute", []string{"192.168.1.50"}, true},
		{SecFilter{Kind: "brute", Match: "*"}, "brute", []string{"1.2.3.4"}, false}, // cannot hide all
		{SecFilter{Kind: "brute", Match: ""}, "brute", []string{"1.2.3.4"}, false},
		{SecFilter{Kind: "lockout", Match: ""}, "lockout", []string{"ivanov"}, true},
		{SecFilter{Kind: "av", Match: "*eicar*"}, "av", []string{"Virus:DOS/EICAR_Test_File"}, true},
		{SecFilter{Kind: "canary", Match: `d:\scan\*`}, "canary", []string{`D:\Scan\!Zentrix CSL-canary.docx`}, true},
	}
	for i, c := range cases {
		if got := c.f.Matches(c.kind, c.fields...); got != c.want {
			t.Errorf("case %d: %v, want %v", i, got, c.want)
		}
	}
	if !wildMatch("a*b*c", "axxbyyc") || wildMatch("a*b*c", "axxbyy") || !wildMatch("**", "") {
		t.Fatal("wildMatch")
	}
}

func TestFilterSecReport(t *testing.T) {
	f := []SecFilter{{Kind: "group-add", Match: "*admin*"}, {Kind: "logon", Match: "185.1.2.3"}, {Kind: "canary", Match: "scan"}, {Kind: "brute", Match: "buh"}}
	r := &SecReport{
		Attacks: []SecFail{{IP: "192.168.1.5", Users: []string{"OFFICE\\buh"}}, {IP: "185.1.2.3", Users: []string{"admin"}}},
		Logons:  []SecLogon{{IP: "185.1.2.3", User: "x"}, {IP: "185.1.2.3", User: "y", AfterFails: 30}},
		Events: []SecEvent{
			{Kind: "group-add", User: "x", Group: "BUILTIN\\Administrators", SID: "S-1-5-32-544"}, // never hidden
			{Kind: "group-add", User: "x", Group: "Domain Admins"},                                // old system, by name
			{Kind: "group-add", User: "x", Group: "OFFICE\\SQLAdmins", SID: "S-1-5-21-1-2-3-1105"},
			{Kind: "canary", Detail: `D:\Scan\!Zentrix CSL-canary.docx: файл изменён (scan)`},
			{Kind: "canary", Detail: `D:\Share\!Zentrix CSL-canary.docx: файл изменён (scan)`}, // the state text is not matched
		},
	}
	if n := FilterSecReport(r, f); n != 4 || r.Filtered != 4 {
		t.Fatalf("hidden %d", n)
	}
	if len(r.Attacks) != 1 || len(r.Logons) != 1 || r.Logons[0].AfterFails == 0 || len(r.Events) != 3 {
		t.Fatalf("%+v", r)
	}
	if FilterSecReport(nil, f) != 0 || FilterSecReport(r, nil) != 0 {
		t.Fatal("nil")
	}
}
