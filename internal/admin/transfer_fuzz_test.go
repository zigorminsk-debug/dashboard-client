package admin

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// Fuzz (audit stage 3): opening an export / backup file from an untrusted
// source must not panic, whatever the container (NMBAK1, gzip, JSON of three
// formats). The password is empty, so the slow key derivation is skipped:
// the encrypted body is authenticated (AES-GCM) before it is parsed.
func FuzzOpenTransfer(f *testing.F) {
	p := &transferPayload{Format: transferFormat, Version: 1, Clients: []*Client{{ID: "c", Name: "К", Hosts: []*Host{{ID: "h", Name: "srv"}}}}, Settings: &Settings{GUIPort: 8090}}
	b, _ := sealTransfer(p, "")
	f.Add(b)
	f.Add([]byte(`{"data":{"clients":[{"id":"c","name":"x","hosts":[null]}],"settings":{"secFilters":[{"kind":"brute"}]}}}`))
	f.Add([]byte(`{"clients":[null,{"name":"a"}],"settings":{"guiPort":1}}`))
	f.Add([]byte(bakMagic + "P" + strings.Repeat("\x00", 50)))
	f.Add([]byte(bakMagic + "Dnot-base64"))
	f.Add([]byte("\xef\xbb\xbf" + bakMagic))
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, _, err := openTransfer(b, ""); err == nil && p != nil {
			if p.Settings != nil {
				cleanImportedFilters(p.Settings.SecFilters)
				settingsChanges(p.Settings, Settings{})
			}
			json.Marshal(p)
		}
		if p, err := openBackup(b, ""); err == nil && p != nil {
			cleanImportedFilters(p.Data.Settings.SecFilters)
		}
	})
}

// Fuzz: whatever a deadline title contains (they can come from certificates
// of checked sites), an iCalendar value stays on its own logical line, folded
// lines are at most 75 bytes and remain valid UTF-8.
func FuzzICSLine(f *testing.F) {
	f.Add("Сертификат example.com\rEND:VEVENT")
	f.Add(strings.Repeat("Ж;,\\\n", 40))
	f.Add("\xff\xfe\x00\x1b")
	f.Fuzz(func(t *testing.T, s string) {
		v := icsEsc(s)
		if strings.ContainsAny(v, "\r\n") {
			t.Fatalf("line break survived: %q", v)
		}
		for _, r := range v {
			if r < 0x20 && r != '\t' || r == 0x7f {
				t.Fatalf("control character %U in %q", r, v)
			}
		}
		folded := icsFold("DESCRIPTION:" + v)
		for i, l := range strings.Split(folded, "\r\n") {
			if len(l) > 75 || !utf8.ValidString(l) || (i > 0 && !strings.HasPrefix(l, " ")) {
				t.Fatalf("bad folded line %d: %q", i, l)
			}
		}
		if strings.ReplaceAll(folded, "\r\n ", "") != "DESCRIPTION:"+v {
			t.Fatalf("unfolding changed the value")
		}
	})
}
