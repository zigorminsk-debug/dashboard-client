package admin

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func apiAs(a *App, role, method, path string, body interface{}) *httptest.ResponseRecorder {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest(method, "/api/"+path, bytes.NewReader(b))
	if role != "" {
		r.Header.Set("X-NM-Role", role)
		r.Header.Set("X-NM-User", "remote")
	}
	w := httptest.NewRecorder()
	a.apiRouter(w, r)
	return w
}

// evilSettings: a file prepared by a stranger (or edited on a workstation).
func evilSettings() *Settings {
	return &Settings{
		GUIPort: 1, WinboxPath: `\\attacker\share\winbox.exe`, AutoStart: false,
		Role: "workstation", RemoteAllow: true, RemoteUsers: []RemoteUser{{ID: "x", Name: "backdoor", Role: "full", TokenHash: "h"}},
		FailoverKey: "stolen", FailoverOff: true, StandbyOff: true,
		TelegramChat: "-100999", HeartbeatURL: "https://hc.example/ping/0000-secret",
		SecFilters: []report.SecFilter{
			{Kind: "brute", Match: "*"},                // everything: refused
			{Kind: "nosuch", Match: "x"},               // unknown kind
			{Kind: "service", Match: "MpKsl\x00\r\n*"}, // control characters
			{Kind: "brute", Match: "10.0.0.5", Scope: "evil"},
			{Kind: "brute", Match: "10.0.0.9", Scope: "client:c"},
		},
	}
}

func localSettings(a *App) {
	a.data.Settings.WinboxPath = `C:\Tools\winbox64.exe`
	a.data.Settings.AutoStart = true
	a.data.Settings.RemoteAllow = false
	a.data.Settings.RemoteUsers = []RemoteUser{{ID: "u1", Name: "Дежурный", Role: "view", TokenHash: "t"}}
	a.data.Settings.FailoverKey = "local-key"
}

func checkLocalKept(t *testing.T, s Settings) {
	t.Helper()
	if s.WinboxPath != `C:\Tools\winbox64.exe` || s.RemoteAllow || len(s.RemoteUsers) != 1 || s.RemoteUsers[0].ID != "u1" ||
		s.FailoverKey != "local-key" || s.FailoverOff || s.StandbyOff || s.Role == "workstation" {
		t.Fatalf("local-only settings were replaced: %+v", s)
	}
}

func TestImportKeepsLocalOnlySettings(t *testing.T) {
	a := newTestApp(t)
	localSettings(a)
	p := &transferPayload{Format: transferFormat, Clients: []*Client{{ID: "c", Name: "Клиент"}}, Settings: evilSettings()}
	b, _ := sealTransfer(p, "")
	// the preview names what would change where the alerts go
	w := apiAs(a, "full", "POST", "transfer/import", importReq{Data: b, Preview: true})
	var pv struct {
		SettingsChanges []string `json:"settingsChanges"`
	}
	json.Unmarshal(w.Body.Bytes(), &pv)
	all := strings.Join(pv.SettingsChanges, "; ")
	if !strings.Contains(all, "-100999") || !strings.Contains(all, "https://hc.example/…") || strings.Contains(all, "secret") || !strings.Contains(all, "фильтры шума безопасности: 2") {
		t.Errorf("preview: %q", all)
	}
	w = apiAs(a, "full", "POST", "transfer/import", importReq{Data: b, Settings: true})
	if w.Code != 200 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	s := a.Settings()
	checkLocalKept(t, s)
	if !s.AutoStart {
		t.Error("autostart of this computer changed")
	}
	if s.TelegramChat != "-100999" {
		t.Error("ordinary settings must be imported")
	}
	if len(s.SecFilters) != 2 {
		t.Fatalf("filters: %+v", s.SecFilters)
	}
	for _, f := range s.SecFilters {
		if strings.ContainsAny(f.Match, "\x00\r\n") || f.ID == "" || (f.Scope != "all" && f.Scope != "client:c") {
			t.Errorf("filter not cleaned: %+v", f)
		}
	}
}

func TestExportWithoutLocalSecrets(t *testing.T) {
	a := newTestApp(t)
	localSettings(a)
	a.data.Settings.HeartbeatURL = "https://hc.example/ping/0000-secret"
	a.data.Settings.TelegramToken = "123:tok"
	p, err := a.buildTransfer(exportReq{Settings: true})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	for _, s := range []string{"local-key", "0000-secret", "123:tok", "winbox64", "Дежурный"} {
		if bytes.Contains(b, []byte(s)) {
			t.Errorf("export without passwords contains %q", s)
		}
	}
	p, _ = a.buildTransfer(exportReq{Settings: true, Secrets: true})
	b, _ = json.Marshal(p)
	if !bytes.Contains(b, []byte("0000-secret")) || bytes.Contains(b, []byte("local-key")) {
		t.Error("with passwords: heartbeat travels, the standby key never")
	}
}

func TestRestoreFromWorkstationKeepsLocalOnlySettings(t *testing.T) {
	a := newTestApp(t)
	localSettings(a)
	d := &dataFile{Clients: []*Client{{ID: "c", Name: "Клиент"}}, Settings: *evilSettings()}
	b, _ := json.Marshal(d)
	w := apiAs(a, "full", "POST", "backups/restore", map[string]interface{}{"data": b})
	if w.Code != 200 {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	s := a.Settings()
	checkLocalKept(t, s)
	if len(s.SecFilters) != 2 || len(a.data.Clients) != 1 {
		t.Fatalf("restore: filters %d, clients %d", len(s.SecFilters), len(a.data.Clients))
	}
	// at this computer the backup is restored as it is (recovery after a disk failure)
	localSettings(a)
	w = apiAs(a, "", "POST", "backups/restore", map[string]interface{}{"data": b})
	if w.Code != 200 || a.Settings().WinboxPath != `\\attacker\share\winbox.exe` || len(a.Settings().RemoteUsers) != 1 || a.Settings().RemoteUsers[0].ID != "x" {
		t.Fatalf("local restore: %d %+v", w.Code, a.Settings().RemoteUsers)
	}
}

func TestICSEscape(t *testing.T) {
	got := icsEsc("Сайт\rEND:VEVENT\r\nBEGIN:VEVENT\x00\x1b;a,b\\")
	if got != `Сайт\nEND:VEVENT\nBEGIN:VEVENT\;a\,b\\` {
		t.Fatalf("icsEsc = %q", got)
	}
	long := icsFold("SUMMARY:" + strings.Repeat("Ж", 100))
	for _, l := range strings.Split(long, "\r\n") {
		if len(l) > 75 || !utf8.ValidString(l) {
			t.Fatalf("fold: %q", l)
		}
	}
}
