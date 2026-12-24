package admin

import (
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// Releases contain only files with the version in the name (1.0.19+): the
// install commands always link to a versioned installer.
func TestAgentSetupURLVersioned(t *testing.T) {
	old := version.Version
	defer func() { version.Version = old }()
	base := "https://github.com/" + version.Repo + "/releases/"
	cases := []struct{ ver, latest, url string }{
		{"1.0.19", "1.0.20", base + "download/v1.0.19/ZentrixCSL-Agent-Setup-1.0.19.exe"}, // the same version as Zentrix CSL
		{"0.0.0-dev", "1.0.18", base + "download/v1.0.18/ZentrixCSL-Agent-Setup-1.0.18.exe"},
		{"1.0.18.57", "1.0.18", base + "download/v1.0.18/ZentrixCSL-Agent-Setup-1.0.18.exe"}, // branch test build
		{"0.0.0-dev", "", base + "latest"},
	}
	for _, c := range cases {
		version.Version = c.ver
		if got := agentSetupURL(c.latest); got != c.url {
			t.Errorf("%s/%s: %s, want %s", c.ver, c.latest, got, c.url)
		}
	}
}

// ZentrixCSL-KES-<ver>.exe — exe-обёртка скрипта исключений антивируса
// (1.0.261): кнопка «⬇ Скрипт антивируса (EXE)» в «Безопасности».
func TestKESExeURL(t *testing.T) {
	old := version.Version
	defer func() { version.Version = old }()
	version.Version = "1.0.261"
	if got, want := kesExeName("1.0.261"), "ZentrixCSL-KES-1.0.261.exe"; got != want {
		t.Fatalf("kesExeName: %s, want %s", got, want)
	}
	if got, want := kesExeURL("1.0.261"),
		"https://github.com/"+version.Repo+"/releases/download/v1.0.261/ZentrixCSL-KES-1.0.261.exe"; got != want {
		t.Fatalf("kesExeURL: %s, want %s", got, want)
	}
	// dev-сборка без известной версии — ссылки нет, UI отдаст вшитый .ps1
	version.Version = "0.0.0-dev"
	if kesExeURL("") != "" {
		t.Fatalf("kesExeURL dev без версии: %s", kesExeURL(""))
	}
}
