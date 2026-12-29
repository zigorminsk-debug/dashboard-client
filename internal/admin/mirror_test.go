package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

// The release mirror (1.0.296): only for agent keys, only the agent files,
// exe/tar.gz downloaded once (verified by updater.Download) and kept per tag.
func TestReleaseMirror(t *testing.T) {
	a := newTestApp(t)
	a.mu.Lock()
	a.data.Clients = []*Client{{ID: "c1", Name: "Т", AgentKey: "k1"}}
	a.data.Settings.AgentKey = "global"
	a.mu.Unlock()
	rel := &updater.Release{Tag: "v1.0.296", Body: "notes", HTMLURL: "https://github.com/x", Assets: []updater.Asset{
		{Name: "ZentrixCSL-Agent-linux-amd64-1.0.296.tar.gz", URL: "https://github.com/a.tgz", Size: 5},
		{Name: "ZentrixCSL-Agent-Light-Setup-1.0.296.exe", URL: "https://github.com/l.exe", Size: 5},
		{Name: "SHA256SUMS.txt", URL: "https://github.com/sums"},
		{Name: "ZentrixCSL-Setup-1.0.296.exe", URL: "https://github.com/panel.exe"},
	}}
	var latestN, dlN atomic.Int32
	m := a.mirror()
	m.latest = func(ctx context.Context) (*updater.Release, error) { latestN.Add(1); return rel, nil }
	m.download = func(ctx context.Context, r *updater.Release, name, dst string) error {
		dlN.Add(1)
		return os.WriteFile(dst, []byte("tar:"+name), 0o600)
	}
	m.fetch = func(ctx context.Context, as *updater.Asset) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("sums of " + as.Name))}, nil
	}
	h := a.agentHandler()
	get := func(path, key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	if w := get(updater.RelayLatestPath, ""); w.Code != 403 || w.Header().Get(updater.MirrorHeader) == "" {
		t.Fatalf("no key: %d %q", w.Code, w.Header().Get(updater.MirrorHeader))
	}
	if w := get(updater.RelayLatestPath, "wrong"); w.Code != 403 {
		t.Fatalf("wrong key: %d", w.Code)
	}
	w := get(updater.RelayLatestPath, "k1")
	if w.Code != 200 {
		t.Fatalf("latest: %d %s", w.Code, w.Body)
	}
	var out updater.Release
	json.Unmarshal(w.Body.Bytes(), &out)
	if out.Tag != "v1.0.296" || out.Body != "" || len(out.Assets) != 3 {
		t.Fatalf("latest: %+v", out)
	}
	for _, as := range out.Assets {
		if !strings.HasPrefix(as.URL, updater.RelayAssetPath) || strings.Contains(as.Name, "ZentrixCSL-Setup") {
			t.Fatalf("asset: %+v", as)
		}
	}
	// the common key, a Linux archive: downloaded once, then from the cache
	for i := 0; i < 2; i++ {
		w = get(updater.RelayAssetPath+"ZentrixCSL-Agent-linux-amd64-1.0.296.tar.gz", "global")
		if w.Code != 200 || w.Body.String() != "tar:ZentrixCSL-Agent-linux-amd64-1.0.296.tar.gz" {
			t.Fatalf("archive: %d %s", w.Code, w.Body)
		}
	}
	if dlN.Load() != 1 || latestN.Load() != 1 {
		t.Fatalf("downloads %d, release requests %d", dlN.Load(), latestN.Load())
	}
	if _, err := os.Stat(filepath.Join(a.dir, "release-cache", "v1.0.296", "ZentrixCSL-Agent-linux-amd64-1.0.296.tar.gz")); err != nil {
		t.Fatal(err)
	}
	if w = get(updater.RelayAssetPath+"SHA256SUMS.txt", "k1"); w.Code != 200 || w.Body.String() != "sums of SHA256SUMS.txt" {
		t.Fatalf("sums: %d %s", w.Code, w.Body)
	}
	// the installer of the panel, a missing file, a path
	for _, n := range []string{"ZentrixCSL-Setup-1.0.296.exe", "ZentrixCSL-Agent-9.exe", "data.json"} {
		if w = get(updater.RelayAssetPath+n, "k1"); w.Code != 404 || w.Header().Get(updater.MirrorHeader) == "" {
			t.Fatalf("%s: %d", n, w.Code)
		}
	}
	// a new release: the copies of the old one are removed
	rel = &updater.Release{Tag: "v1.0.297", Assets: []updater.Asset{{Name: "ZentrixCSL-Agent-linux-amd64-1.0.297.tar.gz"}}}
	m.mu.Lock()
	m.rel = nil
	m.mu.Unlock()
	if w = get(updater.RelayAssetPath+"ZentrixCSL-Agent-linux-amd64-1.0.297.tar.gz", "k1"); w.Code != 200 {
		t.Fatalf("new release: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(a.dir, "release-cache", "v1.0.296")); !os.IsNotExist(err) {
		t.Fatal("the copies of the old release are kept")
	}
	// GitHub down: the last known release is still given
	m.mu.Lock()
	m.rel, m.relAt = rel, m.relAt.Add(-mirrorRelEvery*2)
	m.mu.Unlock()
	m.latest = func(ctx context.Context) (*updater.Release, error) { return nil, errors.New("нет сети") }
	if w = get(updater.RelayLatestPath, "k1"); w.Code != 200 {
		t.Fatalf("GitHub down with a known release: %d", w.Code)
	}
	// GitHub down and nothing known: 502 with the reason
	a.relMirror = nil
	a.mirror().latest = func(ctx context.Context) (*updater.Release, error) { return nil, errors.New("нет сети") }
	if w = get(updater.RelayLatestPath, "k1"); w.Code != 502 || !strings.Contains(w.Body.String(), "нет связи с GitHub") {
		t.Fatalf("GitHub down: %d %s", w.Code, w.Body)
	}
}

func TestSafeTag(t *testing.T) {
	for in, want := range map[string]string{"v1.0.296": "v1.0.296", "../..": "latest", "v1/../x": "v1..x", "": "latest"} {
		if got := safeTag(in); got != want {
			t.Fatalf("%q: %q", in, got)
		}
	}
}
