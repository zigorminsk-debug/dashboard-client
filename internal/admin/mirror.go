package admin

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

// The release mirror (1.0.297): Zentrix CSL gives the agent files of the
// latest release on its agent port, at the same paths as a main agent
// (updater.RelayLatestPath, updater.RelayAssetPath):
//
//   - a light main agent has no access to GitHub of its own (the light build
//     carries no GitHub addresses and no downloads, light_on.go): it passes
//     these files from here to the agents of its network — Linux agents
//     behind it update through it, as behind a full main agent;
//   - a full main agent takes them from here when GitHub does not answer;
//   - an agent that reports directly but has no internet updates from here.
//
// Only to agents of Zentrix CSL (the key of a client or the common key), only
// the agent files (updater.AgentAsset), never the installers of the panel.
// The executables and archives are downloaded from GitHub once, checked
// against the signed SHA256SUMS.txt (updater.Download) and kept in
// release-cache/<tag>; the agent checks the signature and the checksum
// itself all the same, so the mirror cannot slip in a file of its own.

const (
	mirrorDownloads = 4                // files given at the same time
	mirrorRelEvery  = 10 * time.Minute // how long the release from GitHub is kept
	mirrorErrEvery  = time.Minute      // a failure of GitHub is not repeated more often
)

type releaseMirror struct {
	mu     sync.Mutex
	rel    *updater.Release
	relAt  time.Time
	err    error
	errAt  time.Time
	dl     chan struct{}
	fileMu map[string]*sync.Mutex // one download of a file at a time

	// tests replace these
	latest   func(ctx context.Context) (*updater.Release, error)
	download func(ctx context.Context, r *updater.Release, name, dst string) error
	fetch    func(ctx context.Context, a *updater.Asset) (*http.Response, error)
}

var mirrorInit sync.Mutex

func (a *App) mirror() *releaseMirror {
	mirrorInit.Lock()
	defer mirrorInit.Unlock()
	if a.relMirror == nil {
		a.relMirror = &releaseMirror{dl: make(chan struct{}, mirrorDownloads), fileMu: map[string]*sync.Mutex{},
			latest: updater.Latest, download: updater.Download, fetch: updater.Fetch}
	}
	return a.relMirror
}

func (m *releaseMirror) release(ctx context.Context) (*updater.Release, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rel != nil && time.Since(m.relAt) < mirrorRelEvery {
		return m.rel, nil
	}
	if m.err != nil && time.Since(m.errAt) < mirrorErrEvery {
		if m.rel != nil {
			return m.rel, nil // GitHub is down: the last known release
		}
		return nil, m.err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	rel, err := m.latest(ctx)
	if err != nil {
		m.err, m.errAt = err, time.Now()
		if m.rel != nil {
			return m.rel, nil
		}
		return nil, err
	}
	m.rel, m.relAt, m.err = rel, time.Now(), nil
	return rel, nil
}

func (m *releaseMirror) lockFile(name string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.fileMu[name]
	if l == nil {
		l = &sync.Mutex{}
		m.fileMu[name] = l
	}
	return l
}

// handleAgentRelease: GET /api/v1/release/latest and
// /api/v1/release/asset/<name> on the agent port.
func (a *App) handleAgentRelease(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(updater.MirrorHeader, "1")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "GET" && r.Method != "HEAD" {
		writeErr(w, 405, "method not allowed")
		return
	}
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !a.agentKeyKnown(key) {
		remote, _, _ := net.SplitHostPort(r.RemoteAddr)
		a.mu.Lock()
		a.noteRejectedLocked(remote, "", "", "файлы релиза: неверный ключ агента", time.Now())
		a.mu.Unlock()
		time.Sleep(time.Second) // slow down key guessing
		writeErr(w, 403, "неверный ключ агента")
		return
	}
	m := a.mirror()
	rel, err := m.release(r.Context())
	if err != nil {
		writeErr(w, 502, "у Zentrix CSL нет связи с GitHub: "+err.Error())
		return
	}
	if r.URL.Path == updater.RelayLatestPath {
		out := *rel
		out.Body, out.HTMLURL, out.Assets = "", "", []updater.Asset{}
		for _, as := range rel.Assets {
			if updater.AgentAsset(as.Name) {
				out.Assets = append(out.Assets, updater.Asset{Name: as.Name, URL: updater.RelayAssetPath + as.Name, Size: as.Size})
			}
		}
		writeJSON(w, out)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, updater.RelayAssetPath)
	var as *updater.Asset
	if strings.HasPrefix(r.URL.Path, updater.RelayAssetPath) && updater.AgentAsset(name) {
		for i := range rel.Assets {
			if rel.Assets[i].Name == name {
				as = &rel.Assets[i]
			}
		}
	}
	if as == nil {
		writeErr(w, 404, "в релизе "+rel.Tag+" нет файла «"+trimRunes(name, 80)+"»")
		return
	}
	select {
	case m.dl <- struct{}{}:
		defer func() { <-m.dl }()
	default:
		writeErr(w, 503, "Zentrix CSL уже передаёт обновления другим агентам, повтор позже")
		return
	}
	low := strings.ToLower(name)
	if !strings.HasSuffix(low, ".exe") && !strings.HasSuffix(low, ".tar.gz") {
		// SHA256SUMS.txt, its signature, install-agent.sh: small, passed on
		resp, err := m.fetch(r.Context(), as)
		if err != nil {
			writeErr(w, 502, "у Zentrix CSL нет связи с GitHub: "+err.Error())
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		io.Copy(w, io.LimitReader(resp.Body, 4<<20))
		return
	}
	path, err := a.mirrorFile(r.Context(), m, rel, name)
	if err != nil {
		writeErr(w, 502, "Zentrix CSL не скачал "+name+": "+err.Error())
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	if r.Method == "HEAD" {
		return
	}
	io.Copy(w, f)
}

// mirrorFile: the verified copy of an agent file of the release in
// release-cache/<tag>/ (downloaded once; copies of older releases removed).
func (a *App) mirrorFile(ctx context.Context, m *releaseMirror, rel *updater.Release, name string) (string, error) {
	tag := safeTag(rel.Tag)
	root := filepath.Join(a.dir, "release-cache")
	dir := filepath.Join(root, tag)
	path := filepath.Join(dir, filepath.Base(name))
	l := m.lockFile(tag + "/" + name)
	l.Lock()
	defer l.Unlock()
	if st, err := os.Stat(path); err == nil && st.Size() > 0 {
		return path, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if old, err := os.ReadDir(root); err == nil {
		for _, e := range old {
			if e.IsDir() && e.Name() != tag {
				os.RemoveAll(filepath.Join(root, e.Name())) // an older release
			}
		}
	}
	// the download is finished for the next agents even if this one leaves
	// (context.WithoutCancel needs Go 1.21 — the module is Go 1.20)
	dctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err := m.download(dctx, rel, name, path); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

// safeTag: the release tag as a folder name.
func safeTag(tag string) string {
	var b strings.Builder
	for _, r := range tag {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	s := strings.Trim(b.String(), ".")
	if s == "" {
		s = "latest"
	}
	return s
}
