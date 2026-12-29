// Package updater checks GitHub Releases for new versions and installs them.
package updater

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// Asset is a downloadable release file.
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// Release describes a GitHub release.
type Release struct {
	Tag        string    `json:"tag_name"`
	Name       string    `json:"name"`
	Body       string    `json:"body"`
	HTMLURL    string    `json:"html_url"`
	Published  time.Time `json:"published_at"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Assets     []Asset   `json:"assets"`
}

// Version returns the release version without the leading "v".
func (r *Release) Version() string { return strings.TrimPrefix(r.Tag, "v") }

// Asset finds an asset by its base name (case-insensitive). Since 1.0.13
// the files carry the version ("NetMonitorAgent.exe" is published as
// "NetMonitorAgent-1.0.13.exe"), so the versioned name is tried first; the
// plain name is the fallback (older releases, and the copies kept for the
// auto-update of installations up to 1.0.12).
func (r *Release) Asset(name string) *Asset {
	if v := VersionedName(name, r.Version()); v != name {
		if a := r.exact(v); a != nil {
			return a
		}
	}
	return r.exact(name)
}

func (r *Release) exact(name string) *Asset {
	for i := range r.Assets {
		if strings.EqualFold(r.Assets[i].Name, name) {
			return &r.Assets[i]
		}
	}
	return nil
}

// VersionedName: "ZentrixCSL-Setup.exe", "1.0.13" -> "ZentrixCSL-Setup-1.0.13.exe".
// Other names (SHA256SUMS.txt) are returned as is.
func VersionedName(name, ver string) string {
	if ver == "" || !strings.HasSuffix(strings.ToLower(name), ".exe") {
		return name
	}
	return name[:len(name)-4] + "-" + ver + name[len(name)-4:]
}

var client = &http.Client{Timeout: 10 * time.Minute}

type clientKey struct{}

// WithClient: requests made with ctx use cl (an agent behind a main agent
// downloads updates through it with the pinned TLS certificate, 1.0.29).
func WithClient(ctx context.Context, cl *http.Client) context.Context {
	return context.WithValue(ctx, clientKey{}, cl)
}

type keyKey struct{}

// WithKey: requests made with ctx carry the agent key (Authorization:
// Bearer) — Zentrix CSL gives the release files on its agent port only to
// its agents (1.0.296). The key never goes to GitHub: only to URLs that are
// not on github.com (the server or main agent the agent reports to).
func WithKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, keyKey{}, key)
}

// toGitHub: GitHub and its download hosts — no agent key there.
func toGitHub(url string) bool {
	u, err := neturl.Parse(url)
	if err != nil {
		return true
	}
	h := strings.ToLower(u.Hostname())
	return h == "github.com" || strings.HasSuffix(h, ".github.com") || strings.HasSuffix(h, ".githubusercontent.com")
}

func get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ZentrixCSL/"+version.Version)
	if strings.HasPrefix(url, "https://api.github.com/") {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	if k, _ := ctx.Value(keyKey{}).(string); k != "" && strings.HasPrefix(url, "https://") && !toGitHub(url) {
		req.Header.Set("Authorization", "Bearer "+k)
	}
	cl := client
	if c, ok := ctx.Value(clientKey{}).(*http.Client); ok && c != nil {
		cl = c
	}
	resp, err := cl.Do(req)
	if err != nil {
		// *url.Error repeats the (very long, signed) download URL: keep the cause only
		var ue *neturl.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if ctx.Err() == context.DeadlineExceeded {
			err = errors.New("превышено время ожидания")
		}
		return nil, fmt.Errorf("нет связи с GitHub (проверьте интернет, прокси или антивирус): %v", err)
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		if (resp.StatusCode == 403 || resp.StatusCode == 429) && resp.Header.Get("X-RateLimit-Remaining") == "0" {
			return nil, errors.New("GitHub временно ограничил число запросов с вашего IP-адреса (60 в час) — повторите проверку позже")
		}
		u := url
		if i := strings.IndexByte(u, '?'); i >= 0 {
			u = u[:i]
		}
		return nil, fmt.Errorf("HTTP %d при запросе %s", resp.StatusCode, u)
	}
	return resp, nil
}

// Latest fetches the latest published release of the repository.
func Latest(ctx context.Context) (*Release, error) {
	resp, err := get(ctx, "https://api.github.com/repos/"+version.Repo+"/releases/latest")
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") {
			return nil, errors.New("на GitHub пока нет опубликованных релизов")
		}
		return nil, err
	}
	defer resp.Body.Close()
	var r Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&r); err != nil { // audit: bounded answer
		return nil, err
	}
	return &r, nil
}

// LatestVia fetches the latest release through a main agent (relay.go of
// the agent, 1.0.29): base is its URL, ctx carries the pinned client
// (WithClient). The main agent only passes GitHub files on: SHA256SUMS.txt is
// still verified by the signature and every file by its checksum here.
func LatestVia(ctx context.Context, base string) (*Release, error) {
	resp, err := get(ctx, base+RelayLatestPath)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&r); err != nil {
		return nil, err
	}
	for i := range r.Assets {
		u := r.Assets[i].URL
		if !strings.HasPrefix(u, RelayAssetPath) {
			return nil, errors.New("главный агент вернул чужую ссылку на файл обновления")
		}
		r.Assets[i].URL = base + u
	}
	return &r, nil
}

// Paths of the update relay of a main agent — and, since 1.0.296, of the
// agent port of Zentrix CSL itself (the release mirror: a light main agent
// passes the files from there, it has no access to GitHub of its own).
const (
	RelayLatestPath = "/api/v1/release/latest"
	RelayAssetPath  = "/api/v1/release/asset/"
)

// MirrorHeader marks the answers of the release mirror of Zentrix CSL
// (1.0.296), errors included: without it the server is older and does not
// give the files at all.
const MirrorHeader = "X-ZentrixCSL-Mirror"

// AgentAsset: the release files passed to agents through a main agent or the
// mirror of Zentrix CSL — the agent files only, never the installers of the
// panel. SHA256SUMS.txt is still verified by its signature and every file by
// its checksum on the agent itself.
func AgentAsset(name string) bool {
	n := strings.ToLower(name)
	if n == "sha256sums.txt" || n == strings.ToLower(SigAsset) {
		return true
	}
	// install-agent.sh — установка агента на Linux одной командой через
	// главного агента (1.0.198): скрипт скачивается у релея, чтобы интернет
	// на Linux-сервере не был нужен (панель подставляет --from релея).
	if n == "install-agent.sh" {
		return true
	}
	if strings.ContainsAny(n, "/\\") || strings.Contains(n, "..") {
		return false
	}
	// Windows-агенты и Linux-агенты обновляются через главного: exe-файлы
	// агента и архивы …-linux-<arch>-<версия>.tar.gz; бренд ZentrixCSL-Agent
	// (1.0.193) и прежние имена NetMonitorAgent-… (копии-алиасы релиза).
	// Установщики панели (…-Setup-…) через релей не идут.
	brand := strings.HasPrefix(n, "zentrixcsl-agent") && (strings.HasSuffix(n, ".exe") ||
		strings.HasSuffix(n, ".tar.gz"))
	old := strings.HasPrefix(n, "netmonitoragent") && (strings.HasSuffix(n, ".exe") ||
		strings.HasSuffix(n, ".tar.gz"))
	return brand || old
}

// Fetch streams an asset of a release (the main agent passes it on).
func Fetch(ctx context.Context, a *Asset) (*http.Response, error) { return get(ctx, a.URL) }

func parts(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

// Newer reports whether version a is newer than b.
func Newer(a, b string) bool {
	pa, pb := parts(a), parts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// IsDev reports whether the running binary is a local development build.
func IsDev() bool { return strings.HasPrefix(version.Version, "0.0.0") }

// fetchSmall downloads a small release file (checksums, signature).
func fetchSmall(ctx context.Context, a *Asset, limit int64) ([]byte, error) {
	resp, err := get(ctx, a.URL)
	if err != nil {
		return nil, fmt.Errorf("загрузка %s: %v", a.Name, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("загрузка %s прервана: %v", a.Name, err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s слишком большой", a.Name)
	}
	return b, nil
}

// trustedKeys is a variable for tests.
var trustedKeys = func() []ed25519.PublicKey { return TrustedKeys }

// Checksum returns the expected SHA-256 of an asset from SHA256SUMS.txt,
// verifying the signature of the file (sign.go).
func Checksum(ctx context.Context, r *Release, assetName string) (string, error) {
	sums, err := releaseSums(ctx, r, len(trustedKeys()) > 0)
	if err != nil {
		return "", err
	}
	return sumFor(sums, assetName)
}

// releaseSums downloads SHA256SUMS.txt of a release; with requireSig the
// signature must be valid (with no trusted keys nothing can be required).
func releaseSums(ctx context.Context, r *Release, requireSig bool) ([]byte, error) {
	a := r.Asset("SHA256SUMS.txt")
	if a == nil {
		return nil, errors.New("в релизе нет SHA256SUMS.txt")
	}
	sums, err := fetchSmall(ctx, a, 1<<20)
	if err != nil {
		return nil, err
	}
	if keys := trustedKeys(); requireSig && len(keys) > 0 {
		var sig []byte
		if sa := r.exact(SigAsset); sa != nil {
			if sig, err = fetchSmall(ctx, sa, 64<<10); err != nil {
				return nil, err
			}
		}
		if err := VerifySums(keys, r.Version(), sums, sig); err != nil {
			return nil, err
		}
	}
	return sums, nil
}

// FirstSignedVersion: releases from this version on carry SHA256SUMS.txt.sig.
const FirstSignedVersion = "1.0.24"

// ErrNoRelease: there is no published release with this version (a test
// build of a branch, a draft waiting for its signature).
var ErrNoRelease = errors.New("релиз не найден")

// OfficialHashes returns the SHA-256 of every file of release ver (lower-case
// hash → file name), verified by the signature for signed versions. Used by
// the server to check the files of the agents (A-13).
func OfficialHashes(ctx context.Context, ver string) (map[string]string, error) {
	resp, err := get(ctx, "https://api.github.com/repos/"+version.Repo+"/releases/tags/v"+neturl.PathEscape(strings.TrimPrefix(ver, "v")))
	if err != nil {
		if strings.Contains(err.Error(), "HTTP 404") {
			return nil, ErrNoRelease
		}
		return nil, err
	}
	var r Release
	err = json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&r)
	resp.Body.Close()
	if err != nil {
		return nil, err
	}
	if r.Draft {
		return nil, ErrNoRelease
	}
	sums, err := releaseSums(ctx, &r, !Newer(FirstSignedVersion, r.Version()))
	if err != nil {
		return nil, err
	}
	return ParseSums(sums), nil
}

// ParseSums: SHA256SUMS.txt → lower-case hash → file name.
func ParseSums(sums []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && len(f[0]) == 64 {
			if _, err := hex.DecodeString(f[0]); err == nil {
				out[strings.ToLower(f[0])] = strings.TrimPrefix(f[1], "*")
			}
		}
	}
	return out
}

func sumFor(sums []byte, assetName string) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.EqualFold(strings.TrimPrefix(f[1], "*"), assetName) {
			if _, err := hex.DecodeString(f[0]); err != nil || len(f[0]) != 64 {
				return "", fmt.Errorf("контрольная сумма для %s повреждена", assetName)
			}
			return strings.ToLower(f[0]), nil
		}
	}
	return "", fmt.Errorf("контрольная сумма для %s не найдена", assetName)
}

// Download saves an asset to dst verifying its SHA-256.
func Download(ctx context.Context, r *Release, assetName, dst string) error {
	a := r.Asset(assetName)
	if a == nil {
		return fmt.Errorf("в релизе %s нет файла %s", r.Tag, assetName)
	}
	assetName = a.Name // the versioned name when the release has it
	sum, err := Checksum(ctx, r, assetName)
	if err != nil {
		return err
	}
	resp, err := get(ctx, a.URL)
	if err != nil {
		return fmt.Errorf("загрузка %s: %v", assetName, err)
	}
	defer resp.Body.Close()
	tmp := dst + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	h := sha256.New()
	// audit: an executable larger than 512 MB is not ours (a full disk otherwise)
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 512<<20))
	f.Close()
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("загрузка %s прервана: %v", assetName, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		os.Remove(tmp)
		return fmt.Errorf("неверная контрольная сумма %s: %s != %s", assetName, got, sum)
	}
	os.Remove(dst)
	return os.Rename(tmp, dst)
}

// ReplaceExecutable swaps the running executable with newExe. Windows
// allows renaming a running .exe, so the current file is moved to *.old.
func ReplaceExecutable(newExe string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	old := exe + ".old"
	os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		return fmt.Errorf("не удалось переименовать %s: %v", exe, err)
	}
	if err := os.Rename(newExe, exe); err != nil {
		os.Rename(old, exe)
		return fmt.Errorf("не удалось установить новую версию: %v", err)
	}
	return nil
}

// CleanupOld removes the *.old file left after a previous update.
func CleanupOld() {
	if exe, err := os.Executable(); err == nil {
		os.Remove(exe + ".old")
	}
}
