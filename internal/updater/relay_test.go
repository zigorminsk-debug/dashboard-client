package updater

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An agent behind a main agent downloads through it (pinned TLS client in
// the context): the signature of SHA256SUMS.txt and the checksum of the file
// are verified here — a main agent that slips in its own file is caught.
func TestDownloadThroughRelayVerified(t *testing.T) {
	pub, priv, _ := GenerateKey()
	old := trustedKeys
	trustedKeys = func() []ed25519.PublicKey { return []ed25519.PublicKey{pub} }
	defer func() { trustedKeys = old }()

	exe := []byte("MZ agent 1.0.30")
	sum := sha256.Sum256(exe)
	sums := []byte(hex.EncodeToString(sum[:]) + "  NetMonitorAgent-1.0.30.exe\n")
	sig := Sign(priv, "1.0.30", sums)
	served := exe
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case RelayLatestPath:
			json.NewEncoder(w).Encode(Release{Tag: "v1.0.30", Assets: []Asset{
				{Name: "NetMonitorAgent-1.0.30.exe", URL: RelayAssetPath + "NetMonitorAgent-1.0.30.exe"},
				{Name: "SHA256SUMS.txt", URL: RelayAssetPath + "SHA256SUMS.txt"},
				{Name: SigAsset, URL: RelayAssetPath + SigAsset}}})
		case RelayAssetPath + "NetMonitorAgent-1.0.30.exe":
			w.Write(served)
		case RelayAssetPath + "SHA256SUMS.txt":
			w.Write(sums)
		case RelayAssetPath + SigAsset:
			w.Write([]byte(sig))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := WithClient(context.Background(), srv.Client())
	rel, err := LatestVia(ctx, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "new.exe")
	if err := Download(ctx, rel, "NetMonitorAgent.exe", dst); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != string(exe) {
		t.Fatal("wrong file")
	}
	served = []byte("MZ evil")
	if err := Download(ctx, rel, "NetMonitorAgent.exe", dst+"2"); err == nil || !strings.Contains(err.Error(), "контрольная сумма") {
		t.Fatalf("a substituted file was accepted: %v", err)
	}
	// the default client does not trust the relay certificate: without
	// WithClient nothing is downloaded
	if err := Download(context.Background(), rel, "NetMonitorAgent.exe", dst+"3"); err == nil {
		t.Fatal("downloaded without the pinned client")
	}
}

func TestAgentAssetAndKey(t *testing.T) {
	for n, want := range map[string]bool{"ZentrixCSL-Agent-linux-amd64-1.0.296.tar.gz": true, "ZentrixCSL-Agent-Light-Setup-1.0.296.exe": true,
		"SHA256SUMS.txt": true, SigAsset: true, "install-agent.sh": true, "ZentrixCSL-Setup-1.0.296.exe": false, "ZentrixCSL.exe": false,
		"ZentrixCSL-Agent/../x.exe": false, "zentrixcsl-agent\\x.exe": false, "data.json": false} {
		if AgentAsset(n) != want {
			t.Fatalf("%s: %v", n, !want)
		}
	}
	for u, gh := range map[string]bool{"https://api.github.com/x": true, "https://github.com/a/b": true, "https://objects.githubusercontent.com/x": true,
		"https://10.0.0.15:8767/api/v1/release/latest": false, "https://evilgithub.com/x": false} {
		if toGitHub(u) != gh {
			t.Fatalf("%s: %v", u, !gh)
		}
	}
	var got string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("Authorization") }))
	defer srv.Close()
	ctx := WithKey(WithClient(context.Background(), srv.Client()), "k1")
	if resp, err := get(ctx, srv.URL+"/x"); err == nil {
		resp.Body.Close()
	}
	if got != "Bearer k1" {
		t.Fatalf("key not sent: %q", got)
	}
}
