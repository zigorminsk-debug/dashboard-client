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
