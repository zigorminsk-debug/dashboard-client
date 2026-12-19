package updater

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testSums = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  ZentrixCSL-1.0.24.exe\n" +
	"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  NetMonitorAgent-1.0.24.exe\n"

func TestSignVerify(t *testing.T) {
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := GenerateKey()
	sig := []byte(Sign(priv, "1.0.24", []byte(testSums)))
	keys := []ed25519.PublicKey{other, pub}
	if err := VerifySums(keys, "v1.0.24", []byte(testSums), sig); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	for name, c := range map[string]struct {
		ver  string
		sums string
		sig  []byte
		want string
	}{
		"replayed on another version": {"1.0.25", testSums, sig, "недействительна"},
		"changed checksum":            {"1.0.24", strings.Replace(testSums, "aaaa", "cccc", 1), sig, "недействительна"},
		"no signature":                {"1.0.24", testSums, nil, "не подписан"},
		"garbage":                     {"1.0.24", testSums, []byte("hello"), "повреждён"},
	} {
		if err := VerifySums(keys, c.ver, []byte(c.sums), c.sig); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := VerifySums([]ed25519.PublicKey{other}, "1.0.24", []byte(testSums), sig); err == nil {
		t.Fatal("a signature by an untrusted key must be rejected")
	}
	if VerifySums(nil, "1.0.24", []byte(testSums), nil) != nil {
		t.Fatal("no trusted keys: nothing is required (transition)")
	}
	// rotation: the file may carry several signatures
	_, priv2, _ := GenerateKey()
	two := append([]byte(Sign(priv2, "1.0.24", []byte(testSums))), sig...)
	if err := VerifySums([]ed25519.PublicKey{pub}, "1.0.24", []byte(testSums), two); err != nil {
		t.Fatal(err)
	}
}

func TestKeyFiles(t *testing.T) {
	pub, priv, _ := GenerateKey()
	got, err := DecodePrivateKey(EncodePrivateKey(priv))
	if err != nil || !got.Equal(priv) {
		t.Fatalf("private key round trip: %v", err)
	}
	if _, err := DecodePrivateKey("private: AAAA"); err == nil {
		t.Fatal("broken key must be rejected")
	}
	keys, err := ParseKeys("# comment\n\n" + b64(pub) + "\r\n")
	if err != nil || len(keys) != 1 || !keys[0].Equal(pub) {
		t.Fatalf("ParseKeys: %v %d", err, len(keys))
	}
	if _, err := ParseKeys("not-a-key"); err == nil {
		t.Fatal("bad key line must be rejected")
	}
	// the built-in list must parse (a broken line would panic at start-up)
	if _, err := ParseKeys(trustedKeysFile); err != nil {
		t.Fatalf("trusted_keys.txt: %v", err)
	}
}

func TestSumsVersion(t *testing.T) {
	if v, err := SumsVersion([]byte(testSums)); err != nil || v != "1.0.24" {
		t.Fatalf("%q %v", v, err)
	}
	if _, err := SumsVersion([]byte(testSums + "cc  ZentrixCSL-1.0.23.exe\n")); err == nil {
		t.Fatal("mixed versions")
	}
	if _, err := SumsVersion([]byte("<html>")); err == nil {
		t.Fatal("not a checksum file")
	}
	// архивы агента для Linux (1.0.193+) несут версию так же, как exe;
	// без этого подпись релиза с linux-файлами падала с «нет номера версии»
	linux := testSums + "dd  ZentrixCSL-Agent-linux-amd64-1.0.24.tar.gz\n" +
		"ee  ZentrixCSL-Agent-linux-arm64-1.0.24.tar.gz\n" +
		"ff  NetMonitorAgent-linux-amd64-1.0.24.tar.gz\n"
	if v, err := SumsVersion([]byte(linux)); err != nil || v != "1.0.24" {
		t.Fatalf("linux archives: %q %v", v, err)
	}
	// архив другой версии — та же ошибка смешанных версий
	if _, err := SumsVersion([]byte(linux + "gg  ZentrixCSL-Agent-linux-amd64-1.0.25.tar.gz\n")); err == nil {
		t.Fatal("mixed linux versions")
	}
	// файл без номера версии вовсе — отказ
	if _, err := SumsVersion([]byte("hh  ZentrixCSL-Agent-linux-amd64.tar.gz\n")); err == nil {
		t.Fatal("no version accepted")
	}
}

func b64(k ed25519.PublicKey) string { return PublicKeyString(k) }

// The update path: a release without a valid signature is not installed
// once a trusted key is built in.
func TestChecksumRequiresSignature(t *testing.T) {
	pub, priv, _ := GenerateKey()
	sig := Sign(priv, "1.0.24", []byte(testSums))
	files := map[string]string{"/SHA256SUMS.txt": testSums, "/SHA256SUMS.txt.sig": sig}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(b))
	}))
	defer srv.Close()
	rel := func(withSig bool) *Release {
		r := &Release{Tag: "v1.0.24", Assets: []Asset{{Name: "SHA256SUMS.txt", URL: srv.URL + "/SHA256SUMS.txt"}}}
		if withSig {
			r.Assets = append(r.Assets, Asset{Name: SigAsset, URL: srv.URL + "/SHA256SUMS.txt.sig"})
		}
		return r
	}
	old := trustedKeys
	defer func() { trustedKeys = old }()
	ctx := context.Background()

	trustedKeys = func() []ed25519.PublicKey { return nil }
	if s, err := Checksum(ctx, rel(false), "ZentrixCSL-1.0.24.exe"); err != nil || !strings.HasPrefix(s, "aaaa") {
		t.Fatalf("transition (no keys): %q %v", s, err)
	}
	trustedKeys = func() []ed25519.PublicKey { return []ed25519.PublicKey{pub} }
	if s, err := Checksum(ctx, rel(true), "NetMonitorAgent-1.0.24.exe"); err != nil || !strings.HasPrefix(s, "bbbb") {
		t.Fatalf("signed release: %q %v", s, err)
	}
	if _, err := Checksum(ctx, rel(false), "ZentrixCSL-1.0.24.exe"); err == nil || !strings.Contains(err.Error(), "не подписан") {
		t.Fatalf("unsigned release must be refused: %v", err)
	}
	files["/SHA256SUMS.txt"] = strings.Replace(testSums, "aaaa", "dddd", 1) // a replaced program
	if _, err := Checksum(ctx, rel(true), "ZentrixCSL-1.0.24.exe"); err == nil || !strings.Contains(err.Error(), "недействительна") {
		t.Fatalf("tampered checksums must be refused: %v", err)
	}
}

func TestOfflineSigningFiles(t *testing.T) {
	usb, rel := t.TempDir(), t.TempDir()
	pub, keyPath, err := KeygenFiles(usb)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := KeygenFiles(usb); err == nil || !strings.Contains(err.Error(), "уже существует") {
		t.Fatalf("an existing key must never be overwritten: %v", err)
	}
	sums := filepath.Join(rel, "SHA256SUMS.txt")
	os.WriteFile(sums, []byte(testSums), 0o644)
	if _, err := FindKeyFile("", sums); err == nil {
		t.Fatal("no key next to the file")
	}
	k, _ := FindKeyFile(keyPath, sums)
	sigPath, ver, id, err := SignSumsFile(sums, k)
	if err != nil || ver != "1.0.24" {
		t.Fatalf("%v %s", err, ver)
	}
	p, _ := ParsePublicKey(pub)
	if id != KeyID(p) {
		t.Fatal("key id")
	}
	sig, _ := os.ReadFile(sigPath)
	if err := VerifySums([]ed25519.PublicKey{p}, "v1.0.24", []byte(testSums), sig); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := SignSumsFile(filepath.Join(rel, "other.txt"), k); err == nil {
		t.Fatal("only SHA256SUMS.txt is signed")
	}
}

// The administrator's key is built in (1.0.24+). A changed or lost key line
// would silently stop or open the updates, so its ID is pinned here; when the
// key is rotated on purpose (docs/RELEASE-SIGNING.md) update this list.
func TestBuiltInKeys(t *testing.T) {
	want := []string{"a469f2266572"}
	if len(TrustedKeys) != len(want) {
		t.Fatalf("built-in keys: %d, want %d", len(TrustedKeys), len(want))
	}
	for i, k := range TrustedKeys {
		if KeyID(k) != want[i] {
			t.Fatalf("built-in key %d: id %s, want %s", i, KeyID(k), want[i])
		}
	}
}

func TestParseSums(t *testing.T) {
	m := ParseSums([]byte(testSums + "zz  bad.exe\n"))
	if len(m) != 2 || m[strings.Repeat("b", 64)] != "NetMonitorAgent-1.0.24.exe" {
		t.Fatalf("%v", m)
	}
	if Newer(FirstSignedVersion, "1.0.24") || !Newer(FirstSignedVersion, "1.0.23") {
		t.Fatal("signature is required from 1.0.24")
	}
}
