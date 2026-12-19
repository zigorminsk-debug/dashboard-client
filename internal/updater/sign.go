package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Release signing (security audit A-01). Before, an update was checked only
// against SHA256SUMS.txt of the same release: whoever could publish a release
// (a stolen GitHub account or CI token) could push any program to every agent.
// Now SHA256SUMS.txt is signed offline with an Ed25519 key kept by the
// administrator; the public keys are built into the programs. The signature
// covers the version too, so an old signed SHA256SUMS.txt cannot be attached
// to a new tag, and updates go only forward (Newer), so no rollback to an old
// vulnerable release.
//
// SHA256SUMS.txt.sig, one line per signature (several keys while rotating):
//
//	netmonitor-sig-v1 <key id> <base64 signature>
//
// The signed message is "netmonitor-release-v1\n<version>\n" + SHA256SUMS.txt.

// SigAsset is the name of the signature file in a release.
const SigAsset = "SHA256SUMS.txt.sig"

const sigMagic = "netmonitor-sig-v1"

//go:embed trusted_keys.txt
var trustedKeysFile string

// TrustedKeys are the keys a release must be signed with; empty — signatures
// are not required yet (transition: the key is created by the administrator).
var TrustedKeys = mustParseKeys(trustedKeysFile)

func mustParseKeys(s string) []ed25519.PublicKey {
	keys, err := ParseKeys(s)
	if err != nil {
		panic(err)
	}
	return keys
}

// ParseKeys parses a list of base64 public keys (one per line, # comments).
func ParseKeys(s string) ([]ed25519.PublicKey, error) {
	out := []ed25519.PublicKey{}
	for n, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, err := ParsePublicKey(line)
		if err != nil {
			return nil, fmt.Errorf("строка %d: %v", n+1, err)
		}
		out = append(out, k)
	}
	return out, nil
}

// ParsePublicKey decodes a base64 Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("это не открытый ключ Ed25519 (ожидается 44 символа base64)")
	}
	return ed25519.PublicKey(b), nil
}

// PublicKeyString encodes a public key for trusted_keys.txt.
func PublicKeyString(pub ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(pub) }

// KeyID is a short fingerprint of a public key.
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:6])
}

func signedMessage(ver string, sums []byte) []byte {
	return append([]byte("netmonitor-release-v1\n"+strings.TrimPrefix(strings.TrimSpace(ver), "v")+"\n"), sums...)
}

// В имени файла релиза версия перед расширением: …-1.0.196.exe и, с 1.0.193,
// архивы агента для Linux …-1.0.196.tar.gz (обе формы обязаны нести номер).
var sumsVersionRe = regexp.MustCompile(`-(\d+\.\d+\.\d+(?:\.\d+)?)\.(?:exe|tar\.gz)$`)

// SumsVersion returns the version in the file names of SHA256SUMS.txt
// ("ZentrixCSL-1.0.24.exe" → "1.0.24"); all files must carry the same one.
func SumsVersion(sums []byte) (string, error) {
	ver := ""
	files := 0
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		files++
		m := sumsVersionRe.FindStringSubmatch(strings.TrimPrefix(f[1], "*"))
		if m == nil {
			return "", fmt.Errorf("в имени файла %s нет номера версии", f[1])
		}
		if ver != "" && m[1] != ver {
			return "", fmt.Errorf("в SHA256SUMS.txt файлы разных версий: %s и %s", ver, m[1])
		}
		ver = m[1]
	}
	if files == 0 {
		return "", errors.New("это не SHA256SUMS.txt: нет ни одной строки «сумма  файл»")
	}
	return ver, nil
}

// GenerateKey creates a new signing key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// Sign returns the line of SHA256SUMS.txt.sig for the release ver.
func Sign(priv ed25519.PrivateKey, ver string, sums []byte) string {
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, signedMessage(ver, sums))
	return sigMagic + " " + KeyID(pub) + " " + base64.StdEncoding.EncodeToString(sig) + "\n"
}

// VerifySums checks SHA256SUMS.txt of the release ver against its signature
// file with any of keys. With no keys, nothing is required.
func VerifySums(keys []ed25519.PublicKey, ver string, sums, sigFile []byte) error {
	if len(keys) == 0 {
		return nil
	}
	if len(sigFile) == 0 {
		return fmt.Errorf("релиз %s не подписан (нет %s) — обновление не установлено. Если релиз только что вышел, подпись появится после его проверки администратором", ver, SigAsset)
	}
	msg := signedMessage(ver, sums)
	seen := []string{}
	for _, line := range strings.Split(string(sigFile), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[0] != sigMagic {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(f[2])
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		seen = append(seen, f[1])
		for _, k := range keys {
			if ed25519.Verify(k, msg, sig) {
				return nil
			}
		}
	}
	trusted := make([]string, 0, len(keys))
	for _, k := range keys {
		trusted = append(trusted, KeyID(k))
	}
	sort.Strings(trusted)
	if len(seen) == 0 {
		return fmt.Errorf("файл %s релиза %s повреждён — обновление не установлено", SigAsset, ver)
	}
	return fmt.Errorf("подпись релиза %s недействительна (ключ %s, доверенные: %s) — обновление не установлено: файлы релиза могли быть подменены",
		ver, strings.Join(seen, ","), strings.Join(trusted, ","))
}

// EncodePrivateKey / DecodePrivateKey: the key file of the administrator.
func EncodePrivateKey(priv ed25519.PrivateKey) string {
	pub := priv.Public().(ed25519.PublicKey)
	return "# Закрытый ключ подписи обновлений Zentrix CSL (Ed25519). НИКОМУ НЕ ПЕРЕДАВАЙТЕ.\n" +
		"# Храните на флешке или в другом месте вне компьютера и сделайте резервную копию:\n" +
		"# без него новые версии нельзя будет подписать и установленные программы перестанут обновляться.\n" +
		"# Ключ " + KeyID(pub) + ", открытая часть: " + PublicKeyString(pub) + "\n" +
		"private: " + base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"
}

func DecodePrivateKey(s string) (ed25519.PrivateKey, error) {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "private:") {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(line, "private:")))
			if err != nil || len(b) != ed25519.SeedSize {
				return nil, errors.New("файл ключа повреждён")
			}
			return ed25519.NewKeyFromSeed(b), nil
		}
	}
	return nil, errors.New("это не файл ключа подписи Zentrix CSL (нет строки «private:»)")
}
