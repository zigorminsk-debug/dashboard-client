package updater

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Offline signing on the administrator's computer (docs/RELEASE-SIGNING.md):
//
//	NetMonitor.exe -sign-keygen E:\          create the key on a USB drive
//	NetMonitor.exe -sign SHA256SUMS.txt      sign (or drag the file onto NetMonitor.exe)

// KeyFileName is the default name of the private key file.
const KeyFileName = "netmonitor-sign.key"

// KeygenFiles creates a key pair in dir: KeyFileName (private) and
// netmonitor-sign.pub.txt (public). An existing key is never overwritten.
func KeygenFiles(dir string) (pub, keyPath string, err error) {
	if dir == "" {
		return "", "", errors.New("укажите папку для ключа, например флешку: NetMonitor.exe -sign-keygen E:\\")
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return "", "", fmt.Errorf("папка %s не найдена", dir)
	}
	keyPath = filepath.Join(dir, KeyFileName)
	if _, err := os.Stat(keyPath); err == nil {
		return "", "", fmt.Errorf("ключ %s уже существует — новый не создан, чтобы не потерять старый. Если он действительно не нужен, удалите или переименуйте файл", keyPath)
	}
	p, priv, err := GenerateKey()
	if err != nil {
		return "", "", err
	}
	f, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", err
	}
	_, err = f.WriteString(EncodePrivateKey(priv))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(keyPath)
		return "", "", err
	}
	pub = PublicKeyString(p)
	os.WriteFile(filepath.Join(dir, "netmonitor-sign.pub.txt"), []byte(pub+"\n"), 0o644)
	return pub, keyPath, nil
}

// FindKeyFile: the key given explicitly, else next to SHA256SUMS.txt, else in
// the root of drives D:…Z: (a USB drive).
func FindKeyFile(explicit, sumsPath string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	cands := []string{filepath.Join(filepath.Dir(sumsPath), KeyFileName)}
	if runtime.GOOS == "windows" {
		for c := 'D'; c <= 'Z'; c++ {
			cands = append(cands, string(c)+`:\`+KeyFileName)
		}
	}
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("файл ключа %s не найден ни рядом с SHA256SUMS.txt, ни в корне флешки; укажите его: -sign-key путь", KeyFileName)
}

// SignSumsFile writes SHA256SUMS.txt.sig next to sumsPath. The version is
// taken from the file names; trusted (the keys of this build) are checked so
// that signing with a wrong key is noticed at once.
func SignSumsFile(sumsPath, keyPath string) (sigPath, ver, keyID string, err error) {
	if !strings.EqualFold(filepath.Base(sumsPath), "SHA256SUMS.txt") {
		return "", "", "", fmt.Errorf("подписывается файл SHA256SUMS.txt из релиза, а не %s", filepath.Base(sumsPath))
	}
	sums, err := os.ReadFile(sumsPath)
	if err != nil {
		return "", "", "", err
	}
	if ver, err = SumsVersion(sums); err != nil {
		return "", "", "", err
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return "", "", "", err
	}
	priv, err := DecodePrivateKey(string(kb))
	if err != nil {
		return "", "", "", fmt.Errorf("%s: %v", keyPath, err)
	}
	line := Sign(priv, ver, sums)
	sigPath = sumsPath + ".sig"
	if err := os.WriteFile(sigPath, []byte(line), 0o644); err != nil {
		return "", "", "", err
	}
	return sigPath, ver, KeyID(priv.Public().(ed25519.PublicKey)), nil
}
