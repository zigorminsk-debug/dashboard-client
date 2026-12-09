package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mergeRustDeskConfig: заменяет только свои ключи (сервер, relay, key),
// сохраняет остальное (id и чужие опции); пустые значения файл не трогают.
func TestMergeRustDeskConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "RustDesk.toml")
	// файла ещё нет — создаётся с нашими ключами
	if err := mergeRustDeskConfig(path, "26.1.2.3", "KEY+/1="); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s := string(b)
	for _, want := range []string{
		"custom-rendezvous-server = '26.1.2.3'",
		"relay-server = '26.1.2.3'",
		"key = 'KEY+/1='",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("нет %q в:\n%s", want, s)
		}
	}
	// существующий конфиг: id и чужие опции сохраняются, наши ключи заменяются
	if err := os.WriteFile(path, []byte("id = '123456789'\ncustom-rendezvous-server = 'old.host'\noption = 'x'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mergeRustDeskConfig(path, "10.0.0.2", ""); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	s = string(b)
	if !strings.Contains(s, "id = '123456789'") || !strings.Contains(s, "option = 'x'") {
		t.Fatalf("чужие строки потеряны:\n%s", s)
	}
	if strings.Contains(s, "old.host") {
		t.Fatalf("старый сервер остался:\n%s", s)
	}
	if !strings.Contains(s, "custom-rendezvous-server = '10.0.0.2'") {
		t.Fatalf("новый сервер не записан:\n%s", s)
	}
	if strings.Contains(s, "key =") {
		t.Fatalf("пустой key не должен добавляться:\n%s", s)
	}
	// оба пустых — файл не трогаем
	before, _ := os.ReadFile(path)
	if err := mergeRustDeskConfig(path, "", ""); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("пустые значения изменили файл")
	}
}
