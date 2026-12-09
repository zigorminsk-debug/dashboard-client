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

// Ключи должны попасть внутрь существующей секции [options], а не в конец
// файла, где уже началась другая секция; без [options] секция создаётся (1.0.99).
func TestMergeRustDeskConfigOptionsSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "RustDesk2.toml")
	src := "id = '123'\n\n[options]\nnat_type = 1\n\n[admin]\noption = 'x'\n"
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := mergeRustDeskConfig(path, "10.1.2.3", "KEY+/1="); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s := string(b)
	iOpt, iKey, iAdmin := strings.Index(s, "[options]"), strings.Index(s, "custom-rendezvous-server"), strings.Index(s, "[admin]")
	if iOpt < 0 || iKey < 0 || iAdmin < 0 {
		t.Fatalf("нет секции/ключа/секции admin:\n%s", s)
	}
	if !(iOpt < iKey && iKey < iAdmin) {
		t.Fatalf("ключ не внутри [options] (opt=%d key=%d admin=%d):\n%s", iOpt, iKey, iAdmin, s)
	}
	if !strings.Contains(s, "key = 'KEY+/1='") || !strings.Contains(s, "nat_type = 1") || !strings.Contains(s, "option = 'x'") {
		t.Fatalf("потеряны значения:\n%s", s)
	}
}

// UTF-8 BOM (Set-Content -Encoding UTF8 из обёртки CSL) убирается — RustDesk
// на файле с BOM падает, интерфейс закрывается сразу после запуска (1.0.99).
func TestFixRustDeskConfigBOM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "RustDesk2.toml")
	if err := os.WriteFile(path, []byte("\xEF\xBB\xBF[options]\nkey = 'k'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ok, err := fixRustDeskConfigBOM(path)
	if err != nil || !ok {
		t.Fatalf("первый вызов: ok=%v err=%v", ok, err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "[options]\nkey = 'k'\n" {
		t.Fatalf("BOM не убран: %q", string(b))
	}
	if ok, err = fixRustDeskConfigBOM(path); err != nil || ok {
		t.Fatalf("повторный вызов: ok=%v err=%v", ok, err)
	}
}
