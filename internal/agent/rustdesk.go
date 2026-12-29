package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RustDesk corporate deployment (1.0.90+): after a silent install the config
// of the client points at the company's server — the address and the key the
// administrator entered in Zentrix CSL (Настройки → «Подключение агентов»).
// The same merge runs in the installer (installer/agent.iss [Code]).
//
// Опции RustDesk (сервер, ключ) читаются из RustDesk2.toml (Config) под
// секцией [options] — в RustDesk.toml (LocalConfig) такие ключи RustDesk
// молча игнорирует, а файлы с UTF-8 BOM (их пишет PowerShell
// Set-Content -Encoding UTF8 в обёртке CSL) роняют службу: интерфейс
// закрывается сразу после запуска (1.0.99).

// rustdeskManagedKey: the keys this code owns in RustDesk2.toml; everything
// else in the file (id, options…) is kept as is.
// Функция, а не карта: карта инициализировалась бы при старте любого
// агента, и её строки оставались бы в exe лёгкой сборки (light_on.go).
func rustdeskManagedKey(k string) bool {
	switch k {
	case "custom-rendezvous-server", "relay-server", "key":
		return true
	}
	return false
}

// rustdeskBOM: UTF-8 BOM, который добавляет PowerShell 5.1.
const rustdeskBOM = "\xEF\xBB\xBF"

// mergeRustDeskConfig writes/updates the managed keys of RustDesk2.toml inside
// the [options] section (created when missing), keeping the rest of the file
// and stripping an UTF-8 BOM. Empty server and key — nothing to do. Returns
// an error only for real I/O failures.
func mergeRustDeskConfig(path, server, key string) error {
	server = strings.ReplaceAll(strings.TrimSpace(server), "'", "")
	key = strings.ReplaceAll(strings.TrimSpace(key), "'", "")
	if server == "" && key == "" {
		return nil
	}
	var keep []string
	if b, err := os.ReadFile(path); err == nil {
		s := strings.TrimPrefix(string(b), rustdeskBOM)
		for _, ln := range strings.Split(s, "\n") {
			t := strings.TrimSpace(ln)
			if i := strings.Index(t, "="); i > 0 {
				if rustdeskManagedKey(strings.TrimSpace(t[:i])) {
					continue // replaced below
				}
			}
			keep = append(keep, ln)
		}
	}
	for len(keep) > 0 && strings.TrimSpace(keep[len(keep)-1]) == "" {
		keep = keep[:len(keep)-1]
	}
	var add []string
	if server != "" {
		add = append(add, fmt.Sprintf("custom-rendezvous-server = '%s'", server))
		add = append(add, fmt.Sprintf("relay-server = '%s'", server))
	}
	if key != "" {
		add = append(add, fmt.Sprintf("key = '%s'", key))
	}
	optIdx := -1
	for i, ln := range keep {
		if strings.TrimSpace(ln) == "[options]" {
			optIdx = i
			break
		}
	}
	var out strings.Builder
	if optIdx >= 0 {
		// ключи сразу после заголовка секции — в [options], а не в конце
		// файла, где может начаться другая секция
		for i, ln := range keep {
			out.WriteString(ln)
			out.WriteString("\n")
			if i == optIdx {
				for _, a := range add {
					out.WriteString(a)
					out.WriteString("\n")
				}
			}
		}
	} else {
		for _, ln := range keep {
			out.WriteString(ln)
			out.WriteString("\n")
		}
		if len(keep) > 0 {
			out.WriteString("\n")
		}
		out.WriteString("[options]\n")
		for _, a := range add {
			out.WriteString(a)
			out.WriteString("\n")
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(out.String()), 0o644)
}

// fixRustDeskConfigBOM removes an UTF-8 BOM (Set-Content -Encoding UTF8 from
// the CSL wrapper) — RustDesk не ест такой файл и служба падает. Reports
// whether the file was changed.
func fixRustDeskConfigBOM(path string) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if !strings.HasPrefix(string(b), rustdeskBOM) {
		return false, nil
	}
	if err := os.WriteFile(path, []byte(strings.TrimPrefix(string(b), rustdeskBOM)), 0o644); err != nil {
		return false, err
	}
	return true, nil
}
