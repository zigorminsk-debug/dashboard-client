//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// watchExists: file → stat; task → the scheduler's Tasks file under
// System32; reg → the key (and the value after the last ':' when given).
func watchExists(kind, target string) bool {
	switch kind {
	case "task":
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		_, err := os.Stat(filepath.Join(root, "System32", "Tasks", target))
		return err == nil
	case "reg":
		return regExists(target)
	default:
		_, err := os.Stat(target)
		return err == nil
	}
}

// regExists: HKLM\SOFTWARE\... (or HKCU/HKCR/HKU), optionally with the value
// name after the last ':' — TaskCache entries end in ":Actions". Keys
// themselves never contain ':'.
func regExists(target string) bool {
	keyPath, value := target, ""
	if i := strings.LastIndex(target, ":"); i > 0 {
		keyPath, value = strings.TrimSpace(target[:i]), strings.TrimSpace(target[i+1:])
	}
	hive, sub, ok := splitRegHive(keyPath)
	if !ok || sub == "" {
		return false
	}
	k, err := registry.OpenKey(hive, sub, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	if value == "" {
		return true
	}
	// GetValue с пустым буфером: только тип и размер; ErrNotExist, если
	// значения нет (v0.28.0 — OpenValue у этого Key нет).
	_, _, err = k.GetValue(value, nil)
	return err == nil
}

func splitRegHive(p string) (registry.Key, string, bool) {
	ls := strings.ToLower(p)
	for _, h := range []struct {
		pre string
		key registry.Key
	}{
		{`hklm\`, registry.LOCAL_MACHINE},
		{`hkey_local_machine\`, registry.LOCAL_MACHINE},
		{`hkcu\`, registry.CURRENT_USER},
		{`hkey_current_user\`, registry.CURRENT_USER},
		{`hkcr\`, registry.CLASSES_ROOT},
		{`hkey_classes_root\`, registry.CLASSES_ROOT},
		{`hku\`, registry.USERS},
		{`hkey_users\`, registry.USERS},
	} {
		if strings.HasPrefix(ls, h.pre) {
			return h.key, p[len(h.pre):], true
		}
	}
	return 0, "", false
}
