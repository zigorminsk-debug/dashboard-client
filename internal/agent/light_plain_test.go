package agent

import (
	"strings"
	"testing"
)

// psPlainArgs (1.0.293): PowerShell лёгкой сборки получает скрипт открытым
// текстом в командной строке — без base64, Invoke-Expression и
// -EncodedCommand; кириллица и пустые строки сохраняются как есть; слишком
// длинный скрипт — ошибка, а не обрезка.
func TestPsPlainArgs(t *testing.T) {
	script := "$a = 1\r\n\r\nif ($a) { 'бэкап' }\nelse { \"x\" }"
	args, err := psPlainArgs(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, script)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", "$a = 1\n\nif ($a) { 'бэкап' }\nelse { \"x\" }"}
	if strings.Join(args, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q\nwant %q", args, want)
	}
	for _, a := range args {
		for _, bad := range []string{"IEX", "FromBase64String", "Invoke-Expression", "EncodedCommand"} {
			if strings.Contains(a, bad) {
				t.Fatalf("в аргументах лёгкой сборки не должно быть %q", bad)
			}
		}
	}
	if _, err := psPlainArgs("powershell.exe", strings.Repeat("x", psCmdlineMax)); err == nil {
		t.Fatal("скрипт длиннее командной строки должен давать ошибку")
	}
	// кавычки считаются с экранированием: 11 000 кавычек = 33 000 символов
	if _, err := psPlainArgs("powershell.exe", strings.Repeat(`"`, 11000)); err == nil {
		t.Fatal("длина с экранированием кавычек должна учитываться")
	}
}
