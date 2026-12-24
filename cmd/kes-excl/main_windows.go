//go:build windows

// ZentrixCSL-KES — исключения антивируса одним exe (1.0.261). Внутри вшит
// kes-exclusions.ps1 (internal/kes, копия installer/ — тест не даёт
// разойтись). Скачивается из релиза (кнопка «⬇ Скрипт антивируса» в разделе
// «Безопасность»), запускается двойным кликом:
//   - сам запрашивает права администратора (UAC, ShellExecute «runas»);
//   - извлекает скрипт во временную папку с UTF-8 BOM — Windows PowerShell
//     5.1 читает кириллицу правильно (без BOM считает файл ANSI);
//   - запускает powershell -NoProfile -ExecutionPolicy Bypass -File —
//     никаких «execution policy», «открыть в блокноте» и ошибок разбора
//     (в скрипте нет синтаксиса PowerShell 7 — тест internal/kes).
//
// Ключи скрипта передаются как есть: -PrintOnly (только список) и -Yes
// (без вопросов) работают и без прав администратора.
package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/kes"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"golang.org/x/sys/windows"
)

const swShow = 5 // ShellExecute: SW_SHOW

func main() {
	fmt.Printf("Zentrix CSL v%s — исключения антивируса (Kaspersky / Defender)\n\n", version.Version)
	args := os.Args[1:]

	// -PrintOnly ничего не меняет — повышение прав не нужно.
	only := len(args) > 0 && args[0] == "-PrintOnly"
	if !only && !windows.GetCurrentProcessToken().IsElevated() {
		exe, err := os.Executable()
		if err != nil {
			fmt.Println("Не определить путь программы:", err)
		} else {
			fmt.Println("Запрашиваю права администратора (UAC) — исключения антивируса добавляются только с ними…")
			// PowerShell-скрипт выполняется в новом консольном окне с правами
			// администратора; это окно закрывается.
			if err := windows.ShellExecute(0, windows.StringToUTF16Ptr("runas"), windows.StringToUTF16Ptr(exe), argPtr(args), nil, swShow); err != nil {
				fmt.Println("Запрос отклонён или не удался:", err)
				fmt.Println("Продолжаю без прав администратора: исключения добавить НЕ получится, но список можно посмотреть и скопировать.")
			}
			// При успешном повышении повышенная копия работает в своём окне —
			// здесь остаётся только дождаться Enter, чтобы окно не мигнуло.
			pause()
			return
		}
	}

	// Скрипт во временную папку: UTF-8 с BOM (PS 5.1 без BOM читает ANSI).
	tmp := filepath.Join(os.TempDir(), "kes-exclusions.ps1")
	bom := []byte{0xEF, 0xBB, 0xBF}
	if err := os.WriteFile(tmp, append(bom, kes.Script...), 0o600); err != nil {
		fmt.Println("Не записать временный файл:", err)
		pause()
		os.Exit(1)
	}
	cmd := exec.Command("powershell", append([]string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", tmp}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	os.Remove(tmp)
	fmt.Println()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			fmt.Println("Скрипт завершился с ошибкой (код", ee.ExitCode(), ") — см. сообщения выше.")
		} else {
			fmt.Println("Не запустить powershell:", err)
		}
	}
	pause()
	if err != nil {
		os.Exit(1)
	}
}

// argPtr — аргументы командной строки для ShellExecute (ключи скрипта).
func argPtr(args []string) *uint16 {
	s := strings.Join(args, " ")
	if s == "" {
		return nil
	}
	return windows.StringToUTF16Ptr(s)
}

func pause() {
	fmt.Print("Нажмите Enter для закрытия окна… ")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}
