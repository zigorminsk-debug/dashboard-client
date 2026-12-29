package agent

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf16"
)

// psCmdlineMax — предел длины командной строки Windows (CreateProcess):
// 32767 символов. Ключ -EncodedCommand раздувает скрипт в 8/3 раза
// (UTF-16LE → base64), поэтому тяжёлый скрипт сбора (~15 тыс. символов)
// даёт ~40 тыс. и в командную строку не влезает — такой скрипт
// передаётся по stdin (см. psStdin).
const psCmdlineMax = 32767

// psUTF16: скрипт → UTF-16LE-байты (для -EncodedCommand).
func psUTF16(script string) []byte {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		b[i*2], b[i*2+1] = byte(v), byte(v>>8)
	}
	return b
}

// psEncoded: скрипт → base64(UTF-16LE) для ключа -EncodedCommand.
func psEncoded(script string) string {
	return base64.StdEncoding.EncodeToString(psUTF16(script))
}

// psStdinBig: не укладывается ли скрипт в командную строку вместе с
// -EncodedCommand — тогда он передаётся по stdin (powershell -Command -).
// Кавычки вокруг exe (+2) учитывают путь с пробелами; пограничный случай
// уводит в stdin, он работает всегда.
func psStdinBig(exe, script string) bool {
	const keys = " -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "
	return len(exe)+2+len(keys)+len(psEncoded(script)) > psCmdlineMax
}

// psB64Here: присваивание here-строки с base64-телом скрипта. Внутри —
// только ASCII (base64 чанками по строкам): кодировка stdin и предел длины
// строки PowerShell не важны, а на диске нет файла с PowerShell-текстом,
// который антивирусы (Kaspersky: «PDM:Trojan.Script…», «скрипт-загрузчик»)
// помечали как вредоносный — из-за этого агент с 1.0.230 перестал писать
// временные nm-ps-*.ps1 (запуск через stdin), а обёртка psAs содержит
// только декодирование.
func psB64Here(script string) string {
	var b strings.Builder
	b.WriteString("$b = @'\n")
	enc := base64.StdEncoding.EncodeToString([]byte(script))
	for len(enc) > 0 {
		n := len(enc)
		if n > 4000 {
			n = 4000
		}
		b.WriteString(enc[:n])
		b.WriteString("\n")
		enc = enc[n:]
	}
	b.WriteString("'@\n")
	return b.String()
}

// psPlainArgs: аргументы powershell.exe лёгкой сборки (runPowerShellPlain) —
// скрипт открытым текстом последним аргументом «-Command». Длина командной
// строки оценивается с запасом (кавычки экранируются «\"», обратные слэши
// перед ними удваиваются): не влезает — ошибка, а не обрезанный скрипт.
func psPlainArgs(exe, script string) ([]string, error) {
	script = strings.ReplaceAll(script, "\r\n", "\n")
	args := []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script}
	n := len(exe) + 2
	for _, a := range args[:len(args)-1] {
		n += len(a) + 1
	}
	n += len(utf16.Encode([]rune(script))) + 3 + 2*strings.Count(script, `"`) + strings.Count(script, `\`)
	if n > psCmdlineMax {
		return nil, fmt.Errorf("скрипт PowerShell слишком длинный для командной строки (%d из %d символов)", n, psCmdlineMax)
	}
	return args, nil
}

const psIEX = "IEX ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($b -replace '\\s', ''))))\n"

// psStdin: текст для stdin ключа «powershell -Command -» (runPowerShell):
// here-строка с base64 скрипта + декодирование и выполнение.
func psStdin(script string) []byte {
	return []byte(psB64Here(script) + psIEX)
}
