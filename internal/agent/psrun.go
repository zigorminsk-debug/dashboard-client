package agent

import (
	"encoding/base64"
	"unicode/utf16"
)

// psCmdlineMax — предел длины командной строки Windows (CreateProcess):
// 32767 символов. Ключ -EncodedCommand раздувает скрипт в 8/3 раза
// (UTF-16LE → base64), поэтому тяжёлый скрипт сбора (~15 тыс. символов)
// даёт ~40 тыс. и в командную строку не влезает — такой скрипт пишется
// во временный .ps1 и запускается через -File (прецедент: psAs,
// commands_windows.go).
const psCmdlineMax = 32767

// psUTF16: скрипт → UTF-16LE-байты (для -EncodedCommand и для .ps1).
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

// psFile: содержимое .ps1 для -File — UTF-16LE с BOM: так читают все
// версии PowerShell, включая 2.0; без BOM 5.1 взял бы ANSI-кодировку
// системы и сломал кириллицу в скрипте.
func psFile(script string) []byte {
	u := psUTF16(script)
	b := make([]byte, 2+len(u), 2+len(u))
	b[0], b[1] = 0xFF, 0xFE // BOM UTF-16LE
	copy(b[2:], u)
	return b
}

// psUseFile: не укладывается ли скрипт в командную строку вместе с
// -EncodedCommand — тогда его нужно писать во временный файл и
// запускать через -File. Кавычки вокруг exe (+2) учитывают путь с
// пробелами; пограничный случай уводит в -File, он работает всегда.
func psUseFile(exe, script string) bool {
	const keys = " -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "
	return len(exe)+2+len(keys)+len(psEncoded(script)) > psCmdlineMax
}
