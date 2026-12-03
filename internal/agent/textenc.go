package agent

import (
	"bytes"
	"unicode"
	"unicode/utf8"
)

// Output of PowerShell and console tools is expected in UTF-8: the scripts
// switch [Console]::OutputEncoding first. On some servers that does not take
// effect (PowerShell 2.0 on Windows Server 2008 R2, a console without a code
// page change…) and the text comes in the OEM code page 866 — read as UTF-8,
// Russian turns into «�詮�� …» (bytes E0–EF of «р–я» start 3-byte UTF-8
// sequences). fixEncoding repairs every line that is not valid UTF-8: it is
// decoded as CP866 and as CP1251, and the variant with more letters wins.

var (
	cp866High = []rune("АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ" +
		"абвгдежзийклмноп░▒▓│┤╡╢╖╕╣║╗╝╜╛┐" +
		"└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀" +
		"рстуфхцчшщъыьэюяЁёЄєЇїЎў°∙·√№¤■\u00a0")
	cp1251High = []rune("ЂЃ‚ѓ„…†‡€‰Љ‹ЊЌЋЏђ‘’“”•–—?™љ›њќћџ" +
		"\u00a0ЎўЈ¤Ґ¦§Ё©Є«¬\u00ad®Ї°±Ііґµ¶·ё№є»јЅѕї" +
		"АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ" +
		"абвгдежзийклмнопрстуфхцчшщъыьэюя")
)

func decodeCP(b []byte, high []rune) string {
	var sb bytes.Buffer
	for _, c := range b {
		if c < 0x80 {
			sb.WriteByte(c)
		} else {
			sb.WriteRune(high[c-0x80])
		}
	}
	return sb.String()
}

// letterScore counts the letters minus the pseudo-graphics and other symbols
// of the high half: Russian text decoded with the wrong code page is full of
// box drawing (1251 read as 866) or of rare signs like «Ћ€Ў» (866 read as 1251).
func letterScore(s string) int {
	n := 0
	for _, r := range s {
		switch {
		case r < 0x80:
		case r >= 0x410 && r <= 0x44F, r == 'Ё', r == 'ё':
			n += 2
		case unicode.IsLetter(r):
			// Ђ Ћ Џ ў Ї… exist, but are rare in Russian
		default:
			n -= 2
		}
	}
	return n
}

// decodeLegacy converts one line in CP866 or CP1251 (detected) to UTF-8.
func decodeLegacy(b []byte) string {
	a, w := decodeCP(b, cp866High), decodeCP(b, cp1251High)
	if letterScore(w) > letterScore(a) {
		return w
	}
	return a
}

// fixEncoding returns b with every line that is not valid UTF-8 converted
// from the Russian legacy code pages. Valid UTF-8 is returned unchanged.
func fixEncoding(b []byte) []byte {
	if utf8.Valid(b) {
		return b
	}
	var out bytes.Buffer
	out.Grow(len(b) + len(b)/2)
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		line := b
		if i >= 0 {
			line = b[:i+1]
		}
		b = b[len(line):]
		if utf8.Valid(line) {
			out.Write(line)
		} else {
			out.WriteString(decodeLegacy(line))
		}
	}
	return out.Bytes()
}
