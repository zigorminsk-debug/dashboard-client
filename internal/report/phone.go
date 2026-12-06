package report

import "strings"

// NormalizePhone приводит телефон пользователя к международному формату.
// По умолчанию страна — Беларусь (+375), потому что пользователи пишут номер
// без кода: 291234567 → +375 29 123-45-67. Понимаются также межгород 80…,
// полный 375… с «+» и без, и любой другой номер E.164 с «+» (другая страна).
// Возвращает "" — телефон не распознан (заявку без телефона агент не примет).
func NormalizePhone(s string) string {
	s = strings.TrimSpace(s)
	plus := strings.HasPrefix(s, "+")
	d := phoneDigits(s)
	if d == "" {
		return ""
	}
	// Беларусь: полный +375XXXXXXXXX, межгород 80XXXXXXXXX или местные 9 цифр.
	by := len(d) == 12 && strings.HasPrefix(d, "375") ||
		len(d) == 11 && strings.HasPrefix(d, "80") ||
		len(d) == 9 && !plus
	if by {
		switch {
		case len(d) == 12:
			return formatBYPhone(d)
		case len(d) == 11:
			return formatBYPhone("375" + d[2:])
		default:
			return formatBYPhone("375" + d)
		}
	}
	// Другая страна — только в полном формате с «+» (E.164: 7…15 цифр).
	if plus && len(d) >= 7 && len(d) <= 15 {
		return "+" + d
	}
	return ""
}

// formatBYPhone форматирует 12 цифр 375XXXXXXXXX как +375 29 123-45-67.
func formatBYPhone(d string) string {
	return "+375 " + d[3:5] + " " + d[5:8] + "-" + d[8:10] + "-" + d[10:12]
}

func phoneDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
