package agent

import "strings"

// psQuote returns s as a single-quoted PowerShell string. PowerShell treats
// the typographic quotes ‘ ’ ‚ ‛ as the apostrophe too, so they are doubled
// as well (security audit A-08: a service name with ’ broke out of the
// quotes and ran the rest as a command).
func psQuote(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch r {
		case '\'', '\u2018', '\u2019', '\u201A', '\u201B':
			b.WriteRune(r)
		case 0:
			continue
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}
