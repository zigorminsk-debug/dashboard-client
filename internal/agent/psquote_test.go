package agent

import "testing"

func TestPSQuote(t *testing.T) {
	for in, want := range map[string]string{
		"Spooler":          "'Spooler'",
		"a'b":              "'a''b'",
		"x’; calc; ’":      "'x’’; calc; ’’'",
		"‘‚‛":              "'‘‘‚‚‛‛'",
		"MSSQL$SQLEXPRESS": "'MSSQL$SQLEXPRESS'",
	} {
		if got := psQuote(in); got != want {
			t.Errorf("psQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
