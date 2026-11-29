package agent

import "testing"

func TestNormalizeServer(t *testing.T) {
	for in, want := range map[string]string{
		"26.1.2.3":             "https://26.1.2.3:8766",
		"26.1.2.3:9000":        "https://26.1.2.3:9000",
		"http://host.example/": "http://host.example:8766",
		"https://1.2.3.4:8766": "https://1.2.3.4:8766",
		"":                     "",
	} {
		if got := NormalizeServer(in); got != want {
			t.Errorf("NormalizeServer(%q) = %q, want %q", in, got, want)
		}
	}
}
