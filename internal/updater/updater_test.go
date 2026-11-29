package updater

import "testing"

func TestNewer(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.0.10", "1.0.9", true},
		{"v1.0.2", "1.0.1", true},
		{"1.0.1", "1.0.1", false},
		{"1.0.1", "1.0.2", false},
		{"1.1.0", "1.0.99", true},
		{"1.0.5", "0.0.0-dev", true},
		{"1.0.5", "1.0.5-dev", false},
	}
	for _, c := range cases {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
