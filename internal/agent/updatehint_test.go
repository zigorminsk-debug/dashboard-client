package agent

import (
	"testing"
	"time"
)

func TestUpdateHint(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 40, 0, 0, time.UTC)
	var last time.Time
	if updateHint("", "1.0.35", &last, now) || updateHint("1.0.35", "1.0.35", &last, now) || updateHint("1.0.34", "1.0.35", &last, now) {
		t.Fatal("no hint for an empty, the same or an older version")
	}
	if !last.IsZero() {
		t.Fatal("last changed without a check")
	}
	if !updateHint("1.0.36", "1.0.35", &last, now) || !last.Equal(now) {
		t.Fatal("a newer release must start a check")
	}
	if updateHint("1.0.36", "1.0.35", &last, now.Add(10*time.Minute)) {
		t.Fatal("repeated within hintRetry")
	}
	if !updateHint("1.0.36", "1.0.35", &last, now.Add(hintRetry)) {
		t.Fatal("must retry after hintRetry")
	}
	if !updateHint("1.0.100", "1.0.99", &last, now.Add(3*hintRetry)) {
		t.Fatal("numeric comparison of versions")
	}
}
