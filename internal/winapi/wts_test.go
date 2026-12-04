package winapi

import (
	"encoding/binary"
	"testing"
	"time"
	"unicode/utf16"
)

func TestParseWTSInfo(t *testing.T) {
	b := make([]byte, wtsInfoSize)
	put := func(off int, s string) {
		for i, c := range utf16.Encode([]rune(s)) {
			binary.LittleEndian.PutUint16(b[off+2*i:], c)
		}
	}
	ft := func(off int, tm time.Time) {
		binary.LittleEndian.PutUint64(b[off:], uint64(tm.UnixNano()/100+116444736000000000))
	}
	put(wtsInfoStation, "RDP-Tcp#3")
	put(wtsInfoDomain, "CORP")
	put(wtsInfoUser, "Иванов")
	logon := time.Date(2026, 12, 4, 8, 30, 0, 0, time.UTC)
	ft(wtsInfoTimes+24, logon)
	ft(wtsInfoTimes+16, logon.Add(time.Hour))
	ft(wtsInfoTimes+32, logon.Add(time.Hour+10*time.Minute))
	w, ok := parseWTSInfo(b)
	if !ok || w.Station != "RDP-Tcp#3" || w.Domain != "CORP" || w.User != "Иванов" || !w.Logon.Equal(logon) {
		t.Fatalf("%+v", w)
	}
	if idleOf(w) != 600 {
		t.Fatalf("idle %d", idleOf(w))
	}
	if _, ok := parseWTSInfo(b[:100]); ok {
		t.Fatal("short buffer")
	}
	// no LastInputTime (console of newer Windows): idle unknown
	binary.LittleEndian.PutUint64(b[wtsInfoTimes+16:], 0)
	w, _ = parseWTSInfo(b)
	if idleOf(w) != 0 || !w.LastInput.IsZero() {
		t.Fatal("idle without input time")
	}
}

func TestTidySessions(t *testing.T) {
	got := tidySessions([]Session{
		{ID: 3, User: "CORP\\petrov", State: "disconnected"},
		{ID: 0, User: "", State: "disconnected"},
		{ID: 2, User: "CORP\\ivanov", State: "active"},
		{ID: 5, User: "CORP\\", State: "active"},
	})
	if len(got) != 2 || got[0].User != "CORP\\ivanov" || got[1].User != "CORP\\petrov" {
		t.Fatalf("%+v", got)
	}
	if tidySessions(nil) == nil {
		t.Fatal("nil")
	}
	if wtsState(4) != "disconnected" || wtsState(99) != "unknown" {
		t.Fatal("state")
	}
}
