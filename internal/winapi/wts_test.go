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

// TestPickSession (1.0.81): выбор сеанса для воркера удалённого управления.
// Регресс 1.0.67–1.0.80: бралась ПЕРВАЯ сессия с пользователем в любом
// состоянии — на RDP-сервере это часто отсоединённая консоль: воркер снимал
// один замёрзший кадр и вводил туда, где никто не видит.
func TestPickSession(t *testing.T) {
	consoleOff := Session{ID: 0, User: "DOM\\admin", Station: "Console", State: "disconnected"}
	rdpLive := Session{ID: 2, User: "DOM\\ivanov", Station: "RDP-Tcp#0", State: "active", IdleSec: 30}
	rdpOld := Session{ID: 3, User: "DOM\\petrov", Station: "RDP-Tcp#1", State: "active", IdleSec: 3600}
	listen := Session{ID: 5, State: "listen"} // без пользователя

	// отсоединённая консоль + активный RDP → активный RDP, а не консоль
	if got := PickSession([]Session{listen, consoleOff, rdpLive}, 0); got != 2 {
		t.Fatalf("активный RDP: сеанс %d, ждём 2", got)
	}
	// сеанс позвавшего побеждает, даже если он не первый
	if got := PickSession([]Session{rdpLive, rdpOld}, 3); got != 3 {
		t.Fatalf("сеанс позвавшего: сеанс %d, ждём 3", got)
	}
	// сеанс позвавшего отсоединился → берём живой активный, НЕ отсоединённый
	if got := PickSession([]Session{consoleOff, rdpLive}, 0); got != 2 {
		t.Fatalf("после отсоединения: сеанс %d, ждём 2", got)
	}
	// два активных → где свежее движение мыши/клавиатуры
	if got := PickSession([]Session{rdpOld, rdpLive}, 0); got != 2 {
		t.Fatalf("свежий ввод: сеанс %d, ждём 2", got)
	}
	// нет активных, но есть подключённый
	conn := Session{ID: 4, User: "DOM\\sidorov", State: "connectquery"}
	if got := PickSession([]Session{listen, conn}, 0); got != 4 {
		t.Fatalf("подключённый: сеанс %d, ждём 4", got)
	}
	// все отсоединены — последний резерв (старое поведение)
	if got := PickSession([]Session{listen, consoleOff}, 0); got != 0 {
		t.Fatalf("отсоединённая консоль: сеанс %d, ждём 0", got)
	}
	// никого нет
	if got := PickSession(nil, 0); got != 0 {
		t.Fatalf("пусто: сеанс %d, ждём 0", got)
	}
}

// TestPickConsentedSession: помощь подключается только к пользователю и
// сеансу, которые дали согласие. Без SID — только если live-сеанс у этого
// имени ровно один; иначе (нет SID/имени, неоднозначность, переиспользованный
// SID другим пользователем, чужая живая сессия) — отказ без выбора.
func TestPickConsentedSession(t *testing.T) {
	ivan := Session{ID: 8, User: `HARVEST\z_igor`, State: "active"}
	other := Session{ID: 9, User: `HARVEST\o.danilevich`, State: "active"}
	ivan2 := Session{ID: 11, User: `HARVEST\z_igor`, State: "active"}
	listen := Session{ID: 0, State: "listen"}
	off := Session{ID: 7, User: `HARVEST\z_igor`, State: "disconnected"}
	cases := []struct {
		name string
		ss   []Session
		user string
		sid  uint32
		want uint32
	}{
		{"точный SID и имя", []Session{listen, other, ivan}, `HARVEST\z_igor`, 8, 8},
		{"SID переиспользован чужим пользователем", []Session{other}, `HARVEST\z_igor`, 8, 0},
		{"имя есть, SID нет, ровно один live", []Session{other, ivan}, `HARVEST\z_igor`, 0, 8},
		{"имя есть, SID нет, два live — неоднозначно", []Session{ivan, ivan2}, `HARVEST\z_igor`, 0, 0},
		{"без имени и без SID — нельзя выбирать наугад", []Session{ivan, other}, "", 0, 0},
		{"имени нет в живых сеансах", []Session{other}, `HARVEST\z_igor`, 0, 0},
		{"только отсоединённый сеанс — не берём", []Session{off}, `HARVEST\z_igor`, 7, 0},
		{"SID совпал, но сеанс уже не live", []Session{off}, `HARVEST\z_igor`, 7, 0},
	}
	for _, c := range cases {
		if got := PickConsentedSession(c.ss, c.user, c.sid); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}
