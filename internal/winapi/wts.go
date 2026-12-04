package winapi

import (
	"encoding/binary"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// Session: a logon session of a user on this computer (WTSEnumerateSessions):
// the console or a remote desktop (RDP).
type Session struct {
	ID        uint32
	User      string // DOMAIN\user
	Station   string // Console, RDP-Tcp#3
	State     string // active, disconnected, connected, idle, …
	Client    string // the computer the RDP session comes from
	LogonTime time.Time
	IdleSec   int64 // without keyboard and mouse input; 0 — unknown
}

// wtsStates: WTS_CONNECTSTATE_CLASS.
var wtsStates = []string{"active", "connected", "connectquery", "shadow", "disconnected", "idle", "listen", "reset", "down", "init"}

func wtsState(s uint32) string {
	if int(s) < len(wtsStates) {
		return wtsStates[s]
	}
	return "unknown"
}

// wtsInfoSize: sizeof(WTSINFOW) — the same for 32 and 64 bits: 8 DWORDs,
// WinStationName[32], Domain[17], UserName[21] WCHARs, then 5 LARGE_INTEGERs
// aligned to 8 bytes (offset 176).
const (
	wtsInfoSize    = 216
	wtsInfoTimes   = 176
	wtsInfoStation = 32
	wtsInfoDomain  = 96
	wtsInfoUser    = 130
)

// wtsInfo: the times of a session from a WTSINFOW buffer (FILETIME values,
// 100 ns since 1601). Parsed by offsets so that it does not depend on the
// alignment rules of Go on 386.
type wtsInfo struct {
	Station, Domain, User string
	Logon, LastInput, Now time.Time
}

func parseWTSInfo(b []byte) (wtsInfo, bool) {
	var w wtsInfo
	if len(b) < wtsInfoSize {
		return w, false
	}
	str := func(off, n int) string {
		u := make([]uint16, 0, n)
		for i := 0; i < n; i++ {
			c := binary.LittleEndian.Uint16(b[off+2*i:])
			if c == 0 {
				break
			}
			u = append(u, c)
		}
		return string(utf16.Decode(u))
	}
	ft := func(off int) time.Time {
		v := int64(binary.LittleEndian.Uint64(b[off:]))
		if v <= 0 {
			return time.Time{}
		}
		// 116444736000000000: 1601-01-01 → 1970-01-01 in 100 ns
		return time.Unix(0, (v-116444736000000000)*100).UTC()
	}
	w.Station, w.Domain, w.User = str(wtsInfoStation, 32), str(wtsInfoDomain, 17), str(wtsInfoUser, 21)
	// ConnectTime, DisconnectTime, LastInputTime, LogonTime, CurrentTime
	w.LastInput, w.Logon, w.Now = ft(wtsInfoTimes+16), ft(wtsInfoTimes+24), ft(wtsInfoTimes+32)
	return w, true
}

// idleOf: the time without input, 0 when Windows does not tell it (the
// console session of newer Windows reports no LastInputTime).
func idleOf(w wtsInfo) int64 {
	if w.LastInput.IsZero() || w.Now.IsZero() || w.Now.Before(w.LastInput) {
		return 0
	}
	return int64(w.Now.Sub(w.LastInput) / time.Second)
}

// tidySessions: only sessions with a user, the active ones first.
func tidySessions(in []Session) []Session {
	out := []Session{}
	for _, s := range in {
		s.User = strings.TrimSpace(s.User)
		if s.User == "" || strings.HasSuffix(s.User, "\\") {
			continue
		}
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].State == "active") != (out[j].State == "active") {
			return out[i].State == "active"
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > 50 {
		out = out[:50]
	}
	return out
}
