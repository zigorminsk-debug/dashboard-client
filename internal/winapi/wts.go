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

// PickSession chooses the session for the remote support worker (help.go,
// 1.0.81). callSid is the session the «позвать администратора» launcher ran
// in — the user who called is there; 0 when unknown. Preference order:
// the calling session (while it still has a user and is live), then among
// the active user sessions the one with the freshest keyboard/mouse input
// (IdleSec), then any live user session, then (last resort, the 1.0.67
// behavior) a disconnected session with a user. Returns 0 when nobody is
// logged on.
//
// 1.0.67–1.0.80 took the FIRST user session in any state — on an RDP server
// that was often a DISCONNECTED console session: the worker captured one
// frozen frame and injected input where nobody could see it («это просто
// снимок, управление не работает»).
func PickSession(ss []Session, callSid uint32) uint32 {
	live := func(s Session) bool {
		if s.User == "" {
			return false
		}
		switch s.State {
		case "active", "connected", "connectquery":
			return true
		}
		return false
	}
	if callSid != 0 {
		for _, s := range ss {
			if s.ID == callSid && live(s) {
				return s.ID
			}
		}
	}
	best, bestIdle, found := uint32(0), int64(0), false
	for _, s := range ss {
		if s.State != "active" || s.User == "" {
			continue
		}
		if !found || s.IdleSec < bestIdle {
			best, bestIdle, found = s.ID, s.IdleSec, true
		}
	}
	if found {
		return best
	}
	for _, s := range ss {
		if live(s) {
			return s.ID
		}
	}
	for _, s := range ss {
		if s.User != "" && s.State == "disconnected" {
			return s.ID
		}
	}
	return 0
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

// PickConsentedSession resolves only the user/session that gave consent.
// Without a session ID (e.g. an older call), the user must have exactly one
// live session. A stale/reused ID, unknown user, or ambiguity fails closed.
func PickConsentedSession(ss []Session, user string, sid uint32) uint32 {
	user = strings.TrimSpace(user)
	if user == "" {
		return 0
	}
	var found uint32
	for _, s := range ss {
		if s.ID == 0 || !strings.EqualFold(strings.TrimSpace(s.User), user) || (s.State != "active" && s.State != "connected" && s.State != "connectquery") {
			continue
		}
		if sid != 0 {
			if s.ID == sid {
				return sid
			}
			continue
		}
		if found != 0 {
			return 0
		}
		found = s.ID
	}
	return found
}
