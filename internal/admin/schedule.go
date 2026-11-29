package admin

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// parseHM parses "HH:MM" into minutes since midnight.
func parseHM(s string) (int, bool) {
	s = strings.TrimSpace(s)
	p := strings.SplitN(s, ":", 2)
	if len(p) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(strings.TrimSpace(p[0]))
	m, err2 := strconv.Atoi(strings.TrimSpace(p[1]))
	if err1 != nil || err2 != nil || h < 0 || h > 24 || m < 0 || m > 59 || (h == 24 && m != 0) {
		return 0, false
	}
	return h*60 + m, true
}

// isoDay returns 1 (Monday) ... 7 (Sunday).
func isoDay(t time.Time) int {
	d := int(t.Weekday())
	if d == 0 {
		return 7
	}
	return d
}

func dayIn(days []int, d int) bool {
	if len(days) == 0 {
		return true
	}
	for _, x := range days {
		if x == d {
			return true
		}
	}
	return false
}

// inSpan reports whether minute-of-day m with weekday d falls into
// [from, to) on the given days; spans over midnight belong to the start day.
func inSpan(days []int, from, to, d, m int) bool {
	if from == to {
		return dayIn(days, d) // whole day
	}
	if from < to {
		return dayIn(days, d) && m >= from && m < to
	}
	prev := d - 1
	if prev == 0 {
		prev = 7
	}
	return (dayIn(days, d) && m >= from) || (dayIn(days, prev) && m < to)
}

// Active reports whether the window covers t.
func (w MaintWindow) Active(t time.Time) bool {
	from, ok1 := parseHM(w.From)
	to, ok2 := parseHM(w.To)
	if !ok1 || !ok2 {
		return false
	}
	return inSpan(w.Days, from, to, isoDay(t), t.Hour()*60+t.Minute())
}

// End returns when the active window ends (for display).
func (w MaintWindow) End(t time.Time) time.Time {
	to, _ := parseHM(w.To)
	from, _ := parseHM(w.From)
	end := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location()).Add(time.Duration(to) * time.Minute)
	if !end.After(t) || (from >= to && t.Hour()*60+t.Minute() >= from) {
		end = end.AddDate(0, 0, 1)
	}
	return end
}

// inWindows returns whether any window is active and a description.
func inWindows(ws []MaintWindow, t time.Time) (bool, string) {
	for _, w := range ws {
		if w.Active(t) {
			desc := "плановые работы до " + w.End(t).Format("15:04")
			if w.Note != "" {
				desc += " (" + w.Note + ")"
			}
			return true, desc
		}
	}
	return false, ""
}

var dayNames = []string{"", "пн", "вт", "ср", "чт", "пт", "сб", "вс"}

// describeWindow renders a window as text: "пн, ср 02:00–04:00".
func describeWindow(w MaintWindow) string {
	days := "ежедневно"
	if len(w.Days) > 0 && len(w.Days) < 7 {
		var p []string
		for _, d := range w.Days {
			if d >= 1 && d <= 7 {
				p = append(p, dayNames[d])
			}
		}
		days = strings.Join(p, ", ")
	}
	return fmt.Sprintf("%s %s–%s", days, w.From, w.To)
}

func cleanWindows(ws []MaintWindow) []MaintWindow {
	var out []MaintWindow
	for _, w := range ws {
		_, ok1 := parseHM(w.From)
		_, ok2 := parseHM(w.To)
		if !ok1 || !ok2 {
			continue
		}
		var days []int
		for _, d := range w.Days {
			if d >= 1 && d <= 7 {
				days = append(days, d)
			}
		}
		w.Days = days
		w.Note = strings.TrimSpace(w.Note)
		out = append(out, w)
	}
	return out
}

// quietNow reports whether quiet hours are active at t.
func quietNow(s Settings, t time.Time) bool {
	if !s.QuietEnabled {
		return false
	}
	from, ok1 := parseHM(s.QuietFrom)
	to, ok2 := parseHM(s.QuietTo)
	if !ok1 || !ok2 {
		return false
	}
	return inSpan(nil, from, to, isoDay(t), t.Hour()*60+t.Minute())
}

// quietForLocked reports whether notifications for the client must be quiet
// now (quiet hours, VIP clients excepted when configured).
func (a *App) quietForLocked(clientID string) bool {
	s := a.data.Settings
	if !quietNow(s, time.Now()) {
		return false
	}
	if s.QuietVIPSound {
		if c := a.findClient(clientID); c != nil && c.Priority == "vip" {
			return false
		}
	}
	return true
}

// soundAllowedLocked reports whether an alarm sound may be played for the
// client now (quiet hours mute everything except VIP clients if enabled).
func (a *App) soundAllowedLocked(clientID string) bool {
	s := a.data.Settings
	if !s.SoundEnabled || a.soundOff {
		return false
	}
	return !a.quietForLocked(clientID)
}
