package admin

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Who watches the watchman? Three safety nets for the case when Zentrix CSL
// itself stops working and therefore cannot raise any alert:
//
//  1. Watcher agents: up to two agents of clients know the Telegram bot and
//     write themselves when this computer stops accepting their reports.
//  2. Downtime report: Zentrix CSL remembers that it was alive every minute;
//     after a shutdown, crash or sleep it reports how long nobody watched.
//  3. The daily summary works as an "I am alive" signal, the external
//     heartbeat (loops.go) as a dead man's switch.

type aliveMark struct {
	Time  time.Time `json:"time"`
	Clean bool      `json:"clean"` // the program was closed normally
}

func (a *App) alivePath() string { return filepath.Join(a.dir, "alive.json") }

func (a *App) writeAlive(clean bool) {
	b, _ := json.Marshal(aliveMark{Time: time.Now().Round(0), Clean: clean})
	tmp := a.alivePath() + ".tmp"
	if os.WriteFile(tmp, b, 0600) == nil {
		os.Rename(tmp, a.alivePath())
	}
}

// checkDowntime runs at start: if the previous run ended long ago, log it
// and tell Telegram that monitoring was not working.
func (a *App) checkDowntime(now time.Time) {
	b, err := os.ReadFile(a.alivePath())
	a.writeAlive(false)
	if err != nil {
		return
	}
	var m aliveMark
	if json.Unmarshal(b, &m) != nil || m.Time.IsZero() {
		return
	}
	gap := now.Round(0).Sub(m.Time)
	if gap < 10*time.Minute {
		return
	}
	why := "компьютер был выключен или перезагружен, либо программа завершилась аварийно"
	if m.Clean {
		why = "программа была закрыта"
	}
	a.reportDowntime(m.Time, now, why, "Zentrix CSL снова работает")
}

// reportDowntime logs a period without monitoring and sends it to Telegram.
func (a *App) reportDowntime(from, to time.Time, why, title string) {
	gap := to.Round(0).Sub(from.Round(0))
	period := fmt.Sprintf("с %s по %s (%s)", fmtWhen(from, to), to.Format("15:04"), humanDuration(gap))
	a.mu.Lock()
	a.logLocked("warning", "", title, "Мониторинг не работал "+period+": "+why+". За это время сбои не отслеживались.")
	s := a.data.Settings
	a.mu.Unlock()
	if !s.TelegramEnabled || s.DownNotifyOff {
		return
	}
	text := fmt.Sprintf("🟢 <b>%s</b>\nМониторинг не работал %s — %s.\nЗа это время сбои клиентов не отслеживались; сейчас всё проверяется заново.",
		html.EscapeString(title), html.EscapeString(period), html.EscapeString(why))
	go func() {
		// the network may not be ready right after start or wake-up
		for try := 0; try < 6; try++ {
			time.Sleep(time.Duration(10+try*20) * time.Second)
			if refs := a.sendTelegram(text, nil, false); len(refs) > 0 || len(tgChats(a.Settings())) == 0 {
				return
			}
		}
	}()
}

func fmtWhen(t, now time.Time) string {
	if t.Format("2006-01-02") == now.Format("2006-01-02") {
		return t.Format("15:04")
	}
	return t.Format("02.01 15:04")
}

// aliveTick is called every minute: refresh the mark, detect sleep.
func (a *App) aliveTick(prev, now time.Time) {
	a.writeAlive(false)
	if prev.IsZero() {
		return
	}
	// wall clock (Round(0) drops the monotonic reading, which on Windows
	// does not advance during sleep)
	if gap := now.Round(0).Sub(prev.Round(0)); gap > 4*time.Minute {
		a.reportDowntime(prev, now, "компьютер был в спящем режиме или программа зависла", "Zentrix CSL снова работает после перерыва")
	}
}

// watchForLocked returns the watcher settings for an agent, nil when it is
// not a watcher (a.mu must be held).
func (a *App) watchForLocked(rec *AgentRec, now time.Time) *report.Watch {
	s := a.data.Settings
	// the bot token is given only over TLS with a pinned certificate
	if !s.WatchAgents || !s.AgentTLS || !s.TelegramEnabled || s.TelegramToken == "" || len(tgChats(s)) == 0 {
		return nil
	}
	for i, id := range a.watchersLocked(now) {
		if id == rec.ID {
			host, _ := os.Hostname()
			return &report.Watch{Token: s.TelegramToken, Chats: tgChats(s), AfterMin: s.WatchAfterMin, Server: host, Role: i}
		}
	}
	return nil
}

// watchersLocked picks up to two online agents, preferably of different
// clients, the longest connected first (stable choice).
func (a *App) watchersLocked(now time.Time) []string {
	off := time.Duration(a.data.Settings.AgentOfflineMin) * time.Minute
	if off <= 0 {
		off = 10 * time.Minute
	}
	var cand []*AgentRec
	for _, r := range a.agents {
		if now.Sub(r.LastSeen) < off && r.ClientID != "" && r.Report != nil && r.Report.WatchCapable {
			cand = append(cand, r)
		}
	}
	sort.Slice(cand, func(i, j int) bool {
		if !cand[i].FirstSeen.Equal(cand[j].FirstSeen) {
			return cand[i].FirstSeen.Before(cand[j].FirstSeen)
		}
		return cand[i].ID < cand[j].ID
	})
	var out []string
	if len(cand) == 0 {
		return out
	}
	out = append(out, cand[0].ID)
	for _, r := range cand[1:] {
		if r.ClientID != cand[0].ClientID {
			return append(out, r.ID)
		}
	}
	if len(cand) > 1 {
		out = append(out, cand[1].ID)
	}
	return out
}

type watcherView struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Client   string    `json:"client"`
	Role     int       `json:"role"`
	LastSeen time.Time `json:"lastSeen"`
	Version  string    `json:"version,omitempty"`
	Active   bool      `json:"active"` // the agent confirmed the role in its report
	Sent     time.Time `json:"sent,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// apiWatch shows the safety nets: watcher agents and the last downtime.
func (a *App) apiWatch(w http.ResponseWriter) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	s := a.data.Settings
	out := struct {
		Enabled  bool          `json:"enabled"`
		Ready    bool          `json:"ready"`
		Problem  string        `json:"problem,omitempty"`
		Watchers []watcherView `json:"watchers"`
	}{Enabled: s.WatchAgents, Watchers: []watcherView{}}
	switch {
	case !s.TelegramEnabled || s.TelegramToken == "" || len(tgChats(s)) == 0:
		out.Problem = "Настройте Telegram: агенты пишут через того же бота"
	case !s.AgentTLS:
		out.Problem = "Приём отчётов агентов без TLS — токен бота агентам не передаётся"
	case len(a.agents) == 0:
		out.Problem = "Нет ни одного агента — сторожить некому"
	}
	if s.WatchAgents && out.Problem == "" {
		for i, id := range a.watchersLocked(time.Now()) {
			r := a.agents[id]
			if r == nil {
				continue
			}
			v := watcherView{ID: id, Name: r.Hostname, Client: a.clientName(r.ClientID), Role: i, LastSeen: r.LastSeen}
			if r.Report != nil {
				v.Version = r.Report.AgentVersion
				v.Active, v.Sent, v.Error = r.Report.Watching, r.Report.WatchSent, r.Report.WatchErr
			}
			out.Watchers = append(out.Watchers, v)
		}
		if len(out.Watchers) == 0 {
			out.Problem = "Нет подходящих агентов на связи: нужна версия агента 1.0.6 или новее (обновляется сам)"
		}
	}
	out.Ready = s.WatchAgents && out.Problem == "" && len(out.Watchers) > 0
	writeJSON(w, out)
}
