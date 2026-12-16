package admin

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// stripBrokenPsdiag: убирает из текста строки «🔍 PowerShell 4104: …»,
// испорченные старым агентом — его PowerShell отдавал кириллицу в OEM-
// кодировке, и в JSON агента она превращалась в «◆» (байты потеряны,
// восстановить нельзя — строка только мусорит). Результаты агентов с фиксом
// (1.0.141+, base64) содержат нормальный текст и остаются.
func stripBrokenPsdiag(msg string) string {
	if !strings.Contains(msg, "\ufffd") || !strings.Contains(msg, "PowerShell 4104:") {
		return msg
	}
	var kept []string
	for _, ln := range strings.Split(msg, "\n") {
		if strings.HasPrefix(ln, "🔍 PowerShell 4104:") && strings.Contains(ln, "\ufffd") {
			continue
		}
		kept = append(kept, ln)
	}
	return strings.Join(kept, "\n")
}

// Comment is a note attached to an incident (what was done, who fixed it).
type Comment struct {
	Time   time.Time `json:"time"`
	Text   string    `json:"text"`
	Source string    `json:"source,omitempty"` // ui, telegram
}

// Incident is the persistent history record of an alert: when it started,
// when it ended and what was done about it.
type Incident struct {
	ID       string     `json:"id"`
	Key      string     `json:"key"`
	ClientID string     `json:"clientId,omitempty"`
	HostID   string     `json:"hostId,omitempty"`
	AgentID  string     `json:"agentId,omitempty"`
	Severity string     `json:"severity"`
	Title    string     `json:"title"`
	Message  string     `json:"message"`
	Start    time.Time  `json:"start"`
	End      *time.Time `json:"end,omitempty"`
	AckedAt  *time.Time `json:"ackedAt,omitempty"`
	// Closed is "" for a normal recovery, "silent" when the alert was
	// closed by maintenance mode, a parent outage or deletion, and
	// "approved" when the administrator pressed «✅ ОК» (alerts.go).
	Closed   string    `json:"closed,omitempty"`
	Comments []Comment `json:"comments,omitempty"`
	// Diagnosis is the verdict of the automatic diagnostics.
	Diagnosis string `json:"diagnosis,omitempty"`
	// TakenBy is the administrator who took the incident ("Беру в работу").
	TakenBy string `json:"takenBy,omitempty"`
	// AlertID — тревога этого инцидента (1.0.169): кнопки журнала «Беру в
	// работу» / «Подтвердить» / «✅ ОК» шлют id тревоги, а не инцидента.
	// Заполняется в apiIncidents, в хранилище не пишется.
	AlertID string `json:"alertId,omitempty"`
}

// Duration returns the incident duration up to now for open incidents.
func (in *Incident) Duration(now time.Time) time.Duration {
	if in.End != nil {
		return in.End.Sub(in.Start)
	}
	return now.Sub(in.Start)
}

// newIncidentCountLocked — открытые и не подтверждённые инциденты: то, что
// ещё не разобрано (счётчик «Инциденты» в меню).
func (a *App) newIncidentCountLocked() int {
	n := 0
	for _, in := range a.incidents {
		if in.End == nil && in.AckedAt == nil {
			n++
		}
	}
	return n
}

// openIncidentsCountLocked — все открытые инциденты (для подсказки счётчика).
func (a *App) openIncidentsCountLocked() int {
	n := 0
	for _, in := range a.incidents {
		if in.End == nil {
			n++
		}
	}
	return n
}

const (
	// incidentResumeWindow: after a restart an incident that was open at
	// shutdown continues if the same problem is detected within this time.
	incidentResumeWindow = 15 * time.Minute
	incidentKeepDays     = 400
	incidentMax          = 20000
)

func (a *App) loadIncidents() {
	b, err := os.ReadFile(filepath.Join(a.dir, "incidents.json"))
	if err != nil {
		return
	}
	var list []*Incident
	if json.Unmarshal(b, &list) != nil {
		return
	}
	// The program was stopped during these incidents and the real end is
	// unknown. They are closed at the last moment the program was known to
	// run (the last write of the file); if the same problem is still there
	// right after the start, openIncidentLocked continues the old incident
	// instead of splitting one outage into two.
	now := time.Now()
	last := now
	if st, err := os.Stat(filepath.Join(a.dir, "incidents.json")); err == nil && st.ModTime().Before(now) {
		last = st.ModTime()
	}
	a.resumable = map[string]*Incident{}
	a.resumeUntil = now.Add(incidentResumeWindow)
	for _, in := range list {
		in.Message = stripBrokenPsdiag(in.Message)
		if in.End == nil {
			t := last
			if t.Before(in.Start) {
				t = in.Start
			}
			in.End = &t
			a.resumable[in.Key] = in
		}
	}
	a.incidents = list
	a.trimIncidentsLocked()
}

func (a *App) trimIncidentsLocked() {
	cut := time.Now().AddDate(0, 0, -incidentKeepDays)
	i := 0
	for i < len(a.incidents) && a.incidents[i].Start.Before(cut) && a.incidents[i].End != nil {
		i++
	}
	if len(a.incidents)-i > incidentMax {
		i = len(a.incidents) - incidentMax
	}
	if i > 0 {
		a.incidents = append([]*Incident(nil), a.incidents[i:]...)
	}
}

func (a *App) saveIncidents() {
	a.mu.RLock()
	b, err := json.Marshal(a.incidents)
	a.mu.RUnlock()
	if err == nil {
		writeFileAtomic(filepath.Join(a.dir, "incidents.json"), b)
	}
}

func (a *App) requestIncSave() {
	select {
	case a.incSave <- struct{}{}:
	default:
	}
}

func (a *App) findIncident(id string) *Incident {
	if id == "" {
		return nil
	}
	for i := len(a.incidents) - 1; i >= 0; i-- {
		if a.incidents[i].ID == id {
			return a.incidents[i]
		}
	}
	return nil
}

// openIncidentLocked starts an incident for a new alert.
func (a *App) openIncidentLocked(al *Alert) {
	if in := a.resumable[al.Key]; in != nil {
		delete(a.resumable, al.Key)
		if time.Now().Before(a.resumeUntil) {
			in.End, in.Closed = nil, ""
			in.Severity, in.Title, in.Message = al.Severity, al.Title, al.Message
			al.Since = in.Start
			al.IncidentID = in.ID
			al.Comments = append([]Comment(nil), in.Comments...)
			if a.standby != nil {
				// the standby server continues a problem known to the main
				// server: no second notification, the acknowledgement stays
				al.Acked, al.TakenBy, al.resumed = in.AckedAt != nil, in.TakenBy, true
			}
			a.requestIncSave()
			return
		}
	}
	in := &Incident{ID: newID(), Key: al.Key, ClientID: al.ClientID, HostID: al.HostID, AgentID: al.AgentID,
		Severity: al.Severity, Title: al.Title, Message: al.Message, Start: al.Since}
	a.incidents = append(a.incidents, in)
	al.IncidentID = in.ID
	a.trimIncidentsLocked()
	a.requestIncSave()
}

// AddComment attaches a note to an incident (and its active alert).
func (a *App) AddComment(id, text, source string) bool {
	text = strings.TrimSpace(text)
	if text == "" {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	in := a.findIncident(id)
	if in == nil {
		// the id may be an alert id
		for _, al := range a.alerts {
			if al.ID == id {
				in = a.findIncident(al.IncidentID)
			}
		}
	}
	if in == nil {
		return false
	}
	in.Comments = append(in.Comments, Comment{Time: time.Now(), Text: trimRunes(text, 2000), Source: source})
	for _, al := range a.alerts {
		if al.IncidentID == in.ID {
			al.Comments = in.Comments
		}
	}
	a.logLocked("info", in.ClientID, "Комментарий к инциденту: "+trimRunes(in.Title, 120), trimRunes(text, 300))
	a.requestIncSave()
	return true
}

type incidentView struct {
	*Incident
	Client   string  `json:"client,omitempty"`
	Duration float64 `json:"durationSec"`
	Active   bool    `json:"active"`
}

func (a *App) apiIncidents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 5000 {
		limit = 300
	}
	// offset (1.0.134): отчёт журнала выгружает весь журнал кусками
	// (app.js incidentsReport), пока не получит все записи.
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	skipped := 0
	days, _ := strconv.Atoi(q.Get("days"))
	client := q.Get("client")
	text := strings.ToLower(strings.TrimSpace(q.Get("q")))
	withSilent := q.Get("silent") == "1"
	now := time.Now()
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := []incidentView{}
	for i := len(a.incidents) - 1; i >= 0 && len(out) < limit; i-- {
		in := a.incidents[i]
		if client != "" && in.ClientID != client {
			continue
		}
		if days > 0 && in.Start.Before(now.AddDate(0, 0, -days)) {
			break
		}
		if in.Closed == "silent" && !withSilent && len(in.Comments) == 0 {
			continue
		}
		cn := a.clientName(in.ClientID)
		if text != "" {
			hay := strings.ToLower(in.Title + " " + in.Message + " " + cn)
			for _, c := range in.Comments {
				hay += " " + strings.ToLower(c.Text)
			}
			if !strings.Contains(hay, text) {
				continue
			}
		}
		if skipped < offset {
			skipped++
			continue
		}
		iv := *in
		iv.AlertID = a.alertIDForIncidentLocked(in.ID)
		out = append(out, incidentView{Incident: &iv, Client: cn, Duration: in.Duration(now).Seconds(), Active: in.End == nil})
	}
	writeJSON(w, out)
}

// alertIDForIncident: id тревоги, закреплённой за инцидентом, — кнопки
// журнала инцидентов (1.0.169) действуют по тревоге, API принимает только
// её id. Активная тревога предпочтительнее закрытой. Под a.mu.
func (a *App) alertIDForIncidentLocked(incidentID string) string {
	var any string
	for _, al := range a.alerts {
		if al.IncidentID != incidentID {
			continue
		}
		if al.Active {
			return al.ID
		}
		any = al.ID
	}
	return any
}

// clientIncidents returns incidents of a client that overlap [from, to).
func (a *App) clientIncidentsLocked(clientID string, from, to time.Time) []*Incident {
	var out []*Incident
	for _, in := range a.incidents {
		if in.ClientID != clientID || in.Closed == "silent" {
			continue
		}
		end := to
		if in.End != nil {
			end = *in.End
		}
		if in.Start.Before(to) && end.After(from) {
			out = append(out, in)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	return out
}
