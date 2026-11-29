package admin

import (
	"crypto/sha1"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// AgentRec is a client server running NetMonitor Agent.
type AgentRec struct {
	ID            string         `json:"id"`
	Hostname      string         `json:"hostname"`
	ClientID      string         `json:"clientId"`
	ViaGlobalKey  bool           `json:"viaGlobalKey"`
	RemoteAddr    string         `json:"remoteAddr"`
	FirstSeen     time.Time      `json:"firstSeen"`
	LastSeen      time.Time      `json:"lastSeen"`
	LastEventTime time.Time      `json:"lastEventTime"`
	Report        *report.Report `json:"report"`
	CPUHistory    []float64      `json:"cpuHistory"`
	MemHistory    []float64      `json:"memHistory"`
}

func (a *App) loadAgents() {
	b, err := os.ReadFile(filepath.Join(a.dir, "agents.json"))
	if err != nil {
		return
	}
	var list []*AgentRec
	if json.Unmarshal(b, &list) == nil {
		for _, r := range list {
			a.agents[r.ID] = r
		}
	}
}

func (a *App) saveAgents() {
	a.mu.RLock()
	list := make([]*AgentRec, 0, len(a.agents))
	for _, r := range a.agents {
		list = append(list, r)
	}
	b, err := json.Marshal(list)
	a.mu.RUnlock()
	if err == nil {
		writeFileAtomic(filepath.Join(a.dir, "agents.json"), b)
	}
}

func keyEq(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// handleReport stores an agent report and evaluates thresholds.
func (a *App) handleReport(key, remote string, r *report.Report) (report.Reply, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.data.Settings
	var client *Client
	global := false
	for _, c := range a.data.Clients {
		if keyEq(key, c.AgentKey) {
			client = c
			break
		}
	}
	if client == nil {
		if !keyEq(key, s.AgentKey) {
			return report.Reply{}, fmt.Errorf("неверный ключ агента")
		}
		global = true
	}
	host := strings.TrimSpace(r.Hostname)
	if host == "" {
		host = remote
	}
	scope := "global"
	if client != nil {
		scope = client.ID
	}
	sum := sha1.Sum([]byte(scope + "|" + strings.ToLower(host)))
	id := hex.EncodeToString(sum[:8])
	now := time.Now()
	rec := a.agents[id]
	if rec == nil {
		rec = &AgentRec{ID: id, Hostname: host, FirstSeen: now, LastEventTime: now.Add(-24 * time.Hour)}
		a.agents[id] = rec
		cname := "не назначен"
		if client != nil {
			cname = client.Name
			rec.ClientID = client.ID
		}
		a.logLocked("info", rec.ClientID, "Подключён новый агент: "+host, "Клиент: "+cname+", адрес "+remote)
	}
	if client != nil {
		rec.ClientID = client.ID
	}
	rec.ViaGlobalKey = global
	rec.Hostname = host
	rec.RemoteAddr = remote
	rec.LastSeen = now
	rec.Report = r
	rec.CPUHistory = appendCap(rec.CPUHistory, r.CPU, 120)
	rec.MemHistory = appendCap(rec.MemHistory, r.MemPct, 120)
	a.resolveLocked("agent:"+id+":offline", fmt.Sprintf("Агент %s снова на связи", host), false)
	a.analyzeLocked(rec, s)
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
	reply := report.Reply{OK: true, Interval: s.AgentInterval}
	if client != nil {
		reply.Client = client.Name
	}
	return reply, nil
}

func appendCap(h []float64, v float64, n int) []float64 {
	h = append(h, v)
	if len(h) > n {
		h = h[len(h)-n:]
	}
	return h
}

func (a *App) agentTitle(rec *AgentRec) string {
	if c := a.findClient(rec.ClientID); c != nil {
		return c.Name + " / " + rec.Hostname
	}
	return rec.Hostname
}

func gb(v uint64) string { return fmt.Sprintf("%.1f ГБ", float64(v)/(1<<30)) }

func matchIgnored(name, list string) bool {
	n := strings.ToLower(name)
	for _, p := range strings.Split(list, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(n, strings.TrimSuffix(p, "*")) {
				return true
			}
		} else if n == p {
			return true
		}
	}
	return false
}

// analyzeLocked turns a report into alerts.
func (a *App) analyzeLocked(rec *AgentRec, s Settings) {
	r := rec.Report
	prefix := "agent:" + rec.ID + ":"
	title := a.agentTitle(rec)
	keep := map[string]bool{}
	raise := func(kind, sev, t, msg string) {
		k := prefix + kind
		keep[k] = true
		a.raiseLocked(alertSpec{Key: k, ClientID: rec.ClientID, AgentID: rec.ID, Severity: sev, Title: title + ": " + t, Message: msg})
	}
	for _, d := range r.Disks {
		switch {
		case s.DiskCritPct > 0 && d.FreePct < s.DiskCritPct:
			raise("disk:"+d.Mount, "critical", "критически мало места на "+d.Mount,
				fmt.Sprintf("Свободно %s из %s (%.1f%%)", gb(d.Free), gb(d.Total), d.FreePct))
		case s.DiskWarnPct > 0 && d.FreePct < s.DiskWarnPct:
			raise("disk:"+d.Mount, "warning", "мало места на "+d.Mount,
				fmt.Sprintf("Свободно %s из %s (%.1f%%)", gb(d.Free), gb(d.Total), d.FreePct))
		}
	}
	for _, p := range r.PhysDisks {
		h := strings.ToLower(p.Health)
		if p.PredictFailure || (h != "" && h != "healthy" && h != "ok" && h != "0") {
			msg := fmt.Sprintf("Диск %s %s: состояние «%s»", p.Name, p.Serial, p.Health)
			if p.PredictFailure {
				msg += ", S.M.A.R.T. предсказывает отказ"
			}
			if p.OpStatus != "" && !strings.EqualFold(p.OpStatus, "OK") {
				msg += ", статус: " + p.OpStatus
			}
			raise("smart:"+p.Name+p.Serial, "critical", "проблема с диском", msg+". Срочно проверьте резервные копии!")
		} else if p.ReadErrors > 0 || p.WriteErrors > 0 {
			raise("smart:"+p.Name+p.Serial, "warning", "ошибки чтения/записи диска",
				fmt.Sprintf("Диск %s: неисправимых ошибок чтения %d, записи %d", p.Name, p.ReadErrors, p.WriteErrors))
		}
	}
	// CPU / memory: require the condition for several consecutive reports
	if s.CPUWarnPct > 0 && sustained(rec.CPUHistory, s.CPUWarnPct, 5) {
		raise("cpu", "warning", "высокая загрузка ЦП", fmt.Sprintf("Загрузка ЦП %.0f%% продолжительное время", r.CPU))
	}
	if s.MemWarnPct > 0 && sustained(rec.MemHistory, s.MemWarnPct, 5) {
		raise("mem", "warning", "не хватает памяти", fmt.Sprintf("Занято %.0f%% ОЗУ (свободно %s из %s)", r.MemPct, gb(r.MemFree), gb(r.MemTotal)))
	}
	if s.AlertStoppedSvc {
		var names []string
		for _, sv := range r.StoppedSvcs {
			if !matchIgnored(sv.Name, s.IgnoredServices) {
				names = append(names, sv.Display)
			}
		}
		if len(names) > 0 {
			raise("services", "warning", "остановлены службы", "Автозапускаемые службы не работают: "+strings.Join(names, ", "))
		}
	}
	for _, p := range r.PhysDisks {
		if p.Temperature >= 60 {
			raise("temp:"+p.Name+p.Serial, "warning", "перегрев диска", fmt.Sprintf("Температура диска %s: %.0f °C", p.Name, p.Temperature))
		}
	}
	if r.Antivirus != nil && r.Antivirus.Name != "" && (!r.Antivirus.Enabled || !r.Antivirus.RealTime) {
		raise("av", "warning", "антивирус выключен", r.Antivirus.Name+": защита в реальном времени отключена")
	}
	a.resolvePrefixLocked(prefix, mergeKeep(keep, prefix+"offline"))

	// new critical events -> one-shot alert
	if s.AlertCritEvents {
		var fresh []report.Event
		newest := rec.LastEventTime
		for _, e := range r.Events {
			if e.Time.After(rec.LastEventTime) {
				if e.Level == 1 {
					fresh = append(fresh, e)
				}
				if e.Time.After(newest) {
					newest = e.Time
				}
			}
		}
		rec.LastEventTime = newest
		if len(fresh) > 0 {
			e := fresh[0]
			msg := fmt.Sprintf("%s [%s %d]: %s", e.Time.Local().Format("02.01 15:04"), e.Source, e.ID, trimRunes(e.Message, 180))
			if len(fresh) > 1 {
				msg = fmt.Sprintf("Новых критических событий: %d. Последнее — %s", len(fresh), msg)
			}
			a.raiseLocked(alertSpec{Key: prefix + "events:" + newest.Format(time.RFC3339Nano), ClientID: rec.ClientID, AgentID: rec.ID,
				Severity: "warning", Title: title + ": критические события в журнале", Message: msg, OneShot: true})
		}
	}
}

func mergeKeep(m map[string]bool, k string) map[string]bool { m[k] = true; return m }

func sustained(h []float64, limit float64, n int) bool {
	if len(h) < n {
		return false
	}
	for _, v := range h[len(h)-n:] {
		if v < limit {
			return false
		}
	}
	return true
}

func (a *App) checkAgentsOfflineLocked() {
	s := a.data.Settings
	limit := time.Duration(s.AgentOfflineMin) * time.Minute
	for _, rec := range a.agents {
		if time.Since(rec.LastSeen) > limit {
			a.raiseLocked(alertSpec{Key: "agent:" + rec.ID + ":offline", ClientID: rec.ClientID, AgentID: rec.ID, Severity: "critical",
				Title:   a.agentTitle(rec) + ": агент не выходит на связь",
				Message: fmt.Sprintf("Последний отчёт: %s (%s назад). Сервер выключен, завис или пропала связь.", rec.LastSeen.Local().Format("02.01.2006 15:04"), humanDuration(time.Since(rec.LastSeen)))})
		}
	}
}
