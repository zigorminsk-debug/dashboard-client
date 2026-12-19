package admin

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// ---------------------------------------------------------------- вкладка «Трафик»
//
// Расследование аномального трафика: бэкап это или вирусы. Отдаёт схему
// движения по последнему отчёту агента (report.Activity.NetTop): процессы,
// адреса «ip:port ×n», классификация (внешний / локальный / пир Zentrix CSL),
// история исходящего трафика. По этой схеме администратор нажимает
// «✅ Это бэкапы» (фильтр SecFilter — больше не сигналить) или
// «🤖 Google AI» (текст уходит в Chrome, рекомендации возвращаются сюда).

type trAddr struct {
	Raw  string `json:"raw"` // «1.2.3.4:443 ×30» — как в отчёте
	IP   string `json:"ip"`
	Port int    `json:"port,omitempty"`
	Hits int    `json:"hits"` // соединений на этот адрес
	Ext  bool   `json:"ext"`  // внешний (не локальная сеть)
	Peer string `json:"peer,omitempty"` // имя компьютера Zentrix CSL, если это пир
	In   bool   `json:"in,omitempty"`   // входящий: этот адрес обращался к процессу (1.0.162)
}

type trProc struct {
	Name      string   `json:"name"`
	Path      string   `json:"path,omitempty"`
	Conns     int      `json:"conns,omitempty"`
	RemoteIPs int      `json:"remoteIps,omitempty"`
	Ports     []int    `json:"ports,omitempty"`
	UserDir   bool     `json:"userDir,omitempty"` // из пользовательской папки — метка вируса
	New       bool     `json:"new,omitempty"`     // процесс появился менее суток назад
	Addrs     []trAddr `json:"addrs,omitempty"`   // исходящие адреса
	InAddrs   []trAddr `json:"inAddrs,omitempty"` // кто обращался к процессу (1.0.162)
}

type trHistPt struct {
	T int64   `json:"t"`
	V float64 `json:"v"`
}

type trOut struct {
	AgentID   string     `json:"agentId"`
	Hostname  string     `json:"hostname"`
	Online    bool       `json:"online"`
	At        time.Time  `json:"at,omitempty"`
	Fresh     bool       `json:"fresh"` // отчёт не старше 20 минут
	OutMbps   float64    `json:"outMbps"`
	RemoteIPs int        `json:"remoteIps"`
	Procs     []trProc   `json:"procs"`
	Hist      []trHistPt `json:"hist"`
	// Hosts: все агенты клиента (1.0.160) — вкладка «Трафик» показывает их
	// по чекбоксам «что мониторить»; верхний уровень ответа — самый свежий
	// отчёт, как и раньше (модальное окно расследования и плитка «Обзора»).
	Hosts []trOut `json:"hosts,omitempty"`
}

// trAddrRe: «ip:port», «[ipv6]:port», опционально « ×n» (сколько соединений).
var trAddrRe = regexp.MustCompile(`^(.+):(\d+)(?: ×(\d+))?$`)

// apiTraffic: GET traffic/<clientID> — данные для вкладки «Трафик».
// Верхний уровень ответа — схема самого свежего отчёта (модальное окно
// расследования и плитка «Обзора» работают как раньше); Hosts — схемы всех
// агентов клиента, по ним вкладка рисует чекбоксы «что мониторить».
func (a *App) apiTraffic(w http.ResponseWriter, r *http.Request, seg []string) {
	if r.Method != http.MethodGet || len(seg) != 2 {
		writeErr(w, 404, "нет")
		return
	}
	clientID := seg[1]
	out := trOut{Procs: []trProc{}, Hist: []trHistPt{}}
	a.mu.RLock()
	defer a.mu.RUnlock()
	// агенты клиента: rec — со свежайшим отчётом о поведении (верхний
	// уровень), all — все (сортировка по имени хоста, порядок стабильный)
	var all []*AgentRec
	var rec *AgentRec
	for _, ag := range a.agents {
		if ag.ClientID != clientID {
			continue
		}
		all = append(all, ag)
		if rec == nil {
			rec = ag
			continue
		}
		at, rat := actTime(ag), actTime(rec)
		if !at.IsZero() && (rat.IsZero() || at.After(rat)) {
			rec = ag
		}
	}
	if rec == nil {
		writeJSON(w, out)
		return
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Hostname != all[j].Hostname {
			return all[i].Hostname < all[j].Hostname
		}
		return all[i].ID < all[j].ID
	})
	out = a.trOutLocked(rec)
	hosts := make([]trOut, 0, len(all))
	for _, ag := range all {
		hosts = append(hosts, a.trOutLocked(ag))
	}
	out.Hosts = hosts
	writeJSON(w, out)
}

// trOutLocked: схема движения одного агента по последнему отчёту о
// поведении (Sec.Last.Activity) — процессы, адреса, пиров Zentrix CSL,
// история исходящего трафика за 7 дней. Агент без данных (старше 1.0.33
// либо отчёт ещё не приходил) — пустая схема с одной только идентичностью
// и состоянием онлайн.
func (a *App) trOutLocked(rec *AgentRec) trOut {
	out := trOut{AgentID: rec.ID, Hostname: rec.Hostname,
		Online: time.Since(rec.LastSeen) < agentStale(a.data.Settings),
		Procs:  []trProc{}, Hist: []trHistPt{}}
	if rec.Sec == nil || rec.Sec.Last == nil || rec.Sec.Last.Activity == nil {
		return out
	}
	// адреса всех агентов, кроме этого, — чтобы узнать пиров Zentrix CSL
	peers := map[string]string{}
	for _, o := range a.agents {
		if o.ID == rec.ID {
			continue
		}
		for ip := range agentOwnAddrs(o) {
			if _, ok := peers[ip]; !ok && o.Hostname != "" {
				peers[ip] = o.Hostname
			}
		}
	}
	act := rec.Sec.Last.Activity
	out.At, out.Fresh = act.At, time.Since(act.At) < 20*time.Minute
	out.OutMbps, out.RemoteIPs = act.OutMbps, act.RemoteIPs
	for _, p := range act.NetTop {
		tp := trProc{Name: p.Name, Path: p.Path, Conns: p.Conns, RemoteIPs: p.RemoteIPs,
			Ports: p.Ports, UserDir: p.UserDir, New: p.New}
		for _, raw := range p.RemoteAddrs {
			if ad, ok := trParseAddr(raw, false, peers); ok {
				tp.Addrs = append(tp.Addrs, ad)
			}
		}
		for _, raw := range p.InAddrs { // входящие: сервера, к которым обращаются
			if ad, ok := trParseAddr(raw, true, peers); ok {
				tp.InAddrs = append(tp.InAddrs, ad)
			}
		}
		out.Procs = append(out.Procs, tp)
	}
	// история исходящего трафика за 7 дней (обычный уровень для сравнения)
	from := time.Now().Add(-7 * 24 * time.Hour)
	for _, h := range a.history.Query("agent:"+rec.ID+":act:outmbps", from, time.Now().Add(time.Minute)) {
		out.Hist = append(out.Hist, trHistPt{T: h.T, V: h.Avg})
	}
	sort.SliceStable(out.Procs, func(i, j int) bool { return out.Procs[i].Conns > out.Procs[j].Conns })
	return out
}

// trParseAddr: «ip:port [×n]» из отчёта агента → компонент схемы.
// in — адрес из входящего соединения (к процессу обращались).
func trParseAddr(raw string, in bool, peers map[string]string) (trAddr, bool) {
	m := trAddrRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return trAddr{}, false
	}
	ip := strings.Trim(m[1], "[]")
	hits := 1
	if m[3] != "" {
		if n, err := strconv.Atoi(m[3]); err == nil && n > 0 {
			hits = n
		}
	}
	port, _ := strconv.Atoi(m[2])
	return trAddr{Raw: raw, IP: ip, Port: port, Hits: hits,
		Ext: !isPrivateHost(ip), Peer: peers[ip], In: in}, true
}

// actTime: время отчёта о поведении агента (нулевое, если данных нет).
func actTime(ag *AgentRec) time.Time {
	if ag.Sec == nil || ag.Sec.Last == nil || ag.Sec.Last.Activity == nil {
		return time.Time{}
	}
	return ag.Sec.Last.Activity.At
}

// ---------------------------------------------------------------- события трафика в журнал (1.0.161)
//
// Тайминги для связывания событий: каждая запись журнала несёт время
// приёма (LogEvent.Time), а в тексте — время отчёта агента («отчёт
// 15.01 13:49»), чтобы сопоставлять её с тревогами и инцидентами. Виды
// записей: новые внешние адреса клиента (info, раз в 7 дней на адрес —
// одним списком на отчёт, а не строкой на IP) и адреса с опасной
// репутацией (warning, проверка AlienVault OTX в горутине). Аномалии и
// угрозы уже пишутся в журнал при поднятии тревоги (alerts.go).

// trExtIP — внешний адрес отчёта и процесс, с ним работающий; in — адрес
// входящего соединения (к процессу обращались).
type trExtIP struct{ ip, proc string; in bool }

// trSeen — dedup журнала: «агент\x1fадрес» → время последней записи.
// Отдельный мьютекс: вызывается из-под a.mu, горутина репутации пишет
// журнал, беря a.mu сама.
var (
	trSeenMu sync.Mutex
	trSeen   = map[string]time.Time{}
)

// trafficJournalLocked: события трафика клиента по свежему отчёту
// агента. Вызывается под a.mu из analyzeSecurityLocked; HTTP-проверка
// репутации уходит в горутину (a.mu там берётся только на запись).
func (a *App) trafficJournalLocked(rec *AgentRec, r *report.SecReport) {
	if r == nil || r.Activity == nil || rec.ClientID == "" {
		return
	}
	seen := map[string]bool{}
	var ext []trExtIP
	for _, p := range r.Activity.NetTop {
		for _, in := range []bool{false, true} { // исходящие, затем входящие
			raws := p.RemoteAddrs
			if in {
				raws = p.InAddrs
			}
			for _, raw := range raws {
				ad, ok := trParseAddr(raw, in, nil)
				if !ok || isPrivateHost(ad.IP) || seen[ad.IP] {
					continue
				}
				seen[ad.IP] = true
				ext = append(ext, trExtIP{ip: ad.IP, proc: p.Name, in: in})
			}
		}
	}
	if len(ext) == 0 {
		return
	}
	agentID, clientID, host := rec.ID, rec.ClientID, rec.Hostname
	at := r.Activity.At
	now := time.Now()
	var fresh []trExtIP
	trSeenMu.Lock()
	for _, h := range ext {
		k := agentID + "\x1f" + h.ip
		if t, ok := trSeen[k]; ok && now.Sub(t) < 7*24*time.Hour {
			continue
		}
		trSeen[k] = now
		fresh = append(fresh, h)
	}
	if len(trSeen) > 20000 { // подчистка: карта не растёт бесконечно
		for k, t := range trSeen {
			if now.Sub(t) > 8*24*time.Hour {
				delete(trSeen, k)
			}
		}
	}
	trSeenMu.Unlock()
	if len(fresh) == 0 {
		return
	}
	// одна запись на отчёт со свежими адресами — не спамим строками
	var b strings.Builder
	for i, h := range fresh {
		if i > 0 {
			b.WriteString(", ")
		}
		if i == 6 {
			fmt.Fprintf(&b, "… и ещё %d", len(fresh)-6)
			break
		}
		if h.in {
			fmt.Fprintf(&b, "%s (%s, входящий)", h.ip, h.proc)
		} else {
			fmt.Fprintf(&b, "%s (%s)", h.ip, h.proc)
		}
	}
	msg := host + ": " + b.String()
	if !at.IsZero() {
		msg += " · отчёт " + at.Format("02.01 15:04")
	}
	a.logLocked("info", clientID, "Трафик: новые внешние адреса", msg)
	go a.reptJournal(clientID, host, fresh, at)
}

// reptJournal: адреса из свежей порции с опасной репутацией — запись
// warning в журнал клиента. Горутина: HTTP до 6с на адрес; a.mu берётся
// только вокруг самой записи.
func (a *App) reptJournal(clientID, host string, ips []trExtIP, at time.Time) {
	for _, h := range ips {
		e := a.reputation(h.ip)
		if e.Unknown || !e.Bad {
			continue
		}
		msg := fmt.Sprintf("%s ← %s (%s): упоминается в %d угрозах AlienVault OTX", host, h.ip, h.proc, e.Count)
		if len(e.Names) > 0 {
			msg += " — " + strings.Join(e.Names, "; ")
		}
		if !at.IsZero() {
			msg += " · отчёт " + at.Format("02.01 15:04")
		}
		a.mu.Lock()
		a.logLocked("warning", clientID, "Трафик: внешний адрес известен как атакующий", msg)
		a.mu.Unlock()
	}
}

// ---------------------------------------------------------------- журнал трафика (график)

// trChartPt — точка графика «Журнала трафика»: исходящий трафик и внешние
// адреса, сложенные по всем агентам клиента за общую корзину истории.
type trChartPt struct {
	T    int64   `json:"t"`
	Mbps float64 `json:"mbps"`
	Rips float64 `json:"rips"`
}

// apiTrafficChart: GET traffic/chart?client=<id>&days=1|7 — данные вкладки
// «График трафика»: точки истории act:outmbps / act:rips по агентам клиента
// (5-минутные корзины за сутки, часовые за неделю) + записи журнала
// «Трафик: …» за тот же период, свежие сверху.
func (a *App) apiTrafficChart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, 404, "нет")
		return
	}
	q := r.URL.Query()
	clientID := q.Get("client")
	if clientID == "" {
		writeErr(w, 400, "нет клиента")
		return
	}
	days := 1
	if q.Get("days") == "7" {
		days = 7
	}
	now := time.Now()
	evs, pts, from := a.trafficChartData(clientID, days, now)
	writeJSON(w, map[string]interface{}{
		"days": days, "from": from.Unix(), "to": now.Unix(),
		"points": pts, "events": evs,
	})
}

// trafficChartData: данные «Журнала трафика» — события «Трафик: …» за
// период (свежие сверху, лимит 200) и точки истории act:outmbps / act:rips
// по всем агентам клиента, сложенные в общие корзины. Общее для API
// графика и интерактивного отчёта (traffic/chart/report).
func (a *App) trafficChartData(clientID string, days int, now time.Time) ([]LogEvent, []trChartPt, time.Time) {
	from := now.Add(-time.Duration(days) * 24 * time.Hour)
	var ids []string
	var evs []LogEvent
	a.mu.RLock()
	for _, ag := range a.agents {
		if ag.ClientID == clientID {
			ids = append(ids, ag.ID)
		}
	}
	for i := len(a.events) - 1; i >= 0 && len(evs) < 200; i-- { // свежие сверху
		e := a.events[i]
		if e.ClientID == clientID && e.Time.After(from) && strings.HasPrefix(e.Title, "Трафик") {
			evs = append(evs, e)
		}
	}
	a.mu.RUnlock()
	// точки: общие корзины истории, сумма по агентам клиента
	merged := map[int64][2]float64{}
	for _, id := range ids {
		for _, p := range a.history.Query("agent:"+id+":act:outmbps", from, now.Add(time.Minute)) {
			m := merged[p.T]
			m[0] += p.Avg
			merged[p.T] = m
		}
		for _, p := range a.history.Query("agent:"+id+":act:rips", from, now.Add(time.Minute)) {
			m := merged[p.T]
			m[1] += p.Avg
			merged[p.T] = m
		}
	}
	pts := make([]trChartPt, 0, len(merged))
	for t, m := range merged {
		pts = append(pts, trChartPt{T: t, Mbps: round4(m[0]), Rips: round4(m[1])})
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].T < pts[j].T })
	return evs, pts, from
}
