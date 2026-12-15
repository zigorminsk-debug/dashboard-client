package admin

import (
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- вкладка «Трафик»
//
// Расследование аномального трафика: бэкап это или вирусы. Отдаёт схему
// движения по последнему отчёту агента (report.Activity.NetTop): процессы,
// адреса «ip:port ×n», классификация (внешний / локальный / пир NetMonitor),
// история исходящего трафика. По этой схеме администратор нажимает
// «✅ Это бэкапы» (фильтр SecFilter — больше не сигналить) или
// «🤖 Google AI» (текст уходит в Chrome, рекомендации возвращаются сюда).

type trAddr struct {
	Raw  string `json:"raw"` // «1.2.3.4:443 ×30» — как в отчёте
	IP   string `json:"ip"`
	Port int    `json:"port,omitempty"`
	Hits int    `json:"hits"` // соединений на этот адрес
	Ext  bool   `json:"ext"`  // внешний (не локальная сеть)
	Peer string `json:"peer,omitempty"` // имя компьютера NetMonitor, если это пир
}

type trProc struct {
	Name      string   `json:"name"`
	Path      string   `json:"path,omitempty"`
	Conns     int      `json:"conns,omitempty"`
	RemoteIPs int      `json:"remoteIps,omitempty"`
	Ports     []int    `json:"ports,omitempty"`
	UserDir   bool     `json:"userDir,omitempty"` // из пользовательской папки — метка вируса
	New       bool     `json:"new,omitempty"`     // процесс появился менее суток назад
	Addrs     []trAddr `json:"addrs,omitempty"`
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
// поведении (Sec.Last.Activity) — процессы, адреса, пиров NetMonitor,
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
	// адреса всех агентов, кроме этого, — чтобы узнать пиров NetMonitor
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
			m := trAddrRe.FindStringSubmatch(strings.TrimSpace(raw))
			if m == nil {
				continue
			}
			ip := strings.Trim(m[1], "[]")
			hits := 1
			if m[3] != "" {
				if n, err := strconv.Atoi(m[3]); err == nil && n > 0 {
					hits = n
				}
			}
			port, _ := strconv.Atoi(m[2])
			tp.Addrs = append(tp.Addrs, trAddr{Raw: raw, IP: ip, Port: port, Hits: hits,
				Ext: !isPrivateHost(ip), Peer: peers[ip]})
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

// actTime: время отчёта о поведении агента (нулевое, если данных нет).
func actTime(ag *AgentRec) time.Time {
	if ag.Sec == nil || ag.Sec.Last == nil || ag.Sec.Last.Activity == nil {
		return time.Time{}
	}
	return ag.Sec.Last.Activity.At
}
