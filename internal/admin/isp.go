package admin

// Quality of the clients' internet channels (ISP report) and the forecasts
// of disk filling / database growth across all clients.
//
// Agents 1.0.9+ measure the internet from inside the client's network
// (internal/agent/netmeter.go) and send per-minute aggregates; they are
// stored in the history under "agent:<id>:net:{up,ms,loss,jit}" and the
// outages in AgentRec.NetOutages. Clients without such an agent fall back to
// the checks made by this computer (router / white IP host).

import (
	"fmt"
	"html"
	"html/template"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// NetNow is the latest channel state reported by an agent.
type NetNow struct {
	Targets []string  `json:"targets,omitempty"`
	Blocked bool      `json:"blocked,omitempty"`
	At      time.Time `json:"at,omitempty"` // last measured minute
	Ms      float64   `json:"ms"`
	Loss    float64   `json:"loss"`
	Jit     float64   `json:"jit"`
	Down    bool      `json:"down,omitempty"`
	// the last 15 minutes (the loss alert)
	Ms15   float64 `json:"ms15"`
	Loss15 float64 `json:"loss15"`
	Min15  int     `json:"min15"`
}

const (
	netOutagesKeep = 1000
	netOutagesAge  = 400 * 24 * time.Hour
	ispLossDefault = 10.0
)

func netKey(agentID, m string) string { return "agent:" + agentID + ":net:" + m }

// recordNetLocked stores the channel measurements of an agent report.
func (a *App) recordNetLocked(rec *AgentRec, r *report.Report, now time.Time) {
	n := r.Net
	if n == nil {
		return
	}
	if rec.Net == nil {
		rec.Net = &NetNow{}
	}
	rec.Net.Targets, rec.Net.Blocked = n.Targets, n.Blocked
	// the agent's clock may differ from ours
	skew := int64(0)
	if !r.CollectedAt.IsZero() {
		if d := now.Sub(r.CollectedAt); d > 2*time.Minute || d < -2*time.Minute {
			skew = int64(d / time.Second)
		}
	}
	for _, m := range n.Minutes {
		if m.N <= 0 {
			continue
		}
		t := time.Unix(m.T+skew, 0)
		if t.After(now.Add(time.Minute)) || t.Before(now.Add(-3*24*time.Hour)) {
			continue
		}
		up := float64(m.N-m.Down) / float64(m.N)
		a.history.Add(netKey(rec.ID, "up"), t, up)
		if m.Ms > 0 {
			a.history.Add(netKey(rec.ID, "ms"), t, m.Ms)
		}
		if m.Sent > 0 {
			a.history.Add(netKey(rec.ID, "loss"), t, float64(m.Lost)*100/float64(m.Sent))
		}
		if m.Jit > 0 || m.Ms > 0 {
			a.history.Add(netKey(rec.ID, "jit"), t, m.Jit)
		}
		rec.Net.At, rec.Net.Ms, rec.Net.Jit, rec.Net.Down = t, m.Ms, m.Jit, m.Down == m.N
		rec.Net.Loss = 0
		if m.Sent > 0 {
			rec.Net.Loss = round2(float64(m.Lost) * 100 / float64(m.Sent))
		}
	}
	for _, o := range n.Outages {
		if skew != 0 {
			o.Start = o.Start.Add(time.Duration(skew) * time.Second)
			if !o.End.IsZero() {
				o.End = o.End.Add(time.Duration(skew) * time.Second)
			}
		}
		rec.NetOutages = mergeOutage(rec.NetOutages, o)
	}
	if len(n.Outages) > 0 {
		rec.NetOutages = pruneOutages(rec.NetOutages, now)
	}
	// the last 15 minutes
	from := now.Add(-15 * time.Minute)
	l := wavg(a.history.QueryRes(netKey(rec.ID, "loss"), from, now.Add(time.Minute), 0), from.Unix())
	ms := wavg(a.history.QueryRes(netKey(rec.ID, "ms"), from, now.Add(time.Minute), 0), from.Unix())
	rec.Net.Loss15, rec.Net.Ms15, rec.Net.Min15 = round2(l.avg), round2(ms.avg), int(l.n)
	// the minutes are in the history now — do not keep them in agents.json
	r.Net = &report.NetStats{Targets: n.Targets, Blocked: n.Blocked}
}

func mergeOutage(list []report.NetOutage, o report.NetOutage) []report.NetOutage {
	for i := range list {
		if d := list[i].Start.Sub(o.Start); d < 2*time.Second && d > -2*time.Second {
			if !o.End.IsZero() {
				list[i].End = o.End
			}
			return list
		}
	}
	list = append(list, o)
	sort.Slice(list, func(i, j int) bool { return list[i].Start.Before(list[j].Start) })
	return list
}

func pruneOutages(list []report.NetOutage, now time.Time) []report.NetOutage {
	i := 0
	for i < len(list) && now.Sub(list[i].Start) > netOutagesAge {
		i++
	}
	if len(list)-i > netOutagesKeep {
		i = len(list) - netOutagesKeep
	}
	if i > 0 {
		list = append([]report.NetOutage(nil), list[i:]...)
	}
	return list
}

// wsum is a weighted (by the number of values in the bucket) average.
type wsum struct{ sum, n, avg, max float64 }

func wavg(pts []HView, from int64) wsum {
	var w wsum
	for _, p := range pts {
		if p.T+300 <= from || p.N <= 0 {
			continue
		}
		w.sum += p.Avg * float64(p.N)
		w.n += float64(p.N)
		if p.Avg > w.max {
			w.max = p.Avg
		}
	}
	if w.n > 0 {
		w.avg = w.sum / w.n
	}
	return w
}

// ispLossThreshold is the loss alert threshold (0 = default, 100+ = off).
func ispLossThreshold(s Settings) float64 {
	if s.ISPLossPct <= 0 {
		return ispLossDefault
	}
	return s.ISPLossPct
}

// ---------------------------------------------------------------- statistics

// ispOutage is an outage clipped to the period.
type ispOutage struct {
	Start time.Time     `json:"start"`
	End   time.Time     `json:"end"` // zero = continues
	Dur   time.Duration `json:"-"`
	Sec   int64         `json:"sec"`
}

type ispDay struct {
	Day      string  `json:"day"` // 02.01
	Avail    float64 `json:"avail"`
	HasAvail bool    `json:"hasAvail"`
	Ms       float64 `json:"ms"`
	MaxMs    float64 `json:"maxMs"`
	Loss     float64 `json:"loss"`
	HasLoss  bool    `json:"hasLoss"`
	Outages  int     `json:"outages"`
	DownSec  int64   `json:"downSec"`
}

type ispHour struct {
	Hour int     `json:"hour"`
	Ms   float64 `json:"ms"`
	Loss float64 `json:"loss"`
	N    int     `json:"n"`
}

// ispStats is the channel quality of one measuring point of a client.
type ispStats struct {
	ClientID    string  `json:"clientId"`
	Client      string  `json:"client"`
	ISP         string  `json:"isp,omitempty"`
	ISPPhone    string  `json:"ispPhone,omitempty"`
	ISPContract string  `json:"ispContract,omitempty"`
	Source      string  `json:"source"` // agent | server | none
	Point       string  `json:"point"`  // the agent's server or the checked host
	AgentID     string  `json:"agentId,omitempty"`
	HostID      string  `json:"hostId,omitempty"`
	Online      bool    `json:"online"`
	Blocked     bool    `json:"blocked,omitempty"`
	Coverage    float64 `json:"coverage"` // % of the time measured since Since; -1 = unknown
	// Since is set when the measurements started after the period start
	// (a new agent): the statistics cover [Since, end].
	Since       *time.Time `json:"since,omitempty"`
	Avail       float64    `json:"avail"`
	HasAvail    bool       `json:"hasAvail"`
	AvgMs       float64    `json:"avgMs"`
	PeakMs      float64    `json:"peakMs"`
	PeakHour    int        `json:"peakHour"` // -1 = unknown
	Loss        float64    `json:"loss"`
	HasLoss     bool       `json:"hasLoss"`
	Jit         float64    `json:"jit"`
	Outages     int        `json:"outages"`
	DownSec     int64      `json:"downSec"`
	LongestSec  int64      `json:"longestSec"`
	Verdict     string     `json:"verdict"` // good | fair | bad | none
	VerdictText string     `json:"verdictText"`
	Problems    []string   `json:"problems,omitempty"`
	Now         *NetNow    `json:"now,omitempty"`

	outages []ispOutage
	days    []ispDay
	hours   []ispHour
}

// ispStatsLocked returns the channel statistics of a client: one entry per
// agent that measures the channel, or one entry from this computer's checks.
func (a *App) ispStatsLocked(c *Client, from, to time.Time, detail bool) []ispStats {
	now := time.Now()
	end := to
	if end.After(now) {
		end = now
	}
	s := a.data.Settings
	base := ispStats{ClientID: c.ID, Client: c.Name, ISP: c.ISP, ISPPhone: c.ISPPhone, ISPContract: c.ISPContract, PeakHour: -1, Coverage: -1}
	var out []ispStats
	var recs []*AgentRec
	for _, r := range a.agents {
		if r.ClientID == c.ID && !r.isVirtual() && r.Net != nil {
			recs = append(recs, r)
		}
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Hostname < recs[j].Hostname })
	for _, r := range recs {
		st := base
		st.Source, st.Point, st.AgentID = "agent", r.Hostname, r.ID
		st.Online = now.Sub(r.LastSeen) < time.Duration(s.AgentOfflineMin)*time.Minute
		st.Blocked = r.Net.Blocked
		nw := *r.Net
		st.Now = &nw
		a.fillAgentISP(&st, r, from, end, detail)
		ispVerdict(&st, end.Sub(from))
		out = append(out, st)
	}
	if len(out) > 0 {
		return out
	}
	// fallback: this computer's checks of the router / white IP host
	h := ispHostFor(c)
	if h == nil {
		st := base
		st.Source, st.Verdict, st.VerdictText = "none", "none", "нет данных"
		return append(out, st)
	}
	st := base
	st.Source, st.Point, st.HostID = "server", h.Name, h.ID
	if hs := a.status[h.ID]; hs != nil {
		st.Online = hs.State == "up"
	}
	a.fillHostISP(&st, c, h, from, end, detail)
	ispVerdict(&st, end.Sub(from))
	return append(out, st)
}

// ispHostFor picks the host that represents the client's channel for the
// checks made by this computer: a router, else a host checked directly.
func ispHostFor(c *Client) *Host {
	var best *Host
	for _, h := range c.Hosts {
		if h == nil {
			continue
		}
		if !h.Enabled || h.Conn == "agent" {
			continue
		}
		if h.Kind == "router" {
			return h
		}
		if best == nil {
			best = h
		}
	}
	return best
}

func ispRes(from, to time.Time) int {
	if to.Sub(from) <= 40*24*time.Hour && time.Since(from) <= 40*24*time.Hour {
		return 1
	}
	return 2
}

func (a *App) fillAgentISP(st *ispStats, r *AgentRec, from, end time.Time, detail bool) {
	res := ispRes(from, end)
	q := func(m string) []HView { return a.history.QueryRes(netKey(r.ID, m), from, end, res) }
	up, ms, loss, jit := q("up"), q("ms"), q("loss"), q("jit")
	f := from.Unix()
	u := wavg(up, f)
	if u.n > 0 {
		st.Avail, st.HasAvail = round2(u.avg*100), true
		start := from
		for _, p := range up {
			if p.N > 0 && p.T+histRes[res].step > f {
				if t := time.Unix(p.T, 0); t.After(from.Add(time.Hour)) {
					start = t
					st.Since = &t
				}
				break
			}
		}
		if mins := end.Sub(start).Minutes(); mins > 0 {
			st.Coverage = math.Min(100, round2(u.n*100/mins))
		}
		if u.n < 30 {
			st.Coverage = 0 // less than half an hour measured: no verdict yet
		}
	} else {
		st.Coverage = 0
	}
	if w := wavg(ms, f); w.n > 0 {
		st.AvgMs = round2(w.avg)
	}
	if w := wavg(loss, f); w.n > 0 {
		st.Loss, st.HasLoss = round2(w.avg), true
	}
	if w := wavg(jit, f); w.n > 0 {
		st.Jit = round2(w.avg)
	}
	for _, o := range r.NetOutages {
		e := o.End
		if e.IsZero() {
			e = end
		}
		if e.Before(from) || o.Start.After(end) {
			continue
		}
		s0, e0 := o.Start, e
		if s0.Before(from) {
			s0 = from
		}
		if e0.After(end) {
			e0 = end
		}
		d := e0.Sub(s0)
		st.Outages++
		st.DownSec += int64(d / time.Second)
		if int64(d/time.Second) > st.LongestSec {
			st.LongestSec = int64(d / time.Second)
		}
		st.outages = append(st.outages, ispOutage{Start: o.Start, End: o.End, Dur: d, Sec: int64(d / time.Second)})
	}
	if res == 1 {
		st.hours = hourProfile(ms, loss, f)
		st.PeakHour, st.PeakMs = peakHour(st.hours)
	}
	if detail {
		st.days = dayTable(up, ms, loss, f, res, st.outages)
	}
}

func (a *App) fillHostISP(st *ispStats, c *Client, h *Host, from, end time.Time, detail bool) {
	res := ispRes(from, end)
	up := a.history.QueryRes("host:"+h.ID+":up", from, end, res)
	ms := a.history.QueryRes("host:"+h.ID+":ms", from, end, res)
	f := from.Unix()
	if u := wavg(up, f); u.n > 0 {
		st.Avail, st.HasAvail = round2(u.avg*100), true
	}
	if w := wavg(ms, f); w.n > 0 {
		st.AvgMs = round2(w.avg)
	}
	for _, in := range a.clientIncidentsLocked(c.ID, from, end) {
		if in.HostID != h.ID || in.Severity != "critical" {
			continue
		}
		s0, e0 := in.Start, end
		if in.End != nil {
			e0 = *in.End
		}
		if s0.Before(from) {
			s0 = from
		}
		if e0.After(end) {
			e0 = end
		}
		if !e0.After(s0) {
			continue
		}
		d := e0.Sub(s0)
		st.Outages++
		st.DownSec += int64(d / time.Second)
		if int64(d/time.Second) > st.LongestSec {
			st.LongestSec = int64(d / time.Second)
		}
		o := ispOutage{Start: in.Start, Dur: d, Sec: int64(d / time.Second)}
		if in.End != nil {
			o.End = *in.End
		}
		st.outages = append(st.outages, o)
	}
	if res == 1 {
		st.hours = hourProfile(ms, nil, f)
		st.PeakHour, st.PeakMs = peakHour(st.hours)
	}
	if detail {
		st.days = dayTable(up, ms, nil, f, res, st.outages)
	}
}

func hourProfile(ms, loss []HView, from int64) []ispHour {
	var msS, msN, lS, lN [24]float64
	for _, p := range ms {
		if p.T < from || p.N <= 0 {
			continue
		}
		h := time.Unix(p.T, 0).Hour()
		msS[h] += p.Avg * float64(p.N)
		msN[h] += float64(p.N)
	}
	for _, p := range loss {
		if p.T < from || p.N <= 0 {
			continue
		}
		h := time.Unix(p.T, 0).Hour()
		lS[h] += p.Avg * float64(p.N)
		lN[h] += float64(p.N)
	}
	out := make([]ispHour, 24)
	for h := 0; h < 24; h++ {
		out[h].Hour = h
		if msN[h] > 0 {
			out[h].Ms = round2(msS[h] / msN[h])
			out[h].N = int(msN[h])
		}
		if lN[h] > 0 {
			out[h].Loss = round2(lS[h] / lN[h])
		}
	}
	return out
}

// peakHour is the hour of the day with the worst latency (enough data only).
func peakHour(hs []ispHour) (int, float64) {
	best, ms := -1, 0.0
	maxN := 0
	for _, h := range hs {
		if h.N > maxN {
			maxN = h.N
		}
	}
	for _, h := range hs {
		if h.N == 0 || h.N*3 < maxN {
			continue
		}
		if h.Ms > ms {
			best, ms = h.Hour, h.Ms
		}
	}
	return best, ms
}

func dayTable(up, ms, loss []HView, from int64, res int, outs []ispOutage) []ispDay {
	type acc struct {
		day                    string
		t                      time.Time
		uS, uN, mS, mN, lS, lN float64
		max                    float64
	}
	byDay := map[string]*acc{}
	get := func(t int64) *acc {
		tt := time.Unix(t, 0)
		k := tt.Format("2006-01-02")
		d := byDay[k]
		if d == nil {
			d = &acc{day: tt.Format("02.01"), t: time.Date(tt.Year(), tt.Month(), tt.Day(), 0, 0, 0, 0, tt.Location())}
			byDay[k] = d
		}
		return d
	}
	for _, p := range up {
		if p.T >= from && p.N > 0 {
			d := get(p.T)
			d.uS += p.Avg * float64(p.N)
			d.uN += float64(p.N)
		}
	}
	for _, p := range ms {
		if p.T >= from && p.N > 0 {
			d := get(p.T)
			d.mS += p.Avg * float64(p.N)
			d.mN += float64(p.N)
			v := p.Avg
			if res == 2 {
				v = p.Max
			}
			if v > d.max {
				d.max = v
			}
		}
	}
	for _, p := range loss {
		if p.T >= from && p.N > 0 {
			d := get(p.T)
			d.lS += p.Avg * float64(p.N)
			d.lN += float64(p.N)
		}
	}
	var list []*acc
	for _, d := range byDay {
		list = append(list, d)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].t.Before(list[j].t) })
	var out []ispDay
	for _, d := range list {
		r := ispDay{Day: d.day, MaxMs: round2(d.max)}
		if d.uN > 0 {
			r.Avail, r.HasAvail = round2(d.uS*100/d.uN), true
		}
		if d.mN > 0 {
			r.Ms = round2(d.mS / d.mN)
		}
		if d.lN > 0 {
			r.Loss, r.HasLoss = round2(d.lS/d.lN), true
		}
		dEnd := d.t.AddDate(0, 0, 1)
		for _, o := range outs {
			if !o.Start.Before(d.t) && o.Start.Before(dEnd) {
				r.Outages++
				r.DownSec += o.Sec
			}
		}
		out = append(out, r)
	}
	return out
}

// ispVerdict rates the channel and lists what is wrong.
func ispVerdict(st *ispStats, period time.Duration) {
	if !st.HasAvail || (st.Coverage >= 0 && st.Coverage < 2) {
		st.Verdict, st.VerdictText = "none", "нет данных"
		if st.Blocked {
			st.VerdictText = "измерение невозможно"
		}
		return
	}
	days := period.Hours() / 24
	if days < 1 {
		days = 1
	}
	bad, fair := false, false
	add := func(isBad bool, t string) {
		if isBad {
			bad = true
		} else {
			fair = true
		}
		st.Problems = append(st.Problems, t)
	}
	switch {
	case st.Avail < 99:
		add(true, fmt.Sprintf("доступность %.2f%%", st.Avail))
	case st.Avail < 99.8:
		add(false, fmt.Sprintf("доступность %.2f%%", st.Avail))
	}
	switch perWeek := float64(st.Outages) * 7 / days; {
	case perWeek >= 7:
		add(true, fmt.Sprintf("обрывов: %d", st.Outages))
	case st.Outages >= 2 && perWeek >= 1:
		add(false, fmt.Sprintf("обрывов: %d", st.Outages))
	}
	if st.HasLoss {
		switch {
		case st.Loss >= 3:
			add(true, fmt.Sprintf("потери %.1f%%", st.Loss))
		case st.Loss >= 1:
			add(false, fmt.Sprintf("потери %.1f%%", st.Loss))
		}
	}
	switch {
	case st.AvgMs >= 150:
		add(true, fmt.Sprintf("задержка %.0f мс", st.AvgMs))
	case st.AvgMs >= 80:
		add(false, fmt.Sprintf("задержка %.0f мс", st.AvgMs))
	}
	if st.PeakHour >= 0 && st.AvgMs > 0 && st.PeakMs >= 2.5*st.AvgMs && st.PeakMs >= 60 {
		add(false, fmt.Sprintf("в %02d–%02d ч задержка %.0f мс", st.PeakHour, (st.PeakHour+1)%24, st.PeakMs))
	}
	switch {
	case st.Jit >= 40:
		add(true, fmt.Sprintf("джиттер %.0f мс", st.Jit))
	case st.Jit >= 15:
		add(false, fmt.Sprintf("джиттер %.0f мс", st.Jit))
	}
	switch {
	case bad:
		st.Verdict, st.VerdictText = "bad", "плохо"
	case fair:
		st.Verdict, st.VerdictText = "fair", "удовлетворительно"
	default:
		st.Verdict, st.VerdictText = "good", "хорошо"
	}
}

// ispPeriod parses ?days=N or ?month=YYYY-MM.
func ispPeriod(q map[string][]string, now time.Time) (time.Time, time.Time, string) {
	get := func(k string) string {
		if v := q[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	if m := get("month"); m != "" {
		from, to := monthRange(m, now)
		return from, to, fmt.Sprintf("%s %d", monthNames[from.Month()], from.Year())
	}
	days, _ := strconv.Atoi(get("days"))
	if days <= 0 || days > 365 {
		days = 7
	}
	return now.AddDate(0, 0, -days), now, "последние " + pluralDays(days)
}

// GET /api/isp?days=7|30 or ?month=2026-11
func (a *App) apiISP(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	from, to, label := ispPeriod(r.URL.Query(), now)
	a.mu.RLock()
	var items []ispStats
	for _, c := range a.sortedClients() {
		for _, st := range a.ispStatsLocked(c, from, to, false) {
			st.Problems = append([]string{}, st.Problems...)
			items = append(items, st)
		}
	}
	thr := ispLossThreshold(a.data.Settings)
	a.mu.RUnlock()
	if items == nil {
		items = []ispStats{}
	}
	writeJSON(w, map[string]interface{}{"from": from, "to": to, "period": label, "items": items, "lossThreshold": thr})
}

// ---------------------------------------------------------------- printable ISP report

type ispReportData struct {
	Title, Period, Generated, Version string
	Client                            *Client
	Points                            []ispReportPoint
	Parties                           docParties // клиент и исполнитель в шапке (1.0.287)
}

type ispReportPoint struct {
	ispStats
	List     []ispOutage
	Days     []ispDay
	Hours    []ispHour
	MaxHour  float64
	Method   string
	Summary  string
	ShowMore int
}

var ispTmpl = template.Must(template.New("isp").Funcs(letterFuncs).Funcs(reportFuncs).Funcs(template.FuncMap{
	"tm": func(t time.Time) string {
		if t.IsZero() {
			return "продолжается"
		}
		return t.Local().Format("02.01.2006 15:04:05")
	},
	"w": func(v, max float64) string {
		if max <= 0 {
			return "0"
		}
		return strconv.FormatFloat(math.Min(100, v*100/max), 'f', 0, 64)
	},
	"hh":   func(h int) string { return fmt.Sprintf("%02d–%02d", h, (h+1)%24) },
	"vcls": func(v string) string { return map[string]string{"good": "good", "fair": "warn", "bad": "bad"}[v] },
}).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>{{.Title}}</title>
<style>
*{box-sizing:border-box}body{font:13px/1.45 "Segoe UI",Arial,sans-serif;color:#1d2733;margin:0;background:#eef2f5}
.page{max-width:1000px;margin:20px auto;background:#fff;padding:36px 44px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{font-size:22px;margin:0 0 2px}h2{font-size:18px;margin:30px 0 8px;padding-bottom:6px;border-bottom:3px solid #1fbf86}
h3{font-size:14px;margin:18px 0 6px;color:#44546a}.muted{color:#6b7a8c}
table{width:100%;border-collapse:collapse;margin:6px 0 10px}th,td{text-align:left;padding:4px 8px;border-bottom:1px solid #e3e8ee;vertical-align:top}
th{background:#f4f7f9;font-weight:600;font-size:12px;color:#44546a}td.n{text-align:right;white-space:nowrap}
.good{color:#13915f;font-weight:600}.warn{color:#c47f00;font-weight:600}.bad{color:#d0312d;font-weight:600}
.kpis{display:flex;gap:12px;margin:12px 0 4px;flex-wrap:wrap}.kpi{flex:1;min-width:140px;border:1px solid #e3e8ee;border-radius:8px;padding:10px 14px}
.kpi b{display:block;font-size:20px}.kpi span{color:#6b7a8c;font-size:12px}
.bar{position:sticky;top:0;background:#142a5c;color:#fff;padding:10px 20px;display:flex;gap:10px;align-items:center}
.bar button{background:#2ee8a5;color:#0a224a;border:0;border-radius:6px;padding:7px 16px;font-weight:600;cursor:pointer}
.head{display:flex;justify-content:space-between;align-items:flex-start}.logo{font-weight:700;color:#1fbf86}
.hb{display:inline-block;height:10px;background:#4da3ff;border-radius:2px;vertical-align:middle}.hb.l{background:#ff4d5e}
.sum{background:#f4f7f9;border-left:4px solid #1fbf86;padding:10px 14px;margin:12px 0}
.point{page-break-before:always}.point:first-of-type{page-break-before:auto}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:0}.bar{display:none}tr{break-inside:avoid}}
</style></head><body>
<div class="bar"><button id="nm-print">Печать / сохранить в PDF</button><span>Отчёт можно приложить к обращению к провайдеру</span></div>
<div class="page">
<div class="head"><div><h1>{{.Title}}</h1><div class="muted">Период: {{.Period}}</div></div>
{{partiesHead .Parties (print "сформирован " .Generated)}}</div>
{{with .Client}}<table style="margin-top:14px">
<tr><th style="width:200px">Клиент</th><td>{{.Name}}</td></tr>
{{if .Address}}<tr><th>Адрес подключения</th><td>{{.Address}}</td></tr>{{end}}
<tr><th>Провайдер</th><td>{{if .ISP}}{{.ISP}}{{else}}не указан{{end}}{{if .ISPPhone}} · {{.ISPPhone}}{{end}}</td></tr>
{{if .ISPContract}}<tr><th>Договор / лицевой счёт</th><td>{{.ISPContract}}</td></tr>{{end}}
</table>{{end}}
{{range .Points}}<div class="point">
<h2>Точка измерения: {{.Point}} <span class="{{vcls .Verdict}}" style="font-size:14px">— {{.VerdictText}}</span></h2>
<div class="muted">{{.Method}}</div>
<div class="kpis">
<div class="kpi"><b class="{{if .HasAvail}}{{upclass .Avail}}{{end}}">{{if .HasAvail}}{{pct .Avail}}{{else}}—{{end}}</b><span>доступность интернета</span></div>
<div class="kpi"><b class="{{if .Outages}}bad{{else}}good{{end}}">{{.Outages}}</b><span>обрывов, всего {{secs .DownSec}}</span></div>
<div class="kpi"><b>{{if .AvgMs}}{{f1 .AvgMs}} мс{{else}}—{{end}}</b><span>средняя задержка{{if ge .PeakHour 0}}; в {{hh .PeakHour}} ч — {{f1 .PeakMs}} мс{{end}}</span></div>
<div class="kpi"><b class="{{if .HasLoss}}{{if ge .Loss 3.0}}bad{{else if ge .Loss 1.0}}warn{{else}}good{{end}}{{end}}">{{if .HasLoss}}{{f1 .Loss}}%{{else}}—{{end}}</b><span>потери пакетов</span></div>
<div class="kpi"><b>{{if .Jit}}{{f1 .Jit}} мс{{else}}—{{end}}</b><span>джиттер (колебания задержки)</span></div>
</div>
<div class="sum">{{.Summary}}</div>
{{if .List}}<h3>Обрывы связи</h3>
<table><tr><th>Начало</th><th>Окончание</th><th class="n">Длительность</th></tr>
{{range .List}}<tr><td>{{tm .Start}}</td><td>{{tm .End}}</td><td class="n">{{secs .Sec}}</td></tr>{{end}}</table>
{{if .ShowMore}}<div class="muted">… и ещё {{.ShowMore}} (показаны самые длительные)</div>{{end}}{{end}}
{{if .Days}}<h3>По дням</h3>
<table><tr><th>День</th><th class="n">Доступность</th><th class="n">Обрывов</th><th class="n">Без связи</th><th class="n">Задержка ср.</th><th class="n">Худший час</th><th class="n">Потери</th></tr>
{{range .Days}}<tr><td>{{.Day}}</td><td class="n {{if .HasAvail}}{{upclass .Avail}}{{end}}">{{if .HasAvail}}{{pct .Avail}}{{else}}—{{end}}</td><td class="n">{{if .Outages}}{{.Outages}}{{else}}—{{end}}</td><td class="n">{{secs .DownSec}}</td>
<td class="n">{{if .Ms}}{{f1 .Ms}} мс{{else}}—{{end}}</td><td class="n">{{if .MaxMs}}{{f1 .MaxMs}} мс{{else}}—{{end}}</td><td class="n">{{if .HasLoss}}{{f1 .Loss}}%{{else}}—{{end}}</td></tr>{{end}}</table>{{end}}
{{if .Hours}}<h3>По часам суток (среднее за период)</h3>
<table><tr><th style="width:80px">Часы</th><th class="n" style="width:90px">Задержка</th><th>Задержка</th><th class="n" style="width:80px">Потери</th></tr>
{{$m := .MaxHour}}{{range .Hours}}{{if .N}}<tr><td>{{hh .Hour}}</td><td class="n">{{f1 .Ms}} мс</td><td><span class="hb" style="width:{{w .Ms $m}}%"></span></td><td class="n">{{f1 .Loss}}%</td></tr>{{end}}{{end}}</table>{{end}}
</div>{{end}}
<p class="muted" style="margin-top:30px;font-size:11px">Обрыв — отсутствие ответа от всех контрольных адресов два раза подряд и дольше (проверка каждые 15 секунд). Задержка — время установления TCP-соединения. Потери — доля неудачных попыток соединения.</p>
{{reportFoot}}
</div><script src="/print.js"></script></body></html>`))

// GET /api/isp/report?client=ID&days=30|month=2026-11 — the printable
// report for the ISP.
func (a *App) apiISPReport(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	q := r.URL.Query()
	from, to, label := ispPeriod(q, now)
	end := to
	if end.After(now) {
		end = now
	}
	a.mu.RLock()
	c := a.findClient(q.Get("client"))
	if c == nil {
		a.mu.RUnlock()
		http.Error(w, "клиент не найден", 404)
		return
	}
	cc := *c
	data := ispReportData{Title: "Качество интернет-канала: " + c.Name, Generated: now.Format("02.01.2006 15:04"), Version: version.Version, Client: &cc,
		Period: fmt.Sprintf("%s (%s — %s)", label, from.Format("02.01.2006 15:04"), end.Format("02.01.2006 15:04")), Parties: a.partiesLocked(c)}
	for _, st := range a.ispStatsLocked(c, from, to, true) {
		p := ispReportPoint{ispStats: st, Days: st.days, Hours: st.hours}
		outs := append([]ispOutage(nil), st.outages...)
		if len(outs) > 100 {
			sort.Slice(outs, func(i, j int) bool { return outs[i].Sec > outs[j].Sec })
			p.ShowMore = len(outs) - 100
			outs = outs[:100]
		}
		sort.Slice(outs, func(i, j int) bool { return outs[i].Start.Before(outs[j].Start) })
		p.List = outs
		for _, h := range st.hours {
			if h.Ms > p.MaxHour {
				p.MaxHour = h.Ms
			}
		}
		switch st.Source {
		case "agent":
			targets := strings.Join(st.Now.Targets, ", ")
			p.Method = "Измерение из сети клиента: агент Zentrix CSL на сервере " + st.Point + " каждые 15 секунд соединяется с контрольными адресами в интернете (" + targets + ")."
			if st.Since != nil {
				p.Method += " Измерения начаты " + st.Since.Local().Format("02.01.2006 15:04") + "."
			}
			if st.Coverage >= 0 && st.Coverage < 90 {
				p.Method += fmt.Sprintf(" Измерено %.0f%% времени (остальное время сервер клиента был выключен или агент не работал).", st.Coverage)
			}
		case "server":
			p.Method = "Агента Zentrix CSL с измерением канала у клиента нет: данные — проверки узла «" + st.Point + "» с компьютера Zentrix CSL (через интернет администратора); потери и джиттер не измеряются."
		default:
			p.Method = "Нет данных об интернет-канале клиента."
		}
		p.Summary = ispSummaryText(st)
		data.Points = append(data.Points, p)
	}
	a.mu.RUnlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := ispTmpl.Execute(w, data); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}

// ispSummaryText is a one-paragraph conclusion (also for Telegram).
func ispSummaryText(st ispStats) string {
	if st.Verdict == "none" {
		if st.Blocked {
			return "Измерение невозможно: с сервера " + st.Point + " закрыты исходящие соединения на порт 443."
		}
		return "Данных за период недостаточно."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Доступность интернета %.2f%%", st.Avail)
	if st.Outages > 0 {
		fmt.Fprintf(&b, ", обрывов связи: %d (всего %s, самый долгий — %s)", st.Outages,
			humanDuration(time.Duration(st.DownSec)*time.Second), humanDuration(time.Duration(st.LongestSec)*time.Second))
	} else {
		b.WriteString(", обрывов связи не было")
	}
	if st.AvgMs > 0 {
		fmt.Fprintf(&b, ". Средняя задержка %.0f мс", st.AvgMs)
		if st.PeakHour >= 0 && st.PeakMs > st.AvgMs*1.5 {
			fmt.Fprintf(&b, ", в %02d–%02d ч — %.0f мс", st.PeakHour, (st.PeakHour+1)%24, st.PeakMs)
		}
	}
	if st.HasLoss {
		fmt.Fprintf(&b, ", потери %.1f%%", st.Loss)
	}
	if st.Jit > 0 {
		fmt.Fprintf(&b, ", джиттер %.0f мс", st.Jit)
	}
	fmt.Fprintf(&b, ". Оценка: %s", st.VerdictText)
	if len(st.Problems) > 0 {
		b.WriteString(" (" + strings.Join(st.Problems, ", ") + ")")
	}
	b.WriteString(".")
	return b.String()
}

// ---------------------------------------------------------------- Telegram, daily summary

// ispDailyLinesLocked lists the clients whose internet dropped during the
// last 24 hours (for the daily summary).
func (a *App) ispDailyLinesLocked(now time.Time) []string {
	from := now.Add(-24 * time.Hour)
	var out []string
	for _, c := range a.sortedClients() {
		n, down := 0, int64(0)
		for _, r := range a.agents {
			if r.ClientID != c.ID || r.Net == nil {
				continue
			}
			cn, cd := 0, int64(0)
			for _, o := range r.NetOutages {
				e := o.End
				if e.IsZero() {
					e = now
				}
				if e.Before(from) {
					continue
				}
				s := o.Start
				if s.Before(from) {
					s = from
				}
				cn++
				cd += int64(e.Sub(s) / time.Second)
			}
			if cn > n {
				n, down = cn, cd
			}
		}
		if n >= 3 || down >= 60 {
			out = append(out, fmt.Sprintf("%s — %d (%s)", html.EscapeString(c.Name), n, humanDuration(time.Duration(down)*time.Second)))
		}
	}
	return out
}

// ispText answers /isp [client] in Telegram (last 7 days).
func (a *App) ispText(q string) string {
	now := time.Now()
	from := now.AddDate(0, 0, -7)
	a.mu.RLock()
	defer a.mu.RUnlock()
	var cs []*Client
	if strings.TrimSpace(q) != "" {
		cs = a.matchClients(q)
		if len(cs) == 0 {
			return "Клиент не найден"
		}
	} else {
		cs = a.sortedClients()
	}
	var b strings.Builder
	b.WriteString("📶 <b>Качество интернета за 7 дней</b>")
	shown := 0
	for _, c := range cs {
		for _, st := range a.ispStatsLocked(c, from, now, false) {
			if st.Verdict == "none" && len(cs) > 1 {
				continue
			}
			if len(cs) > 1 && st.Verdict == "good" {
				continue // the list of all clients shows problems only
			}
			icon := map[string]string{"good": "🟢", "fair": "🟡", "bad": "🔴"}[st.Verdict]
			if icon == "" {
				icon = "⚪"
			}
			name := c.Name
			if c.ISP != "" {
				name += " · " + c.ISP
			}
			fmt.Fprintf(&b, "\n\n%s <b>%s</b>\n%s", icon, html.EscapeString(name), html.EscapeString(ispSummaryText(st)))
			shown++
		}
	}
	if shown == 0 {
		b.WriteString("\n\n🟢 Проблем с каналами нет")
	}
	return b.String()
}

// ---------------------------------------------------------------- forecasts

type fcDisk struct {
	ClientID  string  `json:"clientId"`
	Client    string  `json:"client"`
	AgentID   string  `json:"agentId"`
	Agent     string  `json:"agent"`
	Online    bool    `json:"online"`
	Mount     string  `json:"mount"`
	Label     string  `json:"label,omitempty"`
	TotalGB   float64 `json:"totalGB"`
	FreeGB    float64 `json:"freeGB"`
	FreePct   float64 `json:"freePct"`
	GrowthGB  float64 `json:"growthGBPerDay"`
	Days      float64 `json:"days"` // -1 = not growing
	BasedDays float64 `json:"basedOnDays"`
	Level     string  `json:"level,omitempty"` // free space: "warning", "critical" (own or general thresholds)
	Off       bool    `json:"off,omitempty"`   // «не следить за местом» (diskrules.go)
	Rule      string  `json:"rule,omitempty"`  // own thresholds, for people
}

type fcDB struct {
	ClientID  string  `json:"clientId"`
	Client    string  `json:"client"`
	AgentID   string  `json:"agentId"`
	Agent     string  `json:"agent"`
	Name      string  `json:"name"`
	Instance  string  `json:"instance,omitempty"`
	SizeMB    float64 `json:"sizeMB"`
	GrowthMB  float64 `json:"growthMBPerDay"`
	Month     float64 `json:"growth30MB"` // expected growth in 30 days
	BasedDays float64 `json:"basedOnDays"`
}

// linSlope is the least squares growth per day of the points.
func linSlope(pts []HView) (float64, float64) {
	if len(pts) < 3 {
		return 0, 0
	}
	var sx, sy, sxx, sxy float64
	t0 := float64(pts[0].T)
	for _, p := range pts {
		x := (float64(p.T) - t0) / 86400
		sx += x
		sy += p.Avg
		sxx += x * x
		sxy += x * p.Avg
	}
	n := float64(len(pts))
	den := n*sxx - sx*sx
	if den == 0 {
		return 0, 0
	}
	return (n*sxy - sx*sy) / den, float64(pts[len(pts)-1].T-pts[0].T) / 86400
}

func (a *App) forecastsLocked(now time.Time) ([]fcDisk, []fcDB) {
	s := a.data.Settings
	disks, dbs := []fcDisk{}, []fcDB{}
	for _, r := range a.agents {
		if r.Report == nil {
			continue
		}
		c := a.findClient(r.ClientID)
		cname := "не назначен"
		if c != nil {
			cname = c.Name
		}
		online := now.Sub(r.LastSeen) < time.Duration(s.AgentOfflineMin)*time.Minute
		fc := map[string]DiskForecast{}
		for _, f := range r.Forecasts {
			fc[f.Mount] = f
		}
		for _, d := range r.Report.Disks {
			if d.Total == 0 {
				continue
			}
			x := fcDisk{ClientID: r.ClientID, Client: cname, AgentID: r.ID, Agent: r.Hostname, Online: online, Mount: d.Mount, Label: d.Label,
				TotalGB: round2(float64(d.Total) / (1 << 30)), FreeGB: round2(float64(d.Free) / (1 << 30)), FreePct: round2(d.FreePct), Days: -1}
			if f, ok := fc[d.Mount]; ok {
				x.GrowthGB, x.Days, x.BasedDays = f.GrowthGB, f.Days, f.BasedDays
			}
			rule := diskRuleOf(r, d.Mount)
			x.Level, x.Off, x.Rule = diskLevel(d, rule, s), rule != nil && rule.Mode == "off", diskRuleText(rule)
			disks = append(disks, x)
		}
		for _, db := range r.Report.Databases {
			low := strings.ToLower(db.Name)
			if low == "master" || low == "model" || low == "msdb" || low == "tempdb" {
				continue
			}
			x := fcDB{ClientID: r.ClientID, Client: cname, AgentID: r.ID, Agent: r.Hostname, Name: db.Name, Instance: db.Instance, SizeMB: round2(db.DataMB + db.LogMB)}
			pts := a.history.QueryRes("agent:"+r.ID+":db:"+db.Instance+"/"+db.Name, now.AddDate(0, 0, -60), now.Add(time.Hour), 2)
			if sl, span := linSlope(pts); span >= 3 {
				x.GrowthMB, x.Month, x.BasedDays = round2(sl), round2(sl*30), round2(span)
			}
			dbs = append(dbs, x)
		}
	}
	sort.Slice(disks, func(i, j int) bool {
		di, dj := disks[i].Days, disks[j].Days
		if (di >= 0) != (dj >= 0) {
			return di >= 0
		}
		if di != dj {
			return di < dj
		}
		return disks[i].FreePct < disks[j].FreePct
	})
	sort.Slice(dbs, func(i, j int) bool { return dbs[i].Month > dbs[j].Month })
	return disks, dbs
}

// GET /api/forecasts
func (a *App) apiForecasts(w http.ResponseWriter) {
	a.mu.RLock()
	disks, dbs := a.forecastsLocked(time.Now())
	days := a.data.Settings.DiskForecastDays
	a.mu.RUnlock()
	writeJSON(w, map[string]interface{}{"disks": disks, "databases": dbs, "warnDays": days})
}

// disksText answers /disks in Telegram: the volumes that fill up soonest.
func (a *App) disksText() string {
	a.mu.RLock()
	disks, dbs := a.forecastsLocked(time.Now())
	s := a.data.Settings
	a.mu.RUnlock()
	var b strings.Builder
	b.WriteString("💽 <b>Диски: прогноз заполнения</b>")
	n := 0
	for _, d := range disks {
		low := d.Level != ""
		soon := d.Days >= 0 && d.Days <= 60 && d.BasedDays >= 3
		if d.Off || (!low && !soon) {
			continue
		}
		icon := "🟡"
		if (d.Days >= 0 && d.Days <= float64(s.DiskForecastDays)) || d.Level == "critical" {
			icon = "🔴"
		}
		fmt.Fprintf(&b, "\n%s %s / %s <b>%s</b>: свободно %.1f ГБ (%.0f%%)", icon, html.EscapeString(d.Client), html.EscapeString(d.Agent), html.EscapeString(d.Mount), d.FreeGB, d.FreePct)
		if soon {
			fmt.Fprintf(&b, ", +%.2f ГБ/сут → заполнится через ≈ %s", d.GrowthGB, pluralDays(int(d.Days+0.5)))
		}
		n++
		if n == 25 {
			break
		}
	}
	if n == 0 {
		b.WriteString("\n🟢 Ни один диск не заполнится в ближайшие 60 дней")
	}
	m := 0
	for _, d := range dbs {
		if d.Month < 1024 {
			continue
		}
		if m == 0 {
			b.WriteString("\n\n🗄 <b>Быстро растущие базы (за 30 дней)</b>")
		}
		fmt.Fprintf(&b, "\n%s / %s <b>%s</b>: %.1f ГБ, +%.1f ГБ", html.EscapeString(d.Client), html.EscapeString(d.Agent), html.EscapeString(d.Name), d.SizeMB/1024, d.Month/1024)
		m++
		if m == 10 {
			break
		}
	}
	return b.String()
}
