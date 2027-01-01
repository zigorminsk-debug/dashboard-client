package admin

// Дополнения презентации (1.0.306), просьбы владельца:
//   - «сноски с сайтов Касперский и других тематических о текущем состоянии
//     по заражениям и вирусной активности… актуальна на момент выгрузки» —
//     prThreat: заголовки лент и сводка каталога CISA KEV (threatfeed.go),
//     загружаются при открытии презентации (кэш не старше 30 минут);
//   - «раздел инвентаризация с планами по модернизации, примеры писем на
//     закупку оборудования по регламенту и в случае выхода из строя» —
//     prInv: сводка плана модернизации (modernize.go) и пояснительной записки
//     по оборудованию (analytics_equip.go); тексты писем — в /present.js;
//   - «везде… причинно-следственная связь» — цепочки «мелочь → последствие»
//     на каждом слайде строит /present.js; здесь — данные для них, в том
//     числе «Контроль уязвимостей» (prVuln, vulns.go).
//
// Обезличивание — как у всей презентации: организация — вымышленное
// название, сервер — роль (prRole), без имён, адресов, моделей серверов и
// серийных номеров.

import (
	"sort"
	"strings"
	"time"
)

type prFeedInfo struct {
	Name    string `json:"name"`
	Site    string `json:"site"`
	At      string `json:"at,omitempty"`
	Offline bool   `json:"offline,omitempty"`
	Err     bool   `json:"err,omitempty"`
}

type prThreat struct {
	At    string       `json:"at"` // момент выгрузки
	Off   bool         `json:"off,omitempty"`
	Foots []TFFoot     `json:"foots"`
	Feeds []prFeedInfo `json:"feeds"`
	KEV   KEVSum       `json:"kev"`
}

type prVulnCheck struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Why   string `json:"why"`
	N     int    `json:"n"`
	Crit  int    `json:"crit"`
}

type prVuln struct {
	Servers    int           `json:"servers"`
	Avg        int           `json:"avg"`
	Good       int           `json:"good"`
	Mid        int           `json:"mid"`
	Bad        int           `json:"bad"`
	Crit       int           `json:"crit"`
	Warn       int           `json:"warn"`
	SecPending int           `json:"secPending"`
	KEVHosts   int           `json:"kevHosts"` // серверы с уязвимостями KEV и без исправлений
	Checks     []prVulnCheck `json:"checks"`
	Roles      []anCount     `json:"roles"`
}

type prEquip struct {
	Urgency string `json:"urgency"` // crit | high | plan
	Org     string `json:"org"`
	Role    string `json:"role"`
	Item    string `json:"item"`
	Spec    string `json:"spec,omitempty"`
	Qty     int    `json:"qty"`
	Why     string `json:"why"`
}

type prInv struct {
	Computers int       `json:"computers"`
	Servers   int       `json:"servers"`
	PCs       int       `json:"pcs"`
	OSExpired int       `json:"osExpired"`
	OSSoon    int       `json:"osSoon"`
	Kinds     []anCount `json:"kinds"` // компьютеров с находкой вида
	Crit      int       `json:"crit"`  // компьютеров со срочными находками
	EqCrit    int       `json:"eqCrit"`
	EqHigh    int       `json:"eqHigh"`
	EqPlan    int       `json:"eqPlan"`
	Equip     []prEquip `json:"equip"`
	Plan      *prEquip  `json:"plan,omitempty"` // пример для письма «по регламенту»
	Fail      *prEquip  `json:"fail,omitempty"` // пример для письма «выход из строя»
}

var prModKind = map[string]string{"os": "Устаревшая ОС", "disk": "Изношенные диски", "ram": "Мало памяти", "space": "Нет места на дисках", "cpu": "Слабый процессор"}

// prSpec — характеристики без серийных номеров и слотов.
func prSpec(detail string) string {
	var keep []string
	for _, p := range strings.Split(detail, ",") {
		p = strings.TrimSpace(p)
		l := strings.ToLower(p)
		if p == "" || strings.Contains(l, "s/n") || strings.Contains(l, "serial") || strings.Contains(l, "слот") || strings.Contains(l, "slot") || strings.Contains(l, "bay") || strings.Contains(l, "отсек") || strings.Contains(l, "port") || strings.Contains(l, "порт") ||
			strings.ContainsAny(p, ":\\/") || strings.Contains(l, "enclosure") {
			continue
		}
		keep = append(keep, p)
	}
	return trimRunes(strings.Join(keep, ", "), 80)
}

// presentationExtrasLocked — данные новых разделов (под a.mu).
func (a *App) presentationExtrasLocked(p *presentation, orgName map[string]string, days int, now time.Time, kev []KEVEntry) {
	// контроль уязвимостей
	vr := a.vulnsLocked(days, "", now, kev)
	v := prVuln{}
	chk := map[string]*prVulnCheck{}
	roles := map[string]int{}
	sum := 0
	for _, h := range vr.Hosts {
		if orgName[h.ClientID] == "" {
			continue
		}
		v.Servers++
		sum += h.Score
		v.Crit += h.Crit
		v.Warn += h.Warn
		switch {
		case h.Score >= 90:
			v.Good++
		case h.Score >= 60:
			v.Mid++
		default:
			v.Bad++
		}
		if h.WU != nil && h.WU.Security > 0 {
			v.SecPending++
		}
		for _, r := range h.Roles {
			roles[r.ID]++
		}
		for _, c := range h.Checks {
			if c.State != "crit" && c.State != "warn" {
				continue
			}
			if c.ID == "kev" && c.State == "crit" {
				v.KEVHosts++
			}
			x := chk[c.ID]
			if x == nil {
				for _, d := range vulnChecks {
					if d.ID == c.ID {
						x = &prVulnCheck{ID: d.ID, Title: d.Title, Why: d.Why}
					}
				}
				if x == nil {
					continue
				}
				chk[c.ID] = x
			}
			x.N++
			if c.State == "crit" {
				x.Crit++
			}
		}
	}
	if v.Servers > 0 {
		v.Avg = (sum + v.Servers/2) / v.Servers
	}
	for _, x := range chk {
		v.Checks = append(v.Checks, *x)
	}
	sort.Slice(v.Checks, func(i, j int) bool {
		if v.Checks[i].Crit*3+v.Checks[i].N != v.Checks[j].Crit*3+v.Checks[j].N {
			return v.Checks[i].Crit*3+v.Checks[i].N > v.Checks[j].Crit*3+v.Checks[j].N
		}
		return v.Checks[i].ID < v.Checks[j].ID
	})
	for _, r := range vulnRoles {
		if n := roles[r.ID]; n > 0 && r.ID != "server" {
			v.Roles = append(v.Roles, anCount{ID: r.ID, Title: r.Title, N: n})
		}
	}
	p.Vuln = v

	// инвентаризация и модернизация
	inv := prInv{}
	kinds := map[string]int{}
	for _, mc := range a.modernizeLocked("", now) {
		if orgName[mc.ClientID] == "" {
			continue
		}
		inv.OSExpired += mc.OSExpired
		inv.OSSoon += mc.OSSoon
		for _, h := range mc.Hosts {
			inv.Computers++
			if h.Type == "server" {
				inv.Servers++
			} else {
				inv.PCs++
			}
			if h.Level == "crit" {
				inv.Crit++
			}
			seen := map[string]bool{}
			for _, f := range h.Findings {
				if (f.Level == "crit" || f.Level == "warn") && !seen[f.Kind] {
					seen[f.Kind] = true
					kinds[f.Kind]++
				}
			}
		}
	}
	for _, k := range []string{"os", "disk", "ram", "space", "cpu"} {
		if kinds[k] > 0 {
			inv.Kinds = append(inv.Kinds, anCount{ID: k, Title: prModKind[k], N: kinds[k]})
		}
	}
	eq := a.equipmentLocked("", now)
	sort.SliceStable(eq, func(i, j int) bool { return anUrgencyRank[eq[i].Urgency] < anUrgencyRank[eq[j].Urgency] })
	seenItem := map[string]bool{}
	for _, e := range eq {
		org := orgName[e.ClientID]
		if org == "" {
			continue
		}
		switch e.Urgency {
		case "crit":
			inv.EqCrit += e.Qty
		case "high":
			inv.EqHigh += e.Qty
		default:
			inv.EqPlan += e.Qty
		}
		x := prEquip{Urgency: e.Urgency, Org: org, Role: prRole(a.agents[e.AgentID]), Item: e.Item, Spec: prSpec(e.Detail), Qty: e.Qty, Why: e.Why}
		if x.Why == "" {
			x.Why = e.Reason
		}
		if inv.Fail == nil && e.Urgency == "crit" {
			c := x
			inv.Fail = &c
		}
		if inv.Plan == nil && e.Urgency != "crit" {
			c := x
			inv.Plan = &c
		}
		if k := e.Urgency + "|" + e.Item; !seenItem[k] && len(inv.Equip) < 6 {
			seenItem[k] = true
			inv.Equip = append(inv.Equip, x)
		}
	}
	p.Inv = inv

	// контроль локальной сети (1.0.309, presentation_netguard.go)
	p.Net = a.presentationNetLocked(days, now)
}

// presentationThreat — сноски и сводка KEV (вне a.mu: tf.mu).
func (a *App) presentationThreat(now time.Time, off bool) prThreat {
	t := prThreat{At: now.Local().Format("02.01.2006 15:04"), Off: off, Foots: []TFFoot{}, Feeds: []prFeedInfo{}}
	if off {
		return t
	}
	feeds, kev, _ := a.threatSnapshot(now, 30)
	t.KEV = kev
	t.Foots = threatFoots(feeds, now, 8)
	for _, f := range feeds {
		fi := prFeedInfo{Name: f.Name, Site: f.Site, Offline: f.Offline, Err: f.Err != "" && len(f.Items) == 0}
		if !f.At.IsZero() {
			fi.At = f.At.Local().Format("02.01.2006 15:04")
		}
		t.Feeds = append(t.Feeds, fi)
	}
	return t
}
