package admin

// «Устаревшие ОС и план модернизации»: for every computer with Zentrix CSL
// Agent — is its Windows still supported by Microsoft (and until when), are
// its disks worn or old, is there enough memory and disk space. The result is
// a list of problems with what to do about them, grouped into «срочно», «в
// течение года» and «рекомендации», and a printable plan for the client.
// GET /api/modernize?client= — JSON; GET /api/modernize/report?client=ID — HTML.
//
// The support dates are those published by Microsoft (Lifecycle, checked
// December 2026). The feature version of Windows 10/11 is derived from the
// build number (OSVersion 10.0.<build>) and the edition from the caption.

import (
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// OSLife is the support state of the operating system of a computer.
type OSLife struct {
	Product  string `json:"product"`          // «Windows 11 Pro 24H2»
	Family   string `json:"family"`           // win11, win10, server, old, other
	End      string `json:"end,omitempty"`    // YYYY-MM-DD; "" = unknown or long ago
	DaysLeft int    `json:"daysLeft"`         // < 0 — support has ended
	State    string `json:"state"`            // ok, soon (≤ 365 days), expired, unknown
	Note     string `json:"note,omitempty"`   // what it means
	Action   string `json:"action,omitempty"` // what to do
	Build    int    `json:"build,omitempty"`
}

// winVer: a feature version of Windows 10/11 — the end of support of the
// Home/Pro and the Enterprise/Education editions.
type winVer struct {
	name      string
	home, ent string
}

var win10Vers = map[int]winVer{
	10240: {"1507", "2017-05-09", "2017-05-09"},
	10586: {"1511", "2017-10-10", "2018-04-10"},
	14393: {"1607", "2018-04-10", "2019-04-09"},
	15063: {"1703", "2018-10-09", "2019-10-08"},
	16299: {"1709", "2019-04-09", "2020-10-13"},
	17134: {"1803", "2019-11-12", "2021-05-11"},
	17763: {"1809", "2020-11-10", "2021-05-11"},
	18362: {"1903", "2020-12-08", "2020-12-08"},
	18363: {"1909", "2021-05-11", "2022-05-10"},
	19041: {"2004", "2021-12-14", "2021-12-14"},
	19042: {"20H2", "2022-05-10", "2023-05-09"},
	19043: {"21H1", "2022-12-13", "2022-12-13"},
	19044: {"21H2", "2023-06-13", "2024-06-11"},
	19045: {"22H2", "2025-10-14", "2025-10-14"},
}

// win10LTSC: the long-term servicing builds of Windows 10 (normal, IoT).
var win10LTSC = map[int][3]string{
	10240: {"LTSB 2015", "2025-10-14", "2025-10-14"},
	14393: {"LTSB 2016", "2026-10-13", "2026-10-13"},
	17763: {"LTSC 2019", "2029-01-09", "2029-01-09"},
	19044: {"LTSC 2021", "2027-01-12", "2032-01-13"},
}

var win11Vers = map[int]winVer{
	22000: {"21H2", "2023-10-10", "2024-10-08"},
	22621: {"22H2", "2024-10-08", "2025-10-14"},
	22631: {"23H2", "2025-11-11", "2026-11-10"},
	26100: {"24H2", "2026-10-13", "2027-10-12"},
	26200: {"25H2", "2027-10-12", "2028-10-10"},
}

// win11Latest: the newest feature version known here (newer builds count as
// supported).
const win11Latest = 26200

var win11LTSC = map[int][3]string{
	26100: {"LTSC 2024", "2029-10-09", "2034-10-10"},
}

// serverVers: Windows Server by build — name and the end of extended support.
var serverVers = map[int][2]string{
	6001:  {"2008", "2020-01-14"},
	6002:  {"2008", "2020-01-14"},
	6003:  {"2008", "2020-01-14"},
	7600:  {"2008 R2", "2020-01-14"},
	7601:  {"2008 R2", "2020-01-14"},
	9200:  {"2012", "2023-10-10"},
	9600:  {"2012 R2", "2023-10-10"},
	14393: {"2016", "2027-01-12"},
	17763: {"2019", "2029-01-09"},
	20348: {"2022", "2031-10-14"},
	26100: {"2025", "2034-11-14"},
}

// oldWindows: client versions before Windows 10 (by caption).
var oldWindows = []struct{ key, name, end string }{
	{"windows xp", "Windows XP", "2014-04-08"},
	{"vista", "Windows Vista", "2017-04-11"},
	{"windows 7", "Windows 7", "2020-01-14"},
	{"windows 8.1", "Windows 8.1", "2023-01-10"},
	{"windows 8", "Windows 8", "2016-01-12"},
}

var serverYearRe = regexp.MustCompile(`\b(2003|2008 r2|2008|2012 r2|2012|2016|2019|2022|2025)\b`)

// osBuild: 10.0.26100 → 26100; 6.1.7601 → 7601.
func osBuild(ver string) int {
	parts := strings.Split(strings.TrimSpace(ver), ".")
	if len(parts) < 3 {
		return 0
	}
	n, _ := strconv.Atoi(strings.Fields(parts[2] + " ")[0])
	return n
}

// osEdition: «Microsoft Windows 11 Pro» → «Pro».
func osEdition(caption string) string {
	s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(caption), "Microsoft"))
	for _, p := range []string{"Windows 11", "Windows 10"} {
		if strings.HasPrefix(s, p) {
			s = strings.TrimSpace(strings.TrimPrefix(s, p))
		}
	}
	if i := strings.Index(s, "Service Pack"); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	return s
}

// osLifecycle determines the support state of a Windows version from the
// caption (Report.OS) and the version (Report.OSVersion).
func osLifecycle(caption, ver string, now time.Time) OSLife {
	low := strings.ToLower(caption)
	build := osBuild(ver)
	l := OSLife{Product: strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(caption), "Microsoft ")), Build: build, State: "unknown", Family: "other"}
	setEnd := func(end string) {
		l.End = end
		if t, ok := parseDate(end); ok {
			l.DaysLeft = daysUntil(t, now)
			switch {
			case l.DaysLeft < 0:
				l.State = "expired"
			case l.DaysLeft <= 365:
				l.State = "soon"
			default:
				l.State = "ok"
			}
		}
	}
	if !strings.Contains(low, "windows") {
		l.Note = "Срок поддержки определяется только для Windows."
		return l
	}
	ent := strings.Contains(low, "enterprise") || strings.Contains(low, "education") || strings.Contains(low, "корпоративная") || strings.Contains(low, "для образовательных")
	ltsc := strings.Contains(low, "ltsc") || strings.Contains(low, "ltsb")
	iot := strings.Contains(low, "iot")
	switch {
	case strings.Contains(low, "server"):
		l.Family = "server"
		name, end := "", ""
		if v, ok := serverVers[build]; ok {
			name, end = v[0], v[1]
		} else if m := serverYearRe.FindString(low); m != "" {
			name = strings.ToUpper(m)
			for _, v := range serverVers {
				if strings.EqualFold(v[0], m) {
					end = v[1]
				}
			}
			if m == "2003" {
				end = "2015-07-14"
			}
		}
		if name != "" {
			l.Product = "Windows Server " + name
			if ed := serverEdition(low); ed != "" {
				l.Product += " " + ed
			}
		}
		if end == "" {
			l.Note = "Версия Windows Server не распознана."
			return l
		}
		setEnd(end)
		switch l.State {
		case "expired":
			l.Note = "Поддержка Microsoft закончилась — обновления безопасности не выпускаются."
			l.Action = "Перенести роли и данные на Windows Server 2022/2025 (новая лицензия и CAL); до переноса — изолировать сервер от интернета."
		case "soon":
			l.Note = "Поддержка Microsoft заканчивается — после этой даты обновлений безопасности не будет."
			l.Action = "Заложить в бюджет и спланировать переход на Windows Server 2025 до окончания поддержки."
		}
		return l
	case strings.Contains(low, "windows 11") || build >= 22000:
		l.Family = "win11"
		ed := osEdition(caption)
		if ltsc {
			v, ok := win11LTSC[build]
			if !ok {
				return l
			}
			l.Product = strings.Join(strings.Fields("Windows 11 "+strings.NewReplacer("LTSC", "", "2024", "").Replace(ed)+" "+v[0]), " ")
			if iot {
				setEnd(v[2])
			} else {
				setEnd(v[1])
			}
			if l.State != "ok" {
				l.Action = "Перейти на следующую версию LTSC или на Windows 11 Enterprise."
			}
			return l
		}
		v, ok := win11Vers[build]
		if !ok {
			if build > win11Latest {
				l.State = "ok"
				l.Note = "Новая версия Windows 11."
			}
			return l
		}
		l.Product = strings.TrimSpace("Windows 11 " + ed + " " + v.name)
		if ent {
			setEnd(v.ent)
		} else {
			setEnd(v.home)
		}
		switch l.State {
		case "expired":
			l.Note = "Поддержка версии " + v.name + " закончилась — обновления безопасности больше не приходят."
			l.Action = "Установить обновление функций Windows 11 до последней версии (бесплатно, через Центр обновления Windows)."
		case "soon":
			l.Note = "Поддержка версии " + v.name + " скоро закончится."
			l.Action = "Установить обновление функций Windows 11 до последней версии (бесплатно)."
		}
		return l
	case strings.Contains(low, "windows 10"):
		l.Family = "win10"
		ed := osEdition(caption)
		if ltsc {
			v, ok := win10LTSC[build]
			if !ok {
				return l
			}
			l.Product = strings.TrimSpace("Windows 10 " + strings.TrimSpace(strings.NewReplacer("LTSC", "", "LTSB", "", "2015", "", "2016", "", "2019", "", "2021", "").Replace(ed)) + " " + v[0])
			l.Product = strings.Join(strings.Fields(l.Product), " ")
			if iot {
				setEnd(v[2])
			} else {
				setEnd(v[1])
			}
			switch l.State {
			case "expired":
				l.Note = "Поддержка " + v[0] + " закончилась — обновления безопасности не выпускаются."
				l.Action = "Перейти на Windows 11 Enterprise LTSC 2024."
			case "soon":
				l.Note = "Поддержка " + v[0] + " скоро закончится."
				l.Action = "Спланировать переход на Windows 11 Enterprise LTSC 2024."
			}
			return l
		}
		v, ok := win10Vers[build]
		if !ok {
			return l
		}
		l.Product = strings.TrimSpace("Windows 10 " + ed + " " + v.name)
		if ent {
			setEnd(v.ent)
		} else {
			setEnd(v.home)
		}
		if l.State == "expired" || l.State == "soon" {
			l.Note = "Поддержка Windows 10 закончилась 14.10.2025 — обычные обновления безопасности не выпускаются (только по платной подписке ESU)."
			if build < 19045 {
				l.Note = "Устаревшая версия " + v.name + " — обновления безопасности не приходят с " + fmtDate(l.End) + "."
			}
			l.Action = "Перейти на Windows 11."
		}
		return l
	}
	for _, o := range oldWindows {
		if strings.Contains(low, o.key) {
			l.Family = "old"
			l.Product = strings.Join(strings.Fields(o.name+" "+strings.TrimSpace(strings.Replace(strings.TrimPrefix(strings.TrimSpace(caption), "Microsoft "), o.name, "", 1))), " ")
			setEnd(o.end)
			l.Note = "Поддержка закончилась " + fmtDate(o.end) + " — система уязвима, современные программы на ней перестают работать."
			l.Action = "Заменить компьютер или установить Windows 11 (если оборудование подходит)."
			return l
		}
	}
	return l
}

func serverEdition(low string) string {
	for _, e := range [][2]string{{"datacenter", "Datacenter"}, {"standard", "Standard"}, {"essentials", "Essentials"}, {"foundation", "Foundation"}} {
		if strings.Contains(low, e[0]) {
			return e[1]
		}
	}
	return ""
}

// fmtDate: 2025-10-14 → 14.10.2025.
func fmtDate(s string) string {
	if t, ok := parseDate(s); ok {
		return t.Format("02.01.2006")
	}
	return s
}

var (
	intelCoreRe = regexp.MustCompile(`(?i)core\(tm\)\s*i[3579]-?\s*(\d{4,5})|core\s*i[3579]-(\d{4,5})`)
	ryzenRe     = regexp.MustCompile(`(?i)ryzen\s*(?:\d|threadripper)\s+(?:pro\s+)?(\d)\d{3}`)
)

// win11CPU: is the processor on the list of Windows 11 (Intel Core 8th
// generation and newer, AMD Ryzen 2000 and newer)? "yes", "no" or "" —
// unknown (Xeon, Pentium, Celeron, other).
func win11CPU(cpu string) string {
	low := strings.ToLower(cpu)
	switch {
	case strings.Contains(low, "core(tm) ultra") || strings.Contains(low, "core ultra"):
		return "yes"
	case strings.Contains(low, "core(tm)2") || strings.Contains(low, "core 2") || strings.Contains(low, "athlon") || strings.Contains(low, "phenom") || strings.Contains(low, "fx(tm)"):
		return "no"
	}
	if m := intelCoreRe.FindStringSubmatch(cpu); m != nil {
		num := m[1] + m[2]
		gen := int(num[0] - '0')
		if len(num) == 5 {
			gen, _ = strconv.Atoi(num[:2])
		}
		if gen >= 8 {
			return "yes"
		}
		return "no"
	}
	if m := ryzenRe.FindStringSubmatch(cpu); m != nil {
		if m[1] >= "2" {
			return "yes"
		}
		return "no"
	}
	return ""
}

// ModFinding is one problem of a computer and what to do.
type ModFinding struct {
	Kind    string `json:"kind"`  // os, disk, ram, space, cpu
	Level   string `json:"level"` // crit (now), warn (this year), info (recommendation)
	Problem string `json:"problem"`
	Action  string `json:"action"`
}

// ModHost is a computer in the modernization plan.
type ModHost struct {
	AgentID  string       `json:"agentId"`
	Name     string       `json:"name"`
	Type     string       `json:"type"` // server, pc
	Virtual  bool         `json:"virtual,omitempty"`
	OS       OSLife       `json:"os"`
	CPU      string       `json:"cpu,omitempty"`
	RAMGB    float64      `json:"ramGB"`
	Disks    string       `json:"disks,omitempty"`
	Online   bool         `json:"online"`
	Seen     time.Time    `json:"seen"`
	Level    string       `json:"level"` // worst level of the findings, "ok"
	Findings []ModFinding `json:"findings"`
}

// ModClient is the plan of one client.
type ModClient struct {
	ClientID  string    `json:"clientId"`
	Client    string    `json:"client"`
	Computers int       `json:"computers"`
	Crit      int       `json:"crit"` // computers with urgent problems
	Warn      int       `json:"warn"`
	Info      int       `json:"info"`
	OSExpired int       `json:"osExpired"`
	OSSoon    int       `json:"osSoon"`
	Hosts     []ModHost `json:"hosts"`
}

var levelRank = map[string]int{"ok": 0, "info": 1, "warn": 2, "crit": 3}

var virtualRe = regexp.MustCompile(`(?i)virtual|vmware|qemu|kvm|xen|bochs|parallels|hyper-v`)

// agentOSLife: the support state of the agent's Windows (the agent page),
// nil when unknown.
func agentOSLife(rec *AgentRec, now time.Time) *OSLife {
	if rec.Report == nil || rec.isHW() || rec.Report.OS == "" {
		return nil
	}
	l := osLifecycle(rec.Report.OS, rec.Report.OSVersion, now)
	if l.State == "unknown" {
		return nil
	}
	return &l
}

// modHost evaluates one agent.
func modHost(rec *AgentRec, now time.Time, offline time.Duration) ModHost {
	r := rec.Report
	h := ModHost{AgentID: rec.ID, Name: r.Hostname, Type: "pc", OS: osLifecycle(r.OS, r.OSVersion, now), CPU: cpuShort(r.CPUName),
		RAMGB: float64(int(float64(r.MemTotal)/(1<<30)*10+0.5)) / 10, Online: now.Sub(rec.LastSeen) <= offline, Seen: rec.LastSeen, Findings: []ModFinding{}}
	if h.OS.Family == "server" || strings.Contains(strings.ToLower(r.OS), "server") {
		h.Type = "server"
	}
	h.Virtual = virtualRe.MatchString(r.Manufacturer + " " + r.Model)
	add := func(kind, level, problem, action string) {
		h.Findings = append(h.Findings, ModFinding{Kind: kind, Level: level, Problem: problem, Action: action})
	}
	// operating system
	switch h.OS.State {
	case "expired", "soon":
		lvl := "crit"
		if h.OS.State == "soon" {
			lvl = "warn"
		}
		prob := h.OS.Product + ": поддержка закончилась " + fmtDate(h.OS.End)
		if h.OS.State == "soon" {
			prob = h.OS.Product + ": поддержка до " + fmtDate(h.OS.End) + " (осталось " + pluralDays(h.OS.DaysLeft) + ")"
		} else if h.OS.End == "" {
			prob = h.OS.Product + ": поддержка закончилась"
		}
		action := h.OS.Action
		if (h.OS.Family == "win10" || h.OS.Family == "old") && h.Type == "pc" {
			switch {
			case h.Virtual:
				action = "Обновить виртуальную машину до Windows 11 (нужен виртуальный TPM) или переустановить."
			case win11CPU(r.CPUName) == "yes":
				action = "Обновить до Windows 11 — процессор подходит (проверьте TPM 2.0 и Secure Boot). Обновление для лицензий Windows 10 бесплатное."
			case win11CPU(r.CPUName) == "no":
				action = "Заменить компьютер (или системную плату с процессором): процессор не поддерживается Windows 11."
				add("cpu", "info", "Процессор "+h.CPU+" не входит в список совместимых с Windows 11", "При замене — компьютер с Windows 11 Pro, SSD и ОЗУ от 16 ГБ.")
			default:
				action = "Обновить до Windows 11, если компьютер совместим (TPM 2.0, Secure Boot, процессор из списка Microsoft), иначе — заменить компьютер."
			}
		}
		add("os", lvl, prob, action)
	}
	// physical disks (not of virtual machines)
	ssd, hdd := 0, 0
	var disks []string
	for _, d := range r.PhysDisks {
		name := strings.TrimSpace(d.Name)
		if name == "" {
			name = "диск"
		}
		desc := name
		if d.Media != "" {
			desc += " (" + d.Media
			if d.Size > 0 {
				desc += ", " + diskSize(d.Size)
			}
			desc += ")"
		} else if d.Size > 0 {
			desc += " (" + diskSize(d.Size) + ")"
		}
		disks = append(disks, desc)
		if h.Virtual || strings.Contains(strings.ToLower(d.Bus), "virtual") || virtualRe.MatchString(d.Name) {
			continue
		}
		switch strings.ToUpper(d.Media) {
		case "SSD", "SCM":
			ssd++
		case "HDD":
			hdd++
		}
		health := strings.ToLower(d.Health)
		years := float64(d.PowerOnHours) / 8766
		switch {
		case d.PredictFailure || health == "unhealthy":
			add("disk", "crit", "Диск "+desc+": S.M.A.R.T. предсказывает отказ", "Срочно заменить диск; до замены проверить резервную копию.")
		case health == "warning":
			add("disk", "warn", "Диск "+desc+": состояние «Warning»", "Проверить диск и запланировать замену.")
		case d.Wear >= 90:
			add("disk", "crit", fmt.Sprintf("SSD %s изношен на %.0f%%", desc, d.Wear), "Заменить SSD.")
		case d.Wear >= 70:
			add("disk", "warn", fmt.Sprintf("SSD %s изношен на %.0f%%", desc, d.Wear), "Запланировать замену SSD.")
		case strings.EqualFold(d.Media, "HDD") && years >= 6:
			add("disk", "warn", fmt.Sprintf("Жёсткий диск %s проработал %.1f года", desc, years), "Заменить диск (лучше на SSD) — после 5–6 лет работы риск отказа быстро растёт.")
		case strings.EqualFold(d.Media, "HDD") && years >= 4:
			add("disk", "info", fmt.Sprintf("Жёсткий диск %s проработал %.1f года", desc, years), "Заложить замену диска в план на следующий год.")
		}
	}
	h.Disks = strings.Join(disks, ", ")
	if h.Type == "pc" && !h.Virtual && hdd > 0 && ssd == 0 {
		add("disk", "info", "В компьютере нет SSD — только жёсткий диск", "Установить SSD под систему — недорогое и самое заметное ускорение.")
	}
	// memory
	if r.MemTotal > 0 {
		need, low := 8.0, 4.0
		if h.Type == "server" {
			need, low = 16, 8
		}
		avg, n := 0.0, 0
		for _, v := range rec.MemHistory {
			avg += v
			n++
		}
		if n > 0 {
			avg /= float64(n)
		}
		what := "Добавить оперативную память (до 16 ГБ)."
		if h.Type == "server" {
			what = "Добавить оперативную память серверу."
		}
		if h.Virtual {
			what = "Выделить виртуальной машине больше памяти (если позволяет хост)."
		}
		switch {
		case h.RAMGB < low+0.6: // 4 GB installed are reported as 3.8–3.9
			add("ram", "warn", fmt.Sprintf("Мало оперативной памяти: %s ГБ", f1s(h.RAMGB)), what)
		case n >= 20 && avg >= 90:
			add("ram", "warn", fmt.Sprintf("Память занята в среднем на %.0f%% (%s ГБ всего)", avg, f1s(h.RAMGB)), what)
		case h.RAMGB < need && h.Type == "pc" && h.OS.Family == "win11":
			add("ram", "info", fmt.Sprintf("Оперативной памяти %s ГБ — для Windows 11 и офисной работы мало", f1s(h.RAMGB)), what)
		case h.RAMGB < need && h.Type == "server":
			add("ram", "info", fmt.Sprintf("Оперативной памяти %s ГБ", f1s(h.RAMGB)), what)
		}
	}
	// disk space
	for _, fc := range rec.Forecasts {
		if fc.Days < 0 || fc.BasedDays < 3 || fc.Days > 90 {
			continue
		}
		lvl := "warn"
		if fc.Days <= 30 {
			lvl = "crit"
		}
		add("space", lvl, fmt.Sprintf("Диск %s заполнится через ≈ %s (свободно %s ГБ, рост %s ГБ в сутки)", fc.Mount, pluralDays(int(fc.Days+0.5)), f1s(fc.FreeGB), strconv.FormatFloat(fc.GrowthGB, 'f', 2, 64)),
			"Освободить место или увеличить диск.")
	}
	for _, d := range r.Disks {
		if d.Total < 4<<30 || d.FreePct >= 10 {
			continue
		}
		dup := false
		for _, f := range h.Findings {
			if f.Kind == "space" && strings.HasPrefix(f.Problem, "Диск "+d.Mount+" ") {
				dup = true
			}
		}
		if !dup {
			add("space", "warn", fmt.Sprintf("Диск %s: свободно %.0f%% (%s из %s)", d.Mount, d.FreePct, gb(d.Free), gb(d.Total)), "Освободить место или увеличить диск.")
		}
	}
	h.Level = "ok"
	sort.SliceStable(h.Findings, func(i, j int) bool { return levelRank[h.Findings[i].Level] > levelRank[h.Findings[j].Level] })
	if len(h.Findings) > 0 {
		h.Level = h.Findings[0].Level
	}
	return h
}

// diskSize: a drive's size as sold — «1 ТБ», «480 ГБ».
func diskSize(v uint64) string {
	g := float64(v) / 1e9
	if g >= 1000 {
		return f1s(float64(int(g/100+0.5))/10) + " ТБ"
	}
	return strconv.Itoa(int(g+0.5)) + " ГБ"
}

var cpuNoise = regexp.MustCompile(`(?i)\((r|tm)\)|\s+cpu\b|\s+processor\b|\s+with radeon.*$|\s*@.*$|\s+\d+-core\b|\s+(six|eight|quad|dual)-core\b`)

// cpuShort: «Intel(R) Core(TM) i5-7500 CPU @ 3.40GHz» → «Intel Core i5-7500».
func cpuShort(s string) string {
	return strings.Join(strings.Fields(cpuNoise.ReplaceAllString(s, " ")), " ")
}

func f1s(v float64) string {
	if v == float64(int(v)) {
		return strconv.Itoa(int(v))
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

// modernizeLocked builds the plan of every client ("" — all). Computers not
// heard from for 30 days are left out (most likely written off).
func (a *App) modernizeLocked(clientID string, now time.Time) []ModClient {
	offline := time.Duration(a.data.Settings.AgentOfflineMin) * time.Minute
	byClient := map[string]*ModClient{}
	var order []*ModClient
	for _, c := range a.data.Clients {
		if clientID != "" && c.ID != clientID {
			continue
		}
		mc := &ModClient{ClientID: c.ID, Client: c.Name, Hosts: []ModHost{}}
		byClient[c.ID] = mc
		order = append(order, mc)
	}
	for _, rec := range a.agents {
		if rec.Report == nil || rec.isHW() || rec.isZabbix() || now.Sub(rec.LastSeen) > 30*24*time.Hour {
			continue
		}
		mc := byClient[rec.ClientID]
		if mc == nil {
			continue
		}
		h := modHost(rec, now, offline)
		mc.Hosts = append(mc.Hosts, h)
		mc.Computers++
		switch h.Level {
		case "crit":
			mc.Crit++
		case "warn":
			mc.Warn++
		case "info":
			mc.Info++
		}
		switch h.OS.State {
		case "expired":
			mc.OSExpired++
		case "soon":
			mc.OSSoon++
		}
	}
	out := []ModClient{}
	for _, mc := range order {
		sort.SliceStable(mc.Hosts, func(i, j int) bool {
			if levelRank[mc.Hosts[i].Level] != levelRank[mc.Hosts[j].Level] {
				return levelRank[mc.Hosts[i].Level] > levelRank[mc.Hosts[j].Level]
			}
			return strings.ToLower(mc.Hosts[i].Name) < strings.ToLower(mc.Hosts[j].Name)
		})
		out = append(out, *mc)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Crit != out[j].Crit {
			return out[i].Crit > out[j].Crit
		}
		if out[i].Warn != out[j].Warn {
			return out[i].Warn > out[j].Warn
		}
		return out[i].Client < out[j].Client
	})
	return out
}

// GET /api/modernize?client=
func (a *App) apiModernize(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	a.mu.RLock()
	items := a.modernizeLocked(r.URL.Query().Get("client"), now)
	a.mu.RUnlock()
	writeJSON(w, map[string]interface{}{"items": items, "generated": now})
}

type modPlanRow struct {
	Host    string
	Problem string
	Action  string
}

type modReportData struct {
	Title, Generated, Version string
	Client                    string
	C                         ModClient
	Urgent, Year, Advice      []modPlanRow
	Servers, PCs              int
	Parties                   docParties // клиент и исполнитель в шапке (1.0.287)
}

var modTmpl = template.Must(template.New("mod").Funcs(letterFuncs).Funcs(template.FuncMap{
	"date": func(s string) string {
		if s == "" {
			return "—"
		}
		return fmtDate(s)
	},
	"ram": func(v float64) string {
		if v <= 0 {
			return "—"
		}
		return f1s(v) + " ГБ"
	},
	"oscls": func(st string) string {
		switch st {
		case "expired":
			return "bad"
		case "soon":
			return "warn"
		case "ok":
			return "good"
		}
		return ""
	},
}).Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>{{.Title}}</title>
<style>
*{box-sizing:border-box}body{font:13px/1.45 "Segoe UI",Arial,sans-serif;color:#1d2733;margin:0;background:#eef2f5}
.page{max-width:1000px;margin:20px auto;background:#fff;padding:36px 44px;box-shadow:0 2px 12px rgba(0,0,0,.08)}
h1{font-size:22px;margin:0 0 2px}h2{font-size:18px;margin:30px 0 8px;padding-bottom:6px;border-bottom:3px solid #1fbf86}
h2.u{border-color:#d0312d}h2.y{border-color:#e0a000}.muted{color:#6b7a8c}
table{width:100%;border-collapse:collapse;margin:6px 0 10px}th,td{text-align:left;padding:4px 8px;border-bottom:1px solid #e3e8ee;vertical-align:top}
th{background:#f4f7f9;font-weight:600;font-size:12px;color:#44546a}
.good{color:#13915f;font-weight:600}.warn{color:#c47f00;font-weight:600}.bad{color:#d0312d;font-weight:600}
.kpis{display:flex;gap:12px;margin:12px 0 4px;flex-wrap:wrap}.kpi{flex:1;min-width:140px;border:1px solid #e3e8ee;border-radius:8px;padding:10px 14px}
.kpi b{display:block;font-size:20px}.kpi span{color:#6b7a8c;font-size:12px}
.bar{position:sticky;top:0;background:#142a5c;color:#fff;padding:10px 20px;display:flex;gap:10px;align-items:center}
.bar button{background:#2ee8a5;color:#0a224a;border:0;border-radius:6px;padding:7px 16px;font-weight:600;cursor:pointer}
.head{display:flex;justify-content:space-between;align-items:flex-start}.logo{font-weight:700;color:#1fbf86}
.sum{background:#f4f7f9;border-left:4px solid #1fbf86;padding:10px 14px;margin:12px 0}
@media print{body{background:#fff}.page{box-shadow:none;margin:0;max-width:none;padding:0}.bar{display:none}tr{break-inside:avoid}}
</style></head><body>
<div class="bar"><button id="nm-print">Печать / сохранить в PDF</button><span>План можно отправить клиенту</span></div>
<div class="page">
<div class="head"><div><h1>{{.Title}}</h1><div class="muted">Клиент: {{.Client}}</div></div>
{{partiesHead .Parties (print "сформирован " .Generated)}}</div>
<div class="kpis">
<div class="kpi"><b>{{.C.Computers}}</b><span>компьютеров (серверов: {{.Servers}}, рабочих мест: {{.PCs}})</span></div>
<div class="kpi"><b class="{{if .C.OSExpired}}bad{{else}}good{{end}}">{{.C.OSExpired}}</b><span>с Windows без поддержки Microsoft</span></div>
<div class="kpi"><b class="{{if .C.OSSoon}}warn{{else}}good{{end}}">{{.C.OSSoon}}</b><span>поддержка заканчивается в течение года</span></div>
<div class="kpi"><b class="{{if .Urgent}}bad{{else}}good{{end}}">{{len .Urgent}}</b><span>срочных работ</span></div>
</div>
<div class="sum">{{if or .Urgent .Year}}Ниже — что нужно сделать, по срочности. Компьютеры с Windows без поддержки не получают исправлений уязвимостей: через них чаще всего заражают сеть шифровальщиками. Диски с признаками износа нужно менять до отказа — восстановление данных стоит дороже замены.{{else}}Серьёзных проблем не найдено: все системы поддерживаются Microsoft, диски и память в порядке.{{end}}</div>
{{if .Urgent}}<h2 class="u">1. Срочно</h2>
<table><tr><th style="width:170px">Компьютер</th><th>Проблема</th><th>Что сделать</th></tr>
{{range .Urgent}}<tr><td><b>{{.Host}}</b></td><td>{{.Problem}}</td><td>{{.Action}}</td></tr>{{end}}</table>{{end}}
{{if .Year}}<h2 class="y">{{if .Urgent}}2{{else}}1{{end}}. В течение года</h2>
<table><tr><th style="width:170px">Компьютер</th><th>Проблема</th><th>Что сделать</th></tr>
{{range .Year}}<tr><td><b>{{.Host}}</b></td><td>{{.Problem}}</td><td>{{.Action}}</td></tr>{{end}}</table>{{end}}
{{if .Advice}}<h2>Рекомендации</h2>
<table><tr><th style="width:170px">Компьютер</th><th>Наблюдение</th><th>Что сделать</th></tr>
{{range .Advice}}<tr><td><b>{{.Host}}</b></td><td>{{.Problem}}</td><td>{{.Action}}</td></tr>{{end}}</table>{{end}}
<h2>Все компьютеры</h2>
<table><tr><th>Компьютер</th><th>Операционная система</th><th>Поддержка до</th><th>Процессор</th><th>ОЗУ</th><th>Диски</th></tr>
{{range .C.Hosts}}<tr><td><b>{{.Name}}</b><div class="muted">{{if eq .Type "server"}}сервер{{else}}рабочее место{{end}}{{if .Virtual}}, виртуальный{{end}}</div></td>
<td>{{.OS.Product}}</td><td class="{{oscls .OS.State}}">{{date .OS.End}}</td><td>{{if .CPU}}{{.CPU}}{{else}}—{{end}}</td><td>{{ram .RAMGB}}</td><td>{{if .Disks}}{{.Disks}}{{else}}—{{end}}</td></tr>{{end}}</table>
<p class="muted" style="margin-top:30px;font-size:11px">Сроки поддержки — по данным Microsoft Lifecycle для установленной версии и редакции Windows. Состояние дисков — по S.M.A.R.T. (износ SSD, наработка в часах), прогноз заполнения — по росту занятого места за последние недели. В план входят компьютеры с агентом Zentrix CSL, выходившие на связь за последние 30 дней.</p>
{{reportFoot}}
</div><script src="/print.js"></script></body></html>`))

// GET /api/modernize/report?client=ID — the printable plan.
func (a *App) apiModernizeReport(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	a.mu.RLock()
	c := a.findClient(r.URL.Query().Get("client"))
	if c == nil {
		a.mu.RUnlock()
		http.Error(w, "клиент не найден", 404)
		return
	}
	items := a.modernizeLocked(c.ID, now)
	parties := a.partiesLocked(c)
	a.mu.RUnlock()
	data := modReportData{Title: "План модернизации компьютеров", Generated: now.Format("02.01.2006 15:04"), Version: version.Version, Client: c.Name, Parties: parties}
	if len(items) > 0 {
		data.C = items[0]
	}
	sort.SliceStable(data.C.Hosts, func(i, j int) bool {
		if data.C.Hosts[i].Type != data.C.Hosts[j].Type {
			return data.C.Hosts[i].Type == "server"
		}
		return strings.ToLower(data.C.Hosts[i].Name) < strings.ToLower(data.C.Hosts[j].Name)
	})
	for _, h := range data.C.Hosts {
		if h.Type == "server" {
			data.Servers++
		} else {
			data.PCs++
		}
		for _, f := range h.Findings {
			row := modPlanRow{Host: h.Name, Problem: f.Problem, Action: f.Action}
			switch f.Level {
			case "crit":
				data.Urgent = append(data.Urgent, row)
			case "warn":
				data.Year = append(data.Year, row)
			default:
				data.Advice = append(data.Advice, row)
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := modTmpl.Execute(w, data); err != nil {
		fmt.Fprintf(w, "<p>Ошибка: %s</p>", template.HTMLEscapeString(err.Error()))
	}
}
