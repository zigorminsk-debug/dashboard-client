package admin

// Installed software (1.0.48): the agents send the list of programs
// (Programs and Features), the activation of Windows and Office and the
// names of the running programs (report.SoftwareInv, every 6 hours; the list
// itself only when it changed — Reply.SoftwareSum). Zentrix CSL:
//   - searches the programs of all computers («Инвентаризация» →
//     «📦 Программы»: «где стоит AnyDesk»);
//   - warns about forbidden programs (Settings.SWBanned for all clients plus
//     Client.SWBanned, minus the client's exceptions Client.SWAllowed) — found
//     among the installed or the running programs (portable AnyDesk);
//   - warns when Windows or Office is not activated, or the KMS activation
//     is about to run out.
// GET /api/software?client=&q= — JSON; GET /api/software.csv — the same for
// Excel.

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// swPatterns: the patterns of the lists (comma, semicolon or a new line;
// lower case; at least 3 characters).
func swPatterns(lists ...string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, l := range lists {
		for _, p := range strings.FieldsFunc(l, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' }) {
			p = strings.ToLower(strings.TrimSpace(p))
			if len([]rune(p)) >= 3 && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// cleanSWList: the stored form of a list (one pattern per line, as typed).
func cleanSWList(s string) string {
	var out []string
	seen := map[string]bool{}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' }) {
		p = strings.TrimSpace(p)
		if len([]rune(p)) >= 3 && len(p) <= 80 && !seen[strings.ToLower(p)] && len(out) < 200 {
			seen[strings.ToLower(p)] = true
			out = append(out, p)
		}
	}
	return strings.Join(out, "\n")
}

// swNameMatch: the pattern is a part of the program name (any case).
func swNameMatch(pat, name string) bool { return strings.Contains(strings.ToLower(name), pat) }

// swProcMatch: the pattern without spaces is a part of the process name
// (process names are lower case, without .exe).
func swProcMatch(pat, proc string) bool {
	return strings.Contains(proc, strings.ReplaceAll(pat, " ", ""))
}

// swRunning: a process of the program runs — the process name begins with
// the first word of the program name («TeamViewer 15» → teamviewer*) or is
// the whole name without spaces.
func swRunning(procs []string, name string) bool {
	n := strings.ToLower(name)
	first := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r > 127 {
			return r
		}
		return -1
	}, strings.SplitN(n, " ", 2)[0])
	whole := strings.ReplaceAll(n, " ", "")
	for _, p := range procs {
		if p == whole || len(first) >= 4 && strings.HasPrefix(p, first) {
			return true
		}
	}
	return false
}

// SWBan is a forbidden program found on a computer.
type SWBan struct {
	Pattern   string `json:"pattern"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	User      string `json:"user,omitempty"`
	Installed string `json:"installed,omitempty"`
	Running   bool   `json:"running"`  // the program runs
	Portable  bool   `json:"portable"` // runs, but is not installed
	Allowed   bool   `json:"-"`        // matched an exception (not reported)
	Process   string `json:"process,omitempty"`
}

// swRulesLocked: the forbidden patterns and the exceptions of a client.
func (a *App) swRulesLocked(clientID string) (banned, allowed []string) {
	c := a.findClient(clientID)
	if c == nil {
		return swPatterns(a.data.Settings.SWBanned), []string{}
	}
	return swPatterns(a.data.Settings.SWBanned, c.SWBanned), swPatterns(c.SWAllowed)
}

// swBannedLocked: the forbidden programs of the agent ([] — none).
func (a *App) swBannedLocked(rec *AgentRec) []SWBan {
	if rec == nil || rec.Report == nil || rec.Report.Software == nil {
		return []SWBan{}
	}
	banned, allowed := a.swRulesLocked(rec.ClientID)
	return findBanned(rec.Report.Software, banned, allowed)
}

func findBanned(inv *report.SoftwareInv, banned, allowed []string) []SWBan {
	out := []SWBan{}
	if inv == nil || len(banned) == 0 {
		return out
	}
	isAllowed := func(name string, proc bool) bool {
		for _, p := range allowed {
			if !proc && swNameMatch(p, name) || proc && swProcMatch(p, name) {
				return true
			}
		}
		return false
	}
	for _, pat := range banned {
		proc := ""
		for _, p := range inv.Running {
			if swProcMatch(pat, p) && !isAllowed(p, true) {
				proc = p
				break
			}
		}
		found := false
		for _, it := range inv.Items {
			if !swNameMatch(pat, it.Name) || isAllowed(it.Name, false) {
				continue
			}
			found = true
			out = append(out, SWBan{Pattern: pat, Name: it.Name, Version: it.Version, User: it.User, Installed: it.Installed, Running: proc != "", Process: proc})
		}
		if !found && proc != "" {
			out = append(out, SWBan{Pattern: pat, Name: proc + ".exe", Running: true, Portable: true, Process: proc})
		}
	}
	// one program can match several patterns
	seen := map[string]bool{}
	uniq := out[:0]
	for _, b := range out {
		k := strings.ToLower(b.Name + "\x00" + b.Version + "\x00" + b.User)
		if !seen[k] {
			seen[k] = true
			uniq = append(uniq, b)
		}
	}
	return uniq
}

var actStatus = map[int]string{0: "не активирован", 1: "активирован", 2: "пробный период", 3: "активация просрочена (льготный период)",
	4: "не прошёл проверку подлинности", 5: "не активирован (режим уведомлений)", 6: "продлённый пробный период"}

func actStatusText(st int) string {
	if t, ok := actStatus[st]; ok {
		return t
	}
	return fmt.Sprintf("состояние %d", st)
}

// ActState is the activation of one kind of product on a computer.
type ActState struct {
	Kind   string `json:"kind"`
	State  string `json:"state"` // ok, kms (KMS runs out soon), bad
	Text   string `json:"text"`
	Detail string `json:"detail,omitempty"`
}

// activationState: Windows and Office of the inventory. A computer often
// has several products with a key (old keys of Office, Windows editions);
// it is activated when one of them is licensed.
func activationState(inv *report.SoftwareInv) []ActState {
	out := []ActState{}
	if inv == nil {
		return out
	}
	for _, kind := range []string{"windows", "office"} {
		var all []report.Activation
		var lic *report.Activation
		for i, p := range inv.Activation {
			if p.Kind != kind {
				continue
			}
			all = append(all, p)
			if p.Status == 1 && lic == nil {
				lic = &inv.Activation[i]
			}
		}
		if len(all) == 0 {
			continue
		}
		title := map[string]string{"windows": "Windows", "office": "Office"}[kind]
		var d []string
		for _, p := range all {
			s := actName(p) + ": " + actStatusText(p.Status)
			if p.Channel != "" {
				s += " (" + p.Channel + ")"
			}
			if p.Key != "" {
				s += ", ключ …" + p.Key
			}
			if p.Status != 1 && p.GraceMin > 0 {
				s += ", осталось " + pluralDays(p.GraceMin/1440)
			}
			d = append(d, s)
		}
		st := ActState{Kind: kind, State: "ok", Text: title + " активирован" + map[bool]string{true: "а", false: ""}[kind == "windows"], Detail: strings.Join(d, "; ")}
		switch {
		case lic == nil:
			st.State, st.Text = "bad", title+" не активирован"+map[bool]string{true: "а", false: ""}[kind == "windows"]
		case strings.Contains(lic.Channel, "KMS") && lic.GraceMin > 0 && lic.GraceMin < 15*1440:
			st.State, st.Text = "kms", fmt.Sprintf("%s: KMS-активация закончится через %s", title, pluralDays(lic.GraceMin/1440))
		}
		out = append(out, st)
	}
	return out
}

// actName: «Windows(R), Professional edition» → «Windows Professional».
func actName(p report.Activation) string {
	n := strings.ReplaceAll(p.Name, "(R)", "")
	n = strings.ReplaceAll(n, " edition", "")
	n = strings.ReplaceAll(n, ",", "")
	return strings.Join(strings.Fields(n), " ")
}

// analyzeSoftwareLocked: the alerts of forbidden programs and activation.
func (a *App) analyzeSoftwareLocked(rec *AgentRec, raise func(kind, sev, t, msg string)) {
	inv := rec.Report.Software
	if inv == nil || rec.isVirtual() {
		return
	}
	if bans := a.swBannedLocked(rec); len(bans) > 0 {
		var names, lines []string
		seen := map[string]bool{}
		for _, b := range bans {
			n := b.Name
			if b.Portable {
				n = b.Process
			}
			if !seen[strings.ToLower(n)] {
				seen[strings.ToLower(n)] = true
				names = append(names, n)
			}
			l := b.Name
			if b.Version != "" {
				l += " " + b.Version
			}
			switch {
			case b.Portable:
				l += " — запущена без установки (переносная версия)"
			case b.Running:
				l += " — установлена и запущена"
			default:
				l += " — установлена"
			}
			if b.User != "" {
				l += ", для пользователя " + b.User
			}
			if b.Installed != "" {
				l += ", " + b.Installed[6:8] + "." + b.Installed[4:6] + "." + b.Installed[:4]
			}
			lines = append(lines, l)
		}
		if len(names) > 4 {
			names = append(names[:4], "…")
		}
		raise("swban", "warning", "запрещённые программы: "+strings.Join(names, ", "),
			strings.Join(lines, "; ")+". Если программа нужна этому клиенту — добавьте её в исключения (редактирование клиента → «📦 Программы»).")
	}
	for _, st := range activationState(inv) {
		if st.State == "ok" {
			continue
		}
		msg := st.Detail + "."
		if st.State == "kms" {
			msg += " Компьютер давно не связывался с KMS-сервером — проверьте доступ к нему (порт 1688) или DNS-запись _vlmcs._tcp."
		} else {
			msg += " Неактивированная копия показывает уведомления, ограничивает персонализацию и может перестать получать обновления; проверьте лицензию и ключ."
		}
		raise("act:"+st.Kind, "warning", st.Text, msg)
	}
}

// swCheckArg validates «sw-scan».
func swCheckArg(rec *AgentRec, arg string) error {
	if arg != "" {
		return fmt.Errorf("у команды нет параметров")
	}
	if rec.Report != nil && rec.Report.Software == nil {
		return fmt.Errorf("агент ещё не присылал опись программ (нужен агент 1.0.48+, первая опись — через 4 минуты после запуска службы)")
	}
	return nil
}

// swCheckUninstallArg validates «sw-uninstall» (1.0.175): the name must be a
// machine-wide program of this computer's own inventory — the exact DisplayName
// the panel shows in the list, so the command never carries arbitrary strings
// to the uninstaller on the computer.
func swCheckUninstallArg(rec *AgentRec, arg string) error {
	if arg == "" {
		return fmt.Errorf("укажите название программы")
	}
	if utf8.RuneCountInString(arg) > 200 {
		return fmt.Errorf("название длиннее 200 знаков")
	}
	if strings.ContainsAny(arg, "\r\n\x00") {
		return fmt.Errorf("недопустимые символы в названии")
	}
	if rec.Report == nil || rec.Report.Software == nil {
		return fmt.Errorf("агент ещё не присылал опись программ (нужен агент 1.0.48+, первая опись — через 4 минуты после запуска службы)")
	}
	forUser := false
	for _, it := range rec.Report.Software.Items {
		if it.Name != arg {
			continue
		}
		if it.User == "" {
			return nil
		}
		forUser = true
	}
	if forUser {
		return fmt.Errorf("«%s» установлена только для одного пользователя — автоматически с панели не удаляется, снимите её вручную на компьютере", arg)
	}
	return fmt.Errorf("программы «%s» нет в описи этого компьютера — нажмите «⟳ Опись сейчас» и повторите", arg)
}

// keepSoftware: the list Zentrix CSL already has travels only as its Sum —
// take it from the stored report; a report without the inventory (a light
// or a partial one) keeps the stored inventory.
func keepSoftware(r, old *report.Report) {
	if inv := r.Software; inv != nil { // a damaged or hostile agent: bounded like a normal one
		if len(inv.Items) > 1500 {
			inv.Items = inv.Items[:1500]
		}
		if len(inv.Running) > 400 {
			inv.Running = inv.Running[:400]
		}
		if len(inv.Activation) > 20 {
			inv.Activation = inv.Activation[:20]
		}
		for i := range inv.Items {
			it := &inv.Items[i]
			it.Name, it.Version, it.Publisher, it.User = trimRunes(it.Name, 200), trimRunes(it.Version, 60), trimRunes(it.Publisher, 120), trimRunes(it.User, 100)
			if len(it.Installed) != 8 {
				it.Installed = ""
			}
		}
		if inv.Items == nil {
			inv.Items = []report.SWItem{}
		}
		if inv.Running == nil {
			inv.Running = []string{}
		}
		if inv.Activation == nil {
			inv.Activation = []report.Activation{}
		}
	}
	if old == nil || old.Software == nil {
		return
	}
	switch {
	case r.Software == nil:
		r.Software = old.Software
	case !r.Software.Full && old.Software.Sum == r.Software.Sum && old.Software.Full:
		r.Software.Items, r.Software.Full = old.Software.Items, true
	}
}

// softwareSum: Reply.SoftwareSum.
func softwareSum(r *report.Report) string {
	if r == nil || r.Software == nil || !r.Software.Full {
		return ""
	}
	return r.Software.Sum
}

// SWInstall is a program on a computer (the search).
type SWInstall struct {
	AgentID   string `json:"agentId"`
	Agent     string `json:"agent"`
	ClientID  string `json:"clientId"`
	Client    string `json:"client"`
	Online    bool   `json:"online"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	User      string `json:"user,omitempty"`
	Installed string `json:"installed,omitempty"`
	Running   bool   `json:"running"`
	Portable  bool   `json:"portable"` // a running process, not installed
	Banned    bool   `json:"banned"`
}

// SWProgram is a program of the summary (all computers).
type SWProgram struct {
	Name      string   `json:"name"`
	Publisher string   `json:"publisher,omitempty"`
	Count     int      `json:"count"` // computers
	Versions  []string `json:"versions"`
	Banned    bool     `json:"banned"`
}

// SWComputer is a computer of the software report.
type SWComputer struct {
	AgentID    string     `json:"agentId"`
	Agent      string     `json:"agent"`
	ClientID   string     `json:"clientId"`
	Client     string     `json:"client"`
	Online     bool       `json:"online"`
	OS         string     `json:"os,omitempty"`
	Reported   bool       `json:"reported"`
	CheckedAt  *time.Time `json:"checkedAt,omitempty"`
	Count      int        `json:"count"`
	Error      string     `json:"error,omitempty"`
	Banned     []SWBan    `json:"banned"`
	Activation []ActState `json:"activation"`
	Commands   bool       `json:"commands"`
}

type swResult struct {
	Computers []SWComputer `json:"computers"`
	Programs  []SWProgram  `json:"programs"`
	Installs  []SWInstall  `json:"installs"`
	Query     string       `json:"query"`
	Truncated bool         `json:"truncated"`
	Banned    string       `json:"bannedAll"` // Settings.SWBanned
}

func (a *App) softwareLocked(clientID, q string, now time.Time) swResult {
	res := swResult{Computers: []SWComputer{}, Programs: []SWProgram{}, Installs: []SWInstall{}, Query: strings.TrimSpace(q), Banned: a.data.Settings.SWBanned}
	limit := time.Duration(a.data.Settings.AgentOfflineMin) * time.Minute
	ql := strings.ToLower(res.Query)
	progs := map[string]*SWProgram{}
	progVers := map[string]map[string]bool{}
	progAgents := map[string]map[string]bool{}
	for _, rec := range a.agents {
		r := rec.Report
		if r == nil || rec.isVirtual() || clientID != "" && rec.ClientID != clientID || now.Sub(rec.LastSeen) > 30*24*time.Hour {
			continue
		}
		cname := "не назначен"
		if c := a.findClient(rec.ClientID); c != nil {
			cname = c.Name
		}
		online := now.Sub(rec.LastSeen) <= limit
		inv := r.Software
		comp := SWComputer{AgentID: rec.ID, Agent: rec.Hostname, ClientID: rec.ClientID, Client: cname, Online: online, Reported: inv != nil,
			OS: strings.TrimSpace(strings.TrimPrefix(r.OS, "Microsoft ")), Banned: []SWBan{}, Activation: []ActState{}, Commands: r.CommandsEnabled}
		if inv != nil {
			t := inv.CheckedAt
			comp.CheckedAt, comp.Count, comp.Error = &t, len(inv.Items), inv.Error
			comp.Banned = a.swBannedLocked(rec)
			comp.Activation = activationState(inv)
		}
		res.Computers = append(res.Computers, comp)
		if inv == nil {
			continue
		}
		banned := map[string]bool{}
		for _, b := range comp.Banned {
			banned[strings.ToLower(b.Name)] = true
		}
		running := func(name string) bool { return swRunning(inv.Running, name) }
		for _, it := range inv.Items {
			if ql == "" {
				k := strings.ToLower(it.Name)
				p := progs[k]
				if p == nil {
					p = &SWProgram{Name: it.Name, Publisher: it.Publisher, Versions: []string{}}
					progs[k], progVers[k], progAgents[k] = p, map[string]bool{}, map[string]bool{}
				}
				if !progAgents[k][rec.ID] {
					progAgents[k][rec.ID] = true
					p.Count++
				}
				if it.Version != "" {
					progVers[k][it.Version] = true
				}
				if banned[k] {
					p.Banned = true
				}
				continue
			}
			if !strings.Contains(strings.ToLower(it.Name+" "+it.Publisher), ql) {
				continue
			}
			if len(res.Installs) >= 3000 {
				res.Truncated = true
				break
			}
			res.Installs = append(res.Installs, SWInstall{AgentID: rec.ID, Agent: rec.Hostname, ClientID: rec.ClientID, Client: cname, Online: online,
				Name: it.Name, Version: it.Version, Publisher: it.Publisher, User: it.User, Installed: it.Installed, Running: running(it.Name), Banned: banned[strings.ToLower(it.Name)]})
		}
		if ql != "" {
			// running programs that are not installed (portable)
			pq := strings.ReplaceAll(ql, " ", "")
			for _, p := range inv.Running {
				if len(pq) < 3 || !strings.Contains(p, pq) {
					continue
				}
				covered := false // the process of a found installed program
				for _, s := range res.Installs {
					if s.AgentID == rec.ID && !s.Portable && swRunning([]string{p}, s.Name) {
						covered = true
						break
					}
				}
				if !covered {
					res.Installs = append(res.Installs, SWInstall{AgentID: rec.ID, Agent: rec.Hostname, ClientID: rec.ClientID, Client: cname, Online: online,
						Name: p + ".exe", Running: true, Portable: true, Banned: banned[p+".exe"]})
				}
			}
		}
	}
	for k, p := range progs {
		for v := range progVers[k] {
			p.Versions = append(p.Versions, v)
		}
		sort.Strings(p.Versions)
		if len(p.Versions) > 8 {
			p.Versions = append(p.Versions[:8], fmt.Sprintf("ещё %d", len(p.Versions)-8))
		}
		res.Programs = append(res.Programs, *p)
	}
	sort.Slice(res.Programs, func(i, j int) bool {
		if res.Programs[i].Count != res.Programs[j].Count {
			return res.Programs[i].Count > res.Programs[j].Count
		}
		return strings.ToLower(res.Programs[i].Name) < strings.ToLower(res.Programs[j].Name)
	})
	if len(res.Programs) > 2000 {
		res.Programs, res.Truncated = res.Programs[:2000], true
	}
	sort.SliceStable(res.Installs, func(i, j int) bool {
		x, y := res.Installs[i], res.Installs[j]
		if x.Client != y.Client {
			return x.Client < y.Client
		}
		if x.Agent != y.Agent {
			return strings.ToLower(x.Agent) < strings.ToLower(y.Agent)
		}
		return strings.ToLower(x.Name) < strings.ToLower(y.Name)
	})
	sort.SliceStable(res.Computers, func(i, j int) bool {
		x, y := res.Computers[i], res.Computers[j]
		if x.Client != y.Client {
			return x.Client < y.Client
		}
		return strings.ToLower(x.Agent) < strings.ToLower(y.Agent)
	})
	return res
}

// GET /api/software?client=&q=
func (a *App) apiSoftware(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a.mu.RLock()
	res := a.softwareLocked(q.Get("client"), trimRunes(q.Get("q"), 100), time.Now())
	a.mu.RUnlock()
	writeJSON(w, res)
}

// GET /api/software.csv?client=&q= — the programs of every computer (with a
// query — only the found ones).
func (a *App) apiSoftwareCSV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ql := strings.ToLower(strings.TrimSpace(trimRunes(q.Get("q"), 100)))
	var b strings.Builder
	b.WriteString("\ufeff")
	row := func(v ...string) {
		for i, s := range v {
			if i > 0 {
				b.WriteByte(';')
			}
			b.WriteString(csvCell(s))
		}
		b.WriteString("\r\n")
	}
	row("Клиент", "Компьютер", "Программа", "Версия", "Издатель", "Установлена", "Для пользователя", "Запрещена")
	now := time.Now()
	a.mu.RLock()
	res := a.softwareLocked(q.Get("client"), "", now)
	for _, c := range res.Computers {
		rec := a.agents[c.AgentID]
		if rec == nil || rec.Report == nil || rec.Report.Software == nil {
			continue
		}
		banned := map[string]bool{}
		for _, x := range c.Banned {
			banned[strings.ToLower(x.Name)] = true
		}
		for _, it := range rec.Report.Software.Items {
			if ql != "" && !strings.Contains(strings.ToLower(it.Name+" "+it.Publisher), ql) {
				continue
			}
			inst := ""
			if len(it.Installed) == 8 {
				inst = it.Installed[6:8] + "." + it.Installed[4:6] + "." + it.Installed[:4]
			}
			row(c.Client, c.Agent, it.Name, it.Version, it.Publisher, inst, it.User, map[bool]string{true: "да", false: ""}[banned[strings.ToLower(it.Name)]])
		}
	}
	a.mu.RUnlock()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="netmonitor-software-`+now.Format("2006-01-02")+`.csv"`)
	w.Write([]byte(b.String()))
}

func softwareOf(rec *AgentRec) *report.SoftwareInv {
	if rec == nil || rec.Report == nil {
		return nil
	}
	return rec.Report.Software
}
