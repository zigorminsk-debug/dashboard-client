package admin

import (
	"fmt"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Backup checks: one verdict function is shared by the alerts, the agent
// page, the "all backups" overview and the Telegram /backups command.

// BackupVerdict is the assessment of one backup source.
type BackupVerdict struct {
	Sev     string `json:"sev"`    // ok, warning, critical
	Status  string `json:"status"` // short label: «в норме», «устарела» ...
	Title   string `json:"title,omitempty"`
	Message string `json:"message,omitempty"`
}

// humanSize formats a byte count: 512 КБ, 12.3 МБ, 1.2 ГБ.
func humanSize(v uint64) string {
	switch {
	case v >= 1<<40:
		return fmt.Sprintf("%.1f ТБ", float64(v)/(1<<40))
	case v >= 1<<30:
		return fmt.Sprintf("%.1f ГБ", float64(v)/(1<<30))
	case v >= 1<<20:
		return fmt.Sprintf("%.1f МБ", float64(v)/(1<<20))
	case v >= 1<<10:
		return fmt.Sprintf("%.0f КБ", float64(v)/(1<<10))
	}
	return fmt.Sprintf("%d байт", v)
}

// backupMaxAge returns the allowed age of the newest copy.
func backupMaxAge(b report.Backup, s Settings) int {
	maxAge := b.MaxAgeH
	if maxAge <= 0 {
		maxAge = s.BackupMaxAgeHours
	}
	if maxAge <= 0 {
		maxAge = 30
	}
	return maxAge
}

// backupVerdict checks one backup source. The most important problem wins:
// error > failed run > no copies > stale > empty / too small > warning > space.
func backupVerdict(b report.Backup, s Settings, now time.Time) BackupVerdict {
	if backupLegit(b, s) {
		msg := "Сработка подтверждена администратором и больше не создаёт уведомлений. Чтобы снова отслеживать, уберите источник из «Подтверждённые копии» в Настройках."
		return BackupVerdict{"ok", "подтверждено", "", msg}
	}
	q := "«" + b.Name + "»"
	maxAge := backupMaxAge(b, s)
	limit := time.Duration(maxAge) * time.Hour
	switch {
	case b.Error != "":
		msg := b.Error
		if b.Path != "" {
			msg += " (" + b.Path + ")"
		}
		return BackupVerdict{"warning", "не проверить", "не удаётся проверить резервную копию " + q, msg}
	case b.Stale:
		msg := "Задание числится в консоли Vinchin, но успешных запусков давно не было"
		if !b.Last.IsZero() {
			msg += ": последняя успешная копия " + fmtTime(b.Last) + " (" + humanDuration(now.Sub(b.Last)) + " назад)"
		}
		msg += ". Обычно задание остановлено, переименовано или заменено в консоли — проверьте консоль или нажмите «🔕 Не отслеживать»."
		return BackupVerdict{"ok", "в консоли, не запускается", "", msg}
	// Панельный «горизонт» для заданий Vinchin (1.0.256) — то же правило,
	// что vinchinHorizon агента (1.0.249/251): последняя успешная копия
	// старше 3 × «Не старше, ч» — задание остановлено, переименовано или
	// удалено, а консоль хранит его запуски навсегда. Старые агенты (до
	// 1.0.249) всё ещё присылают такие строки, и «Все бэкапы» и тревоги
	// месяцами висели красными «устарела» («я просил убрать эти левые
	// ошибки заданий»). Вердикт ok → тревога не поднимается, а существующая
	// закрывается на следующем отчёте (raise не в keep → resolvePrefixLocked).
	case b.Kind == "vinchin" && b.Error == "" && !b.Last.IsZero() && now.Sub(b.Last) > 3*limit:
		msg := fmt.Sprintf("Последняя копия: %s (%s назад) — старше 3 × «Не старше, ч» (%d ч). Задание остановлено, переименовано или удалено: тревоги по нему больше нет. Проверьте консоль или нажмите «🔕 Не отслеживать».",
			fmtTime(b.Last), humanDuration(now.Sub(b.Last)), maxAge)
		return BackupVerdict{"ok", "давно не запускалось", "", msg}
	case strings.EqualFold(b.Result, "Failed"):
		msg := "Последний запуск " + fmtTime(b.LastRun) + " завершился ошибкой"
		if b.Message != "" {
			msg += ": " + trimRunes(b.Message, 250)
		}
		if !b.Last.IsZero() {
			msg += ". Последняя успешная копия: " + fmtTime(b.Last)
		}
		return BackupVerdict{"critical", "ошибка", "ошибка резервного копирования " + q, msg}
	case b.NoAge:
	case b.Last.IsZero():
		return BackupVerdict{"critical", "нет копий", "нет успешных резервных копий " + q, "Не найдено ни одной успешной копии"}
	case now.Sub(b.Last) > limit:
		sev := "warning"
		if now.Sub(b.Last) > 2*limit {
			sev = "critical"
		}
		msg := fmt.Sprintf("Последняя копия: %s (%s назад), допустимо не старше %d ч", fmtTime(b.Last), humanDuration(now.Sub(b.Last)), maxAge)
		if b.Newest != "" {
			msg += ". Файл: " + b.Newest
		}
		return BackupVerdict{sev, "устарела", "резервная копия " + q + " устарела", msg}
	}
	file := ""
	if b.Newest != "" {
		file = " «" + b.Newest + "»"
	}
	if b.Sized && !b.Growing {
		switch {
		case b.NewestSize == 0:
			return BackupVerdict{"critical", "пустой файл", "резервная копия " + q + " пустая",
				"Последний файл" + file + " от " + fmtTime(b.Last) + " имеет размер 0 байт — копия не создалась. Проверьте задание резервного копирования и место на диске."}
		case b.MinMB > 0 && b.NewestSize < uint64(b.MinMB)<<20:
			return BackupVerdict{"critical", "слишком мала", "резервная копия " + q + " слишком маленькая",
				fmt.Sprintf("Последний файл%s: %s, а должно быть не меньше %d МБ. Копия, скорее всего, неполная.", file, humanSize(b.NewestSize), b.MinMB)}
		case b.TypicalSize >= 1<<20 && b.Similar >= 2 && b.NewestSize*2 < b.TypicalSize:
			sev := "warning"
			if b.NewestSize*10 < b.TypicalSize {
				sev = "critical"
			}
			return BackupVerdict{sev, "меньше обычного", "резервная копия " + q + " подозрительно маленькая",
				fmt.Sprintf("Последний файл%s: %s, обычно %s (по %d предыдущим копиям) — в %.0f раз меньше. Проверьте, не прервалось ли копирование и не пропала ли база.",
					file, humanSize(b.NewestSize), humanSize(b.TypicalSize), b.Similar, float64(b.TypicalSize)/float64(maxU64(b.NewestSize, 1)))}
		}
	}
	if strings.EqualFold(b.Result, "Warning") {
		msg := "Последний запуск " + fmtTime(b.LastRun) + " завершился с предупреждением"
		if b.Message != "" {
			msg += ": " + trimRunes(b.Message, 250)
		}
		return BackupVerdict{"warning", "предупреждение", "резервное копирование " + q + " с предупреждением", msg}
	}
	if b.Total > 0 {
		next := maxU64(b.NewestSize, b.TypicalSize)
		pct := float64(b.Free) * 100 / float64(b.Total)
		switch {
		case next > 0 && b.Free < next:
			return BackupVerdict{"warning", "мало места", "следующая копия " + q + " может не поместиться",
				fmt.Sprintf("На диске с копиями свободно %s, а копия занимает около %s. Удалите старые копии или настройте их автоматическое удаление.", humanSize(b.Free), humanSize(next))}
		case strings.HasPrefix(b.Path, `\\`) && pct < 5:
			return BackupVerdict{"warning", "мало места", "на хранилище копий " + q + " заканчивается место",
				fmt.Sprintf("Свободно %s из %s (%.1f%%)", humanSize(b.Free), humanSize(b.Total), pct)}
		}
	}
	return BackupVerdict{Sev: "ok", Status: "в норме"}
}

func maxU64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

// backupIgnored: Task Scheduler detection can be switched off, and single
// sources muted by name (comma-separated, * at the end = prefix; for a task
// the «Задание: » prefix may be omitted). Updaters of browsers and other
// programs are never backups (older agents still report them, 1.0.36).
func backupIgnored(b report.Backup, s Settings) bool {
	if b.Kind == "task" {
		if s.BackupTasksOff || notBackupTask(b.Name) || matchIgnored(strings.TrimPrefix(b.Name, taskBackupPrefix), s.IgnoredBackups) {
			return true
		}
	}
	return matchIgnored(b.Name, s.IgnoredBackups)
}

// backupLegit: источник подтверждён («Подтвердить» на тревоге, 1.0.264) —
// сработка легитимна для всех клиентов: тревоги не поднимаются, строки
// показываются со статусом «подтверждено» (в отличие от «Не отслеживать»,
// источник остаётся видимым в списках).
func backupLegit(b report.Backup, s Settings) bool {
	if s.LegitBackups == "" {
		return false
	}
	if matchIgnored(b.Name, s.LegitBackups) {
		return true
	}
	if b.Kind == "task" {
		return matchIgnored(strings.TrimPrefix(b.Name, taskBackupPrefix), s.LegitBackups)
	}
	return false
}

const taskBackupPrefix = "Задание: " // agent/backup.go taskBackup

// notBackupTasks: Task Scheduler jobs of programs that update themselves —
// a word such as «archive» or «dump» in their description made the agent
// take them for backup scripts (e.g. «Firefox Background Update S-1-5-21-…»).
var notBackupTasks = []string{"firefox background update", "firefox default browser agent", "googleupdate", "googleupdater",
	"microsoftedgeupdate", "onedrive standalone update", "onedrive reporting", "onedrive per-machine", "adobe acrobat update",
	"adobeaamupdater", "opera scheduled autoupdate"}

func notBackupTask(name string) bool {
	n := strings.ToLower(strings.TrimPrefix(name, taskBackupPrefix))
	for _, p := range notBackupTasks {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// ignorePattern: what «Не отслеживать» adds to IgnoredBackups for a source
// name. The list is comma-separated: a name with a comma is cut there and
// becomes a prefix.
func ignorePattern(name string) string {
	p := strings.TrimSpace(name)
	if i := strings.IndexByte(p, ','); i >= 0 {
		p = strings.TrimSpace(p[:i]) + "*"
	}
	if r := []rune(p); len(r) > 200 {
		p = string(r[:200]) + "*"
	}
	if p == "*" {
		return "" // would mute every backup
	}
	return p
}

// apiBackupIgnore: POST backupjobs/ignore {name} — «🔕 Не отслеживать» at an
// alert or a backup row: the name (or a prefix with *) is added to the
// setting «Не отслеживать резервные копии», the alerts of matching sources
// are closed at once. Full rights only (remoteForbidden: POST).
func (a *App) apiBackupIgnore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pat := ignorePattern(req.Name)
	if strings.Trim(pat, "* ") == "" {
		writeErr(w, 400, "пустое название")
		return
	}
	a.mu.Lock()
	s := &a.data.Settings
	if !matchIgnored(pat, s.IgnoredBackups) {
		if strings.TrimSpace(s.IgnoredBackups) != "" {
			s.IgnoredBackups = strings.TrimRight(strings.TrimSpace(s.IgnoredBackups), ",") + ", "
		}
		s.IgnoredBackups += pat
	}
	closed := 0
	for _, al := range a.alerts {
		if !al.Active || !strings.HasPrefix(al.Key, "agent:") {
			continue
		}
		i := strings.Index(al.Key, ":backup:")
		if i < 0 {
			continue
		}
		name := al.Key[i+len(":backup:"):]
		if matchIgnored(name, s.IgnoredBackups) || matchIgnored(strings.TrimPrefix(name, taskBackupPrefix), s.IgnoredBackups) {
			a.resolveLocked(al.Key, "Резервная копия больше не отслеживается: "+name, true)
			closed++
		}
	}
	a.logLocked("info", "", "Резервные копии: «"+pat+"» больше не отслеживается", fmt.Sprintf("Добавлено в «Не отслеживать резервные копии»; закрыто тревог: %d", closed))
	a.mu.Unlock()
	a.requestSave()
	writeJSON(w, map[string]interface{}{"ok": true, "pattern": pat, "closed": closed})
}

// legitimizeBackupLocked: «Подтвердить» на тревоге копии (1.0.264) — сработка
// становится легитимной для ВСЕХ клиентов: имя источника (или префикс с *)
// добавляется в Settings.LegitBackups, все активные тревоги этого источника
// у всех агентов закрываются сразу, новые не поднимаются (backupVerdict →
// «подтверждено»). Вызывается под a.mu.
func (a *App) legitimizeBackupLocked(name string) (pattern string, closed int) {
	pat := ignorePattern(name)
	if strings.Trim(pat, "* ") == "" {
		return "", 0
	}
	s := &a.data.Settings
	if !matchIgnored(pat, s.LegitBackups) {
		if strings.TrimSpace(s.LegitBackups) != "" {
			s.LegitBackups = strings.TrimRight(strings.TrimSpace(s.LegitBackups), ",") + ", "
		}
		s.LegitBackups += pat
	}
	for _, al := range a.alerts {
		if !al.Active || !strings.HasPrefix(al.Key, "agent:") {
			continue
		}
		i := strings.Index(al.Key, ":backup:")
		if i < 0 {
			continue
		}
		n := al.Key[i+len(":backup:"):]
		if matchIgnored(n, s.LegitBackups) || matchIgnored(strings.TrimPrefix(n, taskBackupPrefix), s.LegitBackups) {
			a.resolveLocked(al.Key, "Сработка копии подтверждена администратором: "+n, true)
			closed++
		}
	}
	a.logLocked("info", "", "Резервные копии: «"+pat+"» подтверждена для всех клиентов", fmt.Sprintf("Добавлено в «Подтверждённые копии»; закрыто тревог: %d", closed))
	a.requestSave()
	return pat, closed
}

func (a *App) analyzeBackupsLocked(rec *AgentRec, s Settings, raise func(kind, sev, t, msg string)) {
	now := time.Now()
	for _, b := range report.DedupBackups(rec.Report.Backups) {
		if backupIgnored(b, s) {
			continue
		}
		if v := backupVerdict(b, s, now); v.Sev != "ok" {
			raise("backup:"+b.Name, v.Sev, v.Title, v.Message)
		}
	}
}

// backupVerdictsLocked returns the verdicts of an agent's backups by name.
func backupVerdictsLocked(rec *AgentRec, s Settings) map[string]BackupVerdict {
	out := map[string]BackupVerdict{}
	if rec == nil || rec.Report == nil {
		return out
	}
	now := time.Now()
	for _, b := range report.DedupBackups(rec.Report.Backups) {
		v := backupVerdict(b, s, now)
		if backupIgnored(b, s) {
			v = BackupVerdict{Sev: "ok", Status: "не отслеживается"}
		}
		out[b.Name] = v
	}
	return out
}

// apiBackupReconcile: POST /api/backupjobs/reconcile — «🔄 Сверить задания»
// на странице агента. Задания Vinchin переименовывают и удаляют в консоли:
// агент получает новую историю сам (и сервер закрывает их тревоги по следующим
// отчётам — analyzeBackupsLocked + resolvePrefixLocked), но администратору
// бывает нужно то же самое прямо сейчас. Команда закрывает активные тревоги
// заданий, которых нет в последнем УСПЕШНОМ опросе консоли, и ставит команду
// refresh, чтобы агент переспросил историю немедленно. Вызывается без a.mu.
func (a *App) apiBackupReconcile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AgentID string `json:"agentId"`
	}
	readJSON(r, &req)
	if req.AgentID == "" {
		writeErr(w, 400, "не указан агент")
		return
	}
	resolved, refreshed, err := a.reconcileBackups(req.AgentID)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"ok": true, "resolved": len(resolved), "resolvedNames": resolved, "refreshed": refreshed})
}

// reconcileBackups: закрыть активные тревоги заданий, которых нет в последнем
// успешном опросе консоли, и переспросить её сейчас. Опрос с ошибкой (все
// записи Vinchin с Error, включая «(API)») отменяет сверку: иначе пропажа
// связи с консолью выглядела бы как «все задания удалили».
func (a *App) reconcileBackups(agentID string) (resolved []string, refreshed bool, err error) {
	a.mu.Lock()
	rec := a.agents[agentID]
	if rec == nil || rec.Report == nil {
		a.mu.Unlock()
		return nil, false, fmt.Errorf("агент не найден или ещё не прислал отчёт")
	}
	names := map[string]bool{}
	for _, b := range rec.Report.Backups {
		if b.Kind == "vinchin" && b.Error == "" && b.Name != "" {
			names[b.Name] = true
		}
	}
	if len(names) == 0 {
		a.mu.Unlock()
		return nil, false, fmt.Errorf("последний опрос консоли Vinchin не удался — сверка отменена; нажмите «📄 Запросить отчёт» и повторите")
	}
	prefix := "agent:" + agentID + ":backup:"
	var gone []string
	for _, al := range a.alerts {
		if !al.Active || !strings.HasPrefix(al.Key, prefix) {
			continue
		}
		name := strings.TrimPrefix(al.Key, prefix)
		if !names[name] {
			gone = append(gone, name)
		}
	}
	for _, name := range gone {
		a.resolveLocked(prefix+name, "Сверка заданий: задания «"+name+"» больше нет в консоли Vinchin (переименовано или удалено)", true)
	}
	_, _, qerr := a.queueLocked(agentID, "refresh", "", nil)
	refreshed = qerr == nil
	if len(gone) > 0 {
		a.logLocked("info", rec.ClientID, "Сверка заданий Vinchin",
			fmt.Sprintf("Заданий в последнем опросе: %d, закрыто тревог исчезнувших заданий: %d (%s). Консоль переспрошена сейчас.", len(names), len(gone), strings.Join(gone, ", ")))
	}
	a.mu.Unlock()
	return gone, refreshed, nil
}

// BackupJob is a row of the "all backups" overview.
type BackupJob struct {
	report.Backup
	Verdict  BackupVerdict `json:"verdict"`
	MaxAge   int           `json:"maxAge"`
	ClientID string        `json:"clientId"`
	Client   string        `json:"client"`
	AgentID  string        `json:"agentId"`
	Agent    string        `json:"agent"`
	Online   bool          `json:"online"`
	Seen     time.Time     `json:"seen"`
	Ignored  bool          `json:"ignored,omitempty"`
}

var sevRank = map[string]int{"critical": 0, "warning": 1, "ok": 2}

// backupJobsLocked lists the backups of all agents, problems first.
func (a *App) backupJobsLocked() []BackupJob {
	s := a.data.Settings
	now := time.Now()
	clients := map[string]string{}
	for _, c := range a.data.Clients {
		clients[c.ID] = c.Name
	}
	out := []BackupJob{}
	for _, rec := range a.agents {
		if rec.Report == nil {
			continue
		}
		online := now.Sub(rec.LastSeen) < agentStale(s)
		for _, b := range report.DedupBackups(rec.Report.Backups) {
			j := BackupJob{Backup: b, Verdict: backupVerdict(b, s, now), MaxAge: backupMaxAge(b, s),
				ClientID: rec.ClientID, Client: clients[rec.ClientID], AgentID: rec.ID, Agent: rec.Hostname, Online: online, Seen: rec.LastSeen}
			if backupIgnored(b, s) {
				j.Ignored, j.Verdict = true, BackupVerdict{Sev: "ok", Status: "не отслеживается"}
			}
			out = append(out, j)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := sevRank[out[i].Verdict.Sev], sevRank[out[j].Verdict.Sev]; ri != rj {
			return ri < rj
		}
		if out[i].Client != out[j].Client {
			return out[i].Client < out[j].Client
		}
		if out[i].Agent != out[j].Agent {
			return out[i].Agent < out[j].Agent
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// apiBackupJobs: GET /api/backupjobs — backups of all clients.
func (a *App) apiBackupJobs(w http.ResponseWriter, r *http.Request) {
	a.mu.RLock()
	jobs := a.backupJobsLocked()
	a.mu.RUnlock()
	writeJSON(w, map[string]interface{}{"jobs": jobs})
}

// backupsText is the Telegram /backups answer: problems in detail, the rest
// as a count.
func (a *App) backupsText() string {
	a.mu.RLock()
	jobs := a.backupJobsLocked()
	a.mu.RUnlock()
	if len(jobs) == 0 {
		return "Резервные копии не отслеживаются: агенты их не нашли, а папки с копиями не заданы (карточка клиента → Редактировать → «Резервные копии»)."
	}
	var sb strings.Builder
	ok, ignored := 0, 0
	for _, j := range jobs {
		if j.Ignored {
			ignored++
			continue
		}
		v := j.Verdict
		if v.Sev == "ok" {
			ok++
			continue
		}
		icon := "🟡"
		if v.Sev == "critical" {
			icon = "🔴"
		}
		e := html.EscapeString
		fmt.Fprintf(&sb, "%s <b>%s</b> · %s: %s — %s\n", icon, e(j.Client), e(j.Agent), e(j.Name), e(v.Status))
		if v.Message != "" {
			sb.WriteString("   " + e(trimRunes(v.Message, 200)) + "\n")
		}
		if !j.Online {
			sb.WriteString("   (агент не на связи с " + fmtTime(j.Seen) + ")\n")
		}
	}
	if sb.Len() == 0 {
		sb.WriteString("✅ Все резервные копии в норме.\n")
	}
	fmt.Fprintf(&sb, "\nВсего: %d, в норме: %d", len(jobs)-ignored, ok)
	if ignored > 0 {
		fmt.Fprintf(&sb, ", не отслеживаются: %d", ignored)
	}
	return "💾 <b>Резервные копии</b>\n\n" + sb.String()
}
