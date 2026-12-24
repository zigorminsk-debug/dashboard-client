package agent

// Vinchin Backup & Recovery (1.0.192): агент, работающий на сервере Vinchin
// (например, Rocky Linux 9.2), опрашивает API локальной консоли и отдаёт
// статус заданий как источники резервных копий (report.Backup, kind
// «vinchin») — панель проверяет свежесть и ошибки тем же кодом, что и папки
// с копиями, Veeam и Windows Server Backup, включая тревоги и 🔕-исключения.
//
// Протокол консоли (по образцу открытого клиента GLPI backupinfo):
//   - вход как у веб-интерфейса (по рабочему запросу браузера, декабрь
//     2026): сначала GET /system/get_time — сессия (cookie) и CSRF-токен,
//     затем POST /login, где И username, И password шифруются RSA-ключом
//     консоли (обе строки — шифртекст RSA-1024), плюс very_code/remember/
//     loginFlag; для старых консолей — запасные комбинации (username
//     открытым, пароль RSA или открытым); ошибка — последней попытки;
//   - каждый запрос подписан: params + timestamp(ms) → сортировка ключей →
//     JSON → AES-256-CBC статическим ключом консоли → hex → поле «sign»;
//   - заголовки: x-api-version: 1.0-rev0, X-Requested-With, Authorization
//     (токен), X-Csrf-Token (из заголовка ответа __token__);
//   - код 910087 «CSRF-токен ещё не готов» — повтор с новым токеном;
//   - история заданий: POST /jobs/history {offset, limit}; если у консоли
//     маршрута нет (WEB_ROUTE_ERROR) — GET /users/history без параметров
//     (как её запрашивает веб-интерфейс этой консоли); job_name/job_type/
//     job_status/start_time/finish_time и их camelCase-варианты.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// ---- маршрутизация заданий ----

func isVinchinTask(t report.BackupTask) bool {
	return strings.EqualFold(strings.TrimSpace(t.Kind), "vinchin")
}

const vinchinEvery = 5 * time.Minute // чаще опрашивать консоль нет смысла

var (
	vinMu   sync.Mutex
	vinRows []report.Backup
	vinAt   time.Time
	vinOK   bool // опрос выполнялся хотя бы раз
)

// vinchinBackups — строки резервных копий от API консоли Vinchin (кэш 5 мин).
func vinchinBackups() []report.Backup {
	ts, _ := currentTasks()
	var vt []report.BackupTask
	for _, t := range ts {
		if isVinchinTask(t) {
			vt = append(vt, t)
		}
	}
	vinMu.Lock()
	defer vinMu.Unlock()
	if len(vt) == 0 {
		vinRows, vinOK = nil, false
		return nil
	}
	if vinOK && time.Since(vinAt) < vinchinEvery {
		return vinRows
	}
	log.Printf("Vinchin: начинаю опрос правил: %d", len(vt))
	var out []report.Backup
	for _, t := range vt {
		out = append(out, vinchinTaskRows(t)...)
	}
	vinRows, vinAt, vinOK = out, time.Now(), true
	log.Printf("Vinchin: опрос завершён, источников: %d", len(out))
	return vinRows
}

func vinchinPrefix(t report.BackupTask) string {
	if n := strings.TrimSpace(t.Name); n != "" {
		return n
	}
	return "Vinchin"
}

func vinchinTaskRows(t report.BackupTask) []report.Backup {
	addr := strings.TrimSpace(t.Path)
	if addr == "" {
		// порт 54445 — адрес веб-консоли Vinchin 9 из рабочего zabbix-клиента
		// (Template-Vinchin-9-for-zabbix-7.4, макрос {$VINCHIN.URL}); раньше
		// умолчание было без порта — API стучалось в 443, где его нет
		addr = "https://localhost:54445"
	}
	user := strings.TrimSpace(t.User)
	if user == "" {
		user = "admin"
	}
	prefix := vinchinPrefix(t)
	c := newVinchinClient(addr, user, t.Pass, t.APIKey)
	if t.APIKey != "" {
		log.Printf("Vinchin: ключ API (X-API-Key) — %s", hostOf(c.base))
	}
	if user != "" && t.Pass != "" {
		// вход ДО запроса объектов: сессию и CSRF-токен выдают /login.php и
		// /login (как в веб-интерфейсе консоли). С ключом API тоже выполняется,
		// если задана пара: часть консолей требует сессию даже с ключом
		c.warm()
		if err := c.login(); err != nil {
			log.Printf("Vinchin: вход не удался (%s) — повторит история", trimStr(err.Error(), 180))
		}
	}
	ver := c.version()
	if ver != "" {
		// две консоли в одной сети: по версии видно, чей адрес в правиле —
		// v8 сообщит 8.x, v9 — 9.0.0.x; не та версия = адрес чужой консоли
		log.Printf("Vinchin: консоль %s — версия %s (правило %q)", hostOf(c.base), ver, prefix)
	}
	// Первичный источник — список объектов резервного копирования консоли
	// (/backup_data/items/list): время последней копии настоящее, а не
	// реконструкция по истории заданий. Маршрут есть не во всех консолях —
	// отказ или пусто = работа по истории, как в версиях до 1.0.240.
	if objs, err := c.items(200); err == nil && len(objs) > 0 {
		if out := vinchinItemRows(objs, prefix, addr, t.MaxAgeHours); len(out) > 0 {
			log.Printf("Vinchin: объектов %d (строк %d) — %s", len(out), len(objs), hostOf(c.base))
			return out
		}
	} else if err != nil {
		log.Printf("Vinchin: список объектов недоступен (%s) — по истории заданий", trimStr(err.Error(), 160))
	}
	runs, err := c.history(200)
	if err != nil {
		msg := trimStr(err.Error(), 200)
		if t.APIKey != "" && user == "" {
			// правило только с ключом: без пары консоль, не принявшая ключ,
			// отвечает отказом на каждый запрос — подсказываем оба выхода
			msg += "; ключ API не принят консолью — проверьте его в правиле или укажите логин и пароль консоли"
		}
		switch {
		case strings.Contains(err.Error(), "connection refused"):
			// на IP:порт никто не ответил — частый случай второй консоли
			// в другой подсети: порт не тот или firewall
			msg += "; на этом адресе никто не отвечает — проверьте порт веб-консоли (v9 обычно 54445, бывает 443) и firewall; проверка с сервера агента: curl -k https://IP:порт/login.php"
		case strings.Contains(err.Error(), "i/o timeout"), strings.Contains(err.Error(), "no route"):
			msg += "; адрес недоступен с сервера агента (маршрут или firewall между подсетями)"
		}
		if ver != "" {
			msg += " (версия консоли " + ver + ")"
		}
		log.Printf("Vinchin: ошибка опроса %s: %s", hostOf(c.base), trimStr(msg, 300))
		return []report.Backup{{Name: prefix + " (API)", Kind: "vinchin", Path: addr,
			MaxAgeH: t.MaxAgeHours, Error: trimStr(msg, 320)}}
	}
	// Текущие задания консоли (GET /jobs): список существующих имён. История
	// хранит запуски и УДАЛЁННЫХ заданий — без этой сверки панель показывала
	// бы «устарела» по заданиям, которых в консоли больше нет. Ошибка списка
	// (или пустой ответ) — фильтрации нет, работаем по истории как раньше.
	names := c.jobNames()
	if len(names) > 0 {
		var kept []map[string]any
		deleted := map[string]bool{}
		for _, row := range runs {
			job := strings.TrimSpace(vinchinField(row, "job_name", "jobName", "task_name", "taskName", "name"))
			if names[job] {
				kept = append(kept, row)
			} else if job != "" {
				deleted[job] = true
			}
		}
		del := make([]string, 0, len(deleted))
		for j := range deleted {
			del = append(del, j)
		}
		sort.Strings(del)
		if len(del) > 0 {
			log.Printf("Vinchin: из истории отброшены запуски удалённых заданий (%d): %s — %s", len(del), strings.Join(del, ", "), hostOf(c.base))
		}
		if len(kept) == 0 && len(del) > 0 {
			// вся история — от удалённых заданий: живых копий ещё не было.
			// Не «(API)»-ошибка опроса, а честное состояние после чистки.
			cur := make([]string, 0, len(names))
			for j := range names {
				cur = append(cur, j)
			}
			sort.Strings(cur)
			detail := fmt.Sprintf("в консоли заданий: %d (%s) — в истории только удалённые задания (%s), успешных копий ещё не было", len(cur), trimStr(strings.Join(cur, ", "), 200), trimStr(strings.Join(del, ", "), 160))
			log.Printf("Vinchin: %s — %s", trimStr(detail, 240), hostOf(c.base))
			return []report.Backup{{Name: prefix + " (API)", Kind: "vinchin", Path: addr,
				MaxAgeH: t.MaxAgeHours, Error: trimStr(detail, 260)}}
		}
		runs = kept
	}
	if len(runs) == 0 {
		// An empty successful response must not make the source disappear. Keep
		// the route and response shape in the panel: on Vinchin 8.3 this is the
		// difference between an actually empty history and a new pagination
		// envelope that the agent has not learned yet.
		detail := c.historyDiagnostic()
		if detail == "" {
			detail = "консоль Vinchin: 0 распознанных записей истории (пустая или неподдержанный формат; email/SMTP не проверяется)"
		}
		log.Printf("Vinchin: %s (%s)", trimStr(detail, 240), hostOf(c.base))
		return []report.Backup{{Name: prefix + " (API)", Kind: "vinchin", Path: addr,
			MaxAgeH: t.MaxAgeHours, Error: trimStr(detail, 220)}}
	}
	out := vinchinHorizon(vinchinJobRows(runs, prefix, addr, t.MaxAgeHours), names, prefix, t.MaxAgeHours, hostOf(c.base))
	if len(runs) > 0 && len(out) == 0 {
		// строки истории есть, но ни одна не распознана: показываем образец
		// первой — по нему видно, как эта версия консоли называет поля
		sample, _ := vinchinJSON(runs[0])
		detail := trimStr("формат истории не распознан: "+string(sample), 220)
		if d := c.historyDiagnostic(); d != "" {
			detail = trimStr(detail+"; "+d, 300)
		}
		log.Printf("Vinchin: %s (%s)", trimStr(detail, 240), hostOf(c.base))
		return []report.Backup{{Name: prefix + " (API)", Kind: "vinchin", Path: addr,
			MaxAgeH: t.MaxAgeHours, Error: detail}}
	}
	return out
}

// ---- разбор истории заданий ----

type vinchinRun struct {
	Job    string
	Start  time.Time
	Finish time.Time
	Result string // Success, Warning, Failed
	Status string // текст консоли как есть
}

var (
	reVinSkip   = regexp.MustCompile(`(?i)restore|recover|verif|migrat|mount|instant`)
	reVinAbort  = regexp.MustCompile(`(?i)terminat|abort|cancel|stop|取消|终止`)
	reVinFail   = regexp.MustCompile(`(?i)unsucc|incomplet|fail|error|abort|cancel|失败|错误|取消`)
	reVinOK     = regexp.MustCompile(`(?i)succe|complet|finish|ok|done|成功|完成`)
	reVinSpaces = regexp.MustCompile(`\s+`)
	// запущенный/ожидающий запуск ещё не завершился — результата в строке нет;
	// статус последнего завершённого запуска даст предыдущая строка истории
	reVinActive = regexp.MustCompile(`(?i)running|progress|pending|queued|waiting|prepar|creat|starting|stopping|pausing|suspend|paused|выполня|запущен|ожидает`)
)

// Поля времени запуска и времени создания задания. Их нельзя смешивать:
// create_time в строке списка заданий — это когда ЗАДАНИЕ создано, а не когда
// сделана копия. Именно так «последняя копия» показывала дату создания
// задания (у заданий, созданных в один заход, время совпадает до минуты).
var (
	vinchinRunStartKeys = []string{"start_time", "startTime", "start_date", "startDate", "begin_time", "beginTime", "begin_date", "beginDate", "run_start_time", "runStartTime", "job_start_time", "jobStartTime", "execute_time", "executeTime", "history_start_time", "historyStartTime", "start"}
	vinchinRunEndKeys   = []string{"finish_time", "finishTime", "finish_date", "finishDate", "end_time", "endTime", "end_date", "endDate", "complete_time", "completeTime", "complete_date", "completeDate", "completion_time", "completionTime", "run_end_time", "runEndTime", "job_end_time", "jobEndTime", "stop_time", "stopTime", "history_end_time", "historyEndTime", "finish", "end"}
	vinchinCreatedKeys  = []string{"create_time", "createTime", "created_time", "createdTime", "create_date", "createDate", "created"}
)

// vinchinRowsHaveRunTime: есть ли в строках время ЗАПУСКА (start/finish) —
// отличие истории запусков от списка заданий, у которого только create_time.
func vinchinRowsHaveRunTime(rows []map[string]any) bool {
	for _, row := range rows {
		if !vinchinTimeFields(row, vinchinRunStartKeys...).IsZero() ||
			!vinchinTimeFields(row, vinchinRunEndKeys...).IsZero() {
			return true
		}
	}
	return false
}

// vinchinNewestRun: время самого свежего завершённого запуска в строках —
// по нему выбирается лучший стиль пагинации (vinchinPickHist).
func vinchinNewestRun(rows []map[string]any) time.Time {
	var newest time.Time
	for _, row := range rows {
		if r, ok := vinchinParseRun(row); ok && r.Finish.After(newest) {
			newest = r.Finish
		}
	}
	return newest
}

// vinchinHistCand — история, собранная одним стилем пагинации.
type vinchinHistCand struct {
	rows      []map[string]any
	label     string
	shape     string
	truncated bool // остановлены пределом страниц/строк — возможна неполнота
}

// vinchinPickHist: из кандидатов берём стиль с самым свежим запуском; при
// равной свежести — без обрезки, затем с большим числом строк.
func vinchinPickHist(cands []vinchinHistCand) vinchinHistCand {
	best := cands[0]
	bestT := vinchinNewestRun(best.rows)
	for _, c := range cands[1:] {
		t := vinchinNewestRun(c.rows)
		switch {
		case t.After(bestT):
			best, bestT = c, t
		case t.Equal(bestT) && best.truncated && !c.truncated:
			best = c
		case t.Equal(bestT) && !c.truncated && len(c.rows) > len(best.rows):
			best = c
		}
	}
	return best
}

// vinchinStatus: текст статуса консоли → Success/Warning/Failed. Неизвестный
// текст — не успех (abnormal), как в открытом клиенте GLPI backupinfo.
func vinchinStatus(text string) string {
	t := strings.TrimSpace(text)
	switch {
	case reVinAbort.MatchString(t):
		return "Warning" // остановлено вручную: свежесть копии проверит срок
	case reVinFail.MatchString(t):
		return "Failed"
	case reVinOK.MatchString(t):
		return "Success"
	}
	return "Failed"
}

// vinchinTime — время из строки истории (unix-секунды/миллисекунды или
// строка); с несколькими аргументами берёт первое распознанное значение
// (версии консоли называют поля времени по-разному).
func vinchinTime(vals ...any) time.Time {
	for _, v := range vals {
		if t := vinchinTimeOne(v); !t.IsZero() {
			return t
		}
	}
	return time.Time{}
}

func vinchinTimeOne(v any) time.Time {
	zero := time.Time{}
	switch x := v.(type) {
	case float64:
		if x <= 0 {
			return zero
		}
		if x > 1e12 { // миллисекунды
			x /= 1000
		}
		return time.Unix(int64(x), 0)
	case json.Number:
		return vinchinTimeOne(string(x))
	case int:
		return vinchinTimeOne(float64(x))
	case int64:
		return vinchinTimeOne(float64(x))
	case uint64:
		return vinchinTimeOne(float64(x))
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return zero
		}
		if n, err := strconv.ParseFloat(s, 64); err == nil && n > 0 {
			if n > 1e12 {
				n /= 1000
			}
			return time.Unix(int64(n), 0)
		}
		for _, lay := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04:05.999999",
			"2006/01/02 15:04:05", "2006/01/02 15:04", time.RFC3339Nano, time.RFC3339,
			"2006-01-02T15:04:05Z07:00", "2006-01-02"} {
			if t, err := time.ParseInLocation(lay, s, time.Local); err == nil {
				return t
			}
		}
	}
	return zero
}

// vinchinParseRun: строка /jobs/history → запуск (не restore/verify/…).
// vinchinField — первое непустое значение строки истории по списку имён
// (версии консоли называют поля по-разному). Несколько сборок 8.x кладут
// сведения о задании во вложенный job/task/result объект.
func vinchinField(row map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := vinchinStr(row, k); s != "" {
			return s
		}
	}
	for _, container := range []string{"job", "task", "detail", "details", "result", "data"} {
		if child, ok := row[container].(map[string]any); ok {
			for _, k := range keys {
				if s := vinchinStr(child, k); s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func vinchinTimeFields(row map[string]any, keys ...string) time.Time {
	var vals []any
	for _, k := range keys {
		if v, ok := row[k]; ok {
			vals = append(vals, v)
		}
	}
	for _, container := range []string{"job", "task", "detail", "details", "result", "data"} {
		if child, ok := row[container].(map[string]any); ok {
			for _, k := range keys {
				if v, exists := child[k]; exists {
					vals = append(vals, v)
				}
			}
		}
	}
	return vinchinTime(vals...)
}

func vinchinParseRun(row map[string]any) (vinchinRun, bool) {
	typ := vinchinField(row, "job_type", "jobType", "job_type_name", "jobTypeName", "backup_type", "backupType", "operation_type", "operationType", "task_type", "taskType", "job_category", "jobCategory", "module", "module_type", "moduleType", "type")
	job := strings.TrimSpace(vinchinField(row, "job_name", "jobName", "jobname", "job_name_value", "jobNameValue", "task_name", "taskName", "backup_job_name", "backupJobName", "project_name", "projectName", "displayName", "job_title", "jobTitle", "title", "name"))
	if job == "" || reVinSkip.MatchString(typ) {
		return vinchinRun{}, false
	}
	status := vinchinField(row, "job_status", "jobStatus", "job_status_value", "jobStatusValue", "job_state", "jobState", "backup_status", "backupStatus", "run_status", "runStatus", "execute_status", "executeStatus", "execution_status", "executionStatus", "status_name", "statusName", "result_status", "resultStatus", "status", "state", "result", "message", "resultMessage", "error", "reason")
	// запущенный/ожидающий запуск ещё не завершился — результата в строке
	// нет (иначе задание во время копирования показывало бы «ошибка»);
	// статус последнего завершённого запуска даст предыдущая строка истории
	if reVinActive.MatchString(strings.TrimSpace(status)) {
		return vinchinRun{}, false
	}
	r := vinchinRun{
		Job: job,
		Start: vinchinTimeFields(row, vinchinRunStartKeys...),
		Finish: vinchinTimeFields(row, vinchinRunEndKeys...),
		Result: vinchinStatus(status),
		Status: trimStr(reVinSpaces.ReplaceAllString(strings.TrimSpace(status), " "), 200),
	}
	if r.Start.IsZero() && r.Finish.IsZero() {
		// времени запуска нет вовсе: это либо строка списка заданий (в ней
		// есть только create_time — время создания задания, копией оно быть
		// не может), либо неизвестный формат. Запуском не считать — иначе
		// «последняя копия» показывала дату создания задания.
		return vinchinRun{}, false
	}
	if r.Finish.IsZero() {
		r.Finish = r.Start
	}
	return r, true
}

// vinchinJobRows: история → по одному источнику на задание: LastRun/Result —
// последний запуск (любой), Last — последняя успешная копия (её и проверяет
// срок), Message — текст статуса последнего запуска.
func vinchinJobRows(rows []map[string]any, prefix, addr string, maxAgeH int) []report.Backup {
	type acc struct {
		lastRun, last time.Time
		result, msg   string
	}
	byJob := map[string]*acc{}
	var order []string
	for _, row := range rows {
		r, ok := vinchinParseRun(row)
		if !ok {
			continue
		}
		a := byJob[r.Job]
		if a == nil {
			a = &acc{}
			byJob[r.Job] = a
			order = append(order, r.Job)
		}
		if r.Finish.After(a.lastRun) {
			a.lastRun, a.result, a.msg = r.Finish, r.Result, r.Status
		}
		if r.Result == "Success" && r.Finish.After(a.last) {
			a.last = r.Finish
		}
	}
	sort.Strings(order)
	if len(order) > 30 {
		order = order[:30]
	}
	host := addr
	parseAddr := addr
	if !strings.Contains(addr, "://") {
		parseAddr = "https://" + addr
	}
	if u, err := url.Parse(parseAddr); err == nil && u.Host != "" {
		host = u.Host
	}
	out := make([]report.Backup, 0, len(order))
	for _, job := range order {
		a := byJob[job]
		b := report.Backup{Name: prefix + ": " + job, Kind: "vinchin", Path: host,
			Last: a.last, LastRun: a.lastRun, Result: a.result, Message: a.msg, MaxAgeH: maxAgeH}
		out = append(out, b)
	}
	// Одно имя задания — одна строка (1.0.256): в консоли бывают задания-
	// дубликаты с одинаковым именем (старое и новое с тем же названием),
	// у них разные ID, и таблица показывала обе строки с разными временами
	// копий («я просил убрать эти левые ошибки заданий»).
	out = report.DedupBackups(out)
	// Сравнение с заданным периодом в самом агенте (запрос владельца): в
	// журнале агента видно, сколько заданий просрочены по своим срокам, не
	// открывая панель. Тревоги выставляет сервер (у него пороги и журнал
	// уведомлений), агент только считает по правилу задачи.
	if len(out) > 0 && maxAgeH > 0 {
		overdue := 0
		for _, b := range out {
			if !b.Last.IsZero() && time.Since(b.Last) > time.Duration(maxAgeH)*time.Hour {
				overdue++
			}
		}
		log.Printf("Vinchin: заданий %d, копий старше срока (%d ч): %d — %s", len(out), maxAgeH, overdue, host)
	}
	return out
}

// vinchinHorizon: задания без успешных запусков дольше 3 × «Не старше, ч» —
// мусор истории: задание остановили, переименовали или удалили, а история
// консоли хранит его запуски навсегда, и таблица копий месяцами показывала
// красные «устарела» вперемешку с живыми задачами (запрос владельца, 1.0.249;
// множитель снижен с 10× до 3× по повторному запросу владельца, 1.0.251:
// «я просил убрать эти левые ошибки заданий» — красные «устарела» держались
// ~10 суток, владелец останавливает задания и не хочет тревог неделями).
//   - список текущих заданий консоли известен и задание в нём есть — строка
//     остаётся с пометкой Stale (без тревог): оно официально определено
//     в консоли, просто не запускается;
//   - список недоступен (или задания в нём нет) — строка скрывается совсем.
// Скрытые задания пишутся в журнал агента поимённо.
func vinchinHorizon(out []report.Backup, names map[string]bool, prefix string, maxAgeH int, host string) []report.Backup {
	hz := maxAgeH
	if hz <= 0 {
		hz = 30
	}
	limit := time.Duration(3*hz) * time.Hour
	kept := make([]report.Backup, 0, len(out))
	var dropped []string
	now := time.Now()
	for _, b := range out {
		job := strings.TrimPrefix(b.Name, prefix+": ")
		if b.Error == "" && !b.Last.IsZero() && now.Sub(b.Last) > limit {
			if names != nil && names[job] {
				b.Stale = true
				kept = append(kept, b)
				continue
			}
			dropped = append(dropped, fmt.Sprintf("%s — последняя копия %s", job, b.Last.Format("02.01.2006")))
			continue
		}
		kept = append(kept, b)
	}
	if len(dropped) > 0 {
		log.Printf("Vinchin: скрыты задания без успешных запусков дольше %d дн — мусор истории (%s): %s", 3*hz/24, host, strings.Join(dropped, "; "))
	}
	return kept
}

// vinchinUA — User-Agent запросов к консоли: рабочий zabbix-клиент Vinchin 9
// шлёт Mozilla-подобную строку; Go-http-client/1.1 часть консолей не пускает.
const vinchinUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ZentrixCSL-Agent"

// ---- клиент консоли ----

const (
	vinKey = "7ebec7acd38b0643c34b09c84ea54393" // статические константы консоли
	vinIV  = "sNONwyJtvi2ch2in"                 // Vinchin (не секреты клиента)
	vinPub = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCq/O2gNw8H3RNTCfJlXYWTPX3JmTeKoPr6lCaHpEBgBg9FTt7Ftu+zYVaPtBLt" +
		"PVYpxXzHdnjrkFThCuI30TZnh23RbU92Ap67IV6V0DqL3gQRPVsEgRCeH7Uwsvt5/YFZTgUT/V+hW5+Hq6fjMf8ghaAFDro/vHElH2FA" +
		"evLy0wIDAQAB"
)

type vinchinClient struct {
	base   string
	user   string
	pass   string
	apiKey string // ключ API: заголовок X-API-Key вместо сессии и RSA-логина
	hc    *http.Client
	token string
	csrf  string
	// cookie: значение BackupSystem, выхватывается из Set-Cookie и отправляется
	// заголовком ВРУЧНУЮ — как в рабочем zabbix-клиенте Vinchin 9. Стандартный
	// cookiejar отвергает Set-Cookie с атрибутом Domain на IP-адресном хосте,
	// а консоли почти всегда открывают по IP (проверено на 1.0.236).
	cookie string

	// historyDiag is deliberately shape-only: it helps identify a Vinchin
	// 8.3 pagination/envelope change without putting credentials or job data in
	// the agent report.
	historyDiag string
	// relogin: защита от рекурсии «910086 → login → call → 910086 …»
	relogin bool
	// loginTried/loginFail: первый неудачный вход не повторяется молча —
	// повторный вызов login() (из history) возвращает ту же причину, иначе
	// счётчик неудачных попыток консоли удваивается
	loginTried bool
	loginFail  error
}

func newVinchinClient(addr, user, pass, apiKey string) *vinchinClient {
	if !strings.Contains(addr, "://") {
		addr = "https://" + addr
	}
	jar, _ := cookiejar.New(nil)
	return &vinchinClient{
		base: strings.TrimRight(addr, "/") + "/api/v1",
		user: user, pass: pass, apiKey: apiKey,
		hc: &http.Client{
			Timeout: 20 * time.Second,
			// cookiejar: консоль выдаёт сессию вместе с CSRF-токеном и
			// ожидает её обратно, как у браузера
			Jar: jar,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				// консоль Vinchin почти всегда с самоподписанным сертификатом
				InsecureSkipVerify: true}},
		},
	}
}

// vinchinSign: params + timestamp → сортировка ключей → JSON → AES-256-CBC →
// hex; подпись добавляется в params (сами params не сортируются).
func vinchinSign(params map[string]any) map[string]any {
	keys := make([]string, 0, len(params))
	for k := range params {
		if k != "sign" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		kj, _ := json.Marshal(k)
		b.Write(kj)
		b.WriteByte(':')
		vj, _ := vinchinJSON(params[k])
		b.Write(vj)
	}
	b.WriteByte('}')
	sum, err := vinchinAES(b.Bytes())
	if err != nil {
		return params
	}
	params["sign"] = hex.EncodeToString(sum)
	return params
}

// vinchinJSON — компактный JSON как у консоли: без экранирования HTML и
// юникода (иначе подпись не совпадёт).
func vinchinJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

func vinchinAES(plain []byte) ([]byte, error) {
	block, err := aes.NewCipher([]byte(vinKey))
	if err != nil {
		return nil, err
	}
	pad := block.BlockSize() - len(plain)%block.BlockSize()
	p := make([]byte, len(plain)+pad)
	copy(p, plain)
	for i := len(plain); i < len(p); i++ {
		p[i] = byte(pad)
	}
	out := make([]byte, len(p))
	cipher.NewCBCEncrypter(block, []byte(vinIV)).CryptBlocks(out, p)
	return out, nil
}

// vinchinAESOpen — расшифровка для тестов (проверка подписи).
func vinchinAESOpen(enc []byte) ([]byte, error) {
	block, err := aes.NewCipher([]byte(vinKey))
	if err != nil {
		return nil, err
	}
	if len(enc) == 0 || len(enc)%block.BlockSize() != 0 {
		return nil, errors.New("длина не кратна блоку")
	}
	out := make([]byte, len(enc))
	cipher.NewCBCDecrypter(block, []byte(vinIV)).CryptBlocks(out, enc)
	if n := int(out[len(out)-1]); n > 0 && n <= block.BlockSize() {
		out = out[:len(out)-n]
	}
	return out, nil
}

func vinchinRSAEncrypt(plain string) string {
	der, err := base64.StdEncoding.DecodeString(vinPub)
	if err != nil {
		return ""
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return ""
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return ""
	}
	enc, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, []byte(plain))
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(enc)
}

func vinchinStr(row map[string]any, key string) string {
	v, ok := row[key]
	if !ok || v == nil {
		return ""
	}
	return vinchinValueString(v)
}

func vinchinValueString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return string(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case bool:
		return strconv.FormatBool(x)
	case map[string]any:
		// Result/status values in Vinchin 8.x are sometimes objects such as
		// {"status":"Success","message":"..."}.
		for _, k := range []string{"status", "state", "result", "name", "text", "label", "message", "value", "code"} {
			if s := vinchinValueString(x[k]); s != "" {
				return s
			}
		}
	}
	return ""
}

// call: один запрос (с повторами при 910087); возвращает data успешного ответа.
func (c *vinchinClient) call(method, path string, params map[string]any) (any, error) {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 { // повтор: 910087 — CSRF-токен ещё не готов
			time.Sleep(300 * time.Millisecond)
		}
		body, ct, err := c.request(method, path, params)
		if err != nil {
			return nil, err
		}
		target := c.base + path
		if method == http.MethodGet { // подписанные параметры — в query
			target += "?" + string(body) // разделитель: без «?» маршрут не распознаётся
			body = nil
		}
		req, err := http.NewRequest(method, target, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("x-api-version", "1.0-rev0")
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
		req.Header.Set("Accept", "application/json")
		// браузерный User-Agent, как в рабочем zabbix-клиенте Vinchin 9
		req.Header.Set("User-Agent", vinchinUA)
		if c.apiKey != "" {
			// официальный вход по ключу REST API: сессия, CSRF и
			// Authorization не нужны (док Vinchin 9; клиент GLPI backupinfo).
			// В карту пишем напрямую: точный регистр X-API-Key на проводе,
			// как в рабочем клиенте (Header.Set канонизирует в X-Api-Key,
			// а часть консолей сверяет регистр)
			req.Header["X-API-Key"] = []string{c.apiKey}
		}
		if c.cookie != "" {
			// ручная сессия BackupSystem: jar-куки клиент добавит сам сверху
			req.Header.Set("Cookie", "BackupSystem="+c.cookie)
		}
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		if c.csrf != "" {
			req.Header.Set("X-Csrf-Token", c.csrf)
		}
		if c.token != "" {
			req.Header.Set("Authorization", c.token)
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("консоль Vinchin %s: %v", hostOf(c.base), err)
		}
		if t := resp.Header.Get("__token__"); t != "" {
			c.csrf = t
		}
		c.takeCookie(resp)
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<22))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("консоль Vinchin: HTTP %d (%s)", resp.StatusCode, hostOf(c.base))
		}
		// message/msg — json.RawMessage: консоль присылает их и строкой, и
		// числом (id текста сообщения); string здесь ломал разбор и маскировал
		// отказ входа под «ответ не JSON» (v1.0.205)
		var env struct {
			Success bool            `json:"success"`
			Code    json.RawMessage `json:"code"`
			Message json.RawMessage `json:"message"`
			Msg     json.RawMessage `json:"msg"`
			Data    json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			// диагностика вместо загадки (1.0.203): видно, ЧТО отвечает по
			// адресу — страница веб-консоли (адрес верный, API нет), заглушка
			// nginx (порт не тот) или пустой ответ; адрес в правиле сверяется
			// с тем, по которому веб-консоль открывается в браузере
			return nil, fmt.Errorf("консоль Vinchin: ответ не JSON (HTTP %d, %s): %s", resp.StatusCode, hostOf(c.base), vinSnippet(raw))
		}
		if env.Success {
			var data any
			if len(env.Data) > 0 && string(env.Data) != "null" {
				if err := json.Unmarshal(env.Data, &data); err != nil {
					return nil, fmt.Errorf("консоль Vinchin: data не JSON: %v", err)
				}
			}
			return data, nil
		}
		// Vinchin 9: конверт успеха бывает без success:true —
		// {"message":1,"data":{"result":1,"access_token":…}} (по клиенту
		// zabbix-шаблона Template-Vinchin-9); принимаем и его
		if vinRawStr(env.Message) == "1" {
			var probe map[string]any
			if json.Unmarshal(env.Data, &probe) == nil && probe != nil {
				if r, _ := probe["result"].(float64); r == 1 || probe["access_token"] != nil {
					return probe, nil
				}
			}
		}
		code := vinRawStr(env.Code)
		if code == "910087" {
			lastErr = fmt.Errorf("CSRF-токен не принят (910087)")
			continue
		}
		if code == "910086" && !c.relogin {
			// сессия истекла (Vinchin 9): перелогин и повтор той же попытки
			lastErr = fmt.Errorf("сессия истекла (910086)")
			c.token = ""
			c.loginTried = false // перелогин по требованию консоли — заново
			c.relogin = true
			err := c.login()
			c.relogin = false
			if err == nil {
				continue
			}
		}
		var detail string
		if msg := vinRawStr(env.Message); msg != "" {
			detail = "message " + trimStr(msg, 120)
		} else if msg := vinRawStr(env.Msg); msg != "" {
			detail = "message " + trimStr(msg, 120)
		}
		// отказ входа: консоль возвращает в data счётчик неудачных попыток
		if fc := vinFailCount(env.Data); fc != "" && fc != "0" {
			if detail != "" {
				detail += "; "
			}
			detail += "неудачных попыток входа: " + fc
		}
		// фрагмент data (user, failCount, lockCount…): видно, что консоль
		// приняла в запросе и как она оценила попытку входа
		if d := strings.TrimSpace(string(env.Data)); d != "" && d != "null" {
			if detail != "" {
				detail += "; "
			}
			detail += "data " + trimStr(d, 100)
		}
		if detail == "" {
			return nil, fmt.Errorf("консоль Vinchin: код %s", code)
		}
		return nil, fmt.Errorf("консоль Vinchin: код %s (%s)", code, trimStr(detail, 260))
	}
	return nil, lastErr
}

// request: подписанные параметры — GET в query, POST в JSON-теле
// (Content-Type у консоли — form-urlencoded, как требует её протокол).
// Возвращает тело (для GET — строку query) и Content-Type.
func (c *vinchinClient) request(method, path string, params map[string]any) ([]byte, string, error) {
	p := map[string]any{}
	for k, v := range params {
		p[k] = v
	}
	p["timestamp"] = time.Now().UnixMilli()
	p = vinchinSign(p)
	if method == http.MethodGet {
		q := url.Values{}
		for k, v := range p {
			switch x := v.(type) {
			case string:
				q.Set(k, x)
			case bool:
				if x {
					q.Set(k, "true")
				} else {
					q.Set(k, "false")
				}
			default:
				j, _ := vinchinJSON(v)
				q.Set(k, string(j))
			}
		}
		return []byte(q.Encode()), "", nil
	}
	j, err := vinchinJSON(p)
	if err != nil {
		return nil, "", err
	}
	return j, "application/x-www-form-urlencoded; charset=UTF-8", nil
}

func hostOf(addr string) string {
	if u, err := url.Parse(addr); err == nil && u.Host != "" {
		return u.Host
	}
	return addr
}

// vinRawStr — значение конверта консоли (строка или число) → текст для показа.
func vinRawStr(r json.RawMessage) string {
	s := strings.TrimSpace(string(r))
	if len(s) >= 2 && s[0] == '"' {
		var v string
		if err := json.Unmarshal(r, &v); err == nil {
			return v
		}
	}
	return s
}

// vinFailCount — счётчик неудачных попыток входа из data ответа консоли
// ({"failCount":N,"lockCount":...}): виден в тексте ошибки входа.
func vinFailCount(data json.RawMessage) string {
	var m struct {
		FailCount json.RawMessage `json:"failCount"`
	}
	if err := json.Unmarshal(data, &m); err != nil || len(m.FailCount) == 0 {
		return ""
	}
	return vinRawStr(m.FailCount)
}

// login: вход с RSA-шифрованием пароля; если консоль отклонила шифрованный
// вариант, пробуется открытый текст (как в клиенте GLPI backupinfo) — у части
// версий консоли ключ RSA иной. Обе попытки выполняются всегда (v1.0.205
// выходил после первой — верные учётные данные не проходили вовсе); ошибка —
// последней попытки, с кодом и счётчиком неудач консоли.
// warm: разогрев перед входом, как у страницы входа консоли: точка входа
// /login.php выдаёт анонимную сессию (cookie BackupSystem — именно так
// начинает веб-интерфейс Vinchin 8/9, по клиенту zabbix-шаблона Vinchin 9),
// затем GET /system/get_time — CSRF-токен из заголовка ответа __token__.
// Без сессии и токена login отвергается.
func (c *vinchinClient) warm() {
	if base := strings.TrimSuffix(strings.TrimSuffix(c.base, "/api/v1"), "/"); base != "" {
		if req, err := http.NewRequest(http.MethodGet, base+"/login.php", nil); err == nil {
			// и сюда — браузерный UA: warm-запрос тоже виден в логах консоли
			req.Header.Set("User-Agent", vinchinUA)
			if resp, err := c.hc.Do(req); err == nil {
				c.takeCookie(resp)
				resp.Body.Close()
			}
		}
	}
	_, _ = c.call(http.MethodGet, "/system/get_time", nil)
}

// takeCookie: BackupSystem из Set-Cookie ответа — по рабочему zabbix-клиенту:
// анонимная сессия выдаётся ДО входа и должна вернуться на POST /login.
func (c *vinchinClient) takeCookie(resp *http.Response) {
	for _, ck := range resp.Cookies() {
		if ck.Name == "BackupSystem" && ck.Value != "" {
			c.cookie = ck.Value
		}
	}
}

// login: по рабочему запросу браузера (декабрь 2026, дамп DevTools): сначала
// warm, затем POST /login, где И username, И password зашифрованы RSA-ключом
// консоли (обе строки — шифртекст RSA-1024), плюс very_code (captcha),
// remember, loginFlag. Наш прежний вход слал username открытым текстом —
// консоль пыталась его расшифровать и отвечала «код -1» при верном пароле.
// Для старых консолей (контракт GLPI backupinfo: username открытым) —
// запасные комбинации; ошибка — последней попытки, с данными консоли.
func (c *vinchinClient) login() error {
	if c.apiKey != "" || c.token != "" {
		// ключ API не требует сессии; повторный вход при уже открытом не нужен
		return nil
	}
	if c.loginTried {
		return c.loginFail // уже пытались: повтор не меняет результат
	}
	c.loginTried = true
	c.warm()
	var lastErr error
	attempts := 0
	type pair struct{ u, p string }
	for _, x := range []pair{
		{vinchinRSAEncrypt(c.user), vinchinRSAEncrypt(c.pass)}, // как браузер этой версии
		{c.user, vinchinRSAEncrypt(c.pass)},                    // старые консоли (GLPI)
		{vinchinRSAEncrypt(c.user), c.pass},
		{c.user, c.pass},
	} {
		if x.u == "" || x.p == "" {
			continue
		}
		attempts++
		data, err := c.call(http.MethodPost, "/login", map[string]any{
			"username": x.u, "password": x.p,
			"very_code": "", "remember": false, "loginFlag": false,
		})
		if err == nil {
			if m, ok := data.(map[string]any); ok {
				if tok, ok := m["access_token"].(string); ok && tok != "" {
					c.token = tok
					return nil
				}
			}
			lastErr = errors.New("консоль Vinchin: ответ без access_token")
			continue
		}
		lastErr = err
	}
	if lastErr != nil {
		what := "4 попытки: username+password RSA-ключом консоли (как веб-интерфейс), затем открытые"
		if attempts < 4 {
			what = fmt.Sprintf("%d попытки входа", attempts)
		}
		c.loginFail = fmt.Errorf("%v — вход не выполнен (%s)", lastErr, what)
		return c.loginFail
	}
	c.loginFail = errors.New("консоль Vinchin: вход не выполнен — проверьте логин и пароль")
	return c.loginFail
}

// version — версия консоли по адресу правила (GET /homepage/info, запасной
// /system/version): две консоли Vinchin в одной сети — частая причина пута-
// ницы, а в журнале и карточке ошибки сразу видно, КАКАЯ из них отвечает.
// Диагностика-only: сбой маршрута или непонятный ответ — пустая строка.
func (c *vinchinClient) version() string {
	for _, path := range []string{"/homepage/info", "/system/version"} {
		data, err := c.call(http.MethodGet, path, nil)
		if err != nil {
			continue
		}
		m, ok := data.(map[string]any)
		if !ok {
			continue
		}
		for _, k := range []string{"system_version", "systemVersion", "version", "version_name",
			"versionName", "product_version", "productVersion", "vinchin_version", "build"} {
			if v := strings.TrimSpace(vinchinField(m, k)); v != "" {
				return trimStr(v, 40)
			}
		}
		// любое поле со словом version (названия меняются между сборками)
		for k, v := range m {
			if !strings.Contains(strings.ToLower(k), "version") {
				continue
			}
			raw, _ := json.Marshal(v)
			if s := strings.TrimSpace(vinRawStr(raw)); s != "" && s != "{}" {
				return trimStr(s, 40)
			}
		}
	}
	return ""
}

// items — список объектов резервного копирования консоли (POST
// /backup_data/items/list; маршрут из REST-документа Vinchin 9, рабочий
// сторонний клиент — GLPI-плагин backupinfo): один объект = защищённая
// ВМ/БД/папка с настоящим временем последней копии. Точность выше, чем
// реконструкция из истории заданий; история остаётся запасным путём для
// консолей без маршрута. Консоль, игнорирующая offset, отдаёт ту же страницу
// — останов по отпечатку первой строки страницы.
func (c *vinchinClient) items(limit int) ([]map[string]any, error) {
	if limit <= 0 {
		limit = 200
	}
	base := map[string]any{
		"search": "", "sort": "item_name", "order": "desc",
		"module_type": []any{}, "storage_uuid": []any{}, "task_type": []any{},
		"operation_status": []any{}, "status": []any{}, "sub_module_type": []any{},
	}
	var rows []map[string]any
	seen := map[string]bool{}
	for offset := 0; offset < 3000; {
		params := map[string]any{}
		for k, v := range base {
			params[k] = v
		}
		params["offset"], params["limit"] = offset, limit
		data, err := c.call(http.MethodPost, "/backup_data/items/list", params)
		if err != nil {
			return nil, err
		}
		page := vinchinRowList(data)
		if len(page) == 0 {
			break
		}
		fp, _ := json.Marshal(page[0])
		if seen[string(fp)] {
			break
		}
		seen[string(fp)] = true
		rows = append(rows, page...)
		offset += len(page)
		if len(page) < limit {
			break
		}
	}
	return rows, nil
}

// vinchinRowList — массив строк из data: rows/list или сам массив.
func vinchinRowList(data any) []map[string]any {
	switch v := data.(type) {
	case []any:
		var out []map[string]any
		for _, x := range v {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	case map[string]any:
		for _, k := range []string{"rows", "list"} {
			if arr, ok := v[k].([]any); ok {
				var out []map[string]any
				for _, x := range arr {
					if m, ok := x.(map[string]any); ok {
						out = append(out, m)
					}
				}
				return out
			}
		}
	}
	return nil
}

// vinchinItemTimeKeys — время последней копии объекта в списке; версии
// называют поле по-разному (в веб-клиенте встречается опечатка lastest_time).
var vinchinItemTimeKeys = []string{"last_time", "lastTime", "lastest_time", "lastestTime",
	"latest_time", "latestTime", "last_backup_time", "lastBackupTime",
	"last_success_time", "lastSuccessTime", "timepoint_time", "timepointTime",
	"update_time", "updateTime", "create_time", "createTime"}

// vinchinItemRows — источники из списка объектов консоли: один объект = одна
// строка с настоящим временем последней копии. Сбой помечает сама консоль
// (operation_status/status) — не приукрашиваем; активный запуск пропускаем,
// результата в строке ещё нет (как vinchinParseRun для истории).
func vinchinItemRows(rows []map[string]any, prefix, addr string, maxAgeH int) []report.Backup {
	host := addr
	parseAddr := addr
	if !strings.Contains(addr, "://") {
		parseAddr = "https://" + addr
	}
	if u, err := url.Parse(parseAddr); err == nil && u.Host != "" {
		host = u.Host
	}
	out := make([]report.Backup, 0, len(rows))
	for _, row := range rows {
		name := strings.TrimSpace(vinchinField(row, "item_name", "itemName", "name"))
		if name == "" {
			continue
		}
		last := vinchinTimeFields(row, vinchinItemTimeKeys...)
		if last.IsZero() {
			continue // у объекта нет копий — свежесть не проверить
		}
		st := strings.TrimSpace(vinchinField(row, "operation_status", "operationStatus", "status", "state"))
		b := report.Backup{Name: prefix + ": " + name, Kind: "vinchin", Path: host,
			Last: last, LastRun: last, MaxAgeH: maxAgeH}
		switch {
		case reVinActive.MatchString(st):
			continue
		case reVinFail.MatchString(st):
			b.Result, b.Message = "Failed", trimStr(st, 200)
		default:
			b.Result = "Success"
		}
		out = append(out, b)
	}
	// Одно имя объекта — одна строка (1.0.256): в консоли бывают объекты-
	// дубликаты с одинаковым именем; остаётся самая свежая копия.
	out = report.DedupBackups(out)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > 30 {
		out = out[:30]
	}
	return out
}

// history: последние запуски заданий (несколько совместимых вариантов
// пагинации, до limit строк). В 8.3 веб-консоль может вернуть HTTP 200 с
// пустым массивом, если ей переданы параметры другой версии API, поэтому
// после пустого ответа пробуем следующий контракт. Если маршрут явно не
// существует (WEB_ROUTE_ERROR), тот же URL другими методами не дёргаем.
func (c *vinchinClient) history(limit int) ([]map[string]any, error) {
	if err := c.login(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 200
	}
	// Стили пагинации истории — от вероятного к запасным. Vinchin 9 (по
	// рабочему клиенту zabbix-шаблона Template-Vinchin-9) отдаёт историю
	// GET-ом. Данные клиента показали и другое: часть консолей ИГНОРИРУЕТ
	// offset/limit и отдаёт только первую страницу — у всех заданий
	// «последняя копия» оказалась в первых днях после создания задания.
	// Поэтому у GET-вариантов перебираются альтернативные имена параметров,
	// а страницы запрашиваются, пока консоль отдаёт новые строки.
	styles := []struct {
		method string
		path   string
		style  string
		label  string
	}{
		{http.MethodGet, "/jobs/history", "offset", "GET /jobs/history offset/limit"},
		{http.MethodGet, "/jobs/history", "page", "GET /jobs/history page/pageSize"},
		{http.MethodGet, "/jobs/history", "pageIndex", "GET /jobs/history pageIndex/pageSize"},
		{http.MethodGet, "/jobs/history", "none", "GET /jobs/history"},
		{http.MethodPost, "/jobs/history", "offset", "POST /jobs/history offset/limit"},
		{http.MethodPost, "/jobs/history", "page", "POST /jobs/history page/pageSize"},
		{http.MethodPost, "/jobs/history", "pageNo", "POST /jobs/history pageNo/pageSize"},
		{http.MethodPost, "/jobs/history", "current", "POST /jobs/history current/pageSize"},
		// Vinchin 8.x: история в пользовательском маршруте
		{http.MethodGet, "/users/history", "none", "GET /users/history"},
		{http.MethodPost, "/users/history", "offset", "POST /users/history"},
	}
	var lastErr error
	var empty string
	var noRunRows []map[string]any
	var noRunDiag string
	var cands []vinchinHistCand
	// WEB_ROUTE_ERROR означает, что конкретного метода+маршрута нет; другие
	// методы того же URL продолжаем пробовать (у Vinchin 9 история — GET)
	missing := map[string]bool{}
	for _, q := range styles {
		key := q.method + " " + q.path
		if missing[key] {
			continue
		}
		rows, shape, ignored, trunc, err := c.historyPages(q.method, q.path, q.style, limit)
		if err != nil {
			lastErr = err
			if strings.Contains(strings.ToUpper(err.Error()), "WEB_ROUTE_ERROR") {
				missing[key] = true
			}
			continue
		}
		if ignored {
			// страница 2 совпала со страницей 1 — параметры пагинации
			// игнорируются, полной истории этим стилем не получить
			continue
		}
		if len(rows) > 0 && vinchinRowsHaveRunTime(rows) {
			// Первый рабочий стиль со СВЕЖИМ запуском (за последние сутки)
			// выигрывает сразу: дальше стили не пробуем. Иначе — собираем
			// всех кандидатов и берём стиль с самым свежим запуском: раньше
			// побеждал первый рабочий стиль, даже если он отдавал только
			// старую страницу истории, а более поздний стиль умел свежую.
			if age := time.Since(vinchinNewestRun(rows)); age <= 26*time.Hour {
				cands = []vinchinHistCand{{rows: rows, label: q.label, shape: shape, truncated: trunc}}
				break
			}
			cands = append(cands, vinchinHistCand{rows: rows, label: q.label, shape: shape, truncated: trunc})
			continue
		}
		if len(rows) > 0 && noRunRows == nil {
			// строки есть, но времени запуска в них нет: похоже на список
			// заданий (только create_time), а не историю запусков. Пробуем
			// остальные стили; если времени запуска нет нигде, вернём эти
			// строки — парсер выдаст образец в диагностику вместо ложной
			// «последней копии» с датой создания задания.
			sample, _ := vinchinJSON(rows[0])
			noRunRows = rows
			noRunDiag = fmt.Sprintf("строки без времени запуска (%s; форма ответа: %s; образец: %s)",
				q.label, shape, trimStr(string(sample), 160))
			continue
		}
		if len(rows) == 0 && empty == "" {
			// History Jobs and Email Notification are separate features in the
			// Vinchin console. Make that boundary explicit: a successful empty
			// history response says nothing about SMTP or report delivery.
			empty = fmt.Sprintf("консоль Vinchin: 0 распознанных записей истории (пустая или неподдержанный формат; %s; форма ответа: %s; email/SMTP не проверяется)",
				q.label, shape)
		}
	}
	if len(cands) > 0 {
		best := vinchinPickHist(cands)
		newest := vinchinNewestRun(best.rows)
		if best.truncated {
			log.Printf("Vinchin: история %s обрезана пределом страниц/строк (%s): свежие запуски могут не попасть — %s", best.label, newest.Format("2006-01-02 15:04"), hostOf(c.base))
		}
		log.Printf("Vinchin: стиль %s: строк %d, самый свежий запуск %s — %s", best.label, len(best.rows), newest.Format("2006-01-02 15:04"), hostOf(c.base))
		c.historyDiag = ""
		return best.rows, nil
	}
	if noRunRows != nil {
		// Ни один маршрут не дал времени запуска. Вернем строки как есть:
		// парсер не примет их за запуски и покажет образец вместе с этой
		// диагностикой — по ней видно, как консоль называет поля.
		c.historyDiag = "консоль Vinchin: " + noRunDiag
		return noRunRows, nil
	}
	if empty != "" {
		c.historyDiag = empty
		// Empty is a valid API response, not a transport failure. The caller
		// renders the diagnostic instead of hiding the source.
		return nil, nil
	}
	return nil, lastErr
}

// Число страниц и строк истории: 60 страниц по 200 строк. Раньше лимит был
// 12×200 = 2400 строк на ВСЕ задания суммарно — при сортировке консоли «от
// старых к новым» первыми 2400 строками исчерпывались только старые запуски
// (у клиента с 9 заданиями по ежедневной копии свежие запуски декабря не
// попадали в выборку вообще: панель показывала «устарела» по всем заданиям
// при исправной консоли). Теперь история дочитывается до конца; 1.0.233.
const (
	histMaxPages = 60
	histRowsCap  = 12000
)

// pageSig — подпись первой строки страницы (задание + время): по совпадению
// подписи видно, что консоль отдала ту же страницу второй раз, то есть
// параметры пагинации игнорируются.
func pageSig(rows []map[string]any) string {
	if len(rows) == 0 {
		return ""
	}
	r := rows[0]
	return vinchinField(r, "job_name", "jobName", "task_name", "taskName", "name") + "|" +
		vinchinField(r, "start_time", "startTime", "finish_time", "finishTime", "end_time", "endTime", "create_time", "createTime")
}

// historyPages читает историю одним стилем пагинации, страницу за страницей,
// пока консоль отдаёт строки. ignored — страница 2 совпала со страницей 1
// (параметры пагинации игнорируются, полную историю этим стилем не собрать).
// truncated — остановились пределом страниц/строк при непустой последней
// странице: история получена не полностью. style "none" — запрос без
// параметров пагинации, берётся одна страница. shape — форма ответа первой
// страницы (для диагностики).
func (c *vinchinClient) historyPages(method, path, style string, limit int) (rows []map[string]any, shape string, ignored, truncated bool, err error) {
	var prevSig string
	for p := 0; p < histMaxPages; p++ {
		var params map[string]any
		switch style {
		case "offset":
			params = map[string]any{"offset": p * limit, "limit": limit}
		case "page":
			params = map[string]any{"page": p + 1, "pageSize": limit}
		case "pageNo":
			params = map[string]any{"pageNo": p + 1, "pageSize": limit}
		case "current":
			params = map[string]any{"current": p + 1, "pageSize": limit}
		case "pageIndex":
			params = map[string]any{"pageIndex": p + 1, "pageSize": limit}
		default: // none: без параметров пагинации
			params = nil
		}
		data, err := c.call(method, path, params)
		if err != nil {
			return rows, shape, false, false, err
		}
		if shape == "" {
			shape = vinchinShape(data)
		}
		batch, total := vinchinBatch(data)
		page := vinchinMapRows(batch, histRowsCap)
		if len(page) == 0 {
			return rows, shape, false, false, nil
		}
		sig := pageSig(page)
		if p > 0 && sig != "" && sig == prevSig {
			return rows, shape, true, false, nil
		}
		rows = append(rows, page...)
		if style == "none" {
			return rows, shape, false, false, nil
		}
		if total > 0 && len(rows) >= total {
			return rows, shape, false, false, nil // вся история получена
		}
		if len(rows) >= histRowsCap {
			return rows, shape, false, true, nil
		}
		prevSig = sig
	}
	return rows, shape, false, true, nil // страницы кончились при непустой последней
}

// jobNames: имена ТЕКУЩИХ заданий консоли (GET /jobs, постранично). nil —
// список получить не удалось: тогда фильтрации удалённых заданий нет, панель
// работает по истории как раньше (безопасный фолбэк).
func (c *vinchinClient) jobNames() map[string]bool {
	out := map[string]bool{}
	empty := true
	for p := 0; p < 3 && len(out) < 1500; p++ {
		data, err := c.call(http.MethodGet, "/jobs", map[string]any{"offset": p * 500, "limit": 500})
		if err != nil {
			if p == 0 {
				// раньше молча: владелец не мог понять, работает ли сверка
				log.Printf("Vinchin: список текущих заданий /jobs недоступен (%s) — фильтрация удалённых заданий отключена — %s", trimStr(err.Error(), 120), hostOf(c.base))
				return nil // сам маршрут недоступен — сверки не будет
			}
			break
		}
		batch, _ := vinchinBatch(data)
		rows := vinchinMapRows(batch, 500)
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			if j := strings.TrimSpace(vinchinField(r, "job_name", "jobName", "task_name", "taskName", "name")); j != "" {
				out[j] = true
			}
		}
		empty = false
	}
	if empty && len(out) == 0 {
		// маршрут ответил, но ни одного имени не распознали: не фильтруем
		log.Printf("Vinchin: /jobs ответил без распознанных имён заданий — фильтрация удалённых заданий отключена — %s", hostOf(c.base))
		return nil
	}
	return out
}

func (c *vinchinClient) historyDiagnostic() string {
	return c.historyDiag
}

func vinchinMapRows(batch []any, limit int) []map[string]any {
	rows := make([]map[string]any, 0, len(batch))
	for _, r := range batch {
		if rm, ok := r.(map[string]any); ok {
			rows = append(rows, rm)
			if len(rows) >= limit {
				break
			}
		}
	}
	return rows
}

// vinchinBatch: data ответа → (строки, всего). Разные сборки консоли
// оборачивают список в rows/list/records/items/data/result/history/jobs,
// pagination/page/payload и другие контейнеры. Сначала используются имена
// контейнеров, затем — безопасный поиск массива объектов на небольшой глубине:
// это позволяет пережить изменение обёртки в 8.3, не принимая любой массив
// метаданных за историю.
func vinchinBatch(data any) ([]any, int) {
	return vinchinBatchDepth(data, 0)
}

// vinchinArrayBatch normalises the two array forms seen in Vinchin 8.x:
// [ {job...}, ... ] and [ "{\\\"job...\\\"}", ... ].  The latter is
// easy to miss because the outer JSON is valid and vinchinMapRows quite
// correctly refuses to treat a string as a row. Nested arrays are flattened
// only when they contain actual row objects; scalar metadata arrays stay out
// of the history result.
func vinchinArrayBatch(arr []any, depth int) ([]any, int) {
	if depth > 6 {
		return nil, 0
	}
	if len(arr) == 0 {
		return arr, 0
	}
	rows := make([]any, 0, len(arr))
	for _, item := range arr {
		switch x := item.(type) {
		case map[string]any:
			rows = append(rows, x)
		case string:
			if embedded, ok := vinchinEmbeddedJSON(x); ok {
				child, _ := vinchinBatchDepth(embedded, depth+1)
				rows = append(rows, child...)
			}
		case []any:
			child, _ := vinchinArrayBatch(x, depth+1)
			rows = append(rows, child...)
		}
	}
	if len(rows) == 0 {
		return nil, 0
	}
	return rows, len(rows)
}

func vinchinBatchDepth(data any, depth int) ([]any, int) {
	if depth > 6 || data == nil {
		return nil, 0
	}
	if arr, ok := data.([]any); ok {
		return vinchinArrayBatch(arr, depth)
	}
	if text, ok := data.(string); ok {
		// Vinchin 8.3 can put the actual history in a JSON-encoded
		// `values` member. Decode at most a few layers: this handles both
		// `values: "[{...}]"` and a string which was JSON-encoded twice,
		// without treating arbitrary job/status text as a batch.
		if embedded, ok := vinchinEmbeddedJSON(text); ok {
			return vinchinBatchDepth(embedded, depth+1)
		}
		return nil, 0
	}
	m, ok := data.(map[string]any)
	if !ok {
		return nil, 0
	}
	// Check columnar data before the single-row predicate: a columnar
	// response has the same field names, but each value is an array.
	if rows, total := vinchinColumnarRows(m); len(rows) > 0 {
		return rows, total
	}
	if vinchinLooksLikeRow(m) {
		return []any{m}, 1
	}
	if rows, total := vinchinNamedRows(m, depth); len(rows) > 0 {
		return rows, total
	}
	total := vinchinTotal(m)
	var empty []any
	emptyTotal := 0
	keys := []string{"rows", "list", "records", "items", "values", "history", "historyJobs", "jobHistory", "jobs", "results", "content", "data", "result", "payload", "response", "body", "page", "pagination"}
	seen := map[string]bool{}
	for _, k := range keys {
		seen[k] = true
		child, exists := m[k]
		if !exists {
			continue
		}
		rows, childTotal := vinchinBatchDepth(child, depth+1)
		if len(rows) > 0 {
			if total == 0 {
				total = childTotal
			}
			return rows, total
		}
		if rows != nil && empty == nil {
			empty, emptyTotal = rows, childTotal
		}
	}
	// Some releases rename the list key. Inspect remaining object members in
	// stable order, but only accept arrays/maps that look like job rows.
	var rest []string
	for k := range m {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		rows, childTotal := vinchinBatchDepth(m[k], depth+1)
		if len(rows) > 0 && vinchinRowsLookLikeJobs(rows) {
			if total == 0 {
				total = childTotal
			}
			return rows, total
		}
		if rows != nil && empty == nil {
			empty, emptyTotal = rows, childTotal
		}
	}
	if empty != nil {
		if total == 0 {
			total = emptyTotal
		}
		return empty, total
	}
	return nil, total
}

func vinchinColumnarRows(m map[string]any) ([]any, int) {
	columns := map[string][]any{}
	width := 0
	for key, value := range m {
		column, ok := value.([]any)
		if !ok || len(column) == 0 {
			continue
		}
		columns[key] = column
		if len(column) > width {
			width = len(column)
		}
	}
	if width == 0 {
		return nil, 0
	}
	rows := make([]any, width)
	for i := range rows {
		row := make(map[string]any, len(columns))
		for key, column := range columns {
			if i < len(column) {
				row[key] = column[i]
			}
		}
		rows[i] = row
	}
	if !vinchinRowsLookLikeJobs(rows) {
		return nil, 0
	}
	return rows, len(rows)
}

// vinchinNamedRows handles an object keyed by job name. A few builds return
// history as {"Nightly backup": {"status": ..., "endTime": ...}} instead
// of repeating the job name in every child object. Only children that also
// contain a status or time field are accepted, so ordinary metadata objects
// are not mistaken for jobs.
func vinchinNamedRows(m map[string]any, depth int) ([]any, int) {
	var keys []string
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var rows []any
	for _, key := range keys {
		value := m[key]
		switch child := value.(type) {
		case map[string]any:
			row := make(map[string]any, len(child)+1)
			for childKey, childValue := range child {
				row[childKey] = childValue
			}
			if !vinchinHasJobField(row) {
				row["job_name"] = key
			}
			if vinchinLooksLikeRow(row) {
				rows = append(rows, row)
			}
		case string:
			embedded, ok := vinchinEmbeddedJSON(child)
			if !ok {
				continue
			}
			batch, _ := vinchinBatchDepth(embedded, depth+1)
			rows = append(rows, batch...)
		}
	}
	if len(rows) == 0 || !vinchinRowsLookLikeJobs(rows) {
		return nil, 0
	}
	return rows, len(rows)
}

func vinchinHasJobField(m map[string]any) bool {
	for _, key := range []string{"job_name", "jobName", "jobname", "job_name_value", "jobNameValue", "task_name", "taskName", "backup_job_name", "backupJobName", "project_name", "projectName", "displayName", "job_title", "jobTitle", "title", "name"} {
		if _, ok := m[key]; ok {
			return true
		}
	}
	return false
}

// vinchinEmbeddedJSON unwraps a JSON value which the console returned as a
// string. The outer response is already decoded by call(), so this is needed
// for responses such as {"title":"...","values":"[{\\"jobName\\":...}]"}.
// Besides the normal JSON-string form, accept the harmless wrappers commonly
// added by web middleware: a UTF-8 BOM, an XSSI/JSONP prefix, HTML escaping,
// URL escaping, and a base64 value whose decoded payload is JSON. Each
// transformation is bounded and only accepted when the result parses as JSON.
func vinchinEmbeddedJSON(text string) (any, bool) {
	candidate := strings.TrimSpace(text)
	for layer := 0; layer < 6 && candidate != ""; layer++ {
		candidate = vinchinTrimJSONPrefix(candidate)
		if candidate == "" {
			return nil, false
		}

		var decoded any
		if err := json.Unmarshal([]byte(candidate), &decoded); err == nil {
			if s, ok := decoded.(string); ok {
				next := strings.TrimSpace(s)
				if next == candidate {
					return nil, false
				}
				candidate = next
				continue
			}
			return decoded, true
		}

		// Some proxy versions return the JSON after HTML or URL escaping.
		// Do not unescape a valid JSON value above: that would alter job names
		// containing entities such as '&amp;'.
		if strings.Contains(candidate, "&") {
			if next := html.UnescapeString(candidate); next != candidate {
				candidate = next
				continue
			}
		}
		if strings.Contains(candidate, "%") {
			if next, err := url.QueryUnescape(candidate); err == nil && next != candidate && vinchinJSONish(next) {
				candidate = next
				continue
			}
		}

		// A string encoded once more may arrive without the outer quote, for
		// example {\\"jobName\\":\\"DAILY\\"}. Treat it as a quoted JSON
		// string, never as an unrestricted backslash replacement.
		if next, ok := vinchinQuotedJSON(candidate); ok {
			candidate = next
			continue
		}
		if next, ok := vinchinJSONFragment(candidate); ok {
			candidate = next
			continue
		}
		if next, ok := vinchinBase64JSON(candidate); ok {
			candidate = next
			continue
		}
		return nil, false
	}
	return nil, false
}

func vinchinTrimJSONPrefix(text string) string {
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	for _, prefix := range []string{
		")]}',", ")]}'\n", "while(1);", "for(;;);",
	} {
		if strings.HasPrefix(text, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(text, prefix))
		}
	}
	return text
}

func vinchinJSONish(text string) bool {
	text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
	return strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") || strings.HasPrefix(text, "\"")
}

func vinchinQuotedJSON(text string) (string, bool) {
	if !strings.Contains(text, `\`) {
		return "", false
	}
	quoted := `"` + text + `"`
	var decoded string
	if err := json.Unmarshal([]byte(quoted), &decoded); err != nil {
		return "", false
	}
	decoded = strings.TrimSpace(decoded)
	if !vinchinJSONish(decoded) {
		return "", false
	}
	return decoded, decoded != text
}

func vinchinJSONFragment(text string) (string, bool) {
	text = strings.TrimSpace(text)
	start := strings.IndexAny(text, "[{")
	if start < 0 {
		return "", false
	}
	end := strings.LastIndexAny(text, "]}")
	if end <= start {
		return "", false
	}
	fragment := strings.TrimSpace(text[start : end+1])
	var decoded any
	if err := json.Unmarshal([]byte(fragment), &decoded); err != nil {
		return "", false
	}
	return fragment, true
}

func vinchinBase64JSON(text string) (string, bool) {
	text = strings.TrimSpace(text)
	if len(text) < 8 {
		return "", false
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		decoded, err := encoding.DecodeString(text)
		if err != nil || !vinchinJSONish(string(decoded)) {
			continue
		}
		return strings.TrimSpace(string(decoded)), true
	}
	return "", false
}

func vinchinTotal(m map[string]any) int {
	for _, k := range []string{"total", "count", "totalCount", "totalRows", "recordsTotal"} {
		switch n := m[k].(type) {
		case float64:
			if n >= 0 {
				return int(n)
			}
		case json.Number:
			if i, err := strconv.Atoi(string(n)); err == nil && i >= 0 {
				return i
			}
		case string:
			if i, err := strconv.Atoi(strings.TrimSpace(n)); err == nil && i >= 0 {
				return i
			}
		}
	}
	return 0
}

func vinchinLooksLikeRow(m map[string]any) bool {
	if !vinchinHasJobField(m) {
		// A few responses put the whole row below job/task/detail. Keep this
		// check deliberately shallow: the normal batch walker handles the
		// actual envelope and this predicate is only a shape guard.
		for _, key := range []string{"job", "task", "detail", "details", "result", "data"} {
			if child, ok := m[key].(map[string]any); ok && vinchinLooksLikeRow(child) {
				return true
			}
		}
		return false
	}
	for _, k := range []string{
		"job_status", "jobStatus", "job_status_value", "jobStatusValue", "job_state", "jobState",
		"backup_status", "backupStatus", "run_status", "runStatus", "execute_status", "executeStatus",
		"executionStatus", "status_name", "statusName", "result_status", "resultStatus", "status", "state",
		"result", "message", "resultMessage", "error", "reason", "finish_time", "finishTime", "finish_date",
		"finishDate", "end_time", "endTime", "end_date", "endDate", "complete_time", "completeTime",
		"completion_time", "completionTime", "start_time", "startTime", "start_date", "startDate",
		"create_time", "createTime",
	} {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func vinchinRowsLookLikeJobs(rows []any) bool {
	for _, row := range rows {
		if m, ok := row.(map[string]any); ok && vinchinLooksLikeRow(m) {
			return true
		}
	}
	return false
}

// vinchinShape reports only keys, nesting and array lengths. It is safe to
// place in the operator-facing error and never includes job names/passwords.
func vinchinShape(v any) string {
	var shape func(any, int) string
	shape = func(x any, depth int) string {
		if depth > 3 {
			return "…"
		}
		switch y := x.(type) {
		case []any:
			if len(y) == 0 {
				return "[]"
			}
			if m, ok := y[0].(map[string]any); ok {
				return fmt.Sprintf("[%d]row{%s}", len(y), strings.Join(vinchinKeys(m), ","))
			}
			return fmt.Sprintf("[%d]", len(y))
		case map[string]any:
			parts := make([]string, 0, len(y))
			for _, k := range vinchinKeys(y) {
				parts = append(parts, k+":"+shape(y[k], depth+1))
				if len(parts) >= 12 {
					parts = append(parts, "…")
					break
				}
			}
			return "{" + strings.Join(parts, ",") + "}"
		case string:
			s := strings.TrimSpace(y)
			if s == "" {
				return "string(empty)"
			}
			if embedded, ok := vinchinEmbeddedJSON(s); ok {
				return fmt.Sprintf("string(json:%s)", shape(embedded, depth+1))
			}
			return fmt.Sprintf("string(len=%d)", len(s))
		default:
			return fmt.Sprintf("%T", x)
		}
	}
	return shape(v, 0)
}

func vinchinKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// vinchinSelfTest — встроенная проверка протокола (для тестов и отладки):
// подпись расшифровывается обратно в отсортированный JSON.
func vinchinSelfTest() error {
	p := vinchinSign(map[string]any{"b": 2, "a": "тест", "timestamp": 1700000000000})
	sig, _ := p["sign"].(string)
	if sig == "" {
		return errors.New("подпись не построена")
	}
	enc, err := hex.DecodeString(sig)
	if err != nil {
		return err
	}
	open, err := vinchinAESOpen(enc)
	if err != nil {
		return err
	}
	want := `{"a":"тест","b":2,"timestamp":1700000000000}`
	if string(open) != want {
		return errors.New("подпись: " + string(open) + " вместо " + want)
	}
	return nil
}

// vinSnippet — первые печатные байты ответа для диагностической ошибки
// «ответ не JSON» (по образцу клиента GLPI backupinfo): HTML-страница видна
// сразу — «<!DOCTYPE html>…» значит адрес ведёт на веб-интерфейс, а не API.
func vinSnippet(b []byte) string {
	n := 0
	for i, c := range b {
		if c < 0x20 && c != '\t' || c > 0x7e {
			b[i] = ' '
		}
		if n++; n > 100 {
			return strings.TrimSpace(string(b[:i+1])) + "…"
		}
	}
	return strings.TrimSpace(string(b))
}
