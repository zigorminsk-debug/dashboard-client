package agent

// Позвать администратора (1.0.49, пункт 6 плана).
//
// На каждом компьютере с агентом служба слушает 127.0.0.1 (порты
// 12787…12796, первый свободный) и показывает крошечную страницу. Пользователь
// нажимает общий ярлык «Позвать администратора» (shortcuts.go) — запускается
// NetMonitorAgent.exe assist: он снимает экран в сеансе пользователя, отдаёт
// снимок службе под одноразовым номером (nonce) и открывает страницу в
// браузере. Пользователь пишет текст, заявка уходит в очередь (assist.json) и
// покидает компьютер со следующим отчётом: служба будит цикл отчётов (Wake),
// так что обычно это секунды. В Zentrix CSL заявка становится тревогой
// «предупреждение» с инцидентом (internal/admin/calls.go), уходит в Telegram;
// если 15 минут никто не отреагировал — приходит напоминание.
//
// Приёмник доступен только с самого компьютера (127.0.0.1). Любая локальная
// программа теоретически может подать заявку, поэтому запросы ограничены
// (одна заявка в 3 минуты, текст ≤500 знаков, снимок ≤600 КБ), всё очищается
// с двух сторон, а повторы отличает одноразовый номер. Снимки хранятся в
// памяти службы до доставки и на сервере до закрытия заявки.
//
// Логика без платформенных вызовов — здесь; снимок экрана и запуск —
// assist_windows.go (в других системах заглушки assist_other.go).

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

//go:embed assist.html
var assistHTML []byte

const (
	assistPortFrom   = 12787 // первый свободный из 12787…12796
	assistPortTo     = 12796
	assistPingBody   = "Zentrix CSL assist"
	assistTextMax    = 500       // знаков в тексте заявки
	assistShotMax    = 600 << 10 // base64 снимка в заявке
	assistShotJPEG   = 440 << 10 // JPEG до кодирования в base64
	assistStageMax   = 700 << 10 // тело POST /stage
	assistStageKeep  = 15 * time.Minute
	assistPendingMax = 8          // одновременных снимков (каждый запуск ярлыка)
	assistQueueMax   = 10         // заявок в очереди
	assistQueueBytes = 1500 << 10 // суммарный объём снимков в очереди
	assistCooldown   = 3 * time.Minute
	assistDoneMax    = 32
	assistHeader     = "X-ZentrixCSL-Assist"
)

var assistNonceRe = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// Assist: приёмник заявок в службе и очередь непереданных заявок.
type Assist struct {
	dir  string
	Wake chan struct{}

	// onAbort stops a running remote support session when the user on the
	// machine asks to end remote control (1.0.67, help.go). Set after
	// construction; nil when the agent has no help manager.
	onAbort func()

	// rustDeskID: RustDesk ID этого компьютера из последнего сбора —
	// вставляется в заявку, чтобы администратор подключился к клиенту
	// кликом по номеру (1.0.99). Set after construction (agent.go).
	rustDeskID func() string

	// help: the remote support session manager (help.go, 1.0.67). The
	// user-session worker (NetMonitorAgent.exe help) registers and polls here.
	help *helpManager

	mu       sync.Mutex
	ln       net.Listener // nil — не удалось занять ни один порт
	port     int
	pending  map[string]*assistPending // nonce → снимок, ждущий текста
	done     map[string]time.Time      // nonce → заявка уже отправлена
	queue    []report.AssistCall       // не принято Zentrix CSL
	lastCall time.Time
	// lastCallSid: сеанс, из которого позвали последний раз (1.0.81). Воркер
	// удалённого управления запускается в этом сеансе — у позвавшего.
	lastCallSid uint32
	now         func() time.Time
}

// lastCallSession returns the session of the user who called last (0 when
// unknown — the page was opened without the launcher, or no calls yet).
func (a *Assist) lastCallSession() uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lastCallSid
}

type assistPending struct {
	At   time.Time
	User string
	Shot string // base64 JPEG
	W, H int
	Sid  uint32 // сеанс запускача (1.0.81): где позвал — там и управление
}

func newAssist(dir string) *Assist {
	a := &Assist{dir: dir, Wake: make(chan struct{}, 1), pending: map[string]*assistPending{},
		done: map[string]time.Time{}, now: time.Now}
	a.load()
	return a
}

// load читает assist.json: заявки, которые не успели уйти до перезапуска.
func (a *Assist) load() {
	b, err := os.ReadFile(a.path())
	if err != nil {
		return
	}
	var st struct {
		Unsent []report.AssistCall `json:"unsent"`
	}
	if json.Unmarshal(b, &st) != nil {
		return
	}
	for _, c := range st.Unsent {
		if assistNonceRe.MatchString(c.Nonce) {
			a.queue = append(a.queue, c)
		}
	}
}

func (a *Assist) path() string { return a.dir + string(os.PathSeparator) + "assist.json" }

func (a *Assist) saveLocked() {
	st := struct {
		Unsent []report.AssistCall `json:"unsent"`
	}{a.queue}
	if b, err := json.Marshal(&st); err == nil {
		writeFileAtomic(a.path(), b, 0o600)
	}
}

// Loop запускает приёмник на первом свободном порту из assistPortFrom…To и
// служит до остановки. Раз в минуту устаревшие снимки выбрасываются.
func (a *Assist) Loop(stop <-chan struct{}) {
	for port := assistPortFrom; port <= assistPortTo; port++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			a.mu.Lock()
			a.ln, a.port = ln, port
			a.mu.Unlock()
			break
		}
	}
	if a.ln == nil {
		log.Printf("Позвать администратора: ни один порт %d…%d не занят — приёмник не запущен", assistPortFrom, assistPortTo)
		<-stop
		return
	}
	log.Printf("Позвать администратора: страница заявок на http://127.0.0.1:%d/", a.port)
	srv := &http.Server{Handler: a, ReadHeaderTimeout: 10 * time.Second,
		ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(a.ln)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-stop:
			srv.Close()
			a.ln.Close()
			return
		case <-t.C:
			a.mu.Lock()
			a.pruneLocked(a.now())
			a.mu.Unlock()
		}
	}
}

// pruneLocked выбрасывает снимки, которых никто не отправил за assistStageKeep.
func (a *Assist) pruneLocked(now time.Time) {
	for n, p := range a.pending {
		if now.Sub(p.At) > assistStageKeep {
			delete(a.pending, n)
		}
	}
	for n, t := range a.done {
		if now.Sub(t) > 24*time.Hour {
			delete(a.done, n)
		}
	}
}

func (a *Assist) portLocked() int { return a.port }

func (a *Assist) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	host := fmt.Sprintf("127.0.0.1:%d", a.portLocked())
	if r.Host != host && r.Host != "localhost:"+fmt.Sprintf("%d", a.portLocked()) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method == "POST" {
		if r.Header.Get(assistHeader) != "1" {
			consoleJSON(w, 403, map[string]string{"error": "запрос не со страницы заявки"})
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
			consoleJSON(w, 403, map[string]string{"error": "запрос с другого сайта"})
			return
		}
	} else if r.Method != "GET" {
		consoleJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /ping":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, assistPingBody+" "+version.Version)
	case "GET /":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		w.Write(assistHTML)
	case "GET /info":
		n := r.URL.Query().Get("n")
		a.mu.Lock()
		p := a.pending[n]
		a.mu.Unlock()
		out := map[string]interface{}{"shot": false, "wait": assistStageKeep.Seconds()}
		if p != nil {
			out["shot"] = p.Shot != ""
			out["at"] = p.At.Format("15:04")
		}
		consoleJSON(w, 200, out)
	case "POST /stage":
		a.apiStage(w, r)
	case "POST /call":
		a.apiCall(w, r)
	case "POST /abort":
		// the user stops a remote support session (1.0.67): the help
		// manager marks it aborted; the agent stops sending the screen and
		// the server closes the session when it sees Aborted.
		if a.onAbort != nil {
			a.onAbort()
		}
		consoleJSON(w, 200, map[string]string{"ok": "remote control stopped"})
	case "POST /help/register":
		// the user-session worker registers (1.0.67, help.go)
		var req struct {
			Sid string `json:"sid"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Sid == "" {
			consoleJSON(w, 400, map[string]string{"error": "некорректный sid"})
			return
		}
		if a.help == nil || !a.help.workerRegister(req.Sid) {
			consoleJSON(w, 409, map[string]string{"error": "сессия помощи уже завершена"})
			return
		}
		consoleJSON(w, 200, map[string]bool{"ok": true})
	case "GET /help/poll":
		// the worker asks what to do next: capture, inputs, stop, clipboard
		sid := r.URL.Query().Get("sid")
		if a.help == nil || sid == "" {
			consoleJSON(w, 200, map[string]interface{}{"stop": true})
			return
		}
		capture, inputs, stop, clipSet, clipGet := a.help.workerPoll(sid)
		consoleJSON(w, 200, map[string]interface{}{"capture": capture, "inputs": inputs, "stop": stop, "clipSet": clipSet, "clipGet": clipGet})
	case "POST /help/frame":
		// the worker pushes a captured screen frame
		var f struct {
			Sid    string `json:"sid"`
			Screen string `json:"screen"`
			W      int    `json:"w"`
			H      int    `json:"h"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 5<<20)).Decode(&f); err != nil || f.Sid == "" {
			consoleJSON(w, 400, map[string]string{"error": "некорректный кадр"})
			return
		}
		if a.help != nil {
			a.help.workerFrame(f.Sid, f.Screen, f.W, f.H)
		}
		consoleJSON(w, 200, map[string]bool{"ok": true})
	case "POST /help/err":
		// the worker reports a capture/push problem — the panel shows it
		var e struct {
			Sid string `json:"sid"`
			Err string `json:"err"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&e); err != nil || e.Sid == "" || strings.TrimSpace(e.Err) == "" {
			consoleJSON(w, 400, map[string]string{"error": "некорректная ошибка"})
			return
		}
		if a.help != nil {
			a.help.workerFail(e.Sid, e.Err)
		}
		consoleJSON(w, 200, map[string]bool{"ok": true})
	case "POST /help/clipboard":
		// the worker sends back the clipboard text it read
		var c struct {
			Sid  string `json:"sid"`
			Text string `json:"text"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&c); err != nil || c.Sid == "" {
			consoleJSON(w, 400, map[string]string{"error": "некорректный буфет обмена"})
			return
		}
		if a.help != nil {
			a.help.workerClipboard(c.Sid, c.Text)
		}
		consoleJSON(w, 200, map[string]bool{"ok": true})
	default:
		http.NotFound(w, r)
	}
}

// stageSessions: the live session list used to verify a staged (sid, user)
// pair. A var so tests can stub it; on non-Windows it reports ok=false and
// the check is skipped (the launch path still fails closed).
var stageSessions = winapi.Sessions

// stagePairOK reports whether session sid really belongs to user. The SID can
// be reused by Windows after logoff, and a forged pair must not become a call
// the administrator can connect to.
func stagePairOK(ss []winapi.Session, sid uint32, user string) bool {
	user = strings.TrimSpace(user)
	if user == "" || sid == 0 {
		return false
	}
	for _, s := range ss {
		if s.ID == sid {
			return strings.EqualFold(strings.TrimSpace(s.User), user)
		}
	}
	return false
}

// apiStage принимает снимок от запускача (NetMonitorAgent.exe assist).
func (a *Assist) apiStage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Nonce, User, Shot string
		W, H              int
		Sid               uint32
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, assistStageMax+1)).Decode(&req); err != nil {
		consoleJSON(w, 400, map[string]string{"error": "не удалось прочитать запрос"})
		return
	}
	req.Nonce, req.User = strings.TrimSpace(req.Nonce), sanitizeCallText(req.User)
	if !assistNonceRe.MatchString(req.Nonce) {
		consoleJSON(w, 400, map[string]string{"error": "неверный номер заявки"})
		return
	}
	if len(req.Shot) > assistShotMax || len(req.User) > 120 || req.W < 0 || req.H < 0 || req.W > 20000 || req.H > 20000 {
		consoleJSON(w, 400, map[string]string{"error": "снимок слишком большой"})
		return
	}
	if req.Shot != "" && !assistShotOK(req.Shot) {
		consoleJSON(w, 400, map[string]string{"error": "снимок не распознан"})
		return
	}
	// The staged pair must match the live session list (fresh WTS data): a
	// forged or stale pair never becomes a call. Launchers without a session
	// (sid=0, old build) pass — helpStart refuses calls without a user.
	if req.Sid != 0 && req.User != "" {
		if ss, ok := stageSessions(); ok && !stagePairOK(ss, req.Sid, req.User) {
			consoleJSON(w, 400, map[string]string{"error": "сеанс запускача не найден или не совпадает с пользователем"})
			return
		}
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(now)
	if len(a.pending) >= assistPendingMax {
		// самый старый снимок выбрасывается
		var oldest string
		var ot time.Time
		for n, p := range a.pending {
			if oldest == "" || p.At.Before(ot) {
				oldest, ot = n, p.At
			}
		}
		delete(a.pending, oldest)
	}
	a.pending[req.Nonce] = &assistPending{At: now, User: req.User, Shot: req.Shot, W: req.W, H: req.H, Sid: req.Sid}
	consoleJSON(w, 200, map[string]bool{"ok": true})
}

// assistShotOK: в заявке лежит base64 JPEG (проверяются знаки начала и конца).
func assistShotOK(b64 string) bool {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) < 4 {
		return false
	}
	return b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff // начало JPEG
}

// apiCall принимает заявку со страницы: текст, телефон (+ снимок из /stage,
// если ещё жив) и ставит её в очередь отчёта. Телефон обязателен (1.0.65):
// без него администратору не с кем связаться, страница получит ошибку.
func (a *Assist) apiCall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Nonce, Text, Phone string
		Attach             bool
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, assistTextMax*4+4096)).Decode(&req); err != nil {
		consoleJSON(w, 400, map[string]string{"error": "не удалось прочитать запрос"})
		return
	}
	req.Nonce = strings.TrimSpace(req.Nonce)
	if !assistNonceRe.MatchString(req.Nonce) {
		consoleJSON(w, 400, map[string]string{"error": "неверный номер заявки"})
		return
	}
	text := sanitizeCallMessage(req.Text)
	phone := report.NormalizePhone(req.Phone)
	if phone == "" {
		consoleJSON(w, 400, map[string]string{"error": "Укажите телефон для связи — без него заявку отправить нельзя. Например: 29 123-45-67 или +375 29 123-45-67."})
		return
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneLocked(now)
	if t := a.done[req.Nonce]; !t.IsZero() {
		consoleJSON(w, 409, map[string]string{"error": "эта заявка уже отправлена в " + t.Format("15:04")})
		return
	}
	if text == "" {
		consoleJSON(w, 400, map[string]string{"error": "опишите, что случилось (текст пуст)"})
		return
	}
	if !a.lastCall.IsZero() && now.Sub(a.lastCall) < assistCooldown {
		rest := (assistCooldown - now.Sub(a.lastCall) + 30*time.Second).Round(time.Minute)
		consoleJSON(w, 429, map[string]string{"error": fmt.Sprintf(
			"Заявка уже отправлена в %s. Ожидайте ответа администратора; повторно позвать можно через %s.",
			a.lastCall.Format("15:04"), rest)})
		return
	}
	p := a.pending[req.Nonce]
	shot, sw, sh, who := "", 0, 0, ""
	if p != nil {
		who = p.User
		a.lastCallSid = p.Sid // сеанс позвавшего (1.0.81)
		if req.Attach && p.Shot != "" {
			shot, sw, sh = p.Shot, p.W, p.H
		}
		delete(a.pending, req.Nonce)
	}
	// страницу могли открыть без запускача (или окно снимка устарело) —
	// тогда заявку принимаем без снимка
	call := report.AssistCall{Time: now, User: who, Phone: phone, Text: text, Shot: shot, ShotW: sw, ShotH: sh, Nonce: req.Nonce}
	if p != nil {
		call.SessionID = p.Sid
	}
	if a.rustDeskID != nil {
		// цифры и до 16 знаков — валидный ID для ссылки rustdesk://
		call.RustDeskID = strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, a.rustDeskID())
		if len(call.RustDeskID) > 16 {
			call.RustDeskID = call.RustDeskID[:16]
		}
	}
	a.queue = append(a.queue, call)
	a.trimQueueLocked()
	a.done[req.Nonce] = now
	a.lastCall = now
	a.saveLocked()
	select {
	case a.Wake <- struct{}{}:
	default:
	}
	consoleJSON(w, 200, map[string]interface{}{"ok": true, "at": now.Format("15:04"), "phone": phone})
}

// trimQueueLocked держит очередь в границах: число заявок и суммарный объём
// снимков. Лишние снимки выбрасываются с конца (старые), текст остаётся.
func (a *Assist) trimQueueLocked() {
	if len(a.queue) > assistQueueMax {
		a.queue = append([]report.AssistCall{}, a.queue[len(a.queue)-assistQueueMax:]...)
	}
	total := 0
	for i := len(a.queue) - 1; i >= 0; i-- {
		total += len(a.queue[i].Shot)
	}
	for i := 0; i < len(a.queue) && total > assistQueueBytes; i++ {
		if a.queue[i].Shot != "" {
			total -= len(a.queue[i].Shot)
			a.queue[i].Shot = ""
		}
	}
}

// attach прикладывает непереданные заявки к отчёту (как logons.go).
func (a *Assist) attach(rep *report.Report) {
	a.mu.Lock()
	if len(a.queue) == 0 {
		a.mu.Unlock()
		return
	}
	rep.Calls = append([]report.AssistCall{}, a.queue...)
	a.mu.Unlock()
}

// sent: сервер принял отчёт — очередь пуста.
func (a *Assist) sent() {
	a.mu.Lock()
	if len(a.queue) > 0 {
		a.queue = nil
		a.saveLocked()
		log.Printf("Позвать администратора: заявки доставлены в Zentrix CSL")
	}
	a.mu.Unlock()
}

// sanitizeCallText оставляет печатные знаки в одну строку (текст заявки —
// отдельно, там переводы строк остаются).
func sanitizeCallText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\t' || r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(strings.Join(strings.Fields(b.String()), " "))
}

// sanitizeCallMessage очищает текст заявки: переводы строк сохраняются,
// прочие управляющие знаки исчезают, длина ограничена assistTextMax знаками.
func sanitizeCallMessage(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r':
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
				b.WriteRune('\n')
			}
		case r == '\t' || r >= 0x20 && r != 0x7f:
			b.WriteRune(r)
		}
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSpace(b.String()), "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if line != "" {
			lines = append(lines, line)
		}
	}
	out := strings.Join(lines, "\n")
	r := []rune(out)
	if len(r) > assistTextMax {
		out = strings.TrimSpace(string(r[:assistTextMax])) + "…"
	}
	return out
}

// ---------------------------------------------------------------- launcher

// stage payload must include the launcher's actual session ID.
type assistStage struct {
	Nonce, User, Shot string
	W, H              int
	Sid               uint32
}

func newAssistStage(nonce, user, shot string, w, h int, sid uint32) assistStage {
	return assistStage{Nonce: nonce, User: user, Shot: shot, W: w, H: h, Sid: sid}
}

// RunAssist — «NetMonitorAgent.exe assist»: запускается ярлыком «Позвать
// администратора» в сеансе пользователя (без прав администратора). Снимает
// экран, передаёт снимок службе, открывает страницу заявки в браузере.
// alert показывает ошибку по-человечески (MessageBox в Windows).
func RunAssist(out io.Writer, alert func(title, text string)) error {
	fail := func(e error) error {
		msg := e.Error()
		log.Printf("Позвать администратора: %v", e)
		if alert != nil {
			alert("Позвать администратора", msg)
		}
		return e
	}
	port, err := assistFindService()
	if err != nil {
		return fail(errors.New("Служба Zentrix CSL не отвечает на этом компьютере. " +
			"Проверьте, что служба «Zentrix CSL Agent» запущена (services.msc), и попробуйте ещё раз. (" + err.Error() + ")"))
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	nonce := make([]byte, 8)
	rand.Read(nonce)
	n := hex.EncodeToString(nonce)
	who := ""
	if u, err := user.Current(); err == nil {
		who = sanitizeCallText(u.Username)
	}
	shot, w, h := "", 0, 0
	if img, err := captureScreen(); err == nil && img != nil {
		if jpg, err := assistJpeg(img); err == nil {
			shot = base64.StdEncoding.EncodeToString(jpg)
			w, h = img.Bounds().Dx(), img.Bounds().Dy()
		} else {
			log.Printf("Позвать администратора: снимок не сжат: %v", err)
		}
	} else if err != nil {
		log.Printf("Позвать администратора: без снимка экрана: %v", err)
	}
	st := newAssistStage(n, who, shot, w, h, winapi.ProcessIdToSessionId(uint32(os.Getpid())))
	if err := assistPost(base+"/stage", st); err != nil {
		return fail(errors.New("Служба Zentrix CSL не приняла заявку: " + err.Error()))
	}
	url := base + "/?n=" + n
	if err := openAssistURL(url); err != nil {
		if out != nil {
			fmt.Fprintf(out, "Откройте в браузере этого компьютера:\n  %s\n", url)
		} else {
			return fail(errors.New("Браузер не открылся. Откройте вручную: " + url))
		}
	}
	return nil
}

// assistFindService ищет приёмник службы на 127.0.0.1 (порты из диапазона).
func assistFindService() (int, error) {
	cl := &http.Client{Timeout: 400 * time.Millisecond}
	for port := assistPortFrom; port <= assistPortTo; port++ {
		resp, err := cl.Get(fmt.Sprintf("http://127.0.0.1:%d/ping", port))
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		resp.Body.Close()
		if strings.HasPrefix(string(b), assistPingBody) {
			return port, nil
		}
	}
	return 0, errors.New("порты 12787-12796 не ответили")
}

// assistPost отправляет JSON в приёмник службы (короткий таймаут: локально).
func assistPost(url string, payload interface{}) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest("POST", url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(assistHeader, "1")
	cl := &http.Client{Timeout: 5 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 500))
		if msg := assistErrText(b); msg != "" {
			return fmt.Errorf("код %d: %s", resp.StatusCode, msg)
		}
		return fmt.Errorf("код %d", resp.StatusCode)
	}
	return nil
}

// assistErrText pulls the human message out of the service's JSON error body.
func assistErrText(b []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(b, &e) == nil && e.Error != "" {
		return e.Error
	}
	return strings.TrimSpace(string(b))
}

func openAssistURL(u string) error { return winapi.OpenURL(u) }

// ---------------------------------------------------------------- снимок

// assistJpeg сжимает снимок: экран крупнее 1600 по ширине уменьшается
// (усреднение блоков), затем JPEG; если вышло больше assistShotJPEG —
// качество снижается.
func assistJpeg(img image.Image) ([]byte, error) {
	src := img
	if img.Bounds().Dx() > 1600 {
		src = downscaleImg(img, 1600)
	}
	var last []byte
	for _, q := range []int{70, 50, 35} {
		var buf bytes.Buffer
		if err := jpeg.Encode(&buf, src, &jpeg.Options{Quality: q}); err != nil {
			return nil, err
		}
		last = buf.Bytes()
		if len(last) <= assistShotJPEG {
			return last, nil
		}
	}
	return last, nil
}

// downscaleImg уменьшает картинку по ширине до maxW усреднением блоков
// (целочисленный «box filter», только стандартная библиотека).
func downscaleImg(img image.Image, maxW int) *image.RGBA {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= maxW || w == 0 {
		return toRGBA(img)
	}
	tw := maxW
	th := h * tw / w
	if th < 1 {
		th = 1
	}
	out := image.NewRGBA(image.Rect(0, 0, tw, th))
	sx, sy := w/tw, h/th
	if sx < 1 {
		sx = 1
	}
	if sy < 1 {
		sy = 1
	}
	for y := 0; y < th; y++ {
		for x := 0; x < tw; x++ {
			var rs, gs, bs, ns int
			for yy := y * sy; yy < minInt((y+1)*sy, h); yy++ {
				for xx := x * sx; xx < minInt((x+1)*sx, w); xx++ {
					c := img.At(b.Min.X+xx, b.Min.Y+yy)
					r, g, bl, _ := c.RGBA()
					rs += int(r >> 8)
					gs += int(g >> 8)
					bs += int(bl >> 8)
					ns++
				}
			}
			if ns == 0 {
				ns = 1
			}
			out.SetRGBA(x, y, color.RGBA{uint8(rs / ns), uint8(gs / ns), uint8(bs / ns), 255})
		}
	}
	return out
}

func toRGBA(img image.Image) *image.RGBA {
	if r, ok := img.(*image.RGBA); ok {
		return r
	}
	b := img.Bounds()
	out := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			out.Set(x, y, img.At(x, y))
		}
	}
	return out
}
