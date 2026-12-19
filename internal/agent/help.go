package agent

// Remote support session «help me please» (1.0.67). When the administrator
// connects to a computer from the «Help me please» panel, the server sends a
// HelpReply with every report (screen request, mouse/keyboard events, a
// terminal line, a chat message, or the end of the session). This file is the
// agent half: it keeps the session state, launches the user-session worker
// that actually captures the screen and injects the input (the service runs in
// session 0, where GDI and SendInput cannot reach the user's desktop), runs
// the terminal line, shows the chat and builds the HelpReport sent back.
//
// The channel is the agent's existing report connection to Zentrix CSL: the
// same pinned TLS channel as the reports and commands — no extra ports, no
// third-party software. Consent is the user's «Позвать администратора» call:
// while the call is active the administrator may connect; the user can abort
// at any time (the local button) and the agent stops the stream.

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

const (
	helpScreenMaxW  = 1600                   // screen frame width cap (matches assistJpeg)
	helpTermOutMax  = 8000                   // terminal output cap (chars)
	helpTermTimeout = 30 * time.Second       // terminal command timeout
	helpWorkerPoll  = 700 * time.Millisecond // worker poll interval
	helpClipMax     = 16000                  // clipboard text cap (chars)
	helpWorkerDead  = 5 * time.Second        // relaunch the worker when it is silent this long
	helpAskTextMax  = 300                    // consent question text cap (chars)
)

// helpManager keeps the state of the running session and turns a server reply
// into the report the agent sends back. It is safe for the reporting loop. The
// worker (help_worker.go) is the process in the user's session that does the
// actual screen capture and input injection; this manager relays to it over
// the local 127.0.0.1 assist endpoint.
type helpManager struct {
	mu   sync.Mutex
	sess *helpSession

	// launch starts the worker process; nil — the real launchWorker in a
	// goroutine. Stubbed in tests so they never spawn a real process.
	launch func(sid string)
	// consent ask (1.0.73) lives on the manager: it works without an active
	// session (that is its purpose). askToken — the question on screen now;
	// askDoneToken — answered (replay guard); askDone/askYes — the answer
	// waiting to go out with the next report.
	askToken     string
	askDoneToken string
	askDone      bool
	askYes       bool
	askSession   uint32
	askUser      string
}

type helpSession struct {
	sid             string
	screenOn        bool
	end             bool
	aborted         bool
	workerStart     bool
	targetUser      string
	targetSessionID uint32
	launching       bool // воркер уже запускается (1.0.81: без двойного запуска)

	// consent ask (1.0.73): the server's HelpAsk (Ask* fields) is shown to the
	// user as a Yes/No box; the answer (askDoneToken/askYes) goes out once.
	askToken     string // token currently being asked (not answered yet)
	askDoneToken string // token already answered (guards replays)
	askDone      bool
	askYes       bool

	pendingInputs []report.InputEvent // inputs from the admin, not yet picked by the worker

	// latest frame from the worker (included in the next report, then cleared)
	frame  string
	frameW int
	frameH int

	termID   string
	termOut  string
	termDone bool

	// clipboard: the admin may read (clipGet) or write (clipSet) the
	// machine's clipboard; clipOut carries the read-back text.
	clipSet string
	clipGet bool
	clipOut string

	// workerSession is the Windows session id the worker was launched in;
	// lastWorkerSeen is the last poll/register/frame from it. The user may
	// log off and another user log in (a new session): the service relaunches
	// the worker when the session changes or the worker goes silent.
	workerSession  uint32
	workerWho      string // пользователь этого сеанса (1.0.82, для диагностики)
	lastWorkerSeen time.Time

	// lastErr (1.0.82): последняя проблема запуска/перезапуска воркера
	// (лимит: раз в минуту) — уходит в отчёт, панель показывает её сразу.
	lastErr   string
	lastErrAt time.Time
}

// formatHelpTermOutput decodes common Russian Windows console code pages,
// preserving valid UTF-8, and avoids cutting a UTF-8 character at the limit.
// Other code pages and mixed encodings on the same line cannot be inferred
// reliably from raw output.
func formatHelpTermOutput(out []byte) string {
	s := strings.TrimRight(string(fixEncoding(out)), "\r\n")
	if len(s) > helpTermOutMax {
		n := helpTermOutMax
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n] + "…"
	}
	return s
}

func newHelpManager() *helpManager {
	return &helpManager{}
}

// active reports whether a session is running — the reporting loop shortens its
// interval while this is true.
func (h *helpManager) active() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sess != nil && !h.sess.end
}

// apply processes the server's reply and returns the HelpReport to send back,
// or nil when there is nothing to send. hr may be nil (no session).
//
// The slow operations (running a terminal line, showing a chat) are done
// outside the lock so the worker's poll/frame endpoints are not blocked for
// the duration of a long command.
func (h *helpManager) apply(hr *report.HelpReply) *report.HelpReport {
	// Fast path: no session at all.
	if hr == nil {
		h.mu.Lock()
		h.sess = nil
		askDone, askYes, askTokenOut := h.askTakeLocked()
		access := h.accessRep(askDone, askYes, askTokenOut)
		h.mu.Unlock()
		if askDone {
			return &report.HelpReport{Active: false, Access: access}
		}
		return nil
	}
	if hr.End || hr.Sid == "" {
		h.mu.Lock()
		h.sess = nil
		askToken := h.askNewLocked(hr.Ask)
		askDone, askYes, askTokenOut := h.askTakeLocked()
		access := h.accessRep(askDone, askYes, askTokenOut)
		h.mu.Unlock()
		if askToken != "" {
			go h.runAsk(askToken, askText(hr.Ask))
		}
		return &report.HelpReport{Active: false, Access: access}
	}

	var runTerm, runTermInput string
	var chat string
	var launchSid string
	var clipSet string
	var clipGet bool
	var askToken string
	h.mu.Lock()
	if h.sess == nil || h.sess.sid != hr.Sid {
		h.sess = &helpSession{sid: hr.Sid, targetUser: hr.TargetUser, targetSessionID: hr.TargetSession}
	} else if hr.TargetUser != "" && h.sess.targetUser != "" && hr.TargetUser != h.sess.targetUser {
		// The server changed the consented user for the same sid (call
		// switched or a reused call id): forget the previous target so the
		// worker cannot keep controlling the old account's desktop.
		h.sess.targetUser, h.sess.targetSessionID = hr.TargetUser, hr.TargetSession
		h.sess.workerStart = false
	}
	h.sess.screenOn = hr.ScreenOn
	if len(hr.Inputs) > 0 {
		h.sess.pendingInputs = append(h.sess.pendingInputs, hr.Inputs...)
	}
	if hr.TermID != "" {
		h.sess.termID = hr.TermID
		runTerm = hr.TermID
		runTermInput = hr.TermInput
	}
	if hr.Chat != "" {
		chat = hr.Chat
	}
	if hr.Clipboard != "" {
		clipSet = hr.Clipboard
	}
	if hr.ClipGet {
		clipGet = true
	}
	if h.sess.screenOn && !h.sess.workerStart {
		h.sess.workerStart = true
		launchSid = h.sess.sid
		h.sess.launching = true
	}
	askToken = h.askNewLocked(hr.Ask)
	h.mu.Unlock()

	// Slow, outside the lock.
	if askToken != "" {
		go h.runAsk(askToken, askText(hr.Ask))
	}
	if runTerm != "" {
		out, done := runHelpCmd(runTermInput)
		h.mu.Lock()
		if h.sess != nil && h.sess.termID == runTerm {
			h.sess.termOut = out
			h.sess.termDone = done
		}
		h.mu.Unlock()
	}
	if chat != "" {
		messageToUsers("0|" + chat)
	}
	// clipboard: the worker does it in the user session (clipboard is per-session)
	if clipGet || clipSet != "" {
		h.mu.Lock()
		h.sess.clipSet = clipSet
		h.sess.clipGet = clipGet
		h.mu.Unlock()
	}
	if launchSid != "" {
		h.doLaunch(launchSid)
	}
	h.ensureWorker()

	h.mu.Lock()
	defer h.mu.Unlock()
	rep := &report.HelpReport{Sid: h.sess.sid, Active: true, Aborted: h.sess.aborted}
	rep.Worker = time.Since(h.sess.lastWorkerSeen) <= 6*time.Second
	rep.WorkerSid = h.sess.workerSession
	rep.WorkerWho = h.sess.workerWho
	rep.WorkerErr = h.sess.lastErr
	if h.sess.screenOn && h.sess.frame != "" {
		rep.Screen = h.sess.frame
		rep.ScreenW = h.sess.frameW
		rep.ScreenH = h.sess.frameH
		h.sess.frame = "" // included once; the next frame replaces it
	}
	if h.sess.termID != "" {
		rep.TermID = h.sess.termID
		rep.TermOut = h.sess.termOut
		rep.TermDone = h.sess.termDone
	}
	if h.sess.clipGet && h.sess.clipOut != "" {
		rep.Clipboard = h.sess.clipOut
		h.sess.clipOut = ""
	}
	if askDone, askYes, askToken := h.askTakeLocked(); askDone {
		rep.Access = h.accessRep(askDone, askYes, askToken)
	}
	return rep
}

// ---- consent ask (1.0.73) ----

// askText returns the question text the agent will show (server-sent, capped;
// an empty server text falls back to the standard wording).
func askText(ask *report.HelpAsk) string {
	t := ""
	if ask != nil {
		t = strings.TrimSpace(ask.Text)
	}
	if t == "" {
		t = "Администратор запрашивает доступ к вашему компьютеру. Разрешить?"
	}
	if r := []rune(t); len(r) > helpAskTextMax {
		t = string(r[:helpAskTextMax])
	}
	return t
}

// askNewLocked accepts a new consent question: returns its token when it must
// be asked now. One question at a time; a repeated or already answered token
// is ignored (the server re-sends the pending ask with every reply).
func (h *helpManager) askNewLocked(ask *report.HelpAsk) string {
	if ask == nil || ask.Token == "" {
		return ""
	}
	if ask.Token == h.askToken || ask.Token == h.askDoneToken || h.askToken != "" {
		return ""
	}
	h.askToken = ask.Token
	return ask.Token
}

// askTakeLocked returns and clears the ready answer (it goes out once).
func (h *helpManager) askTakeLocked() (done, yes bool, token string) {
	if !h.askDone {
		return false, false, ""
	}
	h.askDone = false
	return true, h.askYes, h.askDoneToken
}

// accessRep builds the Access part of the fast-path report.
func (h *helpManager) accessRep(done, yes bool, token string) *report.HelpAccess {
	if !done {
		return nil
	}
	return &report.HelpAccess{Token: token, Yes: yes, SessionID: h.askSession, User: h.askUser}
}

// runAsk shows the Yes/No box to the user (blocking — a goroutine) and stores
// the answer. Only an explicit «Да» or «Нет» counts; the timeout clears the
// pending question so the administrator can ask again (the server expires the
// request itself).
func (h *helpManager) runAsk(token, text string) {
	answered, yes, session, user := askUsersAccess(text)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.askToken == token {
		h.askToken = "" // the box is gone either way
	}
	if !answered {
		return // no answer: the server expires the request; nothing to send
	}
	if h.askDoneToken == token {
		return // already answered
	}
	h.askDoneToken = token
	h.askDone = true
	h.askYes = yes
	h.askSession = session
	h.askUser = user
}

// targetSession resolves the consented user/session without falling back to
// a different user. It also rejects an ID that was reused by another account.
func (h *helpManager) targetSession() (uint32, string) {
	h.mu.Lock()
	if h.sess == nil {
		h.mu.Unlock()
		return 0, ""
	}
	user, requested := h.sess.targetUser, h.sess.targetSessionID
	h.mu.Unlock()
	ss, ok := winapi.Sessions()
	if !ok {
		return 0, ""
	}
	sid := winapi.PickConsentedSession(ss, user, requested)
	for _, s := range ss {
		if s.ID == sid && sid != 0 {
			return sid, s.User
		}
	}
	return 0, ""
}

// launchWorker starts NetMonitorAgent.exe help <sid> in the user's interactive
// session. The worker captures the screen and injects the input there.
func (h *helpManager) launchWorker(sid string) {
	exe, err := os.Executable()
	if err != nil {
		logf("Помощь: путь к агенту не найден: %v", err)
		return
	}
	sid0, who := h.targetSession()
	if sid0 == 0 {
		h.mu.Lock()
		if h.sess != nil && h.sess.sid == sid {
			h.setErrLocked("сеанс пользователя, давшего согласие, не найден или неоднозначен — создайте новую заявку из нужного сеанса")
		}
		h.mu.Unlock()
		h.clearLaunching(sid)
		return
	}
	logf("Помощь: воркер удалённого управления в сеансе %d%s", sid0, map[bool]string{true: " (" + who + ")", false: ""}[who != ""])
	h.mu.Lock()
	if h.sess == nil || h.sess.sid != sid || h.sess.end {
		h.mu.Unlock()
		return
	}
	h.sess.workerSession = sid0
	h.sess.workerWho = who
	h.sess.lastWorkerSeen = time.Now()
	h.mu.Unlock()
	if err := winapi.LaunchInSession(sid0, exe, []string{"help", sid}); err != nil {
		h.mu.Lock()
		if h.sess != nil && h.sess.sid == sid {
			h.setErrLocked(fmt.Sprintf("не удалось запустить воркер в сеансе %d: %v", sid0, err))
		}
		h.mu.Unlock()
		h.clearLaunching(sid)
		return
	}
	h.clearLaunching(sid)
}

// clearLaunching unmarks the launch-in-flight flag (a no-op when the session
// ended or was replaced meanwhile).
func (h *helpManager) clearLaunching(sid string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess != nil && h.sess.sid == sid {
		h.sess.launching = false
	}
}

// ensureWorker relaunches the worker when the user's session changed (the user
// logged off and another user logged in, or the session was recreated) or when
// the worker went silent (it died with its session). This is what makes the
// «help» session survive a user switch: the new worker captures the new user's
// screen and injects input into the new session.
func (h *helpManager) ensureWorker() {
	h.mu.Lock()
	if h.sess == nil || !h.sess.screenOn || h.sess.end || !h.sess.workerStart || h.sess.launching {
		h.mu.Unlock()
		return
	}
	now := time.Now()
	sid := h.sess.sid
	sess := h.sess.workerSession
	lastSeen := h.sess.lastWorkerSeen
	h.mu.Unlock()
	ss, _ := winapi.Sessions()
	silent := now.Sub(lastSeen) > helpWorkerDead
	gone := workerSessionGone(ss, sess)
	if !silent && !gone {
		return
	}
	h.mu.Lock()
	if h.sess == nil || h.sess.sid != sid || h.sess.launching {
		h.mu.Unlock()
		return
	}
	if silent {
		h.setErrLocked("воркер не отвечает — перезапуск")
	}
	h.sess.launching = true
	h.mu.Unlock()
	// relaunch; keep workerStart true so the watchdog retries until the new
	// worker registers and polls. The target is chosen fresh by launchWorker:
	// only the session of the user who gave consent — never a fallback.
	logf("Помощь: перезапуск воркера удалённого управления (воркер молчит или его сеанс закончился)")
	h.doLaunch(sid)
}

// workerSessionGone (1.0.82): the worker's OWN session has no logged-on user
// anymore (it disconnected or logged off) or disappeared. 1.0.81 compared the
// worker's session with PickSession's current choice instead — and with two
// sessions on the machine the «freshest active» pick flips between report
// cycles (IdleSec changes), so the worker was relaunched every cycle and
// never captured a frame («экран…» навсегда при живой сессии).
func workerSessionGone(ss []winapi.Session, sess uint32) bool {
	if sess == 0 {
		return true
	}
	for _, s := range ss {
		if s.ID == sess {
			return s.User == "" || s.State == "disconnected" || s.State == "down" || s.State == "reset"
		}
	}
	return true // the session disappeared
}

// doLaunch starts the worker process — once (1.0.81): ensureWorker skips the
// session while launching, so the first apply and the watchdog never spawn
// two workers racing for the same inputs and frames.
func (h *helpManager) doLaunch(sid string) {
	if h.launch != nil {
		h.launch(sid)
		return
	}
	go h.launchWorker(sid)
}

// abort is called from the local assist stop (the user pressed the button):
// the agent marks the session aborted; the worker stops and the server closes
// the session when it sees Aborted.
func (h *helpManager) abort() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess != nil {
		h.sess.aborted = true
		h.sess.end = true
	}
}

// ---- local worker endpoints (the worker calls them over 127.0.0.1) ----

// workerRegister records that the worker for a sid is up.
func (h *helpManager) workerRegister(sid string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess == nil || h.sess.sid != sid || h.sess.end || h.sess.targetUser == "" {
		return false // stale worker must never replace a newer consented session
	}
	h.sess.lastWorkerSeen = time.Now()
	h.sess.lastErr = ""
	return true
}

// workerPoll returns what the worker should do now: whether to capture a frame,
// the queued inputs to inject, and whether to stop.
func (h *helpManager) workerPoll(sid string) (capture bool, inputs []report.InputEvent, stop bool, clipSet string, clipGet bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess == nil || h.sess.sid != sid || h.sess.targetUser == "" {
		return false, nil, true, "", false
	}
	capture = h.sess.screenOn && !h.sess.end
	inputs = h.sess.pendingInputs
	h.sess.pendingInputs = nil
	stop = h.sess.end
	h.sess.lastWorkerSeen = time.Now()
	clipSet = h.sess.clipSet
	clipGet = h.sess.clipGet
	if h.sess.clipGet {
		h.sess.clipGet = false
	}
	if clipSet != "" {
		h.sess.clipSet = ""
	}
	return capture, inputs, stop, clipSet, clipGet
}

// workerFrame stores the frame the worker captured; it goes out with the next
// report. A delivered frame also clears the last worker-side reason: the
// problem is gone, the panel must not keep showing a stale error.
func (h *helpManager) workerFrame(sid, screen string, w, hh int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess == nil || h.sess.sid != sid || h.sess.end {
		return
	}
	if len(screen) > 4<<20 {
		return
	}
	h.sess.frame = screen
	h.sess.frameW = w
	h.sess.frameH = hh
	h.sess.lastWorkerSeen = time.Now()
	h.sess.lastErr, h.sess.lastErrAt = "", time.Time{}
}

// workerErrRepeat: how often the worker re-sends the SAME error text.
const workerErrRepeat = 15 * time.Second

// workerErrDue reports whether the worker should send msg to the service now:
// a changed text goes out immediately, the same one at most every
// workerErrRepeat (the service additionally rate-limits to one entry a
// minute). Split out of the worker loop so it is testable off-Windows.
func workerErrDue(lastText string, lastAt, now time.Time, msg string) bool {
	if msg == "" {
		return false
	}
	if msg != lastText {
		return true
	}
	return now.Sub(lastAt) >= workerErrRepeat
}

// workerFail records a worker-side problem (capture or frame push) under the
// session it belongs to, so the panel can name the reason frames are not
// coming. Unknown or finished sessions are ignored — a stale worker must not
// write into a newer one.
func (h *helpManager) workerFail(sid, msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess == nil || h.sess.sid != sid || h.sess.end {
		return
	}
	h.setErrLocked(msg)
}

// workerClipboard stores the clipboard text the worker read; it goes out with
// the next report (HelpReport.Clipboard) when the admin asked for a read.
func (h *helpManager) workerClipboard(sid, text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess == nil || h.sess.sid != sid || h.sess.end {
		return
	}
	if len(text) > helpClipMax {
		text = text[:helpClipMax]
	}
	h.sess.clipOut = text
}

// setErrLocked records a worker problem for the report/pane (rate-limited to
// one entry per minute so a failing loop does not spam).
func (h *helpManager) setErrLocked(text string) {
	if !h.sess.lastErrAt.IsZero() && time.Since(h.sess.lastErrAt) < time.Minute {
		return
	}
	h.sess.lastErr = text
	h.sess.lastErrAt = time.Now()
	logf("Помощь: %s", text)
}

// logf is a small wrapper so the package does not import "log" everywhere.
func logf(format string, args ...interface{}) {
	log.Printf(format, args...)
}
