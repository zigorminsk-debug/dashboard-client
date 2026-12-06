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
// The channel is the agent's existing report connection to NetMonitor: the
// same pinned TLS channel as the reports and commands — no extra ports, no
// third-party software. Consent is the user's «Позвать администратора» call:
// while the call is active the administrator may connect; the user can abort
// at any time (the local button) and the agent stops the stream.

import (
	"log"
	"os"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

const (
	helpScreenMaxW  = 1600          // screen frame width cap (matches assistJpeg)
	helpTermOutMax  = 8000          // terminal output cap (chars)
	helpTermTimeout = 30 * time.Second // terminal command timeout
	helpWorkerPoll  = 700 * time.Millisecond // worker poll interval
)

// helpManager keeps the state of the running session and turns a server reply
// into the report the agent sends back. It is safe for the reporting loop. The
// worker (help_worker.go) is the process in the user's session that does the
// actual screen capture and input injection; this manager relays to it over
// the local 127.0.0.1 assist endpoint.
type helpManager struct {
	mu   sync.Mutex
	sess *helpSession
}

type helpSession struct {
	sid        string
	screenOn   bool
	end        bool
	aborted    bool
	workerStart bool

	pendingInputs []report.InputEvent // inputs from the admin, not yet picked by the worker

	// latest frame from the worker (included in the next report, then cleared)
	frame    string
	frameW   int
	frameH   int

	termID   string
	termOut  string
	termDone bool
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
		h.mu.Unlock()
		return nil
	}
	if hr.End || hr.Sid == "" {
		h.mu.Lock()
		h.sess = nil
		h.mu.Unlock()
		return &report.HelpReport{Active: false}
	}

	var runTerm, runTermInput string
	var chat string
	var launchSid string
	h.mu.Lock()
	if h.sess == nil || h.sess.sid != hr.Sid {
		h.sess = &helpSession{sid: hr.Sid}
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
	if h.sess.screenOn && !h.sess.workerStart {
		h.sess.workerStart = true
		launchSid = h.sess.sid
	}
	h.mu.Unlock()

	// Slow, outside the lock.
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
	if launchSid != "" {
		go h.launchWorker(launchSid)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	rep := &report.HelpReport{Sid: h.sess.sid, Active: true, Aborted: h.sess.aborted}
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
	return rep
}

// launchWorker starts NetMonitorAgent.exe help <sid> in the user's interactive
// session. The worker captures the screen and injects the input there.
func (h *helpManager) launchWorker(sid string) {
	exe, err := os.Executable()
	if err != nil {
		logf("Помощь: путь к агенту не найден: %v", err)
		return
	}
	sid0 := winapi.InteractiveSessionID()
	if sid0 == 0 {
		logf("Помощь: никто не вошёл в систему — удалённое управление невозможно (нет сеанса пользователя)")
		return
	}
	if err := winapi.LaunchInSession(sid0, exe, []string{"help", sid}); err != nil {
		logf("Помощь: не удалось запустить воркер в сеансе %d: %v", sid0, err)
	}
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
func (h *helpManager) workerRegister(sid string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess == nil || h.sess.sid != sid {
		h.sess = &helpSession{sid: sid}
	}
}

// workerPoll returns what the worker should do now: whether to capture a frame,
// the queued inputs to inject, and whether to stop.
func (h *helpManager) workerPoll(sid string) (capture bool, inputs []report.InputEvent, stop bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sess == nil || h.sess.sid != sid {
		return false, nil, true
	}
	capture = h.sess.screenOn && !h.sess.end
	inputs = h.sess.pendingInputs
	h.sess.pendingInputs = nil
	stop = h.sess.end
	return capture, inputs, stop
}

// workerFrame stores the frame the worker captured; it goes out with the next
// report.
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
}

// logf is a small wrapper so the package does not import "log" everywhere.
func logf(format string, args ...interface{}) {
	log.Printf(format, args...)
}
