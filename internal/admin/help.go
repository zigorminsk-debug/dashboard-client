package admin

// Remote support sessions «help me please» (1.0.67). The administrator connects
// to a computer from the «Help me please» panel; the agent then sends its
// screen, and the admin's mouse/keyboard, terminal lines and chat travel back
// over the agent's existing report connection (Reply.Help / Report.Help) — the
// same pinned TLS channel as reports and commands. No extra ports and no
// third-party software.
//
// Consent: the user pressed «Позвать администратора»; while that call is active
// the administrator may connect. The user can abort at any time from the call
// page (agent assist /abort), and the session auto-ends when idle or when the
// agent reports it stopped. Every action is written to the journal (audit).

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	helpSessionTimeout = 30 * time.Minute // end an idle session
	helpEndGrace       = 2 * time.Minute  // keep an ended session briefly for the UI
	helpScreenMaxB64   = 1 << 20          // max base64 screen frame kept in memory
	helpInputQueueMax  = 200              // max queued input events
	helpChatMax        = 100              // chat messages kept per session
	helpTermMax        = 2000             // terminal line cap (chars)
	helpTermOutMax     = 8000             // terminal output cap (chars, mirrors agent)
	helpClipMax        = 16000            // clipboard text cap (chars, mirrors agent)

	helpAskTTL     = 150 * time.Second // consent request lifetime (the agent waits 120 s)
	helpAskTextMax = 300               // consent question text cap (chars)
)

// helpAccessReq is one consent request (1.0.73): the administrator asks the
// user for remote control — the agent shows a Yes/No box; the answer comes
// with the next report. Consent for the session: an explicit «Да» creates the
// session (the same consent as the «позвать администратора» call, just asked
// by the administrator instead of the user).
type helpAccessReq struct {
	Token    string
	AgentID  string
	ClientID string
	At       time.Time
	State    string // pending, granted, denied, timeout
}

// helpFindCallLocked: the active «позвать администратора» alert for an agent.
// The session can only start on an active call — that is the user's consent.
// helpSession is one remote support session for an agent.
type helpSession struct {
	Sid           string
	AgentID       string
	ClientID      string
	StartedBy     string
	StartedAt     time.Time
	CallID        string
	TargetUser    string
	TargetSession uint32
	ScreenOn      bool
	End           bool
	EndAt         time.Time
	AbortBy       string // "user" when the user on the machine stopped control

	// control messages queued for the agent (drained into Reply.Help)
	Inputs    []report.InputEvent
	TermID    string
	TermInput string
	Chat      string

	// latest from the agent
	DropLoggedAt time.Time // last «кадр отброшен» journal entry (rate limit)
	ScreenB64    string
	// worker diagnostics (1.0.82): the agent reports whether its user-session
	// worker is alive, which Windows session it runs in, and the last launch
	// problem — the pane shows this instead of a silent «экран…».
	Worker    bool
	WorkerSid uint32
	WorkerWho string
	WorkerErr string
	WorkerAt  time.Time
	ScreenW   int
	ScreenH   int
	ScreenAt  time.Time
	TermOut   string
	TermDone  bool
	TermAt    time.Time
	ChatLog   []report.ChatMsg

	// clipboard: the admin may read (ClipGet) or write (ClipSet) the
	// machine's clipboard; ClipOut carries the read-back text.
	ClipSet string
	ClipGet bool
	ClipOut string
	ClipAt  time.Time

	LastActivity time.Time
}

// helpFindCallLocked resolves the specific active request chosen by the UI.
// Without an ID, exactly one call must exist; never guess between callers.
func (a *App) helpFindCallLocked(agentID, alertID string) *Alert {
	var found *Alert
	for _, al := range a.alerts {
		if !al.Active || al.AgentID != agentID || !strings.HasPrefix(al.Key, "call:") {
			continue
		}
		if alertID != "" {
			if al.ID == alertID {
				return al
			}
			continue
		}
		if found != nil {
			return nil
		}
		found = al
	}
	return found
}

// helpStartLocked starts (or reopens) a session for a specific call.
func (a *App) helpStartLocked(agentID, who string, selectedCall ...string) (string, string) {
	rec := a.agents[agentID]
	if rec == nil {
		return "", "агент не найден"
	}
	if rec.Report == nil || !rec.Report.CommandsEnabled {
		return "", "удалённое управление недоступно: нужны TLS и разрешённые удалённые команды"
	}
	if !rec.Report.HelpTargetOK {
		return "", "обновите агент: эта версия не умеет безопасно выбирать сеанс пользователя"
	}
	callID := ""
	if len(selectedCall) > 0 {
		callID = selectedCall[0]
	}
	if hs := a.helpSessions[agentID]; hs != nil && !hs.End {
		if callID == "" && hs.CallID != "" {
			return "", "откройте активную заявку и обновите страницу, чтобы подтвердить нужного пользователя"
		}
		if callID != "" && hs.CallID != callID {
			return "", "уже открыта другая сессия помощи; завершите её перед подключением к этой заявке"
		}
		return hs.Sid, ""
	}
	call := a.helpFindCallLocked(agentID, callID)
	if call == nil {
		if callID != "" {
			return "", "заявка уже закрыта или не найдена — подключитесь из активной заявки этого агента"
		}
		return "", "заявка не найдена или их несколько — подключитесь из конкретной активной заявки этого агента"
	}
	if strings.TrimSpace(call.CallUser) == "" {
		return "", "в заявке не указан пользователь — создайте новую заявку из нужного сеанса"
	}
	if a.helpSessions == nil {
		a.helpSessions = map[string]*helpSession{}
	}
	sid := newID()
	hs := &helpSession{
		Sid: sid, AgentID: agentID, ClientID: rec.ClientID,
		StartedBy: who, StartedAt: time.Now(), ScreenOn: true,
		CallID: call.ID, TargetUser: call.CallUser, TargetSession: call.CallSession,
		LastActivity: time.Now(),
	}
	a.helpSessions[agentID] = hs
	a.logLocked("info", rec.ClientID, "Старт удалённого управления: "+rec.Hostname,
		"Администратор "+who+" подключился по заявке пользователя "+call.CallUser+".")
	return sid, ""
}

// helpAskLocked creates a consent request: the administrator asks the user for
// remote control. One pending request per agent; needs CommandsEnabled.
func (a *App) helpAskLocked(agentID, who string) (string, string) {
	rec := a.agents[agentID]
	if rec == nil {
		return "", "агент не найден"
	}
	if rec.Report == nil || !rec.Report.CommandsEnabled {
		return "", "удалённое управление недоступно на этом сервере (нужен агент Zentrix CSL с TLS и разрешенные удалённые команды)"
	}
	if !rec.Report.HelpTargetOK {
		return "", "обновите агент: эта версия не умеет безопасно выбирать сеанс пользователя"
	}
	if a.helpAccess == nil {
		a.helpAccess = map[string]*helpAccessReq{}
	}
	if req := a.helpAccess[agentID]; req != nil && req.State == "pending" && time.Since(req.At) <= helpAskTTL {
		return req.Token, "запрос уже отправлен — окно «Разрешить?» на экране пользователя, подождите ответа"
	}
	token := newID()
	a.helpAccess[agentID] = &helpAccessReq{
		Token:    token,
		AgentID:  agentID,
		ClientID: rec.ClientID,
		At:       time.Now(),
		State:    "pending",
	}
	a.logLocked("info", rec.ClientID, "Запрос доступа к компьютеру: "+rec.Hostname,
		"Администратор "+who+" запросил удалённый доступ — на экране пользователя окно «Разрешить?» (2 минуты на ответ).")
	return token, ""
}

// helpStartByConsentLocked creates a session with the user's explicit consent
// from an access request (no «позвать администратора» call needed).
func (a *App) helpStartByConsentLocked(rec *AgentRec, who, user string, session uint32) string {
	if rec == nil || rec.Report == nil || !rec.Report.CommandsEnabled || !rec.Report.HelpTargetOK || strings.TrimSpace(user) == "" || session == 0 {
		return ""
	}
	if hs := a.helpSessions[rec.ID]; hs != nil && !hs.End {
		// A live session for another user must never be handed to this
		// consent answer — the admin has to end it and start from the
		// consented session explicitly.
		if hs.TargetSession != session || !strings.EqualFold(hs.TargetUser, user) {
			return ""
		}
		return hs.Sid
	}
	if a.helpSessions == nil {
		a.helpSessions = map[string]*helpSession{}
	}
	sid := newID()
	a.helpSessions[rec.ID] = &helpSession{
		Sid:           sid,
		AgentID:       rec.ID,
		ClientID:      rec.ClientID,
		StartedBy:     who,
		StartedAt:     time.Now(),
		TargetUser:    user,
		TargetSession: session,
		ScreenOn:      true,
		LastActivity:  time.Now(),
	}
	a.logLocked("info", rec.ClientID, "Старт удалённого управления: "+rec.Hostname,
		"Пользователь нажал «Да» в окне запроса доступа — администратору открыт экран и управление (согласие дано с компьютера пользователя).")
	return sid
}

// helpApplyAccessLocked applies the user's answer to a consent request. The
// token must match the pending request: a stale, replayed or foreign answer
// does nothing.
func (a *App) helpApplyAccessLocked(rec *AgentRec, acc *report.HelpAccess, now time.Time) {
	if acc == nil || rec == nil {
		return
	}
	req := a.helpAccess[rec.ID]
	if req == nil || req.State != "pending" || req.Token != acc.Token {
		return // чужой/повторный/устаревший ответ
	}
	if now.Sub(req.At) > helpAskTTL {
		req.State = "timeout"
		a.logLocked("warning", req.ClientID, "Нет ответа на запрос доступа: "+rec.Hostname,
			"Пользователь не ответил на окно «Разрешить?» за 2 минуты — запрос отменён. Администратор может запросить доступ снова.")
		return
	}
	if acc.Yes {
		user := trimRunes(sanitizeCallLine(acc.User), 100)
		if a.helpStartByConsentLocked(rec, "пользователь (запрос доступа)", user, acc.SessionID) == "" {
			req.State = "denied"
			a.logLocked("warning", req.ClientID, "Доступ не открыт: "+rec.Hostname, "Не удалось подтвердить сеанс пользователя; отправьте запрос снова.")
			return
		}
		req.State = "granted"
		return
	}
	req.State = "denied"
	a.logLocked("warning", req.ClientID, "Пользователь отказал в доступе: "+rec.Hostname,
		"Пользователь нажал «Нет» в окне запроса доступа — удалённое управление не началось. Администратор может запросить снова, когда пользователь будет готов.")
}

// helpEndLocked ends a session (admin action). Returns false if none.
func (a *App) helpEndLocked(agentID, who string) bool {
	hs := a.helpSessions[agentID]
	if hs == nil || hs.End {
		return false
	}
	hs.End = true
	hs.EndAt = time.Now()
	hs.ScreenOn = false
	a.logLocked("info", hs.ClientID, "Окончание удалённого управления: "+a.agentTitle(a.agents[agentID]),
		"Администратор "+who+" завершил сессию помощи.")
	return true
}

// helpConsumeLocked builds Reply.Help for an agent from its session's queued
// control messages. It drains the inputs and the terminal line, and reports
// End when the session is over. A pending consent request is attached even
// without a session (1.0.73) — the ask works before any session exists.
// Returns nil when there is no session and no ask.
func (a *App) helpConsumeLocked(rec *AgentRec) *report.HelpReply {
	var hr *report.HelpReply
	if hs := a.helpSessions[rec.ID]; hs != nil {
		hr = a.helpConsumeSessionLocked(rec, hs)
	}
	// the consent request rides along (fresh pending only; a stale one is
	// finalized once so the UI sees «нет ответа»)
	if req := a.helpAccess[rec.ID]; req != nil && req.State == "pending" {
		if time.Since(req.At) <= helpAskTTL {
			if hr == nil {
				hr = &report.HelpReply{}
			}
			hr.Ask = &report.HelpAsk{Token: req.Token, Text: "Администратор запрашивает доступ к вашему компьютеру. Разрешить?"}
		} else {
			req.State = "timeout"
			a.logLocked("warning", req.ClientID, "Нет ответа на запрос доступа: "+rec.Hostname,
				"Пользователь не ответил на окно «Разрешить?» за 2 минуты — запрос отменён. Администратор может запросить доступ снова.")
		}
	}
	return hr
}

// helpConsumeSessionLocked builds the session part of Reply.Help.
func (a *App) helpConsumeSessionLocked(rec *AgentRec, hs *helpSession) *report.HelpReply {
	hr := &report.HelpReply{Sid: hs.Sid, TargetUser: hs.TargetUser, TargetSession: hs.TargetSession, ScreenOn: hs.ScreenOn, End: hs.End}
	if len(hs.Inputs) > 0 {
		hr.Inputs = hs.Inputs
		hs.Inputs = nil
	}
	if hs.TermID != "" {
		hr.TermID = hs.TermID
		hr.TermInput = hs.TermInput
		hs.TermID, hs.TermInput = "", ""
	}
	if hs.Chat != "" {
		hr.Chat = hs.Chat
		hs.Chat = ""
	}
	if hs.ClipSet != "" {
		hr.Clipboard = hs.ClipSet
		hs.ClipSet = ""
	}
	if hs.ClipGet {
		hr.ClipGet = true
		hs.ClipGet = false
	}
	// drop sessions that ended and have been confirmed/aged out
	if hs.End && !hs.ScreenOn && len(hs.Inputs) == 0 && hs.TermID == "" && hs.Chat == "" {
		if !hs.EndAt.IsZero() && time.Since(hs.EndAt) > helpEndGrace {
			delete(a.helpSessions, rec.ID)
		}
	}
	return hr
}

// helpApplyReportLocked consumes Report.Help from an agent: the screen frame,
// the abort, the chat and the terminal output. Updates the session state.
// The consent answer (Access) is applied even when the session does not exist
// — the answer arrives before the session is created.
func (a *App) helpApplyReportLocked(rec *AgentRec, hr *report.HelpReport, now time.Time) {
	if hr.Access != nil {
		a.helpApplyAccessLocked(rec, hr.Access, now)
	}
	hs := a.helpSessions[rec.ID]
	if hs == nil {
		return
	}
	hs.LastActivity = now
	if hr.Worker {
		hs.Worker = true
		hs.WorkerSid = hr.WorkerSid
		hs.WorkerWho = hr.WorkerWho
		hs.WorkerAt = now
	}
	if hr.WorkerErr != "" {
		hs.WorkerErr = hr.WorkerErr
	} else if hr.Worker {
		// Once the agent reports a responding worker without an error, do not
		// keep showing an earlier launch failure indefinitely.
		hs.WorkerErr = ""
	}
	if hr.Screen != "" && len(hr.Screen) <= helpScreenMaxB64 {
		hs.ScreenB64 = hr.Screen
		hs.ScreenW = hr.ScreenW
		hs.ScreenH = hr.ScreenH
		hs.ScreenAt = now
	} else if hr.Screen != "" && now.Sub(hs.DropLoggedAt) > 5*time.Minute {
		// кадр не влез в лимит — раньше молча отбрасывали и «экран» в панели
		// оставался пустым навсегда (1.0.80): пишем в журнал раз в 5 минут
		hs.DropLoggedAt = now
		dim := ""
		if hr.ScreenW > 0 && hr.ScreenH > 0 {
			dim = fmt.Sprintf("%dx%d, ", hr.ScreenW, hr.ScreenH)
		}
		a.logLocked("warning", hs.ClientID, "Кадр экрана отброшен: "+rec.Hostname,
			"Кадр "+dim+"полученный от агента, больше лимита "+strconv.Itoa(helpScreenMaxB64/1024)+" КБ и не будет показан. "+
				"Обновите агента: с 1.0.80 агент сжимает кадры в JPEG и укладывается в лимит.")
	}
	if hr.Aborted && hs.AbortBy == "" {
		hs.AbortBy = "user"
		hs.End = true
		hs.EndAt = now
		hs.ScreenOn = false
		a.logLocked("warning", hs.ClientID, "Сессия помощи прервана пользователем: "+rec.Hostname,
			"Пользователь на компьютере отменил удалённое управление — администратор больше не видит экран и не управляет компьютером.")
	}
	for _, m := range hr.Chat {
		hs.ChatLog = append(hs.ChatLog, m)
		if len(hs.ChatLog) > helpChatMax {
			hs.ChatLog = hs.ChatLog[len(hs.ChatLog)-helpChatMax:]
		}
	}
	if hr.TermID != "" {
		out := hr.TermOut
		if len(out) > helpTermOutMax {
			n := helpTermOutMax
			for n > 0 && !utf8.RuneStart(out[n]) {
				n--
			}
			out = out[:n] + "…"
		}
		hs.TermOut = out
		hs.TermDone = hr.TermDone
		hs.TermAt = now
	}
	if hr.Clipboard != "" {
		out := hr.Clipboard
		if len(out) > helpClipMax {
			out = out[:helpClipMax] + "…"
		}
		hs.ClipOut = out
		hs.ClipAt = now
		a.logLocked("info", hs.ClientID, "Буфет обмена удалённого управления: "+rec.Hostname,
			"Администратор получил содержимое буфета обмена компьютера ("+strconv.Itoa(len(out))+" символов).")
	}
	// auto-end an idle session
	if !hs.End && now.Sub(hs.LastActivity) > helpSessionTimeout {
		hs.End = true
		hs.EndAt = now
		a.logLocked("info", hs.ClientID, "Сессия помощи завершена по таймауту: "+rec.Hostname,
			"Нет действий и экрана более 30 минут — сессия автоматически завершена.")
	}
}

// helpScreenLocked returns the latest screen frame for the UI.
func (a *App) helpScreenLocked(agentID string) (b64 string, w, h int, at time.Time, ok bool) {
	hs := a.helpSessions[agentID]
	if hs == nil || hs.ScreenB64 == "" {
		return "", 0, 0, time.Time{}, false
	}
	return hs.ScreenB64, hs.ScreenW, hs.ScreenH, hs.ScreenAt, true
}

// helpStateLocked returns the session state for the UI (polled).
func (a *App) helpStateLocked(agentID string, now time.Time) map[string]interface{} {
	hs := a.helpSessions[agentID]
	if hs == nil {
		return nil
	}
	out := map[string]interface{}{
		"sid":       hs.Sid,
		"screenOn":  hs.ScreenOn,
		"active":    !hs.End,
		"aborted":   hs.AbortBy != "",
		"termOut":   hs.TermOut,
		"termDone":  hs.TermDone,
		"chat":      hs.ChatLog,
		"clipboard": hs.ClipOut,
	}
	if hs.ScreenW > 0 {
		out["screenW"] = hs.ScreenW
		out["screenH"] = hs.ScreenH
		out["screenAt"] = hs.ScreenAt
	}
	// воркер: свежесть проверяем по времени последнего отчёта с Worker
	if worker := hs.Worker && now.Sub(hs.WorkerAt) <= 10*time.Second; worker {
		out["worker"] = true
		out["workerSid"] = hs.WorkerSid
		if hs.WorkerWho != "" {
			out["workerWho"] = hs.WorkerWho
		}
	} else {
		out["worker"] = false
	}
	if hs.WorkerErr != "" {
		out["workerErr"] = hs.WorkerErr
	}
	if hs.EndAt.Unix() > 0 {
		out["endedAt"] = hs.EndAt
	}
	return out
}

// ---- API handlers (called from apiRouter under /api/help/...) ----

// apiHelp dispatches /api/help/... The sub path is the part after "/api/help/".
func (a *App) apiHelp(w http.ResponseWriter, r *http.Request, sub string) {
	if r.Header.Get("X-NM-Role") == "view" {
		writeErr(w, 403, "недостаточно прав для удалённого управления")
		return
	}
	who := whoUser(r)
	parts := strings.Split(strings.Trim(sub, "/"), "/")
	switch {
	case len(parts) == 1 && parts[0] == "start" && r.Method == "POST":
		var req struct {
			AgentID string `json:"agentId"`
			CallID  string `json:"callId"`
		}
		if err := readJSON(r, &req); err != nil || req.AgentID == "" {
			writeErr(w, 400, "укажите agentId")
			return
		}
		a.mu.Lock()
		sid, errMsg := a.helpStartLocked(req.AgentID, who, req.CallID)
		a.mu.Unlock()
		if errMsg != "" {
			writeErr(w, 400, errMsg)
			return
		}
		writeJSON(w, map[string]string{"sid": sid})

	case len(parts) >= 2:
		agentID := parts[0]
		a.mu.Lock()
		switch {
		case len(parts) == 2 && parts[1] == "state" && r.Method == "GET":
			st := a.helpStateLocked(agentID, time.Now())
			a.mu.Unlock()
			if st == nil {
				writeErr(w, 404, "сессия помощи не найдена")
				return
			}
			writeJSON(w, st)

		case len(parts) == 2 && parts[1] == "screen" && r.Method == "GET":
			b64, w0, h0, at, ok := a.helpScreenLocked(agentID)
			a.mu.Unlock()
			if !ok {
				writeErr(w, 404, "экран ещё не получен")
				return
			}
			writeJSON(w, map[string]interface{}{"screen": b64, "w": w0, "h": h0, "at": at})

		case len(parts) == 2 && parts[1] == "screen" && r.Method == "POST":
			var req struct {
				On *bool `json:"on"`
			}
			if err := readJSON(r, &req); err != nil || req.On == nil {
				a.mu.Unlock()
				writeErr(w, 400, "укажите on")
				return
			}
			hs := a.helpSessions[agentID]
			if hs == nil {
				a.mu.Unlock()
				writeErr(w, 404, "сессия помощи не найдена")
				return
			}
			hs.ScreenOn = *req.On
			hs.LastActivity = time.Now()
			a.mu.Unlock()
			writeJSON(w, map[string]bool{"ok": true})

		case len(parts) == 2 && parts[1] == "input" && r.Method == "POST":
			var ev report.InputEvent
			if err := readJSON(r, &ev); err != nil || ev.Kind == "" {
				a.mu.Unlock()
				writeErr(w, 400, "некорректное действие ввода")
				return
			}
			hs := a.helpSessions[agentID]
			if hs == nil || hs.End {
				a.mu.Unlock()
				writeErr(w, 404, "сессия помощи не найдена или завершена")
				return
			}
			if len(hs.Inputs) >= helpInputQueueMax {
				hs.Inputs = hs.Inputs[len(hs.Inputs)-helpInputQueueMax/2:]
			}
			hs.Inputs = append(hs.Inputs, ev)
			hs.LastActivity = time.Now()
			a.mu.Unlock()
			writeJSON(w, map[string]bool{"ok": true})

		case len(parts) == 2 && parts[1] == "term" && r.Method == "POST":
			var req struct {
				Line string `json:"line"`
			}
			if err := readJSON(r, &req); err != nil {
				a.mu.Unlock()
				writeErr(w, 400, "некорректная команда")
				return
			}
			line := strings.TrimSpace(req.Line)
			if len(line) > helpTermMax {
				line = line[:helpTermMax]
			}
			hs := a.helpSessions[agentID]
			if hs == nil || hs.End {
				a.mu.Unlock()
				writeErr(w, 404, "сессия помощи не найдена или завершена")
				return
			}
			id := newID()
			hs.TermID = id
			hs.TermInput = line
			hs.TermOut = ""
			hs.TermDone = false
			hs.LastActivity = time.Now()
			rec := a.agents[agentID]
			name := agentID
			if rec != nil {
				name = rec.Hostname
			}
			a.logLocked("info", hs.ClientID, "Команда терминала удалённого управления: "+name, line)
			a.mu.Unlock()
			writeJSON(w, map[string]string{"id": id})

		case len(parts) == 2 && parts[1] == "chat" && r.Method == "POST":
			var req struct {
				Text string `json:"text"`
			}
			if err := readJSON(r, &req); err != nil {
				a.mu.Unlock()
				writeErr(w, 400, "некорректное сообщение")
				return
			}
			text := trimRunes(strings.TrimSpace(req.Text), 1000)
			if text == "" {
				a.mu.Unlock()
				writeErr(w, 400, "сообщение пусто")
				return
			}
			hs := a.helpSessions[agentID]
			if hs == nil || hs.End {
				a.mu.Unlock()
				writeErr(w, 404, "сессия помощи не найдена или завершена")
				return
			}
			hs.Chat = text
			hs.ChatLog = append(hs.ChatLog, report.ChatMsg{From: "admin", Text: text, Time: time.Now()})
			if len(hs.ChatLog) > helpChatMax {
				hs.ChatLog = hs.ChatLog[len(hs.ChatLog)-helpChatMax:]
			}
			hs.LastActivity = time.Now()
			a.mu.Unlock()
			writeJSON(w, map[string]bool{"ok": true})

		case len(parts) == 2 && parts[1] == "clipboard" && r.Method == "POST":
			// place text on the remote machine's clipboard (write)
			var req struct {
				Text string `json:"text"`
			}
			if err := readJSON(r, &req); err != nil {
				a.mu.Unlock()
				writeErr(w, 400, "некорректный буфет обмена")
				return
			}
			text := trimRunes(req.Text, helpClipMax)
			hs := a.helpSessions[agentID]
			if hs == nil || hs.End {
				a.mu.Unlock()
				writeErr(w, 404, "сессия помощи не найдена или завершена")
				return
			}
			hs.ClipSet = text
			hs.LastActivity = time.Now()
			a.logLocked("info", hs.ClientID, "Запись буфета обмена удалённого управления: "+agentID,
				"Администратор поместил текст ("+strconv.Itoa(len(text))+" символов) в буфет обмена компьютера.")
			a.mu.Unlock()
			writeJSON(w, map[string]bool{"ok": true})

		case len(parts) == 2 && parts[1] == "clipboard" && r.Method == "GET":
			// read the remote machine's clipboard (request a read-back)
			hs := a.helpSessions[agentID]
			if hs == nil || hs.End {
				a.mu.Unlock()
				writeErr(w, 404, "сессия помощи не найдена или завершена")
				return
			}
			hs.ClipGet = true
			hs.LastActivity = time.Now()
			a.logLocked("info", hs.ClientID, "Чтение буфета обмена удалённого управления: "+agentID,
				"Администратор запросил содержимое буфета обмена компьютера.")
			a.mu.Unlock()
			writeJSON(w, map[string]bool{"ok": true})

		case len(parts) == 2 && parts[1] == "end" && r.Method == "POST":
			ok := a.helpEndLocked(agentID, who)
			a.mu.Unlock()
			if !ok {
				writeErr(w, 404, "сессия помощи не найдена или уже завершена")
				return
			}
			writeJSON(w, map[string]bool{"ok": true})

		case len(parts) == 2 && parts[1] == "ask" && r.Method == "POST":
			// consent request: the user gets a Yes/No box on their screen
			token, errMsg := a.helpAskLocked(agentID, who)
			a.mu.Unlock()
			if errMsg != "" {
				writeErr(w, 400, errMsg)
				return
			}
			writeJSON(w, map[string]string{"token": token})

		case len(parts) == 2 && parts[1] == "access" && r.Method == "GET":
			// the consent request state for the UI (polled)
			var out map[string]interface{}
			if req := a.helpAccess[agentID]; req != nil {
				out = map[string]interface{}{"state": req.State, "token": req.Token, "at": req.At}
				if hs := a.helpSessions[agentID]; hs != nil && req.State == "granted" {
					out["sid"] = hs.Sid
					// the session bound to this consent answer — the UI
					// must open it, never guess another call/agent
					out["callId"] = hs.CallID
				}
			}
			a.mu.Unlock()
			if out == nil {
				writeErr(w, 404, "запросов доступа не было")
				return
			}
			writeJSON(w, out)

		default:
			a.mu.Unlock()
			writeErr(w, 404, "неизвестный путь сессии помощи")
		}
	default:
		writeErr(w, 404, "неизвестный путь сессии помощи")
	}
}

// whoUser returns the acting administrator's name from the request (the server
// sets X-NM-User for remote workstations; the local admin has no header).
func whoUser(r *http.Request) string {
	if u := r.Header.Get("X-NM-User"); u != "" {
		if v, err := url.QueryUnescape(u); err == nil {
			return v
		}
		return u
	}
	return localAdminName()
}

// helpPruneLocked drops ended sessions past the grace period and finalized
// consent requests (the UI may poll the answer for a while). Called from the
// monitor loop. a.mu held.
func (a *App) helpPruneLocked(now time.Time) {
	for id, hs := range a.helpSessions {
		if hs.End && !hs.ScreenOn && len(hs.Inputs) == 0 && hs.TermID == "" && hs.Chat == "" &&
			!hs.EndAt.IsZero() && now.Sub(hs.EndAt) > helpEndGrace {
			delete(a.helpSessions, id)
		}
	}
	for id, req := range a.helpAccess {
		if req.State != "pending" && now.Sub(req.At) > 10*time.Minute {
			delete(a.helpAccess, id)
		}
	}
}
