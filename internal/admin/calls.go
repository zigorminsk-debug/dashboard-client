package admin

// Заявки «позвать администратора» (1.0.49, пункт 6 плана): агент принимает
// заявку пользователя на 127.0.0.1 (agent/assist.go), передаёт её в отчёте,
// здесь она становится тревогой «предупреждение» с инцидентом, уходит в
// Telegram (notifyLocked), а через 15 минут без реакции — напоминание
// (callRemindLocked из alertLoop). С 1.0.65 заявки не попадают в общий список
// «Тревоги» — у них отдельная вкладка «Help me please», свой звуковой сигнал
// (assets.CallSound) и обязательный телефон пользователя. Снимок экрана
// держится в памяти до закрытия заявки (не в резервной копии): его показывает
// карточка тревоги через GET /api/agents/<id>/calls/<nonce>/shot.
//
// Заявка не подавляется обслуживанием клиента (IgnorePause): человек нажал
// кнопку — администратор должен это увидеть в любом случае. Повторная
// доставка (ответ сервера потерялся) отличает nonce: заявка показывается
// один раз (callSeen, как consoleSeen).

import (
	"encoding/base64"
	"html"
	"net/http"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	callTextMax     = 500                // знаков в тексте заявки (agent/assist.go)
	callShotMax     = 700 << 10          // base64 снимка в отчёте
	callKeep        = 7 * 24 * time.Hour // сколько помнятся nonce и снимки
	callRemindAfter = 15 * time.Minute   // напоминание в Telegram
	callRemindMax   = 200                // размер callSeen/callShots (защита от роста)
)

// assistCallsLocked обрабатывает report.Calls (a.mu held): журнал + тревога.
func (a *App) assistCallsLocked(rec *AgentRec, calls []report.AssistCall, now time.Time) {
	if a.callSeen == nil {
		a.callSeen = map[string]time.Time{}
	}
	for k, t := range a.callSeen {
		if now.Sub(t) > callKeep {
			delete(a.callSeen, k)
			delete(a.callShots, k)
		}
	}
	for i, c := range calls {
		if i >= 20 {
			break
		}
		nonce := strings.TrimSpace(c.Nonce)
		if !callNonceOK(nonce) {
			continue
		}
		key := rec.ID + "/" + nonce
		if _, ok := a.callSeen[key]; ok {
			continue // уже в журнале: отчёт доставился повторно
		}
		user := trimRunes(sanitizeCallLine(c.User), 100)
		phone := report.NormalizePhone(sanitizeCallLine(c.Phone)) // агент уже нормализовал — это второй рубеж
		// RustDesk ID из заявки: только цифры, до 16 знаков (ссылка rustdesk://)
		rd := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, c.RustDeskID)
		if len(rd) > 16 {
			rd = rd[:16]
		}
		text := sanitizeCallTextServer(c.Text)
		if text == "" && c.Shot == "" {
			continue // пустую заявку не показываем (повторный nonce не занимает)
		}
		a.callSeen[key] = now
		shot := ""
		if c.Shot != "" && len(c.Shot) <= callShotMax && callShotJPEG(c.Shot) {
			shot = c.Shot
		}
		if shot != "" {
			if a.callShots == nil {
				a.callShots = map[string][]byte{}
			}
			if len(a.callShots) >= callRemindMax {
				delete(a.callShots, a.oldestCallKeyLocked(now))
			}
			a.callShots[key] = []byte(shot)
		}
		msg := text
		if shot != "" {
			msg += "\n📷 Снимок экрана приложен — открыть: карточка тревоги."
		}
		if user != "" {
			msg += "\nПользователь: " + user
		}
		key2 := "call:" + rec.ID + ":" + nonce
		a.raiseLocked(alertSpec{Key: key2, ClientID: rec.ClientID, AgentID: rec.ID,
			Severity: "warning", IgnorePause: true,
			Title:   "Позвать администратора: " + a.agentTitle(rec),
			Message: strings.TrimSpace(msg)})
		for _, al := range a.alerts {
			if al.Key == key2 {
				al.CallUser, al.CallNonce, al.CallShot, al.CallPhone = user, nonce, shot != "", phone
				al.CallRustDeskID = rd
				al.CallSession = c.SessionID
				break
			}
		}
	}
}

// oldestCallKeyLocked: ключ снимка, который дольше всех лежит без дела.
func (a *App) oldestCallKeyLocked(now time.Time) string {
	oldest, ot := "", now
	for k, b := range a.callShots {
		t, ok := a.callSeen[k]
		at := t
		if !ok || len(b) == 0 {
			at = now
		}
		if at.Before(ot) {
			oldest, ot = k, at
		}
	}
	return oldest
}

// callNonceOK: тот же формат, что задаёт агент (hex 8…64).
func callNonceOK(n string) bool {
	if len(n) < 8 || len(n) > 64 {
		return false
	}
	for _, r := range n {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// callShotJPEG: снимок начинается как JPEG (что пришло — то и отдаём потом
// браузеру с image/jpeg).
func callShotJPEG(b64 string) bool {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) < 4 {
		return false
	}
	return b[0] == 0xff && b[1] == 0xd8 && b[2] == 0xff
}

// sanitizeCallLine: печатные знаки в одну строку (пользователь, служебное).
func sanitizeCallLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\t' || r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(strings.Join(strings.Fields(b.String()), " "))
}

// sanitizeCallTextServer: текст заявки — переводы строк сохраняются, остальные
// управляющие знаки исчезают, длина ограничена (второй рубеж после агента).
func sanitizeCallTextServer(s string) string {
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
	if len(r) > callTextMax {
		out = strings.TrimSpace(string(r[:callTextMax])) + "…"
	}
	return out
}

// CloseCall: «✅ Выполнено» в карточке тревоги — заявка закрыта, инцидент
// завершён, в Telegram уходит восстановление.
func (a *App) CloseCall(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, al := range a.alerts {
		if al.ID == id && al.Active && strings.HasPrefix(al.Key, "call:") {
			a.resolveLocked(al.Key, "Заявка выполнена: "+trimRunes(al.Title, 150), false)
			return true
		}
	}
	return false
}

// apiCallShot отдаёт снимок экрана из заявки (карточка тревоги показывает его
// картинкой). Снимки живут в памяти: после перезапуска Zentrix CSL снимка
// больше нет — заявка читаема, а картинка отдаёт 404.
func (a *App) apiCallShot(w http.ResponseWriter, agentID, nonce string) {
	if !callNonceOK(nonce) {
		writeErr(w, 400, "неверный номер заявки")
		return
	}
	a.mu.RLock()
	b := a.callShots[agentID+"/"+nonce]
	a.mu.RUnlock()
	if len(b) == 0 {
		writeErr(w, 404, "снимка нет: он не был приложен, устарел или Zentrix CSL перезапускался")
		return
	}
	jpg, err := base64.StdEncoding.DecodeString(string(b))
	if err != nil || len(jpg) < 4 {
		writeErr(w, 404, "снимок повреждён")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(jpg)
}

// callRemindLocked: заявка «позвать администратора» висит 15 минут без
// подтверждения и без «взял в работу» — одно напоминание в Telegram
// (a.mu held; вызывается из alertLoop).
func (a *App) callRemindLocked(now time.Time) {
	for _, al := range a.alerts {
		if !al.Active || al.RemindAt != nil || now.Sub(al.Since) < callRemindAfter {
			continue
		}
		if !strings.HasPrefix(al.Key, "call:") || al.Acked || al.TakenBy != "" {
			continue
		}
		al.RemindAt = &now
		if !a.data.Settings.TelegramEnabled {
			continue
		}
		s := "⏰ <b>Заявка без ответа 15 минут</b>\n" + html.EscapeString(trimRunes(al.Title, 150))
		if al.Message != "" {
			s += "\n" + html.EscapeString(trimRunes(al.Message, 300))
		}
		if al.CallPhone != "" {
			s += "\n📞 Телефон пользователя: " + html.EscapeString(al.CallPhone)
			if al.CallRustDeskID != "" {
				s += " · 🔗 rustdesk://" + al.CallRustDeskID
			}
		}
		go a.sendTelegram(s, nil, false)
	}
}
