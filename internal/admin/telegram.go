package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

// Telegram: notifications with inline buttons and a bot that accepts
// commands (/status, /ack, /pause ...) from the configured chats.

type tgButton struct{ Text, Data string }

type tgMsgRef struct {
	Chat string
	ID   int
}

type tgUser struct {
	ID        int64  `json:"id"`
	FirstName string `json:"first_name"`
	Username  string `json:"username"`
}

type tgMessage struct {
	MessageID int `json:"message_id"`
	Chat      struct {
		ID int64 `json:"id"`
	} `json:"chat"`
	From    *tgUser    `json:"from"`
	Text    string     `json:"text"`
	ReplyTo *tgMessage `json:"reply_to_message"`
	// a forwarded message (Bot API 7+: forward_origin, older: forward_date)
	ForwardOrigin json.RawMessage `json:"forward_origin,omitempty"`
	ForwardDate   int64           `json:"forward_date,omitempty"`
}

func (m *tgMessage) forwarded() bool {
	return m.ForwardDate != 0 || (len(m.ForwardOrigin) > 0 && string(m.ForwardOrigin) != "null")
}

type tgUpdate struct {
	UpdateID int        `json:"update_id"`
	Message  *tgMessage `json:"message"`
	Callback *struct {
		ID      string     `json:"id"`
		From    tgUser     `json:"from"`
		Message *tgMessage `json:"message"`
		Data    string     `json:"data"`
	} `json:"callback_query"`
}

var tgAPI = "https://api.telegram.org"

func tgChats(s Settings) []string {
	return strings.FieldsFunc(s.TelegramChat, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
}

func (a *App) tgCall(token, method string, payload, out interface{}, timeout time.Duration) error {
	if token == "" {
		return errors.New("не указан токен бота")
	}
	body, _ := json.Marshal(payload)
	cl := &http.Client{Timeout: timeout}
	resp, err := cl.Post(tgAPI+"/bot"+token+"/"+method, "application/json", bytes.NewReader(body))
	if err != nil {
		// never leak the token in error messages
		return errors.New(strings.ReplaceAll(err.Error(), token, "***"))
	}
	defer resp.Body.Close()
	var r struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r) // audit: bounded answer
	if !r.OK {
		return fmt.Errorf("Telegram: HTTP %d %s", resp.StatusCode, r.Description)
	}
	if out != nil {
		return json.Unmarshal(r.Result, out)
	}
	return nil
}

func (a *App) sendTelegramTo(chat, text string, kb [][]tgButton, silent bool) (int, error) {
	return a.sendTelegramReply(chat, text, kb, silent, 0)
}

// sendTelegramReply sends a message, as a reply to replyTo when it is set.
func (a *App) sendTelegramReply(chat, text string, kb [][]tgButton, silent bool, replyTo int) (int, error) {
	s := a.Settings()
	payload := map[string]interface{}{"chat_id": chat, "text": text, "parse_mode": "HTML",
		"disable_web_page_preview": true, "disable_notification": silent}
	if replyTo > 0 {
		payload["reply_to_message_id"] = replyTo
		payload["allow_sending_without_reply"] = true
	}
	if len(kb) > 0 {
		var rows [][]map[string]string
		for _, row := range kb {
			var r []map[string]string
			for _, b := range row {
				r = append(r, map[string]string{"text": b.Text, "callback_data": b.Data})
			}
			rows = append(rows, r)
		}
		payload["reply_markup"] = map[string]interface{}{"inline_keyboard": rows}
	}
	var m tgMessage
	err := a.tgCall(s.TelegramToken, "sendMessage", payload, &m, 15*time.Second)
	return m.MessageID, err
}

// sendTelegram sends a message to all configured chats.
func (a *App) sendTelegram(text string, kb [][]tgButton, silent bool) []tgMsgRef {
	var refs []tgMsgRef
	for _, chat := range tgChats(a.Settings()) {
		id, err := a.sendTelegramTo(chat, text, kb, silent)
		if err != nil {
			log.Printf("telegram %s: %v", chat, err)
			continue
		}
		refs = append(refs, tgMsgRef{chat, id})
	}
	return refs
}

// sendTelegramThread sends a follow-up of an incident: as a reply to the
// alert message in every chat where it was sent, otherwise as a new message.
func (a *App) sendTelegramThread(incidentID, text string, silent bool) {
	replies := map[string]int{}
	for try := 0; incidentID != "" && try < 6; try++ {
		if try > 0 {
			time.Sleep(2 * time.Second) // the alert message may still be on its way
		}
		a.mu.RLock()
		for k, id := range a.tgMsgs {
			if id != incidentID {
				continue
			}
			if i := strings.LastIndex(k, ":"); i > 0 {
				if n, err := strconv.Atoi(k[i+1:]); err == nil && n > replies[k[:i]] {
					replies[k[:i]] = n
				}
			}
		}
		a.mu.RUnlock()
		if len(replies) > 0 {
			break
		}
	}
	var refs []tgMsgRef
	for _, chat := range tgChats(a.Settings()) {
		id, err := a.sendTelegramReply(chat, text, nil, silent, replies[chat])
		if err != nil {
			log.Printf("telegram %s: %v", chat, err)
			continue
		}
		refs = append(refs, tgMsgRef{chat, id})
	}
	a.rememberTgMessages(refs, incidentID) // a reply to it is a comment too
}

func (a *App) testTelegram() error {
	s := a.Settings()
	if s.TelegramToken == "" || len(tgChats(s)) == 0 {
		return errors.New("не указан токен бота или chat id")
	}
	text := "🔔 Проверка уведомлений Zentrix CSL " + version.Version
	if s.TelegramCommands {
		text += "\nБот принимает команды — отправьте /help"
	}
	for _, chat := range tgChats(s) {
		if _, err := a.sendTelegramTo(chat, text, nil, false); err != nil {
			return fmt.Errorf("chat %s: %v", chat, err)
		}
	}
	return nil
}

// rememberTgMessages links alert messages to an incident so that a reply
// to the message becomes a comment.
func (a *App) rememberTgMessages(refs []tgMsgRef, incidentID string) {
	if incidentID == "" || len(refs) == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tgMsgs == nil {
		a.tgMsgs = map[string]string{}
	}
	for _, r := range refs {
		k := r.Chat + ":" + strconv.Itoa(r.ID)
		a.tgMsgs[k] = incidentID
		a.tgOrder = append(a.tgOrder, k)
	}
	for len(a.tgOrder) > 3000 {
		delete(a.tgMsgs, a.tgOrder[0])
		a.tgOrder = a.tgOrder[1:]
	}
}

// telegramLoop receives bot commands with long polling.
func (a *App) telegramLoop() {
	offset := 0
	token := ""
	errLogged := time.Time{}
	for {
		select {
		case <-a.quit:
			return
		default:
		}
		s := a.Settings()
		if !s.TelegramEnabled && !s.OnCall.EscOn || !s.TelegramCommands || s.TelegramToken == "" || len(tgChats(s))+len(staffChats(s)) == 0 {
			select {
			case <-a.quit:
				return
			case <-time.After(10 * time.Second):
			}
			continue
		}
		if token != s.TelegramToken {
			token, offset = s.TelegramToken, 0
		}
		var ups []tgUpdate
		err := a.tgCall(token, "getUpdates", map[string]interface{}{"offset": offset, "timeout": 50,
			"allowed_updates": []string{"message", "callback_query"}}, &ups, 70*time.Second)
		if err != nil {
			if time.Since(errLogged) > time.Hour {
				log.Printf("telegram bot: %v", err)
				errLogged = time.Now()
			}
			select {
			case <-a.quit:
				return
			case <-time.After(15 * time.Second):
			}
			continue
		}
		for _, u := range ups {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			a.handleTgUpdate(token, u)
		}
	}
}

func tgAllowed(s Settings, ids ...int64) bool {
	for _, c := range append(tgChats(s), staffChats(s)...) { // group chats and the on-call staff
		for _, id := range ids {
			if id != 0 && c == strconv.FormatInt(id, 10) {
				return true
			}
		}
	}
	return false
}

func (a *App) handleTgUpdate(token string, u tgUpdate) {
	s := a.Settings()
	if cb := u.Callback; cb != nil {
		var chatID int64
		if cb.Message != nil {
			chatID = cb.Message.Chat.ID
		}
		answer := "Доступ запрещён"
		// A-26: the chat of the message with the button must be a listed
		// one (a button of an alert forwarded to another group is refused)
		if tgAllowed(s, chatID) {
			answer = a.tgCallback(cb.Data, cb.From)
		}
		a.tgCall(token, "answerCallbackQuery", map[string]interface{}{"callback_query_id": cb.ID, "text": answer}, nil, 15*time.Second)
		return
	}
	m := u.Message
	if m == nil || strings.TrimSpace(m.Text) == "" {
		return
	}
	chat := strconv.FormatInt(m.Chat.ID, 10)
	var from int64
	if m.From != nil {
		from = m.From.ID
	}
	// A-26: the chat itself must be listed. A listed employee writing in
	// someone else's group used to get the answer (client cards with
	// addresses, contacts and AnyDesk IDs) posted to all of that group. In a
	// private chat the chat ID is the ID of the person, so the staff list
	// still works there.
	if !tgAllowed(s, m.Chat.ID) {
		a.sendTelegramTo(chat, "⛔ Доступ запрещён.\nChat ID этого чата: <code>"+chat+"</code> — добавьте его в настройки Zentrix CSL (Telegram → Chat ID), если это ваш чат.", nil, false)
		return
	}
	if m.forwarded() {
		// A-26: a forwarded text is someone else's words — «/pause …» or
		// «/ack all» sent by a stranger and forwarded by an employee is not
		// a command of the employee
		if strings.HasPrefix(strings.TrimSpace(m.Text), "/") {
			a.sendTelegramTo(chat, "Пересланные сообщения не выполняются как команды — наберите команду сами.", nil, true)
		}
		return
	}
	if f := strings.Fields(strings.ToLower(m.Text)); len(f) > 0 {
		switch strings.SplitN(f[0], "@", 2)[0] {
		case "/дежурю", "/shift", "/takeshift":
			a.sendTelegramTo(chat, a.takeShift(from), nil, true)
			return
		case "/id":
			a.sendTelegramTo(chat, "Chat ID этого чата: <code>"+chat+"</code>", nil, true)
			return
		}
	}
	// a reply to an alert message is a comment to the incident
	if m.ReplyTo != nil && !strings.HasPrefix(m.Text, "/") {
		a.mu.RLock()
		inc := a.tgMsgs[chat+":"+strconv.Itoa(m.ReplyTo.MessageID)]
		a.mu.RUnlock()
		if inc != "" && a.AddComment(inc, m.Text+tgAuthor(m.From), "telegram") {
			a.sendTelegramTo(chat, "💬 Комментарий добавлен к инциденту", nil, true)
		} else {
			a.sendTelegramTo(chat, "Не удалось найти инцидент для этого сообщения", nil, true)
		}
		return
	}
	reply := a.tgCommand(m.Text)
	if reply != "" {
		a.sendTelegramTo(chat, reply, nil, true)
	}
}

func tgAuthor(u *tgUser) string {
	if u == nil {
		return ""
	}
	if u.Username != "" {
		return " — @" + u.Username
	}
	if u.FirstName != "" {
		return " — " + u.FirstName
	}
	return ""
}

func (a *App) tgCallback(data string, from tgUser) string {
	p := strings.SplitN(data, ":", 2)
	if len(p) != 2 {
		return "Неизвестная команда"
	}
	switch p[0] {
	case "ack":
		a.Ack(p[1])
		return "✅ Подтверждено"
	case "p60":
		if a.SetPause(p[1], true, 60, "Telegram"+tgAuthor(&from)) {
			return "⏸ Режим обслуживания на 1 час"
		}
		return "Клиент не найден"
	case "chk":
		a.CheckNow(p[1])
		return "🔄 Проверка запущена"
	case "take":
		who := strings.TrimPrefix(tgAuthor(&from), " — ")
		if oc := a.Settings().OnCall; oc.staffByTg(from.ID) != nil {
			st := oc.staffByTg(from.ID)
			who = st.Name // the staff list knows the person by name
		}
		if who == "" {
			who = "Telegram"
		}
		if a.TakeAlert(p[1], who, "telegram") {
			return "🛠 Вы взяли тревогу в работу"
		}
		return "Тревога уже закрыта"
	case "dia":
		if _, err := a.DiagNowTelegram(p[1]); err != nil {
			return err.Error()
		}
		return "🔎 Диагностика запущена — результат придёт сообщением"
	}
	return "Неизвестная команда"
}

const tgHelp = `<b>Команды Zentrix CSL</b>
/status — общее состояние
/alerts — активные тревоги
/ack [номер|all] — подтвердить тревогу (без номера — все)
/pause клиент [время] — обслуживание: 30м, 2ч, 1д (по умолчанию 1 ч)
/resume клиент — возобновить мониторинг
/check [клиент] — проверить узлы сейчас
/client название — карточка клиента (контакты, провайдер, что делать)
/backups — резервные копии: что устарело или сломано
/disks — диски: что скоро заполнится, быстро растущие базы
/vms [клиент] — виртуальные машины Hyper-V: что выключено или не отвечает
/isp [клиент] — качество интернета за 7 дней
/security — безопасность: подбор паролей, новые администраторы, шифровальщики
/сроки [дней] — что истекает: лицензии, договоры, сертификаты, домены (по умолчанию 30 дней)
/oncall — кто дежурит, график и эскалация
/дежурю — взять дежурство на себя до конца смены (из личного чата сотрудника)
/id — Chat ID этого чата (для списка сотрудников)
/mute, /unmute — звук на компьютере администратора
Ответ на сообщение о сбое — комментарий к инциденту.`

var durRe = regexp.MustCompile(`^(\d+)\s*([a-zа-я]*)$`)

// parseDurMin parses "30м", "2ч", "1д", "90" (minutes) into minutes.
func parseDurMin(s string) (int, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	m := durRe.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, _ := strconv.Atoi(m[1])
	switch {
	case m[2] == "" || strings.HasPrefix(m[2], "m") || strings.HasPrefix(m[2], "м"):
		return n, n > 0
	case strings.HasPrefix(m[2], "h") || strings.HasPrefix(m[2], "ч"):
		return n * 60, n > 0
	case strings.HasPrefix(m[2], "d") || strings.HasPrefix(m[2], "д"):
		return n * 1440, n > 0
	}
	return 0, false
}

// matchClients finds clients by (part of) name.
func (a *App) matchClients(q string) []*Client {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	var exact, part []*Client
	for _, c := range a.sortedClients() {
		n := strings.ToLower(c.Name)
		if n == q {
			exact = append(exact, c)
		} else if strings.Contains(n, q) || strings.Contains(strings.ToLower(c.Tags), q) {
			part = append(part, c)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return part
}

func (a *App) activeAlertsSorted() []*Alert {
	var out []*Alert
	for _, al := range a.alerts {
		if al.Active && !al.Approved { // одобрённые (✅ ОК) в Telegram не уходят
			out = append(out, al)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Severity == "critical") != (out[j].Severity == "critical") {
			return out[i].Severity == "critical"
		}
		return out[i].Since.Before(out[j].Since)
	})
	return out
}

// statusText summarises the current state (used by /status and the daily report).
func (a *App) statusText(daily bool) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	now := time.Now()
	up, total, paused := 0, 0, 0
	for _, st := range a.status {
		switch st.State {
		case "paused":
			paused++
			continue
		case "disabled":
			continue
		}
		total++
		if st.State == "up" {
			up++
		}
	}
	online, pcOff, stale := 0, 0, 0
	for _, r := range a.agents {
		if now.Sub(r.LastSeen) < time.Duration(a.data.Settings.AgentOfflineMin)*time.Minute {
			online++
		} else if agentIsPC(r) {
			pcOff++ // a switched-off workstation is normal (pcrole.go)
			if _, st := pcStale(r, a.data.Settings, now); st {
				stale++
			}
		}
	}
	al := a.activeAlertsSorted()
	crit := 0
	for _, x := range al {
		if x.Severity == "critical" {
			crit++
		}
	}
	var b strings.Builder
	if daily {
		b.WriteString("☀️ <b>Zentrix CSL: ежедневная сводка</b>\n")
	}
	if len(al) == 0 {
		b.WriteString("🟢 <b>Всё работает</b>\n")
	} else {
		fmt.Fprintf(&b, "🔴 Сбоев: <b>%d</b>, 🟡 предупреждений: <b>%d</b>\n", crit, len(al)-crit)
	}
	fmt.Fprintf(&b, "Клиентов: %d · узлов доступно: %d из %d", len(a.data.Clients), up, total)
	if paused > 0 {
		fmt.Fprintf(&b, " · на обслуживании: %d", paused)
	}
	fmt.Fprintf(&b, "\nАгентов на связи: %d из %d", online, len(a.agents))
	if pcOff > 0 {
		fmt.Fprintf(&b, " (рабочих компьютеров выключено: %d", pcOff)
		if stale > 0 {
			fmt.Fprintf(&b, ", давно не на связи: %d", stale)
		}
		b.WriteString(")")
	}
	if sh, ok := a.data.Settings.OnCall.shiftAt(now); ok {
		fmt.Fprintf(&b, "\n🛡 Дежурит: %s (до %s)", html.EscapeString(sh.Name), ruWeekdays(sh.To.Local().Format("Mon 15:04")))
	}
	for i, x := range al {
		if i == 10 {
			fmt.Fprintf(&b, "\n… и ещё %d", len(al)-10)
			break
		}
		icon := "🔴"
		if x.Severity != "critical" {
			icon = "🟡"
		}
		fmt.Fprintf(&b, "\n%s %s <i>(%s)</i>", icon, html.EscapeString(trimRunes(x.Title, 120)), humanDuration(now.Sub(x.Since)))
	}
	if daily {
		// incidents of the last 24 hours
		n := 0
		var down time.Duration
		for _, in := range a.incidents {
			if in.Closed == "silent" || in.Start.Before(now.Add(-24*time.Hour)) {
				continue
			}
			n++
			down += in.Duration(now)
		}
		fmt.Fprintf(&b, "\nИнцидентов за сутки: %d", n)
		if lines := a.ispDailyLinesLocked(now); len(lines) > 0 {
			b.WriteString("\n📶 Обрывы интернета за сутки: " + strings.Join(lines, "; "))
		}
		if lines := a.secDailyLinesLocked(now); len(lines) > 0 {
			b.WriteString("\n🛡 Безопасность: " + html.EscapeString(strings.Join(lines, "; ")))
		}
		if lines := a.deadlineDailyLinesLocked(now); len(lines) > 0 {
			b.WriteString("\n📅 Сроки на неделю: " + html.EscapeString(strings.Join(lines, "; ")))
		}
		if lines := a.recurringDailyLinesLocked(now); len(lines) > 0 {
			b.WriteString("\n⏱ Регламент: " + html.EscapeString(strings.Join(lines, "; ")))
		}
		if a.soundOff {
			b.WriteString("\n🔇 Звук на ПК выключен")
		}
		// самодиагностика панели (selfcheck.go, 1.0.262): место на диске
		// данных, ошибки data.json, возраст копии данных
		if line := a.selfDiagLineLocked(now); line != "" {
			b.WriteString("\n🩺 Панель: " + line)
		}
	}
	return b.String()
}

func (a *App) tgCommand(text string) string {
	f := strings.Fields(strings.TrimSpace(text))
	if len(f) == 0 {
		return ""
	}
	cmd := strings.ToLower(f[0])
	if i := strings.IndexByte(cmd, '@'); i > 0 {
		cmd = cmd[:i]
	}
	args := f[1:]
	switch cmd {
	case "/start", "/help", "/помощь":
		return tgHelp
	case "/status", "/статус":
		return a.statusText(false)
	case "/oncall", "/дежурный", "/дежурство", "/дежурства":
		return a.onCallText()
	case "/alerts", "/problems", "/тревоги":
		a.mu.RLock()
		al := a.activeAlertsSorted()
		a.mu.RUnlock()
		if len(al) == 0 {
			return "🟢 Активных тревог нет"
		}
		var b strings.Builder
		for i, x := range al {
			if i == 30 {
				break
			}
			icon := "🔴"
			if x.Severity != "critical" {
				icon = "🟡"
			}
			ack := ""
			if x.Acked {
				ack = " ✔"
			}
			fmt.Fprintf(&b, "%d. %s <b>%s</b>%s\n   %s · %s\n", i+1, icon, html.EscapeString(trimRunes(x.Title, 100)), ack,
				html.EscapeString(trimRunes(x.Message, 160)), humanDuration(time.Since(x.Since)))
		}
		b.WriteString("\nПодтвердить: /ack номер или /ack all")
		return b.String()
	case "/ack":
		if len(args) == 0 || strings.EqualFold(args[0], "all") || args[0] == "все" {
			a.Ack("")
			return "✅ Все тревоги подтверждены"
		}
		n, err := strconv.Atoi(args[0])
		a.mu.RLock()
		al := a.activeAlertsSorted()
		a.mu.RUnlock()
		if err != nil || n < 1 || n > len(al) {
			return "Укажите номер из списка /alerts"
		}
		a.Ack(al[n-1].ID)
		return "✅ Подтверждено: " + html.EscapeString(al[n-1].Title)
	case "/pause", "/resume":
		if len(args) == 0 {
			return "Укажите клиента: " + cmd + " название"
		}
		minutes := 60
		nameArgs := args
		if cmd == "/pause" && len(args) > 1 {
			if m, ok := parseDurMin(args[len(args)-1]); ok {
				minutes, nameArgs = m, args[:len(args)-1]
			}
		}
		a.mu.RLock()
		cs := a.matchClients(strings.Join(nameArgs, " "))
		a.mu.RUnlock()
		if len(cs) == 0 {
			return "Клиент не найден"
		}
		if len(cs) > 1 {
			var names []string
			for _, c := range cs {
				names = append(names, c.Name)
			}
			return "Найдено несколько клиентов: " + html.EscapeString(strings.Join(names, ", ")) + ". Уточните название."
		}
		if cmd == "/resume" {
			a.SetPause(cs[0].ID, false, 0, "Telegram")
			return "▶ Мониторинг возобновлён: " + html.EscapeString(cs[0].Name)
		}
		a.SetPause(cs[0].ID, true, minutes, "Telegram")
		return fmt.Sprintf("⏸ %s — обслуживание на %s", html.EscapeString(cs[0].Name), humanDuration(time.Duration(minutes)*time.Minute))
	case "/check":
		id := ""
		if len(args) > 0 {
			a.mu.RLock()
			cs := a.matchClients(strings.Join(args, " "))
			a.mu.RUnlock()
			if len(cs) != 1 {
				return "Клиент не найден или найдено несколько"
			}
			id = cs[0].ID
		}
		a.CheckNow(id)
		return "🔄 Проверка запущена. Результат — /status через несколько секунд."
	case "/backups", "/бэкапы", "/копии":
		return a.backupsText()
	case "/disks", "/диски":
		return a.disksText()
	case "/vms", "/vm", "/вм":
		return a.vmsText(strings.Join(args, " "))
	case "/deadlines", "/сроки", "/календарь":
		days := 30
		if len(args) > 0 {
			if n, err := strconv.Atoi(args[0]); err == nil && n > 0 && n <= 3650 {
				days = n
			}
		}
		return a.deadlinesText(days)
	case "/security", "/sec", "/безопасность":
		return a.securityText()
	case "/isp", "/интернет", "/канал":
		return a.ispText(strings.Join(args, " "))
	case "/client", "/клиент":
		a.mu.RLock()
		defer a.mu.RUnlock()
		cs := a.matchClients(strings.Join(args, " "))
		if len(cs) == 0 {
			return "Клиент не найден"
		}
		return a.clientCardText(cs[0])
	case "/mute", "/unmute":
		a.mu.Lock()
		a.soundOff = cmd == "/mute"
		a.updateTrayLocked()
		a.mu.Unlock()
		if cmd == "/mute" {
			return "🔇 Звук на компьютере администратора выключен"
		}
		return "🔔 Звук включён"
	}
	return "Неизвестная команда. /help — список команд"
}

// clientCardText renders the client card for Telegram (without secrets).
func (a *App) clientCardText(c *Client) string {
	e := html.EscapeString
	var b strings.Builder
	fmt.Fprintf(&b, "<b>%s</b>", e(c.Name))
	if c.Address != "" {
		fmt.Fprintf(&b, "\n📍 %s", e(c.Address))
	}
	if c.WorkHours != "" {
		fmt.Fprintf(&b, "\n🕘 %s", e(c.WorkHours))
	}
	for _, ct := range c.Contacts {
		if ct.Name == "" && ct.Phone == "" {
			continue
		}
		fmt.Fprintf(&b, "\n📞 %s %s %s", e(ct.Name), e(ct.Role), e(ct.Phone))
	}
	if c.ISP != "" || c.ISPPhone != "" {
		fmt.Fprintf(&b, "\n🌐 Провайдер: %s %s %s", e(c.ISP), e(c.ISPPhone), e(c.ISPContract))
	}
	if c.RemoteAccess != "" {
		fmt.Fprintf(&b, "\n🖥 %s", e(trimRunes(c.RemoteAccess, 300)))
	}
	for _, h := range c.Hosts {
		st := a.status[h.ID]
		state := "?"
		if st != nil {
			switch st.State {
			case "up":
				state = "🟢"
			case "down":
				state = "🔴"
			case "paused":
				state = "⏸"
			default:
				state = "⚪"
			}
		}
		addr := hostAddrText(h)
		fmt.Fprintf(&b, "\n%s %s <code>%s</code>", state, e(h.Name), e(addr))
	}
	if c.Instructions != "" {
		fmt.Fprintf(&b, "\n\n⚡ <b>Что делать при сбое:</b>\n%s", e(trimRunes(c.Instructions, 1500)))
	}
	return b.String()
}

// dailyLoop sends the daily Telegram summary.
func (a *App) dailyCheck(now time.Time) {
	s := a.Settings()
	if !s.TelegramEnabled || s.TelegramDaily == "" {
		return
	}
	m, ok := parseHM(s.TelegramDaily)
	if !ok || now.Hour()*60+now.Minute() < m {
		return
	}
	today := now.Format("2006-01-02")
	a.mu.Lock()
	if a.lastDaily == today {
		a.mu.Unlock()
		return
	}
	a.lastDaily = today
	a.mu.Unlock()
	go a.sendTelegram(a.statusText(true), nil, false)
}
