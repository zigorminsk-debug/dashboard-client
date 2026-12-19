package admin

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Автодействия по правилам (п.11 плана): у правила — условие (тревога:
// подстрока в ключе или названии, минимальная важность, клиент) и действие —
// разрешённая удалённая команда агенту. Тревога совпала — команда ставится в
// очередь сама. Перезарядка (кулдаун) не даёт молотить при флапе, запись в
// журнале и Telegram показывает, что сделано. Перечислено в README «Автодействия».

// Rule — одно автодействие.
type Rule struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Enabled     bool      `json:"enabled"`
	ClientID    string    `json:"clientId,omitempty"`    // пусто — все клиенты
	Match       string    `json:"match"`                 // подстрока в ключе или названии тревоги (без регистра)
	MinSeverity string    `json:"minSeverity,omitempty"` // "", warning, critical
	Action      string    `json:"action"`                // из ruleCommands
	Arg         string    `json:"arg,omitempty"`         // имя службы / текст сообщения
	CooldownMin int       `json:"cooldownMin,omitempty"` // между срабатываниями; 0 — ruleDefaultCooldown
	LastFired   time.Time `json:"lastFired,omitempty"`   // последняя попытка (перезарядка)
	FireCount   int       `json:"fireCount,omitempty"`
	LastResult  string    `json:"lastResult,omitempty"` // что сделано (или почему нет)
	LastAt      time.Time `json:"lastAt,omitempty"`
}

const ruleDefaultCooldown = 30 // минут

// ruleCommands — разрешённые для правил команды (безопасное подмножество
// allowedCommands из actions.go): перезагрузка, обновление агента, установка
// агента и установка обновлений правилами не выполняются — слишком серьёзно
// для автоматики.
var ruleCommands = map[string]string{
	"service-restart": "Перезапуск службы",
	"service-start":   "Запуск службы",
	"service-stop":    "Остановка службы",
	"clean-temp":      "Очистка временных файлов",
	"flush-dns":       "Сброс кэша DNS",
	"refresh":         "Обновление данных",
	"sw-scan":         "Опись установленных программ",
	"wu-scan":         "Проверка обновлений Windows",
	"msg":             "Сообщение пользователям на экран",
	"av-update":       "Обновление баз антивируса",
	"threat-heal":     "Лечение угрозы",
}

// rulesActionOK checks the rule fields; the message explains what is wrong.
func ruleActionOK(r *Rule) error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("укажите название правила")
	}
	if len(r.Name) > 100 {
		return fmt.Errorf("название длиннее 100 знаков")
	}
	if strings.TrimSpace(r.Match) == "" {
		return fmt.Errorf("укажите условие — что искать в тревоге")
	}
	if len(r.Match) > 120 {
		return fmt.Errorf("условие длиннее 120 знаков")
	}
	switch r.MinSeverity {
	case "", "warning", "critical":
	default:
		return fmt.Errorf("неверная минимальная важность")
	}
	if _, ok := ruleCommands[r.Action]; !ok {
		return fmt.Errorf("недопустимое действие для правила")
	}
	if strings.HasPrefix(r.Action, "service-") && !cmdServiceRe.MatchString(strings.TrimSpace(r.Arg)) {
		return fmt.Errorf("укажите имя службы (буквы, цифры, пробелы, до 80 знаков)")
	}
	if r.Action == "msg" && strings.TrimSpace(r.Arg) == "" {
		return fmt.Errorf("укажите текст сообщения")
	}
	if r.Action == "msg" && len(r.Arg) > 400 {
		return fmt.Errorf("текст сообщения длиннее 400 знаков")
	}
	if r.CooldownMin < 0 || r.CooldownMin > 1440 {
		return fmt.Errorf("перезарядка 0–1440 минут (0 — стандартные %d)", ruleDefaultCooldown)
	}
	return nil
}

// ruleValidate: клиент проверяется по данным под блокировкой.
func (a *App) ruleValidate(r *Rule) error {
	if r.ClientID != "" && a.findClient(r.ClientID) == nil {
		return fmt.Errorf("клиент правила не найден")
	}
	return ruleActionOK(r)
}

// rulesAlertFiredLocked runs after a new active alert (or an escalation to
// critical) is raised: every enabled matching rule fires its action — unless
// the cooldown has not passed yet. a.mu is held.
func (a *App) rulesAlertFiredLocked(al *Alert) {
	if len(a.data.Rules) == 0 {
		return
	}
	now := time.Now()
	c := a.findClient(al.ClientID)
	for _, r := range a.data.Rules {
		if !r.Enabled {
			continue
		}
		r.LastAt = now
		if r.ClientID != "" && r.ClientID != al.ClientID {
			continue
		}
		cd := time.Duration(r.CooldownMin) * time.Minute
		if cd <= 0 {
			cd = ruleDefaultCooldown * time.Minute
		}
		if !r.LastFired.IsZero() && now.Sub(r.LastFired) < cd {
			continue
		}
		m := strings.ToLower(r.Match)
		if !strings.Contains(strings.ToLower(al.Key), m) && !strings.Contains(strings.ToLower(al.Title), m) {
			continue
		}
		if r.MinSeverity == "critical" && al.Severity != "critical" || r.MinSeverity == "warning" && al.Severity == "" {
			continue
		}
		r.LastFired = now
		if c == nil {
			r.LastResult = "клиент тревоги не найден"
			continue
		}
		rec := a.ruleAgentLocked(c, al)
		if rec == nil {
			r.LastResult = "нет агента с удалёнными командами"
			a.logLocked("warning", al.ClientID, "Автодействие не выполнено: "+r.Name,
				"У клиента нет агента Zentrix CSL с разрешёнными удалёнными командами.")
			continue
		}
		arg := strings.TrimSpace(r.Arg)
		cl, err := a.queueCommandLocked(rec.ID, r.Action, arg)
		if err != nil {
			r.LastResult = err.Error()
			a.logLocked("warning", al.ClientID, "Автодействие не выполнено: "+r.Name, err.Error())
			continue
		}
		r.FireCount++
		act := ruleCommands[r.Action]
		if arg != "" && r.Action != "msg" {
			act += ": " + arg
		}
		r.LastResult = act + " → " + rec.Hostname + " (" + cl.Status + ")"
		a.logLocked("info", al.ClientID, "Автодействие: "+r.Name,
			"Тревога «"+al.Title+"». Выполнено: "+act+" на "+rec.Hostname+".")
		text := "🤖 <b>Автодействие: " + escHTML(r.Name) + "</b>\n" + escHTML(c.Name) +
			" — тревога «" + escHTML(al.Title) + "»\nВыполнено: " + escHTML(act) + " на " + escHTML(rec.Hostname) +
			"\nКоманда поставлена в очередь агенту."
		go a.sendTelegram(text, nil, false)
	}
}

// escHTML escapes < > & for Telegram HTML.
func escHTML(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

// ruleAgentLocked: агент, которому пойдёт команда правила — тот же, что поднял
// тревогу, иначе самый свежий агент клиента с разрешёнными командами.
func (a *App) ruleAgentLocked(c *Client, al *Alert) *AgentRec {
	if al.AgentID != "" {
		if rec := a.agents[al.AgentID]; rec != nil && !rec.isVirtual() && rec.Report != nil && rec.Report.CommandsEnabled {
			return rec
		}
	}
	var best *AgentRec
	for _, rec := range a.agents {
		if rec.ClientID != c.ID || rec.isVirtual() || rec.Report == nil || !rec.Report.CommandsEnabled {
			continue
		}
		if best == nil || rec.LastSeen.After(best.LastSeen) {
			best = rec
		}
	}
	return best
}

// apiRules: GET — список, POST — добавить/обновить, DELETE /rules/<id>.
func (a *App) apiRules(w http.ResponseWriter, r *http.Request, seg []string) {
	view := r.Header.Get("X-NM-Role") == "view"
	m := r.Method
	switch {
	case m == "GET":
		a.mu.RLock()
		defer a.mu.RUnlock()
		out := make([]*Rule, 0, len(a.data.Rules))
		out = append(out, a.data.Rules...)
		writeJSON(w, out)
	case m == "POST" && len(seg) == 1:
		if view {
			writeErr(w, 403, "рабочее место «только просмотр» не меняет правила")
			return
		}
		var in *Rule
		if err := readJSON(r, &in); err != nil {
			writeErr(w, 400, "неверные данные: "+err.Error())
			return
		}
		in.Match = strings.TrimSpace(in.Match)
		in.Name = strings.TrimSpace(in.Name)
		in.Arg = strings.TrimSpace(in.Arg)
		a.mu.Lock()
		defer a.mu.Unlock()
		if err := a.ruleValidate(in); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if in.ID != "" {
			cur := a.findRule(in.ID)
			if cur == nil {
				writeErr(w, 404, "правило не найдено")
				return
			}
			in.LastFired, in.FireCount, in.LastResult, in.LastAt = cur.LastFired, cur.FireCount, cur.LastResult, cur.LastAt
			*cur = *in
			a.logLocked("info", "", "Правило «"+in.Name+"» изменено", "")
			writeJSON(w, cur)
			return
		}
		in.ID = newID()
		in.Enabled = true
		a.data.Rules = append(a.data.Rules, in)
		a.logLocked("info", "", "Добавлено правило «"+in.Name+"»", "")
		writeJSON(w, in)
	case m == "POST" && len(seg) == 3 && seg[2] == "toggle":
		if view {
			writeErr(w, 403, "рабочее место «только просмотр» не меняет правила")
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		cur := a.findRule(seg[1])
		if cur == nil {
			writeErr(w, 404, "правило не найдено")
			return
		}
		cur.Enabled = !cur.Enabled
		a.logLocked("info", "", "Правило «"+cur.Name+"»: "+map[bool]string{true: "включено", false: "выключено"}[cur.Enabled], "")
		writeJSON(w, cur)
	case m == "DELETE" && len(seg) == 2:
		if view {
			writeErr(w, 403, "рабочее место «только просмотр» не меняет правила")
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		keep := a.data.Rules[:0]
		found := false
		for _, r2 := range a.data.Rules {
			if r2.ID == seg[1] {
				found = true
				a.logLocked("info", "", "Правило «"+r2.Name+"» удалено", "")
				continue
			}
			keep = append(keep, r2)
		}
		if !found {
			writeErr(w, 404, "правило не найдено")
			return
		}
		a.data.Rules = keep
		writeJSON(w, map[string]bool{"ok": true})
	default:
		writeErr(w, 405, "метод не поддерживается")
	}
}

func (a *App) findRule(id string) *Rule {
	for _, r := range a.data.Rules {
		if r.ID == id {
			return r
		}
	}
	return nil
}
