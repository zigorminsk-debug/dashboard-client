package admin

// Регламент работ (1.0.74): повторяющиеся обязанности по клиенту — «проверить
// восстановление из резервной копии», «ревизия дисков», «сменить пароль
// роутера». Это не окна обслуживания ( MaintWindow — просто «не звонить»):
// регламент отвечает на вопрос «что мы должны были сделать и делали ли».
//
// Правило: заголовок + периодичность в днях + когда последний раз выполнено.
// Просроченное — на странице «Сроки» (сводно по клиентам) и в шапке вкладки
// «Учёт времени» клиента. Выполнение пишется в журнал работ (WorkEntry,
// источник «регламент») и в журнал Zentrix CSL — тот же акт за месяц видит
// регламентные работы.
//
// Хранение — Client.Recurring в общем файле данных, как Deadlines; сохранение
// клиента из формы их не затирает (apiSaveClient переносит старые, как Works).

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// RecurringTask is one recurring duty of a client.
type RecurringTask struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`              // «Проверить восстановление из резервной копии»
	EveryDays int       `json:"everyDays"`          // 7…3650
	LastDone  string    `json:"lastDone,omitempty"` // YYYY-MM-DD; пусто — не выполнялось
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// recurringState is the computed status of a rule for the UI and the report.
type recurringState struct {
	ID        string `json:"id"`
	ClientID  string `json:"clientId,omitempty"`
	Client    string `json:"client,omitempty"`
	Title     string `json:"title"`
	EveryDays int    `json:"everyDays"`
	LastDone  string `json:"lastDone,omitempty"`
	Note      string `json:"note,omitempty"`
	// State: never — не выполнялось ни разу; overdue — просрочено; ok — в графике
	State   string `json:"state"`
	Overdue string `json:"overdue,omitempty"` // «14 дн назад» для overdue
}

// recurringStatus computes the status of one rule.
func recurringStatus(t RecurringTask, now time.Time) string {
	if t.LastDone == "" {
		return "never"
	}
	if d, ok := parseDate(t.LastDone); ok {
		if now.Sub(d) > time.Duration(t.EveryDays)*24*time.Hour {
			return "overdue"
		}
	}
	return "ok"
}

// overdueSince: сколько дней назад истёк срок правила («просрочено N дн»).
func overdueSince(t RecurringTask, now time.Time) string {
	base := t.LastDone
	d, ok := parseDate(base)
	if !ok {
		return ""
	}
	n := int(now.Sub(d).Hours()/24) - t.EveryDays
	if n < 0 {
		n = 0
	}
	return pluralDays(n)
}

// recurringOfClientLocked builds the status list of one client's rules.
func recurringOfClientLocked(c *Client, now time.Time) []recurringState {
	out := []recurringState{}
	for _, t := range c.Recurring {
		out = append(out, recurringState{
			ID: t.ID, ClientID: c.ID, Client: c.Name, Title: t.Title,
			EveryDays: t.EveryDays, LastDone: t.LastDone, Note: t.Note,
			State: recurringStatus(t, now), Overdue: overdueSince(t, now),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		oi, oj := out[i].State == "ok", out[j].State == "ok"
		if oi != oj {
			return !oi // просроченные и «не выполнялось» — первыми
		}
		return out[i].Title < out[j].Title
	})
	return out
}

// recurringOverdueCountLocked: сколько правил клиента просрочено или ни разу
// не выполнялось (для плитки «Сроки» и отчёта).
func (a *App) recurringOverdueCountLocked(now time.Time) int {
	n := 0
	for _, c := range a.data.Clients {
		for _, t := range c.Recurring {
			if s := recurringStatus(t, now); s != "ok" {
				n++
			}
		}
	}
	return n
}

// recurringDailyLinesLocked: просроченные правила — строка ежедневной сводки
// Telegram (как «Сроки на неделю»): до 5 правил, дальше счётчик.
func (a *App) recurringDailyLinesLocked(now time.Time) []string {
	var out []string
	n := 0
	for _, c := range a.data.Clients {
		for _, t := range c.Recurring {
			if s := recurringStatus(t, now); s == "ok" {
				continue
			}
			n++
			if len(out) < 5 {
				kind := "не выполнялось"
				if s := recurringStatus(t, now); s == "overdue" {
					if o := overdueSince(t, now); o != "" {
						kind = "просрочено " + o
					} else {
						kind = "просрочено"
					}
				}
				out = append(out, c.Name+": "+t.Title+" — "+kind)
			}
		}
	}
	if n > len(out) {
		out = append(out, fmt.Sprintf("и ещё %d", n-len(out)))
	}
	return out
}

// findRecurring returns a rule of a client.
func findRecurring(c *Client, id string) (int, *RecurringTask) {
	for i := range c.Recurring {
		if c.Recurring[i].ID == id {
			return i, &c.Recurring[i]
		}
	}
	return -1, nil
}

// apiRecurring:
// GET recurring[?client=ID] — правила со статусами (по всем клиентам или одного);
// POST recurring {clientId, task} — добавить или изменить;
// POST recurring/<client>/<id>/done {date?, minutes?} — выполнено сегодня
//
//	(пишется в «Учёт времени», источник «регламент»);
//
// DELETE recurring/<client>/<id>.
func (a *App) apiRecurring(w http.ResponseWriter, r *http.Request, seg []string) {
	now := time.Now()
	switch {
	case len(seg) == 1 && r.Method == "GET":
		a.mu.RLock()
		var items []recurringState
		if id := r.URL.Query().Get("client"); id != "" {
			if c := a.findClient(id); c != nil {
				items = recurringOfClientLocked(c, now)
			}
		} else {
			for _, c := range a.data.Clients {
				items = append(items, recurringOfClientLocked(c, now)...)
			}
			sort.Slice(items, func(i, j int) bool { return items[i].Client < items[j].Client })
		}
		a.mu.RUnlock()
		if items == nil {
			items = []recurringState{}
		}
		writeJSON(w, map[string]interface{}{"items": items})

	case len(seg) == 1 && r.Method == "POST":
		if r.Header.Get("X-NM-Role") == "view" {
			writeErr(w, 403, "нет прав: рабочее место только для просмотра")
			return
		}
		var req struct {
			ClientID string        `json:"clientId"`
			Task     RecurringTask `json:"task"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		t := req.Task
		t.Title = strings.TrimSpace(t.Title)
		if len([]rune(t.Title)) > 200 {
			t.Title = string([]rune(t.Title)[:200])
		}
		if t.Title == "" {
			writeErr(w, 400, "опишите правило (например «Проверить восстановление из резервной копии»)")
			return
		}
		if t.EveryDays < 1 || t.EveryDays > 3650 {
			writeErr(w, 400, "периодичность — от 1 до 3650 дней")
			return
		}
		t.Note = strings.TrimSpace(t.Note)
		a.mu.Lock()
		c := a.findClient(req.ClientID)
		if c == nil {
			a.mu.Unlock()
			writeErr(w, 404, "клиент не найден")
			return
		}
		verb := "Добавлено правило регламента"
		if t.ID == "" {
			t.ID = newID()
			t.CreatedAt = now
			c.Recurring = append(c.Recurring, t)
		} else {
			i, old := findRecurring(c, t.ID)
			if old == nil {
				a.mu.Unlock()
				writeErr(w, 404, "правило не найдено")
				return
			}
			t.CreatedAt = old.CreatedAt
			t.LastDone = old.LastDone // LastDone меняется только через /done
			c.Recurring[i] = t
			verb = "Изменено правило регламента"
		}
		a.logLocked("info", c.ID, verb+": "+c.Name, t.Title+" — каждые "+strconv.Itoa(t.EveryDays)+" дн.")
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, map[string]string{"id": t.ID})

	case len(seg) == 4 && seg[3] == "done" && r.Method == "POST":
		if r.Header.Get("X-NM-Role") == "view" {
			writeErr(w, 403, "нет прав: рабочее место только для просмотра")
			return
		}
		var req struct {
			Date    string `json:"date,omitempty"`
			Minutes int    `json:"minutes,omitempty"`
		}
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		done := now.Format(dateLayout)
		if req.Date != "" {
			if d, ok := parseDate(req.Date); ok {
				done = d.Format(dateLayout)
			}
		}
		if req.Minutes < 0 {
			req.Minutes = 0
		}
		if req.Minutes > 1440 {
			req.Minutes = 1440
		}
		a.mu.Lock()
		c := a.findClient(seg[1])
		if c == nil {
			a.mu.Unlock()
			writeErr(w, 404, "клиент не найден")
			return
		}
		_, t := findRecurring(c, seg[2])
		if t == nil {
			a.mu.Unlock()
			writeErr(w, 404, "правило не найдено")
			return
		}
		who := whoUser(r)
		t.LastDone = done
		if req.Minutes > 0 {
			title := "Регламент: " + t.Title
			if len([]rune(title)) > workTitleMax {
				title = string([]rune(title)[:workTitleMax])
			}
			c.Works = append(c.Works, WorkEntry{
				ID: newID(), Date: done, Minutes: req.Minutes,
				Title: title, Source: "recurring", RefID: t.ID,
			})
		}
		a.logLocked("info", c.ID, "Регламент выполнен: "+c.Name,
			t.Title+" ("+strconv.Itoa(t.EveryDays)+" дн.) — отмечено "+done+
				"; в «Учёт времени» добавлено "+strconv.Itoa(req.Minutes)+" мин ("+who+").")
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, map[string]bool{"ok": true})

	case len(seg) == 3 && r.Method == "DELETE":
		if r.Header.Get("X-NM-Role") == "view" {
			writeErr(w, 403, "нет прав: рабочее место только для просмотра")
			return
		}
		a.mu.Lock()
		c := a.findClient(seg[1])
		if c == nil {
			a.mu.Unlock()
			writeErr(w, 404, "клиент не найден")
			return
		}
		i, t := findRecurring(c, seg[2])
		if t == nil {
			a.mu.Unlock()
			writeErr(w, 404, "правило не найдено")
			return
		}
		title := t.Title
		c.Recurring = append(c.Recurring[:i], c.Recurring[i+1:]...)
		a.logLocked("info", c.ID, "Удалено правило регламента: "+c.Name, title)
		a.mu.Unlock()
		a.requestSave()
		writeJSON(w, map[string]bool{"ok": true})

	default:
		writeErr(w, 404, "неизвестный запрос")
	}
}
