package admin

// Аудит просмотра секретов (1.0.75, пункт 10 плана «инструменты»): каждое
// раскрытие пароля — «Показать» учётных данных клиента, «Копировать пароль»
// узла или удалённого доступа — пишется в журнал Zentrix CSL: кто и что смотрел.
// Значения секретов в журнале НЕ публикуются — только что открыто.
//
// Интерфейс помечает кнопки копирования секретов атрибутом data-reveal
// (recurring-модуль не участвует); глобальный обработчик щелчка шлёт
// POST /api/audit/reveal {what, clientId}. Роль «только просмотр» секретов
// не получает вообще (hideSecrets), поэтому у неё таких кнопок нет.

import (
	"net/http"
	"strings"
	"time"
)

// revealDedup: не писать в журнал одну и ту же пару (пользователь, what,
// клиент) чаще раза в 5 минут — щелчки «Показать» подряд не захламляют
// журнал, но каждый новый просмотр виден.
var revealDedup = map[string]time.Time{}

// apiRevealAudit: POST /api/audit/reveal {what, clientId}.
func (a *App) apiRevealAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "method not allowed")
		return
	}
	var req struct {
		What     string `json:"what"`
		ClientID string `json:"clientId"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "неверные данные: "+err.Error())
		return
	}
	what := strings.TrimSpace(req.What)
	if len([]rune(what)) > 200 {
		what = string([]rune(what)[:200])
	}
	if what == "" {
		writeErr(w, 400, "укажите, какой секрет просмотрен")
		return
	}
	who := whoUser(r)
	key := who + "|" + what + "|" + req.ClientID
	a.mu.Lock()
	if last, ok := revealDedup[key]; ok && time.Since(last) < 5*time.Minute {
		a.mu.Unlock()
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	revealDedup[key] = time.Now()
	if len(revealDedup) > 1000 {
		revealDedup = map[string]time.Time{key: time.Now()}
	}
	title := "Просмотр секрета"
	if req.ClientID != "" {
		if c := a.findClient(req.ClientID); c != nil {
			title += ": " + c.Name
		}
	}
	a.logLocked("info", req.ClientID, title, what+" — пользователь "+who+". Значение в журнале не публикуется.")
	a.mu.Unlock()
	writeJSON(w, map[string]bool{"ok": true})
}
