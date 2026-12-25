package admin

// Подтверждённые (легитимные) сработки — 1.0.266, просьба владельца:
// «по нажатию кнопки „Подтвердить" данная сработка проверяется по всему
// списку для всех клиентов, становится легитимной, автоматически заносится
// в базу и больше не появляется в уведомлениях» — для ВСЕХ тревог, не
// только копий.
//
// Подпись сработки (alertLegitSig) одна для всех клиентов:
//   - тревоги агентов «agent:<id>:<проверка>» → «agent:*:<проверка>» —
//     та же проверка того же объекта (диск C:, служба X, копия Y, угроза Z)
//     на любом сервере любого клиента;
//   - остальные (узлы «host:<id>» и т.п.) общего смысла между клиентами не
//     имеют — подпись = точный ключ;
//   - заявки пользователей (call:) не легитимируются никогда.
// В подпись входит важность: подтверждённое «ВАЖНО» при переходе в
// «КРИТИЧНО» — новая сработка, она появится (защита от тихой потери
// настоящей аварии).
//
// Список хранится в Settings.AlertLegit (база), снять подтверждение —
// «Тревоги → ✔ Подтверждённые» (POST alerts/legit/remove).

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// AlertLegit — одна подтверждённая сработка.
type AlertLegit struct {
	Sig    string    `json:"sig"`
	Title  string    `json:"title"`            // пример заголовка — для списка
	Client string    `json:"client,omitempty"` // у кого подтвердили впервые
	At     time.Time `json:"at"`
}

func alertLegitSig(key, severity string) string {
	if key == "" || strings.HasPrefix(key, "call:") {
		return ""
	}
	if strings.HasPrefix(key, "agent:") {
		rest := key[len("agent:"):]
		if i := strings.IndexByte(rest, ':'); i > 0 && i < len(rest)-1 {
			return "agent:*:" + rest[i+1:] + "|" + severity
		}
	}
	return key + "|" + severity
}

func (a *App) alertLegitLocked(key, severity string) bool {
	sig := alertLegitSig(key, severity)
	if sig == "" {
		return false
	}
	for _, l := range a.data.Settings.AlertLegit {
		if l.Sig == sig {
			return true
		}
	}
	return false
}

// legitimizeAlertLocked: подтверждение тревоги id — подпись в базу, все
// активные тревоги с той же подписью у всех клиентов закрываются (тихо).
// Копии дополнительно попадают в LegitBackups (статус «подтверждено» в
// таблицах копий). Возвращает число закрытых тревог; под a.mu.
func (a *App) legitimizeAlertLocked(id string) (closed int, ok bool) {
	var src *Alert
	for _, al := range a.alerts {
		if al.ID == id {
			src = al
			break
		}
	}
	if src == nil {
		return 0, false
	}
	sig := alertLegitSig(src.Key, src.Severity)
	if sig == "" {
		return 0, false
	}
	if i := strings.Index(src.Key, ":backup:"); i >= 0 && strings.HasPrefix(src.Key, "agent:") {
		_, bc := a.legitimizeBackupLocked(src.Key[i+len(":backup:"):])
		closed += bc
	}
	if !a.alertLegitLocked(src.Key, src.Severity) {
		a.data.Settings.AlertLegit = append(a.data.Settings.AlertLegit, AlertLegit{
			Sig: sig, Title: src.Title, Client: a.clientName(src.ClientID), At: time.Now()})
	}
	var keys []string
	for _, al := range a.alerts {
		if al.Active && alertLegitSig(al.Key, al.Severity) == sig {
			keys = append(keys, al.Key)
		}
	}
	for _, k := range keys {
		a.resolveLocked(k, "Сработка подтверждена администратором — легитимна для всех клиентов", true)
		closed++
	}
	a.logLocked("info", src.ClientID, "✔ Сработка подтверждена для всех клиентов: "+src.Title,
		"Занесена в «Подтверждённые сработки», закрыто тревог: "+strconv.Itoa(closed)+". Снять подтверждение — «Тревоги → ✔ Подтверждённые».")
	a.updateTrayLocked()
	a.requestSave()
	return closed, true
}

// apiAlertLegit: GET alerts/legit — список; POST alerts/legit/remove {sig}.
func (a *App) apiAlertLegit(w http.ResponseWriter, r *http.Request, remove bool) {
	if !remove {
		a.mu.RLock()
		out := append([]AlertLegit{}, a.data.Settings.AlertLegit...)
		a.mu.RUnlock()
		writeJSON(w, map[string]interface{}{"items": out})
		return
	}
	var req struct {
		Sig string `json:"sig"`
	}
	if err := readJSON(r, &req); err != nil || req.Sig == "" {
		writeErr(w, 400, "не указана сработка")
		return
	}
	a.mu.Lock()
	list := a.data.Settings.AlertLegit[:0:0]
	removed := ""
	for _, l := range a.data.Settings.AlertLegit {
		if l.Sig == req.Sig {
			removed = l.Title
			continue
		}
		list = append(list, l)
	}
	a.data.Settings.AlertLegit = list
	// копия: снять и её статус «подтверждено» (LegitBackups), иначе
	// вердикт продолжал бы считать источник легитимным
	if rest := strings.TrimPrefix(req.Sig, "agent:*:backup:"); rest != req.Sig && removed != "" {
		if i := strings.LastIndexByte(rest, '|'); i >= 0 {
			rest = rest[:i]
		}
		a.data.Settings.LegitBackups = dropPattern(a.data.Settings.LegitBackups, ignorePattern(rest))
	}
	if removed != "" {
		a.logLocked("info", "", "Подтверждение снято: "+removed, "Сработка снова отслеживается для всех клиентов")
	}
	a.mu.Unlock()
	a.requestSave()
	writeJSON(w, map[string]interface{}{"ok": removed != ""})
}

// dropPattern убирает элемент из списка «через запятую».
func dropPattern(list, pat string) string {
	var out []string
	for _, p := range strings.Split(list, ",") {
		if p = strings.TrimSpace(p); p != "" && p != pat {
			out = append(out, p)
		}
	}
	return strings.Join(out, ", ")
}
