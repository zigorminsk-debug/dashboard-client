package admin

// Пауза сигналов после обновления (1.0.66). Обновление программы (и агентов)
// кладёт мониторинг на десятки секунд: агенты не успевают отчитаться, рабочие
// места теряют сервер — и после запуска новой версии сыпались уведомления и
// звуки по проблемам, которых на самом деле нет. Теперь InstallUpdate перед
// перезапуском сохраняет снимок «кто был на связи» (update-grace.json), а
// новый процесс приглушает уведомления (трей, звук, Telegram, эскалация) для
// новых тревог, пока все агенты снимка не отчитаются — но не дольше
// updateGraceMax (5 минут, не больше даже если сеть лежит). Сами тревоги
// поднимаются как обычно: в панели и журнале всё видно. Заявки «позвать
// администратора» не глушатся никогда — человек нажал кнопку сам.
// Команда «⬆ Обновить» агенту ставит агенту персональную паузу
// (AgentRec.UpdateGrace): «агент не выходит на связь» не поднимается,
// пока агент перезапускается для установки новой версии.

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
)

const (
	updateGraceMax    = 5 * time.Minute  // максимум тишины после обновления
	updateGraceMaxAge = 10 * time.Minute // снимок старее — обновление не удалось, не глушим
	// remoteLossNotifyAfter: рабочее место молчит о потере сервера, пока
	// сервера нет непрерывно это время (обновление укладывается с запасом).
	remoteLossNotifyAfter = 5 * time.Minute
)

// updateGrace: снимок агентов, бывших на связи перед обновлением.
type updateGrace struct {
	At     time.Time
	Agents map[string]bool
}

// writeUpdateGraceLocked сохраняет снимок перед перезапуском после установки
// обновления (a.mu held; вызывается из InstallUpdate перед Quit).
func (a *App) writeUpdateGraceLocked() {
	interval := time.Duration(a.data.Settings.AgentInterval) * time.Second
	if interval <= 0 {
		interval = time.Minute
	}
	ids := make([]string, 0, len(a.agents))
	for id, rec := range a.agents {
		if rec.Source == "" && !rec.isVirtual() && time.Since(rec.LastSeen) <= 2*interval+time.Minute {
			ids = append(ids, id)
		}
	}
	b, err := json.Marshal(&struct {
		At     time.Time `json:"at"`
		Agents []string  `json:"agents"`
	}{time.Now(), ids})
	if err == nil {
		writeFileAtomic(filepath.Join(a.dir, "update-grace.json"), b)
	}
}

// loadUpdateGrace читает снимок, оставленный обновлением (New): пауза сигналов
// до связи со всеми агентами снимка, но не дольше updateGraceMax.
func (a *App) loadUpdateGrace() {
	p := filepath.Join(a.dir, "update-grace.json")
	b, err := os.ReadFile(p)
	os.Remove(p) // снимок одноразовый: прочитан или устарел — удалён
	if err != nil {
		return
	}
	var f struct {
		At     time.Time `json:"at"`
		Agents []string  `json:"agents"`
	}
	if json.Unmarshal(b, &f) != nil || f.At.IsZero() {
		return
	}
	now := time.Now()
	if age := now.Sub(f.At); age > updateGraceMaxAge || age < -time.Minute {
		return // обновление сорвалось или часы скачут — не глушим
	}
	set := map[string]bool{}
	for _, id := range f.Agents {
		set[id] = true
	}
	a.grace = &updateGrace{At: f.At, Agents: set}
	a.graceUntil = f.At.Add(updateGraceMax)
	a.logLocked("info", "", "Обновление установлено: сигналы и уведомления приостановлены до связи с агентами (не дольше 5 минут)", "")
	log.Printf("update grace: %d агентов были на связи, тишина до %s", len(set), a.graceUntil.Format("15:04:05"))
}

// graceActiveLocked: пауза сигналов ещё действует (a.mu held).
func (a *App) graceActiveLocked(now time.Time) bool {
	return a.grace != nil && now.Before(a.graceUntil)
}

// notificationsMutedLocked: во время паузы обновления новые тревоги не звучат
// и не рассылаются; заявки «позвать администратора» — исключение.
func (a *App) notificationsMutedLocked(now time.Time, key string) bool {
	return a.graceActiveLocked(now) && !strings.HasPrefix(key, "call:")
}

// startupGrace: пауза сигналов при первом запуске программы после обновления
// (вызывается из New, 1.0.67). Снимок update-grace.json пишет только
// InstallUpdate (обновление «⬆ Обновить» из программы, 1.0.66); установка
// вручную через Setup-установщик или обновление с версии раньше 1.0.66 снимка
// не оставляют — владелец видел, что уведомления при таком обновлении не
// отключились. Здесь сравнение с версией прошлого запуска
// (Settings.LastVersion): версия сменилась — та же пауза, что и по снимку:
// до связи со всеми, кто был на связи при прошлом запуске, но не дольше
// updateGraceMax. Рабочие места (rc != nil) живут данными сервера — им пауза
// не нужна; снимок (a.grace от loadUpdateGrace) сильнее — ничего не делаем.
// a.mu not held: New — поток ещё один.
func (a *App) startupGrace() {
	if a.grace != nil || a.rc != nil || updater.IsDev() {
		return
	}
	v := a.data.Settings.LastVersion
	if v == "" || v == version.Version {
		return // первый запуск (или версия не менялась) — не глушим
	}
	interval := time.Duration(a.data.Settings.AgentInterval) * time.Second
	if interval <= 0 {
		interval = time.Minute
	}
	fresh := map[string]bool{}
	for id, rec := range a.agents {
		if rec.Source == "" && !rec.isVirtual() && time.Since(rec.LastSeen) <= 2*interval+time.Minute {
			fresh[id] = true
		}
	}
	a.grace, a.graceUntil = &updateGrace{At: time.Now(), Agents: fresh}, time.Now().Add(updateGraceMax)
	log.Printf("Программа обновлена (%s → %s): сигналы и уведомления приостановлены до связи со всеми, кто был на связи, но не дольше 5 минут", v, version.Version)
}

// checkGraceLocked завершает паузу раньше срока, когда все агенты снимка
// отчитались (a.mu held; alertLoop).
func (a *App) checkGraceLocked(now time.Time) {
	if !a.graceActiveLocked(now) {
		return
	}
	for id := range a.grace.Agents {
		rec := a.agents[id]
		if rec == nil || !rec.LastSeen.After(a.grace.At) {
			return // кто-то ещё не вышел на связь
		}
	}
	a.logLocked("info", "", "Связь со всеми агентами восстановлена: сигналы и уведомления включены", "")
	a.grace, a.graceUntil = nil, time.Time{}
}
