package admin

import (
	"fmt"
	"html"
	"log"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/assets"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Alert is an active (or recently resolved) problem.
type Alert struct {
	ID         string     `json:"id"`
	Key        string     `json:"key"`
	ClientID   string     `json:"clientId,omitempty"`
	HostID     string     `json:"hostId,omitempty"`
	AgentID    string     `json:"agentId,omitempty"`
	Severity   string     `json:"severity"` // critical, warning
	Title      string     `json:"title"`
	Message    string     `json:"message"`
	Since      time.Time  `json:"since"`
	Active     bool       `json:"active"`
	Acked      bool       `json:"acked"`
	// Approved («✅ ОК»): администратор принял ЭТУ сработку. Тревога остаётся
	// активной внутри (поглощает повторы той же проблемы без новых
	// уведомлений), но из списков, счётчиков и Telegram уходит сразу,
	// инцидент закрывается; после исчезновения проблемы резолвится молча.
	Approved   bool       `json:"approved,omitempty"`
	OneShot    bool       `json:"oneShot,omitempty"`
	ResolvedAt *time.Time `json:"resolvedAt,omitempty"`
	IncidentID string     `json:"incidentId,omitempty"`
	Comments   []Comment  `json:"comments,omitempty"`
	Silent     bool       `json:"silent,omitempty"` // raised during quiet hours
	Diag       *Diag      `json:"diag,omitempty"`   // automatic diagnostics (diag.go)
	TakenBy    string     `json:"takenBy,omitempty"`
	resumed    bool       // continued by the standby server (incidents.go)
	TakenAt    *time.Time `json:"takenAt,omitempty"`
	// SnoozeUntil: «Отложить» (1.0.43) — the alert is acknowledged until this
	// time, then it becomes new again (siren, escalation).
	SnoozeUntil *time.Time `json:"snoozeUntil,omitempty"`
	// RemindAt: a «позвать администратора» (1.0.49) — the time of the one
	// Telegram reminder sent after 15 minutes without a reaction.
	RemindAt *time.Time `json:"remindAt,omitempty"`
	// CallUser, CallNonce, CallShot: the user, the dedup key and whether a
	// screenshot is kept for this заявка (calls.go, GET …/calls/<nonce>/shot).
	// CallPhone: телефон пользователя из заявки (1.0.65, международный формат).
	CallSession uint32 `json:"callSession,omitempty"`
	CallUser    string `json:"callUser,omitempty"`
	CallNonce   string `json:"callNonce,omitempty"`
	CallShot    bool   `json:"callShot,omitempty"`
	CallPhone   string `json:"callPhone,omitempty"`
	// CallRustDeskID: RustDesk ID из заявки (1.0.99) — администратор
	// нажимает на ID в сообщении и сразу подключается к клиенту.
	CallRustDeskID string `json:"callRustDeskId,omitempty"`
	// Escalation (oncall.go): the level reached and the personal chats that
	// got messages (they also get «взял в работу» and the recovery).
	Esc      int      `json:"esc,omitempty"`
	EscChats []string `json:"escChats,omitempty"`
}

type alertSpec struct {
	Key, ClientID, HostID, AgentID string
	Severity, Title, Message       string
	OneShot                        bool
	// IgnorePause: показать тревогу даже в окне обслуживания клиента
	// (заявка «позвать администратора» — человек нажал кнопку сам).
	IgnorePause bool
}

var (
	soundAlarm    = assets.AlarmSound()
	soundWarning  = assets.WarningSound()
	soundRecovery = assets.RecoverySound()
	soundCall     = assets.CallSound() // заявка «позвать администратора» (1.0.65)
)

func (a *App) clientName(id string) string {
	if c := a.findClient(id); c != nil {
		return c.Name
	}
	return ""
}

func (a *App) logLocked(sev, clientID, title, msg string) {
	e := LogEvent{Time: time.Now(), Severity: sev, ClientID: clientID, Client: a.clientName(clientID), Title: title, Message: msg}
	a.events = append(a.events, e)
	if len(a.events) > 3000 {
		a.events = a.events[len(a.events)-3000:]
	}
	go appendEvent(a.dir, e)
	log.Printf("[%s] %s %s", sev, title, msg)
}

// alertMuteKey и scriptPathRe — фильтр ложных срабатываний (🚫 у тревоги) и
// поиск пути скрипта в тексте уведомления/выводе psdiag.
func alertMuteKey(clientID, title string) string { return clientID + "\x1f" + title }

var scriptPathRe = regexp.MustCompile(`(?i)[A-Za-z]:[\\/][^"'` + "`" + `\s;|<>,)]+\.(ps1|bat|cmd|vbs|js|wsf|jse|py|hta)`)

func (a *App) alertMutedLocked(clientID, title string) bool {
	k := alertMuteKey(clientID, title)
	for _, m := range a.data.Settings.AlertMuted {
		if m == k {
			return true
		}
	}
	return false
}

// avDiagQueueLocked: на avthreat сразу запрашиваем у агента разбор угрозы
// Defender (avdiag): статус лечения, процесс, ресурс и текст скрипта 4104 —
// тревога отвечает на «удалена ли» и «где», а не повторяет «она есть».
func (a *App) avDiagQueueLocked(agentID, key string) {
	if agentID == "" {
		return
	}
	for _, pending := range a.psDiag {
		if pending == key {
			return
		}
	}
	cl, err := a.queueCommandLocked(agentID, "avdiag", "")
	if err != nil {
		return
	}
	if a.psDiag == nil {
		a.psDiag = map[string]string{}
	}
	a.psDiag[cl.ID] = key
}

// avDiagDoneLocked: агент прислал разбор угрозы Defender (avdiag) — статус
// лечения, процесс, ресурс и скрипт дописываем в текст тревоги; повторный
// разбор заменяет предыдущий (storeResultsLocked, под a.mu).
func (a *App) avDiagDoneLocked(cmdID, out string, ok bool) {
	key, has := a.psDiag[cmdID]
	if !has {
		return
	}
	delete(a.psDiag, cmdID)
	body := strings.TrimSpace(out)
	if !ok || body == "" {
		return
	}
	line := "\n🔍 Разбор угрозы:\n" + trimRunes(body, 1400)
	for _, al := range a.alerts {
		if al.Key == key && al.Active {
			if i := strings.Index(al.Message, "\n🔍 Разбор угрозы:"); i >= 0 {
				al.Message = strings.TrimSpace(al.Message[:i])
			}
			al.Message += line
			if in := a.findIncident(al.IncidentID); in != nil {
				in.Message = al.Message
			}
			return
		}
	}
}

// psDiagDoneLocked: агент прислал вывод psdiag — дописываем расположение
// скрипта в текст тревоги (storeResultsLocked, под a.mu).
func (a *App) psDiagDoneLocked(cmdID, out string, ok bool) {
	key, has := a.psDiag[cmdID]
	if !has {
		return
	}
	delete(a.psDiag, cmdID)
	if !ok {
		return
	}
	line := ""
	if m := scriptPathRe.FindString(out); m != "" {
		line = "\n🔍 Расположение скрипта: " + m
	} else if s := strings.TrimSpace(out); s != "" {
		s = trimRunes(s, 300) // не рвать многобайтовые символы посередине
		line = "\n🔍 PowerShell 4104: " + s
	}
	if line == "" {
		return
	}
	for _, al := range a.alerts {
		if al.Key == key && al.Active {
			al.Message += line
			if in := a.findIncident(al.IncidentID); in != nil {
				in.Message = al.Message
			}
			return
		}
	}
}

// raiseLocked creates or updates an alert (a.mu must be held).
func (a *App) raiseLocked(sp alertSpec) {
	if sp.AgentID != "" && a.alertOffLocked(sp.AgentID, sp.Key) {
		return // the group is switched off in «Что мониторить» (watchsel.go)
	}
	if a.alertMutedLocked(sp.ClientID, sp.Title) {
		return // ложное срабатывание, скрыто кнопкой 🚫
	}
	if sp.ClientID != "" && !sp.IgnorePause {
		if c := a.findClient(sp.ClientID); c != nil && c.IsPaused(time.Now()) {
			return
		}
	}
	for _, al := range a.alerts {
		if al.Key == sp.Key && al.Active {
			escalate := al.Severity == "warning" && sp.Severity == "critical"
			al.Message = sp.Message
			al.Title = sp.Title
			if in := a.findIncident(al.IncidentID); in != nil {
				in.Title, in.Message = al.Title, al.Message
				if escalate {
					in.Severity = "critical"
				}
			}
			if escalate {
				al.Severity, al.Acked = "critical", false
				a.notifyLocked(al, false)
				a.rulesAlertFiredLocked(al)
			}
			return
		}
	}
	al := &Alert{ID: newID(), Key: sp.Key, ClientID: sp.ClientID, HostID: sp.HostID, AgentID: sp.AgentID,
		Severity: sp.Severity, Title: sp.Title, Message: sp.Message, Since: time.Now(), Active: true, OneShot: sp.OneShot}
	a.alerts = append(a.alerts, al)
	if !sp.OneShot {
		a.openIncidentLocked(al)
	}
	if al.resumed {
		return
	}
	a.logLocked(sp.Severity, sp.ClientID, sp.Title, sp.Message)
	a.notifyLocked(al, false)
	a.rulesAlertFiredLocked(al)
	a.trimAlertsLocked()
}

// resolveLocked closes an active alert. silent suppresses notifications.
func (a *App) resolveLocked(key, msg string, silent bool) {
	for _, al := range a.alerts {
		if al.Key == key && al.Active {
			if al.Approved {
				silent = true // одобрённая: закрытие без «Восстановлено»
			}
			now := time.Now()
			al.Active, al.ResolvedAt = false, &now
			if in := a.findIncident(al.IncidentID); in != nil && in.End == nil {
				in.End = &now
				if silent {
					in.Closed = "silent"
				}
				a.requestIncSave()
			}
			if msg == "" {
				msg = "Проблема устранена: " + al.Title
			}
			if !silent {
				a.logLocked("ok", al.ClientID, msg, "Длительность сбоя: "+humanDuration(now.Sub(al.Since)))
				a.notifyLocked(al, true)
			}
		}
	}
}

// resolvePrefixLocked resolves all active alerts whose key starts with prefix
// and which are not in keep.
func (a *App) resolvePrefixLocked(prefix string, keep map[string]bool) {
	for _, al := range a.alerts {
		if al.Active && !al.OneShot && strings.HasPrefix(al.Key, prefix) && !keep[al.Key] {
			a.resolveLocked(al.Key, "", false)
		}
	}
}

// trafficAlert: тревога про движение трафика — по ней открывают окно
// расследования (кнопка 🔍, автоокно) и работают фильтры «бэкап».
func trafficAlert(al *Alert) bool {
	t := strings.ToLower(al.Title)
	return strings.Contains(al.Key, "anomaly:net") || strings.Contains(al.Key, "anom:snmp") ||
		strings.Contains(t, "трафик") || strings.Contains(t, "сетевая активность")
}

// trafficEscalateLocked: сетевая аномалия, которую30 минут никто не взял в
// работу и не подтвердил, становится критической — попадает в повтор сирены
// (alertLoop: критические неподтверждённые) и в подсветку. Смена severity
// и есть однократность: повторно не срабатывает. Telegram-эскалацию дежурным
// ведёт oncall.go (escalateLocked) — это панельное оповещение.
func (a *App) trafficEscalateLocked(now time.Time) {
	for _, al := range a.alerts {
		if !al.Active || al.Severity != "warning" || al.Acked || al.TakenBy != "" ||
			!trafficAlert(al) || now.Sub(al.Since) < 30*time.Minute {
			continue
		}
		al.Severity = "critical"
		a.logLocked("critical", al.ClientID, al.Title+": повышен до критического",
			"30 минут без подтверждения и без работы по расследованию трафика.")
		if in := a.findIncident(al.IncidentID); in != nil {
			in.Severity = "critical"
			in.Comments = append(in.Comments, Comment{Time: now, Source: "ui",
				Text: "Эскалация: 30 минут без реакции — тревога повышена до критической."})
			for _, x := range a.alerts {
				if x.IncidentID == in.ID {
					x.Comments = in.Comments
				}
			}
			a.requestIncSave()
		}
		a.notifyLocked(al, false)
	}
}

func (a *App) trimAlertsLocked() {
	var active, resolved []*Alert
	for _, al := range a.alerts {
		if al.Active {
			active = append(active, al)
		} else {
			resolved = append(resolved, al)
		}
	}
	if len(resolved) > 100 {
		resolved = resolved[len(resolved)-100:]
	}
	a.alerts = append(active, resolved...)
}

// Ack acknowledges an alert (id) or all alerts (id == ""). «Подтвердить все»
// не трогает заявки «позвать администратора» (1.0.65): их подтверждение —
// «✅ Выполнено» (calls.go), молча прятать их из отдельной вкладки нельзя.
func (a *App) Ack(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, al := range a.alerts {
		if !al.Active || id == "" && strings.HasPrefix(al.Key, "call:") {
			continue
		}
		if id == "" || al.ID == id {
			if !al.Acked && al.TakenBy == "" {
				a.escNotifyLocked(al, "✅ Подтверждено: "+html.EscapeString(trimRunes(al.Title, 150))+" — эскалация остановлена")
			}
			// подтверждение сработки копии легитимирует источник для всех
			// клиентов (backups.go, 1.0.264): тревоги этого источника
			// закрываются и больше не поднимаются
			// (только явное подтверждение одной тревоги — «Подтвердить все»
			// не должно массово легитимировать все источники)
			if i := strings.Index(al.Key, ":backup:"); id != "" && i >= 0 && strings.HasPrefix(al.Key, "agent:") {
				a.legitimizeBackupLocked(al.Key[i+len(":backup:"):])
			}
			al.Acked = true
			if id != "" {
				al.SnoozeUntil = nil // an explicit acknowledgement is for good
			}
			if in := a.findIncident(al.IncidentID); in != nil && in.AckedAt == nil {
				now := time.Now()
				in.AckedAt = &now
				a.requestIncSave()
			}
			if al.OneShot {
				now := time.Now()
				al.Active, al.ResolvedAt = false, &now
			}
		}
	}
	a.updateTrayLocked()
}

// Approve — «✅ ОК»: принять и одобрить ЭТУ сработку (только её). Тревога
// остаётся активной внутри — поглощает повторы той же проблемы без новых
// уведомлений, — но из списков, счётчиков и Telegram уходит сразу, инцидент
// закрывается. В отличие от «🚫 Не показывать», остальные сработки с этим
// заголовком не глушатся: после исчезновения проблемы и нового случая
// тревога появится заново. Вызывается без a.mu.
func (a *App) Approve(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, al := range a.alerts {
		if al.ID != id || !al.Active || al.Approved {
			continue
		}
		al.Approved, al.Acked = true, true
		al.SnoozeUntil = nil
		if in := a.findIncident(al.IncidentID); in != nil && in.End == nil {
			now := time.Now()
			in.End = &now
			in.Closed = "approved"
			a.requestIncSave()
		}
		a.logLocked("ok", al.ClientID, "✅ Одобрено: "+al.Title,
			"Сработку принял администратор: закрыта без лечения. Если проблема повторится после исчезновения, тревога появится снова.")
		a.updateTrayLocked()
		return
	}
}

// DeleteAlert — «🗑 Удалить»: убрать тревогу из журнала и закрыть её
// инцидент (Closed «deleted»). Отличается от «✅ ОК» тем, что запись
// исчезает совсем — для чистки старых ошибок, которые уже не актуальны.
// Если проблема ещё существует, при следующей проверке тревога создастся
// заново. Вызывается без a.mu.
func (a *App) DeleteAlert(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, al := range a.alerts {
		if al.ID != id {
			continue
		}
		if in := a.findIncident(al.IncidentID); in != nil && in.End == nil {
			now := time.Now()
			in.End = &now
			in.Closed = "deleted"
			a.requestIncSave()
		}
		a.logLocked("info", al.ClientID, "🗑 Удалено из журнала: "+al.Title,
			"Тревогу удалил администратор (чистка старых ошибок). Если проблема ещё существует — при следующей проверке появится заново.")
		a.alerts = append(a.alerts[:i], a.alerts[i+1:]...)
		a.updateTrayLocked()
		return
	}
}

func humanDuration(d time.Duration) string {
	d = d.Round(time.Second)
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	switch {
	case h > 24:
		return fmt.Sprintf("%d д %d ч", h/24, h%24)
	case h > 0:
		return fmt.Sprintf("%d ч %d мин", h, m)
	case m > 0:
		return fmt.Sprintf("%d мин %d с", m, s)
	}
	return fmt.Sprintf("%d с", s)
}

// notifyLocked shows a toast, plays a sound and sends Telegram messages.
func (a *App) notifyLocked(al *Alert, recovered bool) {
	if a.notificationsMutedLocked(time.Now(), al.Key) {
		return // пауза сигналов после обновления (grace.go, 1.0.66)
	}
	s := a.data.Settings
	defer a.updateTrayLocked()
	a.webhookSendLocked(al, recovered) // исходящие webhooks (webhook.go)
	quiet := a.quietForLocked(al.ClientID)
	sound := a.soundAllowedLocked(al.ClientID)
	if recovered {
		if s.NotifyRecovery && a.tray != nil {
			a.tray.Notify("✔ "+trimRunes(al.Title, 60), "Работа восстановлена", winapi.NotifyInfo)
		}
		if sound && s.SoundOnRecovery {
			winapi.PlayWav(soundRecovery)
		}
		if s.TelegramEnabled {
			text := fmt.Sprintf("✅ <b>Восстановлено</b>\n%s\nДлительность: %s", html.EscapeString(al.Title), humanDuration(time.Since(al.Since)))
			go a.sendTelegram(text, nil, quiet)
		}
		a.escNotifyLocked(al, fmt.Sprintf("✅ <b>Восстановлено</b>\n%s\nДлительность: %s", html.EscapeString(al.Title), humanDuration(time.Since(al.Since))))
		return
	}
	defer a.escalateLocked(al, time.Now()) // on-call: personal message (oncall.go)
	call := strings.HasPrefix(al.Key, "call:")
	// заявка «позвать администратора» — человек нажал кнопку сам: она никогда
	// не «тихая» и звучит СВОИМ сигналом (1.0.65), даже в тихие часы
	al.Silent = !call && quiet && !sound
	// всплывающие: критические — если не отключены галкой noNotifyCritical
	// («Уведомления и звук»), предупреждения — только со своим переключателем;
	// заявка «позвать администратора» — всегда (её ждут).
	popup := (!s.NoNotifyCritical && al.Severity == "critical") ||
		(s.NotifyWarnings && al.Severity != "critical") || call
	if popup {
		if a.tray != nil {
			kind := winapi.NotifyError
			if al.Severity != "critical" {
				kind = winapi.NotifyWarning
			}
			a.tray.Notify(trimRunes(al.Title, 63), trimRunes(al.Message, 255), kind)
		}
	}
	if call && s.SoundEnabled && !a.soundOff {
		winapi.PlayWav(soundCall)
	} else if sound {
		if al.Severity == "critical" {
			winapi.PlayWav(soundAlarm)
			a.lastSound = time.Now()
		} else if s.SoundOnWarning {
			winapi.PlayWav(soundWarning)
		}
	}
	if s.TelegramEnabled {
		icon := "🔴"
		if al.Severity != "critical" {
			icon = "🟡"
		}
		text := fmt.Sprintf("%s <b>%s</b>\n%s", icon, html.EscapeString(al.Title), html.EscapeString(al.Message))
		if call && al.CallPhone != "" {
			text += "\n📞 Телефон пользователя: " + html.EscapeString(al.CallPhone)
			if al.CallRustDeskID != "" {
				// рядом с телефоном — ID RustDesk: клик подключает к клиенту
				text += " · 🔗 rustdesk://" + al.CallRustDeskID
			}
		}
		if c := a.findClient(al.ClientID); c != nil {
			for _, ct := range c.Contacts {
				if ct.Phone != "" {
					text += fmt.Sprintf("\n📞 %s %s", html.EscapeString(ct.Name), html.EscapeString(ct.Phone))
					break
				}
			}
			if c.RemoteAccess != "" {
				text += "\n🖥 " + html.EscapeString(trimRunes(c.RemoteAccess, 200))
			}
		}
		var kb [][]tgButton
		if s.TelegramCommands {
			row := []tgButton{{Text: "✅ Подтвердить", Data: "ack:" + al.ID}}
			if al.ClientID != "" {
				row = append(row, tgButton{Text: "⏸ Обслуживание 1 ч", Data: "p60:" + al.ClientID})
			}
			kb = append(kb, row)
			row2 := []tgButton{{Text: "🛠 Беру в работу", Data: "take:" + al.ID}}
			if al.HostID != "" {
				row2 = append(row2, tgButton{Text: "🔄 Проверить снова", Data: "chk:" + al.HostID})
			}
			kb = append(kb, row2)
			if al.HostID != "" {
				kb = append(kb, []tgButton{{Text: "🔎 Диагностика", Data: "dia:" + al.HostID}})
			}
			text += "\n<i>Ответьте на это сообщение, чтобы добавить комментарий к инциденту</i>"
		}
		incID := al.IncidentID
		go func() {
			ids := a.sendTelegram(text, kb, quiet)
			a.rememberTgMessages(ids, incID)
		}()
	}
}

func trimRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// alertLoop repeats the alarm sound for unacknowledged critical alerts and
// watches agents that stopped reporting.
func (a *App) alertLoop() {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-a.quit:
			return
		case <-t.C:
		}
		a.mu.Lock()
		s := a.data.Settings
		a.checkAgentsOfflineLocked()
		a.checkGraceLocked(time.Now()) // конец паузы обновления, когда все агенты снимка отчитались (grace.go)
		a.snoozeTickLocked(time.Now())
		a.escalationTickLocked(time.Now())
		a.trafficEscalateLocked(time.Now())
		a.callRemindLocked(time.Now()) // напоминание по заявке «позвать администратора»
		// automatically end expired maintenance windows
		now := time.Now()
		for _, c := range a.data.Clients {
			if c.Paused && !c.PausedUntil.IsZero() && now.After(c.PausedUntil) {
				c.Paused, c.PausedUntil = false, time.Time{}
				a.logLocked("info", c.ID, "Обслуживание завершено: "+c.Name, "Мониторинг возобновлён автоматически")
				a.requestSave()
			}
		}
		if s.SoundEnabled && !a.soundOff && s.SoundRepeatMin > 0 && time.Since(a.lastSound) >= time.Duration(s.SoundRepeatMin)*time.Minute {
			for _, al := range a.alerts {
				if al.Active && !al.Acked && al.Severity == "critical" && a.soundAllowedLocked(al.ClientID) && !a.notificationsMutedLocked(time.Now(), al.Key) {
					winapi.PlayWav(soundAlarm)
					a.lastSound = time.Now()
					if a.tray != nil {
						a.tray.Notify("Неподтверждённые сбои", fmt.Sprintf("%s (и др.). Откройте панель и подтвердите.", trimRunes(al.Title, 120)), winapi.NotifyError)
					}
					break
				}
			}
		}
		a.updateTrayLocked()
		a.mu.Unlock()
	}
}

// ---------------------------------------------------------------- tray

const (
	menuOpen = iota + 1
	menuAck
	menuMute
	menuCheckAll
	menuUpdate
	menuLogs
	menuCopyAI      // ссылка ИИ для других компьютеров (PublicAddress / VPN / LAN)
	menuCopyAILocal // ссылка ИИ для этого компьютера (127.0.0.1 — без правок)
	menuExit
)

var (
	icoOK   = assets.TrayIcon(assets.ColorOK)
	icoWarn = assets.TrayIcon(assets.ColorWarn)
	icoErr  = assets.TrayIcon(assets.ColorError)
	icoIdle = assets.TrayIcon(assets.ColorIdle)
)

func (a *App) setupTray() {
	if !winapi.Supported || a.opt.Dev {
		return
	}
	t := winapi.NewTray("Zentrix CSL "+version.Version, icoIdle)
	t.OnOpen = a.OpenUI
	t.OnExit = a.Quit
	t.MenuProvider = func() []winapi.MenuItem {
		a.mu.RLock()
		mute := a.soundOff
		n := 0
		for _, al := range a.alerts {
			if al.Active && !al.Acked {
				n++
			}
		}
		upd := a.update
		a.mu.RUnlock()
		updTitle := "Проверить обновления"
		if upd.Available {
			updTitle = "Установить обновление " + upd.Latest
		}
		return []winapi.MenuItem{
			{ID: menuOpen, Title: "Открыть панель мониторинга", Default: true},
			{ID: menuCopyAILocal, Title: "🔗 Ссылка ИИ — этот компьютер"},
			{ID: menuCopyAI, Title: "🔗 Ссылка ИИ — другие компьютеры"},
			{Separator: true},
			{ID: menuAck, Title: fmt.Sprintf("Подтвердить все тревоги (%d)", n), Disabled: n == 0},
			{ID: menuMute, Title: "Выключить звук", Checked: mute},
			{ID: menuCheckAll, Title: "Проверить все узлы сейчас"},
			{Separator: true},
			{ID: menuUpdate, Title: updTitle},
			{ID: menuLogs, Title: "Открыть папку данных"},
			{Separator: true},
			{ID: menuExit, Title: "Выход"},
		}
	}
	t.OnMenu = func(id int) {
		switch id {
		case menuOpen:
			a.OpenUI()
		case menuAck:
			if a.clientMode() {
				go a.remoteAction("ack", map[string]string{"id": ""})
			} else {
				a.Ack("")
			}
		case menuMute:
			a.mu.Lock()
			a.soundOff = !a.soundOff
			a.mu.Unlock()
		case menuCheckAll:
			if a.clientMode() {
				go a.remoteAction("check", map[string]string{"id": ""})
			} else {
				a.CheckNow("")
			}
		case menuUpdate:
			a.mu.RLock()
			avail := a.update.Available
			a.mu.RUnlock()
			if avail {
				go a.InstallUpdate()
			} else {
				go func() {
					a.CheckUpdate()
					a.mu.RLock()
					u := a.update
					a.mu.RUnlock()
					if u.Error != "" {
						t.Notify("Обновление", "Ошибка проверки: "+u.Error, winapi.NotifyWarning)
					} else if !u.Available {
						t.Notify("Обновление", "Установлена последняя версия "+version.Version, winapi.NotifyInfo)
					}
				}()
			}
		case menuLogs:
			winapi.OpenURL(a.dir)
		case menuCopyAILocal, menuCopyAI:
			// ссылка для настроек расширения Zentrix CSL ИИ: токен ?t=… — ровно
			// то, что ждёт options.js расширения. Два пункта: на самой машине
			// панели работает 127.0.0.1 (внешний адрес из настроек часто
			// недоступен с неё же — NAT), с других компьютеров — адрес сети
			// (PublicAddress / VPN / LAN, aiExtURL): раньше копировался только
			// он, и на машине панели ссылку приходилось править руками (1.0.198).
			link := a.guiURL
			title := "Ссылка для расширения скопирована (этот компьютер) — вставьте её в настройках расширения"
			if id == menuCopyAI {
				link = a.aiExtURL()
				title = "Ссылка для расширения скопирована (другие компьютеры) — вставьте её в настройках расширения"
			}
			if err := winapi.SetClipboardText(link); err != nil {
				if a.tray != nil {
					a.tray.Notify("Не удалось скопировать ссылку", err.Error(), winapi.NotifyError)
				}
				return
			}
			if a.tray != nil {
				kind := winapi.NotifyInfo
				// ссылка на другие компьютеры рассчитана на доступ по сети
				// (1.0.187): пока панель слушает только 127.0.0.1, она с других
				// машин не откроется
				if id == menuCopyAI && !a.Settings().GUINetwork {
					title = "Ссылка скопирована, но панель слушает только 127.0.0.1 — включите «Панель доступна с других компьютеров» в Настройках → «Программа» и перезапустите Zentrix CSL"
					kind = winapi.NotifyWarning
				}
				a.tray.Notify(title, link, kind)
			}
		case menuExit:
			a.Quit()
		}
	}
	a.mu.Lock()
	a.tray = t
	a.updateTrayLocked()
	a.mu.Unlock()
}

var lastTrayState string

func (a *App) updateTrayLocked() {
	if a.tray == nil {
		return
	}
	crit, warn, down := 0, 0, 0
	for _, al := range a.alerts {
		if !al.Active {
			continue
		}
		if al.Severity == "critical" {
			crit++
		} else {
			warn++
		}
	}
	up, total := 0, 0
	for _, st := range a.status {
		if st.State == "paused" || st.State == "disabled" {
			continue
		}
		total++
		if st.State == "up" {
			up++
		} else if st.State == "down" {
			down++
		}
	}
	state, ico := "idle", icoIdle
	switch {
	case crit > 0:
		state, ico = "err", icoErr
	case warn > 0:
		state, ico = "warn", icoWarn
	case total > 0:
		state, ico = "ok", icoOK
	}
	tip := fmt.Sprintf("Zentrix CSL %s\nДоступно: %d из %d", version.Version, up, total)
	if crit+warn > 0 {
		tip += fmt.Sprintf("\nСбоев: %d, предупреждений: %d", crit, warn)
	}
	if a.soundOff {
		tip += "\nЗвук выключен"
	}
	a.tray.SetTip(tip)
	if state != lastTrayState {
		lastTrayState = state
		a.tray.SetIcon(ico)
	}
	_ = down
}

// localAdminName is the name used for actions made on the server itself.
func localAdminName() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return "администратор на " + h
	}
	return "администратор"
}

// TakeAlert marks an alert as taken by an administrator ("Беру в работу"):
// it is acknowledged (no repeated siren), the other administrators see who
// is working on it, and Telegram gets a short notice.
func (a *App) TakeAlert(id, who, source string) bool {
	who = strings.TrimSpace(who)
	if who == "" {
		who = "администратор"
	}
	a.mu.Lock()
	var al *Alert
	for _, x := range a.alerts {
		if x.Active && x.ID == id {
			al = x
		}
	}
	if al == nil {
		a.mu.Unlock()
		return false
	}
	now := time.Now()
	if al.TakenBy == "" {
		a.escNotifyLocked(al, "🛠 <b>"+html.EscapeString(who)+"</b> взял в работу: "+html.EscapeString(trimRunes(al.Title, 150)))
	}
	al.TakenBy, al.TakenAt, al.Acked = who, &now, true
	title, incID := al.Title, al.IncidentID
	if in := a.findIncident(al.IncidentID); in != nil {
		in.TakenBy = who
		if in.AckedAt == nil {
			in.AckedAt = &now
		}
		in.Comments = append(in.Comments, Comment{Time: now, Text: "Взял в работу: " + who, Source: source})
		al.Comments = in.Comments
		a.requestIncSave()
	}
	a.logLocked("info", al.ClientID, "В работе: "+trimRunes(title, 120), who)
	a.updateTrayLocked()
	tg := a.data.Settings.TelegramEnabled
	a.mu.Unlock()
	if tg {
		go a.sendTelegramThread(incID, "🛠 <b>"+html.EscapeString(who)+"</b> взял в работу: "+html.EscapeString(title), true)
	}
	return true
}

// UntakeAlert: «Снять с себя» (1.0.43) — the administrator no longer works on
// the alert; it becomes new again, so somebody else picks it up (the siren
// and the escalation start over).
func (a *App) UntakeAlert(id, who string) bool {
	who = strings.TrimSpace(who)
	if who == "" {
		who = "администратор"
	}
	a.mu.Lock()
	var al *Alert
	for _, x := range a.alerts {
		if x.Active && x.ID == id && x.TakenBy != "" {
			al = x
		}
	}
	if al == nil {
		a.mu.Unlock()
		return false
	}
	now := time.Now()
	al.TakenBy, al.TakenAt, al.Acked, al.SnoozeUntil = "", nil, false, nil
	title, incID := al.Title, al.IncidentID
	if in := a.findIncident(al.IncidentID); in != nil {
		in.TakenBy = ""
		in.Comments = append(in.Comments, Comment{Time: now, Text: "Снял с себя: " + who, Source: "ui"})
		al.Comments = in.Comments
		a.requestIncSave()
	}
	a.logLocked("warning", al.ClientID, "Снова не в работе: "+trimRunes(title, 120), who+" снял с себя")
	a.updateTrayLocked()
	tg := a.data.Settings.TelegramEnabled
	a.mu.Unlock()
	if tg {
		go a.sendTelegramThread(incID, "↩ <b>"+html.EscapeString(who)+"</b> снял с себя: "+html.EscapeString(title)+" — нужен другой администратор", false)
	}
	return true
}

// SnoozeAlert: «Отложить» (1.0.43) — the alert is acknowledged for the given
// minutes (5 min … 7 days): no siren, no escalation, the radar and the
// overview show it as «в работе». When the time is up it is new again.
// A negative number of minutes cancels the snooze: the alert is new at once.
func (a *App) SnoozeAlert(id string, minutes int, who string) (time.Time, bool) {
	if minutes < 0 {
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, al := range a.alerts {
			if al.Active && al.ID == id && al.SnoozeUntil != nil {
				al.SnoozeUntil, al.Acked = nil, false
				a.logLocked("info", al.ClientID, "Отложенная тревога возвращена: "+trimRunes(al.Title, 120), who)
				a.updateTrayLocked()
				return time.Now(), true
			}
		}
		return time.Time{}, false
	}
	if minutes < 5 {
		minutes = 5
	}
	if minutes > 7*24*60 {
		minutes = 7 * 24 * 60
	}
	who = strings.TrimSpace(who)
	if who == "" {
		who = "администратор"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, al := range a.alerts {
		if !al.Active || al.ID != id {
			continue
		}
		now := time.Now()
		until := now.Add(time.Duration(minutes) * time.Minute)
		if !al.Acked && al.TakenBy == "" {
			a.escNotifyLocked(al, "⏰ Отложено до "+until.Format("02.01 15:04")+": "+html.EscapeString(trimRunes(al.Title, 150)))
		}
		al.Acked, al.SnoozeUntil = true, &until
		if in := a.findIncident(al.IncidentID); in != nil {
			if in.AckedAt == nil {
				in.AckedAt = &now
			}
			in.Comments = append(in.Comments, Comment{Time: now, Text: "Отложено до " + until.Format("02.01 15:04") + ": " + who, Source: "ui"})
			al.Comments = in.Comments
			a.requestIncSave()
		}
		a.logLocked("info", al.ClientID, "Отложено до "+until.Format("02.01 15:04")+": "+trimRunes(al.Title, 120), who)
		a.updateTrayLocked()
		return until, true
	}
	return time.Time{}, false
}

// snoozeTickLocked returns the alerts whose «Отложить» time is up.
func (a *App) snoozeTickLocked(now time.Time) {
	for _, al := range a.alerts {
		if al.SnoozeUntil == nil || now.Before(*al.SnoozeUntil) {
			continue
		}
		al.SnoozeUntil = nil
		if !al.Active {
			continue
		}
		al.Acked = false
		a.logLocked(al.Severity, al.ClientID, "Снова активна (была отложена): "+trimRunes(al.Title, 120), al.Message)
		if a.data.Settings.TelegramEnabled {
			go a.sendTelegramThread(al.IncidentID, "⏰ Снова активна (была отложена): "+html.EscapeString(al.Title), false)
		}
	}
}
