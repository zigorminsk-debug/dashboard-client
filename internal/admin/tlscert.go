package admin

// Срок TLS-сертификата HTTPS-зонда (1.0.252): probe.HTTP отдаёт CertDays
// (дни до истечения листа; самоподписанные сертификаты роутеров не
// помечаются). Тихая авария, которая бьёт внезапно: истёкший сертификат
// не ломает сам зонд (сайт открывается), но почтовые программы и браузеры
// клиентов начинают выдавать ошибки.
//
// Система «Сроки» (certs.go, deadlines.go) следит за сертификатами из явного
// списка целей; здесь — автоматический контроль узлов, у которых есть
// HTTP(S)-проверка: заводить цель отдельно не нужно. Пороги те же, что у
// «Сроков» (Настройки → CertWarnDays/CertCritDays, умолчание 30/7): warning
// за CertWarnDays, critical за CertCritDays и у истёкшего. Одна активная
// тревога на узел (key «tls:<hostID>», иначе «Сроки» и узел дублировали бы
// друг друга разными ключами), снимается, когда сертификат обновлён.
//
// Домены (истечение регистрации) остаются в «Сроках» — RDAP/whois из зонда
// не видны.

import (
	"fmt"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func (a *App) tlsCertAlertLocked(c *Client, h Host, checks []report.Check, now time.Time) {
	warn, crit := a.data.Settings.CertWarnDays, a.data.Settings.CertCritDays
	if warn <= 0 {
		warn = 30
	}
	if crit <= 0 {
		crit = 7
	}
	days, ok := certDays(checks)
	if !ok || days > warn {
		a.resolveLocked("tls:"+h.ID, "", false)
		return
	}
	until := now.AddDate(0, 0, days).Format("02.01.2006")
	if days <= crit {
		msg := fmt.Sprintf("TLS-сертификат %s истекает через %d дн. (до %s). Обновите сертификат — после истечения сайт и сервисы начнут выдавать ошибки безопасности у клиентов и в почтовых программах.", h.Address, days, until)
		title := fmt.Sprintf("истекает TLS-сертификат %s", h.Name)
		if days < 0 {
			msg = fmt.Sprintf("TLS-сертификат %s истёк %d дн. назад. Обновите его немедленно — браузеры и почтовые программы уже выдают ошибки безопасности.", h.Address, -days)
			title = fmt.Sprintf("истёк TLS-сертификат %s", h.Name)
		} else if days == 0 {
			msg = fmt.Sprintf("TLS-сертификат %s истекает сегодня (до %s). Обновите сертификат — после истечения сайт и сервисы начнут выдавать ошибки безопасности.", h.Address, until)
		}
		a.raiseLocked(alertSpec{Key: "tls:" + h.ID, ClientID: c.ID, HostID: h.ID,
			Severity: "critical", Title: title, Message: msg})
		return
	}
	a.raiseLocked(alertSpec{Key: "tls:" + h.ID, ClientID: c.ID, HostID: h.ID,
		Severity: "warning", Title: "истекает TLS-сертификат " + h.Name,
		Message: fmt.Sprintf("TLS-сертификат %s истекает через %d дн. (до %s). Запланируйте обновление сертификата.", h.Address, days, until)})
}

// certDays — самый срочный сертификат из проверок узла (меньше дней = важнее).
func certDays(checks []report.Check) (int, bool) {
	best, found := 0, false
	for _, ch := range checks {
		if ch.CertDays == nil {
			continue
		}
		if !found || *ch.CertDays < best {
			best, found = *ch.CertDays, true
		}
	}
	return best, found
}
