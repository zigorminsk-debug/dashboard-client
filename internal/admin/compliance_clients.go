package admin

import (
	"net/http"
	"time"
)

// complianceFinding is a client-scoped technical observation. Missing telemetry
// is never interpreted as proof of compliance.
type complianceFinding struct {
	ID       string   `json:"id"`
	Area     string   `json:"area"`
	Status   string   `json:"status"`
	Priority string   `json:"priority"`
	Evidence string   `json:"evidence"`
	Action   string   `json:"action"`
	Norms    []string `json:"norms"`
}

type clientComplianceReport struct {
	ClientID   string              `json:"clientId"`
	ClientName string              `json:"clientName"`
	Generated  time.Time           `json:"generatedAt"`
	Source     string              `json:"source"`
	Agents     int                 `json:"agents"`
	Online     int                 `json:"onlineAgents"`
	MainAgents int                 `json:"mainAgents"`
	MainOnline int                 `json:"mainAgentsOnline"`
	Hosts      int                 `json:"hosts"`
	Findings   []complianceFinding `json:"findings"`
}

var complianceNorms = []string{
	"https://www.base.spinform.ru/show_doc.fwx?rgn=132096", // Закон № 99-З, актуальная редакция по состоянию на 2026 год
	"https://prg.kz/document/?doc_id=33081222",             // приказ ОАЦ № 195
	"https://www.base.spinform.ru/show_doc.fwx?rgn=136350", // приказ ОАЦ № 66 в редакции изменений
	"https://oac.gov.by/",
	"https://cpd.by/
}

// apiClientCompliance builds an isolated report from the main server's latest
// client configuration and agent telemetry. It does not remotely execute
// commands and does not claim that organisational/legal controls are present.
func (a *App) apiClientCompliance(w http.ResponseWriter, clientID string) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	var c *Client
	for _, candidate := range a.data.Clients {
		if candidate != nil && candidate.ID == clientID {
			c = candidate
			break
		}
	}
	if c == nil {
		writeErr(w, http.StatusNotFound, "клиент не найден")
		return
	}

	out := clientComplianceReport{
		ClientID: c.ID, ClientName: c.Name, Generated: time.Now().UTC(),
		Source: "Снимок конфигурации главного сервера и последние отчёты подключённых агентов; без удалённого исполнения команд.",
		Hosts: len(c.Hosts),
	}
	var records []*AgentRec
	for _, rec := range a.agents {
		if rec != nil && rec.ClientID == c.ID {
			records = append(records, rec)
			out.Agents++
			if time.Since(rec.LastSeen) <= 5*time.Minute {
				out.Online++
			}
			if rec.Report != nil && rec.Report.Relay != nil {
				out.MainAgents++
				if time.Since(rec.LastSeen) <= 5*time.Minute { out.MainOnline++ }
			}
		}
	}

	add := func(id, area, status, priority, evidence, action string) {
		out.Findings = append(out.Findings, complianceFinding{
			ID: id, Area: area, Status: status, Priority: priority,
			Evidence: evidence, Action: action, Norms: complianceNorms,
		})
	}

	agentEvidence := "Для клиента не зарегистрировано ни одного агента."
	if out.Agents > 0 {
		agentEvidence = "Зарегистрировано агентов: " + itoa(out.Agents) + "; на связи за последние 5 минут: " + itoa(out.Online) + "; главных (Relay): " + itoa(out.MainAgents) + ", из них на связи: " + itoa(out.MainOnline) + "."
	}
	add("identity", "Идентификация и аутентификация", "Не подтверждено", "P1",
		agentEvidence+" Уникальность пользовательских учётных записей, MFA администраторов и процедуры отзыва доступа по телеметрии агентов не доказываются.",
		"Сверить список пользователей и администраторов клиента, включить MFA, проверить выдачу/отзыв доступа и приложить протокол проверки.")
	add("access", "Разграничение доступа", "Не подтверждено", "P1",
		"Главный сервер знает состав узлов и привязку агентов; фактические права пользователей и локальные ACL клиента не проверены.",
		"Собрать матрицу роль × ресурс × операция, выгрузить ACL критичных серверов и проверить доступ тестовыми учётными записями.")
	add("logs", "Журналирование", "Не подтверждено", "P0",
		"Подключённых агентов: "+itoa(out.Agents)+". Наличие агента не доказывает полноту журналов, непрерывность сбора и нормативный срок хранения.",
		"Проверить сбор Security/System и административных событий, полноту доставки, синхронизацию времени и применимый срок хранения.")
	add("central-storage", "Централизованное хранение журналов", "Не подтверждено", "P0",
		"По клиентской телеметрии нельзя подтвердить отдельное защищённое хранилище журналов у оператора клиента.",
		"Определить владельца хранилища, срок хранения, резервирование, контроль целостности и разграничение доступа; приложить конфигурацию.")
	add("audit-completeness", "Полнота аудита", "Не подтверждено", "P0",
		"Наличие отдельных отчётов агентов не подтверждает регистрацию всех обязательных событий.",
		"Утвердить перечень событий и проверить тестовыми сценариями входы, ошибки, изменение прав, настройки, экспорт, удаление и сбои.")
	add("log-integrity", "Защита журналов", "Не подтверждено", "P0",
		"Целостность журналов на инфраструктуре клиента и защита от удаления администратором не проверены.",
		"Настроить неизменяемое/контролируемое хранение, контроль хешей, отдельный аудит чтения и удаления и периодические проверки.")
	add("data-protection", "Защита хранимых данных", "Не подтверждено", "P1",
		"Инвентаризация баз данных, файловых хранилищ, резервов и применяемого шифрования клиента не получена.",
		"Составить реестр мест хранения ПД, проверить ACL, шифрование носителей и резервов, управление ключами и безопасное удаление.")
	add("backup", "Резервное копирование", "Не подтверждено", "P1",
		"Узел/агент может сообщать сведения о резервных копиях, но это не доказывает успешное восстановление и защиту резервов.",
		"Проверить последние успешные копии, отдельность учётных данных, шифрование и выполнить контрольное восстановление.")
	add("network", "Сетевые каналы и удалённый доступ", "Не подтверждено", "P0",
		"В конфигурации клиента узлов: "+itoa(out.Hosts)+". Фактические межсетевые экраны, VPN, TLS и опубликованные сервисы не обследованы.",
		"Снять сетевую схему, проверить внешнюю экспозицию, правила firewall, VPN/MFA, TLS и закрыть неиспользуемые порты.")
	add("sessions", "Сессии и блокировка", "Не подтверждено", "P1",
		"Политики блокировки рабочих станций, RDP и административных сессий клиента не подтверждены.",
		"Проверить GPO/локальные политики, тайм-аут бездействия, NLA для RDP, отзыв сессий и повторную аутентификацию.")
	add("subject-rights", "Права субъектов персональных данных", "Вне кода", "P1",
		"Это организационный процесс оператора; данные агента его не подтверждают.",
		"Назначить ответственного и описать приём, проверку, поиск, выгрузку, исправление, блокирование/удаление и регистрацию обращений.")
	add("retention", "Сроки хранения персональных данных", "Вне кода", "P1",
		"Сроки хранения по целям обработки и категориям данных не выводятся из мониторинга инфраструктуры.",
		"Утвердить таблицу категорий ПД, целей, оснований, сроков и событий удаления; проверить автоматическое исполнение.")
	add("transfer", "Трансграничная передача", "Вне кода", "P2",
		"Получатели, страны и правовые основания передачи данных клиента не определяются агентской телеметрией.",
		"Составить карту потоков и получателей, определить страны, состав передаваемых данных и документировать правовые основания.")
	add("incidents", "Инциденты и уведомления", "Не подтверждено", "P2",
		"Технические события могут поступать в систему мониторинга, но процедура оценки нарушения ПД и уведомлений не подтверждена.",
		"Утвердить план реагирования, ответственных, сроки эскалации, критерии нарушения ПД и порядок уведомления уполномоченных органов/субъектов.")
	add("operator-docs", "Документы и роли оператора", "Вне кода", "P2",
		"Договоры, поручения на обработку, политика и локальные акты клиента не доступны главному агенту.",
		"Определить оператора/уполномоченное лицо, проверить договоры, политику, локальные акты, инструкции и информирование субъектов.")
	add("classification", "Класс ИС и аттестация", "Вне кода", "P2",
		"Класс ИС, модель угроз и аттестационный статус нельзя достоверно определить по агентским отчётам.",
		"Провести обследование границ ИС и категорий данных, определить применимые требования ОАЦ, класс и необходимость аттестации.")

	// Add concrete per-agent evidence without exposing IPs, user names or secrets.
	securityReports, secLogs, netGuardAgents := 0, 0, 0
	for _, rec := range records {
		if rec.Report == nil {
			continue
		}
		if rec.Report.Security != nil {
			securityReports++
		}
		if rec.Report.SecLog != nil {
			secLogs++
		}
		if rec.Report.NetGuardOK {
			netGuardAgents++
		}
	}
	out.Findings[2].Evidence += " Отчёты с модулем Security: " + itoa(securityReports) + "; с данными SecLog: " + itoa(secLogs) + "."
	out.Findings[8].Evidence += " Агентов с поддержкой NetGuard: " + itoa(netGuardAgents) + "."

	writeJSON(w, out)
}

func itoa(n int) string {
	if n < 0 { return "0" }
	if n == 0 { return "0" }
	const digits = "0123456789"
	var b [20]byte
	i := len(b)
	for n > 0 { i--; b[i] = digits[n%10]; n /= 10 }
	return string(b[i:])
}
