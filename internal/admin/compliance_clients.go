package admin

import (
	"net/http"
	"strconv"
	"strings"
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
	"https://cpd.by/",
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
		Hosts:  len(c.Hosts),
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
				if time.Since(rec.LastSeen) <= 5*time.Minute {
					out.MainOnline++
				}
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
		agentEvidence = "Зарегистрировано агентов: " + strconv.Itoa(out.Agents) + "; на связи за последние 5 минут: " + strconv.Itoa(out.Online) + "; главных (Relay): " + strconv.Itoa(out.MainAgents) + ", из них на связи: " + strconv.Itoa(out.MainOnline) + "."
	}
	add("identity", "Идентификация и аутентификация", "Не подтверждено", "P1",
		agentEvidence+" Уникальность пользовательских учётных записей, MFA администраторов и процедуры отзыва доступа по телеметрии агентов не доказываются.",
		"Сверить список пользователей и администраторов клиента, включить MFA, проверить выдачу/отзыв доступа и приложить протокол проверки.")
	add("access", "Разграничение доступа", "Не подтверждено", "P1",
		"Главный сервер знает состав узлов и привязку агентов; фактические права пользователей и локальные ACL клиента не проверены.",
		"Собрать матрицу роль × ресурс × операция, выгрузить ACL критичных серверов и проверить доступ тестовыми учётными записями.")
	add("logs", "Журналирование", "Не подтверждено", "P0",
		"Подключённых агентов: "+strconv.Itoa(out.Agents)+". Наличие агента не доказывает полноту журналов, непрерывность сбора и нормативный срок хранения.",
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
	networkEvidence := networkAuditSummary(c.NetworkDevices, a.netLogsForLocked(c.ID)) + " "
	mikrotikCount, sshConfigured, sshBackups := 0, 0, 0
	for _, d := range c.NetworkDevices {
		if d.Kind == "mikrotik" {
			mikrotikCount++
		}
	}
	// RouterOS SSH polling/config exports already exist in routers.go. Count
	// only explicitly enabled MikroTik/router hosts; no SSH command is run here.
	for _, h := range c.Hosts {
		if h != nil && h.Cfg && (h.CfgType == "" || h.CfgType == "mikrotik") {
			sshConfigured++
			if rs := a.routers[h.ID]; rs != nil && !rs.LastBackup.IsZero() {
				sshBackups++
			}
		}
	}
	if mikrotikCount == 0 {
		networkEvidence += "В новом реестре сетевых устройств MikroTik не зарегистрирован; наличие узла RouterOS в инвентаризации и SSH-аудите учитывается отдельно ниже."
	} else {
		networkEvidence += " Зарегистрировано MikroTik: " + strconv.Itoa(mikrotikCount) + ". Приём UDP Syslog включается только при заданном ZENTRIX_SYSLOG_ADDR; сопоставление по IP не является криптографической аутентификацией."
	}
	networkEvidence += " Узлов RouterOS с включённым SSH-аудитом/резервированием конфигурации: " + strconv.Itoa(sshConfigured) + "; с сохранённой копией конфигурации: " + strconv.Itoa(sshBackups) + "."
	networkEvidence += " Анализ последнего сохранённого экспорта (только наличие директив, без оценки их корректности): " + a.routerConfigEvidence(c)
	add("network", "Сетевые каналы и удалённый доступ", "Не подтверждено", "P0",
		networkEvidence+" Правильность порядка правил, адресных ограничений, доступности управления, VPN-криптографии и соответствие реальной схеме требуют проверки специалистом.",
		"Проверить найденные директивы в контексте фактической схемы: input/forward, порядок и действие правил, адресные ограничения, NAT, VPN, отключение неиспользуемых сервисов управления, NTP и журналирование. Syslog ограничить ACL и передавать через защищённый сегмент/VPN.")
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
	assetEvidence := "Записей в реестре ПО/оборудования: " + strconv.Itoa(len(c.ComplianceAssets)) + ". "
	withDocumentRefs, enteredExpired := 0, 0
	for _, x := range c.ComplianceAssets {
		if x.CertificateNumber != "" && x.DocumentURL != "" {
			withDocumentRefs++
		}
		if x.CertificateExpiry != "" {
			if _, err := time.Parse("2006-01-02", x.CertificateExpiry); err == nil && x.CertificateExpiry < time.Now().Format("2006-01-02") {
				enteredExpired++
			}
		}
	}
	assetEvidence += "Записей с номером сертификата и ссылкой на документ: " + strconv.Itoa(withDocumentRefs) + "; с указанной истёкшей датой: " + strconv.Itoa(enteredExpired) + ". Даты введены оператором; это не подтверждает подлинность, актуальность и область действия документа."
	add("certified-register", "Реестр ПО, оборудования и подтверждающих документов", "Не подтверждено", "P0",
		assetEvidence,
		"Для каждого применяемого СЗИ сверить точное наименование, модель, версию, назначение, номер и срок сертификата/экспертного заключения, область применения и допустимую конфигурацию по официальному реестру/документу. Обычное оборудование не считать СЗИ автоматически.")
	add("attestation-package", "Комплект документов для аттестации", "Вне кода", "P1",
		"Реестр активов и телеметрия не заменяют классификацию, модель угроз, проект системы защиты, организационные документы, программу и методику испытаний и протоколы.",
		"Сформировать комплект по применимому порядку ОАЦ: границы и схема ИС, классификация, модель угроз, проект/описание системы защиты, перечень СЗИ с подтверждениями, эксплуатационные инструкции, программа и методика испытаний, протоколы и технический отчёт.")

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
	out.Findings[2].Evidence += " Отчёты с модулем Security: " + strconv.Itoa(securityReports) + "; с данными SecLog: " + strconv.Itoa(secLogs) + "."
	out.Findings[8].Evidence += " Агентов с поддержкой NetGuard: " + strconv.Itoa(netGuardAgents) + "."

	writeJSON(w, out)
}

// routerConfigIndicators counts configuration directives only. Presence is not
// a security verdict: rule order, address lists, interface scope and policy
// context must be reviewed against the client's approved network design.
type routerConfigIndicators struct {
	FirewallFilter     int
	InputRules         int
	ForwardRules       int
	NATRules           int
	RemoteSyslog       int
	FirewallLogging    int
	NTP                int
	VPN                int
	ManagementServices int
}

func inspectRouterConfigLines(lines []string) routerConfigIndicators {
	var out routerConfigIndicators
	for _, raw := range lines {
		line := strings.ToLower(strings.TrimSpace(raw))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "/ip firewall filter") {
			out.FirewallFilter++
			if strings.Contains(line, "chain=input") && strings.Contains(line, " add ") {
				out.InputRules++
			}
			if strings.Contains(line, "chain=forward") && strings.Contains(line, " add ") {
				out.ForwardRules++
			}
		}
		if strings.Contains(line, "/ip firewall nat") && strings.Contains(line, " add ") {
			out.NATRules++
		}
		if strings.Contains(line, "/system logging action") && strings.Contains(line, "target=remote") {
			out.RemoteSyslog++
		}
		if strings.Contains(line, "/system logging") && strings.Contains(line, "topics=firewall") {
			out.FirewallLogging++
		}
		if strings.Contains(line, "/system ntp") {
			out.NTP++
		}
		if strings.Contains(line, "/interface wireguard") || strings.Contains(line, "/interface l2tp") || strings.Contains(line, "/interface ovpn") || strings.Contains(line, "/ip ipsec") {
			out.VPN++
		}
		if strings.Contains(line, "/ip service") {
			out.ManagementServices++
		}
	}
	return out
}

// routerConfigEvidence inspects only the latest already-saved SSH exports.
// It never initiates a new SSH session and never returns raw configuration.
func (a *App) routerConfigEvidence(c *Client) string {
	configured, inspected := 0, 0
	var total routerConfigIndicators
	for _, h := range c.Hosts {
		if h == nil || !h.Cfg || h.Conn == "agent" || (h.CfgType != "" && h.CfgType != "mikrotik") {
			continue
		}
		configured++
		rs := a.routers[h.ID]
		if rs == nil || len(rs.Versions) == 0 {
			continue
		}
		latest := rs.Versions[len(rs.Versions)-1]
		lines, err := a.readVersion(h.ID, latest.File)
		if err != nil {
			continue
		}
		inspected++
		v := inspectRouterConfigLines(lines)
		total.FirewallFilter += v.FirewallFilter
		total.InputRules += v.InputRules
		total.ForwardRules += v.ForwardRules
		total.NATRules += v.NATRules
		total.RemoteSyslog += v.RemoteSyslog
		total.FirewallLogging += v.FirewallLogging
		total.NTP += v.NTP
		total.VPN += v.VPN
		total.ManagementServices += v.ManagementServices
	}
	return "SSH-узлов с включённым сбором: " + strconv.Itoa(configured) +
		"; последние конфигурации доступны и проанализированы: " + strconv.Itoa(inspected) +
		"; директивы firewall filter: " + strconv.Itoa(total.FirewallFilter) +
		"; правила input: " + strconv.Itoa(total.InputRules) +
		"; правила forward: " + strconv.Itoa(total.ForwardRules) +
		"; NAT: " + strconv.Itoa(total.NATRules) +
		"; удалённый Syslog: " + strconv.Itoa(total.RemoteSyslog) +
		"; firewall-журналирование: " + strconv.Itoa(total.FirewallLogging) +
		"; NTP: " + strconv.Itoa(total.NTP) +
		"; VPN/IPsec: " + strconv.Itoa(total.VPN) +
		"; директивы /ip service: " + strconv.Itoa(total.ManagementServices) +
		". Отсутствие найденной строки может означать другой формат/версию конфигурации, а не отсутствие функции."
}
