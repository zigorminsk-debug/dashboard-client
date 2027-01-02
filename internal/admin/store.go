package admin

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// Settings are global program settings.
type Settings struct {
	GUIPort int `json:"guiPort"`
	// GUINetwork: панель доступна с других компьютеров (LAN/VPN): GUI слушает
	// 0.0.0.0:порт — ссылка «🔗 Ссылка ИИ — другие компьютеры» из трея
	// и открытая по сети панель работают с других машин (1.0.187). Без этого
	// панель слушала только 127.0.0.1 и расширение с другой машины получало
	// «Failed to fetch». Вступает в силу после перезапуска Zentrix CSL; порт
	// открывает кнопка «Открыть порт в брандмауэре» (правило «Zentrix CSL GUI»).
	GUINetwork      bool   `json:"guiNetwork"`
	GUIToken        string `json:"guiToken"`
	OpenInAppWindow bool   `json:"openInAppWindow"`
	AutoStart       bool   `json:"autoStart"`
	AutoUpdate      bool   `json:"autoUpdate"`
	UpdateHours     int    `json:"updateHours"`
	// TotpSecret: Google Authenticator (TOTP, totp.go) — опасные функции
	// агентов выполняются только с кодом с телефона; маскируется в
	// settingsJSON, меняется только через /api/security/totp.
	TotpSecret string `json:"totpSecret,omitempty"`

	AgentListen bool `json:"agentListen"`
	AgentPort   int  `json:"agentPort"`
	AgentTLS    bool `json:"agentTls"`
	// AgentCommands: общий переключатель «Разрешать удалённые команды на
	// агентах» — уходит каждому агенту в ответе (Reply.CommandsSet), агент
	// применяет к своей конфигурации (1.0.49). По умолчанию включено: так
	// работают установка агентов по сети и все удалённые действия.
	AgentCommands bool   `json:"agentCommands"`
	AgentKey      string `json:"agentKey"`
	AgentInterval int    `json:"agentInterval"`
	PublicAddress string `json:"publicAddress"` // address agents use to reach this PC (white IP / Radmin IP)
	// Распространение корпоративного RustDesk (1.0.90+): MSI по умолчанию —
	// официальный установщик с сайта разработчика (1.0.100), если не задана
	// своя ссылка; адрес сервера, ключ и постоянный пароль из этих полей
	// сервер подставляет в команду rustdesk-install, а сборка на GitHub
	// зашивает адрес и ключ в установщик агента (installer/rustdesk-cfg.issinc)
	// — оба пути пишут RustDesk2.toml. Пароль в установщик не идёт: его ставит
	// только команда (RustDesk.exe --password, служба хеширует).
	RustDeskMSIURL   string `json:"rustdeskMsiUrl,omitempty"`
	RustDeskServer   string `json:"rustdeskServer,omitempty"`   // адрес корпоративного сервера RustDesk (IP/домен)
	RustDeskKey      string `json:"rustdeskKey,omitempty"`      // public key сервера RustDesk
	RustDeskPassword string `json:"rustdeskPassword,omitempty"` // постоянный пароль клиентов — подключение без подтверждения пользователя

	// Автоустановка агента на новые компьютеры сети (1.0.117): пока
	// включено, каждое новое устройство из сканирования (не в
	// мониторинге, с открытым SMB; сервер Zentrix CSL, ИБП, принтеры,
	// ESXi и iDRAC/iLO пропускаются) получает агента автоматически —
	// главный агент клиента ставит его с логином и паролем из этих
	// полей (autoinstall.go). Пароль хранится в файле данных, как
	// RustDeskPassword, и уходит главному агенту только по TLS.
	AutoInstallOn   bool   `json:"autoInstallOn,omitempty"`
	AutoInstallUser string `json:"autoInstallUser,omitempty"`
	AutoInstallPass string `json:"autoInstallPassword,omitempty"`

	DefaultInterval int `json:"defaultInterval"` // seconds
	// LastVersion: the version of the program at its previous run. When it
	// differs from the current one, the program was updated (manually with
	// the setup installer, or by a release without the update-grace snapshot)
	// — the first run of the new version pauses the signals like the snapshot
	// does (grace.go, 1.0.67).
	LastVersion    string `json:"lastVersion,omitempty"`
	DefaultTimeout int    `json:"defaultTimeout"` // milliseconds
	FailThreshold  int    `json:"failThreshold"`
	// AlertMuted: ложные срабатывания (кнопка 🚫 у тревоги) — «клиент\x1fзаголовок»,
	// такие тревоги не поднимаются вовсе (server.go, case mute).
	AlertMuted []string `json:"alertMuted,omitempty"`

	// Push: пуш-уведомления на телефон (push.go, 1.0.267) — меняются только
	// на /api/push*, в общую форму настроек не отдаются (ключи, подписки).
	Push PushSettings `json:"push"`

	// AlertLegit: подтверждённые сработки (legit.go, 1.0.266) — кнопка
	// «Подтвердить» у тревоги: легитимна для всех клиентов, больше не
	// поднимается. Меняется только на alerts/legit (apiSaveSettings хранит).
	AlertLegit []AlertLegit `json:"alertLegit,omitempty"`

	// HWNotesHidden: скрытые заметки оборудования (hwnotes.go, 1.0.304) —
	// кнопка «✓ OK, больше не показывать» у заметки «ℹ»: для всех хостов
	// всех клиентов. Меняется только на hw-notes/* (apiSaveSettings хранит).
	HWNotesHidden []HWNoteHidden `json:"hwNotesHidden,omitempty"`

	// NoInvestAuto: не открывать окно расследования автоматически при новой
	// сетевой тревоге (по умолчанию — открывать; app.js trafficAutoInvestigate).
	NoInvestAuto bool `json:"noInvestAuto,omitempty"`

	SoundEnabled    bool   `json:"soundEnabled"`
	SoundOnWarning  bool   `json:"soundOnWarning"`
	SoundOnRecovery bool   `json:"soundOnRecovery"`
	SoundRepeatMin  int    `json:"soundRepeatMin"`
	NotifyRecovery  bool   `json:"notifyRecovery"`
	NotifyWarnings  bool   `json:"notifyWarnings"`
	TelegramEnabled bool   `json:"telegramEnabled"`
	TelegramToken   string `json:"telegramToken"`
	TelegramChat    string `json:"telegramChat"`

	// WebhookURL: исходящие webhooks на тревоги (webhook.go, 1.0.262) —
	// один или несколько адресов (запятая или перенос строки); на каждое
	// появление и закрытие тревоги POST JSON. WebhookSecret — HMAC-SHA256
	// тела в X-Zentrix-Signature (приёмник проверяет подлинность).
	WebhookURL    string `json:"webhookUrl,omitempty"`
	WebhookSecret string `json:"webhookSecret,omitempty"`

	// LegitBackups: подтверждённые сработки копий (backups.go, 1.0.264) —
	// имя (или префикс с *) источника, у которого владелец нажал
	// «Подтвердить» на тревоге: сработка считается легитимной для ВСЕХ
	// клиентов, тревоги больше не поднимаются (строки показываются со
	// статусом «подтверждено»), активные тревоги закрываются сразу.
	LegitBackups string `json:"legitBackups,omitempty"`
	// Ideco UTM / NGFW Novum (ideco.go, 1.0.263): адрес (https://…:8443),
	// логин и пароль администратора без 2FA — для проверки связи и работы
	// с REST API Ideco. Пароль хранится шифрованным (IdecoPassEnc, DPAPI),
	// как DataBackupPassword.
	IdecoURL     string `json:"idecoUrl,omitempty"`
	IdecoUser    string `json:"idecoUser,omitempty"`
	IdecoPass    string `json:"idecoPass,omitempty"`
	IdecoPassEnc string `json:"idecoPassEnc,omitempty"`

	// NoNotifyCritical — «Всплывающие уведомления о критических сбоях»
	// (по умолчанию показывать; локальная галка этого компьютера — remote.go).
	NoNotifyCritical bool `json:"noNotifyCritical,omitempty"`

	DiskWarnPct     float64 `json:"diskWarnPct"`
	DiskCritPct     float64 `json:"diskCritPct"`
	CPUWarnPct      float64 `json:"cpuWarnPct"`
	MemWarnPct      float64 `json:"memWarnPct"`
	AgentOfflineMin int     `json:"agentOfflineMin"`
	// PCStaleDays: a workstation silent this long is «давно не на связи» in
	// the inventory (pcrole.go)
	PCStaleDays     int    `json:"pcStaleDays"`
	AlertStoppedSvc bool   `json:"alertStoppedSvc"`
	AlertCritEvents bool   `json:"alertCritEvents"`
	IgnoredServices string `json:"ignoredServices"`

	// Quiet hours: no alarm sound at night (except VIP clients if enabled),
	// Telegram messages are delivered silently.
	QuietEnabled  bool   `json:"quietEnabled"`
	QuietFrom     string `json:"quietFrom"`
	QuietTo       string `json:"quietTo"`
	QuietVIPSound bool   `json:"quietVipSound"`

	// SSL certificates and domain registration.
	CertWarnDays   int `json:"certWarnDays"`
	CertCritDays   int `json:"certCritDays"`
	CertCheckHours int `json:"certCheckHours"`
	// CertLocalOff: не отслеживать SSL-сертификаты локальных серверов —
	// внутренние имена (*.local, одиночное имя), приватные IP (certs.go
	// certIsLocal) и сертификаты хранилищ Windows с такими именами (1.0.49).
	CertLocalOff bool `json:"certLocalOff"`

	// Printers: alert when a supply has ≤ PrinterLowPct percent left (0 = 10).
	PrinterLowPct int `json:"printerLowPct"`
	// AVSigAgeDays: базы антивируса старше этого возраста — тревога (0 = не проверять).
	AVSigAgeDays int `json:"avSigAgeDays"`

	// Backups, SQL, disk forecast (agent data).
	BackupMaxAgeHours int    `json:"backupMaxAgeHours"` // Windows Server Backup / Veeam
	BackupTasksOff    bool   `json:"backupTasksOff"`    // don't check Task Scheduler backup jobs
	IgnoredBackups    string `json:"ignoredBackups"`    // names, comma-separated, * = prefix
	RphostWarnPct     int    `json:"rphostWarnPct"`     // all rphost > N% of RAM (0 = 75, 100+ = off)
	RphostProcMB      int    `json:"rphostProcMB"`      // one rphost > N MB (0 = off)
	EventRulesOff     bool   `json:"eventRulesOff"`     // important Windows events: reboot, BSOD, disk ...
	SQLBackupDays     int    `json:"sqlBackupDays"`
	DiskForecastDays  int    `json:"diskForecastDays"`
	// ISPLossPct: warning when the agent measures more than N% failed
	// connections to the internet over 15 minutes (0 = 10%, 100+ = off).
	ISPLossPct float64 `json:"ispLossPct"`
	// HVSnapDays: warning about a Hyper-V checkpoint older than N days
	// (0 = 7 days, 1000+ = off); hyperv.go
	HVSnapDays int `json:"hvSnapDays"`
	// RoomTempC: температура воздуха на входе сервера (в серверной), °C,
	// с которой — «ВАЖНО», с N+5 — «КРИТИЧНО» (0 = 30 °C, 100+ = не
	// проверять порог; рост температуры проверяется всегда); hwhealth.go
	RoomTempC int `json:"roomTempC"`
	// WUDays: warning when Windows Update has missing updates and nothing
	// was installed for N days (0 = 45 days, 1000+ = off); winupdate.go
	WUDays int `json:"wuDays"`
	// SWBanned: programs forbidden on the computers of every client (parts
	// of the names, one per line or comma-separated); software.go
	SWBanned string `json:"swBanned"`
	// OnCall: staff, on-call schedule and escalation (oncall.go); changed by
	// /api/oncall only, the settings page keeps the stored value.
	OnCall OnCallCfg `json:"onCall"`

	// Security (security.go): password guessing threshold (failed logons
	// from one address per hour, 0 = 20), addresses that are never an
	// attack (comma-separated, * = prefix), bait files, alerts about new
	// devices in the networks of all clients.
	SecOff          bool   `json:"secOff,omitempty"`
	SecFailsPerHour int    `json:"secFailsPerHour"`
	SecIgnoreIPs    string `json:"secIgnoreIps,omitempty"`
	// SecWatchPaths: control paths — presence of these files, scheduler
	// tasks or registry entries raises an alert (1.0.168, agent/watchpaths.go).
	// One per line; tsched:\ — a task, reg:\ — the registry; proc:\ and
	// pmem:\ are ignored (system processes, always present).
	SecWatchPaths string `json:"secWatchPaths,omitempty"`
	SecCanaryOff  bool   `json:"secCanaryOff,omitempty"`
	// SecThreatOff: no behaviour / malware rules on the agents (threats.go);
	// AnomalyOff: no comparison of servers and devices with their usual
	// level; AnomalyFactor: how many times above the usual level is an
	// anomaly (0 = 4).
	SecThreatOff bool `json:"secThreatOff,omitempty"`
	// SecProcAudit: the agents turn on the process-creation audit with
	// command lines (so that short ransomware commands are seen).
	SecProcAudit  bool    `json:"secProcAudit,omitempty"`
	AnomalyOff    bool    `json:"anomalyOff,omitempty"`
	AnomalyFactor float64 `json:"anomalyFactor"`
	SecLanAll     bool    `json:"secLanAll,omitempty"`
	// SecBlacklistDays: an address stays in the black list for MikroTik this
	// many days after its last attempt (0 = 30, blacklist.go).
	SecBlacklistDays int `json:"secBlacklistDays"`
	// ThreatFeedsOff (1.0.306): не загружать новости об угрозах (Securelist,
	// блог «Лаборатории Касперского», Anti-Malware.ru) и каталог CISA KEV —
	// сноски презентации и сопоставление в «Контроль уязвимостей» (threatfeed.go).
	ThreatFeedsOff bool `json:"threatFeedsOff,omitempty"`
	// SecLogDays: how long the agents keep their local security logs
	// (0 = the application default; a server may override it per AgentRec).
	// SecFilters: noise filters of security notifications — changed on
	// /api/security/filters only, the settings page keeps the stored value.
	SecLogDays int                `json:"secLogDays"`
	SecFilters []report.SecFilter `json:"secFilters"`
	// ScriptAllow: exceptions of the script control (1.0.128) — changed on
	// /api/security/scripts only, the settings page keeps the stored value.
	ScriptAllow []report.ScriptAllow `json:"scriptAllow"`
	// Mail: outgoing mail over SMTP (mail.go, 1.0.48) — the inventory report
	// button «Отправить по почте» and the settings check. MailPass is kept in
	// the same file as TelegramToken (the data folder of this Windows
	// account) and is never sent to a viewer workstation.
	MailEnabled bool   `json:"mailEnabled,omitempty"`
	MailHost    string `json:"mailHost,omitempty"`
	MailPort    int    `json:"mailPort,omitempty"` // 0 = 587; 465 = TLS, 25 = plain
	MailUser    string `json:"mailUser,omitempty"`
	MailPass    string `json:"mailPass,omitempty"`
	MailFrom    string `json:"mailFrom,omitempty"`
	MailTo      string `json:"mailTo,omitempty"` // recipients by default
	// MailDelistAuto (1.0.284, maildelist.go): a new Spamhaus SBL/DROP listing
	// of a client's IP — the delisting request goes to the ISP's abuse desk
	// (found by RDAP) automatically, not more often than once in 7 days.
	MailDelistAuto bool `json:"mailDelistAuto,omitempty"`

	// ConsoleUsers: logins of the local console of the main agents (1.0.45,
	// consoleusers.go) — changed on /api/console-users only, never from the
	// settings page or a file; the hashes never go to the interface.
	ConsoleUsers []ConsoleUser `json:"consoleUsers,omitempty"`

	// OrgName: организация-исполнитель в шапке акта (works.go, 1.0.49).
	OrgName string `json:"orgName,omitempty"`

	// Telegram bot.
	TelegramCommands bool   `json:"telegramCommands"`
	TelegramDaily    string `json:"telegramDaily"` // "09:00" — daily summary, empty = off

	// Backup of the Zentrix CSL database.
	DataBackupEnabled     bool   `json:"dataBackupEnabled"`
	DataBackupDir         string `json:"dataBackupDir"`
	DataBackupHours       int    `json:"dataBackupHours"`
	DataBackupKeep        int    `json:"dataBackupKeep"`
	DataBackupPassword    string `json:"dataBackupPassword,omitempty"`
	DataBackupPasswordEnc string `json:"dataBackupPasswordEnc,omitempty"`

	// Watchdog: external heartbeat (healthchecks.io etc.) and self-check.
	HeartbeatURL    string `json:"heartbeatUrl"`
	HeartbeatSec    int    `json:"heartbeatSec"`
	WatchdogEnabled bool   `json:"watchdogEnabled"`
	// WatchAgents: up to two agents of clients watch this computer and
	// write to Telegram themselves when it stops receiving their reports
	// (computer off, no internet). The bot token is sent to these agents.
	WatchAgents   bool `json:"watchAgents"`
	WatchAfterMin int  `json:"watchAfterMin"`
	// DownNotify: after a restart or sleep tell Telegram how long Zentrix CSL
	// was not working.
	DownNotifyOff bool `json:"downNotifyOff,omitempty"`

	// Automatic diagnostics when a host goes down (diag.go).
	DiagOff         bool `json:"diagOff,omitempty"`
	DiagTelegramOff bool `json:"diagTelegramOff,omitempty"`

	WinboxPath string `json:"winboxPath"`

	// Server and workstations (see remote.go). Role "client" = this computer
	// is a workstation of another Zentrix CSL server.
	Role           string       `json:"role,omitempty"`
	RemoteAllow    bool         `json:"remoteAllow"`
	RemoteUsers    []RemoteUser `json:"remoteUsers,omitempty"`
	RemoteServer   string       `json:"remoteServer,omitempty"` // https://host:port
	RemoteFP       string       `json:"remoteFp,omitempty"`
	RemoteToken    string       `json:"remoteToken,omitempty"`
	RemoteTokenEnc string       `json:"remoteTokenEnc,omitempty"`

	// Standby server (failover.go, standby.go). On the main server:
	// FailoverOff switches the feature off, FailoverAfterSec is how long the
	// server may be silent before a workstation takes over (default 60),
	// FailoverKey authenticates the workstations to each other. On a
	// workstation: StandbyOff = this computer never becomes the standby.
	FailoverOff      bool   `json:"failoverOff,omitempty"`
	FailoverAfterSec int    `json:"failoverAfterSec,omitempty"`
	FailoverKey      string `json:"failoverKey,omitempty"`
	StandbyOff       bool   `json:"standbyOff,omitempty"`

	// NeedTotp (1.0.149): после установки обновления (версия сменилась, а
	// ключа Google Authenticator нет) панель блокируется: включение ключа —
	// единственная доступная операция. Снимается включением (apiTotp).
	NeedTotp bool `json:"needTotp,omitempty"`

	// Секреты под DPAPI в файле данных (keystore.go, 1.0.274). В памяти
	// пустые, если расшифровка удалась; панели не показываются.
	TelegramTokenEnc    string `json:"telegramTokenEnc,omitempty"`
	MailPassEnc         string `json:"mailPassEnc,omitempty"`
	RustDeskPasswordEnc string `json:"rustdeskPasswordEnc,omitempty"`
	AutoInstallPassEnc  string `json:"autoInstallPasswordEnc,omitempty"`
	TotpSecretEnc       string `json:"totpSecretEnc,omitempty"`
	FailoverKeyEnc      string `json:"failoverKeyEnc,omitempty"`
	WebhookSecretEnc    string `json:"webhookSecretEnc,omitempty"`
	AgentKeyEnc         string `json:"agentKeyEnc,omitempty"`
	GUITokenEnc         string `json:"guiTokenEnc,omitempty"`
}

func defaultSettings() Settings {
	return Settings{
		GUIPort: 8765, OpenInAppWindow: true, AutoStart: true, AutoUpdate: true, UpdateHours: 6,
		AgentListen: true, AgentPort: 8766, AgentTLS: true, AgentInterval: 60,
		AgentCommands:   true,
		DefaultInterval: 60, DefaultTimeout: 2000, FailThreshold: 3,
		SoundEnabled: true, SoundOnWarning: false, SoundOnRecovery: true, SoundRepeatMin: 5,
		NotifyRecovery: true, NotifyWarnings: true,
		DiskWarnPct: 15, DiskCritPct: 5, CPUWarnPct: 90, MemWarnPct: 92, AgentOfflineMin: 10, PCStaleDays: pcStaleDefault,
		AlertStoppedSvc: true, AlertCritEvents: true,
		QuietFrom: "23:00", QuietTo: "08:00", QuietVIPSound: true,
		CertWarnDays: 30, CertCritDays: 7, CertCheckHours: 12, PrinterLowPct: 10, AVSigAgeDays: 14,
		BackupMaxAgeHours: 30, SQLBackupDays: 7, DiskForecastDays: 14, SecFailsPerHour: defaultSecFails, SecBlacklistDays: defaultBlacklistDays, SecLogDays: report.DefaultSecLogDays,
		TelegramCommands:  true,
		DataBackupEnabled: true, DataBackupHours: 24, DataBackupKeep: 30,
		HeartbeatSec: 60, WatchdogEnabled: true, WatchAfterMin: 10,
		IgnoredServices: "gupdate,gupdatem,edgeupdate,edgeupdatem,sppsvc,RemoteRegistry,MapsBroker,tiledatamodelsvc,WbioSrvc,clr_optimization*,TrustedInstaller,Sense,ShellHWDetection,CDPSvc,wuauserv,BITS,GoogleUpdater*,MozillaMaintenance,DoSvc,UsoSvc,WaaSMedicSvc,sacsvr",
	}
}

// Host is a monitored device of a client (server, router, ...).
type Host struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"` // server, router, switch, nas, camera, pc, other
	Conn    string `json:"conn"` // direct, vpn, auto (direct, VPN as a fallback), agent (checked by the client's agent)
	Address string `json:"address"`
	// VPN is the VPN product used to reach the host (radmin, wireguard,
	// openvpn, kerio, ideco, ras ... see package vpn), VPNAdapter an exact
	// adapter name when there are several tunnels of the same kind.
	VPN        string `json:"vpn,omitempty"`
	VPNAdapter string `json:"vpnAdapter,omitempty"`
	VPNIP      string `json:"vpnIp,omitempty"`      // address of the host inside the VPN
	VPNNetwork string `json:"vpnNetwork,omitempty"` // network name / note
	// Agent is the server name of the agent that checks a local network
	// device (conn "agent"); empty = any agent of the client.
	Agent string `json:"agent,omitempty"`
	// legacy fields (version 1.0.2 and older), moved to VPN* on load
	RadminIP      string `json:"radminIp,omitempty"`
	RadminNetwork string `json:"radminNetwork,omitempty"`
	Ping          bool   `json:"ping"`
	TCPPorts      string `json:"tcpPorts"`
	HTTPURL       string `json:"httpUrl"`
	Interval      int    `json:"interval"`
	Timeout       int    `json:"timeout"`
	FailThreshold int    `json:"failThreshold"`
	Enabled       bool   `json:"enabled"`
	Critical      bool   `json:"critical"`
	Model         string `json:"model"`
	Login         string `json:"login"`
	Password      string `json:"password,omitempty"`
	PasswordEnc   string `json:"passwordEnc,omitempty"`
	Notes         string `json:"notes"`
	// ParentID is the host this one depends on (usually the client's
	// router): while the parent is down, alerts for this host are merged
	// into the parent's alert.
	ParentID string `json:"parentId,omitempty"`
	WebURL   string `json:"webUrl,omitempty"` // web interface (router admin page)
	RDPPort  int    `json:"rdpPort,omitempty"`
	// SNMP v2c polling (routers): uptime, interfaces, traffic.
	SNMP            bool   `json:"snmp,omitempty"`
	SNMPCommunity   string `json:"snmpCommunity,omitempty"`
	SNMPPort        int    `json:"snmpPort,omitempty"`
	SNMPIfs         string `json:"snmpIfs,omitempty"`     // watched interfaces (WAN1, WAN2 ...)
	SNMPProfile     string `json:"snmpProfile,omitempty"` // generic or vendor profile label
	SNMPCPUOID      string `json:"snmpCpuOid,omitempty"`
	SNMPMemUsedOID  string `json:"snmpMemUsedOid,omitempty"`
	SNMPMemTotalOID string `json:"snmpMemTotalOid,omitempty"`
	SNMPTempOID     string `json:"snmpTempOid,omitempty"`
	// Configuration backups and health over SSH (Login/Password above):
	// CfgType mikrotik | keenetic | cmd (CfgCmd prints the configuration).
	Cfg     bool   `json:"cfg,omitempty"`
	CfgType string `json:"cfgType,omitempty"`
	CfgPort int    `json:"cfgPort,omitempty"`
	CfgCmd  string `json:"cfgCmd,omitempty"`
	TempMax int    `json:"tempMax,omitempty"` // °C, 0 = 75
	// Zabbix agent of the host polled in passive mode (zabbix.go): CPU,
	// memory, disks, services, 1C processes — like Zentrix CSL Agent. Hosts
	// with conn "agent" are polled by the client's Zentrix CSL Agent.
	Zabbix     bool   `json:"zabbix,omitempty"`
	ZabbixPort int    `json:"zabbixPort,omitempty"` // 0 = 10050
	ZabbixAddr string `json:"zabbixAddr,omitempty"` // empty = address of the host
	// Hardware of the server (hardware.go, package hw): RAID, disks, sensors
	// over the vSphere API of ESXi, Redfish of the BMC or SSH with the RAID
	// utilities; Login / Password above. Hosts with conn "agent" are polled
	// by the client's Zentrix CSL Agent (1.0.20+, over TLS only).
	HW      bool   `json:"hw,omitempty"`
	HWKind  string `json:"hwKind,omitempty"`  // esxi | redfish | ssh
	HWAddr  string `json:"hwAddr,omitempty"`  // empty = address of the host
	HWPort  int    `json:"hwPort,omitempty"`  // 0 = 443 / 22
	HWEvery int    `json:"hwEvery,omitempty"` // minutes, 0 = 5
}

// MaintWindow is a recurring maintenance window (no alerts).
type MaintWindow struct {
	Days []int  `json:"days"` // 1 = Monday ... 7 = Sunday; empty = every day
	From string `json:"from"` // "02:00"
	To   string `json:"to"`   // "04:00"; To <= From means "until next day"
	Note string `json:"note,omitempty"`
}

// BackupRule is a folder with backups checked by the client's agent.
type BackupRule struct {
	Name        string `json:"name"`
	Agent       string `json:"agent"`             // hostname of the agent; empty = all agents of the client
	AgentID     string `json:"agentId,omitempty"` // stable target agent ID (Vinchin rules, 1.0.214)
	Path        string `json:"path"`
	Mask        string `json:"mask"`
	MaxAgeHours int    `json:"maxAgeHours"`
	MinMB       int    `json:"minMB,omitempty"` // the newest file must be at least this big
	// Kind (1.0.192): пусто/«folder» — папка с копиями; «vinchin» — статус
	// заданий Vinchin Backup & Recovery через API консоли (Path — адрес
	// консоли, обычно https://localhost; User/Pass — вход в консоль).
	Kind   string `json:"kind,omitempty"`
	User   string `json:"user,omitempty"`
	Pass   string `json:"pass,omitempty"`
	APIKey string `json:"apiKey,omitempty"` // Vinchin (1.0.240): ключ API вместо входа по паре
	// под DPAPI в файле данных (keystore.go, 1.0.274)
	PassEnc   string `json:"passEnc,omitempty"`
	APIKeyEnc string `json:"apiKeyEnc,omitempty"`
}

// Contact is a client's contact person.
type Contact struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	Phone    string `json:"phone"`
	Email    string `json:"email"`
	Telegram string `json:"telegram"`
}

// Client is a customer card with everything needed to fix a failure fast.
type Client struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	LegalName    string    `json:"legalName"`
	Address      string    `json:"address"`
	Priority     string    `json:"priority"` // normal, high, vip
	Contract     string    `json:"contract"`
	SLA          string    `json:"sla"`
	WorkHours    string    `json:"workHours"`
	Contacts     []Contact `json:"contacts"`
	ISP          string    `json:"isp"`
	ISPPhone     string    `json:"ispPhone"`
	ISPContract  string    `json:"ispContract"`
	ExternalIP   string    `json:"externalIp"`
	RemoteAccess string    `json:"remoteAccess"` // AnyDesk / RDP / TeamViewer IDs
	Secrets      string    `json:"secrets,omitempty"`
	SecretsEnc   string    `json:"secretsEnc,omitempty"`
	Instructions string    `json:"instructions"` // what to do when it breaks
	Notes        string    `json:"notes"`
	Tags         string    `json:"tags"`
	Paused       bool      `json:"paused"`
	PausedUntil  time.Time `json:"pausedUntil"`
	AgentKey     string    `json:"agentKey"`
	AgentKeyEnc  string    `json:"agentKeyEnc,omitempty"` // под DPAPI (keystore.go, 1.0.274)
	Hosts        []*Host   `json:"hosts"`
	// Maintenance holds recurring maintenance windows.
	Maintenance []MaintWindow `json:"maintenance"`
	// CertHosts lists host[:port] whose TLS certificates are checked;
	// Domains lists domains whose registration expiry is checked.
	CertHosts string       `json:"certHosts"`
	Domains   string       `json:"domains"`
	Backups   []BackupRule `json:"backups"`
	// WatchServices: extra Windows services to watch on the client's
	// servers (names or display names, comma-separated).
	WatchServices string `json:"watchServices,omitempty"`
	// WPIFolder — папка с установщиками на компьютере ГЛАВНОГО агента
	// (вкладка «Программы», 1.0.172): оттуда агенты качают файлы для
	// sw-install, панель её только запоминает и шлёт в wpi-list.
	WPIFolder string `json:"wpiFolder,omitempty"`
	// LanScanOff disables the local network scan by the client's agents;
	// LanAlerts raises an alert for every new device found.
	LanScanOff bool `json:"lanScanOff,omitempty"`
	// RustDeskOff (1.0.291): RustDesk у этого клиента не распространяется —
	// ни автоматически при обновлении агента на рабочих ПК, ни командой
	// «⬇ Установить RustDesk». Уже установленный RustDesk не удаляется
	// (для этого — кнопка «🗑 Удалить RustDesk» на странице компьютера).
	RustDeskOff bool `json:"rustdeskOff,omitempty"`
	LanAlerts   bool `json:"lanAlerts,omitempty"`
	// SecOff disables the security checks of the client's servers,
	// SecCanaryOff only the bait files in their shared folders.
	SecOff       bool `json:"secOff,omitempty"`
	SecCanaryOff bool `json:"secCanaryOff,omitempty"`
	// NetGuard: контроль локальной сети (netguard.go, 1.0.309) — меняется в
	// разделе «Безопасность → Контроль сети», не в карточке клиента.
	NetGuard *NetGuardSet `json:"netGuard,omitempty"`
	// ChecksOff: groups of checks switched off by default for the client's
	// servers (watchsel.go); IgnoreServices: services not to alert about on
	// any server of the client (comma or new line separated).
	ChecksOff      []string `json:"checksOff,omitempty"`
	IgnoreServices string   `json:"ignoreServices,omitempty"`
	// SWBanned: programs forbidden on this client's computers in addition to
	// Settings.SWBanned; SWAllowed: exceptions from both lists (software.go).
	SWBanned  string `json:"swBanned,omitempty"`
	SWAllowed string `json:"swAllowed,omitempty"`
	// Deadlines: licences, contracts, warranties… with reminders (deadlines.go)
	Deadlines []Deadline `json:"deadlines,omitempty"`
	// Works: журнал работ для «Учёта времени» и акта (works.go, 1.0.49);
	// Rate: ставка за час работ — если задана, в акте считается стоимость;
	// HoursBudget: часов в месяц по договору (1.0.73) — вкладка «Учёт времени»
	// показывает остаток и перерасход, в акте — строка «включено/сверх»;
	// Recurring: регламентные работы (recurring.go, 1.0.74) — «проверить
	// восстановление из бэкапа раз в месяц»; просроченные видны на «Сроках»
	// и в отчёте клиенту.
	Works       []WorkEntry     `json:"works,omitempty"`
	Rate        float64         `json:"rate,omitempty"`
	HoursBudget float64         `json:"hoursBudget,omitempty"`
	Recurring   []RecurringTask `json:"recurring,omitempty"`
	CreatedAt   time.Time       `json:"createdAt"`
	UpdatedAt   time.Time       `json:"updatedAt"`

	// Provider: обслуживающая организация (исполнитель) в актах и
	// заключениях по клиенту (letterhead.go, 1.0.287); nil — по умолчанию.
	Provider *ProviderInfo `json:"provider,omitempty"`
	// ComplianceAssets: per-client register of software/security products and evidence.
	ComplianceAssets []ComplianceAsset `json:"complianceAssets,omitempty"`
	// NetworkDevices and NetworkLogs: registered perimeter devices and received Syslog.
	NetworkDevices []NetworkDevice `json:"networkDevices,omitempty"`
	NetworkLogs    []NetworkLog    `json:"networkLogs,omitempty"`
}

// IsPaused reports whether monitoring of the client is suspended (manual
// maintenance mode or a scheduled maintenance window).
func (c *Client) IsPaused(now time.Time) bool {
	if ok, _ := inWindows(c.Maintenance, now); ok {
		return true
	}
	if !c.Paused {
		return false
	}
	if !c.PausedUntil.IsZero() && now.After(c.PausedUntil) {
		return false
	}
	return true
}

type dataFile struct {
	Version  int       `json:"version"`
	Settings Settings  `json:"settings"`
	Clients  []*Client `json:"clients"`
	// ExtPorts: результаты проверки внешних портов клиентов (portscan.go,
	// 1.0.50) — по ID клиента.
	ExtPorts map[string]*ExtScanResult `json:"extPorts,omitempty"`
	// MailScans: результаты проверки почты клиентов (mailscan.go, 1.0.75):
	// SPF/DMARC/DKIM доменов и DNSBL внешнего IP.
	MailScans map[string]*MailScanResult `json:"mailScans,omitempty"`
	// Rules: автодействия по правилам (rules.go, п.11 плана).
	Rules []*Rule `json:"rules,omitempty"`
	// AIMap: рекомендации ИИ по ошибкам (aipanel.go, расширение Chrome) —
	// ref (id тревоги или «script:<путь>») → ответ, показывается в ошибке.
	AIMap map[string]string `json:"aiAnswers,omitempty"`
	// AILegend: расшифровка обезличенных номеров отчётов ИИ (ainames.go,
	// 1.0.251) — ref «esxi:/hv:/vmj:<id>» → «ВМ 1 = имя; …». В Google не
	// отправляется, показывается в панели под ответом.
	AILegend map[string]string `json:"aiLegend,omitempty"`
	// ClientTemplates: шаблоны клиентов (templates.go, 1.0.255) —
	// обезличенные копии для быстрого создания однотипных клиентов.
	ClientTemplates []*ClientTemplate `json:"clientTemplates,omitempty"`
}

const dataVersion = 2

// fixSettings clamps settings to sane values.
func fixSettings(s *Settings) {
	fixOnCall(&s.OnCall)
	if s.Push.Port <= 0 {
		s.Push.Port = pushDefaultPort
	}
	s.OrgName = strings.TrimSpace(s.OrgName)
	s.MailHost = strings.TrimSpace(s.MailHost)
	s.MailUser = strings.TrimSpace(s.MailUser)
	s.MailFrom = strings.TrimSpace(s.MailFrom)
	s.MailTo = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s.MailTo, "\n", ", "), "\r", ""))
	if s.MailPort != 0 && s.MailPort != 465 && s.MailPort != 587 && (s.MailPort < 1 || s.MailPort > 65535) {
		s.MailPort = 0 // 0 = 587 (STARTTLS)
	}
	s.SWBanned = strings.ReplaceAll(cleanSWList(s.SWBanned), "\n", ", ")
	def := defaultSettings()
	if s.AnomalyFactor < 0 || s.AnomalyFactor > 50 {
		s.AnomalyFactor = 0
	} else if s.AnomalyFactor > 0 && s.AnomalyFactor < 2 {
		s.AnomalyFactor = 2
	}
	if s.SecLogDays <= 0 || s.SecLogDays > secLogMaxDays {
		s.SecLogDays = def.SecLogDays
	}
	if s.SecFilters == nil {
		s.SecFilters = []report.SecFilter{}
	}
	if s.ScriptAllow == nil {
		s.ScriptAllow = []report.ScriptAllow{}
	}
	if s.CertWarnDays < 1 {
		s.CertWarnDays = def.CertWarnDays
	}
	if s.CertCritDays < 0 {
		s.CertCritDays = 0
	}
	if s.PrinterLowPct <= 0 || s.PrinterLowPct > 50 {
		s.PrinterLowPct = def.PrinterLowPct
	}
	if s.AVSigAgeDays < 0 || s.AVSigAgeDays > 365 {
		s.AVSigAgeDays = def.AVSigAgeDays
	}
	if s.CertCheckHours < 1 {
		s.CertCheckHours = def.CertCheckHours
	}
	if s.DataBackupHours < 1 {
		s.DataBackupHours = def.DataBackupHours
	}
	if s.DataBackupKeep < 1 {
		s.DataBackupKeep = def.DataBackupKeep
	}
	if s.HeartbeatSec < 15 {
		s.HeartbeatSec = def.HeartbeatSec
	}
	if s.WatchAfterMin < 3 {
		s.WatchAfterMin = def.WatchAfterMin
	}
	if _, ok := parseHM(s.QuietFrom); !ok {
		s.QuietFrom = def.QuietFrom
	}
	if _, ok := parseHM(s.QuietTo); !ok {
		s.QuietTo = def.QuietTo
	}
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func newKey() string {
	b := make([]byte, 18)
	rand.Read(b)
	return strings.TrimRight(base64.RawURLEncoding.EncodeToString(b), "=")
}

func protect(s string) string {
	if s == "" {
		return ""
	}
	enc, err := winapi.Protect([]byte(s))
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(enc)
}

func unprotect(s string) string {
	if s == "" {
		return ""
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return ""
	}
	p, err := winapi.Unprotect(b)
	if err != nil {
		return ""
	}
	return string(p)
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// loadData reads data.json (or returns defaults).
func loadData(dir string) (*dataFile, error) {
	d := &dataFile{Version: dataVersion, Settings: defaultSettings()}
	b, err := os.ReadFile(filepath.Join(dir, "data.json"))
	if err == nil {
		if err := json.Unmarshal(b, d); err != nil {
			// keep a copy of the broken file and start over with defaults
			os.WriteFile(filepath.Join(dir, "data.broken-"+time.Now().Format("20060102-150405")+".json"), b, 0600)
			d = &dataFile{Version: dataVersion, Settings: defaultSettings()}
		}
	} else if os.IsNotExist(err) {
		d.Version = dataVersion
	} else {
		return nil, err
	}
	// секреты под DPAPI (keystore.go) — до проверок «ключа нет — создать»:
	// нерасшифрованный ключ агентов не перевыпускается
	if fails := openDataSecrets(d); len(fails) > 0 {
		log.Printf("data.json: не расшифровано (файл перенесён с другого компьютера или учётной записи Windows?): %s", strings.Join(fails, ", "))
	}
	if d.Settings.GUIToken == "" && d.Settings.GUITokenEnc != "" {
		// ключ панели — только для этого компьютера: новый
		d.Settings.GUIToken, d.Settings.GUITokenEnc = newKey(), ""
	}
	if d.Settings.TotpSecret == "" && d.Settings.TotpSecretEnc != "" {
		// Google Authenticator был включён, но секрет не открыт: панель
		// потребует настроить его заново (totpForce), а не выключит защиту
		d.Settings.TotpSecretEnc, d.Settings.NeedTotp = "", true
	}
	if d.MailScans == nil {
		d.MailScans = map[string]*MailScanResult{}
	}
	if d.ExtPorts == nil {
		d.ExtPorts = map[string]*ExtScanResult{}
	}
	if d.Rules == nil {
		d.Rules = []*Rule{}
	}
	s := &d.Settings
	def := defaultSettings()
	if s.GUIPort == 0 {
		s.GUIPort = def.GUIPort
	}
	if s.AgentPort == 0 {
		s.AgentPort = def.AgentPort
	}
	if s.GUIToken == "" && s.GUITokenEnc == "" {
		s.GUIToken = newKey()
	}
	if s.AgentKey == "" && s.AgentKeyEnc == "" {
		s.AgentKey = newKey()
	}
	if s.DefaultInterval < 5 {
		s.DefaultInterval = def.DefaultInterval
	}
	if s.DefaultTimeout < 100 {
		s.DefaultTimeout = def.DefaultTimeout
	}
	if s.FailThreshold < 1 {
		s.FailThreshold = def.FailThreshold
	}
	if s.AgentInterval < 10 {
		s.AgentInterval = def.AgentInterval
	}
	if s.UpdateHours < 1 {
		s.UpdateHours = def.UpdateHours
	}
	if s.AgentOfflineMin < 2 {
		s.AgentOfflineMin = def.AgentOfflineMin
	}
	if s.PCStaleDays < 1 {
		s.PCStaleDays = def.PCStaleDays
	}
	if d.Version < 2 {
		// settings introduced in data version 2
		s.QuietFrom, s.QuietTo, s.QuietVIPSound = def.QuietFrom, def.QuietTo, def.QuietVIPSound
		s.CertWarnDays, s.CertCritDays, s.CertCheckHours = def.CertWarnDays, def.CertCritDays, def.CertCheckHours
		s.BackupMaxAgeHours, s.SQLBackupDays, s.DiskForecastDays = def.BackupMaxAgeHours, def.SQLBackupDays, def.DiskForecastDays
		s.TelegramCommands = true
		s.DataBackupEnabled, s.DataBackupHours, s.DataBackupKeep = true, def.DataBackupHours, def.DataBackupKeep
		s.HeartbeatSec, s.WatchdogEnabled = def.HeartbeatSec, true
		d.Version = 2
	}
	fixSettings(s)
	s.DataBackupPassword = unprotect(s.DataBackupPasswordEnc)
	s.RemoteToken = unprotect(s.RemoteTokenEnc)
	for _, c := range d.Clients {
		c.Secrets = unprotect(c.SecretsEnc)
		if c.AgentKey == "" && c.AgentKeyEnc == "" {
			c.AgentKey = newKey()
		}
		for _, h := range c.Hosts {
			h.Password = unprotect(h.PasswordEnc)
			migrateHost(h)
		}
	}
	return d, nil
}

// migrateHost converts the Radmin-only settings of older versions:
// conn "radmin" becomes "vpn" with VPN "radmin", RadminIP becomes VPNIP.
func migrateHost(h *Host) {
	if h.RadminIP != "" && h.VPNIP == "" {
		h.VPNIP = h.RadminIP
	}
	if h.RadminNetwork != "" && h.VPNNetwork == "" {
		h.VPNNetwork = h.RadminNetwork
	}
	h.RadminIP, h.RadminNetwork = "", ""
	switch h.Conn {
	case "radmin":
		h.Conn = "vpn"
		if h.VPN == "" {
			h.VPN = "radmin"
		}
	case "vpn", "auto":
		if h.VPN == "" {
			h.VPN = "radmin"
		}
	case "agent":
	default:
		h.Conn = "direct"
	}
}

// saveData writes data.json atomically; secrets are encrypted with DPAPI.
func saveData(dir string, d *dataFile) error {
	type hostCopy = Host
	out := dataFile{Version: d.Version, Settings: d.Settings, ExtPorts: d.ExtPorts}
	out.Settings.DataBackupPasswordEnc = protect(d.Settings.DataBackupPassword)
	out.Settings.DataBackupPassword = ""
	out.Settings.RemoteTokenEnc = protect(d.Settings.RemoteToken)
	out.Settings.RemoteToken = ""
	out.Settings.IdecoPassEnc = protect(d.Settings.IdecoPass)
	out.Settings.IdecoPass = ""
	sealDataSecrets(&out.Settings, nil)
	for _, c := range d.Clients {
		cc := *c
		sealDataSecrets(nil, &cc)
		cc.SecretsEnc = protect(c.Secrets)
		cc.Secrets = ""
		cc.Hosts = nil
		for _, h := range c.Hosts {
			hc := hostCopy(*h)
			hc.PasswordEnc = protect(h.Password)
			hc.Password = ""
			cc.Hosts = append(cc.Hosts, &hc)
		}
		out.Clients = append(out.Clients, &cc)
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, "data.json"), b)
}

// LogEvent is an entry in the event journal.
type LogEvent struct {
	Time     time.Time `json:"time"`
	Severity string    `json:"severity"` // critical, warning, info, ok
	ClientID string    `json:"clientId,omitempty"`
	Client   string    `json:"client,omitempty"`
	Title    string    `json:"title"`
	Message  string    `json:"message,omitempty"`
}

func loadEvents(dir string, max int) []LogEvent {
	f, err := os.Open(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []LogEvent
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var e LogEvent
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			out = append(out, e)
			if len(out) > max*2 {
				out = append([]LogEvent(nil), out[len(out)-max:]...)
			}
		}
	}
	if len(out) > max {
		out = out[len(out)-max:]
	}
	return out
}

func appendEvent(dir string, e LogEvent) {
	path := filepath.Join(dir, "events.jsonl")
	if st, err := os.Stat(path); err == nil && st.Size() > 5*1024*1024 {
		os.Remove(path + ".1")
		os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(e)
	f.Write(append(b, '\n'))
}
