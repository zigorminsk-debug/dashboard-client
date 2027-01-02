// Package report defines the data the agent sends to the administrator.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Disk is a logical volume.
type Disk struct {
	Mount   string  `json:"mount"`
	Label   string  `json:"label,omitempty"`
	FS      string  `json:"fs,omitempty"`
	Total   uint64  `json:"total"`
	Free    uint64  `json:"free"`
	FreePct float64 `json:"freePct"`
}

// PhysDisk is a physical drive with health (S.M.A.R.T.) information.
type PhysDisk struct {
	Name           string  `json:"name"`
	Serial         string  `json:"serial,omitempty"`
	Media          string  `json:"media,omitempty"`
	Bus            string  `json:"bus,omitempty"`
	Size           uint64  `json:"size,omitempty"`
	Health         string  `json:"health,omitempty"`
	OpStatus       string  `json:"opStatus,omitempty"`
	Temperature    float64 `json:"temperature,omitempty"`
	Wear           float64 `json:"wear,omitempty"`
	ReadErrors     int64   `json:"readErrors,omitempty"`
	WriteErrors    int64   `json:"writeErrors,omitempty"`
	PowerOnHours   int64   `json:"powerOnHours,omitempty"`
	PredictFailure bool    `json:"predictFailure,omitempty"`
	// Атрибуты S.M.A.R.T. дисков SATA (агенты 1.0.271+, WMI
	// MSStorageDriver_FailurePredictData; за RAID-контроллером и у NVMe их
	// нет). Attrs — атрибуты прочитаны: без него нули ниже значат «нет
	// данных». 5 — переназначенные сектора, 197 — ожидают переназначения
	// (сейчас не читаются), 198 — неисправимые при самопроверке, 187 —
	// неисправимые ошибки, о которых сообщил диск, 199 — ошибки CRC
	// интерфейса (кабель, корзина, разъём). По их росту сервер замечает
	// начало деградации диска задолго до «Pred Fail» (disktrend.go).
	Attrs          bool  `json:"attrs,omitempty"`
	Reallocated    int64 `json:"realloc,omitempty"`
	Pending        int64 `json:"pending,omitempty"`
	Uncorrectable  int64 `json:"uncorr,omitempty"`
	ReportedUncorr int64 `json:"reportedUncorr,omitempty"`
	CRCErrors      int64 `json:"crc,omitempty"`
}

// Event is a Windows event log entry (critical / error).
type Event struct {
	Time    time.Time `json:"time"`
	Log     string    `json:"log"`
	Level   int       `json:"level"` // 1 critical, 2 error
	ID      int       `json:"id"`
	Source  string    `json:"source"`
	Message string    `json:"message"`
}

// InitChecks is the choice made on the «Что мониторить» pages of the agent
// installer: switched-off groups of checks (IDs of admin.checkCats) and
// services not to watch. The server applies it once per At (the time of the
// installation); later the choice is changed in Zentrix CSL.
type InitChecks struct {
	At     int64    `json:"at"`
	Off    []string `json:"off,omitempty"`
	SvcOff []string `json:"svcOff,omitempty"`
}

// Service is a Windows service which should run but does not.
type Service struct {
	Name    string `json:"name"`
	Display string `json:"display"`
	State   string `json:"state"`
	// Desc (1.0.174): описание службы из Win32_Service — «для чего нужна»,
	// подсказка при наведении в меню «Что мониторить». Старые агенты не
	// присылают — подсказка просто не показывается.
	Desc string `json:"desc,omitempty"`
}

// Process is a top resource consumer.
type Process struct {
	Name  string  `json:"name"`
	MemMB float64 `json:"memMB"`
	CPU   float64 `json:"cpu,omitempty"`
}

// Antivirus describes Microsoft Defender (or other AV) status.
type Antivirus struct {
	Name      string `json:"name,omitempty"`
	Enabled   bool   `json:"enabled"`
	RealTime  bool   `json:"realTime"`
	SigAgeDay int    `json:"sigAgeDays"`
}

// RdpStatus describes the remote desktop of the machine (1.0.51).
type RdpStatus struct {
	Enabled bool `json:"enabled"`
	NLA     bool `json:"nla"`
	Port    int  `json:"port,omitempty"` // 0 — стандартный 3389
}

// AmsiStatus: AMSI providers registered on the machine (1.0.169). AMSI works
// while at least one provider is registered under
// HKLM\SOFTWARE\Microsoft\AMSI\Providers; Providers -1 means the key itself
// is absent (turned off or never present).
type AmsiStatus struct {
	Enabled   bool `json:"enabled"`
	Providers int  `json:"providers"`
}

// Report is the full snapshot sent by the agent.
type Report struct {
	AgentVersion string `json:"agentVersion"`
	// AgentVariant (1.0.293): сборка агента — "" обычная, "legacy" для старых
	// Windows, "light" / "legacy-light" — лёгкая (только мониторинг: без
	// удалённых команд, установки и самообновления).
	AgentVariant string `json:"agentVariant,omitempty"`
	// Source is empty for Zentrix CSL Agent and "zabbix" for data polled from
	// a Zabbix agent (see package zabbix).
	Source        string     `json:"source,omitempty"`
	Hostname      string     `json:"hostname"`
	Domain        string     `json:"domain,omitempty"`
	OS            string     `json:"os"`
	OSVersion     string     `json:"osVersion,omitempty"`
	Manufacturer  string     `json:"manufacturer,omitempty"`
	Model         string     `json:"model,omitempty"`
	Serial        string     `json:"serial,omitempty"`
	CPUName       string     `json:"cpuName,omitempty"`
	Cores         int        `json:"cores"`
	BootTime      time.Time  `json:"bootTime"`
	UptimeSec     int64      `json:"uptimeSec"`
	CPU           float64    `json:"cpu"`
	CPUMax        float64    `json:"cpuMax"`
	MemTotal      uint64     `json:"memTotal"`
	MemFree       uint64     `json:"memFree"`
	MemPct        float64    `json:"memPct"`
	Disks         []Disk     `json:"disks"`
	PhysDisks     []PhysDisk `json:"physDisks"`
	Events        []Event    `json:"events"`
	StoppedSvcs   []Service  `json:"stoppedServices"`
	PendingReboot bool       `json:"pendingReboot"`
	LastUpdate    string     `json:"lastUpdate,omitempty"`
	IPs           []string   `json:"ips"`
	RadminIP      string     `json:"radminIp,omitempty"`
	VPNs          []VPNAddr  `json:"vpns,omitempty"` // VPN adapters of the server
	Antivirus     *Antivirus `json:"antivirus,omitempty"`
	RDP           *RdpStatus `json:"rdp,omitempty"`
	AMSI          *AmsiStatus `json:"amsi,omitempty"`
	// RustDeskID, AnyDeskID: the remote access IDs found on the computer
	// (agent 1.0.90) — «Система» shows them as links that open the
	// administrator's program of connection (rustdesk://, anydesk://).
	RustDeskID  string    `json:"rustdeskId,omitempty"`
	AnyDeskID   string    `json:"anydeskId,omitempty"`
	TopProcs    []Process `json:"topProcs"`
	Temps       []float64 `json:"temps,omitempty"`
	// WHEA — аппаратные ошибки из журнала System (источник
	// Microsoft-Windows-WHEA-Logger) за 7 дней по коду события (агент
	// Windows 1.0.272): 47 — исправленная ошибка памяти (ECC), 19 —
	// исправленная ошибка машинной проверки (процессор, кэш, шина, иногда
	// память), 17 — исправленная ошибка PCI Express, 18 — неисправимая
	// (фатальная) ошибка; прочие коды — как есть. WHEAChecked — журнал прочитан (без него пустой
	// список — «нет данных», а не «ошибок нет»).
	WHEA        []WHEACount `json:"whea,omitempty"`
	WHEAChecked bool        `json:"wheaChecked,omitempty"`
	CollectedAt time.Time   `json:"collectedAt"`
	Errors      []string    `json:"errors,omitempty"`
	// Partial: a quick report without the heavy part (OS, S.M.A.R.T., event
	// log, services, backups, Hyper-V) — the first report of a newly
	// installed agent (1.0.17+) and the installer's connection check. The
	// server keeps the heavy data of the previous report for it.
	Partial bool `json:"partial,omitempty"`
	// MachineID: the unique identity of the computer (agent 1.0.18+, see
	// internal/agent/identity.go); the server keys agents by it instead of
	// «key + computer name». HardwareUUID: the SMBIOS system UUID (shown).
	MachineID    string `json:"machineId,omitempty"`
	HardwareUUID string `json:"hwUuid,omitempty"`
	// InitChecks: «Что мониторить» chosen in the agent installer (1.0.19+).
	InitChecks *InitChecks `json:"initChecks,omitempty"`
	// AutoSvcs: all services with automatic start (agent 1.0.18+) — the list
	// to choose from in «Что мониторить» on the administrator's side.
	AutoSvcs []Service `json:"autoServices,omitempty"`

	// Backups lists folder backups (tasks from the administrator) and
	// auto-detected backup software (Windows Server Backup, Veeam).
	Backups        []Backup `json:"backups,omitempty"`
	BackupsChecked bool     `json:"backupsChecked,omitempty"`
	// Apps are business-critical services: 1C:Enterprise, MS SQL, PostgreSQL.
	Apps      []AppService `json:"apps,omitempty"`
	Databases []Database   `json:"databases,omitempty"`
	DBError   string       `json:"dbError,omitempty"`
	// HyperV: the virtual machines when the server is a Hyper-V host (agents 1.0.13+)
	HyperV *HyperV `json:"hyperv,omitempty"`
	// Hardware: RAID, disks and sensors of a physical server read from ESXi,
	// a BMC (Redfish) or over SSH — the report of a «hardware» virtual agent.
	Hardware *Hardware `json:"hardware,omitempty"`
	// UPS: UPSes connected to the server over USB (agent 1.0.20+, Windows
	// sees them as a battery; laptops are skipped).
	UPS []UPS `json:"ups,omitempty"`
	// Remote commands support and results of executed commands.
	CommandsEnabled bool            `json:"commandsEnabled,omitempty"`
	CommandResults  []CommandResult `json:"commandResults,omitempty"`

	// OfflineSince is set when previous reports could not be delivered:
	// the time of the first failed attempt and the number of failures.
	OfflineSince time.Time `json:"offlineSince,omitempty"`
	// Probes are the latest results of the local network checks; LanDevices
	// the devices found by the last network scan (sent once per scan).
	Probes      []ProbeResult `json:"probes,omitempty"`
	LanDevices  []LanDevice   `json:"lanDevices,omitempty"`
	LanNets     []string      `json:"lanNets,omitempty"`
	LanScanAt   time.Time     `json:"lanScanAt,omitempty"`
	FailedSends int           `json:"failedSends,omitempty"`
	LastSendErr string        `json:"lastSendError,omitempty"`
	// Watch: this agent watches the Zentrix CSL server (see Reply.Watch);
	// WatchSent is the time of its last Telegram message about the server,
	// WatchErr the error of the last attempt.
	WatchCapable bool      `json:"watchCapable,omitempty"` // this agent version can be a watcher
	Watching     bool      `json:"watching,omitempty"`
	WatchSent    time.Time `json:"watchSent,omitempty"`
	WatchErr     string    `json:"watchErr,omitempty"`

	// Standby servers (failover): this agent can switch to a standby server
	// when the main one is down (agents 1.0.8+), results of its checks of
	// the standby candidates and the server the report was sent to.
	FailoverCapable bool         `json:"failoverCapable,omitempty"`
	CandResults     []CandResult `json:"candResults,omitempty"`
	SentTo          string       `json:"sentTo,omitempty"` // "" = the main server, else URL of a standby

	// Net is the quality of the client's internet channel measured by the
	// agent from inside the client's network (agents 1.0.9+).
	Net *NetStats `json:"net,omitempty"`

	// Security: password guessing (RDP, network logons), new
	// administrators, signs of ransomware (agents 1.0.10+).
	Security *SecReport `json:"security,omitempty"`

	// DataDir: the agent corrected the permissions of its folder and found
	// entries left by ordinary users (agents 1.0.25+, security audit A-12).
	DataDir *DataDirState `json:"dataDir,omitempty"`

	// ExeSHA256 of the running agent executable: the server compares it with
	// SHA256SUMS.txt of the official release (agents 1.0.25+, A-13).
	ExeSHA256 string `json:"exeSha256,omitempty"`
	// Relay: this agent is the main agent of the client network (1.0.29,
	// relay.go): it accepts the reports of the agents behind it on a LAN port
	// and forwards them to Zentrix CSL.
	Relay *RelayState `json:"relay,omitempty"`
	// Installs: remote installations of the agent run by this main agent.
	Installs []InstallState `json:"installs,omitempty"`
	// ConsoleEvents: actions made in the local console of this agent
	// (1.0.43, internal/agent/console.go), sent until delivered.
	ConsoleEvents []ConsoleEvent `json:"consoleEvents,omitempty"`
	// InstallBatch: this agent accepts a list of computers in one
	// «install-agent» command and queues them (1.0.40).
	InstallBatch bool `json:"installBatch,omitempty"`
	// InstallLight (1.0.295): this agent installs the light (monitoring-only)
	// version on request (InstallTask.Light). Older main agents ignore the
	// field and would install the full one — Zentrix CSL refuses then.
	InstallLight bool `json:"installLight,omitempty"`
	// SecLog: the local security log requested by Zentrix CSL (1.0.33).
	SecLog *SecLogData `json:"secLog,omitempty"`
	// Контроль локальной сети (1.0.309, netguard.go). NetGuardOK — агент
	// понимает Reply.NetGuard*; NetGuardCollect — читает журнал Security
	// (полная версия на Windows; лёгкая только хранит журнал и строит отчёт).
	NetGuardOK      bool                `json:"netGuardOk,omitempty"`
	NetGuardCollect bool                `json:"netGuardCollect,omitempty"`
	NetGuard        *NetGuardReport     `json:"netGuard,omitempty"`
	NetGuardStore   *NetGuardStoreState `json:"netGuardStore,omitempty"`
	NetGuardData    *NetGuardData       `json:"netGuardData,omitempty"`
	NetGuardScan    *NetGuardScan       `json:"netGuardScan,omitempty"`
	// Certs: certificates with a private key from the Windows certificate
	// stores of this computer (1.0.50) — the server shows their expiry in
	// «Сроки» (deadlines calendar) next to the checked ones.
	Certs []StoreCert `json:"certs,omitempty"`
	// ConsoleAuthOK: this agent understands Reply.ConsoleAuth (1.0.45);
	// ConsoleAuthRev: the revision of the console accounts it keeps ("" —
	// none: the console opens with the administrator rights of Windows only).
	ConsoleAuthOK  bool   `json:"consoleAuthOk,omitempty"`
	ConsoleAuthRev string `json:"consoleAuthRev,omitempty"`
	// Sessions: the users logged on to the computer now — the console and
	// remote desktops (1.0.47, WTSEnumerateSessions); nil — not reported by
	// this agent, [] — nobody is logged on.
	Sessions []UserSession `json:"sessions,omitempty"`
	// Logons: the logon history of this computer (1.0.48, logons.go) —
	// console (type 2) and RDP (type 10) events of the Security log, found
	// since the last read and not yet accepted by Zentrix CSL.
	Logons []LogonEvent `json:"logons,omitempty"`
	// Calls: заявки «позвать администратора» (1.0.49, internal/agent/
	// assist.go) — the user pressed the common shortcut, typed a text
	// (optionally with a screenshot from the launcher), not yet accepted
	// by Zentrix CSL.
	Calls []AssistCall `json:"calls,omitempty"`
	// HelpTargetOK: the agent enforces the consented user/session for help.
	HelpTargetOK bool `json:"helpTargetOk,omitempty"`
	// SessionsOK: this agent reports Sessions (an empty list means nobody).
	SessionsOK bool `json:"sessionsOk,omitempty"`
	// WinUpdate: Windows Update — missing updates, the last installation and
	// the night installation ordered from Zentrix CSL (1.0.48; nil — not
	// checked yet or an older agent).
	WinUpdate *WinUpdate `json:"winUpdate,omitempty"`
	// Software: the installed programs and the activation of Windows and
	// Office (1.0.48; every 6 hours). Items travel only when Zentrix CSL does
	// not have this list yet (Reply.SoftwareSum differs from Sum).
	Software *SoftwareInv `json:"software,omitempty"`

	// Help: remote support session «help me please» (1.0.67, internal/agent/
	// help.go). When a help session is active on this agent, the agent sends
	// the latest screen frame, the chat messages and the terminal output in
	// this field. The server answers in Reply.Help. The channel is the same
	// pinned TLS report channel — no extra ports or applications.
	Help *HelpReport `json:"help,omitempty"`
}

// SoftwareInv is the software inventory of a computer.
type SoftwareInv struct {
	CheckedAt time.Time `json:"checkedAt"`
	// Sum identifies the list (SoftwareSum); Full — Items carries the list
	// (else Zentrix CSL keeps the list it got with the same Sum).
	Sum        string       `json:"sum"`
	Full       bool         `json:"full,omitempty"`
	Count      int          `json:"count"`
	Items      []SWItem     `json:"items,omitempty"`
	Activation []Activation `json:"activation"`
	ActError   string       `json:"actError,omitempty"` // the activation could not be read
	// Running: the names of the running programs at CheckedAt (lower case,
	// without .exe) — portable programs are not in Items.
	Running []string `json:"running"`
	Error   string   `json:"error,omitempty"`
}

// SWItem is an installed program (Programs and Features).
type SWItem struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Publisher string `json:"publisher,omitempty"`
	Installed string `json:"installed,omitempty"` // YYYYMMDD
	User      string `json:"user,omitempty"`      // installed for one user only (the account)
}

// Activation is a licensed product of SoftwareLicensingProduct: Windows or
// Office (2013+). Status: 0 unlicensed, 1 licensed, 2 OOB grace, 3 OOT
// grace, 4 non-genuine grace, 5 notification, 6 extended grace.
type Activation struct {
	Kind     string `json:"kind"` // windows, office
	Name     string `json:"name"`
	Channel  string `json:"channel,omitempty"` // Retail, OEM, Volume:MAK, Volume:KMS…
	Status   int    `json:"status"`
	GraceMin int    `json:"graceMin,omitempty"` // minutes until the grace period / KMS activation ends
	Key      string `json:"key,omitempty"`      // the last 5 characters of the key
}

// SoftwareSum is the identity of a list of programs (the same on both sides).
func SoftwareSum(items []SWItem) string {
	h := sha256.New()
	for _, it := range items {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s\n", it.Name, it.Version, it.Publisher, it.Installed, it.User)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// WinUpdate is the state of Windows Update found by the agent (every 6 hours
// and on request; Microsoft.Update.Session).
type WinUpdate struct {
	CheckedAt   time.Time `json:"checkedAt,omitempty"`
	Pending     int       `json:"pending"`         // not installed (drivers and Defender definitions not counted)
	Security    int       `json:"security"`        // of them security updates
	Items       []WUItem  `json:"items,omitempty"` // up to 40
	LastInstall time.Time `json:"lastInstall,omitempty"`
	LastTitle   string    `json:"lastTitle,omitempty"`
	WSUS        string    `json:"wsus,omitempty"`  // updates come from this WSUS server
	Error       string    `json:"error,omitempty"` // the last check failed
	Scanning    bool      `json:"scanning,omitempty"`
	Job         *WUJob    `json:"job,omitempty"`
}

// WUItem is a missing update.
type WUItem struct {
	Title      string  `json:"title"`
	KB         string  `json:"kb,omitempty"`
	Severity   string  `json:"severity,omitempty"` // MsrcSeverity: Critical, Important …
	Security   bool    `json:"security,omitempty"`
	SizeMB     float64 `json:"sizeMB,omitempty"`
	Downloaded bool    `json:"downloaded,omitempty"`
	Reboot     bool    `json:"reboot,omitempty"`
}

// WUJob is the installation of updates ordered from Zentrix CSL.
type WUJob struct {
	ID         string    `json:"id"`
	At         time.Time `json:"at"`                // when to start
	Reboot     bool      `json:"reboot"`            // restart if the updates need it
	WarnMin    int       `json:"warnMin,omitempty"` // users are warned N minutes before the restart
	State      string    `json:"state"`             // scheduled, running, rebooting, done, failed, missed, cancelled
	Started    time.Time `json:"started,omitempty"`
	Finished   time.Time `json:"finished,omitempty"`
	Installed  int       `json:"installed,omitempty"`
	Failed     int       `json:"failed,omitempty"`
	NeedReboot bool      `json:"needReboot,omitempty"`
	RebootAt   time.Time `json:"rebootAt,omitempty"`
	Message    string    `json:"message,omitempty"`
}

// UserSession: a logon session of a user.
type UserSession struct {
	User      string    `json:"user"`              // DOMAIN\user
	Station   string    `json:"station,omitempty"` // Console, RDP-Tcp#3
	State     string    `json:"state"`             // active, disconnected, …
	Client    string    `json:"client,omitempty"`  // the computer of an RDP session
	LogonTime time.Time `json:"logonTime,omitempty"`
	IdleSec   int64     `json:"idleSec,omitempty"`
}

// DataDirState is reported for 7 days after a finding.
type DataDirState struct {
	Fixed   time.Time `json:"fixed,omitempty"`   // when the permissions were corrected
	Foreign []string  `json:"foreign,omitempty"` // entries created by non-administrators (renamed / removed)
	Err     string    `json:"err,omitempty"`     // the folder could not be protected
}

// SecReport is the security state of the server collected by the agent
// every few minutes (Windows Security log, admin groups, shadow copies,
// bait files in the shared folders).
type SecReport struct {
	At time.Time `json:"at"`
	// Failed logons of the last hour, grouped by the source address.
	FailedTotal int       `json:"failedTotal"`
	Attacks     []SecFail `json:"attacks,omitempty"`
	// Successful remote logons of the last 24 hours (RDP; network logons
	// only from addresses that guessed passwords).
	Logons []SecLogon `json:"logons,omitempty"`
	// Discrete events of the last 24 hours: account lockout, new user,
	// a member added to a group, cleared log, antivirus detection, a
	// tripped bait file. The server processes each one once (by time).
	Events []SecEvent `json:"events,omitempty"`
	// Members of the administrator groups (local Administrators; on domain
	// controllers also Domain/Enterprise/Schema Admins).
	Admins   []SecMember `json:"admins,omitempty"`
	AdminsOK bool        `json:"adminsOk,omitempty"`
	// Shadow copies (previous versions) on all volumes, -1 = unknown.
	// ShadowAges (1.0.48): ShadowsOld — of them created more than 3 days
	// ago (long-lived copies: «Previous Versions», not the temporary copies
	// of a backup program), ShadowNewest — the creation of the newest (unix).
	Shadows      int     `json:"shadows"`
	ShadowAges   bool    `json:"shadowAges,omitempty"`
	ShadowsOld   int     `json:"shadowsOld,omitempty"`
	ShadowNewest int64   `json:"shadowNewest,omitempty"`
	RDP          *SecRDP `json:"rdp,omitempty"`
	// LogonAudit is false when failed logons are not written to the
	// Security log (password guessing cannot be detected).
	LogonAudit *bool `json:"logonAudit,omitempty"`
	// Bait files in the shared folders and signs of encryption there.
	Canaries []SecCanary `json:"canaries,omitempty"`
	Ransom   []SecRansom `json:"ransom,omitempty"`
	Errors   []string    `json:"errors,omitempty"`
	// Filtered: notifications removed by the noise filters (1.0.33).
	Filtered int `json:"filtered,omitempty"`
	// Behaviour of the server and signs of malware (1.0.33, agent/threat*.go):
	// Activity — CPU / network / connections / file changes for the anomaly
	// baselines of Zentrix CSL; Threats — what the agent's rules found.
	Activity *Activity       `json:"activity,omitempty"`
	Threats  []ThreatFinding `json:"threats,omitempty"`
	// User activity control (1.0.129): repeated denials of access to files
	// and folders (Windows Security log4656, «Audit object access») and the
	// inventory of shared folders with the users that have access to them.
	// Denies are new attempts since the previous report (Win — the batch
	// time, the server counts each batch once); DenyRaw is the agent-side
	// event stream, never serialized.
	Denies      []SecDeny    `json:"denies,omitempty"`
	DenyRaw     []SecDenyRaw `json:"-"`
	AccessAudit *bool        `json:"accessAudit,omitempty"` // the Security log records object access
	Shares      []SecShare   `json:"shares,omitempty"`
	SharesAt    time.Time    `json:"sharesAt,omitempty"`
	// Scheduled tasks (1.0.132): the inventory of the Task Scheduler (Windows)
	// and cron/systemd (Linux) — the server diffs it against the previous
	// snapshot: a new or changed task is a persistence signal. TasksAt is the
	// time of the inventory; absent = this report carries no inventory.
	Tasks   []SecTask `json:"tasks,omitempty"`
	TasksAt time.Time `json:"tasksAt,omitempty"`
	// TasksErr (41/2): the agent could not collect the inventory (marker
	// TINF — both Get-ScheduledTask and the COM fallback failed); the server
	// answers reason=tasks-error with this text instead of bare no-inventory.
	TasksErr string `json:"tasksErr,omitempty"`
}

// SecTask (1.0.132): one scheduled task — Windows Task Scheduler action or a
// Linux cron/systemd entry. Path is the unique key of the task (folder+name
// on Windows, file:line / unit file on Linux).
type SecTask struct {
	Path   string `json:"path"`
	User   string `json:"user,omitempty"`  // Windows: who runs the task
	Run    string `json:"run,omitempty"`   // Windows: Highest | Limited
	State  string `json:"state,omitempty"` // Windows: Ready | Running | Disabled
	Exec   string `json:"exec"`            // executable or the cron line
	Args   string `json:"args,omitempty"`
	Dir    string `json:"dir,omitempty"`    // Windows: working directory
	Last   string `json:"last,omitempty"`   // last run time (RFC3339)
	Next   string `json:"next,omitempty"`   // next run time (RFC3339)
	Result string `json:"result,omitempty"` // last task result (0 = OK)
	Src    string `json:"src,omitempty"`    // windows | cron | systemd
}

// SecDeny (1.0.129): denied access attempts to one object by one user —
// the batch collected since the previous report.
type SecDeny struct {
	User  string    `json:"user"`
	Path  string    `json:"path"`
	Count int       `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Win   time.Time `json:"win"` // the batch time: the server counts it once
}

// SecDenyRaw (1.0.129): one denied-access event of the Security log —
// the agent aggregates these into SecDeny; never sent to the server.
type SecDenyRaw struct {
	Rec  int64     `json:"-"`
	T    time.Time `json:"-"`
	User string    `json:"-"`
	Obj  string    `json:"-"`
}

// SecShare (1.0.129): a shared folder and the users with access to it
// (Get-SmbShare / Get-SmbShareAccess).
type SecShare struct {
	Name  string         `json:"name"`
	Path  string         `json:"path"`
	Users []SecShareUser `json:"users,omitempty"`
}

// SecShareUser: one principal of a share's ACL. Deny = an explicit deny
// entry (it wins over allow in Windows).
type SecShareUser struct {
	User  string `json:"user"`
	Right string `json:"right"` // Read | Change | Full
	Deny  bool   `json:"deny,omitempty"`
}

// Activity is the behaviour of the server during the last interval
// (about 5 minutes) measured by the agent.
type Activity struct {
	At       time.Time `json:"at"`
	Interval int       `json:"interval"` // seconds the rates are computed over (0 = first measurement)
	// network adapters (all together)
	OutMbps   float64 `json:"outMbps"`
	InMbps    float64 `json:"inMbps"`
	OutPps    float64 `json:"outPps"`
	InPps     float64 `json:"inPps"`
	AvgOutPkt float64 `json:"avgOutPkt,omitempty"` // bytes per outgoing packet
	NetOK     bool    `json:"netOk,omitempty"`
	// TCP connections
	Conns     int `json:"conns"`     // established
	RemoteIPs int `json:"remoteIps"` // distinct public remote addresses
	SynSent   int `json:"synSent"`   // connection attempts without an answer
	// files changed in the shared folders during the last 5 minutes (two
	// levels of every folder are looked at, so this is a sample)
	FileChanges int `json:"fileChanges"`
	Procs       int `json:"procs"`
	// the busiest processes by CPU and by remote addresses
	CPUTop []ProcActivity `json:"cpuTop,omitempty"`
	NetTop []ProcActivity `json:"netTop,omitempty"`
	Errors []string       `json:"errors,omitempty"`
	// how well the commands that were run can be seen: the process-creation
	// audit (Security 4688) with command lines, Sysmon (nil = not checked yet)
	ProcAudit    *bool `json:"procAudit,omitempty"`
	CmdLineAudit bool  `json:"cmdLineAudit,omitempty"`
	Sysmon       bool  `json:"sysmon,omitempty"`
}

// ProcActivity is a process of the server.
type ProcActivity struct {
	PID       int     `json:"pid"`
	Name      string  `json:"name"`
	Path      string  `json:"path,omitempty"`
	CPU       float64 `json:"cpu"` // % of all cores
	MemMB     float64 `json:"memMB,omitempty"`
	Conns     int     `json:"conns,omitempty"`
	RemoteIPs int     `json:"remoteIps,omitempty"`
	Ports     []int   `json:"ports,omitempty"` // most used remote ports
	// top outgoing endpoints "ip:port" (with " ×n" when several connections
	// go to the same one) — so an anomaly alert says WHERE the traffic goes
	RemoteAddrs []string `json:"remoteAddrs,omitempty"`
	// top incoming endpoints: who was connecting TO this process (1.0.162) —
	// servers that only accept connections were invisible without it
	InAddrs []string `json:"inAddrs,omitempty"`
	New         bool     `json:"new,omitempty"`     // first seen less than a day ago
	UserDir     bool     `json:"userDir,omitempty"` // runs from a folder writable by users (Temp, AppData, Public…)
}

// ThreatFinding is a sign of malware found by the agent.
type ThreatFinding struct {
	Key    string `json:"key"`  // stable: the same finding has the same key
	Kind   string `json:"kind"` // miner | ransomware | ddos | scan | spam | masquerade | lolbin | credential | tamper | persist | exploit | script | access
	Sev    string `json:"sev"`  // warning | critical
	Title  string `json:"title"`
	Detail string `json:"detail"`
	PID    int    `json:"pid,omitempty"`
	Proc   string `json:"proc,omitempty"`
	Path   string `json:"path,omitempty"`
	Cmd    string `json:"cmd,omitempty"` // command line, passwords masked, trimmed
	// Script, Hash, Parent: kind=script (1.0.128) — the executed script file,
	// the sha256 of its content (empty when unreadable) and the parent process.
	Script string `json:"script,omitempty"`
	Hash   string `json:"hash,omitempty"`
	Parent string `json:"parent,omitempty"`
	// Event: a one-time event (a command that was run) at Time; otherwise a
	// state that lasts while the finding is in the reports (since Time).
	Event bool      `json:"event,omitempty"`
	Time  time.Time `json:"time"`
	// Facts, Verdict (1.0.289): автоматическое расследование агента — что
	// найдено в журналах и состоянии системы вокруг события (сеанс и адрес
	// входа, выход пользователя, подбор пароля, новые учётные записи, службы,
	// задания, очистка журналов, теневые копии, новые программы) и вывод
	// «признаков взлома не найдено» / «требует проверки: …».
	Facts   []string `json:"facts,omitempty"`
	Verdict string   `json:"verdict,omitempty"`
}

// FilterFields: what a «threat» noise filter is compared with.
func (f ThreatFinding) FilterFields() []string {
	return []string{f.Path, f.Proc, f.Cmd, f.Key, f.Title, f.Script}
}

// SecFail is password guessing from one address during the last hour.
type SecFail struct {
	IP          string    `json:"ip"`
	Workstation string    `json:"workstation,omitempty"`
	Count       int       `json:"count"`
	Users       []string  `json:"users,omitempty"` // tried account names (up to 8)
	Types       []int     `json:"types,omitempty"` // logon types: 3 network, 10 RDP
	First       time.Time `json:"first"`
	Last        time.Time `json:"last"`
}

// SecLogon is a successful remote logon.
type SecLogon struct {
	Time       time.Time `json:"time"`
	User       string    `json:"user"`
	IP         string    `json:"ip"`
	Type       int       `json:"type"`
	AfterFails int       `json:"afterFails,omitempty"` // failed attempts from this address during the hour before
	Count      int       `json:"count,omitempty"`      // logons of this user from this address (Time = the last one)
}

// SecEvent is a discrete security event.
type SecEvent struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // lockout | user-created | group-add | log-cleared | av | service | canary
	ID     int       `json:"id,omitempty"`
	User   string    `json:"user,omitempty"`   // the account concerned
	Group  string    `json:"group,omitempty"`  // group-add
	SID    string    `json:"sid,omitempty"`    // SID of the group (group-add)
	By     string    `json:"by,omitempty"`     // who did it
	Detail string    `json:"detail,omitempty"` // threat name / file / caller computer
	Sev    int       `json:"sev,omitempty"`    // Defender severity 1..5 for kind=av (3+ = High/Severe)
}

// SecMember is a member of an administrator group.
type SecMember struct {
	Group string `json:"group"`
	Name  string `json:"name"`
}

// SecRDP is the Remote Desktop configuration.
type SecRDP struct {
	Enabled bool `json:"enabled"`
	Port    int  `json:"port"`
	NLA     bool `json:"nla"`
}

// SecCanary is the state of a bait file.
type SecCanary struct {
	Path  string    `json:"path"`
	State string    `json:"state"` // ok | changed | renamed | deleted | error
	Info  string    `json:"info,omitempty"`
	Since time.Time `json:"since,omitempty"`
}

// SecRansom are signs of encryption found in a shared folder.
type SecRansom struct {
	Folder   string   `json:"folder"`
	Notes    []string `json:"notes,omitempty"` // ransom note files
	EncFiles int      `json:"encFiles"`        // files with ransomware extensions
	Samples  []string `json:"samples,omitempty"`
	// 1.0.33: recently changed documents whose content no longer matches
	// the format (a .docx that is not a ZIP, random bytes) and many files
	// with the same unknown extension appended to a document extension
	// (report.xlsx.k8j2d) — unknown ransomware families.
	Garbled        int      `json:"garbled,omitempty"`
	GarbledSamples []string `json:"garbledSamples,omitempty"`
	NewExt         string   `json:"newExt,omitempty"`
	NewExtFiles    int      `json:"newExtFiles,omitempty"`
}

// SecSettings are the security options sent to the agent.
type SecSettings struct {
	Off       bool `json:"off,omitempty"`       // no security collection at all
	CanaryOff bool `json:"canaryOff,omitempty"` // no bait files
	ThreatOff bool `json:"threatOff,omitempty"` // no behaviour / malware checks (1.0.33)
	// ProcAudit: the agent turns on the process-creation audit with command
	// lines (auditpol + registry) so that short commands of ransomware
	// (vssadmin, wbadmin, bcdedit) are seen (1.0.33).
	ProcAudit bool `json:"procAudit,omitempty"`
	// The local security log of the server (agents 1.0.33+, agent/seclog.go):
	// kept LogDays days (0 = DefaultSecLogDays); password guessing is logged
	// from FailsPerHour attempts per hour from one address (0 = 20), except
	// IgnoreIPs (comma-separated, * = prefix).
	LogDays      int    `json:"logDays,omitempty"`
	FailsPerHour int    `json:"failsPerHour,omitempty"`
	IgnoreIPs    string `json:"ignoreIps,omitempty"`
	// Filters: notifications that are not a threat (background noise). The
	// agent still writes them to its local log, marked as hidden, but does
	// not send them to Zentrix CSL — no alerts, no journal entries.
	Filters []SecFilter `json:"filters,omitempty"`
	// WatchPaths (1.0.168): control paths — files, scheduler tasks and
	// registry entries whose presence on a server is an indicator of past
	// infection (one per entry; tsched:\ — a task, reg:\ — the registry,
	// proc:\ and pmem:\ are ignored — system processes are always there).
	// Checked every threat cycle (agent/watchpaths.go).
	WatchPaths []string `json:"watchPaths,omitempty"`
}

// DefaultSecLogDays: baseline retention for the agent security log.
// This is a safer default, not proof of regulatory compliance: the owner must
// configure retention for the applicable event classes and provide durable,
// centralized storage where required.
const DefaultSecLogDays = 365

// SecFilter hides security notifications of one kind whose details match a
// pattern. Kinds: brute (password guessing, details = address, accounts),
// logon (a remote logon), lockout, user-created, group-add, log-cleared, av,
// service, canary (a bait file, details = its path). Signs of ransomware in
// shared folders, new administrators and deleted shadow copies cannot be
// hidden.
type SecFilter struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Match string `json:"match,omitempty"` // * = any text; without * — a part of a field; "" = every notification of the kind
	Note  string `json:"note,omitempty"`  // why it is noise
	// Scope (Zentrix CSL only): "all", "client:<id>" or "agent:<id>".
	Scope   string    `json:"scope,omitempty"`
	By      string    `json:"by,omitempty"`
	Created time.Time `json:"created,omitempty"`
}

// SecFilterKinds are the kinds a filter may hide.
var SecFilterKinds = []string{"brute", "logon", "lockout", "user-created", "group-add", "log-cleared", "av", "service", "canary", "threat", "anomaly"}

// SecFilterKindOK reports whether kind can be filtered; empty matches are
// allowed only for low-value kinds (all lockouts, all new services, all
// remote logons) — a filter must not switch off a whole class of threats.
func SecFilterKindOK(kind, match string) bool {
	for _, k := range SecFilterKinds {
		if k == kind {
			if strings.Trim(match, "* \t") == "" { // "" or "*": every notification
				return kind == "lockout" || kind == "service" || kind == "logon"
			}
			return true
		}
	}
	return false
}

// Matches reports whether a notification of kind with these details is
// hidden by the filter. The pattern is compared case-insensitively with
// every field; "*" matches any text, a pattern without "*" may be a part of
// a field.
func (f SecFilter) Matches(kind string, fields ...string) bool {
	if f.Kind != kind {
		return false
	}
	p := strings.ToLower(strings.TrimSpace(f.Match))
	if strings.Trim(p, "* \t") == "" {
		return SecFilterKindOK(kind, "")
	}
	for _, v := range fields {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" {
			continue
		}
		if !strings.Contains(p, "*") {
			if strings.Contains(v, p) {
				return true
			}
			continue
		}
		if wildMatch(p, v) {
			return true
		}
	}
	return false
}

// SecFiltered returns the first filter that hides the notification.
func SecFiltered(filters []SecFilter, kind string, fields ...string) *SecFilter {
	for i := range filters {
		if filters[i].Matches(kind, fields...) {
			return &filters[i]
		}
	}
	return nil
}

// wildMatch: "*" matches any sequence (iterative, no backtracking blow-up).
func wildMatch(p, s string) bool {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] != '*' && p[pi] == s[si]:
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// SecLogRequest: Zentrix CSL asks the agent for its local security log
// (Reply.SecLog); the agent answers with Report.SecLog.
type SecLogRequest struct {
	ID     string `json:"id"`
	Days   int    `json:"days"`             // the last N days
	Hidden bool   `json:"hidden,omitempty"` // include notifications hidden by filters
	Max    int    `json:"max,omitempty"`    // entries, newest first
}

// SecLogData is the answer to a SecLogRequest.
type SecLogData struct {
	ID        string        `json:"id"`
	Days      int           `json:"days"`
	KeepDays  int           `json:"keepDays"` // the retention set on the agent
	Path      string        `json:"path"`     // the log folder on the server
	Entries   []SecLogEntry `json:"entries"`
	Total     int           `json:"total"`  // entries in the period (before Max)
	Hidden    int           `json:"hidden"` // of them hidden by filters
	Truncated bool          `json:"truncated,omitempty"`
	Error     string        `json:"error,omitempty"`
}

// SecLogEntry is a line of the local security log.
type SecLogEntry struct {
	Time   time.Time `json:"time"`
	Sev    string    `json:"sev"` // info | warning | critical
	Kind   string    `json:"kind"`
	Subj   string    `json:"subj,omitempty"`   // the address / account / service / file (for a filter)
	Hidden string    `json:"hidden,omitempty"` // hidden by this filter (its note or pattern)
	Text   string    `json:"text"`
}

// NetStats is the internet quality measured by the agent: every 15 seconds
// it opens TCP connections to several public addresses. Minutes and Outages
// cover the time since the last delivered report, so nothing is lost while
// the server is unreachable (the agent keeps up to two days).
type NetStats struct {
	Targets []string    `json:"targets"`
	Minutes []NetMinute `json:"minutes,omitempty"`
	// Outages are periods without any answer (2+ samples in a row) that
	// started or ended since the last delivered report; End is zero while
	// the outage continues.
	Outages []NetOutage `json:"outages,omitempty"`
	// Blocked: no address has ever answered — outbound connections are
	// blocked on this server, the channel cannot be measured.
	Blocked bool `json:"blocked,omitempty"`
}

// NetMinute aggregates the samples of one minute.
type NetMinute struct {
	T     int64   `json:"t"`    // minute start, unix seconds
	N     int     `json:"n"`    // samples
	Down  int     `json:"down"` // samples without any answer
	Sent  int     `json:"sent"` // connection attempts
	Lost  int     `json:"lost"` // failed attempts
	Ms    float64 `json:"ms,omitempty"`
	MaxMs float64 `json:"maxMs,omitempty"`
	Jit   float64 `json:"jit,omitempty"` // mean difference of consecutive round-trip times
}

// NetOutage is a period when the internet was unavailable.
type NetOutage struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Candidate is an administrator workstation that can take over the role of
// the server; the agent checks which of its addresses it can reach.
type Candidate struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	URLs []string `json:"urls"` // https://addr:port
}

// CandResult is the result of the check of one candidate.
type CandResult struct {
	ID  string    `json:"id"`
	URL string    `json:"url,omitempty"` // the first URL that answered
	OK  bool      `json:"ok"`
	Ms  float64   `json:"ms,omitempty"`
	At  time.Time `json:"at"`
	Err string    `json:"err,omitempty"`
}

// Watch makes an agent a watcher of the Zentrix CSL server: when its reports
// cannot be delivered for AfterMin minutes (the computer with Zentrix CSL is
// off, has no internet or the program hangs) the agent writes to Telegram
// itself. Backup watchers (Role 1) wait 5 more minutes.
type Watch struct {
	Token    string   `json:"token"`
	Chats    []string `json:"chats"`
	AfterMin int      `json:"afterMin"`
	Server   string   `json:"server"` // name of the Zentrix CSL computer
	Role     int      `json:"role"`
}

// Backup is the state of one backup source.
type Backup struct {
	Name    string    `json:"name"`
	Kind    string    `json:"kind"` // folder, wsb, veeam, task, vinchin (1.0.192)
	Path    string    `json:"path,omitempty"`
	Last    time.Time `json:"last"`              // newest file / last successful backup
	LastRun time.Time `json:"lastRun,omitempty"` // last run with any result
	Result  string    `json:"result,omitempty"`  // Success, Warning, Failed
	Size    uint64    `json:"size,omitempty"`
	Files   int       `json:"files,omitempty"`
	Newest  string    `json:"newest,omitempty"` // newest file name
	MaxAgeH int       `json:"maxAgeHours,omitempty"`
	Message string    `json:"message,omitempty"`
	Error   string    `json:"error,omitempty"`
	// Vinchin: задание числится в консоли, но успешных запусков нет дольше
	// горизонта (3 × «Не старше, ч», vinchinHorizon): строка показывается
	// без тревог — задание, скорее всего, остановлено или переименовано
	// в консоли. Без пометки история консоли давала бы «устарела» месяцами.
	Stale bool `json:"stale,omitempty"`

	// Folder checks (agent 1.0.6+): the newest file and the usual size of
	// earlier files with the same name pattern, the free space of the volume.
	Sized       bool   `json:"sized,omitempty"` // NewestSize is known (0 = empty file)
	NewestSize  uint64 `json:"newestSize,omitempty"`
	TypicalSize uint64 `json:"typicalSize,omitempty"` // median of up to 7 earlier similar files
	Similar     int    `json:"similar,omitempty"`     // how many earlier similar files were found
	Growing     bool   `json:"growing,omitempty"`     // newest file is still being written
	MinMB       int    `json:"minMB,omitempty"`       // the administrator's minimum size
	Free        uint64 `json:"free,omitempty"`        // free bytes on the volume
	Total       uint64 `json:"total,omitempty"`
	// Task Scheduler jobs: the exit code and missed runs; no age check.
	Code   string    `json:"code,omitempty"`
	Missed int       `json:"missed,omitempty"`
	Next   time.Time `json:"next,omitempty"`
	NoAge  bool      `json:"noAge,omitempty"`
}

// HyperV is the state of a Hyper-V host and its virtual machines.
type HyperV struct {
	LogicalCPUs int    `json:"lcpu,omitempty"`
	MemTotal    uint64 `json:"memTotal,omitempty"` // host RAM, bytes
	VMPath      string `json:"vmPath,omitempty"`
	VHDPath     string `json:"vhdPath,omitempty"`
	// Basic: the Hyper-V PowerShell module is missing, the list is read over
	// WMI (names and states only)
	Basic bool   `json:"basic,omitempty"`
	Error string `json:"error,omitempty"`
	VMs   []VM   `json:"vms"`
}

// VM is a Hyper-V virtual machine.
type VM struct {
	ID         string       `json:"id"`
	Name       string       `json:"name"`
	State      string       `json:"state"`            // Running, Off, Saved, Paused, …, *Critical
	Status     string       `json:"status,omitempty"` // "Работает нормально", "Недостаточно места…"
	CPU        float64      `json:"cpu"`              // % of the VM's processors
	VCPU       int          `json:"vcpu,omitempty"`
	MemAssign  uint64       `json:"mem,omitempty"` // bytes
	MemStartup uint64       `json:"memStartup,omitempty"`
	MemMin     uint64       `json:"memMin,omitempty"`
	MemMax     uint64       `json:"memMax,omitempty"`
	MemDemand  uint64       `json:"memDemand,omitempty"`
	DynMem     bool         `json:"dynMem,omitempty"`
	MemStatus  string       `json:"memStatus,omitempty"` // OK, Low, Warning (dynamic memory pressure)
	UptimeSec  int64        `json:"uptime,omitempty"`
	Generation int          `json:"gen,omitempty"`
	Version    string       `json:"ver,omitempty"`
	Heartbeat  string       `json:"hb,omitempty"` // OkApplicationsHealthy, LostCommunication, NoContact, … "" = off
	ISState    string       `json:"is,omitempty"` // integration services: UpToDate, UpdateRequired
	GuestOS    string       `json:"os,omitempty"` // from the guest (KVP): OS name and version
	GuestFQDN  string       `json:"fqdn,omitempty"`
	ReplState  string       `json:"repl,omitempty"` // Replicating, Suspended, Error, … "" = no replication
	ReplHealth string       `json:"replHealth,omitempty"`
	ReplMode   string       `json:"replMode,omitempty"` // Primary, Replica
	ReplLast   time.Time    `json:"replLast,omitempty"`
	AutoStart  string       `json:"autoStart,omitempty"` // Nothing, StartIfRunning, Start
	AutoStop   string       `json:"autoStop,omitempty"`  // TurnOff, Save, ShutDown
	Created    time.Time    `json:"created,omitempty"`
	Path       string       `json:"path,omitempty"`
	Notes      string       `json:"notes,omitempty"`
	NICs       []VMNIC      `json:"nics,omitempty"`
	Disks      []VMDisk     `json:"disks,omitempty"`
	Snapshots  []VMSnapshot `json:"snaps,omitempty"`
}

// VMNIC is a virtual network adapter.
type VMNIC struct {
	Name   string   `json:"name,omitempty"`
	Switch string   `json:"switch,omitempty"`
	MAC    string   `json:"mac,omitempty"`
	IPs    []string `json:"ips,omitempty"`
	VLAN   int      `json:"vlan,omitempty"`
	Status string   `json:"status,omitempty"`
}

// VMDisk is a virtual hard disk.
type VMDisk struct {
	Path       string `json:"path"`
	Controller string `json:"ctrl,omitempty"` // IDE 0:1, SCSI 0:0
	Type       string `json:"type,omitempty"` // Fixed, Dynamic, Differencing; "" = pass-through or unknown
	Size       uint64 `json:"size,omitempty"` // maximum size
	File       uint64 `json:"file,omitempty"` // size of the file on the host disk
	Parent     string `json:"parent,omitempty"`
	Missing    bool   `json:"missing,omitempty"` // the file is not found
}

// VMSnapshot is a checkpoint.
type VMSnapshot struct {
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
	Type    string    `json:"type,omitempty"` // Standard, Production, Recovery, Replica
}

// AppService is a business-critical service (1C, SQL ...).
type AppService struct {
	Kind      string  `json:"kind"` // 1c, 1c-rphost, 1c-ras, 1c-crserver, 1c-license, hasp, mssql, mssql-agent, postgres, kerio*, iis, apache, rds-license, rdgateway, ad, dns, dhcp, custom
	Name      string  `json:"name"`
	Display   string  `json:"display,omitempty"`
	State     string  `json:"state,omitempty"`
	StartMode string  `json:"startMode,omitempty"`
	Version   string  `json:"version,omitempty"`
	MemMB     float64 `json:"memMB,omitempty"`
	Count     int     `json:"count,omitempty"`
	MaxMB     float64 `json:"maxMB,omitempty"`   // rphost: the largest process
	Watched   bool    `json:"watched,omitempty"` // from the client's list: alarm even if not auto-start
}

// Database is a Microsoft SQL Server database.
type Database struct {
	Instance    string    `json:"instance"`
	Name        string    `json:"name"`
	State       string    `json:"state,omitempty"`
	Recovery    string    `json:"recovery,omitempty"`
	DataMB      float64   `json:"dataMB"`
	LogMB       float64   `json:"logMB"`
	LastFull    time.Time `json:"lastFull,omitempty"`
	LastLog     time.Time `json:"lastLog,omitempty"`
	BackupKnown bool      `json:"backupKnown,omitempty"` // msdb history was readable
}

// BackupTask tells the agent which folder holds backups.
type BackupTask struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Mask        string `json:"mask,omitempty"` // e.g. *.bak;*.zip
	MaxAgeHours int    `json:"maxAgeHours"`
	MinMB       int    `json:"minMB,omitempty"` // the newest file must be at least this big
	// Kind: пусто/«folder» — проверка папки с копиями; «vinchin» — статус
	// заданий Vinchin Backup & Recovery через API консоли (1.0.192): Path —
	// адрес консоли (по умолчанию https://localhost), User/Pass — вход.
	Kind string `json:"kind,omitempty"`
	User string `json:"user,omitempty"`
	Pass string `json:"pass,omitempty"`
	// APIKey (1.0.240): ключ API консоли Vinchin, если он выдан в консоли.
	// Вход идёт заголовком X-API-Key — без RSA-логина, cookie-сессии и CSRF;
	// при пустом ключе работает вход по User/Pass, как раньше.
	APIKey string `json:"apiKey,omitempty"`
}

// Command is a remote action requested by the administrator.
type Command struct {
	ID     string `json:"id"`
	Action string `json:"action"` // service-restart, service-start, service-stop, clean-temp, spooler-clean, threat-heal, reboot, reboot-cancel, flush-dns, refresh, install-agent
	Arg    string `json:"arg,omitempty"`
	// Password: постоянный пароль RustDesk для «rustdesk-install» (1.0.110).
	// Отдельное поле, а не сегмент Arg: старые агенты неизвестное поле JSON
	// игнорируют (креды в arg не портятся), а в журнале команд пароль не
	// отображается — в arg он попадает только на стороне агента.
	Password string `json:"password,omitempty"`
	// Cred: the administrator's login for «install-agent» (1.0.31). Typed in
	// once, sent once in this reply over TLS and never stored by Zentrix CSL or
	// the agent (only in memory while the installation runs).
	Cred *Credential `json:"cred,omitempty"`
}

// Credential: a Windows account with administrator rights on the target.
type Credential struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

// InstallTask: Command.Arg of «install-agent» — the main agent installs the
// agent on Target (a computer of its network) through ADMIN$ and WMI.
type InstallTask struct {
	ID     string `json:"id"`
	Target string `json:"target"`
	// Batch (1.0.40): several computers with the same login in one command
	// (ID and Target are empty then). Agents that do not set
	// Report.InstallBatch do not understand it.
	Batch []InstallTarget `json:"batch,omitempty"`
	// Light (1.0.295): install the light version of the agent (monitoring
	// only, ZentrixCSL-Agent-Light-Setup) instead of the full one. Only for
	// main agents with Report.InstallLight.
	Light bool `json:"light,omitempty"`
}

// InstallTarget: one computer of InstallTask.Batch.
type InstallTarget struct {
	ID     string `json:"id"`
	Target string `json:"target"`
}

// InstallState: progress of a remote installation, sent with the reports of
// the main agent. Stage: download, copy, start, wait, installed, error.
type InstallState struct {
	ID     string    `json:"id"`
	Target string    `json:"target"`
	Stage  string    `json:"stage"`
	Error  string    `json:"error,omitempty"`
	Hint   string    `json:"hint,omitempty"`
	At     time.Time `json:"at"`
}

// CommandResult is the outcome of a command.
type CommandResult struct {
	ID     string    `json:"id"`
	Action string    `json:"action"`
	OK     bool      `json:"ok"`
	Output string    `json:"output,omitempty"`
	Time   time.Time `json:"time"`
}

// Reply is the administrator's response to a report.
type Reply struct {
	OK bool `json:"ok"`
	// RelaySet: RelayPort is the administrator's choice for this agent — 0 =
	// not a main agent, else the LAN port to accept other agents on (1.0.29).
	RelaySet  bool `json:"relaySet,omitempty"`
	RelayPort int  `json:"relayPort,omitempty"`
	// RelayKeys: the keys Zentrix CSL accepts from the agents behind this
	// main agent — the key of its client and the common key — as
	// RelayKeyHash (1.0.296). Before, the main agent let through only its
	// own key: a main agent installed with the common key refused the
	// client's key (and vice versa) with 403, though Zentrix CSL accepts
	// both. Hashes, not the keys: the common key is not handed to the
	// computers of a client. Zentrix CSL still checks every report itself.
	RelayKeys []string `json:"relayKeys,omitempty"`
	// ResetID: another computer reports with the same MachineID (a VM cloned
	// together with the agent); this one must draw a new identity (1.0.18).
	ResetID  bool   `json:"resetId,omitempty"`
	Interval int    `json:"interval,omitempty"`
	Client   string `json:"client,omitempty"`
	Message  string `json:"message,omitempty"`
	// TasksSet is true when BackupTasks carries the full current list
	// (older administrators do not send it, the agent keeps its list).
	TasksSet    bool         `json:"tasksSet,omitempty"`
	BackupTasks []BackupTask `json:"backupTasks,omitempty"`
	Commands    []Command    `json:"commands,omitempty"`
	// ProbesSet is true when Probes carries the full list of local network
	// devices this agent must check; LanScanMin is the network scan period
	// in minutes (0 = no scanning).
	ProbesSet  bool    `json:"probesSet,omitempty"`
	Probes     []Probe `json:"probes,omitempty"`
	LanScanMin int     `json:"lanScanMin,omitempty"`
	// WatchSet is true when Watch carries the current watcher settings
	// (nil = this agent is not a watcher).
	WatchSet bool   `json:"watchSet,omitempty"`
	Watch    *Watch `json:"watch,omitempty"`
	// ServicesSet is true when Services carries the client's extra services
	// to watch (names or display names).
	ServicesSet bool     `json:"servicesSet,omitempty"`
	Services    []string `json:"services,omitempty"`

	// CommandsSet is true when AllowCommands carries the administrator's
	// master switch «Разрешать удалённые команды на агентах» (Настройки →
	// «Подключение агентов»); the agent applies it to its own config (1.0.49).
	CommandsSet   bool `json:"commandsSet,omitempty"`
	AllowCommands bool `json:"allowCommands,omitempty"`

	// WorkstationSet/Workstation: is this agent a workstation (PC)? The
	// assist shortcut «Позвать администратора» is needed on office PCs only;
	// on servers the agent drops it (1.0.163). Set-flag: an older server
	// sends neither and the agent keeps its current behaviour.
	WorkstationSet bool `json:"workstationSet,omitempty"`
	Workstation    bool `json:"workstation,omitempty"`

	// Failover: standby servers in the order of preference (URLs), the
	// candidates to check, and "go back to the main server" from a standby
	// that stops working.
	FailoverSet bool        `json:"failoverSet,omitempty"`
	Failover    []string    `json:"failover,omitempty"`
	Candidates  []Candidate `json:"candidates,omitempty"`
	GoPrimary   bool        `json:"goPrimary,omitempty"`

	// SecuritySet is true when Security carries the current options.
	SecuritySet bool         `json:"securitySet,omitempty"`
	Security    *SecSettings `json:"security,omitempty"`
	// SecLog: send the local security log with the next report (1.0.33).
	SecLog *SecLogRequest `json:"secLog,omitempty"`
	// Контроль локальной сети (1.0.309, netguard.go): NetGuardSet — NetGuard
	// несёт текущую настройку (nil — контроль выключен); NetGuardStore —
	// события для журнала хранящего агента; NetGuardQuery — запрос отчёта;
	// NetGuardScan — опросить общие папки.
	NetGuardSet   bool              `json:"netGuardSet,omitempty"`
	NetGuard      *NetGuardCfg      `json:"netGuard,omitempty"`
	NetGuardStore *NetGuardStoreReq `json:"netGuardStore,omitempty"`
	NetGuardQuery *NetGuardQuery    `json:"netGuardQuery,omitempty"`
	NetGuardScan  *NetGuardScanReq  `json:"netGuardScan,omitempty"`
	// AgentLatest: the newest released version Zentrix CSL knows (1.0.38).
	// An agent with auto-update on that is older checks for the update right
	// away instead of waiting for its 6-hour timer. It is a hint only: the
	// agent still takes the latest release itself (GitHub or its main agent)
	// and verifies its signature — this is not a remote command.
	AgentLatest string `json:"agentLatest,omitempty"`
	// ConsoleAuth: the accounts of the local console of a main agent
	// (1.0.45), sent when the revision the agent reports differs. They are
	// managed in Zentrix CSL only; the agent gets login and password hash
	// (internal/pwhash), never a password, and only over the pinned TLS
	// channel. An empty list removes the accounts.
	ConsoleAuth *ConsoleAuth `json:"consoleAuth,omitempty"`
	// SoftwareSum: the list of programs Zentrix CSL has for this agent
	// (SoftwareInv.Sum; 1.0.48) — the agent sends the list when its own
	// differs.
	SoftwareSum string `json:"softwareSum,omitempty"`
	// Help: the remote support session for this agent (1.0.67). Built from
	// the administrator's actions in the «Help me please» panel; the agent
	// applies it on the next report cycle (screen, inputs, terminal, chat,
	// end). Empty when there is no session.
	Help *HelpReply `json:"help,omitempty"`
}

// ConsoleAuth: Reply.ConsoleAuth.
type ConsoleAuth struct {
	Rev   string           `json:"rev"`
	Users []ConsoleAccount `json:"users"`
}

// ConsoleAccount: a login of the local console and the hash of its password.
type ConsoleAccount struct {
	Login string `json:"login"`
	Hash  string `json:"hash"`
}

// ConsoleAuthRev: the revision of a list of accounts — the same on both sides
// ("" for an empty list).
func ConsoleAuthRev(users []ConsoleAccount) string {
	if len(users) == 0 {
		return ""
	}
	l := append([]ConsoleAccount(nil), users...)
	sort.Slice(l, func(i, j int) bool { return l[i].Login < l[j].Login })
	h := sha256.New()
	for _, u := range l {
		h.Write([]byte(u.Login + "\x00" + u.Hash + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Check is the outcome of a single probe (ping, tcp/3389, http).
type Check struct {
	Name  string  `json:"name"`
	OK    bool    `json:"ok"`
	Ms    float64 `json:"ms"`
	Error string  `json:"error,omitempty"`
	// CertDays: сколько дней осталось TLS-сертификату HTTPS-зонда (probe.HTTP).
	// nil — сертификата нет/не проверялось или он самоподписанный (роутеры —
	// срок не тревожим); 0 — истекает сегодня; отрицательное — уже истёк.
	CertDays *int `json:"certDays,omitempty"`
}

// Probe is a device of the client's local network checked by the agent
// (printer, camera, switch ... that the administrator cannot reach).
type Probe struct {
	ID       string `json:"id"`
	Address  string `json:"address"`
	Ping     bool   `json:"ping,omitempty"`
	Ports    []int  `json:"ports,omitempty"`
	HTTPURL  string `json:"httpUrl,omitempty"`
	Interval int    `json:"interval"` // seconds
	Timeout  int    `json:"timeout"`  // milliseconds
	// Zabbix: also poll the Zabbix agent of the device (agents 1.0.8+).
	Zabbix *ZabbixProbe `json:"zabbix,omitempty"`
	// HW: also poll the hardware (RAID, disks, sensors) of the device:
	// ESXi, iDRAC / iLO, SSH (agents 1.0.20+).
	HW *HWProbe `json:"hw,omitempty"`
	// SNMP: also poll a UPS or a printer over SNMP (agents 1.0.20+).
	SNMP *SNMPProbe `json:"snmp,omitempty"`
}

// ZabbixProbe asks the agent to poll a Zabbix agent in the local network.
type ZabbixProbe struct {
	Address string   `json:"address"` // host:port
	Watch   []string `json:"watch,omitempty"`
	Every   int      `json:"every,omitempty"` // seconds between polls, default 60
}

// ProbeResult is the latest outcome of a Probe.
type ProbeResult struct {
	ID     string    `json:"id"`
	OK     bool      `json:"ok"`
	Ms     float64   `json:"ms,omitempty"`
	Checks []Check   `json:"checks,omitempty"`
	Error  string    `json:"error,omitempty"`
	Fails  int       `json:"fails,omitempty"` // consecutive failures
	At     time.Time `json:"at"`
	// Zabbix agent data (Probe.Zabbix): a report or the error of the poll.
	Zabbix    *Report `json:"zabbix,omitempty"`
	ZabbixErr string  `json:"zabbixErr,omitempty"`
	// Hardware data (Probe.HW): the state or the error of the poll.
	HW    *Hardware `json:"hw,omitempty"`
	HWErr string    `json:"hwErr,omitempty"`
	// UPS / printer data (Probe.SNMP): the state or the error of the poll.
	UPS     *UPS     `json:"ups,omitempty"`
	Printer *Printer `json:"printer,omitempty"`
	SNMPNetwork *NetworkSNMP `json:"snmpNetwork,omitempty"`
	SNMPErr string   `json:"snmpErr,omitempty"`
}

// LanDevice is a device found in the local network by the agent.
type LanDevice struct {
	IP     string  `json:"ip"`
	MAC    string  `json:"mac,omitempty"`
	Name   string  `json:"name,omitempty"`   // DNS or NetBIOS name
	Vendor string  `json:"vendor,omitempty"` // by MAC prefix
	Ms     float64 `json:"ms,omitempty"`     // ping time, 0 = answered ARP only
	Zabbix bool    `json:"zabbix,omitempty"` // TCP 10050 is open: a Zabbix agent (agents 1.0.8+)
	// HW: an ESXi / vCenter ("esxi") or a Redfish BMC — iDRAC, iLO ("redfish"),
	// found without a login (agents 1.0.20+, hw.Discover)
	HW        string `json:"hw,omitempty"`
	HWProduct string `json:"hwProduct,omitempty"`
	// SNMP: a UPS ("ups") or a printer ("printer") answering SNMP with the
	// community «public» (agents 1.0.20+, devmon.Identify)
	SNMP        string `json:"snmp,omitempty"`
	SNMPProduct string `json:"snmpProduct,omitempty"`
	// SMB: TCP 445 is open — Windows file sharing (a Windows computer or a
	// NAS); remote installation of the agent needs it (agents 1.0.40+)
	SMB bool `json:"smb,omitempty"`
	// SSH: TCP 22 is open — an SSH server answers (a Linux server, a NAS or
	// a network device); the agent installs on Linux over SSH (1.0.197)
	SSH bool `json:"ssh,omitempty"`
}

// VPNAddr is a VPN adapter of the agent's server.
type VPNAddr struct {
	Kind  string `json:"kind"`  // radmin, wireguard, openvpn, kerio, ideco ...
	Title string `json:"title"` // "WireGuard"
	Name  string `json:"name"`  // adapter name
	IP    string `json:"ip"`
}

// RelayState: the listener of a main agent (1.0.29). Fingerprint is the
// SHA-256 of its own TLS certificate: the agents behind it pin it.
type RelayState struct {
	Port        int         `json:"port"`
	Listening   bool        `json:"listening"`
	Fingerprint string      `json:"fingerprint,omitempty"`
	Err         string      `json:"err,omitempty"`
	Peers       []RelayPeer `json:"peers,omitempty"`
	Forwarded   int64       `json:"forwarded"`
	Rejected    int64       `json:"rejected"`
	LastReject  string      `json:"lastReject,omitempty"`
	Updates     int64       `json:"updates,omitempty"` // update files given to the agents behind it
	// Keys: how many keys besides its own the main agent accepts
	// (Reply.RelayKeys, 1.0.296); 0 — an older agent: only its own key.
	Keys int `json:"keys,omitempty"`
	// Nets: the network adapters with their Windows network profile
	// (Public / Private / DomainAuthenticated) — in «Public» the firewall
	// rule of the main agent does not work (1.0.41; Windows 8 / 2012+).
	Nets []NetProfile `json:"nets,omitempty"`
}

// NetProfile: a network adapter of a main agent and its network profile.
type NetProfile struct {
	Alias    string   `json:"alias"`    // "Ethernet0"
	Category string   `json:"category"` // Public, Private, DomainAuthenticated
	Addrs    []string `json:"addrs"`    // IPv4 with the prefix: "192.168.1.254/24"
}

// RelayPeer: a computer that sent reports through the main agent.
type RelayPeer struct {
	IP       string    `json:"ip"`
	LastSeen time.Time `json:"lastSeen"`
	Reports  int64     `json:"reports"`
	LastErr  string    `json:"lastErr,omitempty"`
	// Host and Version: the computer name and agent version from its last
	// report (1.0.43) — the local console of the main agent shows them.
	Host    string `json:"host,omitempty"`
	Version string `json:"version,omitempty"`
}

// LogonEvent: one user logon into Windows — console or RDP («История
// входов», 1.0.48) — or a power event of the server (1.0.177): Kind=reboot
// «перезагрузка», off «выключение» (журнал System, событие 1074 — инициатор
// в User), emergency — внезапное выключение (6008, инициатора нет).
// Key is the identity for the dedup on both sides (time|user|kind|ip); a
// repeated delivery after a lost reply does not create a duplicate.
// Text — процесс/причина инициатора (1074) или текст события (6008).
type LogonEvent struct {
	Key  string    `json:"key"`
	T    time.Time `json:"t"` // UTC
	User string    `json:"user"`
	Kind string    `json:"kind"` // console, rdp, reboot, off, emergency
	IP   string    `json:"ip,omitempty"`
	Text string    `json:"text,omitempty"`
}

// ConsoleEvent: an action made in the local console of a main agent
// («NetMonitorAgent.exe console», 1.0.43) — sent with its reports and written
// to the Zentrix CSL journal, so that changes made on site are visible.
type ConsoleEvent struct {
	ID   string    `json:"id"`
	At   time.Time `json:"at"`
	User string    `json:"user,omitempty"` // Windows account that ran the console
	Text string    `json:"text"`
}

// AssistCall: one заявка «позвать администратора» (1.0.49, internal/agent/
// assist.go). The user opens the local page of the agent service through the
// common shortcut, types a text and sends it; the launcher that opened the
// page may add a screenshot (JPEG, base64, capped by the agent). Nonce is
// the dedup key: the report can be delivered again after a lost reply, the
// server shows the заявка once.
type AssistCall struct {
	Time      time.Time `json:"time"`
	User      string    `json:"user,omitempty"`  // Windows account of the session
	Phone     string    `json:"phone,omitempty"` // телефон пользователя в международном формате (1.0.65, report.NormalizePhone)
	Text      string    `json:"text,omitempty"`
	Shot      string    `json:"shot,omitempty"` // base64 JPEG
	ShotW     int       `json:"shotW,omitempty"`
	ShotH     int       `json:"shotH,omitempty"`
	Nonce     string    `json:"nonce"`
	SessionID uint32    `json:"sessionId,omitempty"` // interactive session that sent the call
	// RustDeskID: ID этого компьютера — вставляется в заявку, чтобы
	// администратор подключился к клиенту кликом (1.0.99, «позвать администратора»)
	RustDeskID string `json:"rustdeskId,omitempty"`
}

// HelpReport is the agent→server half of a remote support session
// (Report.Help, 1.0.67). It is sent with every report while a session is
// active; the fields carry what the administrator asked for.
type HelpReport struct {
	// Sid is the session id the server gave the agent (HelpReply.Sid). It
	// ties the agent's stream to the server-side session.
	Sid string `json:"sid,omitempty"`
	// Active is true while the session runs on the agent. The user may abort
	// at any time — then Aborted is set and Active stays true until the
	// server ends the session.
	Active bool `json:"active"`
	// Aborted: the user on the machine stopped the session (Esc / the local
	// button). The agent stops sending the screen; the server closes the
	// session and shows who aborted.
	Aborted bool `json:"aborted,omitempty"`
	// Screen: base64 JPEG of the screen, only when the server has ScreenOn
	// set and the frame changed. Width/Height the JPEG was made at.
	Screen  string `json:"screen,omitempty"`
	ScreenW int    `json:"sw,omitempty"`
	ScreenH int    `json:"sh,omitempty"`
	// Chat: the messages of the session (from the user and from the admin)
	// not yet delivered. New messages are appended; the server keeps its own
	// copy and dedups by time+text.
	Chat []ChatMsg `json:"chat,omitempty"`
	// Worker (1.0.82): the user-session worker was seen recently — it is
	// capturing the screen and injecting input. WorkerSid/WorkerWho: the
	// Windows session it runs in and the user of that session. An active
	// session with Worker=false means no frames will arrive.
	Worker    bool   `json:"worker,omitempty"`
	WorkerSid uint32 `json:"wsid,omitempty"`
	WorkerWho string `json:"wwho,omitempty"`
	// WorkerErr (1.0.82): the last launch/relaunch problem of the worker
	// (rate-limited), empty when the worker is fine.
	WorkerErr string `json:"werr,omitempty"`
	// TermID / TermOut: the terminal session. TermID echoes the id of the
	// command the admin sent; TermOut is the output (may be truncated).
	TermID   string `json:"termId,omitempty"`
	TermOut  string `json:"termOut,omitempty"`
	TermDone bool   `json:"termDone,omitempty"`
	// Clipboard: the current clipboard text when the admin asked for it
	// (HelpReply.ClipGet). Only set on a get request; cleared afterwards.
	Clipboard string `json:"clipboard,omitempty"`
	// Access: the user's answer to the consent question (HelpReply.Ask,
	// 1.0.73). Sent once per token; Yes is true only on an explicit «Да».
	Access *HelpAccess `json:"access,omitempty"`
}

// ChatMsg is one message of a remote support session chat.
type ChatMsg struct {
	From string    `json:"from"` // "user" or "admin"
	Text string    `json:"text"`
	Time time.Time `json:"time"`
}

// HelpAsk is the administrator's request for the user's consent to remote
// control (1.0.73): the agent shows a Yes/No box in the user session; the
// answer comes back in HelpReport.Access. Token ties the answer to the
// request — a stale or repeated answer does not grant anything.
type HelpAsk struct {
	Token string `json:"token"`
	Text  string `json:"text,omitempty"`
}

// HelpAccess is the user's answer to HelpAsk: Yes is true only on an explicit
// «Да»; a timeout or «Нет» is Yes=false.
type HelpAccess struct {
	Token     string `json:"token"`
	Yes       bool   `json:"yes"`
	SessionID uint32 `json:"sessionId,omitempty"`
	User      string `json:"user,omitempty"`
}

// HelpReply is the server→agent half of a remote support session
// (Reply.Help). It is built from the administrator's actions; the agent
// applies it on the next report cycle.
type HelpReply struct {
	// Sid is the session id; empty means «no session» (end any running one).
	Sid string `json:"sid,omitempty"`
	// Target is the user/session that gave consent; no fallback to another user.
	TargetUser    string `json:"targetUser,omitempty"`
	TargetSession uint32 `json:"targetSession,omitempty"`
	// ScreenOn: the admin wants the live screen — the agent captures and
	// sends a frame with every report until it is turned off or the session
	// ends.
	ScreenOn bool `json:"screen,omitempty"`
	// Inputs: queued input events the admin sent (mouse / keyboard) for the
	// agent to inject on this cycle.
	Inputs []InputEvent `json:"inputs,omitempty"`
	// TermID / TermInput: a terminal line the admin typed. The agent runs it
	// and reports the output back in HelpReport.TermOut. Empty TermID with
	// empty input ends the terminal.
	TermID    string `json:"termId,omitempty"`
	TermInput string `json:"termIn,omitempty"`
	// Chat: a message the admin sent to the user.
	Chat string `json:"chat,omitempty"`
	// Clipboard: a text the admin wants placed on the remote machine's
	// clipboard (set). Empty = no set request.
	Clipboard string `json:"clipboard,omitempty"`
	// ClipGet: the admin wants the remote clipboard text back — the agent
	// reads it and returns it in HelpReport.Clipboard.
	ClipGet bool `json:"clipGet,omitempty"`
	// Ask: the administrator asks the user's consent to remote control
	// (1.0.73) — the agent shows a Yes/No box in the user session and reports
	// the answer in HelpReport.Access. The ask works without an active
	// session (that is its purpose) and only once per token.
	Ask *HelpAsk `json:"ask,omitempty"`
	// End: the admin closed the session — the agent stops sending the screen
	// and clears the local session state.
	End bool `json:"end,omitempty"`
}

// InputEvent is one remote input action (HelpReply.Inputs).
type InputEvent struct {
	// Kind: "move" (absolute coords), "down" (button), "up" (button),
	// "wheel" (delta), "key" (named key down+up), "text" (type a string).
	Kind   string `json:"kind"`
	X      int    `json:"x,omitempty"`
	Y      int    `json:"y,omitempty"`
	Button int    `json:"button,omitempty"` // 0 left, 1 right, 2 middle
	Wheel  int    `json:"wheel,omitempty"`
	Key    string `json:"key,omitempty"`
	Text   string `json:"text,omitempty"`
}

// StoreCert is a certificate with a private key from a Windows certificate
// store (LocalMachine\My, LocalMachine\WebHosting). Subject/Issuer are the
// full distinguished names from the store.
type StoreCert struct {
	Store    string    `json:"store,omitempty"`
	Thumb    string    `json:"thumb,omitempty"` // SHA1 thumbprint, the stable ID
	Subject  string    `json:"subject,omitempty"`
	Issuer   string    `json:"issuer,omitempty"`
	NotAfter time.Time `json:"notAfter,omitempty"`
	Self     bool      `json:"self,omitempty"` // self-signed
}

// DedupBackups: одно имя источника — одна строка (1.0.256). В консоли Vinchin
// бывают задания-дубликаты с одинаковым именем (старое и новое с тем же
// названием): у них разные ID, и таблицы показывали обе строки с разными
// временами копий, а тревога всё равно одна (ключ — имя). Остаётся строка
// с самой свежей последней успешной копией; при равенстве — без ошибки
// опроса. Безымянные строки не трогаются.
func DedupBackups(rows []Backup) []Backup {
	idx := map[string]int{}
	out := make([]Backup, 0, len(rows))
	for _, b := range rows {
		if b.Name == "" {
			out = append(out, b)
			continue
		}
		if i, ok := idx[b.Name]; ok {
			cur := out[i]
			better := cur.Last.IsZero() && !b.Last.IsZero() ||
				b.Last.After(cur.Last) ||
				b.Last.Equal(cur.Last) && cur.Error != "" && b.Error == ""
			if better {
				out[i] = b
			}
			continue
		}
		idx[b.Name] = len(out)
		out = append(out, b)
	}
	return out
}

// WHEACount — события WHEA-Logger одного кода: за 24 часа и за 7 дней,
// время и текст (до 300 символов) последнего события.
type WHEACount struct {
	ID   int       `json:"id"`
	Day  int       `json:"day"`
	Week int       `json:"week"`
	Last time.Time `json:"last"`
	Msg  string    `json:"msg,omitempty"`
}

// RelayKeyHash: the form of an agent key in Reply.RelayKeys (1.0.296).
func RelayKeyHash(key string) string {
	sum := sha256.Sum256([]byte("zentrix-relay-key\x00" + key))
	return hex.EncodeToString(sum[:])
}
