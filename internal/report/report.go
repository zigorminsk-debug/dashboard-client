// Package report defines the data the agent sends to the administrator.
package report

import "time"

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

// Service is a Windows service which should run but does not.
type Service struct {
	Name    string `json:"name"`
	Display string `json:"display"`
	State   string `json:"state"`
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

// Report is the full snapshot sent by the agent.
type Report struct {
	AgentVersion  string     `json:"agentVersion"`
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
	TopProcs      []Process  `json:"topProcs"`
	Temps         []float64  `json:"temps,omitempty"`
	CollectedAt   time.Time  `json:"collectedAt"`
	Errors        []string   `json:"errors,omitempty"`

	// Backups lists folder backups (tasks from the administrator) and
	// auto-detected backup software (Windows Server Backup, Veeam).
	Backups        []Backup `json:"backups,omitempty"`
	BackupsChecked bool     `json:"backupsChecked,omitempty"`
	// Apps are business-critical services: 1C:Enterprise, MS SQL, PostgreSQL.
	Apps      []AppService `json:"apps,omitempty"`
	Databases []Database   `json:"databases,omitempty"`
	DBError   string       `json:"dbError,omitempty"`
	// Remote commands support and results of executed commands.
	CommandsEnabled bool            `json:"commandsEnabled,omitempty"`
	CommandResults  []CommandResult `json:"commandResults,omitempty"`

	// OfflineSince is set when previous reports could not be delivered:
	// the time of the first failed attempt and the number of failures.
	OfflineSince time.Time `json:"offlineSince,omitempty"`
	FailedSends  int       `json:"failedSends,omitempty"`
	LastSendErr  string    `json:"lastSendError,omitempty"`
}

// Backup is the state of one backup source.
type Backup struct {
	Name    string    `json:"name"`
	Kind    string    `json:"kind"` // folder, wsb, veeam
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
}

// AppService is a business-critical service (1C, SQL ...).
type AppService struct {
	Kind      string  `json:"kind"` // 1c, 1c-rphost, mssql, mssql-agent, postgres
	Name      string  `json:"name"`
	Display   string  `json:"display,omitempty"`
	State     string  `json:"state,omitempty"`
	StartMode string  `json:"startMode,omitempty"`
	Version   string  `json:"version,omitempty"`
	MemMB     float64 `json:"memMB,omitempty"`
	Count     int     `json:"count,omitempty"`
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
}

// Command is a remote action requested by the administrator.
type Command struct {
	ID     string `json:"id"`
	Action string `json:"action"` // service-restart, service-start, service-stop, clean-temp, reboot, reboot-cancel, flush-dns, refresh
	Arg    string `json:"arg,omitempty"`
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
	OK       bool   `json:"ok"`
	Interval int    `json:"interval,omitempty"`
	Client   string `json:"client,omitempty"`
	Message  string `json:"message,omitempty"`
	// TasksSet is true when BackupTasks carries the full current list
	// (older administrators do not send it, the agent keeps its list).
	TasksSet    bool         `json:"tasksSet,omitempty"`
	BackupTasks []BackupTask `json:"backupTasks,omitempty"`
	Commands    []Command    `json:"commands,omitempty"`
}

// VPNAddr is a VPN adapter of the agent's server.
type VPNAddr struct {
	Kind  string `json:"kind"`  // radmin, wireguard, openvpn, kerio, ideco ...
	Title string `json:"title"` // "WireGuard"
	Name  string `json:"name"`  // adapter name
	IP    string `json:"ip"`
}
