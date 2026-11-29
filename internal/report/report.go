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
	Antivirus     *Antivirus `json:"antivirus,omitempty"`
	TopProcs      []Process  `json:"topProcs"`
	Temps         []float64  `json:"temps,omitempty"`
	CollectedAt   time.Time  `json:"collectedAt"`
	Errors        []string   `json:"errors,omitempty"`
}

// Reply is the administrator's response to a report.
type Reply struct {
	OK       bool   `json:"ok"`
	Interval int    `json:"interval,omitempty"`
	Client   string `json:"client,omitempty"`
	Message  string `json:"message,omitempty"`
}
