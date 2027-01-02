package report

import "time"

// UPS is the state of an uninterruptible power supply: polled over SNMP
// (network card: APC NMC, Eaton, CyberPower, Ippon / any UPS-MIB device) or
// read by the agent from Windows when the UPS is connected to the server
// over USB (it is seen as a battery: Win32_Battery).
type UPS struct {
	Source       string `json:"source"` // snmp | usb
	Name         string `json:"name,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	Serial       string `json:"serial,omitempty"`
	Firmware     string `json:"firmware,omitempty"`
	// OnBattery: the mains is lost, the load runs from the battery.
	OnBattery bool `json:"onBattery"`
	// BatteryStatus: normal | low | depleted | unknown
	BatteryStatus string `json:"batteryStatus,omitempty"`
	// BatteryPct: charge 0–100, -1 = unknown. RuntimeMin: estimated minutes
	// on battery, -1 = unknown.
	BatteryPct int `json:"batteryPct"`
	RuntimeMin int `json:"runtimeMin"`
	// ReplaceBattery: the UPS asks to replace the battery (APC, UPS-MIB alarm).
	ReplaceBattery bool    `json:"replaceBattery,omitempty"`
	BatteryDate    string  `json:"batteryDate,omitempty"` // installation date as reported
	LoadPct        int     `json:"loadPct"`               // -1 = unknown
	InputV         float64 `json:"inputV,omitempty"`
	OutputV        float64 `json:"outputV,omitempty"`
	TempC          float64 `json:"tempC,omitempty"`
	// SelfTest: ok | failed | "" (unknown); SelfTestDate as reported.
	SelfTest     string `json:"selfTest,omitempty"`
	SelfTestDate string `json:"selfTestDate,omitempty"`
	// Overload, Fault: the UPS reports an overload / an internal fault.
	Overload bool `json:"overload,omitempty"`
	Fault    bool `json:"fault,omitempty"`
	// Alarms: other active alarms in plain words.
	Alarms []string  `json:"alarms,omitempty"`
	At     time.Time `json:"at"`
}

// Printer is the state of a network printer or MFP (Printer-MIB, RFC 3805).
type Printer struct {
	Name         string `json:"name,omitempty"` // sysName
	Manufacturer string `json:"manufacturer,omitempty"`
	Model        string `json:"model,omitempty"`
	Serial       string `json:"serial,omitempty"`
	// Status: idle | printing | warmup | other | unknown (hrPrinterStatus)
	Status string `json:"status"`
	// Errors: hrPrinterDetectedErrorState decoded — codes nopaper, lowpaper,
	// jam, door, notoner, lowtoner, offline, service, outputfull, ...
	Errors   []string `json:"errors,omitempty"`
	Supplies []Supply `json:"supplies,omitempty"`
	// Pages: the total page counter (prtMarkerLifeCount), 0 = unknown.
	Pages int64 `json:"pages,omitempty"`
	// Console: the text on the printer's panel (prtConsoleDisplayBuffer).
	Console string    `json:"console,omitempty"`
	At      time.Time `json:"at"`
}

// Supply is a consumable of a printer: toner, drum, waste toner box, ink ...
type Supply struct {
	Name string `json:"name"`
	// Kind: toner | ink | drum | waste | fuser | other
	Kind  string `json:"kind"`
	Color string `json:"color,omitempty"` // black, cyan, magenta, yellow
	// Pct: remaining percent; -1 = unknown, -2 = «some remaining» (the
	// printer does not tell how much), -3 = the device reports «not present».
	Pct int `json:"pct"`
	// Waste: the level is how full the container is (waste toner box):
	// 100 % = replace.
	Waste bool `json:"waste,omitempty"`
}

// SNMPProbe asks the agent to poll a UPS or a printer in the local network
// over SNMP v2c (agents 1.0.20+).
type SNMPProbe struct {
	Kind        string `json:"kind"` // ups | printer | network
	DeviceKind  string `json:"deviceKind,omitempty"`
	Address     string `json:"address"` // host:port (161/UDP)
	Community   string `json:"community,omitempty"`
	Profile     string `json:"profile,omitempty"`
	CPUOID      string `json:"cpuOid,omitempty"`
	MemUsedOID  string `json:"memUsedOid,omitempty"`
	MemTotalOID string `json:"memTotalOid,omitempty"`
	TempOID     string `json:"tempOid,omitempty"`
	Every       int    `json:"every,omitempty"` // seconds, default 60
}

// NetworkSNMP is a generic SNMP snapshot. Unsupported MIB values stay absent.
type NetworkSNMP struct {
	SysName       string               `json:"sysName,omitempty"`
	SysDescr      string               `json:"sysDescr,omitempty"`
	SysObjectID   string               `json:"sysObjectId,omitempty"`
	UptimeSec     int64                `json:"uptimeSec"`
	CPUPercent    int                  `json:"cpuPercent,omitempty"`
	MemTotalBytes uint64               `json:"memTotalBytes,omitempty"`
	MemUsedBytes  uint64               `json:"memUsedBytes,omitempty"`
	TemperatureC  float64              `json:"temperatureC,omitempty"`
	Storage       []NetworkSNMPStorage `json:"storage,omitempty"`
	Ifs           []NetworkSNMPIf      `json:"ifs,omitempty"`
	CollectedAt   time.Time            `json:"collectedAt"`
}
type NetworkSNMPStorage struct {
	Description string `json:"description"`
	// Kind: "ram", "disk" or "" (virtual memory, caches...: no alerts);
	// agents before 1.0.320 do not send it.
	Kind      string  `json:"kind,omitempty"`
	SizeBytes uint64  `json:"sizeBytes"`
	UsedBytes uint64  `json:"usedBytes"`
	UsedPct   float64 `json:"usedPct"`
}
type NetworkSNMPIf struct {
	Index     int     `json:"index"`
	Name      string  `json:"name"`
	Alias     string  `json:"alias,omitempty"`
	Up        bool    `json:"up"`
	InBps     float64 `json:"inBps"`
	OutBps    float64 `json:"outBps"`
	InErrors  uint64  `json:"inErrors,omitempty"`
	OutErrors uint64  `json:"outErrors,omitempty"`
	InOctets  uint64  `json:"inOctets,omitempty"`
	OutOctets uint64  `json:"outOctets,omitempty"`
	Counter64 bool    `json:"counter64,omitempty"`
}
