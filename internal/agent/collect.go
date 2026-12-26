package agent

import (
	"net"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/version"
	"github.com/zigorminsk-debug/dashboard-client/internal/vpn"
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// heavyData is collected less often (PowerShell / WMI).
type heavyData struct {
	OS            string
	OSVersion     string
	Manufacturer  string
	Model         string
	Serial        string
	CPUName       string
	Domain        string
	BootTime      time.Time
	PhysDisks     []report.PhysDisk
	Events        []report.Event
	StoppedSvcs   []report.Service
	AutoSvcs      []report.Service
	PendingReboot bool
	LastUpdate    string
	Antivirus     *report.Antivirus
	RDP           *report.RdpStatus
	AMSI          *report.AmsiStatus // провайдеры AMSI (collect_windows.go, 1.0.169)
	RustDeskID    string // RustDesk.toml / AnyDesk config (collect_windows.go)
	AnyDeskID     string
	TopProcs      []report.Process
	Temps         []float64
	WHEA          []report.WHEACount // события WHEA-Logger по кодам (collect_windows.go, 1.0.272)
	WHEAChecked   bool
	Errors        []string
	Backups       []report.Backup // auto-detected: Windows Server Backup, Veeam
	Apps          []report.AppService
	Databases     []report.Database
	DBError       string
	HyperV        *report.HyperV
	USBUPS        []report.UPS       // identity of USB UPSes (Win32_Battery); the state is read on every report
	Certs         []report.StoreCert // certificates with a private key (LocalMachine\My, \WebHosting)

	folderBackups []report.Backup
	backupsOK     bool
}

// Collector gathers system information.
type Collector struct {
	mu      sync.Mutex
	samples []float64
	heavy   *heavyData
	heavyAt time.Time
	prevI   uint64
	prevT   uint64
	force   bool
}

// ForceHeavy makes the next Collect refresh the heavy (PowerShell) data.
func (c *Collector) ForceHeavy() {
	c.mu.Lock()
	c.force = true
	c.mu.Unlock()
}

// RustDeskID: ID из последнего тяжёлого сбора ("" — ещё не собран). Нужен
// заявке «Позвать администратора» (assist.go): администратор подключается
// к клиенту кликом по ID (1.0.99).
func (c *Collector) RustDeskID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.heavy == nil {
		return ""
	}
	return c.heavy.RustDeskID
}

// NewCollector starts the CPU sampler.
func NewCollector(stop <-chan struct{}) *Collector {
	c := &Collector{}
	c.sampleCPU()
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				c.sampleCPU()
			}
		}
	}()
	return c
}

func (c *Collector) sampleCPU() {
	idle, kernel, user, err := winapi.CPUTimes()
	if err != nil {
		return
	}
	total := kernel + user // kernel includes idle on Windows
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.prevT != 0 && total > c.prevT {
		dt := float64(total - c.prevT)
		di := float64(idle - c.prevI)
		v := (1 - di/dt) * 100
		if v < 0 {
			v = 0
		}
		if v > 100 {
			v = 100
		}
		c.samples = append(c.samples, v)
		if len(c.samples) > 720 {
			c.samples = c.samples[len(c.samples)-720:]
		}
	}
	c.prevI, c.prevT = idle, total
}

func (c *Collector) cpuStats() (avg, max float64) {
	c.mu.Lock()
	empty := len(c.samples) == 0
	c.mu.Unlock()
	if empty {
		c.sampleCPU()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.samples) == 0 {
		return 0, 0
	}
	var sum float64
	for _, v := range c.samples {
		sum += v
		if v > max {
			max = v
		}
	}
	avg = sum / float64(len(c.samples))
	c.samples = c.samples[len(c.samples)-1:] // keep last as baseline for the next window
	return
}

// Collect builds a full report. Heavy data is refreshed every heavyEvery.
func (c *Collector) Collect(heavyEvery time.Duration, displayName string) *report.Report {
	return c.collect(heavyEvery, displayName, false)
}

// CollectLight: CPU, memory, disks and addresses only — a few milliseconds
// instead of up to several minutes of PowerShell (heavy part). Used for the
// first report of a new agent so that it appears in Zentrix CSL at once.
func (c *Collector) CollectLight(displayName string) *report.Report {
	return c.collect(0, displayName, true)
}

func (c *Collector) collect(heavyEvery time.Duration, displayName string, light bool) *report.Report {
	r := &report.Report{AgentVersion: version.Version, CollectedAt: time.Now().UTC(), Cores: runtime.NumCPU()}
	r.Hostname, _ = os.Hostname()
	id := EnsureIdentity()
	r.MachineID, r.HardwareUUID = id.MachineID, id.HardwareUUID
	if displayName != "" {
		r.Hostname = displayName
	}
	r.CPU, r.CPUMax = c.cpuStats()
	if total, avail, err := winapi.Memory(); err == nil && total > 0 {
		r.MemTotal, r.MemFree = total, avail
		r.MemPct = float64(total-avail) * 100 / float64(total)
	}
	up := winapi.Uptime()
	r.UptimeSec = int64(up.Seconds())
	r.BootTime = time.Now().Add(-up).UTC()
	for _, v := range winapi.FixedVolumes() {
		d := report.Disk{Mount: v.Mount, Label: v.Label, FS: v.FS, Total: v.Total, Free: v.Free}
		if v.Total > 0 {
			d.FreePct = float64(v.Free) * 100 / float64(v.Total)
		}
		r.Disks = append(r.Disks, d)
	}
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				r.IPs = append(r.IPs, ipn.IP.String())
			}
		}
	}
	for _, v := range vpn.Detect() {
		r.VPNs = append(r.VPNs, report.VPNAddr{Kind: v.Kind, Title: v.Title, Name: v.Name, IP: v.IP})
		if v.Kind == "radmin" && r.RadminIP == "" {
			r.RadminIP = v.IP
		}
	}

	r.Sessions, r.SessionsOK = userSessions()
	c.mu.Lock()
	if c.heavy != nil {
		r.UPS = usbUPSState(c.heavy.USBUPS)
	}
	c.mu.Unlock()
	if light {
		r.Partial = true
		if r.OS == "" {
			r.OS = runtime.GOOS
		}
		r.Events = []report.Event{}
		return r
	}
	c.mu.Lock()
	needHeavy := c.heavy == nil || time.Since(c.heavyAt) >= heavyEvery || c.force
	c.force = false
	c.mu.Unlock()
	if needHeavy {
		h := collectHeavy()
		h.folderBackups, h.backupsOK = scanBackups()
		h.Backups = append(h.Backups, vinchinBackups()...) // API Vinchin (1.0.192)
		h.HyperV = collectHyperV()
		c.mu.Lock()
		c.heavy, c.heavyAt = h, time.Now()
		c.mu.Unlock()
	}
	c.mu.Lock()
	h := c.heavy
	c.mu.Unlock()
	if h != nil {
		r.OS, r.OSVersion, r.Manufacturer, r.Model, r.Serial, r.CPUName, r.Domain =
			h.OS, h.OSVersion, h.Manufacturer, h.Model, h.Serial, h.CPUName, h.Domain
		r.PhysDisks, r.Events, r.StoppedSvcs, r.AutoSvcs = h.PhysDisks, h.Events, h.StoppedSvcs, h.AutoSvcs
		r.PendingReboot, r.LastUpdate, r.Antivirus, r.RDP, r.TopProcs, r.Temps = h.PendingReboot, h.LastUpdate, h.Antivirus, h.RDP, h.TopProcs, h.Temps
		r.AMSI = h.AMSI
		r.WHEA, r.WHEAChecked = h.WHEA, h.WHEAChecked
		r.RustDeskID, r.AnyDeskID = h.RustDeskID, h.AnyDeskID
		r.Errors = h.Errors
		r.Backups = append(append([]report.Backup(nil), h.folderBackups...), h.Backups...)
		r.BackupsChecked = h.backupsOK
		r.Apps, r.Databases, r.DBError = h.Apps, h.Databases, h.DBError
		r.HyperV = h.HyperV
		r.UPS = usbUPSState(h.USBUPS)
		r.Certs = h.Certs
		if !h.BootTime.IsZero() {
			r.BootTime = h.BootTime
		}
	}
	if r.OS == "" {
		r.OS = runtime.GOOS
	}
	if r.Events == nil {
		r.Events = []report.Event{}
	}
	return r
}

// parseStoreCert makes a report.StoreCert from the CERT record of the
// PowerShell collector: subject/issuer stay the full DN, the CN is extracted
// on the server side (admin/certs.go certCN).
func parseStoreCert(kv map[string]string) report.StoreCert {
	c := report.StoreCert{Store: kv["store"], Thumb: strings.ToLower(kv["thumb"]),
		Subject: kv["subject"], Issuer: kv["issuer"], Self: strings.EqualFold(kv["self"], "True")}
	c.NotAfter = ptime(kv["notafter"])
	return c
}

// parseUSBUPS makes the identity of a USB UPS from Win32_Battery: the name is
// like «Back-UPS ES 700G FW:871.O4 .I USB FW:O4», the device ID of APC starts
// with the serial number: «3B1234X12345  American Power Conversion Back-UPS…».
func parseUSBUPS(name, id string) report.UPS {
	u := report.UPS{Source: "usb", Name: strings.TrimSpace(name), BatteryPct: -1, RuntimeMin: -1, LoadPct: -1}
	model := u.Name
	if i := strings.Index(model, " FW:"); i > 0 {
		u.Firmware = strings.TrimSpace(model[i+4:])
		model = strings.TrimSpace(model[:i])
	}
	u.Model = model
	id = strings.TrimSpace(id)
	if f := strings.Fields(id); len(f) > 1 && !strings.HasPrefix(u.Name, f[0]) && strings.Contains(id, "  ") && len(f[0]) >= 6 {
		u.Serial = f[0]
	}
	all := strings.ToLower(name + " " + id)
	for _, v := range []struct{ key, name string }{{"american power", "APC"}, {"back-ups", "APC"}, {"smart-ups", "APC"}, {"apc", "APC"},
		{"cyberpower", "CyberPower"}, {"ippon", "Ippon"}, {"powercom", "Powercom"}, {"eaton", "Eaton"}, {"powerman", "Powerman"}} {
		if strings.Contains(all, v.key) {
			u.Manufacturer = v.name
			break
		}
	}
	return u
}

// powerStatus: a variable for the tests.
var powerStatus = winapi.PowerStatus

// usbUPSState adds the current power state (GetSystemPowerStatus, cheap —
// every report) to the USB UPSes found by the heavy collection.
func usbUPSState(list []report.UPS) []report.UPS {
	if len(list) == 0 {
		return nil
	}
	p, ok := powerStatus()
	out := make([]report.UPS, len(list))
	for i, u := range list {
		u.At = time.Now().UTC()
		u.BatteryStatus, u.OnBattery, u.BatteryPct, u.RuntimeMin = "unknown", false, -1, -1
		if ok && !p.NoBattery {
			u.OnBattery = p.ACKnown && !p.OnAC
			u.BatteryPct = p.Percent
			if p.Seconds >= 0 {
				u.RuntimeMin = p.Seconds / 60
			}
			switch {
			case p.Critical:
				u.BatteryStatus = "depleted"
			case p.Low:
				u.BatteryStatus = "low"
			default:
				u.BatteryStatus = "normal"
			}
		}
		out[i] = u
	}
	return out
}

var versionRe = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`)

func ptime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	return t
}

// appKind classifies a business-critical service by its name.

// userSessions: who is logged on now (console and remote desktops).
func userSessions() ([]report.UserSession, bool) {
	list, ok := winapi.Sessions()
	if !ok {
		return nil, false
	}
	out := []report.UserSession{}
	for _, s := range list {
		out = append(out, report.UserSession{User: trimStr(s.User, 120), Station: trimStr(s.Station, 40), State: s.State,
			Client: trimStr(s.Client, 80), LogonTime: s.LogonTime, IdleSec: s.IdleSec})
	}
	return out, true
}

// smartAttrs — сырые атрибуты S.M.A.R.T. одного диска SATA (строка SMARTA
// скрипта, 1.0.271): ключ — номер атрибута («5», «197»…).
type smartAttrs struct {
	Inst, Serial, Model string
	A                   map[string]int64
}

func normSerial(s string) string { return strings.ToUpper(strings.Join(strings.Fields(s), "")) }

// mergeSmartAttrs переносит атрибуты в диски отчёта: по серийному номеру,
// затем по модели (если такой диск один), затем по имени экземпляра WMI
// (запись «Pred Fail» из MSStorageDriver_FailurePredictStatus). Диск, не
// найденный в списке, добавляется отдельной строкой.
func mergeSmartAttrs(disks []report.PhysDisk, attrs []smartAttrs) []report.PhysDisk {
	for _, x := range attrs {
		if len(x.A) == 0 {
			continue
		}
		idx := -1
		if ns := normSerial(x.Serial); ns != "" {
			for i := range disks {
				if normSerial(disks[i].Serial) == ns {
					idx = i
					break
				}
			}
		}
		if idx < 0 && strings.TrimSpace(x.Model) != "" {
			n, at := 0, -1
			for i := range disks {
				if strings.EqualFold(strings.TrimSpace(disks[i].Name), strings.TrimSpace(x.Model)) {
					n, at = n+1, i
				}
			}
			if n == 1 {
				idx = at
			}
		}
		if idx < 0 && x.Inst != "" {
			for i := range disks {
				if disks[i].Name == x.Inst {
					idx = i
					break
				}
			}
		}
		if idx < 0 {
			name := strings.TrimSpace(x.Model)
			if name == "" {
				name = x.Inst
			}
			disks = append(disks, report.PhysDisk{Name: name, Serial: strings.TrimSpace(x.Serial)})
			idx = len(disks) - 1
		}
		d := &disks[idx]
		d.Attrs = true
		d.Reallocated, d.ReportedUncorr, d.Pending, d.Uncorrectable, d.CRCErrors = x.A["5"], x.A["187"], x.A["197"], x.A["198"], x.A["199"]
	}
	return disks
}
