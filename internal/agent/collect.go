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
	TopProcs      []report.Process
	Temps         []float64
	Errors        []string
	Backups       []report.Backup // auto-detected: Windows Server Backup, Veeam
	Apps          []report.AppService
	Databases     []report.Database
	DBError       string
	HyperV        *report.HyperV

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
// first report of a new agent so that it appears in NetMonitor at once.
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
		r.PendingReboot, r.LastUpdate, r.Antivirus, r.TopProcs, r.Temps = h.PendingReboot, h.LastUpdate, h.Antivirus, h.TopProcs, h.Temps
		r.Errors = h.Errors
		r.Backups = append(append([]report.Backup(nil), h.folderBackups...), h.Backups...)
		r.BackupsChecked = h.backupsOK
		r.Apps, r.Databases, r.DBError = h.Apps, h.Databases, h.DBError
		r.HyperV = h.HyperV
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

var versionRe = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`)

func ptime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	return t
}

// appKind classifies a business-critical service by its name.
