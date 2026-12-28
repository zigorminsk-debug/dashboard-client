// Package hw reads the hardware state of a physical server from outside its
// operating system: RAID controllers, logical drives, physical disks and
// sensors. A Windows VM does not see the disks behind the RAID controller of
// its VMware host, so Zentrix CSL asks the host itself:
//
//   - esxi    — VMware ESXi / vCenter, vSphere API (SOAP over HTTPS 443):
//     HostSystem.runtime.healthSystemRuntime (the «Monitor → Hardware»
//     page: storage elements of the vendor CIM provider, sensors), datastores
//     and virtual machines (BIOS UUID → the agent inside the VM);
//   - redfish — the BMC of the server (iDRAC 8/9, iLO 4/5/6, Lenovo XCC,
//     Supermicro): Storage / Volumes / Drives, HPE SmartStorage, Thermal and
//     Power; independent of the hypervisor and of the CIM providers;
//   - ssh     — a shell on ESXi or Linux with the utilities of the vendor:
//     storcli / perccli (LSI, Broadcom, Dell PERC; JSON output), ssacli /
//     hpssacli (HPE Smart Array), Linux software RAID (/proc/mdstat).
//
// Everything is read only: an ESXi account with the «Read-only» role, a BMC
// user with the «Read Only» / «Operator» privilege is enough. Certificates of
// ESXi and BMCs are self-signed: the fingerprint is remembered on the first
// poll (trust on first use, like the agents do) and required afterwards.
package hw

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Kinds of sources.
const (
	KindESXi    = "esxi"
	KindRedfish = "redfish"
	KindSSH     = "ssh"
)

// Target is the device to poll.
type Target struct {
	Kind     string
	Address  string // host name or IP, may include :port
	Port     int    // 0 = 443 (esxi, redfish) / 22 (ssh)
	User     string
	Password string
	// Pin: the remembered TLS certificate fingerprint (hex SHA-256) or SSH
	// host key («SHA256:…»); empty = trust the first one.
	Pin     string
	Timeout time.Duration // whole poll, default 60 s
}

// PinError means the certificate / host key differs from the remembered one.
type PinError struct{ Want, Got string }

func (e *PinError) Error() string {
	return "сертификат устройства изменился (был " + short(e.Want) + ", сейчас " + short(e.Got) +
		"). Если сертификат обновляли или устройство меняли — нажмите «Сбросить сертификат» на странице сервера; иначе возможен перехват соединения"
}

func short(s string) string {
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}

// ErrAuth: the login or password was rejected.
var ErrAuth = errors.New("неверный логин или пароль")

// Kinds lists the supported sources with their titles.
var Kinds = map[string]string{
	KindESXi:    "VMware ESXi / vCenter (vSphere API)",
	KindRedfish: "iDRAC / iLO / XCC (Redfish)",
	KindSSH:     "SSH: storcli, perccli, ssacli, mdadm",
}

// Collect polls the device.
func Collect(ctx context.Context, t Target) (*report.Hardware, error) {
	if strings.TrimSpace(t.Address) == "" {
		return nil, errors.New("не указан адрес")
	}
	if t.User == "" {
		return nil, errors.New("не указан логин (поле «Логин» узла)")
	}
	if t.Timeout <= 0 {
		t.Timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t.Timeout)
	defer cancel()
	var hw *report.Hardware
	var err error
	switch t.Kind {
	case KindESXi:
		hw, err = collectESXi(ctx, t)
	case KindRedfish:
		hw, err = collectRedfish(ctx, t)
	case KindSSH:
		hw, err = collectSSH(ctx, t)
	default:
		return nil, fmt.Errorf("неизвестный источник %q", t.Kind)
	}
	if err != nil {
		return nil, err
	}
	hw.Source = t.Kind
	hw.CollectedAt = time.Now().UTC()
	Normalize(hw)
	return hw, nil
}

// Normalize fills empty statuses, IDs and the life left marker and sorts the
// lists (stable order for the page and the alert keys).
func Normalize(hw *report.Hardware) {
	for i := range hw.Controllers {
		c := &hw.Controllers[i]
		c.Status = normStatus(c.Status)
		if c.Battery != "" || c.BatteryStatus != "" {
			c.BatteryStatus = normStatus(c.BatteryStatus)
		}
		if c.ID == "" {
			c.ID = StableKey(c.Name)
		}
	}
	for i := range hw.Volumes {
		v := &hw.Volumes[i]
		v.Status = normStatus(v.Status)
		if v.ID == "" {
			v.ID = StableKey(v.Name)
		}
	}
	for i := range hw.Disks {
		d := &hw.Disks[i]
		d.Status = normStatus(d.Status)
		if d.ID == "" {
			d.ID = StableKey(d.Name)
		}
		if d.LifeLeft == 0 && d.Media != "SSD" {
			d.LifeLeft = -1
		}
	}
	for i := range hw.Sensors {
		s := &hw.Sensors[i]
		s.Status = normStatus(s.Status)
		if s.ID == "" {
			s.ID = StableKey(s.Kind + " " + s.Name)
		}
	}
	hw.Overall = normStatusOpt(hw.Overall)
	boardIdentity(hw) // заглушки модели и серийника (1.0.285, board.go)
	sort.SliceStable(hw.Disks, func(i, j int) bool { return natLess(hw.Disks[i].Name, hw.Disks[j].Name) })
	sort.SliceStable(hw.Volumes, func(i, j int) bool { return natLess(hw.Volumes[i].Name, hw.Volumes[j].Name) })
	sort.SliceStable(hw.Datastores, func(i, j int) bool { return hw.Datastores[i].Name < hw.Datastores[j].Name })
	sort.SliceStable(hw.VMs, func(i, j int) bool { return strings.ToLower(hw.VMs[i].Name) < strings.ToLower(hw.VMs[j].Name) })
}

func normStatus(s string) string {
	switch s {
	case "ok", "warning", "critical", "unknown":
		return s
	}
	return Status(s)
}

func normStatusOpt(s string) string {
	if s == "" {
		return ""
	}
	return normStatus(s)
}

// Status maps the words used by ESXi, Redfish and the RAID utilities to
// ok / warning / critical / unknown.
func Status(s string) string {
	l := strings.ToLower(strings.TrimSpace(s))
	switch l {
	case "", "unknown", "gray", "grey", "n/a", "none", "absent", "not available":
		return "unknown"
	case "green", "ok", "optimal", "optl", "good", "normal", "healthy", "enabled", "online", "onln", "ready",
		"ghs", "dhs", "ugood", "jbod", "hot spare", "hotspare", "spare", "standby", "active", "clean", "unconfigured good",
		"configured", "present", "operable":
		return "ok"
	case "yellow", "warning", "degraded-warning", "pdgd", "partially degraded", "rbld", "rebuild", "rebuilding",
		"copyback", "recovering", "rec", "predictive failure", "predictivefailure", "updating", "resyncing", "recovery",
		"transforming", "expanding", "initializing", "learning", "charging", "starting":
		return "warning"
	case "red", "critical", "failed", "fail", "offline", "offln", "ofln", "dgrd", "degraded", "ubad", "msng", "missing",
		"interim recovery mode", "not ok", "error", "fault", "faulty", "dead", "broken", "inactive":
		return "critical"
	}
	switch {
	case strings.Contains(l, "predictive") || strings.Contains(l, "rebuild") || strings.Contains(l, "recover") ||
		strings.Contains(l, "copyback") || strings.Contains(l, "resync") || strings.Contains(l, "warning") ||
		strings.Contains(l, "partially degraded"):
		return "warning"
	case strings.Contains(l, "fail") || strings.Contains(l, "degraded") || strings.Contains(l, "offline") ||
		strings.Contains(l, "critical") || strings.Contains(l, "missing") || strings.Contains(l, "error"):
		return "critical"
	case strings.Contains(l, "ok") || strings.Contains(l, "optimal") || strings.Contains(l, "online") ||
		strings.Contains(l, "normal") || strings.Contains(l, "good") || strings.Contains(l, "spare"):
		return "ok"
	}
	return "unknown"
}

// Worse returns the worse of two statuses.
func Worse(a, b string) string {
	rank := map[string]int{"": 0, "ok": 1, "unknown": 2, "warning": 3, "critical": 4}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

var stateWords = regexp.MustCompile(`(?i)\b(online|offline|onln|offln|optimal|optl|degraded|dgrd|pdgd|partially|failed|failure|predictive|rebuilding|rebuild|rbld|copyback|recovering|ok|good|normal|warning|critical|unknown|ready|hot ?spare|spare|missing|unconfigured|ugood|ubad|interim|recovery|mode|status|state|green|yellow|red)\b`)
var nonWord = regexp.MustCompile(`[^\p{L}\p{N}]+`)

// StableKey makes an ID from a name that may contain the state («Disk 1 on
// HBA 0 : Online» and «Disk 1 on HBA 0 : Failed» are one disk).
func StableKey(name string) string {
	s := stateWords.ReplaceAllString(strings.ToLower(name), " ")
	s = strings.Trim(nonWord.ReplaceAllString(s, "-"), "-")
	if s == "" {
		s = strings.ToLower(name)
	}
	if len(s) > 60 {
		sum := sha256.Sum256([]byte(s))
		s = s[:40] + "-" + hex.EncodeToString(sum[:4])
	}
	return s
}

var numRe = regexp.MustCompile(`\d+`)

// natLess compares names with numbers in natural order (Disk 2 < Disk 10).
func natLess(a, b string) bool {
	pad := func(s string) string {
		return numRe.ReplaceAllStringFunc(strings.ToLower(s), func(n string) string {
			return strings.Repeat("0", 8-min(len(n), 8)) + n
		})
	}
	return pad(a) < pad(b)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// hostPort returns host:port with the default port.
func hostPort(t Target, def int) string {
	a := strings.TrimSpace(t.Address)
	a = strings.TrimPrefix(strings.TrimPrefix(a, "https://"), "http://")
	if i := strings.IndexByte(a, '/'); i >= 0 {
		a = a[:i]
	}
	if h, p, err := net.SplitHostPort(a); err == nil && p != "" {
		return net.JoinHostPort(h, p)
	}
	a = strings.Trim(a, "[]")
	port := t.Port
	if port <= 0 {
		port = def
	}
	return net.JoinHostPort(a, strconv.Itoa(port))
}

// pinClient is an HTTPS client that accepts the self-signed certificate of
// the device when it matches the pin (or any certificate when the pin is
// empty) and reports the fingerprint seen.
type pinClient struct {
	*http.Client
	seen string
}

func newPinClient(t Target) *pinClient {
	pc := &pinClient{}
	want := strings.ToLower(strings.ReplaceAll(t.Pin, ":", ""))
	tcfg := &tls.Config{
		InsecureSkipVerify: true, // verified below by the fingerprint
		MinVersion:         tls.VersionTLS10,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("устройство не прислало сертификат")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			got := hex.EncodeToString(sum[:])
			pc.seen = got
			if want != "" && got != want {
				return &PinError{Want: want, Got: got}
			}
			return nil
		},
	}
	jar, _ := cookiejar.New(nil)
	pc.Client = &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:       tcfg,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			MaxIdleConnsPerHost:   2,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("слишком много перенаправлений")
			}
			return nil
		},
	}
	return pc
}

// netErr explains connection errors in Russian.
func netErr(err error) error {
	if err == nil {
		return nil
	}
	var pe *PinError
	if errors.As(err, &pe) {
		return pe
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"), strings.Contains(s, "actively refused"):
		return errors.New("порт закрыт (подключение отклонено): " + s)
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline exceeded"):
		return errors.New("нет ответа (таймаут) — проверьте адрес и доступность из этой сети: " + s)
	case strings.Contains(s, "no such host"):
		return errors.New("имя не найдено (DNS): " + s)
	}
	return err
}
