// Package zabbix polls a Zabbix agent (agent 1 or agent 2) in passive mode
// and converts the answers into a Zentrix CSL report, so that servers which
// already have a configured Zabbix agent are monitored without installing
// Zentrix CSL Agent: CPU, memory, disks, uptime, Windows services (1C, SQL,
// licences ... from the same catalog as Zentrix CSL Agent) and memory of the
// 1C worker processes.
//
// Protocol (https://www.zabbix.com/documentation/current/en/manual/appendix/protocols/header_datalen):
// the request is "ZBXD" | 0x01 | uint32 LE data length | uint32 LE reserved |
// item key; the answer has the same header (flag 0x02 = zlib-compressed,
// 0x04 = 64-bit lengths) and the value. An unsupported key returns
// "ZBX_NOTSUPPORTED\x00reason". One key per TCP connection.
//
// Limitations: the IP address of the poller must be listed in Server= of the
// agent configuration (otherwise the agent silently closes the connection);
// TLS with PSK is not supported by the Go standard library, so the agent must
// accept unencrypted connections (TLSAccept=unencrypted or
// TLSAccept=unencrypted,psk); Windows event log items are active-only and
// can't be polled.
package zabbix

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// DefaultPort is the passive-check port of the Zabbix agent.
const DefaultPort = 10050

// ErrNotSupported is returned for keys the agent does not support.
var ErrNotSupported = errors.New("ZBX_NOTSUPPORTED")

// NotSupportedError carries the reason given by the agent.
type NotSupportedError struct{ Key, Reason string }

func (e *NotSupportedError) Error() string {
	if e.Reason == "" {
		return e.Key + ": не поддерживается агентом"
	}
	return e.Key + ": " + e.Reason
}

// Is makes errors.Is(err, ErrNotSupported) work.
func (e *NotSupportedError) Is(t error) bool { return t == ErrNotSupported }

// Addr returns host:port for an address that may already contain a port.
func Addr(host string, port int) string {
	host = strings.TrimSpace(host)
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	if port <= 0 {
		port = DefaultPort
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

// Get requests one item key.
func Get(ctx context.Context, addr, key string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", connErr(err)
	}
	defer conn.Close()
	dl := time.Now().Add(timeout)
	if t, ok := ctx.Deadline(); ok && t.Before(dl) {
		dl = t
	}
	conn.SetDeadline(dl)
	req := make([]byte, 0, 13+len(key))
	req = append(req, 'Z', 'B', 'X', 'D', 1)
	req = binary.LittleEndian.AppendUint32(req, uint32(len(key)))
	req = binary.LittleEndian.AppendUint32(req, 0)
	req = append(req, key...)
	if _, err := conn.Write(req); err != nil {
		return "", connErr(err)
	}
	b, err := io.ReadAll(io.LimitReader(conn, 16<<20))
	if err != nil && len(b) == 0 {
		return "", connErr(err)
	}
	val, err := decode(b)
	if err != nil {
		return "", err
	}
	if strings.HasPrefix(val, "ZBX_NOTSUPPORTED") {
		reason := strings.TrimPrefix(val, "ZBX_NOTSUPPORTED")
		reason = strings.TrimSpace(strings.Trim(reason, "\x00"))
		return "", &NotSupportedError{Key: key, Reason: reason}
	}
	return strings.TrimRight(val, "\n\x00"), nil
}

// maxValue limits one value of a Zabbix agent (the raw answer is read up to
// 16 MB as well).
const maxValue = 16 << 20

// decode extracts the value from an answer.
func decode(b []byte) (string, error) {
	if len(b) == 0 {
		return "", errors.New("Zabbix-агент закрыл соединение без ответа: добавьте IP-адрес Zentrix CSL в параметр Server= конфигурации агента " +
			"(zabbix_agentd.conf / zabbix_agent2.conf) и перезапустите агент; если включено шифрование PSK — разрешите и незашифрованные подключения (TLSAccept=unencrypted,psk)")
	}
	if !bytes.HasPrefix(b, []byte("ZBXD")) {
		return string(b), nil // very old agents answer without a header
	}
	if len(b) < 5 {
		return "", errors.New("неполный ответ Zabbix-агента")
	}
	flags := b[4]
	var n, raw uint64
	body := b[5:]
	if flags&0x04 != 0 {
		if len(body) < 16 {
			return "", errors.New("неполный ответ Zabbix-агента")
		}
		n, raw = binary.LittleEndian.Uint64(body), binary.LittleEndian.Uint64(body[8:])
		body = body[16:]
	} else {
		if len(body) < 8 {
			return "", errors.New("неполный ответ Zabbix-агента")
		}
		n, raw = uint64(binary.LittleEndian.Uint32(body)), uint64(binary.LittleEndian.Uint32(body[4:]))
		body = body[8:]
	}
	if uint64(len(body)) < n {
		return "", errors.New("ответ Zabbix-агента обрезан")
	}
	body = body[:n]
	if flags&0x02 != 0 {
		// compressed answer: the declared size comes from the agent, so the
		// output is capped by maxValue too (security audit A-14: a «zip
		// bomb» of 16 MB could otherwise inflate to gigabytes in memory)
		if raw > maxValue {
			return "", fmt.Errorf("ответ Zabbix-агента слишком большой (%d байт)", raw)
		}
		zr, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		out, err := io.ReadAll(io.LimitReader(zr, int64(raw)+1))
		if err != nil {
			return "", err
		}
		if uint64(len(out)) > raw {
			return "", errors.New("ответ Zabbix-агента больше заявленного размера")
		}
		return string(out), nil
	}
	return string(body), nil
}

func connErr(err error) error {
	s := err.Error()
	switch {
	case strings.Contains(s, "refused"):
		return errors.New("порт Zabbix-агента закрыт (агент не запущен, другой порт или брандмауэр)")
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return errors.New("Zabbix-агент не отвечает (нет связи, брандмауэр или агент перегружен)")
	case strings.Contains(s, "reset"):
		return errors.New("Zabbix-агент сбросил соединение: проверьте Server= в конфигурации агента и настройки шифрования (TLSAccept)")
	}
	return err
}

// Options tune Collect.
type Options struct {
	Timeout time.Duration // per item, default 5 s (discovery items get 3×)
	Watch   []string      // extra services to watch (names or display names)
}

// Info is a short description of the agent for the "Test" button.
type Info struct {
	Version  string  `json:"version"`
	Hostname string  `json:"hostname"`
	OS       string  `json:"os"`
	Ms       float64 `json:"ms"`
}

// Ping checks that the agent answers and returns its version and hostname.
func Ping(ctx context.Context, addr string, timeout time.Duration) (*Info, error) {
	t0 := time.Now()
	v, err := Get(ctx, addr, "agent.ping", timeout)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(v) != "1" {
		return nil, fmt.Errorf("неожиданный ответ на agent.ping: %q", trim(v, 40))
	}
	in := &Info{Ms: float64(time.Since(t0).Microseconds()) / 1000}
	in.Version, _ = Get(ctx, addr, "agent.version", timeout)
	if in.Hostname, err = Get(ctx, addr, "agent.hostname", timeout); err != nil || in.Hostname == "" {
		in.Hostname, _ = Get(ctx, addr, "system.hostname", timeout)
	}
	if u, err := Get(ctx, addr, "system.uname", timeout); err == nil {
		in.OS = osName(u)
	}
	return in, nil
}

type poller struct {
	ctx     context.Context
	addr    string
	timeout time.Duration
	mu      sync.Mutex
	vals    map[string]string
	errs    map[string]error
}

func (p *poller) fetch(keys []string, timeout time.Duration) {
	sem := make(chan struct{}, 3) // agent 1 has 3 passive pollers by default
	var wg sync.WaitGroup
	for _, k := range keys {
		wg.Add(1)
		sem <- struct{}{}
		go func(k string) {
			defer func() { <-sem; wg.Done() }()
			v, err := Get(p.ctx, p.addr, k, timeout)
			p.mu.Lock()
			if err != nil {
				p.errs[k] = err
			} else {
				p.vals[k] = v
			}
			p.mu.Unlock()
		}(k)
	}
	wg.Wait()
}

func (p *poller) str(k string) (string, bool) {
	v, ok := p.vals[k]
	return v, ok
}

func (p *poller) num(k string) (float64, bool) {
	v, ok := p.vals[k]
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	return f, err == nil
}

// Collect polls the agent and builds a report. An error is returned only
// when the agent does not answer at all.
func Collect(ctx context.Context, addr string, opt Options) (*report.Report, error) {
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Second
	}
	p := &poller{ctx: ctx, addr: addr, timeout: opt.Timeout, vals: map[string]string{}, errs: map[string]error{}}
	ping, err := Get(ctx, addr, "agent.ping", opt.Timeout)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(ping) != "1" {
		return nil, fmt.Errorf("неожиданный ответ на agent.ping: %q", trim(ping, 40))
	}
	p.fetch([]string{"agent.version", "agent.hostname", "system.hostname", "system.uname", "system.uptime", "system.cpu.num",
		"vm.memory.size[total]", "vm.memory.size[available]"}, opt.Timeout)
	uname, _ := p.str("system.uname")
	windows := strings.Contains(strings.ToLower(uname), "windows")
	r := &report.Report{Source: "zabbix", CollectedAt: time.Now().UTC(), OS: osName(uname)}
	if v, ok := p.str("agent.version"); ok {
		r.AgentVersion = "Zabbix " + v
	} else {
		r.AgentVersion = "Zabbix"
	}
	r.Hostname, _ = p.str("agent.hostname")
	if h, ok := p.str("system.hostname"); ok && h != "" && (r.Hostname == "" || strings.EqualFold(r.Hostname, "Zabbix server")) {
		r.Hostname = h
	}
	if v, ok := p.num("system.uptime"); ok {
		r.UptimeSec = int64(v)
		r.BootTime = time.Now().Add(-time.Duration(v) * time.Second).UTC().Truncate(time.Minute)
	}
	if v, ok := p.num("system.cpu.num"); ok {
		r.Cores = int(v)
	}
	if t, ok := p.num("vm.memory.size[total]"); ok && t > 0 {
		r.MemTotal = uint64(t)
		if a, ok := p.num("vm.memory.size[available]"); ok {
			r.MemFree = uint64(a)
			r.MemPct = round1(100 - a*100/t)
		}
	}

	// second round: CPU, disks, services, 1C worker processes
	keys := []string{"vfs.fs.get"}
	if windows {
		keys = append(keys, "system.cpu.util", "proc_info[rphost.exe,wkset,sum]", "proc_info[rphost.exe,wkset,max]", "proc.num[rphost.exe]")
	} else {
		keys = append(keys, "system.cpu.util[,idle]", "proc.num[rphost]", "proc.mem[rphost,,sum,,rss]", "proc.mem[rphost,,max,,rss]")
	}
	p.fetch(keys, opt.Timeout)
	if windows {
		p.fetch([]string{"service.discovery"}, 3*opt.Timeout)
	}
	if v, ok := p.num("system.cpu.util[,idle]"); ok {
		r.CPU = round1(100 - v)
	} else if v, ok := p.num("system.cpu.util"); ok {
		r.CPU = round1(v)
	}
	r.CPUMax = r.CPU
	if js, ok := p.str("vfs.fs.get"); ok {
		r.Disks = parseFsGet(js, windows)
	} else {
		r.Disks = p.legacyDisks(windows)
	}
	if js, ok := p.str("service.discovery"); ok {
		r.Apps, r.StoppedSvcs = parseServices(js, opt.Watch)
	} else if windows {
		if e := p.errs["service.discovery"]; e != nil {
			r.Errors = append(r.Errors, "службы: "+e.Error())
		}
	}
	if n, ok := firstNum(p, "proc.num[rphost.exe]", "proc.num[rphost]"); ok && n > 0 {
		sum, _ := firstNum(p, "proc_info[rphost.exe,wkset,sum]", "proc.mem[rphost,,sum,,rss]")
		max, _ := firstNum(p, "proc_info[rphost.exe,wkset,max]", "proc.mem[rphost,,max,,rss]")
		r.Apps = append(r.Apps, report.AppService{Kind: "1c-rphost", Name: "rphost", Display: "Рабочие процессы 1С (rphost)", State: "Running",
			Count: int(n), MemMB: round1(sum / (1 << 20)), MaxMB: round1(max / (1 << 20))})
	}
	if len(r.Disks) == 0 {
		if e := p.errs["vfs.fs.get"]; e != nil {
			r.Errors = append(r.Errors, "диски: "+e.Error())
		}
	}
	return r, nil
}

func firstNum(p *poller, keys ...string) (float64, bool) {
	for _, k := range keys {
		if v, ok := p.num(k); ok {
			return v, true
		}
	}
	return 0, false
}

// osName makes a readable OS name from system.uname.
func osName(uname string) string {
	u := strings.TrimSpace(uname)
	if u == "" {
		return ""
	}
	if i := strings.Index(u, "Microsoft Windows"); i >= 0 {
		s := u[i:]
		for _, arch := range []string{" x64", " x86", " ia64", " arm64"} {
			s = strings.TrimSuffix(s, arch)
		}
		return s
	}
	f := strings.Fields(u)
	if len(f) >= 3 && f[0] == "Linux" {
		return "Linux " + f[2]
	}
	if len(f) >= 3 {
		return f[0] + " " + f[2]
	}
	return u
}

var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "jfs": true, "reiserfs": true,
	"f2fs": true, "ntfs": true, "refs": true, "fat32": true, "exfat": true, "vfat": true, "fuseblk": true, "ufs": true, "apfs": true, "hfs": true}

func diskWanted(name, fstype, drivetype string, windows bool) bool {
	if windows {
		return drivetype == "" || strings.EqualFold(drivetype, "fixed")
	}
	if !realFS[strings.ToLower(fstype)] {
		return false
	}
	return !strings.HasPrefix(name, "/snap/") && !strings.HasPrefix(name, "/var/lib/docker/")
}

// parseFsGet parses vfs.fs.get (Zabbix 6.0+).
func parseFsGet(js string, windows bool) []report.Disk {
	var list []struct {
		Name      string `json:"fsname"`
		Type      string `json:"fstype"`
		Label     string `json:"fslabel"`
		DriveType string `json:"fsdrivetype"`
		Bytes     struct {
			Total float64 `json:"total"`
			Free  float64 `json:"free"`
			PFree float64 `json:"pfree"`
		} `json:"bytes"`
	}
	if json.Unmarshal([]byte(js), &list) != nil {
		return nil
	}
	var out []report.Disk
	for _, f := range list {
		if f.Bytes.Total <= 0 || !diskWanted(f.Name, f.Type, f.DriveType, windows) {
			continue
		}
		pf := f.Bytes.PFree
		if pf == 0 && f.Bytes.Free > 0 {
			pf = f.Bytes.Free * 100 / f.Bytes.Total
		}
		out = append(out, report.Disk{Mount: f.Name, Label: f.Label, FS: f.Type, Total: uint64(f.Bytes.Total), Free: uint64(f.Bytes.Free), FreePct: round1(pf)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	return out
}

// lld parses low-level discovery JSON: a plain array (4.4+) or {"data": [...]}.
func lld(js string) []map[string]interface{} {
	var arr []map[string]interface{}
	if json.Unmarshal([]byte(js), &arr) == nil {
		return arr
	}
	var obj struct {
		Data []map[string]interface{} `json:"data"`
	}
	if json.Unmarshal([]byte(js), &obj) == nil {
		return obj.Data
	}
	return nil
}

func macro(m map[string]interface{}, k string) string {
	switch v := m[k].(type) {
	case string:
		return v
	case float64:
		return strconv.FormatInt(int64(v), 10)
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

// legacyDisks uses vfs.fs.discovery + vfs.fs.size (agents older than 6.0).
func (p *poller) legacyDisks(windows bool) []report.Disk {
	p.fetch([]string{"vfs.fs.discovery"}, 2*p.timeout)
	js, ok := p.str("vfs.fs.discovery")
	if !ok {
		return nil
	}
	var names []string
	types := map[string]string{}
	for _, m := range lld(js) {
		name, t := macro(m, "{#FSNAME}"), macro(m, "{#FSTYPE}")
		if name == "" || !diskWanted(name, t, macro(m, "{#FSDRIVETYPE}"), windows) {
			continue
		}
		names = append(names, name)
		types[name] = t
		if len(names) >= 24 {
			break
		}
	}
	var keys []string
	for _, n := range names {
		keys = append(keys, "vfs.fs.size["+quoteParam(n)+",total]", "vfs.fs.size["+quoteParam(n)+",free]")
	}
	p.fetch(keys, p.timeout)
	var out []report.Disk
	for _, n := range names {
		t, ok1 := p.num("vfs.fs.size[" + quoteParam(n) + ",total]")
		f, ok2 := p.num("vfs.fs.size[" + quoteParam(n) + ",free]")
		if !ok1 || !ok2 || t <= 0 {
			continue
		}
		out = append(out, report.Disk{Mount: n, FS: types[n], Total: uint64(t), Free: uint64(f), FreePct: round1(f * 100 / t)})
	}
	return out
}

// quoteParam quotes an item key parameter when needed.
func quoteParam(s string) string {
	if strings.ContainsAny(s, ",[]\" ") {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return s
}

var stateNames = map[string]string{"0": "Running", "1": "Paused", "2": "Start Pending", "3": "Pause Pending", "4": "Continue Pending",
	"5": "Stop Pending", "6": "Stopped", "7": "Unknown",
	"running": "Running", "paused": "Paused", "start pending": "Start Pending", "pause pending": "Pause Pending",
	"continue pending": "Continue Pending", "stop pending": "Stop Pending", "stopped": "Stopped", "unknown": "Unknown"}

// parseServices turns service.discovery into the business services of the
// catalog (1C, SQL, licences ...) and stopped automatic services.
func parseServices(js string, watch []string) (apps []report.AppService, stopped []report.Service) {
	w := map[string]bool{}
	for _, n := range watch {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			w[n] = true
		}
	}
	found := map[string]bool{}
	for _, m := range lld(js) {
		name, display, path := macro(m, "{#SERVICE.NAME}"), macro(m, "{#SERVICE.DISPLAYNAME}"), macro(m, "{#SERVICE.PATH}")
		if name == "" {
			continue
		}
		state := stateNames[strings.ToLower(macro(m, "{#SERVICE.STATENAME}"))]
		if state == "" {
			state = stateNames[macro(m, "{#SERVICE.STATE}")]
		}
		startup := strings.ToLower(macro(m, "{#SERVICE.STARTUPNAME}"))
		if startup == "" {
			startup = map[string]string{"0": "automatic", "1": "automatic delayed", "2": "manual", "3": "disabled"}[macro(m, "{#SERVICE.STARTUP}")]
		}
		mode := "Manual"
		switch {
		case strings.HasPrefix(startup, "automatic"):
			mode = "Auto"
		case startup == "disabled":
			mode = "Disabled"
		}
		watched := w[strings.ToLower(name)] || (display != "" && w[strings.ToLower(display)])
		if watched {
			found[strings.ToLower(name)], found[strings.ToLower(display)] = true, true
		}
		kind := report.AppKind(name, path, display)
		if kind != "custom" || watched {
			apps = append(apps, report.AppService{Kind: kind, Name: name, Display: display, State: state, StartMode: mode, Watched: watched})
		}
		trigger := macro(m, "{#SERVICE.STARTUPTRIGGER}") == "1"
		if mode == "Auto" && !trigger && state != "Running" && state != "Start Pending" {
			stopped = append(stopped, report.Service{Name: name, Display: display, State: state})
		}
	}
	for _, n := range watch {
		if n = strings.TrimSpace(n); n != "" && !found[strings.ToLower(n)] {
			apps = append(apps, report.AppService{Kind: "custom", Name: n, Display: n, State: "NotFound", Watched: true})
		}
	}
	return apps, stopped
}

func round1(v float64) float64 { return float64(int64(v*10+0.5)) / 10 }

func trim(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
