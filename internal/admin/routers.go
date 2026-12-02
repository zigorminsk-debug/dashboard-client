package admin

// Router configuration backups and health over SSH (MikroTik RouterOS,
// Keenetic, any device with a "show config" command): daily config copies
// with change history and diffs, temperature, CPU, memory, firmware version
// and available updates.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/sshc"
)

const (
	routerInfoEvery   = 15 * time.Minute
	routerCfgEvery    = 24 * time.Hour
	routerRetry       = time.Hour
	routerKeep        = 60 // config versions kept per device
	defaultTempMax    = 75
	routerJobsAtOnce  = 3
	routerSessionTime = 90 * time.Second
)

// RouterInfo is the device state read over SSH.
type RouterInfo struct {
	At        time.Time          `json:"at"`
	Error     string             `json:"error,omitempty"`
	Model     string             `json:"model,omitempty"`
	Identity  string             `json:"identity,omitempty"`
	Version   string             `json:"version,omitempty"`  // RouterOS / KeeneticOS
	Latest    string             `json:"latest,omitempty"`   // newest version offered by the vendor
	Firmware  string             `json:"firmware,omitempty"` // RouterBOOT
	FwUpgrade string             `json:"fwUpgrade,omitempty"`
	UptimeSec int64              `json:"uptimeSec,omitempty"`
	CPU       int                `json:"cpu"` // %, -1 unknown
	Mem       int                `json:"mem"` // % used, -1 unknown
	Temp      float64            `json:"temp,omitempty"`
	Temps     map[string]float64 `json:"temps,omitempty"`
	Voltage   float64            `json:"voltage,omitempty"`
	Conns     int                `json:"conns,omitempty"` // MikroTik: entries of the connection-tracking table
	// summary of the configuration backups (filled for the UI)
	LastBackup  time.Time `json:"lastBackup,omitempty"`
	LastChange  time.Time `json:"lastChange,omitempty"`
	BackupError string    `json:"backupError,omitempty"`
	Versions    int       `json:"versions,omitempty"`
	Busy        bool      `json:"busy,omitempty"`
	TempMax     int       `json:"tempMax,omitempty"`
	Update      bool      `json:"update,omitempty"` // a newer OS version is available
}

// UpdateAvail reports a newer OS version.
func (ri *RouterInfo) UpdateAvail() bool {
	return ri.Latest != "" && ri.Version != "" && versionLess(ri.Version, ri.Latest)
}

// CfgVersion is one saved configuration.
type CfgVersion struct {
	File    string    `json:"file"`
	At      time.Time `json:"at"`
	Lines   int       `json:"lines"`
	Size    int       `json:"size"`
	Added   int       `json:"added"`
	Removed int       `json:"removed"`
	Hash    string    `json:"hash"`
}

// RouterState is kept per host in routers.json.
type RouterState struct {
	HostKey     string       `json:"hostKey,omitempty"`
	Info        *RouterInfo  `json:"info,omitempty"`
	Versions    []CfgVersion `json:"versions,omitempty"` // oldest first
	LastBackup  time.Time    `json:"lastBackup,omitempty"`
	BackupError string       `json:"backupError,omitempty"`
	NotifiedVer string       `json:"notifiedVer,omitempty"`
	busy        bool
	nextInfo    time.Time
	nextCfg     time.Time
}

func (a *App) routerDir(hostID string) string {
	return filepath.Join(a.dir, "configs", safeName(hostID))
}

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

func safeName(s string) string { return unsafeChars.ReplaceAllString(s, "_") }

func (a *App) loadRouters() {
	b, err := os.ReadFile(filepath.Join(a.dir, "routers.json"))
	if err != nil {
		return
	}
	m := map[string]*RouterState{}
	if json.Unmarshal(b, &m) == nil {
		a.routers = m
	}
	for _, rs := range a.routers {
		if rs.LastBackup.IsZero() {
			continue
		}
		// next run continues the daily schedule (not all at start-up)
		rs.nextCfg = rs.LastBackup.Add(routerCfgEvery)
		if rs.BackupError != "" {
			rs.nextCfg = time.Now().Add(2 * time.Minute)
		}
	}
}

func (a *App) saveRoutersLocked() {
	b, err := json.MarshalIndent(a.routers, "", " ")
	if err == nil {
		go writeFileAtomic(filepath.Join(a.dir, "routers.json"), b)
	}
}

// sshAddrs lists the addresses to try for a host.
func sshAddrs(h *Host) []string {
	port := h.CfgPort
	if port <= 0 {
		port = 22
	}
	strip := func(s string) string {
		if hh, _, err := net.SplitHostPort(s); err == nil {
			return hh
		}
		return s
	}
	var hosts []string
	switch h.Conn {
	case "vpn":
		hosts = []string{h.VPNIP}
	case "auto":
		hosts = []string{h.Address, h.VPNIP}
	default:
		hosts = []string{h.Address}
	}
	var out []string
	for _, x := range hosts {
		if x = strip(strings.TrimSpace(x)); x != "" {
			out = append(out, net.JoinHostPort(x, strconv.Itoa(port)))
		}
	}
	return out
}

// routerLoop schedules SSH sessions to routers.
func (a *App) routerLoop() {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	sem := make(chan struct{}, routerJobsAtOnce)
	startup := time.Now()
	for {
		select {
		case <-a.quit:
			return
		case <-t.C:
		case <-a.routerWake:
		}
		type job struct {
			c     Client
			h     Host
			key   string
			doCfg bool
		}
		var jobs []job
		now := time.Now()
		a.mu.Lock()
		seen := map[string]bool{}
		changed := false
		for _, c := range a.data.Clients {
			paused := c.IsPaused(now)
			for _, h := range c.Hosts {
				st := a.status[h.ID]
				if !h.Cfg || h.Conn == "agent" {
					if st != nil {
						st.Router = nil
					}
					continue
				}
				seen[h.ID] = true
				rs := a.routers[h.ID]
				if rs == nil {
					rs = &RouterState{}
					a.routers[h.ID] = rs
					if now.Sub(startup) < time.Minute {
						// spread the first sessions after start-up
						rs.nextInfo = now.Add(time.Duration(len(a.routers)%10) * 3 * time.Second)
					}
					rs.nextCfg = rs.nextInfo
				}
				if st != nil && st.Router == nil {
					st.Router = routerSummary(h, rs)
				}
				if paused || !h.Enabled {
					continue
				}
				if rs.busy || (now.Before(rs.nextInfo) && now.Before(rs.nextCfg)) {
					continue
				}
				// don't knock on a router that is known to be down
				if st != nil && st.State == "down" {
					rs.nextInfo = now.Add(time.Minute)
					continue
				}
				rs.busy = true
				cc := *c
				cc.Hosts = nil
				jobs = append(jobs, job{cc, *h, rs.HostKey, !now.Before(rs.nextCfg)})
			}
		}
		for id := range a.routers {
			if !seen[id] {
				delete(a.routers, id)
				a.resolveLocked("rtemp:"+id, "", true)
				a.resolvePrefixLocked("anom:router:"+id+":", nil)
				changed = true
			}
		}
		if changed {
			a.saveRoutersLocked()
		}
		a.mu.Unlock()
		for _, j := range jobs {
			j := j
			go func() {
				sem <- struct{}{}
				defer func() { <-sem }()
				a.runRouterJob(&j.c, j.h, j.key, j.doCfg)
			}()
		}
	}
}

// routerFetch is the result of one SSH session.
type routerFetch struct {
	info    *RouterInfo
	config  string // raw configuration (empty when not requested)
	hostKey string
	err     error // connection / login error
	cfgErr  error
}

// fetchRouter logs in and reads the state (and the configuration).
func fetchRouter(ctx context.Context, h *Host, hostKey string, doCfg bool) routerFetch {
	var res routerFetch
	addrs := sshAddrs(h)
	if len(addrs) == 0 {
		res.err = errors.New("не указан адрес")
		return res
	}
	if h.Login == "" {
		res.err = errors.New("не указан логин для SSH (поле «Логин» узла)")
		return res
	}
	var cl *sshc.Client
	var err error
	for _, addr := range addrs {
		cl, err = sshc.Dial(ctx, addr, sshc.Config{User: h.Login, Password: h.Password, HostKey: hostKey, Timeout: routerSessionTime})
		var hk *sshc.HostKeyError
		if err == nil || errors.As(err, &hk) || err == sshc.AuthError {
			break
		}
	}
	if err != nil {
		res.err = errors.New(sshErrText(err))
		return res
	}
	defer cl.Close()
	res.hostKey = cl.HostKey
	info := &RouterInfo{At: time.Now(), CPU: -1, Mem: -1}
	res.info = info
	run := func(cmd string) (string, error) {
		out, err := cl.Run(ctx, cmd)
		return cleanOutput(string(out)), err
	}
	switch h.CfgType {
	case "keenetic":
		var outV, outS string
		outV, err = run("show version")
		if err != nil && strings.Contains(err.Error(), "exec") {
			// some firmware only offers an interactive CLI
			var sh []byte
			sh, err = cl.Shell(ctx, []string{"show version", "show system", "show running-config", "exit"}, 4*time.Second)
			parts := splitShell(cleanOutput(string(sh)), []string{"show version", "show system", "show running-config"})
			outV, outS = parts[0], parts[1]
			if doCfg {
				res.config = parts[2]
			}
		} else if err == nil {
			outS, _ = run("show system")
			if doCfg {
				res.config, res.cfgErr = run("show running-config")
			}
		}
		if err != nil {
			res.err = fmt.Errorf("команда не выполнена: %v", err)
			return res
		}
		parseKeenetic(info, outV, outS)
	case "cmd":
		if doCfg {
			if strings.TrimSpace(h.CfgCmd) == "" {
				res.cfgErr = errors.New("не указана команда вывода конфигурации")
			} else {
				res.config, res.cfgErr = run(h.CfgCmd)
			}
		}
	default: // mikrotik
		out, err := run(mikrotikInfoScript)
		if err != nil && !strings.Contains(out, "nm|") {
			res.err = fmt.Errorf("RouterOS не выполнил команду: %v %s", err, firstLine(out))
			return res
		}
		parseMikrotik(info, out)
		if doCfg {
			if info.Version != "" {
				// ask MikroTik servers for a newer version (once a day,
				// needs Internet on the router; errors are ignored)
				if lo, err := run(mikrotikUpdateScript); err == nil {
					parseMikrotik(info, lo)
				}
			}
			cmd := "/export terse"
			if strings.HasPrefix(info.Version, "6.") {
				cmd = "/export hide-sensitive terse"
			}
			res.config, res.cfgErr = run(cmd)
			if res.cfgErr == nil && strings.Contains(res.config, "expected end of command") {
				res.config, res.cfgErr = run("/export")
			}
		}
	}
	if doCfg && res.cfgErr == nil && strings.TrimSpace(res.config) == "" {
		res.cfgErr = errors.New("устройство вернуло пустую конфигурацию (не хватает прав у пользователя?)")
	}
	return res
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return trimRunes(s, 160)
}

func sshErrText(err error) string {
	var ne net.Error
	s := err.Error()
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return "SSH: нет ответа (порт закрыт фильтром или устройство недоступно)"
	case strings.Contains(s, "refused"):
		return "SSH: соединение отклонено — SSH выключен на устройстве или другой порт (MikroTik: /ip service enable ssh)"
	case err == sshc.AuthError:
		return "SSH: неверный логин или пароль"
	}
	return strings.TrimPrefix(s, "ssh: ")
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]|\x1b[=>]`)

// cleanOutput removes terminal escapes and carriage returns.
func cleanOutput(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "")
	return s
}

// promptRe matches a CLI prompt line: "(config)>", "Keenetic(config)> exit".
var promptRe = regexp.MustCompile(`^(\S*\))?[\w.-]*>(\s|$)`)

// splitShell cuts the transcript of an interactive session into the output
// of each command (the command echo starts a section; a prompt line ends it).
func splitShell(s string, cmds []string) []string {
	out := make([]string, len(cmds))
	lines := strings.Split(s, "\n")
	cur := -1
	var buf []string
	flush := func() {
		if cur >= 0 {
			out[cur] = strings.TrimRight(strings.Join(buf, "\n"), "\n ")
		}
		buf = nil
	}
	for _, l := range lines {
		t := strings.TrimSpace(l)
		hit := -1
		for i, c := range cmds {
			if strings.HasSuffix(t, c) && (t == c || strings.Contains(t, ">")) {
				hit = i
			}
		}
		if hit >= 0 {
			flush()
			cur = hit
			continue
		}
		if promptRe.MatchString(t) {
			flush()
			cur = -1
			continue
		}
		if cur >= 0 {
			buf = append(buf, l)
		}
	}
	flush()
	return out
}

// One line of RouterOS script: every value is printed as "nm|name|value";
// parts that are not available on a model/version are skipped.
const mikrotikInfoScript = `:put ("nm|version|".[/system resource get version]);:put ("nm|board|".[/system resource get board-name]);` +
	`:put ("nm|uptime|".[/system resource get uptime]);:put ("nm|cpu|".[/system resource get cpu-load]);` +
	`:put ("nm|mem|".[/system resource get free-memory]."/".[/system resource get total-memory]);` +
	`:do {:put ("nm|identity|".[/system identity get name])} on-error={};` +
	`:do {:foreach i in=[/system health find] do={:put ("nm|health|".[/system health get $i name]."=".[/system health get $i value])}} on-error={` +
	`:do {:put ("nm|health|temperature=".[/system health get temperature])} on-error={};` +
	`:do {:put ("nm|health|cpu-temperature=".[/system health get cpu-temperature])} on-error={};` +
	`:do {:put ("nm|health|voltage=".[/system health get voltage])} on-error={}};` +
	`:do {:put ("nm|fw|".[/system routerboard get current-firmware]."/".[/system routerboard get upgrade-firmware])} on-error={};` +
	`:do {:put ("nm|latest|".[/system package update get latest-version])} on-error={};` +
	`:do {:put ("nm|conns|".[/ip firewall connection print count-only])} on-error={}`

const mikrotikUpdateScript = `:do {/system package update check-for-updates once as-value} on-error={};:delay 3s;` +
	`:do {:put ("nm|latest|".[/system package update get latest-version])} on-error={}`

var numRe = regexp.MustCompile(`-?\d+(\.\d+)?`)

func parseNum(s string) (float64, bool) {
	m := numRe.FindString(s)
	if m == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(m, 64)
	return f, err == nil
}

func parseMikrotik(ri *RouterInfo, out string) {
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "nm|") {
			continue
		}
		parts := strings.SplitN(l[3:], "|", 2)
		if len(parts) != 2 {
			continue
		}
		k, v := parts[0], strings.TrimSpace(parts[1])
		switch k {
		case "version":
			ri.Version = v
		case "board":
			ri.Model = v
		case "identity":
			ri.Identity = v
		case "uptime":
			ri.UptimeSec = parseROSDuration(v)
		case "cpu":
			if f, ok := parseNum(v); ok {
				ri.CPU = int(f)
			}
		case "mem":
			if fs := strings.SplitN(v, "/", 2); len(fs) == 2 {
				free, _ := strconv.ParseFloat(fs[0], 64)
				total, _ := strconv.ParseFloat(fs[1], 64)
				if total > 0 {
					ri.Mem = int((total-free)/total*100 + 0.5)
				}
			}
		case "fw":
			if fs := strings.SplitN(v, "/", 2); len(fs) == 2 {
				ri.Firmware = fs[0]
				if fs[1] != fs[0] {
					ri.FwUpgrade = fs[1]
				}
			}
		case "conns":
			if f, ok := parseNum(v); ok && f >= 0 {
				ri.Conns = int(f)
			}
		case "latest":
			if v != "" && numRe.MatchString(v) {
				ri.Latest = strings.Fields(v)[0]
			}
		case "health":
			kv := strings.SplitN(v, "=", 2)
			if len(kv) != 2 {
				continue
			}
			name := kv[0]
			f, ok := parseNum(kv[1])
			if !ok {
				continue
			}
			switch {
			case strings.Contains(name, "temperature"):
				if ri.Temps == nil {
					ri.Temps = map[string]float64{}
				}
				ri.Temps[name] = f
				if f > ri.Temp && f < 150 {
					ri.Temp = f
				}
			case name == "voltage":
				ri.Voltage = f
			}
		}
	}
	if v := ri.Version; v != "" {
		// "7.16.1 (stable)" -> "7.16.1"
		ri.Version = strings.Fields(v)[0]
	}
}

var rosDurRe = regexp.MustCompile(`(\d+)([wdhms])`)

// parseROSDuration parses RouterOS times: "3w2d04:05:06", "1d2h3m4s", "04:05:06".
func parseROSDuration(s string) int64 {
	var total int64
	if i := strings.LastIndexAny(s, "wd"); i >= 0 && strings.Contains(s[i+1:], ":") {
		total += parseROSDuration(s[:i+1])
		s = s[i+1:]
	}
	if strings.Contains(s, ":") {
		p := strings.Split(s, ":")
		var mult int64 = 1
		for i := len(p) - 1; i >= 0; i-- {
			n, _ := strconv.ParseInt(strings.SplitN(p[i], ".", 2)[0], 10, 64)
			total += n * mult
			mult *= 60
		}
		return total
	}
	unit := map[string]int64{"w": 7 * 86400, "d": 86400, "h": 3600, "m": 60, "s": 1}
	for _, m := range rosDurRe.FindAllStringSubmatch(s, -1) {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		total += n * unit[m[2]]
	}
	return total
}

// kvLines parses "   key: value" output (Keenetic, RouterOS print).
func kvLines(s string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		i := strings.Index(l, ":")
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(l[:i])
		if k == "" || strings.Contains(k, " ") {
			continue
		}
		if _, dup := m[k]; !dup {
			m[k] = strings.TrimSpace(l[i+1:])
		}
	}
	return m
}

func parseKeenetic(ri *RouterInfo, ver, sys string) {
	v := kvLines(ver)
	ri.Model = v["model"]
	if ri.Model == "" {
		ri.Model = v["device"]
	}
	if v["hw_id"] != "" && ri.Model != "" {
		ri.Model += " (" + v["hw_id"] + ")"
	}
	ri.Version = v["title"]
	if ri.Version == "" {
		ri.Version = v["release"]
	}
	s := kvLines(sys)
	ri.Identity = s["hostname"]
	if f, ok := parseNum(s["cpuload"]); ok {
		ri.CPU = int(f)
	}
	total, _ := strconv.ParseFloat(s["memtotal"], 64)
	free, _ := strconv.ParseFloat(s["memfree"], 64)
	if total > 0 {
		used := total - free
		if b, err := strconv.ParseFloat(s["membuffers"], 64); err == nil {
			used -= b
		}
		if c, err := strconv.ParseFloat(s["memcache"], 64); err == nil {
			used -= c
		}
		ri.Mem = int(used/total*100 + 0.5)
	} else if fs := strings.SplitN(s["memory"], "/", 2); len(fs) == 2 {
		u, _ := strconv.ParseFloat(fs[0], 64)
		t, _ := strconv.ParseFloat(fs[1], 64)
		if t > 0 {
			ri.Mem = int(u/t*100 + 0.5)
		}
	}
	if f, ok := parseNum(s["uptime"]); ok {
		ri.UptimeSec = int64(f)
	}
}

// versionLess compares dotted versions ("7.12.1" < "7.16").
func versionLess(a, b string) bool {
	pa, pb := numRe.FindAllString(a, -1), numRe.FindAllString(b, -1)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y float64
		if i < len(pa) {
			x, _ = strconv.ParseFloat(strings.TrimPrefix(pa[i], "-"), 64)
		}
		if i < len(pb) {
			y, _ = strconv.ParseFloat(strings.TrimPrefix(pb[i], "-"), 64)
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// normalizeConfig drops lines that change on every export (timestamps,
// checksums) so that only real changes create a new version.
func normalizeConfig(s string) []string {
	var out []string
	for _, l := range strings.Split(cleanOutput(s), "\n") {
		l = strings.TrimRight(l, " \t")
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "# ") && strings.Contains(t, " by RouterOS") {
			continue // "# 2026-11-29 14:00:00 by RouterOS 7.16"
		}
		if strings.HasPrefix(t, "! $$$") {
			continue // Keenetic header: last change, checksum, user
		}
		out = append(out, l)
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	for len(out) > 0 && strings.TrimSpace(out[0]) == "" {
		out = out[1:]
	}
	return out
}

func hashLines(l []string) string {
	s := sha256.Sum256([]byte(strings.Join(l, "\n")))
	return hex.EncodeToString(s[:8])
}

func (a *App) readVersion(hostID, file string) ([]string, error) {
	if file != filepath.Base(file) || !strings.HasSuffix(file, ".txt") {
		return nil, errors.New("неверное имя файла")
	}
	b, err := os.ReadFile(filepath.Join(a.routerDir(hostID), file))
	if err != nil {
		return nil, err
	}
	return normalizeConfig(string(b)), nil
}

// runRouterJob runs one SSH session and applies the results.
func (a *App) runRouterJob(c *Client, h Host, hostKey string, doCfg bool) {
	ctx, cancel := context.WithTimeout(context.Background(), routerSessionTime+10*time.Second)
	res := fetchRouter(ctx, &h, hostKey, doCfg)
	cancel()
	now := time.Now()

	// save a new configuration version (outside the lock: file I/O)
	var newVer *CfgVersion
	var lastLines []string
	a.mu.RLock()
	var prev *CfgVersion
	if rs := a.routers[h.ID]; rs != nil && len(rs.Versions) > 0 {
		p := rs.Versions[len(rs.Versions)-1]
		prev = &p
	}
	a.mu.RUnlock()
	var saveErr error
	if doCfg && res.err == nil && res.cfgErr == nil {
		lines := normalizeConfig(res.config)
		hash := hashLines(lines)
		if prev == nil || prev.Hash != hash {
			if prev != nil {
				lastLines, _ = a.readVersion(h.ID, prev.File)
			}
			added, removed := len(lines), 0
			if prev != nil {
				added, removed = diffStats(diffLines(lastLines, lines))
			}
			dir := a.routerDir(h.ID)
			name := now.Format("20060102-150405") + ".txt"
			text := strings.Join(lines, "\r\n") + "\r\n"
			if saveErr = os.MkdirAll(dir, 0o700); saveErr == nil {
				saveErr = writeFileAtomic(filepath.Join(dir, name), []byte(text))
			}
			if saveErr == nil {
				newVer = &CfgVersion{File: name, At: now, Lines: len(lines), Size: len(text), Added: added, Removed: removed, Hash: hash}
			}
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	rs := a.routers[h.ID]
	if rs == nil {
		return
	}
	rs.busy = false
	cl := a.findClient(c.ID)
	if cl == nil {
		return
	}
	defer a.saveRoutersLocked()
	if res.hostKey != "" && rs.HostKey == "" {
		rs.HostKey = res.hostKey
		a.logLocked("info", c.ID, fmt.Sprintf("%s: %s — запомнен ключ SSH", cl.Name, h.Name), res.hostKey)
	}
	if res.err != nil {
		if rs.Info == nil {
			rs.Info = &RouterInfo{CPU: -1, Mem: -1}
		}
		rs.Info.Error, rs.Info.At = res.err.Error(), now
		rs.nextInfo = now.Add(routerRetry / 4)
		if doCfg {
			rs.BackupError = res.err.Error()
			rs.nextCfg = now.Add(routerRetry)
		}
		a.updateRouterStatusLocked(&h, rs)
		return
	}
	prevInfo := rs.Info
	info := res.info
	if info.Latest == "" && prevInfo != nil && prevInfo.Version == info.Version {
		info.Latest = prevInfo.Latest // checked once a day
	}
	rs.Info = info
	rs.nextInfo = now.Add(routerInfoEvery)
	if doCfg {
		rs.nextCfg = now.Add(routerCfgEvery)
		switch {
		case res.cfgErr != nil:
			rs.BackupError = "конфигурация: " + sshErrText(res.cfgErr)
			rs.nextCfg = now.Add(routerRetry)
		case saveErr != nil:
			rs.BackupError = "не удалось сохранить файл: " + saveErr.Error()
			rs.nextCfg = now.Add(routerRetry)
		default:
			rs.BackupError = ""
			rs.LastBackup = now
		}
	}
	if newVer != nil {
		rs.Versions = append(rs.Versions, *newVer)
		if prev != nil {
			msg := fmt.Sprintf("Добавлено строк: %d, удалено: %d. Сравнение — в карточке узла.", newVer.Added, newVer.Removed)
			a.raiseLocked(alertSpec{Key: "rcfg:" + h.ID + ":" + newVer.File, ClientID: c.ID, HostID: h.ID, Severity: "warning",
				Title: fmt.Sprintf("%s: изменена конфигурация %s", cl.Name, h.Name), Message: msg, OneShot: true})
		} else {
			a.logLocked("info", c.ID, fmt.Sprintf("%s: %s — сохранена первая копия конфигурации", cl.Name, h.Name), fmt.Sprintf("%d строк", newVer.Lines))
		}
		for len(rs.Versions) > routerKeep {
			os.Remove(filepath.Join(a.routerDir(h.ID), rs.Versions[0].File))
			rs.Versions = rs.Versions[1:]
		}
	}
	// reboot (when SNMP does not already watch the uptime)
	if !h.SNMP && prevInfo != nil && prevInfo.Error == "" && prevInfo.UptimeSec > 0 && info.UptimeSec > 0 &&
		info.UptimeSec+120 < prevInfo.UptimeSec+int64(now.Sub(prevInfo.At).Seconds()) && info.UptimeSec < prevInfo.UptimeSec {
		a.raiseLocked(alertSpec{Key: "rcfg:" + h.ID + ":reboot:" + strconv.FormatInt(now.Unix(), 10), ClientID: c.ID, HostID: h.ID, Severity: "warning",
			Title:   fmt.Sprintf("%s: %s перезагрузился", cl.Name, h.Name),
			Message: fmt.Sprintf("Время работы: %s (было %s). Возможно, пропадало питание.", humanDuration(time.Duration(info.UptimeSec)*time.Second), humanDuration(time.Duration(prevInfo.UptimeSec)*time.Second)),
			OneShot: true})
	}
	// temperature
	tmax := float64(h.TempMax)
	if tmax <= 0 {
		tmax = defaultTempMax
	}
	key := "rtemp:" + h.ID
	if info.Temp >= tmax {
		a.raiseLocked(alertSpec{Key: key, ClientID: c.ID, HostID: h.ID, Severity: "warning",
			Title:   fmt.Sprintf("%s: перегрев %s — %.0f °C", cl.Name, h.Name, info.Temp),
			Message: fmt.Sprintf("Температура %.0f °C при пороге %.0f °C. Проверьте вентиляцию шкафа и кондиционер.", info.Temp, tmax)})
	} else if info.Temp > 0 && info.Temp < tmax-3 {
		a.resolveLocked(key, fmt.Sprintf("%s: температура %s в норме (%.0f °C)", cl.Name, h.Name, info.Temp), false)
	}
	if info.Temp > 0 {
		a.history.Add("rtemp:"+h.ID, now, info.Temp)
	}
	// load and connections far above the usual level (threats.go)
	if info.Error == "" {
		a.routerAnomaliesLocked(cl, &h, info, a.data.Settings, now)
	}
	// firmware update
	if info.UpdateAvail() && rs.NotifiedVer != info.Latest {
		rs.NotifiedVer = info.Latest
		a.logLocked("info", c.ID, fmt.Sprintf("%s: для %s доступно обновление %s", cl.Name, h.Name, info.Latest), "Установлена версия "+info.Version)
	}
	a.updateRouterStatusLocked(&h, rs)
}

// updateRouterStatusLocked publishes the router summary in the host status.
func (a *App) updateRouterStatusLocked(h *Host, rs *RouterState) {
	st := a.status[h.ID]
	if st == nil {
		return
	}
	st.Router = routerSummary(h, rs)
}

func routerSummary(h *Host, rs *RouterState) *RouterInfo {
	ri := &RouterInfo{CPU: -1, Mem: -1}
	if rs.Info != nil {
		*ri = *rs.Info
	}
	ri.LastBackup, ri.BackupError, ri.Versions, ri.Busy = rs.LastBackup, rs.BackupError, len(rs.Versions), rs.busy
	if n := len(rs.Versions); n > 1 {
		ri.LastChange = rs.Versions[n-1].At
	}
	ri.TempMax = h.TempMax
	if ri.TempMax <= 0 {
		ri.TempMax = defaultTempMax
	}
	ri.Update = ri.UpdateAvail()
	return ri
}

// ---------------------------------------------------------------- API

type routerView struct {
	Info     *RouterInfo  `json:"info"`
	Versions []CfgVersion `json:"versions"` // newest first
	HostKey  string       `json:"hostKey,omitempty"`
	Update   bool         `json:"update"`
}

// apiRouterCfg: GET router/<host>, POST router/<host>/backup|resetkey,
// GET router/<host>/file/<name>, GET router/<host>/diff?a=&b=,
// POST router/test (host settings from the editor).
func (a *App) apiRouterCfg(w http.ResponseWriter, r *http.Request, seg []string) {
	if len(seg) == 2 && seg[1] == "test" && r.Method == "POST" {
		a.apiRouterTest(w, r)
		return
	}
	id := seg[1]
	a.mu.Lock()
	_, h := a.findHostLocked(id)
	rs := a.routers[id]
	if h == nil {
		a.mu.Unlock()
		writeErr(w, 404, "узел не найден")
		return
	}
	hc := *h
	if rs == nil {
		rs = &RouterState{}
		if h.Cfg {
			a.routers[id] = rs
		}
	}
	action := ""
	if len(seg) >= 3 {
		action = seg[2]
	}
	switch {
	case action == "" && r.Method == "GET":
		v := routerView{Info: routerSummary(&hc, rs), HostKey: rs.HostKey, Versions: []CfgVersion{}}
		for i := len(rs.Versions) - 1; i >= 0; i-- {
			v.Versions = append(v.Versions, rs.Versions[i])
		}
		v.Update = v.Info.UpdateAvail()
		a.mu.Unlock()
		writeJSON(w, v)
	case action == "backup" && r.Method == "POST":
		if !hc.Cfg {
			a.mu.Unlock()
			writeErr(w, 400, "резервное копирование для узла выключено")
			return
		}
		rs.nextCfg, rs.nextInfo = time.Time{}, time.Time{}
		a.mu.Unlock()
		a.wake()
		writeJSON(w, map[string]bool{"ok": true})
	case action == "resetkey" && r.Method == "POST":
		old := rs.HostKey
		rs.HostKey = ""
		rs.nextInfo = time.Time{}
		if c, _ := a.findHostLocked(id); c != nil && old != "" {
			a.logLocked("warning", c.ID, fmt.Sprintf("%s: %s — ключ SSH сброшен", c.Name, hc.Name), "Прежний ключ: "+old)
		}
		a.saveRoutersLocked()
		a.mu.Unlock()
		writeJSON(w, map[string]bool{"ok": true})
	case action == "file" && len(seg) == 4 && r.Method == "GET":
		var ver *CfgVersion
		for i := range rs.Versions {
			if rs.Versions[i].File == seg[3] {
				v := rs.Versions[i]
				ver = &v
			}
		}
		cname := ""
		if c, _ := a.findHostLocked(id); c != nil {
			cname = c.Name
		}
		a.mu.Unlock()
		if ver == nil {
			writeErr(w, 404, "версия не найдена")
			return
		}
		b, err := os.ReadFile(filepath.Join(a.routerDir(id), ver.File))
		if err != nil {
			writeErr(w, 404, err.Error())
			return
		}
		ext := ".txt"
		if hc.CfgType == "" || hc.CfgType == "mikrotik" {
			ext = ".rsc"
		}
		fname := safeFileName(cname+" - "+hc.Name) + " " + ver.At.Format("2006-01-02 1504") + ext
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\"config"+ext+"\"; filename*=UTF-8''"+urlPathEscape(fname))
		w.Write(b)
	case action == "diff" && r.Method == "GET":
		vers := append([]CfgVersion(nil), rs.Versions...)
		a.mu.Unlock()
		q := r.URL.Query()
		bi := len(vers) - 1
		for i, v := range vers {
			if v.File == q.Get("b") {
				bi = i
			}
		}
		if bi < 0 {
			writeErr(w, 404, "нет сохранённых версий")
			return
		}
		ai := bi - 1
		for i, v := range vers {
			if v.File == q.Get("a") {
				ai = i
			}
		}
		var al, bl []string
		var err error
		if ai >= 0 {
			if al, err = a.readVersion(id, vers[ai].File); err != nil {
				writeErr(w, 404, err.Error())
				return
			}
		}
		if bl, err = a.readVersion(id, vers[bi].File); err != nil {
			writeErr(w, 404, err.Error())
			return
		}
		d := diffLines(al, bl)
		add, rem := diffStats(d)
		out := map[string]interface{}{"b": vers[bi], "added": add, "removed": rem, "hunks": diffHunks(d, 3)}
		if ai >= 0 {
			out["a"] = vers[ai]
		}
		if len(out["hunks"].([]DiffHunk)) == 0 {
			out["hunks"] = []DiffHunk{}
		}
		writeJSON(w, out)
	default:
		a.mu.Unlock()
		writeErr(w, 404, "not found")
	}
}

// apiRouterTest connects with the settings from the editor (not saved yet).
func (a *App) apiRouterTest(w http.ResponseWriter, r *http.Request) {
	var h Host
	if err := readJSON(r, &h); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	key := ""
	a.mu.RLock()
	if h.ID != "" {
		if _, old := a.findHostLocked(h.ID); old != nil && h.Password == "" {
			h.Password = old.Password
		}
		if rs := a.routers[h.ID]; rs != nil {
			key = rs.HostKey
		}
	}
	a.mu.RUnlock()
	ctx, cancel := context.WithTimeout(r.Context(), routerSessionTime)
	defer cancel()
	res := fetchRouter(ctx, &h, key, false)
	if res.err != nil {
		writeErr(w, 400, res.err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"info": res.info, "hostKey": res.hostKey})
}

func safeFileName(s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(`<>:"/\|?*`, r) || r < 32 {
			return '_'
		}
		return r
	}, s)
}

func urlPathEscape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
