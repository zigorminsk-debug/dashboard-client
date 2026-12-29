package agent

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Behaviour of the server and signs of malware (agents 1.0.33+).
//
// Every threatEvery the OS part (threat_windows.go) lists the processes
// (path, command line, CPU time), the TCP connections, the counters of the
// network adapters and the new process-creation events (Security 4688,
// Sysmon 1), Defender tamper events and stopped services. This file turns
// two such snapshots into:
//   - report.Activity: CPU of every process over the interval, outgoing
//     traffic and packets, connections, distinct remote addresses — the
//     Zentrix CSL server builds per-hour baselines from it and reports
//     sustained deviations (admin/threats.go);
//   - report.ThreatFinding: what the rules below recognise directly —
//     cryptominers (names, pool ports, stratum, sustained CPU of an unknown
//     program), ransomware preparation (deleting shadow copies and backups,
//     disabling recovery), credential theft, Defender tampering, scanning
//     and floods (DDoS bots, worms, spam bots), system process names run from
//     a wrong folder.

const (
	threatEvery      = 5 * time.Minute
	threatEventsKeep = 24 * time.Hour
	hotCPUPct        = 40.0 // % of all cores
	hotIntervals     = 3    // ≈ 15 minutes in a row
	threatSeenCap    = 5000
	newProcAge       = 24 * time.Hour
)

type rawProc struct {
	PID, PPID int
	Name      string
	Path      string
	Cmd       string
	CPUSec    float64
	MemMB     float64
	Start     time.Time
}

type rawConn struct {
	PID        int
	State      string // est | syn
	LocalPort  int
	RemoteIP   string
	RemotePort int
}

type rawCmd struct {
	Time   time.Time
	PID    int
	PPID   int
	Proc   string // image path
	Cmd    string
	User   string
	Parent string
	Src    string // 4688 | sysmon | live
}

type rawEvent struct {
	Time   time.Time
	ID     int
	Detail string
}

type threatRaw struct {
	At        time.Time
	NumCPU    int
	Procs     []rawProc
	Conns     []rawConn
	Listen    map[int]map[int]bool // pid -> listening ports
	ConnTotal int
	NetOK     bool
	BytesOut  uint64
	BytesIn   uint64
	PktOut    uint64
	PktIn     uint64
	Cmds      []rawCmd
	Defender  []rawEvent
	Stops     []rawEvent // Detail = service name
	// 1.0.127: снимок автозагрузки — база для поиска новых записей (persist)
	Autoruns   map[string]string // ключ записи → её значение
	AutorunsOK bool              // скрипт перечислил её полностью (маркер ok=1)
	Errors     []string
	// audit settings (read once an hour)
	AuditKnown   bool
	ProcAudit    bool
	CmdLineAudit bool
	Sysmon       bool
	// Scheduled-task inventory (1.0.132): TasksOK = the collector reported a
	// complete inventory this round (possibly empty); Tasks = the inventory.
	// TasksErr (1.0.173, 41/2): both collection paths failed (cmdlet and COM
	// Schedule.Service) — the text travels to the server (reason=tasks-error
	// instead of a silent no-inventory).
	Tasks    []report.SecTask
	TasksOK  bool
	TasksErr string
}

// parseThreat parses the output of psThreat (see threat_windows.go).
func parseThreat(out string, at time.Time) *threatRaw {
	r := &threatRaw{At: at, Listen: map[int]map[int]bool{}}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		f := strings.Split(line, "\t")
		if len(f) == 0 || f[0] == "" {
			continue
		}
		kv := func() map[string]string {
			m := map[string]string{}
			for _, p := range f[1:] {
				if i := strings.IndexByte(p, '='); i > 0 {
					m[p[:i]] = strings.TrimSpace(p[i+1:])
				}
			}
			return m
		}
		pt := func(s string) time.Time {
			t, _ := time.Parse(time.RFC3339Nano, s)
			return t.UTC()
		}
		switch f[0] {
		case "NCPU":
			r.NumCPU = int(inum(kv()["n"]))
		case "TASK":
			// действие задачи планировщика (1.0.129) — запуск скрипта по расписанию
			m := kv()
			if ex := m["exec"]; ex != "" {
				r.Cmds = append(r.Cmds, rawCmd{Time: at, Proc: ex, Cmd: strings.TrimSpace(ex + " " + m["args"]), Parent: m["task"], Src: "task"})
			}
		case "TINV":
			// инвентарь задания планировщика (1.0.132): одна строка — одно
			// действие задачи; задание попадает и в инвентарь, и в поток
			// действий (scriptEvent проверяет скрипт, как раньше TASK).
			m := kv()
			path := m["path"]
			if path == "" {
				continue
			}
			if ex := m["exec"]; ex != "" {
				r.Cmds = append(r.Cmds, rawCmd{Time: at, Proc: ex, Cmd: strings.TrimSpace(ex + " " + m["args"]), Parent: path, Src: "task"})
			}
			r.Tasks = append(r.Tasks, report.SecTask{
				Path: path, User: m["user"], Run: m["run"], State: m["state"],
				Exec: m["exec"], Args: m["args"], Dir: m["dir"],
				Last: m["last"], Next: m["next"], Result: m["result"], Src: "windows",
			})
		case "TINVK":
			// маркер: инвентарь собран полностью (даже если заданий нет)
			r.TasksOK = true
		case "TINF":
			// маркер (41/2): инвентарь собрать не удалось — текст ошибки
			// уходит на сервер: report.Sec.TasksErr → reason=tasks-error
			r.TasksErr = kv()["e"]
		case "P":
			m := kv()
			cpu, _ := strconv.ParseFloat(m["cpu"], 64)
			mem, _ := strconv.ParseFloat(m["mem"], 64)
			p := rawProc{PID: int(inum(m["pid"])), PPID: int(inum(m["ppid"])), Name: m["name"], Path: m["path"], Cmd: m["cmd"], CPUSec: cpu, MemMB: mem, Start: pt(m["start"])}
			if p.Name != "" {
				r.Procs = append(r.Procs, p)
			}
		case "L":
			if len(f) >= 3 {
				pid, port := int(inum(f[1])), int(inum(f[2]))
				if r.Listen[pid] == nil {
					r.Listen[pid] = map[int]bool{}
				}
				r.Listen[pid][port] = true
			}
		case "C":
			if len(f) >= 6 {
				st := connState(f[2])
				if st == "" {
					continue
				}
				r.Conns = append(r.Conns, rawConn{PID: int(inum(f[1])), State: st, LocalPort: int(inum(f[3])), RemoteIP: cleanIP(f[4]), RemotePort: int(inum(f[5]))})
			}
		case "NS": // netstat -ano (Windows 2008 R2 without Get-NetTCPConnection)
			if len(f) < 2 {
				continue
			}
			fs := strings.Fields(f[1])
			if len(fs) < 5 || !strings.EqualFold(fs[0], "TCP") {
				continue
			}
			pid := int(inum(fs[len(fs)-1]))
			st := strings.ToUpper(fs[3])
			_, lp := splitHostPortLoose(fs[1])
			if st == "LISTENING" || st == "ПРОСЛУШИВАНИЕ" {
				if r.Listen[pid] == nil {
					r.Listen[pid] = map[int]bool{}
				}
				r.Listen[pid][lp] = true
				continue
			}
			s := connState(st)
			if s == "" {
				continue
			}
			rip, rp := splitHostPortLoose(fs[2])
			if rip == "" || isLoopbackIP(rip) {
				continue
			}
			r.Conns = append(r.Conns, rawConn{PID: pid, State: s, LocalPort: lp, RemoteIP: rip, RemotePort: rp})
		case "CT":
			r.ConnTotal = int(inum(kv()["n"]))
		case "NET":
			m := kv()
			r.BytesOut, r.BytesIn = unum(m["bs"]), unum(m["br"])
			r.PktOut, r.PktIn = unum(m["ps"]), unum(m["pr"])
			r.NetOK = r.BytesOut+r.BytesIn > 0
		case "AR":
			m := kv()
			if m["ok"] == "1" {
				r.AutorunsOK = true
			} else if m["k"] != "" {
				if r.Autoruns == nil {
					r.Autoruns = make(map[string]string)
				}
				r.Autoruns[m["k"]] = m["v"]
			}
		case "CMD":
			m := kv()
			r.Cmds = append(r.Cmds, rawCmd{Time: pt(m["t"]), PID: int(inum(m["pid"])), PPID: int(inum(m["ppid"])), Proc: m["proc"], Cmd: m["cmd"], User: m["user"], Parent: m["parent"], Src: m["src"]})
		case "DEF":
			m := kv()
			r.Defender = append(r.Defender, rawEvent{Time: pt(m["t"]), ID: int(inum(m["id"])), Detail: m["detail"]})
		case "STOP":
			m := kv()
			if m["name"] != "" {
				r.Stops = append(r.Stops, rawEvent{Time: pt(m["t"]), ID: 7036, Detail: m["name"]})
			}
		case "AUDP":
			m := kv()
			r.AuditKnown, r.ProcAudit, r.CmdLineAudit, r.Sysmon = true, inum(m["any"]) > 0, inum(m["cmd"]) > 0, inum(m["sysmon"]) > 0
		case "ERR":
			if msg := kv()["msg"]; msg != "" && len(r.Errors) < 5 {
				r.Errors = append(r.Errors, msg)
			}
		}
	}
	if len(r.Conns) > r.ConnTotal {
		r.ConnTotal = len(r.Conns)
	}
	return r
}

func connState(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "ESTABLISHED", "УСТАНОВЛЕНО":
		return "est"
	case "SYNSENT", "SYN_SENT":
		return "syn"
	}
	return ""
}

// unum parses a non-negative integer, also "1234.0" and "1,234" forms.
func unum(s string) uint64 {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, ".,"); i >= 0 {
		s = s[:i]
	}
	n, _ := strconv.ParseUint(s, 10, 64)
	return n
}

func cleanIP(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "::ffff:")
	return s
}

// splitHostPortLoose parses netstat addresses: 1.2.3.4:80, [::1]:80.
func splitHostPortLoose(s string) (string, int) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return s, 0
	}
	h := strings.Trim(s[:i], "[]")
	p, _ := strconv.Atoi(s[i+1:])
	return cleanIP(h), p
}

func isLoopbackIP(s string) bool {
	ip := net.ParseIP(s)
	return ip == nil || ip.IsLoopback() || ip.IsUnspecified()
}

func isPublicIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && !isLocalIP(s) && !ip.IsUnspecified() && !ip.IsMulticast()
}

// ---------------------------------------------------------------- rules

var (
	// known cryptominer programs
	minerNameRe = regexp.MustCompile(`(?i)^(xmrig[\w-]*|xmr-stak[\w-]*|xmrstak|nicehash\w*|nheqminer|ethminer|cgminer|bfgminer|cpuminer[\w-]*|minerd|t-rex|phoenixminer|lolminer|nbminer|gminer|miniz|teamredminer|srbminer[\w-]*|claymore\w*|ccminer\w*|nanominer|wildrig\w*|xmrminer|minergate\w*|bminer|ethdcrminer64|kawpowminer|rigel|onezerominer|bzminer)(\.exe)?$`)
	// command lines of miners: pool protocol, typical options and pools
	minerCmdRe = regexp.MustCompile(`(?i)(stratum\+(tcp|ssl|tls)://|--donate-level|--cpu-priority|--randomx|\brandomx\b|cryptonight|--algo[= ]+(rx|cn|kawpow|ethash|etchash|autolykos|ghostrider)|` +
		`\b(minexmr|supportxmr|moneroocean|hashvault|nanopool|2miners|f2pool|c3pool|herominers|unmineable|nicehash|xmrpool|minergate|viabtc|antpool|ethermine|flypool|miningocean|zergpool|zpool)\.)`)
	minerPoolPorts = map[int]bool{3333: true, 3334: true, 4444: true, 5555: true, 7777: true, 9000: false, 10128: true, 10343: true, 14433: true, 14444: true, 20535: true, 20580: true, 45560: true, 45700: true}

	// ports a worm or a scanner goes through the network on
	scanPorts  = map[int]string{22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "MS SQL", 3306: "MySQL", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 6379: "Redis"}
	mailProcRe = regexp.MustCompile(`(?i)(edgetransport|msexchange|smtp|hmailserver|mailenable|mdaemon|kerio|communigate|zimbra|exim|postfix|sendmail|mercury|axigen|icewarp|surgemail|xmail|courier|1cv8|outlook)`)
	// system processes and their folder
	sysProcNames   = map[string]bool{"svchost.exe": true, "lsass.exe": true, "csrss.exe": true, "winlogon.exe": true, "services.exe": true, "smss.exe": true, "wininit.exe": true, "spoolsv.exe": true, "taskhostw.exe": true, "taskhost.exe": true, "dllhost.exe": true, "conhost.exe": true, "lsm.exe": true, "rundll32.exe": true, "ctfmon.exe": true, "dwm.exe": true, "sihost.exe": true, "wmiprvse.exe": true, "searchindexer.exe": true, "runtimebroker.exe": true, "lsaiso.exe": true}
	sysTyposquatRe = regexp.MustCompile(`(?i)^(svch0st|scvhost|svchosts|svhost|svchost32|svchostt|svcchost|lsas|lsasss|isass|lssas|csrsss|cssrs|csrrs|winlogin|winlogon32|expl0rer|explorer32|spoolsvc|smsss|servises|taskhosts|dllhst)\.exe$`)

	// commands that are not run by people in normal work
	b64TokenRe = regexp.MustCompile(`(?i)\s-(e|ec|en|enc|enco|encod|encode|encodedcommand)\s+["']?([a-z0-9+/=]{40,})`)
)

// A backup script deletes the one shadow copy it created — by its ID
// (vssadmin delete shadows /shadow={…}, wmic shadowcopy where "ID='{…}'"
// delete, diskshadow delete shadows id {…}, Win32_ShadowCopy with a filter
// by ID); ransomware deletes all copies (/all, /for=, /oldest, no filter).
var (
	shadowOwnRe = regexp.MustCompile(`(?i)(/shadow\s*=\s*["']?\{?[0-9a-f]{8}-[0-9a-f-]{27}|\bid\s*=\s*["']*\{?[0-9a-f]{8}-[0-9a-f-]{27}|\bdelete\s+shadows\s+id\s+\{?[0-9a-f]{8}-[0-9a-f-]{27}|\.id\s+-eq\s+["']\{?[0-9a-f]{8}-[0-9a-f-]{27})`)
	shadowAllRe = regexp.MustCompile(`(?i)(/all\b|/oldest\b|\bdelete\s+shadows\s+(all|volume|oldest)\b|resize\s+shadowstorage)`)
)

type cmdRule struct {
	id, kind, sev, title string
	re                   *regexp.Regexp
}

var cmdRules = []cmdRule{
	{"shadow-delete", "ransomware", "critical", "удаление теневых копий (vssadmin)", regexp.MustCompile(`(?i)vssadmin(\.exe)?["']?\s.*\b(delete\s+shadows|resize\s+shadowstorage)`)},
	{"shadow-wmic", "ransomware", "critical", "удаление теневых копий (wmic)", regexp.MustCompile(`(?i)wmic(\.exe)?["']?\s.*shadowcopy\s.*delete`)},
	{"shadow-ps", "ransomware", "critical", "удаление теневых копий (PowerShell)", regexp.MustCompile(`(?i)win32_shadowcopy.*(\.delete\(|remove-(wmiobject|ciminstance)|\bdelete\b)|(remove-(wmiobject|ciminstance)|\bdelete\b).*win32_shadowcopy`)},
	{"shadow-diskshadow", "ransomware", "critical", "удаление теневых копий (diskshadow)", regexp.MustCompile(`(?i)diskshadow.*delete\s+shadows`)},
	{"recovery-off", "ransomware", "critical", "отключение восстановления Windows (bcdedit)", regexp.MustCompile(`(?i)bcdedit(\.exe)?["']?\s.*(recoveryenabled\s+(no|off|0)|bootstatuspolicy\s+ignoreallfailures)`)},
	{"backup-delete", "ransomware", "critical", "удаление резервных копий Windows (wbadmin)", regexp.MustCompile(`(?i)wbadmin(\.exe)?["']?\s.*delete\s+(catalog|backup|systemstatebackup)`)},
	{"usn-delete", "ransomware", "critical", "удаление журнала изменений файлов (fsutil)", regexp.MustCompile(`(?i)fsutil(\.exe)?["']?\s.*usn\s+deletejournal`)},
	{"wipe-free", "ransomware", "warning", "затирание свободного места (cipher /w)", regexp.MustCompile(`(?i)cipher(\.exe)?["']?\s.*/w:`)},
	{"cred-lsass", "credential", "critical", "снятие дампа памяти LSASS (кража паролей)", regexp.MustCompile(`(?i)(procdump\w*(\.exe)?["']?\s.*\blsass|comsvcs(\.dll)?["']?\s*,?\s*#?(minidump|24)\b|\bsqldumper(\.exe)?["']?\s.*0x0*1100)`)},
	{"cred-tool", "credential", "critical", "инструмент кражи паролей (mimikatz)", regexp.MustCompile(`(?i)(mimikatz|sekurlsa::|lsadump::|kerberos::(golden|ptt)|privilege::debug|invoke-mimikatz|dcsync)`)},
	{"cred-ntds", "credential", "critical", "копирование базы паролей домена (ntds.dit)", regexp.MustCompile(`(?i)(ntdsutil(\.exe)?["']?\s.*\bifm\b|\\windows\\ntds\\ntds\.dit)`)},
	{"cred-hive", "credential", "critical", "копирование базы паролей (reg save SAM/SECURITY)", regexp.MustCompile(`(?i)reg(\.exe)?["']?\s+save\s+["']?hklm\\(sam|security)\b`)},
	{"log-clear", "tamper", "warning", "очистка журнала событий (wevtutil)", regexp.MustCompile(`(?i)wevtutil(\.exe)?["']?\s+(cl|clear-log)\s`)},
	{"av-off", "tamper", "warning", "отключение защиты Microsoft Defender", regexp.MustCompile(`(?i)(set-mppreference.*-disable(realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|blockatfirstseen|intrusionpreventionsystem)\s+(\$true|1)|reg(\.exe)?["']?\s+add\s.*windows defender.*disable(antispyware|realtimemonitoring)|sc(\.exe)?["']?\s+(config|stop|delete)\s+["']?(windefend|sense|wdnissvc|wdboot|wdfilter)\b)`)},
	{"av-exclusion", "tamper", "warning", "добавлено исключение Microsoft Defender", regexp.MustCompile(`(?i)add-mppreference.*-exclusion(path|process|extension)`)},
	{"fw-off", "tamper", "warning", "отключение брандмауэра Windows", regexp.MustCompile(`(?i)netsh(\.exe)?["']?\s+(advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(mode=)?disable)`)},
	{"dl-exec", "lolbin", "warning", "загрузка и запуск кода из интернета", regexp.MustCompile(`(?i)((iex|invoke-expression)\b.*(downloadstring|downloaddata|invoke-webrequest|\biwr\b|net\.webclient|invoke-restmethod|\birm\b)|(downloadstring|downloaddata)\s*\(.*\|\s*(iex|invoke-expression))`)},
	{"certutil-dl", "lolbin", "warning", "загрузка файла через certutil", regexp.MustCompile(`(?i)certutil(\.exe)?["']?\s.*-(urlcache|verifyctl).*\bhttps?://`)},
	{"bits-dl", "lolbin", "warning", "загрузка файла через bitsadmin", regexp.MustCompile(`(?i)bitsadmin(\.exe)?["']?\s.*/transfer\s.*\bhttps?://`)},
	{"mshta", "lolbin", "warning", "запуск сценария через mshta", regexp.MustCompile(`(?i)mshta(\.exe)?["']?\s+["']?(https?://|javascript:|vbscript:)`)},
	{"regsvr32", "lolbin", "warning", "запуск сценария через regsvr32 (Squiblydoo)", regexp.MustCompile(`(?i)regsvr32(\.exe)?["']?\s.*/i:\s*["']?https?://`)},
	{"rundll32-js", "lolbin", "warning", "запуск сценария через rundll32", regexp.MustCompile(`(?i)rundll32(\.exe)?["']?\s.*javascript:`)},
	{"miner-cmd", "miner", "critical", "запуск майнера криптовалюты", minerCmdRe},
}

// decodeEncoded returns the decoded text of powershell -EncodedCommand.
func decodeEncoded(cmd string) string {
	m := b64TokenRe.FindStringSubmatch(" " + cmd)
	if m == nil || !strings.Contains(strings.ToLower(cmd), "powershell") && !strings.Contains(strings.ToLower(cmd), "pwsh") {
		return ""
	}
	tok := strings.TrimRight(m[2], "=")
	tok = tok[:len(tok)-len(tok)%4] // the command line may be cut
	b, err := base64.StdEncoding.DecodeString(tok)
	if err != nil || len(b) < 2 {
		return ""
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

// 1.0.127: раннее обнаружение эксплойтов — контекст запуска, а не содержимое
// команды. matchCmd смотрит, ЧТО запущено; здесь — КТО запустил: цепочка
// «открыл документ/страницу → шелл» работает даже без kw-слов в самой команде
// (типичный офисный эксплойт: winword.exe → powershell.exe).
var exploitDocs = map[string]bool{ // офис и PDF: открыл документ
	"winword.exe": true, "excel.exe": true, "powerpnt.exe": true,
	"msaccess.exe": true, "outlook.exe": true, "onenote.exe": true,
	"visio.exe": true, "publisher.exe": true,
	"acrord32.exe": true, "acrobat.exe": true,
}
var exploitWeb = map[string]bool{ // браузеры и почтовые клиенты: открыл страницу/письмо
	"msedge.exe": true, "chrome.exe": true, "firefox.exe": true,
	"iexplore.exe": true, "opera.exe": true, "brave.exe": true,
	"thunderbird.exe": true,
}

// exploitShell: чем эксплойт добивает систему (LOLBins). Функция, а не
// глобальная map: Go 1.20 (сборка для старых Windows) глобальные map не
// выбрасывает, и в лёгкой версии агента (без монитора угроз) оставались бы
// строки вроде имён установщиков (1.0.293).
func exploitShell(name string) bool {
	switch name {
	case "powershell.exe", "pwsh.exe",
		"cmd.exe", "wscript.exe", "cscript.exe",
		"mshta.exe", "rundll32.exe", "regsvr32.exe",
		"wmic.exe", "certutil.exe", "bitsadmin.exe",
		"msiexec.exe", "msbuild.exe", "installutil.exe",
		"regasm.exe", "regsvcs.exe", "csi.exe",
		"hh.exe", "verclsid.exe":
		return true
	}
	return false
}

// exploitRule: ребёнок-шелл, запущенный из документа или браузера. critical для
// документов (так работают эксплойты Office/PDF), warning — для браузера.
func exploitRule(c rawCmd, parent string) *cmdRule {
	child := strings.ToLower(filepath.Base(winBase(c.Proc)))
	if parent == "" || !exploitShell(child) {
		return nil
	}
	sev := ""
	switch {
	case exploitDocs[parent]:
		sev = "critical"
	case exploitWeb[parent]:
		sev = "warning"
	default:
		return nil
	}
	return &cmdRule{"exploit", "exploit", sev, "эксплойт: " + parent + " запустил " + child, nil}
}

// parentBase: имя родителя — из события (ParentImage / ParentProcessName) или
// по PPID из списка живых процессов: у живых процессов Parent пустой, а событие
// есть не всегда (4688/Sysmon включены не везде, см. collect).
func parentBase(c rawCmd, procs map[int]string) string {
	if c.Parent != "" {
		return strings.ToLower(filepath.Base(winBase(c.Parent)))
	}
	if c.PPID != 0 {
		if n, ok := procs[c.PPID]; ok {
			return strings.ToLower(filepath.Base(winBase(n)))
		}
	}
	return ""
}

// 1.0.128: контроль исполнения скриптов — какой файл-скрипт (.ps1, .bat,
// .vbs …) запущен, кто запустил и чему равен хеш содержимого. Правила ниже
// отделяют ЗАПУСК скрипта от чтения/копирования и от -Command (там путь —
// текст команды, а не исполняемый файл).
var (
	scriptExt      = `(?:ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta)`
	scriptQuotedRe = regexp.MustCompile(`(?i)"([^"\r\n]+\.` + scriptExt + `)(?:"|$)`)
	scriptAbsRe    = regexp.MustCompile(`(?i)((?:[a-z]:\\|\\\\)[^\s"']+\.` + scriptExt + `)(?:$|[\s"')\]])`)
	scriptFileArg  = regexp.MustCompile(`(?i)(?:^|\s)-(?:file|f)\s+"?([^\s"]+\.(?:ps1|psm1))"?(?:\s|$)`)
	psTextArgRe    = regexp.MustCompile(`(?i)(?:^|\s)-(?:command|encodedcommand|enc|e|c)\s`)
	cmdFileOpRe    = regexp.MustCompile(`(?i)(?:^|/c\s+|/k\s+|&&\s*|&\s*|call\s+)(?:""\s*)?(copy|move|ren|rename|del|erase|type|more|echo|mkdir|md|rd|rmdir|attrib|icacls|takeown|xcopy|robocopy|find|sort|comp)\b`)
	cmdRelScriptRe = regexp.MustCompile(`(?i)(?:^|/c\s+|/k\s+|call\s+)(?:"")?([a-z_][\w.-]*\.(?:bat|cmd|ps1))(?:$|[\s"'])`)
	// linuxAbsRe (1.0.129): абсолютный путь скрипта в команде cron/systemd
	linuxAbsRe = regexp.MustCompile(`(?:^|[\s=])((?:/|\./)[\w./~+-]+\.(?:sh|bash|py|pl|rb))(?:\s|;|&|$)`)
)

// scriptExecPath: the script file a command executes, or "" when the command
// does not run a script file (reading, copying, -Command text…).
func scriptExecPath(proc, cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ""
	}
	base := strings.ToLower(filepath.Base(winBase(proc)))
	switch base {
	case "cmd.exe", "cmd":
		if cmdFileOpRe.MatchString(cmd) {
			return "" // copy/move/type … a.ps1 — файлоперация, не запуск
		}
	case "powershell.exe", "pwsh.exe", "powershell", "pwsh":
		// -Command/-Enc выполняют ТЕКСТ: путь внутри — не запуск файла
		if psTextArgRe.MatchString(cmd) {
			return ""
		}
		if m := scriptFileArg.FindStringSubmatch(cmd); m != nil {
			return m[1]
		}
	case "wscript.exe", "cscript.exe", "mshta.exe", "hh.exe", "rundll32.exe", "regsvr32.exe",
		"wscript", "cscript", "mshta", "hh", "rundll32", "regsvr32":
		// хосты скриптов: аргумент — и есть файл
	case "sh", "bash", "dash", "zsh", "python", "python3", "perl", "ruby":
		// linux-интерпретаторы: путь в команде — запуск (см. linuxAbsRe)
	default:
		return "" // не интерпретатор: путь в командной строке — не запуск скрипта
	}
	if m := scriptQuotedRe.FindStringSubmatch(cmd); m != nil {
		return m[1]
	}
	if m := scriptAbsRe.FindStringSubmatch(cmd); m != nil {
		return m[1]
	}
	if m := linuxAbsRe.FindStringSubmatch(cmd); m != nil {
		return m[1]
	}
	if base == "cmd.exe" || base == "cmd" {
		if m := cmdRelScriptRe.FindStringSubmatch(cmd); m != nil {
			return m[1] // cmd /c backup.bat — относительное имя
		}
	}
	return ""
}

// hashScriptFile: sha256 of the script content; "" when it cannot be read
// (a network path, a missing file, more than 1 MB).
func hashScriptFile(path string) string {
	p := strings.TrimSpace(path)
	if p == "" || strings.HasPrefix(p, `\\`) { // UNC-шный сетевой путь не читаем
		return ""
	}
	fi, err := os.Stat(p)
	if err != nil || fi.IsDir() || fi.Size() > 1<<20 {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// scriptEvent: a script file was executed (kind=script, 1.0.128). The key
// pins the content hash — a changed file at the same path is a new finding.
func (t *threatMonitor) scriptEvent(c rawCmd, parent string, now time.Time) {
	sp := scriptExecPath(c.Proc, c.Cmd)
	if sp == "" {
		return
	}
	t.scriptFinding(sp, c, parent, now)
}

// ownTempScript: наш собственный временный скрипт — не тревога. runPowerShell
// и psAs при длинном скрипте кладут его во временный каталог под составным
// именем («nm-ps-<UnixNano>.ps1», «nm-psas-<UnixNano>[…].ps1»), запускают
// через -File и тут же удаляют (defer os.Remove) — поэтому в тревоге остаётся
// «содержимое не прочитано», а файла на диске уже нет. Запуск из temp даёт
// критическую тревогу, и на сервере пользователя именно такие находки:
// «запуск скрипта: nm-ps-…ps1, содержимое не прочитано» — фильтр «не наш
// процесс» их не всегда отсекает (консоль/мост на том же хосте видит запуски
// агента чужим для себя pid). Имя составное (фиксированный префикс +
// миллиардное UnixNano) — совпадение с чужим файлом маловероятно; чужие
// скрипты в temp тревогу получают по-прежнему.
// Каталоги: /tmp (Linux), /temp (C:\Windows\Temp и пользовательский temp) и
// /systemtemp — TEMP учётной записи SYSTEM на Windows Server 2022 / Windows
// 11+ (C:\Windows\SystemTemp): агент-служба работает от SYSTEM, и именно
// SystemTemp не покрыл первый вариант фильтра — на этих серверах мусорные
// тревоги продолжались даже с 1.0.229 (DC02 у клиента).
var ownTempScriptRe = regexp.MustCompile(`^nm-ps-\d+\.ps1$|^nm-psas-\d+(-run)?\.ps1$`)

func ownTempScript(sp string) bool {
	p := strings.ToLower(strings.ReplaceAll(sp, `\`, "/"))
	if !strings.Contains(p, "/temp/") && !strings.Contains(p, "/tmp/") && !strings.Contains(p, "/systemtemp/") {
		return false
	}
	return ownTempScriptRe.MatchString(p[strings.LastIndex(p, "/")+1:])
}

// scriptFinding (1.0.129): the finding itself — also reached directly by
// the Linux cron/systemd collector, which extracts the script path itself.
func (t *threatMonitor) scriptFinding(sp string, c rawCmd, parent string, now time.Time) {
	if ownTempScript(sp) {
		return
	}
	hash := hashScriptFile(sp)
	sev := "warning"
	low := strings.ToLower(sp)
	if parent != "" && (exploitDocs[parent] || exploitWeb[parent]) {
		sev = "critical" // документ/браузер запустил скрипт — контекст эксплойта
	}
	if strings.Contains(low, `\temp\`) || strings.Contains(low, "/tmp/") || strings.Contains(low, `\systemtemp\`) {
		sev = "critical" // скрипт из временной папки (SystemTemp — temp учётной записи SYSTEM)
	}
	detail := "Скрипт: " + sp
	if hash != "" {
		detail += ", sha256 " + hash[:12]
	} else {
		detail += ", содержимое не прочитано"
	}
	if parent != "" {
		detail += "; запущен из " + parent
	}
	if c.User != "" {
		detail += "; пользователь " + c.User
	}
	t.addEvent(report.ThreatFinding{
		Key:    "script:" + shortHash(strings.ToLower(sp)+"|"+hash),
		Kind:   "script",
		Sev:    sev,
		Title:  "запуск скрипта: " + filepath.Base(winBase(sp)),
		Detail: detail,
		PID:    c.PID,
		Proc:   filepath.Base(winBase(c.Proc)),
		Path:   c.Proc,
		Cmd:    trimCmd(c.Cmd),
		Script: sp,
		Hash:   hash,
		Parent: parent,
		Event:  true,
		Time:   c.Time,
	}, now)
}

// accessEvent (1.0.129): repeated denials of access to a file or folder
// (kind=access). The key carries the hour bucket — the same object
// reminds at most once an hour while the attempts continue.
func (t *threatMonitor) accessEvent(user, path string, n int, first, last, now time.Time) {
	hour := now.Truncate(time.Hour).UTC()
	span := ""
	if !first.IsZero() && !last.IsZero() {
		span = " (с " + first.Format("02.01 15:04") + " по " + last.Format("02.01 15:04") + ")"
	}
	t.addEvent(report.ThreatFinding{
		Key:    "access:" + shortHash(strings.ToLower(user), strings.ToLower(path), hour.String()),
		Kind:   "access",
		Sev:    "warning",
		Title:  "повторные отказы в доступе",
		Detail: orDashA(user) + ": " + strconv.Itoa(n) + " отказ(ов) при попытке открыть " + path + span,
		Path:   path,
		Event:  true,
		Time:   now.UTC(),
	}, now)
}

// matchCmd applies the command rules (also to the decoded text of an
// encoded PowerShell command).
func matchCmd(cmd string) *cmdRule {
	if strings.TrimSpace(cmd) == "" {
		return nil
	}
	for _, text := range []string{cmd, decodeEncoded(cmd)} {
		if text == "" {
			continue
		}
		for i := range cmdRules {
			if cmdRules[i].re.MatchString(text) {
				if strings.HasPrefix(cmdRules[i].id, "shadow-") && shadowOwnRe.MatchString(text) && !shadowAllRe.MatchString(text) && !strings.Contains(text, "#") {
					continue // a backup script deletes the copy it made (1.0.48)
				}
				return &cmdRules[i]
			}
		}
	}
	return nil
}

// userDir: folders where any user (or a program run by a user) can write —
// programs from there are not installed by an administrator.
func userDir(path string) bool {
	p := strings.ToLower(path)
	if p == "" {
		return false
	}
	for _, w := range []string{`\appdata\`, `\temp\`, `\tmp\`, `\users\public\`, `\$recycle.bin\`, `\perflogs\`, `\downloads\`, `\windows\tasks\`, `\windows\debug\`, `\windows\tracing\`, `\windows\fonts\`, `\music\`, `\pictures\`, `\videos\`} {
		if strings.Contains(p, w) {
			return true
		}
	}
	if i := strings.Index(p, `\programdata\`); i >= 0 {
		rest := p[i+len(`\programdata\`):]
		return !strings.HasPrefix(rest, `microsoft\`) && !strings.HasPrefix(rest, `package cache\`) && !strings.HasPrefix(rest, `chocolatey\`)
	}
	return false
}

// masquerade: a system process name run from another folder.
func masquerade(name, path, sysRoot string) bool {
	n := strings.ToLower(name)
	if sysTyposquatRe.MatchString(n) {
		return true
	}
	if path == "" || sysRoot == "" {
		return false
	}
	p := strings.ToLower(path)
	root := strings.TrimRight(strings.ToLower(sysRoot), `\`) + `\`
	inSys := strings.HasPrefix(p, root+`system32\`) || strings.HasPrefix(p, root+`syswow64\`) || strings.HasPrefix(p, root+`winsxs\`) || strings.HasPrefix(p, root+`systemapps\`)
	switch {
	case sysProcNames[n]:
		return !inSys
	case n == "explorer.exe":
		return !inSys && p != root+"explorer.exe"
	}
	return false
}

// ---------------------------------------------------------------- monitor

type procKey struct {
	pid   int
	start int64
}

// threatState is kept on disk: when a program was first and last seen.
type threatState struct {
	Started time.Time           `json:"started"`
	Seen    map[string][2]int64 `json:"seen"` // lower(path or name) -> first, last (unix)
	// Healed: lower(path) -> unix of the last «Лечение угрозы» (threat-heal).
	// If the same file runs again within a day, update() raises one
	// «healfail» event — the treatment did not help (1.0.90).
	Healed map[string]int64 `json:"healed,omitempty"`
	// 1.0.127: автозагрузка — кадр последнего полного снимка; новая запись =
	// признак вируса (persist). Первый снимок — база, чтобы не залить находками.
	Autoruns     map[string]string `json:"autoruns,omitempty"`     // ключ → значение
	AutorunsSeen bool              `json:"autorunsSeen,omitempty"` // снимок снят хотя бы раз
	// 1.0.289: число теневых копий при последнем расследовании — пропажа
	// копий между расследованиями = признак шифровальщика (inquiry.go)
	VSS   int       `json:"vss,omitempty"`
	VSSAt time.Time `json:"vssAt,omitempty"`
}

type threatMonitor struct {
	st      threatState
	path    string
	selfPID int
	selfExe string
	sysRoot string

	prevAt  time.Time
	prevCPU map[procKey]float64
	prevNet *[4]uint64
	hot     map[procKey]int
	seenEv  map[string]time.Time
	events  []report.ThreatFinding
	since   map[string]time.Time

	activity *report.Activity
	states   []report.ThreatFinding

	// the last known audit settings
	auditKnown         bool
	procAudit, cmdLine bool
	sysmon             bool
	auditTried         time.Time

	// who to ask about the last logon before an event (agent.go wires the
	// logon history — «кто остановил службы»); nil where there is none
	logonBefore func(t time.Time) (report.LogonEvent, bool)

	// автоматическое расследование (1.0.289, inquiry.go): inquire — скрипт
	// чтения журналов (nil вне Windows), logonHist — история входов агента
	inquire   func(q inqQuery) *inqRaw
	logonHist func() []report.LogonEvent
	inqPend   map[string]*inqPending
	inqTimes  []time.Time
}

func newThreatMonitor(statePath string) *threatMonitor {
	t := &threatMonitor{path: statePath, selfPID: os.Getpid(), sysRoot: os.Getenv("SystemRoot"),
		prevCPU: map[procKey]float64{}, hot: map[procKey]int{}, seenEv: map[string]time.Time{}, since: map[string]time.Time{}}
	if exe, err := os.Executable(); err == nil {
		t.selfExe = strings.ToLower(exe)
	}
	if statePath != "" {
		if b, err := os.ReadFile(statePath); err == nil {
			json.Unmarshal(b, &t.st)
		}
	}
	if t.st.Seen == nil {
		t.st.Seen = map[string][2]int64{}
	}
	return t
}

func (t *threatMonitor) save() {
	if t.path == "" {
		return
	}
	b, _ := json.Marshal(&t.st)
	os.MkdirAll(filepath.Dir(t.path), 0o755)
	os.WriteFile(t.path, b, 0o600)
}

func shortHash(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:6])
}

func procID(p rawProc) string {
	if p.Path != "" {
		return strings.ToLower(p.Path)
	}
	return strings.ToLower(p.Name)
}

func trimCmd(s string) string {
	s = maskSecrets(strings.TrimSpace(s))
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300]) + "…"
	}
	return s
}

var secretRe = regexp.MustCompile(`(?i)((?:-|/|--)(?:p|pw|pwd|pass|password|passwd|secret|token|key|apikey|credential)[:= ]+|\b(?:password|passwd|pwd|secret|token|apikey|api_key)\s*=\s*)("[^"]*"|'[^']*'|[^\s;]+)`)

// net use \\srv\share PASSWORD /user:NAME — the password has no switch
var netUseRe = regexp.MustCompile(`(?i)(\bnet(?:\.exe)?["']?\s+use\s+(?:[a-z]:\s+|\*\s+)?\\\\\S+\s+)("[^"]*"|[^\s/"*][^\s]*)`)
var urlCredRe = regexp.MustCompile(`(?i)(://[^:/@\s]+:)[^@/\s]+@`)

// maskSecrets hides passwords in command lines before they leave the server.
func maskSecrets(s string) string {
	s = secretRe.ReplaceAllString(s, "${1}***")
	s = netUseRe.ReplaceAllString(s, "${1}***")
	return urlCredRe.ReplaceAllString(s, "${1}***@")
}

type procNet struct {
	est, syn   int
	inN        int // входящие соединения (кто обращался к слушателю)
	pubIPs     map[string]bool
	synTargets map[string]bool
	byPort     map[int]map[string]bool // remote port -> addresses (also local network)
	ports      map[int]int
	addrs      map[string]int // "ip:port" -> connections, outgoing only
	in         map[string]int // "ip:port" -> incoming connections (1.0.162)
	poolPort   int
}

// keepThreatRaw: сохранять ли вывод сбора угроз. Пусто (ни команд, ни
// инвентаря) — нечего отправлять; но инвентарь заданий планировщика (TasksOK,
// маркер TINVK) ценен сам по себе: тихий сервер без запусков скриптов иначе
// никогда не пришлёт данные Шедулера (просьба 1.0.162: «Шедулер так и не
// работает» — «нет данных» вместо реальных заданий). Ошибка сбора (TasksErr,
// маркер TINF) — тоже носим: без неё сервер видит лишь no-inventory и причину
// приходится гадать (41/2).
func keepThreatRaw(r *threatRaw, inv bool) bool {
	return r != nil && (len(r.Cmds) > 0 || (inv && (r.TasksOK || r.TasksErr != "")))
}

// update processes a new snapshot. fileChanges: files changed in the
// shared folders during the last minutes (security.go).
func (t *threatMonitor) update(raw *threatRaw, fileChanges int, now time.Time) {
	if raw == nil {
		return
	}
	if t.st.Started.IsZero() {
		t.st.Started = now
	}
	ncpu := raw.NumCPU
	if ncpu < 1 {
		ncpu = 1
	}
	dt := 0.0
	if !t.prevAt.IsZero() {
		if d := raw.At.Sub(t.prevAt).Seconds(); d >= 30 && d <= 1800 {
			dt = d
		}
	}
	act := &report.Activity{At: raw.At.UTC(), Interval: int(dt), Procs: len(raw.Procs), FileChanges: fileChanges, Errors: raw.Errors}
	if raw.AuditKnown {
		t.auditKnown, t.procAudit, t.cmdLine, t.sysmon = true, raw.ProcAudit, raw.CmdLineAudit, raw.Sysmon
	}
	if t.auditKnown {
		pa := t.procAudit
		act.ProcAudit, act.CmdLineAudit, act.Sysmon = &pa, t.cmdLine, t.sysmon
	}

	// network adapters
	if raw.NetOK {
		cur := [4]uint64{raw.BytesOut, raw.BytesIn, raw.PktOut, raw.PktIn}
		if t.prevNet != nil && dt > 0 && cur[0] >= t.prevNet[0] && cur[1] >= t.prevNet[1] && cur[2] >= t.prevNet[2] && cur[3] >= t.prevNet[3] {
			p := t.prevNet
			act.OutMbps = round2(float64(cur[0]-p[0]) * 8 / dt / 1e6)
			act.InMbps = round2(float64(cur[1]-p[1]) * 8 / dt / 1e6)
			act.OutPps = round2(float64(cur[2]-p[2]) / dt)
			act.InPps = round2(float64(cur[3]-p[3]) / dt)
			if cur[2] > p[2] {
				act.AvgOutPkt = round2(float64(cur[0]-p[0]) / float64(cur[2]-p[2]))
			}
			act.NetOK = true
		}
		t.prevNet = &cur
	}

	// connections per process (outgoing only: not to a port the process listens on)
	nets := map[int]*procNet{}
	allPub := map[string]bool{}
	for _, c := range raw.Conns {
		if c.RemoteIP == "" || isLoopbackIP(c.RemoteIP) {
			continue
		}
		pn := nets[c.PID]
		if pn == nil {
			pn = &procNet{pubIPs: map[string]bool{}, synTargets: map[string]bool{}, byPort: map[int]map[string]bool{}, ports: map[int]int{}, addrs: map[string]int{}, in: map[string]int{}}
			nets[c.PID] = pn
		}
		pub := isPublicIP(c.RemoteIP)
		if c.State == "syn" {
			act.SynSent++
			pn.syn++
			pn.synTargets[c.RemoteIP+":"+strconv.Itoa(c.RemotePort)] = true
		} else {
			act.Conns++
			if pub {
				allPub[c.RemoteIP] = true
			}
			if raw.Listen[c.PID][c.LocalPort] {
				// Входящее: кто обращается К процессу. Без этого сетевой топ
				// серверов-приёмников пуст вовсе — у слушателя нет исходящих
				// (просьба 1.0.162: «сервера, к которым точно обращаются, но
				// по ним тишина»).
				pn.in[netAddr(c.RemoteIP, c.RemotePort)]++
				pn.inN++
				continue // an incoming connection to this process
			}
			pn.est++
			if pub {
				pn.pubIPs[c.RemoteIP] = true
				if minerPoolPorts[c.RemotePort] {
					pn.poolPort = c.RemotePort
				}
			}
		}
		pn.ports[c.RemotePort]++
		pn.addrs[netAddr(c.RemoteIP, c.RemotePort)]++
		if scanPorts[c.RemotePort] != "" {
			if pn.byPort[c.RemotePort] == nil {
				pn.byPort[c.RemotePort] = map[string]bool{}
			}
			pn.byPort[c.RemotePort][c.RemoteIP] = true
		}
	}
	act.RemoteIPs = len(allPub)

	// processes: CPU over the interval, first seen, rules
	newCPU := map[procKey]float64{}
	newHot := map[procKey]int{}
	var procs []report.ProcActivity
	var found []report.ThreatFinding
	add := func(f report.ThreatFinding) {
		if s, ok := t.since[f.Key]; ok {
			f.Time = s
		} else {
			f.Time = now.UTC()
		}
		found = append(found, f)
	}
	nowU := now.Unix()
	startedU := t.st.Started.Unix()
	// PPID → имя родителя: у живых процессов Parent пустой, событие есть не
	// всегда — цепочки «документ → шелл» ищем и по одному только PPID.
	procNames := make(map[int]string, len(raw.Procs))
	for _, p := range raw.Procs {
		procNames[p.PID] = p.Name
	}
	for _, p := range raw.Procs {
		if p.PID == 0 || p.PID == t.selfPID {
			continue
		}
		k := procKey{p.PID, p.Start.Unix()}
		newCPU[k] = p.CPUSec
		cpu := 0.0
		if prev, ok := t.prevCPU[k]; ok && dt > 0 && p.CPUSec >= prev {
			cpu = (p.CPUSec - prev) / dt / float64(ncpu) * 100
			if cpu > 100 {
				cpu = 100
			}
		}
		if cpu >= hotCPUPct {
			newHot[k] = t.hot[k] + 1
		}
		id := procID(p)
		seen, ok := t.st.Seen[id]
		if !ok {
			seen = [2]int64{nowU, nowU}
		}
		seen[1] = nowU
		t.st.Seen[id] = seen
		isNew := seen[0] > startedU+3600 && nowU-seen[0] < int64(newProcAge/time.Second)
		pa := report.ProcActivity{PID: p.PID, Name: p.Name, Path: p.Path, CPU: round1(cpu), MemMB: p.MemMB, New: isNew, UserDir: userDir(p.Path)}
		if pn := nets[p.PID]; pn != nil {
			pa.Conns, pa.RemoteIPs, pa.Ports = pn.est+pn.syn+pn.inN, len(pn.pubIPs), topPorts(pn.ports, 3)
			pa.InAddrs = topAddrs(pn.in, 5)
			pa.RemoteAddrs = topAddrs(pn.addrs, 5)
		}
		procs = append(procs, pa)
		if t.ownProcess(p) {
			continue
		}
		base := strings.ToLower(p.Name)
		cmd := trimCmd(p.Cmd)
		mk := func(key, kind, sev, title, detail string) report.ThreatFinding {
			return report.ThreatFinding{Key: key, Kind: kind, Sev: sev, Title: title, Detail: detail, PID: p.PID, Proc: p.Name, Path: p.Path, Cmd: cmd}
		}
		// miners
		pn := nets[p.PID]
		switch {
		case minerNameRe.MatchString(base) || minerNameRe.MatchString(strings.ToLower(filepath.Base(winBase(p.Path)))):
			add(mk("miner:"+id, "miner", "critical", "майнер криптовалюты "+p.Name, fmt.Sprintf("Запущена известная программа-майнер %s (загрузка процессора %.0f%%).", orDashA(p.Path), cpu)))
		case minerCmdRe.MatchString(p.Cmd):
			add(mk("miner:"+id, "miner", "critical", "майнер криптовалюты "+p.Name, fmt.Sprintf("Командная строка процесса содержит параметры майнинга (пул, алгоритм). Загрузка процессора %.0f%%.", cpu)))
		case pn != nil && pn.poolPort > 0:
			sev := "warning"
			if cpu >= hotCPUPct {
				sev = "critical"
			}
			add(mk("pool:"+id, "miner", sev, fmt.Sprintf("соединение с портом майнинг-пула (%d)", pn.poolPort), fmt.Sprintf("%s соединяется с внешним адресом на порт %d — стандартный порт пулов майнинга (stratum). Загрузка процессора %.0f%%.", p.Name, pn.poolPort, cpu)))
		case newHot[k] >= hotIntervals && (pa.UserDir || isNew):
			why := "из папки, куда может писать любой пользователь"
			if !pa.UserDir {
				why = "появилась менее суток назад"
			}
			add(mk("hotcpu:"+id, "miner", "warning", fmt.Sprintf("%s долго загружает процессор (%.0f%%)", p.Name, cpu), fmt.Sprintf("Программа %s %s и уже %d мин непрерывно занимает %.0f%% всех ядер — так работают скрытые майнеры. Если это не известная вам программа — проверьте её антивирусом.", orDashA(p.Path), why, newHot[k]*int(threatEvery/time.Minute), cpu)))
		}
		if masquerade(p.Name, p.Path, t.sysRoot) {
			add(mk("masq:"+id, "masquerade", "critical", "системное имя из чужой папки: "+p.Name, fmt.Sprintf("Процесс называется как системный (%s), но запущен из %s. Вредоносные программы так маскируются.", p.Name, orDashA(p.Path))))
		}
		// network behaviour
		if pn != nil && p.PID != 4 {
			for port, ips := range pn.byPort {
				if len(ips) >= 30 {
					add(mk(fmt.Sprintf("scan:%s:%d", id, port), "scan", "warning", fmt.Sprintf("обход сети по порту %d (%s)", port, scanPorts[port]),
						fmt.Sprintf("%s соединяется с %d разными адресами на порт %d (%s). Так распространяются сетевые черви и шифровальщики, так сканируют сеть.", p.Name, len(ips), port, scanPorts[port])))
				}
			}
			if pn.syn >= 100 {
				sev := "warning"
				if pn.syn >= 500 {
					sev = "critical"
				}
				kind, what := "ddos", "много безответных попыток соединения (похоже на SYN-флуд)"
				if len(pn.synTargets) >= 50 {
					kind, what = "scan", "много попыток соединения с разными адресами (сканирование)"
				}
				add(mk("syn:"+id, kind, sev, what, fmt.Sprintf("%s: %d соединений в состоянии SYN-SENT, адресов/портов: %d. Если это не программа инвентаризации сети — сервер может быть заражён ботом.", p.Name, pn.syn, len(pn.synTargets))))
			}
			smtp := 0
			for _, port := range []int{25, 465, 587} {
				smtp += pn.ports[port]
			}
			if smtp >= 20 && !mailProcRe.MatchString(p.Name+" "+p.Path) && !raw.Listen[p.PID][25] {
				add(mk("spam:"+id, "spam", "warning", "массовая отправка почты", fmt.Sprintf("%s открыл %d соединений с почтовыми серверами (порты 25/465/587), хотя не является почтовым сервером. Так работают спам-боты.", p.Name, smtp)))
			}
			if len(pn.pubIPs) >= 400 && len(raw.Listen[p.PID]) == 0 {
				add(mk("peers:"+id, "ddos", "warning", fmt.Sprintf("соединения с %d внешними адресами", len(pn.pubIPs)), fmt.Sprintf("%s одновременно соединён с %d адресами в интернете и сам ничего не принимает. Так ведут себя боты (DDoS, прокси, P2P).", p.Name, len(pn.pubIPs))))
			}
		}
		// a document/browser that spawned a shell while we watch (1.0.127)
		if p.PPID != t.selfPID && p.PPID != 0 {
			lc := rawCmd{Proc: firstNonEmpty(p.Path, p.Name), Cmd: p.Cmd, PID: p.PID, PPID: p.PPID, Src: "live"}
			parent := parentBase(lc, procNames)
			if r := exploitRule(lc, parent); r != nil {
				t.event(lc, r, now)
			}
			t.scriptEvent(lc, parent, now) // контроль исполнения скриптов (1.0.128)
		}
		// a command running right now
		if r := matchCmd(p.Cmd); r != nil && p.PPID != t.selfPID && r.kind != "miner" { // a running miner is a state above
			t.event(rawCmd{Time: p.Start, PID: p.PID, PPID: p.PPID, Proc: firstNonEmpty(p.Path, p.Name), Cmd: p.Cmd, Src: "live"}, r, now)
		}
	}
	// a flood of small packets
	if act.NetOK && act.OutPps >= 30000 && act.AvgOutPkt > 0 && act.AvgOutPkt <= 200 {
		add(report.ThreatFinding{Key: "flood", Kind: "ddos", Sev: "warning", Title: fmt.Sprintf("поток мелких исходящих пакетов (%.0f пак/с)", act.OutPps),
			Detail: fmt.Sprintf("Сервер отправляет %.0f пакетов в секунду по %.0f байт (%.1f Мбит/с) — похоже на участие в DDoS-атаке.", act.OutPps, act.AvgOutPkt, act.OutMbps)})
	}

	// events: process-creation log, Defender, stopped services
	for _, c := range raw.Cmds {
		if c.PPID != 0 && c.PPID == t.selfPID || t.selfExe != "" && strings.EqualFold(c.Parent, t.selfExe) {
			continue
		}
		parent := parentBase(c, procNames)
		if r := exploitRule(c, parent); r != nil { // контекст запуска: документ/браузер → шелл (1.0.127)
			t.event(c, r, now)
		}
		t.scriptEvent(c, parent, now) // контроль исполнения скриптов (1.0.128)
		if c.Src == "task" || c.Src == "cron" {
			continue // планировщик/cron: правила по строке сработали бы на каждом сборе (1.0.129)
		}
		if r := matchCmd(c.Cmd); r != nil {
			t.event(c, r, now)
		} else if n := strings.ToLower(filepath.Base(winBase(c.Proc))); minerNameRe.MatchString(n) {
			t.event(c, &cmdRule{"miner-start", "miner", "critical", "запуск майнера криптовалюты", nil}, now)
		}
	}
	for _, d := range raw.Defender {
		kind, sev, title := "tamper", "warning", "изменены настройки Microsoft Defender"
		switch d.ID {
		case 5001:
			title = "отключена защита Microsoft Defender в реальном времени"
		case 5010, 5012:
			title = "отключена проверка Microsoft Defender"
		}
		t.addEvent(report.ThreatFinding{Key: fmt.Sprintf("def%d:%s", d.ID, shortHash(d.Time.String(), d.Detail)), Kind: kind, Sev: sev, Title: title,
			Detail: trimRunesA(d.Detail, 300), Event: true, Time: d.Time}, now)
	}
	if svc := backupStops(raw.Stops); len(svc) >= 3 {
		f := report.ThreatFinding{Key: "stops:" + shortHash(strings.Join(svc, ","), raw.At.Truncate(time.Hour).String()), Kind: "tamper", Sev: "warning",
			Title:  fmt.Sprintf("остановлены службы резервного копирования / баз данных / защиты (%d)", len(svc)),
			Detail: "Остановлены: " + strings.Join(svc, ", ") + ". Шифровальщики останавливают такие службы перед шифрованием, чтобы освободить файлы баз и копий.",
			Event:  true, Time: raw.At}
		t.stopsWho(raw, &f)
		t.addEvent(f, now)
		t.inqStops(f.Key, raw.Stops, stopsAt(raw))
	}
	// 1.0.127: новые записи автозагрузки — вирус прописался запускаться при
	// входе. Первый полный снимок — база (иначе залито бы всем, что уже есть);
	// скрипт без маркера ok=1 снимок не подтверждает и базу не трогает:
	// сбой скрипта не должен выглядеть как «всё исчезло».
	if raw.AutorunsOK {
		if t.st.AutorunsSeen {
			for k, v := range raw.Autoruns {
				if _, ok := t.st.Autoruns[k]; ok {
					continue
				}
				name := k
				if strings.HasPrefix(name, "file:") {
					name = strings.TrimPrefix(name, "file:")
				} else if i := strings.IndexByte(name, ':'); i >= 0 {
					name = name[i+1:]
				}
				t.addEvent(report.ThreatFinding{
					Key:    "persist:" + shortHash(k+"|"+v),
					Kind:   "persist",
					Sev:    "warning",
					Title:  "новая запись автозагрузки: " + name,
					Detail: fmt.Sprintf("Автозагрузка: %s = %s. Так вирусы запускаются при каждом входе. Если запись ставила установка программы — подтвердите её; иначе проверьте файл антивирусом.", k, v),
					Event:  true,
					Time:   raw.At,
				}, now)
			}
		}
		na := raw.Autoruns
		if na == nil {
			na = map[string]string{}
		}
		t.st.Autoruns = na
		t.st.AutorunsSeen = true
	}
	keepEv := t.events[:0]
	for _, e := range t.events {
		if now.Sub(e.Time) < threatEventsKeep {
			keepEv = append(keepEv, e)
		}
	}
	t.events = keepEv
	for k, v := range t.seenEv {
		if now.Sub(v) > 2*threatEventsKeep {
			delete(t.seenEv, k)
		}
	}

	// keep "since" only for findings that are still there
	since := map[string]time.Time{}
	for _, f := range found {
		since[f.Key] = f.Time
	}
	t.since = since
	sortFindings(found)
	t.states = found

	// a treated threat (threat-heal) that runs again: one event per
	// treatment — «лечение не помогло», then the record is dropped
	for _, f := range found {
		if f.Path == "" {
			continue
		}
		lp := strings.ToLower(f.Path)
		h, ok := t.st.Healed[lp]
		if !ok {
			continue
		}
		if nowU-h < 120 {
			continue // the treatment may still be running
		}
		delete(t.st.Healed, lp)
		if nowU-h > 24*3600 {
			continue // too old to blame the treatment
		}
		t.addEvent(report.ThreatFinding{Key: "healfail:" + shortHash(lp, strconv.FormatInt(h, 10)),
			Kind: "healfail", Sev: "critical",
			Title:  "угроза вернулась после лечения: " + f.Proc,
			Detail: fmt.Sprintf("Программа %s снова работает — обработка командой «Лечение угрозы» (%d мин назад) не помогла. Проверьте файл другим антивирусом, изолируйте сервер и смените пароли.", orDashA(f.Path), (nowU-h)/60),
			PID:    f.PID, Proc: f.Proc, Path: f.Path, Cmd: f.Cmd, Event: true, Time: now.UTC()}, now)
	}

	// top processes
	sort.Slice(procs, func(i, j int) bool { return procs[i].CPU > procs[j].CPU })
	for _, p := range procs {
		if len(act.CPUTop) >= 5 || p.CPU < 1 {
			break
		}
		act.CPUTop = append(act.CPUTop, p)
	}
	sort.Slice(procs, func(i, j int) bool {
		if procs[i].RemoteIPs != procs[j].RemoteIPs {
			return procs[i].RemoteIPs > procs[j].RemoteIPs
		}
		return procs[i].Conns > procs[j].Conns
	})
	for _, p := range procs {
		if len(act.NetTop) >= 5 || p.Conns < 3 {
			break
		}
		act.NetTop = append(act.NetTop, p)
	}
	t.activity = act
	t.prevAt, t.prevCPU, t.hot = raw.At, newCPU, newHot
	t.pruneSeen(nowU)
	t.save()
}

func (t *threatMonitor) ownProcess(p rawProc) bool {
	if p.PID == t.selfPID || p.PPID == t.selfPID && strings.EqualFold(p.Name, "powershell.exe") {
		return true
	}
	n := strings.ToLower(p.Name)
	return n == "netmonitoragent.exe" || n == "netmonitor.exe" || (t.selfExe != "" && strings.EqualFold(p.Path, t.selfExe))
}

// event records a command once.
func (t *threatMonitor) event(c rawCmd, r *cmdRule, now time.Time) {
	when := c.Time
	if when.IsZero() {
		when = now
	}
	key := r.id + ":" + shortHash(strings.ToLower(c.Cmd), strconv.Itoa(c.PID), strconv.FormatInt(when.Unix()/60, 10))
	proc := c.Proc
	detail := "Команда: " + orDashA(trimCmd(c.Cmd))
	if c.User != "" {
		detail += "; пользователь: " + c.User
	}
	if c.Parent != "" {
		detail += "; запущена из: " + c.Parent
	}
	switch c.Src {
	case "4688":
		detail += " (журнал Security 4688)"
	case "sysmon":
		detail += " (Sysmon)"
	}
	t.addEvent(report.ThreatFinding{Key: key, Kind: r.kind, Sev: r.sev, Title: r.title, Detail: detail, PID: c.PID, Proc: filepath.Base(winBase(proc)), Path: proc, Cmd: trimCmd(c.Cmd), Event: true, Time: when.UTC()}, now)
}

func (t *threatMonitor) addEvent(f report.ThreatFinding, now time.Time) {
	if f.Time.IsZero() {
		f.Time = now.UTC()
	}
	// the same command seen in 4688 and among the running processes
	dup := f.Kind + "|" + strings.ToLower(f.Cmd) + "|" + strconv.Itoa(f.PID)
	if _, ok := t.seenEv[f.Key]; ok {
		return
	}
	// находки скриптов опознаются по СОДЕРЖИМОМУ файла (ключ содержит хеш):
	// та же команда с изменённым скриптом — уже другая находка.
	if f.Kind != "script" && f.Cmd != "" {
		if _, ok := t.seenEv[dup]; ok {
			return
		}
		t.seenEv[dup] = now
	}
	t.seenEv[f.Key] = now
	t.events = append(t.events, f)
	t.queueInquiry(f, now)
}

func (t *threatMonitor) pruneSeen(nowU int64) {
	for k, v := range t.st.Healed {
		if nowU-v > 24*3600 {
			delete(t.st.Healed, k)
		}
	}
	for k, v := range t.st.Seen {
		if nowU-v[1] > 30*86400 {
			delete(t.st.Seen, k)
		}
	}
	if len(t.st.Seen) <= threatSeenCap {
		return
	}
	type kv struct {
		k string
		l int64
	}
	var list []kv
	for k, v := range t.st.Seen {
		list = append(list, kv{k, v[1]})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].l < list[j].l })
	for _, x := range list[:len(list)-threatSeenCap] {
		delete(t.st.Seen, x.k)
	}
}

// findings: the current states plus the events of the last day.
func (t *threatMonitor) findings() []report.ThreatFinding {
	out := append([]report.ThreatFinding(nil), t.states...)
	now := time.Now()
	for _, e := range t.events {
		if t.inqHeld(e.Key, now) {
			continue // ждёт фактов автоматического расследования (inquiry.go)
		}
		out = append(out, e)
	}
	sortFindings(out)
	if len(out) > 50 { // critical ones first
		out = out[:50]
	}
	return out
}

// healTargets: the current findings that point at a running process — what
// «Лечение угрозы» treats. The caller holds secMonitor.mu.
func (t *threatMonitor) healTargets() []report.ThreatFinding {
	var out []report.ThreatFinding
	for _, f := range t.states {
		if f.PID > 0 && f.Path != "" && !f.Event {
			out = append(out, f)
		}
	}
	return out
}

// markHealed: the paths just treated — if one of them runs again within a
// day, update() raises a one-shot «healfail». Caller holds secMonitor.mu.
func (t *threatMonitor) markHealed(paths []string) {
	if t.st.Healed == nil {
		t.st.Healed = map[string]int64{}
	}
	nowU := time.Now().Unix()
	for _, p := range paths {
		if p = strings.ToLower(p); p != "" {
			t.st.Healed[p] = nowU
		}
	}
	t.save()
}

var backupSvcRe = regexp.MustCompile(`(?i)(veeam|backup|acronis|sql|mysql|postgres|oracle|\b1c\b|\b1с([^0-9a-zа-яё]|$)|vss|volume shadow|теневого копирования|архивац|резервн|wbengine|msexchange|exchange|sophos|kaspersky|касперск|avp|eset|defender|windefend|symantec|mcafee|bitdefender|drweb|dr\.web|sentinel|crowdstrike|arcserve|commvault|backupexec|bacula|cobian|zabbix|memtas|mepocs|sophos|vmware tools|hyper-v)`)

// backupStops: distinct backup / database / antivirus services stopped.
// Личные службы пользователя («CDPUserSvc_1c707c2e9» и т.п.) Windows
// останавливает при выходе из сеанса — это не службы бэкапа/баз/защиты; до
// 1.0.289 суффикс сеанса, начинающийся с «1c», совпадал с правилом «1С» и
// выход пользователя поднимал тревогу «остановлены службы…».
func backupStops(ev []rawEvent) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range ev {
		k := strings.ToLower(e.Detail)
		if _, _, perUser := perUserSvc(e.Detail); perUser {
			continue
		}
		if !backupSvcRe.MatchString(e.Detail) || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, e.Detail)
	}
	sort.Strings(out)
	return out
}

// stopCmdRe: a command that stops a service (sc/net stop, Stop-Service).
// The process-creation log (Security 4688, Sysmon) records it with the user.
var stopCmdRe = regexp.MustCompile(`(?i)(\b(?:sc|net)(?:\.exe)?["']?\s+stop\s|\bstop-service\b)`)

// stopsWho answers «кто отключил» for the stopped-services event: the stop
// command from this snapshot's process-creation log closest to the stops
// (the user is written in it) and the last logon before them (the logon
// history, wired from agent.go). Both are best effort — the audit may be
// off and a stop through services.msc leaves no command at all, so the
// event says so instead of naming nobody.
// stopsAt: the moment of the stops — the newest 7036 in the snapshot, else
// the snapshot time.
func stopsAt(raw *threatRaw) time.Time {
	var at time.Time
	for _, e := range raw.Stops {
		if e.Time.After(at) {
			at = e.Time
		}
	}
	if at.IsZero() {
		at = raw.At
	}
	return at
}

func (t *threatMonitor) stopsWho(raw *threatRaw, f *report.ThreatFinding) {
	at := stopsAt(raw)
	if at.IsZero() {
		return
	}
	lo, hi := at.Add(-15*time.Minute), at.Add(5*time.Minute)
	var best *rawCmd
	for i := range raw.Cmds {
		c := &raw.Cmds[i]
		if c.Time.IsZero() || !stopCmdRe.MatchString(c.Cmd) {
			continue
		}
		if c.Time.Before(lo) || c.Time.After(hi) {
			continue
		}
		if best == nil {
			best = c
			continue
		}
		// the closest to the stops; a command before them wins a tie
		d, db := c.Time.Sub(at), best.Time.Sub(at)
		if d < 0 {
			d = -d
		}
		if db < 0 {
			db = -db
		}
		if d < db || d == db && c.Time.Before(best.Time) {
			best = c
		}
	}
	if best != nil {
		s := " Остановлено командой: «" + orDashA(trimCmd(best.Cmd)) + "»"
		if best.User != "" {
			s += " — пользователь " + best.User
		} else {
			s += " — пользователь неизвестен"
		}
		s += " (" + best.Time.Local().Format("02.01 15:04") + ")"
		f.Detail += s + "."
	} else {
		f.Detail += " Команду остановки в журнале процессов не найти: остановили через «Службы» (services.msc) либо аудит 4688/Sysmon выключен."
	}
	if t.logonBefore != nil {
		if e, ok := t.logonBefore(at); ok && !e.T.IsZero() {
			kind := "консоль"
			switch e.Kind {
			case "rdp":
				kind = "RDP"
			case "console":
			default:
				kind = e.Kind
			}
			ip := ""
			if e.IP != "" {
				ip = ", " + e.IP
			}
			f.Detail += fmt.Sprintf(" Последний вход до остановки: %s (%s%s), %s.", orDashA(e.User), kind, ip, e.T.Local().Format("02.01 15:04"))
		}
	}
}

func sortFindings(f []report.ThreatFinding) {
	rank := func(s string) int {
		if s == "critical" {
			return 0
		}
		return 1
	}
	sort.SliceStable(f, func(i, j int) bool {
		if rank(f[i].Sev) != rank(f[j].Sev) {
			return rank(f[i].Sev) < rank(f[j].Sev)
		}
		return f[i].Time.After(f[j].Time)
	})
}

func topPorts(m map[int]int, n int) []int {
	type pc struct{ p, c int }
	var l []pc
	for p, c := range m {
		l = append(l, pc{p, c})
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].c != l[j].c {
			return l[i].c > l[j].c
		}
		return l[i].p < l[j].p
	})
	var out []int
	for i := 0; i < len(l) && i < n; i++ {
		out = append(out, l[i].p)
	}
	return out
}

// netAddr formats an endpoint for humans: v4 "1.2.3.4:443", v6 "[::1]:443".
func netAddr(ip string, port int) string {
	if strings.Contains(ip, ":") {
		return "[" + ip + "]:" + strconv.Itoa(port)
	}
	return ip + ":" + strconv.Itoa(port)
}

// topAddrs returns the n busiest endpoints "ip:port", most connections first
// (ties broken alphabetically so the list is stable). An endpoint with more
// than one connection gets " ×n" — that is what shows in the alert whether
// the traffic goes to one host or to many.
func topAddrs(m map[string]int, n int) []string {
	type ac struct {
		a string
		c int
	}
	var l []ac
	for a, c := range m {
		l = append(l, ac{a, c})
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].c != l[j].c {
			return l[i].c > l[j].c
		}
		return l[i].a < l[j].a
	})
	var out []string
	for i := 0; i < len(l) && i < n; i++ {
		s := l[i].a
		if l[i].c > 1 {
			s += fmt.Sprintf(" ×%d", l[i].c)
		}
		out = append(out, s)
	}
	return out
}

// winBase: the file name of a Windows path also on other systems (tests).
func winBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

func round2(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }
