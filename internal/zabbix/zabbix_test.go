package zabbix

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAgent is a passive Zabbix agent answering from a map.
type fakeAgent struct {
	ln       net.Listener
	mu       sync.Mutex
	values   map[string]string
	requests []string
	deny     bool // close the connection without an answer (IP not in Server=)
	compress bool
	legacy   bool // answer without a header
}

func newFake(t *testing.T, values map[string]string) *fakeAgent {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAgent{ln: ln, values: values}
	go f.serve()
	t.Cleanup(func() { ln.Close() })
	return f
}

// set changes the behaviour under the lock (connections are served concurrently).
func (f *fakeAgent) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fakeAgent) addr() string { return f.ln.Addr().String() }

func (f *fakeAgent) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeAgent) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, 13)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	n := binary.LittleEndian.Uint32(hdr[5:])
	key := make([]byte, n)
	if _, err := io.ReadFull(c, key); err != nil {
		return
	}
	f.mu.Lock()
	f.requests = append(f.requests, string(key))
	v, ok := f.values[string(key)]
	deny, comp, legacy := f.deny, f.compress, f.legacy
	f.mu.Unlock()
	if deny {
		return
	}
	if !ok {
		v = "ZBX_NOTSUPPORTED\x00Unsupported item key."
	}
	if legacy {
		c.Write([]byte(v))
		return
	}
	out := []byte{'Z', 'B', 'X', 'D', 1}
	data := []byte(v)
	raw := uint32(0)
	if comp {
		var b bytes.Buffer
		zw := zlib.NewWriter(&b)
		zw.Write(data)
		zw.Close()
		raw = uint32(len(data))
		data = b.Bytes()
		out[4] |= 0x02
	}
	out = binary.LittleEndian.AppendUint32(out, uint32(len(data)))
	out = binary.LittleEndian.AppendUint32(out, raw)
	c.Write(append(out, data...))
}

const winServices = `[
 {"{#SERVICE.NAME}":"1C:Enterprise 8.3 Server Agent (x86-64)","{#SERVICE.DISPLAYNAME}":"Агент сервера 1С:Предприятия 8.3 (x86-64)","{#SERVICE.PATH}":"\"C:\\Program Files\\1cv8\\8.3.24.1467\\bin\\ragent.exe\" -srvc","{#SERVICE.STATE}":6,"{#SERVICE.STATENAME}":"stopped","{#SERVICE.STARTUP}":0,"{#SERVICE.STARTUPNAME}":"automatic","{#SERVICE.STARTUPTRIGGER}":0},
 {"{#SERVICE.NAME}":"MSSQLSERVER","{#SERVICE.DISPLAYNAME}":"SQL Server (MSSQLSERVER)","{#SERVICE.PATH}":"sqlservr.exe","{#SERVICE.STATE}":0,"{#SERVICE.STATENAME}":"running","{#SERVICE.STARTUP}":0,"{#SERVICE.STARTUPNAME}":"automatic","{#SERVICE.STARTUPTRIGGER}":0},
 {"{#SERVICE.NAME}":"Spooler","{#SERVICE.DISPLAYNAME}":"Print Spooler","{#SERVICE.PATH}":"spoolsv.exe","{#SERVICE.STATE}":6,"{#SERVICE.STATENAME}":"stopped","{#SERVICE.STARTUP}":0,"{#SERVICE.STARTUPNAME}":"automatic","{#SERVICE.STARTUPTRIGGER}":0},
 {"{#SERVICE.NAME}":"gupdate","{#SERVICE.DISPLAYNAME}":"Google Update","{#SERVICE.PATH}":"gu.exe","{#SERVICE.STATE}":6,"{#SERVICE.STATENAME}":"stopped","{#SERVICE.STARTUP}":1,"{#SERVICE.STARTUPNAME}":"automatic delayed","{#SERVICE.STARTUPTRIGGER}":1},
 {"{#SERVICE.NAME}":"MyApp","{#SERVICE.DISPLAYNAME}":"My accounting app","{#SERVICE.PATH}":"my.exe","{#SERVICE.STATE}":6,"{#SERVICE.STATENAME}":"stopped","{#SERVICE.STARTUP}":2,"{#SERVICE.STARTUPNAME}":"manual","{#SERVICE.STARTUPTRIGGER}":0}
]`

func windowsValues() map[string]string {
	return map[string]string{
		"agent.ping":                      "1",
		"agent.version":                   "6.4.10",
		"agent.hostname":                  "SRV-1C",
		"system.hostname":                 "SRV-1C",
		"system.uname":                    "Windows SRV-1C 10.0.17763 Microsoft Windows Server 2019 Standard x64",
		"system.uptime":                   "86400",
		"system.cpu.num":                  "8",
		"vm.memory.size[total]":           "34359738368",
		"vm.memory.size[available]":       "8589934592",
		"system.cpu.util":                 "37.5",
		"proc.num[rphost.exe]":            "3",
		"proc_info[rphost.exe,wkset,sum]": "12884901888",
		"proc_info[rphost.exe,wkset,max]": "6442450944",
		"vfs.fs.get":                      `[{"fsname":"C:","fstype":"NTFS","fslabel":"System","fsdrivetype":"fixed","bytes":{"total":107374182400,"free":5368709120,"used":102005473280,"pfree":5.0,"pused":95.0}},{"fsname":"D:","fstype":"CDFS","fslabel":"","fsdrivetype":"cdrom","bytes":{"total":1,"free":0,"pfree":0}}]`,
		"service.discovery":               winServices,
	}
}

func TestCollectWindows(t *testing.T) {
	f := newFake(t, windowsValues())
	r, err := Collect(context.Background(), f.addr(), Options{Timeout: 2 * time.Second, Watch: []string{"My accounting app", "NoSuchSvc"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Source != "zabbix" || r.AgentVersion != "Zabbix 6.4.10" || r.Hostname != "SRV-1C" || r.OS != "Microsoft Windows Server 2019 Standard" {
		t.Fatalf("header: %+v", r)
	}
	if r.Cores != 8 || r.UptimeSec != 86400 || r.CPU != 37.5 || r.MemPct != 75 {
		t.Fatalf("numbers: cores %d uptime %d cpu %v mem %v", r.Cores, r.UptimeSec, r.CPU, r.MemPct)
	}
	if len(r.Disks) != 1 || r.Disks[0].Mount != "C:" || r.Disks[0].FreePct != 5 {
		t.Fatalf("disks: %+v", r.Disks)
	}
	kinds := map[string]string{}
	for _, a := range r.Apps {
		kinds[a.Name] = a.Kind + "/" + a.State + "/" + a.StartMode
	}
	if kinds["1C:Enterprise 8.3 Server Agent (x86-64)"] != "1c/Stopped/Auto" || kinds["MSSQLSERVER"] != "mssql/Running/Auto" ||
		kinds["MyApp"] != "custom/Stopped/Manual" || kinds["NoSuchSvc"] != "custom/NotFound/" || kinds["rphost"] != "1c-rphost/Running/" {
		t.Fatalf("apps: %v", kinds)
	}
	for _, a := range r.Apps {
		if a.Kind == "1c-rphost" && (a.Count != 3 || a.MemMB != 12288 || a.MaxMB != 6144) {
			t.Fatalf("rphost: %+v", a)
		}
	}
	// stopped automatic services: 1C and Spooler, not the trigger-started gupdate
	var st []string
	for _, s := range r.StoppedSvcs {
		st = append(st, s.Name)
	}
	if strings.Join(st, ",") != "1C:Enterprise 8.3 Server Agent (x86-64),Spooler" {
		t.Fatalf("stopped: %v", st)
	}
}

func TestCollectLinuxLegacyDisks(t *testing.T) {
	v := map[string]string{
		"agent.ping":                   "1",
		"agent.version":                "4.0.44",
		"agent.hostname":               "Zabbix server",
		"system.hostname":              "pg01",
		"system.uname":                 "Linux pg01 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64",
		"vm.memory.size[total]":        "1000",
		"vm.memory.size[available]":    "250",
		"system.cpu.util[,idle]":       "90",
		"vfs.fs.discovery":             `{"data":[{"{#FSNAME}":"/","{#FSTYPE}":"ext4"},{"{#FSNAME}":"/run","{#FSTYPE}":"tmpfs"},{"{#FSNAME}":"/srv/data","{#FSTYPE}":"xfs"}]}`,
		"vfs.fs.size[/,total]":         "200",
		"vfs.fs.size[/,free]":          "50",
		"vfs.fs.size[/srv/data,total]": "1000",
		"vfs.fs.size[/srv/data,free]":  "10",
	}
	f := newFake(t, v)
	f.set(func() { f.compress = true })
	r, err := Collect(context.Background(), f.addr(), Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if r.Hostname != "pg01" || r.OS != "Linux 5.15.0-91-generic" || r.CPU != 10 || r.MemPct != 75 {
		t.Fatalf("report: %+v", r)
	}
	if len(r.Disks) != 2 || r.Disks[0].Mount != "/" || r.Disks[0].FreePct != 25 || r.Disks[1].FreePct != 1 {
		t.Fatalf("disks: %+v", r.Disks)
	}
	for _, q := range f.requests {
		if strings.Contains(q, "service.discovery") {
			t.Fatal("services must not be requested on Linux")
		}
	}
}

func TestDeniedAndNotSupported(t *testing.T) {
	f := newFake(t, map[string]string{"agent.ping": "1"})
	f.set(func() { f.deny = true })
	_, err := Collect(context.Background(), f.addr(), Options{Timeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "Server=") {
		t.Fatalf("expected a hint about Server=, got %v", err)
	}
	f.set(func() { f.deny = false })
	_, err = Get(context.Background(), f.addr(), "no.such.key", time.Second)
	if !errors.Is(err, ErrNotSupported) || !strings.Contains(err.Error(), "Unsupported item key") {
		t.Fatalf("not supported: %v", err)
	}
	f.set(func() { f.legacy = true })
	if v, err := Get(context.Background(), f.addr(), "agent.ping", time.Second); err != nil || v != "1" {
		t.Fatalf("legacy answer: %q %v", v, err)
	}
	in, err := Ping(context.Background(), f.addr(), time.Second)
	if err != nil || in == nil {
		t.Fatalf("ping: %v", err)
	}
	// closed port
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if _, err := Get(context.Background(), addr, "agent.ping", time.Second); err == nil || !strings.Contains(err.Error(), "закрыт") {
		t.Fatalf("closed port: %v", err)
	}
}

func TestAddr(t *testing.T) {
	if Addr("10.0.0.5", 0) != "10.0.0.5:10050" || Addr("srv:10051", 0) != "srv:10051" || Addr("srv", 20050) != "srv:20050" {
		t.Fatal("Addr")
	}
}
