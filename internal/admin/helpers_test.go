package admin

import (
	"errors"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeTestFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
}

func oidParts(o string) []int {
	var out []int
	for _, p := range strings.Split(o, ".") {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

func oidLess(a, b string) bool {
	x, y := oidParts(a), oidParts(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

func sortedOIDs(m map[string]SNMPValue) []string {
	var k []string
	for o := range m {
		k = append(k, o)
	}
	sort.Slice(k, func(i, j int) bool { return oidLess(k[i], k[j]) })
	return k
}

// parseRequest decodes a GET/GETNEXT request (test agent side).
func parseRequest(b []byte) (string, byte, int64, []string, error) {
	_, msg, _, err := berRead(b)
	if err != nil {
		return "", 0, 0, nil, err
	}
	_, _, msg, _ = berRead(msg)
	_, comm, msg, _ := berRead(msg)
	tag, pdu, _, err := berRead(msg)
	if err != nil {
		return "", 0, 0, nil, err
	}
	_, rid, pdu, _ := berRead(pdu)
	_, _, pdu, _ = berRead(pdu)
	_, _, pdu, _ = berRead(pdu)
	_, vbl, _, err := berRead(pdu)
	if err != nil {
		return "", 0, 0, nil, errors.New("bad")
	}
	var oids []string
	for len(vbl) > 0 {
		var vb []byte
		_, vb, vbl, err = berRead(vbl)
		if err != nil {
			return "", 0, 0, nil, err
		}
		_, oid, _, _ := berRead(vb)
		oids = append(oids, decodeOID(oid))
	}
	return string(comm), tag, berSigned(rid), oids, nil
}

func berUintBytes(v uint64) []byte {
	var b []byte
	for {
		b = append([]byte{byte(v)}, b...)
		v >>= 8
		if v == 0 {
			break
		}
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

func buildResponse(comm string, reqID int64, vals []SNMPValue) []byte {
	var vbs []byte
	for _, v := range vals {
		eo, _ := encodeOID(v.OID)
		var val []byte
		switch v.Type {
		case berInteger:
			val = berInt(v.Int)
		case berCounter32, berGauge32, berTimeTicks, berCounter64:
			val = berTLV(v.Type, berUintBytes(v.Uint))
		default:
			val = berTLV(v.Type, v.Bytes)
		}
		vbs = append(vbs, berTLV(berSequence, append(eo, val...))...)
	}
	body := append(berInt(reqID), berInt(0)...)
	body = append(body, berInt(0)...)
	body = append(body, berTLV(berSequence, vbs)...)
	msg := append(berInt(1), berTLV(berOctetString, []byte(comm))...)
	msg = append(msg, berTLV(pduResponse, body)...)
	return berTLV(berSequence, msg)
}

func sampleReport() *report.Report {
	now := time.Now()
	return &report.Report{
		AgentVersion: "1.0.3", Hostname: "SRV1", OS: "Windows Server 2019", CollectedAt: now,
		Disks:           []report.Disk{{Mount: "C:", Total: 100 << 30, Free: 50 << 30, FreePct: 50}},
		CommandsEnabled: true,
		StoppedSvcs:     []report.Service{{Name: "MSSQLSERVER", Display: "SQL Server (MSSQLSERVER)", State: "Stopped"}},
		Backups: []report.Backup{
			{Name: "1С", Kind: "folder", Path: `D:\Backup`, Last: now.Add(-80 * time.Hour), MaxAgeH: 26, Newest: "base.zip"},
			{Name: "Windows Server Backup", Kind: "wsb", Last: now.Add(-50 * time.Hour), LastRun: now.Add(-2 * time.Hour), Result: "Failed", Message: "Диск недоступен"},
		},
		Apps: []report.AppService{{Kind: "mssql", Name: "MSSQLSERVER", Display: "SQL Server (MSSQLSERVER)", State: "Stopped", StartMode: "Auto"}},
		Databases: []report.Database{
			{Instance: ".", Name: "Buh", State: "ONLINE", Recovery: "SIMPLE", DataMB: 5000, LogMB: 100, LastFull: now.Add(-30 * 24 * time.Hour), BackupKnown: true},
			{Instance: ".", Name: "Old", State: "SUSPECT", BackupKnown: true},
		},
	}
}

func reportResult(id string) report.CommandResult {
	return report.CommandResult{ID: id, Action: "service-restart", OK: true, Output: "Служба перезапущена", Time: time.Now()}
}
