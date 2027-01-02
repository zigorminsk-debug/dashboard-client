package admin

import (
	"context"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/devmon"
	"github.com/zigorminsk-debug/dashboard-client/internal/snmp"
)

// Router polling over SNMP v2c (package snmp): uptime, interfaces, traffic.

type (
	SNMPValue  = snmp.Value
	SNMPClient = snmp.Client
)

const (
	berInteger     = snmp.Integer
	berOctetString = snmp.OctetString
	berTimeTicks   = snmp.TimeTicks
	berCounter64   = snmp.Counter64
)

// ---------------------------------------------------------------- polling

const (
	oidSysDescr        = "1.3.6.1.2.1.1.1.0"
	oidSysUpTime       = "1.3.6.1.2.1.1.3.0"
	oidSysName         = "1.3.6.1.2.1.1.5.0"
	oidIfDescr         = "1.3.6.1.2.1.2.2.1.2"
	oidIfOper          = "1.3.6.1.2.1.2.2.1.8"
	oidIfIn32          = "1.3.6.1.2.1.2.2.1.10"
	oidIfOut32         = "1.3.6.1.2.1.2.2.1.16"
	oidIfName          = "1.3.6.1.2.1.31.1.1.1.1"
	oidIfIn64          = "1.3.6.1.2.1.31.1.1.1.6"
	oidIfOut64         = "1.3.6.1.2.1.31.1.1.1.10"
	oidIfAlias         = "1.3.6.1.2.1.31.1.1.1.18"
	oidIfInErrors      = "1.3.6.1.2.1.2.2.1.14"
	oidIfOutErrors     = "1.3.6.1.2.1.2.2.1.20"
	oidHRProcessorLoad = "1.3.6.1.2.1.25.3.3.1.2"
	oidHRStorageDescr  = "1.3.6.1.2.1.25.2.3.1.3"
	oidHRStorageType   = "1.3.6.1.2.1.25.2.3.1.2"
	oidHRStorageSize   = "1.3.6.1.2.1.25.2.3.1.5"
	oidHRStorageUsed   = "1.3.6.1.2.1.25.2.3.1.6"
)

// SNMPIf is the state of a router interface.
type SNMPIf struct {
	Index     int     `json:"index"`
	Name      string  `json:"name"`
	Alias     string  `json:"alias,omitempty"`
	Up        bool    `json:"up"`
	Watched   bool    `json:"watched,omitempty"`
	InBps     float64 `json:"inBps"`
	OutBps    float64 `json:"outBps"`
	InErrors  uint64  `json:"inErrors,omitempty"`
	OutErrors uint64  `json:"outErrors,omitempty"`
	in, out   uint64
	is64      bool
}

// SNMPStatus is the result of the last poll.
type SNMPStatus struct {
	SysName       string        `json:"sysName,omitempty"`
	SysDescr      string        `json:"sysDescr,omitempty"`
	UptimeSec     int64         `json:"uptimeSec"`
	CPUPercent    int           `json:"cpuPercent,omitempty"`
	TemperatureC  float64       `json:"temperatureC,omitempty"`
	MemTotalBytes uint64        `json:"memTotalBytes,omitempty"`
	MemUsedBytes  uint64        `json:"memUsedBytes,omitempty"`
	Storage       []SNMPStorage `json:"storage,omitempty"`
	Ifs           []SNMPIf      `json:"ifs,omitempty"`
	Error         string        `json:"error,omitempty"`
	At            time.Time     `json:"at"`
	Reboots       int           `json:"reboots,omitempty"`
	Profile       string        `json:"profile,omitempty"`
}

type SNMPStorage struct {
	Description string  `json:"description"`
	Type        string  `json:"type,omitempty"`
	Kind        string  `json:"kind,omitempty"` // devmon.StorageRAM / StorageDisk / ""
	SizeBytes   uint64  `json:"sizeBytes"`
	UsedBytes   uint64  `json:"usedBytes"`
	UsedPct     float64 `json:"usedPct"`
}

func snmpAddr(h *Host) string {
	host := h.Address
	if (h.Conn == "vpn" || host == "") && h.VPNIP != "" {
		host = h.VPNIP
	}
	if hh, _, err := net.SplitHostPort(host); err == nil {
		host = hh
	}
	port := h.SNMPPort
	if port <= 0 {
		port = 161
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func watchedIfs(list string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ';' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, strings.ToLower(p))
		}
	}
	return out
}

func ifMatches(watch []string, ifc *SNMPIf) bool {
	for _, w := range watch {
		if strings.ToLower(ifc.Name) == w || (ifc.Alias != "" && strings.ToLower(ifc.Alias) == w) || strconv.Itoa(ifc.Index) == w {
			return true
		}
	}
	return false
}

func lastIndex(oid string) int {
	i := strings.LastIndexByte(oid, '.')
	n, _ := strconv.Atoi(oid[i+1:])
	return n
}

// pollSNMP reads uptime and interfaces from the device. prev is the
// previous result used to compute traffic rates.
func pollSNMP(ctx context.Context, h *Host, prev *SNMPStatus) *SNMPStatus {
	community := h.SNMPCommunity
	if community == "" {
		community = "public"
	}
	c := &SNMPClient{Addr: snmpAddr(h), Community: community, Timeout: 2 * time.Second, Retries: 1}
	st := &SNMPStatus{At: time.Now(), Profile: h.Kind}
	if prev != nil {
		st.Reboots = prev.Reboots
	}
	// Device-specific scalar OIDs are configurable per host because PBX,
	// camera and NVR vendors expose CPU, RAM and temperature differently.
	cpuOID, tempOID := h.SNMPCPUOID, h.SNMPTempOID
	switch strings.ToLower(strings.TrimSpace(h.SNMPProfile)) {
	case "mikrotik":
		if cpuOID == "" {
			cpuOID = "1.3.6.1.4.1.14988.1.1.3.10.0"
		}
		if tempOID == "" {
			tempOID = "1.3.6.1.4.1.14988.1.1.3.11.0"
		}
	case "cisco":
		if cpuOID == "" {
			cpuOID = "1.3.6.1.4.1.9.2.1.58.0"
		}
	}
	readScalar := func(oid string) (float64, bool) {
		oid = strings.TrimSpace(oid)
		if oid == "" {
			return 0, false
		}
		v, e := c.Get(ctx, oid)
		if e != nil || len(v) == 0 || v[0].Missing() {
			return 0, false
		}
		if v[0].Type == berOctetString {
			f, e := strconv.ParseFloat(strings.TrimSpace(v[0].String()), 64)
			return f, e == nil
		}
		return float64(v[0].Uint), true
	}
	cpuOK := false
	if f, ok := readScalar(cpuOID); ok {
		if f >= 0 && f <= 100 {
			st.CPUPercent, cpuOK = int(f), true
		}
	}
	if f, ok := readScalar(tempOID); ok {
		st.TemperatureC = f
	}
	mu, muOK := readScalar(h.SNMPMemUsedOID)
	mt, mtOK := readScalar(h.SNMPMemTotalOID)
	memOK := false
	if muOK && mtOK && mu >= 0 && mt > 0 {
		st.MemUsedBytes, st.MemTotalBytes, memOK = uint64(mu), uint64(mt), true
	}

	vals, err := c.Get(ctx, oidSysName, oidSysDescr, oidSysUpTime)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	for _, v := range vals {
		switch v.OID {
		case oidSysName:
			st.SysName = v.String()
		case oidSysDescr:
			st.SysDescr = trimRunes(v.String(), 200)
		case oidSysUpTime:
			st.UptimeSec = int64(v.Uint / 100)
		}
	}

	// Optional HOST-RESOURCES-MIB metrics supported by many appliances.
	// the vendor OID (card or profile) wins over the generic processor table
	if cpu, e := c.Walk(ctx, oidHRProcessorLoad, 128); !cpuOK && e == nil && len(cpu) > 0 {
		var total int
		for _, v := range cpu {
			total += int(v.Uint)
		}
		st.CPUPercent = total / len(cpu)
	}
	descr, _ := c.Walk(ctx, oidHRStorageDescr, 128)
	types, _ := c.Walk(ctx, oidHRStorageType, 128)
	sizes, _ := c.Walk(ctx, oidHRStorageSize, 128)
	used, _ := c.Walk(ctx, oidHRStorageUsed, 128)
	type storageRow struct {
		descr, typ string
		size, used uint64
	}
	rows := map[string]*storageRow{}
	idx := func(oid string) string { return oid[strings.LastIndexByte(oid, '.')+1:] }
	for _, v := range descr {
		k := idx(v.OID)
		if rows[k] == nil {
			rows[k] = &storageRow{}
		}
		rows[k].descr = v.String()
	}
	for _, v := range types {
		k := idx(v.OID)
		if rows[k] == nil {
			rows[k] = &storageRow{}
		}
		rows[k].typ = v.OIDValue()
	}
	for _, v := range sizes {
		k := idx(v.OID)
		if rows[k] == nil {
			rows[k] = &storageRow{}
		}
		rows[k].size = v.Uint
	}
	for _, v := range used {
		k := idx(v.OID)
		if rows[k] == nil {
			rows[k] = &storageRow{}
		}
		rows[k].used = v.Uint
	}
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	devmon.SortIndexes(keys) // a stable order: alerts must not jump between rows
	memFromTable, memCache := false, uint64(0)
	for _, k := range keys {
		row := rows[k]
		if row.size == 0 {
			continue
		}
		u, e := c.Get(ctx, "1.3.6.1.2.1.25.2.3.1.4."+k)
		unit := uint64(1)
		if e == nil && len(u) > 0 && u[0].Uint > 0 {
			unit = u[0].Uint
		}
		item := SNMPStorage{Description: trimRunes(row.descr, 120), Type: row.typ, SizeBytes: row.size * unit, UsedBytes: row.used * unit}
		if item.SizeBytes > 0 {
			item.UsedPct = float64(item.UsedBytes) * 100 / float64(item.SizeBytes)
		}
		item.Kind = devmon.StorageKind(row.typ, row.descr)
		st.Storage = append(st.Storage, item)
		// physical memory from the storage table only without vendor memory
		// OIDs; the first RAM row wins («Cached memory» is not memory use)
		if item.Kind == devmon.StorageRAM && !memOK {
			st.MemTotalBytes, st.MemUsedBytes, memOK, memFromTable = item.SizeBytes, item.UsedBytes, true, true
		}
		if devmon.IsLinuxMemoryCache(row.descr) {
			memCache += item.UsedBytes
		}
	}
	if memFromTable && memCache < st.MemUsedBytes {
		st.MemUsedBytes -= memCache // net-snmp counts buffers and page cache as used
	}
	names, err := c.Walk(ctx, oidIfName, 256)
	if err != nil || len(names) == 0 {
		names, _ = c.Walk(ctx, oidIfDescr, 256)
	}
	watch := watchedIfs(h.SNMPIfs)
	prevIf := map[int]SNMPIf{}
	if prev != nil {
		for _, p := range prev.Ifs {
			prevIf[p.Index] = p
		}
	}
	for _, n := range names {
		ifc := SNMPIf{Index: lastIndex(n.OID), Name: n.String()}
		lname := strings.ToLower(ifc.Name)
		// skip noise: loopback, bridges' internal ports etc. unless watched
		if strings.HasPrefix(lname, "lo") && !ifMatches(watch, &ifc) {
			continue
		}
		idx := strconv.Itoa(ifc.Index)
		vs, err := c.Get(ctx, oidIfOper+"."+idx, oidIfIn64+"."+idx, oidIfOut64+"."+idx, oidIfAlias+"."+idx, oidIfInErrors+"."+idx, oidIfOutErrors+"."+idx)
		if err != nil {
			continue
		}
		ifc.is64 = true
		for _, v := range vs {
			switch {
			case strings.HasPrefix(v.OID, oidIfOper+"."):
				ifc.Up = v.Int == 1
			case strings.HasPrefix(v.OID, oidIfIn64+"."):
				if v.Missing() {
					ifc.is64 = false
				}
				ifc.in = v.Uint
			case strings.HasPrefix(v.OID, oidIfOut64+"."):
				ifc.out = v.Uint
			case strings.HasPrefix(v.OID, oidIfAlias+"."):
				if !v.Missing() {
					ifc.Alias = v.String()
				}
			case strings.HasPrefix(v.OID, oidIfInErrors+"."):
				ifc.InErrors = v.Uint
			case strings.HasPrefix(v.OID, oidIfOutErrors+"."):
				ifc.OutErrors = v.Uint
			}
		}
		if !ifc.is64 {
			if vs, err := c.Get(ctx, oidIfIn32+"."+idx, oidIfOut32+"."+idx); err == nil && len(vs) == 2 {
				ifc.in, ifc.out = vs[0].Uint, vs[1].Uint
			}
		}
		ifc.Watched = ifMatches(watch, &ifc)
		if p, ok := prevIf[ifc.Index]; ok && prev != nil {
			dt := st.At.Sub(prev.At).Seconds()
			if dt > 0 && p.is64 == ifc.is64 {
				ifc.InBps = counterRate(p.in, ifc.in, ifc.is64, dt)
				ifc.OutBps = counterRate(p.out, ifc.out, ifc.is64, dt)
			}
		}
		st.Ifs = append(st.Ifs, ifc)
	}
	return st
}

// counterRate converts a counter delta to bits per second, handling 32-bit
// wrap-around; resets (reboots) give 0.
func counterRate(prev, cur uint64, is64 bool, dt float64) float64 {
	var d uint64
	switch {
	case cur >= prev:
		d = cur - prev
	case !is64 && prev <= 0xffffffff:
		d = cur + (0x100000000 - prev)
	default:
		return 0
	}
	r := float64(d) * 8 / dt
	if r > 400e9 { // implausible: counter reset
		return 0
	}
	return r
}
