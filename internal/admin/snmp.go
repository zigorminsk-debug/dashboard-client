package admin

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Minimal SNMP v2c client (GET / GETNEXT) used to poll routers: uptime,
// interface state and traffic counters. Standard library only.

const (
	berInteger     = 0x02
	berOctetString = 0x04
	berNull        = 0x05
	berOID         = 0x06
	berSequence    = 0x30
	berIPAddress   = 0x40
	berCounter32   = 0x41
	berGauge32     = 0x42
	berTimeTicks   = 0x43
	berCounter64   = 0x46
	berNoSuchObj   = 0x80
	berNoSuchInst  = 0x81
	berEndOfMib    = 0x82
	pduGet         = 0xa0
	pduGetNext     = 0xa1
	pduResponse    = 0xa2
)

// SNMPValue is a decoded variable binding.
type SNMPValue struct {
	OID   string
	Type  byte
	Int   int64
	Uint  uint64
	Bytes []byte
}

// String returns a printable value.
func (v SNMPValue) String() string {
	switch v.Type {
	case berOctetString:
		return strings.TrimRight(string(v.Bytes), "\x00")
	case berInteger:
		return strconv.FormatInt(v.Int, 10)
	case berIPAddress:
		if len(v.Bytes) == 4 {
			return net.IP(v.Bytes).String()
		}
	}
	return strconv.FormatUint(v.Uint, 10)
}

// Missing reports noSuchObject/noSuchInstance/endOfMibView.
func (v SNMPValue) Missing() bool {
	return v.Type == berNoSuchObj || v.Type == berNoSuchInst || v.Type == berEndOfMib || v.Type == berNull
}

func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte(n)}, b...)
		n >>= 8
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func berTLV(tag byte, val []byte) []byte {
	out := append([]byte{tag}, berLen(len(val))...)
	return append(out, val...)
}

func berInt(v int64) []byte {
	var b []byte
	for {
		b = append([]byte{byte(v)}, b...)
		if (v >= -128 && v <= 127) || len(b) >= 8 {
			break
		}
		v >>= 8
	}
	return berTLV(berInteger, b)
}

func encodeOID(oid string) ([]byte, error) {
	parts := strings.Split(strings.Trim(oid, "."), ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("неверный OID %q", oid)
	}
	nums := make([]uint64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("неверный OID %q", oid)
		}
		nums[i] = n
	}
	out := []byte{byte(nums[0]*40 + nums[1])}
	for _, n := range nums[2:] {
		var enc []byte
		enc = append(enc, byte(n&0x7f))
		n >>= 7
		for n > 0 {
			enc = append([]byte{byte(n&0x7f) | 0x80}, enc...)
			n >>= 7
		}
		out = append(out, enc...)
	}
	return berTLV(berOID, out), nil
}

func decodeOID(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := []string{strconv.Itoa(int(b[0]) / 40), strconv.Itoa(int(b[0]) % 40)}
	var n uint64
	for _, c := range b[1:] {
		n = n<<7 | uint64(c&0x7f)
		if c&0x80 == 0 {
			parts = append(parts, strconv.FormatUint(n, 10))
			n = 0
		}
	}
	return strings.Join(parts, ".")
}

// berRead reads one TLV and returns tag, value and the rest.
func berRead(b []byte) (byte, []byte, []byte, error) {
	if len(b) < 2 {
		return 0, nil, nil, errors.New("snmp: короткий пакет")
	}
	tag := b[0]
	l := int(b[1])
	p := 2
	if l&0x80 != 0 {
		nb := l & 0x7f
		if nb == 0 || nb > 4 || len(b) < 2+nb {
			return 0, nil, nil, errors.New("snmp: неверная длина")
		}
		l = 0
		for _, c := range b[2 : 2+nb] {
			l = l<<8 | int(c)
		}
		p += nb
	}
	if l < 0 || len(b) < p+l {
		return 0, nil, nil, errors.New("snmp: обрезанный пакет")
	}
	return tag, b[p : p+l], b[p+l:], nil
}

func berUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

func berSigned(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	v := int64(int8(b[0]))
	for _, c := range b[1:] {
		v = v<<8 | int64(c)
	}
	return v
}

func buildSNMP(community string, pdu byte, reqID int32, oids []string) ([]byte, error) {
	var vbs []byte
	for _, o := range oids {
		eo, err := encodeOID(o)
		if err != nil {
			return nil, err
		}
		vbs = append(vbs, berTLV(berSequence, append(eo, berNull, 0))...)
	}
	body := append(berInt(int64(reqID)), berInt(0)...)
	body = append(body, berInt(0)...)
	body = append(body, berTLV(berSequence, vbs)...)
	msg := append(berInt(1), berTLV(berOctetString, []byte(community))...) // version 1 = v2c
	msg = append(msg, berTLV(pdu, body)...)
	return berTLV(berSequence, msg), nil
}

func parseSNMP(b []byte) (int32, int, []SNMPValue, error) {
	tag, msg, _, err := berRead(b)
	if err != nil || tag != berSequence {
		return 0, 0, nil, errors.New("snmp: неверный ответ")
	}
	_, _, msg, err = berRead(msg) // version
	if err != nil {
		return 0, 0, nil, err
	}
	_, _, msg, err = berRead(msg) // community
	if err != nil {
		return 0, 0, nil, err
	}
	tag, pdu, _, err := berRead(msg)
	if err != nil || tag != pduResponse {
		return 0, 0, nil, errors.New("snmp: неожиданный тип ответа")
	}
	_, rid, pdu, err := berRead(pdu)
	if err != nil {
		return 0, 0, nil, err
	}
	_, es, pdu, err := berRead(pdu)
	if err != nil {
		return 0, 0, nil, err
	}
	_, _, pdu, err = berRead(pdu) // error index
	if err != nil {
		return 0, 0, nil, err
	}
	_, vbl, _, err := berRead(pdu)
	if err != nil {
		return 0, 0, nil, err
	}
	var vals []SNMPValue
	for len(vbl) > 0 {
		var vb []byte
		_, vb, vbl, err = berRead(vbl)
		if err != nil {
			return 0, 0, nil, err
		}
		_, oid, rest, err := berRead(vb)
		if err != nil {
			return 0, 0, nil, err
		}
		t, val, _, err := berRead(rest)
		if err != nil {
			return 0, 0, nil, err
		}
		v := SNMPValue{OID: decodeOID(oid), Type: t}
		switch t {
		case berInteger:
			v.Int = berSigned(val)
			v.Uint = uint64(v.Int)
		case berCounter32, berGauge32, berTimeTicks, berCounter64:
			v.Uint = berUint(val)
			v.Int = int64(v.Uint)
		default:
			v.Bytes = append([]byte(nil), val...)
		}
		vals = append(vals, v)
	}
	return int32(berSigned(rid)), int(berSigned(es)), vals, nil
}

// SNMPClient talks to one device.
type SNMPClient struct {
	Addr      string // host:port
	Community string
	Timeout   time.Duration
	Retries   int
}

func (c *SNMPClient) request(ctx context.Context, pdu byte, oids []string) ([]SNMPValue, error) {
	var rb [4]byte
	rand.Read(rb[:])
	reqID := int32(binary.BigEndian.Uint32(rb[:]) & 0x7fffffff)
	pkt, err := buildSNMP(c.Community, pdu, reqID, oids)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", c.Addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	buf := make([]byte, 65535)
	for attempt := 0; attempt <= c.Retries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if _, err := conn.Write(pkt); err != nil {
			return nil, err
		}
		deadline := time.Now().Add(timeout)
		for {
			conn.SetReadDeadline(deadline)
			n, err := conn.Read(buf)
			if err != nil {
				break // timeout -> retry
			}
			rid, es, vals, err := parseSNMP(buf[:n])
			if err != nil || rid != reqID {
				continue
			}
			if es != 0 {
				return nil, fmt.Errorf("snmp: ошибка устройства %d", es)
			}
			return vals, nil
		}
	}
	return nil, errors.New("SNMP не отвечает (проверьте community, порт 161/UDP и что SNMP включён на устройстве)")
}

// Get fetches the given OIDs.
func (c *SNMPClient) Get(ctx context.Context, oids ...string) ([]SNMPValue, error) {
	return c.request(ctx, pduGet, oids)
}

// Walk returns all values under a subtree (GETNEXT), limited to max rows.
func (c *SNMPClient) Walk(ctx context.Context, root string, max int) ([]SNMPValue, error) {
	var out []SNMPValue
	cur := root
	for len(out) < max {
		vals, err := c.request(ctx, pduGetNext, []string{cur})
		if err != nil {
			return out, err
		}
		if len(vals) == 0 || vals[0].Missing() || !strings.HasPrefix(vals[0].OID, root+".") {
			break
		}
		if vals[0].OID == cur {
			break // device loops
		}
		out = append(out, vals[0])
		cur = vals[0].OID
	}
	return out, nil
}

// ---------------------------------------------------------------- polling

const (
	oidSysDescr  = "1.3.6.1.2.1.1.1.0"
	oidSysUpTime = "1.3.6.1.2.1.1.3.0"
	oidSysName   = "1.3.6.1.2.1.1.5.0"
	oidIfDescr   = "1.3.6.1.2.1.2.2.1.2"
	oidIfOper    = "1.3.6.1.2.1.2.2.1.8"
	oidIfIn32    = "1.3.6.1.2.1.2.2.1.10"
	oidIfOut32   = "1.3.6.1.2.1.2.2.1.16"
	oidIfName    = "1.3.6.1.2.1.31.1.1.1.1"
	oidIfIn64    = "1.3.6.1.2.1.31.1.1.1.6"
	oidIfOut64   = "1.3.6.1.2.1.31.1.1.1.10"
	oidIfAlias   = "1.3.6.1.2.1.31.1.1.1.18"
)

// SNMPIf is the state of a router interface.
type SNMPIf struct {
	Index   int     `json:"index"`
	Name    string  `json:"name"`
	Alias   string  `json:"alias,omitempty"`
	Up      bool    `json:"up"`
	Watched bool    `json:"watched,omitempty"`
	InBps   float64 `json:"inBps"`
	OutBps  float64 `json:"outBps"`
	in, out uint64
	is64    bool
}

// SNMPStatus is the result of the last poll.
type SNMPStatus struct {
	SysName   string    `json:"sysName,omitempty"`
	SysDescr  string    `json:"sysDescr,omitempty"`
	UptimeSec int64     `json:"uptimeSec"`
	Ifs       []SNMPIf  `json:"ifs,omitempty"`
	Error     string    `json:"error,omitempty"`
	At        time.Time `json:"at"`
	Reboots   int       `json:"reboots,omitempty"`
}

func snmpAddr(h *Host) string {
	host := h.Address
	if strings.EqualFold(h.Conn, "radmin") && h.RadminIP != "" {
		host = h.RadminIP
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
	st := &SNMPStatus{At: time.Now()}
	if prev != nil {
		st.Reboots = prev.Reboots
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
		vs, err := c.Get(ctx, oidIfOper+"."+idx, oidIfIn64+"."+idx, oidIfOut64+"."+idx, oidIfAlias+"."+idx)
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
