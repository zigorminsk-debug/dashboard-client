package snmp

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

// Package snmp is a minimal SNMP v2c client (GET / GETNEXT), standard library
// only. Zentrix CSL polls routers (uptime, interfaces, traffic), UPSes and
// printers with it; the agent does the same in the client's network.

const (
	Integer        = 0x02
	OctetString    = 0x04
	Null           = 0x05
	ObjectID       = 0x06
	sequence       = 0x30
	IPAddress      = 0x40
	Counter32      = 0x41
	Gauge32        = 0x42
	TimeTicks      = 0x43
	Counter64      = 0x46
	NoSuchObject   = 0x80
	NoSuchInstance = 0x81
	EndOfMibView   = 0x82
	pduGet         = 0xa0
	pduGetNext     = 0xa1
	pduResponse    = 0xa2
)

// Value is a decoded variable binding.
type Value struct {
	OID   string
	Type  byte
	Int   int64
	Uint  uint64
	Bytes []byte
}

// String returns a printable value.
func (v Value) String() string {
	switch v.Type {
	case OctetString:
		return strings.TrimRight(string(v.Bytes), "\x00")
	case Integer:
		return strconv.FormatInt(v.Int, 10)
	case ObjectID:
		return decodeOID(v.Bytes)
	case IPAddress:
		if len(v.Bytes) == 4 {
			return net.IP(v.Bytes).String()
		}
	}
	return strconv.FormatUint(v.Uint, 10)
}

// OIDValue returns the value of an OBJECT IDENTIFIER (sysObjectID, alarm
// descriptions of UPS-MIB).
func (v Value) OIDValue() string {
	if v.Type != ObjectID {
		return ""
	}
	return decodeOID(v.Bytes)
}

// OID makes an OBJECT IDENTIFIER value (for Fake).
func OID(oid string) Value {
	b, _ := encodeOID(oid)
	_, val, _, _ := berRead(b)
	return Value{Type: ObjectID, Bytes: val}
}

// Missing reports noSuchObject/noSuchInstance/endOfMibView.
func (v Value) Missing() bool {
	return v.Type == NoSuchObject || v.Type == NoSuchInstance || v.Type == EndOfMibView || v.Type == Null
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
	return berTLV(Integer, b)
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
	return berTLV(ObjectID, out), nil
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
		vbs = append(vbs, berTLV(sequence, append(eo, Null, 0))...)
	}
	body := append(berInt(int64(reqID)), berInt(0)...)
	body = append(body, berInt(0)...)
	body = append(body, berTLV(sequence, vbs)...)
	msg := append(berInt(1), berTLV(OctetString, []byte(community))...) // version 1 = v2c
	msg = append(msg, berTLV(pdu, body)...)
	return berTLV(sequence, msg), nil
}

func parseSNMP(b []byte) (int32, int, []Value, error) {
	tag, msg, _, err := berRead(b)
	if err != nil || tag != sequence {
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
	var vals []Value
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
		v := Value{OID: decodeOID(oid), Type: t}
		switch t {
		case Integer:
			v.Int = berSigned(val)
			v.Uint = uint64(v.Int)
		case Counter32, Gauge32, TimeTicks, Counter64:
			v.Uint = berUint(val)
			v.Int = int64(v.Uint)
		default:
			v.Bytes = append([]byte(nil), val...)
		}
		vals = append(vals, v)
	}
	return int32(berSigned(rid)), int(berSigned(es)), vals, nil
}

// Client talks to one device.
type Client struct {
	Addr      string // host:port
	Community string
	Timeout   time.Duration
	Retries   int
}

func (c *Client) request(ctx context.Context, pdu byte, oids []string) ([]Value, error) {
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
func (c *Client) Get(ctx context.Context, oids ...string) ([]Value, error) {
	return c.request(ctx, pduGet, oids)
}

// Walk returns all values under a subtree (GETNEXT), limited to max rows.
func (c *Client) Walk(ctx context.Context, root string, max int) ([]Value, error) {
	var out []Value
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
