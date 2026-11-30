package snmp

import (
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Fake is an SNMP v2c agent answering GET / GETNEXT from a static MIB: for
// tests here and in the packages that poll devices (admin, agent).
type Fake struct {
	pc        net.PacketConn
	community string
	mu        sync.Mutex
	mib       map[string]Value
	keys      []string
}

// NewFake starts a fake agent on 127.0.0.1 (random UDP port).
func NewFake(community string, mib map[string]Value) (*Fake, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f := &Fake{pc: pc, community: community, mib: map[string]Value{}}
	for k, v := range mib {
		f.mib[k] = v
	}
	f.keys = sortedOIDs(f.mib)
	go f.serve()
	return f, nil
}

// Addr is host:port of the agent.
func (f *Fake) Addr() string { return f.pc.LocalAddr().String() }

// Port is the UDP port of the agent.
func (f *Fake) Port() int { return f.pc.LocalAddr().(*net.UDPAddr).Port }

// Close stops the agent.
func (f *Fake) Close() { f.pc.Close() }

// Set changes (or adds) a value; a zero Value removes the OID.
func (f *Fake) Set(oid string, v Value) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v.Type == 0 {
		delete(f.mib, oid)
	} else {
		f.mib[oid] = v
	}
	f.keys = sortedOIDs(f.mib)
}

func (f *Fake) serve() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := f.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		comm, pdu, reqID, oids, err := parseRequest(buf[:n])
		if err != nil || comm != f.community {
			continue
		}
		var vals []Value
		f.mu.Lock()
		for _, o := range oids {
			if pdu == pduGetNext {
				v := Value{OID: o, Type: EndOfMibView}
				for _, k := range f.keys {
					if oidLess(o, k) {
						v = f.mib[k]
						v.OID = k
						break
					}
				}
				vals = append(vals, v)
			} else if v, ok := f.mib[o]; ok {
				v.OID = o
				vals = append(vals, v)
			} else {
				vals = append(vals, Value{OID: o, Type: NoSuchInstance})
			}
		}
		f.mu.Unlock()
		f.pc.WriteTo(buildResponse(comm, reqID, vals), addr)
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

func sortedOIDs(m map[string]Value) []string {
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

func buildResponse(comm string, reqID int64, vals []Value) []byte {
	var vbs []byte
	for _, v := range vals {
		eo, _ := encodeOID(v.OID)
		var val []byte
		switch v.Type {
		case Integer:
			val = berInt(v.Int)
		case Counter32, Gauge32, TimeTicks, Counter64:
			val = berTLV(v.Type, berUintBytes(v.Uint))
		default:
			val = berTLV(v.Type, v.Bytes)
		}
		vbs = append(vbs, berTLV(sequence, append(eo, val...))...)
	}
	body := append(berInt(reqID), berInt(0)...)
	body = append(body, berInt(0)...)
	body = append(body, berTLV(sequence, vbs)...)
	msg := append(berInt(1), berTLV(OctetString, []byte(comm))...)
	msg = append(msg, berTLV(pduResponse, body)...)
	return berTLV(sequence, msg)
}
