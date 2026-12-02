package snmp

import "testing"

// Fuzz (audit stage 3): an SNMP answer from a device (or a spoofed UDP
// packet) must not panic the parser.
func FuzzParseSNMP(f *testing.F) {
	vals := []Value{{OID: "1.3.6.1.2.1.1.5.0", Type: OctetString, Bytes: []byte("router")}, {OID: "1.3.6.1.2.1.1.3.0", Type: TimeTicks, Uint: 12345}}
	f.Add(buildResponse("public", 7, vals))
	f.Add([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		parseSNMP(b)
		decodeOID(b)
	})
}
