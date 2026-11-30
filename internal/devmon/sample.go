package devmon

import "github.com/zigorminsk-debug/dashboard-client/internal/snmp"

// Sample MIBs of real devices (shortened) for tests and the demo: an APC
// Smart-UPS with a network card and an HP LaserJet MFP.

func str(s string) snmp.Value  { return snmp.Value{Type: snmp.OctetString, Bytes: []byte(s)} }
func num(n int64) snmp.Value   { return snmp.Value{Type: snmp.Integer, Int: n} }
func gauge(n int) snmp.Value   { return snmp.Value{Type: snmp.Gauge32, Uint: uint64(n)} }
func ticks(n int64) snmp.Value { return snmp.Value{Type: snmp.TimeTicks, Uint: uint64(n)} }

// SampleUPS: APC Smart-UPS 1500 on mains, battery 100 %, 42 min, load 31 %.
// Both PowerNet-MIB and UPS-MIB, like AP9630/AP9640 cards.
func SampleUPS() map[string]snmp.Value {
	return map[string]snmp.Value{
		oidSysDescr:     str("APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.9.6 PN:apc_hw05_aos_696.bin AF1:v6.9.6 AN1:apc_hw05_sumx_696.bin MN:AP9630 HR:05 SN: 5A1234E56789 MD:01/15/2019)"),
		oidSysObjectID:  snmp.OID("1.3.6.1.4.1.318.1.3.27"),
		oidSysName:      str("ups-office"),
		apcModel:        str("Smart-UPS 1500"),
		apcName:         str("UPS_IDEN"),
		apcFirmware:     str("UPS 09.3 (ID18)"),
		apcSerial:       str("AS1234567890"),
		apcBattStatus:   num(2),
		apcBattDate:     str("03/14/2023"),
		apcCapacity:     gauge(100),
		apcBattTemp:     gauge(27),
		apcRuntime:      ticks(42 * 60 * 100),
		apcReplace:      num(1),
		apcInputV:       gauge(229),
		apcOutStatus:    num(2),
		apcOutputV:      gauge(230),
		apcOutputLoad:   gauge(31),
		apcTestResult:   num(1),
		apcTestDate:     str("11/02/2026"),
		upsManufacturer: str("APC"),
		upsModel:        str("Smart-UPS 1500"),
		upsBattStatus:   num(2),
		upsChargePct:    num(100),
		upsMinutesLeft:  num(42),
		upsOutputSource: num(3),
	}
}

// SamplePrinter: HP LaserJet MFP M428fdn, idle, black toner 8 %, drum 64 %.
func SamplePrinter() map[string]snmp.Value {
	return map[string]snmp.Value{
		oidSysDescr:             str("HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012,CIDATE 06/17/2024"),
		oidSysObjectID:          snmp.OID("1.3.6.1.4.1.11.2.3.9.1"),
		oidSysName:              str("NPI8C2F1A"),
		hrPrinterState + ".1":   num(3),
		hrPrinterErr + ".1":     {Type: snmp.OctetString, Bytes: []byte{0x00, 0x00}},
		hrDeviceDescr + ".1":    str("HP LaserJet MFP M428fdn"),
		prtSerial + ".1":        str("PHBLL12345"),
		prtLifeCount + ".1.1":   {Type: snmp.Counter32, Uint: 48213},
		prtConsole + ".1.1":     str("Готов"),
		prtSupDescr + ".1.1":    str("Black Cartridge HP CF259X"),
		prtSupDescr + ".1.2":    str("Imaging Drum HP CF232A"),
		prtSupClass + ".1.1":    num(3),
		prtSupClass + ".1.2":    num(3),
		prtSupType + ".1.1":     num(21),
		prtSupType + ".1.2":     num(9),
		prtSupMax + ".1.1":      num(10000),
		prtSupMax + ".1.2":      num(23000),
		prtSupLevel + ".1.1":    num(800),
		prtSupLevel + ".1.2":    num(14720),
		prtSupColorIdx + ".1.1": num(1),
		prtSupColorIdx + ".1.2": num(0),
		prtColorant + ".1.1":    str("black"),
	}
}

// OID names for tests and the demo (change the state of a fake device).
const (
	OIDAPCOutputStatus = apcOutStatus
	OIDAPCCapacity     = apcCapacity
	OIDAPCRuntime      = apcRuntime
	OIDAPCReplace      = apcReplace
	OIDAPCBattStatus   = apcBattStatus
	OIDPrinterErrors   = hrPrinterErr + ".1"
	OIDPrinterBlack    = prtSupLevel + ".1.1"
	OIDPrinterPages    = prtLifeCount + ".1.1"
)
