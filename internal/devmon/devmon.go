// Package devmon polls office devices over SNMP v2c: UPSes (UPS-MIB, RFC 1628,
// and APC PowerNet-MIB) and network printers / MFPs (Printer-MIB, RFC 3805,
// and Host Resources MIB). The same code runs in Zentrix CSL (devices it
// reaches directly) and in the agent (devices of the client's network).
package devmon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/snmp"
)

const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID = "1.3.6.1.2.1.1.2.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"

	// UPS-MIB (RFC 1628)
	upsMIB          = "1.3.6.1.2.1.33.1"
	upsManufacturer = upsMIB + ".1.1.0"
	upsModel        = upsMIB + ".1.2.0"
	upsSoftware     = upsMIB + ".1.3.0"
	upsName         = upsMIB + ".1.5.0"
	upsBattStatus   = upsMIB + ".2.1.0"
	upsMinutesLeft  = upsMIB + ".2.3.0"
	upsChargePct    = upsMIB + ".2.4.0"
	upsBattTemp     = upsMIB + ".2.7.0"
	upsInputV       = upsMIB + ".3.3.1.3.1"
	upsOutputSource = upsMIB + ".4.1.0"
	upsOutputV      = upsMIB + ".4.4.1.2.1"
	upsOutputLoad   = upsMIB + ".4.4.1.5.1"
	upsAlarmDescr   = upsMIB + ".6.2.1.2"
	upsTestResult   = upsMIB + ".7.3.0"
	upsWellKnown    = upsMIB + ".6.3."

	// APC PowerNet-MIB
	apc            = "1.3.6.1.4.1.318.1.1.1"
	apcModel       = apc + ".1.1.1.0"
	apcName        = apc + ".1.1.2.0"
	apcFirmware    = apc + ".1.2.1.0"
	apcSerial      = apc + ".1.2.3.0"
	apcBattStatus  = apc + ".2.1.1.0"
	apcBattDate    = apc + ".2.1.3.0"
	apcCapacity    = apc + ".2.2.1.0"
	apcBattTemp    = apc + ".2.2.2.0"
	apcRuntime     = apc + ".2.2.3.0"
	apcReplace     = apc + ".2.2.4.0"
	apcInputV      = apc + ".3.2.1.0"
	apcOutStatus   = apc + ".4.1.1.0"
	apcOutputV     = apc + ".4.2.1.0"
	apcOutputLoad  = apc + ".4.2.3.0"
	apcTestResult  = apc + ".7.2.3.0"
	apcTestDate    = apc + ".7.2.4.0"
	apcEnterprise  = "1.3.6.1.4.1.318."
	hrPrinterState = "1.3.6.1.2.1.25.3.5.1.1"
	hrPrinterErr   = "1.3.6.1.2.1.25.3.5.1.2"
	hrDeviceDescr  = "1.3.6.1.2.1.25.3.2.1.3"
	prtSerial      = "1.3.6.1.2.1.43.5.1.1.17"
	prtLifeCount   = "1.3.6.1.2.1.43.10.2.1.4"
	prtSupClass    = "1.3.6.1.2.1.43.11.1.1.4"
	prtSupType     = "1.3.6.1.2.1.43.11.1.1.5"
	prtSupDescr    = "1.3.6.1.2.1.43.11.1.1.6"
	prtSupMax      = "1.3.6.1.2.1.43.11.1.1.8"
	prtSupLevel    = "1.3.6.1.2.1.43.11.1.1.9"
	prtSupColorIdx = "1.3.6.1.2.1.43.11.1.1.3"
	prtColorant    = "1.3.6.1.2.1.43.12.1.1.4"
	prtConsole     = "1.3.6.1.2.1.43.16.5.1.2"
)

// ErrNotUPS / ErrNotPrinter: the device answers SNMP but has no such MIB.
var (
	ErrNotUPS     = errors.New("устройство отвечает по SNMP, но не сообщает данных ИБП (нет UPS-MIB / APC PowerNet-MIB). Если это ИБП — включите в его сетевой карте SNMP v1/v2c и протокол RFC 1628 (UPS-MIB)")
	ErrNotPrinter = errors.New("устройство отвечает по SNMP, но не сообщает данных принтера (нет Printer-MIB). Проверьте, что указан адрес принтера, а не компьютера, к которому он подключён")
)

// Addr returns host:port for SNMP (port 161 by default).
func Addr(host string, port int) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if port <= 0 {
		port = 161
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// Client creates an SNMP client for a device.
func Client(addr, community string) *snmp.Client {
	if community == "" {
		community = "public"
	}
	return &snmp.Client{Addr: addr, Community: community, Timeout: 2 * time.Second, Retries: 1}
}

// Collect polls a device of the given kind ("ups" or "printer").
func Collect(ctx context.Context, kind, addr, community string) (*report.UPS, *report.Printer, error) {
	c := Client(addr, community)
	switch kind {
	case "ups":
		u, err := PollUPS(ctx, c)
		return u, nil, err
	case "printer":
		p, err := PollPrinter(ctx, c)
		return nil, p, err
	}
	return nil, nil, fmt.Errorf("неизвестный тип устройства %q", kind)
}

type vals map[string]snmp.Value

func get(ctx context.Context, c *snmp.Client, oids ...string) (vals, error) {
	out := vals{}
	// small requests: some UPS cards answer tooBig / nothing to 20 OIDs at once
	for i := 0; i < len(oids); i += 8 {
		j := i + 8
		if j > len(oids) {
			j = len(oids)
		}
		vs, err := c.Get(ctx, oids[i:j]...)
		if err != nil {
			if i == 0 {
				return nil, err
			}
			continue
		}
		for _, v := range vs {
			if !v.Missing() {
				out[v.OID] = v
			}
		}
	}
	return out, nil
}

func (m vals) str(oid string) string {
	v, ok := m[oid]
	if !ok {
		return ""
	}
	return clean(v.String())
}

// num returns the integer value and whether it is present.
func (m vals) num(oid string) (int64, bool) {
	v, ok := m[oid]
	if !ok {
		return 0, false
	}
	switch v.Type {
	case snmp.Integer:
		return v.Int, true
	case snmp.OctetString:
		n, err := strconv.ParseInt(strings.TrimSpace(v.String()), 10, 64)
		return n, err == nil
	}
	return int64(v.Uint), true
}

func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 0xfffd {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// PollUPS reads the state of a UPS. APC values are preferred when the card
// implements PowerNet-MIB (more precise), UPS-MIB is the standard fallback.
func PollUPS(ctx context.Context, c *snmp.Client) (*report.UPS, error) {
	m, err := get(ctx, c, oidSysName, oidSysObjectID, upsManufacturer, upsModel, upsSoftware, upsName, upsBattStatus, upsMinutesLeft,
		upsChargePct, upsBattTemp, upsInputV, upsOutputSource, upsOutputV, upsOutputLoad, upsTestResult,
		apcModel, apcName, apcFirmware, apcSerial, apcBattStatus, apcBattDate, apcCapacity, apcBattTemp,
		apcRuntime, apcReplace, apcInputV, apcOutStatus, apcOutputV, apcOutputLoad, apcTestResult, apcTestDate)
	if err != nil {
		return nil, err
	}
	u := &report.UPS{Source: "snmp", BatteryPct: -1, RuntimeMin: -1, LoadPct: -1, At: time.Now().UTC()}
	isAPC := m.str(apcModel) != "" || m.str(apcBattStatus) != ""
	hasStd := m.str(upsModel) != "" || m.str(upsBattStatus) != "" || m.str(upsOutputSource) != ""
	if !isAPC && !hasStd {
		return nil, ErrNotUPS
	}
	u.Name = first(m.str(apcName), m.str(upsName), m.str(oidSysName))
	u.Model = first(m.str(apcModel), m.str(upsModel))
	u.Manufacturer = m.str(upsManufacturer)
	if u.Manufacturer == "" && (isAPC || strings.HasPrefix(m.str(oidSysObjectID), apcEnterprise)) {
		u.Manufacturer = "APC"
	}
	u.Serial = m.str(apcSerial)
	u.Firmware = first(m.str(apcFirmware), m.str(upsSoftware))
	u.BatteryDate = m.str(apcBattDate)
	u.SelfTestDate = m.str(apcTestDate)

	// on battery
	if n, ok := m.num(apcOutStatus); ok {
		u.OnBattery = n == 3
		u.Fault = n == 10 // hardware failure bypass
	} else if n, ok := m.num(upsOutputSource); ok {
		u.OnBattery = n == 5
	}
	// battery status
	u.BatteryStatus = "unknown"
	if n, ok := m.num(apcBattStatus); ok {
		u.BatteryStatus = map[int64]string{2: "normal", 3: "low", 4: "depleted"}[n]
	} else if n, ok := m.num(upsBattStatus); ok {
		u.BatteryStatus = map[int64]string{2: "normal", 3: "low", 4: "depleted"}[n]
	}
	if u.BatteryStatus == "" {
		u.BatteryStatus = "unknown"
	}
	if n, ok := m.num(apcCapacity); ok {
		u.BatteryPct = clampPct(n)
	} else if n, ok := m.num(upsChargePct); ok {
		u.BatteryPct = clampPct(n)
	}
	if v, ok := m[apcRuntime]; ok && v.Type == snmp.TimeTicks {
		u.RuntimeMin = int(v.Uint / 100 / 60)
	} else if n, ok := m.num(upsMinutesLeft); ok && n >= 0 {
		u.RuntimeMin = int(n)
	}
	if n, ok := m.num(apcReplace); ok {
		u.ReplaceBattery = n == 2
	}
	if n, ok := m.num(apcOutputLoad); ok {
		u.LoadPct = int(n)
	} else if n, ok := m.num(upsOutputLoad); ok {
		u.LoadPct = int(n)
	}
	if n, ok := m.num(apcInputV); ok {
		u.InputV = float64(n)
	} else if n, ok := m.num(upsInputV); ok {
		u.InputV = float64(n)
	}
	if n, ok := m.num(apcOutputV); ok {
		u.OutputV = float64(n)
	} else if n, ok := m.num(upsOutputV); ok {
		u.OutputV = float64(n)
	}
	if n, ok := m.num(apcBattTemp); ok && n > 0 && n < 100 {
		u.TempC = float64(n)
	} else if n, ok := m.num(upsBattTemp); ok && n > 0 && n < 100 {
		u.TempC = float64(n)
	}
	if n, ok := m.num(apcTestResult); ok {
		u.SelfTest = map[int64]string{1: "ok", 2: "failed"}[n]
	} else if n, ok := m.num(upsTestResult); ok {
		u.SelfTest = map[int64]string{1: "ok", 2: "ok", 3: "failed"}[n]
	}
	// UPS-MIB alarm table: well-known alarms
	if al, err := c.Walk(ctx, upsAlarmDescr, 32); err == nil {
		for _, v := range al {
			o := v.String()
			if v.Type == snmp.ObjectID {
				o = v.OIDValue()
			}
			if !strings.HasPrefix(o, upsWellKnown) {
				continue
			}
			code, _ := strconv.Atoi(strings.TrimPrefix(o, upsWellKnown))
			switch code {
			case 1:
				u.ReplaceBattery = true
			case 2:
				u.OnBattery = true
			case 3:
				if u.BatteryStatus == "normal" || u.BatteryStatus == "unknown" {
					u.BatteryStatus = "low"
				}
			case 4:
				u.BatteryStatus = "depleted"
			case 8:
				u.Overload = true
			case 18:
				u.Fault = true
			case 19:
				u.SelfTest = "failed"
			default:
				if t := upsAlarmNames[code]; t != "" {
					u.Alarms = append(u.Alarms, t)
				}
			}
		}
	}
	return u, nil
}

var upsAlarmNames = map[int]string{
	5: "температура вне допустимых пределов", 6: "входное напряжение вне нормы", 7: "выходное напряжение вне нормы",
	9: "работа в режиме байпаса", 10: "неисправен байпас", 13: "неисправно зарядное устройство", 14: "выход ИБП отключён",
	15: "ИБП выключен", 16: "неисправен вентилятор", 17: "сгорел предохранитель", 20: "нет связи с ИБП",
	22: "ожидается отключение", 23: "отключение неизбежно",
}

func clampPct(n int64) int {
	if n < 0 {
		return -1
	}
	if n > 100 {
		return 100
	}
	return int(n)
}

func first(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

// printer errors: hrPrinterDetectedErrorState bits (RFC 3805 / 2790)
var printerBits = []struct {
	byte, mask int
	code       string
}{
	{0, 0x80, "lowpaper"}, {0, 0x40, "nopaper"}, {0, 0x20, "lowtoner"}, {0, 0x10, "notoner"}, {0, 0x08, "door"},
	{0, 0x04, "jam"}, {0, 0x02, "offline"}, {0, 0x01, "service"}, {1, 0x80, "trayMissing"}, {1, 0x40, "outputMissing"},
	{1, 0x20, "supplyMissing"}, {1, 0x10, "outputNearFull"}, {1, 0x08, "outputFull"}, {1, 0x04, "trayEmpty"}, {1, 0x02, "maintenance"},
}

// PrinterErrorText: the code of a printer error in plain words.
var PrinterErrorText = map[string]string{
	"lowpaper": "мало бумаги", "nopaper": "нет бумаги", "lowtoner": "мало тонера", "notoner": "закончился тонер",
	"door": "открыта крышка", "jam": "замятие бумаги", "offline": "принтер не в сети (offline)", "service": "требуется обслуживание",
	"trayMissing": "нет лотка", "outputMissing": "нет выходного лотка", "supplyMissing": "не установлен расходный материал",
	"outputNearFull": "выходной лоток почти полон", "outputFull": "выходной лоток полон", "trayEmpty": "лоток пуст",
	"maintenance": "пора плановое обслуживание",
}

// PollPrinter reads the state of a printer.
func PollPrinter(ctx context.Context, c *snmp.Client) (*report.Printer, error) {
	m, err := get(ctx, c, oidSysName, oidSysDescr)
	if err != nil {
		return nil, err
	}
	p := &report.Printer{Name: m.str(oidSysName), Status: "unknown", At: time.Now().UTC()}
	sup, _ := c.Walk(ctx, prtSupDescr, 32)
	st, _ := c.Walk(ctx, hrPrinterState, 4)
	if len(sup) == 0 && len(st) == 0 {
		if s, _ := c.Walk(ctx, prtSerial, 1); len(s) == 0 {
			return nil, ErrNotPrinter
		}
	}
	idx := "1"
	if len(st) > 0 {
		idx = st[0].OID[len(hrPrinterState)+1:]
		p.Status = map[int64]string{1: "other", 2: "unknown", 3: "idle", 4: "printing", 5: "warmup"}[st[0].Int]
	}
	d, _ := get(ctx, c, hrDeviceDescr+"."+idx, hrPrinterErr+"."+idx)
	p.Model = first(d.str(hrDeviceDescr+"."+idx), firstLine(m.str(oidSysDescr)))
	p.Manufacturer = vendorOf(p.Model + " " + m.str(oidSysDescr))
	if v, ok := d[hrPrinterErr+"."+idx]; ok {
		for _, b := range printerBits {
			if b.byte < len(v.Bytes) && int(v.Bytes[b.byte])&b.mask != 0 {
				p.Errors = append(p.Errors, b.code)
			}
		}
	}
	if s, _ := c.Walk(ctx, prtSerial, 1); len(s) > 0 {
		p.Serial = clean(s[0].String())
	}
	if s, _ := c.Walk(ctx, prtLifeCount, 1); len(s) > 0 {
		if s[0].Type == snmp.Integer {
			p.Pages = s[0].Int
		} else {
			p.Pages = int64(s[0].Uint)
		}
	}
	if s, _ := c.Walk(ctx, prtConsole, 4); len(s) > 0 {
		var lines []string
		for _, l := range s {
			if t := clean(l.String()); t != "" {
				lines = append(lines, t)
			}
		}
		p.Console = strings.Join(lines, " · ")
	}
	if len(sup) > 0 {
		tab := map[string]map[string]snmp.Value{}
		for _, col := range []string{prtSupClass, prtSupType, prtSupMax, prtSupLevel, prtSupColorIdx} {
			vs, _ := c.Walk(ctx, col, 32)
			tab[col] = map[string]snmp.Value{}
			for _, v := range vs {
				tab[col][v.OID[len(col)+1:]] = v
			}
		}
		colors := map[string]string{}
		if vs, _ := c.Walk(ctx, prtColorant, 16); len(vs) > 0 {
			for _, v := range vs {
				// index: hrDeviceIndex.colorantIndex
				k := v.OID[len(prtColorant)+1:]
				if i := strings.LastIndexByte(k, '.'); i >= 0 {
					k = k[i+1:]
				}
				colors[k] = strings.ToLower(clean(v.String()))
			}
		}
		for _, v := range sup {
			k := v.OID[len(prtSupDescr)+1:]
			s := report.Supply{Name: clean(v.String()), Pct: -1}
			if s.Name == "" {
				continue
			}
			typ := tab[prtSupType][k].Int
			s.Kind = supplyKind(typ, s.Name)
			s.Waste = tab[prtSupClass][k].Int == 4 || typ == 4 || typ == 8
			max, lvl := tab[prtSupMax][k].Int, tab[prtSupLevel][k].Int
			_, hasLvl := tab[prtSupLevel][k]
			switch {
			case !hasLvl:
			case lvl == -3:
				s.Pct = -2
			case lvl < 0 || max == 0:
			case max > 0:
				s.Pct = int(lvl * 100 / max)
				if s.Pct > 100 {
					s.Pct = 100
				}
			case max == -2 && lvl >= 0 && lvl <= 100:
				s.Pct = int(lvl) // unknown capacity: some devices report percent
			}
			if ci, ok := tab[prtSupColorIdx][k]; ok && ci.Int > 0 {
				s.Color = colors[strconv.FormatInt(ci.Int, 10)]
			}
			if s.Color == "" {
				s.Color = colorOf(s.Name)
			}
			p.Supplies = append(p.Supplies, s)
		}
	}
	return p, nil
}

func supplyKind(typ int64, name string) string {
	switch typ {
	case 3, 21:
		return "toner"
	case 4, 8:
		return "waste"
	case 5, 6, 7:
		return "ink"
	case 9:
		return "drum"
	case 15:
		return "fuser"
	}
	l := strings.ToLower(name)
	switch {
	case strings.Contains(l, "toner") || strings.Contains(l, "тонер"):
		if strings.Contains(l, "waste") || strings.Contains(l, "отработ") {
			return "waste"
		}
		return "toner"
	case strings.Contains(l, "drum") || strings.Contains(l, "барабан") || strings.Contains(l, "imaging") || strings.Contains(l, "фотобарабан"):
		return "drum"
	case strings.Contains(l, "ink") || strings.Contains(l, "чернил"):
		return "ink"
	case strings.Contains(l, "fuser") || strings.Contains(l, "печк"):
		return "fuser"
	}
	return "other"
}

func colorOf(name string) string {
	l := strings.ToLower(name)
	for _, c := range []string{"black", "cyan", "magenta", "yellow"} {
		if strings.Contains(l, c) {
			return c
		}
	}
	for k, c := range map[string]string{"черн": "black", "голуб": "cyan", "пурпур": "magenta", "желт": "yellow", "жёлт": "yellow"} {
		if strings.Contains(l, k) {
			return c
		}
	}
	return ""
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, ";\r\n"); i > 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

var vendors = []string{"HP", "Hewlett-Packard", "Canon", "Kyocera", "Xerox", "Brother", "Ricoh", "Konica Minolta", "Epson", "Samsung", "Lexmark", "Sharp", "OKI", "Pantum", "Toshiba", "Develop", "Katusha", "Катюша"}

func vendorOf(s string) string {
	l := strings.ToLower(s)
	for _, v := range vendors {
		if strings.Contains(l, strings.ToLower(v)) {
			if v == "Hewlett-Packard" {
				return "HP"
			}
			return v
		}
	}
	return ""
}

// Identify asks a device (IP or IP:port) for SNMP with the community «public» and tells
// whether it is a UPS or a printer: ("ups" | "printer" | "", product).
func Identify(ctx context.Context, ip string, timeout time.Duration) (string, string) {
	addr := ip
	if _, _, err := net.SplitHostPort(ip); err != nil {
		addr = Addr(ip, 161)
	}
	c := &snmp.Client{Addr: addr, Community: "public", Timeout: timeout, Retries: 0}
	vs, err := c.Get(ctx, oidSysDescr, oidSysObjectID, upsModel, apcModel, upsManufacturer)
	if err != nil {
		return "", ""
	}
	m := vals{}
	for _, v := range vs {
		if !v.Missing() {
			m[v.OID] = v
		}
	}
	if model := first(m.str(apcModel), m.str(upsModel)); model != "" {
		mf := m.str(upsManufacturer)
		if mf == "" && m.str(apcModel) != "" {
			mf = "APC"
		}
		return "ups", strings.TrimSpace(mf + " " + model)
	}
	if s, _ := c.Walk(ctx, prtSupDescr, 1); len(s) > 0 {
		model := ""
		if st, _ := c.Walk(ctx, hrPrinterState, 1); len(st) > 0 {
			idx := st[0].OID[len(hrPrinterState)+1:]
			if d, _ := c.Get(ctx, hrDeviceDescr+"."+idx); len(d) == 1 && !d[0].Missing() {
				model = clean(d[0].String())
			}
		}
		if model == "" {
			model = firstLine(m.str(oidSysDescr))
		}
		return "printer", model
	}
	return "", ""
}

const (
	networkSysUpTime    = "1.3.6.1.2.1.1.3.0"
	networkIfDescr      = "1.3.6.1.2.1.2.2.1.2"
	networkIfOper       = "1.3.6.1.2.1.2.2.1.8"
	networkIfIn32       = "1.3.6.1.2.1.2.2.1.10"
	networkIfOut32      = "1.3.6.1.2.1.2.2.1.16"
	networkIfInErr      = "1.3.6.1.2.1.2.2.1.14"
	networkIfOutErr     = "1.3.6.1.2.1.2.2.1.20"
	networkIfName       = "1.3.6.1.2.1.31.1.1.1.1"
	networkIfIn64       = "1.3.6.1.2.1.31.1.1.1.6"
	networkIfOut64      = "1.3.6.1.2.1.31.1.1.1.10"
	networkIfAlias      = "1.3.6.1.2.1.31.1.1.1.18"
	networkCPU          = "1.3.6.1.2.1.25.3.3.1.2"
	networkStorageDescr = "1.3.6.1.2.1.25.2.3.1.3"
	networkStorageSize  = "1.3.6.1.2.1.25.2.3.1.5"
	networkStorageUsed  = "1.3.6.1.2.1.25.2.3.1.6"
	networkStorageUnit  = "1.3.6.1.2.1.25.2.3.1.4"
	networkStorageType  = "1.3.6.1.2.1.25.2.3.1.2"
)

// PollNetwork polls standard system, interface and host-resource MIBs and
// optional vendor scalar OIDs for any registered network appliance.
func PollNetwork(ctx context.Context, cfg report.SNMPProbe, prev *report.NetworkSNMP) (*report.NetworkSNMP, error) {
	c := Client(cfg.Address, cfg.Community)
	now := time.Now().UTC()
	st := &report.NetworkSNMP{CollectedAt: now}
	base, err := get(ctx, c, oidSysName, oidSysDescr, oidSysObjectID, networkSysUpTime)
	if err != nil {
		return nil, err
	}
	st.SysName, st.SysDescr, st.SysObjectID = base.str(oidSysName), firstLine(base.str(oidSysDescr)), base.str(oidSysObjectID)
	if n, ok := base.num(networkSysUpTime); ok && n >= 0 {
		st.UptimeSec = n / 100
	}

	readScalar := func(oid string) (float64, bool) {
		oid = strings.TrimSpace(oid)
		if oid == "" {
			return 0, false
		}
		vs, e := c.Get(ctx, oid)
		if e != nil || len(vs) == 0 || vs[0].Missing() {
			return 0, false
		}
		if vs[0].Type == snmp.OctetString {
			f, e := strconv.ParseFloat(strings.TrimSpace(vs[0].String()), 64)
			return f, e == nil
		}
		if vs[0].Type == snmp.Integer {
			return float64(vs[0].Int), true
		}
		return float64(vs[0].Uint), true
	}
	cpuOID, tempOID := cfg.CPUOID, cfg.TempOID
	switch strings.ToLower(strings.TrimSpace(cfg.Profile)) {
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
	cpuOK := false
	if v, ok := readScalar(cpuOID); ok && v >= 0 && v <= 100 {
		st.CPUPercent, cpuOK = int(v), true
	}
	if v, ok := readScalar(tempOID); ok && v > -40 && v < 200 {
		st.TemperatureC = v
	}
	mu, muOK := readScalar(cfg.MemUsedOID)
	mt, mtOK := readScalar(cfg.MemTotalOID)
	memOK := false
	if muOK && mtOK && mu >= 0 && mt > 0 {
		st.MemUsedBytes, st.MemTotalBytes, memOK = uint64(mu), uint64(mt), true
	}

	// the vendor OID (set in the card or by the profile) wins over the
	// generic HOST-RESOURCES-MIB processor table
	if cpu, e := c.Walk(ctx, networkCPU, 128); !cpuOK && e == nil && len(cpu) > 0 {
		total := 0
		for _, v := range cpu {
			total += int(v.Uint)
		}
		st.CPUPercent = total / len(cpu)
	}
	descr, _ := c.Walk(ctx, networkStorageDescr, 128)
	sizes, _ := c.Walk(ctx, networkStorageSize, 128)
	used, _ := c.Walk(ctx, networkStorageUsed, 128)
	units, _ := c.Walk(ctx, networkStorageUnit, 128)
	types, _ := c.Walk(ctx, networkStorageType, 128)
	type row struct {
		desc, typ        string
		size, used, unit uint64
	}
	rows := map[string]*row{}
	suffix := func(oid string) string { return oid[strings.LastIndexByte(oid, '.')+1:] }
	for _, v := range descr {
		k := suffix(v.OID)
		if rows[k] == nil {
			rows[k] = &row{unit: 1}
		}
		rows[k].desc = clean(v.String())
	}
	for _, v := range sizes {
		k := suffix(v.OID)
		if rows[k] == nil {
			rows[k] = &row{unit: 1}
		}
		rows[k].size = v.Uint
	}
	for _, v := range used {
		k := suffix(v.OID)
		if rows[k] == nil {
			rows[k] = &row{unit: 1}
		}
		rows[k].used = v.Uint
	}
	for _, v := range types {
		k := suffix(v.OID)
		if rows[k] == nil {
			rows[k] = &row{unit: 1}
		}
		rows[k].typ = v.OIDValue()
	}
	for _, v := range units {
		k := suffix(v.OID)
		if rows[k] == nil {
			rows[k] = &row{unit: 1}
		}
		if v.Uint > 0 {
			rows[k].unit = v.Uint
		}
	}
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sortIndexes(keys)
	memFromTable, memCache := false, uint64(0)
	for _, k := range keys {
		x := rows[k]
		if x.size == 0 {
			continue
		}
		item := report.NetworkSNMPStorage{Description: trimText(x.desc, 120), Kind: StorageKind(x.typ, x.desc), SizeBytes: x.size * x.unit, UsedBytes: x.used * x.unit}
		if item.SizeBytes > 0 {
			item.UsedPct = float64(item.UsedBytes) * 100 / float64(item.SizeBytes)
		}
		st.Storage = append(st.Storage, item)
		// physical memory from the storage table only when the card has no
		// vendor memory OIDs; the first RAM row wins (no «Cached memory»)
		if item.Kind == StorageRAM && !memOK {
			st.MemTotalBytes, st.MemUsedBytes, memOK, memFromTable = item.SizeBytes, item.UsedBytes, true, true
		}
		if IsLinuxMemoryCache(x.desc) {
			memCache += item.UsedBytes
		}
	}
	if memFromTable && memCache < st.MemUsedBytes {
		st.MemUsedBytes -= memCache // net-snmp counts buffers and page cache as used
	}
	names, e := c.Walk(ctx, networkIfName, 256)
	if e != nil || len(names) == 0 {
		names, _ = c.Walk(ctx, networkIfDescr, 256)
	}
	prevByIndex := map[int]report.NetworkSNMPIf{}
	if prev != nil {
		for _, x := range prev.Ifs {
			prevByIndex[x.Index] = x
		}
	}
	for _, name := range names {
		idxText := name.OID[strings.LastIndexByte(name.OID, '.')+1:]
		idx, e := strconv.Atoi(idxText)
		if e != nil || idx <= 0 {
			continue
		}
		ifc := report.NetworkSNMPIf{Index: idx, Name: trimText(name.String(), 120)}
		vs, e := c.Get(ctx, networkIfOper+"."+idxText, networkIfIn64+"."+idxText, networkIfOut64+"."+idxText, networkIfAlias+"."+idxText, networkIfInErr+"."+idxText, networkIfOutErr+"."+idxText)
		if e != nil {
			continue
		}
		has64 := true
		for _, v := range vs {
			switch {
			case strings.HasPrefix(v.OID, networkIfOper+"."):
				ifc.Up = v.Int == 1 || v.Uint == 1
			case strings.HasPrefix(v.OID, networkIfIn64+"."):
				if v.Missing() {
					has64 = false
				} else {
					ifc.InOctets = v.Uint
				}
			case strings.HasPrefix(v.OID, networkIfOut64+"."):
				if !v.Missing() {
					ifc.OutOctets = v.Uint
				}
			case strings.HasPrefix(v.OID, networkIfAlias+"."):
				if !v.Missing() {
					ifc.Alias = trimText(v.String(), 120)
				}
			case strings.HasPrefix(v.OID, networkIfInErr+"."):
				ifc.InErrors = v.Uint
			case strings.HasPrefix(v.OID, networkIfOutErr+"."):
				ifc.OutErrors = v.Uint
			}
		}
		if !has64 {
			ifc.Counter64 = false
			if old, e := c.Get(ctx, networkIfIn32+"."+idxText, networkIfOut32+"."+idxText); e == nil && len(old) == 2 {
				ifc.InOctets, ifc.OutOctets = old[0].Uint, old[1].Uint
			}
		} else {
			ifc.Counter64 = true
		}
		if old, ok := prevByIndex[idx]; ok && prev != nil {
			dt := now.Sub(prev.CollectedAt).Seconds()
			if dt > 0 && old.Counter64 == ifc.Counter64 {
				ifc.InBps = rate(old.InOctets, ifc.InOctets, ifc.Counter64, dt)
				ifc.OutBps = rate(old.OutOctets, ifc.OutOctets, ifc.Counter64, dt)
			}
		}
		st.Ifs = append(st.Ifs, ifc)
	}
	return st, nil
}

func rate(prev, cur uint64, is64 bool, dt float64) float64 {
	var delta uint64
	if cur >= prev {
		delta = cur - prev
	} else if !is64 && prev <= 0xffffffff {
		delta = cur + (0x100000000 - prev)
	} else {
		return 0
	}
	bps := float64(delta) * 8 / dt
	if bps > 400e9 {
		return 0
	}
	return bps
}

func trimText(s string, max int) string {
	s = clean(s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}
