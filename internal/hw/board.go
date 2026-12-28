package hw

// Материнская плата, BIOS, шасси и модули памяти (1.0.285).
//
// Модель и серийный номер системы (SMBIOS type 1) у серверов, собранных не
// у крупного производителя, часто остаются заводскими заглушками: у
// Supermicro — «Super Server» и «0123456789», у плат AMI — «To be filled by
// O.E.M.», «Default string». Настоящая модель платы при этом есть:
//   - ESXi: IPMI FRU («esxcli hardware ipmi fru list», запись Board — Part
//     Name, Manufacturer Name, Serial Number, Part Number; читается через
//     BMC, служба CIM не нужна) и CIM OMC_Card (пространство root/cimv2);
//     модули памяти — CIM OMC_PhysicalMemory; BIOS — hardware.biosInfo;
//   - Redfish: BiosVersion системы, Chassis (Model / SerialNumber /
//     PartNumber), коллекция Memory.
// Всё — только чтение. Заглушки в отчёт не попадают (Normalize →
// boardIdentity): вместо них «не заполнено производителем» и серийник платы.

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	boardMaxDIMMs = 64 // модулей памяти в отчёте
	// пространство имён и классы CIM ESXi (справочник VMware «CIM SMASH /
	// Server Management API»: OMC_Card — плата, OMC_PhysicalMemory — модули)
	cimInvNS       = "root/cimv2"
	cimBoardClass  = "OMC_Card"
	cimMemoryClass = "OMC_PhysicalMemory"
)

// stubExact — заводские заглушки SMBIOS / FRU (сравнение без регистра).
var stubExact = map[string]bool{
	"to be filled by o.e.m.": true, "to be filled by oem": true, "default string": true, "default": true,
	"system product name": true, "system serial number": true, "system manufacturer": true, "system version": true,
	"system name": true, "base board product name": true, "base board serial number": true, "baseboard serial number": true,
	"chassis serial number": true, "chassis manufacture": true, "chassis version": true, "type1productconfigid": true,
	"not specified": true, "not applicable": true, "not available": true, "not present": true, "unknown": true,
	"none": true, "n/a": true, "na": true, "null": true, "empty": true, "invalid": true, "oem": true, "o.e.m.": true,
	"sku": true, "serial": true, "0123456789": true, "123456789": true, "1234567890": true, "01234567890": true,
	"0123456789ab": true, "abcdefghijk": true, "-": true,
}

// isStub — пусто или заводская заглушка вместо значения.
func isStub(s string) bool {
	v := strings.ToLower(strings.TrimSpace(s))
	if v == "" || stubExact[v] {
		return true
	}
	if strings.Contains(v, "to be filled") || strings.Contains(v, "default string") || strings.Contains(v, "fill by oem") {
		return true
	}
	// один и тот же символ: «00000000», «XXXXXXXX», «FFFFFFFF-FFFF-…»
	z := strings.NewReplacer("-", "", " ", "", ".", "", ":", "").Replace(v)
	return len(z) >= 4 && strings.Count(z, z[:1]) == len(z)
}

// isStubModel — заглушка модели системы: общие заглушки и «Super Server»
// (так Supermicro называет систему, если сборщик не записал модель).
func isStubModel(s string) bool {
	return isStub(s) || strings.EqualFold(strings.TrimSpace(s), "super server")
}

func boardEmpty(b *report.HWBoard) bool {
	return b == nil || b.Vendor+b.Model+b.Serial+b.Part+b.Version+b.Product+b.BIOSVendor+b.BIOSVersion+b.BIOSDate+
		b.ChassisModel+b.ChassisSerial+b.AssetTag+b.UUID+b.StubModel+b.StubSerial == ""
}

// boardIdentity — заглушки вместо модели и серийника (Normalize; повторный
// вызов ничего не меняет). Модель системы с заглушкой убирается (исходный
// текст — в Board.StubModel), вместо неё — модель системы из IPMI FRU, если
// там не заглушка; серийник с заглушкой — серийником платы.
// BoardIdentity — то же для отчёта, пришедшего от агента (сервер панели:
// агенты до 1.0.285 присылают заглушки как есть).
func BoardIdentity(hw *report.Hardware) {
	if hw != nil {
		boardIdentity(hw)
	}
}

func boardIdentity(hw *report.Hardware) {
	b := hw.Board
	if b == nil {
		b = &report.HWBoard{}
	}
	for _, f := range []*string{&b.Vendor, &b.Model, &b.Serial, &b.Part, &b.Version, &b.Product, &b.BIOSVendor, &b.BIOSVersion,
		&b.ChassisModel, &b.ChassisSerial, &b.AssetTag, &b.UUID} {
		if isStub(*f) {
			*f = ""
		} else {
			*f = strings.TrimSpace(*f)
		}
	}
	if isStubModel(b.Model) {
		b.Model = ""
	}
	if isStubModel(b.Product) || strings.Contains(strings.ToUpper(b.Product), "BIOS") {
		b.Product = "" // у HPE запись Product в FRU — это «SYSTEM BIOS»
	}
	if strings.TrimSpace(hw.Model) != "" && isStubModel(hw.Model) {
		b.StubModel, hw.Model = strings.TrimSpace(hw.Model), ""
	}
	if hw.Model == "" && b.Product != "" {
		hw.Model = b.Product
	}
	if strings.TrimSpace(hw.Serial) != "" && isStub(hw.Serial) {
		b.StubSerial, hw.Serial = strings.TrimSpace(hw.Serial), ""
	}
	if hw.Serial == "" && b.Serial != "" {
		hw.Serial, b.SerialFromBoard = b.Serial, true
	}
	if strings.TrimSpace(hw.Vendor) != "" && isStub(hw.Vendor) {
		hw.Vendor = ""
	}
	if hw.Vendor == "" {
		hw.Vendor = b.Vendor
	}
	if boardEmpty(b) {
		hw.Board = nil
		return
	}
	hw.Board = b
	for i := range hw.DIMMs {
		if d := &hw.DIMMs[i]; d.Status != "" {
			d.Status = normStatus(d.Status)
		}
	}
}

// setIf — заполнить пустое поле.
func setIf(dst *string, v string) {
	if *dst == "" && !isStub(v) {
		*dst = trimTo(strings.TrimSpace(v), 120)
	}
}

// mergeBoard — сведения из src в hw.Board (только пустые поля); src не
// меняется (он может лежать в кэше).
func mergeBoard(hw *report.Hardware, src *report.HWBoard) {
	if boardEmpty(src) {
		return
	}
	if hw.Board == nil {
		hw.Board = &report.HWBoard{}
	}
	b := hw.Board
	for _, p := range [][2]*string{{&b.Vendor, &src.Vendor}, {&b.Model, &src.Model}, {&b.Serial, &src.Serial}, {&b.Part, &src.Part},
		{&b.Version, &src.Version}, {&b.Product, &src.Product}, {&b.BIOSVendor, &src.BIOSVendor}, {&b.BIOSVersion, &src.BIOSVersion},
		{&b.BIOSDate, &src.BIOSDate}, {&b.ChassisModel, &src.ChassisModel}, {&b.ChassisSerial, &src.ChassisSerial},
		{&b.AssetTag, &src.AssetTag}, {&b.UUID, &src.UUID}} {
		setIf(p[0], *p[1])
	}
	for _, s := range src.Sources {
		if !containsStr(b.Sources, s) {
			b.Sources = append(b.Sources, s)
		}
	}
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// fruKey — имя поля FRU без регистра, пробелов и дефисов («Part Name»,
// «PartName», «Entity-Instance»).
func fruKey(k string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(k) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// fruBoard — записи «esxcli hardware ipmi fru list»: Board — плата, Product —
// система, Chassis — шасси (берётся первая запись каждого типа с данными).
// true — найдена хотя бы одна.
func fruBoard(b *report.HWBoard, rows []map[string]string) bool {
	seen := map[string]bool{}
	for _, r := range rows {
		f := map[string]string{}
		for k, v := range r {
			f[fruKey(k)] = strings.TrimSpace(v)
		}
		typ := strings.ToLower(f["type"])
		name, part, serial := f["partname"], f["partnumber"], f["serialnumber"]
		if seen[typ] || isStub(name) && isStub(part) && isStub(serial) {
			continue
		}
		switch typ {
		case "board":
			setIf(&b.Vendor, f["manufacturername"])
			setIf(&b.Model, name)
			setIf(&b.Serial, serial)
			setIf(&b.Part, part)
			setIf(&b.Version, f["version"])
		case "product":
			if !strings.Contains(strings.ToUpper(name), "BIOS") {
				setIf(&b.Product, name)
			}
			setIf(&b.AssetTag, f["assettag"])
		case "chassis":
			setIf(&b.ChassisModel, firstNonEmpty(part, name))
			setIf(&b.ChassisSerial, serial)
		default:
			continue
		}
		seen[typ] = true
	}
	return len(seen) > 0
}

// cimBoard — плата из экземпляров OMC_Card: основная (HostingBoard) или первая.
func cimBoard(b *report.HWBoard, insts []map[string]string) bool {
	var pick map[string]string
	for _, m := range insts {
		if strings.EqualFold(m["HostingBoard"], "true") {
			pick = m
			break
		}
		if pick == nil && !isStub(firstNonEmpty(m["Model"], m["PartNumber"], m["SerialNumber"])) {
			pick = m
		}
	}
	if pick == nil {
		return false
	}
	setIf(&b.Vendor, pick["Manufacturer"])
	setIf(&b.Model, firstNonEmpty(pick["Model"], pick["ElementName"]))
	setIf(&b.Serial, pick["SerialNumber"])
	setIf(&b.Part, pick["PartNumber"])
	setIf(&b.Version, pick["Version"])
	return true
}

// cimMemType — CIM_PhysicalMemory.MemoryType (DMTF CIM 2.54).
var cimMemType = map[string]string{"17": "SDRAM", "20": "DDR", "21": "DDR2", "22": "BRAM", "23": "FB-DIMM", "24": "DDR3", "25": "FBD2",
	"26": "DDR4", "27": "LPDDR", "28": "LPDDR2", "29": "LPDDR3", "30": "LPDDR4", "32": "HBM", "33": "HBM2", "34": "DDR5", "35": "LPDDR5"}

// cimOpWorst — худшее состояние из OperationalStatus (CIM): 2 — норма,
// 3/4/5 — деградация / прогноз отказа, 6/7 — ошибка; иначе «нет данных».
func cimOpWorst(v string) string {
	st := ""
	for _, c := range strings.Split(v, ",") {
		switch strings.TrimSpace(c) {
		case "2":
			st = Worse(st, "ok")
		case "3", "4", "5":
			st = Worse(st, "warning")
		case "6", "7":
			st = Worse(st, "critical")
		}
	}
	return st
}

// cimDIMMs — модули памяти из OMC_PhysicalMemory (пустые слоты — без ёмкости).
func cimDIMMs(insts []map[string]string) []report.HWDimm {
	var out []report.HWDimm
	for i, m := range insts {
		if len(out) >= boardMaxDIMMs {
			break
		}
		capB, _ := strconv.ParseUint(strings.TrimSpace(m["Capacity"]), 10, 64)
		if capB == 0 {
			continue
		}
		d := report.HWDimm{Slot: trimTo(firstNonEmpty(m["ElementName"], m["BankLabel"], m["Caption"], m["Tag"], "DIMM "+strconv.Itoa(i+1)), 60),
			SizeMB: int(capB >> 20), Type: cimMemType[strings.TrimSpace(m["MemoryType"])], Status: cimOpWorst(m["OperationalStatus"])}
		if !strings.EqualFold(m["IsSpeedInMhz"], "false") {
			d.SpeedMHz = esxiInt(m["MaxMemorySpeed"])
		}
		setIf(&d.Vendor, m["Manufacturer"])
		setIf(&d.Part, m["PartNumber"])
		setIf(&d.Serial, m["SerialNumber"])
		out = append(out, d)
	}
	return out
}

// ---------------------------------------------------------------- ESXi

// boardInfo — плата, шасси и модули памяти хоста ESXi (только когда хост
// один: у vCenter с несколькими хостами общей «платы» нет). Результат и
// причины отказа кэшируются на 6 часов (сбой связи — на 15 минут).
func (e *esxi) boardInfo(ctx context.Context, hw *report.Hardware, hosts []*esxiHost, apiType string) {
	if len(hosts) != 1 || hosts[0].ref == "" || hosts[0].health == nil {
		return
	}
	h := hosts[0]
	key := "board|" + e.host + "|" + h.ref
	c, ok := esxiCacheGet(key)
	if !ok {
		c = e.readBoard(ctx, apiType, h, key)
	}
	mergeBoard(hw, c.board)
	hw.DIMMs = append([]report.HWDimm(nil), c.dimms...)
	model := ""
	if hw.Board != nil {
		model = hw.Board.Model
	}
	if c.note != "" && model == "" {
		hw.Notes = append(hw.Notes, c.note)
	}
}

func (e *esxi) readBoard(ctx context.Context, apiType string, h *esxiHost, key string) esxiCached {
	b := &report.HWBoard{}
	var why []string
	short := false
	x, err := e.newEsxcli(ctx, h.ref)
	if err == nil {
		var obj *xnode
		obj, err = x.exec(ctx, 20*time.Second, "ha-cli-handler-hardware-ipmi-fru", "vim.EsxCLI.hardware.ipmi.fru.list")
		if err == nil {
			if fruBoard(b, esxcliRows(obj)) {
				b.Sources = append(b.Sources, "IPMI FRU")
			} else {
				why = append(why, "IPMI FRU пуст (у сервера нет BMC или ESXi его не видит)")
			}
		}
	}
	if err != nil {
		if transientErr(err) {
			short = true
		} else {
			why = append(why, "IPMI FRU (esxcli hardware ipmi fru list) — "+boardErrText(err))
		}
	}
	dimms, reason, tr := e.cimInventory(ctx, apiType, h, b)
	short = short || tr
	if reason != "" {
		why = append(why, "CIM — "+reason)
	}
	note := ""
	if b.Model == "" && len(why) > 0 {
		note = h.prefix + "Модель материнской платы не получена: " + strings.Join(why, "; ") + ". Плата читается из IPMI FRU (нужны BMC в сервере и доступ " +
			"учётной записи к esxcli) или из службы CIM (esxcli system wbem set --enable true, порт 5989) — см. инструкцию, раздел «Плата и память ESXi»."
	}
	c := esxiCached{ok: true, board: b, dimms: dimms, note: note}
	ttl := esxiDenyFor
	if short {
		ttl = esxiRefreshGap
	}
	esxiCachePut(key, c, ttl)
	return c
}

// boardErrText — причина отказа одной строкой.
func boardErrText(err error) string {
	var pe *permErr
	if errors.As(err, &pe) {
		if pe.priv != "" {
			return "ESXi отказал учётной записи в правах (нужна привилегия «" + pe.priv + "»)"
		}
		return "ESXi отказал учётной записи в правах"
	}
	return trimTo(err.Error(), 160)
}

// cimInventory — плата (OMC_Card, если модели ещё нет) и модули памяти
// (OMC_PhysicalMemory) через службу CIM по тикету, с той же проверкой
// сертификата, что у cimLSI. reason — почему не получено; transient — сбой
// связи (повторить скоро).
func (e *esxi) cimInventory(ctx context.Context, apiType string, h *esxiHost, b *report.HWBoard) (dimms []report.HWDimm, reason string, transient bool) {
	plain := func(r string, _ time.Duration) string { return r }
	tg, n, ok := e.cimTicket(ctx, apiType, h, "deny|ciminv|"+e.host+"|"+h.ref, "CIM", plain)
	if !ok {
		return nil, n, n == ""
	}
	c := newCIMClient(tg.pin256, tg.pin1)
	url := "https://" + tg.addr + "/cimom"
	enum := func(class string) ([]map[string]string, error) {
		cctx, cancel, ok := extCtx(ctx, 20*time.Second)
		if !ok {
			return nil, errExtBudget
		}
		defer cancel()
		return cimEnumerate(cctx, c, url, tg.sid, cimInvNS, class)
	}
	why := func(err error) string {
		var pe *PinError
		var ce *cimError
		switch {
		case errors.As(err, &pe):
			return "сертификат службы CIM (" + tg.addr + ") не совпадает с сертификатом хоста — тикет не отправлен"
		case errors.Is(err, errCIMAuth):
			return "служба CIM не приняла тикет (esxcli system wbem get — проверка входа должна быть по паролю)"
		case errors.As(err, &ce):
			return "служба CIM: " + trimTo(ce.Error(), 120)
		case transientErr(err) || strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), "unreachable"):
			return "нет связи с " + tg.addr + ": служба CIM выключена или закрыт порт " + cimPort
		}
		return trimTo(err.Error(), 160)
	}
	if b.Model == "" {
		insts, err := enum(cimBoardClass)
		var ce *cimError
		switch {
		case err == errExtBudget:
			return nil, "", true
		case err != nil && !errors.As(err, &ce):
			// сертификат, тикет, связь — память тоже не прочитать
			return nil, why(err), false
		case err != nil:
			reason = why(err) // нет класса платы — память всё равно пробуем
		case cimBoard(b, insts):
			b.Sources = append(b.Sources, "CIM")
		default:
			reason = "класс " + cimBoardClass + " пуст"
		}
	}
	insts, err := enum(cimMemoryClass)
	if err == errExtBudget {
		return nil, reason, true
	}
	if err != nil {
		if reason == "" {
			reason = why(err)
		}
		return nil, reason, false
	}
	dimms = cimDIMMs(insts)
	if len(dimms) > 0 && !containsStr(b.Sources, "CIM") {
		b.Sources = append(b.Sources, "CIM")
	}
	return dimms, reason, false
}
