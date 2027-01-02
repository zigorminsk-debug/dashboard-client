package admin

// «Инвентаризация» (item 10 of the owner's plan): one table of the equipment
// of all clients, assembled from what Zentrix CSL already knows — agents'
// reports (manufacturer, model, serial, CPU, RAM, OS), servers polled over
// ESXi / iDRAC / iLO / SSH, UPSes and printers polled over SNMP, UPSes on USB
// and (optionally) the devices found by the agents' network scans.
// GET /api/inventory?client=&lan=1 — JSON; GET /api/inventory.csv — for Excel.

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// InvItem is one row of the inventory.
type InvItem struct {
	ClientID string     `json:"clientId"`
	Client   string     `json:"client"`
	Type     string     `json:"type"` // server | pc | esxi | bmc | ssh | ups | printer | lan | router | switch | managed_switch | nas | camera | nvr | ip_pbx | ip_phone
	TypeName string     `json:"typeName"`
	Name     string     `json:"name"`
	Address  string     `json:"address,omitempty"`
	Vendor   string     `json:"vendor,omitempty"`
	Model    string     `json:"model,omitempty"`
	Serial   string     `json:"serial,omitempty"`
	Software string     `json:"software,omitempty"` // OS / firmware / product
	Details  string     `json:"details,omitempty"`  // CPU · RAM, battery, pages ...
	State    string     `json:"state,omitempty"`    // ok | warn | err | "" (unknown)
	Seen     *time.Time `json:"seen,omitempty"`
	Link     string     `json:"link,omitempty"` // #/agent/<id>, #/client/<id>
	// BatteryDate: the UPS battery installation date (for «Сроки»).
	BatteryDate string `json:"batteryDate,omitempty"`
	HostID      string `json:"hostId,omitempty"`
	// OffDays / Stale: a workstation (pcrole.go) silent for days — Stale
	// when longer than Settings.PCStaleDays («давно не на связи»); Off: it
	// is not reporting now (switched off — normal for a workstation)
	Off     bool `json:"off,omitempty"`
	OffDays int  `json:"offDays,omitempty"`
	Stale   bool `json:"stale,omitempty"`
}

var invTypeName = map[string]string{
	"server": "Сервер", "pc": "Компьютер", "esxi": "VMware ESXi", "bmc": "iDRAC / iLO", "ssh": "Сервер (SSH)",
	"ups": "ИБП", "printer": "Принтер / МФУ", "lan": "Устройство в сети",
	"router": "Маршрутизатор", "switch": "Управляемый коммутатор", "managed_switch": "Управляемый коммутатор",
	"nas": "Сетевое хранилище NAS", "camera": "IP-камера", "nvr": "Видеорегистратор NVR/DVR",
	"ip_pbx": "IP-АТС / IP-станция", "ip_phone": "IP-телефон",
}

// joinDot joins non-empty parts with « · ».
func joinDot(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " · ")
}

// inventoryLocked builds the inventory (caller holds a.mu at least for reading).
func (a *App) inventoryLocked(clientID string, withLan bool, now time.Time) []InvItem {
	items := []InvItem{}
	names := map[string]string{}
	for _, c := range a.data.Clients {
		names[c.ID] = c.Name
	}
	want := func(id string) bool { return clientID == "" || id == clientID }
	add := func(it InvItem) {
		it.TypeName = invTypeName[it.Type]
		it.Client = names[it.ClientID]
		if it.Client == "" {
			it.Client = "не назначен"
		}
		items = append(items, it)
	}
	limit := time.Duration(a.data.Settings.AgentOfflineMin) * time.Minute
	known := map[string]bool{} // client|IP already in the table (for the LAN devices)
	for _, rec := range a.agents {
		r := rec.Report
		if r == nil || !want(rec.ClientID) || rec.Source == "zabbix" {
			continue
		}
		seen := rec.LastSeen
		state := "ok"
		if now.Sub(seen) > limit {
			state = "err"
		}
		if rec.isHW() {
			hw := r.Hardware
			if hw == nil {
				continue
			}
			typ := hw.Source
			if typ == "redfish" {
				typ = "bmc"
			}
			add(InvItem{ClientID: rec.ClientID, Type: typ, Name: r.Hostname, Vendor: hw.Vendor,
				Model: hw.ModelOrBoard(), Serial: hw.Serial, Software: hw.Product, Details: hwDetails(hw, r.MemTotal, r.Cores),
				State: state, Seen: &seen, Link: "#/agent/" + rec.ID})
			continue
		}
		typ := "pc"
		if strings.Contains(strings.ToLower(r.OS), "server") {
			typ = "server"
		}
		var det []string
		if r.CPUName != "" {
			c := strings.Join(strings.Fields(r.CPUName), " ")
			if r.Cores > 0 {
				c += " (" + strconv.Itoa(r.Cores) + " ядер)"
			}
			det = append(det, c)
		}
		if r.MemTotal > 0 {
			det = append(det, fmt.Sprintf("ОЗУ %.0f ГБ", float64(r.MemTotal)/(1<<30)))
		}
		var disk uint64
		for _, d := range r.PhysDisks {
			disk += d.Size
		}
		if disk > 0 {
			det = append(det, "диски "+gb(disk))
		}
		it := InvItem{ClientID: rec.ClientID, Type: typ, Name: r.Hostname, Address: hostOf(rec.RemoteAddr),
			Vendor: r.Manufacturer, Model: r.Model, Serial: r.Serial, Software: strings.TrimSpace(r.OS + " " + r.OSVersion),
			Details: joinDot(det...), State: state, Seen: &seen, Link: "#/agent/" + rec.ID}
		if agentIsPC(rec) {
			it.Type = "pc" // chosen by hand on a Windows Server
			if state == "err" {
				// a workstation may be switched off: grey, «давно не на связи» after PCStaleDays
				it.Off, it.State = true, ""
				if it.OffDays, it.Stale = pcStale(rec, a.data.Settings, now); it.Stale {
					it.State = "warn"
				}
			}
		} else if typ == "pc" {
			it.Type = "server" // a main agent or chosen by hand
		}
		add(it)
		for _, ip := range r.IPs {
			known[rec.ClientID+"|"+ip] = true
		}
		for i := range r.UPS {
			u := &r.UPS[i]
			add(InvItem{ClientID: rec.ClientID, Type: "ups", Name: firstNonEmpty(u.Name, "ИБП (USB)"), Address: "USB · " + r.Hostname,
				Vendor: u.Manufacturer, Model: u.Model, Serial: u.Serial, Software: u.Firmware, Details: upsDetails(u),
				State: upsState(u), Seen: &seen, Link: "#/agent/" + rec.ID, BatteryDate: u.BatteryDate})
		}
	}
	for _, c := range a.data.Clients {
		if !want(c.ID) {
			continue
		}
		for _, h := range c.Hosts {
			if h.Address != "" {
				known[c.ID+"|"+hostOf(h.Address)] = true
			}
			// Network infrastructure and telephony devices are inventory items
			// even when they do not yet have a dedicated telemetry collector.
			if h.Kind != "ups" && h.Kind != "printer" {
				switch h.Kind {
				case "router", "switch", "managed_switch", "nas", "camera", "nvr", "ip_pbx", "ip_phone":
					addr := h.Address
					if addr == "" { addr = h.VPNIP }
					details := joinDot(h.Notes, h.WebURL)
					add(InvItem{ClientID: c.ID, Type: h.Kind, Name: h.Name, Address: addr, Model: h.Model, Details: details, Link: "#/client/" + c.ID, HostID: h.ID})
				}
				continue
			}
			st := a.status[h.ID]
			it := InvItem{ClientID: c.ID, Type: h.Kind, Name: h.Name, Address: h.Address, Model: h.Model, Link: "#/client/" + c.ID, HostID: h.ID}
			if devKind(h) == "" || st == nil || st.Dev == nil {
				if !h.SNMP {
					it.Details = "включите «Опрос по SNMP» в карточке узла, чтобы видеть модель и состояние"
				} else {
					it.Details = "ожидание первого опроса по SNMP"
				}
				add(it)
				continue
			}
			d := st.Dev
			at := d.At
			it.Seen = &at
			switch {
			case d.UPS != nil:
				u := d.UPS
				it.Vendor, it.Model, it.Serial, it.Software = u.Manufacturer, firstNonEmpty(u.Model, h.Model), u.Serial, u.Firmware
				it.Details, it.State, it.BatteryDate = upsDetails(u), upsState(u), u.BatteryDate
			case d.Printer != nil:
				p := d.Printer
				it.Vendor, it.Model, it.Serial = p.Manufacturer, firstNonEmpty(p.Model, h.Model), p.Serial
				it.Details, it.State = printerDetails(p), printerState(p, a.data.Settings.PrinterLowPct)
			}
			if d.Error != "" {
				it.State = "warn"
				it.Details = joinDot(it.Details, "нет ответа: "+d.Error)
			}
			add(it)
		}
	}
	if withLan {
		for cid, ls := range a.lan {
			if !want(cid) || ls == nil {
				continue
			}
			for _, d := range ls.Devices {
				if d == nil || known[cid+"|"+d.IP] {
					continue
				}
				typ := "lan"
				switch {
				case d.SNMP == "ups" || d.SNMP == "printer":
					typ = d.SNMP
				case d.HW == "esxi":
					typ = "esxi"
				case d.HW == "redfish":
					typ = "bmc"
				}
				det := ""
				if d.MAC != "" {
					det = "MAC " + d.MAC
				}
				if typ != "lan" {
					det = joinDot(det, "найдено сканированием, не на мониторинге")
				}
				seen := d.LastSeen
				add(InvItem{ClientID: cid, Type: typ, Name: firstNonEmpty(d.Name, d.IP), Address: d.IP, Vendor: d.Vendor,
					Model: firstNonEmpty(d.SNMPProduct, d.HWProduct), Details: det, Seen: &seen, Link: "#/client/" + cid})
			}
		}
	}
	order := map[string]int{"server": 0, "esxi": 1, "bmc": 2, "ssh": 3, "router": 4, "switch": 5, "managed_switch": 5, "nas": 6, "ip_pbx": 7, "ip_phone": 8, "camera": 9, "nvr": 10, "pc": 11, "ups": 12, "printer": 13, "lan": 14}
	sort.SliceStable(items, func(i, j int) bool {
		x, y := items[i], items[j]
		if x.Client != y.Client {
			return x.Client < y.Client
		}
		if order[x.Type] != order[y.Type] {
			return order[x.Type] < order[y.Type]
		}
		return strings.ToLower(x.Name) < strings.ToLower(y.Name)
	})
	return items
}

// vendorModel: «HP» + «HP LaserJet …» → «HP LaserJet …».
func vendorModel(v, m string) string {
	if v != "" && strings.HasPrefix(strings.ToLower(m), strings.ToLower(v)) {
		return m
	}
	return strings.TrimSpace(v + " " + m)
}

// hostOf strips the port of "ip:port".
func hostOf(addr string) string {
	if i := strings.LastIndex(addr, ":"); i > 0 && strings.Count(addr, ":") == 1 {
		return addr[:i]
	}
	return addr
}

// dimmSummary — «8 × 32 ГБ DDR4» или «4 × 16 ГБ + 2 × 32 ГБ DDR4» (1.0.285).
func dimmSummary(l []report.HWDimm) string {
	cnt := map[int]int{}
	var sizes []int
	typ := ""
	for _, d := range l {
		if cnt[d.SizeMB] == 0 {
			sizes = append(sizes, d.SizeMB)
		}
		cnt[d.SizeMB]++
		if typ == "" {
			typ = d.Type
		}
	}
	sort.Ints(sizes)
	var parts []string
	for _, s := range sizes {
		v := strconv.Itoa(s/1024) + " ГБ"
		if s%1024 != 0 || s < 1024 {
			v = strconv.Itoa(s) + " МБ"
		}
		parts = append(parts, strconv.Itoa(cnt[s])+" × "+v)
	}
	return strings.TrimSpace("модули памяти: " + strings.Join(parts, " + ") + " " + typ)
}

func hwDetails(hw *report.Hardware, mem uint64, cores int) string {
	var det []string
	if cores > 0 {
		det = append(det, strconv.Itoa(cores)+" ядер")
	}
	// ESXi (1.0.178): физический запас и выданное на ВМ (заполняет collectESXi;
	// у Redfish/SSH этих полей нет — пропускается само)
	if hw.CPUCores > 0 {
		t := strconv.Itoa(hw.CPUCores) + " ядер"
		if hw.CPUThreads > hw.CPUCores {
			t += "/" + strconv.Itoa(hw.CPUThreads) + " потоков"
		}
		if hw.CPUReserveMhz > 0 {
			t += fmt.Sprintf(" (запас %.1f ГГц)", float64(hw.CPUReserveMhz)/1000)
		}
		det = append(det, t)
		var vcpu int
		for _, v := range hw.VMs {
			vcpu += v.VCPU
		}
		if vcpu > 0 {
			det = append(det, fmt.Sprintf("выдано %d vCPU на %d ВМ", vcpu, len(hw.VMs)))
		}
	}
	if mem > 0 {
		det = append(det, fmt.Sprintf("ОЗУ %.0f ГБ", float64(mem)/(1<<30)))
	}
	// плата, BIOS и модули памяти (1.0.285)
	if b := hw.Board; b != nil {
		if b.Model != "" && hw.Model != "" {
			det = append(det, "плата "+b.Model)
		}
		if b.BIOSVersion != "" {
			det = append(det, strings.TrimSpace("BIOS "+b.BIOSVersion+" "+b.BIOSDate))
		}
	}
	if len(hw.DIMMs) > 0 {
		det = append(det, dimmSummary(hw.DIMMs))
	}
	for _, c := range hw.Controllers {
		det = append(det, firstNonEmpty(c.Model, c.Name))
	}
	var size uint64
	for _, d := range hw.Disks {
		size += d.Size
	}
	if len(hw.Disks) > 0 {
		t := strconv.Itoa(len(hw.Disks)) + " дисков"
		if size > 0 {
			t += " (" + gb(size) + ")"
		}
		det = append(det, t)
	}
	return joinDot(det...)
}

func upsDetails(u *report.UPS) string {
	var det []string
	if u.LoadPct >= 0 {
		det = append(det, "нагрузка "+strconv.Itoa(u.LoadPct)+"%")
	}
	if u.BatteryPct >= 0 {
		det = append(det, "заряд "+strconv.Itoa(u.BatteryPct)+"%")
	}
	if u.RuntimeMin >= 0 {
		det = append(det, "автономия "+strconv.Itoa(u.RuntimeMin)+" мин")
	}
	if u.BatteryDate != "" {
		det = append(det, "батарея с "+u.BatteryDate)
	}
	if u.ReplaceBattery {
		det = append(det, "ЗАМЕНИТЬ БАТАРЕЮ")
	}
	return joinDot(det...)
}

func upsState(u *report.UPS) string {
	switch {
	case u.Fault || (u.OnBattery && (u.BatteryStatus == "low" || u.BatteryStatus == "depleted")):
		return "err"
	case u.OnBattery || u.ReplaceBattery || u.Overload || u.SelfTest == "failed" || len(u.Alarms) > 0:
		return "warn"
	}
	return "ok"
}

func printerDetails(p *report.Printer) string {
	var det []string
	if p.Pages > 0 {
		det = append(det, "отпечатано "+groupThousands(p.Pages)+" стр.")
	}
	for _, s := range p.Supplies {
		if s.Pct >= 0 && (s.Kind == "toner" || s.Kind == "ink") {
			det = append(det, s.Name+" "+strconv.Itoa(s.Pct)+"%")
		}
	}
	return joinDot(det...)
}

func printerState(p *report.Printer, low int) string {
	if low <= 0 {
		low = 10
	}
	st := "ok"
	for _, e := range p.Errors {
		if _, alert := printerAlertAfter[e]; alert {
			return "err"
		}
		st = "warn"
	}
	for _, s := range p.Supplies {
		if (!s.Waste && s.Pct >= 0 && s.Pct <= low) || (s.Waste && s.Pct >= 90) {
			st = "warn"
		}
	}
	return st
}

// groupThousands: 123456 -> «123 456».
func groupThousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	var b strings.Builder
	for i, ch := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteRune(' ')
		}
		b.WriteRune(ch)
	}
	return b.String()
}

func (a *App) apiInventory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a.mu.RLock()
	items := a.inventoryLocked(q.Get("client"), q.Get("lan") == "1", time.Now())
	a.mu.RUnlock()
	writeJSON(w, map[string]interface{}{"items": items})
}

// csvCell quotes a CSV cell and neutralizes formulas: a value from a device
// (sysName, model) starting with = + - @ would run as a formula in Excel.
func csvCell(s string) string {
	if s != "" && strings.ContainsAny(s[:1], "=+-@\t\r") {
		s = "'" + s
	}
	if strings.ContainsAny(s, ";\"\r\n'") {
		s = `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

// apiInventoryCSV: the inventory for Excel — UTF-8 with BOM, «;» separator
// (Excel with Russian regional settings opens it by double click).
func (a *App) apiInventoryCSV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	a.mu.RLock()
	items := a.inventoryLocked(q.Get("client"), q.Get("lan") == "1", time.Now())
	a.mu.RUnlock()
	w.Write([]byte(inventoryCSV(items)))
	// the CSV itself is built by inventoryCSV (inventory_report.go) — the same
	// table goes to the e-mail attachment
}
