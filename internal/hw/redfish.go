package hw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/jsonlimit"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// The BMC of the server over Redfish (DMTF): iDRAC 8 (2.40+) / 9, iLO 4
// (2.30+) / 5 / 6, Lenovo XCC, Supermicro X11+, Fujitsu iRMC. Basic auth,
// read only. Storage: /Systems/{id}/Storage/{id} → StorageControllers,
// Drives, Volumes; HPE iLO 4/5 without the standard Storage: the OEM
// /Systems/1/SmartStorage/ArrayControllers. Sensors: /Chassis/{id}/Thermal
// and /Power.

type redfish struct {
	c     *pinClient
	base  string
	t     Target
	calls int
}

const redfishMaxCalls = 400

type rfObj map[string]interface{}

func (r *redfish) get(ctx context.Context, path string) (rfObj, error) {
	if r.calls >= redfishMaxCalls {
		return nil, errors.New("слишком много запросов к Redfish")
	}
	r.calls++
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	req, err := http.NewRequestWithContext(ctx, "GET", r.base+path, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(r.t.User, r.t.Password)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("OData-Version", "4.0")
	resp, err := r.c.Do(req)
	if err != nil {
		return nil, netErr(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	switch {
	case resp.StatusCode == 401:
		return nil, ErrAuth
	case resp.StatusCode == 403:
		return nil, errors.New("у пользователя BMC нет прав на чтение (нужна роль «Read Only» / «Operator»)")
	case resp.StatusCode == 404:
		return nil, errNotFound
	case resp.StatusCode >= 300:
		return nil, fmt.Errorf("Redfish %s: HTTP %d", path, resp.StatusCode)
	}
	if jsonlimit.Check(data, rfLimits) != nil {
		return nil, errors.New("ответ Redfish слишком большой или слишком сложный")
	}
	var o rfObj
	if err := json.Unmarshal(data, &o); err != nil {
		return nil, errors.New("ответ не похож на Redfish (не JSON) — это не iDRAC/iLO или неверный порт")
	}
	return o, nil
}

var errNotFound = errors.New("не найдено")

// rfLimits: a Redfish resource is decoded into maps, so millions of «{}»
// from a hostile or broken BMC would take gigabytes (A-25). Real resources
// hold at most a few thousand objects.
var rfLimits = jsonlimit.Limits{Array: 50000, Containers: 200000, Depth: 64}

func (o rfObj) str(path ...string) string {
	var cur interface{} = map[string]interface{}(o)
	for _, p := range path {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return ""
		}
		cur = m[p]
	}
	switch v := cur.(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

func (o rfObj) num(path ...string) (float64, bool) {
	var cur interface{} = map[string]interface{}(o)
	for _, p := range path {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return 0, false
		}
		cur = m[p]
	}
	f, ok := cur.(float64)
	return f, ok
}

func (o rfObj) obj(path ...string) rfObj {
	var cur interface{} = map[string]interface{}(o)
	for _, p := range path {
		m, ok := cur.(map[string]interface{})
		if !ok {
			return nil
		}
		cur = m[p]
	}
	if m, ok := cur.(map[string]interface{}); ok {
		return rfObj(m)
	}
	return nil
}

func (o rfObj) list(key string) []rfObj {
	arr, _ := o[key].([]interface{})
	var out []rfObj
	for _, x := range arr {
		if m, ok := x.(map[string]interface{}); ok {
			out = append(out, rfObj(m))
		}
	}
	return out
}

// link returns the @odata.id of a navigation property.
func (o rfObj) link(path ...string) string {
	if l := o.obj(path...); l != nil {
		return l.str("@odata.id")
	}
	return ""
}

// members follows a collection and returns its members.
func (r *redfish) members(ctx context.Context, path string) ([]rfObj, error) {
	col, err := r.get(ctx, path)
	if err != nil {
		return nil, err
	}
	var out []rfObj
	for _, m := range col.list("Members") {
		if id := m.str("@odata.id"); id != "" {
			if len(m) > 2 { // expanded member
				out = append(out, m)
				continue
			}
			o, err := r.get(ctx, id)
			if err != nil {
				if err == ErrAuth {
					return nil, err
				}
				continue
			}
			out = append(out, o)
		}
	}
	return out, nil
}

// health: Status.Health (or HealthRollup); absent elements are skipped by the caller.
func health(o rfObj) string {
	h := o.str("Status", "Health")
	if h == "" {
		h = o.str("Status", "HealthRollup")
	}
	if h == "" {
		return "unknown"
	}
	return Status(h)
}

func absent(o rfObj) bool {
	s := strings.ToLower(o.str("Status", "State"))
	return s == "absent" || s == "unavailableoffline" && o.str("Status", "Health") == ""
}

func collectRedfish(ctx context.Context, t Target) (*report.Hardware, error) {
	pc := newPinClient(t)
	r := &redfish{c: pc, base: "https://" + hostPort(t, 443), t: t}
	root, err := r.get(ctx, "/redfish/v1/")
	if err != nil {
		if err == errNotFound {
			return nil, errors.New("по этому адресу нет Redfish (/redfish/v1 не найден) — нужен iDRAC 8/9, iLO 4 (2.30+)/5/6, Lenovo XCC или Supermicro X11+")
		}
		return nil, err
	}
	hw := &report.Hardware{Pin: pc.seen}
	product := strings.TrimSpace(root.str("Vendor") + " " + root.str("Product"))
	if product == "" {
		product = root.str("Name")
	}
	if v := root.str("RedfishVersion"); v != "" {
		product = strings.TrimSpace(product + " (Redfish " + v + ")")
	}
	hw.Product = product
	sysPath := root.link("Systems")
	if sysPath == "" {
		sysPath = "/redfish/v1/Systems"
	}
	systems, err := r.members(ctx, sysPath)
	if err != nil {
		return nil, err
	}
	if len(systems) == 0 {
		return nil, errors.New("Redfish: нет ни одной системы (Systems пуст) — проверьте права пользователя")
	}
	for i, sys := range systems {
		if i == 0 {
			hw.Host, hw.Vendor, hw.Model, hw.Serial = sys.str("HostName"), sys.str("Manufacturer"), sys.str("Model"), sys.str("SerialNumber")
			if hw.Host == "" {
				hw.Host = sys.str("Name")
			}
			// BIOS и модули памяти (1.0.285, board.go)
			if v := sys.str("BiosVersion"); v != "" {
				mergeBoard(hw, &report.HWBoard{BIOSVersion: v, Sources: []string{"Redfish"}})
			}
			if mp := sys.link("Memory"); mp != "" {
				hw.DIMMs = r.dimms(ctx, mp)
			}
		}
		hw.Overall = Worse(hw.Overall, Status(firstNonEmpty(sys.str("Status", "HealthRollup"), sys.str("Status", "Health"))))
		got := false
		if sp := sys.link("Storage"); sp != "" {
			if n, err := r.storage(ctx, hw, sp); err == ErrAuth {
				return nil, err
			} else if n > 0 {
				got = true
			}
		}
		if !got {
			if sp := firstNonEmpty(sys.link("Oem", "Hpe", "Links", "SmartStorage"), sys.link("Oem", "Hp", "Links", "SmartStorage")); sp != "" {
				if n, _ := r.smartStorage(ctx, hw, sp); n > 0 {
					got = true
				}
			}
		}
		if !got {
			if sp := sys.link("SimpleStorage"); sp != "" {
				r.simpleStorage(ctx, hw, sp)
			}
		}
		if mem := sys.obj("MemorySummary"); mem != nil {
			if st := health(mem); st == "warning" || st == "critical" {
				// какой модуль и сколько ошибок ECC (1.0.272); не нашли — сводка
				if mp := sys.link("Memory"); mp == "" || r.memory(ctx, hw, mp) == 0 {
					hw.Sensors = append(hw.Sensors, report.HWSensor{Name: "Память (сводка)", Kind: "memory", Status: st})
				}
			}
		}
		if ps := sys.obj("ProcessorSummary"); ps != nil {
			if st := health(ps); st == "warning" || st == "critical" {
				hw.Sensors = append(hw.Sensors, report.HWSensor{Name: "Процессоры (сводка)", Kind: "cpu", Status: st})
			}
		}
	}
	if len(hw.Controllers)+len(hw.Volumes)+len(hw.Disks) == 0 {
		hw.Notes = append(hw.Notes, "BMC не отдаёт сведения о RAID и дисках через Redfish. Обновите прошивку iDRAC/iLO "+
			"(iDRAC 8 — 2.60+, iLO 4 — 2.50+) или используйте источник «VMware ESXi» / «SSH».")
	}
	if cp := root.link("Chassis"); cp != "" {
		if chassis, err := r.members(ctx, cp); err == nil {
			for _, ch := range chassis {
				r.sensors(ctx, hw, ch)
				rfChassisBoard(hw, ch)
			}
		}
	}
	r.events(ctx, hw, root, systems) // журнал оборудования SEL / IML (redfish_sel.go)
	return hw, nil
}

// storage reads the standard Storage collection; returns the number of
// elements found.
func (r *redfish) storage(ctx context.Context, hw *report.Hardware, path string) (int, error) {
	list, err := r.members(ctx, path)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, st := range list {
		ctrls := st.list("StorageControllers")
		for _, c := range ctrls {
			if absent(c) {
				continue
			}
			hw.Controllers = append(hw.Controllers, report.HWController{ID: "rf-" + st.str("Id") + "-" + c.str("MemberId"),
				Name: firstNonEmpty(c.str("Name"), st.str("Name")), Model: c.str("Model"), Firmware: c.str("FirmwareVersion"),
				Status: health(c), State: c.str("Status", "State")})
			n++
		}
		if len(ctrls) == 0 && st.str("Name") != "" && st.obj("Status") != nil && !absent(st) {
			hw.Controllers = append(hw.Controllers, report.HWController{ID: "rf-" + st.str("Id"), Name: st.str("Name"), Status: health(st), State: st.str("Status", "State")})
			n++
		}
		// controllers as a sub-collection (Redfish 2022+)
		if cp := st.link("Controllers"); cp != "" && len(ctrls) == 0 {
			if cl, err := r.members(ctx, cp); err == nil {
				for _, c := range cl {
					hw.Controllers = append(hw.Controllers, report.HWController{ID: "rf-" + st.str("Id") + "-" + c.str("Id"), Name: c.str("Name"),
						Model: c.str("Model"), Firmware: c.str("FirmwareVersion"), Status: health(c), State: c.str("Status", "State")})
					n++
				}
			}
		}
		for _, dl := range st.list("Drives") {
			id := dl.str("@odata.id")
			if id == "" {
				continue
			}
			d, err := r.get(ctx, id)
			if err != nil {
				continue
			}
			if absent(d) {
				continue
			}
			disk := report.HWDisk{ID: "rf-" + d.str("Id"), Name: firstNonEmpty(d.str("Name"), d.str("Id")), Model: d.str("Model"),
				Serial: d.str("SerialNumber"), Status: health(d), State: d.str("Status", "State"), LifeLeft: -1}
			if v, ok := d.num("CapacityBytes"); ok {
				disk.Size = uint64(v)
			}
			switch strings.ToUpper(d.str("MediaType")) {
			case "SSD":
				disk.Media = "SSD"
			case "HDD":
				disk.Media = "HDD"
			}
			if v, ok := d.num("PredictedMediaLifeLeftPercent"); ok {
				disk.LifeLeft = int(v)
			}
			disk.Predicted = d.str("FailurePredicted") == "true"
			disk.Slot = firstNonEmpty(d.str("PhysicalLocation", "PartLocation", "ServiceLabel"), d.str("PhysicalLocation", "Info"))
			if locs := d.list("Location"); disk.Slot == "" && len(locs) > 0 {
				disk.Slot = locs[0].str("Info")
			}
			for _, op := range d.list("Operations") {
				if name := op.str("OperationName"); name != "" {
					disk.State = name // Rebuilding, Sanitizing …
					if disk.Status == "ok" {
						disk.Status = "warning"
					}
				}
			}
			if dell := d.obj("Oem", "Dell", "DellPhysicalDisk"); dell != nil && dell.str("RaidStatus") != "" {
				disk.State = dell.str("RaidStatus") // Online, Rebuilding, Failed, Ready …
			}
			if disk.Predicted && disk.Status == "ok" {
				disk.Status = "warning"
			}
			hw.Disks = append(hw.Disks, disk)
			n++
		}
		if vp := st.link("Volumes"); vp != "" {
			if vols, err := r.members(ctx, vp); err == nil {
				for _, v := range vols {
					if absent(v) {
						continue
					}
					vol := report.HWVolume{ID: "rf-" + st.str("Id") + "-" + v.str("Id"), Name: firstNonEmpty(v.str("Name"), v.str("Id")),
						RAID: strings.ToUpper(firstNonEmpty(v.str("RAIDType"), v.str("VolumeType"))), Status: health(v), State: v.str("Status", "State")}
					if x, ok := v.num("CapacityBytes"); ok {
						vol.Size = uint64(x)
					}
					for _, op := range v.list("Operations") {
						if name := op.str("OperationName"); name != "" {
							vol.State = name
							if p, ok := op.num("PercentageComplete"); ok {
								vol.State += fmt.Sprintf(" %.0f%%", p)
							}
						}
					}
					if dell := v.obj("Oem", "Dell", "DellVirtualDisk"); dell != nil && dell.str("RaidStatus") != "" {
						vol.State = dell.str("RaidStatus") // Online, Degraded …
					}
					hw.Volumes = append(hw.Volumes, vol)
					n++
				}
			}
		}
	}
	return n, nil
}

// smartStorage reads HPE SmartStorage (iLO 4 / iLO 5 with older firmware).
func (r *redfish) smartStorage(ctx context.Context, hw *report.Hardware, path string) (int, error) {
	ss, err := r.get(ctx, path)
	if err != nil {
		return 0, err
	}
	ap := ss.link("Links", "ArrayControllers")
	if ap == "" {
		ap = strings.TrimSuffix(path, "/") + "/ArrayControllers"
	}
	ctrls, err := r.members(ctx, ap)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, c := range ctrls {
		ctl := report.HWController{ID: "hpe-" + c.str("Id"), Name: firstNonEmpty(c.str("Model"), c.str("Name")) + " " + c.str("Location"),
			Model: c.str("Model"), Firmware: c.str("FirmwareVersion", "Current", "VersionString"), Status: health(c), State: c.str("Status", "State")}
		ctl.Name = strings.TrimSpace(ctl.Name)
		if cm := c.obj("CacheModuleStatus"); cm != nil {
			ctl.Battery, ctl.BatteryStatus = "Кэш-модуль", Status(firstNonEmpty(cm.str("Health"), cm.str("Status", "Health")))
		}
		hw.Controllers = append(hw.Controllers, ctl)
		n++
		if lp := c.link("Links", "LogicalDrives"); lp != "" {
			if lds, err := r.members(ctx, lp); err == nil {
				for _, ld := range lds {
					v := report.HWVolume{ID: "hpe-" + c.str("Id") + "-ld" + ld.str("Id"),
						Name:   "Logical Drive " + firstNonEmpty(ld.str("LogicalDriveNumber"), ld.str("Id")) + " " + ld.str("LogicalDriveName"),
						RAID:   "RAID" + ld.str("Raid"),
						Status: health(ld), State: ld.str("Status", "State")}
					v.Name = strings.TrimSpace(v.Name)
					if mib, ok := ld.num("CapacityMiB"); ok {
						v.Size = uint64(mib) << 20
					}
					hw.Volumes = append(hw.Volumes, v)
					n++
				}
			}
		}
		if dp := c.link("Links", "PhysicalDrives"); dp != "" {
			if pds, err := r.members(ctx, dp); err == nil {
				for _, pd := range pds {
					if absent(pd) {
						continue
					}
					d := report.HWDisk{ID: "hpe-" + c.str("Id") + "-pd" + pd.str("Id"), Name: "Drive " + pd.str("Location"), Slot: pd.str("Location"),
						Model: pd.str("Model"), Serial: pd.str("SerialNumber"), Status: health(pd), State: pd.str("Status", "State"), LifeLeft: -1}
					if mib, ok := pd.num("CapacityMiB"); ok {
						d.Size = uint64(mib) << 20
					} else if gb, ok := pd.num("CapacityGB"); ok {
						d.Size = uint64(gb * 1e9)
					}
					if strings.EqualFold(pd.str("MediaType"), "SSD") {
						d.Media = "SSD"
						if used, ok := pd.num("SSDEnduranceUtilizationPercentage"); ok {
							d.LifeLeft = 100 - int(used)
						}
					} else if strings.EqualFold(pd.str("MediaType"), "HDD") {
						d.Media = "HDD"
					}
					hw.Disks = append(hw.Disks, d)
					n++
				}
			}
		}
	}
	return n, nil
}

// simpleStorage: the minimal device list (Supermicro and older firmware).
func (r *redfish) simpleStorage(ctx context.Context, hw *report.Hardware, path string) {
	list, err := r.members(ctx, path)
	if err != nil {
		return
	}
	for _, s := range list {
		for i, d := range s.list("Devices") {
			if absent(d) {
				continue
			}
			disk := report.HWDisk{ID: fmt.Sprintf("ss-%s-%d", s.str("Id"), i), Name: firstNonEmpty(d.str("Name"), d.str("Model")),
				Model: d.str("Model"), Status: health(d), State: d.str("Status", "State"), LifeLeft: -1}
			if v, ok := d.num("CapacityBytes"); ok {
				disk.Size = uint64(v)
			}
			hw.Disks = append(hw.Disks, disk)
		}
	}
}

// sensors reads temperatures, fans and power supplies of a chassis.
func (r *redfish) sensors(ctx context.Context, hw *report.Hardware, ch rfObj) {
	if tp := ch.link("Thermal"); tp != "" {
		if th, err := r.get(ctx, tp); err == nil {
			for _, x := range th.list("Temperatures") {
				if absent(x) {
					continue
				}
				s := report.HWSensor{Name: firstNonEmpty(x.str("Name"), x.str("MemberId")), Kind: "temperature", Status: health(x)}
				// воздух на входе сервера — температура в серверной (1.0.272)
				if pc := strings.ToLower(x.str("PhysicalContext")); pc == "intake" || pc == "room" {
					s.Role = "inlet"
				}
				if v, ok := x.num("ReadingCelsius"); ok {
					s.Value = strconv.FormatFloat(v, 'f', -1, 64) + " °C"
				}
				hw.Sensors = append(hw.Sensors, s)
			}
			for _, x := range th.list("Fans") {
				if absent(x) {
					continue
				}
				s := report.HWSensor{Name: firstNonEmpty(x.str("Name"), x.str("FanName"), x.str("MemberId")), Kind: "fan", Status: health(x)}
				if v, ok := x.num("Reading"); ok {
					unit := x.str("ReadingUnits")
					if unit == "" || strings.EqualFold(unit, "RPM") {
						unit = "об/мин"
					}
					s.Value = strconv.FormatFloat(v, 'f', -1, 64) + " " + unit
				}
				hw.Sensors = append(hw.Sensors, s)
			}
		}
	}
	if pp := ch.link("Power"); pp != "" {
		if pw, err := r.get(ctx, pp); err == nil {
			for _, x := range pw.list("PowerSupplies") {
				if absent(x) {
					continue
				}
				s := report.HWSensor{Name: firstNonEmpty(x.str("Name"), x.str("MemberId")), Kind: "power", Status: health(x), Role: "psu"}
				if v, ok := x.num("LastPowerOutputWatts"); ok && v > 0 {
					s.Value = strconv.FormatFloat(v, 'f', -1, 64) + " Вт"
				}
				hw.Sensors = append(hw.Sensors, s)
			}
			// резервирование блоков питания (1.0.272): Status.Health группы
			// резервирования; State «Disabled» — резервирование не настроено
			for _, x := range pw.list("Redundancy") {
				if absent(x) || strings.EqualFold(x.str("Status", "State"), "Disabled") {
					continue
				}
				s := report.HWSensor{Name: firstNonEmpty(x.str("Name"), x.str("MemberId"), "Резервирование блоков питания"), Kind: "power", Status: health(x), Role: "redundancy"}
				if m := x.str("Mode"); m != "" {
					s.Value = "режим " + m
				}
				if n, ok := x.num("MinNumNeeded"); ok && n > 0 {
					s.Value = strings.TrimSpace(s.Value + fmt.Sprintf(" · нужно блоков: %.0f", n))
				}
				hw.Sensors = append(hw.Sensors, s)
			}
		}
	}
}

// memory reads the memory modules (only when the memory summary is not
// healthy, 1.0.272): which DIMM is failing and its corrected ECC error
// counters (MemoryMetrics: CurrentPeriod / LifeTime
// CorrectableECCErrorCount, HealthData.AlarmTrips). Returns the number of
// modules reported.
func (r *redfish) memory(ctx context.Context, hw *report.Hardware, path string) int {
	list, err := r.members(ctx, path)
	if err != nil {
		return 0
	}
	n := 0
	for _, m := range list {
		if absent(m) {
			continue
		}
		st := health(m)
		var val []string
		if mp := m.link("Metrics"); mp != "" {
			if mm, err := r.get(ctx, mp); err == nil {
				if v, ok := mm.num("CurrentPeriod", "CorrectableECCErrorCount"); ok && v > 0 {
					val = append(val, fmt.Sprintf("исправленных ошибок ECC за период: %.0f", v))
				}
				if v, ok := mm.num("LifeTime", "CorrectableECCErrorCount"); ok && v > 0 {
					val = append(val, fmt.Sprintf("всего: %.0f", v))
				}
				if mm.str("HealthData", "AlarmTrips", "CorrectableECCError") == "true" {
					val = append(val, "превышен порог исправленных ошибок")
					st = Worse(st, "warning")
				}
				if mm.str("HealthData", "AlarmTrips", "UncorrectableECCError") == "true" {
					val = append(val, "неисправимая ошибка")
					st = Worse(st, "critical")
				}
			}
		}
		if st != "warning" && st != "critical" {
			continue
		}
		hw.Sensors = append(hw.Sensors, report.HWSensor{Name: "Модуль памяти " + firstNonEmpty(m.str("DeviceLocator"), m.str("Name"), m.str("Id")),
			Kind: "memory", Status: st, Value: strings.Join(val, ", ")})
		n++
	}
	return n
}

// rfChassisBoard — плата и шасси из коллекции Chassis (1.0.285): элемент с
// ChassisType «Card» — плата, первый корпус (RackMount, StandAlone, Blade,
// Sled) — шасси; модель и серийник шасси не записываются, если совпадают с
// системой.
func rfChassisBoard(hw *report.Hardware, ch rfObj) {
	if absent(ch) {
		return
	}
	b := &report.HWBoard{Sources: []string{"Redfish"}}
	switch typ := strings.ToLower(ch.str("ChassisType")); typ {
	case "card":
		b.Vendor, b.Model, b.Serial, b.Part = ch.str("Manufacturer"), ch.str("Model"), ch.str("SerialNumber"), ch.str("PartNumber")
	case "rackmount", "standalone", "blade", "sled":
		// корпус сервера; корзины дисков (Enclosure) и прочие — не шасси
		if hw.Board != nil && hw.Board.ChassisModel+hw.Board.ChassisSerial != "" {
			return
		}
		if m := firstNonEmpty(ch.str("Model"), ch.str("PartNumber")); !strings.EqualFold(m, hw.Model) {
			b.ChassisModel = m
		}
		if sn := ch.str("SerialNumber"); !strings.EqualFold(sn, hw.Serial) {
			b.ChassisSerial = sn
		}
		b.AssetTag = ch.str("AssetTag")
	default:
		return
	}
	mergeBoard(hw, b)
}

// dimms — опись модулей памяти (коллекция Memory, по запросу на модуль);
// модули меняются редко — раз в 6 часов на адрес BMC.
func (r *redfish) dimms(ctx context.Context, path string) []report.HWDimm {
	key := "rfmem|" + r.base + "|" + path
	if c, ok := esxiCacheGet(key); ok {
		return append([]report.HWDimm(nil), c.dimms...)
	}
	list, err := r.members(ctx, path)
	if err != nil {
		return nil
	}
	var out []report.HWDimm
	for _, m := range list {
		if len(out) >= boardMaxDIMMs {
			break
		}
		if absent(m) {
			continue
		}
		mib, _ := m.num("CapacityMiB")
		if mib <= 0 {
			continue
		}
		d := report.HWDimm{Slot: trimTo(firstNonEmpty(m.str("DeviceLocator"), m.str("Name"), m.str("Id")), 60), SizeMB: int(mib),
			Type: trimTo(m.str("MemoryDeviceType"), 20), Status: health(m)}
		if v, ok := m.num("OperatingSpeedMhz"); ok {
			d.SpeedMHz = int(v)
		}
		setIf(&d.Vendor, m.str("Manufacturer"))
		setIf(&d.Part, m.str("PartNumber"))
		setIf(&d.Serial, m.str("SerialNumber"))
		out = append(out, d)
	}
	esxiCachePut(key, esxiCached{ok: true, dimms: out}, esxiDenyFor)
	return out
}
