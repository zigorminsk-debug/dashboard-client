package hw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// VMware ESXi / vCenter over the vSphere API (SOAP, https://host/sdk).
//
// One poll: RetrieveServiceContent → Login → CreateContainerView(root,
// HostSystem + VirtualMachine + Datastore) → RetrieveProperties → Logout.
// Reading properties works with the free ESXi license and with an account
// that has the «Read-only» role.
//
// RAID details come from runtime.healthSystemRuntime.hardwareStatusInfo.
// storageStatusInfo — the CIM provider of the server vendor fills it (Dell,
// HPE, Lenovo images of ESXi or the LSI/Broadcom provider VIB). Without the
// provider the list is empty: the poll still returns datastores, VMs and
// sensors and explains it in Notes.

type esxi struct {
	c       *pinClient
	url     string
	version string // SOAPAction urn:vim25/<version>
	host    string // host:port — ключ кэшей дополнительных запросов (esxi_raid.go)
	extN    int    // сколько дополнительных запросов уже сделано за опрос
	pcol    moref  // PropertyCollector (сертификат хоста для CIM через vCenter)
}

// permErr — отказ vSphere NoPermission; priv — недостающая привилегия
// (privilegeId из ответа), если ESXi её назвал. Текст для основного опроса
// прежний; необязательные запросы (esxi_raid.go) по priv объясняют, какое
// право нужно, и не ломают опрос.
type permErr struct{ priv, msg string }

func (p *permErr) Error() string {
	return "у учётной записи нет прав на чтение (назначьте роль «Read-only» на уровне хоста): " + p.msg
}

const soapHead = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>`
const soapTail = `</soapenv:Body></soapenv:Envelope>`

// call sends one SOAP request and returns the <returnval> elements' parent.
func (e *esxi) call(ctx context.Context, body string) (*xnode, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", e.url, strings.NewReader(soapHead+body+soapTail))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", "urn:vim25/"+e.version)
	resp, err := e.c.Do(req)
	if err != nil {
		return nil, netErr(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	root, perr := parseXML(bytes.NewReader(data))
	if perr != nil || root.find("Envelope") == nil {
		if resp.StatusCode == 404 {
			return nil, errors.New("по этому адресу нет vSphere API (/sdk не найден) — это не ESXi/vCenter или указан неверный порт")
		}
		return nil, fmt.Errorf("ответ не похож на vSphere API (HTTP %d)", resp.StatusCode)
	}
	if f := root.find("Fault"); f != nil {
		msg := strings.TrimSpace(f.path("faultstring"))
		if d := f.kid("detail"); d != nil && (d.find("InvalidLoginFault") != nil || d.find("InvalidLogin") != nil) ||
			strings.Contains(strings.ToLower(msg), "incorrect user name or password") {
			return nil, ErrAuth
		}
		if d := f.kid("detail"); d != nil && (d.find("NoPermissionFault") != nil || d.find("NoPermission") != nil) {
			pe := &permErr{msg: msg}
			if pid := d.find("privilegeId"); pid != nil {
				pe.priv = trimTo(strings.TrimSpace(pid.Text), 80)
			}
			return nil, pe
		}
		if msg == "" {
			msg = "ошибка vSphere API"
		}
		return nil, errors.New(msg)
	}
	return root.find("Body"), nil
}

var vimVersionRe = regexp.MustCompile(`^\d+\.\d+`)

// apiVersion reads the newest vim25 version from /sdk/vimServiceVersions.xml.
func (e *esxi) apiVersion(ctx context.Context, base string) string {
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/sdk/vimServiceVersions.xml", nil)
	resp, err := e.c.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	root, err := parseXML(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return ""
	}
	for _, ns := range root.findAll("namespace") {
		if ns.path("name") == "urn:vim25" {
			if v := ns.path("version"); vimVersionRe.MatchString(v) {
				return v
			}
		}
	}
	return ""
}

type moref struct{ typ, val string }

func refOf(n *xnode) moref {
	if n == nil {
		return moref{}
	}
	return moref{typ: n.Attrs["type"], val: strings.TrimSpace(n.Text)}
}

func (m moref) xml(tag string) string {
	return `<` + tag + ` type="` + xmlEsc(m.typ) + `">` + xmlEsc(m.val) + `</` + tag + `>`
}

func collectESXi(ctx context.Context, t Target) (*report.Hardware, error) {
	pc := newPinClient(t)
	base := "https://" + hostPort(t, 443)
	e := &esxi{c: pc, url: base + "/sdk", version: "6.0", host: hostPort(t, 443)}
	if v := e.apiVersion(ctx, base); v != "" {
		e.version = v
	} else if pe := pinErr(pc, t); pe != nil {
		return nil, pe
	}
	body, err := e.call(ctx, `<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>`)
	if err != nil {
		return nil, err
	}
	sc := body.find("returnval")
	root, pcol, sm, vm := refOf(sc.kid("rootFolder")), refOf(sc.kid("propertyCollector")), refOf(sc.kid("sessionManager")), refOf(sc.kid("viewManager"))
	if root.val == "" || pcol.val == "" || sm.val == "" {
		return nil, errors.New("vSphere API: неполный ServiceContent")
	}
	if vm.val == "" {
		return nil, errors.New("vSphere API слишком старый (нет ViewManager, нужен ESXi 4.0 и новее)")
	}
	hw := &report.Hardware{Product: sc.path("about", "fullName"), Pin: pc.seen}
	apiType := sc.path("about", "apiType") // HostAgent | VirtualCenter
	if _, err := e.call(ctx, `<Login xmlns="urn:vim25">`+sm.xml("_this")+`<userName>`+xmlEsc(t.User)+`</userName><password>`+xmlEsc(t.Password)+`</password></Login>`); err != nil {
		return nil, err
	}
	defer func() {
		lctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		e.call(lctx, `<Logout xmlns="urn:vim25">`+sm.xml("_this")+`</Logout>`)
	}()
	body, err = e.call(ctx, `<CreateContainerView xmlns="urn:vim25">`+vm.xml("_this")+root.xml("container")+
		`<type>HostSystem</type><type>VirtualMachine</type><type>Datastore</type><recursive>true</recursive></CreateContainerView>`)
	if err != nil {
		return nil, err
	}
	view := refOf(body.find("returnval"))
	defer func() {
		lctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		e.call(lctx, `<DestroyView xmlns="urn:vim25">`+view.xml("_this")+`</DestroyView>`)
	}()
	// Диски за RAID (1.0.275, esxi_raid.go): ссылки на HostHealthStatusSystem
	// и список контроллеров хранилища — отдельным запросом, чтобы его ошибка
	// (старая версия, права) не ломала основной опрос; затем «Обновить»
	// данные датчиков (RefreshHealthStatusSystem, право System.Read — есть в
	// роли Read-only), чтобы состояние дисков не было устаревшим.
	ext := e.storageInfo(ctx, pcol, view)
	e.refreshHealth(ctx, ext)
	props := func(typ string, paths ...string) string {
		s := `<propSet><type>` + typ + `</type><all>false</all>`
		for _, p := range paths {
			s += `<pathSet>` + p + `</pathSet>`
		}
		return s + `</propSet>`
	}
	spec := `<RetrieveProperties xmlns="urn:vim25">` + pcol.xml("_this") + `<specSet>` +
		props("HostSystem", "name", "summary.hardware", "hardware.biosInfo", "summary.config.product.fullName", "summary.overallStatus", "runtime.healthSystemRuntime", "summary.quickStats", "config.network.pnic") +
		props("VirtualMachine", "name", "config.uuid", "config.template", "runtime.powerState", "runtime.host", "snapshot", "config.hardware", "summary.quickStats", "runtime.consolidationNeeded", "guest.ipAddress") +
		props("Datastore", "summary.name", "summary.type", "summary.capacity", "summary.freeSpace", "summary.accessible") +
		`<objectSet>` + view.xml("obj") + `<skip>true</skip><selectSet xsi:type="TraversalSpec"><name>view</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet>` +
		`</specSet></RetrieveProperties>`
	body, err = e.call(ctx, spec)
	if err != nil {
		return nil, err
	}
	hosts := parseESXiHosts(hw, body.kid("RetrievePropertiesResponse").kids("returnval"), apiType)
	// диски за RAID, если CIM-провайдер их не отдал: esxcli ssacli, CIM по
	// тикету, S.M.A.R.T.; журнал оборудования SEL; подсказки (esxi_raid.go)
	e.raidExtras(ctx, t, hw, hosts, ext, apiType)
	// материнская плата, шасси и модули памяти (1.0.285, board.go): IPMI FRU
	// через esxcli и CIM по тикету — раз в 6 часов, только у одного хоста
	e.boardInfo(ctx, hw, hosts, apiType)
	// Лицензии и пробный режим (п.12 плана): LicenseManager с evaluation —
	// конец пробного режима уходит в «Сроки». Отдельный запрос, ошибки не
	// мешают основному сбору.
	if lm := refOf(sc.kid("licenseManager")); lm.val != "" {
		if lb, err := e.call(ctx, `<RetrieveProperties xmlns="urn:vim25">`+pcol.xml("_this")+
			`<specSet><propSet><type>LicenseManager</type><all>true</all></propSet><objectSet>`+lm.xml("obj")+
			`</objectSet></specSet></RetrieveProperties>`); err == nil {
			parseESXiLicenses(hw, lb.kid("RetrievePropertiesResponse").kids("returnval"))
		}
	}
	if pe := pinErr(pc, t); pe != nil {
		return nil, pe
	}
	return hw, nil
}

// parseESXiLicenses reads the LicenseManager properties: licenses (assigned
// keys, the human name is the ProductName label) and evaluation (the trial
// mode with its 60-day expiry — that one goes to «Сроки»). A trial whose
// date is already past is skipped: the host is either licensed now or stopped.
func parseESXiLicenses(hw *report.Hardware, objs []*xnode) {
	for _, o := range objs {
		for _, ps := range o.kids("propSet") {
			switch ps.path("name") {
			case "licenses":
				for _, li := range ps.kid("val").kids("LicenseManagerLicenseInfo") {
					key := li.path("licenseKey")
					if key == "" {
						continue
					}
					name := li.path("nameKey")
					labels := li.find("labels")
					if labels != nil {
						for _, el := range append(labels.kids("Label"), labels.kids("LicenseKeyLabel")...) {
							if el.path("key") == "ProductName" && el.path("value") != "" {
								name = el.path("value")
							}
						}
					}
					hw.Licenses = append(hw.Licenses, report.HWLicense{Name: name, Key: key})
				}
			case "evaluation":
				ev := ps.kid("val")
				if ev.path("key") == "" {
					continue
				}
				exp, err := time.Parse(time.RFC3339, ev.path("expirationDate"))
				if err == nil && exp.After(time.Now()) {
					hw.Licenses = append(hw.Licenses, report.HWLicense{Name: "Evaluation Mode", Key: ev.path("key"), Eval: true, Expires: exp})
				}
			}
		}
	}
}

// pinErr: the certificate check failed silently (vimServiceVersions is
// optional) — report it.
func pinErr(pc *pinClient, t Target) error {
	want := strings.ToLower(strings.ReplaceAll(t.Pin, ":", ""))
	if want != "" && pc.seen != "" && pc.seen != want {
		return &PinError{Want: want, Got: pc.seen}
	}
	return nil
}

type esxiHost struct {
	name, product, overall, vendor, model, serial string
	health                                        *xnode
	// для дополнительных запросов (esxi_raid.go, 1.0.275): ссылка на объект
	// HostSystem, префикс имён (vCenter с несколькими хостами), CIM-провайдер
	// отдал элементы хранилища, текст заметки «нет CIM-провайдера» (её
	// заменяют, если диски получены другим способом)
	ref, prefix string
	storage     bool
	note        string
	// Процессоры (1.0.178): физический запас — summary.hardware, потребление
	// сейчас — summary.quickStats.overallCpuUsage (МГц). Память и сетевые
	// карты (1.0.212): memorySize (байт), overallMemoryUsage (МБ),
	// config.network.pnic (линк — linkSpeed.speedMb, пусто = линка нет).
	cpuModel             string
	cpuSockets, cpuCores int
	cpuThreads, cpuMhz   int
	cpuUsage             int
	memBytes, memUsed    int
	nics                 []report.HWNic
	// плата и BIOS (1.0.285): hardware.biosInfo, summary.hardware.uuid,
	// otherIdentifyingInfo AssetTag
	biosVendor, biosVersion, biosDate string
	assetTag, uuid                    string
}

// esxiInt: число из строки узла (пусто или не число — 0).
func esxiInt(s string) int {
	// ParseInt 64, а не Atoi: memorySize и capacity хранилищ приходят как
	// xsd:long (сотни гигабайт в байтах) — на 32-битных сборках (int = int32)
	// Atoi вернул бы переполнение вместо числа. Кламп по размеру int платформы.
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	if n > int64(math.MaxInt) {
		return math.MaxInt
	}
	if n < int64(math.MinInt) {
		return math.MinInt
	}
	return int(n)
}

// parseESXiObjects turns RetrieveProperties results into Hardware.
func parseESXiObjects(hw *report.Hardware, objs []*xnode, apiType string) {
	parseESXiHosts(hw, objs, apiType)
}

// parseESXiHosts — parseESXiObjects, возвращает хосты в порядке ответа.
func parseESXiHosts(hw *report.Hardware, objs []*xnode, apiType string) []*esxiHost {
	hosts := map[string]*esxiHost{}
	var hostOrder []string
	type vmObj struct {
		name, uuid, power, host string
		template                bool
		snap                    time.Time
		vcpu, memMB, cpuMhz     int
		balloon, swap           int
		hostMem, guestMem       int    // МБ: занято на хосте / активно у гостя (1.0.299)
		ip                      string // guest.ipAddress — по VMware Tools (1.0.303)
		cons                    bool
		snaps                   []report.HWSnap
	}
	var vms []vmObj
	seenHost := map[string]bool{}
	seenDS := map[string]bool{}
	for _, o := range objs {
		ref := refOf(o.kid("obj"))
		vals := map[string]*xnode{}
		for _, ps := range o.kids("propSet") {
			vals[ps.path("name")] = ps.kid("val")
		}
		txt := func(k string) string {
			if v := vals[k]; v != nil {
				return strings.TrimSpace(v.Text)
			}
			return ""
		}
		switch ref.typ {
		case "HostSystem":
			h := &esxiHost{name: txt("name"), product: txt("summary.config.product.fullName"), overall: txt("summary.overallStatus"),
				health: vals["runtime.healthSystemRuntime"]}
			if sh := vals["summary.hardware"]; sh != nil {
				h.vendor, h.model = sh.path("vendor"), sh.path("model")
				// процессоры: физический запас (1.0.178)
				h.cpuModel = sh.path("cpuModel")
				h.cpuSockets = esxiInt(sh.path("numCpuPkgs"))
				h.cpuCores = esxiInt(sh.path("numCpuCores"))
				h.cpuThreads = esxiInt(sh.path("numCpuThreads"))
				h.cpuMhz = esxiInt(sh.path("cpuMhz"))
				h.memBytes = esxiInt(sh.path("memorySize")) // байт (1.0.212)
				h.uuid = sh.path("uuid")
				for _, oi := range sh.kids("otherIdentifyingInfo") {
					switch oi.path("identifierType", "key") {
					case "AssetTag":
						if h.assetTag == "" && !isStub(oi.path("identifierValue")) {
							h.assetTag = strings.TrimSpace(oi.path("identifierValue"))
						}
					case "SerialNumberTag", "ServiceTag", "EnclosureSerialNumberTag":
						if h.serial == "" && strings.TrimSpace(oi.path("identifierValue")) != "" && !strings.EqualFold(oi.path("identifierValue"), "unknown") {
							h.serial = oi.path("identifierValue")
						}
					}
				}
			}
			if bi := vals["hardware.biosInfo"]; bi != nil { // BIOS (1.0.285)
				h.biosVendor, h.biosVersion = bi.path("vendor"), bi.path("biosVersion")
				if tm, err := time.Parse(time.RFC3339, bi.path("releaseDate")); err == nil && tm.Year() > 1990 {
					h.biosDate = tm.UTC().Format("2006-01-02")
				}
			}
			if qs := vals["summary.quickStats"]; qs != nil {
				h.cpuUsage = esxiInt(qs.path("overallCpuUsage"))
				h.memUsed = esxiInt(qs.path("overallMemoryUsage")) // МБ (1.0.212)
			}
			if pn := vals["config.network.pnic"]; pn != nil { // физические NIC (1.0.212)
				for _, p := range pn.kids("PhysicalNic") {
					sp := 0
					if ls := p.kid("linkSpeed"); ls != nil { // пусто — линка нет
						sp = esxiInt(ls.path("speedMb"))
					}
					h.nics = append(h.nics, report.HWNic{Device: p.path("device"), MAC: p.path("mac"), Speed: sp})
				}
			}
			hosts[ref.val] = h
			// vCenter иногда возвращает один хост дважды (папка + кластер в
			// обходе контейнера) — без этой проверки заметки и суммы CPU
			// задваивались
			if !seenHost[ref.val] {
				seenHost[ref.val] = true
				hostOrder = append(hostOrder, ref.val)
			}
		case "VirtualMachine":
			v := vmObj{name: txt("name"), uuid: strings.ToLower(txt("config.uuid")), power: txt("runtime.powerState"),
				template: txt("config.template") == "true", host: refOf(vals["runtime.host"]).val, ip: txt("guest.ipAddress")}
			// распределение процессоров и ОЗУ (1.0.178)
			if ch := vals["config.hardware"]; ch != nil {
				v.vcpu = esxiInt(ch.path("numCPU"))
				v.memMB = esxiInt(ch.path("memoryMB"))
			}
			if qs := vals["summary.quickStats"]; qs != nil {
				v.cpuMhz = esxiInt(qs.path("overallCpuUsage"))
				v.balloon = esxiInt(qs.path("balloonedMemory"))
				v.swap = esxiInt(qs.path("swappedMemory"))
				v.hostMem = esxiInt(qs.path("hostMemoryUsage"))   // МБ, «Consumed» (1.0.299)
				v.guestMem = esxiInt(qs.path("guestMemoryUsage")) // МБ, «Active»
			}
			v.cons = txt("runtime.consolidationNeeded") == "true"
			// снимки поимённо (1.0.179): дерево rootSnapshotList →
			// childSnapshotList (элемент несёт name/createTime и вложенный
			// childSnapshotList); findAll("createTime") выше — время старейшего.
			if s := vals["snapshot"]; s != nil {
				for _, rl := range s.kids("rootSnapshotList") {
					walkEsxiSnaps(rl, 0, &v.snaps)
				}
			}
			if s := vals["snapshot"]; s != nil {
				for _, ct := range s.findAll("createTime") {
					if tm, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(ct.Text)); err == nil && (v.snap.IsZero() || tm.Before(v.snap)) {
						v.snap = tm
					}
				}
			}
			vms = append(vms, v)
		case "Datastore":
			name := txt("summary.name")
			if name == "" || seenDS[name] {
				continue
			}
			seenDS[name] = true
			capB, _ := strconv.ParseUint(txt("summary.capacity"), 10, 64)
			freeB, _ := strconv.ParseUint(txt("summary.freeSpace"), 10, 64)
			hw.Datastores = append(hw.Datastores, report.HWDatastore{Name: name, Type: txt("summary.type"), Capacity: capB, Free: freeB,
				OK: txt("summary.accessible") != "false"})
		}
	}
	multi := len(hostOrder) > 1
	for _, id := range hostOrder {
		h := hosts[id]
		prefix := ""
		if multi {
			prefix = h.name + ": "
		}
		hw.Overall = Worse(hw.Overall, Status(h.overall))
		storage := parseESXiHealth(hw, h.health, prefix)
		h.ref, h.prefix, h.storage = id, prefix, storage
		if !storage && h.health != nil {
			h.note = strings.TrimSpace(prefix + " ESXi не отдаёт состояние RAID и дисков: не установлен CIM-провайдер производителя сервера " +
				"(есть в образах ESXi от Dell, HPE, Lenovo; для LSI/Broadcom — отдельный VIB) или выключена служба CIM: " +
				"esxcli system wbem set --enable true. Проверьте в веб-интерфейсе ESXi: Monitor → Hardware → Storage. " +
				"Без провайдера используйте источник «iDRAC / iLO (Redfish)» или «SSH».")
			hw.Notes = append(hw.Notes, h.note)
		}
	}
	if len(hostOrder) == 1 {
		h := hosts[hostOrder[0]]
		hw.Host, hw.Vendor, hw.Model, hw.Serial = h.name, h.vendor, h.model, h.serial
		if h.biosVendor+h.biosVersion+h.biosDate+h.assetTag+h.uuid != "" {
			hw.Board = &report.HWBoard{BIOSVendor: h.biosVendor, BIOSVersion: h.biosVersion, BIOSDate: h.biosDate, AssetTag: h.assetTag, UUID: h.uuid,
				Sources: []string{"vSphere"}}
		}
		if h.product != "" {
			hw.Product = h.product
		}
	} else if multi {
		hw.Host = fmt.Sprintf("%d хостов", len(hostOrder))
	}
	if apiType == "VirtualCenter" && len(hostOrder) == 0 {
		hw.Notes = append(hw.Notes, "vCenter не вернул ни одного хоста — проверьте права учётной записи (роль «Read-only» на уровне vCenter с распространением на дочерние объекты).")
	}
	// одинаковые заметки (например, CIM-провайдер у двух хостов с тем же
	// текстом) показываются один раз — дубли только шумели в карточке
	if len(hw.Notes) > 1 {
		seenNote := map[string]bool{}
		var uniq []string
		for _, n := range hw.Notes {
			if !seenNote[n] {
				seenNote[n] = true
				uniq = append(uniq, n)
			}
		}
		hw.Notes = uniq
	}
	// Процессоры (1.0.178): суммарный запас — Σ (ядра × такт), потребление и
	// выданные vCPU считаются по ВМ ниже. У vCenter с несколькими хостами
	// поля — суммы по хостам, такт и модель не показываются (у хостов разные).
	for _, id := range hostOrder {
		h := hosts[id]
		hw.CPUSockets += h.cpuSockets
		hw.CPUCores += h.cpuCores
		hw.CPUThreads += h.cpuThreads
		hw.CPUReserveMhz += h.cpuCores * h.cpuMhz
		hw.CPUUsageMHz += h.cpuUsage
		hw.MemoryMB += h.memBytes / 1048576 // байт → МБ (1.0.212)
		hw.MemoryUsageMB += h.memUsed
		for _, n := range h.nics {
			if len(hostOrder) > 1 {
				n.Host = h.name // vCenter с несколькими хостами
			}
			hw.Nics = append(hw.Nics, n)
		}
		if len(hostOrder) == 1 {
			hw.CPUModel, hw.CPUMhz = h.cpuModel, h.cpuMhz
		}
	}
	// Диагностика (данные клиента): процессоры приходят, а память хостов нет —
	// значит vCenter вернул summary.hardware без memorySize. Без этой заметки
	// карточка «Память» просто исчезала, и было не понять, где потеря.
	if hw.MemoryMB == 0 && hw.CPUCores > 0 {
		hw.Notes = append(hw.Notes, "Память хостов не получена: в ответе vSphere нет поля memorySize у summary.hardware, хотя процессоры и ВМ получены. Нажмите «⭯ Обновить данные»; если заметка останется — обновите агента узла-опылителя (нужна 1.0.212+) и сообщите разработчику версию vCenter.")
	}
	for _, v := range vms {
		if v.template {
			continue
		}
		x := report.HWVM{Name: v.name, UUID: v.uuid, Power: v.power, Snapshot: v.snap, VCPU: v.vcpu, CPUUsageMHz: v.cpuMhz, MemMB: v.memMB,
			Consolidate: v.cons, Snaps: v.snaps, BalloonMB: v.balloon, SwapMB: v.swap, HostMemMB: v.hostMem, GuestMemMB: v.guestMem, GuestIP: v.ip}
		if h := hosts[v.host]; h != nil {
			if multi {
				x.Host = h.name
			}
			x.HostRAMMB = h.memBytes / 1048576
		} else if len(hostOrder) == 1 {
			x.HostRAMMB = hw.MemoryMB // один хост: runtime.host не пришёл
		}
		hw.VMs = append(hw.VMs, x)
	}
	out := make([]*esxiHost, 0, len(hostOrder))
	for _, id := range hostOrder {
		out = append(out, hosts[id])
	}
	return out
}

// walkEsxiSnaps: дерево снимков vim25 в плоский список (1.0.179). Элемент
// несёт name/createTime, вложенные — в childSnapshotList (каждый элемент —
// запись со своими полями). Глубина и размер ограничены: для «зависших»
// снимков достаточно первых 10.
func walkEsxiSnaps(n *xnode, depth int, out *[]report.HWSnap) {
	if n == nil || depth > 5 || len(*out) >= 10 {
		return
	}
	if t, err := time.Parse(time.RFC3339Nano, n.path("createTime")); err == nil && !t.IsZero() {
		*out = append(*out, report.HWSnap{Name: strings.TrimSpace(n.path("name")), Created: t.UTC()})
	}
	for _, c := range n.kids("childSnapshotList") {
		walkEsxiSnaps(c, depth+1, out)
	}
}

// parseESXiHealth reads sensors and hardware status; returns true when there
// are storage elements.
func parseESXiHealth(hw *report.Hardware, hs *xnode, prefix string) bool {
	if hs == nil {
		return false
	}
	storage := false
	var storageEls []storageEl
	for _, s := range hs.find("systemHealthInfo").kids("numericSensorInfo") {
		name := s.path("name")
		typ := strings.ToLower(s.path("sensorType"))
		st := Status(s.path("healthState", "key"))
		kind := ""
		switch {
		case strings.Contains(typ, "temp"):
			kind = "temperature"
		case strings.Contains(typ, "fan"):
			kind = "fan"
		case strings.Contains(typ, "power"):
			kind = "power"
		case strings.Contains(typ, "volt"):
			kind = "voltage"
		case strings.Contains(typ, "battery"):
			kind = "battery"
		case strings.Contains(typ, "processor"):
			kind = "cpu"
		case strings.Contains(typ, "memory"):
			kind = "memory"
		case strings.Contains(typ, "storage"):
			storageEls = append(storageEls, storageEl{name: name, status: st})
			continue
		case strings.Contains(typ, "software"):
			continue // the list of installed VIBs
		default:
			if st == "ok" || st == "unknown" {
				continue
			}
			kind = "other"
		}
		hw.Sensors = append(hw.Sensors, report.HWSensor{Name: prefix + name, Kind: kind, Status: st, Value: sensorValue(s)})
	}
	hsi := hs.find("hardwareStatusInfo")
	for _, m := range hsi.kids("memoryStatusInfo") {
		if st := Status(m.path("status", "key")); st != "ok" && st != "unknown" {
			hw.Sensors = append(hw.Sensors, report.HWSensor{Name: prefix + m.path("name"), Kind: "memory", Status: st})
		}
	}
	for _, c := range hsi.kids("cpuStatusInfo") {
		if st := Status(c.path("status", "key")); st != "ok" && st != "unknown" {
			hw.Sensors = append(hw.Sensors, report.HWSensor{Name: prefix + c.path("name"), Kind: "cpu", Status: st})
		}
	}
	for _, s := range hsi.kids("storageStatusInfo") {
		el := storageEl{name: s.path("name"), status: Status(s.path("status", "key"))}
		// operationalInfo — все пары «свойство: значение» провайдера (1.0.275):
		// кроме состояния у дисков бывают серийный номер, прогноз отказа,
		// счётчики ошибок, температура (applyDiskProp)
		for i, op := range s.kids("operationalInfo") {
			p, v := strings.ToLower(op.path("property")), op.path("value")
			if v != "" && (strings.Contains(p, "status") || strings.Contains(p, "state")) && el.state == "" {
				el.state = v
			}
			if i < 40 && p != "" && v != "" {
				el.props = append(el.props, [2]string{op.path("property"), v})
			}
		}
		storageEls = append(storageEls, el)
	}
	for _, el := range storageEls {
		el.name = prefix + el.name
		addStorageEl(hw, el)
		storage = true
	}
	return storage
}

func sensorValue(s *xnode) string {
	r, err := strconv.ParseFloat(s.path("currentReading"), 64)
	if err != nil {
		return ""
	}
	mod, _ := strconv.Atoi(s.path("unitModifier"))
	v := r * math.Pow(10, float64(mod))
	unit := s.path("baseUnits")
	name := strings.ToLower(s.path("name"))
	// дискретные датчики (1.0.301): состояние/наличие, а не измерение —
	// у HPE/Dell это «64 error», «4 unspecified», «1 unspecified» у
	// «Fan Device 8 Fans» и «1 Вт» у «Power Supply 2» (есть/нет). Число —
	// код состояния, показывать его как показание бессмысленно: состояние
	// датчика и так в колонке «Состояние». Скважность вентилятора — в %.
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "unspecified", "unknown", "other", "error", "discrete", "none":
		if strings.Contains(name, "duty") || strings.Contains(name, "percent") {
			unit = "%"
		} else {
			return ""
		}
	case "watts":
		if (v == 0 || v == 1) && !sensorMeasuresPower(name) {
			return ""
		}
	}
	switch strings.ToLower(unit) {
	case "degrees c":
		unit = "°C"
	case "rpm":
		unit = "об/мин"
	case "watts":
		unit = "Вт"
	case "volts":
		unit = "В"
	case "amps":
		unit = "А"
	}
	if unit == "" {
		return ""
	}
	return strings.TrimSuffix(strings.TrimRight(strconv.FormatFloat(v, 'f', 1, 64), "0"), ".") + " " + unit
}

// sensorMeasuresPower: датчик в ваттах действительно меряет мощность
// («PS 1 Output», «Pwr Consumption», «Power Meter»), а не наличие блока.
func sensorMeasuresPower(name string) bool {
	for _, w := range []string{"output", "input", "consum", "meter", "usage", "reading", "level", "draw"} {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

type storageEl struct {
	name, status, state string
	props               [][2]string // operationalInfo (1.0.275)
}

var (
	raidRe   = regexp.MustCompile(`(?i)\bRAID[ -]?(\d+|ADG|1ADM|10ADM|50|60)\b`)
	sizeRe   = regexp.MustCompile(`(?i)\b(\d+(?:[.,]\d+)?)\s?(TB|GB|MB|TiB|GiB)\b`)
	slotRe   = regexp.MustCompile(`(?i)\b(?:bay|slot|drive)\s*(\d+)\b|\b(\d+[IE]:\d+:\d+)\b|\b(\d+:\d+)\b`)
	ctrlNoRe = regexp.MustCompile(`(?i)\b(?:controller|hba|adapter|ctrl)\s*#?(\d+)`)
)

// addStorageEl classifies a storage element of the vendor CIM provider by
// its name: «Controller 0 (PERC H730P Mini)», «Battery on Controller 0»,
// «Logical Volume 0 on Controller 0 : RAID 5 : 1.6TB : Optimal»,
// «Disk 3 on Controller 0 - Drive Bay 3 … : Online», «Smart Array P440ar»,
// «Port 1I Box 1 Bay 2 : 600GB 12G SAS HDD : OK».
func addStorageEl(hw *report.Hardware, el storageEl) {
	l := strings.ToLower(el.name)
	state := el.state
	if state == "" {
		state = trailingState(el.name)
	}
	// «Disk 1 on Controller 0 - Drive Bay 1 : 600GB SAS HDD : Online»:
	// the name is the first part, the details follow, the state is last
	id := StableKey(el.name)
	short, details := el.name, []string(nil)
	if parts := strings.Split(el.name, " : "); len(parts) > 1 {
		short = strings.TrimSpace(parts[0])
		for _, p := range parts[1:] {
			p = strings.TrimSpace(p)
			if p == "" || strings.EqualFold(p, state) || trailingState(": "+p) == p && Status(p) != "unknown" {
				continue // the state, not a detail
			}
			details = append(details, p)
		}
	}
	switch {
	case strings.Contains(l, "battery") || strings.Contains(l, "bbu") || strings.Contains(l, "cachevault") ||
		strings.Contains(l, "capacitor") || strings.Contains(l, "cache module") || strings.Contains(l, "supercap"):
		no := ctrlNoRe.FindStringSubmatch(el.name)
		for i := len(hw.Controllers) - 1; i >= 0; i-- {
			c := &hw.Controllers[i]
			if c.Battery != "" {
				continue
			}
			if no == nil || ctrlNoRe.FindStringSubmatch(c.Name) == nil || ctrlNoRe.FindStringSubmatch(c.Name)[1] == no[1] {
				c.Battery, c.BatteryStatus = el.name, el.status
				return
			}
		}
		hw.Sensors = append(hw.Sensors, report.HWSensor{Name: el.name, Kind: "battery", Status: el.status, Value: state})
	case strings.Contains(l, "logical") || strings.Contains(l, "virtual disk") || strings.Contains(l, "virtual drive") ||
		strings.Contains(l, "volume") || strings.HasPrefix(l, "vd ") || strings.HasPrefix(l, "array "):
		v := report.HWVolume{ID: id, Name: short, Status: el.status, State: state}
		if m := raidRe.FindStringSubmatch(el.name); m != nil {
			v.RAID = "RAID" + strings.ToUpper(m[1])
		}
		v.Size = parseSize(el.name)
		hw.Volumes = append(hw.Volumes, v)
	case strings.Contains(l, "disk") || strings.Contains(l, "drive") || strings.Contains(l, "bay") || strings.Contains(l, "physical") ||
		strings.Contains(l, " hdd") || strings.Contains(l, " ssd") || strings.Contains(l, "nvme"):
		d := report.HWDisk{ID: id, Name: short, Model: strings.Join(details, " · "), Status: el.status, State: state, LifeLeft: -1}
		if m := slotRe.FindStringSubmatch(el.name); m != nil {
			d.Slot = firstNonEmpty(m[1:]...)
		}
		switch {
		case strings.Contains(l, "ssd") || strings.Contains(l, "solid state") || strings.Contains(l, "nvme"):
			d.Media = "SSD"
		case strings.Contains(l, "hdd"):
			d.Media = "HDD"
		}
		d.Size = parseSize(el.name)
		d.Predicted = strings.Contains(l, "predictive") || strings.Contains(strings.ToLower(state), "predictive")
		for _, p := range el.props {
			applyDiskProp(&d, p[0], p[1])
		}
		hw.Disks = append(hw.Disks, d)
	case strings.Contains(l, "controller") || strings.Contains(l, "adapter") || strings.Contains(l, "hba") ||
		strings.Contains(l, "smart array") || strings.Contains(l, "perc") || strings.Contains(l, "megaraid") || strings.Contains(l, "raid"):
		hw.Controllers = append(hw.Controllers, report.HWController{ID: id, Name: short, Status: el.status, State: state})
	default:
		hw.Sensors = append(hw.Sensors, report.HWSensor{Name: el.name, Kind: "storage", Status: el.status, Value: state})
	}
}

// trailingState returns the last « : » / « - » part of a name when it is a
// state word («… : Online», «… - DEGRADED»).
func trailingState(name string) string {
	i := strings.LastIndexAny(name, ":-")
	if i < 0 || i == len(name)-1 {
		return ""
	}
	tail := strings.TrimSpace(name[i+1:])
	if tail == "" || len(tail) > 40 || !stateWords.MatchString(tail) {
		return ""
	}
	return tail
}

func parseSize(s string) uint64 {
	m := sizeRe.FindStringSubmatch(s)
	if m == nil {
		return 0
	}
	f, err := strconv.ParseFloat(strings.ReplaceAll(m[1], ",", "."), 64)
	if err != nil {
		return 0
	}
	mul := map[string]float64{"TB": 1e12, "GB": 1e9, "MB": 1e6, "TIB": 1 << 40, "GIB": 1 << 30}[strings.ToUpper(m[2])]
	return uint64(f * mul)
}

func firstNonEmpty(l ...string) string {
	for _, s := range l {
		if s != "" {
			return s
		}
	}
	return ""
}
