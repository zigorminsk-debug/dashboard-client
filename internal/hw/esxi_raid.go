package hw

// Диски за RAID-контроллером через ESXi, когда iDRAC / iLO (Redfish) нет или
// он недоступен (1.0.275). Без программы производителя на ESXi (CIM-провайдер
// или утилита RAID) физические диски за аппаратным RAID не видны никаким
// вызовом API — ESXi видит только логический том. Поэтому:
//
//  1. RefreshHealthStatusSystem перед чтением (право System.Read — есть в
//     роли Read-only, не чаще раза в 15 минут на хост): данные CIM-провайдера
//     не устаревают;
//  2. config.storageDevice.hostBusAdapter — модель и драйвер контроллера:
//     конкретная подсказка, что поставить, и признак Blind («RAID есть,
//     состояние дисков не видно» — своя тревога на сервере);
//  3. esxcli через vSphere API (как «govc host.esxcli» и PowerCLI Get-EsxCli):
//     RetrieveManagedMethodExecuter → ExecuteSoap, SSH не нужен. HPE:
//     «esxcli ssacli cmd -q "ctrl all show config"» (и «… show status») —
//     тот же текст, что разбирает источник SSH (parseSsacli); диски без RAID
//     (AHCI, HBA, NVMe) — «esxcli storage core device smart get»;
//  4. CIM по тикету (AcquireCimServicesTicket, привилегия Host → CIM → CIM
//     interaction): класс LSIESG_PhysicalDrive провайдера Broadcom
//     (пространство lsi/lsimr13). Тикет уходит только на сертификат, за
//     который ручается vSphere: при прямом подключении — тот же, что у
//     vSphere API; через vCenter (1.0.278) — config.certificate хоста или
//     отпечаток из тикета. Каждая неудача объясняется заметкой;
//  5. журнал оборудования IPMI SEL (FetchSystemEventLog, привилегия
//     Host.Config.Settings — в роли Read-only её нет).
//
// Безопасность: команды esxcli и их аргументы — только из списков ниже (только
// чтение); имена параметров и устройств из ответа ESXi проверяются регулярными
// выражениями и экранируются; ответы ограничены по размеру (call — 64 МБ,
// CIM — 8 МБ, parseXML — глубина и число элементов); у каждого запроса свой
// таймаут, все вместе укладываются в общий таймаут опроса, число запросов за
// опрос ограничено; тикет CIM никуда не записывается (ни в журнал, ни в
// заметки, ни в ошибки). Отказ в правах не ломает опрос: в заметке — какое
// право нужно, повторная попытка — не раньше чем через 6 часов (чтобы не
// засорять журнал ESXi отказами).

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const (
	esxiExtMaxHosts = 16               // vCenter: дополнительные запросы — не больше стольких хостов
	esxiExtCalls    = 60               // и не больше стольких запросов за опрос
	esxiRefreshGap  = 15 * time.Minute // RefreshHealthStatusSystem — не чаще
	esxiDenyFor     = 6 * time.Hour    // нет прав / нет утилиты — повтор не раньше
	esxiSmartMax    = 12               // дисков S.M.A.R.T. на хост
	cimMaxBody      = 8 << 20          // ответ CIM, байт
)

var errExtBudget = errors.New("не хватило времени опроса на дополнительные запросы")

// ---------------------------------------------------------------- кэш

type esxiCached struct {
	at    time.Time
	ttl   time.Duration
	ok    bool
	note  string
	ev    []report.HWEvent
	disks []report.HWDisk
	// плата и модули памяти (1.0.285, board.go)
	board *report.HWBoard
	dimms []report.HWDimm
}

var esxiCache = struct {
	sync.Mutex
	m map[string]esxiCached
}{m: map[string]esxiCached{}}

func esxiCacheGet(key string) (esxiCached, bool) {
	esxiCache.Lock()
	defer esxiCache.Unlock()
	c, ok := esxiCache.m[key]
	if !ok || time.Since(c.at) >= c.ttl {
		return esxiCached{}, false
	}
	return c, true
}

func esxiCachePut(key string, c esxiCached, ttl time.Duration) {
	esxiCache.Lock()
	defer esxiCache.Unlock()
	c.at, c.ttl = time.Now(), ttl
	if len(esxiCache.m) > 2000 {
		for k, v := range esxiCache.m {
			if time.Since(v.at) >= v.ttl {
				delete(esxiCache.m, k)
			}
		}
	}
	esxiCache.m[key] = c
}

// ---------------------------------------------------------------- время

// extCtx — контекст одного дополнительного запроса: d, но не дольше, чем
// осталось до конца опроса минус запас на выход из сессии; ok=false —
// времени не осталось.
func extCtx(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc, bool) {
	if dl, ok := ctx.Deadline(); ok {
		left := time.Until(dl) - 5*time.Second
		if left < 3*time.Second {
			return ctx, func() {}, false
		}
		if left < d {
			d = left
		}
	}
	c, cancel := context.WithTimeout(ctx, d)
	return c, cancel, true
}

// extCall — необязательный запрос vSphere со своим таймаутом и в пределах
// лимита запросов за опрос.
func (e *esxi) extCall(ctx context.Context, d time.Duration, body string) (*xnode, error) {
	if e.extN >= esxiExtCalls {
		return nil, errExtBudget
	}
	cctx, cancel, ok := extCtx(ctx, d)
	if !ok {
		return nil, errExtBudget
	}
	defer cancel()
	e.extN++
	return e.call(cctx, body)
}

// transientErr — сбой, который не надо запоминать на часы (таймаут, сеть).
func transientErr(err error) bool {
	if err == nil || err == errExtBudget {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "таймаут") || strings.Contains(s, "deadline") || strings.Contains(s, "timeout") ||
		strings.Contains(s, "порт закрыт") || strings.Contains(s, "connection reset") || strings.Contains(s, "eof")
}

// extDenied — способ недоступен: отказ в правах объясняется заметкой, отказ в
// правах и «нет утилиты / провайдера» запоминаются на esxiDenyFor (сбои сети и
// таймауты — нет, следующий опрос попробует снова).
func extDenied(key, what string, err error) string {
	if transientErr(err) {
		return ""
	}
	note := ""
	var pe *permErr
	if errors.As(err, &pe) {
		priv := pe.priv
		if priv == "" {
			priv = "ESXi её не назвал"
		}
		note = what + ": ESXi отказал учётной записи в правах (нужна привилегия «" + priv + "»). " +
			"Если хотите читать данные этим способом — создайте для мониторинга отдельную роль на основе «Read-only» и добавьте только это право " +
			"(инструкция, раздел «Диски за RAID через ESXi»); иначе ничего делать не нужно."
	} else if strings.Contains(strings.ToLower(err.Error()), "permission") {
		// отказ внутри esxcli (fault ответа ExecuteSoap), привилегия не названа
		note = what + ": ESXi отказал учётной записи в правах (" + trimTo(err.Error(), 160) + "). " +
			"Если хотите читать данные этим способом — см. инструкцию, раздел «Диски за RAID через ESXi»; иначе ничего делать не нужно."
	}
	esxiCachePut(key, esxiCached{note: note}, esxiDenyFor)
	return note
}

// ---------------------------------------------------------------- шаг 1

type esxiHBA struct{ device, model, driver string }

type esxiExt struct {
	hss  moref // configManager.healthStatusSystem
	hbas []esxiHBA
}

// storageInfo — ссылки на HostHealthStatusSystem и контроллеры хранилища
// хостов (nil — не получено, опрос продолжается без них).
func (e *esxi) storageInfo(ctx context.Context, pcol, view moref) map[string]*esxiExt {
	e.pcol = pcol
	body, err := e.extCall(ctx, 20*time.Second, `<RetrieveProperties xmlns="urn:vim25">`+pcol.xml("_this")+
		`<specSet><propSet><type>HostSystem</type><all>false</all><pathSet>configManager.healthStatusSystem</pathSet><pathSet>config.storageDevice.hostBusAdapter</pathSet></propSet>`+
		`<objectSet>`+view.xml("obj")+`<skip>true</skip><selectSet xsi:type="TraversalSpec"><name>view</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet>`+
		`</specSet></RetrieveProperties>`)
	if err != nil {
		return nil
	}
	return parseESXiExt(body.kid("RetrievePropertiesResponse").kids("returnval"))
}

func parseESXiExt(objs []*xnode) map[string]*esxiExt {
	out := map[string]*esxiExt{}
	for _, o := range objs {
		ref := refOf(o.kid("obj"))
		if ref.typ != "HostSystem" || ref.val == "" {
			continue
		}
		x := out[ref.val]
		if x == nil {
			x = &esxiExt{}
			out[ref.val] = x
		}
		for _, ps := range o.kids("propSet") {
			v := ps.kid("val")
			switch ps.path("name") {
			case "configManager.healthStatusSystem":
				x.hss = refOf(v)
				if x.hss.typ == "" {
					x.hss.typ = "HostHealthStatusSystem"
				}
			case "config.storageDevice.hostBusAdapter":
				if v == nil {
					continue
				}
				for _, h := range v.Kids {
					dev := h.path("device")
					if dev == "" || len(x.hbas) >= 32 {
						continue
					}
					x.hbas = append(x.hbas, esxiHBA{device: trimTo(dev, 40), model: trimTo(h.path("model"), 120), driver: trimTo(h.path("driver"), 40)})
				}
			}
		}
	}
	return out
}

func sortedRefs(m map[string]*esxiExt) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// refreshHealth — «Обновить» данные датчиков и хранилища хостов.
func (e *esxi) refreshHealth(ctx context.Context, ext map[string]*esxiExt) {
	n := 0
	for _, id := range sortedRefs(ext) {
		x := ext[id]
		if x.hss.val == "" {
			continue
		}
		if n++; n > esxiExtMaxHosts {
			return
		}
		key := "refresh|" + e.host + "|" + id
		if _, ok := esxiCacheGet(key); ok {
			continue
		}
		esxiCachePut(key, esxiCached{}, esxiRefreshGap)
		e.extCall(ctx, 10*time.Second, `<RefreshHealthStatusSystem xmlns="urn:vim25">`+x.hss.xml("_this")+`</RefreshHealthStatusSystem>`)
	}
}

// classifyHBA: RAID-контроллер ли это и его семейство (для подсказки).
func classifyHBA(b esxiHBA, vendor string) (bool, string) {
	d, m := strings.ToLower(b.driver), strings.ToLower(b.model)
	hpe := strings.Contains(strings.ToLower(vendor), "hp")
	switch {
	case d == "nhpsa" || d == "hpsa" || strings.Contains(m, "smart array"):
		return true, "hpe"
	case d == "smartpqi" && hpe:
		return true, "hpe"
	case d == "smartpqi" || d == "aacraid":
		return !strings.Contains(m, "hba"), "microchip"
	case d == "lsi_mr3" || strings.HasPrefix(d, "megaraid") || strings.Contains(m, "megaraid") || strings.Contains(m, "perc h"):
		return true, "lsi"
	case strings.Contains(m, "raid") && d != "vmw_ahci":
		return true, "other"
	}
	return false, ""
}

var blindHint = map[string]string{
	"lsi": "Broadcom MegaRAID / Dell PERC (драйвер lsi_mr3): установите на ESXi CIM-провайдер Broadcom (LSI SMI-S Provider — VIB для вашей версии ESXi) " +
		"и перезапустите службу CIM (esxcli system wbem set -e 0, затем -e 1). Обычно после этого диски появляются в Monitor → Hardware → Storage, " +
		"и программа читает их оттуда; если нет — она прочитает их напрямую через CIM (LSIESG_PhysicalDrive), для этого учётной записи нужна " +
		"привилегия Host → CIM → CIM interaction, а с компьютера, который опрашивает сервер, должен быть доступен порт 5989 хоста " +
		"(при подключении через vCenter — тоже, 1.0.278). Если и в Monitor → Hardware → Storage дисков нет — провайдер не работает " +
		"(не та версия VIB, служба CIM не перезапущена). Другой путь — storcli / perccli для ESXi и источник «SSH», у Dell — iDRAC (Redfish).",
	"hpe": "HPE Smart Array: установите HPE Smart Storage Administrator CLI для ESXi (ssacli; обычно входит в образ HPE Custom ESXi) — " +
		"программа читает диски через esxcli ssacli по vSphere API, SSH не нужен. Другой путь — iLO (Redfish).",
	"microchip": "Microchip / Adaptec SmartRAID (драйвер smartpqi / aacraid): нужен CIM-провайдер производителя для ESXi; утилиту arcconf программа не разбирает. " +
		"Другой путь — iDRAC / iLO (Redfish).",
	"other": "установите CIM-провайдер производителя контроллера для ESXi или используйте источник «iDRAC / iLO (Redfish)» либо «SSH» с утилитой RAID.",
}

// raidHBAs — RAID-контроллеры хоста (без повторов).
func raidHBAs(h *esxiHost, hbas []esxiHBA) []esxiHBA {
	var out []esxiHBA
	seen := map[string]bool{}
	for _, b := range hbas {
		if raid, _ := classifyHBA(b, h.vendor); raid && !seen[b.device] {
			seen[b.device] = true
			out = append(out, b)
		}
	}
	return out
}

// addBlind — RAID-контроллеры, состояние дисков которых не получено:
// контроллер со статусом «unknown» и признаком Blind (тревога на сервере).
func addBlind(hw *report.Hardware, h *esxiHost, list []esxiHBA) string {
	var names []string
	fams := map[string]bool{}
	var famOrder []string
	for _, b := range list {
		_, fam := classifyHBA(b, h.vendor)
		if !fams[fam] {
			fams[fam] = true
			famOrder = append(famOrder, fam)
		}
		name := firstNonEmpty(b.model, "RAID-контроллер") + " (" + b.device + ")"
		names = append(names, name)
		id := "hba-" + StableKey(b.device)
		if h.prefix != "" {
			id = StableKey(h.ref) + "-" + id
		}
		hw.Controllers = append(hw.Controllers, report.HWController{ID: id, Name: h.prefix + name, Model: b.model, Status: "unknown",
			State: "состояние массивов и дисков не получено", Blind: true})
	}
	note := h.prefix + "RAID-контроллер " + strings.Join(names, ", ") + " виден, но состояние его массивов и дисков ESXi не сообщает — " +
		"отказ диска останется незамеченным до развала массива. S.M.A.R.T. дисков за аппаратным RAID ESXi не видит: диски скрыты контроллером, " +
		"их состояние знает только он (через CIM-провайдер производителя или утилиту storcli / perccli / ssacli). Что сделать:"
	for _, f := range famOrder {
		note += " " + blindHint[f]
	}
	return strings.TrimSpace(note)
}

func removeNote(hw *report.Hardware, note string) {
	if note == "" {
		return
	}
	out := hw.Notes[:0]
	for _, n := range hw.Notes {
		if n != note {
			out = append(out, n)
		}
	}
	hw.Notes = out
}

// ---------------------------------------------------------------- порядок

// raidExtras — всё дополнительное по хостам: диски за RAID, если CIM их не
// отдал (esxcli ssacli, CIM по тикету, S.M.A.R.T.), признак Blind с
// подсказкой, журнал оборудования SEL.
func (e *esxi) raidExtras(ctx context.Context, t Target, hw *report.Hardware, hosts []*esxiHost, ext map[string]*esxiExt, apiType string) {
	for i, h := range hosts {
		if i >= esxiExtMaxHosts {
			hw.Notes = append(hw.Notes, fmt.Sprintf("Диски за RAID и журнал оборудования через ESXi читаются только у первых %d хостов vCenter — остальные хосты добавьте отдельными узлами (прямое подключение к ESXi).", esxiExtMaxHosts))
			break
		}
		if h.health == nil || h.ref == "" {
			continue // хост не на связи с vCenter — дополнительные запросы бессмысленны
		}
		x := ext[h.ref]
		if x == nil {
			x = &esxiExt{}
		}
		var notes []string
		if !h.storage {
			got, smart, n := e.hostDisks(ctx, t, hw, h, x, apiType)
			notes = append(notes, n...)
			switch blind := raidHBAs(h, x.hbas); {
			case got:
				removeNote(hw, h.note)
			case len(blind) > 0:
				removeNote(hw, h.note)
				notes = append([]string{addBlind(hw, h, blind)}, notes...)
			case smart:
				removeNote(hw, h.note) // RAID-контроллера нет, диски видны через S.M.A.R.T.
			}
		}
		if x.hss.val != "" {
			if n := e.esxiSEL(ctx, hw, h, x.hss); n != "" && !h.storage {
				notes = append(notes, n)
			}
		}
		hw.Notes = append(hw.Notes, notes...)
	}
	sort.SliceStable(hw.Events, func(i, j int) bool { return hw.Events[i].Time.After(hw.Events[j].Time) })
	if len(hw.Events) > selMax {
		hw.Events = hw.Events[:selMax]
	}
	if len(hw.Notes) > 1 {
		seen := map[string]bool{}
		var uniq []string
		for _, n := range hw.Notes {
			if !seen[n] {
				seen[n] = true
				uniq = append(uniq, n)
			}
		}
		hw.Notes = uniq
	}
}

// hostDisks — диски хоста без данных CIM в health. got — получены массивы или
// диски RAID-контроллера, smart — диски без RAID через S.M.A.R.T.
func (e *esxi) hostDisks(ctx context.Context, t Target, hw *report.Hardware, h *esxiHost, x *esxiExt, apiType string) (got, smart bool, notes []string) {
	fam := map[string]bool{}
	for _, b := range raidHBAs(h, x.hbas) {
		_, f := classifyHBA(b, h.vendor)
		fam[f] = true
	}
	var cli *esxcli
	var cliErr error
	getCli := func(ctx context.Context) (*esxcli, error) {
		if cli == nil && cliErr == nil {
			cli, cliErr = e.newEsxcli(ctx, h.ref)
		}
		return cli, cliErr
	}
	idp := ""
	if h.prefix != "" {
		idp = StableKey(h.ref) + "-"
	}
	if fam["hpe"] {
		tmp := &report.Hardware{}
		n, note := e.ssacliESXi(ctx, h, getCli, tmp)
		if n > 0 {
			mergeHostHW(hw, tmp, h.prefix, idp)
			got = true
		}
		if note != "" {
			notes = append(notes, note)
		}
	}
	if !got && fam["lsi"] {
		tmp := &report.Hardware{}
		n, note := e.cimLSI(ctx, apiType, h, tmp)
		if n > 0 {
			mergeHostHW(hw, tmp, h.prefix, idp)
			got = true
		}
		if note != "" {
			notes = append(notes, note)
		}
	}
	if !got {
		disks, note := e.smartESXi(ctx, h, getCli)
		if len(disks) > 0 {
			mergeHostHW(hw, &report.Hardware{Disks: disks}, h.prefix, idp)
			smart = true
		}
		if note != "" {
			notes = append(notes, note)
		}
	}
	return got, smart, notes
}

// mergeHostHW — данные одного хоста в общий отчёт (vCenter: имена с
// префиксом хоста, ID — с его ссылкой, чтобы не совпадали у разных хостов).
func mergeHostHW(hw, tmp *report.Hardware, prefix, idp string) {
	for _, c := range tmp.Controllers {
		c.ID, c.Name = idp+c.ID, prefix+c.Name
		hw.Controllers = append(hw.Controllers, c)
	}
	for _, v := range tmp.Volumes {
		v.ID, v.Name = idp+v.ID, prefix+v.Name
		hw.Volumes = append(hw.Volumes, v)
	}
	for _, d := range tmp.Disks {
		d.ID, d.Name = idp+d.ID, prefix+d.Name
		hw.Disks = append(hw.Disks, d)
	}
}

// ---------------------------------------------------------------- esxcli

// esxcli — команды esxcli через vSphere API (как «govc host.esxcli»):
// RetrieveManagedMethodExecuter у HostSystem → ExecuteSoap. Механизм не
// описан в документации VMware, но им пользуются PowerCLI (Get-EsxCli) и govc.
type esxcli struct {
	e   *esxi
	mme moref
}

var (
	esxcliNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,40}$`)
	esxcliDevRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:\-]{0,120}$`)
	// логические тома RAID-контроллеров: их S.M.A.R.T. ничего не говорит о дисках
	raidLunRe = regexp.MustCompile(`(?i)perc|megaraid|logical volume|smart array|raid|virtual disk|serveraid|\bmr9|\blsi\b|\bavago\b|boss`)
)

// Команды HPE ssacli — только чтение, фиксированный список.
var (
	esxcliSsacliNS   = []string{"ssacli", "hpssacli"}
	esxcliSsacliCmds = [2]string{"ctrl all show config", "ctrl all show status"}
)

func (e *esxi) newEsxcli(ctx context.Context, host string) (*esxcli, error) {
	body, err := e.extCall(ctx, 20*time.Second, `<RetrieveManagedMethodExecuter xmlns="urn:vim25"><_this type="HostSystem">`+xmlEsc(host)+`</_this></RetrieveManagedMethodExecuter>`)
	if err != nil {
		return nil, err
	}
	m := refOf(body.find("returnval"))
	if m.val == "" {
		return nil, errors.New("ESXi не выдал исполнитель команд esxcli")
	}
	m.typ = "ReflectManagedMethodExecuter"
	return &esxcli{e: e, mme: m}, nil
}

// exec выполняет метод esxcli; args — пары «имя параметра — значение» (имя
// уже проверено esxcliNameRe). Возвращает корень ответа (<obj>).
func (x *esxcli) exec(ctx context.Context, d time.Duration, moid, method string, args ...[2]string) (*xnode, error) {
	var b strings.Builder
	b.WriteString(`<ExecuteSoap xmlns="urn:vim25">` + x.mme.xml("_this") + `<moid>` + xmlEsc(moid) + `</moid><version>urn:vim25/5.0</version><method>` + xmlEsc(method) + `</method>`)
	for _, a := range args {
		if !esxcliNameRe.MatchString(a[0]) {
			return nil, errors.New("недопустимое имя параметра esxcli")
		}
		// val — XML-фрагмент <имя>значение</имя>: значение экранируется
		// внутри фрагмента, весь фрагмент — ещё раз во внешнем SOAP
		b.WriteString(`<argument><name>` + a[0] + `</name><val>` + xmlEsc(`<`+a[0]+`>`+xmlEsc(a[1])+`</`+a[0]+`>`) + `</val></argument>`)
	}
	b.WriteString(`</ExecuteSoap>`)
	body, err := x.e.extCall(ctx, d, b.String())
	if err != nil {
		return nil, err
	}
	rv := body.find("returnval")
	if rv == nil {
		return nil, errors.New("esxcli: пустой ответ")
	}
	if f := rv.kid("fault"); f != nil {
		return nil, errors.New("esxcli: " + strings.TrimSpace(trimTo(f.path("faultMsg")+" "+f.path("faultDetail"), 300)))
	}
	resp := rv.kid("response")
	if resp == nil {
		return nil, errors.New("esxcli: нет данных в ответе")
	}
	inner, err := parseXML(strings.NewReader(resp.Text))
	if err != nil {
		return nil, errors.New("esxcli: ответ не разобран")
	}
	obj := inner.kid("obj")
	if obj == nil && len(inner.Kids) > 0 {
		obj = inner.Kids[0]
	}
	if obj == nil {
		return nil, errors.New("esxcli: нет данных в ответе")
	}
	return obj, nil
}

// param — настоящее имя параметра команды esxcli по одному из ключей
// (FetchCLIInfo); заодно проверяет, что команда есть на хосте.
func (x *esxcli) param(ctx context.Context, ns, method string, aliases ...string) (string, error) {
	info, err := x.exec(ctx, 20*time.Second, "ha-dynamic-type-manager-local-cli-cliinfo", "vim.CLIInfo.FetchCLIInfo", [2]string{"typeName", "vim.EsxCLI." + ns})
	if err != nil {
		return "", err
	}
	for _, m := range info.findAll("method") {
		if m.path("name") != method {
			continue
		}
		for _, p := range m.kids("param") {
			for _, a := range p.kids("aliases") {
				for _, want := range aliases {
					if strings.TrimSpace(a.Text) == want {
						if name := p.path("name"); esxcliNameRe.MatchString(name) {
							return name, nil
						}
					}
				}
			}
		}
		return "", fmt.Errorf("esxcli %s %s: нет параметра %s", ns, method, strings.Join(aliases, " / "))
	}
	return "", fmt.Errorf("esxcli %s %s: команды нет на хосте", ns, method)
}

// esxcliText — текстовый ответ команды (ssacli cmd).
func esxcliText(obj *xnode) string {
	if obj == nil {
		return ""
	}
	if len(obj.Kids) == 0 {
		return obj.Text
	}
	var b strings.Builder
	for _, k := range obj.Kids {
		b.WriteString(k.Text)
		b.WriteString("\n")
	}
	return b.String()
}

// esxcliRows — табличный ответ (ArrayOfDataObject) как строки «поле →
// значение»; имена полей — в нижнем регистре.
func esxcliRows(obj *xnode) []map[string]string {
	if obj == nil {
		return nil
	}
	items := obj.kids("DataObject")
	if len(items) == 0 && len(obj.Kids) > 0 && obj.Type != "ArrayOfDataObject" {
		items = []*xnode{obj}
	}
	var out []map[string]string
	for _, it := range items {
		if len(out) >= 512 {
			break
		}
		row := map[string]string{}
		for _, k := range it.Kids {
			key := strings.ToLower(k.Name)
			if _, dup := row[key]; !dup {
				row[key] = strings.TrimSpace(k.Text)
			}
		}
		out = append(out, row)
	}
	return out
}

// ssacliESXi — HPE Smart Array через «esxcli ssacli cmd» (или hpssacli).
func (e *esxi) ssacliESXi(ctx context.Context, h *esxiHost, cli func(context.Context) (*esxcli, error), out *report.Hardware) (int, string) {
	const what = "Диски HPE Smart Array через esxcli"
	key := "deny|ssacli|" + e.host + "|" + h.ref
	if c, ok := esxiCacheGet(key); ok {
		return 0, c.note
	}
	x, err := cli(ctx)
	if err != nil {
		return 0, extDenied(key, what, err)
	}
	var lastErr error
	for _, ns := range esxcliSsacliNS {
		p, err := x.param(ctx, ns, "cmd", "--cmdopts", "-q")
		if err != nil {
			lastErr = err
			var pe *permErr
			if errors.As(err, &pe) || transientErr(err) {
				break
			}
			continue
		}
		moid, method := "ha-cli-handler-"+ns, "vim.EsxCLI."+ns+".cmd"
		conf, err := x.exec(ctx, 40*time.Second, moid, method, [2]string{p, esxcliSsacliCmds[0]})
		if err != nil {
			return 0, extDenied(key, what, err)
		}
		st, _ := x.exec(ctx, 40*time.Second, moid, method, [2]string{p, esxcliSsacliCmds[1]})
		n := parseSsacli(out, esxcliText(conf), esxcliText(st))
		if n == 0 {
			return 0, h.prefix + "esxcli " + ns + " ответил, но в ответе нет контроллеров HPE: " + strings.TrimSpace(trimTo(esxcliText(conf), 200))
		}
		return n, ""
	}
	return 0, extDenied(key, what, lastErr)
}

// smartESXi — S.M.A.R.T. локальных дисков без RAID (AHCI, HBA, NVMe):
// «storage core device list» → «storage core device smart get -d …».
// Логические тома RAID пропускаются: их S.M.A.R.T. ничего не говорит о дисках.
func (e *esxi) smartESXi(ctx context.Context, h *esxiHost, cli func(context.Context) (*esxcli, error)) ([]report.HWDisk, string) {
	const what = "S.M.A.R.T. дисков через esxcli"
	key := "smart|" + e.host + "|" + h.ref
	if c, ok := esxiCacheGet(key); ok {
		return c.disks, c.note
	}
	x, err := cli(ctx)
	if err != nil {
		return nil, extDenied(key, what, err)
	}
	list, err := x.exec(ctx, 20*time.Second, "ha-cli-handler-storage-core-device", "vim.EsxCLI.storage.core.device.list")
	if err != nil {
		return nil, extDenied(key, what, err)
	}
	var devs []map[string]string
	for _, row := range esxcliRows(list) {
		dev := row["device"]
		if !esxcliDevRe.MatchString(dev) || row["islocal"] != "true" || row["isusb"] == "true" || row["isoffline"] == "true" {
			continue
		}
		if dt := row["devicetype"]; dt != "" && !strings.EqualFold(dt, "Direct-Access") {
			continue
		}
		if raidLunRe.MatchString(row["vendor"] + " " + row["model"] + " " + row["displayname"]) {
			continue
		}
		if devs = append(devs, row); len(devs) >= esxiSmartMax {
			break
		}
	}
	if len(devs) == 0 {
		esxiCachePut(key, esxiCached{ok: true}, selEvery)
		return nil, ""
	}
	param, err := x.param(ctx, "storage.core.device.smart", "get", "--device-name", "-d")
	if err != nil {
		return nil, extDenied(key, what, err)
	}
	var disks []report.HWDisk
	partial := false
	for _, row := range devs {
		res, err := x.exec(ctx, 20*time.Second, "ha-cli-handler-storage-core-device-smart", "vim.EsxCLI.storage.core.device.smart.get", [2]string{param, row["device"]})
		if err != nil {
			if transientErr(err) {
				partial = true
				break
			}
			continue // устройство не отдаёт S.M.A.R.T.
		}
		if d, ok := smartDisk(row, esxcliRows(res)); ok {
			disks = append(disks, d)
		}
	}
	if !partial {
		esxiCachePut(key, esxiCached{ok: true, disks: disks}, selEvery)
	}
	return disks, ""
}

// smartDisk — диск из строки «device list» и таблицы «smart get»
// (Parameter / Value / Threshold / Worst; значения нормализованные, «N/A» —
// нет данных). Атрибут, значение которого не выше порога, «сработал» —
// диск предсказывает отказ.
func smartDisk(dev map[string]string, rows []map[string]string) (report.HWDisk, bool) {
	d := report.HWDisk{ID: "smart-" + StableKey(dev["device"]), Name: trimTo(firstNonEmpty(dev["displayname"], dev["device"]), 120),
		Model: trimTo(strings.TrimSpace(dev["vendor"]+" "+dev["model"]), 80), Status: "unknown", LifeLeft: -1}
	switch dev["isssd"] {
	case "true":
		d.Media = "SSD"
	case "false":
		d.Media = "HDD"
	}
	if mb, err := strconv.ParseUint(dev["size"], 10, 64); err == nil && mb < 1<<40 {
		d.Size = mb << 20
	}
	known := false
	var tripped []string
	health := ""
	for _, r := range rows {
		p, v := strings.TrimSpace(r["parameter"]), strings.TrimSpace(r["value"])
		lp := strings.ToLower(p)
		if v == "" || strings.EqualFold(v, "N/A") {
			continue
		}
		known = true
		val, verr := strconv.Atoi(v)
		thr, terr := strconv.Atoi(strings.TrimSpace(r["threshold"]))
		switch {
		case lp == "health status":
			health = v
		case strings.Contains(lp, "temperature"):
			if !strings.Contains(lp, "max") && verr == nil && val > 0 && val < 150 {
				d.TempC = val
			}
		case strings.Contains(lp, "wearout") || strings.Contains(lp, "life remaining"):
			if verr == nil && val >= 0 && val <= 100 && d.Media == "SSD" {
				d.LifeLeft = val
			}
		default:
			if verr == nil && terr == nil && thr > 0 && val <= thr {
				tripped = append(tripped, p)
			}
		}
	}
	if !known {
		return d, false
	}
	switch {
	case health != "" && !strings.EqualFold(health, "OK"):
		d.Predicted, d.Status, d.State = true, "warning", "S.M.A.R.T.: "+health
	case health != "":
		d.Status, d.State = "ok", "S.M.A.R.T.: OK"
	}
	if len(tripped) > 0 {
		d.Predicted, d.Status = true, "warning"
		d.State = strings.TrimSpace(strings.TrimPrefix(d.State+" · ", " · ") + "сработали атрибуты: " + strings.Join(tripped, ", "))
	}
	return d, true
}

// ---------------------------------------------------------------- свойства диска

var propIntRe = regexp.MustCompile(`^-?\d+`)

// applyDiskProp — одно свойство диска из operationalInfo (ESXi) или CIM по
// смыслу названия: серийный номер, модель, тип носителя, счётчики ошибок,
// прогноз отказа, температура, остаток ресурса SSD. Остальное пропускается.
func applyDiskProp(d *report.HWDisk, k, v string) {
	k = strings.NewReplacer(" ", "", "_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(k)))
	v = strings.TrimSpace(v)
	if k == "" || v == "" {
		return
	}
	lv := strings.ToLower(v)
	num, nerr := int64(0), errors.New("не число")
	if m := propIntRe.FindString(v); m != "" {
		num, nerr = strconv.ParseInt(m, 10, 64)
	}
	isNum := nerr == nil
	switch {
	case strings.Contains(k, "serial"):
		if d.Serial == "" {
			d.Serial = trimTo(v, 64)
		}
	case strings.Contains(k, "predict"):
		switch {
		case isNum && strings.Contains(k, "count"):
			d.ErrCounts, d.PredCount = true, num
			if num > 0 {
				d.Predicted = true
			}
		case lv == "yes" || lv == "true" || lv == "asserted":
			d.Predicted = true
		}
	case strings.Contains(k, "mediaerror"):
		if isNum {
			d.ErrCounts, d.MediaErrors = true, num
		}
	case strings.Contains(k, "othererror"):
		if isNum {
			d.ErrCounts, d.OtherErrors = true, num
		}
	case strings.Contains(k, "temperature"):
		if isNum && num > 0 && num < 150 && d.TempC == 0 {
			d.TempC = int(num)
		}
	case strings.Contains(k, "remaining") || strings.Contains(k, "lifeleft"):
		if isNum && num >= 0 && num <= 100 {
			d.LifeLeft = int(num)
		}
	case strings.Contains(k, "mediatype") || k == "media":
		switch {
		case strings.Contains(lv, "ssd") || strings.Contains(lv, "solid"):
			d.Media = "SSD"
		case strings.Contains(lv, "hdd") || strings.Contains(lv, "hard") || strings.Contains(lv, "rotat"):
			d.Media = "HDD"
		}
	case k == "model" || k == "productid":
		if d.Model == "" {
			d.Model = trimTo(v, 80)
		}
	}
}

// ---------------------------------------------------------------- CIM

// cimOpStatus — CIM_ManagedSystemElement.OperationalStatus (DMTF).
var cimOpStatus = map[string]string{"0": "Unknown", "1": "Other", "2": "OK", "3": "Degraded", "4": "Stressed", "5": "Predictive Failure",
	"6": "Error", "7": "Non-Recoverable Error", "8": "Starting", "9": "Stopping", "10": "Stopped", "11": "In Service", "12": "No Contact",
	"13": "Lost Communication", "14": "Aborted", "15": "Dormant", "16": "Supporting Entity in Error", "17": "Completed", "18": "Power Mode"}

// Провайдер Broadcom (LSI SMI-S) на ESXi: пространство имён и класс дисков.
const (
	cimLSINS    = "lsi/lsimr13"
	cimLSIClass = "LSIESG_PhysicalDrive"
)

// cimPort — порт CIM-XML по HTTPS на ESXi (тесты подменяют).
var cimPort = "5989"

var cimHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$`)

func cimHostOK(s string) bool {
	return net.ParseIP(s) != nil || cimHostRe.MatchString(s)
}

// cimLSI — физические диски провайдера Broadcom через CIM-XML (порт 5989)
// по тикету AcquireCimServicesTicket (тикет живёт 2 минуты, вместо логина и
// пароля). Тикет уходит только на сертификат, за который ручается сам
// vSphere: при прямом подключении — тот же сертификат, что у vSphere API в
// этом опросе; через vCenter (1.0.278) — сертификат хоста из
// config.certificate (SHA-256) или отпечаток из самого тикета (SHA-1).
// Каждая неудача объясняется заметкой: до 1.0.278 часть причин (vCenter,
// закрытый порт, не тот режим входа CIM, провайдер не найден, пустой ответ)
// не показывалась вовсе — оставалась только общая подсказка.
func (e *esxi) cimLSI(ctx context.Context, apiType string, h *esxiHost, out *report.Hardware) (int, string) {
	const what = "Диски LSI / PERC через CIM"
	key := "deny|cim|" + e.host + "|" + h.ref
	if c, ok := esxiCacheGet(key); ok {
		return 0, c.note
	}
	note := func(reason string, ttl time.Duration) string {
		n := h.prefix + what + ": " + reason
		if ttl > 0 {
			esxiCachePut(key, esxiCached{note: n}, ttl)
		}
		return n
	}
	tg, n, ok := e.cimTicket(ctx, apiType, h, key, what, note)
	if !ok {
		return 0, n
	}
	addr, sid, pin256, pin1 := tg.addr, tg.sid, tg.pin256, tg.pin1
	cctx, cancel, ok := extCtx(ctx, 20*time.Second)
	if !ok {
		return 0, ""
	}
	defer cancel()
	insts, err := cimEnumerate(cctx, newCIMClient(pin256, pin1), "https://"+addr+"/cimom", sid, cimLSINS, cimLSIClass)
	if err != nil {
		var pe *PinError
		var ce *cimError
		switch {
		case errors.As(err, &pe):
			return 0, note("сертификат службы CIM ("+addr+") не совпадает с сертификатом хоста, который сообщил vSphere, — тикет не отправлен. "+
				"Если сертификаты заменяли — установите один и тот же сертификат для обеих служб (перезапустите службы хоста после замены).", esxiDenyFor)
		case errors.Is(err, errCIMAuth):
			return 0, note("служба CIM не приняла тикет. Проверьте на хосте: esxcli system wbem get — проверка входа должна быть по паролю (password).", selEvery)
		case errors.As(err, &ce) && (ce.code == "3" || ce.code == "5" || ce.code == "6"):
			return 0, note(fmt.Sprintf("служба CIM не нашла провайдер Broadcom (пространство %s, класс %s, код %s): VIB не установлен, не подходит к версии ESXi "+
				"или служба CIM не перезапущена после установки (esxcli system wbem set -e 0, затем -e 1). Проверьте: esxcli software vib list | grep -i lsi.",
				cimLSINS, cimLSIClass, ce.code), selEvery)
		case transientErr(err) || strings.Contains(err.Error(), "dial tcp") || strings.Contains(err.Error(), "DNS") || strings.Contains(err.Error(), "unreachable"):
			return 0, note("нет связи с "+addr+" с компьютера, который опрашивает сервер: служба CIM выключена (esxcli system wbem set -e 1), "+
				"закрыт брандмауэр ESXi (правило CIMHttpsServer) или сеть не пропускает порт "+cimPort+". "+trimTo(err.Error(), 160), 0)
		}
		return 0, note("служба CIM ответила ошибкой: "+trimTo(err.Error(), 200), selEvery)
	}
	if len(insts) == 0 {
		return 0, note("провайдер Broadcom ответил, но не вернул ни одного физического диска ("+cimLSIClass+" пуст): провайдер не видит контроллер — "+
			"проверьте, что версия VIB подходит к версии ESXi и драйвера lsi_mr3.", selEvery)
	}
	for i, m := range insts {
		out.Disks = append(out.Disks, cimDisk(m, i))
	}
	return len(insts), ""
}

// cimTarget — куда и с каким тикетом обращаться к службе CIM хоста.
type cimTarget struct{ addr, sid, pin256, pin1 string }

// cimTicket — тикет AcquireCimServicesTicket и адрес службы CIM (общая часть
// cimLSI и описи платы / памяти, 1.0.285). Тикет годится только для
// сертификата, за который ручается vSphere (см. cimLSI). ok=false — тикет не
// получен; n — заметка (через note, может быть пустой).
func (e *esxi) cimTicket(ctx context.Context, apiType string, h *esxiHost, key, what string, note func(string, time.Duration) string) (cimTarget, string, bool) {
	// куда и какому сертификату можно отдать тикет
	var host, pin256 string
	direct := apiType == "HostAgent"
	if direct {
		hh, _, err := net.SplitHostPort(e.host)
		if err != nil || e.c.seen == "" {
			return cimTarget{}, "", false
		}
		host, pin256 = hh, e.c.seen
	} else {
		host = h.name
		pin, err := e.hostCertPin(ctx, h.ref)
		if err != nil {
			var pe *permErr
			if errors.As(err, &pe) {
				return cimTarget{}, note(strings.TrimPrefix(extDenied(key, what, err), what+": "), esxiDenyFor), false
			}
			if transientErr(err) {
				return cimTarget{}, "", false
			}
			pin = "" // старый vCenter без config.certificate — отпечаток из тикета
		}
		pin256 = pin
	}
	body, err := e.extCall(ctx, 20*time.Second, `<AcquireCimServicesTicket xmlns="urn:vim25"><_this type="HostSystem">`+xmlEsc(h.ref)+`</_this></AcquireCimServicesTicket>`)
	if err != nil {
		if n := extDenied(key, what, err); n != "" {
			return cimTarget{}, note(strings.TrimPrefix(n, what+": "), esxiDenyFor), false
		}
		if transientErr(err) {
			return cimTarget{}, "", false
		}
		return cimTarget{}, note("ESXi не выдал тикет для службы CIM: "+trimTo(err.Error(), 200), selEvery), false
	}
	rv := body.find("returnval")
	if rv == nil {
		rv = &xnode{}
	}
	sid := strings.TrimSpace(rv.path("sessionId"))
	if sid == "" || len(sid) > 512 {
		return cimTarget{}, note("ESXi не выдал тикет для службы CIM. Проверьте на хосте: esxcli system wbem get — служба должна быть включена (Enabled: true), "+
			"а проверка входа — по паролю (password): тикет выдаётся только в этом режиме.", esxiDenyFor), false
	}
	pin1 := ""
	if !direct {
		if th := strings.TrimSpace(rv.path("host")); th != "" && cimHostOK(th) {
			host = th
		}
		pin1 = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(rv.path("sslThumbprint")), ":", ""))
		if len(pin1) != 40 {
			pin1 = ""
		}
		if pin256 == "" && pin1 == "" {
			return cimTarget{}, note("vCenter не сообщил сертификат хоста — тикет не отправлен (без сертификата нельзя проверить, что это тот самый хост). "+
				"Добавьте хост отдельным узлом с прямым подключением к ESXi.", esxiDenyFor), false
		}
	}
	if !cimHostOK(host) {
		return cimTarget{}, note("недопустимое имя хоста «"+trimTo(host, 60)+"» — добавьте хост отдельным узлом с прямым подключением к ESXi.", esxiDenyFor), false
	}
	return cimTarget{addr: net.JoinHostPort(host, cimPort), sid: sid, pin256: pin256, pin1: pin1}, "", true
}

// hostCertPin — SHA-256 сертификата хоста, который знает vCenter
// (HostSystem config.certificate, PEM; vSphere 6.0+). "" — не сообщил.
func (e *esxi) hostCertPin(ctx context.Context, ref string) (string, error) {
	if e.pcol.val == "" {
		return "", nil
	}
	body, err := e.extCall(ctx, 20*time.Second, `<RetrieveProperties xmlns="urn:vim25">`+e.pcol.xml("_this")+
		`<specSet><propSet><type>HostSystem</type><all>false</all><pathSet>config.certificate</pathSet></propSet>`+
		`<objectSet><obj type="HostSystem">`+xmlEsc(ref)+`</obj><skip>false</skip></objectSet></specSet></RetrieveProperties>`)
	if err != nil {
		return "", err
	}
	for _, ps := range body.findAll("propSet") {
		if ps.path("name") == "config.certificate" {
			return certPin(ps.kid("val")), nil
		}
	}
	return "", nil
}

// certPin — SHA-256 (hex) сертификата из значения xsd:byte[] vSphere
// (<byte>45</byte>… — байты со знаком) или из текста PEM.
func certPin(v *xnode) string {
	if v == nil {
		return ""
	}
	var raw []byte
	if len(v.Kids) > 0 {
		if len(v.Kids) > 64<<10 {
			return ""
		}
		raw = make([]byte, 0, len(v.Kids))
		for _, k := range v.Kids {
			n, err := strconv.Atoi(strings.TrimSpace(k.Text))
			if err != nil || n < -128 || n > 255 {
				return ""
			}
			raw = append(raw, byte(n))
		}
	} else {
		raw = []byte(v.Text)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return ""
	}
	sum := sha256.Sum256(blk.Bytes)
	return hex.EncodeToString(sum[:])
}

// newCIMClient — HTTPS-клиент службы CIM, который пускает только сертификат
// с заданным отпечатком: SHA-256 (pin256) или, если его нет, SHA-1 из тикета
// vCenter (pin1). Без cookie, без перенаправлений (тикет в заголовке
// Authorization не должен уйти на другой адрес), без повторного
// использования соединений.
func newCIMClient(pin256, pin1 string) *pinClient {
	pc := &pinClient{}
	want256 := strings.ToLower(strings.ReplaceAll(pin256, ":", ""))
	want1 := strings.ToLower(strings.ReplaceAll(pin1, ":", ""))
	tcfg := &tls.Config{
		InsecureSkipVerify: true, // проверяется ниже по отпечатку
		MinVersion:         tls.VersionTLS12,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("служба CIM не прислала сертификат")
			}
			raw := cs.PeerCertificates[0].Raw
			s256 := sha256.Sum256(raw)
			got := hex.EncodeToString(s256[:])
			pc.seen = got
			switch {
			case want256 != "":
				if got != want256 {
					return &PinError{Want: want256, Got: got}
				}
			case want1 != "":
				s1 := sha1.Sum(raw)
				if g1 := hex.EncodeToString(s1[:]); g1 != want1 {
					return &PinError{Want: want1, Got: g1}
				}
			default:
				return errors.New("нет отпечатка сертификата службы CIM")
			}
			return nil
		},
	}
	pc.Client = &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:       tcfg,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return pc
}

// errCIMAuth — служба CIM ответила 401 (не приняла тикет).
var errCIMAuth = errors.New("служба CIM не приняла тикет")

// cimError — ошибка CIM-XML (<ERROR CODE=… DESCRIPTION=…>, DSP0200):
// 3 — нет пространства имён, 5 — нет класса, 6 — не найдено.
type cimError struct{ code, desc string }

func (c *cimError) Error() string { return "CIM: ошибка " + c.code + " " + c.desc }

// cimEnumerate — EnumerateInstances по CIM-XML (DSP0200): свойства экземпляров
// класса (массивы — через запятую).
func cimEnumerate(ctx context.Context, c *pinClient, url, user, ns, class string) ([]map[string]string, error) {
	var nsx strings.Builder
	for _, p := range strings.Split(ns, "/") {
		nsx.WriteString(`<NAMESPACE NAME="` + xmlEsc(p) + `"/>`)
	}
	body := `<?xml version="1.0" encoding="utf-8"?><CIM CIMVERSION="2.0" DTDVERSION="2.0"><MESSAGE ID="1" PROTOCOLVERSION="1.0"><SIMPLEREQ>` +
		`<IMETHODCALL NAME="EnumerateInstances"><LOCALNAMESPACEPATH>` + nsx.String() + `</LOCALNAMESPACEPATH>` +
		`<IPARAMVALUE NAME="ClassName"><CLASSNAME NAME="` + xmlEsc(class) + `"/></IPARAMVALUE>` +
		`<IPARAMVALUE NAME="DeepInheritance"><VALUE>TRUE</VALUE></IPARAMVALUE><IPARAMVALUE NAME="LocalOnly"><VALUE>FALSE</VALUE></IPARAMVALUE>` +
		`<IPARAMVALUE NAME="IncludeQualifiers"><VALUE>FALSE</VALUE></IPARAMVALUE></IMETHODCALL></SIMPLEREQ></MESSAGE></CIM>`
	req, err := http.NewRequestWithContext(ctx, "POST", url, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", `application/xml; charset="utf-8"`)
	req.Header.Set("CIMOperation", "MethodCall")
	req.Header.Set("CIMMethod", "EnumerateInstances")
	req.Header.Set("CIMObject", ns) // DSP0200: путь пространства имён, «/» допустим
	req.SetBasicAuth(user, user)
	resp, err := c.Do(req)
	if err != nil {
		return nil, netErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errCIMAuth
	}
	root, err := parseXML(io.LimitReader(resp.Body, cimMaxBody))
	if err != nil || root.find("CIM") == nil {
		return nil, fmt.Errorf("ответ службы CIM не разобран (HTTP %d)", resp.StatusCode)
	}
	if er := root.find("ERROR"); er != nil {
		return nil, &cimError{code: trimTo(er.Attrs["CODE"], 10), desc: trimTo(er.Attrs["DESCRIPTION"], 200)}
	}
	var out []map[string]string
	for _, in := range root.findAll("INSTANCE") {
		if len(out) >= 256 {
			break
		}
		m := map[string]string{}
		for _, p := range in.Kids {
			name := p.Attrs["NAME"]
			if name == "" {
				continue
			}
			switch p.Name {
			case "PROPERTY":
				m[name] = p.path("VALUE")
			case "PROPERTY.ARRAY":
				var vals []string
				for _, v := range p.kid("VALUE.ARRAY").kids("VALUE") {
					vals = append(vals, strings.TrimSpace(v.Text))
				}
				m[name] = strings.Join(vals, ",")
			}
		}
		out = append(out, m)
	}
	return out, nil
}

// cimDisk — диск из экземпляра LSIESG_PhysicalDrive: OperationalStatus
// (5 — Predictive Failure) и остальные свойства по смыслу (applyDiskProp).
func cimDisk(m map[string]string, i int) report.HWDisk {
	name := firstNonEmpty(m["ElementName"], m["Name"], m["DeviceID"], fmt.Sprintf("Диск %d", i+1))
	d := report.HWDisk{ID: "cim-" + StableKey(firstNonEmpty(m["DeviceID"], m["Name"], name)), Name: trimTo(name, 120), LifeLeft: -1}
	var states []string
	for _, c := range strings.Split(m["OperationalStatus"], ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		txt := cimOpStatus[c]
		if txt == "" {
			txt = "код " + trimTo(c, 6)
		}
		states = append(states, txt)
		switch c {
		case "2", "11", "15", "17":
			d.Status = Worse(d.Status, "ok")
		case "3", "4", "10":
			d.Status = Worse(d.Status, "warning")
		case "5":
			d.Status, d.Predicted = Worse(d.Status, "warning"), true
		case "6", "7", "12", "13", "14", "16":
			d.Status = Worse(d.Status, "critical")
		}
	}
	if d.Status == "" {
		d.Status = "unknown"
	}
	d.State = strings.Join(states, ", ")
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch k {
		case "OperationalStatus", "ElementName", "Name", "DeviceID", "StatusDescriptions":
			continue
		}
		applyDiskProp(&d, k, m[k])
	}
	return d
}

// ---------------------------------------------------------------- SEL

// esxiSEL — журнал оборудования IPMI SEL хоста (FetchSystemEventLog, как
// «esxcli hardware ipmi sel list»): предупреждения и аварии за 7 дней, не
// чаще раза в 30 минут. Возвращает заметку (нет прав).
func (e *esxi) esxiSEL(ctx context.Context, hw *report.Hardware, h *esxiHost, hss moref) string {
	key := "sel|" + e.host + "|" + h.ref
	add := func(ev []report.HWEvent) {
		for _, x := range ev {
			if h.prefix != "" {
				x.Message = h.prefix + x.Message
				x.ID = StableKey(h.ref) + "-" + x.ID
			}
			hw.Events = append(hw.Events, x)
		}
		hw.EventsRead = true
	}
	if c, ok := esxiCacheGet(key); ok {
		if c.ok {
			add(c.ev)
		}
		return c.note
	}
	body, err := e.extCall(ctx, 30*time.Second, `<FetchSystemEventLog xmlns="urn:vim25">`+hss.xml("_this")+`</FetchSystemEventLog>`)
	if err != nil {
		var pe *permErr
		if errors.As(err, &pe) {
			note := h.prefix + "Журнал оборудования (SEL) через ESXi не прочитан: нужна привилегия «" + firstNonEmpty(pe.priv, "Host.Config.Settings") +
				"» (Host → Configuration → Change settings). Она же разрешает менять настройки хоста — выдавайте её отдельной роли мониторинга, " +
				"только если журнал нельзя читать через iDRAC / iLO."
			esxiCachePut(key, esxiCached{note: note}, esxiDenyFor)
			return note
		}
		if !transientErr(err) {
			esxiCachePut(key, esxiCached{}, selEvery) // ESXi старше 6.5 или нет IPMI
		}
		return ""
	}
	ev := parseESXiSEL(body.find("FetchSystemEventLogResponse").kids("returnval"), time.Now())
	esxiCachePut(key, esxiCached{ok: true, ev: ev}, selEvery)
	add(ev)
	return ""
}

var (
	selDeassertRe = regexp.MustCompile(`(?i)^\s*deassert`)
	selNonCritRe  = regexp.MustCompile(`(?i)non-?critical`)
	selPredRe     = regexp.MustCompile(`(?i)predictive`)
	selCritRe     = regexp.MustCompile(`(?i)\b(fail|failed|failure|fault|uncorrectable|non-?recoverable|ierr|machine check|thermal trip|ac lost|critical|redundancy lost|fatal)\b`)
	selWarnRe     = regexp.MustCompile(`(?i)\b(correctable|degraded|throttled|throttling|warning|limit reached|rebuild|rebuilding)\b`)
)

// selSeverity — важность записи SEL по тексту (в SystemEventInfo её нет):
// «Deassert» (состояние ушло) и обычные события (загрузка, наличие
// устройства, очистка журнала) пропускаются.
func selSeverity(msg string) string {
	if selDeassertRe.MatchString(msg) {
		return ""
	}
	if selPredRe.MatchString(msg) {
		return "warning"
	}
	rest := selNonCritRe.ReplaceAllString(msg, " ")
	switch {
	case selCritRe.MatchString(rest):
		return "critical"
	case rest != msg || selWarnRe.MatchString(msg):
		return "warning"
	}
	return ""
}

// parseESXiSEL — записи SystemEventInfo (recordId, when — ISO 8601 по часам
// BMC, message) в события отчёта: предупреждения и аварии за selKeep, новые
// первыми, не больше selMax.
func parseESXiSEL(recs []*xnode, now time.Time) []report.HWEvent {
	var out []report.HWEvent
	for _, r := range recs {
		msg := strings.Join(strings.Fields(r.path("message")), " ")
		sev := selSeverity(msg)
		if sev == "" {
			continue
		}
		t, ok := parseSELTime(r.path("when"))
		if !ok || now.Sub(t) > selKeep || t.After(now.Add(24*time.Hour)) {
			continue
		}
		if rr := []rune(msg); len(rr) > 300 {
			msg = string(rr[:300]) + "…"
		}
		out = append(out, report.HWEvent{ID: "esx-" + trimTo(r.path("recordId"), 20), Time: t, Severity: sev, Message: msg, Log: "SEL (ESXi)"})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > selMax {
		out = out[:selMax]
	}
	return out
}

func parseSELTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
