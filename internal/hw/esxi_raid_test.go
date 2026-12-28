package hw

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Диски за RAID через ESXi (1.0.275): обновление датчиков, модель
// контроллера и признак Blind, esxcli ssacli / S.M.A.R.T. по vSphere API,
// журнал SEL, CIM-XML.

// esxiPropsNoCIM — esxiProps без элементов хранилища (нет CIM-провайдера).
func esxiPropsNoCIM() string {
	props := strings.NewReplacer("Controller 0 (PERC H730P Mini)", "", "Battery on Controller 0", "").Replace(esxiProps)
	i, j := strings.Index(props, "<storageStatusInfo"), strings.LastIndex(props, "</storageStatusInfo>")
	return props[:i] + props[j+len("</storageStatusInfo>"):]
}

// esxiExtResp — ответ на запрос storageInfo: HostHealthStatusSystem и
// контроллеры (модель, драйвер).
func esxiExtResp(hbas ...[2]string) string {
	var b strings.Builder
	for i, h := range hbas {
		b.WriteString(`<HostHostBusAdapter xsi:type="HostBlockHba"><key>k` + string(rune('0'+i)) + `</key><device>vmhba` + string(rune('0'+i)) +
			`</device><bus>3</bus><status>unknown</status><model>` + h[0] + `</model><driver>` + h[1] + `</driver></HostHostBusAdapter>`)
	}
	return soap(`<RetrievePropertiesResponse xmlns="urn:vim25"><returnval><obj type="HostSystem">ha-host</obj>` +
		`<propSet><name>configManager.healthStatusSystem</name><val type="HostHealthStatusSystem">healthStatusSystem</val></propSet>` +
		`<propSet><name>config.storageDevice.hostBusAdapter</name><val xsi:type="ArrayOfHostHostBusAdapter">` + b.String() + `</val></propSet>` +
		`</returnval></RetrievePropertiesResponse>`)
}

const esxiExtMarker = "<pathSet>configManager.healthStatusSystem</pathSet>"

const innerNS = `xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"`

// execResp — ответ ExecuteSoap: inner — XML ответа команды (экранируется).
func execResp(inner string) string {
	return soap(`<ExecuteSoapResponse xmlns="urn:vim25"><returnval><response>` + xmlEsc(inner) + `</response></returnval></ExecuteSoapResponse>`)
}

func textResp(text string) string {
	return execResp(`<obj ` + innerNS + ` xsi:type="xsd:string">` + xmlEsc(text) + `</obj>`)
}

func cliInfoResp(ns, method, param string, aliases ...string) string {
	a := ""
	for _, x := range aliases {
		a += `<aliases>` + x + `</aliases>`
	}
	return execResp(`<obj ` + innerNS + ` xsi:type="vim.CLIInfo"><name>vim.EsxCLI.` + ns + `</name><method><name>` + method + `</name><displayName>` + method +
		`</displayName><param><name>` + param + `</name>` + a + `<flag>false</flag></param></method></obj>`)
}

const mmeResp = `<RetrieveManagedMethodExecuterResponse xmlns="urn:vim25"><returnval type="ReflectManagedMethodExecuter">ha-reflect-mme</returnval></RetrieveManagedMethodExecuterResponse>`

// resetESXiCache — кэш дополнительных запросов общий для процесса, ключ —
// адрес; порт тестового сервера может повториться у следующего теста.
func resetESXiCache() {
	esxiCache.Lock()
	esxiCache.m = map[string]esxiCached{}
	esxiCache.Unlock()
}

func countCalls(calls []string, op string) int {
	n := 0
	for _, c := range calls {
		if strings.HasPrefix(c, op+" ") {
			n++
		}
	}
	return n
}

// Dell PERC без CIM-провайдера: «Обновить» датчики (раз в 15 минут), контроллер
// с признаком Blind и подсказкой про провайдер Broadcom вместо общей заметки;
// SEL без права Host.Config.Settings — заметка, опрос не ломается.
func TestESXiBlindRAIDAndRefresh(t *testing.T) {
	resetESXiCache()
	var calls []string
	srv := fakeESXiX(t, esxiPropsNoCIM(), &calls, "", map[string]string{
		esxiExtMarker: esxiExtResp([2]string{"PERC H730P Mini", "lsi_mr3"}, [2]string{"Lewisburg SATA AHCI Controller", "vmw_ahci"}),
		"<FetchSystemEventLog ": soap(`<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>Permission to perform this operation was denied.</faultstring>` +
			`<detail><NoPermissionFault xmlns="urn:vim25"><object type="HostHealthStatusSystem">healthStatusSystem</object><privilegeId>Host.Config.Settings</privilegeId></NoPermissionFault></detail></soapenv:Fault>`),
	})
	for i := 0; i < 2; i++ {
		hw, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss"})
		if err != nil {
			t.Fatal(err)
		}
		if len(hw.Controllers) != 1 || !hw.Controllers[0].Blind || hw.Controllers[0].Status != "unknown" || hw.Controllers[0].Name != "PERC H730P Mini (vmhba0)" {
			t.Fatalf("blind controller (AHCI — не RAID): %+v", hw.Controllers)
		}
		notes := strings.Join(hw.Notes, " | ")
		if !strings.Contains(notes, "Broadcom MegaRAID") || strings.Contains(notes, "не установлен CIM-провайдер производителя сервера") {
			t.Fatalf("конкретная подсказка вместо общей: %s", notes)
		}
		if !strings.Contains(notes, "Host.Config.Settings") || hw.EventsRead {
			t.Fatalf("SEL без прав: %s / %v", notes, hw.EventsRead)
		}
		if len(hw.Datastores) != 1 || len(hw.VMs) != 1 {
			t.Fatalf("основные данные: %+v", hw)
		}
	}
	if n := countCalls(calls, "RefreshHealthStatusSystem"); n != 1 {
		t.Fatalf("RefreshHealthStatusSystem: %d раз, надо 1 (не чаще раза в 15 минут): %v", n, calls)
	}
	if n := countCalls(calls, "FetchSystemEventLog"); n != 1 {
		t.Fatalf("FetchSystemEventLog после отказа в правах повторяется: %d", n)
	}
	// один тикет — диски LSI, второй — опись платы и памяти (1.0.285, раз в
	// 6 часов: во втором опросе её нет)
	if countCalls(calls, "AcquireCimServicesTicket") != 2 {
		t.Fatalf("CIM по тикету для LSI при прямом подключении: %v", calls)
	}
}

// HPE Smart Array: esxcli ssacli через ExecuteSoap — тот же разбор, что у SSH.
func TestESXiSsacliViaEsxcli(t *testing.T) {
	resetESXiCache()
	var calls []string
	srv := fakeESXiX(t, esxiPropsNoCIM(), &calls, "", map[string]string{
		esxiExtMarker:                       esxiExtResp([2]string{"Smart Array P440ar", "nhpsa"}),
		"<RetrieveManagedMethodExecuter ":   soap(mmeResp),
		"vim.CLIInfo.FetchCLIInfo":          cliInfoResp("ssacli", "cmd", "cmdopts", "--cmdopts", "-q"),
		"&lt;cmdopts&gt;ctrl all show config&lt;/cmdopts&gt;": textResp(ssacliConfig),
		"&lt;cmdopts&gt;ctrl all show status&lt;/cmdopts&gt;": textResp(ssacliStatus),
	})
	hw, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss"})
	if err != nil {
		t.Fatal(err)
	}
	if len(hw.Controllers) != 1 || hw.Controllers[0].Blind || hw.Controllers[0].BatteryStatus != "critical" {
		t.Fatalf("controller: %+v", hw.Controllers)
	}
	if d := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "1I:1:2"); !d.Predicted || d.Status != "warning" {
		t.Fatalf("predictive: %+v", d)
	}
	if v := byName(t, hw.Volumes, func(v report.HWVolume) string { return v.Name }, "drive 2"); v.Status != "critical" || v.RAID != "RAID5" {
		t.Fatalf("volume: %+v", v)
	}
	if strings.Contains(strings.Join(hw.Notes, " "), "CIM-провайдер") {
		t.Fatalf("диски получены — заметка о провайдере не нужна: %v", hw.Notes)
	}
	// CIM для дисков — только у LSI; единственный тикет — опись платы и
	// памяти (1.0.285)
	if countCalls(calls, "AcquireCimServicesTicket") != 1 {
		t.Fatalf("CIM только для LSI: %v", calls)
	}
}

// Диски без RAID (AHCI): S.M.A.R.T. через esxcli, USB и тома RAID
// пропускаются; журнал SEL через FetchSystemEventLog.
func TestESXiSmartAndSEL(t *testing.T) {
	resetESXiCache()
	now := time.Now().UTC()
	at := func(d time.Duration) string { return now.Add(-d).Format("2006-01-02T15:04:05") }
	list := `<obj ` + innerNS + ` xsi:type="ArrayOfDataObject">` +
		`<DataObject xsi:type="VimEsxCLIstoragecoredevicelistDevice"><Device>t10.ATA_SSD1</Device><DisplayName>Local ATA Disk (t10.ATA_SSD1)</DisplayName><IsLocal>true</IsLocal><IsSSD>true</IsSSD><IsUSB>false</IsUSB><DeviceType>Direct-Access </DeviceType><Model>INTEL SSDSC2KB48</Model><Vendor>ATA</Vendor><Size>457862</Size></DataObject>` +
		`<DataObject xsi:type="VimEsxCLIstoragecoredevicelistDevice"><Device>mpx.vmhba32:C0:T0:L0</Device><DisplayName>Local USB Direct-Access (mpx.vmhba32:C0:T0:L0)</DisplayName><IsLocal>true</IsLocal><IsUSB>true</IsUSB><DeviceType>Direct-Access</DeviceType></DataObject>` +
		`<DataObject xsi:type="VimEsxCLIstoragecoredevicelistDevice"><Device>naa.6d0946</Device><DisplayName>Local DELL Disk (naa.6d0946)</DisplayName><IsLocal>true</IsLocal><Vendor>DELL</Vendor><Model>PERC H730P Mini</Model><DeviceType>Direct-Access</DeviceType></DataObject>` +
		`<DataObject xsi:type="VimEsxCLIstoragecoredevicelistDevice"><Device>naa.6000remote</Device><IsLocal>false</IsLocal></DataObject>` +
		`</obj>`
	row := func(p, v, th string) string {
		return `<DataObject xsi:type="VimEsxCLIstoragecoredevicesmartgetParameter"><Parameter>` + p + `</Parameter><Value>` + v + `</Value><Threshold>` + th + `</Threshold><Worst>N/A</Worst></DataObject>`
	}
	smart := `<obj ` + innerNS + ` xsi:type="ArrayOfDataObject">` + row("Health Status", "OK", "N/A") + row("Media Wearout Indicator", "85", "0") +
		row("Reallocated Sector Count", "30", "36") + row("Raw Read Error Rate", "117", "6") + row("Drive Temperature", "41", "N/A") +
		row("Driver Rated Max Temperature", "70", "N/A") + row("Power-on Hours", "N/A", "N/A") + `</obj>`
	rec := func(id, when, msg string) string {
		return `<returnval><recordId>` + id + `</recordId><when>` + when + `</when><selType>2</selType><message>` + msg + `</message><sensorNumber>7</sensorNumber></returnval>`
	}
	sel := soap(`<FetchSystemEventLogResponse xmlns="urn:vim25">` +
		rec("1", at(time.Hour), "Assert + Memory Correctable ECC") +
		rec("2", at(2*time.Hour), "Assert + Drive Slot Drive Fault") +
		rec("3", at(90*time.Minute), "Deassert - Drive Slot Drive Fault") +
		rec("4", at(3*time.Hour), "Assert + System Boot Initiated Initiated by power up") +
		rec("5", at(4*time.Hour), "Assert + Temperature Upper Non-critical going high") +
		rec("6", at(30*24*time.Hour), "Assert + Processor IERR") +
		`</FetchSystemEventLogResponse>`)
	var calls []string
	srv := fakeESXiX(t, esxiPropsNoCIM(), &calls, "", map[string]string{
		esxiExtMarker:                       esxiExtResp([2]string{"Lewisburg SATA AHCI Controller", "vmw_ahci"}),
		"<RetrieveManagedMethodExecuter ":   soap(mmeResp),
		"vim.EsxCLI.storage.core.device.list": execResp(list),
		"vim.CLIInfo.FetchCLIInfo":          cliInfoResp("storage.core.device.smart", "get", "devicename", "--device-name", "-d"),
		"&lt;devicename&gt;t10.ATA_SSD1&lt;/devicename&gt;": execResp(smart),
		"<FetchSystemEventLog ": sel,
	})
	hw, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss"})
	if err != nil {
		t.Fatal(err)
	}
	if len(hw.Disks) != 1 {
		t.Fatalf("диски (USB, том PERC и удалённый LUN пропускаются): %+v", hw.Disks)
	}
	d := hw.Disks[0]
	if !d.Predicted || d.Status != "warning" || d.TempC != 41 || d.LifeLeft != 85 || d.Media != "SSD" || d.Size != 457862<<20 ||
		!strings.Contains(d.State, "Reallocated Sector Count") || strings.Contains(d.State, "Raw Read Error Rate") || d.Model != "ATA INTEL SSDSC2KB48" {
		t.Fatalf("S.M.A.R.T.: %+v", d)
	}
	if len(hw.Controllers) != 0 || strings.Contains(strings.Join(hw.Notes, " "), "CIM-провайдер") {
		t.Fatalf("RAID нет, диски видны — ни Blind, ни заметки о провайдере: %+v / %v", hw.Controllers, hw.Notes)
	}
	if !hw.EventsRead || len(hw.Events) != 3 {
		t.Fatalf("SEL: %v %+v", hw.EventsRead, hw.Events)
	}
	if e := hw.Events[0]; e.Severity != "warning" || e.Message != "Assert + Memory Correctable ECC" || e.Log != "SEL (ESXi)" || e.ID != "esx-1" {
		t.Fatalf("SEL[0]: %+v", e)
	}
	if hw.Events[1].Severity != "critical" || hw.Events[2].Severity != "warning" {
		t.Fatalf("SEL severities: %+v", hw.Events)
	}
	// второй опрос: S.M.A.R.T. и SEL из кэша (раз в 30 минут)
	if _, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss"}); err != nil {
		t.Fatal(err)
	}
	if countCalls(calls, "FetchSystemEventLog") != 1 {
		t.Fatalf("SEL не кэшируется: %v", calls)
	}
}

func TestSELSeverity(t *testing.T) {
	for msg, want := range map[string]string{
		"Assert + Memory Correctable ECC":                         "warning",
		"Assert + Memory Uncorrectable ECC":                       "critical",
		"Assert + Processor IERR":                                 "critical",
		"Assert + Power Supply Power Supply AC lost":              "critical",
		"Assert + Fan Lower Critical going low":                   "critical",
		"Assert + Temperature Upper Non-critical going high":      "warning",
		"Assert + Drive Slot Predictive Failure":                  "warning",
		"Assert + Drive Slot Drive Fault":                         "critical",
		"Deassert - Drive Slot Drive Fault":                       "",
		"Assert + System Boot Initiated Initiated by power up":    "",
		"Assert + Event Logging Disabled Log area reset/cleared":  "",
		"Assert + Power Supply Presence detected":                 "",
	} {
		if got := selSeverity(msg); got != want {
			t.Errorf("%q: %q, want %q", msg, got, want)
		}
	}
}

func TestClassifyHBA(t *testing.T) {
	for _, c := range []struct {
		model, driver, vendor string
		raid                  bool
		fam                   string
	}{
		{"PERC H730P Mini", "lsi_mr3", "Dell Inc.", true, "lsi"},
		{"MegaRAID SAS Invader Controller", "megaraid_sas", "", true, "lsi"},
		{"Dell HBA330 Mini", "lsi_msgpt3", "Dell Inc.", false, ""},
		{"Smart Array P440ar", "nhpsa", "HP", true, "hpe"},
		{"Smart Storage PQI SAS", "smartpqi", "HPE", true, "hpe"},
		{"Adaptec SmartRAID 3154-8i", "smartpqi", "Supermicro", true, "microchip"},
		{"Lewisburg SATA AHCI Controller", "vmw_ahci", "", false, ""},
		{"NVMe Datacenter SSD", "nvme_pcie", "", false, ""},
	} {
		raid, fam := classifyHBA(esxiHBA{device: "vmhba0", model: c.model, driver: c.driver}, c.vendor)
		if raid != c.raid || fam != c.fam {
			t.Errorf("%s/%s: %v %q, want %v %q", c.model, c.driver, raid, fam, c.raid, c.fam)
		}
	}
}

// operationalInfo провайдера — все пары «свойство: значение» (серийный
// номер, прогноз отказа, счётчики ошибок, температура).
func TestESXiOperationalInfo(t *testing.T) {
	doc, err := parseXML(strings.NewReader(`<val><hardwareStatusInfo><storageStatusInfo><name>Disk 4 on Controller 0 - Drive Bay 4 : 1.2TB SAS HDD</name><status><key>yellow</key></status>` +
		`<operationalInfo><property>State</property><value>Online</value></operationalInfo>` +
		`<operationalInfo><property>Serial Number</property><value>WFK0ABCD</value></operationalInfo>` +
		`<operationalInfo><property>Predictive Failure</property><value>Yes</value></operationalInfo>` +
		`<operationalInfo><property>Media Error Count</property><value>12</value></operationalInfo>` +
		`<operationalInfo><property>Other Error Count</property><value>3</value></operationalInfo>` +
		`<operationalInfo><property>Temperature</property><value>38 C</value></operationalInfo>` +
		`</storageStatusInfo></hardwareStatusInfo></val>`))
	if err != nil {
		t.Fatal(err)
	}
	hw := &report.Hardware{}
	if !parseESXiHealth(hw, doc.kid("val"), "") || len(hw.Disks) != 1 {
		t.Fatalf("disks: %+v", hw.Disks)
	}
	d := hw.Disks[0]
	if d.State != "Online" || d.Serial != "WFK0ABCD" || !d.Predicted || !d.ErrCounts || d.MediaErrors != 12 || d.OtherErrors != 3 || d.TempC != 38 {
		t.Fatalf("operationalInfo: %+v", d)
	}
	// «Predictive Failure: No» прогнозом не считается
	d2 := report.HWDisk{LifeLeft: -1}
	applyDiskProp(&d2, "Predictive Failure", "No")
	applyDiskProp(&d2, "PredictiveFailureCount", "0")
	if d2.Predicted || !d2.ErrCounts {
		t.Fatalf("no prediction: %+v", d2)
	}
}

// CIM-XML: заголовки DSP0200, тикет как логин и пароль, свойства и массивы;
// чужой сертификат — PinError до отправки запроса.
func TestCIMEnumerate(t *testing.T) {
	const sid = "52 3a 1b-ticket"
	var gotBody string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != sid || p != sid {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path != "/cimom" || r.Header.Get("CIMOperation") != "MethodCall" || r.Header.Get("CIMMethod") != "EnumerateInstances" || r.Header.Get("CIMObject") != "lsi/lsimr13" {
			t.Errorf("headers: %s %v", r.URL.Path, r.Header)
		}
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><CIM CIMVERSION="2.0" DTDVERSION="2.0"><MESSAGE ID="1" PROTOCOLVERSION="1.0"><SIMPLERSP><IMETHODRESPONSE NAME="EnumerateInstances"><IRETURNVALUE>`+
			`<VALUE.NAMEDINSTANCE><INSTANCENAME CLASSNAME="LSIESG_PhysicalDrive"/><INSTANCE CLASSNAME="LSIESG_PhysicalDrive">`+
			`<PROPERTY NAME="ElementName" TYPE="string"><VALUE>Slot 2</VALUE></PROPERTY><PROPERTY NAME="DeviceID" TYPE="string"><VALUE>500605B0:2</VALUE></PROPERTY>`+
			`<PROPERTY.ARRAY NAME="OperationalStatus" TYPE="uint16"><VALUE.ARRAY><VALUE>2</VALUE><VALUE>5</VALUE></VALUE.ARRAY></PROPERTY.ARRAY>`+
			`<PROPERTY NAME="SerialNumber" TYPE="string"><VALUE>S0K1XYZ</VALUE></PROPERTY></INSTANCE></VALUE.NAMEDINSTANCE>`+
			`<VALUE.NAMEDINSTANCE><INSTANCENAME CLASSNAME="LSIESG_PhysicalDrive"/><INSTANCE CLASSNAME="LSIESG_PhysicalDrive">`+
			`<PROPERTY NAME="ElementName" TYPE="string"><VALUE>Slot 3</VALUE></PROPERTY>`+
			`<PROPERTY.ARRAY NAME="OperationalStatus" TYPE="uint16"><VALUE.ARRAY><VALUE>6</VALUE></VALUE.ARRAY></PROPERTY.ARRAY></INSTANCE></VALUE.NAMEDINSTANCE>`+
			`</IRETURNVALUE></IMETHODRESPONSE></SIMPLERSP></MESSAGE></CIM>`)
	}))
	defer srv.Close()
	insts, err := cimEnumerate(ctxT(t), newPinClient(Target{}), srv.URL+"/cimom", sid, "lsi/lsimr13", "LSIESG_PhysicalDrive")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotBody, `<NAMESPACE NAME="lsi"/><NAMESPACE NAME="lsimr13"/>`) || !strings.Contains(gotBody, `<CLASSNAME NAME="LSIESG_PhysicalDrive"/>`) {
		t.Fatalf("body: %s", gotBody)
	}
	if len(insts) != 2 || insts[0]["OperationalStatus"] != "2,5" {
		t.Fatalf("instances: %+v", insts)
	}
	d0, d1 := cimDisk(insts[0], 0), cimDisk(insts[1], 1)
	if !d0.Predicted || d0.Status != "warning" || d0.Serial != "S0K1XYZ" || d0.State != "OK, Predictive Failure" || d0.Name != "Slot 2" {
		t.Fatalf("predictive: %+v", d0)
	}
	if d1.Status != "critical" || d1.Predicted {
		t.Fatalf("error: %+v", d1)
	}
	// неверный тикет и чужой сертификат
	if _, err := cimEnumerate(ctxT(t), newPinClient(Target{}), srv.URL+"/cimom", "bad", "lsi/lsimr13", "LSIESG_PhysicalDrive"); err == nil {
		t.Fatal("401 is an error")
	}
	gotBody = ""
	_, err = cimEnumerate(ctxT(t), newPinClient(Target{Pin: strings.Repeat("ab", 32)}), srv.URL+"/cimom", sid, "lsi/lsimr13", "LSIESG_PhysicalDrive")
	var pe *PinError
	if !errors.As(err, &pe) || gotBody != "" {
		t.Fatalf("pin: %v (тикет не должен уйти: %q)", err, gotBody)
	}
}

// CIM LSI через vCenter (1.0.278): тикет уходит только на сертификат хоста,
// который сообщил vCenter (config.certificate — SHA-256, иначе SHA-1 из
// тикета); каждая неудача — понятная заметка вместо тишины.
func TestCIMLSIViaVCenter(t *testing.T) {
	const sid = "52 ab-cim-ticket"
	cimHits := 0
	cimMode := "ok"
	cim := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cimHits++
		if u, p, ok := r.BasicAuth(); !ok || u != sid || p != sid {
			w.WriteHeader(401)
			return
		}
		head := `<?xml version="1.0" encoding="utf-8"?><CIM CIMVERSION="2.0" DTDVERSION="2.0"><MESSAGE ID="1" PROTOCOLVERSION="1.0"><SIMPLERSP><IMETHODRESPONSE NAME="EnumerateInstances">`
		tail := `</IMETHODRESPONSE></SIMPLERSP></MESSAGE></CIM>`
		switch cimMode {
		case "nons":
			io.WriteString(w, head+`<ERROR CODE="3" DESCRIPTION="Invalid namespace"/>`+tail)
		case "empty":
			io.WriteString(w, head+`<IRETURNVALUE></IRETURNVALUE>`+tail)
		default:
			io.WriteString(w, head+`<IRETURNVALUE><VALUE.NAMEDINSTANCE><INSTANCENAME CLASSNAME="LSIESG_PhysicalDrive"/><INSTANCE CLASSNAME="LSIESG_PhysicalDrive">`+
				`<PROPERTY NAME="ElementName" TYPE="string"><VALUE>Slot 0</VALUE></PROPERTY>`+
				`<PROPERTY.ARRAY NAME="OperationalStatus" TYPE="uint16"><VALUE.ARRAY><VALUE>2</VALUE></VALUE.ARRAY></PROPERTY.ARRAY></INSTANCE></VALUE.NAMEDINSTANCE>`+
				`</IRETURNVALUE>`+tail)
		}
	}))
	defer cim.Close()
	cimCert := cim.Certificate().Raw
	pemBytes := func(raw []byte) string {
		var b strings.Builder
		for _, c := range pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}) {
			b.WriteString("<byte>" + strconv.Itoa(int(int8(c))) + "</byte>")
		}
		return b.String()
	}
	s1 := sha1.Sum(cimCert)
	var th []string
	for _, c := range s1 {
		th = append(th, strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	thumb := strings.Join(th, ":")

	var certVal, ticket string
	vc := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		switch {
		case strings.Contains(body, "<pathSet>config.certificate</pathSet>"):
			if !strings.Contains(body, `<obj type="HostSystem">host-10</obj>`) {
				t.Errorf("config.certificate body: %s", body)
			}
			val := ""
			if certVal != "" {
				val = `<propSet><name>config.certificate</name><val xsi:type="ArrayOfByte">` + certVal + `</val></propSet>`
			}
			io.WriteString(w, soap(`<RetrievePropertiesResponse xmlns="urn:vim25"><returnval><obj type="HostSystem">host-10</obj>`+val+`</returnval></RetrievePropertiesResponse>`))
		case strings.Contains(body, "<AcquireCimServicesTicket "):
			io.WriteString(w, soap(`<AcquireCimServicesTicketResponse xmlns="urn:vim25"><returnval>`+ticket+`</returnval></AcquireCimServicesTicketResponse>`))
		default:
			t.Errorf("unexpected: %s", body)
		}
	}))
	defer vc.Close()

	oldPort := cimPort
	defer func() { cimPort = oldPort }()
	_, cimPort, _ = net.SplitHostPort(addrOf(cim))
	okTicket := `<host>127.0.0.1</host><port>443</port><service>cim</service><serviceVersion>1.0</serviceVersion><sessionId>` + sid + `</sessionId>`

	run := func(name string) (int, string, *report.Hardware) {
		t.Helper()
		resetESXiCache()
		cimHits = 0
		e := &esxi{c: newPinClient(Target{}), url: vc.URL + "/sdk", version: "7.0", host: addrOf(vc), pcol: moref{"PropertyCollector", "propertyCollector"}}
		h := &esxiHost{name: "esx1.local", ref: "host-10", prefix: "esx1: "}
		out := &report.Hardware{}
		n, note := e.cimLSI(ctxT(t), "VirtualCenter", h, out)
		t.Logf("%s: n=%d note=%s", name, n, note)
		return n, note, out
	}

	// 1. сертификат хоста из config.certificate совпал — диски получены
	certVal, ticket, cimMode = pemBytes(cimCert), okTicket, "ok"
	if n, note, out := run("vc-cert"); n != 1 || note != "" || len(out.Disks) != 1 || cimHits != 1 {
		t.Fatalf("через vCenter: n=%d note=%q disks=%+v hits=%d", n, note, out.Disks, cimHits)
	}
	// 2. vCenter сообщил другой сертификат — тикет не отправлен
	// (у всех httptest-серверов один и тот же сертификат — нужен другой)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other-host"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	other, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certVal = pemBytes(other)
	if n, note, _ := run("vc-wrong"); n != 0 || !strings.Contains(note, "не совпадает") || !strings.HasPrefix(note, "esx1: ") || cimHits != 0 {
		t.Fatalf("чужой сертификат: n=%d note=%q hits=%d", n, note, cimHits)
	}
	// 3. старый vCenter без config.certificate — SHA-1 из тикета
	certVal, ticket = "", okTicket+`<sslThumbprint>`+thumb+`</sslThumbprint>`
	if n, note, _ := run("vc-thumb"); n != 1 || note != "" {
		t.Fatalf("отпечаток из тикета: n=%d note=%q", n, note)
	}
	ticket = okTicket + `<sslThumbprint>` + strings.Repeat("AB:", 19) + `AB</sslThumbprint>`
	if n, note, _ := run("vc-thumb-wrong"); n != 0 || !strings.Contains(note, "не совпадает") || cimHits != 0 {
		t.Fatalf("чужой отпечаток: n=%d note=%q hits=%d", n, note, cimHits)
	}
	// 4. ни сертификата, ни отпечатка — тикет не отправлен
	ticket = okTicket
	if n, note, _ := run("vc-nopin"); n != 0 || !strings.Contains(note, "не сообщил сертификат") || cimHits != 0 {
		t.Fatalf("без сертификата: n=%d note=%q hits=%d", n, note, cimHits)
	}
	// 5. провайдер не найден, пустой ответ, нет тикета, закрытый порт
	certVal, cimMode = pemBytes(cimCert), "nons"
	if _, note, _ := run("nons"); !strings.Contains(note, "не нашла провайдер") || !strings.Contains(note, "wbem set") {
		t.Fatalf("нет провайдера: %q", note)
	}
	cimMode = "empty"
	if _, note, _ := run("empty"); !strings.Contains(note, "ни одного физического диска") {
		t.Fatalf("пустой ответ: %q", note)
	}
	cimMode, ticket = "ok", `<host>127.0.0.1</host>`
	if _, note, _ := run("noticket"); !strings.Contains(note, "esxcli system wbem get") || cimHits != 0 {
		t.Fatalf("нет тикета: %q", note)
	}
	// заметка запоминается — повторный опрос не дёргает ESXi
	e := &esxi{c: newPinClient(Target{}), url: vc.URL + "/sdk", version: "7.0", host: addrOf(vc), pcol: moref{"PropertyCollector", "propertyCollector"}}
	if _, note := e.cimLSI(ctxT(t), "VirtualCenter", &esxiHost{ref: "host-10", prefix: "esx1: "}, &report.Hardware{}); !strings.Contains(note, "esxcli system wbem get") || e.extN != 0 {
		t.Fatalf("кэш заметки: %q extN=%d", note, e.extN)
	}
	ticket = okTicket
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, cimPort, _ = net.SplitHostPort(l.Addr().String())
	l.Close()
	if _, note, _ := run("closed"); !strings.Contains(note, "нет связи") || !strings.Contains(note, "CIMHttpsServer") {
		t.Fatalf("закрытый порт: %q", note)
	}
}

func TestCertPinAndHost(t *testing.T) {
	if !cimHostOK("esx1.corp.local") || !cimHostOK("10.0.0.5") || !cimHostOK("fe80::1") {
		t.Fatal("допустимые имена")
	}
	for _, bad := range []string{"", "a b", "host/x", "host:5989", "-x", "x@y", strings.Repeat("a", 300)} {
		if cimHostOK(bad) {
			t.Fatalf("недопустимое имя прошло: %q", bad)
		}
	}
	if certPin(nil) != "" || certPin(&xnode{Text: "not pem"}) != "" || certPin(&xnode{Kids: []*xnode{{Text: "999"}}}) != "" {
		t.Fatal("мусор не даёт отпечатка")
	}
}
