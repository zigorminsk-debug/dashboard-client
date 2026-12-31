package hw

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/sshc"
)

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func addrOf(srv *httptest.Server) string { return strings.TrimPrefix(srv.URL, "https://") }

func byName[T any](t *testing.T, l []T, name func(T) string, sub string) T {
	t.Helper()
	for _, x := range l {
		if strings.Contains(name(x), sub) {
			return x
		}
	}
	t.Fatalf("no element containing %q", sub)
	var z T
	return z
}

// ---------------------------------------------------------------- ESXi

// vCenter иногда возвращает один хост дважды (папка + кластер в обходе
// контейнера): заметка CIM и суммы не должны задваиваться (1.0.181).
func TestESXiDuplicateHost(t *testing.T) {
	const host = `<returnval><obj type="HostSystem">ha-host</obj>` +
		`<propSet><name>name</name><val>esx01.local</val></propSet>` +
		`<propSet><name>summary.overallStatus</name><val>green</val></propSet>` +
		`<propSet><name>runtime.healthSystemRuntime</name><val><systemHealthInfo></systemHealthInfo></val></propSet></returnval>`
	doc, err := parseXML(strings.NewReader(`<RetrievePropertiesResponse xmlns="urn:vim25">` + host + host + `</RetrievePropertiesResponse>`))
	if err != nil {
		t.Fatal(err)
	}
	hw := &report.Hardware{}
	// как в collectESXi: из ответа берут kid("RetrievePropertiesResponse")
	// (#root — обёртка parseXML), у него — returnval
	parseESXiObjects(hw, doc.kid("RetrievePropertiesResponse").kids("returnval"), "VirtualCenter")
	if len(hw.Notes) != 1 {
		t.Fatalf("заметок: %d, надо 1 (дубль хоста задваивал): %v", len(hw.Notes), hw.Notes)
	}
	if hw.Host != "esx01.local" {
		t.Fatalf("хост: %q (дубль делал «2 хостов»)", hw.Host)
	}
}

const esxiProps = `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soapenv:Body>
<RetrievePropertiesResponse xmlns="urn:vim25">
<returnval><obj type="HostSystem">ha-host</obj>
 <propSet><name>name</name><val xsi:type="xsd:string">esx01.local</val></propSet>
 <propSet><name>summary.config.product.fullName</name><val xsi:type="xsd:string">VMware ESXi 7.0.3 build-21930508</val></propSet>
 <propSet><name>summary.overallStatus</name><val xsi:type="ManagedEntityStatus">red</val></propSet>
 <propSet><name>summary.hardware</name><val xsi:type="HostHardwareSummary"><vendor>Dell Inc.</vendor><model>PowerEdge R730</model>
   <cpuModel>Intel(R) Xeon(R) CPU E5-2630 v4 @ 2.20GHz</cpuModel><numCpuPkgs>2</numCpuPkgs><numCpuCores>16</numCpuCores><numCpuThreads>32</numCpuThreads><cpuMhz>2200</cpuMhz>
   <otherIdentifyingInfo><identifierValue>7XK2JH2</identifierValue><identifierType><label>Service tag</label><summary>x</summary><key>ServiceTag</key></identifierType></otherIdentifyingInfo></val></propSet>
 <propSet><name>summary.quickStats</name><val xsi:type="HostQuickStats"><overallCpuUsage>18300</overallCpuUsage></val></propSet>
 <propSet><name>runtime.healthSystemRuntime</name><val xsi:type="HealthSystemRuntime">
  <systemHealthInfo>
   <numericSensorInfo><name>System Board 1 Inlet Temp</name><healthState><label>Green</label><summary>ok</summary><key>green</key></healthState><currentReading>2300</currentReading><unitModifier>-2</unitModifier><baseUnits>Degrees C</baseUnits><sensorType>temperature</sensorType></numericSensorInfo>
   <numericSensorInfo><name>Power Supply 2 PS2 Status</name><healthState><label>Red</label><summary>bad</summary><key>red</key></healthState><currentReading>0</currentReading><unitModifier>0</unitModifier><baseUnits></baseUnits><sensorType>power</sensorType></numericSensorInfo>
   <numericSensorInfo><name>esx-base 7.0.3</name><healthState><key>green</key></healthState><currentReading>0</currentReading><unitModifier>0</unitModifier><baseUnits/><sensorType>Software Components</sensorType></numericSensorInfo>
  </systemHealthInfo>
  <hardwareStatusInfo>
   <memoryStatusInfo><name>Memory</name><status><key>green</key></status></memoryStatusInfo>
   <storageStatusInfo xsi:type="HostStorageElementInfo"><name>Controller 0 (PERC H730P Mini)</name><status><label>Green</label><key>green</key></status></storageStatusInfo>
   <storageStatusInfo xsi:type="HostStorageElementInfo"><name>Battery on Controller 0</name><status><key>yellow</key></status></storageStatusInfo>
   <storageStatusInfo xsi:type="HostStorageElementInfo"><name>Logical Volume 0 on Controller 0 : RAID 5 : 1.6TB : Degraded</name><status><key>red</key></status></storageStatusInfo>
   <storageStatusInfo xsi:type="HostStorageElementInfo"><name>Disk 0 on Controller 0 - Drive Bay 0 : 600GB SAS HDD : Online</name><status><key>green</key></status></storageStatusInfo>
   <storageStatusInfo xsi:type="HostStorageElementInfo"><name>Disk 1 on Controller 0 - Drive Bay 1 : 600GB SAS HDD : Failed</name><status><key>red</key></status></storageStatusInfo>
   <storageStatusInfo xsi:type="HostStorageElementInfo"><name>Disk 2 on Controller 0 - Drive Bay 2 : 480GB SATA SSD : Online</name><status><key>green</key></status><operationalInfo><property>State</property><value>Online</value></operationalInfo></storageStatusInfo>
  </hardwareStatusInfo></val></propSet>
</returnval>
<returnval><obj type="Datastore">ds-1</obj>
 <propSet><name>summary.name</name><val>datastore1</val></propSet><propSet><name>summary.type</name><val>VMFS</val></propSet>
 <propSet><name>summary.capacity</name><val>1600000000000</val></propSet><propSet><name>summary.freeSpace</name><val>80000000000</val></propSet>
 <propSet><name>summary.accessible</name><val>true</val></propSet></returnval>
<returnval><obj type="VirtualMachine">1</obj>
 <propSet><name>name</name><val>SRV-DC01</val></propSet><propSet><name>config.uuid</name><val>4231A2B3-1C2D-3E4F-5A6B-7C8D9E0F1A2B</val></propSet>
 <propSet><name>config.template</name><val>false</val></propSet><propSet><name>runtime.powerState</name><val>poweredOn</val></propSet>
 <propSet><name>runtime.host</name><val type="HostSystem">ha-host</val></propSet>
 <propSet><name>config.hardware</name><val xsi:type="VirtualHardware"><numCPU>4</numCPU><memoryMB>8192</memoryMB></val></propSet>
 <propSet><name>summary.quickStats</name><val xsi:type="VirtualMachineQuickStats"><overallCpuUsage>2400</overallCpuUsage><balloonedMemory>512</balloonedMemory><swappedMemory>128</swappedMemory><hostMemoryUsage>7900</hostMemoryUsage><guestMemoryUsage>1310</guestMemoryUsage></val></propSet>
 <propSet><name>runtime.consolidationNeeded</name><val xsi:type="xsd:boolean">true</val></propSet>
 <propSet><name>snapshot</name><val xsi:type="VirtualMachineSnapshotInfo"><rootSnapshotList><name>before-update</name><createTime>2026-10-01T10:00:00Z</createTime><childSnapshotList><name>post-update</name><createTime>2026-11-01T10:00:00Z</createTime></childSnapshotList></rootSnapshotList></val></propSet></returnval>
<returnval><obj type="VirtualMachine">2</obj>
 <propSet><name>name</name><val>template-2019</val></propSet><propSet><name>config.template</name><val>true</val></propSet></returnval>
</RetrievePropertiesResponse></soapenv:Body></soapenv:Envelope>`

func soap(body string) string {
	return `<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>` + body + `</soapenv:Body></soapenv:Envelope>`
}

func fakeESXi(t *testing.T, props string, calls *[]string, lm ...string) *httptest.Server {
	l := ""
	if len(lm) > 0 {
		l = lm[0]
	}
	return fakeESXiX(t, props, calls, l, nil)
}

// fakeESXiX — fakeESXi с дополнительными ответами (1.0.275): extra — «строка
// в теле запроса → ответ» (строки не должны пересекаться).
func fakeESXiX(t *testing.T, props string, calls *[]string, lm string, extra map[string]string) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sdk/vimServiceVersions.xml" {
			io.WriteString(w, `<namespaces version="1.0"><namespace><name>urn:vim25</name><version>7.0.3.0</version><priorVersions><version>6.7</version></priorVersions></namespace></namespaces>`)
			return
		}
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		op := ""
		for _, o := range []string{"RetrieveServiceContent", "Login", "CreateContainerView", "RetrieveProperties", "DestroyView", "Logout",
			"RefreshHealthStatusSystem", "RetrieveManagedMethodExecuter", "ExecuteSoap", "FetchSystemEventLog", "AcquireCimServicesTicket"} {
			if strings.Contains(body, "<"+o+" ") {
				op = o
				break
			}
		}
		*calls = append(*calls, op+" "+r.Header.Get("SOAPAction"))
		if op != "RetrieveServiceContent" && op != "Login" {
			if c, err := r.Cookie("vmware_soap_session"); err != nil || c.Value != "s1" {
				w.WriteHeader(500)
				io.WriteString(w, soap(`<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>The session is not authenticated.</faultstring></soapenv:Fault>`))
				return
			}
		}
		for marker, resp := range extra {
			if strings.Contains(body, marker) {
				io.WriteString(w, resp)
				return
			}
		}
		switch op {
		case "RetrieveServiceContent":
			io.WriteString(w, soap(`<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><rootFolder type="Folder">ha-folder-root</rootFolder><propertyCollector type="PropertyCollector">ha-property-collector</propertyCollector><viewManager type="ViewManager">ViewManager</viewManager><about><fullName>VMware ESXi 7.0.3 build-21930508</fullName><apiType>HostAgent</apiType></about><sessionManager type="SessionManager">ha-sessionmgr</sessionManager><licenseManager type="LicenseManager">ha-lm</licenseManager></returnval></RetrieveServiceContentResponse>`))
		case "Login":
			if !strings.Contains(body, "<userName>monitor</userName>") || !strings.Contains(body, "<password>p&amp;ss</password>") {
				w.WriteHeader(500)
				io.WriteString(w, soap(`<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>Cannot complete login due to an incorrect user name or password.</faultstring><detail><InvalidLoginFault xmlns="urn:vim25"/></detail></soapenv:Fault>`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "vmware_soap_session", Value: "s1"})
			io.WriteString(w, soap(`<LoginResponse xmlns="urn:vim25"><returnval><key>k</key><userName>monitor</userName></returnval></LoginResponse>`))
		case "CreateContainerView":
			if !strings.Contains(body, "<type>HostSystem</type>") || !strings.Contains(body, `<container type="Folder">ha-folder-root</container>`) {
				t.Errorf("CreateContainerView body: %s", body)
			}
			io.WriteString(w, soap(`<CreateContainerViewResponse xmlns="urn:vim25"><returnval type="ContainerView">session[52]view</returnval></CreateContainerViewResponse>`))
		case "RetrieveProperties":
			if strings.Contains(body, "<pathSet>configManager.healthStatusSystem</pathSet>") {
				io.WriteString(w, soap(`<RetrievePropertiesResponse xmlns="urn:vim25"/>`))
				return
			}
			if strings.Contains(body, "<type>LicenseManager</type>") {
				if lm != "" {
					io.WriteString(w, lm)
				} else {
					io.WriteString(w, soap(`<RetrievePropertiesResponse xmlns="urn:vim25"/>`))
				}
				return
			}
			if !strings.Contains(body, `<obj type="ContainerView">session[52]view</obj>`) || !strings.Contains(body, "<pathSet>runtime.healthSystemRuntime</pathSet>") {
				t.Errorf("RetrieveProperties body: %s", body)
			}
			io.WriteString(w, props)
		default:
			io.WriteString(w, soap(`<`+op+`Response xmlns="urn:vim25"/>`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestESXi(t *testing.T) {
	var calls []string
	srv := fakeESXi(t, esxiProps, &calls)
	hw, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls, ","), "Login urn:vim25/7.0.3.0") || !strings.Contains(strings.Join(calls, ","), "Logout") {
		t.Fatalf("calls: %v", calls)
	}
	if hw.Host != "esx01.local" || hw.Vendor != "Dell Inc." || hw.Model != "PowerEdge R730" || hw.Serial != "7XK2JH2" || hw.Overall != "critical" || hw.Pin == "" {
		t.Fatalf("host: %+v", hw)
	}
	// процессоры и их распределение (1.0.178): запас 16×2200 МГц, потребление
	// хоста, у включённой ВМ — vCPU/потребление/ОЗУ; у шаблона поля не нужны
	if hw.CPUModel != "Intel(R) Xeon(R) CPU E5-2630 v4 @ 2.20GHz" || hw.CPUSockets != 2 || hw.CPUCores != 16 || hw.CPUThreads != 32 || hw.CPUMhz != 2200 {
		t.Fatalf("cpu summary: %+v", hw)
	}
	if hw.CPUReserveMhz != 16*2200 || hw.CPUUsageMHz != 18300 {
		t.Fatalf("cpu reserve/usage: %d/%d", hw.CPUReserveMhz, hw.CPUUsageMHz)
	}
	vm1 := byName(t, hw.VMs, func(v report.HWVM) string { return v.Name }, "SRV-DC01")
	if vm1.VCPU != 4 || vm1.CPUUsageMHz != 2400 || vm1.MemMB != 8192 {
		t.Fatalf("vm cpu: %+v", vm1)
	}
	// снимки поимённо и «требуется консолидация» (1.0.179)
	if !vm1.Consolidate {
		t.Fatalf("consolidate: %+v", vm1)
	}
	if len(vm1.Snaps) != 2 || vm1.Snaps[0].Name != "before-update" || vm1.Snaps[1].Name != "post-update" {
		t.Fatalf("snaps: %+v", vm1.Snaps)
	}
	// давление памяти хоста (1.0.183)
	if vm1.BalloonMB != 512 || vm1.SwapMB != 128 {
		t.Fatalf("balloon/swap: %+v", vm1)
	}
	// память ВМ на хосте (1.0.299): Consumed / Active; memorySize в
	// фикстуре нет — ОЗУ хоста неизвестно
	if vm1.HostMemMB != 7900 || vm1.GuestMemMB != 1310 || vm1.HostRAMMB != 0 {
		t.Fatalf("host/guest mem: %+v", vm1)
	}
	if len(hw.Controllers) != 1 || hw.Controllers[0].Battery != "Battery on Controller 0" || hw.Controllers[0].BatteryStatus != "warning" {
		t.Fatalf("controller with its battery: %+v", hw.Controllers)
	}
	if len(hw.Volumes) != 1 || hw.Volumes[0].RAID != "RAID5" || hw.Volumes[0].Status != "critical" || hw.Volumes[0].State != "Degraded" {
		t.Fatalf("volume: %+v", hw.Volumes)
	}
	if len(hw.Disks) != 3 {
		t.Fatalf("disks: %+v", hw.Disks)
	}
	d1 := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "Disk 1 ")
	d2 := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "Disk 2 ")
	if d1.Status != "critical" || d1.State != "Failed" || d1.Slot != "1" || d1.Media != "HDD" || d2.Media != "SSD" ||
		d1.Name != "Disk 1 on Controller 0 - Drive Bay 1" || d1.Model != "600GB SAS HDD" || hw.Volumes[0].Name != "Logical Volume 0 on Controller 0" {
		t.Fatalf("disks: %+v / %+v", d1, d2)
	}
	// the ID does not depend on the state: Disk 1 Failed / Online is one disk
	if StableKey("Disk 1 on Controller 0 - Drive Bay 1 : 600GB SAS HDD : Online") != d1.ID {
		t.Fatalf("stable id: %s", d1.ID)
	}
	if ps := byName(t, hw.Sensors, func(s report.HWSensor) string { return s.Name }, "PS2"); ps.Status != "critical" || ps.Kind != "power" {
		t.Fatalf("power supply: %+v", ps)
	}
	if tmp := byName(t, hw.Sensors, func(s report.HWSensor) string { return s.Name }, "Inlet"); tmp.Value != "23 °C" {
		t.Fatalf("temperature: %+v", tmp)
	}
	for _, s := range hw.Sensors {
		if strings.Contains(s.Name, "esx-base") {
			t.Fatal("software components are not sensors")
		}
	}
	if len(hw.Datastores) != 1 || hw.Datastores[0].Free != 80000000000 {
		t.Fatalf("datastores: %+v", hw.Datastores)
	}
	if len(hw.VMs) != 1 || hw.VMs[0].UUID != "4231a2b3-1c2d-3e4f-5a6b-7c8d9e0f1a2b" || hw.VMs[0].Snapshot.Month() != time.October {
		t.Fatalf("VMs (no templates, oldest snapshot): %+v", hw.VMs)
	}

	// wrong password, then a changed certificate
	if _, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "bad"}); err != ErrAuth {
		t.Fatalf("bad password: %v", err)
	}
	_, err = Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss", Pin: strings.Repeat("ab", 32)})
	var pe *PinError
	if !errors.As(err, &pe) {
		t.Fatalf("pin: %v", err)
	}
	if _, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss", Pin: hw.Pin}); err != nil {
		t.Fatalf("remembered pin: %v", err)
	}
}

func TestESXiWithoutCIMProvider(t *testing.T) {
	props := strings.NewReplacer("Controller 0 (PERC H730P Mini)", "", "Battery on Controller 0", "").Replace(esxiProps)
	i, j := strings.Index(props, "<storageStatusInfo"), strings.LastIndex(props, "</storageStatusInfo>")
	props = props[:i] + props[j+len("</storageStatusInfo>"):]
	var calls []string
	srv := fakeESXi(t, props, &calls)
	hw, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss"})
	if err != nil {
		t.Fatal(err)
	}
	// заметка про CIM-провайдер обязательна; кроме неё может быть заметка
	// «Память хостов не получена» (в этой фикстуре memorySize нет)
	if len(hw.Disks) != 0 || len(hw.Datastores) != 1 || !strings.Contains(strings.Join(hw.Notes, "; "), "CIM-провайдер") {
		t.Fatalf("no RAID data is explained, datastores still come: %+v", hw)
	}
}

// ---------------------------------------------------------------- Redfish

func fakeRedfish(t *testing.T, routes map[string]interface{}) *httptest.Server {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "root" || p != "calvin" {
			w.WriteHeader(401)
			return
		}
		v, ok := routes[strings.TrimSuffix(r.URL.Path, "/")]
		if !ok {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(v)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type m = map[string]interface{}

func link(p string) m { return m{"@odata.id": p} }

func TestRedfishIDRAC(t *testing.T) {
	ok := m{"Health": "OK", "State": "Enabled"}
	srv := fakeRedfish(t, map[string]interface{}{
		"/redfish/v1":         m{"RedfishVersion": "1.11.0", "Vendor": "Dell", "Product": "Integrated Dell Remote Access Controller", "Systems": link("/redfish/v1/Systems"), "Chassis": link("/redfish/v1/Chassis")},
		"/redfish/v1/Systems": m{"Members": []m{link("/redfish/v1/Systems/System.Embedded.1")}},
		"/redfish/v1/Systems/System.Embedded.1": m{"Manufacturer": "Dell Inc.", "Model": "PowerEdge R740", "SerialNumber": "CN7", "HostName": "esx02",
			"Status": m{"HealthRollup": "Critical"}, "Storage": link("/redfish/v1/Systems/System.Embedded.1/Storage"), "MemorySummary": m{"Status": m{"Health": "Warning"}}},
		"/redfish/v1/Systems/System.Embedded.1/Storage": m{"Members": []m{link("/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Integrated.1-1")}},
		"/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Integrated.1-1": m{"Id": "RAID.Integrated.1-1", "Name": "PERC H740P Mini",
			"StorageControllers": []m{{"MemberId": "RAID.Integrated.1-1", "Name": "PERC H740P Mini", "Model": "PERC H740P Mini", "FirmwareVersion": "51.13", "Status": ok}},
			"Drives":             []m{link("/redfish/v1/d/0"), link("/redfish/v1/d/1"), link("/redfish/v1/d/2")},
			"Volumes":            link("/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Integrated.1-1/Volumes")},
		"/redfish/v1/d/0": m{"Id": "Disk.Bay.0", "Name": "Physical Disk 0:1:0", "Model": "ST600", "CapacityBytes": 600e9, "MediaType": "HDD", "Status": ok,
			"Oem": m{"Dell": m{"DellPhysicalDisk": m{"RaidStatus": "Online"}}}},
		"/redfish/v1/d/1": m{"Id": "Disk.Bay.1", "Name": "Physical Disk 0:1:1", "MediaType": "HDD", "Status": m{"Health": "OK", "State": "Enabled"},
			"Operations": []m{{"OperationName": "Rebuilding", "PercentageComplete": 40}}},
		"/redfish/v1/d/2": m{"Id": "Disk.Bay.2", "Name": "Solid State Disk 0:1:2", "MediaType": "SSD", "Status": ok, "PredictedMediaLifeLeftPercent": 7, "FailurePredicted": true},
		"/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Integrated.1-1/Volumes": m{"Members": []m{link("/redfish/v1/v/0")}},
		"/redfish/v1/v/0": m{"Id": "Disk.Virtual.0", "Name": "VD0", "RAIDType": "RAID1", "CapacityBytes": 599e9, "Status": m{"Health": "Warning", "State": "Enabled"},
			"Oem": m{"Dell": m{"DellVirtualDisk": m{"RaidStatus": "Degraded"}}}},
		"/redfish/v1/Chassis":                   m{"Members": []m{link("/redfish/v1/Chassis/System.Embedded.1")}},
		"/redfish/v1/Chassis/System.Embedded.1": m{"Thermal": link("/redfish/v1/Chassis/System.Embedded.1/Thermal"), "Power": link("/redfish/v1/Chassis/System.Embedded.1/Power")},
		"/redfish/v1/Chassis/System.Embedded.1/Thermal": m{"Temperatures": []m{{"Name": "System Board Inlet Temp", "ReadingCelsius": 24, "Status": ok}},
			"Fans": []m{{"Name": "Fan 1", "Reading": 6000, "ReadingUnits": "RPM", "Status": m{"Health": "Critical", "State": "Enabled"}}, {"Name": "Fan 7", "Status": m{"State": "Absent"}}}},
		"/redfish/v1/Chassis/System.Embedded.1/Power": m{"PowerSupplies": []m{{"Name": "PS1", "Status": ok, "LastPowerOutputWatts": 180}}},
	})
	hw, err := Collect(ctxT(t), Target{Kind: KindRedfish, Address: addrOf(srv), User: "root", Password: "calvin"})
	if err != nil {
		t.Fatal(err)
	}
	if hw.Model != "PowerEdge R740" || hw.Host != "esx02" || hw.Overall != "critical" || !strings.Contains(hw.Product, "Redfish 1.11.0") {
		t.Fatalf("system: %+v", hw)
	}
	if len(hw.Controllers) != 1 || hw.Controllers[0].Firmware != "51.13" {
		t.Fatalf("controllers: %+v", hw.Controllers)
	}
	if len(hw.Volumes) != 1 || hw.Volumes[0].RAID != "RAID1" || hw.Volumes[0].Status != "warning" || hw.Volumes[0].State != "Degraded" {
		t.Fatalf("volume: %+v", hw.Volumes)
	}
	d1 := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "0:1:1")
	d2 := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "0:1:2")
	d0 := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "0:1:0")
	if d1.Status != "warning" || d1.State != "Rebuilding" || d2.LifeLeft != 7 || !d2.Predicted || d2.Status != "warning" || d0.State != "Online" || d0.LifeLeft != -1 {
		t.Fatalf("disks: %+v %+v %+v", d0, d1, d2)
	}
	fan := byName(t, hw.Sensors, func(s report.HWSensor) string { return s.Name }, "Fan 1")
	if fan.Status != "critical" || fan.Value != "6000 об/мин" {
		t.Fatalf("fan: %+v", fan)
	}
	for _, s := range hw.Sensors {
		if s.Name == "Fan 7" {
			t.Fatal("absent fans are skipped")
		}
	}
	byName(t, hw.Sensors, func(s report.HWSensor) string { return s.Name }, "Память")
	if _, err := Collect(ctxT(t), Target{Kind: KindRedfish, Address: addrOf(srv), User: "root", Password: "x"}); err != ErrAuth {
		t.Fatalf("bad password: %v", err)
	}
}

func TestRedfishHPESmartStorage(t *testing.T) {
	srv := fakeRedfish(t, map[string]interface{}{
		"/redfish/v1":                                         m{"RedfishVersion": "1.0.0", "Systems": link("/redfish/v1/Systems")},
		"/redfish/v1/Systems":                                 m{"Members": []m{link("/redfish/v1/Systems/1")}},
		"/redfish/v1/Systems/1":                               m{"Model": "ProLiant DL380 Gen9", "Status": m{"Health": "Warning"}, "Oem": m{"Hp": m{"Links": m{"SmartStorage": link("/redfish/v1/Systems/1/SmartStorage")}}}},
		"/redfish/v1/Systems/1/SmartStorage":                  m{"Links": m{"ArrayControllers": link("/redfish/v1/Systems/1/SmartStorage/ArrayControllers")}},
		"/redfish/v1/Systems/1/SmartStorage/ArrayControllers": m{"Members": []m{link("/redfish/v1/Systems/1/SmartStorage/ArrayControllers/0")}},
		"/redfish/v1/Systems/1/SmartStorage/ArrayControllers/0": m{"Id": "0", "Model": "Smart Array P440ar", "Location": "Slot 0", "Status": m{"Health": "OK"},
			"CacheModuleStatus": m{"Health": "Warning"},
			"Links":             m{"LogicalDrives": link("/ld"), "PhysicalDrives": link("/pd")}},
		"/ld":   m{"Members": []m{link("/ld/1")}},
		"/ld/1": m{"Id": "1", "LogicalDriveNumber": 1, "Raid": "1", "CapacityMiB": 572325, "Status": m{"Health": "Critical", "State": "Enabled"}},
		"/pd":   m{"Members": []m{link("/pd/0"), link("/pd/1")}},
		"/pd/0": m{"Id": "0", "Location": "1I:1:1", "Model": "EG0600", "CapacityMiB": 572325, "MediaType": "HDD", "Status": m{"Health": "OK"}},
		"/pd/1": m{"Id": "1", "Location": "1I:1:2", "MediaType": "SSD", "SSDEnduranceUtilizationPercentage": 96, "Status": m{"Health": "Critical"}},
	})
	hw, err := Collect(ctxT(t), Target{Kind: KindRedfish, Address: addrOf(srv), User: "root", Password: "calvin"})
	if err != nil {
		t.Fatal(err)
	}
	if len(hw.Controllers) != 1 || hw.Controllers[0].BatteryStatus != "warning" || len(hw.Volumes) != 1 || hw.Volumes[0].RAID != "RAID1" || hw.Volumes[0].Status != "critical" {
		t.Fatalf("HPE: %+v %+v", hw.Controllers, hw.Volumes)
	}
	if d := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "1I:1:2"); d.LifeLeft != 4 || d.Status != "critical" {
		t.Fatalf("ssd: %+v", d)
	}
}

// ---------------------------------------------------------------- SSH utilities

const storcliJSON = `{
"Controllers":[
{
	"Command Status" : {"CLI Version" : "007.1017.0000.0000 May 10, 2019","Operating system" : "VMkernel 7.0.3","Controller" : 0,"Status" : "Success","Description" : "None"},
	"Response Data" : {
		"Basics" : {"Controller" : 0,"Model" : "PERC H730P Mini","Serial Number" : "5BX0BKN"},
		"Version" : {"Firmware Version" : "25.5.9.0001"},
		"Status" : {"Controller Status" : "Optimal"},
		"VD LIST" : [
			{"DG/VD" : "0/0","TYPE" : "RAID1","State" : "Optl","Access" : "RW","Size" : "558.375 GB","Name" : "OS"},
			{"DG/VD" : "1/1","TYPE" : "RAID5","State" : "Dgrd","Access" : "RW","Size" : "3.271 TB","Name" : "DATA"}
		],
		"PD LIST" : [
			{"EID:Slt" : "32:0","DID" : 0,"State" : "Onln","DG" : 0,"Size" : "558.375 GB","Intf" : "SAS","Med" : "HDD","Model" : "ST600MM0208     "},
			{"EID:Slt" : "32:2","DID" : 2,"State" : "Rbld","DG" : 1,"Size" : "1.090 TB","Intf" : "SAS","Med" : "HDD","Model" : "ST1200MM0009"},
			{"EID:Slt" : "32:3","DID" : 3,"State" : "Offln","DG" : 1,"Size" : "1.090 TB","Intf" : "SAS","Med" : "HDD","Model" : "ST1200MM0009"},
			{"EID:Slt" : "32:5","DID" : 5,"State" : "GHS","DG" : "-","Size" : "1.090 TB","Intf" : "SAS","Med" : "SSD","Model" : "MZ7"}
		],
		"BBU_Info" : [{"Model" : "BBU","State" : "Failed"}]
	}
}
]
}`

const storcliDrivesJSON = `{"Controllers":[{"Command Status":{"Controller":0,"Status":"Success"},"Response Data":{
"Drive /c0/e32/s0 - Detailed Information" : {"Drive /c0/e32/s0 State" : {"Shield Counter" : 0,"Media Error Count" : 12,"Other Error Count" : 2,"Drive Temperature" : " 31C (87.80 F)","Predictive Failure Count" : 3,"S.M.A.R.T alert flagged by drive" : "No"},"Drive /c0/e32/s0 Device attributes" : {"SN" : "    S0K1ABCD    ","WWN" : "5000C500A1B2C3D4"}},
"Drive /c0/e32/s5 - Detailed Information" : {"Drive /c0/e32/s5 State" : {"Drive Temperature" : " 28C (82.40 F)","Predictive Failure Count" : 0,"S.M.A.R.T alert flagged by drive" : "No"}}
}}]}`

const ssacliConfig = `
Smart Array P440ar in Slot 0 (Embedded)   (sn: PDNLH0BRH6V0XG)

   Internal Drive Cage at Port 1I, Box 1, OK

   Port Name: 1I

   Array A (SAS, Unused Space: 0  MB)

      logicaldrive 1 (558.88 GB, RAID 1, OK)

      physicaldrive 1I:1:1 (port 1I:box 1:bay 1, SAS HDD, 600 GB, OK)
      physicaldrive 1I:1:2 (port 1I:box 1:bay 2, SAS HDD, 600 GB, Predictive Failure)

   Array B (Solid State SATA, Unused Space: 0  MB)

      logicaldrive 2 (894.22 GB, RAID 5, Interim Recovery Mode)

      physicaldrive 1I:1:3 (port 1I:box 1:bay 3, SATA SSD, 480 GB, OK)
      physicaldrive 1I:1:4 (port 1I:box 1:bay 4, SATA SSD, 480 GB, Failed)
      physicaldrive 1I:1:5 (port 1I:box 1:bay 5, SATA SSD, 480 GB, OK, spare)

   SEP (Vendor ID PMCSIERA, Model SRCv8x6G) 380  (WWID: 50014380389CDB0F)
`

const ssacliStatus = `
Smart Array P440ar in Slot 0 (Embedded)
   Controller Status: OK
   Cache Status: OK
   Battery/Capacitor Status: Failed (Replace Batteries/Capacitors)
`

func TestStorcliAndSsacli(t *testing.T) {
	hw := &report.Hardware{}
	if err := parseStorcli(hw, "Welcome to ESXi shell\n"+storcliJSON); err != nil {
		t.Fatal(err)
	}
	parseStorcliDrives(hw, storcliDrivesJSON)
	Normalize(hw)
	c := hw.Controllers[0]
	if c.Name != "Контроллер 0 (PERC H730P Mini)" || c.Status != "ok" || c.BatteryStatus != "critical" || c.Firmware != "25.5.9.0001" {
		t.Fatalf("controller: %+v", c)
	}
	vd := byName(t, hw.Volumes, func(v report.HWVolume) string { return v.Name }, "DATA")
	if vd.Status != "critical" || vd.State != "Degraded" || vd.RAID != "RAID5" || vd.Size < 3e12 {
		t.Fatalf("vd: %+v", vd)
	}
	rb := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "32:2")
	off := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "32:3")
	spare := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "32:5")
	pf := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "32:0")
	if rb.Status != "warning" || off.Status != "critical" || spare.Status != "ok" || spare.State != "Global hot spare" || spare.Media != "SSD" {
		t.Fatalf("disks: %+v %+v %+v", rb, off, spare)
	}
	if !pf.ErrCounts || pf.MediaErrors != 12 || pf.OtherErrors != 2 || pf.PredCount != 3 || pf.Serial != "S0K1ABCD" {
		t.Fatalf("storcli counters: %+v", pf)
	}
	if !spare.ErrCounts || spare.MediaErrors != 0 || spare.PredCount != 0 || spare.Serial != "" {
		t.Fatalf("storcli counters (spare): %+v", spare)
	}
	if !pf.Predicted || pf.Status != "warning" || pf.TempC != 31 || spare.TempC != 28 {
		t.Fatalf("predictive failure count and temperature: %+v %+v", pf, spare)
	}

	hw = &report.Hardware{}
	if n := parseSsacli(hw, ssacliConfig, ssacliStatus); n != 8 {
		t.Fatalf("ssacli elements: %d %+v", n, hw)
	}
	Normalize(hw)
	if len(hw.Controllers) != 1 || hw.Controllers[0].Status != "ok" || hw.Controllers[0].BatteryStatus != "critical" {
		t.Fatalf("ssacli controller: %+v", hw.Controllers)
	}
	ld2 := byName(t, hw.Volumes, func(v report.HWVolume) string { return v.Name }, "drive 2")
	if ld2.Status != "critical" || ld2.RAID != "RAID5" {
		t.Fatalf("ld2: %+v", ld2)
	}
	if d := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "1I:1:2"); d.Status != "warning" || !d.Predicted || d.Media != "HDD" {
		t.Fatalf("predictive: %+v", d)
	}
	if d := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "1I:1:4"); d.Status != "critical" || d.Media != "SSD" {
		t.Fatalf("failed: %+v", d)
	}
	if d := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "1I:1:5"); d.Status != "ok" {
		t.Fatalf("spare: %+v", d)
	}
}

const mdstat = `Personalities : [raid1] [raid6] [raid5] [raid4]
md0 : active raid1 sdb1[1] sda1[0]
      976630464 blocks super 1.2 [2/2] [UU]
      bitmap: 1/8 pages [4KB], 65536KB chunk

md1 : active raid5 sdc1[0] sdd1[1](F) sde1[3]
      1953260544 blocks super 1.2 level 5, 512k chunk, algorithm 2 [3/2] [U_U]

md2 : active raid1 sdf1[2] sdg1[0]
      488253440 blocks super 1.2 [2/1] [U_]
      [==>..................]  recovery = 12.6% (61572224/488253440) finish=37.1min speed=191563K/sec

unused devices: <none>
`

func TestMdstat(t *testing.T) {
	hw := &report.Hardware{}
	if n := parseMdstat(hw, mdstat); n != 3 {
		t.Fatalf("arrays: %d", n)
	}
	Normalize(hw)
	st := map[string]string{}
	for _, v := range hw.Volumes {
		st[v.Name] = v.Status + " " + v.State
	}
	if !strings.HasPrefix(st["md0"], "ok") || !strings.HasPrefix(st["md1"], "critical Деградирован") || !strings.HasPrefix(st["md2"], "warning") || !strings.Contains(st["md2"], "12.6%") {
		t.Fatalf("md: %v", st)
	}
	if d := byName(t, hw.Disks, func(d report.HWDisk) string { return d.Name }, "sdd1"); d.Status != "critical" {
		t.Fatalf("failed member: %+v", d)
	}
}

// The whole SSH path: detection script → storcli → JSON.
func TestSSHStorcli(t *testing.T) {
	srv := &sshc.TestServer{User: "root", Password: "pw", Commands: map[string]string{
		detectScript: "storcli=/opt/lsi/storcli/storcli\nhost=esx03\nvmware=VMware ESXi 6.7.0 build-17700523\nuname=VMkernel 6.7.0\n",
		"'/opt/lsi/storcli/storcli' /call show all J":           storcliJSON,
		"'/opt/lsi/storcli/storcli' /call/eall/sall show all J": storcliDrivesJSON,
	}}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	hw, err := Collect(ctxT(t), Target{Kind: KindSSH, Address: addr, User: "root", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if hw.Host != "esx03" || !strings.Contains(hw.Product, "ESXi 6.7.0") || !strings.Contains(hw.Product, "storcli") || hw.Pin != srv.Fingerprint() {
		t.Fatalf("ssh: %+v", hw)
	}
	if len(hw.Volumes) != 2 || len(hw.Disks) != 4 {
		t.Fatalf("ssh storcli: %+v", hw)
	}
	_, err = Collect(ctxT(t), Target{Kind: KindSSH, Address: addr, User: "root", Password: "pw", Pin: "SHA256:other"})
	var pe *PinError
	if !errors.As(err, &pe) {
		t.Fatalf("host key change: %v", err)
	}

	// nothing installed
	srv2 := &sshc.TestServer{User: "root", Password: "pw", Commands: map[string]string{detectScript: "host=linux1\nuname=Linux 5.15\n"}}
	addr2, _ := srv2.Start()
	defer srv2.Close()
	if _, err := Collect(ctxT(t), Target{Kind: KindSSH, Address: addr2, User: "root", Password: "pw"}); err == nil || !strings.Contains(err.Error(), "не найдены") {
		t.Fatalf("no utilities: %v", err)
	}
}

func TestStatusWords(t *testing.T) {
	cases := map[string]string{"green": "ok", "yellow": "warning", "red": "critical", "Optimal": "ok", "Degraded": "critical",
		"Partially Degraded": "warning", "Rebuilding": "warning", "Predictive Failure": "warning", "Failed": "critical", "OK": "ok",
		"Warning": "warning", "Critical": "critical", "": "unknown", "gray": "unknown", "Global hot spare": "ok"}
	for in, want := range cases {
		if got := Status(in); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
	if !natLess("Disk 2", "Disk 10") || natLess("Disk 10", "Disk 2") {
		t.Fatal("natural order")
	}
	if hostPort(Target{Address: "https://10.0.0.5/ui"}, 443) != "10.0.0.5:443" || hostPort(Target{Address: "esx:8443"}, 443) != "esx:8443" ||
		hostPort(Target{Address: "10.0.0.5", Port: 2222}, 22) != "10.0.0.5:2222" {
		t.Fatal("hostPort")
	}
}

func TestDiscover(t *testing.T) {
	ctx := context.Background()
	at := func(srv *httptest.Server) (string, int) {
		u, _ := url.Parse(srv.URL)
		h, p, _ := net.SplitHostPort(u.Host)
		n, _ := strconv.Atoi(p)
		return h, n
	}
	var calls []string
	h, p := at(fakeESXi(t, "", &calls))
	if f := discover(ctx, h, p); f == nil || f.Kind != "esxi" || f.Product != "VMware ESXi 7.0.3 build-21930508" {
		t.Fatalf("esxi: %+v", f)
	}
	for _, c := range calls {
		if !strings.HasPrefix(c, "RetrieveServiceContent") {
			t.Fatalf("discovery must not log in: %v", calls)
		}
	}
	ilo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("credentials sent during discovery")
		}
		if r.URL.Path == "/redfish/v1/" {
			io.WriteString(w, `{"RedfishVersion":"1.6.0","Name":"HPE RESTful Root Service","Oem":{"Hpe":{"Manager":[{"ManagerType":"iLO 5"}]}}}`)
			return
		}
		w.WriteHeader(404)
	}))
	defer ilo.Close()
	h, p = at(ilo)
	if f := discover(ctx, h, p); f == nil || f.Kind != "redfish" || f.Product != "HPE iLO (Redfish 1.6.0)" {
		t.Fatalf("ilo: %+v", f)
	}
	web := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "<html>printer</html>") }))
	defer web.Close()
	h, p = at(web)
	if f := discover(ctx, h, p); f != nil {
		t.Fatalf("a plain web server: %+v", f)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	_, ps, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	n, _ := strconv.Atoi(ps)
	if f := discover(ctx, "127.0.0.1", n); f != nil {
		t.Fatalf("closed port: %+v", f)
	}
}

// parseESXiLicenses: постоянный ключ (имя из labels ProductName) и пробный
// режим с датой окончания; прошедшая дата пропускается.
func TestESXiLicense(t *testing.T) {
	lm := soap(`<RetrievePropertiesResponse xmlns="urn:vim25"><returnval><obj type="LicenseManager">ha-lm</obj>
 <propSet><name>licenses</name><val xsi:type="ArrayOfLicenseManagerLicenseInfo"><LicenseManagerLicenseInfo><licenseKey>JM4XA-0XK2L-08J3U-1Y2AH-2PK0H</licenseKey><nameKey>prod_esxi</nameKey><labels><Label><key>ProductName</key><value>VMware ESXi 8.0 Standard</value></Label></labels></LicenseManagerLicenseInfo></val></propSet>
 <propSet><name>evaluation</name><val xsi:type="LicenseEvaluationInfo"><expirationDate>2027-01-15T00:00:00.000000Z</expirationDate><key>eval</key><licenseState>licensingOk</licenseState></val></propSet>
</returnval><returnval><obj type="LicenseManager">ha-lm</obj>
 <propSet><name>evaluation</name><val xsi:type="LicenseEvaluationInfo"><expirationDate>2020-01-01T00:00:00Z</expirationDate><key>eval</key></val></propSet>
</returnval></RetrievePropertiesResponse>`)
	var calls []string
	srv := fakeESXi(t, esxiProps, &calls, lm)
	hw, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss"})
	if err != nil {
		t.Fatal(err)
	}
	if len(hw.Licenses) != 2 {
		t.Fatalf("licenses: %+v", hw.Licenses)
	}
	lic, ev := hw.Licenses[0], hw.Licenses[1]
	if lic.Eval || lic.Name != "VMware ESXi 8.0 Standard" || lic.Key != "JM4XA-0XK2L-08J3U-1Y2AH-2PK0H" {
		t.Fatalf("license: %+v", lic)
	}
	if !ev.Eval || ev.Expires.Year() != 2027 || ev.Expires.Month() != 1 || ev.Expires.Day() != 15 {
		t.Fatalf("evaluation: %+v", ev)
	}
	// без LicenseManager в ответе — сбор продолжается, лицензий нет
	var calls2 []string
	srv2 := fakeESXi(t, esxiProps, &calls2)
	hw2, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv2), User: "monitor", Password: "p&ss"})
	if err != nil {
		t.Fatal(err)
	}
	if len(hw2.Licenses) != 0 {
		t.Fatalf("no-lm licenses: %+v", hw2.Licenses)
	}
}

// Память и физические сетевые карты хоста (1.0.212): memorySize и
// overallMemoryUsage, config.network.pnic — linkSpeed есть (линк) и нет.
func TestESXiMemoryAndNics(t *testing.T) {
	const host = `<returnval><obj type="HostSystem">ha-host</obj>` +
		`<propSet><name>name</name><val>esx01.local</val></propSet>` +
		`<propSet><name>summary.hardware</name><val xsi:type="HostHardwareSummary">` +
		`<memorySize>137438953472</memorySize><numCpuCores>16</numCpuCores><cpuMhz>2200</cpuMhz></val></propSet>` +
		`<propSet><name>summary.quickStats</name><val xsi:type="HostQuickStats">` +
		`<overallCpuUsage>18300</overallCpuUsage><overallMemoryUsage>65536</overallMemoryUsage></val></propSet>` +
		`<propSet><name>config.network.pnic</name><val xsi:type="ArrayOfPhysicalNic">` +
		`<PhysicalNic><device>vmnic0</device><mac>00:50:56:81:aa:bb</mac><linkSpeed><speedMb>10000</speedMb></linkSpeed></PhysicalNic>` +
		`<PhysicalNic><device>vmnic1</device><mac>00:50:56:81:aa:cc</mac></PhysicalNic>` +
		`</val></propSet></returnval>`
	doc, err := parseXML(strings.NewReader(`<RetrievePropertiesResponse xmlns="urn:vim25">` + host + `</RetrievePropertiesResponse>`))
	if err != nil {
		t.Fatal(err)
	}
	hw := &report.Hardware{}
	parseESXiObjects(hw, doc.kid("RetrievePropertiesResponse").kids("returnval"), "VirtualCenter")
	if hw.MemoryMB != 131072 { // 128 ГБ
		t.Fatalf("MemoryMB: %d, надо 131072", hw.MemoryMB)
	}
	if hw.MemoryUsageMB != 65536 {
		t.Fatalf("MemoryUsageMB: %d, надо 65536", hw.MemoryUsageMB)
	}
	if len(hw.Nics) != 2 {
		t.Fatalf("карт %d, надо 2: %+v", len(hw.Nics), hw.Nics)
	}
	if hw.Nics[0].Device != "vmnic0" || hw.Nics[0].MAC != "00:50:56:81:aa:bb" || hw.Nics[0].Speed != 10000 {
		t.Fatalf("vmnic0: %+v", hw.Nics[0])
	}
	if hw.Nics[1].Device != "vmnic1" || hw.Nics[1].Speed != 0 || hw.Nics[1].Host != "" {
		t.Fatalf("vmnic1 (без линка): %+v", hw.Nics[1])
	}
}

// Память ВМ на хосте (1.0.299): у vCenter с двумя хостами разного объёма
// HostRAMMB — ОЗУ именно хоста ВМ, а не сумма по кластеру.
func TestESXiVMHostMemory(t *testing.T) {
	host := func(id, name, bytes string) string {
		return `<returnval><obj type="HostSystem">` + id + `</obj>` +
			`<propSet><name>name</name><val>` + name + `</val></propSet>` +
			`<propSet><name>summary.hardware</name><val xsi:type="HostHardwareSummary">` +
			`<memorySize>` + bytes + `</memorySize><numCpuCores>8</numCpuCores><cpuMhz>2000</cpuMhz></val></propSet></returnval>`
	}
	vm := func(id, name, h, qs string) string {
		return `<returnval><obj type="VirtualMachine">` + id + `</obj>` +
			`<propSet><name>name</name><val>` + name + `</val></propSet>` +
			`<propSet><name>runtime.powerState</name><val>poweredOn</val></propSet>` +
			`<propSet><name>runtime.host</name><val type="HostSystem">` + h + `</val></propSet>` +
			`<propSet><name>config.hardware</name><val xsi:type="VirtualHardware"><numCPU>2</numCPU><memoryMB>16384</memoryMB></val></propSet>` +
			`<propSet><name>summary.quickStats</name><val xsi:type="VirtualMachineQuickStats">` + qs + `</val></propSet></returnval>`
	}
	body := host("host-1", "esx01", "68719476736") + host("host-2", "esx02", "274877906944") +
		vm("vm-1", "SRV-SQL", "host-1", `<hostMemoryUsage>16200</hostMemoryUsage><guestMemoryUsage>9000</guestMemoryUsage></val></propSet><propSet><name>guest.ipAddress</name><val xsi:type="xsd:string">172.29.0.50</val></propSet><propSet><name>x</name><val>`) +
		vm("vm-2", "SRV-FS", "host-2", `<overallCpuUsage>100</overallCpuUsage>`)
	doc, err := parseXML(strings.NewReader(`<RetrievePropertiesResponse xmlns="urn:vim25">` + body + `</RetrievePropertiesResponse>`))
	if err != nil {
		t.Fatal(err)
	}
	hw := &report.Hardware{}
	parseESXiObjects(hw, doc.kid("RetrievePropertiesResponse").kids("returnval"), "VirtualCenter")
	if hw.MemoryMB != 65536+262144 {
		t.Fatalf("MemoryMB: %d", hw.MemoryMB)
	}
	got := map[string]report.HWVM{}
	for _, v := range hw.VMs {
		got[v.Name] = v
	}
	if v := got["SRV-SQL"]; v.HostMemMB != 16200 || v.GuestMemMB != 9000 || v.HostRAMMB != 65536 || v.Host != "esx01" || v.GuestIP != "172.29.0.50" {
		t.Fatalf("SRV-SQL: %+v", v)
	}
	// старый ESXi / нет quickStats памяти — поля пустые, ОЗУ хоста известно
	if v := got["SRV-FS"]; v.HostMemMB != 0 || v.HostRAMMB != 262144 || v.Host != "esx02" {
		t.Fatalf("SRV-FS: %+v", v)
	}
}

// Дискретные датчики ESXi (1.0.301): «64 error», «4 unspecified»,
// «1 Вт» у наличия блока питания — не показания; скважность — в %.
func TestESXiSensorValueDiscrete(t *testing.T) {
	cases := []struct{ name, reading, mod, unit, want string }{
		{"System Board 2 Memory Status", "64", "0", "Error", ""},
		{"Battery 1 Megacell Status", "4", "0", "Unspecified", ""},
		{"Fan Device 8 Fans", "1", "0", "unspecified", ""},
		{"Fan Device 7 Fan 7 DutyCycle", "1960", "-2", "Unspecified", "19.6 %"},
		{"Power Supply 2 Power Supply 2", "1", "0", "Watts", ""},
		{"Power Supply 2 PS 2 Output", "110", "0", "Watts", "110 Вт"},
		{"Power Supply 1 PS 1 Output", "0", "0", "Watts", "0 Вт"},
		{"Fan 1", "6000", "0", "RPM", "6000 об/мин"},
	}
	for _, c := range cases {
		doc, err := parseXML(strings.NewReader(`<x><name>` + c.name + `</name><currentReading>` + c.reading + `</currentReading><unitModifier>` + c.mod + `</unitModifier><baseUnits>` + c.unit + `</baseUnits></x>`))
		if err != nil {
			t.Fatal(err)
		}
		if got := sensorValue(doc.kid("x")); got != c.want {
			t.Errorf("%s: %q, надо %q", c.name, got, c.want)
		}
	}
}
