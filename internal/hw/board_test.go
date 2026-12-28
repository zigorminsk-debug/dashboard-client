package hw

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Материнская плата, BIOS, шасси и модули памяти (1.0.285).

func TestIsStub(t *testing.T) {
	for _, s := range []string{"", " ", "To be filled by O.E.M.", "To Be Filled By O.E.M.", "Default string", "0123456789", "System Serial Number",
		"Not Specified", "N/A", "00000000", "XXXXXXXXXX", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "Base Board Serial Number"} {
		if !isStub(s) {
			t.Errorf("заглушка не распознана: %q", s)
		}
	}
	for _, s := range []string{"X12DPi-NT6", "OM21AS000123", "7XK2JH2", "PowerEdge R730", "1.4", "Supermicro", "SYS-1029U-TRT"} {
		if isStub(s) {
			t.Errorf("значение принято за заглушку: %q", s)
		}
	}
	if !isStubModel("Super Server") || isStub("Super Server") {
		t.Fatal("«Super Server» — заглушка только для модели системы")
	}
}

func TestBoardIdentity(t *testing.T) {
	hw := &report.Hardware{Vendor: "Supermicro", Model: "Super Server", Serial: "0123456789",
		Board: &report.HWBoard{Vendor: "Supermicro", Model: "X12DPi-NT6", Serial: "OM21AS000123", ChassisSerial: "To be filled by O.E.M.",
			Product: "To be filled by O.E.M.", UUID: "00000000-0000-0000-0000-000000000000"},
		DIMMs: []report.HWDimm{{Slot: "P1-DIMMA1", Status: "OK"}}}
	for i := 0; i < 2; i++ { // повторный Normalize ничего не меняет
		Normalize(hw)
		b := hw.Board
		if hw.Model != "" || b.StubModel != "Super Server" || hw.Serial != "OM21AS000123" || !b.SerialFromBoard || b.StubSerial != "0123456789" {
			t.Fatalf("заглушки системы (проход %d): %+v / %+v", i, hw, b)
		}
		if b.ChassisSerial != "" || b.Product != "" || b.UUID != "" || b.Model != "X12DPi-NT6" || hw.DIMMs[0].Status != "ok" {
			t.Fatalf("поля платы (проход %d): %+v", i, b)
		}
	}
	// модель системы из IPMI FRU (Product), если в SMBIOS заглушка
	hw = &report.Hardware{Model: "To be filled by O.E.M.", Board: &report.HWBoard{Product: "SYS-1029U-TRT"}}
	Normalize(hw)
	if hw.Model != "SYS-1029U-TRT" || hw.Board.StubModel != "To be filled by O.E.M." {
		t.Fatalf("модель из FRU: %+v / %+v", hw, hw.Board)
	}
	// HPE: запись Product в FRU — «SYSTEM BIOS», не модель
	hw = &report.Hardware{Model: "ProLiant DL120 Gen9", Board: &report.HWBoard{Product: "SYSTEM BIOS"}}
	Normalize(hw)
	if hw.Model != "ProLiant DL120 Gen9" || hw.Board != nil {
		t.Fatalf("HPE: %+v / %+v", hw, hw.Board)
	}
	// обычный сервер без сведений о плате — Board не появляется
	hw = &report.Hardware{Vendor: "Dell Inc.", Model: "PowerEdge R730", Serial: "7XK2JH2"}
	Normalize(hw)
	if hw.Board != nil || hw.Model != "PowerEdge R730" || hw.Serial != "7XK2JH2" {
		t.Fatalf("Dell: %+v / %+v", hw, hw.Board)
	}
}

func TestFruBoard(t *testing.T) {
	b := &report.HWBoard{}
	rows := []map[string]string{
		{"type": "Product", "partname": "SYSTEM BIOS", "manufacturername": "HPE", "partnumber": "P86"},
		{"type": "Board", "entityinstance": "0.0", "partname": "X12DPi-NT6", "manufacturername": "Supermicro", "serialnumber": "OM21AS000123", "partnumber": "X12DPi-NT6", "version": "1.01"},
		{"type": "Board", "partname": "AOM-TPM-9670V", "serialnumber": "TPM0001"}, // вторая запись Board — не плата
		{"Type": "Chassis", "Part Number": "CSE-829UTS-R1K62P-T", "Serial Number": "C8290LK12AB0001"},
	}
	if !fruBoard(b, rows) {
		t.Fatal("FRU не разобран")
	}
	if b.Model != "X12DPi-NT6" || b.Vendor != "Supermicro" || b.Serial != "OM21AS000123" || b.Version != "1.01" || b.Product != "" ||
		b.ChassisModel != "CSE-829UTS-R1K62P-T" || b.ChassisSerial != "C8290LK12AB0001" {
		t.Fatalf("FRU: %+v", b)
	}
	if fruBoard(&report.HWBoard{}, []map[string]string{{"type": "Board", "partname": "To be filled by O.E.M."}}) {
		t.Fatal("одни заглушки — не данные")
	}
}

func TestCIMDIMMs(t *testing.T) {
	d := cimDIMMs([]map[string]string{
		{"ElementName": "P1-DIMMA1", "Capacity": "17179869184", "MemoryType": "26", "MaxMemorySpeed": "3200", "IsSpeedInMhz": "true",
			"Manufacturer": "Samsung", "PartNumber": "M393A2K40DB3-CWE", "SerialNumber": "1234ABCD", "OperationalStatus": "2"},
		{"ElementName": "P1-DIMMB1", "Capacity": "0"},
		{"ElementName": "P1-DIMMC1", "Capacity": "34359738368", "MemoryType": "34", "SerialNumber": "n/a", "OperationalStatus": "2,5"},
	})
	if len(d) != 2 || d[0].SizeMB != 16384 || d[0].Type != "DDR4" || d[0].SpeedMHz != 3200 || d[0].Status != "ok" || d[0].Part != "M393A2K40DB3-CWE" {
		t.Fatalf("DIMM: %+v", d)
	}
	if d[1].Type != "DDR5" || d[1].Status != "warning" || d[1].Serial != "" {
		t.Fatalf("DIMM 2: %+v", d[1])
	}
}

// esxiPropsSupermicro — хост Supermicro с заглушками в SMBIOS и BIOS в
// hardware.biosInfo.
func esxiPropsSupermicro() string {
	p := strings.NewReplacer("<vendor>Dell Inc.</vendor><model>PowerEdge R730</model>", "<vendor>Supermicro</vendor><model>Super Server</model><uuid>4c4c4544-0042-3010-8058-b4c04f4a4d32</uuid>",
		"<identifierValue>7XK2JH2</identifierValue>", "<identifierValue>0123456789</identifierValue>").Replace(esxiPropsNoCIM())
	i := strings.Index(p, "<propSet><name>summary.quickStats</name>")
	return p[:i] + `<propSet><name>hardware.biosInfo</name><val xsi:type="HostBIOSInfo"><biosVersion>1.4</biosVersion><releaseDate>2023-05-12T00:00:00Z</releaseDate><vendor>American Megatrends International, LLC.</vendor></val></propSet>` + p[i:]
}

const fruList = `<obj ` + innerNS + ` xsi:type="ArrayOfDataObject">` +
	`<DataObject xsi:type="VimEsxCLIhardwareipmifrulistFRU"><Type>Board</Type><EntityInstance>0.0</EntityInstance><PartName>X12DPi-NT6</PartName><ManufacturerName>Supermicro</ManufacturerName><SerialNumber>OM21AS000123</SerialNumber><PartNumber>X12DPi-NT6</PartNumber><Version>1.01</Version></DataObject>` +
	`<DataObject xsi:type="VimEsxCLIhardwareipmifrulistFRU"><Type>Product</Type><PartName>To be filled by O.E.M.</PartName><SerialNumber>0123456789</SerialNumber></DataObject>` +
	`<DataObject xsi:type="VimEsxCLIhardwareipmifrulistFRU"><Type>Chassis</Type><PartNumber>CSE-829UTS-R1K62P-T</PartNumber><SerialNumber>C8290LK12AB0001</SerialNumber></DataObject>` +
	`</obj>`

func TestESXiBoardSupermicro(t *testing.T) {
	const sid = "52 board-ticket"
	var classes []string
	cim := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != sid || p != sid {
			w.WriteHeader(401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		body := string(b)
		head := `<?xml version="1.0" encoding="utf-8"?><CIM CIMVERSION="2.0" DTDVERSION="2.0"><MESSAGE ID="1" PROTOCOLVERSION="1.0"><SIMPLERSP><IMETHODRESPONSE NAME="EnumerateInstances"><IRETURNVALUE>`
		tail := `</IRETURNVALUE></IMETHODRESPONSE></SIMPLERSP></MESSAGE></CIM>`
		prop := func(n, v string) string {
			return `<PROPERTY NAME="` + n + `" TYPE="string"><VALUE>` + v + `</VALUE></PROPERTY>`
		}
		if !strings.Contains(body, `<NAMESPACE NAME="root"/><NAMESPACE NAME="cimv2"/>`) {
			t.Errorf("пространство имён: %s", body)
		}
		switch {
		case strings.Contains(body, `<CLASSNAME NAME="OMC_Card"/>`):
			classes = append(classes, "card")
			io.WriteString(w, head+`<VALUE.NAMEDINSTANCE><INSTANCENAME CLASSNAME="OMC_Card"/><INSTANCE CLASSNAME="OMC_Card">`+
				prop("Manufacturer", "Supermicro")+prop("Model", "X12DPi-NT6")+prop("SerialNumber", "OM21AS000123")+prop("HostingBoard", "true")+
				`</INSTANCE></VALUE.NAMEDINSTANCE>`+tail)
		case strings.Contains(body, `<CLASSNAME NAME="OMC_PhysicalMemory"/>`):
			classes = append(classes, "mem")
			io.WriteString(w, head+`<VALUE.NAMEDINSTANCE><INSTANCENAME CLASSNAME="OMC_PhysicalMemory"/><INSTANCE CLASSNAME="OMC_PhysicalMemory">`+
				prop("ElementName", "P1-DIMMA1")+prop("Capacity", "34359738368")+prop("MemoryType", "26")+prop("MaxMemorySpeed", "3200")+
				prop("Manufacturer", "Samsung")+prop("PartNumber", "M393A4K40EB3-CWE")+
				`<PROPERTY.ARRAY NAME="OperationalStatus" TYPE="uint16"><VALUE.ARRAY><VALUE>2</VALUE></VALUE.ARRAY></PROPERTY.ARRAY></INSTANCE></VALUE.NAMEDINSTANCE>`+tail)
		default:
			t.Errorf("неожиданный класс: %s", body)
		}
	}))
	defer cim.Close()
	oldPort := cimPort
	defer func() { cimPort = oldPort }()
	_, cimPort, _ = net.SplitHostPort(addrOf(cim))
	ticket := soap(`<AcquireCimServicesTicketResponse xmlns="urn:vim25"><returnval><host>127.0.0.1</host><port>443</port><service>cim</service><sessionId>` + sid + `</sessionId></returnval></AcquireCimServicesTicketResponse>`)

	collect := func(extra map[string]string) (*report.Hardware, []string) {
		t.Helper()
		resetESXiCache()
		classes = nil
		var calls []string
		srv := fakeESXiX(t, esxiPropsSupermicro(), &calls, "", extra)
		hw, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss"})
		if err != nil {
			t.Fatal(err)
		}
		// второй опрос — из кэша (раз в 6 часов)
		n := len(calls)
		hw2, err := Collect(ctxT(t), Target{Kind: KindESXi, Address: addrOf(srv), User: "monitor", Password: "p&ss"})
		if err != nil {
			t.Fatal(err)
		}
		if countCalls(calls[n:], "AcquireCimServicesTicket") != 0 || hw2.Board == nil || hw2.Board.Model != hw.Board.Model || len(hw2.DIMMs) != len(hw.DIMMs) {
			t.Fatalf("второй опрос не из кэша: %v / %+v", calls[n:], hw2.Board)
		}
		return hw, calls
	}

	// 1. IPMI FRU отдал плату — CIM только для памяти
	hw, _ := collect(map[string]string{
		"<RetrieveManagedMethodExecuter ":   soap(mmeResp),
		"vim.EsxCLI.hardware.ipmi.fru.list": execResp(fruList),
		"<AcquireCimServicesTicket ":        ticket,
	})
	b := hw.Board
	if b == nil || b.Model != "X12DPi-NT6" || b.Vendor != "Supermicro" || b.ChassisModel != "CSE-829UTS-R1K62P-T" || b.BIOSVersion != "1.4" ||
		b.BIOSDate != "2023-05-12" || b.UUID == "" {
		t.Fatalf("плата: %+v", b)
	}
	if hw.Model != "" || b.StubModel != "Super Server" || hw.Serial != "OM21AS000123" || !b.SerialFromBoard || b.StubSerial != "0123456789" {
		t.Fatalf("заглушки: model=%q serial=%q board=%+v", hw.Model, hw.Serial, b)
	}
	if strings.Join(b.Sources, ",") != "vSphere,IPMI FRU,CIM" || strings.Join(classes, ",") != "mem" {
		t.Fatalf("источники %v, классы CIM %v", b.Sources, classes)
	}
	if len(hw.DIMMs) != 1 || hw.DIMMs[0].SizeMB != 32768 || hw.DIMMs[0].Type != "DDR4" || hw.DIMMs[0].Status != "ok" {
		t.Fatalf("память: %+v", hw.DIMMs)
	}
	if strings.Contains(strings.Join(hw.Notes, " "), "материнской платы") {
		t.Fatalf("плата получена — заметка не нужна: %v", hw.Notes)
	}

	// 2. FRU недоступен — плата из CIM OMC_Card
	hw, _ = collect(map[string]string{"<AcquireCimServicesTicket ": ticket})
	if hw.Board == nil || hw.Board.Model != "X12DPi-NT6" || strings.Join(classes, ",") != "card,mem" || !containsStr(hw.Board.Sources, "CIM") {
		t.Fatalf("плата из CIM: %+v, классы %v", hw.Board, classes)
	}

	// 3. ни FRU, ни CIM (тикет не выдан) — заметка с причинами
	hw, _ = collect(map[string]string{"<AcquireCimServicesTicket ": soap(`<AcquireCimServicesTicketResponse xmlns="urn:vim25"><returnval><host>127.0.0.1</host></returnval></AcquireCimServicesTicketResponse>`)})
	notes := strings.Join(hw.Notes, " | ")
	if !strings.Contains(notes, "Модель материнской платы не получена") || !strings.Contains(notes, "IPMI FRU") || !strings.Contains(notes, "esxcli system wbem get") {
		t.Fatalf("заметка: %s", notes)
	}
	if hw.Board == nil || hw.Board.StubModel != "Super Server" || hw.Board.BIOSVersion != "1.4" || hw.Serial != "" {
		t.Fatalf("без платы: %+v serial=%q", hw.Board, hw.Serial)
	}
}

func TestRedfishBoardAndDIMMs(t *testing.T) {
	resetESXiCache()
	ok := m{"Health": "OK", "State": "Enabled"}
	srv := fakeRedfish(t, map[string]interface{}{
		"/redfish/v1":         m{"RedfishVersion": "1.8.0", "Systems": link("/redfish/v1/Systems"), "Chassis": link("/redfish/v1/Chassis")},
		"/redfish/v1/Systems": m{"Members": []m{link("/redfish/v1/Systems/1")}},
		"/redfish/v1/Systems/1": m{"Manufacturer": "Supermicro", "Model": "Super Server", "SerialNumber": "0123456789", "BiosVersion": "1.4",
			"Status": ok, "Memory": link("/redfish/v1/Systems/1/Memory")},
		"/redfish/v1/Systems/1/Memory": m{"Members": []m{link("/redfish/v1/Systems/1/Memory/1"), link("/redfish/v1/Systems/1/Memory/2")}},
		"/redfish/v1/Systems/1/Memory/1": m{"Id": "1", "DeviceLocator": "P1-DIMMA1", "CapacityMiB": 32768, "MemoryDeviceType": "DDR4", "OperatingSpeedMhz": 3200,
			"Manufacturer": "Samsung", "PartNumber": "M393A4K40EB3-CWE", "SerialNumber": "S1", "Status": ok},
		"/redfish/v1/Systems/1/Memory/2": m{"Id": "2", "DeviceLocator": "P1-DIMMB1", "Status": m{"State": "Absent"}},
		"/redfish/v1/Chassis":            m{"Members": []m{link("/redfish/v1/Chassis/1"), link("/redfish/v1/Chassis/BP")}},
		"/redfish/v1/Chassis/1":          m{"ChassisType": "RackMount", "Model": "CSE-829U", "SerialNumber": "C8290LK12AB0001", "Status": ok},
		"/redfish/v1/Chassis/BP":         m{"ChassisType": "Enclosure", "Model": "BPN-SAS3-826EL1", "Status": ok},
	})
	hw, err := Collect(ctxT(t), Target{Kind: KindRedfish, Address: addrOf(srv), User: "root", Password: "calvin"})
	if err != nil {
		t.Fatal(err)
	}
	b := hw.Board
	if b == nil || b.BIOSVersion != "1.4" || b.ChassisModel != "CSE-829U" || b.ChassisSerial != "C8290LK12AB0001" || b.StubModel != "Super Server" || hw.Model != "" || hw.Serial != "" {
		t.Fatalf("Redfish: %+v / model=%q serial=%q", b, hw.Model, hw.Serial)
	}
	if len(hw.DIMMs) != 1 || hw.DIMMs[0].Slot != "P1-DIMMA1" || hw.DIMMs[0].SizeMB != 32768 || hw.DIMMs[0].SpeedMHz != 3200 || hw.DIMMs[0].Status != "ok" {
		t.Fatalf("Redfish DIMM: %+v", hw.DIMMs)
	}
}
