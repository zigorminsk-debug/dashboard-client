package hw

import (
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// 1.0.272: датчик воздуха на входе (PhysicalContext), блоки питания и
// резервирование, модули памяти со счётчиками ECC при неисправной сводке.
func TestRedfishRedundancyAndDIMM(t *testing.T) {
	ok := m{"Health": "OK", "State": "Enabled"}
	srv := fakeRedfish(t, map[string]interface{}{
		"/redfish/v1":         m{"RedfishVersion": "1.11.0", "Systems": link("/redfish/v1/Systems"), "Chassis": link("/redfish/v1/Chassis")},
		"/redfish/v1/Systems": m{"Members": []m{link("/redfish/v1/Systems/S1")}},
		"/redfish/v1/Systems/S1": m{"Model": "PowerEdge R640", "Status": m{"HealthRollup": "Warning"},
			"MemorySummary": m{"Status": m{"Health": "Warning"}}, "Memory": link("/redfish/v1/Systems/S1/Memory")},
		"/redfish/v1/Systems/S1/Memory": m{"Members": []m{link("/mem/A1"), link("/mem/A2")}},
		"/mem/A1": m{"Id": "DIMM.Socket.A1", "DeviceLocator": "DIMM A1", "Status": ok, "Metrics": link("/mem/A1/Metrics")},
		"/mem/A1/Metrics": m{"CurrentPeriod": m{"CorrectableECCErrorCount": 120}, "LifeTime": m{"CorrectableECCErrorCount": 4000},
			"HealthData": m{"AlarmTrips": m{"CorrectableECCError": true, "UncorrectableECCError": false}}},
		"/mem/A2":             m{"Id": "DIMM.Socket.A2", "DeviceLocator": "DIMM A2", "Status": ok},
		"/redfish/v1/Chassis": m{"Members": []m{link("/redfish/v1/Chassis/S1")}},
		"/redfish/v1/Chassis/S1": m{"Thermal": link("/redfish/v1/Chassis/S1/Thermal"), "Power": link("/redfish/v1/Chassis/S1/Power")},
		"/redfish/v1/Chassis/S1/Thermal": m{"Temperatures": []m{
			{"Name": "Board Temp 1", "PhysicalContext": "Intake", "ReadingCelsius": 27, "Status": ok},
			{"Name": "CPU1 Temp", "PhysicalContext": "CPU", "ReadingCelsius": 60, "Status": ok}}},
		"/redfish/v1/Chassis/S1/Power": m{
			"PowerSupplies": []m{{"Name": "PS1 Status", "Status": ok}, {"Name": "PS2 Status", "Status": m{"Health": "Critical", "State": "Enabled"}}},
			"Redundancy": []m{{"Name": "System Board PS Redundancy", "Mode": "N+m", "MinNumNeeded": 2, "Status": m{"Health": "Critical", "State": "Enabled"}},
				{"Name": "Disabled group", "Status": m{"State": "Disabled"}}}},
	})
	hw, err := Collect(ctxT(t), Target{Kind: KindRedfish, Address: addrOf(srv), User: "root", Password: "calvin"})
	if err != nil {
		t.Fatal(err)
	}
	name := func(s report.HWSensor) string { return s.Name }
	if s := byName(t, hw.Sensors, name, "Board Temp 1"); s.Role != "inlet" || s.Value != "27 °C" {
		t.Fatalf("inlet: %+v", s)
	}
	if s := byName(t, hw.Sensors, name, "CPU1 Temp"); s.Role != "" {
		t.Fatalf("cpu temp must have no role: %+v", s)
	}
	if s := byName(t, hw.Sensors, name, "PS2"); s.Role != "psu" || s.Status != "critical" {
		t.Fatalf("psu: %+v", s)
	}
	r := byName(t, hw.Sensors, name, "PS Redundancy")
	if r.Role != "redundancy" || r.Status != "critical" || !strings.Contains(r.Value, "N+m") || !strings.Contains(r.Value, "нужно блоков: 2") {
		t.Fatalf("redundancy: %+v", r)
	}
	for _, s := range hw.Sensors {
		if s.Name == "Disabled group" {
			t.Fatal("disabled redundancy group must be skipped")
		}
		if strings.Contains(s.Name, "Память (сводка)") || strings.Contains(s.Name, "DIMM A2") {
			t.Fatalf("only the failing module is reported: %+v", s)
		}
	}
	d := byName(t, hw.Sensors, name, "DIMM A1")
	if d.Kind != "memory" || d.Status != "warning" || !strings.Contains(d.Value, "за период: 120") || !strings.Contains(d.Value, "всего: 4000") || !strings.Contains(d.Value, "превышен порог") {
		t.Fatalf("dimm: %+v", d)
	}
}

const storcliWTJSON = `{"Controllers":[{"Command Status":{"Controller":0,"Status":"Success"},"Response Data":{
"Basics":{"Model":"PERC H730P Mini"},"Status":{"Controller Status":"Optimal"},
"VD LIST":[{"DG/VD":"0/0","TYPE":"RAID1","State":"Optl","Cache":"RWBD","Size":"558.375 GB","Name":"OS"},
{"DG/VD":"1/1","TYPE":"RAID5","State":"Optl","Cache":"NRWTD","Size":"3.271 TB","Name":"DATA"}],
"PD LIST":[],
"Cachevault_Info":[{"Model":"CVPM02","State":"Optimal","Temp":"28C"}]}}]}`

const storcliCVJSON = `{"Controllers":[{"Command Status":{"Controller":0,"Status":"Success"},"Response Data":{
"Cachevault_Info":[{"Property":"Type","Value":"CVPM02"},{"Property":"Temperature","Value":"31 C"},{"Property":"State","Value":"Optimal"}],
"Firmware_Status":[{"Property":"Replacement required","Value":"Yes"},{"Property":"No space to cache offload","Value":"No"}],
"GasGaugeStatus":[{"Property":"Pack Energy","Value":"294 J"},{"Property":"Capacitance","Value":"62 %"}],
"BBU_Firmware_Status":[{"Property":"Temperature","Value":"Normal"},{"Property":"Learn Cycle Active","Value":"No"},{"Property":"Learn Cycle Status","Value":"Failed"}],
"BBU_Capacity_Info":[{"Property":"Full Charge Capacity","Value":"780 mAh"},{"Property":"Design Capacity","Value":"1200 mAh"}],
"Properties":[{"Property":"Next Learn time","Value":"2026/12/20  10:00:00"}]}}]}`

func TestStorcliBatteryAndWriteThrough(t *testing.T) {
	hw := &report.Hardware{}
	if err := parseStorcli(hw, storcliWTJSON); err != nil {
		t.Fatal(err)
	}
	if len(hw.Controllers) != 1 {
		t.Fatalf("controllers: %+v", hw.Controllers)
	}
	c := hw.Controllers[0]
	if len(c.WriteThrough) != 1 || !strings.Contains(c.WriteThrough[0], "DATA") {
		t.Fatalf("write-through VD: %+v", c.WriteThrough)
	}
	parseStorcliBattery(hw, "banner\n"+storcliCVJSON)
	c = hw.Controllers[0]
	if !c.BatReplace || c.BatChargePct != 62 || c.BatHealthPct != 65 || c.BatTempC != 31 || c.BatLearn != "ошибка: Failed" || !strings.Contains(c.BatNextLearn, "2026/12/20") {
		t.Fatalf("battery: %+v", c)
	}
	// без батареи WT — выбор администратора, не тревога
	hw2 := &report.Hardware{}
	parseStorcli(hw2, strings.Replace(storcliWTJSON, `"Cachevault_Info":[{"Model":"CVPM02","State":"Optimal","Temp":"28C"}]`, `"x":1`, 1))
	if len(hw2.Controllers) != 1 || len(hw2.Controllers[0].WriteThrough) != 0 {
		t.Fatalf("no battery — no write-through flag: %+v", hw2.Controllers)
	}
}

// 1.0.273: Patrol Read и Consistency Check (storcli «show patrolread / cc»).
func TestStorcliTasks(t *testing.T) {
	hw := &report.Hardware{}
	if err := parseStorcli(hw, storcliWTJSON); err != nil {
		t.Fatal(err)
	}
	parseStorcliTasks(hw, `{"Controllers":[{"Command Status":{"Controller":0,"Status":"Success"},"Response Data":{"Controller Properties":[
{"Ctrl_Prop":"PR Mode","Value":"Auto"},{"Ctrl_Prop":"PR Execution Delay","Value":"168 hours"},{"Ctrl_Prop":"PR iterations completed","Value":"98"},
{"Ctrl_Prop":"PR Next Start time","Value":"12/27/2026, 03:00:00"},{"Ctrl_Prop":"PR Current State","Value":"Stopped"}]}}]}`)
	parseStorcliTasks(hw, `{"Controllers":[{"Command Status":{"Controller":0,"Status":"Success"},"Response Data":{"Controller Properties":[
{"Ctrl_Prop":"CC Operation Mode","Value":"Disable"},{"Ctrl_Prop":"CC Execution Delay","Value":"168"},{"Ctrl_Prop":"CC Number of iterations","Value":"0"}]}}]}`)
	c := hw.Controllers[0]
	if !c.Tasks || c.PatrolMode != "Auto" || c.PatrolIter != 98 || c.PatrolDelayH != 168 || c.PatrolState != "Stopped" || !strings.Contains(c.PatrolNext, "12/27/2026") || c.CCMode != "Disabled" || c.CCDelayH != 168 {
		t.Fatalf("tasks: %+v", c)
	}
}

// 1.0.273: журнал оборудования — iDRAC SEL (записи раскрыты) и iLO IML
// (записи-ссылки, «Repaired» пропускаются), только Warning / Critical за 7 дней.
func TestRedfishSEL(t *testing.T) {
	now := time.Now().UTC()
	ts := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	srv := fakeRedfish(t, map[string]interface{}{
		"/redfish/v1":            m{"Systems": link("/redfish/v1/Systems"), "Managers": link("/redfish/v1/Managers")},
		"/redfish/v1/Systems":    m{"Members": []m{link("/redfish/v1/Systems/1")}},
		"/redfish/v1/Systems/1":  m{"Model": "R640", "LogServices": link("/redfish/v1/Systems/1/LogServices")},
		"/redfish/v1/Systems/1/LogServices": m{"Members": []m{link("/ls/iml"), link("/ls/event")}},
		"/ls/iml":   m{"Id": "IML", "Entries": link("/ls/iml/Entries")},
		"/ls/event": m{"Id": "Event", "LogEntryType": "Event", "Entries": link("/ls/event/Entries")},
		"/ls/iml/Entries": m{"Members": []m{link("/ls/iml/Entries/1"), link("/ls/iml/Entries/2")}},
		"/ls/iml/Entries/1": m{"Id": "1", "Severity": "Critical", "Created": ts(2 * time.Hour), "Message": "Uncorrectable Memory Error Processor 1 DIMM 3"},
		"/ls/iml/Entries/2": m{"Id": "2", "Severity": "Warning", "Created": ts(time.Hour), "Message": "Fan 4 failed", "Oem": m{"Hpe": m{"Repaired": true}}},
		"/redfish/v1/Managers":   m{"Members": []m{link("/redfish/v1/Managers/iDRAC")}},
		"/redfish/v1/Managers/iDRAC": m{"LogServices": link("/redfish/v1/Managers/iDRAC/LogServices")},
		"/redfish/v1/Managers/iDRAC/LogServices": m{"Members": []m{link("/ls/sel"), link("/ls/lc")}},
		"/ls/sel": m{"Id": "Sel", "Entries": link("/ls/sel/Entries")},
		"/ls/lc":  m{"Id": "Lclog", "Entries": link("/ls/lc/Entries")},
		"/ls/sel/Entries": m{"Members": []m{
			{"@odata.id": "/ls/sel/Entries/1", "Id": "1", "Severity": "Warning", "Created": ts(30 * time.Minute), "Message": "Fan 3 RPM is less than the lower warning threshold.", "SensorType": "Fan"},
			{"@odata.id": "/ls/sel/Entries/2", "Id": "2", "Severity": "OK", "Created": ts(time.Hour), "Message": "Log cleared."},
			{"@odata.id": "/ls/sel/Entries/3", "Id": "3", "Severity": "Critical", "Created": ts(10 * 24 * time.Hour), "Message": "Old event"}},
			"Members@odata.nextLink": "/ls/sel/Entries2"},
		"/ls/sel/Entries2": m{"Members": []m{{"@odata.id": "/ls/sel/Entries/4", "Id": "4", "Severity": "Critical", "Created": ts(3 * time.Hour), "Message": "The power input for power supply 2 is lost.", "SensorType": "Power Supply"}}},
		"/ls/lc/Entries":   m{"Members": []m{{"@odata.id": "/ls/lc/Entries/1", "Id": "1", "Severity": "Critical", "Created": ts(time.Hour), "Message": "Lifecycle"}}},
	})
	hw, err := Collect(ctxT(t), Target{Kind: KindRedfish, Address: addrOf(srv), User: "root", Password: "calvin"})
	if err != nil {
		t.Fatal(err)
	}
	if !hw.EventsRead || len(hw.Events) != 3 {
		t.Fatalf("events: %+v", hw.Events)
	}
	if hw.Events[0].Message != "Fan 3 RPM is less than the lower warning threshold." || hw.Events[0].Severity != "warning" || hw.Events[0].Sensor != "Fan" || hw.Events[0].Log != "Sel" ||
		hw.Events[1].Log != "IML" || hw.Events[1].Severity != "critical" || !strings.Contains(hw.Events[2].Message, "power supply 2") {
		t.Fatalf("events order / fields: %+v", hw.Events)
	}
}
