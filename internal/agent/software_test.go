package agent

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

const swSample = "SW\tname=AnyDesk\tver=8.0.9\tpub=AnyDesk Software GmbH\tdate=20261102\tuser=\n" +
	"SW\tname=7-Zip 23.01 (x64)\tver=23.01\tpub=Igor Pavlov\tdate=\tuser=\n" +
	"SW\tname=anydesk\tver=8.0.9\tpub=dup\tdate=x\tuser=\n" +
	"SW\tname=Telegram Desktop\tver=5.1\tpub=Telegram FZ-LLC\tdate=2026111\tuser=OFFICE\\ivanov\n" +
	"SW\tname=\tver=1\n" +
	"ACT\tkind=windows\tname=Windows(R), Professional edition\tch=Retail\tst=1\tgrace=0\tkey=3V66T\n" +
	"ACT\tkind=office\tname=Office 16, Office16ProPlusVL_KMS_Client edition\tch=Volume:KMS\tst=5\tgrace=0\tkey=WFG99\n" +
	"ACT\tkind=other\tname=x\tst=1\n" +
	"PROC\tn=svchost,AnyDesk,explorer,svchost\n" +
	"END\tok=1\n"

func TestParseSWScan(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	inv := parseSWScan(swSample, now)
	if inv.Error != "" || inv.Count != 3 || len(inv.Items) != 3 {
		t.Fatalf("%+v", inv)
	}
	if inv.Items[0].Name != "7-Zip 23.01 (x64)" || inv.Items[1].Name != "AnyDesk" || inv.Items[1].Installed != "20261102" {
		t.Fatalf("order/fields: %+v", inv.Items)
	}
	if inv.Items[2].User != `OFFICE\ivanov` || inv.Items[2].Installed != "" {
		t.Fatalf("user item: %+v", inv.Items[2])
	}
	if len(inv.Activation) != 2 || inv.Activation[1].Status != 5 || inv.Activation[1].Channel != "Volume:KMS" || inv.Activation[0].Key != "3V66T" {
		t.Fatalf("activation: %+v", inv.Activation)
	}
	if len(inv.Running) != 3 || inv.Running[0] != "anydesk" {
		t.Fatalf("running: %v", inv.Running)
	}
	if inv.Sum == "" || inv.Sum != report.SoftwareSum(inv.Items) {
		t.Fatal("sum")
	}
	if bad := parseSWScan("SW\tname=x\n", now); bad.Error == "" {
		t.Fatal("an unfinished scan must be an error")
	}
	if e := parseSWScan("", now); e.Items == nil || e.Activation == nil || e.Running == nil {
		t.Fatal("nil slices")
	}
}

func TestSWMonitorAttachAck(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	old := swScanFn
	defer func() { swScanFn = old }()
	swScanFn = func() (string, error) { return swSample, nil }
	m := newSWMonitorAt(dir, func() time.Time { return now })
	rep := &report.Report{}
	m.attach(rep)
	if rep.Software != nil {
		t.Fatal("nothing before the first scan")
	}
	m.scan()
	m.attach(rep)
	if rep.Software == nil || !rep.Software.Full || len(rep.Software.Items) != 3 {
		t.Fatalf("first report must carry the list: %+v", rep.Software)
	}
	m.ack(rep.Software.Sum)
	rep = &report.Report{}
	m.attach(rep)
	if rep.Software.Full || rep.Software.Items != nil || rep.Software.Count != 3 || len(rep.Software.Activation) != 2 {
		t.Fatalf("Zentrix CSL has the list: %+v", rep.Software)
	}
	// an older Zentrix CSL (no SoftwareSum) gets the list every time
	m.ack("")
	rep = &report.Report{}
	m.attach(rep)
	if !rep.Software.Full {
		t.Fatal("list expected")
	}
	// a failed scan keeps the list, with the error
	swScanFn = func() (string, error) { return "", errors.New("boom") }
	m.scan()
	if m.inv.Count != 3 || m.inv.Error == "" {
		t.Fatalf("%+v", m.inv)
	}
	// the state survives the restart of the agent
	m2 := newSWMonitorAt(dir, func() time.Time { return now })
	if m2.inv == nil || m2.inv.Count != 3 {
		t.Fatal("software.json not loaded")
	}
}

// sw-uninstall (1.0.175): имя проверяется до вызова ОС, в скрипт оно
// попадает только в одиночной строке PowerShell — кавычки удвоены, из строки
// программа не выходит. Случайное корректное имя в тесте не подаётся:
// на Windows CI это реально запустило бы удаление.
func TestSwUninstall(t *testing.T) {
	for _, bad := range []string{"", "   ", strings.Repeat("x", 201), "a\r\nb", "x\x00y"} {
		if _, err := swUninstall(bad); err == nil {
			t.Fatalf("%q: ошибки нет", bad)
		}
	}
	s := swUninstallScript(`x'; pause; '`)
	if !strings.Contains(s, `$name = 'x''; pause; ''`) {
		t.Fatalf("имя не экранировано: %s", s)
	}
	if !strings.Contains(s, "msiexec /x") || !strings.Contains(s, "QuietUninstallString") {
		t.Fatal("в скрипте нет путей удаления")
	}
}
