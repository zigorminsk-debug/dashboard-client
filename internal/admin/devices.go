package admin

// UPSes and printers (item 10 of the owner's plan): hosts of the kind «ИБП» /
// «Принтер / МФУ» with «Опрос по SNMP» are polled with package devmon —
// directly by Zentrix CSL or, for hosts «через агента», by the client's agent
// (report.Probe.SNMP). A UPS connected to a server over USB comes with the
// agent's report (report.Report.UPS). Alerts:
//   - host:  dev:<hostID>:ups:… / dev:<hostID>:prn:… / dev:<hostID>:nodata
//   - agent: agent:<id>:ups:<n>:… (group «ИБП (USB)» in «Что мониторить»)

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/devmon"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// DevInfo is the state of a UPS or a printer host.
type DevInfo struct {
	Kind    string          `json:"kind"` // ups | printer
	UPS     *report.UPS     `json:"ups,omitempty"`
	Printer *report.Printer `json:"printer,omitempty"`
	Error   string          `json:"error,omitempty"`
	At      time.Time       `json:"at"`
	Via     string          `json:"via,omitempty"` // "агент SRV-DC01" when polled by the agent
	// since: when an error state (printer error code, «no data») was first seen
	since map[string]time.Time
}

// devKind: the kind of device polled over SNMP ("" = not a UPS / printer).
func devKind(h *Host) string {
	if h.SNMP && (h.Kind == "ups" || h.Kind == "printer") {
		return h.Kind
	}
	return ""
}

func devCommunity(h *Host) string {
	if h.SNMPCommunity == "" {
		return "public"
	}
	return h.SNMPCommunity
}

// runDevSNMP polls a UPS or a printer that Zentrix CSL reaches itself.
func (a *App) runDevSNMP(c *Client, h Host) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	u, p, err := devmon.Collect(ctx, h.Kind, snmpAddr(&h), devCommunity(&h))
	cancel()
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.status[h.ID]
	if st == nil {
		return
	}
	st.snmpBusy = false
	st.snmpNext = now.Add(time.Minute)
	cl := a.findClient(c.ID)
	if cl == nil {
		return
	}
	es := ""
	if err != nil {
		es = err.Error()
	}
	a.applyDevLocked(cl, &h, u, p, es, "", now)
}

// applyDevLocked stores the result of a poll and raises / resolves alerts.
func (a *App) applyDevLocked(c *Client, h *Host, u *report.UPS, p *report.Printer, errStr, via string, now time.Time) {
	st := a.status[h.ID]
	if st == nil {
		return
	}
	prev := st.Dev
	info := &DevInfo{Kind: h.Kind, UPS: u, Printer: p, At: now, Via: via, since: map[string]time.Time{}}
	if prev != nil && prev.since != nil {
		info.since = prev.since
	}
	base := "dev:" + h.ID + ":"
	keep := map[string]bool{}
	raise := func(kind, sev, t, msg string) {
		keep[base+kind] = true
		a.raiseLocked(alertSpec{Key: base + kind, ClientID: c.ID, HostID: h.ID, Severity: sev, Title: c.Name + ": " + t, Message: msg})
	}
	since := func(kind string) time.Time {
		for _, al := range a.alerts {
			if al.Active && al.Key == base+kind {
				return al.Since
			}
		}
		return now
	}
	if errStr != "" {
		info.Error = errStr
		if prev != nil { // keep the last data, marked with the error
			info.UPS, info.Printer = prev.UPS, prev.Printer
		}
		if _, ok := info.since["nodata"]; !ok {
			info.since["nodata"] = now
		}
		st.Dev = info
		// the device answers ping but not SNMP for 30 minutes: say so once
		// (the other alerts stay as they were)
		if now.Sub(info.since["nodata"]) >= 30*time.Minute && st.State == "up" {
			raise("nodata", "warning", fmt.Sprintf("нет данных с %s «%s» по SNMP", devNoun(h.Kind), h.Name),
				"Устройство доступно, но не отвечает по SNMP: "+errStr)
		}
		return
	}
	delete(info.since, "nodata")
	st.Dev = info
	label := h.Name
	if label == "" {
		label = kindName(h.Kind)
	}
	switch {
	case u != nil:
		analyzeUPS(u, "ИБП «"+label+"»", "ups:", since, raise)
		if u.LoadPct >= 0 {
			a.history.Add("ups:"+h.ID+":load", now, float64(u.LoadPct))
		}
		if u.BatteryPct >= 0 {
			a.history.Add("ups:"+h.ID+":charge", now, float64(u.BatteryPct))
		}
	case p != nil:
		analyzePrinter(p, "принтер «"+label+"»", "prn:", info.since, now, a.data.Settings.PrinterLowPct, raise)
		if p.Pages > 0 {
			a.history.Add("prn:"+h.ID+":pages", now, float64(p.Pages))
		}
	}
	a.resolvePrefixLocked(base, keep)
}

func devNoun(kind string) string {
	if kind == "ups" {
		return "ИБП"
	}
	return "принтера"
}

// analyzeUPS raises the alerts of a UPS: power lost (warning, critical after
// 5 minutes or when the battery runs out), battery to replace, failed self
// test, overload, fault, other alarms. kind is the prefix of the alert kinds;
// since returns when an alert kind became active.
func analyzeUPS(u *report.UPS, label, kind string, since func(kind string) time.Time, raise func(kind, sev, t, msg string)) {
	model := vendorModel(u.Manufacturer, u.Model)
	if model != "" && !strings.Contains(label, u.Model) {
		model = " (" + model + ")"
	} else {
		model = ""
	}
	if u.OnBattery {
		state := "заряд " + pctText(u.BatteryPct)
		if u.RuntimeMin >= 0 {
			state += ", хватит примерно на " + strconv.Itoa(u.RuntimeMin) + " мин"
		}
		sev := "warning"
		t := "пропало питание — " + label + " работает от батареи"
		low := u.BatteryStatus == "low" || u.BatteryStatus == "depleted" || (u.RuntimeMin >= 0 && u.RuntimeMin <= 10)
		long := time.Since(since(kind+"onbattery")) >= 5*time.Minute
		if low || long {
			sev = "critical"
		}
		if low {
			t = "батарея на исходе — " + label + " скоро отключит нагрузку"
		}
		msg := "Электропитание отсутствует, " + label + model + " работает от батареи: " + state + ". " +
			"Если питание не вернётся, серверы выключатся. Проверьте, корректно ли настроено завершение работы (PowerChute / NUT) и не выбило ли автомат."
		raise(kind+"onbattery", sev, t, msg)
	}
	if u.ReplaceBattery {
		msg := label + model + " сообщает, что батарея неисправна или выработала ресурс: при отключении питания она может не удержать нагрузку."
		if u.BatteryDate != "" {
			msg += " Дата установки батареи: " + u.BatteryDate + "."
		}
		raise(kind+"replace", "warning", label+": замените батарею", msg+" Замените батарейный модуль и сбросьте дату замены в ИБП.")
	}
	if u.SelfTest == "failed" {
		raise(kind+"selftest", "warning", label+": самотестирование не пройдено", "Последний тест батареи"+dateSuffix(u.SelfTestDate)+" завершился ошибкой — обычно это изношенная батарея.")
	}
	if u.Overload || u.LoadPct >= 90 {
		raise(kind+"overload", "warning", fmt.Sprintf("%s: перегрузка (%s)", label, pctText(u.LoadPct)),
			"Нагрузка близка к пределу или превышает его: при отключении питания ИБП может сразу отключиться, время работы от батареи сильно сокращается. Перенесите часть оборудования на другой ИБП.")
	}
	if u.Fault {
		raise(kind+"fault", "critical", label+": неисправность ИБП", label+model+" сообщает о неисправности (байпас по аварии / внутренняя ошибка): нагрузка не защищена.")
	}
	if u.TempC >= 45 {
		raise(kind+"temp", "warning", fmt.Sprintf("%s: батарея нагрелась до %.0f °C", label, u.TempC), "При высокой температуре батарея быстро теряет ёмкость. Проверьте вентиляцию.")
	}
	for _, al := range u.Alarms {
		raise(kind+"alarm:"+al, "warning", label+": "+al, label+model+" сообщает об аварии: "+al+".")
	}
}

func pctText(p int) string {
	if p < 0 {
		return "неизвестен"
	}
	return strconv.Itoa(p) + "%"
}

func dateSuffix(d string) string {
	if d == "" {
		return ""
	}
	return " (" + d + ")"
}

// printer errors that raise an alert, and how long they must persist
// (paper and an open door are fixed by the users in minutes)
var printerAlertAfter = map[string]time.Duration{
	"jam": 15 * time.Minute, "door": 15 * time.Minute, "nopaper": 30 * time.Minute, "trayEmpty": 30 * time.Minute,
	"notoner": 0, "service": 0, "offline": 30 * time.Minute, "supplyMissing": 15 * time.Minute, "outputFull": 30 * time.Minute,
}

// analyzePrinter raises the alerts of a printer: supplies running out (≤ low
// percent), the waste toner box full, errors that persist.
func analyzePrinter(p *report.Printer, label, kind string, since map[string]time.Time, now time.Time, low int, raise func(kind, sev, t, msg string)) {
	if low <= 0 {
		low = 10
	}
	model := ""
	if p.Model != "" {
		model = " (" + p.Model + ")"
	}
	for _, s := range p.Supplies {
		switch {
		case s.Waste && s.Pct >= 90:
			raise(kind+"supply:"+s.Name, "warning", fmt.Sprintf("%s: заполнен «%s» (%d%%)", label, s.Name, s.Pct),
				"Контейнер для отработанного тонера почти полон — скоро принтер остановится. Нужна замена.")
		case !s.Waste && s.Pct == 0:
			raise(kind+"supply:"+s.Name, "warning", fmt.Sprintf("%s: закончился «%s»", label, s.Name),
				"Расходный материал закончился"+model+". Замените картридж.")
		case !s.Waste && s.Pct > 0 && s.Pct <= low:
			raise(kind+"supply:"+s.Name, "warning", fmt.Sprintf("%s: заканчивается «%s» — %d%%", label, s.Name, s.Pct),
				"Осталось "+strconv.Itoa(s.Pct)+"%"+model+". Закажите картридж заранее.")
		}
	}
	cur := map[string]bool{}
	for _, e := range p.Errors {
		cur[e] = true
		after, alert := printerAlertAfter[e]
		if !alert {
			continue
		}
		if _, ok := since["err:"+e]; !ok {
			since["err:"+e] = now
		}
		if now.Sub(since["err:"+e]) < after {
			continue
		}
		t := devmon.PrinterErrorText[e]
		if t == "" {
			t = e
		}
		rs := []rune(t)
		msg := strings.ToUpper(string(rs[:1])) + string(rs[1:])
		if after > 0 {
			msg += " уже " + strconv.Itoa(int(now.Sub(since["err:"+e]).Minutes())) + " мин"
		}
		if p.Console != "" {
			msg += ". На панели: «" + p.Console + "»"
		}
		raise(kind+"err:"+e, "warning", label+": "+t, msg+".")
	}
	for k := range since {
		if strings.HasPrefix(k, "err:") && !cur[k[4:]] {
			delete(since, k)
		}
	}
}

// devProbe: the SNMP part of the agent's probe of a host.
func devProbe(h *Host) *report.SNMPProbe {
	if !h.SNMP {
		return nil
	}
	kind := h.Kind
	if kind != "ups" && kind != "printer" {
		switch kind {
		case "router", "switch", "nas", "camera", "nvr", "ip_pbx", "ip_phone":
			return &report.SNMPProbe{Kind: "network", DeviceKind: kind, Address: snmpAddr(h), Community: devCommunity(h),
				Profile: h.SNMPProfile, CPUOID: h.SNMPCPUOID, MemUsedOID: h.SNMPMemUsedOID, MemTotalOID: h.SNMPMemTotalOID, TempOID: h.SNMPTempOID, Every: 60}
		default:
			return nil
		}
	}
	return &report.SNMPProbe{Kind: h.Kind, Address: snmpAddr(h), Community: devCommunity(h), Every: 60}
}

// analyzeAgentUPS: alerts of the UPSes connected to the agent's server over USB.
func analyzeAgentUPS(r *report.Report, raise func(kind, sev, t, msg string), since func(kind string) time.Time) {
	for i := range r.UPS {
		u := &r.UPS[i]
		kind := "ups:"
		if len(r.UPS) > 1 {
			kind += strconv.Itoa(i+1) + ":"
		}
		label := "ИБП"
		if u.Model != "" {
			label = "ИБП " + u.Model
		}
		analyzeUPS(u, label, kind, since, raise)
	}
}
