package admin

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/hw"
	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// The hardware of physical servers (RAID controllers, logical drives,
// physical disks, sensors) is read from outside their operating system
// (package hw): VMware ESXi over the vSphere API, the BMC over Redfish
// (iDRAC, iLO, XCC, Supermicro) or SSH with storcli / perccli / ssacli /
// mdadm. A Windows VM with Zentrix CSL Agent does not see the disks behind
// the RAID controller of its host — the host is added as a node with the
// «Оборудование и RAID» option and appears on the «Агенты» page as its own
// server (a virtual agent, AgentRec.Source == "hardware"): controllers,
// arrays, disks, datastores, sensors, virtual machines. Its alerts belong to
// «Здоровье дисков» (and «Место на дисках» for datastores and snapshots), so
// they are switched off in «Что мониторить» like those of an agent.
//
// Who polls: this computer for direct / VPN hosts; the client's Zentrix CSL
// Agent for hosts of the local network (conn "agent", report.Probe.HW) —
// the login and password are sent to the agent only over TLS.
//
// Certificates of ESXi and BMCs are self-signed: the fingerprint (or the SSH
// host key) is remembered on the first successful poll (AgentRec.HWPin) and
// required afterwards; «Сбросить сертификат» forgets it.

// HWInfo is the polling state shown with the host.
type HWInfo struct {
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	AgentID string    `json:"agentId,omitempty"` // virtual agent with the data
	Product string    `json:"product,omitempty"`
	State   string    `json:"state,omitempty"` // worst status of the RAID elements
	Via     string    `json:"via,omitempty"`   // agent that polls; empty = this computer
	hint    bool      // set by hwAgentHintLocked, not by a poll
}

func (r *AgentRec) isHW() bool { return r.Source == "hardware" }

// isVirtual: the record is not a Zentrix CSL Agent (Zabbix agent data or the
// hardware of a server): no commands, no updates, no network data.
func (r *AgentRec) isVirtual() bool { return r.Source != "" }

// isLight: лёгкая версия агента (1.0.293, сборка «light» / «legacy-light») —
// только мониторинг: удалённых команд, установки и самообновления в ней нет.
func (r *AgentRec) isLight() bool {
	return r.Report != nil && strings.HasSuffix(r.Report.AgentVariant, "light")
}

func hwRecID(clientID, hostID string) string {
	sum := sha1.Sum([]byte("hw|" + clientID + "|" + hostID))
	return hex.EncodeToString(sum[:8])
}

func hwKind(h *Host) string {
	switch h.HWKind {
	case hw.KindESXi, hw.KindRedfish, hw.KindSSH:
		return h.HWKind
	}
	if h.Kind == "bmc" {
		return hw.KindRedfish
	}
	return hw.KindESXi
}

// hwAddr returns the address polled for the hardware of a host.
func hwAddr(h *Host) string {
	host := strings.TrimSpace(h.HWAddr)
	if host == "" {
		host = strings.TrimSpace(h.Address)
		if (h.Conn == "vpn" || host == "") && h.VPNIP != "" {
			host = h.VPNIP
		}
	}
	return host
}

// hwPinKey identifies what the remembered pin belongs to: a new address,
// port or source means a new device — its certificate is learned again.
func hwPinKey(h *Host) string {
	return hwKind(h) + "|" + strings.ToLower(hwAddr(h)) + "|" + strconv.Itoa(h.HWPort)
}

// hwEvery is the polling period in seconds (HWEvery minutes, default 5).
func hwEvery(h *Host) int {
	m := h.HWEvery
	if m <= 0 {
		m = 5
	}
	if m < 2 {
		m = 2
	}
	return m * 60
}

// hwPinLocked returns the remembered pin of the host's device.
func (a *App) hwPinLocked(c *Client, h *Host) string {
	if rec := a.agents[hwRecID(c.ID, h.ID)]; rec != nil && rec.HWPinKey == hwPinKey(h) {
		return rec.HWPin
	}
	return ""
}

func hwTarget(h *Host, pin string) hw.Target {
	return hw.Target{Kind: hwKind(h), Address: hwAddr(h), Port: h.HWPort, User: h.Login, Password: h.Password, Pin: pin}
}

// hwRetry: after an error the poll is repeated sooner, but a rejected
// password is not retried often — ESXi and BMCs lock the account.
func hwRetry(err error, every int) time.Duration {
	if errors.Is(err, hw.ErrAuth) {
		if every < 1800 {
			every = 1800
		}
		return time.Duration(every) * time.Second
	}
	var pe *hw.PinError
	if errors.As(err, &pe) {
		return time.Duration(every) * time.Second
	}
	return time.Minute
}

func (a *App) runHW(c *Client, h Host) {
	a.sem <- struct{}{}
	defer func() { <-a.sem }()
	a.mu.RLock()
	pin := ""
	if cl := a.findClient(c.ID); cl != nil {
		pin = a.hwPinLocked(cl, &h)
	}
	a.mu.RUnlock()
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	res, err := hw.Collect(ctx, hwTarget(&h, pin))
	cancel()
	now := time.Now()
	// Ошибки опроса раньше были видны только плашкой на странице устройства,
	// в журнале панели — пусто: причину «данные не обновляются» искали
	// вслепую (1.0.248). Успех пишем, только если опрос был медленным —
	// иначе спам по каждому узлу каждые несколько минут.
	if err != nil {
		log.Printf("Оборудование: %s (%s): опрос не удался за %.1f с: %s", h.Name, hwAddr(&h), time.Since(t0).Seconds(), err.Error())
	} else if d := time.Since(t0); d > 15*time.Second {
		log.Printf("Оборудование: %s (%s): опрос успешен, но медленный — %.1f с", h.Name, hwAddr(&h), d.Seconds())
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st := a.status[h.ID]
	if st == nil {
		return
	}
	st.hwBusy = false
	st.hwNext = now.Add(time.Duration(hwEvery(&h)) * time.Second)
	cl := a.findClient(c.ID)
	if cl == nil {
		return
	}
	hp := a.findHostIn(cl, h.ID)
	if hp == nil || !hp.HW || hwPinKey(hp) != hwPinKey(&h) {
		return // switched off or changed meanwhile
	}
	msg := ""
	if err != nil {
		msg = err.Error()
		st.hwNext = now.Add(hwRetry(err, hwEvery(&h)))
	}
	if st.hwForce {
		// «Опросить сейчас» нажали, пока этот опрос выполнялся: повторить
		// сразу после него (раньше кнопка в этом случае молча не делала
		// ничего, хотя писала «Опрос запущен»)
		st.hwForce = false
		st.hwNext = time.Time{}
	}
	a.applyHWLocked(cl, hp, res, msg, "", now)
}

// hwWorst is the worst status of the RAID elements (controllers with their
// batteries, arrays, disks).
func hwWorst(x *report.Hardware) string {
	if x == nil {
		return ""
	}
	w := ""
	for _, c := range x.Controllers {
		w = hw.Worse(w, c.Status)
		if c.BatteryStatus != "" {
			w = hw.Worse(w, c.BatteryStatus)
		}
		if c.BatReplace || len(c.WriteThrough) > 0 && c.BatLearn != "идёт" {
			w = hw.Worse(w, "warning")
		}
	}
	for _, v := range x.Volumes {
		w = hw.Worse(w, v.Status)
	}
	for _, d := range x.Disks {
		w = hw.Worse(w, d.Status)
	}
	return w
}

// hwStateText describes the RAID state for people («RAID: деградирован»).
func hwStateText(x *report.Hardware) string {
	if x == nil {
		return ""
	}
	if len(x.Volumes) == 0 && len(x.Disks) == 0 {
		return "RAID: нет данных"
	}
	for _, v := range x.Volumes {
		if v.Status == "critical" {
			return "RAID: деградирован"
		}
	}
	for _, d := range x.Disks {
		if d.Status == "critical" {
			return "RAID: отказ диска"
		}
	}
	for _, v := range x.Volumes {
		if v.Status == "warning" {
			return "RAID: требует внимания"
		}
	}
	for _, d := range x.Disks {
		if d.Status == "warning" {
			return "RAID: диск требует внимания"
		}
	}
	for _, c := range x.Controllers {
		if c.Status == "critical" || c.Status == "warning" {
			return "RAID: проблема контроллера"
		}
		if c.BatteryStatus == "critical" || c.BatteryStatus == "warning" || c.BatReplace {
			return "RAID: батарея кэша"
		}
		if len(c.WriteThrough) > 0 && c.BatLearn != "идёт" {
			return "RAID: кэш записи отключён"
		}
	}
	for _, c := range x.Controllers {
		if c.Blind { // диски без RAID видны, а RAID-контроллер — нет (1.0.275)
			return "RAID: нет данных"
		}
	}
	return "RAID: в норме"
}

// hwReport turns the hardware state into a report of the virtual agent:
// datastores become volumes (free space alerts, the fill forecast).
func hwReport(x *report.Hardware) *report.Report {
	r := &report.Report{Hostname: x.Host, OS: x.Product, CollectedAt: x.CollectedAt, Hardware: x}
	if r.CollectedAt.IsZero() {
		r.CollectedAt = time.Now()
	}
	for _, ds := range x.Datastores {
		if ds.Capacity == 0 {
			continue
		}
		free := ds.Free
		if free > ds.Capacity {
			free = ds.Capacity
		}
		r.Disks = append(r.Disks, report.Disk{Mount: "[" + ds.Name + "]", Label: ds.Name, FS: ds.Type, Total: ds.Capacity, Free: free,
			FreePct: float64(free) * 100 / float64(ds.Capacity)})
	}
	return r
}

// applyHWLocked stores the result of a hardware poll (by this computer or by
// an agent named via) and analyses it.
func (a *App) applyHWLocked(c *Client, h *Host, x *report.Hardware, errMsg, via string, now time.Time) {
	st := a.status[h.ID]
	if st == nil {
		return
	}
	id := hwRecID(c.ID, h.ID)
	rec := a.agents[id]
	info := &HWInfo{OK: x != nil && errMsg == "", Error: errMsg, At: now, Kind: hwKind(h), Via: via}
	if rec != nil {
		info.AgentID = id
		if rec.Report != nil && rec.Report.Hardware != nil {
			info.Product, info.State = rec.Report.Hardware.Product, hwWorst(rec.Report.Hardware)
		}
	}
	if x == nil || errMsg != "" {
		if info.Error == "" {
			info.Error = "нет ответа"
		}
		info.OK = false
		st.HW = info
		if rec != nil {
			rec.PollErr = info.Error
			if strings.Contains(info.Error, "Сбросить сертификат") {
				// a changed certificate may be an interception: tell at once,
				// the polling stops until the administrator decides
				a.raiseLocked(alertSpec{Key: "agent:" + id + ":hwpin", ClientID: c.ID, AgentID: id, Severity: "warning",
					Title:   a.agentTitle(rec) + ": изменился сертификат устройства",
					Message: "Опрос RAID и дисков остановлен: " + info.Error + "."})
			}
		}
		return
	}
	if rec != nil && rec.Report != nil && !x.CollectedAt.IsZero() && !x.CollectedAt.After(rec.Report.CollectedAt) {
		info.At = rec.LastSeen
		st.HW = info
		return // the agent repeats a result already applied
	}
	if rec == nil {
		rec = &AgentRec{ID: id, FirstSeen: now, LastEventTime: now}
		a.agents[id] = rec
		a.logLocked("info", c.ID, "Подключён мониторинг оборудования: "+h.Name,
			fmt.Sprintf("Клиент: %s, %s, адрес %s. %s", c.Name, hw.Kinds[hwKind(h)], hwAddr(h), x.Product))
	}
	key := hwPinKey(h)
	if x.Pin != "" && (rec.HWPin == "" || rec.HWPinKey != key) {
		rec.HWPin, rec.HWPinKey = x.Pin, key
		a.logLocked("info", c.ID, fmt.Sprintf("%s / %s: запомнен сертификат устройства", c.Name, h.Name), x.Pin)
	}
	rec.Source, rec.HostID, rec.ClientID, rec.Via, rec.PollErr = "hardware", h.ID, c.ID, via, ""
	rec.Hostname = h.Name
	if x.Host != "" && !strings.EqualFold(x.Host, h.Name) {
		rec.Hostname = h.Name + " (" + x.Host + ")"
	}
	rec.RemoteAddr = hwAddr(h)
	rec.LastSeen = now
	// заглушки производителя вместо модели и серийника (1.0.285): агенты до
	// 1.0.285 присылают «Super Server» / «0123456789» как есть
	hw.BoardIdentity(x)
	rec.Report = hwReport(x)
	for _, d := range rec.Report.Disks {
		a.history.Add("agent:"+id+":diskused:"+d.Mount, now, float64(d.Total-d.Free)/(1<<30))
	}
	a.resolveLocked("agent:"+id+":offline", fmt.Sprintf("%s / %s: оборудование снова отвечает", c.Name, h.Name), false)
	a.resolveLocked("agent:"+id+":hwpin", "", true)
	a.analyzeLocked(rec, a.data.Settings)
	a.esxiLicenseMergeLocked(c, rec, x, now)
	info.AgentID, info.Product, info.State = id, x.Product, hwWorst(x)
	st.HW = info
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
}

// analyzeHardwareLocked raises the alerts of the RAID, disks and sensors.
func analyzeHardwareLocked(r *report.Report, s Settings, raise func(kind, sev, t, msg string)) {
	x := r.Hardware
	if x == nil {
		return
	}
	src := hw.Kinds[x.Source]
	if src == "" {
		src = x.Source
	}
	where := " (данные: " + src + ")"
	for _, c := range x.Controllers {
		// RAID-контроллер виден, а состояние его дисков — нет (ESXi без
		// CIM-провайдера, 1.0.275): дыра в мониторинге, не отказ — ключ не
		// «raid:», чтобы не уходить пушем как ошибка дисков
		if c.Blind {
			raise("hwblind:"+c.ID, "warning", "диски за RAID-контроллером не контролируются",
				fmt.Sprintf("Контроллер %s: ESXi не сообщает состояние массивов и физических дисков — отказ диска заметят, только когда массив развалится. Что поставить на ESXi, написано в заметке на странице оборудования (раздел инструкции «Диски за RAID через ESXi»). Если диски этого сервера уже контролируются иначе (iDRAC / iLO, SSH) — подтвердите тревогу%s.",
					c.Name, where))
		}
		if c.Status == "critical" || c.Status == "warning" {
			raise(sevKey("raid:ctl", c.Status)+c.ID, c.Status, "проблема RAID-контроллера "+c.Name,
				fmt.Sprintf("Контроллер %s: состояние «%s»%s.", c.Name, stateOf(c.State, c.Status), where))
		}
		learnBad := strings.HasPrefix(c.BatLearn, "ошибка") || c.BatLearn == "таймаут"
		// «Learning» / «Charging» во время плановой калибровки — штатно
		batBad := c.BatteryStatus == "critical" || c.BatteryStatus == "warning" && c.BatLearn != "идёт"
		if batBad || c.BatReplace || learnBad {
			title, why := "батарея кэша RAID-контроллера", ""
			switch {
			case c.BatReplace:
				title, why = "требуется замена батареи кэша RAID", " Контроллер требует заменить батарею (конденсатор) кэша."
			case learnBad:
				title, why = "калибровка батареи кэша RAID не удалась", " Калибровка (learn cycle): "+c.BatLearn+" — батарея, вероятно, не держит заряд."
			}
			raise("raid:bat:"+c.ID, "warning", title,
				fmt.Sprintf("%s (%s): состояние «%s».%s%s Без батареи контроллер отключает кэш записи — диски работают медленнее, при пропадании питания возможна потеря данных из кэша%s.",
					orDef(c.Battery, "Батарея"), c.Name, stateOf("", orDef(c.BatteryStatus, "unknown")), why, batteryDetails(c), where))
		}
		// кэш записи выключен при наличии батареи (во время калибровки это
		// штатно и ненадолго — не тревожим)
		if len(c.WriteThrough) > 0 && c.BatLearn != "идёт" {
			raise("raid:wt:"+c.ID, "warning", "кэш записи RAID отключён (WriteThrough)",
				fmt.Sprintf("Контроллер %s: логические диски %s пишут без кэша (WriteThrough), хотя батарея кэша установлена (%s). Обычно контроллер сам отключает кэш записи, когда батарея разряжена, неисправна или калибруется: запись на массив становится в разы медленнее — базы 1С и SQL, виртуальные машины тормозят. Проверьте батарею кэша; если WriteThrough выбран намеренно — подтвердите тревогу%s.",
					c.Name, strings.Join(c.WriteThrough, ", "), orDef(c.Battery, "батарея"), where))
		}
	}
	for _, v := range x.Volumes {
		switch v.Status {
		case "critical":
			raise("raid:vol:"+v.ID, "critical", "RAID-массив "+v.Name+" деградирован",
				fmt.Sprintf("Логический диск %s %s: «%s». Массив работает без избыточности или отказал — замените неисправный диск и проверьте резервные копии%s.", v.Name, v.RAID, stateOf(v.State, v.Status), where))
		case "warning":
			raise("raid:volw:"+v.ID, "warning", "RAID-массив "+v.Name+" требует внимания",
				fmt.Sprintf("Логический диск %s %s: «%s» (восстановление, проверка или частичная деградация)%s.", v.Name, v.RAID, stateOf(v.State, v.Status), where))
		}
	}
	for _, d := range x.Disks {
		name := d.Name
		if d.Model != "" {
			name += " (" + d.Model + ")"
		}
		switch {
		case d.Status == "critical":
			raise("raid:disk:"+d.ID, "critical", "отказ диска "+d.Name,
				fmt.Sprintf("Физический диск %s: «%s». Замените диск%s.", name, stateOf(d.State, d.Status), where))
		case d.Predicted:
			raise("raid:diskw:"+d.ID, "warning", "диск "+d.Name+" скоро откажет",
				fmt.Sprintf("Физический диск %s сам предсказывает отказ (S.M.A.R.T. / Predictive Failure), состояние «%s». Запланируйте замену%s.", name, stateOf(d.State, d.Status), where))
		case d.Status == "warning":
			raise("raid:diskw:"+d.ID, "warning", "диск "+d.Name+" требует внимания",
				fmt.Sprintf("Физический диск %s: «%s»%s.", name, stateOf(d.State, d.Status), where))
		case d.LifeLeft >= 0 && d.LifeLeft <= 10:
			raise("raid:diskw:"+d.ID, "warning", "ресурс SSD "+d.Name+" исчерпывается",
				fmt.Sprintf("SSD %s: осталось %d%% ресурса записи. Запланируйте замену%s.", name, d.LifeLeft, where))
		}
		if d.TempC >= 60 {
			raise("temp:hw:"+d.ID, "warning", "перегрев диска "+d.Name, fmt.Sprintf("Температура диска %s: %d °C%s.", name, d.TempC, where))
		}
	}
	for _, sn := range x.Sensors {
		if sn.Status != "critical" && sn.Status != "warning" {
			continue
		}
		// потеря резервирования блоков питания — своя тревога (hwhealth.go)
		if isPSURedundancy(sn) {
			msg := fmt.Sprintf("«%s»: %s", sn.Name, map[string]string{"critical": "авария", "warning": "предупреждение"}[sn.Status])
			if sn.Value != "" {
				msg += " (" + sn.Value + ")"
			}
			raise(sevKey("psu:redund", sn.Status)+sn.ID, sn.Status, "потеряно резервирование блоков питания",
				msg+". Сервер работает, но держится на последнем исправном блоке питания (или одной линии питания): следующий отказ — и он выключится. Проверьте индикаторы блоков питания, кабели и обе линии питания / ИБП"+where+".")
			continue
		}
		what := map[string]string{"temperature": "температура", "fan": "вентилятор", "power": "питание", "voltage": "напряжение",
			"memory": "память", "cpu": "процессор"}[sn.Kind]
		if what == "" {
			what = "датчик"
		}
		msg := fmt.Sprintf("Датчик «%s»: %s", sn.Name, map[string]string{"critical": "авария", "warning": "предупреждение"}[sn.Status])
		if sn.Value != "" {
			msg += ", показание " + sn.Value
		}
		raise("hwsensor:"+sn.ID, "warning", "оборудование сервера: "+what+" — "+sn.Name, msg+where+".")
	}
	raiseSEL(x, time.Now(), where, raise) // журнал оборудования iDRAC/iLO (hwtrend.go)
	for _, ds := range x.Datastores {
		if !ds.OK {
			raise("raid:ds:"+ds.Name, "critical", "хранилище "+ds.Name+" недоступно",
				"Хранилище данных VMware «"+ds.Name+"» недоступно хосту: виртуальные машины на нём остановятся или уже не работают"+where+".")
		}
	}
	for _, vm := range x.VMs {
		// зависшие снимки (1.0.179): ESXi сам просит консолидацию — удаление
		// снимка не слилось в основной диск (место кончилось, сбой, репликация)
		if vm.Consolidate {
			raise("consolidate:"+vm.Name, "warning", "ВМ "+vm.Name+": требуется консолидация снимков",
				fmt.Sprintf("Удаление снимка ВМ %s не слилось в основной диск (зависшие снимки): диск ВМ работает через цепочку .vmdk и тормозит, при нехватке места ВМ остановится. Веб-клиент ESXi → ВМ → Snapshots → «Consolidate disks»%s. Если консолидация снова падает — выключите ВМ и повторите.",
					vm.Name, where))
		}
		// порог — общая настройка снимков (hvSnapDays, 1.0.179): была зашита 7 дней
		if sd := hvSnapDays(s); sd < 1000 && !vm.Snapshot.IsZero() && time.Since(vm.Snapshot) > time.Duration(sd)*24*time.Hour {
			days := int(time.Since(vm.Snapshot).Hours() / 24)
			raise("snapshot:"+vm.Name, "warning", "старый снимок ВМ "+vm.Name,
				fmt.Sprintf("Снимку (snapshot) виртуальной машины %s уже %s (создан %s). Снимки растут и заполняют хранилище, замедляют диск ВМ — удалите или объедините их (Consolidate); порог — Настройки → «Hyper-V и ESXi: снимки старше N дней».",
					vm.Name, pluralDays(days), vm.Snapshot.Local().Format("02.01.2006")))
		}
	}
}

// batteryDetails — подробности батареи кэша для текста тревоги.
func batteryDetails(c report.HWController) string {
	var p []string
	if c.BatChargePct > 0 {
		p = append(p, fmt.Sprintf("заряд/ёмкость %d%%", c.BatChargePct))
	}
	if c.BatHealthPct > 0 {
		p = append(p, fmt.Sprintf("полная ёмкость %d%% от новой", c.BatHealthPct))
	}
	if c.BatTempC > 0 {
		p = append(p, fmt.Sprintf("температура %d °C", c.BatTempC))
	}
	if c.BatNextLearn != "" {
		p = append(p, "следующая калибровка "+c.BatNextLearn)
	}
	if len(p) == 0 {
		return ""
	}
	return " Батарея: " + strings.Join(p, ", ") + "."
}

// sevKey: critical and warning states of an element are different alerts —
// «degraded» is resolved when the array starts rebuilding and the warning
// «rebuilding» is raised instead (an alert never lowers its severity).
func sevKey(kind, sev string) string {
	if sev == "warning" {
		return kind + "w:"
	}
	return kind + ":"
}

// stateOf: the state word of the device, or the status in Russian when the
// device only says «Enabled» (Redfish).
func stateOf(state, status string) string {
	if st := strings.TrimSpace(state); st != "" && !strings.EqualFold(st, "enabled") {
		return st
	}
	return map[string]string{"ok": "норма", "warning": "предупреждение", "critical": "авария", "unknown": "неизвестно"}[status]
}

func orDef(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// checkHWOfflineLocked raises «оборудование не отвечает» when there is no
// data for longer than the agent offline limit (at least three periods).
func (a *App) checkHWOfflineLocked(rec *AgentRec, limit time.Duration) {
	c := a.findClient(rec.ClientID)
	if c == nil {
		return
	}
	h := a.findHostIn(c, rec.HostID)
	if h == nil {
		return
	}
	if min := 3 * time.Duration(hwEvery(h)) * time.Second; limit < min {
		limit = min
	}
	if time.Since(rec.LastSeen) <= limit {
		return
	}
	if st := a.status[rec.HostID]; st != nil && (st.State == "down" || st.State == "paused" || st.State == "disabled") {
		return
	}
	why := rec.PollErr
	if why == "" {
		why = "нет данных"
	}
	who := "этого компьютера"
	if rec.Via != "" {
		who = "агента " + rec.Via
	}
	a.raiseLocked(alertSpec{Key: "agent:" + rec.ID + ":offline", ClientID: rec.ClientID, AgentID: rec.ID, Severity: "warning",
		Title: a.agentTitle(rec) + ": нет данных об оборудовании",
		Message: fmt.Sprintf("Последние данные о RAID и дисках: %s (%s назад). Опрос с %s: %s. Состояние дисков сейчас неизвестно.",
			rec.LastSeen.Local().Format("02.01.2006 15:04"), humanDuration(time.Since(rec.LastSeen)), who, trimRunes(why, 300))})
}

// dropHWRecsLocked removes virtual agents of hosts that were deleted or
// whose hardware monitoring was switched off.
func (a *App) dropHWRecsLocked() {
	for id, rec := range a.agents {
		if !rec.isHW() {
			continue
		}
		keep := false
		if c := a.findClient(rec.ClientID); c != nil {
			if h := a.findHostIn(c, rec.HostID); h != nil && h.HW {
				keep = true
			}
		}
		if !keep {
			delete(a.agents, id)
			for _, al := range a.alerts {
				if al.Active && strings.HasPrefix(al.Key, "agent:"+id+":") {
					a.resolveLocked(al.Key, "", true)
				}
			}
			a.history.Delete("agent:" + id + ":")
		}
	}
	for _, c := range a.data.Clients {
		for _, h := range c.Hosts {
			if st := a.status[h.ID]; st != nil && st.HW != nil && !h.HW {
				st.HW = nil
			}
		}
	}
}

// ---------------------------------------------------------------- VM ↔ host

// uuidForms returns the BIOS UUID as is and with the first three fields
// byte-swapped: depending on the SMBIOS version and the tool, Windows and
// vSphere may show the same UUID in either order.
func uuidForms(u string) []string {
	u = strings.ToLower(strings.TrimSpace(u))
	if len(u) != 36 {
		return nil
	}
	h := strings.ReplaceAll(u, "-", "")
	if len(h) != 32 {
		return []string{u}
	}
	sw := func(s string) string {
		b := []byte(s)
		for i, j := 0, len(b)-2; i < j; i, j = i+2, j-2 {
			b[i], b[i+1], b[j], b[j+1] = b[j], b[j+1], b[i], b[i+1]
		}
		return string(b)
	}
	s := sw(h[0:8]) + sw(h[8:12]) + sw(h[12:16]) + h[16:]
	f := func(x string) string { return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:] }
	return []string{f(h), f(s)}
}

// VMHost: the server a virtual machine with Zentrix CSL Agent runs on.
type VMHost struct {
	AgentID string `json:"agentId"` // virtual agent of the host
	Name    string `json:"name"`
	VM      string `json:"vm"`    // VM name on the host
	State   string `json:"state"` // worst RAID status
	Text    string `json:"text"`  // «RAID: деградирован»
}

// vmHostLocked finds the hardware record whose virtual machines include the
// agent's computer (by the BIOS UUID).
func (a *App) vmHostLocked(rec *AgentRec) *VMHost {
	if rec.isVirtual() || rec.Report == nil || rec.Report.HardwareUUID == "" {
		return nil
	}
	forms := uuidForms(rec.Report.HardwareUUID)
	if len(forms) == 0 {
		return nil
	}
	var best *VMHost
	for _, o := range a.agents {
		if !o.isHW() || o.Report == nil || o.Report.Hardware == nil {
			continue
		}
		if rec.ClientID != "" && o.ClientID != rec.ClientID {
			continue
		}
		for _, vm := range o.Report.Hardware.VMs {
			u := strings.ToLower(vm.UUID)
			if u != "" && (u == forms[0] || len(forms) > 1 && u == forms[1]) {
				v := &VMHost{AgentID: o.ID, Name: o.Hostname, VM: vm.Name, State: hwWorst(o.Report.Hardware), Text: hwStateText(o.Report.Hardware)}
				if vm.Host != "" && !strings.Contains(strings.ToLower(o.Hostname), strings.ToLower(vm.Host)) {
					v.Name += " → " + vm.Host // vCenter: the ESXi host of the VM
				}
				if best == nil || vm.Power == "poweredOn" {
					best = v
				}
			}
		}
	}
	return best
}

// vmAgentsLocked maps the VMs of a hardware record to the agents inside them
// (VM name -> agent ID).
func (a *App) vmAgentsLocked(rec *AgentRec) map[string]string {
	out := map[string]string{}
	if !rec.isHW() || rec.Report == nil || rec.Report.Hardware == nil {
		return out
	}
	byUUID := map[string]string{}
	for _, vm := range rec.Report.Hardware.VMs {
		if vm.UUID != "" {
			byUUID[strings.ToLower(vm.UUID)] = vm.Name
		}
	}
	for _, o := range a.agents {
		if o.isVirtual() || o.Report == nil || o.Report.HardwareUUID == "" || (rec.ClientID != "" && o.ClientID != rec.ClientID) {
			continue
		}
		for _, f := range uuidForms(o.Report.HardwareUUID) {
			if name, ok := byUUID[f]; ok {
				out[name] = o.ID
			}
		}
	}
	return out
}

// vmIPsLocked: адрес гостевой ОС каждой ВМ записи оборудования (ВМ ->
// IP, 1.0.303) — по VMware Tools (GuestIP), а без них — у агента
// Zentrix CSL внутри ВМ (первый IPv4 из его отчёта).
func (a *App) vmIPsLocked(rec *AgentRec) map[string]string {
	out := map[string]string{}
	if !rec.isHW() || rec.Report == nil || rec.Report.Hardware == nil {
		return out
	}
	var agents map[string]string
	for _, vm := range rec.Report.Hardware.VMs {
		if vm.Name == "" {
			continue
		}
		if ip := vm.GuestIP; ip != "" {
			out[vm.Name] = ip
			continue
		}
		if agents == nil {
			agents = a.vmAgentsLocked(rec)
		}
		if o := a.agents[agents[vm.Name]]; o != nil && o.Report != nil {
			if ip := guestIPv4(o.Report.IPs); ip != "" {
				out[vm.Name] = ip
			}
		}
	}
	return out
}

// hvVMIP: адрес гостя ВМ Hyper-V — первый IPv4 её сетевых адаптеров (KVP).
func hvVMIP(vm report.VM) string {
	var ips []string
	for _, n := range vm.NICs {
		ips = append(ips, n.IPs...)
	}
	return guestIPv4(ips)
}

// guestIPv4: первый рабочий IPv4 гостя — не loopback и не APIPA/link-local;
// если IPv4 нет — первый адрес вообще.
func guestIPv4(ips []string) string {
	first := ""
	for _, s := range ips {
		s = strings.TrimSpace(s)
		if i := strings.IndexByte(s, '/'); i > 0 {
			s = s[:i]
		}
		ip := net.ParseIP(s)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		if ip.To4() != nil {
			return s
		}
		if first == "" {
			first = s
		}
	}
	return first
}

// ---------------------------------------------------------------- API

// apiHWTest checks the hardware polling of a host from the editor.
func (a *App) apiHWTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host
		ClientID string `json:"clientId"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	h := req.Host
	a.mu.RLock()
	pin := ""
	if h.ID != "" {
		if c, old := a.findHostLocked(h.ID); c != nil && old != nil {
			if h.Password == "" && h.Login == old.Login {
				h.Password = old.Password // the editor does not show the stored password
			}
		}
	}
	a.mu.RUnlock()
	cleanHost(&h)
	h.HW = true
	if h.Conn == "agent" {
		writeErr(w, 400, "этот узел в локальной сети клиента: оборудование опрашивает агент Zentrix CSL клиента (версии 1.0.20 и новее, подключённый по TLS). Сохраните карточку — данные появятся в течение нескольких минут, ошибки — в описании узла")
		return
	}
	if hwAddr(&h) == "" {
		writeErr(w, 400, "укажите адрес узла")
		return
	}
	a.mu.RLock()
	if c, _ := a.findHostLocked(h.ID); c != nil {
		pin = a.hwPinLocked(c, &h)
	}
	a.mu.RUnlock()
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	x, err := hw.Collect(ctx, hwTarget(&h, pin))
	if err != nil {
		writeErr(w, 400, hwAddr(&h)+": "+err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"address": hwAddr(&h), "product": x.Product, "host": x.Host, "model": strings.TrimSpace(x.Vendor + " " + x.Model),
		"controllers": len(x.Controllers), "volumes": len(x.Volumes), "disks": len(x.Disks), "sensors": len(x.Sensors),
		"datastores": len(x.Datastores), "vms": len(x.VMs), "state": hwStateText(x), "notes": x.Notes})
}

// apiHWResetPin forgets the remembered certificate of a hardware record.
func (a *App) apiHWResetPin(w http.ResponseWriter, id string) {
	a.mu.Lock()
	rec := a.agents[id]
	if rec == nil || !rec.isHW() {
		a.mu.Unlock()
		writeErr(w, 404, "сервер не найден")
		return
	}
	old := rec.HWPin
	rec.HWPin, rec.HWPinKey = "", ""
	if st := a.status[rec.HostID]; st != nil {
		st.hwNext = time.Time{}
	}
	if old != "" {
		a.logLocked("warning", rec.ClientID, a.agentTitle(rec)+": сертификат устройства сброшен", "Прежний: "+old)
	}
	a.mu.Unlock()
	a.wake()
	select {
	case a.agentSave <- struct{}{}:
	default:
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// apiHWPollNow: «Опросить сейчас» (запрос владельца, 1.0.247) — опросить
// устройство немедленно, не дожидаясь планового опроса: hwNext сбрасывается
// в ноль, wake() будит планировщик, и цикл сразу ставит runHW. Результат
// попадает в карточку по завершении опроса (таймаут 2 мин, обычно секунды).
// Интервал планового опроса — в редакторе узла, «Опрос раз в, мин» (hwEvery).
func (a *App) apiHWPollNow(w http.ResponseWriter, id string) {
	a.mu.Lock()
	rec := a.agents[id]
	if rec == nil || !rec.isHW() || rec.HostID == "" {
		a.mu.Unlock()
		writeErr(w, 404, "сервер не найден")
		return
	}
	cl := a.findClient(rec.ClientID)
	var host *Host
	if cl != nil {
		host = a.findHostIn(cl, rec.HostID)
	}
	if cl == nil || host == nil {
		a.mu.Unlock()
		writeErr(w, 404, "узел устройства не найден")
		return
	}
	// Узлы «через агента» (Conn == "agent") планировщик панели не опрашивает —
	// hwNext для них никто не читает, и кнопка сброса расписания была пустышкой:
	// данные менялись, только когда агент сам переспрашивал устройство (раз в
	// «Опрос раз в, мин», а после отказа авторизации — раз в 30 минут). Теперь
	// «Опросить сейчас» опрашивает устройство ПАНЕЛЬЮ напрямую — учётные данные
	// узла есть у панели для обоих типов узлов (1.0.250). НО: панель часто
	// стоит вне сети клиента, и её прямой опрос узла «через агента» падает
	// с i/o timeout (esxi.avt.local, 1.0.251). Для таких узлов опрос идёт
	// КОМАНДОЙ АГЕНТУ-опылителю («poll-hw»): агент достучается из сети
	// клиента и пришлёт свежие данные с ближайшим отчётом. Панельный опрос —
	// запасной путь (агент не на связи, правило не доставлено, старый агент).
	busy := false
	via := "panel"
	if st := a.status[host.ID]; st != nil {
		if busy = st.hwBusy; busy && host.Conn != "agent" {
			// опрос уже выполняется: ставим повтор сразу после него —
			// раньше кнопка в этом случае молча не делала ничего
			st.hwForce = true
		} else if !busy && host.Conn != "agent" {
			st.hwBusy = true
			st.hwNext = time.Time{}
		}
	} else if !busy {
		a.status[host.ID] = &HostStatus{State: "unknown", Since: time.Now(), hwBusy: host.Conn != "agent"}
	}
	if !busy && host.Conn == "agent" {
		now := time.Now()
		ag, online := a.probeAgentLocked(cl, host, a.data.Settings, now)
		if ag != nil && online && ag.Report != nil && hwPollViaAgent(ag.Report.AgentVersion) &&
			host.HW && a.data.Settings.AgentTLS && host.Login != "" {
			if _, err := a.queueCommandLocked(ag.ID, "poll-hw", host.ID); err == nil {
				via = "agent"
				log.Printf("Оборудование: %s (%s) — команда poll-hw отправлена агенту %s", host.Name, hwAddr(host), ag.Hostname)
			}
		}
	}
	if !busy && via == "panel" {
		cl, h := cl, *host
		go a.runHW(cl, h) // немедленный опрос, минуя планировщик
	}
	a.mu.Unlock()
	if busy {
		a.wake()
	}
	writeJSON(w, map[string]interface{}{"ok": true, "busy": busy, "via": via})
}

// hwPollViaAgent — агент понимает команду «poll-hw» (1.0.251): dev-сборки и
// всё, что новее.
func hwPollViaAgent(v string) bool {
	return v == "" || v == "dev" || strings.HasPrefix(v, "0.0.0") || !versionLess(v, "1.0.251")
}

// agentKnowsHW: the agent looks for ESXi / iDRAC when scanning (1.0.20+).
func agentKnowsHW(rec *AgentRec) bool {
	v := ""
	if rec != nil && rec.Report != nil {
		v = rec.Report.AgentVersion
	}
	return v == "" || v == "dev" || strings.HasPrefix(v, "0.0.0") || !versionLess(v, "1.0.20")
}

// hwAgentHintLocked explains why a local network host gets no hardware data
// from the client's agent (no TLS, no login, an old agent).
func (a *App) hwAgentHintLocked(h *Host, st *HostStatus, ag *AgentRec, now time.Time, s Settings) {
	if !h.HW {
		return
	}
	msg := ""
	switch {
	case !s.AgentTLS:
		msg = "опрос оборудования через агента требует TLS: включите «Шифрование TLS» в Настройки → «Агенты на серверах клиентов» — пароль устройства передаётся агенту только по защищённому каналу"
	case h.Login == "":
		msg = "укажите логин и пароль устройства в карточке узла"
	case ag != nil && ag.Report != nil && ag.Report.AgentVersion != "" && versionLess(ag.Report.AgentVersion, "1.0.20"):
		msg = "агент " + ag.Hostname + " версии " + ag.Report.AgentVersion + " не умеет опрашивать оборудование — обновите его до 1.0.20 или новее"
	}
	if msg != "" {
		st.HW = &HWInfo{Error: msg, At: now, Kind: hwKind(h), hint: true}
		if ag != nil {
			st.HW.Via = ag.Hostname
		}
	} else if st.HW != nil && st.HW.hint {
		st.HW = nil
	}
}
