package admin

import (
	"fmt"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Hyper-V: the agent on a Hyper-V host reports its virtual machines
// (report.HyperV, agents 1.0.13+). Alerts, keys agent:<id>:vm:<VMID>:…
//   - state: a VM that was running is off, saved or paused (critical);
//     any "…Critical" state (Hyper-V lost access to the VM files) — critical;
//   - hb: a running VM does not answer the heartbeat (hung guest) — warning;
//   - repl: replication health Critical — warning;
//   - snap: a checkpoint older than HVSnapDays — warning (the .avhdx grows);
//   - disk: a virtual disk file is missing — critical;
//   - agent:<id>:hv: no Hyper-V data (vmms stopped, PowerShell error).
// A VM becomes "expected running" (AgentRec.VMExpect) when it is seen
// running; «Выключена намеренно» (POST /api/agents/<id>/vm-off) forgets it.

const hvSnapDefault = 7

func hvSnapDays(s Settings) int {
	if s.HVSnapDays <= 0 {
		return hvSnapDefault
	}
	return s.HVSnapDays
}

// vmStateRu translates Hyper-V states.
func vmStateRu(st string) string {
	crit := strings.HasSuffix(st, "Critical")
	base := strings.TrimSuffix(st, "Critical")
	m := map[string]string{"Running": "работает", "Off": "выключена", "Saved": "сохранена", "Paused": "приостановлена",
		"Starting": "запускается", "Stopping": "выключается", "Saving": "сохраняется", "Pausing": "приостанавливается",
		"Resuming": "возобновляется", "FastSaved": "сохранена", "FastSaving": "сохраняется", "Reset": "перезагружается",
		"Hibernated": "в гибернации", "ComponentServicing": "обслуживание", "Other": "неизвестно"}
	ru, ok := m[base]
	if !ok {
		ru = base
	}
	if crit {
		ru += ", нет доступа к файлам"
	}
	return ru
}

// vmDown: the VM is not working (for a VM that was running).
func vmDown(st string) bool {
	switch strings.TrimSuffix(st, "Critical") {
	case "Off", "Saved", "Paused", "FastSaved", "Hibernated":
		return true
	}
	return false
}

// vmTransitional: starting, stopping … — keep the current alert as is.
func vmTransitional(st string) bool {
	switch strings.TrimSuffix(st, "Critical") {
	case "Starting", "Stopping", "Saving", "Pausing", "Resuming", "FastSaving", "Reset", "ComponentServicing":
		return true
	}
	return false
}

func hbBad(hb string) bool {
	switch hb {
	case "LostCommunication", "NoContact", "Error":
		return true
	}
	return false
}

func (a *App) analyzeHyperVLocked(rec *AgentRec, s Settings, prefix, title string, raise func(kind, sev, t, msg string), keep map[string]bool, now time.Time) {
	hv := rec.Report.HyperV
	if hv == nil {
		return
	}
	keepActive := func(p string) {
		for _, al := range a.alerts {
			if al.Active && strings.HasPrefix(al.Key, p) {
				keep[al.Key] = true
			}
		}
	}
	if hv.Error != "" && len(hv.VMs) == 0 {
		raise("hv", "warning", "нет данных о виртуальных машинах Hyper-V", hv.Error+". Состояние ВМ неизвестно; прежние тревоги по ВМ сохранены.")
		keepActive(prefix + "vm:")
		return
	}
	if rec.VMExpect == nil {
		rec.VMExpect = map[string]string{}
	}
	seen := map[string]bool{}
	snapDays := hvSnapDays(s)
	for _, vm := range hv.VMs {
		seen[vm.ID] = true
		k := "vm:" + vm.ID + ":"
		name := "ВМ «" + vm.Name + "»"
		_, expected := rec.VMExpect[vm.ID]
		if vm.State == "Running" {
			rec.VMExpect[vm.ID] = vm.Name
		}
		status := ""
		if vm.Status != "" {
			status = " Hyper-V сообщает: «" + vm.Status + "»."
		}
		switch {
		case strings.HasSuffix(vm.State, "Critical"):
			raise(k+"state", "critical", name+": нет доступа к файлам ВМ",
				fmt.Sprintf("Состояние: %s.%s Hyper-V не может обратиться к файлам виртуальной машины: диск или общая папка с ВМ недоступны, отключены или переполнены. Проверьте диски хоста.", vmStateRu(vm.State), status))
		case expected && strings.TrimSuffix(vm.State, "Critical") == "Paused":
			raise(k+"state", "critical", name+" приостановлена",
				"Виртуальная машина работала, а теперь приостановлена (Paused)."+status+" Чаще всего Hyper-V ставит ВМ на паузу, когда кончается место на диске хоста — освободите место и возобновите ВМ. Если приостановили намеренно — «Выключена намеренно» на странице агента.")
		case expected && vmDown(vm.State):
			raise(k+"state", "critical", name+" "+vmStateRu(vm.State),
				"Виртуальная машина работала, а теперь "+vmStateRu(vm.State)+"."+status+" Пользователи этой ВМ не могут работать. Если ВМ выключили намеренно — нажмите «Выключена намеренно» на странице агента, и тревога закроется.")
		case vmTransitional(vm.State):
			keepActive(prefix + k + "state")
		}
		if vm.State == "Running" && vm.UptimeSec > 600 {
			switch {
			case hbBad(vm.Heartbeat):
				raise(k+"hb", "warning", name+" не отвечает",
					fmt.Sprintf("ВМ работает %s, но гостевая система не отвечает на сигнал Heartbeat (%s): Windows внутри ВМ могла зависнуть, или не работают службы интеграции. Подключитесь к консоли ВМ в диспетчере Hyper-V.", humanDuration(time.Duration(vm.UptimeSec)*time.Second), vm.Heartbeat))
			case vm.Heartbeat == "ApplicationCritical":
				raise(k+"hb", "warning", name+": сбой приложения в ВМ", "Службы интеграции сообщают о критическом состоянии приложения внутри ВМ (ApplicationCritical).")
			}
		}
		if vm.ReplHealth == "Critical" {
			last := "никогда"
			if !vm.ReplLast.IsZero() {
				last = fmtTime(vm.ReplLast)
			}
			raise(k+"repl", "warning", name+": ошибка репликации",
				fmt.Sprintf("Репликация Hyper-V в критическом состоянии (%s), последняя успешная: %s. Копия ВМ на резервном сервере устаревает — проверьте «Репликация» в диспетчере Hyper-V.", vm.ReplState, last))
		}
		if snapDays < 1000 {
			var old *report.VMSnapshot
			for i := range vm.Snapshots {
				sn := &vm.Snapshots[i]
				if sn.Type == "Replica" || sn.Created.IsZero() {
					continue
				}
				if now.Sub(sn.Created) > time.Duration(snapDays)*24*time.Hour && (old == nil || sn.Created.Before(old.Created)) {
					old = sn
				}
			}
			if old != nil {
				raise(k+"snap", "warning", name+": старая контрольная точка",
					fmt.Sprintf("Контрольная точка «%s» создана %s (%s назад). Пока она есть, все изменения пишутся в файл .avhdx, он растёт и замедляет диск, а при нехватке места ВМ остановится. Удалите ненужные контрольные точки в диспетчере Hyper-V (порог — Настройки → «Резервные копии, службы…», строка Hyper-V).",
						old.Name, fmtTime(old.Created), pluralDays(int(now.Sub(old.Created).Hours()/24))))
			}
		}
		var missing []string
		for _, d := range vm.Disks {
			if d.Missing {
				missing = append(missing, d.Path)
			}
		}
		if len(missing) > 0 {
			raise(k+"disk", "critical", name+": не найден файл диска",
				"Файлы виртуальных дисков не найдены: "+strings.Join(missing, ", ")+". ВМ не запустится — файл удалён, перемещён или диск хоста отключён.")
		}
	}
	// deleted or moved VMs
	var gone []string
	for id, name := range rec.VMExpect {
		if !seen[id] {
			delete(rec.VMExpect, id)
			gone = append(gone, name)
		}
	}
	if len(gone) > 0 && !hv.Basic {
		sort.Strings(gone)
		a.logLocked("warning", rec.ClientID, title+": виртуальные машины больше не найдены на хосте", "Удалены или перенесены на другой хост: "+strings.Join(gone, ", "))
	}
}

// apiVMOff: «Выключена намеренно» — the VM is not expected to run any more.
func (a *App) apiVMOff(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		VM string `json:"vm"`
	}
	if err := readJSON(r, &req); err != nil || req.VM == "" {
		writeErr(w, 400, "не указана ВМ")
		return
	}
	a.mu.Lock()
	rec := a.agents[id]
	if rec == nil {
		a.mu.Unlock()
		writeErr(w, 404, "агент не найден")
		return
	}
	vm := strings.ToUpper(req.VM)
	name := rec.VMExpect[vm]
	delete(rec.VMExpect, vm)
	a.resolveLocked("agent:"+id+":vm:"+vm+":state", "Выключена намеренно", true)
	if name != "" {
		a.logLocked("info", rec.ClientID, a.agentTitle(rec)+": ВМ «"+name+"» выключена намеренно", "Тревога о выключении закрыта; ВМ снова будет отслеживаться, когда её запустят.")
	}
	a.mu.Unlock()
	a.requestAgentSave()
	writeJSON(w, map[string]bool{"ok": true})
}

// vmSummary is a short line for Telegram and the summary.
func vmSummary(hv *report.HyperV) (total, running int) {
	if hv == nil {
		return
	}
	for _, vm := range hv.VMs {
		total++
		if vm.State == "Running" {
			running++
		}
	}
	return
}

// vmsText answers /vms in Telegram: without a client — the problem VMs of
// all Hyper-V hosts, with a client name — every VM of that client.
func (a *App) vmsText(q string) string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	var only map[string]bool
	if strings.TrimSpace(q) != "" {
		cs := a.matchClients(q)
		if len(cs) == 0 {
			return "Клиент не найден"
		}
		only = map[string]bool{}
		for _, c := range cs {
			only[c.ID] = true
		}
	}
	type host struct {
		client, name string
		rec          *AgentRec
	}
	var hosts []host
	for _, rec := range a.agents {
		if rec.Report == nil || rec.Report.HyperV == nil || (only != nil && !only[rec.ClientID]) {
			continue
		}
		cn := "не назначен"
		if c := a.findClient(rec.ClientID); c != nil {
			cn = c.Name
		}
		hosts = append(hosts, host{cn, rec.Hostname, rec})
	}
	if len(hosts) == 0 {
		return "🖥 Хостов Hyper-V с агентом Zentrix CSL 1.0.13+ нет"
	}
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].client != hosts[j].client {
			return hosts[i].client < hosts[j].client
		}
		return hosts[i].name < hosts[j].name
	})
	snapDays := hvSnapDays(a.data.Settings)
	var b strings.Builder
	b.WriteString("🖥 <b>Виртуальные машины Hyper-V</b>")
	quiet := 0
	for _, h := range hosts {
		hv := h.rec.Report.HyperV
		total, up := vmSummary(hv)
		fmt.Fprintf(&b, "\n\n<b>%s / %s</b>: работают %d из %d", html.EscapeString(h.client), html.EscapeString(h.name), up, total)
		if hv.Error != "" {
			fmt.Fprintf(&b, "\n⚠ %s", html.EscapeString(hv.Error))
		}
		for _, vm := range hv.VMs {
			_, exp := h.rec.VMExpect[vm.ID]
			icon, note := "🟢", ""
			switch {
			case strings.HasSuffix(vm.State, "Critical"):
				icon, note = "🔴", vmStateRu(vm.State)
			case vm.State != "Running" && exp:
				icon, note = "🔴", vmStateRu(vm.State)
			case vm.State != "Running":
				icon, note = "⚪", vmStateRu(vm.State)
			case vm.UptimeSec > 600 && hbBad(vm.Heartbeat):
				icon, note = "🟡", "не отвечает"
			case vm.ReplHealth == "Critical":
				icon, note = "🟡", "ошибка репликации"
			}
			if icon == "🟢" && snapDays < 1000 {
				for _, sn := range vm.Snapshots {
					if sn.Type != "Replica" && !sn.Created.IsZero() && time.Since(sn.Created) > time.Duration(snapDays)*24*time.Hour {
						icon, note = "🟡", "старая контрольная точка"
						break
					}
				}
			}
			if only == nil && (icon == "🟢" || icon == "⚪") {
				quiet++
				continue
			}
			line := "\n" + icon + " " + html.EscapeString(vm.Name)
			if note != "" {
				line += " — " + note
			} else if vm.UptimeSec > 0 {
				line += fmt.Sprintf(" — %s, ЦП %.0f%%, ОЗУ %s", humanDuration(time.Duration(vm.UptimeSec)*time.Second), vm.CPU, gb(vm.MemAssign))
			}
			b.WriteString(line)
		}
	}
	if only == nil {
		if quiet > 0 {
			fmt.Fprintf(&b, "\n\nОстальные ВМ (%d) в порядке или выключены и не отслеживаются. Все ВМ клиента: /vms название", quiet)
		}
	}
	return b.String()
}
