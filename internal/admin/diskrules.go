package admin

import (
	"fmt"
	"math"
	"net/http"
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// Own free-space thresholds of one volume (1.0.41): a disk of a server or a
// VMware datastore («[SSD]») may get its own thresholds in per cent or in
// gigabytes, or be not watched at all («off»: no free-space and fill
// forecast alerts for it; snapshots, RAID and the other volumes stay
// watched). Without a rule the general thresholds of the settings apply
// (Settings.DiskWarnPct / DiskCritPct). Stored in AgentRec.DiskRules by the
// mount («C:», «[SSD]»).

// DiskRule: the thresholds of one volume.
type DiskRule struct {
	Mode string  `json:"mode"`           // "pct", "gb" or "off"
	Warn float64 `json:"warn,omitempty"` // warning below (per cent / GB); 0 = no warning
	Crit float64 `json:"crit,omitempty"` // critical below; 0 = no critical
}

const diskRulesMax = 64

// diskRuleOf returns the rule of a volume (nil = the general thresholds).
func diskRuleOf(rec *AgentRec, mount string) *DiskRule {
	if rec == nil || rec.DiskRules == nil {
		return nil
	}
	if r, ok := rec.DiskRules[mount]; ok {
		return &r
	}
	return nil
}

// diskOff: the volume is not watched.
func diskOff(rec *AgentRec, mount string) bool {
	r := diskRuleOf(rec, mount)
	return r != nil && r.Mode == "off"
}

// diskNum: 50 → "50", 2.5 → "2.5".
func diskNum(v float64) string {
	if v == math.Trunc(v) {
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%g", v)
}

// diskRuleText describes a rule for people.
func diskRuleText(r *DiskRule) string {
	if r == nil {
		return ""
	}
	unit := "%"
	if r.Mode == "gb" {
		unit = " ГБ"
	}
	switch {
	case r.Mode == "off":
		return "не следить за местом"
	case r.Warn > 0 && r.Crit > 0:
		return fmt.Sprintf("предупреждение — свободно меньше %s%s, сбой — меньше %s%s", diskNum(r.Warn), unit, diskNum(r.Crit), unit)
	case r.Crit > 0:
		return fmt.Sprintf("сбой — свободно меньше %s%s", diskNum(r.Crit), unit)
	case r.Warn > 0:
		return fmt.Sprintf("предупреждение — свободно меньше %s%s", diskNum(r.Warn), unit)
	}
	return "без тревог о месте"
}

// diskLevel: "critical", "warning" or "" for the free space of a volume
// with its own rule or the general thresholds.
func diskLevel(d report.Disk, r *DiskRule, s Settings) string {
	if d.Total == 0 {
		return ""
	}
	if r != nil && r.Mode == "off" {
		return ""
	}
	if r != nil && r.Mode == "gb" {
		free := float64(d.Free) / (1 << 30)
		switch {
		case r.Crit > 0 && free < r.Crit:
			return "critical"
		case r.Warn > 0 && free < r.Warn:
			return "warning"
		}
		return ""
	}
	warn, crit := s.DiskWarnPct, s.DiskCritPct
	if r != nil && r.Mode == "pct" {
		warn, crit = r.Warn, r.Crit
	}
	switch {
	case crit > 0 && d.FreePct < crit:
		return "critical"
	case warn > 0 && d.FreePct < warn:
		return "warning"
	}
	return ""
}

// cleanDiskRule validates a rule from the page.
func cleanDiskRule(r DiskRule) (DiskRule, error) {
	r.Mode = strings.TrimSpace(r.Mode)
	switch r.Mode {
	case "off":
		return DiskRule{Mode: "off"}, nil
	case "pct":
		if r.Warn < 0 || r.Crit < 0 || r.Warn >= 100 || r.Crit >= 100 {
			return r, fmt.Errorf("порог в процентах — от 0 до 99")
		}
	case "gb":
		if r.Warn < 0 || r.Crit < 0 || r.Warn > 1e6 || r.Crit > 1e6 {
			return r, fmt.Errorf("порог в гигабайтах — от 0 до 1000000")
		}
	default:
		return r, fmt.Errorf("неизвестный режим порога")
	}
	if math.IsNaN(r.Warn) || math.IsNaN(r.Crit) {
		return r, fmt.Errorf("неверное число")
	}
	if r.Warn > 0 && r.Crit > 0 && r.Warn < r.Crit {
		return r, fmt.Errorf("порог предупреждения должен быть больше порога сбоя (предупреждение приходит раньше)")
	}
	return r, nil
}

// apiAgentDiskRule: POST agents/<id>/disk-rule {mount, mode, warn, crit};
// mode "" (or "default") returns the volume to the general thresholds.
func (a *App) apiAgentDiskRule(w http.ResponseWriter, r *http.Request, id string) {
	var req struct {
		Mount string  `json:"mount"`
		Mode  string  `json:"mode"`
		Warn  float64 `json:"warn"`
		Crit  float64 `json:"crit"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	rec := a.agents[id]
	if rec == nil || rec.Source == "zabbix" || rec.Report == nil {
		a.mu.Unlock()
		writeErr(w, 404, "агент не найден")
		return
	}
	known := false
	for _, d := range rec.Report.Disks {
		known = known || d.Mount == req.Mount
	}
	if !known && diskRuleOf(rec, req.Mount) == nil {
		a.mu.Unlock()
		writeErr(w, 400, "такого диска нет в последнем отчёте")
		return
	}
	title := a.agentTitle(rec)
	msg := ""
	if req.Mode == "" || req.Mode == "default" {
		delete(rec.DiskRules, req.Mount)
		msg = "общие пороги из настроек"
	} else {
		rule, err := cleanDiskRule(DiskRule{Mode: req.Mode, Warn: req.Warn, Crit: req.Crit})
		if err != nil {
			a.mu.Unlock()
			writeErr(w, 400, err.Error())
			return
		}
		if rec.DiskRules == nil {
			rec.DiskRules = map[string]DiskRule{}
		}
		if _, ok := rec.DiskRules[req.Mount]; !ok && len(rec.DiskRules) >= diskRulesMax {
			a.mu.Unlock()
			writeErr(w, 400, "слишком много дисков со своими порогами")
			return
		}
		rec.DiskRules[req.Mount] = rule
		msg = diskRuleText(&rule)
	}
	if len(rec.DiskRules) == 0 {
		rec.DiskRules = nil
	}
	a.logLocked("info", rec.ClientID, title+": пороги места на "+req.Mount, msg)
	// the alerts follow the new thresholds at once; an active alert is not
	// lowered by raiseLocked (warning ↔ critical flapping), so one of another
	// level is closed quietly first
	key := "agent:" + rec.ID + ":disk:" + req.Mount
	lvl := ""
	for _, d := range rec.Report.Disks {
		if d.Mount == req.Mount {
			lvl = diskLevel(d, diskRuleOf(rec, req.Mount), a.data.Settings)
		}
	}
	for _, al := range a.alerts {
		if al.Active && al.Key == key && al.Severity != lvl {
			a.resolveLocked(key, "Изменены пороги места", true)
			break
		}
	}
	if diskOff(rec, req.Mount) {
		a.resolveLocked("agent:"+rec.ID+":forecast:"+req.Mount, "Не следить за местом", true)
	}
	a.analyzeLocked(rec, a.data.Settings)
	a.mu.Unlock()
	a.requestAgentSave()
	writeJSON(w, map[string]interface{}{"ok": true, "rule": msg})
}
