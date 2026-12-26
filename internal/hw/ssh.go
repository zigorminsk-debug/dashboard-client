package hw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
	"github.com/zigorminsk-debug/dashboard-client/internal/sshc"
)

// SSH to ESXi (SSH service enabled) or Linux with the RAID utilities of the
// vendor. One detection script finds what is installed, then:
//   - storcli / perccli (LSI MegaRAID, Broadcom, Dell PERC): «/call show all J»
//     and «/call/eall/sall show all J» (JSON);
//   - ssacli / hpssacli / hpacucli (HPE Smart Array): «ctrl all show config»
//     and «ctrl all show status» (text);
//   - Linux software RAID: /proc/mdstat.

const detectScript = `for p in /opt/lsi/storcli/storcli /opt/lsi/storcli64/storcli64 /opt/lsi/perccli/perccli /opt/lsi/perccli64/perccli64 /opt/dell/perccli/perccli /opt/MegaRAID/storcli/storcli64 /opt/MegaRAID/perccli/perccli64 /usr/sbin/storcli /usr/sbin/storcli64 /usr/sbin/perccli /usr/sbin/perccli64 /usr/local/sbin/storcli64; do [ -x "$p" ] && echo "storcli=$p"; done
for p in /opt/smartstorageadmin/ssacli/bin/ssacli /opt/hp/hpssacli/bin/hpssacli /opt/hp/hpacucli/bin/hpacucli /usr/sbin/ssacli /usr/sbin/hpssacli /usr/sbin/hpacucli; do [ -x "$p" ] && echo "ssacli=$p"; done
for n in storcli64 storcli perccli64 perccli ssacli hpssacli; do p=$(command -v $n 2>/dev/null) && echo "path=$p"; done
[ -r /proc/mdstat ] && echo "mdstat=1"
echo "host=$(hostname 2>/dev/null)"
v=$(vmware -v 2>/dev/null) && echo "vmware=$v"
echo "uname=$(uname -sr 2>/dev/null)"`

func collectSSH(ctx context.Context, t Target) (*report.Hardware, error) {
	cl, err := sshc.Dial(ctx, hostPort(t, 22), sshc.Config{User: t.User, Password: t.Password, HostKey: t.Pin, Timeout: t.Timeout})
	if err != nil {
		var hk *sshc.HostKeyError
		if errors.As(err, &hk) {
			return nil, &PinError{Want: hk.Want, Got: hk.Got}
		}
		if err == sshc.AuthError {
			return nil, ErrAuth
		}
		return nil, netErr(err)
	}
	defer cl.Close()
	hw := &report.Hardware{Pin: cl.HostKey}
	run := func(cmd string) (string, error) {
		out, err := cl.Run(ctx, cmd)
		return string(out), err
	}
	out, err := run(detectScript)
	if err != nil && out == "" {
		return nil, fmt.Errorf("не удалось выполнить команду по SSH: %v", err)
	}
	var storcli, ssacli string
	mdstat := false
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "storcli":
			if storcli == "" {
				storcli = v
			}
		case "ssacli":
			if ssacli == "" {
				ssacli = v
			}
		case "path":
			switch b := path.Base(v); {
			case strings.HasPrefix(b, "storcli") || strings.HasPrefix(b, "perccli"):
				if storcli == "" {
					storcli = v
				}
			case strings.Contains(b, "ssacli") || strings.Contains(b, "acucli"):
				if ssacli == "" {
					ssacli = v
				}
			}
		case "mdstat":
			mdstat = true
		case "host":
			hw.Host = v
		case "vmware":
			hw.Product = v
		case "uname":
			if hw.Product == "" {
				hw.Product = v
			}
		}
	}
	found := false
	var errs []string
	if storcli != "" {
		o, err := run(shq(storcli) + " /call show all J")
		if perr := parseStorcli(hw, o); perr != nil {
			errs = append(errs, path.Base(storcli)+": "+firstErr(perr, err))
		} else {
			found = true
			if d, _ := run(shq(storcli) + " /call/eall/sall show all J"); d != "" {
				parseStorcliDrives(hw, d)
			}
			// подробности батареи / конденсатора кэша (1.0.272)
			if strings.Contains(o, `"BBU_Info"`) {
				if b, _ := run(shq(storcli) + " /call/bbu show all J"); b != "" {
					parseStorcliBattery(hw, b)
				}
			}
			if strings.Contains(o, `"Cachevault_Info"`) {
				if b, _ := run(shq(storcli) + " /call/cv show all J"); b != "" {
					parseStorcliBattery(hw, b)
				}
			}
			// фоновые проверки: Patrol Read и Consistency Check (1.0.273)
			if b, _ := run(shq(storcli) + " /call show patrolread J"); b != "" {
				parseStorcliTasks(hw, b)
			}
			if b, _ := run(shq(storcli) + " /call show cc J"); b != "" {
				parseStorcliTasks(hw, b)
			}
		}
		hw.Product = strings.TrimSpace(hw.Product + " · " + path.Base(storcli))
	}
	if ssacli != "" {
		o, err := run(shq(ssacli) + " ctrl all show config")
		st, _ := run(shq(ssacli) + " ctrl all show status")
		if n := parseSsacli(hw, o, st); n == 0 {
			errs = append(errs, path.Base(ssacli)+": "+firstErr(nil, err)+" "+strings.TrimSpace(trimTo(o, 200)))
		} else {
			found = true
		}
		hw.Product = strings.TrimSpace(hw.Product + " · " + path.Base(ssacli))
	}
	if mdstat {
		o, _ := run("cat /proc/mdstat")
		if parseMdstat(hw, o) > 0 {
			found = true
		}
	}
	hw.Product = strings.Trim(hw.Product, " ·")
	if !found {
		if len(errs) > 0 {
			return nil, errors.New("утилита RAID не ответила: " + strings.Join(errs, "; ") + " (нужны права root)")
		}
		return nil, errors.New("на устройстве не найдены storcli, perccli, ssacli и программный RAID Linux. " +
			"Для ESXi установите VIB производителя (Broadcom storcli / Dell perccli / HPE ssacli) или используйте источник «VMware ESXi» либо «iDRAC / iLO»")
	}
	return hw, nil
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func firstErr(a, b error) string {
	switch {
	case a != nil:
		return a.Error()
	case b != nil:
		return b.Error()
	}
	return "нет данных"
}

func trimTo(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// jsonStart cuts the text printed before the JSON (banners of ESXi shells).
func jsonStart(s string) string {
	if i := strings.IndexByte(s, '{'); i > 0 {
		return s[i:]
	}
	return s
}

type storcliOut struct {
	Controllers []struct {
		CommandStatus map[string]interface{}     `json:"Command Status"`
		Response      map[string]json.RawMessage `json:"Response Data"`
	} `json:"Controllers"`
}

func jstr(m map[string]interface{}, k string) string {
	switch v := m[k].(type) {
	case string:
		return strings.TrimSpace(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// parseStorcli reads «storcli /call show all J».
func parseStorcli(hw *report.Hardware, out string) error {
	var so storcliOut
	if err := json.Unmarshal([]byte(jsonStart(out)), &so); err != nil {
		return fmt.Errorf("неожиданный ответ (%s)", strings.TrimSpace(trimTo(out, 120)))
	}
	n := 0
	for _, c := range so.Controllers {
		cno := jstr(c.CommandStatus, "Controller")
		if !strings.EqualFold(jstr(c.CommandStatus, "Status"), "Success") {
			if d := jstr(c.CommandStatus, "Description"); d != "" && !strings.Contains(strings.ToLower(d), "no controller") {
				hw.Notes = append(hw.Notes, "Контроллер "+cno+": "+d)
			}
			continue
		}
		obj := func(k string) map[string]interface{} {
			var m map[string]interface{}
			json.Unmarshal(c.Response[k], &m)
			return m
		}
		list := func(k string) []map[string]interface{} {
			var l []map[string]interface{}
			json.Unmarshal(c.Response[k], &l)
			return l
		}
		basics, ver, status := obj("Basics"), obj("Version"), obj("Status")
		ctl := report.HWController{ID: "c" + cno, Name: "Контроллер " + cno, Model: jstr(basics, "Model"), Firmware: jstr(ver, "Firmware Version")}
		if ctl.Model != "" {
			ctl.Name += " (" + ctl.Model + ")"
		}
		ctl.State = jstr(status, "Controller Status")
		ctl.Status = Status(ctl.State)
		for _, k := range []string{"BBU_Info", "Cachevault_Info"} {
			for _, b := range list(k) {
				ctl.Battery = firstNonEmpty(jstr(b, "Model"), strings.TrimSuffix(k, "_Info"))
				st := jstr(b, "State")
				ctl.BatteryStatus = Status(st)
				if st != "" {
					ctl.Battery += " — " + st
				}
			}
		}
		hw.Controllers = append(hw.Controllers, ctl)
		ci := len(hw.Controllers) - 1
		n++
		for _, v := range list("VD LIST") {
			dgvd := jstr(v, "DG/VD")
			st := jstr(v, "State")
			vol := report.HWVolume{ID: "c" + cno + "-vd" + dgvd, Name: "VD " + dgvd, RAID: strings.ToUpper(jstr(v, "TYPE")),
				Size: parseSize(jstr(v, "Size")), State: storcliState(st), Status: storcliStatus(st)}
			if name := jstr(v, "Name"); name != "" {
				vol.Name += " «" + name + "»"
			}
			// текущая политика кэша (RWBD, NRWTD, AWB…): WT при установленной
			// батарее — контроллер отключил кэш записи (1.0.272)
			if ctl.Battery != "" && strings.Contains(strings.ToUpper(jstr(v, "Cache")), "WT") {
				hw.Controllers[ci].WriteThrough = append(hw.Controllers[ci].WriteThrough, vol.Name)
			}
			hw.Volumes = append(hw.Volumes, vol)
			n++
		}
		for _, p := range list("PD LIST") {
			slot := jstr(p, "EID:Slt")
			st := jstr(p, "State")
			d := report.HWDisk{ID: "c" + cno + "-" + slot, Name: "Диск " + slot, Slot: slot, Model: jstr(p, "Model"),
				Size: parseSize(jstr(p, "Size")), State: storcliState(st), Status: storcliStatus(st), LifeLeft: -1}
			switch strings.ToUpper(jstr(p, "Med")) {
			case "SSD":
				d.Media = "SSD"
			case "HDD":
				d.Media = "HDD"
			}
			if dg := jstr(p, "DG"); dg != "" && dg != "-" {
				d.Name += " (группа " + dg + ")"
			}
			hw.Disks = append(hw.Disks, d)
			n++
		}
	}
	if n == 0 {
		return errors.New("контроллеры не найдены")
	}
	return nil
}

var (
	batPctRe = regexp.MustCompile(`(\d+)\s*%`)
	batNumRe = regexp.MustCompile(`\d+(?:\.\d+)?`)
	batIntRe = regexp.MustCompile(`\d+`)
)

// parseStorcliBattery reads «storcli /call/bbu show all J» and «storcli
// /call/cv show all J» (1.0.272): the answer of every controller is a set of
// tables of Property / Value pairs (BBU_Info, BBU_Firmware_Status,
// BBU_Capacity_Info, BBU_Properties; Cachevault_Info, Firmware_Status,
// GasGaugeStatus, Properties) — the properties are read by name from all
// tables.
func parseStorcliBattery(hw *report.Hardware, out string) {
	var so storcliOut
	if json.Unmarshal([]byte(jsonStart(out)), &so) != nil {
		return
	}
	for _, c := range so.Controllers {
		if !strings.EqualFold(jstr(c.CommandStatus, "Status"), "Success") {
			continue
		}
		var ctl *report.HWController
		for i := range hw.Controllers {
			if hw.Controllers[i].ID == "c"+jstr(c.CommandStatus, "Controller") {
				ctl = &hw.Controllers[i]
			}
		}
		if ctl == nil {
			continue
		}
		props := map[string]string{}
		var temps []string
		for _, raw := range c.Response {
			var l []map[string]interface{}
			if json.Unmarshal(raw, &l) != nil {
				continue
			}
			for _, p := range l {
				k := strings.ToLower(firstNonEmpty(jstr(p, "Property"), jstr(p, "Ctrl_Prop")))
				if k == "" {
					continue
				}
				v := jstr(p, "Value")
				if k == "temperature" {
					temps = append(temps, v) // «29 C» в одной таблице, «Normal» в другой
					continue
				}
				if _, ok := props[k]; !ok {
					props[k] = v
				}
			}
		}
		applyBatteryProps(ctl, props, temps)
	}
}

// parseStorcliTasks reads «storcli /call show patrolread J» and «storcli
// /call show cc J» (1.0.273): «Controller Properties» is a list of
// Ctrl_Prop / Value pairs — «PR Mode», «PR Execution Delay», «PR iterations
// completed», «PR Next Start time», «PR Current State»; «CC Operation Mode»,
// «CC Execution Delay», «CC Next Starttime», «CC Current State», «CC Number
// of iterations».
func parseStorcliTasks(hw *report.Hardware, out string) {
	var so storcliOut
	if json.Unmarshal([]byte(jsonStart(out)), &so) != nil {
		return
	}
	for _, c := range so.Controllers {
		if !strings.EqualFold(jstr(c.CommandStatus, "Status"), "Success") {
			continue
		}
		var ctl *report.HWController
		for i := range hw.Controllers {
			if hw.Controllers[i].ID == "c"+jstr(c.CommandStatus, "Controller") {
				ctl = &hw.Controllers[i]
			}
		}
		if ctl == nil {
			continue
		}
		props := map[string]string{}
		for _, raw := range c.Response {
			var l []map[string]interface{}
			if json.Unmarshal(raw, &l) != nil {
				continue
			}
			for _, p := range l {
				if k := strings.ToLower(firstNonEmpty(jstr(p, "Ctrl_Prop"), jstr(p, "Property"))); k != "" {
					props[k] = jstr(p, "Value")
				}
			}
		}
		applyTaskProps(ctl, props)
	}
}

func applyTaskProps(ctl *report.HWController, props map[string]string) {
	atoi := func(v string) int {
		n, _ := strconv.Atoi(batIntRe.FindString(v))
		return n
	}
	if v, ok := props["pr mode"]; ok {
		ctl.Tasks = true
		ctl.PatrolMode = taskMode(v)
		ctl.PatrolState = props["pr current state"]
		ctl.PatrolIter = atoi(props["pr iterations completed"])
		ctl.PatrolNext = firstNonEmpty(props["pr next start time"], props["pr next starttime"])
		ctl.PatrolDelayH = atoi(props["pr execution delay"])
	}
	if v, ok := props["cc operation mode"]; ok {
		ctl.Tasks = true
		ctl.CCMode = taskMode(v)
		ctl.CCState = props["cc current state"]
		ctl.CCIter = atoi(props["cc number of iterations"])
		ctl.CCNext = firstNonEmpty(props["cc next starttime"], props["cc next start time"])
		ctl.CCDelayH = atoi(props["cc execution delay"])
	}
}

// taskMode: «Disable» / «Disabled» → «Disabled».
func taskMode(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(strings.ToLower(v), "disable") {
		return "Disabled"
	}
	return v
}

func applyBatteryProps(ctl *report.HWController, props map[string]string, temps []string) {
	yes := func(k string) bool { return strings.EqualFold(props[k], "Yes") }
	pct := func(v string) int {
		if m := batPctRe.FindStringSubmatch(v); m != nil {
			n, _ := strconv.Atoi(m[1])
			return n
		}
		return 0
	}
	num := func(v string) float64 {
		f, _ := strconv.ParseFloat(batNumRe.FindString(v), 64)
		return f
	}
	ctl.BatReplace = yes("replacement required") || yes("pack is about to fail & should be replaced") || yes("battery pack missing")
	if v := pct(props["relative state of charge"]); v > 0 {
		ctl.BatChargePct = v
	} else if v := pct(props["capacitance"]); v > 0 {
		ctl.BatChargePct = v
	}
	if full, design := num(props["full charge capacity"]), num(props["design capacity"]); full > 0 && design > 0 && full <= design*1.5 {
		ctl.BatHealthPct = int(full*100/design + 0.5)
	}
	switch ls := props["learn cycle status"]; {
	case yes("learn cycle active"):
		ctl.BatLearn = "идёт"
	case yes("learn cycle timeout"):
		ctl.BatLearn = "таймаут"
	case ls != "" && !strings.EqualFold(ls, "OK"):
		ctl.BatLearn = "ошибка: " + ls
	}
	ctl.BatNextLearn = firstNonEmpty(props["next learn time"], props["nextlearntime"])
	for _, t := range temps {
		if m := tempRe.FindStringSubmatch(t); m != nil {
			ctl.BatTempC, _ = strconv.Atoi(m[1])
		}
	}
}

var storcliStates = map[string]string{
	"optl": "Optimal", "pdgd": "Partially degraded", "dgrd": "Degraded", "ofln": "Offline", "rec": "Recovery",
	"onln": "Online", "offln": "Offline", "ghs": "Global hot spare", "dhs": "Dedicated hot spare", "ugood": "Unconfigured good",
	"ubad": "Unconfigured bad", "rbld": "Rebuilding", "cpybck": "Copyback", "jbod": "JBOD", "msng": "Missing", "failed": "Failed",
	"cac": "CacheCade", "sntze": "Sanitizing", "ugunsp": "Unsupported", "ugshld": "Shielded", "hspshld": "Hot spare shielded", "cfshld": "Shielded",
}

func storcliState(s string) string {
	if v, ok := storcliStates[strings.ToLower(strings.TrimSpace(s))]; ok {
		return v
	}
	return s
}

func storcliStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "cpybck", "rec", "sntze", "ugshld", "hspshld", "cfshld", "pdgd":
		return "warning"
	case "ugunsp":
		return "unknown"
	}
	return Status(s)
}

var storcliDriveKey = regexp.MustCompile(`^Drive /c(\d+)/e(\d+)/s(\d+) (State|Device attributes)$|^Drive /c(\d+)/s(\d+) (State|Device attributes)$`)
var tempRe = regexp.MustCompile(`(\d+)\s*C\b`)

// parseStorcliDrives adds S.M.A.R.T. alerts, predictive failure counts and
// temperatures from «storcli /call/eall/sall show all J».
func parseStorcliDrives(hw *report.Hardware, out string) {
	var so storcliOut
	if json.Unmarshal([]byte(jsonStart(out)), &so) != nil {
		return
	}
	for _, c := range so.Controllers {
		for k, raw := range c.Response {
			var detail map[string]json.RawMessage
			if json.Unmarshal(raw, &detail) != nil {
				continue
			}
			for dk, draw := range detail {
				m := storcliDriveKey.FindStringSubmatch(dk)
				if m == nil {
					continue
				}
				var id, section string
				if m[1] != "" {
					id, section = "c"+m[1]+"-"+m[2]+":"+m[3], m[4]
				} else {
					id, section = "c"+m[5]+"-:"+m[6], m[7]
				}
				var st map[string]interface{}
				if json.Unmarshal(draw, &st) != nil {
					continue
				}
				for i := range hw.Disks {
					d := &hw.Disks[i]
					if d.ID != id && !(m[1] == "" && strings.HasPrefix(d.ID, "c"+m[5]+"-") && strings.HasSuffix(d.ID, ":"+m[6])) {
						continue
					}
					if section == "Device attributes" {
						// серийный номер — ключ истории счётчиков диска
						// (disktrend.go): замена диска в том же слоте — новая история
						if sn := jstr(st, "SN"); sn != "" && d.Serial == "" {
							d.Serial = sn
						}
						continue
					}
					pfcS := jstr(st, "Predictive Failure Count")
					pfc, _ := strconv.Atoi(pfcS)
					mediaS, otherS := jstr(st, "Media Error Count"), jstr(st, "Other Error Count")
					if pfcS != "" || mediaS != "" || otherS != "" {
						d.ErrCounts = true
						d.MediaErrors, _ = strconv.ParseInt(mediaS, 10, 64)
						d.OtherErrors, _ = strconv.ParseInt(otherS, 10, 64)
						d.PredCount = int64(pfc)
					}
					smart := strings.EqualFold(jstr(st, "S.M.A.R.T alert flagged by drive"), "Yes")
					if pfc > 0 || smart {
						d.Predicted = true
						if d.Status == "ok" {
							d.Status = "warning"
						}
						d.State = strings.TrimSpace(d.State + " · предсказан отказ")
					}
					if t := tempRe.FindStringSubmatch(jstr(st, "Drive Temperature")); t != nil {
						d.TempC, _ = strconv.Atoi(t[1])
					}
				}
			}
			_ = k
		}
	}
}

var (
	ssaCtrlRe = regexp.MustCompile(`^(.*?(?:Smart Array|Smart HBA|SR\s|MR\s|HPE|HP ).*?)\s+in Slot\s+(\S+)(.*)$`)
	ssaLDRe   = regexp.MustCompile(`^logicaldrive\s+(\S+)\s+\(([^,]+),\s*(RAID\s*[^,]+),\s*(.+)\)\s*$`)
	ssaPDRe   = regexp.MustCompile(`^physicaldrive\s+(\S+)\s+\((.+)\)\s*$`)
	ssaKVRe   = regexp.MustCompile(`^\s*(Controller Status|Cache Status|Battery/Capacitor Status):\s*(.+)$`)
)

// parseSsacli reads «ssacli ctrl all show config» and «… show status»;
// returns the number of elements.
func parseSsacli(hw *report.Hardware, config, status string) int {
	n := 0
	var cur *report.HWController
	ctrlIdx := map[string]int{}
	for _, raw := range strings.Split(config, "\n") {
		line := strings.TrimSpace(raw)
		if m := ssaCtrlRe.FindStringSubmatch(line); m != nil && !strings.HasPrefix(line, "physicaldrive") && !strings.HasPrefix(line, "logicaldrive") {
			hw.Controllers = append(hw.Controllers, report.HWController{ID: "slot" + m[2], Name: strings.TrimSpace(m[1]) + " (слот " + m[2] + ")",
				Model: strings.TrimSpace(m[1]), Status: "unknown"})
			ctrlIdx[strings.TrimSpace(m[1])+"|"+m[2]] = len(hw.Controllers) - 1
			cur = &hw.Controllers[len(hw.Controllers)-1]
			n++
			continue
		}
		slot := ""
		if cur != nil {
			slot = strings.TrimPrefix(cur.ID, "slot")
		}
		if m := ssaLDRe.FindStringSubmatch(line); m != nil {
			st := strings.TrimSpace(m[4])
			v := report.HWVolume{ID: "slot" + slot + "-ld" + m[1], Name: "Logical drive " + m[1], RAID: strings.ReplaceAll(strings.ToUpper(m[3]), " ", ""),
				Size: parseSize(m[2]), State: st, Status: ssaStatus(st)}
			hw.Volumes = append(hw.Volumes, v)
			n++
			continue
		}
		if m := ssaPDRe.FindStringSubmatch(line); m != nil {
			parts := strings.Split(m[2], ",")
			st := strings.TrimSpace(parts[len(parts)-1])
			d := report.HWDisk{ID: "slot" + slot + "-" + m[1], Name: "Диск " + m[1], Slot: m[1], State: st, Status: ssaStatus(st), LifeLeft: -1}
			for _, p := range parts {
				p = strings.TrimSpace(p)
				switch {
				case strings.HasSuffix(p, "SSD"):
					d.Media = "SSD"
					d.Model = p
				case strings.HasSuffix(p, "HDD"):
					d.Media = "HDD"
					d.Model = p
				case sizeRe.MatchString(p) && d.Size == 0:
					d.Size = parseSize(p)
				}
			}
			d.Predicted = strings.Contains(strings.ToLower(st), "predictive")
			hw.Disks = append(hw.Disks, d)
			n++
		}
	}
	// «show status»: controller, cache and battery
	cur = nil
	for _, raw := range strings.Split(status, "\n") {
		line := strings.TrimSpace(raw)
		if m := ssaCtrlRe.FindStringSubmatch(line); m != nil {
			cur = nil
			if i, ok := ctrlIdx[strings.TrimSpace(m[1])+"|"+m[2]]; ok {
				cur = &hw.Controllers[i]
			} else {
				hw.Controllers = append(hw.Controllers, report.HWController{ID: "slot" + m[2], Name: strings.TrimSpace(m[1]) + " (слот " + m[2] + ")", Status: "unknown"})
				cur = &hw.Controllers[len(hw.Controllers)-1]
				n++
			}
			continue
		}
		if cur == nil {
			continue
		}
		if m := ssaKVRe.FindStringSubmatch(raw); m != nil {
			v := strings.TrimSpace(m[2])
			switch m[1] {
			case "Controller Status":
				cur.State, cur.Status = v, ssaStatus(v)
			case "Cache Status":
				if ssaStatus(v) != "ok" && !strings.Contains(strings.ToLower(v), "not configured") {
					cur.Status = Worse(cur.Status, "warning")
					cur.State = strings.TrimSpace(cur.State + " · кэш: " + v)
				}
			case "Battery/Capacitor Status":
				cur.Battery, cur.BatteryStatus = "Батарея/конденсатор кэша — "+v, ssaStatus(v)
			}
		}
	}
	return n
}

func ssaStatus(s string) string {
	l := strings.ToLower(s)
	switch {
	case l == "ok" || strings.HasPrefix(l, "ok"):
		return "ok"
	case strings.Contains(l, "spare") && !strings.Contains(l, "fail"):
		return "ok"
	case strings.Contains(l, "interim recovery") || strings.Contains(l, "failed") || strings.Contains(l, "not ok"):
		return "critical"
	case strings.Contains(l, "recovering") || strings.Contains(l, "rebuilding") || strings.Contains(l, "predictive") ||
		strings.Contains(l, "transforming") || strings.Contains(l, "charging") || strings.Contains(l, "expanding"):
		return "warning"
	}
	return Status(s)
}

var (
	mdHeadRe  = regexp.MustCompile(`^(md\S+)\s*:\s*(active|inactive)(?:\s*\([^)]*\))?\s*(raid\d+|linear|multipath)?\s*(.*)$`)
	mdBlockRe = regexp.MustCompile(`^\s*(\d+)\s+blocks.*\[(\d+)/(\d+)\]\s*\[([U_]+)\]`)
	mdProgRe  = regexp.MustCompile(`(recovery|resync|reshape|check)\s*=\s*([\d.]+%)`)
	mdDevRe   = regexp.MustCompile(`^([\w\-.]+)\[(\d+)\](\([A-Z]\))?$`)
)

// parseMdstat reads Linux /proc/mdstat; returns the number of arrays.
func parseMdstat(hw *report.Hardware, s string) int {
	n := 0
	lines := strings.Split(s, "\n")
	for i := 0; i < len(lines); i++ {
		m := mdHeadRe.FindStringSubmatch(strings.TrimSpace(lines[i]))
		if m == nil {
			continue
		}
		name := m[1]
		v := report.HWVolume{ID: "md-" + name, Name: name, RAID: strings.ToUpper(m[3]), Status: "ok", State: "Активен"}
		if m[2] == "inactive" {
			v.Status, v.State = "critical", "Не активен"
		}
		for _, dev := range strings.Fields(m[4]) {
			dm := mdDevRe.FindStringSubmatch(dev)
			if dm == nil {
				continue
			}
			d := report.HWDisk{ID: "md-" + name + "-" + dm[1], Name: dm[1] + " (" + name + ")", Slot: dm[2], Status: "ok", State: "В массиве", LifeLeft: -1}
			switch dm[3] {
			case "(F)":
				d.Status, d.State = "critical", "Сбой (F)"
			case "(S)":
				d.State = "Резерв (S)"
			case "(W)":
				d.State = "Write-mostly"
			}
			hw.Disks = append(hw.Disks, d)
		}
		for j := i + 1; j < len(lines) && j <= i+4; j++ {
			if mdHeadRe.MatchString(strings.TrimSpace(lines[j])) {
				break
			}
			if b := mdBlockRe.FindStringSubmatch(lines[j]); b != nil {
				blocks, _ := strconv.ParseUint(b[1], 10, 64)
				v.Size = blocks * 1024
				if b[2] != b[3] || strings.Contains(b[4], "_") {
					v.Status, v.State = "critical", fmt.Sprintf("Деградирован [%s/%s] [%s]", b[3], b[2], b[4])
				}
			}
			if p := mdProgRe.FindStringSubmatch(lines[j]); p != nil {
				word := map[string]string{"recovery": "восстановление", "resync": "синхронизация", "reshape": "перестройка", "check": "проверка"}[p[1]]
				v.State = strings.TrimSpace(v.State + " · " + word + " " + p[2])
				if v.Status == "critical" && p[1] == "recovery" {
					v.Status = "warning" // degraded, the spare is being rebuilt
				} else if v.Status == "ok" && p[1] != "check" {
					v.Status = "warning"
				}
			}
		}
		hw.Volumes = append(hw.Volumes, v)
		n++
	}
	return n
}
