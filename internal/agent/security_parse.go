package agent

import (
	"strconv"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// parseSecurity turns the output of psSecurity into a report. It is
// platform independent so that it can be tested anywhere.
func parseSecurity(out string, now time.Time) (*report.SecReport, []string) {
	r := &report.SecReport{At: now.UTC(), Shadows: -1}
	var shares []string
	audSet, audAny := "", false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		f := strings.Split(line, "\t")
		if len(f) < 1 || f[0] == "" {
			continue
		}
		kv := map[string]string{}
		for _, p := range f[1:] {
			if i := strings.IndexByte(p, '='); i > 0 {
				kv[p[:i]] = strings.TrimSpace(p[i+1:])
			}
		}
		pt := func(k string) time.Time {
			t, _ := time.Parse(time.RFC3339Nano, kv[k])
			return t.UTC()
		}
		switch f[0] {
		case "AUD":
			audSet, audAny = kv["set"], inum(kv["any"]) > 0
		case "FAILT":
			r.FailedTotal = int(inum(kv["total"]))
			if kv["capped"] == "1" {
				r.Errors = append(r.Errors, "неудачных входов за час больше 3000 — подсчитаны последние 3000")
			}
		case "FAIL":
			a := report.SecFail{IP: kv["ip"], Workstation: kv["ws"], Count: int(inum(kv["n"])), First: pt("first"), Last: pt("last")}
			for _, u := range strings.Split(kv["users"], "|") {
				if u = strings.TrimSpace(u); u != "" {
					a.Users = append(a.Users, u)
				}
			}
			for _, t := range strings.Split(kv["types"], ",") {
				if n := int(inum(t)); n > 0 {
					a.Types = append(a.Types, n)
				}
			}
			if a.Count > 0 {
				r.Attacks = append(r.Attacks, a)
			}
		case "LOGON":
			r.Logons = append(r.Logons, report.SecLogon{Time: pt("last"), User: kv["user"], IP: kv["ip"], Type: int(inum(kv["type"])), Count: int(inum(kv["n"]))})
		case "SEV":
			r.Events = append(r.Events, report.SecEvent{Time: pt("t"), Kind: kv["kind"], ID: int(inum(kv["id"])), User: kv["user"],
				Group: kv["group"], SID: kv["sid"], By: kv["by"], Detail: kv["detail"], Sev: int(inum(kv["sev"]))})
		case "ADM":
			if kv["name"] != "" {
				r.Admins = append(r.Admins, report.SecMember{Group: kv["group"], Name: kv["name"]})
			}
		case "ADMOK":
			r.AdminsOK = kv["ok"] == "1"
		case "SHADOW":
			if v, ok := kv["n"]; ok && v != "" {
				r.Shadows = int(inum(v))
			}
			if v, ok := kv["old"]; ok && v != "" && r.Shadows >= 0 {
				r.ShadowAges, r.ShadowsOld, r.ShadowNewest = true, int(inum(v)), inum(kv["newest"])
			}
		case "RDP":
			r.RDP = &report.SecRDP{Enabled: kv["deny"] == "0", Port: int(inum(kv["port"])), NLA: kv["nla"] == "1"}
			if r.RDP.Port == 0 {
				r.RDP.Port = 3389
			}
		case "DENYE":
			if rec := inum(kv["rec"]); rec > 0 {
				r.DenyRaw = append(r.DenyRaw, report.SecDenyRaw{Rec: rec, T: pt("t"), User: kv["user"], Obj: kv["obj"]})
			}
		case "DENYAUD":
			yes := inum(kv["any"]) > 0
			r.AccessAudit = &yes
		case "SHR":
			if p := kv["path"]; p != "" {
				s := report.SecShare{Name: kv["name"], Path: p}
				for _, u := range strings.Split(kv["users"], "|") {
					u = strings.TrimSpace(u)
					if u == "" {
						continue
					}
					user, right := u, ""
					if i := strings.LastIndex(u, ":"); i >= 0 {
						user, right = u[:i], u[i+1:]
					}
					su := report.SecShareUser{User: user}
					if parts := strings.SplitN(right, "/", 2); len(parts) == 2 {
						su.Right = parts[0]
						su.Deny = strings.Contains(strings.ToLower(parts[1]), "deny")
					} else {
						su.Right = right
					}
					s.Users = append(s.Users, su)
				}
				r.Shares = append(r.Shares, s)
			}
		case "SHRAT":
			r.SharesAt = pt("t")
		case "SHARE":
			if p := kv["path"]; p != "" {
				shares = append(shares, p)
			}
		case "ERR":
			r.Errors = append(r.Errors, kv["msg"])
		}
	}
	r.LogonAudit = auditFailures(audSet, audAny)
	// the time of failures before a successful logon from the same address
	byIP := map[string]report.SecFail{}
	for _, a := range r.Attacks {
		if a.IP != "" {
			byIP[a.IP] = a
		}
	}
	for i, l := range r.Logons {
		if a, ok := byIP[l.IP]; ok && l.IP != "" && l.Time.After(a.First) {
			r.Logons[i].AfterFails = a.Count
		}
	}
	return r, shares
}

// auditFailures interprets the auditing setting of the "Logon" subcategory
// (the text is localized); nil = unknown.
func auditFailures(set string, any bool) *bool {
	s := strings.ToLower(set)
	yes, no := true, false
	for _, w := range []string{"failure", "сбой", "отказ", "неуспех", "échec", "fehler"} {
		if strings.Contains(s, w) {
			return &yes
		}
	}
	for _, w := range []string{"no auditing", "нет аудита", "success", "успех", "аудит не"} {
		if strings.Contains(s, w) {
			return &no
		}
	}
	if any {
		return &yes
	}
	return nil
}

func num(s string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(strings.Replace(s, ",", ".", 1)), 64)
	return f
}
func inum(s string) int64 { return int64(num(s)) }
