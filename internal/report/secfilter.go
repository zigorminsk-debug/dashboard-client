package report

import "strings"

// SecAdminSID: groups whose new member is critical (full control of the
// server or the domain) — such notifications cannot be hidden by filters.
func SecAdminSID(sid string) bool {
	sid = strings.ToUpper(strings.TrimSpace(sid))
	switch sid {
	case "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-551":
		return true
	}
	for _, rid := range []string{"-512", "-518", "-519", "-520"} {
		if strings.HasPrefix(sid, "S-1-5-21-") && strings.HasSuffix(sid, rid) {
			return true
		}
	}
	return false
}

// FilterFields are the fields of an event a filter pattern is compared with.
func (e SecEvent) FilterFields() []string {
	switch e.Kind {
	case "lockout":
		return []string{e.User, e.Detail}
	case "user-created":
		return []string{e.User, e.By}
	case "group-add":
		return []string{e.User, e.Group, e.By}
	case "log-cleared":
		return []string{e.Detail, e.By}
	case "canary":
		p := e.Detail
		if i := strings.Index(p, ": "); i > 0 {
			p = p[:i] // the path, not the state text
		}
		return []string{p}
	}
	return []string{e.Detail, e.User}
}

// SecEventFilter returns the filter hiding the event (nil = shown).
// A new member of an administrator group is never hidden; the empty group
// SID (old systems) is checked by the name.
func SecEventFilter(filters []SecFilter, e SecEvent) *SecFilter {
	if len(filters) == 0 {
		return nil
	}
	if e.Kind == "group-add" {
		if SecAdminSID(e.SID) {
			return nil
		}
		if e.SID == "" {
			g := strings.ToLower(e.Group)
			for _, w := range []string{"administrators", "администраторы", "domain admins", "enterprise admins", "schema admins"} {
				if strings.HasSuffix(g, w) {
					return nil
				}
			}
		}
	}
	return SecFiltered(filters, e.Kind, e.FilterFields()...)
}

// SecFailFilter: password guessing from one address (address, computer,
// tried accounts).
func SecFailFilter(filters []SecFilter, f SecFail) *SecFilter {
	if len(filters) == 0 {
		return nil
	}
	return SecFiltered(filters, "brute", append([]string{f.IP, f.Workstation}, f.Users...)...)
}

// SecLogonFilter: a remote logon (address, account). A logon after failed
// attempts from the same address is never hidden.
func SecLogonFilter(filters []SecFilter, l SecLogon) *SecFilter {
	if len(filters) == 0 || l.AfterFails > 0 {
		return nil
	}
	return SecFiltered(filters, "logon", l.IP, l.User)
}

// ThreatFilter: a sign of malware found by the agent. Signs of ransomware
// (destroying backups, encrypted files) and credential theft are never
// hidden — like the bait files and the shadow copies.
func ThreatFilter(filters []SecFilter, t ThreatFinding) *SecFilter {
	if len(filters) == 0 || t.Kind == "ransomware" || t.Kind == "credential" {
		return nil
	}
	return SecFiltered(filters, "threat", t.FilterFields()...)
}

// FilterSecReport removes the notifications hidden by filters from r and
// returns how many were removed. Administrators, shadow copies, signs of
// ransomware and the state of the bait files are not touched.
func FilterSecReport(r *SecReport, filters []SecFilter) int {
	if r == nil || len(filters) == 0 {
		return 0
	}
	n := 0
	att := r.Attacks[:0:0]
	for _, f := range r.Attacks {
		if SecFailFilter(filters, f) != nil {
			n++
			continue
		}
		att = append(att, f)
	}
	lg := r.Logons[:0:0]
	for _, l := range r.Logons {
		if SecLogonFilter(filters, l) != nil {
			n++
			continue
		}
		lg = append(lg, l)
	}
	ev := r.Events[:0:0]
	for _, e := range r.Events {
		if SecEventFilter(filters, e) != nil {
			n++
			continue
		}
		ev = append(ev, e)
	}
	th := r.Threats[:0:0]
	for _, t := range r.Threats {
		if ThreatFilter(filters, t) != nil {
			n++
			continue
		}
		th = append(th, t)
	}
	r.Attacks, r.Logons, r.Events, r.Threats = att, lg, ev, th
	r.Filtered += n
	return n
}
