package admin

// Слайд «Контроль локальной сети» (1.0.309): просьба владельца «Незабудь
// включить это в презентацию». Только обезличенные числа по всем
// организациям с включённым контролем: сколько организаций, компьютеров и
// общих папок под наблюдением, сколько событий каждого вида за период
// презентации (ngState.Days — счётчики по дням) и сколько дней журнала
// хранят главные агенты. Имена, адреса, учётные записи и названия папок в
// презентацию не попадают.

import (
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

type prNet struct {
	Orgs    int            `json:"orgs"`    // организаций с включённым контролем
	Servers int            `json:"servers"` // компьютеров, на которых контролируются папки
	Shares  int            `json:"shares"`  // общих папок под контролем
	Kinds   map[string]int `json:"kinds"`   // вид события → сколько за период
	Total   int            `json:"total"`
	Keep    int            `json:"keep"`   // наибольший срок хранения журнала, дней
	Days    int            `json:"days"`   // наибольшая глубина журнала на главных агентах, дней
	Alerts  int            `json:"alerts"` // тревог контроля сети за период
	Top     []anCount      `json:"top"`    // виды по убыванию
}

func (a *App) presentationNetLocked(days int, now time.Time) prNet {
	v := prNet{Kinds: map[string]int{}}
	from := now.AddDate(0, 0, -days).Format("2006-01-02")
	on := map[string]bool{}
	for _, c := range a.data.Clients {
		if !c.NetGuard.on() {
			continue
		}
		on[c.ID] = true
		v.Orgs++
		if k := c.NetGuard.keep(); k > v.Keep {
			v.Keep = k
		}
		for _, l := range c.NetGuard.Shares {
			if len(l) > 0 {
				v.Servers++
				v.Shares += len(l)
			}
		}
		st := a.ng[c.ID]
		if st == nil {
			continue
		}
		if st.Store != nil && st.Store.Days > v.Days {
			v.Days = st.Store.Days
		}
		for d, ks := range st.Days {
			if d < from {
				continue
			}
			for k, n := range ks {
				v.Kinds[k] += n
				v.Total += n
			}
		}
	}
	since := now.AddDate(0, 0, -days)
	for _, al := range a.alerts {
		if strings.HasPrefix(al.Key, "ng:") && on[al.ClientID] && al.Since.After(since) {
			v.Alerts++
		}
	}
	for k, n := range v.Kinds {
		v.Top = append(v.Top, anCount{ID: k, Title: ngKindTitle(k), N: n})
	}
	sort.Slice(v.Top, func(i, j int) bool {
		if v.Top[i].N != v.Top[j].N {
			return v.Top[i].N > v.Top[j].N
		}
		return v.Top[i].ID < v.Top[j].ID
	})
	return v
}

// ngKindTitle — название вида события для людей.
func ngKindTitle(k string) string {
	switch k {
	case report.NGShareAccess:
		return "Доступ к общим папкам"
	case report.NGShareDeny:
		return "Отказы в доступе к папкам"
	case report.NGLogonFail:
		return "Неудачные входы по сети"
	case report.NGLockout:
		return "Блокировки учётных записей"
	case report.NGLogCleared:
		return "Очистки журнала безопасности"
	case report.NGDeviceNew:
		return "Новые устройства в сети"
	case report.NGDeviceMAC:
		return "Подмены адреса (другой MAC)"
	case report.NGShareNew:
		return "Новые общие папки"
	case report.NGShareGone:
		return "Удалённые общие папки"
	}
	return k
}
