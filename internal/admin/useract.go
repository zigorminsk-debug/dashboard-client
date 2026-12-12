package admin

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

// User activity control (1.0.129): repeated denials of access to files and
// folders (Windows Security log, «Audit object access») and the inventory
// of shared folders with the users that have access to them. The agent
// reports batches; the server counts each batch once and keeps 30 days.

const (
	accessKeepFor = 30 * 24 * time.Hour
	accessMax     = 300
)

// AccessSeen: denials of one user to one object, accumulated.
type AccessSeen struct {
	User  string    `json:"user"`
	Path  string    `json:"path"`
	Count int       `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Win   time.Time `json:"win"` // the last counted batch
}

// analyzeUserActLocked: batches of denied attempts are counted once each
// (by the batch time); a fresh share inventory replaces the stored one and
// the differences go to the journal.
func (a *App) analyzeUserActLocked(st *SecState, r *report.SecReport, now time.Time) {
	if len(r.Denies) > 0 {
		if st.Access == nil {
			st.Access = map[string]*AccessSeen{}
		}
		for _, d := range r.Denies {
			if d.Path == "" || d.Count <= 0 {
				continue
			}
			k := strings.ToLower(d.User) + "|" + strings.ToLower(d.Path)
			s := st.Access[k]
			if s == nil {
				for kk, v := range st.Access {
					if now.Sub(v.Last) > accessKeepFor {
						delete(st.Access, kk)
					}
				}
				if len(st.Access) >= accessMax {
					continue
				}
				s = &AccessSeen{User: d.User, Path: d.Path, First: d.First}
				st.Access[k] = s
			}
			if !d.Win.IsZero() && d.Win.Equal(s.Win) {
				continue // the batch is already counted
			}
			if s.Win.IsZero() || d.Win.After(s.Win) {
				s.Count += d.Count
			}
			s.Win = d.Win
			if !d.First.IsZero() && (s.First.IsZero() || d.First.Before(s.First)) {
				s.First = d.First
			}
			if d.Last.After(s.Last) {
				s.Last = d.Last
			}
		}
	}
	if r.SharesAt.IsZero() {
		return
	}
	if !st.SharesAt.IsZero() {
		for _, n := range shareDiff(st.Shares, r.Shares) {
			st.note(now, "info", "share", n)
		}
	}
	st.Shares = append([]report.SecShare(nil), r.Shares...)
	st.SharesAt = now
}

// shareDiff: what changed between two share inventories (journal notes).
func shareDiff(old, cur []report.SecShare) []string {
	om := map[string]report.SecShare{}
	for _, s := range old {
		om[strings.ToLower(s.Name)] = s
	}
	cm := map[string]report.SecShare{}
	for _, s := range cur {
		cm[strings.ToLower(s.Name)] = s
	}
	var out []string
	add := func(text string) {
		if len(out) < 8 {
			out = append(out, text)
		}
	}
	for k, s := range cm {
		o, ok := om[k]
		if !ok {
			add("Общая папка «" + s.Name + "» (" + s.Path + ") появилась: " + shareUsersText(s))
			continue
		}
		if o.Path != s.Path || shareUsersKey(o) != shareUsersKey(s) {
			add("Изменён доступ к общей папке «" + s.Name + "» (" + s.Path + "): " + shareUsersText(s))
		}
	}
	for k, o := range om {
		if _, ok := cm[k]; !ok {
			add("Общая папка «" + o.Name + "» (" + o.Path + ") больше не общая")
		}
	}
	sort.Strings(out)
	return out
}

func shareUsersKey(s report.SecShare) string {
	parts := make([]string, 0, len(s.Users))
	for _, u := range s.Users {
		parts = append(parts, strings.ToLower(u.User)+"|"+u.Right+"|"+fmt.Sprint(u.Deny))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

func shareUsersText(s report.SecShare) string {
	if len(s.Users) == 0 {
		return "доступа у пользователей нет"
	}
	parts := make([]string, 0, len(s.Users))
	for _, u := range s.Users {
		t := u.User + " — " + u.Right
		if u.Deny {
			t += " (запрет)"
		}
		parts = append(parts, t)
	}
	return "доступ: " + strings.Join(parts, ", ")
}

// --- views for the card and the report ---------------------------------

type denyView struct {
	Client   string    `json:"client"`
	ClientID string    `json:"clientId"`
	Agent    string    `json:"agent"`
	Host     string    `json:"host"`
	User     string    `json:"user"`
	Path     string    `json:"path"`
	Count    int       `json:"count"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
}

type shareView struct {
	Client   string                `json:"client"`
	ClientID string                `json:"clientId"`
	Agent    string                `json:"agent"`
	Host     string                `json:"host"`
	Name     string                `json:"name"`
	Path     string                `json:"path"`
	Users    []report.SecShareUser `json:"users,omitempty"`
	At       time.Time             `json:"at"`
}

type userActData struct {
	At       time.Time   `json:"at"`
	Denies   []denyView  `json:"denies"`
	Shares   []shareView `json:"shares"`
	AuditOff []string    `json:"auditOff,omitempty"` // hosts without the object-access audit
}

// userActLocked: the user-activity data of the agents (a.mu held);
// clientID != "" — только данные этого клиента (страница «Клиенты» и
// HTML-отчёт ?client=, 1.0.130).
func (a *App) userActLocked(clientID string) userActData {
	d := userActData{At: time.Now().UTC()}
	for _, rec := range a.agents {
		if rec.Sec == nil || (clientID != "" && rec.ClientID != clientID) {
			continue
		}
		cn := a.clientName(rec.ClientID)
		for _, x := range rec.Sec.Access {
			d.Denies = append(d.Denies, denyView{
				Client: cn, ClientID: rec.ClientID, Agent: rec.ID, Host: rec.Hostname,
				User: x.User, Path: x.Path, Count: x.Count, First: x.First, Last: x.Last,
			})
		}
		if !rec.Sec.SharesAt.IsZero() {
			for _, s := range rec.Sec.Shares {
				d.Shares = append(d.Shares, shareView{
					Client: cn, ClientID: rec.ClientID, Agent: rec.ID, Host: rec.Hostname,
					Name: s.Name, Path: s.Path, Users: s.Users, At: rec.Sec.SharesAt,
				})
			}
			if rec.Sec.Last != nil && rec.Sec.Last.AccessAudit != nil && !*rec.Sec.Last.AccessAudit {
				d.AuditOff = append(d.AuditOff, cn+" · "+rec.Hostname)
			}
		}
	}
	sort.Slice(d.Denies, func(i, j int) bool {
		if d.Denies[i].Count != d.Denies[j].Count {
			return d.Denies[i].Count > d.Denies[j].Count
		}
		return d.Denies[i].Last.After(d.Denies[j].Last)
	})
	sort.Slice(d.Shares, func(i, j int) bool {
		if d.Shares[i].Client != d.Shares[j].Client {
			return d.Shares[i].Client < d.Shares[j].Client
		}
		if d.Shares[i].Host != d.Shares[j].Host {
			return d.Shares[i].Host < d.Shares[j].Host
		}
		return d.Shares[i].Name < d.Shares[j].Name
	})
	return d
}

// apiSecurityUsers: GET security/users — the card data.
func (a *App) apiSecurityUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, 404, "not found")
		return
	}
	a.mu.RLock()
	d := a.userActLocked("")
	a.mu.RUnlock()
	writeJSON(w, d)
}

// apiSecurityUsersReport: GET security/users/report — a self-contained
// interactive HTML report (search + sortable tables) offered as a download.
func (a *App) apiSecurityUsersReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, 404, "not found")
		return
	}
	// ?client=<id> — только этот клиент (кнопка «HTML-отчёт» на странице
	// клиента, 1.0.130); неизвестный id — 404.
	clientID := r.URL.Query().Get("client")
	a.mu.RLock()
	d := a.userActLocked(clientID)
	cn := ""
	if clientID != "" {
		cn = a.clientName(clientID)
	}
	a.mu.RUnlock()
	if clientID != "" && cn == "" {
		writeErr(w, 404, "клиент не найден")
		return
	}
	title := "Контроль действий пользователей"
	if cn != "" {
		title = "Клиент «" + cn + "» — контроль действий пользователей"
	}

	var b strings.Builder
	e := html.EscapeString
	now := time.Now()
	fmt.Fprintf(&b, `<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — NetMonitor</title><style>
body{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;padding:24px;background:#f5f6f8;color:#1c2430}
h1{font-size:20px;margin:0 0 4px}h2{font-size:16px;margin:26px 0 8px}
.sub{color:#5b6675;font-size:12px;margin-bottom:16px}
.sum{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0 4px}
.card{background:#fff;border:1px solid #e3e6ea;border-radius:10px;padding:12px 16px;min-width:150px}
.card b{font-size:22px;display:block}.card span{color:#5b6675;font-size:12px}
.warn{background:#fff6e5;border:1px solid #f0d9a8;border-radius:8px;padding:10px 14px;margin:10px 0;font-size:13px}
input{padding:7px 10px;border:1px solid #ccd2d9;border-radius:8px;width:280px;max-width:100%%;margin:6px 0 10px}
table{border-collapse:collapse;width:100%%;background:#fff;border:1px solid #e3e6ea;border-radius:10px;overflow:hidden}
th,td{padding:7px 10px;border-bottom:1px solid #edf0f2;text-align:left;vertical-align:top;font-size:13px}
th{background:#eef1f4;cursor:pointer;user-select:none;white-space:nowrap}th:hover{background:#e4e9ee}
tr:last-child td{border-bottom:0}.mono{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px}
.muted{color:#5b6675}.deny{color:#b3261e}.tag{display:inline-block;background:#eef1f4;border-radius:6px;padding:1px 7px;font-size:12px;margin:1px 3px 1px 0}
.foot{color:#8a94a1;font-size:11px;margin-top:24px}
</style></head><body>
<h1>%s</h1>
<div class="sub">NetMonitor · сформирован %s (местное время)</div>
`, e(title), e(title), e(now.Format("02.01.2006 15:04")))

	// summary
	fmt.Fprintf(&b, `<div class="sum"><div class="card"><b>%d</b><span>объектов с отказами в доступе</span></div>
<div class="card"><b>%d</b><span>общих папок в инвентаре</span></div>
<div class="card"><b>%d</b><span>серверов с данными</span></div></div>`,
		len(d.Denies), len(d.Shares), len(d.Shares)+len(d.Denies))
	if len(d.AuditOff) > 0 {
		fmt.Fprintf(&b, `<div class="warn">⚠ На этих серверах аудит доступа к файлам, похоже, выключен — отказы в доступе не записываются: %s.<br>
Включите: редактирование групповой политики → Конфигурация компьютера → Конфигурация Windows → Безопасность Windows → Локальные политики → Параметры аудита → Аудит доступа к файлам → «Успех и отказ» (или auditpol /set /subcategory:"File System" /success:enable /failure:enable).</div>`,
			e(strings.Join(d.AuditOff, ", ")))
	}

	// denies
	fmt.Fprintf(&b, `<h2>Повторные отказы в доступе к файлам и папкам</h2>`)
	if len(d.Denies) == 0 {
		b.WriteString(`<div class="muted">Пока не зафиксировано: агенты не присылали отказов в доступе (или аудит выключен).</div>`)
	} else {
		fmt.Fprintf(&b, `<input id="q-dt" placeholder="Поиск: пользователь, файл, сервер…" oninput="flt('dt')">
<table id="dt"><thead><tr>
<th onclick="srt('dt',0)">Сервер</th><th onclick="srt('dt',1)">Пользователь</th>
<th onclick="srt('dt',2)">Файл или папка</th><th onclick="srt('dt',3)">Попыток</th>
<th onclick="srt('dt',4)">Первая</th><th onclick="srt('dt',5)">Последняя</th></tr></thead><tbody>`)
		for _, x := range d.Denies {
			fmt.Fprintf(&b, `<tr><td>%s<div class="muted">%s</div></td><td>%s</td><td class="mono">%s</td>
<td data-n="%d"><b>%d</b></td><td data-t="%d">%s</td><td data-t="%d">%s</td></tr>`,
				e(x.Host), e(x.Client), e(x.User), e(x.Path),
				x.Count, x.Count,
				x.First.Unix(), e(fmtTimeRep(x.First)), x.Last.Unix(), e(fmtTimeRep(x.Last)))
		}
		b.WriteString(`</tbody></table>`)
	}

	// shares
	fmt.Fprintf(&b, `<h2>Сетевые диски (общие папки) и пользователи с доступом</h2>`)
	if len(d.Shares) == 0 {
		b.WriteString(`<div class="muted">Инвентарь пуст: агенты Windows ещё не присылали список общих папок.</div>`)
	} else {
		fmt.Fprintf(&b, `<input id="q-st" placeholder="Поиск: шара, папка, пользователь, сервер…" oninput="flt('st')">
<table id="st"><thead><tr>
<th onclick="srt('st',0)">Сервер</th><th onclick="srt('st',1)">Шара</th>
<th onclick="srt('st',2)">Папка</th><th onclick="srt('st',3)">Пользователи с доступом</th>
<th onclick="srt('st',4)">Обновлено</th></tr></thead><tbody>`)
		for _, x := range d.Shares {
			var us strings.Builder
			if len(x.Users) == 0 {
				us.WriteString(`<span class="muted">нет пользователей</span>`)
			}
			for _, u := range x.Users {
				cls := "tag"
				txt := u.User + " — " + u.Right
				if u.Deny {
					cls = "tag deny"
					txt += " (запрет)"
				}
				us.WriteString(`<span class="` + cls + `">` + e(txt) + `</span>`)
			}
			fmt.Fprintf(&b, `<tr><td>%s<div class="muted">%s</div></td><td><b>%s</b></td><td class="mono">%s</td><td>%s</td><td>%s</td></tr>`,
				e(x.Host), e(x.Client), e(x.Name), e(x.Path), us.String(), e(fmtTimeRep(x.At)))
		}
		b.WriteString(`</tbody></table>`)
	}

	b.WriteString(`<div class="foot">NetMonitor · отчёт интерактивный: заголовки таблиц сортируются, поле поиска фильтрует строки · данные накапливаются 30 дней</div>
<script>
function flt(id){var q=document.getElementById('q-'+id);q=q?q.value.toLowerCase():'';var t=document.getElementById(id);if(!t)return;
Array.prototype.forEach.call(t.tBodies[0].rows,function(r){r.style.display=!q||r.textContent.toLowerCase().indexOf(q)>=0?'':'none';});}
function srt(id,col){var t=document.getElementById(id);var tb=t.tBodies[0];var asc=t.dataset.k!=String(col);t.dataset.k=col;
var rows=Array.prototype.slice.call(tb.rows);
rows.sort(function(a,b){var x=a.cells[col],y=b.cells[col];var v;
var xn=x.dataset.n!==undefined?x.dataset.n:x.dataset.t,yn=y.dataset.n!==undefined?y.dataset.n:y.dataset.t;
if(xn!==undefined&&yn!==undefined){v=parseInt(xn,10)-parseInt(yn,10);}else{v=x.textContent.localeCompare(y.textContent,'ru');}
return asc?v:-v;});
rows.forEach(function(r){tb.appendChild(r);});}
</script></body></html>`)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="netmonitor-user-activity-`+now.Format("20060102")+`.html"`)
	_, _ = io.WriteString(w, b.String())
}

// fmtTimeRep: a stable timestamp for the report cells.
func fmtTimeRep(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.In(time.Local).Format("02.01.2006 15:04")
}
