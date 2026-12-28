package admin

// Интерактивный отчёт журнала клиента (1.0.161): GET clients/<id>/events/
// report — самодостаточный HTML со ВСЕМИ событиями клиента (тревоги,
// действия, события трафика): поиск, сортировка по клику на заголовок,
// фильтр по важности. По образцу отчёта «Контроль действий пользователей»
// (useract.go); открывается кнопкой «📄 Интерактивный отчёт» на вкладке
// «Журнал» клиента и показывается прямо в браузере (без скачивания).

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"strings"
	"time"
)

func (a *App) apiClientEventsReport(w http.ResponseWriter, r *http.Request, clientID string) {
	if r.Method != http.MethodGet {
		writeErr(w, 404, "not found")
		return
	}
	a.mu.RLock()
	cn := a.clientName(clientID)
	head := partiesHead(a.partiesLocked(a.findClient(clientID)), "")
	var evs []LogEvent
	if cn != "" {
		for i := len(a.events) - 1; i >= 0; i-- { // свежие сверху
			if a.events[i].ClientID == clientID {
				evs = append(evs, a.events[i])
			}
		}
	}
	a.mu.RUnlock()
	if cn == "" {
		writeErr(w, 404, "клиент не найден")
		return
	}

	nCrit, nWarn, nTraffic := 0, 0, 0
	for _, ev := range evs {
		switch ev.Severity {
		case "critical":
			nCrit++
		case "warning":
			nWarn++
		}
		if strings.Contains(ev.Title, "Трафик") {
			nTraffic++
		}
	}

	var b strings.Builder
	x := html.EscapeString
	now := time.Now()
	title := "Клиент «" + cn + "» — журнал событий"
	fmt.Fprintf(&b, `<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — Zentrix CSL</title><style>
body{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;padding:24px;background:#f5f6f8;color:#1c2430}
h1{font-size:20px;margin:0 0 4px}
.sub{color:#5b6675;font-size:12px;margin-bottom:16px}
.sum{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0 4px}
.card{background:#fff;border:1px solid #e3e6ea;border-radius:10px;padding:12px 16px;min-width:130px}
.card b{font-size:22px;display:block}.card span{color:#5b6675;font-size:12px}
.ctl{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:6px 0 10px}
input,select{padding:7px 10px;border:1px solid #ccd2d9;border-radius:6px;font-size:13px}
input{width:300px;max-width:100%%}
table{border-collapse:collapse;width:100%%;background:#fff;border:1px solid #e3e6ea;border-radius:10px;overflow:hidden}
th,td{padding:7px 10px;border-bottom:1px solid #edf0f2;text-align:left;vertical-align:top;font-size:13px}
th{background:#eef1f4;cursor:pointer;user-select:none;white-space:nowrap}th:hover{background:#e4e9ee}
tr:last-child td{border-bottom:0}.muted{color:#5b6675}
.sv{display:inline-block;border-radius:6px;padding:1px 7px;font-size:12px;white-space:nowrap}
.sv-critical{background:#fdecec;color:#b3261e}.sv-warning{background:#fff6e5;color:#8a5a00}
.sv-info{background:#eaf2fd;color:#1d4f9e}.sv-ok{background:#e9f7ee;color:#1e7a3c}
.tag{display:inline-block;background:#eef1f4;border-radius:6px;padding:1px 7px;font-size:12px}
.foot{color:#8a94a1;font-size:11px;margin-top:24px}
</style></head><body>
%s
<h1>%s</h1>
<div class="sub">сформирован %s (местное время) · событий в журнале: %d</div>
`, x(title), head, x(title), now.Format("02.01.2006 15:04"), len(evs))

	fmt.Fprintf(&b, `<div class="sum"><div class="card"><b>%d</b><span>всего событий</span></div>
<div class="card"><b>%d</b><span>критических</span></div>
<div class="card"><b>%d</b><span>предупреждений</span></div>
<div class="card"><b>%d</b><span>событий трафика</span></div></div>`,
		len(evs), nCrit, nWarn, nTraffic)

	b.WriteString(`<div class="ctl"><input id="q-ev" placeholder="Поиск: событие, адрес, компьютер…" oninput="flt('ev')">
<select id="s-ev" onchange="sev(this.value)"><option value="">все важности</option>
<option value="critical">критические</option><option value="warning">предупреждения</option>
<option value="info">информационные</option><option value="ok">решённые</option></select></div>`)

	if len(evs) == 0 {
		b.WriteString(`<div class="muted">Событий пока нет — журнал заполняется по мере работы мониторинга.</div>`)
	} else {
		b.WriteString(`<table id="ev"><thead><tr>
<th onclick="srt('ev',0)">Время</th>
<th onclick="srt('ev',1)">Важность</th>
<th onclick="srt('ev',2)">Событие</th>
<th onclick="srt('ev',3)">Описание</th></tr></thead><tbody>`)
		for _, ev := range evs {
			sev := ev.Severity
			if sev == "" {
				sev = "info"
			}
			kind := ""
			if strings.Contains(ev.Title, "Трафик") {
				kind = ` <span class="tag">трафик</span>`
			}
			fmt.Fprintf(&b, `<tr data-s="%s"><td data-t="%d">%s</td><td><span class="sv sv-%s">%s</span></td><td>%s%s</td><td class="muted">%s</td></tr>`,
				x(sev), ev.Time.Unix(), x(fmtTimeRep(ev.Time)), x(sev), x(sevLabel(sev)), x(ev.Title), kind, x(ev.Message))
		}
		b.WriteString(`</tbody></table>`)
	}

	b.WriteString(`<div class="foot">Отчёт интерактивный: заголовки таблиц сортируются, поле поиска фильтрует строки, важность — выпадающим списком · события хранятся в журнале клиента</div>
` + string(reportFoot()) + `
<script>
function flt(id){var q=document.getElementById('q-'+id);q=q?q.value.toLowerCase():'';var t=document.getElementById(id);if(!t)return;
Array.prototype.forEach.call(t.tBodies[0].rows,function(r){r.style.display=(!q||r.textContent.toLowerCase().indexOf(q)>=0)&&sevOK(r)?'':'none';});}
function sevOK(r){var v=document.getElementById('s-ev');v=v?v.value:'';return !v||r.dataset.s===v;}
function sev(v){var t=document.getElementById('ev');if(!t)return;
Array.prototype.forEach.call(t.tBodies[0].rows,function(r){r.style.display=(sevOK(r)&&fltOK(r))?'':'none';});}
function fltOK(r){var q=document.getElementById('q-ev');q=q?q.value.toLowerCase():'';return !q||r.textContent.toLowerCase().indexOf(q)>=0;}
function srt(id,col){var t=document.getElementById(id);var tb=t.tBodies[0];var asc=t.dataset.k!=String(col);t.dataset.k=col;
var rows=Array.prototype.slice.call(tb.rows);
rows.sort(function(a,b){var x=a.cells[col],y=b.cells[col];var v;
var xn=x.dataset.n!==undefined?x.dataset.n:x.dataset.t,yn=y.dataset.n!==undefined?y.dataset.n:y.dataset.t;
if(xn!==undefined&&yn!==undefined){v=parseInt(xn,10)-parseInt(yn,10);}else{v=x.textContent.localeCompare(y.textContent,'ru');}
return asc?v:-v;});
rows.forEach(function(r){tb.appendChild(r);});}
</script></body></html>`)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, b.String())
}

// sevLabel — подпись важности на русском (для бейджа в отчёте).
func sevLabel(sev string) string {
	switch sev {
	case "critical":
		return "критическая"
	case "warning":
		return "предупреждение"
	case "ok":
		return "решено"
	default:
		return "информация"
	}
}
