package admin

// Интерактивный отчёт «Журнала трафика» (1.0.167): GET traffic/chart/
// report?client=<id>&days=1|7 — самодостаточный HTML для детального анализа:
// события журнала «Трафик: …» и точки графика (исходящий трафик, внешние
// адреса) за период — поиск, сортировка по клику на заголовок, фильтр по
// важности. По образцу отчёта журнала клиента (eventsreport.go);
// открывается кнопкой «📄 Интерактивный отчёт» на вкладке «График трафика».

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"strings"
	"time"
)

func (a *App) apiTrafficChartReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, 404, "нет")
		return
	}
	q := r.URL.Query()
	clientID := q.Get("client")
	if clientID == "" {
		writeErr(w, 400, "нет клиента")
		return
	}
	days := 1
	if q.Get("days") == "7" {
		days = 7
	}
	now := time.Now()
	evs, pts, from := a.trafficChartData(clientID, days, now)
	a.mu.RLock()
	cn := a.clientName(clientID)
	head := partiesHead(a.partiesLocked(a.findClient(clientID)), "")
	a.mu.RUnlock()
	if cn == "" {
		writeErr(w, 404, "клиент не найден")
		return
	}
	if len(pts) > 5000 { // хвост: самые свежие точки
		pts = pts[len(pts)-5000:]
	}
	nCrit, nWarn := 0, 0
	for _, e := range evs {
		switch e.Severity {
		case "critical":
			nCrit++
		case "warning":
			nWarn++
		}
	}
	maxM := 0.0
	for _, p := range pts {
		if p.Mbps > maxM {
			maxM = p.Mbps
		}
	}
	x := html.EscapeString
	title := "Клиент «" + cn + "» — журнал трафика"
	var b strings.Builder
	fmt.Fprintf(&b, `<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — Zentrix CSL</title><style>
body{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;padding:24px;background:#f5f6f8;color:#1c2430}
h1{font-size:20px;margin:0 0 4px}h2{font-size:16px;margin:22px 0 6px}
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
.foot{color:#8a94a1;font-size:11px;margin-top:24px}
</style></head><body>
%s
<h1>%s</h1>
<div class="sub">период %s — %s · сформирован %s (местное время)</div>
`, x(title), head, x(title), from.Format("02.01 15:04"), now.Format("02.01 15:04"), now.Format("02.01.2006 15:04"))

	fmt.Fprintf(&b, `<div class="sum"><div class="card"><b>%d</b><span>событий журнала</span></div>
<div class="card"><b>%d</b><span>из них предупреждений</span></div>
<div class="card"><b>%d</b><span>критических</span></div>
<div class="card"><b>%d</b><span>точек графика</span></div>
<div class="card"><b>%.2f</b><span>Мбит/с максимум</span></div></div>`,
		len(evs), nWarn, nCrit, len(pts), maxM)

	// --- события журнала ---
	b.WriteString(`<h2>События журнала «Трафик: …»</h2>
<div class="ctl"><input id="q-ev" placeholder="Поиск: адрес, компьютер, процесс…" oninput="flt('ev')">
<select id="s-ev" onchange="sev(this.value)"><option value="">все важности</option>
<option value="critical">критические</option><option value="warning">предупреждения</option>
<option value="info">информационные</option><option value="ok">решённые</option></select></div>`)
	if len(evs) == 0 {
		b.WriteString(`<div class="muted">Записей за период нет — они появляются, когда агент находит новые внешние адреса.</div>`)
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
			fmt.Fprintf(&b, `<tr data-s="%s"><td data-t="%d">%s</td><td><span class="sv sv-%s">%s</span></td><td>%s</td><td class="muted">%s</td></tr>`,
				x(sev), ev.Time.Unix(), x(fmtTimeRep(ev.Time)), x(sev), x(sevLabel(sev)), x(ev.Title), x(ev.Message))
		}
		b.WriteString(`</tbody></table>`)
	}

	// --- точки графика ---
	b.WriteString(`<h2>Точки графика (исходящий трафик и внешние адреса)</h2>
<div class="ctl"><input id="q-pt" placeholder="Поиск по времени и значениям…" oninput="flt('pt')"></div>`)
	if len(pts) == 0 {
		b.WriteString(`<div class="muted">Точек за период нет — история заполняется по мере отчётов агентов.</div>`)
	} else {
		b.WriteString(`<table id="pt"><thead><tr>
<th onclick="srt('pt',0)">Время</th>
<th onclick="srt('pt',1)">Исходящий, Мбит/с</th>
<th onclick="srt('pt',2)">Внешние адреса, шт</th></tr></thead><tbody>`)
		for i := len(pts) - 1; i >= 0; i-- { // свежие сверху
			p := pts[i]
			fmt.Fprintf(&b, `<tr><td data-t="%d">%s</td><td data-n="%s">%.2f</td><td data-n="%d">%d</td></tr>`,
				p.T, x(fmtTimeRep(time.Unix(p.T, 0))), fmt.Sprintf("%.4f", p.Mbps), p.Mbps, int(p.Rips+0.5), int(p.Rips+0.5))
		}
		b.WriteString(`</tbody></table>`)
	}

	b.WriteString(`<div class="foot">Отчёт интерактивный: заголовки таблиц сортируются, поля поиска фильтруют строки, важность — выпадающим списком · события хранятся в журнале клиента</div>
` + string(reportFoot()) + `
<script>
function flt(id){var q=document.getElementById('q-'+id);q=q?q.value.toLowerCase():'';var t=document.getElementById(id);if(!t)return;
Array.prototype.forEach.call(t.tBodies[0].rows,function(r){r.style.display=(!q||r.textContent.toLowerCase().indexOf(q)>=0)&&(id!=='ev'||sevOK(r))?'':'none';});}
function sevOK(r){var v=document.getElementById('s-ev');v=v?v.value:'';return !v||r.dataset.s===v;}
function sev(){var t=document.getElementById('ev');if(!t)return;
Array.prototype.forEach.call(t.tBodies[0].rows,function(r){r.style.display=(sevOK(r)&&fltOK(r))?'':'none';});}
function fltOK(r){var q=document.getElementById('q-ev');q=q?q.value.toLowerCase():'';return !q||r.textContent.toLowerCase().indexOf(q)>=0;}
function srt(id,col){var t=document.getElementById(id);var tb=t.tBodies[0];var asc=t.dataset.k!=String(col);t.dataset.k=col;
var rows=Array.prototype.slice.call(tb.rows);
rows.sort(function(a,b){var x=a.cells[col],y=b.cells[col];var v;
var xn=x.dataset.n!==undefined?x.dataset.n:x.dataset.t,yn=y.dataset.n!==undefined?y.dataset.n:y.dataset.t;
if(xn!==undefined&&yn!==undefined){v=parseFloat(xn)-parseFloat(yn);}else{v=x.textContent.localeCompare(y.textContent,'ru');}
return asc?v:-v;});
rows.forEach(function(r){tb.appendChild(r);});}
</script></body></html>`)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, b.String())
}
