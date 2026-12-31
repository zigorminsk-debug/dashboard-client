// Интерактивный отчёт по угрозам (1.0.305): /api/security/report.
// Данные — JSON в <script type="application/json" id="nm-sr-data"> (secreport.go).
// Перекрёстные фильтры: щелчок по клиенту, категории, дню, серверу, ячейке
// «день недели × час» или адресу сужает все остальные графики и таблицу;
// сам график свой фильтр не применяет, а подсвечивает выбранное.
(function () {
  'use strict';
  var el = document.getElementById('nm-sr-data');
  var root = document.getElementById('sr-root');
  if (!el || !root) return;
  var D;
  try { D = JSON.parse(el.textContent); } catch (e) { root.textContent = 'Нет данных отчёта'; return; }

  function h(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function fmtN(n) { return Number(n || 0).toLocaleString('ru-RU'); }
  function pct(a, b) { return b ? Math.round(a * 100 / b) : 0; }
  function mins(m) {
    if (m == null || m < 0) return '—';
    if (m < 1) return '< 1 мин';
    if (m < 60) return Math.round(m) + ' мин';
    if (m < 48 * 60) return (Math.round(m / 6) / 10).toLocaleString('ru-RU') + ' ч';
    return Math.round(m / 1440) + ' дн';
  }
  function median(v) {
    if (!v.length) return -1;
    var s = v.slice().sort(function (a, b) { return a - b; }), m = s.length >> 1;
    return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
  }
  function pad(n) { return (n < 10 ? '0' : '') + n; }
  var MON = ['янв', 'фев', 'мар', 'апр', 'мая', 'июн', 'июл', 'авг', 'сен', 'окт', 'ноя', 'дек'];
  var WD = ['Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс'];
  function dayKey(d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); }
  function fmtDT(d) { return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.' + d.getFullYear() + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()); }

  // --- подготовка ---
  var CAT = {}, catOrder = [];
  (D.cats || []).forEach(function (c, i) { CAT[c.id] = c; catOrder.push(c.id); c.i = i; });
  var CL = {};
  (D.clients || []).forEach(function (c) { CL[c.id] = c; });
  var ev = (D.events || []).map(function (e) {
    var t = new Date(e.t);
    var wd = (t.getDay() + 6) % 7;
    return { t: t, end: e.e ? new Date(e.e) : null, ack: e.a, c: e.c, h: e.h || '—', s: e.s, k: CAT[e.k] ? e.k : 'other', ti: e.ti || '', src: e.src,
      day: dayKey(t), wd: wd, hr: t.getHours(), cn: (CL[e.c] || {}).name || '—' };
  });
  var att = D.attackers || [];
  var from = new Date(D.from), to = new Date(D.to);
  var hasI = ev.some(function (e) { return e.src === 'i'; });
  var hasJ = ev.some(function (e) { return e.src === 'j'; });

  // интервалы временной шкалы
  var unit = D.days <= 62 ? 'day' : D.days <= 200 ? 'week' : 'month';
  function bucketStart(d) {
    var x = new Date(d.getFullYear(), d.getMonth(), d.getDate());
    if (unit === 'week') x.setDate(x.getDate() - ((x.getDay() + 6) % 7));
    if (unit === 'month') x.setDate(1);
    return x;
  }
  var buckets = [];
  (function () {
    var x = bucketStart(from);
    while (x <= to) {
      var nx = new Date(x);
      if (unit === 'day') nx.setDate(nx.getDate() + 1); else if (unit === 'week') nx.setDate(nx.getDate() + 7); else nx.setMonth(nx.getMonth() + 1);
      var lab = unit === 'month' ? MON[x.getMonth()] + ' ' + String(x.getFullYear()).slice(2) : pad(x.getDate()) + '.' + pad(x.getMonth() + 1);
      buckets.push({ key: dayKey(x), from: x, to: nx, label: lab });
      x = nx;
    }
  })();
  function bucketOf(d) { return dayKey(bucketStart(d)); }
  ev.forEach(function (e) { e.b = bucketOf(e.t); });

  // --- фильтры ---
  var F = { client: D.client || '', cat: '', b: '', host: '', cell: '', sev: '', src: hasI ? 'i' : (hasJ ? 'j' : 'i'), q: '', ip: '' };
  var sortBy = { col: 't', asc: false }, limit = 100;
  function pass(e, skip) {
    if (F.src !== 'all' && e.src !== F.src) return false;
    if (F.client && skip !== 'client' && e.c !== F.client) return false;
    if (F.cat && skip !== 'cat' && e.k !== F.cat) return false;
    if (F.b && skip !== 'b' && e.b !== F.b) return false;
    if (F.host && skip !== 'host' && e.h + '|' + e.c !== F.host) return false;
    if (F.cell && skip !== 'cell' && e.wd + ':' + e.hr !== F.cell) return false;
    if (F.sev && skip !== 'sev' && e.s !== F.sev) return false;
    if (F.q && skip !== 'q') {
      var q = F.q.toLowerCase();
      if ((e.ti + ' ' + e.h + ' ' + e.cn + ' ' + (CAT[e.k] || {}).title).toLowerCase().indexOf(q) < 0) return false;
    }
    return true;
  }
  function sel(skip) { return ev.filter(function (e) { return pass(e, skip); }); }

  // --- подсказка ---
  var tip = document.createElement('div');
  tip.className = 'sr-tip';
  document.body.appendChild(tip);
  function showTip(html, x, y) {
    tip.innerHTML = html; tip.classList.add('on');
    var w = tip.offsetWidth, hh = tip.offsetHeight;
    var left = x + 16, top = y + 14;
    if (left + w > window.innerWidth - 10) left = x - w - 16;
    if (top + hh > window.innerHeight - 10) top = y - hh - 14;
    tip.style.left = left + 'px'; tip.style.top = top + 'px';
  }
  function hideTip() { tip.classList.remove('on'); }
  document.addEventListener('mousemove', function (e) {
    var t = e.target.closest && e.target.closest('[data-tip]');
    if (t) showTip(t.getAttribute('data-tip'), e.clientX, e.clientY); else hideTip();
  });

  // --- каркас ---
  root.innerHTML =
    '<div class="sr-filters" id="sr-f"></div>' +
    '<div class="sr-grid">' +
    card('w8', 'Динамика', 'События по ' + (unit === 'day' ? 'дням' : unit === 'week' ? 'неделям' : 'месяцам'), 'Цвет — категория угрозы. Щелчок по столбцу — только этот период.', 'sr-tl') +
    card('w4', 'Структура', 'Категории угроз', 'Щелчок по сектору или строке — только эта категория.', 'sr-cat') +
    card('w6', 'Клиенты', 'Где угроз больше всего', 'Красным — из них критичных. Щелчок — только этот клиент.', 'sr-cl') +
    card('w6', 'Серверы', 'Самые атакуемые серверы', 'Щелчок — события только этого сервера.', 'sr-hs') +
    card('w7', 'Время', 'Когда происходят события', 'День недели × час (время вашего компьютера). Ночь и выходные — время без администратора.', 'sr-heat') +
    card('w5', 'Реакция', 'Скорость реакции на тревоги', 'От начала тревоги до подтверждения дежурным.', 'sr-rx') +
    card('w12', 'Подбор паролей', 'Атакующие адреса', 'Публичные адреса, подбиравшие пароли к серверам (как в чёрном списке для MikroTik). Страна — из кэша, если определялась.', 'sr-at') +
    card('w12', 'Журнал', 'События', '', 'sr-ev') +
    '</div>';
  function card(w, k, title, hint, id) {
    return '<section class="sr-card ' + w + ' sr-fade"><div class="sr-head"><div class="grow"><div class="k">' + h(k) + '</div><h2>' + h(title) + '</h2>' +
      (hint ? '<div class="hint">' + h(hint) + '</div>' : '') + '</div><div id="' + id + '-x"></div></div><div id="' + id + '"></div></section>';
  }
  function $(id) { return document.getElementById(id); }

  // --- KPI (шапка) ---
  function kpis() {
    var l = sel();
    var crit = 0, clients = {}, hosts = {}, acks = [], night = 0;
    l.forEach(function (e) {
      if (e.s === 'critical') crit++;
      clients[e.c] = 1; hosts[e.h + '|' + e.c] = 1;
      if (e.src === 'i' && e.ack >= 0) acks.push(e.ack);
      if (e.hr < 8 || e.hr >= 20 || e.wd >= 5) night++;
    });
    var atk = att.filter(function (a) { return !F.client || a.clients.indexOf(F.client) >= 0; });
    var items = [
      [fmtN(l.length), F.src === 'j' ? 'событий журнала' : F.src === 'all' ? 'событий всего' : 'тревог безопасности', '#2ee8a5', ''],
      [fmtN(crit), 'критичных', '#ff4d5e', l.length ? pct(crit, l.length) + '% от всех' : ''],
      [fmtN(Object.keys(clients).length), 'клиентов затронуто', '#7b5cff', 'из ' + fmtN((D.clients || []).length)],
      [fmtN(Object.keys(hosts).length), 'серверов', '#3aa0ff', ''],
      [fmtN(atk.length), 'атакующих адресов', '#ffb020', atk.length ? 'пик ' + fmtN(Math.max.apply(null, atk.map(function (a) { return a.peak; }))) + ' попыток/ч' : ''],
      [fmtN(D.active || 0), 'активно сейчас', D.active ? '#ff4d5e' : '#22c38e', D.active ? 'требуют внимания' : 'всё спокойно'],
      [mins(median(acks)), 'медиана реакции', '#1fc7d4', acks.length ? 'по ' + fmtN(acks.length) + ' тревогам' : 'нет подтверждений'],
      [l.length ? pct(night, l.length) + '%' : '—', 'ночью и в выходные', '#c86bff', 'вне 8:00–20:00 будней'],
    ];
    $('sr-kpis').innerHTML = items.map(function (x) {
      return '<div class="sr-kpi sr-fade" style="--c:' + x[2] + '"><b>' + h(x[0]).replace(/ (мин|ч|сут)$/, ' <i>$1</i>') + '</b><span>' + h(x[1]) + '</span>' + (x[3] ? '<small>' + h(x[3]) + '</small>' : '') + '</div>';
    }).join('');
  }

  // --- строка фильтров ---
  function filters() {
    var chips = [];
    function chip(key, label) { chips.push('<span class="sr-chip">' + h(label) + '<button data-unf="' + key + '" title="Снять фильтр">×</button></span>'); }
    if (F.client) chip('client', 'Клиент: ' + ((CL[F.client] || {}).name || F.client));
    if (F.cat) chip('cat', 'Категория: ' + (CAT[F.cat] || {}).title);
    if (F.b) { var b = buckets.filter(function (x) { return x.key === F.b; })[0]; chip('b', 'Период: ' + (b ? b.label : F.b)); }
    if (F.host) chip('host', 'Сервер: ' + F.host.split('|')[0]);
    if (F.cell) { var p = F.cell.split(':'); chip('cell', WD[+p[0]] + ', ' + pad(+p[1]) + ':00–' + pad(+p[1] + 1) + ':00'); }
    if (F.sev) chip('sev', F.sev === 'critical' ? 'Только критичные' : 'Только важные');
    if (F.ip) chip('ip', 'Адрес: ' + F.ip);
    var src = '<div class="sr-seg sr-src">' +
      [['i', 'Тревоги', hasI], ['j', 'Журнал серверов', hasJ], ['all', 'Всё', hasI && hasJ]].map(function (s) {
        return '<button type="button" data-src="' + s[0] + '" class="' + (F.src === s[0] ? 'on' : '') + '"' + (s[2] || F.src === s[0] ? '' : ' disabled') +
          ' title="' + (s[0] === 'i' ? 'Тревоги безопасности из журнала инцидентов — весь период' : s[0] === 'j' ? 'Записи «важно» и «критично» из журналов безопасности серверов — последние ' + D.journalDays + ' дней' : 'Тревоги и записи журнала вместе (одно событие может попасть дважды)') + '">' + s[1] + '</button>';
      }).join('') + '</div>';
    $('sr-f').innerHTML = (chips.length ? '<span class="lbl">Фильтры</span>' + chips.join('') + '<button class="sr-reset" data-unf="*">сбросить всё</button>' : '<span class="lbl hint-only">Щёлкайте по графикам — отчёт сузится до выбранного</span>') + src;
  }

  // --- временная шкала ---
  var tlAnim = true; // анимировать ли появление столбцов
  var tlH = 260; // высота графика (ед. viewBox) — подгоняется под соседнюю карточку
  function timeline() {
    var l = sel('b');
    var by = {}, max = 0;
    buckets.forEach(function (b) { by[b.key] = { n: 0, c: {} }; });
    l.forEach(function (e) { var x = by[e.b]; if (!x) return; x.n++; x.c[e.k] = (x.c[e.k] || 0) + 1; });
    buckets.forEach(function (b) { if (by[b.key].n > max) max = by[b.key].n; });
    if (!l.length) { $('sr-tl').innerHTML = '<div class="sr-empty">Событий за период нет — это хорошая новость.</div>'; return; }
    var W = 860, H = tlH, L = 34, B = 26, T = 8, n = buckets.length, gw = (W - L) / n, bw = Math.max(2, Math.min(34, gw * 0.68));
    // «круглый» шаг сетки (1, 2, 5 × 10ⁿ): на оси 2/4/6/8/10, а не 3/5/8
    var step = (function () { var r = Math.max(1, max) / 5, p = Math.pow(10, Math.floor(Math.log10(r))), m = r / p; return Math.max(1, (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p); })();
    var lines = Math.max(1, Math.ceil(Math.max(1, max) / step)), top = step * lines;
    var s = '<svg class="sr-svg" viewBox="0 0 ' + W + ' ' + H + '">';
    for (var g = 0; g <= lines; g++) {
      var y = T + (H - B - T) * (1 - g / lines);
      s += '<line class="gl" x1="' + L + '" x2="' + W + '" y1="' + y + '" y2="' + y + '"/><text class="ax" x="' + (L - 8) + '" y="' + (y + 4) + '" text-anchor="end">' + fmtN(step * g) + '</text>';
    }
    var every = Math.ceil(n / 14);
    buckets.forEach(function (b, i) {
      var x = L + gw * i + (gw - bw) / 2, d = by[b.key], y0 = H - B, parts = '';
      var tipRows = '';
      catOrder.forEach(function (k) {
        var v = d.c[k]; if (!v) return;
        var hh = (H - B - T) * v / top;
        y0 -= hh;
        parts += '<rect x="' + x.toFixed(1) + '" y="' + y0.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(hh - 1, 1).toFixed(1) + '" rx="' + Math.min(3, bw / 4) + '" fill="' + CAT[k].color + '"/>';
        tipRows += '<div><i style="background:' + CAT[k].color + '"></i>' + h(CAT[k].title) + ': <b style="display:inline">' + v + '</b></div>';
      });
      var dim = F.b && F.b !== b.key ? ' dim' : '';
      s += '<g class="hit' + (tlAnim ? ' sr-grow' : '') + dim + '" style="animation-delay:' + (i * 12) + 'ms" data-fb="' + b.key + '" data-tip="' + h('<b>' + h(b.label) + (unit === 'week' ? ' (неделя)' : '') + ' — ' + d.n + '</b>' + tipRows) + '">' +
        '<rect x="' + (L + gw * i) + '" y="' + T + '" width="' + gw + '" height="' + (H - B - T) + '" fill="transparent"/>' + parts + '</g>';
      if (i % every === 0) s += '<text class="ax" x="' + (L + gw * i + gw / 2) + '" y="' + (H - 8) + '" text-anchor="middle">' + h(b.label) + '</text>';
    });
    $('sr-tl').innerHTML = s + '</svg>';
  }

  // --- категории (кольцо) ---
  function cats() {
    var l = sel('cat'), cnt = {}, total = l.length;
    l.forEach(function (e) { cnt[e.k] = (cnt[e.k] || 0) + 1; });
    var items = catOrder.filter(function (k) { return cnt[k]; }).map(function (k) { return { k: k, n: cnt[k] }; }).sort(function (a, b) { return b.n - a.n; });
    if (!total) { $('sr-cat').innerHTML = '<div class="sr-empty">Нет событий</div>'; return; }
    var R = 92, r = 62, cx = 105, cy = 105, a0 = -Math.PI / 2, paths = '';
    items.forEach(function (it) {
      var fr = it.n / total, a1 = a0 + fr * Math.PI * 2;
      if (fr >= 0.9999) a1 = a0 + Math.PI * 2 - 0.0001;
      var lg = a1 - a0 > Math.PI ? 1 : 0, gap = items.length > 1 ? 0.012 : 0;
      var s0 = a0 + gap, s1 = a1 - gap;
      var p = 'M' + (cx + R * Math.cos(s0)) + ' ' + (cy + R * Math.sin(s0)) + 'A' + R + ' ' + R + ' 0 ' + lg + ' 1 ' + (cx + R * Math.cos(s1)) + ' ' + (cy + R * Math.sin(s1)) +
        'L' + (cx + r * Math.cos(s1)) + ' ' + (cy + r * Math.sin(s1)) + 'A' + r + ' ' + r + ' 0 ' + lg + ' 0 ' + (cx + r * Math.cos(s0)) + ' ' + (cy + r * Math.sin(s0)) + 'Z';
      var c = CAT[it.k];
      paths += '<path d="' + p + '" fill="' + c.color + '" class="' + (F.cat && F.cat !== it.k ? 'dim' : '') + '" data-fcat="' + it.k + '" data-tip="' +
        h('<b>' + h(c.title) + ' — ' + it.n + ' (' + pct(it.n, total) + '%)</b>' + h(c.desc || '')) + '"/>';
      a0 = a1;
    });
    var center = F.cat ? cnt[F.cat] || 0 : total;
    var svg = '<svg viewBox="0 0 210 210">' + paths + '<text x="105" y="102" text-anchor="middle" style="font:700 30px var(--disp);fill:var(--tx)">' + fmtN(center) + '</text>' +
      '<text x="105" y="124" text-anchor="middle" style="font-size:11px;fill:var(--mut);letter-spacing:.1em">' + (F.cat ? 'ВЫБРАНО' : 'ВСЕГО') + '</text></svg>';
    var leg = items.map(function (it) {
      var c = CAT[it.k];
      return '<div class="sr-li' + (F.cat === it.k ? ' on' : '') + '" data-fcat="' + it.k + '" data-tip="' + h('<b>' + h(c.title) + '</b>' + h(c.desc || '')) + '"><i style="background:' + c.color + '"></i><span>' + h(c.title) + '</span><b>' + it.n + '</b><small>' + pct(it.n, total) + '%</small></div>';
    }).join('');
    $('sr-cat').innerHTML = '<div class="sr-donut">' + svg + '<div class="sr-legend">' + leg + '</div></div>';
  }

  // --- горизонтальные полосы ---
  function hbars(rows, max, key, on) {
    return '<div class="sr-hb">' + rows.map(function (r, i) {
      var segs = catOrder.filter(function (k) { return r.c[k]; }).map(function (k) {
        return '<span style="width:' + (r.c[k] * 100 / max) + '%;background:' + CAT[k].color + ';animation-delay:' + (i * 40) + 'ms"></span>';
      }).join('');
      var tipRows = catOrder.filter(function (k) { return r.c[k]; }).map(function (k) { return '<div><i style="background:' + CAT[k].color + '"></i>' + h(CAT[k].title) + ': ' + r.c[k] + '</div>'; }).join('');
      return '<div class="sr-hr' + (on === r.id ? ' on' : '') + '" data-' + key + '="' + h(r.id) + '" data-tip="' + h('<b>' + h(r.name) + ' — ' + r.n + '</b>' + tipRows) + '">' +
        '<div class="n">' + h(r.name) + (r.sub ? '<small>' + h(r.sub) + '</small>' : '') + '</div><div class="sr-track">' + segs + '</div>' +
        '<div class="v">' + fmtN(r.n) + (r.crit ? '<em>' + r.crit + '</em>' : '') + '</div></div>';
    }).join('') + '</div>';
  }
  function group(l, idOf, nameOf, subOf) {
    var m = {};
    l.forEach(function (e) {
      var id = idOf(e), r = m[id];
      if (!r) r = m[id] = { id: id, name: nameOf(e), sub: subOf ? subOf(e) : '', n: 0, crit: 0, c: {} };
      r.n++; if (e.s === 'critical') r.crit++;
      r.c[e.k] = (r.c[e.k] || 0) + 1;
    });
    return Object.keys(m).map(function (k) { return m[k]; }).sort(function (a, b) { return b.n - a.n || b.crit - a.crit || (a.name < b.name ? -1 : 1); });
  }
  var clShown = 15;
  function clients() {
    var rows = group(sel('client'), function (e) { return e.c; }, function (e) { return e.cn; }, function (e) { var c = CL[e.c]; return c && c.servers ? c.servers + ' серв.' : ''; });
    var quiet = (D.clients || []).length - rows.length;
    if (!rows.length) { $('sr-cl').innerHTML = '<div class="sr-empty">Нет событий</div>'; return; }
    var shown = rows.slice(0, 15);
    clShown = shown.length;
    $('sr-cl').innerHTML = hbars(shown, shown[0].n, 'fcl', F.client) +
      '<div class="hint" style="margin-top:10px">' + (rows.length > 15 ? 'Показаны 15 из ' + rows.length + '. ' : '') + (quiet > 0 ? 'Без событий: ' + quiet + ' ' + plural(quiet, 'клиент', 'клиента', 'клиентов') + '.' : '') + '</div>';
  }
  function hosts() {
    var rows = group(sel('host'), function (e) { return e.h + '|' + e.c; }, function (e) { return e.h; }, function (e) { return e.cn; });
    if (!rows.length) { $('sr-hs').innerHTML = '<div class="sr-empty">Нет событий</div>'; return; }
    // столько же строк, сколько у клиентов (не меньше 8) — карточки в ряду одной высоты
    var shown = rows.slice(0, Math.min(15, Math.max(8, clShown)));
    $('sr-hs').innerHTML = hbars(shown, shown[0].n, 'fhost', F.host) +
      (rows.length > shown.length ? '<div class="hint" style="margin-top:10px">Показаны ' + shown.length + ' из ' + rows.length + '. Щелчок по клиенту — все его серверы.</div>' : '');
  }
  function plural(n, a, b, c) { var n10 = n % 10, n100 = n % 100; return n10 === 1 && n100 !== 11 ? a : n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14) ? b : c; }

  // --- тепловая карта ---
  function heat() {
    var l = sel('cell'), m = {}, max = 0;
    l.forEach(function (e) { var k = e.wd + ':' + e.hr; m[k] = (m[k] || 0) + 1; if (m[k] > max) max = m[k]; });
    var s = '<div class="sr-heat"><div></div>';
    for (var hh = 0; hh < 24; hh++) s += '<div class="t">' + (hh % 3 === 0 ? hh : '') + '</div>';
    for (var d = 0; d < 7; d++) {
      s += '<div class="l">' + WD[d] + '</div>';
      for (hh = 0; hh < 24; hh++) {
        var k = d + ':' + hh, v = m[k] || 0, st = '';
        if (v) st = 'background:' + heatColor(v / max) + ';cursor:pointer';
        var on = F.cell === k ? ';outline:2px solid #fff' : '';
        s += '<div class="c" style="' + st + on + '"' + (v ? ' data-fcell="' + k + '"' : '') + ' data-tip="' + h('<b>' + WD[d] + ', ' + pad(hh) + ':00–' + pad(hh + 1) + ':00</b>' + v + ' ' + plural(v, 'событие', 'события', 'событий')) + '"></div>';
      }
    }
    var night = l.filter(function (e) { return e.hr < 8 || e.hr >= 20 || e.wd >= 5; }).length;
    $('sr-heat').innerHTML = s + '</div><div class="sr-scale">меньше <span></span> больше' +
      (l.length ? '<b style="margin-left:auto;color:var(--tx2);font-weight:600">' + pct(night, l.length) + '% событий — ночью и в выходные</b>' : '') + '</div>';
  }
  function heatColor(f) {
    var stops = [[46, 232, 165, 0.25], [46, 232, 165, 1], [255, 176, 32, 1], [255, 77, 94, 1]];
    var p = Math.min(0.9999, Math.max(0, f)) * (stops.length - 1), i = Math.floor(p), t = p - i, a = stops[i], b = stops[i + 1];
    return 'rgba(' + [0, 1, 2].map(function (j) { return Math.round(a[j] + (b[j] - a[j]) * t); }).join(',') + ',' + (a[3] + (b[3] - a[3]) * t).toFixed(2) + ')';
  }

  // --- реакция ---
  function react() {
    var l = sel().filter(function (e) { return e.src === 'i'; });
    if (!l.length) { $('sr-rx').innerHTML = '<div class="sr-empty">Время реакции считается по тревогам — включите «Тревоги».</div>'; return; }
    var acks = [], fixes = [], none = 0;
    l.forEach(function (e) { if (e.ack >= 0) acks.push(e.ack); else none++; if (e.end) fixes.push((e.end - e.t) / 60000); });
    var B = [['до 5 мин', 5, '#2ee8a5'], ['5–15 мин', 15, '#9bdc5a'], ['15–60 мин', 60, '#ffd23f'], ['1–4 ч', 240, '#ffb020'], ['4–24 ч', 1440, '#ff7a1a'], ['более суток', 1e12, '#ff4d5e']];
    var cnt = B.map(function () { return 0; });
    acks.forEach(function (v) { for (var i = 0; i < B.length; i++) if (v <= B[i][1]) { cnt[i]++; break; } });
    var max = Math.max.apply(null, cnt.concat([none, 1]));
    var rows = B.map(function (b, i) { return [b[0], cnt[i], b[2]]; }).concat([['без подтверждения', none, '#5f6f82']]);
    $('sr-rx').innerHTML = '<div class="sr-stats">' +
      '<div class="sr-stat"><b>' + mins(median(acks)) + '</b><span>медиана реакции</span></div>' +
      '<div class="sr-stat"><b>' + mins(median(fixes)) + '</b><span>медиана до устранения</span></div>' +
      '<div class="sr-stat"><b>' + pct(acks.length, l.length) + '%</b><span>тревог подтверждено</span></div></div>' +
      '<div class="sr-hb">' + rows.map(function (r, i) {
        return '<div class="sr-hr" style="cursor:default;grid-template-columns:150px 1fr 54px" data-tip="' + h('<b>' + h(r[0]) + '</b>' + r[1] + ' ' + plural(r[1], 'тревога', 'тревоги', 'тревог')) + '"><div class="n">' + h(r[0]) + '</div><div class="sr-track"><span style="width:' + (r[1] * 100 / max) + '%;background:' + r[2] + ';animation-delay:' + (i * 50) + 'ms"></span></div><div class="v">' + r[1] + '</div></div>';
      }).join('') + '</div>';
  }

  // --- атакующие адреса ---
  function attackers() {
    var l = att.filter(function (a) {
      if (F.client && a.clients.indexOf(F.client) < 0) return false;
      if (F.host && a.servers.indexOf(F.host.split('|')[0]) < 0) return false;
      if (F.q) { var q = F.q.toLowerCase(); if ((a.ip + ' ' + (a.country || '') + ' ' + (a.users || []).join(' ') + ' ' + (a.servers || []).join(' ')).toLowerCase().indexOf(q) < 0) return false; }
      return true;
    });
    if (!l.length) { $('sr-at').innerHTML = '<div class="sr-empty">Подбора паролей с внешних адресов за период не зафиксировано.</div>'; return; }
    var users = {}, countries = {}, srvs = {}, maxPeak = 0;
    l.forEach(function (a) {
      (a.users || []).forEach(function (u) { var k = u.toLowerCase(); users[k] = (users[k] || 0) + 1; });
      if (a.country) countries[a.country] = (countries[a.country] || 0) + 1;
      (a.servers || []).forEach(function (x) { srvs[x] = 1; });
      if (a.peak > maxPeak) maxPeak = a.peak;
    });
    function top(m, n) { return Object.keys(m).map(function (k) { return { id: k, name: k, n: m[k], c: {} }; }).sort(function (a, b) { return b.n - a.n || (a.name < b.name ? -1 : 1); }).slice(0, n); }
    function simple(rows, color) {
      if (!rows.length) return '<div class="sr-empty">—</div>';
      var mx = rows[0].n;
      return '<div class="sr-hb">' + rows.map(function (r, i) {
        return '<div class="sr-hr" style="cursor:default;grid-template-columns:minmax(90px,40%) 1fr 44px"><div class="n mono">' + h(r.name) + '</div><div class="sr-track"><span style="width:' + (r.n * 100 / mx) + '%;background:' + color + ';animation-delay:' + (i * 40) + 'ms"></span></div><div class="v">' + r.n + '</div></div>';
      }).join('') + '</div>';
    }
    // страна известна, только если адрес уже определялся геобазой панели;
    // если ни одной — колонку и карточку «Откуда атакуют» не показываем
    var geo = Object.keys(countries).length > 0;
    var rows = l.slice(0, 40).map(function (a) {
      var cn = (a.clients || []).map(function (id) { return (CL[id] || {}).name || ''; }).filter(Boolean);
      return '<tr><td class="mono nw"><b>' + h(a.ip) + '</b></td>' + (geo ? '<td>' + h(a.country || '—') + '</td>' : '') + '<td class="nw"><span class="sr-peak" style="width:' + Math.max(4, a.peak * 90 / maxPeak) + 'px"></span>' + fmtN(a.peak) + '</td>' +
        '<td class="mono" style="max-width:260px">' + h((a.users || []).slice(0, 6).join(', ') || '—') + ((a.users || []).length > 6 ? ' <span class="sr-cnt">+' + (a.users.length - 6) + '</span>' : '') + '</td>' +
        '<td>' + h((a.servers || []).slice(0, 4).join(', ')) + ((a.servers || []).length > 4 ? ' <span class="sr-cnt">+' + (a.servers.length - 4) + '</span>' : '') + '<div class="sr-cnt">' + h(cn.join(', ')) + '</div></td>' +
        '<td class="nw">' + fmtDT(new Date(a.first)) + '<div class="sr-cnt">→ ' + fmtDT(new Date(a.last)) + '</div></td></tr>';
    }).join('');
    $('sr-at').innerHTML = '<div class="sr-grid" style="gap:18px">' +
      '<div class="sr-card ' + (geo ? 'w4' : 'w8') + '" style="box-shadow:none;background:rgba(255,255,255,.02)"><div class="k">Какие логины подбирают</div>' + simple(top(users, 10), 'linear-gradient(90deg,#ff7a1a,#ff4d5e)') + '</div>' +
      (geo ? '<div class="sr-card w4" style="box-shadow:none;background:rgba(255,255,255,.02)"><div class="k">Откуда атакуют</div>' + simple(top(countries, 10), 'linear-gradient(90deg,#7b5cff,#3aa0ff)') + '</div>' : '') +
      '<div class="sr-card w4" style="box-shadow:none;background:rgba(255,255,255,.02)"><div class="k">Итог</div><div class="sr-stats" style="grid-template-columns:1fr 1fr;margin:6px 0 0">' +
      '<div class="sr-stat"><b>' + fmtN(l.length) + '</b><span>адресов</span></div><div class="sr-stat"><b>' + fmtN(maxPeak) + '</b><span>макс. попыток в час</span></div>' +
      '<div class="sr-stat"><b>' + fmtN(Object.keys(users).length) + '</b><span>разных логинов</span></div>' + (geo ? '<div class="sr-stat"><b>' + fmtN(Object.keys(countries).length) + '</b><span>стран</span></div>' : '<div class="sr-stat"><b>' + fmtN(Object.keys(srvs).length) + '</b><span>серверов под атакой</span></div>') + '</div>' +
      '<div class="hint" style="margin-top:10px">Готовый скрипт блокировки — «Безопасность» → «Чёрный список для MikroTik».</div></div>' +
      '</div><div class="sr-tbl-wrap" style="margin-top:16px"><table class="sr-tbl"><tr><th>Адрес</th>' + (geo ? '<th>Страна</th>' : '') + '<th>Пик в час</th><th>Логины</th><th>Серверы и клиенты</th><th>Первая → последняя</th></tr>' + rows + '</table></div>' +
      (l.length > 40 ? '<div class="hint" style="margin-top:8px">Показаны 40 адресов с наибольшим пиком из ' + l.length + '.</div>' : '');
  }

  // --- таблица событий ---
  function events() {
    var l = sel().slice();
    var dir = sortBy.asc ? 1 : -1;
    l.sort(function (a, b) {
      var x, y;
      switch (sortBy.col) {
        case 'c': x = a.cn; y = b.cn; break;
        case 'h': x = a.h; y = b.h; break;
        case 'k': x = (CAT[a.k] || {}).i; y = (CAT[b.k] || {}).i; break;
        case 's': x = a.s === 'critical' ? 1 : 0; y = b.s === 'critical' ? 1 : 0; break;
        case 'a': x = a.ack < 0 ? 1e12 : a.ack; y = b.ack < 0 ? 1e12 : b.ack; break;
        default: x = a.t.getTime(); y = b.t.getTime();
      }
      return x < y ? -dir : x > y ? dir : b.t - a.t;
    });
    var tools = '<div class="sr-tools"><input class="sr-search" id="sr-q" placeholder="Поиск по тексту, серверу, клиенту…" value="' + h(F.q) + '">' +
      '<div class="sr-seg">' + [['', 'Все'], ['critical', 'Критичные'], ['warning', 'Важные']].map(function (s) { return '<button type="button" data-sev="' + s[0] + '" class="' + (F.sev === s[0] ? 'on' : '') + '">' + s[1] + '</button>'; }).join('') + '</div>' +
      '<span class="sr-cnt">' + fmtN(l.length) + ' ' + plural(l.length, 'запись', 'записи', 'записей') + '</span></div>';
    var cols = [['t', 'Время'], ['s', ''], ['k', 'Категория'], ['c', 'Клиент'], ['h', 'Сервер'], ['x', 'Событие'], ['a', 'Реакция']];
    var head = '<tr>' + cols.map(function (c) { return '<th data-sort="' + c[0] + '" class="' + (sortBy.col === c[0] ? 's' + (sortBy.asc ? ' asc' : '') : '') + '">' + c[1] + '</th>'; }).join('') + '</tr>';
    var body = l.slice(0, limit).map(function (e) {
      var c = CAT[e.k];
      var dur = e.src === 'i' ? (e.end ? 'длилось ' + mins((e.end - e.t) / 60000) : 'продолжается') : 'журнал сервера';
      return '<tr><td class="nw">' + fmtDT(e.t) + '</td><td><span class="sr-sev ' + h(e.s) + '" title="' + (e.s === 'critical' ? 'критично' : 'важно') + '"></span></td>' +
        '<td><span class="sr-tag" style="color:' + c.color + ';border-color:' + c.color + '55;background:' + c.color + '14">' + h(c.title) + '</span></td>' +
        '<td>' + h(e.cn) + '</td><td class="nw"><b>' + h(e.h) + '</b></td><td>' + h(e.ti) + '<div class="sr-cnt">' + dur + '</div></td>' +
        '<td class="nw">' + (e.src === 'i' ? mins(e.ack) : '—') + '</td></tr>';
    }).join('');
    $('sr-ev').innerHTML = tools + (l.length ? '<div class="sr-tbl-wrap"><table class="sr-tbl">' + head + body + '</table></div>' +
      (l.length > limit ? '<button class="sr-btn sr-more" id="sr-more">Показать ещё ' + Math.min(100, l.length - limit) + '</button>' : '') : '<div class="sr-empty">Нет событий под выбранные фильтры.</div>');
    var q = $('sr-q');
    q.oninput = function () { F.q = q.value; limit = 100; clearTimeout(q._t); q._t = setTimeout(function () { render(true); }, 220); };
  }

  function render(keepSearch) {
    kpis(); filters(); timeline(); cats(); clients(); hosts(); heat(); react(); attackers();
    fitTimeline();
    if (keepSearch) {
      // таблицу перерисовываем, но курсор поиска оставляем на месте
      var q = $('sr-q'), pos = q ? q.selectionStart : 0;
      events();
      q = $('sr-q'); if (q) { q.focus(); try { q.setSelectionRange(pos, pos); } catch (e) { /* */ } }
    } else events();
  }

  // график динамики растягиваем по высоте карточки «Категории», чтобы в ряду
  // не оставалось пустого места; на узком экране карточки идут столбиком
  function fitTimeline() {
    var svg = $('sr-tl') && $('sr-tl').querySelector('svg'), cat = $('sr-cat');
    if (!svg || !cat) return;
    var tc = svg.closest('.sr-card'), cc = cat.closest('.sr-card');
    if (Math.abs(tc.getBoundingClientRect().top - cc.getBoundingClientRect().top) > 4) { if (tlH !== 260) { tlH = 260; timeline(); } return; }
    var w = svg.getBoundingClientRect().width; if (!w) return;
    // карточки ряда растянуты гридом — считаем от верха графика до низа соседней
    var cr = cc.getBoundingClientRect(), sr = svg.getBoundingClientRect();
    var want = cr.bottom - sr.top - 24;
    var h = Math.max(260, Math.min(560, Math.floor(want * 860 / w) - 2));
    if (Math.abs(h - tlH) > 3) { tlH = h; still(timeline); }
  }
  // перерисовка без повторной анимации «вырастания» столбцов
  function still(fn) { tlAnim = false; fn(); tlAnim = true; }
  var rsT = null;
  window.addEventListener('resize', function () { clearTimeout(rsT); rsT = setTimeout(function () { tlH = 260; still(timeline); fitTimeline(); }, 150); });
  window.addEventListener('beforeprint', function () { tlH = 260; timeline(); });

  function toggle(key, v) { F[key] = F[key] === v ? '' : v; limit = 100; render(); }
  document.addEventListener('click', function (e) {
    var t = e.target.closest ? e.target.closest('[data-fb],[data-fcat],[data-fcl],[data-fhost],[data-fcell],[data-unf],[data-src],[data-sev],[data-sort],#sr-more') : null;
    if (!t) return;
    if (t.id === 'sr-more') { limit += 100; events(); return; }
    if (t.hasAttribute('data-fb')) return toggle('b', t.getAttribute('data-fb'));
    if (t.hasAttribute('data-fcat')) return toggle('cat', t.getAttribute('data-fcat'));
    if (t.hasAttribute('data-fcl')) return toggle('client', t.getAttribute('data-fcl'));
    if (t.hasAttribute('data-fhost')) return toggle('host', t.getAttribute('data-fhost'));
    if (t.hasAttribute('data-fcell')) return toggle('cell', t.getAttribute('data-fcell'));
    if (t.hasAttribute('data-sev')) { F.sev = t.getAttribute('data-sev'); limit = 100; return render(); }
    if (t.hasAttribute('data-src')) { if (!t.disabled) { F.src = t.getAttribute('data-src'); limit = 100; render(); } return; }
    if (t.hasAttribute('data-sort')) {
      var c = t.getAttribute('data-sort'); if (c === 'x') return;
      if (sortBy.col === c) sortBy.asc = !sortBy.asc; else { sortBy.col = c; sortBy.asc = c === 'c' || c === 'h' || c === 'k'; }
      events(); return;
    }
    if (t.hasAttribute('data-unf')) {
      var k = t.getAttribute('data-unf');
      if (k === '*') { F.cat = F.b = F.host = F.cell = F.sev = F.q = F.ip = ''; F.client = D.client || ''; } else F[k] = '';
      limit = 100; render();
    }
  });
  // выбор клиента в шапке — новый отчёт с сервера (шапка «Клиент / Исполнитель»)
  var cs = document.getElementById('sr-client');
  if (cs) cs.addEventListener('change', function () { cs.form.submit(); });
  render();
})();
