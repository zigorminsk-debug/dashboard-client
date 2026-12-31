// Контроль уязвимостей (1.0.306): /api/security/vulns.
// Данные — JSON в <script type="application/json" id="nm-vu-data"> (vulns.go):
// серверы с ролями и проверками защиты, история находок по дням, инциденты
// периода, эксплуатируемые уязвимости каталога CISA KEV по ролям серверов.
// Перекрёстные фильтры: роль, проверка, уровень защищённости, клиент, поиск;
// щелчок по строке матрицы раскрывает сервер — роли, находки с цепочкой
// «причина → последствие», что сделать, неустановленные обновления.
(function () {
  'use strict';
  var el = document.getElementById('nm-vu-data');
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
  function pl(v, a, b, c) { var n10 = v % 10, n100 = v % 100; return n10 === 1 && n100 !== 11 ? a : n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14) ? b : c; }
  function pad(n) { return (n < 10 ? '0' : '') + n; }
  function fmtD(s) { var d = new Date(s); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.' + d.getFullYear(); }
  function fmtDT(s) { var d = new Date(s); return fmtD(s) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()); }
  function ymd(s) { var p = String(s).split('-'); return p.length === 3 ? p[2] + '.' + p[1] + '.' + p[0] : s; }
  function tipA(html) { return ' data-tip="' + h(html) + '"'; }

  var ROLE = {}, CHK = {}, CL = {};
  (D.roles || []).forEach(function (r) { ROLE[r.id] = r; });
  (D.checks || []).forEach(function (c) { CHK[c.id] = c; });
  (D.clients || []).forEach(function (c) { CL[c.id] = c; });
  var COLS = ['os', 'wu', 'reboot', 'av', 'amsi', 'rdp', 'audit', 'shadows', 'shares', 'kev'];
  var SHORT = { os: 'ОС', wu: 'Обновл.', reboot: 'Перезагр.', av: 'Антивирус', amsi: 'AMSI', rdp: 'RDP', audit: 'Аудит', shadows: 'Тен. копии', shares: 'Папки', kev: 'KEV' };
  var ST = { crit: ['#ff4d5e', 'критично'], warn: ['#ffb020', 'важно'], ok: ['#22c38e', 'в порядке'], info: ['#7b8ea3', 'сведения'], unknown: ['#56677d', 'нет данных'] };
  var hosts = (D.hosts || []).map(function (x) {
    var m = {};
    (x.checks || []).forEach(function (c) { m[c.id] = c; });
    x.m = m; x.cn = (CL[x.cid] || {}).name || '—';
    x.band = x.score >= 90 ? 'good' : x.score >= 60 ? 'mid' : 'bad';
    return x;
  });
  var BAND = { good: ['Защищён', '#22c38e', '90–100 баллов'], mid: ['Требует внимания', '#ffb020', '60–89 баллов'], bad: ['Под угрозой', '#ff4d5e', 'меньше 60 баллов'] };

  var F = { role: '', chk: '', band: '', client: '', q: '' };
  var sortBy = { col: 'score', asc: true }, open = {};
  function pass(x, skip) {
    if (F.role && skip !== 'role' && !x.roles.some(function (r) { return r.id === F.role; })) return false;
    if (F.chk && skip !== 'chk' && !(x.m[F.chk] && (x.m[F.chk].s === 'crit' || x.m[F.chk].s === 'warn'))) return false;
    if (F.band && skip !== 'band' && x.band !== F.band) return false;
    if (F.client && skip !== 'client' && x.cid !== F.client) return false;
    if (F.q && skip !== 'q') {
      var q = F.q.toLowerCase(), s = x.host + ' ' + x.cn + ' ' + x.os + ' ' + x.roles.map(function (r) { return (ROLE[r.id] || {}).title + ' ' + (r.d || ''); }).join(' ') + ' ' + (x.kev || []).join(' ');
      if (s.toLowerCase().indexOf(q) < 0) return false;
    }
    return true;
  }
  function sel(skip) { return hosts.filter(function (x) { return pass(x, skip); }); }

  // --- подсказка ---
  var tip = document.createElement('div');
  tip.className = 'sr-tip';
  document.body.appendChild(tip);
  document.addEventListener('mousemove', function (e) {
    var t = e.target.closest && e.target.closest('[data-tip]');
    if (!t) { tip.classList.remove('on'); return; }
    tip.innerHTML = t.getAttribute('data-tip'); tip.classList.add('on');
    var w = tip.offsetWidth, hh = tip.offsetHeight, left = e.clientX + 16, top = e.clientY + 14;
    if (left + w > window.innerWidth - 10) left = e.clientX - w - 16;
    if (top + hh > window.innerHeight - 10) top = e.clientY - hh - 14;
    tip.style.left = left + 'px'; tip.style.top = top + 'px';
  });

  function card(w, k, title, hint, id) {
    return '<section class="sr-card ' + w + ' sr-fade"><div class="sr-head"><div class="grow"><div class="k">' + h(k) + '</div><h2>' + h(title) + '</h2>' +
      (hint ? '<div class="hint">' + h(hint) + '</div>' : '') + '</div><div id="' + id + '-x"></div></div><div id="' + id + '"></div></section>';
  }
  function $(id) { return document.getElementById(id); }
  root.innerHTML =
    '<div class="sr-filters" id="sr-f"></div>' +
    '<div class="sr-grid">' +
    card('w7', 'Роли', 'Что поднято на серверах', 'Щелчок по роли — только её серверы. Наведите курсор — чем опасна компрометация роли.', 'vu-roles') +
    card('w5', 'Защищённость', 'Насколько серверы закрыты', 'Балл сервера: 100 − 25 за каждую критичную и − 8 за каждую важную находку.', 'vu-band') +
    card('w8', 'Динамика', 'Находки по дням', 'Сумма находок по серверам на конец каждого дня. Щелчок по проверке справа — только серверы с этой проблемой.', 'vu-tl') +
    card('w4', 'Слабые места', 'Что не закрыто', 'Сколько серверов не прошли проверку. Наведите курсор — к чему это приводит.', 'vu-weak') +
    card('w12', 'Матрица защиты', 'Серверы и их защита', 'Щелчок по строке — подробности: роли, находки, цепочка «причина → последствие», что сделать. Щелчок по заголовку — сортировка.', 'vu-mx') +
    card('w12', 'Угрозы в мире', 'Эксплуатируемые уязвимости по ролям ваших серверов', '', 'vu-kev') +
    card('w12', 'Журнал периода', 'Инциденты защищённости', 'Обновления Windows, Центр обновления, антивирус, RDP без NLA и подбор паролей — из журнала инцидентов за период.', 'vu-ev') +
    card('w12', 'Почему это важно', 'Маленькая уязвимость → серьёзные последствия', 'Каждая проверка — звено цепочки, которой пользуются злоумышленники.', 'vu-why') +
    '</div>';

  // --- KPI ---
  function kpis() {
    var l = sel(), crit = 0, warn = 0, sec = 0, bad = 0, sum = 0, kevHosts = 0;
    l.forEach(function (x) { crit += x.crit; warn += x.warn; sum += x.score; if (x.wu && x.wu.security > 0) sec++; if (x.band === 'bad') bad++; if ((x.kev || []).length && x.m.kev && x.m.kev.s === 'crit') kevHosts++; });
    var avg = l.length ? Math.round(sum / l.length) : 0;
    function k(v, label, small, c, suf) { return '<div class="sr-kpi" style="--c:' + c + '"><b>' + h(v) + (suf ? '<i>' + h(suf) + '</i>' : '') + '</b><span>' + h(label) + '</span>' + (small ? '<small>' + h(small) + '</small>' : '') + '</div>'; }
    $('sr-kpis').innerHTML =
      k(fmtN(l.length), pl(l.length, 'сервер', 'сервера', 'серверов') + ' под контролем', D.client ? '' : 'клиентов: ' + Object.keys(l.reduce(function (a, x) { a[x.cid] = 1; return a; }, {})).length, '#2ee8a5') +
      k(avg, 'средний балл защищённости', avg >= 90 ? 'хорошо' : avg >= 60 ? 'есть что закрыть' : 'нужны срочные меры', avg >= 90 ? '#22c38e' : avg >= 60 ? '#ffb020' : '#ff4d5e', ' / 100') +
      k(fmtN(crit), pl(crit, 'критичная находка', 'критичные находки', 'критичных находок'), 'открытые двери для атаки', '#ff4d5e') +
      k(fmtN(warn), pl(warn, 'важная находка', 'важные находки', 'важных находок'), 'ослабляют защиту', '#ffb020') +
      k(fmtN(sec), 'ждут обновлений безопасности', 'серверов с неустановленными исправлениями', '#3aa0ff') +
      k(fmtN(kevHosts), 'уязвимы к атакуемым сейчас', 'есть уязвимости CISA KEV и не закрыты обновления', '#c86bff');
  }

  // --- фильтры ---
  function chips() {
    var c = [];
    if (F.role) c.push(['role', 'Роль: ' + (ROLE[F.role] || {}).title]);
    if (F.chk) c.push(['chk', 'Не пройдено: ' + (CHK[F.chk] || {}).title]);
    if (F.band) c.push(['band', BAND[F.band][0]]);
    if (F.client) c.push(['client', 'Клиент: ' + ((CL[F.client] || {}).name || '')]);
    $('sr-f').innerHTML = (c.length ? '<span class="lbl">Фильтры</span>' + c.map(function (x) { return '<span class="sr-chip">' + h(x[1]) + '<button type="button" data-unf="' + x[0] + '" aria-label="Снять">×</button></span>'; }).join('') + '<button type="button" class="sr-reset" data-unf="*">сбросить всё</button>'
      : '<span class="lbl hint-only">Щелчок по роли, проверке, уровню защищённости или клиенту сужает весь отчёт</span>') +
      '<input class="sr-search sr-src vu-q" id="vu-q" placeholder="Поиск: сервер, клиент, роль, CVE…" value="' + h(F.q) + '">';
  }

  // --- роли ---
  function roles() {
    var l = sel('role'), cnt = {}, bad = {};
    l.forEach(function (x) { x.roles.forEach(function (r) { cnt[r.id] = (cnt[r.id] || 0) + 1; if (x.crit) bad[r.id] = (bad[r.id] || 0) + 1; }); });
    var list = (D.roles || []).filter(function (r) { return cnt[r.id]; });
    $('vu-roles').innerHTML = list.length ? '<div class="vu-roles">' + list.map(function (r) {
      return '<button type="button" class="vu-role' + (F.role === r.id ? ' on' : '') + (F.role && F.role !== r.id ? ' dim' : '') + '" style="--c:' + r.color + '" data-frole="' + h(r.id) + '"' +
        tipA('<b>' + h(r.title) + '</b>' + h(r.risk)) + '><b>' + fmtN(cnt[r.id]) + '</b><span>' + h(r.title) + '</span>' +
        (bad[r.id] ? '<em>' + fmtN(bad[r.id]) + ' с критичными находками</em>' : '<small>критичных находок нет</small>') + '</button>';
    }).join('') + '</div>' : '<div class="sr-empty">Серверов нет</div>';
  }

  // --- защищённость (кольцо) ---
  function band() {
    var l = sel('band'), c = { good: 0, mid: 0, bad: 0 };
    l.forEach(function (x) { c[x.band]++; });
    var tot = l.length || 1, R = 80, C = 2 * Math.PI * R, off = 0, s = '';
    ['bad', 'mid', 'good'].forEach(function (b) {
      var v = c[b]; if (!v) return;
      var len = C * v / tot;
      s += '<circle r="' + R + '" cx="105" cy="105" fill="none" stroke="' + BAND[b][1] + '" stroke-width="26" stroke-dasharray="' + len.toFixed(2) + ' ' + (C - len).toFixed(2) + '" stroke-dashoffset="' + (-off).toFixed(2) + '" class="hit' + (F.band && F.band !== b ? ' dim' : '') + '" data-fband="' + b + '" transform="rotate(-90 105 105)"' + tipA('<b>' + h(BAND[b][0]) + '</b>' + v + ' ' + pl(v, 'сервер', 'сервера', 'серверов') + ' · ' + h(BAND[b][2])) + '/>';
      off += len;
    });
    var good = Math.round(c.good * 100 / tot);
    $('vu-band').innerHTML = '<div class="sr-donut"><svg viewBox="0 0 210 210">' + (l.length ? s : '<circle r="80" cx="105" cy="105" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="26"/>') +
      '<text x="105" y="104" text-anchor="middle" class="vu-ring-v">' + (l.length ? good : 0) + '%</text><text x="105" y="126" text-anchor="middle" class="ax">защищены</text></svg>' +
      '<div class="sr-legend">' + ['good', 'mid', 'bad'].map(function (b) {
        return '<div class="sr-li' + (F.band === b ? ' on' : '') + '" data-fband="' + b + '"><i style="background:' + BAND[b][1] + '"></i><span>' + h(BAND[b][0]) + '<br><small style="width:auto;text-align:left">' + h(BAND[b][2]) + '</small></span><b>' + fmtN(c[b]) + '</b><small>' + Math.round(c[b] * 100 / tot) + '%</small></div>';
      }).join('') + '</div></div>';
  }

  // --- динамика ---
  function timeline() {
    var t = D.trend || [];
    if (!t.length) {
      $('vu-tl').innerHTML = '<div class="sr-empty">История находок копится с момента обновления панели до версии 1.0.306 — точка в день по каждому серверу. Текущее состояние — в матрице ниже.</div>';
      return;
    }
    var W = 860, H = 250, L = 34, B = 26, T = 8, max = 1;
    t.forEach(function (p) { if (p.c + p.w > max) max = p.c + p.w; });
    var step = (function () { var r = max / 4, p = Math.pow(10, Math.floor(Math.log10(Math.max(1, r)))), m = r / p; return Math.max(1, (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p); })();
    var lines = Math.max(1, Math.ceil(max / step)), top = step * lines, n = t.length, gw = (W - L) / n, bw = Math.max(2, Math.min(26, gw * .7));
    var s = '<svg class="sr-svg" viewBox="0 0 ' + W + ' ' + H + '">';
    for (var i = 0; i <= lines; i++) { var y = T + (H - B - T) * (1 - i / lines); s += '<line class="gl" x1="' + L + '" x2="' + W + '" y1="' + y + '" y2="' + y + '"/><text class="ax" x="' + (L - 6) + '" y="' + (y + 4) + '" text-anchor="end">' + fmtN(step * i) + '</text>'; }
    var every = Math.ceil(n / 10);
    t.forEach(function (p, i) {
      var x = L + gw * i + (gw - bw) / 2, hc = (H - B - T) * p.c / top, hw = (H - B - T) * p.w / top, y0 = H - B;
      s += '<g class="hit"' + tipA('<b>' + ymd(p.d) + '</b><i style="background:#ff4d5e"></i>критичных: ' + p.c + '<br><i style="background:#ffb020"></i>важных: ' + p.w + '<br>серверов: ' + p.n + (p.s ? '<br>ждут обновлений безопасности: ' + p.s : '')) + '>' +
        '<rect x="' + x.toFixed(1) + '" y="' + T + '" width="' + bw.toFixed(1) + '" height="' + (H - B - T) + '" fill="transparent"/>' +
        (p.c ? '<rect x="' + x.toFixed(1) + '" y="' + (y0 - hc).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(1, hc).toFixed(1) + '" rx="2" fill="#ff4d5e"/>' : '') +
        (p.w ? '<rect x="' + x.toFixed(1) + '" y="' + (y0 - hc - hw).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(1, hw - 1).toFixed(1) + '" rx="2" fill="#ffb020" fill-opacity=".85"/>' : '') + '</g>';
      if (i % every === 0) s += '<text class="ax" x="' + (L + gw * i + gw / 2) + '" y="' + (H - 6) + '" text-anchor="middle">' + ymd(p.d).slice(0, 5) + '</text>';
    });
    s += '</svg>';
    var a = t[0], b = t[t.length - 1], d = (b.c + b.w) - (a.c + a.w);
    $('vu-tl').innerHTML = s + '<div class="vu-trend-note">' + (D.trendFrom && D.trendFrom > (D.from || '').slice(0, 10) ? 'История — с ' + ymd(D.trendFrom) + '. ' : '') +
      (d < 0 ? '<b class="ok">Находок стало меньше на ' + (-d) + '</b> за период — защита усиливается.' : d > 0 ? '<b class="bad">Находок стало больше на ' + d + '</b> за период — уязвимости копятся быстрее, чем закрываются.' : 'Число находок за период не изменилось.') + '</div>';
  }

  // --- слабые места ---
  function weak() {
    var l = sel('chk'), rows = [];
    (D.checks || []).forEach(function (d) {
      var id = d.id, c = 0, w = 0;
      l.forEach(function (x) { var v = x.m[id]; if (v && v.s === 'crit') c++; else if (v && v.s === 'warn') w++; });
      if (c + w) rows.push({ id: id, c: c, w: w });
    });
    rows.sort(function (a, b) { return (b.c * 3 + b.w) - (a.c * 3 + a.w); });
    var mx = rows.reduce(function (m, r) { return Math.max(m, r.c + r.w); }, 1);
    $('vu-weak').innerHTML = rows.length ? '<div class="sr-hb">' + rows.map(function (r) {
      var d = CHK[r.id] || {};
      return '<div class="sr-hr' + (F.chk === r.id ? ' on' : '') + '" data-fchk="' + r.id + '"' + tipA('<b>' + h(d.title) + '</b>' + h(d.why)) + '><div class="n">' + h(d.title) + '</div><div class="sr-track">' +
        (r.c ? '<span style="width:' + (r.c * 100 / mx) + '%;background:#ff4d5e"></span>' : '') + (r.w ? '<span style="width:' + (r.w * 100 / mx) + '%;background:#ffb020"></span>' : '') + '</div><div class="v">' + (r.c + r.w) + (r.c ? '<em>' + r.c + ' крит.</em>' : '') + '</div></div>';
    }).join('') + '</div>' : '<div class="sr-empty">Все проверки пройдены</div>';
  }

  // --- матрица ---
  function cell(x, id) {
    var v = x.m[id];
    if (!v) return '<td class="vu-c na"><span>·</span></td>';
    var st = ST[v.s] || ST.unknown;
    return '<td class="vu-c"' + tipA('<b>' + h((CHK[id] || {}).title) + ' — ' + h(st[1]) + '</b>' + h(v.d)) + '><i class="vu-dot ' + h(v.s) + '"></i></td>';
  }
  function matrix() {
    var l = sel();
    var cols = COLS.filter(function (id) { return hosts.some(function (x) { return x.m[id]; }); });
    var key = { score: function (x) { return x.score; }, host: function (x) { return x.host.toLowerCase(); }, client: function (x) { return x.cn.toLowerCase(); }, crit: function (x) { return -(x.crit * 100 + x.warn); } }[sortBy.col] || function (x) { return x.score; };
    l.sort(function (a, b) { var ka = key(a), kb = key(b); return (ka < kb ? -1 : ka > kb ? 1 : 0) * (sortBy.asc ? 1 : -1); });
    function th(id, t, cls) { return '<th data-sort="' + id + '" class="' + (cls || '') + (sortBy.col === id ? ' s' + (sortBy.asc ? ' asc' : '') : '') + '">' + h(t) + '</th>'; }
    var head = '<tr>' + th('score', 'Балл') + th('host', 'Сервер') + (D.client ? '' : th('client', 'Клиент')) + '<th data-sort="x">Роли</th>' +
      cols.map(function (id) { return '<th data-sort="x" class="vu-ch' + (F.chk === id ? ' on' : '') + '" data-fchk="' + id + '"' + tipA('<b>' + h(CHK[id].title) + '</b>' + h(CHK[id].why)) + '>' + h(SHORT[id]) + '</th>'; }).join('') + '</tr>';
    var body = l.map(function (x) {
      var sc = x.band === 'good' ? '#22c38e' : x.band === 'mid' ? '#ffb020' : '#ff4d5e';
      var row = '<tr class="vu-row' + (open[x.id] ? ' open' : '') + '" data-open="' + h(x.id) + '"><td class="nw"><span class="vu-score" style="--c:' + sc + '">' + x.score + '</span></td>' +
        '<td><b>' + h(x.host) + '</b>' + (x.online ? '' : ' <span class="vu-off" title="Нет связи — данные на ' + h(fmtDT(x.seen)) + '">нет связи</span>') + '<div class="vu-os">' + h(x.os || '') + '</div></td>' +
        (D.client ? '' : '<td><a href="#" data-fcl="' + h(x.cid) + '">' + h(x.cn) + '</a></td>') +
        '<td>' + x.roles.map(function (r) { var R = ROLE[r.id] || {}; return '<span class="vu-rt" style="--c:' + (R.color || '#7b8ea3') + '"' + tipA('<b>' + h(R.title) + '</b>' + (r.d ? h(r.d) + '<br>' : '') + h(R.risk)) + '>' + h(R.title) + '</span>'; }).join('') + '</td>' +
        cols.map(function (id) { return cell(x, id); }).join('') + '</tr>';
      if (open[x.id]) row += '<tr class="vu-det"><td colspan="' + (4 + cols.length - (D.client ? 1 : 0)) + '">' + detail(x) + '</td></tr>';
      return row;
    }).join('');
    $('vu-mx').innerHTML = l.length ? '<div class="sr-tbl-wrap"><table class="sr-tbl vu-mx"><thead>' + head + '</thead><tbody>' + body + '</tbody></table></div>' +
      '<div class="vu-legend">' + ['crit', 'warn', 'ok', 'unknown'].map(function (s) { return '<span><i class="vu-dot ' + s + '"></i>' + h(ST[s][1]) + '</span>'; }).join('') + '<span><span class="vu-na">·</span> не применимо</span></div>'
      : '<div class="sr-empty">Под фильтры не попал ни один сервер</div>';
  }
  function detail(x) {
    var bad = (x.checks || []).filter(function (c) { return c.s === 'crit' || c.s === 'warn'; });
    var good = (x.checks || []).filter(function (c) { return !(c.s === 'crit' || c.s === 'warn'); });
    var roles = x.roles.map(function (r) { var R = ROLE[r.id] || {}; return '<div class="vu-drole" style="--c:' + (R.color || '#7b8ea3') + '"><b>' + h(R.title) + '</b>' + (r.d ? ' <span class="vu-os">' + h(r.d) + '</span>' : '') + '<div>' + h(R.risk) + '</div></div>'; }).join('');
    var finds = bad.map(function (c) {
      var d = CHK[c.id] || {}, chain = (d.why || '').split('→').map(function (s) { return s.trim(); }).filter(Boolean);
      return '<div class="vu-find ' + h(c.s) + '"><div class="t"><i class="vu-dot ' + h(c.s) + '"></i><b>' + h(d.title) + '</b> — ' + h(c.d) + '</div>' +
        (chain.length > 1 ? '<div class="vu-chain">' + chain.map(function (s, i) { return '<span class="st' + (i === chain.length - 1 ? ' end' : '') + '">' + h(s) + '</span>'; }).join('<span class="ar">→</span>') + '</div>' : '') +
        (d.fix ? '<div class="fx">Что сделать: ' + h(d.fix) + '</div>' : '') + '</div>';
    }).join('');
    var wu = x.wu && x.wu.items && x.wu.items.length ? '<div class="vu-sub">Неустановленные обновления безопасности' + (x.wu.checked ? ' <span class="vu-os">проверено ' + h(x.wu.checked) + '</span>' : '') + '</div><ul class="vu-kb">' +
      x.wu.items.map(function (it) { return '<li>' + (it.kb ? '<code>KB' + h(String(it.kb).replace(/^KB/i, '')) + '</code> ' : '') + h(it.title) + (it.severity ? ' <span class="vu-sev">' + h(it.severity) + '</span>' : '') + '</li>'; }).join('') + '</ul>' : '';
    var kev = (x.kev || []).length ? '<div class="vu-sub">Уязвимости из каталога CISA KEV за период по продуктам сервера</div><div class="vu-cves">' + x.kev.map(function (c) { return '<code>' + h(c) + '</code>'; }).join(' ') + '</div>' : '';
    return '<div class="vu-detail"><div class="vu-dcol"><div class="vu-sub">Роли и цена их компрометации</div>' + roles +
      (good.length ? '<div class="vu-sub">В порядке</div><ul class="vu-oks">' + good.map(function (c) { return '<li><i class="vu-dot ' + h(c.s) + '"></i><b>' + h((CHK[c.id] || {}).title) + '</b> — ' + h(c.d) + '</li>'; }).join('') + '</ul>' : '') + '</div>' +
      '<div class="vu-dcol">' + (bad.length ? '<div class="vu-sub">Находки: причина → последствие</div>' + finds : '<div class="vu-allok">Все проверки пройдены — сервер закрыт обновлениями и настройками.</div>') + wu + kev + '</div></div>';
  }

  // --- KEV ---
  function kevCard() {
    var s = D.kevSum || {}, list = D.kev || [];
    var head = '';
    if (s.disabled) { $('vu-kev').innerHTML = '<div class="sr-empty">Загрузка каталога CISA KEV выключена: «Безопасность» → «Главные настройки» → «Новости об угрозах и каталог CISA KEV».</div>'; return; }
    if (!s.total) { $('vu-kev').innerHTML = '<div class="sr-empty">Каталог CISA KEV ещё не загружен (нет доступа в интернет с сервера панели или первая загрузка идёт сейчас) — обновите отчёт через минуту.</div>'; return; }
    head = '<div class="sr-stats" style="grid-template-columns:repeat(4,1fr)">' +
      '<div class="sr-stat"><b>' + fmtN(s.added) + '</b><span>уязвимостей добавлено в каталог за период — их уже используют в атаках</span></div>' +
      '<div class="sr-stat"><b style="color:var(--err)">' + fmtN(s.ransom) + '</b><span>из них используют шифровальщики</span></div>' +
      '<div class="sr-stat"><b>' + fmtN(s.ms) + '</b><span>в продуктах Microsoft</span></div>' +
      '<div class="sr-stat"><b style="color:var(--acc)">' + fmtN(list.length) + '</b><span>касаются ролей ваших серверов</span></div></div>';
    var rows = list.filter(function (k) {
      if (F.role && k.roles.indexOf(F.role) < 0 && k.roles.indexOf('windows') < 0) return false;
      if (F.q) { var q = F.q.toLowerCase(); if ((k.cve + ' ' + k.vendor + ' ' + k.product + ' ' + k.name).toLowerCase().indexOf(q) < 0) return false; }
      return true;
    });
    var tbl = rows.length ? '<div class="sr-tbl-wrap"><table class="sr-tbl"><thead><tr><th data-sort="x">Добавлена</th><th data-sort="x">CVE</th><th data-sort="x">Продукт</th><th data-sort="x">Уязвимость</th><th data-sort="x">Роли</th><th data-sort="x">Серверов</th></tr></thead><tbody>' +
      rows.slice(0, 40).map(function (k) {
        return '<tr><td class="nw">' + ymd(k.added) + '</td><td class="nw mono"' + tipA('<b>' + h(k.cve) + '</b>' + h(k.desc || '')) + '>' + h(k.cve) + (k.ransom ? ' <span class="sr-tag" style="color:#ff4d5e;border-color:rgba(255,77,94,.5)">шифровальщики</span>' : '') + '</td>' +
          '<td>' + h(k.vendor) + ' ' + h(k.product) + '</td><td>' + h(k.name) + '</td><td>' + k.roles.map(function (r) { return h(r === 'windows' ? 'все серверы Windows' : (ROLE[r] || {}).title || r); }).join(', ') + '</td>' +
          '<td class="nw">' + fmtN(k.hosts) + (k.open ? ' <em class="vu-open">' + fmtN(k.open) + ' без исправлений</em>' : ' <span class="vu-okt">закрыто</span>') + '</td></tr>';
      }).join('') + '</tbody></table></div>' : '<div class="sr-empty">За период в каталоге нет уязвимостей по продуктам ролей этих серверов.</div>';
    $('vu-kev').innerHTML = head + tbl + '<div class="vu-srcnote">Источник: CISA Known Exploited Vulnerabilities Catalog (cisa.gov)' + (s.ver ? ', версия каталога ' + h(s.ver) : '') + (s.at ? ', получен ' + h(s.at) : '') + (s.offline ? ' — последняя удачная загрузка, сейчас источник недоступен' : '') +
      '. Соответствие — по производителю и продукту роли сервера; уязвимость закрывается установкой обновлений производителя, поэтому «без исправлений» — серверы с неустановленными обновлениями безопасности или без поддержки ОС.</div>';
  }

  // --- журнал ---
  var KN = { wu: 'Обновления', wuerr: 'Центр обновления', av: 'Антивирус', rdp: 'RDP / подбор паролей' };
  function events() {
    var cl = {}; sel().forEach(function (x) { cl[x.cid] = 1; });
    var l = (D.events || []).filter(function (e) {
      if (F.client && e.c !== F.client) return false;
      if (F.chk && e.k !== F.chk) return false;
      if (F.q) { var q = F.q.toLowerCase(); if ((e.ti + ' ' + (e.h || '') + ' ' + ((CL[e.c] || {}).name || '')).toLowerCase().indexOf(q) < 0) return false; }
      return true;
    });
    $('vu-ev').innerHTML = l.length ? '<div class="sr-tbl-wrap"><table class="sr-tbl"><thead><tr><th data-sort="x">Начало</th><th data-sort="x">Клиент</th><th data-sort="x">Сервер</th><th data-sort="x">Вид</th><th data-sort="x">Событие</th><th data-sort="x">Длилось</th></tr></thead><tbody>' +
      l.slice(0, 300).map(function (e) {
        var dur = e.e ? Math.round((new Date(e.e) - new Date(e.t)) / 60000) : -1;
        return '<tr><td class="nw"><span class="sr-sev ' + h(e.s) + '"></span>' + fmtDT(e.t) + '</td><td>' + h((CL[e.c] || {}).name || '—') + '</td><td>' + h(e.h || '—') + '</td><td class="nw">' + h(KN[e.k] || e.k) + '</td><td>' + h(e.ti) + '</td>' +
          '<td class="nw">' + (dur < 0 ? '<b style="color:var(--warn)">не закрыто</b>' : dur < 60 ? dur + ' мин' : dur < 2880 ? Math.round(dur / 60) + ' ч' : Math.round(dur / 1440) + ' дн') + '</td></tr>';
      }).join('') + '</tbody></table></div>' + (l.length > 300 ? '<div class="sr-cnt" style="margin-top:8px">Показаны 300 из ' + fmtN(l.length) + '</div>' : '') : '<div class="sr-empty">За период инцидентов защищённости не было</div>';
  }

  // --- почему это важно ---
  function why() {
    $('vu-why').innerHTML = '<div class="vu-whys">' + (D.checks || []).map(function (c) {
      var chain = (c.why || '').split('→').map(function (s) { return s.trim(); }).filter(Boolean);
      return '<div class="vu-whyc"><b>' + h(c.title) + '</b><div class="vu-chain">' + chain.map(function (s, i) { return '<span class="st' + (i === chain.length - 1 ? ' end' : '') + '">' + h(s) + '</span>'; }).join('<span class="ar">→</span>') + '</div><div class="fx">' + h(c.fix) + '</div></div>';
    }).join('') + '</div>';
  }

  function render() { kpis(); chips(); roles(); band(); timeline(); weak(); matrix(); kevCard(); events(); }
  function toggle(k, v) { F[k] = F[k] === v ? '' : v; render(); }
  document.addEventListener('click', function (e) {
    var t = e.target.closest ? e.target.closest('[data-frole],[data-fchk],[data-fband],[data-fcl],[data-unf],[data-sort],[data-open]') : null;
    if (!t) return;
    if (t.hasAttribute('data-fcl')) { e.preventDefault(); e.stopPropagation(); return toggle('client', t.getAttribute('data-fcl')); }
    if (t.hasAttribute('data-frole')) return toggle('role', t.getAttribute('data-frole'));
    if (t.hasAttribute('data-fchk')) return toggle('chk', t.getAttribute('data-fchk'));
    if (t.hasAttribute('data-fband')) return toggle('band', t.getAttribute('data-fband'));
    if (t.hasAttribute('data-unf')) { var k = t.getAttribute('data-unf'); if (k === '*') { F.role = F.chk = F.band = F.client = F.q = ''; } else F[k] = ''; return render(); }
    if (t.hasAttribute('data-sort')) {
      var c = t.getAttribute('data-sort'); if (c === 'x') return;
      if (sortBy.col === c) sortBy.asc = !sortBy.asc; else { sortBy.col = c; sortBy.asc = c !== 'crit'; }
      return matrix();
    }
    if (t.hasAttribute('data-open')) { var id = t.getAttribute('data-open'); open[id] = !open[id]; return matrix(); }
  });
  var qT = null;
  document.addEventListener('input', function (e) {
    if (e.target && e.target.id === 'vu-q') {
      clearTimeout(qT);
      qT = setTimeout(function () { F.q = e.target.value.trim(); kpis(); roles(); band(); weak(); matrix(); kevCard(); events(); }, 200);
    }
  });
  // печать: раскрыть серверы с находками, чтобы в PDF была цепочка и что сделать
  window.addEventListener('beforeprint', function () { hosts.forEach(function (x) { if (x.crit || x.warn) open[x.id] = true; }); matrix(); });
  var cs = document.getElementById('sr-client');
  if (cs) cs.addEventListener('change', function () { cs.form.submit(); });
  render();
  why();
})();
