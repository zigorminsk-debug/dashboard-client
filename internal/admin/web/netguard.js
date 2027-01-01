// Контроль локальной сети (1.0.309): /api/security/netguard — интерактивный
// отчёт для расследования. Данные — JSON в <script type="application/json"
// id="nm-ng-data"> (netguard.go): последний отчёт главного агента (события
// за период, новые первыми, и сводки по всему журналу за период).
// Перекрёстные фильтры: вид события, учётная запись, адрес, папка, компьютер,
// день, час суток, поиск. Находки для расследования строятся по правилам
// «причина → последствие». Таблица сортируется; выгрузка CSV — для
// приложения к акту расследования.
(function () {
  'use strict';
  var el = document.getElementById('nm-ng-data');
  var root = document.getElementById('sr-root');
  if (!el || !root) return;
  var P;
  try { P = JSON.parse(el.textContent); } catch (e) { root.textContent = 'Нет данных отчёта'; return; }
  var D = P.data, C = P.client || {};

  function h(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function fmtN(n) { return Number(n || 0).toLocaleString('ru-RU'); }
  function pl(v, a, b, c) { var n10 = v % 10, n100 = v % 100; return n10 === 1 && n100 !== 11 ? a : n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14) ? b : c; }
  function pad(n) { return (n < 10 ? '0' : '') + n; }
  function ymdOf(s) { var d = new Date(s); return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); }
  function fmtD(s) { var d = new Date(s); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.' + d.getFullYear(); }
  function fmtDT(s) { var d = new Date(s); return fmtD(s) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()); }
  function ymd(s) { var p = String(s).split('-'); return p.length === 3 ? p[2] + '.' + p[1] + '.' + p[0] : s; }
  function tipA(html) { return ' data-tip="' + h(html) + '"'; }
  function $(id) { return document.getElementById(id); }
  function size(b) { return b >= 1073741824 ? (b / 1073741824).toFixed(1) + ' ГБ' : b >= 1048576 ? (b / 1048576).toFixed(1) + ' МБ' : Math.max(1, Math.round((b || 0) / 1024)) + ' КБ'; }

  var KIND = {
    'log-cleared': ['Очистка журнала', '#c86bff', 'Журнал безопасности очищен — так заметают следы после взлома'],
    'lockout': ['Блокировка учётной записи', '#ff4d5e', 'Учётная запись заблокирована после серии неверных паролей'],
    'logon-fail': ['Неудачный вход', '#ff8a3d', 'Неверный пароль или несуществующая учётная запись при входе по сети, RDP или Kerberos'],
    'share-deny': ['Отказ в доступе', '#ffb020', 'Попытка открыть, изменить или удалить файл в общей папке без прав'],
    'device-new': ['Новое устройство', '#2ee8a5', 'В сети появилось устройство, которого раньше не было'],
    'device-mac': ['Адрес у другого MAC', '#ffd54a', 'Адрес IP ответил с другим MAC: замена оборудования или перехват трафика'],
    'share-gone': ['Общая папка удалена', '#a07bff', 'С сервера исчезла общая папка'],
    'share-new': ['Новая общая папка', '#7b8ea3', 'На сервере появилась общая папка'],
    'share-access': ['Доступ к папке', '#3aa0ff', 'Подключение к контролируемой общей папке']
  };
  var ORDER = ['log-cleared', 'lockout', 'logon-fail', 'share-deny', 'device-new', 'device-mac', 'share-gone', 'share-new', 'share-access'];
  function kd(k) { return KIND[k] || [k, '#7b8ea3', '']; }
  function n(e) { return e.n > 1 ? e.n : 1; }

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

  var st = C.store;
  if (!D) {
    $('sr-kpis').innerHTML = '';
    root.innerHTML = '<section class="sr-card"><div class="sr-empty">Отчёт ещё не сформирован. В Zentrix CSL откройте «Безопасность → Контроль сети», выберите организацию, укажите период и условия и нажмите «Сформировать» — главный агент пришлёт события со следующим отчётом. Затем обновите эту страницу.' +
      (C.storeWhy ? '<br><br>⚠ ' + h(C.storeWhy) : '') + '</div></section>';
    return;
  }
  var items = (D.items || []).map(function (e, i) {
    if (!e.last || String(e.last).indexOf('0001') === 0 || e.last === e.t) e.last = '';
    e.i = i; e.day = ymdOf(e.t); e.hour = new Date(e.t).getHours(); e.ip2 = e.ip || e.ws || '';
    e.shk = e.share ? (e.host ? e.host + '\\' + e.share : e.share) : '';
    e.s = [kd(e.k)[0], e.host, e.user, e.ip, e.ws, e.share, e.path, e.mac, e.text].join(' ').toLowerCase();
    return e;
  });

  var F = { k: '', user: '', ip: '', share: '', host: '', day: '', hour: '', q: '' };
  var sortBy = { col: 't', asc: false }, shown = 300;
  function active() { return F.k || F.user || F.ip || F.share || F.host || F.day || F.hour !== '' || F.q; }
  function pass(e, skip) {
    if (F.k && skip !== 'k' && e.k !== F.k) return false;
    if (F.user && skip !== 'user' && (e.user || '').toLowerCase() !== F.user.toLowerCase()) return false;
    if (F.ip && skip !== 'ip' && e.ip2 !== F.ip) return false;
    if (F.share && skip !== 'share' && e.shk.toLowerCase() !== F.share.toLowerCase()) return false;
    if (F.host && skip !== 'host' && (e.host || '').toLowerCase() !== F.host.toLowerCase()) return false;
    if (F.day && skip !== 'day' && e.day !== F.day) return false;
    if (F.hour !== '' && skip !== 'hour' && e.hour !== +F.hour) return false;
    if (F.q && skip !== 'q') {
      var ws = F.q.toLowerCase().split(/\s+/);
      for (var i = 0; i < ws.length; i++) if (ws[i] && e.s.indexOf(ws[i]) < 0) return false;
    }
    return true;
  }
  function sel(skip) { return items.filter(function (e) { return pass(e, skip); }); }
  function sum(list) { var t = 0; list.forEach(function (e) { t += n(e); }); return t; }

  // --- KPI ---
  function kpis() {
    var l = active() ? sel() : null;
    function cnt(k) { if (!l) return (D.kinds || {})[k] || 0; var t = 0; l.forEach(function (e) { if (e.k === k) t += n(e); }); return t; }
    var total = l ? sum(l) : D.total;
    var users = {}, ips = {};
    (l || items).forEach(function (e) { if (e.user) users[e.user.toLowerCase()] = 1; if (e.ip2) ips[e.ip2] = 1; });
    function k(v, label, small, c) { return '<div class="sr-kpi" style="--c:' + c + '"><b>' + h(v) + '</b><span>' + h(label) + '</span>' + (small ? '<small>' + h(small) + '</small>' : '') + '</div>'; }
    $('sr-kpis').innerHTML =
      k(fmtN(total), pl(total, 'событие', 'события', 'событий') + (l ? ' под фильтрами' : ' за период'), fmtN(l ? l.length : D.rows) + ' записей (повторы за час сложены)', '#2ee8a5') +
      k(fmtN(cnt('share-deny')), 'отказов в доступе к папкам', 'попытки получить данные без прав', '#ffb020') +
      k(fmtN(cnt('logon-fail') + cnt('lockout')), 'неудачных входов и блокировок', cnt('lockout') ? 'блокировок: ' + fmtN(cnt('lockout')) : 'подбор пароля изнутри сети', '#ff4d5e') +
      k(fmtN(cnt('device-new') + cnt('device-mac')), 'новых и подменённых устройств', 'несанкционированные подключения', '#22c38e') +
      k(fmtN(cnt('log-cleared')), 'очисток журнала', cnt('log-cleared') ? 'заметание следов — разберитесь в первую очередь' : 'следы не заметали', cnt('log-cleared') ? '#ff4d5e' : '#7b8ea3') +
      k(fmtN(Object.keys(users).length) + ' / ' + fmtN(Object.keys(ips).length), 'учётных записей / адресов', 'в загруженных событиях', '#3aa0ff') +
      (st ? k(st.days + ' дн.', 'журнал на главном агенте', size(st.size) + (st.oldest ? ' · с ' + ymd(st.oldest) : '') + ' · хранение ' + (st.keep || C.keep) + ' дн.', '#a07bff') : '');
  }

  function card(w, k, title, hint, id) {
    return '<section class="sr-card ' + w + ' sr-fade"><div class="sr-head"><div class="grow"><div class="k">' + h(k) + '</div><h2>' + h(title) + '</h2>' +
      (hint ? '<div class="hint">' + h(hint) + '</div>' : '') + '</div><div id="' + id + '-x"></div></div><div id="' + id + '"></div></section>';
  }
  root.innerHTML =
    '<div class="sr-filters" id="sr-f"></div>' +
    (D.trunc ? '<div class="ng-note">В отчёте последние ' + fmtN(items.length) + ' записей из ' + fmtN(D.rows) + ' — сводки вверху и «по дням» посчитаны по всем, фильтры и таблица — по загруженным. Для полного разбора сузьте период или условия в Zentrix CSL.</div>' : '') +
    (D.err ? '<div class="ng-note">⚠ ' + h(D.err) + '</div>' : '') +
    '<div class="sr-grid">' +
    card('w8', 'Динамика', 'События по дням', 'Щелчок по дню — только его события', 'ng-days') +
    card('w4', 'Виды', 'Что происходило', 'Щелчок — фильтр по виду', 'ng-kinds') +
    card('w6', 'Находки', 'Для расследования', 'Правила «причина → последствие» по событиям под фильтрами', 'ng-find') +
    card('w6', 'Время', 'По часам суток', 'Ночная активность (20:00–08:00) — повод проверить, кто работал', 'ng-hours') +
    card('w3', 'Кто', 'Учётные записи', '', 'ng-users') +
    card('w3', 'Откуда', 'Адреса и компьютеры', '', 'ng-ips') +
    card('w3', 'Куда', 'Общие папки', '', 'ng-shares') +
    card('w3', 'Где', 'Компьютеры', '', 'ng-hosts') +
    card('', 'Журнал', 'События', 'Новые первыми; столбцы сортируются', 'ng-tbl') +
    '</div>';

  function chips() {
    var c = [];
    if (F.k) c.push(['k', 'Вид: ' + kd(F.k)[0]]);
    if (F.user) c.push(['user', 'Учётная запись: ' + F.user]);
    if (F.ip) c.push(['ip', 'Откуда: ' + F.ip]);
    if (F.share) c.push(['share', 'Папка: ' + F.share]);
    if (F.host) c.push(['host', 'Компьютер: ' + F.host]);
    if (F.day) c.push(['day', 'День: ' + ymd(F.day)]);
    if (F.hour !== '') c.push(['hour', 'Час: ' + F.hour + ':00–' + F.hour + ':59']);
    $('sr-f').innerHTML = (c.length ? '<span class="lbl">Фильтры</span>' + c.map(function (x) { return '<span class="sr-chip">' + h(x[1]) + '<button type="button" data-unf="' + x[0] + '" aria-label="Снять">×</button></span>'; }).join('') + '<button type="button" class="sr-reset" data-unf="*">сбросить всё</button>'
      : '<span class="lbl hint-only">Щелчок по дню, часу, виду, учётной записи, адресу или папке сужает весь отчёт</span>') +
      '<input class="sr-search sr-src ng-q" id="ng-q" placeholder="Поиск: учётная запись, адрес, папка, файл, MAC…" value="' + h(F.q) + '">';
  }

  function days() {
    var by = {}, keys;
    if (!active() || (F.day && !F.k && !F.user && !F.ip && !F.share && !F.host && F.hour === '' && !F.q)) {
      Object.keys(D.byDay || {}).forEach(function (d) { by[d] = D.byDay[d]; });
    } else {
      sel('day').forEach(function (e) { (by[e.day] = by[e.day] || {})[e.k] = (by[e.day][e.k] || 0) + n(e); });
    }
    // все дни периода, в том числе пустые
    var from = new Date(D.from), to = new Date(D.to), list = [];
    for (var d = new Date(from.getFullYear(), from.getMonth(), from.getDate()); d <= to && list.length < 400; d.setDate(d.getDate() + 1)) list.push(d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()));
    keys = list;
    var max = 1;
    keys.forEach(function (k) { var t = 0; for (var x in (by[k] || {})) t += by[k][x]; if (t > max) max = t; });
    var W = 860, H = 220, L = 34, B = 24, T = 6, nn = keys.length || 1, gw = (W - L) / nn, bw = Math.max(1.5, Math.min(22, gw * .75));
    var s = '';
    for (var g = 0; g <= 4; g++) { var y = T + (H - T - B) * (1 - g / 4); s += '<line x1="' + L + '" x2="' + W + '" y1="' + y.toFixed(1) + '" y2="' + y.toFixed(1) + '" class="gl"/><text x="' + (L - 6) + '" y="' + (y + 4).toFixed(1) + '" text-anchor="end" class="ax">' + Math.round(max * g / 4) + '</text>'; }
    keys.forEach(function (k, i) {
      var x = L + gw * i + (gw - bw) / 2, y = H - B, t = 0, segs = '', tipTxt = '<b>' + ymd(k) + '</b>';
      ORDER.forEach(function (kk) {
        var v = (by[k] || {})[kk]; if (!v) return;
        var hh = (H - T - B) * v / max; y -= hh; t += v;
        segs += '<rect x="' + x.toFixed(1) + '" y="' + y.toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + Math.max(.5, hh).toFixed(1) + '" fill="' + kd(kk)[1] + '"/>';
        tipTxt += h(kd(kk)[0]) + ': ' + fmtN(v) + '<br>';
      });
      if (!t) tipTxt += 'событий нет';
      s += '<g class="ng-d' + (F.day === k ? ' on' : F.day ? ' dim' : '') + '" data-fday="' + k + '"' + tipA(tipTxt) + '><rect x="' + (L + gw * i).toFixed(1) + '" y="' + T + '" width="' + gw.toFixed(1) + '" height="' + (H - T - B) + '" fill="transparent"/>' + segs + '</g>';
      if (nn <= 14 || i % Math.ceil(nn / 10) === 0) s += '<text x="' + (L + gw * i + gw / 2).toFixed(1) + '" y="' + (H - 6) + '" text-anchor="middle" class="ax">' + ymd(k).slice(0, 5) + '</text>';
    });
    $('ng-days').innerHTML = '<svg class="sr-svg" viewBox="0 0 ' + W + ' ' + H + '">' + s + '</svg>';
  }

  function kinds() {
    var c = {}, tot = 0;
    if (active()) sel('k').forEach(function (e) { c[e.k] = (c[e.k] || 0) + n(e); });
    else Object.keys(D.kinds || {}).forEach(function (k) { c[k] = D.kinds[k]; });
    ORDER.forEach(function (k) { tot += c[k] || 0; });
    var l = ORDER.filter(function (k) { return c[k]; });
    $('ng-kinds').innerHTML = l.length ? '<div class="sr-legend">' + l.map(function (k) {
      return '<div class="sr-li' + (F.k === k ? ' on' : '') + '" data-fk="' + k + '"' + tipA('<b>' + h(kd(k)[0]) + '</b>' + h(kd(k)[2])) + '><i style="background:' + kd(k)[1] + '"></i><span>' + h(kd(k)[0]) + '</span><b>' + fmtN(c[k]) + '</b><small>' + Math.round(c[k] * 100 / (tot || 1)) + '%</small></div>';
    }).join('') + '</div>' : '<div class="sr-empty">Событий нет</div>';
  }

  function hours() {
    var c = [];
    for (var i = 0; i < 24; i++) c.push(0);
    if (active()) sel('hour').forEach(function (e) { c[e.hour] += n(e); });
    else (D.byHour || []).forEach(function (v, i) { c[i] = v; });
    var max = Math.max.apply(null, c.concat([1]));
    $('ng-hours').innerHTML = '<div class="ng-hrs">' + c.map(function (v, i) {
      var night = i < 8 || i >= 20;
      return '<div class="ng-hb' + (F.hour !== '' && +F.hour === i ? ' on' : F.hour !== '' ? ' dim' : '') + '" data-fhour="' + i + '"' + tipA('<b>' + i + ':00–' + i + ':59</b>' + fmtN(v) + ' ' + pl(v, 'событие', 'события', 'событий') + (night ? '<br>нерабочее время' : '')) + '><i style="height:' + (v / max * 100).toFixed(1) + '%;background:' + (night ? '#c86bff' : '#2ee8a5') + '"></i><span>' + (i % 2 ? '' : i) + '</span></div>';
    }).join('') + '</div>';
  }

  function tops(id, key, field, srv) {
    var list;
    if (active()) {
      var m = {};
      sel(key).forEach(function (e) { var v = e[field]; if (!v) return; var kk = v.toLowerCase(); var x = m[kk] || (m[kk] = { key: v, n: 0, k: {} }); x.n += n(e); x.k[e.k] = (x.k[e.k] || 0) + n(e); });
      list = Object.keys(m).map(function (k) { return m[k]; }).sort(function (a, b) { return b.n - a.n; });
    } else list = srv || [];
    var max = list.length ? list[0].n : 1;
    $(id).innerHTML = list.length ? '<div class="ng-tl">' + list.slice(0, 12).map(function (x) {
      var segs = ORDER.filter(function (k) { return x.k && x.k[k]; }).map(function (k) { return '<span style="width:' + (x.k[k] / max * 100).toFixed(1) + '%;background:' + kd(k)[1] + '"></span>'; }).join('');
      return '<div class="ng-tr' + (F[key] && F[key].toLowerCase() === x.key.toLowerCase() ? ' on' : '') + '" data-f' + key + '="' + h(x.key) + '"' + tipA('<b>' + h(x.key) + '</b>' + ORDER.filter(function (k) { return x.k && x.k[k]; }).map(function (k) { return h(kd(k)[0]) + ': ' + fmtN(x.k[k]); }).join('<br>')) +
        '><div class="ng-tn"><span>' + h(x.key) + '</span><b>' + fmtN(x.n) + '</b></div><div class="sr-track">' + segs + '</div></div>';
    }).join('') + '</div>' : '<div class="sr-empty">—</div>';
  }

  // Находки: правила по событиям под фильтрами.
  function findings() {
    var l = sel(), out = [];
    var byIP = {}, byUser = {}, cleared = [], lock = {}, night = 0, nightU = {}, devs = [], macs = [], gone = [];
    l.forEach(function (e) {
      if (e.k === 'logon-fail' && e.ip2) { var x = byIP[e.ip2] || (byIP[e.ip2] = { n: 0, users: {} }); x.n += n(e); if (e.user) x.users[e.user] = 1; }
      if (e.k === 'share-deny') { var u = byUser[e.user || '?'] || (byUser[e.user || '?'] = { n: 0, sh: {} }); u.n += n(e); if (e.shk) u.sh[e.shk] = 1; }
      if (e.k === 'log-cleared') cleared.push(e);
      if (e.k === 'lockout' && e.user) lock[e.user] = (lock[e.user] || 0) + 1;
      if (e.k === 'share-access' && (e.hour < 7 || e.hour >= 21)) { night += n(e); if (e.user) nightU[e.user] = 1; }
      if (e.k === 'device-new') devs.push(e);
      if (e.k === 'device-mac') macs.push(e);
      if (e.k === 'share-gone') gone.push(e);
    });
    function add(sev, title, chain, f) { out.push({ sev: sev, title: title, chain: chain, f: f }); }
    cleared.forEach(function (e) { add('crit', 'Очищен журнал безопасности на ' + (e.host || '?') + ' (' + fmtDT(e.t) + ', ' + (e.user || 'кто — неизвестно') + ')', ['очистка журнала', 'скрыты следы входа и действий', 'инцидент не расследовать по журналу сервера'], { host: e.host || '' }); });
    Object.keys(byIP).sort(function (a, b) { return byIP[b].n - byIP[a].n; }).forEach(function (ip) {
      var x = byIP[ip]; if (x.n < 10) return;
      var us = Object.keys(x.users);
      add(x.n >= 100 ? 'crit' : 'warn', 'Подбор пароля с ' + ip + ': ' + fmtN(x.n) + ' неудачных входов, учётных записей ' + us.length, ['заражённый компьютер или злоумышленник в сети', 'подбор паролей (' + us.slice(0, 3).join(', ') + (us.length > 3 ? '…' : '') + ')', 'вход под чужой учётной записью → доступ к данным'], { ip: ip });
    });
    Object.keys(lock).forEach(function (u) { add('warn', 'Блокировка учётной записи ' + u + (lock[u] > 1 ? ' (' + lock[u] + ' раза)' : ''), ['неверный пароль много раз подряд', 'блокировка — сотрудник не может работать', 'если это подбор — ищите источник по адресу'], { user: u }); });
    Object.keys(byUser).sort(function (a, b) { return byUser[b].n - byUser[a].n; }).slice(0, 5).forEach(function (u) {
      var x = byUser[u]; if (x.n < 3) return;
      var sh = Object.keys(x.sh);
      add('warn', 'Попытки доступа без прав: ' + u + ' — ' + fmtN(x.n) + ' отказов' + (sh.length ? ' (' + sh.slice(0, 2).join(', ') + (sh.length > 2 ? '…' : '') + ')' : ''), ['попытка открыть чужие данные', 'отказ по правам (защита сработала)', 'проверьте: любопытство, чужая учётная запись или вредоносная программа'], { user: u === '?' ? '' : u, k: 'share-deny' });
    });
    if (night >= 5) add('info', 'Ночные подключения к папкам: ' + fmtN(night) + ' (' + Object.keys(nightU).slice(0, 4).join(', ') + ')', ['работа с данными в нерабочее время', 'так выглядят и переработки, и вынос данных', 'сверьте с графиком сотрудников'], { k: 'share-access' });
    if (devs.length) add(devs.length >= 5 ? 'warn' : 'info', 'Новых устройств в сети: ' + devs.length + ' (' + devs.slice(0, 3).map(function (e) { return e.ip + (e.text ? ' ' + e.text : ''); }).join('; ') + ')', ['неизвестное устройство подключилось к сети', 'возможен несанкционированный доступ к ресурсам', 'отметьте знакомые «Известное», чужие — отключите'], { k: 'device-new' });
    macs.forEach(function (e) { add(e.sev === 'warning' ? 'warn' : 'info', 'Адрес ' + e.ip + ' теперь у устройства ' + (e.mac || '') + ' (' + (e.text || '') + ')', ['другой MAC у знакомого адреса', 'замена оборудования — или подмена ARP', 'перехват трафика и паролей'], { ip: e.ip }); });
    gone.forEach(function (e) { add(e.sev === 'warning' ? 'warn' : 'info', 'Удалена общая папка ' + e.shk, ['папку удалили', 'контроль доступа к ней прекращён', 'проверьте, кто и зачем'], { share: e.shk }); });
    var col = { crit: '#ff4d5e', warn: '#ffb020', info: '#3aa0ff' };
    $('ng-find').innerHTML = out.length ? '<div class="ng-fl">' + out.slice(0, 12).map(function (x, i) {
      return '<div class="ng-fi" style="--c:' + col[x.sev] + '" data-find="' + i + '"><b>' + h(x.title) + '</b><div class="ng-ch">' + x.chain.map(h).join(' <i>→</i> ') + '</div></div>';
    }).join('') + '</div>' : '<div class="sr-empty">Подозрительного не найдено — по событиям под фильтрами правила не сработали.</div>';
    findings.list = out;
  }

  var COLS = [['t', 'Когда'], ['k', 'Событие'], ['host', 'Компьютер'], ['user', 'Кто'], ['ip2', 'Откуда'], ['shk', 'Папка / файл'], ['text', 'Подробности']];
  function table() {
    var l = sel();
    var c = sortBy.col, dir = sortBy.asc ? 1 : -1;
    l.sort(function (a, b) {
      var x = c === 't' ? a.t : c === 'n' ? n(a) : (a[c] || ''), y = c === 't' ? b.t : c === 'n' ? n(b) : (b[c] || '');
      return (x < y ? -1 : x > y ? 1 : a.i - b.i) * dir;
    });
    $('ng-tbl-x').innerHTML = '<button type="button" class="sr-btn" id="ng-csv" title="Выгрузить события под фильтрами в CSV (Excel)">⬇ CSV</button>';
    $('ng-tbl').innerHTML = l.length ? '<div class="sr-tbl-wrap"><table class="sr-tbl"><thead><tr>' + COLS.map(function (x) {
      return '<th data-sort="' + x[0] + '" class="' + (sortBy.col === x[0] ? 's' + (sortBy.asc ? ' asc' : '') : '') + '">' + h(x[1]) + '</th>';
    }).join('') + '</tr></thead><tbody>' + l.slice(0, shown).map(function (e) {
      return '<tr><td class="nw">' + h(fmtDT(e.t)) + (e.last ? '<div class="ng-m">до ' + h(fmtDT(e.last).slice(11)) + '</div>' : '') + '</td>' +
        '<td><span class="ng-k" style="--c:' + kd(e.k)[1] + '">' + h(kd(e.k)[0]) + (n(e) > 1 ? ' ×' + fmtN(n(e)) : '') + '</span></td>' +
        '<td><a href="#" data-fhost="' + h(e.host || '') + '">' + h(e.host || '—') + '</a></td>' +
        '<td>' + (e.user ? '<a href="#" data-fuser="' + h(e.user) + '">' + h(e.user) + '</a>' : '—') + '</td>' +
        '<td>' + (e.ip2 ? '<a href="#" data-fip="' + h(e.ip2) + '">' + h(e.ip2) + '</a>' : '') + (e.ws && e.ip ? '<div class="ng-m">' + h(e.ws) + '</div>' : '') + (e.mac ? '<div class="ng-m mono">' + h(e.mac) + '</div>' : '') + '</td>' +
        '<td>' + (e.shk ? '<a href="#" data-fshare="' + h(e.shk) + '">📁 ' + h(e.share) + '</a>' : '') + (e.path ? '<div class="ng-m mono">' + h(e.path) + '</div>' : '') + '</td>' +
        '<td class="ng-t ' + h(e.sev || '') + '">' + h(e.text || '') + '</td></tr>';
    }).join('') + '</tbody></table></div>' + (l.length > shown ? '<button type="button" class="sr-more" id="ng-more">Показать ещё (' + fmtN(l.length - shown) + ')</button>' : '') : '<div class="sr-empty">Нет событий под фильтрами</div>';
    table.list = l;
  }

  function csv() {
    var l = table.list || [], rows = [['Когда', 'До', 'Событие', 'Повторов', 'Важность', 'Компьютер', 'Учётная запись', 'Адрес', 'Компьютер-источник', 'MAC', 'Папка', 'Файл', 'Подробности']];
    l.forEach(function (e) { rows.push([fmtDT(e.t), e.last ? fmtDT(e.last) : '', kd(e.k)[0], n(e), e.sev || '', e.host || '', e.user || '', e.ip || '', e.ws || '', e.mac || '', e.share || '', e.path || '', e.text || '']); });
    var s = '\ufeff' + rows.map(function (r) { return r.map(function (v) { v = String(v); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; }).join(';'); }).join('\r\n');
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([s], { type: 'text/csv;charset=utf-8' }));
    a.download = 'netguard-' + (C.name || 'report').replace(/[^\wа-яА-ЯёЁ-]+/g, '_') + '-' + ymdOf(D.from) + '-' + ymdOf(D.to) + '.csv';
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }

  function draw() {
    kpis(); chips(); days(); kinds(); hours(); findings();
    tops('ng-users', 'user', 'user', D.users); tops('ng-ips', 'ip', 'ip2', D.ips); tops('ng-shares', 'share', 'shk', D.shares); tops('ng-hosts', 'host', 'host', D.hosts);
    table();
  }
  draw();

  function toggle(k, v) { F[k] = String(F[k]) === String(v) ? '' : v; shown = 300; draw(); }
  root.addEventListener('click', function (e) {
    var t = e.target.closest && e.target.closest('[data-unf],[data-fk],[data-fday],[data-fhour],[data-fuser],[data-fip],[data-fshare],[data-fhost],[data-sort],[data-find],#ng-more,#ng-csv');
    if (!t) return;
    if (t.tagName === 'A') e.preventDefault();
    var d = t.dataset;
    if (d.unf) { if (d.unf === '*') F = { k: '', user: '', ip: '', share: '', host: '', day: '', hour: '', q: '' }; else F[d.unf] = ''; shown = 300; draw(); return; }
    if (d.fk) return toggle('k', d.fk);
    if (d.fday) return toggle('day', d.fday);
    if (d.fhour !== undefined) return toggle('hour', +d.fhour);
    if (d.fuser !== undefined) return d.fuser && toggle('user', d.fuser);
    if (d.fip !== undefined) return d.fip && toggle('ip', d.fip);
    if (d.fshare !== undefined) return d.fshare && toggle('share', d.fshare);
    if (d.fhost !== undefined) return d.fhost && toggle('host', d.fhost);
    if (d.find !== undefined) { var f = (findings.list || [])[+d.find]; if (f) { Object.keys(f.f).forEach(function (k) { F[k] = f.f[k]; }); shown = 300; draw(); } return; }
    if (d.sort) { if (sortBy.col === d.sort) sortBy.asc = !sortBy.asc; else { sortBy.col = d.sort; sortBy.asc = d.sort !== 't'; } table(); return; }
    if (t.id === 'ng-more') { shown += 500; table(); return; }
    if (t.id === 'ng-csv') csv();
  });
  var qt;
  root.addEventListener('input', function (e) {
    if (e.target.id !== 'ng-q') return;
    clearTimeout(qt);
    qt = setTimeout(function () {
      F.q = e.target.value.trim(); shown = 300;
      kpis(); days(); kinds(); hours(); findings();
      tops('ng-users', 'user', 'user', D.users); tops('ng-ips', 'ip', 'ip2', D.ips); tops('ng-shares', 'share', 'shk', D.shares); tops('ng-hosts', 'host', 'host', D.hosts);
      table();
    }, 200);
  });
})();
