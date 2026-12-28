// Аналитика (1.0.279): рейтинг организаций от самой проблемной до самой
// стабильной и рейтинг самых распространённых проблем за неделю / месяц /
// год — графики и диаграммы (SVG и полосы на CSS), щелчок по организации
// или проблеме показывает подробности. Один и тот же код рисует карточку на
// странице «Отчёты» и отдельный интерактивный отчёт (/api/analytics/report):
// там данные лежат в <script type="application/json" id="nm-an-data">, а
// кода на странице нет (CSP script-src 'self').
//
// На странице «Отчёты» здесь же — выписка для заказа оборудования и
// температура в серверных с письмами организациям (views.reports.analytics).
(function () {
  'use strict';
  function h(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function num(v) { return (Math.round(v * 10) / 10).toLocaleString('ru-RU'); }
  function hrs(v) {
    if (!v) return '0 ч';
    if (v < 1) return Math.round(v * 60) + ' мин';
    if (v >= 48) return num(v / 24) + ' дн';
    return num(v) + ' ч';
  }
  function delta(cur, prev, lowerIsBetter) {
    if (!prev && !cur) return '';
    if (!prev) return '<span class="an-d an-up" title="В прошлом периоде не было">новое</span>';
    var p = Math.round((cur - prev) * 100 / prev);
    if (p === 0) return '<span class="an-d" title="Как в прошлом периоде">=</span>';
    var worse = lowerIsBetter ? p > 0 : p < 0;
    return '<span class="an-d ' + (worse ? 'an-up' : 'an-down') + '" title="К прошлому периоду: было ' + num(prev) + '">' + (p > 0 ? '▲ +' : '▼ ') + p + '%</span>';
  }
  var PAL = ['#e5484d', '#ff8c3a', '#e8a317', '#3aa0ff', '#9a6cf0', '#22b366', '#00b8c4', '#e65194', '#8d6e63', '#7b8ea3'];
  // цвет места в рейтинге: от красного (проблемные) к зелёному (стабильные)
  function rankColor(score, max) {
    if (!score) return '#22b366';
    var k = Math.min(1, score / (max || 1));
    if (k > 0.66) return '#e5484d';
    if (k > 0.33) return '#ff8c3a';
    if (k > 0.1) return '#e8a317';
    return '#9bc53d';
  }
  function verdict(r, max) {
    if (!r.score) return '<span class="an-tag an-ok">стабильно</span>';
    var k = r.score / (max || 1);
    if (k > 0.66) return '<span class="an-tag an-bad">проблемная</span>';
    if (k > 0.33) return '<span class="an-tag an-warn">требует внимания</span>';
    return '<span class="an-tag an-mid">единичные сбои</span>';
  }

  // donut — кольцевая диаграмма (SVG) долей видов проблем
  function donut(items, total) {
    var R = 70, r = 44, cx = 90, cy = 90, a0 = -Math.PI / 2, out = '';
    if (!total) return '';
    items.forEach(function (it, i) {
      var frac = it.n / total;
      if (frac <= 0) return;
      var a1 = a0 + frac * Math.PI * 2;
      if (frac >= 0.9999) a1 = a0 + Math.PI * 2 - 0.0001;
      var large = a1 - a0 > Math.PI ? 1 : 0;
      var p = function (rad, ang) { return (cx + rad * Math.cos(ang)).toFixed(2) + ' ' + (cy + rad * Math.sin(ang)).toFixed(2); };
      out += '<path data-an-kind="' + h(it.id || '') + '" fill="' + PAL[i % PAL.length] + '" d="M' + p(R, a0) + ' A' + R + ' ' + R + ' 0 ' + large + ' 1 ' + p(R, a1) +
        ' L' + p(r, a1) + ' A' + r + ' ' + r + ' 0 ' + large + ' 0 ' + p(r, a0) + ' Z"><title>' + h(it.title) + ': ' + it.n + ' (' + Math.round(frac * 100) + '%)</title></path>';
      a0 = a1;
    });
    return '<svg viewBox="0 0 180 180" class="an-donut">' + out + '<text x="90" y="86" text-anchor="middle" class="an-dn">' + total + '</text><text x="90" y="104" text-anchor="middle" class="an-dl">инцидентов</text></svg>';
  }

  // columns — столбцы динамики: критичные снизу, важные сверху
  function columns(tl) {
    var W = 900, H = 200, l = 34, b = 26, t = 10, max = 1;
    tl.forEach(function (x) { max = Math.max(max, x.crit + x.warn); });
    var step = Math.max(1, Math.ceil(max / 4)), top = step * 4;
    var bw = (W - l - 6) / Math.max(1, tl.length), out = '';
    for (var g = 0; g <= 4; g++) {
      var y = t + (H - t - b) * (1 - g / 4);
      out += '<line x1="' + l + '" x2="' + W + '" y1="' + y + '" y2="' + y + '" class="an-grid"/><text x="' + (l - 5) + '" y="' + (y + 4) + '" text-anchor="end" class="an-ax">' + (g * step) + '</text>';
    }
    var every = Math.ceil(tl.length / 16);
    tl.forEach(function (x, i) {
      var x0 = l + i * bw + bw * 0.15, w = bw * 0.7, sc = (H - t - b) / top;
      var hc = x.crit * sc, hw = x.warn * sc, base = H - b;
      out += '<g><title>' + h(x.label) + ': критичных ' + x.crit + ', важных ' + x.warn + '</title>' +
        '<rect x="' + x0.toFixed(1) + '" y="' + (base - hc).toFixed(1) + '" width="' + w.toFixed(1) + '" height="' + hc.toFixed(1) + '" fill="#e5484d"/>' +
        '<rect x="' + x0.toFixed(1) + '" y="' + (base - hc - hw).toFixed(1) + '" width="' + w.toFixed(1) + '" height="' + hw.toFixed(1) + '" fill="#e8a317"/>' +
        '<rect x="' + (l + i * bw).toFixed(1) + '" y="' + t + '" width="' + bw.toFixed(1) + '" height="' + (H - t - b) + '" fill="transparent"/></g>';
      if (i % every === 0) out += '<text x="' + (x0 + w / 2).toFixed(1) + '" y="' + (H - 8) + '" text-anchor="middle" class="an-ax">' + h(x.label) + '</text>';
    });
    return '<svg viewBox="0 0 ' + W + ' ' + H + '" class="an-cols" preserveAspectRatio="none">' + out + '</svg>';
  }

  function bars(list, max, color, attr) {
    return list.map(function (x) {
      var w = max ? Math.max(2, x.n * 100 / max) : 0;
      return '<div class="an-row' + (attr ? ' an-click" ' + attr(x) : '"') + '><div class="an-name" title="' + h(x.title) + '">' + h(x.title) + '</div><div class="an-bar"><i style="width:' + w + '%;background:' + (x.color || color) + '"></i></div><div class="an-val">' + x.n + '</div></div>';
    }).join('');
  }

  // render — весь отчёт в root. opts.link(clientId, name) — ссылка на организацию.
  function render(root, d, opts) {
    opts = opts || {};
    var cl = d.clients || [], kinds = d.kinds || [];
    var max = cl.length ? cl[0].score : 0;
    var st = { showAll: !!opts.showAll, client: '', kind: '' };
    var link = opts.link || function (id, name) { return h(name); };
    var kindTitle = {};
    kinds.forEach(function (k) { kindTitle[k.id] = k.title; });

    function draw() {
      var bad = cl.filter(function (c) { return c.score > 0; });
      var stable = cl.filter(function (c) { return !c.score; });
      var shown = st.showAll ? bad : bad.slice(0, 15);
      var html = '<div class="an-kpis">' +
        '<div class="an-kpi"><b>' + d.total + '</b><span>инцидентов ' + delta(d.total, d.totalPrev, true) + '</span></div>' +
        '<div class="an-kpi"><b class="an-cr">' + d.crit + '</b><span>критичных</span></div>' +
        '<div class="an-kpi"><b class="an-wr">' + d.warn + '</b><span>важных</span></div>' +
        '<div class="an-kpi"><b>' + hrs(d.downH) + '</b><span>длительность критичных</span></div>' +
        '<div class="an-kpi"><b>' + d.affected + ' / ' + cl.length + '</b><span>организаций со сбоями</span></div></div>';

      // рейтинг организаций
      html += '<div class="an-grid2"><div class="an-card"><h3>🏆 Рейтинг организаций <small>от самой проблемной до самой стабильной</small></h3>';
      if (!bad.length) html += '<div class="an-empty">За период ни одного инцидента — все организации стабильны.</div>';
      html += shown.map(function (c) {
        var w = max ? Math.max(3, c.score * 100 / max) : 0;
        return '<div class="an-row an-rk an-click' + (st.client === c.clientId ? ' an-sel' : '') + '" data-an-client="' + h(c.clientId) + '" title="Щёлкните — подробности">' +
          '<div class="an-rank">' + c.rank + '</div><div class="an-name">' + h(c.name) + (c.paused ? ' <span class="an-tag">пауза</span>' : '') + '</div>' +
          '<div class="an-bar"><i style="width:' + w + '%;background:' + rankColor(c.score, max) + '"></i></div>' +
          '<div class="an-val"><b>' + num(c.score) + '</b> ' + delta(c.score, c.prev, true) + '</div></div>';
      }).join('');
      if (bad.length > 15) html += '<button class="an-more" data-an-all>' + (st.showAll ? 'Свернуть' : 'Показать все проблемные (' + bad.length + ')') + '</button>';
      if (stable.length) html += '<div class="an-stable"><b>✓ Стабильные (0 баллов): ' + stable.length + '</b><div>' + stable.map(function (c) { return '<span class="an-chip">' + link(c.clientId, c.name) + '</span>'; }).join('') + '</div></div>';
      html += '<div class="an-note">' + h(d.formula) + '</div></div>';

      // самые распространённые проблемы
      var top = kinds.slice(0, 9), rest = kinds.slice(9), restN = 0;
      rest.forEach(function (k) { restN += k.n; });
      var dn = top.map(function (k) { return { id: k.id, title: k.title, n: k.n }; });
      if (restN) dn.push({ id: '', title: 'Остальные', n: restN });
      html += '<div class="an-card"><h3>📊 Самые распространённые проблемы <small>у скольких организаций · сколько раз</small></h3>';
      if (!kinds.length) html += '<div class="an-empty">Проблем за период не было.</div>';
      else {
        html += '<div class="an-donutwrap">' + donut(dn, d.total) + '<div class="an-legend">' + dn.map(function (k, i) {
          return '<div class="an-click' + (st.kind === k.id && k.id ? ' an-sel' : '') + '" data-an-kind="' + h(k.id) + '"><i style="background:' + PAL[i % PAL.length] + '"></i>' + h(k.title) + ' <b>' + k.n + '</b></div>';
        }).join('') + '</div></div>';
        html += '<table class="an-t"><tr><th>#</th><th>Проблема</th><th title="У скольких организаций">Орг.</th><th>Раз</th><th>Критичных</th><th>Длительность</th><th>К прошлому</th></tr>' +
          kinds.map(function (k, i) {
            return '<tr class="an-click' + (st.kind === k.id ? ' an-sel' : '') + '" data-an-kind="' + h(k.id) + '"><td>' + (i + 1) + '</td><td>' + h(k.title) + '</td><td><b>' + k.clients + '</b></td><td>' + k.n + '</td><td>' + (k.crit ? '<b class="an-cr">' + k.crit + '</b>' : '—') + '</td><td>' + hrs(k.hours) + '</td><td>' + delta(k.n, k.prev, true) + '</td></tr>';
          }).join('') + '</table>';
      }
      html += '</div></div>';

      // подробности выбранной организации / проблемы
      if (st.client) {
        var c = cl.filter(function (x) { return x.clientId === st.client; })[0];
        if (c) {
          var all = Object.keys(c.kinds || {}).map(function (id) { return { id: id, title: kindTitle[id] || id, n: c.kinds[id] }; }).sort(function (a, b) { return b.n - a.n; });
          var mk = all.length ? all[0].n : 0;
          html += '<div class="an-card an-detail"><h3>' + c.rank + ' место · ' + link(c.clientId, c.name) + ' ' + verdict(c, max) + '<button class="an-x" data-an-close title="Закрыть">✕</button></h3>' +
            '<div class="an-kpis"><div class="an-kpi"><b>' + num(c.score) + '</b><span>баллов ' + delta(c.score, c.prev, true) + '</span></div><div class="an-kpi"><b class="an-cr">' + c.crit + '</b><span>критичных</span></div>' +
            '<div class="an-kpi"><b class="an-wr">' + c.warn + '</b><span>важных</span></div><div class="an-kpi"><b>' + hrs(c.downH) + '</b><span>длительность критичных</span></div>' +
            '<div class="an-kpi"><b>' + c.open + '</b><span>открыто сейчас</span></div><div class="an-kpi"><b>' + c.servers + '</b><span>серверов</span></div></div>' +
            (all.length ? '<h4>Из чего складываются проблемы</h4>' + bars(all, mk, '#3aa0ff', function (x) { return 'data-an-kind="' + h(x.id) + '"'; }) : '') + '</div>';
        }
      }
      if (st.kind) {
        var k = kinds.filter(function (x) { return x.id === st.kind; })[0];
        if (k) {
          var by = (k.byClient || []).map(function (x) { return { id: x.id, title: x.title, n: x.n }; });
          html += '<div class="an-card an-detail"><h3>' + h(k.title) + ' <small>' + k.n + ' раз у ' + k.clients + ' организаций · критичных ' + k.crit + ' · ' + hrs(k.hours) + '</small><button class="an-x" data-an-close title="Закрыть">✕</button></h3>' +
            '<h4>У каких организаций чаще всего</h4>' + bars(by, by.length ? by[0].n : 0, '#ff8c3a', function (x) { return 'data-an-client="' + h(x.id) + '"'; }) + '</div>';
        }
      }

      // динамика и тепловая карта
      html += '<div class="an-card"><h3>📈 Динамика инцидентов <small><i class="an-sw" style="background:#e5484d"></i>критичные <i class="an-sw" style="background:#e8a317"></i>важные</small></h3>' + columns(d.timeline || []) + '</div>';
      var hk = kinds.slice(0, 8), hc = bad.slice(0, 12);
      if (hk.length && hc.length) {
        var hm = 1;
        hc.forEach(function (c) { hk.forEach(function (k) { hm = Math.max(hm, (c.kinds || {})[k.id] || 0); }); });
        html += '<div class="an-card"><h3>🔥 Тепловая карта <small>организации × проблемы (число инцидентов)</small></h3><div class="an-hmwrap"><table class="an-hm"><tr><th></th>' +
          hk.map(function (k) { return '<th title="' + h(k.title) + '"><div>' + h(k.title) + '</div></th>'; }).join('') + '</tr>' +
          hc.map(function (c) {
            return '<tr><td class="an-hmn">' + h(c.name) + '</td>' + hk.map(function (k) {
              var v = (c.kinds || {})[k.id] || 0;
              return '<td title="' + h(c.name) + ' — ' + h(k.title) + ': ' + v + '" style="background:' + (v ? 'rgba(229,72,77,' + (0.15 + 0.85 * v / hm).toFixed(2) + ')' : 'transparent') + '">' + (v || '') + '</td>';
            }).join('') + '</tr>';
          }).join('') + '</table></div></div>';
      }
      if ((d.repeats || []).length) {
        html += '<div class="an-card"><h3>🔁 Повторяющиеся проблемы <small>одна и та же тревога возвращается — причина не устранена</small></h3><table class="an-t"><tr><th>Организация</th><th>Тревога</th><th>Вид</th><th>Раз</th><th>Длительность</th></tr>' +
          d.repeats.map(function (r) { return '<tr><td>' + link(r.clientId, r.client) + '</td><td>' + h(r.title) + '</td><td class="an-mut">' + h(r.kind) + '</td><td><b>' + r.n + '</b></td><td>' + hrs(r.hours) + '</td></tr>'; }).join('') + '</table></div>';
      }
      root.innerHTML = html;
      Array.prototype.forEach.call(root.querySelectorAll('[data-an-client]'), function (el) {
        el.addEventListener('click', function (e) {
          if (e.target.closest && e.target.closest('a')) return;
          st.client = st.client === el.getAttribute('data-an-client') ? '' : el.getAttribute('data-an-client'); st.kind = ''; draw(); scrollDetail();
        });
      });
      Array.prototype.forEach.call(root.querySelectorAll('[data-an-kind]'), function (el) {
        el.addEventListener('click', function () {
          var id = el.getAttribute('data-an-kind');
          if (!id) return;
          st.kind = st.kind === id ? '' : id; st.client = ''; draw(); scrollDetail();
        });
      });
      var all = root.querySelector('[data-an-all]');
      if (all) all.addEventListener('click', function () { st.showAll = !st.showAll; draw(); });
      Array.prototype.forEach.call(root.querySelectorAll('[data-an-close]'), function (b) {
        b.addEventListener('click', function (e) { e.stopPropagation(); st.client = st.kind = ''; draw(); });
      });
    }
    function scrollDetail() {
      var el = root.querySelector('.an-detail');
      if (el && el.scrollIntoView) el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    draw();
  }

  window.NMAnalytics = { render: render, esc: h, hrs: hrs };

  // отдельный интерактивный отчёт
  var dataEl = document.getElementById('nm-an-data');
  var rootEl = document.getElementById('nm-analytics');
  if (dataEl && rootEl) {
    try { render(rootEl, JSON.parse(dataEl.textContent), { showAll: true }); } catch (e) { rootEl.textContent = 'Не удалось построить отчёт: ' + e.message; }
  }

  // ------------------------------------------------ страница «Отчёты» панели
  if (typeof views === 'undefined' || !views.reports) return;
  var URG = { crit: ['err', 'немедленно'], high: ['warn', 'срочно'], plan: ['info', 'плановая замена'] };
  views.reports.analytics = function () {
    var box = document.getElementById('an-root');
    if (!box) return;
    var days = S.anDays || 30, rdays = S.anRoomDays || 14;
    box.innerHTML = '<div class="card section" id="an-card"><div class="row"><h2 style="margin:0">🏆 Рейтинг организаций и самые распространённые проблемы</h2><span class="grow"></span>' +
      '<div class="chips" id="an-period">' + [[7, 'Неделя'], [30, 'Месяц'], [365, 'Год']].map(function (x) { return '<span class="chip ' + (x[0] === days ? 'active' : '') + '" data-an-days="' + x[0] + '">' + x[1] + '</span>'; }).join('') + '</div>' +
      '<button class="btn sm" id="an-open" title="Отдельный интерактивный отчёт с графиками и диаграммами — открыть, распечатать или сохранить в PDF">📄 Интерактивный отчёт</button></div><div id="an-body" class="muted small">Загрузка…</div></div>' +
      '<div class="card section" id="eq-card"><div class="row"><h2 style="margin:0">🛒 Заказ оборудования — пояснительная записка к счёту</h2><span class="grow"></span>' +
      '<select id="eq-client" title="Организация"><option value="">Все организации</option>' + ((S.st && S.st.clients) || []).map(function (c) { return '<option value="' + h(c.id) + '">' + h(c.name) + '</option>'; }).join('') + '</select>' +
      '<input id="eq-inv" placeholder="№ счёта" style="width:110px" title="Номер счёта для заголовка «Пояснительная записка к счёту № … от …» (необязательно — можно вписать на странице)">' +
      '<input id="eq-invdate" type="date" title="Дата счёта (необязательно)">' +
      '<button class="btn sm" id="eq-open" title="Пояснительная записка к счёту: клиент, исполнитель, итого к заказу и обоснование по каждой позиции">📄 Пояснительная записка</button><button class="btn sm" id="eq-csv" title="Таблица для Excel">⬇ CSV</button></div><div id="eq-body" class="muted small">Загрузка…</div></div>' +
      '<div class="card section" id="rt-card"><div class="row"><h2 style="margin:0">🌡 Температура в серверных — письма организациям</h2><span class="grow"></span>' +
      '<div class="chips" id="rt-period">' + [[3, '3 дня'], [7, 'Неделя'], [14, '14 дней']].map(function (x) { return '<span class="chip ' + (x[0] === rdays ? 'active' : '') + '" data-rt-days="' + x[0] + '">' + x[1] + '</span>'; }).join('') + '</div></div><div id="rt-body" class="muted small">Загрузка…</div></div>';
    Array.prototype.forEach.call(box.querySelectorAll('[data-an-days]'), function (b) {
      b.onclick = function () { S.anDays = +b.dataset.anDays; views.reports.analytics(); };
    });
    Array.prototype.forEach.call(box.querySelectorAll('[data-rt-days]'), function (b) {
      b.onclick = function () { S.anRoomDays = +b.dataset.rtDays; views.reports.analytics(); };
    });
    document.getElementById('an-open').onclick = function () { window.open('/api/analytics/report?days=' + days, '_blank'); };
    var eqc = document.getElementById('eq-client');
    eqc.value = S.eqClient || '';
    eqc.onchange = function () { S.eqClient = eqc.value; loadEquip(); };
    document.getElementById('eq-open').onclick = function () {
      window.open('/api/analytics/equipment/report?client=' + encodeURIComponent(eqc.value) +
        '&inv=' + encodeURIComponent(document.getElementById('eq-inv').value.trim()) +
        '&invDate=' + encodeURIComponent(document.getElementById('eq-invdate').value), '_blank');
    };
    document.getElementById('eq-csv').onclick = function () { window.open('/api/analytics/equipment/report?format=csv&client=' + encodeURIComponent(eqc.value), '_blank'); };

    var link = function (id, name) { return '<a href="#/client/' + h(id) + '">' + h(name) + '</a>'; };
    api('GET', 'analytics/rating?days=' + days).then(function (d) {
      var el = document.getElementById('an-body'); if (!el) return;
      el.classList.remove('muted', 'small');
      el.innerHTML = '<div class="small muted" style="margin:4px 0 8px">Период: ' + h(d.period) + ' — с ' + new Date(d.from).toLocaleDateString('ru-RU') + '. По журналу инцидентов (хранится 400 дней). Щёлкните по организации или проблеме — подробности.</div><div id="an-view"></div>';
      render(document.getElementById('an-view'), d, { link: link });
    }, function (e) { var el = document.getElementById('an-body'); if (el) el.textContent = e.message; });

    function loadEquip() {
      api('GET', 'analytics/equipment' + (eqc.value ? '?client=' + encodeURIComponent(eqc.value) : '')).then(function (d) {
        var el = document.getElementById('eq-body'); if (!el) return;
        var it = d.items || [];
        el.classList.remove('muted', 'small');
        if (!it.length) { el.innerHTML = '<div class="muted">Активных уведомлений, требующих замены или покупки оборудования, нет. Сюда попадают: отказ и предсказанный отказ дисков, износ SSD, деградация RAID, батарея кэша RAID, контроллер, блоки питания, вентиляторы, память, батареи ИБП и перегрев серверной.</div>'; return; }
        var nc = it.filter(function (x) { return x.urgency === 'crit'; }).length;
        el.innerHTML = '<div class="small muted" style="margin:4px 0 8px">Позиций: <b>' + it.length + '</b>' + (nc ? ', нужны немедленно: <b style="color:var(--err)">' + nc + '</b>' : '') + '. По активным тревогам; модели — из данных оборудования и агентов. «📄 Пояснительная записка» — документ к счёту с итогом и пояснениями.</div>' +
          '<table><tr><th>Организация · сервер</th><th>Что заказать · модель</th><th>Причина</th><th>Пояснение необходимости</th><th>Срочность</th></tr>' +
          it.map(function (x) {
            var u = URG[x.urgency] || ['', x.urgency];
            return '<tr><td><a href="#/client/' + h(x.clientId) + '"><b>' + h(x.client) + '</b></a><div class="small">' + (x.agentId ? '<a href="#/agent/' + h(x.agentId) + '">' + h(x.server) + '</a>' : h(x.server)) + '</div>' + (x.serverModel ? '<div class="small muted">' + h(x.serverModel) + '</div>' : '') + '</td>' +
              '<td><b>' + h(x.item) + '</b>' + (x.qty > 1 ? ' × ' + x.qty : '') + (x.model ? '<div class="small">' + h(x.model) + '</div>' : '') + (x.detail ? '<div class="small muted">' + h(x.detail) + '</div>' : '') + '</td>' +
              '<td class="small">' + h(x.reason) + '<div class="muted">с ' + new Date(x.since).toLocaleDateString('ru-RU') + (x.repeats > 1 ? ' · повторялась ' + x.repeats + ' раз за 90 дн.' : '') + '</div></td>' +
              '<td class="small muted" style="max-width:420px">' + h(x.why) + '</td><td><span class="badge ' + u[0] + '">' + h(u[1]) + '</span></td></tr>';
          }).join('') + '</table>';
      }, function (e) { var el = document.getElementById('eq-body'); if (el) el.textContent = e.message; });
    }
    loadEquip();

    api('GET', 'analytics/room?days=' + rdays).then(function (d) {
      var el = document.getElementById('rt-body'); if (!el) return;
      var it = d.items || [];
      el.classList.remove('muted', 'small');
      if (!it.length) { el.innerHTML = '<div class="muted">Нет данных о температуре: её сообщают датчики на входе воздуха серверов (inlet / ambient) при опросе оборудования ESXi, iDRAC / iLO или SSH.</div>'; return; }
      var need = it.filter(function (x) { return x.need; }).length;
      el.innerHTML = '<div class="small muted" style="margin:4px 0 8px">Организаций с датчиками: ' + it.length + '; ' + (need ? '<b style="color:var(--err)">письмо рекомендуется: ' + need + '</b>' : '<b style="color:var(--ok)">температура везде в норме</b>') +
        '. Рекомендуемо 18–27 °C на входе серверов, порог тревоги — ' + it[0].thr + ' °C (Настройки → «Пороги серверов»). «✉ Письмо» — уведомление руководителю с реквизитами из карточки клиента и графиками температуры; текст можно поправить перед печатью.</div>' +
        '<table><tr><th>Организация</th><th>Сейчас</th><th>Максимум за ' + d.days + ' дн.</th><th>Часов ≥ порога</th><th>Часов > 27 °C</th><th>Тревог за 90 дн.</th><th>Серверы</th><th></th></tr>' +
        it.map(function (x) {
          var hot = x.max >= x.thr ? 'errc' : x.max > 27 ? 'warnc' : 'okc';
          return '<tr><td><a href="#/client/' + h(x.clientId) + '"><b>' + h(x.client) + '</b></a>' + (x.alert ? '<div class="small"><span class="badge ' + (x.alert === 'critical' ? 'err' : 'warn') + '">' + h(x.alertText) + '</span></div>' : '') + '</td>' +
            '<td>' + (x.cur ? num(x.cur) + ' °C' : '<span class="muted">—</span>') + '</td><td><b class="' + hot + '">' + num(x.max) + ' °C</b><div class="small muted">' + h(x.maxSrv) + ', ' + new Date(x.maxAt).toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }) + '</div></td>' +
            '<td>' + (x.over ? '<b class="errc">' + x.over + '</b>' : '0') + '</td><td>' + (x.over27 ? '<b class="warnc">' + x.over27 + '</b>' : '0') + '</td><td>' + (x.incidents || '—') + '</td>' +
            '<td class="small">' + x.servers.map(function (s) { return h(s.name) + ': ' + (s.fresh ? num(s.now) + ' °C' : 'нет свежих данных'); }).join('<br>') + '</td>' +
            '<td><button class="btn sm ' + (x.need ? 'primary' : '') + '" data-rt-letter="' + h(x.clientId) + '" title="Уведомительное письмо организации с графиками температуры">✉ Письмо</button></td></tr>';
        }).join('') + '</table>';
      Array.prototype.forEach.call(el.querySelectorAll('[data-rt-letter]'), function (b) {
        b.onclick = function () { window.open('/api/analytics/room/letter?client=' + encodeURIComponent(b.dataset.rtLetter) + '&days=' + rdays, '_blank'); };
      });
    }, function (e) { var el = document.getElementById('rt-body'); if (el) el.textContent = e.message; });
  };
})();
