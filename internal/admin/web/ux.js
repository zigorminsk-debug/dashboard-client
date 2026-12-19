'use strict';
// Zentrix CSL 1.0.43 — convenience of the whole interface:
//   * sorting of every table by a click on a column header (▲ / ▼ / as it was);
//   * the search over everything (Ctrl+K or «/») and the hotkeys;
//   * the menu on a phone (☰);
//   * «Пока вас не было» — what happened while the panel was closed;
//   * «Что проверить» — ready steps for the typical problems;
//   * the page «Исключения и отключения».

// ---------------------------------------------------------------- sorting of tables
// The state is kept per table (the page + the column names), so the order stays
// after the periodic redraw (every 3 s) and after a restart of the browser.
const TSORT = (() => { try { return JSON.parse(localStorage.getItem('nm-sorts') || '{}') || {}; } catch (e) { return {}; } })();
const tsortSave = () => { try { localStorage.setItem('nm-sorts', JSON.stringify(TSORT)); } catch (e) { } };
function tHead(t) { const r = t.rows[0]; return r && r.cells.length > 1 && [...r.cells].every(c => c.tagName === 'TH') ? r : null; }
function tKey(t, head) { return (S.view || '') + '|' + [...head.cells].map(c => c.textContent.replace(/[▲▼]/g, '').trim()).join('|'); }
// a row that belongs to the row above it: a server under the main agent, the
// details of a line (one cell over the whole width)
function tAttached(r, n) { return r.hasAttribute('data-par') || r.classList.contains('ag-kid') || r.classList.contains('sub') || (r.cells.length === 1 && r.cells[0].colSpan >= n && n > 1); }
const MONTH0 = () => new Date().getFullYear();
// cellVal: a number (time, size, per cent, duration) or a string
function cellVal(c) {
  if (!c) return null;
  if (c.dataset.sort !== undefined) { const n = parseFloat(c.dataset.sort); return isNaN(n) ? c.dataset.sort.toLowerCase() : n; }
  const sel = c.querySelector('select');
  let t = (sel ? (sel.options[sel.selectedIndex] || {}).text || '' : c.textContent).replace(/\s+/g, ' ').trim();
  if (!t || t === '—' || t === '-') return null;
  let m, neg = 1;
  if (/ назад$/.test(t)) { t = t.replace(/ назад$/, ''); neg = -1; }
  if ((m = /^(\d+) д (\d+) ч$/.exec(t))) return neg * (+m[1] * 86400 + +m[2] * 3600);
  if ((m = /^(\d+) ч (\d+) мин$/.exec(t))) return neg * (+m[1] * 3600 + +m[2] * 60);
  if ((m = /^(\d+) мин$/.exec(t))) return neg * +m[1] * 60;
  if ((m = /^(\d+) с$/.exec(t))) return neg * +m[1];
  if ((m = /^(\d\d):(\d\d)(?::(\d\d))?$/.exec(t))) { const d = new Date(); d.setHours(+m[1], +m[2], +(m[3] || 0), 0); return d.getTime(); }
  if ((m = /^(\d\d)\.(\d\d)(?:\.(\d{4}))? (\d\d):(\d\d)(?::(\d\d))?$/.exec(t))) return new Date(+(m[3] || MONTH0()), +m[2] - 1, +m[1], +m[4], +m[5], +(m[6] || 0)).getTime();
  if ((m = /^(\d\d)\.(\d\d)\.(\d{4})$/.exec(t))) return new Date(+m[3], +m[2] - 1, +m[1]).getTime();
  if ((m = /^(\d{4})-(\d\d)-(\d\d)/.exec(t))) return new Date(+m[1], +m[2] - 1, +m[3]).getTime();
  if ((m = /^(-?[\d\s]*\d(?:[.,]\d+)?)\s*(%|Б|КБ|МБ|ГБ|ТБ|мс|с|°C|дн\.?|дней|дня|день|шт\.?)?$/.exec(t))) {
    const mul = { 'Б': 1, 'КБ': 1024, 'МБ': 1048576, 'ГБ': 1073741824, 'ТБ': 1099511627776 }[m[2]] || 1;
    return parseFloat(m[1].replace(/\s/g, '').replace(',', '.')) * mul;
  }
  return t.toLowerCase();
}
const COLL = new Intl.Collator('ru', { numeric: true, sensitivity: 'base' });
function cmpVal(a, b) {
  if (a === null || b === null) return a === b ? 0 : a === null ? 1 : -1; // empty cells always at the end
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (typeof a === 'number') return -1;
  if (typeof b === 'number') return 1;
  return COLL.compare(a, b);
}
function sortTable(t, head, st) {
  const n = head.cells.length;
  const rows = [...t.rows].slice(1);
  if (rows.length < 2) return;
  const groups = [];
  rows.forEach((r, i) => {
    if (r.dataset.oi === undefined) r.dataset.oi = i;
    if (tAttached(r, n) && groups.length) groups[groups.length - 1].push(r); else groups.push([r]);
  });
  const dir = st && st.dir === 'desc' ? -1 : 1;
  const keyed = groups.map(g => ({ g, oi: +g[0].dataset.oi, v: st ? cellVal(g[0].cells[st.col]) : null }));
  keyed.sort((x, y) => {
    if (!st) return x.oi - y.oi;
    if (x.v === null || y.v === null) return x.v === y.v ? x.oi - y.oi : x.v === null ? 1 : -1; // empty cells at the end
    return cmpVal(x.v, y.v) * dir || x.oi - y.oi;
  });
  groups.length = 0; keyed.forEach(k => groups.push(k.g));
  const parent = rows[0].parentNode;
  groups.forEach(g => g.forEach(r => parent.appendChild(r)));
}
// applySorts: after every redraw — marks the headers and restores the order
function applySorts() {
  document.querySelectorAll('#view table, #modal table').forEach(t => {
    if (t.classList.contains('nosort')) return;
    const head = tHead(t); if (!head || t.rows.length < 3) return;
    const key = tKey(t, head), st = TSORT[key];
    [...head.cells].forEach((c, i) => {
      if (!c.textContent.replace(/[▲▼]/g, '').trim()) return;
      c.classList.add('sortable');
      c.classList.toggle('sort-asc', !!st && st.col === i && st.dir === 'asc');
      c.classList.toggle('sort-desc', !!st && st.col === i && st.dir === 'desc');
      if (!c.title) c.title = 'Сортировать: щелчок — по возрастанию, ещё раз — по убыванию, третий — как было';
    });
    if (st && st.col < head.cells.length) sortTable(t, head, st);
  });
}
document.addEventListener('click', e => {
  const th = e.target.closest && e.target.closest('th.sortable');
  if (!th || e.target.closest('a,button,input,select')) return;
  const t = th.closest('table'), head = tHead(t); if (!head) return;
  const key = tKey(t, head), col = th.cellIndex, st = TSORT[key];
  if (!st || st.col !== col) TSORT[key] = { col, dir: 'asc' };
  else if (st.dir === 'asc') st.dir = 'desc';
  else delete TSORT[key];
  tsortSave();
  sortTable(t, head, TSORT[key] || null);
  applySorts();
});
// the order is restored inside fitTables (it runs after every change of the page)
if (typeof fitTables === 'function') {
  const fitOrig = fitTables;
  // eslint-disable-next-line no-global-assign
  fitTables = function () { try { applySorts(); } catch (e) { } fitOrig(); };
}

// ---------------------------------------------------------------- search over everything
function searchIndex() {
  const st = S.st || {}, out = [];
  $$('#nav a').forEach(a => { const t = a.textContent.replace(/\d+(\s*\/\s*\d+)?|new/g, '').trim(); if (t) out.push({ ic: (a.querySelector('i') || {}).textContent || '•', t, sub: 'раздел', href: a.getAttribute('href'), ui: a.dataset.ui }); });
  out.push({ ic: '🔕', t: 'Исключения и отключения', sub: 'раздел', href: '#/exceptions' });
  out.push({ ic: '📦', t: 'Программы на компьютерах', sub: 'Инвентаризация · где установлена программа, запрещённые программы, активация Windows и Office', href: '#/software' });
  out.push({ ic: '🔄', t: 'Обновления Windows', sub: 'Отчёты · неустановленные обновления, установка ночью', href: '#/reports' });
  out.push({ ic: '🧭', t: 'Устаревшие ОС и план модернизации', sub: 'Отчёты · Windows без поддержки, износ дисков, память', href: '#/reports' });
  out.push({ ic: '🔑', t: 'Вход в консоль главных агентов', sub: 'Безопасность · логины и пароли локальной консоли', href: '#/security/console' });
  (st.clients || []).forEach(c => {
    out.push({ ic: '🏢', t: c.name, sub: ['клиент', c.phone, c.address, c.tags].filter(Boolean).join(' · '), href: '#/client/' + c.id });
    (c.hosts || []).forEach(h => out.push({ ic: kindIcon(h.kind), t: h.name, sub: [c.name, h.address, h.vpnIp].filter(Boolean).join(' · '), href: `#/client/${c.id}/host/${h.id}` }));
  });
  (st.agents || []).forEach(a => {
    const cn = ((st.clients || []).find(c => c.id === a.clientId) || {}).name;
    out.push({ ic: a.source === 'hardware' ? '🧱' : '⛁', t: a.hostname, sub: [a.source === 'hardware' ? 'оборудование' : a.source === 'zabbix' ? 'Zabbix' : 'сервер с агентом', cn, a.remoteAddr, (a.relayIPs || []).join(' '), (a.users || []).length ? '👤 ' + a.users.join(', ') : '',
      (a.logonUsers || []).length ? '👥 входил: ' + a.logonUsers.join(', ') : ''].filter(Boolean).join(' · '), href: '#/agent/' + a.id });
  });
  (st.alerts || []).filter(a => a.active).forEach(a => { const tg = alertTarget(a); out.push({ ic: alIcon(a), t: a.title, sub: 'тревога · ' + (a.message || ''), href: tg ? tg.href : '#/alerts' }); });
  SETTINGS.forEach(([title, fields]) => fields.forEach(([k, label]) => out.push({ ic: '⚙', t: label, sub: 'настройка · ' + title, href: '#/settings', key: k })));
  return out;
}
function palette() {
  if (typeof Radar !== 'undefined' && Radar.open) return;
  const idx = searchIndex();
  let cur = 0, res = [];
  modal(`<div class="pal"><input id="pal-q" class="search" placeholder="Клиент, узел, сервер, IP, пользователь, телефон, настройка…" autocomplete="off"><div id="pal-r" class="pal-r"></div>
    <div class="small muted" style="margin-top:8px">↑ ↓ — выбор · Enter — открыть · Esc — закрыть · горячие клавиши: <b>?</b></div></div>`);
  const q = $('#pal-q'), box = $('#pal-r');
  const draw = () => {
    const words = q.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    res = !words.length ? idx.filter(x => x.sub === 'раздел') : idx.filter(x => { const hay = (x.t + ' ' + x.sub).toLowerCase(); return words.every(w => hay.includes(w)); })
      .sort((a, b) => (b.t.toLowerCase().startsWith(words[0]) - a.t.toLowerCase().startsWith(words[0])) || (a.key ? 1 : 0) - (b.key ? 1 : 0)).slice(0, 40);
    if (words.length) res.push({ ic: '📦', t: `Найти программу «${q.value.trim()}»`, sub: 'на всех компьютерах · Инвентаризация → Программы', href: '#/software/' + encodeURIComponent(q.value.trim()) });
    cur = Math.min(cur, Math.max(0, res.length - 1));
    box.innerHTML = res.map((x, i) => `<div class="pal-it${i === cur ? ' on' : ''}" data-i="${i}"><span class="pal-ic">${esc(x.ic)}</span><span><b>${esc(x.t)}</b><small>${esc(x.sub)}</small></span></div>`).join('') || '<div class="muted small">Ничего не найдено</div>';
    $$('#pal-r .pal-it').forEach(el => el.onclick = () => go(+el.dataset.i));
    const on = $('#pal-r .pal-it.on'); if (on && on.scrollIntoView) on.scrollIntoView({ block: 'nearest' });
  };
  const go = i => {
    const x = res[i]; if (!x) return;
    closeModal();
    if (x.ui === 'radar') { if (typeof Radar !== 'undefined') Radar.show(); return; }
    if (x.key) views.settings.focusKey = x.key;
    goTo(x.href);
  };
  q.oninput = () => { cur = 0; draw(); };
  q.onkeydown = e => {
    if (e.key === 'ArrowDown') { e.preventDefault(); cur = Math.min(cur + 1, res.length - 1); draw(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); cur = Math.max(cur - 1, 0); draw(); }
    else if (e.key === 'Enter') { e.preventDefault(); go(cur); }
  };
  draw();
  setTimeout(() => q.focus(), 0);
}
function hotkeysHelp() {
  modal(`<h2>⌨ Горячие клавиши</h2><table class="nosort"><tr><th>Клавиша</th><th>Что делает</th></tr>
    <tr><td><b>Ctrl+K</b> или <b>/</b></td><td>Поиск по всему: клиенты, узлы, серверы, IP, вошедшие пользователи, телефоны, тревоги, настройки</td></tr>
    <tr><td><b>A</b></td><td>Тревоги</td></tr><tr><td><b>O</b></td><td>Обзор</td></tr><tr><td><b>R</b></td><td>Радар на весь экран</td></tr>
    <tr><td><b>B</b></td><td>Табло на весь экран (для телевизора в офисе)</td></tr>
    <tr><td><b>Esc</b></td><td>Закрыть окно</td></tr><tr><td><b>?</b></td><td>Эта подсказка</td></tr></table>
    <p class="small muted">Клавиши работают, когда курсор не в поле ввода; русская раскладка тоже подходит (Ф, Щ, К).</p>
    <div class="row" style="justify-content:flex-end"><button class="btn primary" data-ui="close">Закрыть</button></div>`);
}
document.addEventListener('keydown', e => {
  const radarOpen = typeof Radar !== 'undefined' && Radar.open;
  if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'k' || e.key === 'K' || e.key === 'л' || e.key === 'Л')) { if (radarOpen) return; e.preventDefault(); palette(); return; }
  if (radarOpen || e.ctrlKey || e.altKey || e.metaKey) return;
  const modalOpen = !$('#modal').classList.contains('hidden');
  if (e.key === 'Escape' && modalOpen) { e.preventDefault(); closeModal(); return; }
  const tg = e.target && e.target.tagName;
  if (tg === 'INPUT' || tg === 'TEXTAREA' || tg === 'SELECT' || (e.target && e.target.isContentEditable) || modalOpen) return;
  const k = e.key;
  if (k === '/' || k === '.') { e.preventDefault(); palette(); }
  else if (k === 'a' || k === 'A' || k === 'ф' || k === 'Ф') { e.preventDefault(); goTo('#/alerts'); }
  else if (k === 'o' || k === 'O' || k === 'щ' || k === 'Щ') { e.preventDefault(); goTo('#/'); }
  else if (k === '?' || k === ',') { e.preventDefault(); hotkeysHelp(); }
});

// ---------------------------------------------------------------- menu on a phone
(function mobileMenu() {
  const b = document.createElement('button');
  b.className = 'menu-btn'; b.id = 'menu-btn'; b.title = 'Меню'; b.textContent = '☰';
  const shade = document.createElement('div'); shade.className = 'menu-shade';
  const s = document.createElement('button');
  s.className = 'menu-btn search-btn'; s.title = 'Поиск (Ctrl+K)'; s.textContent = '🔍';
  document.body.appendChild(b); document.body.appendChild(s); document.body.appendChild(shade);
  const set = on => document.body.classList.toggle('menu-open', on);
  b.onclick = () => set(!document.body.classList.contains('menu-open'));
  s.onclick = () => palette();
  shade.onclick = () => set(false);
  window.addEventListener('hashchange', () => set(false));
  document.addEventListener('click', e => { if (e.target.closest && e.target.closest('#nav a')) set(false); });
})();

// ---------------------------------------------------------------- «Пока вас не было»
// The time of the last look at the panel is kept in the browser; after a pause
// of more than 30 minutes the overview shows what happened meanwhile.
const AWAY = { since: 0, list: null, hidden: false };
(function awayInit() {
  let last = 0;
  try { last = +localStorage.getItem('nm-seen') || 0; } catch (e) { }
  const mark = () => { try { if (document.visibilityState !== 'hidden') localStorage.setItem('nm-seen', String(Date.now())); } catch (e) { } };
  setInterval(mark, 30000);
  window.addEventListener('beforeunload', mark);
  document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') { try { localStorage.setItem('nm-seen', String(Date.now())); } catch (e) { } } });
  if (!last || Date.now() - last < 30 * 60e3) { mark(); return; }
  AWAY.since = last;
  const days = Math.min(365, Math.max(1, Math.ceil((Date.now() - last) / 86400e3)));
  setTimeout(async () => {
    try {
      const list = await api('GET', `incidents?limit=500&days=${days}`);
      AWAY.list = (list || []).filter(i => new Date(i.start).getTime() >= last);
    } catch (e) { AWAY.list = []; }
    mark();
    if (S.view === 'dash' && views.dash.refresh) views.dash.refresh();
  }, 300);
})();
function awayCard() {
  if (!AWAY.since || AWAY.hidden || !AWAY.list) return '';
  const l = AWAY.list, crit = l.filter(i => i.severity === 'critical'), open = l.filter(i => i.active);
  const gone = dur((Date.now() - AWAY.since) / 1000);
  if (!l.length) return `<div class="card away"><div class="row"><b class="grow">🌙 Пока вас не было (${gone}): новых инцидентов нет ✅</b><button class="btn sm" data-away="hide">Понятно</button></div></div>`;
  const rows = l.slice().sort((a, b) => (b.active - a.active) || (a.severity === 'critical' ? -1 : 0) - (b.severity === 'critical' ? -1 : 0) || new Date(b.start) - new Date(a.start)).slice(0, 8)
    .map(i => { const tg = alertTarget(i); return `<div class="away-it">${i.active ? (i.severity === 'critical' ? '🔴' : '🟡') : '✅'} ${tg ? `<a href="${esc(tg.href)}">${esc(i.title)}</a>` : esc(i.title)} <span class="small muted">${fmtTime(i.start)}${i.active ? ' · ещё не устранено' : ' · длилось ' + dur(i.durationSec)}</span></div>`; }).join('');
  return `<div class="card away"><div class="row"><b class="grow">🌙 Пока вас не было (${gone}, с ${fmtTime(new Date(AWAY.since).toISOString())})</b><a class="btn sm" href="#/incidents">Весь журнал →</a><button class="btn sm" data-away="hide">Понятно</button></div>
    <div class="small" style="margin:6px 0">Инцидентов: <b>${l.length}</b> · сбоев: <b>${crit.length}</b> · устранились: <b>${l.length - open.length}</b> · ещё активны: <b style="color:${open.length ? 'var(--err)' : 'inherit'}">${open.length}</b></div>${rows}${l.length > 8 ? `<div class="small muted">и ещё ${l.length - 8}…</div>` : ''}</div>`;
}
function bindAway(root) { $$(root + ' [data-away="hide"]').forEach(b => b.onclick = () => { AWAY.hidden = true; views.dash.refresh(); }); }

// ---------------------------------------------------------------- «Что проверить»
// Ready steps for the typical problems, by the key of the alert.
const RUNBOOKS = [
  [/^host:/, 'Узел не отвечает', ['Нажмите 🔎 — диагностика покажет, где обрыв: интернет этого ПК, VPN, роутер клиента или сам узел.',
    'Если не отвечает роутер клиента — узлы за ним проверить нельзя: позвоните клиенту, есть ли свет и интернет, перезагрузите роутер.',
    'Узел за рабочим роутером: подключитесь по RDP / Веб (кнопки выше), проверьте службу или порт из настроек узла.',
    'Плановые работы — «⏸ 1 ч», чтобы не будить дежурных.']],
  [/:offline$/, 'Агент не на связи', ['Сервер выключен, завис или без интернета: проверьте его по RDP или через главного агента клиента.',
    'На сервере: <code>Get-Service NetMonitorAgent</code> — служба должна работать; <code>NetMonitorAgent.exe check</code> покажет, почему нет связи (коды 3–7).',
    'Если на сервере сменился профиль сети на «Общедоступная» — откройте страницу главного агента: там готовая команда netsh.'],
    ['Рабочий компьютер выключен или без сети — это нормально (ночью, выходные). Проверьте «Инвентаризацию» → «Давно не на связи», если молчит неделями.',
    'Если компьютер должен работать — проверьте его по RDP (кнопки выше) или через главного агента клиента.',
    'Служба: <code>Get-Service NetMonitorAgent</code>; <code>NetMonitorAgent.exe check</code> покажет причину (коды 3–7).']],
  [/:(disk:|diskused|forecast)/, 'Мало места на диске', ['Откройте сервер — таблица «Логические диски» покажет, какой диск и сколько осталось.',
    'Очистка Windows: <code>cleanmgr /sagerun:1</code>, <code>Dism /Online /Cleanup-Image /StartComponentCleanup</code>, папки %TEMP%, корзина, старые логи и дампы.',
    'Часто место съедают старые резервные копии, журналы SQL (.ldf) и выгрузки 1С — проверьте папки бэкапов.',
    'ESXi: удалите старые снапшоты ВМ. Если диск такой и должен быть — задайте ему свой порог (⚙ у диска) или «не следить».'],
    ['Откройте страницу компьютера — таблица «Логические диски» покажет, какой диск и сколько осталось.',
    'Очистка Windows: <code>cleanmgr /sagerun:1</code>, папки %TEMP%, корзина; самое большое обычно в «Загрузках», «Видео» и на рабочем столе.',
    'Напишите пользователю: кнопка «💬 На экран» на этой тревоге — попросите удалить лишнее или предупредить, если нужны права администратора.',
    'Если диск такой и должен быть — задайте ему свой порог (⚙ у диска) или «не следить».']],
  [/:backup:/, 'Резервная копия', ['Откройте сервер → «Резервные копии»: когда была последняя удачная копия и текст ошибки.',
    'Частые причины: нет места на диске или в сетевой папке, сменился пароль доступа к папке, выключен USB-диск.',
    'Запустите задание вручную и дождитесь результата. Если копия больше не нужна — 🔕.']],
  [/:raid$|:hw/, 'RAID / оборудование', ['Откройте страницу оборудования: какой диск или блок питания в аварии.', 'Закажите замену диска, проверьте, что массив восстанавливается (rebuild). Пока массив деградирован — не перезагружайте сервер без необходимости.']],
  [/:ups$/, 'ИБП', ['Сервер работает от батареи: проверьте питание в помещении клиента.', 'Если батарея садится — завершите работу серверов заранее, чтобы не повредить базы 1С/SQL.']],
  [/(brute|lockouts|newadmin|newuser|ransom|threat|canary|anomaly|avthreat|breach|logclear|shadows|exehash)/, 'Безопасность', ['Откройте сервер → «Безопасность» и журнал безопасности: откуда входы, какие учётные записи, какие процессы.',
    'Подбор пароля из интернета — добавьте адреса в чёрный список MikroTik (раздел «Безопасность»), закройте RDP из интернета.',
    'Новый администратор, очистка журнала, удаление теневых копий, приманки — признаки взлома: отключите сервер от сети и проверьте антивирусом.']],
  [/:vm:/, 'Виртуальная машина', ['Откройте хост Hyper-V: состояние ВМ, свободное место для её дисков и контрольных точек.', 'ВМ на паузе (Paused-Critical) — почти всегда закончилось место на томе с её дисками.']],
  [/isploss/, 'Интернет у клиента', ['Отчёт «Качество интернета» (страница сервера) — готовые цифры для провайдера.', 'Позвоните провайдеру клиента (телефон — в сведениях клиента).']],
  [/:relay$/, 'Главный агент', ['Агенты за главным не могут отправить отчёт: на главном сервере проверьте службу и брандмауэр.', 'Профиль сети «Общедоступная» блокирует порт — на странице главного агента есть готовая команда netsh.']],
  [/:db$/, '1С / SQL', ['Откройте сервер: размер баз, память rphost, возраст копий SQL.', 'Утечка памяти rphost — перезапустите рабочий процесс в консоли кластера 1С в нерабочее время.']],
  [/^(cert|domain|deadline)/, 'Срок', ['Продлите сертификат, домен или договор; после продления нажмите «Проверить» в карточке клиента.']],
  [/^local:internet/, 'Интернет этого компьютера', ['Пропал интернет у компьютера с Zentrix CSL — тревоги по клиентам могут быть ложными. Проверьте подключение этого ПК.']],
];
const RB_OPEN = {};
function runbookHTML(a) {
  const rb = RUNBOOKS.find(([re]) => re.test(a.key || ''));
  if (!rb) return '';
  // (1.0.69) у тревог рабочих компьютеров — свои шаги, если они заданы:
  // про ПК, а не про серверы, SQL и ESXi
  const ag = a.agentId && (S.st?.agents || []).find(x => x.id === a.agentId);
  const steps = rb[3] && ag && ag.pc ? rb[3] : rb[2];
  const k = 'rb:' + a.id;
  return `<details class="runbook small" data-keep="${esc(k)}" ${RB_OPEN[k] ? 'open' : ''}><summary>📋 Что проверить: ${esc(rb[1])}</summary><ol>${steps.map(s => `<li>${s}</li>`).join('')}</ol></details>`;
}
// opened «Что проверить» / «Что делать» stay open after the redraw
document.addEventListener('toggle', e => { const d = e.target; if (d && d.dataset && d.dataset.keep) RB_OPEN[d.dataset.keep] = d.open; }, true);

// ---------------------------------------------------------------- «Исключения и отключения»
views.exceptions = {
  async mount() {
    setView(`<div class="toolbar"><h1>🔕 Исключения и отключения</h1><span class="grow"></span><a class="btn" href="#/settings">⚙ Настройки</a></div>
      <p class="small muted" style="margin-top:0">Всё, что сейчас не проверяется или проверяется не по общим правилам, — в одном месте. Если тревоги «почему-то нет», ответ здесь.</p><div id="live"><div class="muted">Загрузка…</div></div>`);
    await this.refresh(true);
  },
  async refresh(force) {
    if (!force && this.at && Date.now() - this.at < 15000) { this.draw(); return; }
    const g = S.gen;
    try { this.d = await api('GET', 'exceptions'); this.s = await api('GET', 'settings'); } catch (e) { if (g === S.gen) $('#live').innerHTML = `<div class="alert critical">${esc(e.message)}</div>`; return; }
    if (g !== S.gen || S.view !== 'exceptions') return;
    this.at = Date.now();
    this.draw();
  },
  draw() {
    const d = this.d || { agents: [], clients: [] }, s = this.s || {}, st = S.st || {}, ed = canMute();
    const cats = {}; (st.checkCats || []).forEach(c => cats[c.id] = c.title);
    const catNames = l => l.map(x => cats[x] || x).join(', ');
    const sec = (title, n, body) => `<div class="card section"><h2>${title} <span class="muted small">${n}</span></h2>${body}</div>`;
    const setLink = (k, t) => `<a href="#/settings" data-setkey="${esc(k)}">${esc(t || 'изменить')} →</a>`;
    let html = '';
    // snoozed / taken alerts
    const sn = (st.alerts || []).filter(a => a.active && isSnoozed(a));
    if (sn.length) html += sec('⏰ Отложенные тревоги', sn.length, `<table><tr><th>Тревога</th><th>До</th><th></th></tr>${sn.map(a => `<tr><td>${esc(a.title)}</td><td>${fmtTime(a.snoozeUntil)}</td><td><button class="btn sm" data-unsnooze="${a.id}">Вернуть сейчас</button></td></tr>`).join('')}</table>`);
    // clients
    const paused = d.clients.filter(c => c.paused);
    if (paused.length) html += sec('⏸ Клиенты на обслуживании', paused.length, `<table><tr><th>Клиент</th><th>До</th><th></th></tr>${paused.map(c => `<tr><td><a href="#/client/${esc(c.id)}">${esc(c.name)}</a></td><td>${c.pausedUntil && !c.pausedUntil.startsWith('0001') ? fmtTime(c.pausedUntil) : 'до отмены'}</td><td>${ed ? `<button class="btn sm" data-resume="${esc(c.id)}">▶ Возобновить</button>` : ''}</td></tr>`).join('')}</table>`);
    const cl = d.clients.filter(c => c.disabledHosts.length || c.checksOff.length || c.ignoreServices || c.swAllowed || c.maintenance.length);
    if (cl.length) html += sec('🏢 Настройки клиентов', cl.length, `<table><tr><th>Клиент</th><th>Отключённые узлы</th><th>Не проверять на серверах</th><th>Свои игнорируемые службы</th><th>Разрешённые программы</th><th>Плановые окна</th><th></th></tr>${cl.map(c => `<tr>
      <td><a href="#/client/${esc(c.id)}"><b>${esc(c.name)}</b></a></td><td>${esc(c.disabledHosts.map(h => h.name).join(', ')) || '—'}</td><td>${esc(catNames(c.checksOff)) || '—'}</td>
      <td class="small">${esc(c.ignoreServices) || '—'}</td><td class="small">${esc(String(c.swAllowed || '').split('\n').join(', ')) || '—'}</td><td class="small">${c.maintenance.map(esc).join('<br>') || '—'}</td><td>${ed ? `<a class="btn sm" href="#/edit/${esc(c.id)}">✎ Изменить</a>` : ''}</td></tr>`).join('')}</table>`);
    // servers
    if (d.agents.length) html += sec('⛁ Серверы: «Что мониторить» и свои пороги дисков', d.agents.length, `<table><tr><th>Сервер</th><th>Клиент</th><th>Не проверяется</th><th>Службы не отслеживаются</th><th>Свои пороги дисков</th><th></th></tr>${d.agents.map(a => `<tr>
      <td><a href="#/agent/${esc(a.id)}"><b>${esc(a.hostname)}</b></a></td><td>${esc(a.client || '—')}</td><td>${esc(catNames(a.checksOff)) || '—'}</td><td class="small">${esc(a.svcOff.join(', ')) || '—'}</td>
      <td class="small">${Object.entries(a.diskRules).map(([m, r]) => `<div><b>${esc(m)}</b>: ${esc(diskRuleText(r))}${ed ? ` <button class="link" data-diskdef="${esc(a.id)}" data-mount="${esc(m)}" title="Вернуть общие пороги из настроек">↺</button>` : ''}</div>`).join('') || '—'}</td>
      <td>${ed && (a.checksOff.length || a.svcOff.length) ? `<button class="btn sm" data-allon="${esc(a.id)}" title="Включить все проверки и службы этого сервера">Включить всё</button>` : ''}</td></tr>`).join('')}</table>`);
    // settings-wide
    const pats = v => String(v || '').split(',').map(x => x.trim()).filter(Boolean);
    const ib = pats(s.ignoredBackups), is = pats(s.ignoredServices);
    const patTable = (key, list) => `<div class="pat-list">${list.map(p => `<span class="chip">${esc(p)}${ed ? ` <button class="link" data-unpat="${key}" data-p="${esc(p)}" title="Снова отслеживать">✕</button>` : ''}</span>`).join(' ')}</div>`;
    if (ib.length) html += sec('💾 Резервные копии не отслеживаются (на всех серверах)', ib.length, patTable('ignoredBackups', ib));
    if (is.length) html += sec('⚙ Службы не отслеживаются (на всех серверах)', is.length, `<details><summary class="small">Показать список (в нём и стандартные службы Windows, которые останавливаются сами)</summary>${patTable('ignoredServices', is)}</details>`);
    const off = [
      [!s.alertStoppedSvc, 'alertStoppedSvc', 'Остановленные службы с автозапуском не проверяются'],
      [!s.alertCritEvents, 'alertCritEvents', 'Критические события журнала Windows не проверяются'],
      [s.eventRulesOff, 'eventRulesOff', 'Важные события журнала (перезагрузка, синий экран, ошибки диска) не проверяются'],
      [s.backupTasksOff, 'backupTasksOff', 'Задания Планировщика, похожие на бэкапы, не проверяются'],
      [s.rphostWarnPct >= 100, 'rphostWarnPct', 'Память 1С (rphost) не проверяется'],
      [!s.sqlBackupDays, 'sqlBackupDays', 'Возраст копий MS SQL не проверяется'],
      [!s.diskForecastDays, 'diskForecastDays', 'Прогноз заполнения дисков выключен'],
      [s.ispLossPct >= 100, 'ispLossPct', 'Качество интернета у клиентов не проверяется'],
      [s.hvSnapDays >= 1000, 'hvSnapDays', 'Старые контрольные точки Hyper-V не проверяются'],
      [s.wuDays >= 1000, 'wuDays', 'Давность установки обновлений Windows не проверяется'],
      [s.diagOff, 'diagOff', 'Автодиагностика при сбое выключена'],
      [!s.soundEnabled, 'soundEnabled', 'Звуковой сигнал при сбое выключен'],
      [s.quietEnabled, 'quietEnabled', `Тихие часы ${s.quietFrom || ''}–${s.quietTo || ''}: ночью без звука`],
      [!s.agentListen, 'agentListen', 'Приём отчётов агентов выключен'],
    ].filter(x => x[0]);
    if (st.soundOff) off.push([true, '', 'Звук выключен в меню значка в трее']);
    if (off.length) html += sec('🔇 Выключено в настройках', off.length, `<table><tr><th>Что</th><th></th></tr>${off.map(([, k, t]) => `<tr><td>${esc(t)}</td><td>${k ? setLink(k) : ''}</td></tr>`).join('')}</table>`);
    $('#live').innerHTML = html || '<div class="card muted">Исключений нет: всё проверяется по общим правилам ✅</div>';
    const reload = () => { this.at = 0; this.refresh(true); poll(); };
    $$('#live [data-setkey]').forEach(a => a.onclick = () => { views.settings.focusKey = a.dataset.setkey; });
    $$('#live [data-unsnooze]').forEach(b => b.onclick = () => act(() => api('POST', 'snooze', { id: b.dataset.unsnooze, minutes: -1 }), 'Тревога снова новая').then(reload));
    $$('#live [data-resume]').forEach(b => b.onclick = () => act(() => api('POST', `clients/${b.dataset.resume}/pause`, { paused: false }), 'Мониторинг возобновлён').then(reload));
    $$('#live [data-diskdef]').forEach(b => b.onclick = () => act(() => api('POST', `agents/${b.dataset.diskdef}/disk-rule`, { mount: b.dataset.mount, mode: 'default' }), 'Диск снова по общим порогам').then(reload));
    $$('#live [data-allon]').forEach(b => b.onclick = async () => { if (await confirmBox('Включить все проверки и службы этого сервера?', 'Включить всё')) act(() => api('POST', `agents/${b.dataset.allon}/checks`, { checksOff: [], svcOff: [] }), 'Все проверки включены').then(reload); });
    $$('#live [data-unpat]').forEach(b => b.onclick = async () => {
      const k = b.dataset.unpat, p = b.dataset.p;
      if (!await confirmBox(`Снова отслеживать «${p}»?`, 'Отслеживать')) return;
      const cur = await api('GET', 'settings');
      cur[k] = pats(cur[k]).filter(x => x !== p).join(', ');
      await act(() => api('POST', 'settings', cur), 'Сохранено');
      if (S.st) S.st.settings = cur;
      reload();
    });
  }
};
(function () { const b = document.getElementById('side-search'); if (b) b.onclick = () => palette(); })();
