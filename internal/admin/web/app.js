'use strict';
/* NetMonitor web UI — vanilla JS, no dependencies. */

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => Array.from(el.querySelectorAll(s));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const S = { st: null, view: null, filter: 'all', q: '', online: true, gen: 0 };

const KINDS = { server: ['🖥', 'Сервер'], router: ['📶', 'Роутер'], switch: ['🔀', 'Коммутатор'], nas: ['🗄', 'NAS'], camera: ['📹', 'Камеры/регистратор'], pc: ['💻', 'Компьютер'], other: ['⚙', 'Другое'] };
const CONN = { direct: 'Белый IP / DNS', radmin: 'Radmin VPN', auto: 'Белый IP, резерв — Radmin VPN' };
const STATE = { up: 'Доступен', down: 'Недоступен', unknown: 'Проверка…', paused: 'Обслуживание', disabled: 'Отключён' };
const SEV = { critical: 'СБОЙ', warning: 'ПРЕДУПР.', info: 'ИНФО', ok: 'ОК' };

// ---------------------------------------------------------------- helpers
async function api(method, url, body) {
  const opt = { method, headers: { 'X-NetMonitor': '1' } };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch('/api/' + url, opt);
  let data = null;
  try { data = await r.json(); } catch (e) { }
  if (!r.ok) throw new Error((data && data.error) || ('HTTP ' + r.status));
  return data;
}
function toast(msg, kind = '') {
  const t = document.createElement('div');
  t.className = 'toast ' + kind; t.textContent = msg;
  $('#toasts').appendChild(t);
  setTimeout(() => t.remove(), 4500);
}
async function act(fn, okMsg) {
  try { const r = await fn(); if (okMsg) toast(okMsg, 'ok'); return r; }
  catch (e) { toast(e.message, 'err'); throw e; }
}
function copy(text) {
  const done = () => toast('Скопировано: ' + (text.length > 60 ? text.slice(0, 60) + '…' : text), 'ok');
  if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, () => fallback());
  else fallback();
  function fallback() {
    const ta = document.createElement('textarea'); ta.value = text; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); done(); } catch (e) { } ta.remove();
  }
}
document.addEventListener('click', e => {
  const c = e.target.closest('[data-copy]');
  if (c) { e.stopPropagation(); e.preventDefault(); copy(c.getAttribute('data-copy')); }
});
const pad = n => String(n).padStart(2, '0');
function fmtTime(iso, withSec) {
  if (!iso || iso.startsWith('0001')) return '—';
  const d = new Date(iso), now = new Date();
  const t = pad(d.getHours()) + ':' + pad(d.getMinutes()) + (withSec ? ':' + pad(d.getSeconds()) : '');
  if (d.toDateString() === now.toDateString()) return t;
  return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + (d.getFullYear() !== now.getFullYear() ? '.' + d.getFullYear() : '') + ' ' + t;
}
function dur(sec) {
  sec = Math.max(0, Math.round(sec));
  const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
  if (d) return d + ' д ' + h + ' ч';
  if (h) return h + ' ч ' + m + ' мин';
  if (m) return m + ' мин';
  return sec + ' с';
}
function ago(iso) {
  if (!iso || iso.startsWith('0001')) return '—';
  return dur((Date.now() - new Date(iso)) / 1000) + ' назад';
}
const gb = b => b >= 1 << 30 ? (b / (1 << 30)).toFixed(b >= 100 * (1 << 30) ? 0 : 1) + ' ГБ' : (b / (1 << 20)).toFixed(0) + ' МБ';
const pct = v => (v ?? 0).toFixed(0) + '%';
function bar(v, warn, crit, invert) {
  const val = Math.max(0, Math.min(100, v || 0));
  let cls = '';
  if (invert) { if (val < crit) cls = 'err'; else if (val < warn) cls = 'warn'; }
  else { if (val >= crit) cls = 'err'; else if (val >= warn) cls = 'warn'; }
  return `<div class="bar ${cls}"><div style="width:${invert ? 100 - val : val}%"></div></div>`;
}
function spark(hist, w = 120, h = 22) {
  hist = (hist || []).slice(-40);
  if (!hist.length) return `<svg class="spark" width="${w}" height="${h}"></svg>`;
  const max = Math.max(5, ...hist.map(p => p.ms || 0));
  const bw = w / 40;
  let s = '';
  hist.forEach((p, i) => {
    const x = (40 - hist.length + i) * bw;
    const bh = p.ok ? Math.max(4, (p.ms || 0) / max * (h - 2)) : h;
    s += `<rect x="${x.toFixed(1)}" y="${(h - bh).toFixed(1)}" width="${(bw - 1).toFixed(1)}" height="${bh.toFixed(1)}" rx="1" fill="${p.ok ? 'var(--ok)' : 'var(--err)'}" opacity="${p.ok ? .75 : 1}"/>`;
  });
  return `<svg class="spark" width="${w}" height="${h}">${s}</svg>`;
}
function lineChart(vals, w = 300, h = 50, color = 'var(--accent)') {
  vals = vals || [];
  if (vals.length < 2) return `<svg width="${w}" height="${h}"></svg>`;
  const pts = vals.map((v, i) => `${(i / (vals.length - 1) * w).toFixed(1)},${(h - Math.min(100, v) / 100 * (h - 2) - 1).toFixed(1)}`).join(' ');
  return `<svg width="100%" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" style="height:${h}px"><polyline points="0,${h} ${pts} ${w},${h}" fill="${color}" opacity=".12"/><polyline points="${pts}" fill="none" stroke="${color}" stroke-width="1.5"/></svg>`;
}
function md(text) {
  const lines = esc(text || '').split(/\r?\n/);
  let out = '', inList = false;
  for (let l of lines) {
    l = l.replace(/\*\*(.+?)\*\*/g, '<b>$1</b>').replace(/`([^`]+)`/g, '<code>$1</code>');
    if (/^\s*[-*] /.test(l)) { if (!inList) { out += '<ul>'; inList = true; } out += '<li>' + l.replace(/^\s*[-*] /, '') + '</li>'; continue; }
    if (inList) { out += '</ul>'; inList = false; }
    if (/^### /.test(l)) out += '<h3>' + l.slice(4) + '</h3>';
    else if (/^## /.test(l)) out += '<h3>' + l.slice(3) + '</h3>';
    else if (/^# /.test(l)) out += '<h2>' + l.slice(2) + '</h2>';
    else if (l.trim()) out += '<div>' + l + '</div>';
  }
  return out + (inList ? '</ul>' : '');
}
function modal(html) { $('#modal-body').innerHTML = html; $('#modal').classList.remove('hidden'); }
function closeModal() { $('#modal').classList.add('hidden'); }
$('#modal').addEventListener('click', e => { if (e.target.id === 'modal') closeModal(); });
function confirmBox(text, okText = 'Удалить') {
  return new Promise(res => {
    modal(`<h2>Подтверждение</h2><p>${esc(text)}</p><div class="row" style="justify-content:flex-end"><button class="btn" id="cb-no">Отмена</button><button class="btn danger solid" id="cb-yes">${esc(okText)}</button></div>`);
    $('#cb-no').onclick = () => { closeModal(); res(false); };
    $('#cb-yes').onclick = () => { closeModal(); res(true); };
  });
}

// ---------------------------------------------------------------- derived state
function clientAlerts(id) { return (S.st?.alerts || []).filter(a => a.active && a.clientId === id); }
function clientAgents(id) { return (S.st?.agents || []).filter(a => a.clientId === id); }
function clientState(c) {
  if (c.paused) return 'paused';
  const al = clientAlerts(c.id);
  if ((c.hosts || []).some(h => h.status.state === 'down') || al.some(a => a.severity === 'critical')) return 'down';
  if (al.length || (c.hosts || []).some(h => h.status.fails > 0 || h.status.lastError)) return 'warn';
  if ((c.hosts || []).length && (c.hosts || []).every(h => ['unknown', 'disabled'].includes(h.status.state)) && !clientAgents(c.id).length) return 'unknown';
  return 'ok';
}
const kindIcon = k => (KINDS[k] || KINDS.other)[0];
function hostAddr(h) {
  if (h.conn === 'radmin') return `<span class="badge radmin">Radmin</span> <span class="mono">${esc(h.radminIp)}</span>`;
  if (h.conn === 'auto') return `<span class="mono">${esc(h.address || '')}</span>${h.radminIp ? ` <span class="badge radmin" title="Резерв через Radmin VPN: ${esc(h.radminIp)}">+Radmin</span>` : ''}`;
  return `<span class="mono">${esc(h.address)}</span>`;
}
function stateDot(st) { return `<span class="dot ${st === 'up' ? 'up' : st === 'down' ? 'down' : ''}" title="${esc(STATE[st] || st)}"></span>`; }

// ---------------------------------------------------------------- shell
function renderShell() {
  const st = S.st; if (!st) return;
  $('#ver').textContent = 'версия ' + st.version;
  const active = (st.alerts || []).filter(a => a.active);
  const crit = active.filter(a => a.severity === 'critical' && !a.acked);
  $('#nav-alerts').textContent = active.length || '';
  const ag = st.agents || [];
  $('#nav-agents').textContent = ag.length ? ag.filter(a => a.online).length + '/' + ag.length : '';
  $('#nav-update').textContent = st.update?.available ? 'new' : '';
  const r = st.radmin;
  const needRadmin = (st.clients || []).some(c => (c.hosts || []).some(h => h.conn !== 'direct'));
  const rb = $('#radmin-badge');
  rb.className = 'pill ' + (r.present ? 'ok' : needRadmin ? 'err' : '');
  rb.innerHTML = r.present ? `● Radmin VPN: <span class="mono">${esc(r.ip)}</span>` : '○ Radmin VPN не найден';
  rb.title = r.present ? 'Адаптер: ' + r.name : 'Узлы с подключением через Radmin VPN не будут проверяться, пока Radmin VPN не подключён';
  const b = $('#banner');
  if (crit.length) {
    b.innerHTML = `<div class="banner"><span>🔴 ${crit.length === 1 ? esc(crit[0].title) : 'Неподтверждённых сбоев: ' + crit.length}</span><span class="grow"></span>${st.soundOff ? '<span class="small">звук выключен в трее</span>' : ''}<a class="btn sm" href="#/alerts">Подробнее</a><button class="btn sm" id="ack-all">Подтвердить все</button></div>`;
    $('#ack-all').onclick = () => act(() => api('POST', 'ack', { id: '' }), 'Тревоги подтверждены').then(poll);
  } else b.innerHTML = '';
  document.title = (active.length ? `(${active.length}) ` : '') + 'NetMonitor';
}
function setConn(ok) {
  S.online = ok;
  const c = $('#conn');
  c.className = 'pill ' + (ok ? 'ok' : 'err');
  c.textContent = ok ? '● Служба работает' : '● Нет связи с программой';
}

// ---------------------------------------------------------------- views
const views = {};

views.dash = {
  mount() {
    $('#view').innerHTML = `
      <div class="toolbar"><h1>Обзор</h1><span class="grow"></span>
        <input class="search" id="q" placeholder="Поиск клиента, IP, телефона…" value="${esc(S.q)}">
        <div class="chips" id="flt">
          <span class="chip" data-f="all">Все</span><span class="chip" data-f="problems">Проблемы</span><span class="chip" data-f="paused">Обслуживание</span>
        </div>
        <button class="btn" id="chk-all" title="Проверить все узлы сейчас">⟳ Проверить</button>
        <a class="btn primary" href="#/new">＋ Клиент</a>
      </div><div id="live"></div>`;
    $('#q').oninput = e => { S.q = e.target.value; this.refresh(); };
    $$('#flt .chip').forEach(ch => ch.onclick = () => { S.filter = ch.dataset.f; this.refresh(); });
    $('#chk-all').onclick = () => act(() => api('POST', 'check', { id: '' }), 'Проверка запущена');
    this.refresh();
  },
  refresh() {
    const st = S.st; if (!st) return;
    $$('#flt .chip').forEach(ch => ch.classList.toggle('active', ch.dataset.f === S.filter));
    const clients = st.clients || [];
    let hostsTotal = 0, hostsUp = 0, down = 0;
    clients.forEach(c => (c.hosts || []).forEach(h => {
      if (['paused', 'disabled'].includes(h.status.state)) return;
      hostsTotal++; if (h.status.state === 'up') hostsUp++; if (h.status.state === 'down') down++;
    }));
    const active = (st.alerts || []).filter(a => a.active);
    const crit = active.filter(a => a.severity === 'critical').length;
    const ag = st.agents || [];
    const q = S.q.trim().toLowerCase();
    let list = clients.map(c => ({ c, s: clientState(c) }));
    if (S.filter === 'problems') list = list.filter(x => x.s === 'down' || x.s === 'warn');
    if (S.filter === 'paused') list = list.filter(x => x.s === 'paused');
    if (q) list = list.filter(({ c }) => [c.name, c.address, c.tags, c.phone, ...(c.hosts || []).flatMap(h => [h.name, h.address, h.radminIp])].join(' ').toLowerCase().includes(q));
    const order = { down: 0, warn: 1, unknown: 2, ok: 3, paused: 4 };
    list.sort((a, b) => order[a.s] - order[b.s] || (b.c.priority === 'vip') - (a.c.priority === 'vip') || a.c.name.localeCompare(b.c.name));

    let html = `<div class="tiles">
      <div class="tile"><b>${clients.length}</b><span>клиентов</span></div>
      <div class="tile ${down ? 'err' : 'ok'}"><b>${hostsUp}<small class="muted" style="font-size:15px"> / ${hostsTotal}</small></b><span>узлов доступно</span></div>
      <div class="tile ${crit ? 'err' : ''}"><b>${crit}</b><span>активных сбоев</span></div>
      <div class="tile ${active.length - crit ? 'warn' : ''}"><b>${active.length - crit}</b><span>предупреждений</span></div>
      <div class="tile"><b>${ag.filter(a => a.online).length}<small class="muted" style="font-size:15px"> / ${ag.length}</small></b><span>агентов на связи</span></div>
    </div>`;
    if (!clients.length) {
      html += `<div class="card empty"><div class="big">🛰</div><h2>Клиентов пока нет</h2><p>Добавьте первого клиента: его серверы, роутеры и контакты для оперативного устранения сбоев.</p><a class="btn primary" href="#/new">＋ Добавить клиента</a></div>`;
    } else if (!list.length) {
      html += `<div class="empty">Ничего не найдено</div>`;
    } else {
      html += '<div class="clients">' + list.map(({ c, s }) => clientCard(c, s)).join('') + '</div>';
    }
    $('#live').innerHTML = html;
    $$('#live .ccard').forEach(el => el.onclick = e => { if (!e.target.closest('a,button,[data-copy]')) location.hash = '#/client/' + el.dataset.id; });
  }
};

function clientCard(c, s) {
  const al = clientAlerts(c.id);
  const hosts = (c.hosts || []).map(h => {
    const st = h.status;
    const lat = st.state === 'up' ? `<span class="small muted">${st.latencyMs < 1 ? '<1' : Math.round(st.latencyMs)} мс</span>` : st.state === 'down' ? `<span class="small" style="color:var(--err)">${esc(dur((Date.now() - new Date(st.since)) / 1000))}</span>` : `<span class="small muted">${esc(STATE[st.state] || '')}</span>`;
    return `<div class="hrow" title="${esc(st.lastError || '')}">${stateDot(st.state)}<span>${kindIcon(h.kind)}</span><span class="nm">${esc(h.name)} <span class="muted small">${hostAddr(h)}</span></span>${spark(st.history, 80, 18)}${lat}</div>`;
  }).join('');
  const agents = clientAgents(c.id).map(a => `<div class="hrow">${stateDot(a.online ? 'up' : 'down')}<span>⛁</span><span class="nm">${esc(a.hostname)}</span>
      <span class="metric">ЦП<b>${pct(a.cpu)}</b></span><span class="metric">ОЗУ<b>${pct(a.mem)}</b></span><span class="metric">${esc(a.diskMin || 'диск')}<b style="color:${a.diskMinPct < 10 ? 'var(--err)' : a.diskMinPct < 20 ? 'var(--warn)' : 'inherit'}">${pct(a.diskMinPct)}</b></span></div>`).join('');
  const pr = c.priority === 'vip' ? '<span class="badge vip">VIP</span>' : c.priority === 'high' ? '<span class="badge high">высокий</span>' : '';
  const paused = c.paused ? `<span class="badge">обслуживание${c.pausedUntil && !c.pausedUntil.startsWith('0001') ? ' до ' + fmtTime(c.pausedUntil) : ''}</span>` : '';
  const alertLine = al.length ? `<div class="small" style="color:${al.some(a => a.severity === 'critical') ? 'var(--err)' : 'var(--warn)'};margin-top:6px">⚠ ${esc(al[0].title.replace(c.name + ': ', '').replace(c.name + ' / ', ''))}${al.length > 1 ? ' (+' + (al.length - 1) + ')' : ''}</div>` : '';
  return `<div class="ccard ${s}" data-id="${c.id}">
    <div class="head"><span class="dot ${s === 'down' ? 'down' : s === 'ok' ? 'up' : s === 'warn' ? 'warn' : ''}"></span><b>${esc(c.name)}</b>${pr}${paused}<span class="grow"></span>
      ${c.phone ? `<span class="small muted copy" data-copy="${esc(c.phone)}" title="Скопировать телефон">📞 ${esc(c.phone)}</span>` : ''}</div>
    ${hosts || (agents ? '' : '<div class="small muted">Нет узлов для мониторинга</div>')}${agents}${alertLine}
  </div>`;
}

// ---------------------------------------------------------------- client detail
views.client = {
  tab: 'main',
  async mount(id) {
    this.id = id;
    $('#view').innerHTML = '<div class="muted">Загрузка…</div>';
    await this.refresh(true);
  },
  async refresh(full) {
    let d;
    const g = S.gen;
    try { d = await api('GET', 'clients/' + this.id); } catch (e) { if (g !== S.gen) return; $('#view').innerHTML = `<div class="empty">${esc(e.message)}<br><br><a href="#/">← К обзору</a></div>`; return; }
    if (g !== S.gen) return;
    this.d = d;
    if (full || !$('#cl-live')) this.renderFull();
    else this.renderLive();
  },
  renderFull() {
    const { client: c } = this.d;
    const contacts = (c.contacts || []).filter(x => x.name || x.phone || x.email).map(x => `
      <div style="margin-bottom:8px"><b>${esc(x.name || '—')}</b> <span class="muted small">${esc(x.role || '')}</span><br>
      ${x.phone ? `<a href="tel:${esc(x.phone.replace(/[^+\d]/g, ''))}">📞 ${esc(x.phone)}</a> <span class="copy small" data-copy="${esc(x.phone)}">копировать</span><br>` : ''}
      ${x.email ? `<a href="mailto:${esc(x.email)}">✉ ${esc(x.email)}</a><br>` : ''}
      ${x.telegram ? `<span>✈ ${esc(x.telegram)}</span>` : ''}</div>`).join('') || '<span class="muted">Контакты не указаны</span>';
    const kv = (k, v, cp) => v ? `<div>${k}</div><div>${cp ? `<span class="copy" data-copy="${esc(v)}">${esc(v)}</span>` : `<span class="pre">${esc(v)}</span>`}</div>` : '';
    $('#view').innerHTML = `
      <div class="toolbar"><a href="#/" class="btn sm">←</a><h1 id="cl-title"></h1><span class="grow"></span>
        <button class="btn" id="cl-check">⟳ Проверить</button>
        <button class="btn" id="cl-pause"></button>
        <a class="btn primary" href="#/edit/${c.id}">✎ Редактировать</a>
        <button class="btn danger" id="cl-del">Удалить</button></div>
      <div class="detail">
        <div>
          ${c.instructions ? `<div class="card"><h2>⚡ Что делать при сбое</h2><div class="instr">${esc(c.instructions)}</div></div>` : ''}
          <div class="card"><h2>Контакты</h2>${contacts}</div>
          <div class="card"><h2>Сведения</h2><div class="kv">
            ${kv('Юр. лицо', c.legalName)}${kv('Адрес', c.address, true)}${kv('Режим работы', c.workHours)}${kv('Договор', c.contract)}${kv('SLA', c.sla)}
            ${kv('Внешний IP', c.externalIp, true)}${kv('Провайдер', c.isp)}${kv('Тел. провайдера', c.ispPhone, true)}${kv('Договор с пров.', c.ispContract, true)}${kv('Теги', c.tags)}
          </div></div>
          ${c.remoteAccess ? `<div class="card"><h2>Удалённый доступ</h2><div class="pre mono small">${esc(c.remoteAccess)}</div><button class="btn sm" style="margin-top:8px" data-copy="${esc(c.remoteAccess)}">Копировать</button></div>` : ''}
          ${c.secrets ? `<div class="card"><h2>Учётные данные</h2><div id="sec" class="pre mono small">••••••••</div><div class="row" style="margin-top:8px"><button class="btn sm" id="sec-show">Показать</button><button class="btn sm" data-copy="${esc(c.secrets)}">Копировать</button></div><div class="small muted" style="margin-top:6px">Хранятся зашифрованными (Windows DPAPI)</div></div>` : ''}
          ${c.notes ? `<div class="card"><h2>Заметки</h2><div class="pre">${esc(c.notes)}</div></div>` : ''}
        </div>
        <div>
          <div class="tabs" id="cl-tabs"><a href="#" data-t="main">Узлы и состояние</a><a href="#" data-t="agent">Агент мониторинга</a><a href="#" data-t="events">Журнал</a></div>
          <div id="cl-live"></div>
        </div>
      </div>`;
    $('#cl-check').onclick = () => act(() => api('POST', 'check', { id: c.id }), 'Проверка запущена').then(() => setTimeout(() => this.refresh(), 2500));
    $('#cl-del').onclick = async () => { if (await confirmBox(`Удалить клиента «${c.name}» со всеми узлами?`)) { await act(() => api('DELETE', 'clients/' + c.id), 'Клиент удалён'); location.hash = '#/'; } };
    $('#cl-pause').onclick = () => this.pauseMenu();
    const ss = $('#sec-show'); if (ss) ss.onclick = () => { $('#sec').textContent = c.secrets; ss.remove(); };
    $$('#cl-tabs a').forEach(a => a.onclick = e => { e.preventDefault(); this.tab = a.dataset.t; this.renderLive(); });
    this.renderLive();
  },
  pauseMenu() {
    const c = this.d.client;
    if (c.paused) { act(() => api('POST', `clients/${c.id}/pause`, { paused: false }), 'Мониторинг возобновлён').then(() => this.refresh(true)); return; }
    modal(`<h2>Режим обслуживания</h2><p class="muted">На время работ уведомления и звук по клиенту «${esc(c.name)}» будут отключены.</p>
      <div class="row">${[[60, '1 час'], [240, '4 часа'], [720, '12 часов'], [1440, 'Сутки'], [0, 'До отмены']].map(([m, t]) => `<button class="btn" data-m="${m}">${t}</button>`).join('')}</div>
      <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" onclick="closeModal()">Отмена</button></div>`);
    $$('#modal [data-m]').forEach(b => b.onclick = () => { closeModal(); act(() => api('POST', `clients/${c.id}/pause`, { paused: true, minutes: +b.dataset.m }), 'Включён режим обслуживания').then(() => this.refresh(true)); });
  },
  renderLive() {
    const { client: c, hosts, agents, events } = this.d;
    const cv = (S.st?.clients || []).find(x => x.id === c.id);
    const s = cv ? clientState(cv) : 'unknown';
    $('#cl-title').innerHTML = `<span class="dot ${s === 'down' ? 'down' : s === 'ok' ? 'up' : s === 'warn' ? 'warn' : ''}"></span> ${esc(c.name)} ${c.priority === 'vip' ? '<span class="badge vip">VIP</span>' : c.priority === 'high' ? '<span class="badge high">высокий приоритет</span>' : ''}`;
    $('#cl-pause').textContent = c.paused ? '▶ Возобновить' : '⏸ Обслуживание';
    $$('#cl-tabs a').forEach(a => a.classList.toggle('active', a.dataset.t === this.tab));
    const al = clientAlerts(c.id);
    let html = '';
    if (this.tab === 'main') {
      if (c.paused) html += `<div class="alert warning"><div>⏸</div><div><div class="t">Режим обслуживания${c.pausedUntil && !c.pausedUntil.startsWith('0001') ? ' до ' + fmtTime(c.pausedUntil) : ''}</div><div class="small muted">Уведомления по клиенту отключены</div></div></div>`;
      html += al.map(alertHTML).join('');
      html += `<div class="card"><h2>Узлы</h2>${hosts?.length ? `<table><tr><th></th><th>Узел</th><th>Адрес</th><th>Проверки</th><th>История</th><th>Доступность</th><th>Последняя проверка</th><th></th></tr>
        ${hosts.map(h => {
          const st = h.status;
          const checks = (st.checks || []).map(ch => `<span class="badge ${ch.ok ? 'ok' : 'err'}" title="${esc(ch.error || (ch.ms + ' мс'))}">${esc(ch.name)}${ch.ok ? ' ' + Math.round(ch.ms) + 'мс' : ''}</span>`).join(' ');
          return `<tr><td>${stateDot(st.state)}</td>
            <td><b>${kindIcon(h.kind)} ${esc(h.name)}</b><div class="small muted">${esc(STATE[st.state] || st.state)}${st.state === 'down' ? ' уже ' + dur((Date.now() - new Date(st.since)) / 1000) : ''}${st.via ? ' · ' + (st.via === 'radmin' ? 'через Radmin VPN' : 'напрямую') : ''}</div>
              ${h.model ? `<div class="small muted">${esc(h.model)}</div>` : ''}</td>
            <td>${hostAddr(h)}${h.conn === 'auto' && h.radminIp ? `<div class="small muted">Radmin: ${esc(h.radminIp)}</div>` : ''}${h.radminNetwork ? `<div class="small muted">Сеть: ${esc(h.radminNetwork)}</div>` : ''}</td>
            <td>${checks || '<span class="muted small">—</span>'}${st.lastError ? `<div class="small" style="color:var(--err);max-width:340px">${esc(st.lastError)}</div>` : ''}</td>
            <td>${spark(st.history, 120, 22)}</td>
            <td>${st.history?.length ? st.uptime.toFixed(1) + '%' : '—'}</td>
            <td class="small">${fmtTime(st.lastCheck, true)}${st.latencyMs && st.state === 'up' ? `<div class="muted">${st.latencyMs.toFixed(1)} мс</div>` : ''}</td>
            <td><button class="btn sm" data-host="${h.id}" title="Сведения">⋯</button></td></tr>`;
        }).join('')}</table>` : `<div class="muted">Узлы не добавлены. <a href="#/edit/${c.id}">Добавить</a></div>`}</div>`;
      if (agents?.length) html += `<div class="card"><h2>Серверы с агентом</h2>${agentTable(agents, false)}</div>`;
    } else if (this.tab === 'agent') {
      html += `<div class="card"><h2>Серверы с агентом</h2>${agents?.length ? agentTable(agents, false) : '<div class="muted">Агенты ещё не подключались.</div>'}</div>`;
      html += installGuide(c.agentKey, c.name, c.id);
    } else {
      html += `<div class="card">${eventsTable(events || [])}</div>`;
    }
    $('#cl-live').innerHTML = html;
    $$('#cl-live [data-host]').forEach(b => b.onclick = () => hostInfo(hosts.find(h => h.id === b.dataset.host)));
    bindAlerts('#cl-live');
    bindAgentRows('#cl-live');
    const rk = $('#regen-key'); if (rk) rk.onclick = async () => { if (await confirmBox('Создать новый ключ? Уже установленные агенты этого клиента перестанут подключаться, пока не получат новый ключ.', 'Создать')) { await act(() => api('POST', `clients/${c.id}/regenkey`), 'Ключ обновлён'); this.refresh(true); } };
  }
};

function hostInfo(h) {
  if (!h) return;
  const kv = (k, v, cp) => v ? `<div>${k}</div><div>${cp ? `<span class="copy" data-copy="${esc(v)}">${esc(v)}</span>` : esc(v)}</div>` : '';
  modal(`<h2>${kindIcon(h.kind)} ${esc(h.name)}</h2><div class="kv">
    ${kv('Тип', (KINDS[h.kind] || KINDS.other)[1])}${kv('Модель', h.model)}${kv('Подключение', CONN[h.conn])}
    ${kv('Белый IP / DNS', h.address, true)}${kv('Radmin VPN IP', h.radminIp, true)}${kv('Сеть Radmin', h.radminNetwork)}
    ${kv('TCP-порты', h.tcpPorts)}${kv('HTTP', h.httpUrl)}${kv('Логин', h.login, true)}${kv('Пароль', h.password ? '••••••' : '')}
  </div>${h.password ? `<button class="btn sm" style="margin-top:8px" data-copy="${esc(h.password)}">Копировать пароль</button>` : ''}
  ${h.notes ? `<h3>Заметки</h3><div class="pre">${esc(h.notes)}</div>` : ''}
  ${h.status.lastError ? `<h3>Последняя ошибка</h3><div class="pre" style="color:var(--err)">${esc(h.status.lastError)}</div>` : ''}
  <div class="row" style="justify-content:flex-end;margin-top:14px">
    ${h.conn !== 'radmin' && h.address ? `<button class="btn" data-copy="mstsc /v:${esc(h.address)}">RDP-команда</button>` : ''}
    ${h.conn !== 'direct' && h.radminIp ? `<button class="btn" data-copy="mstsc /v:${esc(h.radminIp)}">RDP через Radmin</button>` : ''}
    <button class="btn" id="hi-check">⟳ Проверить</button><button class="btn primary" onclick="closeModal()">Закрыть</button></div>`);
  $('#hi-check').onclick = () => { act(() => api('POST', 'check', { id: h.id }), 'Проверка запущена'); closeModal(); };
}

function installGuide(key, clientName, clientId) {
  const ai = S.st?.agentInfo || {};
  const fp = ai.fingerprint || '';
  const srv = ai.url || '';
  const args = `/VERYSILENT /SERVER=${srv} /KEY=${key}${fp ? ' /FP=' + fp : ''}`;
  const psArgs = `'/VERYSILENT','/SERVER=${srv}','/KEY=${key}'${fp ? `,'/FP=${fp}'` : ''}`;
  const ps = `[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; $f="$env:TEMP\\NetMonitorAgent-Setup.exe"; (New-Object Net.WebClient).DownloadFile('${ai.downloadUrl}',$f); Start-Process $f -ArgumentList ${psArgs} -Wait`;
  const cli = `"C:\\Program Files\\NetMonitor Agent\\NetMonitorAgent.exe" config --server ${srv} --key ${key}${fp ? ' --fp ' + fp : ''}`;
  const warn = !ai.listen ? '<div class="alert warning"><div>⚠</div><div>Приём отчётов агентов выключен в настройках.</div></div>' : '';
  return `<div class="card"><h2>Установка агента${clientName ? ' для «' + esc(clientName) + '»' : ''}</h2>${warn}
    <p class="muted small">Агент работает как служба Windows на сервере клиента и каждые ${S.st?.settings?.agentInterval || 60} секунд отправляет сюда: загрузку ЦП и памяти, свободное место и здоровье дисков (S.M.A.R.T.), критические события журналов, остановленные службы, необходимость перезагрузки, состояние антивируса и др. Агент сам обновляется с GitHub.</p>
    <div class="kv" style="margin:10px 0">
      <div>Адрес сервера</div><div><span class="copy mono" data-copy="${esc(srv)}">${esc(srv)}</span> <a href="#/settings" class="small">изменить</a></div>
      <div>Ключ ${clientId ? 'клиента' : 'общий'}</div><div><span class="copy mono" data-copy="${esc(key)}">${esc(key)}</span> ${clientId ? '<button class="btn sm" id="regen-key">Новый ключ</button>' : ''}</div>
      ${fp ? `<div>Отпечаток TLS</div><div class="mono small copy" data-copy="${esc(fp)}">${esc(fp.slice(0, 32))}…</div>` : ''}
    </div>
    <h3>Вариант 1 — PowerShell (от администратора) на сервере клиента</h3>
    <div class="code">${esc(ps)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(ps)}">Копировать</button>
    <h3>Вариант 2 — установщик</h3>
    <p class="small">Скачайте <a href="${esc(ai.downloadUrl)}" target="_blank">NetMonitorAgent-Setup.exe</a>, запустите и введите адрес и ключ — или запустите с параметрами:</p>
    <div class="code">NetMonitorAgent-Setup.exe ${esc(args)}</div><button class="btn sm" style="margin-top:6px" data-copy="NetMonitorAgent-Setup.exe ${esc(args)}">Копировать</button>
    <h3>Изменить настройки уже установленного агента</h3>
    <div class="code">${esc(cli)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(cli)}">Копировать</button>
    <p class="small muted" style="margin-top:12px">Если у клиента нет белого IP, укажите в адресе IP этого компьютера в сети Radmin VPN (26.x.x.x) — агент будет отправлять данные через Radmin VPN. Порт ${ai.port} должен быть разрешён в брандмауэре этого ПК (Настройки → «Открыть порт в брандмауэре»).</p>
  </div>`;
}

function agentTable(agents, withClient) {
  return `<table><tr><th></th><th>Сервер</th>${withClient ? '<th>Клиент</th>' : ''}<th>ОС</th><th>ЦП</th><th>ОЗУ</th><th>Мин. свободно</th><th>Аптайм</th><th>Версия</th><th>Связь</th><th></th></tr>
    ${agents.map(a => `<tr class="clickable" data-agent="${a.id}"><td>${stateDot(a.online ? 'up' : 'down')}</td>
      <td><b>${esc(a.hostname)}</b><div class="small muted">${esc(a.remoteAddr)}</div>${a.problems ? `<span class="badge err">проблем: ${a.problems}</span>` : ''}${a.pendingReboot ? ' <span class="badge warn">нужна перезагрузка</span>' : ''}</td>
      ${withClient ? `<td>${clientSelect(a)}</td>` : ''}
      <td class="small">${esc(a.os)}</td>
      <td><div class="metric"><b>${pct(a.cpu)}</b>${bar(a.cpu, 75, 90)}</div></td>
      <td><div class="metric"><b>${pct(a.mem)}</b>${bar(a.mem, 80, 92)}</div></td>
      <td><div class="metric">${esc(a.diskMin)}<b>${pct(a.diskMinPct)}</b>${bar(a.diskMinPct, 15, 5, true)}</div></td>
      <td class="small">${a.uptime ? dur(a.uptime) : '—'}</td><td class="small">${esc(a.version)}</td>
      <td class="small">${ago(a.lastSeen)}</td>
      <td>${withClient ? `<button class="btn sm danger" data-del-agent="${a.id}" title="Удалить">✕</button>` : ''}</td></tr>`).join('')}</table>`;
}
function clientSelect(a) {
  return `<select data-assign="${a.id}" style="min-width:150px"><option value="">— не назначен —</option>${(S.st?.clients || []).map(c => `<option value="${c.id}" ${c.id === a.clientId ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select>`;
}
function bindAgentRows(root) {
  $$(root + ' [data-agent]').forEach(tr => tr.onclick = e => { if (!e.target.closest('select,button')) location.hash = '#/agent/' + tr.dataset.agent; });
  $$(root + ' [data-assign]').forEach(sel => sel.onchange = () => act(() => api('POST', `agents/${sel.dataset.assign}/assign`, { clientId: sel.value }), 'Агент назначен').then(poll));
  $$(root + ' [data-del-agent]').forEach(b => b.onclick = async () => { if (await confirmBox('Удалить агента из списка? Если он продолжит работать — снова появится.')) act(() => api('DELETE', 'agents/' + b.dataset.delAgent), 'Удалено').then(poll); });
}

function alertHTML(a) {
  const cl = a.clientId ? `<a href="#/client/${a.clientId}">карточка клиента →</a>` : a.agentId ? `<a href="#/agent/${a.agentId}">сервер →</a>` : '';
  return `<div class="alert ${a.severity} ${a.acked ? 'acked' : ''} ${a.active ? '' : 'resolved'}">
    <div>${a.active ? (a.severity === 'critical' ? '🔴' : '🟡') : '✅'}</div>
    <div class="grow"><div class="t">${esc(a.title)}</div><div class="small">${esc(a.message)}</div>
      <div class="small muted">с ${fmtTime(a.since)}${a.active ? ' · ' + dur((Date.now() - new Date(a.since)) / 1000) : a.resolvedAt ? ' по ' + fmtTime(a.resolvedAt) : ''}${a.acked && a.active ? ' · подтверждено' : ''} ${cl ? '· ' + cl : ''}</div></div>
    ${a.active && !a.acked ? `<button class="btn sm" data-ack="${a.id}">Подтвердить</button>` : ''}</div>`;
}
function bindAlerts(root) {
  $$(root + ' [data-ack]').forEach(b => b.onclick = () => act(() => api('POST', 'ack', { id: b.dataset.ack })).then(poll));
}
function eventsTable(ev) {
  if (!ev.length) return '<div class="muted">Событий нет</div>';
  return `<table><tr><th style="width:120px">Время</th><th style="width:80px"></th><th>Событие</th></tr>${ev.map(e => `<tr><td class="small">${fmtTime(e.time, true)}</td><td><span class="sev ${e.severity}">${SEV[e.severity] || e.severity}</span></td>
    <td><b>${esc(e.title)}</b>${e.client && !e.title.includes(e.client) ? ` <span class="muted small">· ${esc(e.client)}</span>` : ''}${e.message ? `<div class="small muted">${esc(e.message)}</div>` : ''}</td></tr>`).join('')}</table>`;
}

// ---------------------------------------------------------------- client edit
views.edit = {
  async mount(id) {
    S.editing = true;
    let c = { name: '', priority: 'normal', contacts: [{}], hosts: [] };
    if (id) {
      const g = S.gen;
      try { c = (await api('GET', 'clients/' + id)).client; } catch (e) { $('#view').innerHTML = esc(e.message); return; }
      if (g !== S.gen) return;
      if (!c.contacts || !c.contacts.length) c.contacts = [{}];
      c.hosts = c.hosts || [];
    }
    this.c = c;
    const f = (k, label, ph = '', type = 'text') => `<label class="f"><span>${label}</span><input data-k="${k}" type="${type}" value="${esc(c[k] ?? '')}" placeholder="${esc(ph)}"></label>`;
    const ta = (k, label, ph = '') => `<label class="f"><span>${label}</span><textarea data-k="${k}" placeholder="${esc(ph)}">${esc(c[k] ?? '')}</textarea></label>`;
    $('#view').innerHTML = `
      <div class="toolbar"><a href="${id ? '#/client/' + id : '#/'}" class="btn sm">←</a><h1>${id ? 'Редактирование: ' + esc(c.name) : 'Новый клиент'}</h1><span class="grow"></span>
        <a class="btn" href="${id ? '#/client/' + id : '#/'}">Отмена</a><button class="btn primary" id="save">💾 Сохранить</button></div>
      <div class="card section"><h2>Клиент</h2>
        <div class="grid3">${f('name', 'Название *', 'ООО «Ромашка», офис на Ленина')}${f('legalName', 'Юридическое лицо')}
          <label class="f"><span>Приоритет</span><select data-k="priority">${[['normal', 'Обычный'], ['high', 'Высокий'], ['vip', 'VIP']].map(([v, t]) => `<option value="${v}" ${c.priority === v ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
          ${f('address', 'Адрес', 'г. Минск, ул. ..., офис ...')}${f('workHours', 'Режим работы', 'пн-пт 9:00-18:00')}${f('tags', 'Теги', 'бухгалтерия, 1С')}
          ${f('contract', 'Договор обслуживания', '№ 12/2025 от ...')}${f('sla', 'SLA / время реакции', '2 часа')}${f('externalIp', 'Внешний IP офиса')}</div>
      </div>
      <div class="card section"><h2>Контактные лица</h2><div id="contacts"></div><button class="btn sm" id="add-contact">＋ Контакт</button></div>
      <div class="card section"><h2>Узлы для мониторинга (серверы, роутеры…)</h2>
        <p class="small muted">Если у сервера нет белого IP, выберите подключение «Radmin VPN» и укажите его адрес в сети Radmin (26.x.x.x) — проверки пойдут через адаптер Radmin VPN этого компьютера. Вариант «Белый IP + резерв Radmin» сначала проверяет белый IP, а при недоступности — через Radmin VPN.</p>
        <div id="hosts"></div><button class="btn" id="add-host">＋ Добавить узел</button></div>
      <div class="card section"><h2>Информация для устранения сбоев</h2>
        <div class="grid3">${f('isp', 'Интернет-провайдер', 'Белтелеком / А1 / МТС…')}${f('ispPhone', 'Телефон техподдержки провайдера', '123')}${f('ispContract', 'Номер договора / лицевой счёт у провайдера')}</div>
        <div class="grid2" style="margin-top:12px">${ta('instructions', '⚡ Что делать при сбое (порядок действий)', '1. Позвонить ...\n2. Попросить перезагрузить роутер (серый шкаф в коридоре)\n3. Если не помогло — звонить провайдеру ...')}
          ${ta('remoteAccess', 'Удалённый доступ (AnyDesk, RDP, TeamViewer…)', 'AnyDesk: 123 456 789\nRDP: 26.1.2.3:3389')}
          ${ta('secrets', '🔒 Учётные данные (шифруются)', 'admin / пароль от роутера\nWi-Fi: ...')}${ta('notes', 'Заметки', 'Оборудование, схема сети, особенности…')}</div>
      </div>
      <div class="row" style="justify-content:flex-end"><button class="btn primary" id="save2">💾 Сохранить</button></div>`;
    this.renderContacts(); this.renderHosts();
    $('#add-contact').onclick = () => { this.collect(); this.c.contacts.push({}); this.renderContacts(); };
    $('#add-host').onclick = () => { this.collect(); this.c.hosts.push({ kind: this.c.hosts.length ? 'server' : 'router', conn: 'direct', ping: true, enabled: true }); this.renderHosts(); };
    $('#save').onclick = $('#save2').onclick = () => this.save();
  },
  renderContacts() {
    $('#contacts').innerHTML = this.c.contacts.map((x, i) => `<div class="grid4 contact" style="grid-template-columns:1.3fr 1fr 1fr 1.2fr 1fr auto;margin-bottom:8px">
      ${[['name', 'ФИО'], ['role', 'Должность'], ['phone', 'Телефон'], ['email', 'E-mail'], ['telegram', 'Telegram/Viber']].map(([k, t]) => `<label class="f"><span>${t}</span><input data-c="${k}" value="${esc(x[k] || '')}"></label>`).join('')}
      <button class="btn sm danger" style="align-self:end" data-rm-contact="${i}">✕</button></div>`).join('');
    $$('[data-rm-contact]').forEach(b => b.onclick = () => { this.collect(); this.c.contacts.splice(+b.dataset.rmContact, 1); this.renderContacts(); });
  },
  renderHosts() {
    const S2 = S.st?.settings;
    $('#hosts').innerHTML = this.c.hosts.map((h, i) => `<div class="hostedit" data-i="${i}">
      <div class="grid4">
        <label class="f"><span>Название</span><input data-h="name" value="${esc(h.name || '')}" placeholder="Сервер 1С / Роутер MikroTik"></label>
        <label class="f"><span>Тип</span><select data-h="kind">${Object.entries(KINDS).map(([k, [ic, t]]) => `<option value="${k}" ${h.kind === k ? 'selected' : ''}>${ic} ${t}</option>`).join('')}</select></label>
        <label class="f"><span>Подключение</span><select data-h="conn">${Object.entries(CONN).map(([k, t]) => `<option value="${k}" ${h.conn === k ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
        <label class="f"><span>Модель / описание</span><input data-h="model" value="${esc(h.model || '')}" placeholder="MikroTik hAP ac2"></label>
        <label class="f c-direct"><span>Белый IP или DNS-имя</span><input data-h="address" value="${esc(h.address || '')}" placeholder="93.84.1.2 или office.example.by"></label>
        <label class="f c-radmin"><span>IP в сети Radmin VPN</span><input data-h="radminIp" value="${esc(h.radminIp || '')}" placeholder="26.123.45.67"></label>
        <label class="f c-radmin"><span>Название сети Radmin VPN</span><input data-h="radminNetwork" value="${esc(h.radminNetwork || '')}" placeholder="clients-net"></label>
        <label class="f"><span>TCP-порты (через запятую)</span><input data-h="tcpPorts" value="${esc(h.tcpPorts || '')}" placeholder="3389, 80, 8291"></label>
        <label class="f"><span>HTTP-проверка (URL, {host} = адрес)</span><input data-h="httpUrl" value="${esc(h.httpUrl || '')}" placeholder="http://{host}/"></label>
        <label class="f"><span>Интервал, с (0 = по умолчанию)</span><input data-h="interval" type="number" min="0" value="${h.interval || 0}"></label>
        <label class="f"><span>Таймаут, мс (0 = по умолч.)</span><input data-h="timeout" type="number" min="0" value="${h.timeout || 0}"></label>
        <label class="f"><span>Сбоев подряд до тревоги (0 = по умолч.)</span><input data-h="failThreshold" type="number" min="0" value="${h.failThreshold || 0}"></label>
        <label class="f"><span>Логин</span><input data-h="login" value="${esc(h.login || '')}" autocomplete="off"></label>
        <label class="f"><span>Пароль (шифруется)</span><input data-h="password" type="password" value="${esc(h.password || '')}" autocomplete="new-password"></label>
        <label class="f" style="grid-column:span 2"><span>Заметки по узлу</span><input data-h="notes" value="${esc(h.notes || '')}" placeholder="Где стоит, как перезагрузить…"></label>
      </div>
      <div class="row" style="margin-top:10px">
        <label class="chk"><input type="checkbox" data-h="ping" ${h.ping ? 'checked' : ''}> Ping (ICMP)</label>
        <label class="chk"><input type="checkbox" data-h="enabled" ${h.enabled !== false ? 'checked' : ''}> Мониторинг включён</label>
        <span class="grow"></span><button class="btn sm danger" data-rm-host="${i}">Удалить узел</button></div>
    </div>`).join('') || '<div class="muted" style="margin-bottom:10px">Узлов нет — добавьте сервер или роутер клиента.</div>';
    const sync = el => {
      const conn = $('[data-h=conn]', el).value;
      $$('.c-direct', el).forEach(x => x.style.display = conn === 'radmin' ? 'none' : '');
      $$('.c-radmin', el).forEach(x => x.style.display = conn === 'direct' ? 'none' : '');
    };
    $$('.hostedit').forEach(el => { sync(el); $('[data-h=conn]', el).onchange = () => sync(el); });
    $$('[data-rm-host]').forEach(b => b.onclick = () => { this.collect(); this.c.hosts.splice(+b.dataset.rmHost, 1); this.renderHosts(); });
  },
  collect() {
    const c = this.c;
    $$('[data-k]').forEach(el => c[el.dataset.k] = el.value);
    c.contacts = $$('.contact').map(row => { const o = {}; $$('[data-c]', row).forEach(el => o[el.dataset.c] = el.value.trim()); return o; });
    c.hosts = $$('.hostedit').map(el => {
      const h = Object.assign({}, c.hosts[+el.dataset.i] || {});
      $$('[data-h]', el).forEach(inp => {
        const k = inp.dataset.h;
        if (inp.type === 'checkbox') h[k] = inp.checked;
        else if (inp.type === 'number') h[k] = parseInt(inp.value) || 0;
        else h[k] = inp.value.trim();
      });
      delete h.status;
      return h;
    });
  },
  async save() {
    this.collect();
    const c = this.c;
    c.contacts = c.contacts.filter(x => Object.values(x).some(v => v));
    const r = await act(() => api('POST', 'clients', c), 'Сохранено');
    S.editing = false;
    location.hash = '#/client/' + r.id;
  }
};

// ---------------------------------------------------------------- agent detail
views.agent = {
  async mount(id) { this.id = id; $('#view').innerHTML = '<div class="muted">Загрузка…</div>'; await this.refresh(); },
  async refresh() {
    let d;
    const g = S.gen;
    try { d = await api('GET', 'agents/' + this.id); } catch (e) { if (g !== S.gen) return; $('#view').innerHTML = `<div class="empty">${esc(e.message)}<br><br><a href="#/agents">← К агентам</a></div>`; return; }
    if (g !== S.gen) return;
    const a = d.agent, r = a.report || {}, sm = d.summary;
    const cl = (S.st?.clients || []).find(c => c.id === a.clientId);
    const sc = $('main').scrollTop;
    const kv = (k, v) => v ? `<div>${k}</div><div>${esc(v)}</div>` : '';
    const s = S.st?.settings || {};
    $('#view').innerHTML = `
      <div class="toolbar"><a href="${cl ? '#/client/' + cl.id : '#/agents'}" class="btn sm">←</a><h1>${stateDot(sm.online ? 'up' : 'down')} ${esc(a.hostname)}</h1>
        ${cl ? `<a href="#/client/${cl.id}" class="badge">${esc(cl.name)}</a>` : '<span class="badge warn">клиент не назначен</span>'}
        <span class="grow"></span><span class="muted small">Отчёт: ${fmtTime(a.lastSeen, true)} (${ago(a.lastSeen)}) · ${esc(a.remoteAddr)}</span></div>
      ${(d.alerts || []).map(alertHTML).join('')}
      <div class="tiles">
        <div class="tile ${r.cpu > 90 ? 'err' : ''}"><b>${pct(r.cpu)}</b><span>ЦП (макс. ${pct(r.cpuMax)}), ядер: ${r.cores || '—'}</span>${lineChart(a.cpuHistory, 300, 36)}</div>
        <div class="tile ${r.memPct > 92 ? 'err' : ''}"><b>${pct(r.memPct)}</b><span>ОЗУ: свободно ${gb(r.memFree || 0)} из ${gb(r.memTotal || 0)}</span>${lineChart(a.memHistory, 300, 36, 'var(--info)')}</div>
        <div class="tile"><b>${r.uptimeSec ? dur(r.uptimeSec) : '—'}</b><span>работает с ${fmtTime(r.bootTime)}</span>${r.pendingReboot ? '<div><span class="badge warn">требуется перезагрузка</span></div>' : ''}</div>
        <div class="tile"><b>${(r.events || []).filter(e => e.level === 1).length}<small class="muted" style="font-size:15px"> / ${(r.events || []).length}</small></b><span>критических / ошибок за 24 ч</span></div>
      </div>
      <div class="detail">
        <div>
          <div class="card"><h2>Система</h2><div class="kv">${kv('ОС', r.os)}${kv('Версия', r.osVersion)}${kv('Домен', r.domain)}${kv('Производитель', r.manufacturer)}${kv('Модель', r.model)}${kv('Серийный №', r.serial)}${kv('Процессор', r.cpuName)}
            ${kv('IP-адреса', (r.ips || []).join(', '))}${kv('Radmin VPN', r.radminIp)}${kv('Обновления', r.lastUpdate)}${kv('Агент', r.agentVersion)}
            ${r.antivirus ? kv('Антивирус', `${r.antivirus.name}: ${r.antivirus.realTime ? 'защита включена' : 'ЗАЩИТА ВЫКЛЮЧЕНА'}, базы ${r.antivirus.sigAgeDays} дн.`) : ''}
            ${r.temps?.length ? kv('Температура', r.temps.map(t => t + ' °C').join(', ')) : ''}</div></div>
          <div class="card"><h2>Процессы (память)</h2><table>${(r.topProcs || []).map(p => `<tr><td>${esc(p.name)}</td><td style="text-align:right">${p.memMB.toFixed(0)} МБ</td></tr>`).join('') || '<tr><td class="muted">—</td></tr>'}</table></div>
          ${(r.errors || []).length ? `<div class="card"><h2>Ошибки сбора</h2><div class="small pre">${esc(r.errors.join('\n'))}</div></div>` : ''}
          <div class="card"><button class="btn danger sm" id="ag-del">Удалить агента из списка</button></div>
        </div>
        <div>
          <div class="card"><h2>Логические диски</h2><table><tr><th>Диск</th><th>Метка</th><th>ФС</th><th style="width:40%">Заполнение</th><th>Свободно</th></tr>
            ${(r.disks || []).map(dk => `<tr><td><b>${esc(dk.mount)}</b></td><td>${esc(dk.label)}</td><td>${esc(dk.fs)}</td><td>${bar(100 - dk.freePct, 100 - (s.diskWarnPct || 15), 100 - (s.diskCritPct || 5))}</td><td>${gb(dk.free)} из ${gb(dk.total)} <b>(${dk.freePct.toFixed(1)}%)</b></td></tr>`).join('')}</table></div>
          <div class="card"><h2>Физические диски и S.M.A.R.T.</h2><table><tr><th>Диск</th><th>Тип</th><th>Размер</th><th>Состояние</th><th>Темп.</th><th>Износ</th><th>Ошибки чт./зап.</th><th>Часы</th></tr>
            ${(r.physDisks || []).map(p => { const bad = p.predictFailure || (p.health && !/^(healthy|ok)$/i.test(p.health)); return `<tr><td><b>${esc(p.name)}</b><div class="small muted">${esc(p.serial || '')}</div></td><td>${esc([p.media, p.bus].filter(Boolean).join(' / '))}</td><td>${p.size ? gb(p.size) : '—'}</td>
              <td><span class="badge ${bad ? 'err' : 'ok'}">${esc(p.health || '—')}</span>${p.opStatus ? `<div class="small muted">${esc(p.opStatus)}</div>` : ''}</td><td>${p.temperature ? p.temperature + ' °C' : '—'}</td><td>${p.wear ? p.wear + '%' : '—'}</td>
              <td>${(p.readErrors || 0) + ' / ' + (p.writeErrors || 0)}</td><td>${p.powerOnHours || '—'}</td></tr>`; }).join('') || '<tr><td colspan="8" class="muted">Нет данных</td></tr>'}</table></div>
          <div class="card"><h2>Остановленные службы (автозапуск)</h2>${(r.stoppedServices || []).length ? `<table>${r.stoppedServices.map(sv => `<tr><td>${esc(sv.display)}</td><td class="mono small muted">${esc(sv.name)}</td><td>${esc(sv.state)}</td></tr>`).join('')}</table>` : '<div class="muted">Все службы с автозапуском работают</div>'}</div>
          <div class="card"><h2>Критические события и ошибки за 24 часа</h2>${(r.events || []).length ? `<table><tr><th style="width:110px">Время</th><th>Источник</th><th>Сообщение</th></tr>${r.events.map(e => `<tr><td class="small">${fmtTime(e.time)}<div><span class="sev ${e.level === 1 ? 'critical' : 'warning'}">${e.level === 1 ? 'КРИТ.' : 'ОШИБКА'}</span></div></td><td class="small"><b>${esc(e.source)}</b><div class="muted">${esc(e.log)} · ID ${e.id}</div></td><td class="small">${esc(e.message)}</td></tr>`).join('')}</table>` : '<div class="muted">Нет событий</div>'}</div>
        </div>
      </div>`;
    $('main').scrollTop = sc;
    bindAlerts('#view');
    $('#ag-del').onclick = async () => { if (await confirmBox('Удалить агента из списка?')) { await act(() => api('DELETE', 'agents/' + a.id), 'Удалено'); location.hash = '#/agents'; } };
  }
};

// ---------------------------------------------------------------- alerts / agents / events
views.alerts = {
  mount() { $('#view').innerHTML = `<div class="toolbar"><h1>Тревоги</h1><span class="grow"></span><button class="btn" id="ack-all2">Подтвердить все</button></div><div id="live"></div>`; $('#ack-all2').onclick = () => act(() => api('POST', 'ack', { id: '' }), 'Подтверждено').then(poll); this.refresh(); },
  refresh() {
    const al = S.st?.alerts || [];
    const active = al.filter(a => a.active), resolved = al.filter(a => !a.active).slice(0, 40);
    $('#live').innerHTML = `<h3>Активные (${active.length})</h3>${active.map(alertHTML).join('') || '<div class="card muted">Всё работает ✅</div>'}
      <h3>Недавно устранённые</h3>${resolved.map(alertHTML).join('') || '<div class="muted">—</div>'}`;
    bindAlerts('#live');
  }
};
views.agents = {
  mount() { $('#view').innerHTML = `<div class="toolbar"><h1>Агенты на серверах клиентов</h1></div><div id="live"></div><div id="guide"></div>`; this.refresh(); },
  refresh() {
    if (document.activeElement && document.activeElement.tagName === 'SELECT') return;
    const ag = S.st?.agents || [];
    $('#live').innerHTML = `<div class="card">${ag.length ? agentTable(ag, true) : '<div class="muted">Агенты ещё не подключались. Установите агент на сервер клиента — инструкция ниже или в карточке клиента (вкладка «Агент мониторинга»).</div>'}</div>`;
    bindAgentRows('#live');
    if (!$('#guide').innerHTML) $('#guide').innerHTML = installGuide(S.st?.agentInfo?.globalKey || '', '', '') + '<p class="small muted">Общий ключ подходит для любого клиента — такие агенты появятся как «не назначен», и их можно привязать к клиенту в таблице выше. Ключ клиента (в карточке клиента) привязывает агента автоматически.</p>';
  }
};
views.events = {
  sev: '', q: '',
  mount() {
    $('#view').innerHTML = `<div class="toolbar"><h1>Журнал событий</h1><span class="grow"></span><input class="search" id="eq" placeholder="Поиск…" value="${esc(this.q)}">
      <div class="chips" id="esev">${[['', 'Все'], ['critical', 'Сбои'], ['warning', 'Предупреждения'], ['ok', 'Восстановления'], ['info', 'Инфо']].map(([v, t]) => `<span class="chip" data-v="${v}">${t}</span>`).join('')}</div></div><div class="card" id="live"></div>`;
    $('#eq').oninput = e => { this.q = e.target.value; this.refresh(); };
    $$('#esev .chip').forEach(ch => ch.onclick = () => { this.sev = ch.dataset.v; this.refresh(); });
    this.refresh();
  },
  async refresh() {
    $$('#esev .chip').forEach(ch => ch.classList.toggle('active', ch.dataset.v === this.sev));
    const g = S.gen;
    const ev = await api('GET', `events?limit=500&severity=${encodeURIComponent(this.sev)}&q=${encodeURIComponent(this.q)}`);
    if (g !== S.gen || S.view !== 'events') return;
    $('#live').innerHTML = eventsTable(ev || []);
  }
};

// ---------------------------------------------------------------- settings
const SETTINGS = [
  ['Мониторинг', [
    ['defaultInterval', 'Интервал проверки по умолчанию, с', 'number'],
    ['defaultTimeout', 'Таймаут ответа, мс', 'number'],
    ['failThreshold', 'Сбоев подряд до тревоги', 'number'],
  ]],
  ['Уведомления и звук', [
    ['soundEnabled', 'Звуковой сигнал при сбое', 'bool'],
    ['soundRepeatMin', 'Повторять сигнал, пока сбой не подтверждён, каждые N мин (0 — не повторять)', 'number'],
    ['soundOnWarning', 'Звук для предупреждений', 'bool'],
    ['soundOnRecovery', 'Звук при восстановлении', 'bool'],
    ['notifyWarnings', 'Всплывающие уведомления о предупреждениях', 'bool'],
    ['notifyRecovery', 'Уведомлять о восстановлении', 'bool'],
  ]],
  ['Telegram', [
    ['telegramEnabled', 'Дублировать уведомления в Telegram', 'bool'],
    ['telegramToken', 'Токен бота (от @BotFather)', 'text'],
    ['telegramChat', 'Chat ID (ваш или группы)', 'text'],
  ]],
  ['Агенты на серверах клиентов', [
    ['agentListen', 'Принимать отчёты агентов', 'bool'],
    ['agentPort', 'Порт для агентов', 'number'],
    ['agentTls', 'Шифрование TLS (рекомендуется)', 'bool'],
    ['publicAddress', 'Адрес этого ПК для агентов (белый IP, DNS или IP Radmin VPN). Пусто — определить автоматически', 'text'],
    ['agentInterval', 'Интервал отчётов агентов, с', 'number'],
    ['agentOfflineMin', 'Тревога, если агент молчит дольше, мин', 'number'],
    ['diskWarnPct', 'Предупреждение: свободно на диске меньше, %', 'number'],
    ['diskCritPct', 'Сбой: свободно на диске меньше, %', 'number'],
    ['cpuWarnPct', 'Предупреждение: загрузка ЦП выше, % (5 отчётов подряд)', 'number'],
    ['memWarnPct', 'Предупреждение: занято ОЗУ больше, %', 'number'],
    ['alertStoppedSvc', 'Предупреждать об остановленных службах с автозапуском', 'bool'],
    ['ignoredServices', 'Игнорируемые службы (через запятую, * — шаблон)', 'text'],
    ['alertCritEvents', 'Предупреждать о новых критических событиях в журнале', 'bool'],
  ]],
  ['Программа', [
    ['autoStart', 'Запускать вместе с Windows', 'bool'],
    ['openInAppWindow', 'Открывать панель в отдельном окне (Edge/Chrome)', 'bool'],
    ['autoUpdate', 'Автоматически устанавливать обновления с GitHub', 'bool'],
    ['updateHours', 'Проверять обновления каждые N часов', 'number'],
    ['guiPort', 'Порт панели (после перезапуска)', 'number'],
  ]],
];
views.settings = {
  async mount() {
    S.editing = true;
    const g = S.gen;
    const s = await api('GET', 'settings');
    if (g !== S.gen) return;
    this.s = s;
    $('#view').innerHTML = `<div class="toolbar"><h1>Настройки</h1><span class="grow"></span><button class="btn primary" id="ss">💾 Сохранить</button></div>
      ${SETTINGS.map(([title, fields]) => `<div class="card section"><h2>${title}</h2><div class="grid2">${fields.map(([k, label, t]) => t === 'bool'
        ? `<label class="chk"><input type="checkbox" data-s="${k}" ${s[k] ? 'checked' : ''}> ${label}</label>`
        : `<label class="f"><span>${label}</span><input data-s="${k}" type="${t === 'number' ? 'number' : k === 'telegramToken' ? 'password' : 'text'}" value="${esc(s[k] ?? '')}"></label>`).join('')}</div>
        ${title === 'Уведомления и звук' ? `<div class="row" style="margin-top:12px"><button class="btn sm" data-snd="alarm">▶ Сигнал сбоя</button><button class="btn sm" data-snd="warning">▶ Предупреждение</button><button class="btn sm" data-snd="recovery">▶ Восстановление</button><button class="btn sm" id="t-notify">Проверить уведомление</button></div>` : ''}
        ${title === 'Telegram' ? `<div class="row" style="margin-top:12px"><button class="btn sm" id="t-tg">Отправить тестовое сообщение</button><span class="small muted">Сохраните настройки перед проверкой</span></div>` : ''}
        ${title.startsWith('Агенты') ? `<div class="row" style="margin-top:12px"><button class="btn sm" id="fw">🛡 Открыть порт в брандмауэре Windows</button><span class="small muted">Общий ключ агентов: <span class="mono copy" data-copy="${esc(s.agentKey)}">${esc(s.agentKey)}</span></span></div>` : ''}
      </div>`).join('')}
      <div class="card section"><h2>Данные</h2><div class="row">
        <a class="btn" href="/api/export">⬇ Экспорт (резервная копия)</a>
        <label class="btn">⬆ Импорт клиентов<input type="file" id="imp" accept=".json" hidden></label>
        <button class="btn" id="od">📁 Открыть папку данных</button>
        <span class="grow"></span><button class="btn danger" id="quit">Завершить программу</button></div>
        <p class="small muted">Экспорт содержит пароли в открытом виде — храните файл надёжно.</p></div>`;
    $('#ss').onclick = () => this.save();
    $$('[data-snd]').forEach(b => b.onclick = () => api('POST', 'test/sound', { kind: b.dataset.snd }));
    $('#t-notify').onclick = () => act(() => api('POST', 'test/notify'), 'Уведомление отправлено');
    $('#t-tg').onclick = () => act(() => api('POST', 'test/telegram'), 'Сообщение отправлено в Telegram');
    $('#fw').onclick = () => act(() => api('POST', 'firewall'), 'Подтвердите запрос прав администратора');
    $('#od').onclick = () => api('POST', 'opendata');
    $('#quit').onclick = async () => { if (await confirmBox('Завершить NetMonitor? Мониторинг будет остановлен до следующего запуска.', 'Завершить')) api('POST', 'quit'); };
    $('#imp').onchange = async e => {
      const f = e.target.files[0]; if (!f) return;
      try { const r = await api('POST', 'import', JSON.parse(await f.text())); toast('Импортировано клиентов: ' + r.imported, 'ok'); } catch (err) { toast(err.message, 'err'); }
    };
  },
  async save() {
    const s = Object.assign({}, this.s);
    $$('[data-s]').forEach(el => { const k = el.dataset.s; s[k] = el.type === 'checkbox' ? el.checked : el.type === 'number' ? parseFloat(el.value) || 0 : el.value.trim(); });
    const r = await act(() => api('POST', 'settings', s), 'Настройки сохранены');
    if (r && r.message) toast(r.message);
    this.s = s;
  }
};

// ---------------------------------------------------------------- about
views.about = {
  mount() { $('#view').innerHTML = '<div id="live"></div>'; this.refresh(); },
  refresh() {
    const st = S.st; if (!st) return;
    const u = st.update || {};
    $('#live').innerHTML = `<div class="toolbar"><h1>О программе</h1></div>
      <div class="card"><div class="row"><img src="/favicon.png" width="56"><div><h2 style="margin:0">NetMonitor ${esc(st.version)}</h2>
        <div class="muted small">Мониторинг серверов и роутеров клиентов · сборка ${esc(st.buildDate || 'dev')} ${st.commit ? '· ' + esc(st.commit.slice(0, 7)) : ''}</div>
        <div class="small"><a href="https://github.com/${esc(st.repo)}/releases" target="_blank">Релизы на GitHub</a></div></div></div></div>
      <div class="card"><h2>Обновления</h2>
        ${u.available ? `<div class="alert warning" style="border-left-color:var(--info)"><div>⬆</div><div class="grow"><div class="t">Доступна версия ${esc(u.latest)}</div><div class="small">Программа загрузит обновление с GitHub, установит его и перезапустится.</div></div><button class="btn primary" id="u-inst" ${u.installing ? 'disabled' : ''}>${u.installing ? 'Установка…' : 'Установить'}</button></div>`
        : `<p>${u.latest ? 'Установлена последняя версия.' : 'Проверка ещё не выполнялась.'}</p>`}
        ${u.error ? `<p style="color:var(--err)">${esc(u.error)}</p>` : ''}
        <div class="row"><button class="btn" id="u-check">Проверить сейчас</button><span class="small muted">Последняя проверка: ${fmtTime(u.checkedAt)}</span></div>
        ${u.notes ? `<h3>Что нового в ${esc(u.latest)}</h3><div class="md">${md(u.notes)}</div>` : ''}</div>`;
    $('#u-check').onclick = () => act(() => api('POST', 'update/check')).then(poll);
    const ui = $('#u-inst'); if (ui) ui.onclick = () => act(() => api('POST', 'update/install'), 'Загрузка обновления…');
  }
};

// ---------------------------------------------------------------- router & polling
function route() {
  const h = location.hash.replace(/^#\/?/, '');
  const [name, id] = h.split('/');
  S.editing = false;
  let v = 'dash', arg;
  if (name === 'client' && id) { v = 'client'; arg = id; }
  else if (name === 'edit' && id) { v = 'edit'; arg = id; }
  else if (name === 'new') { v = 'edit'; }
  else if (name === 'agent' && id) { v = 'agent'; arg = id; }
  else if (views[name]) v = name;
  S.view = v;
  S.gen++;
  const navKey = { client: 'dash', edit: 'dash', agent: 'agents' }[v] || v;
  $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.r === navKey));
  $('main').scrollTop = 0;
  views[v].mount(arg);
}
window.addEventListener('hashchange', route);

let polling = false;
async function poll() {
  if (polling) return;
  polling = true;
  try {
    const st = await api('GET', 'state');
    st.settings = st.settings || S.st?.settings;
    S.st = st;
    setConn(true);
    renderShell();
    if (!S.editing && S.view && views[S.view].refresh && S.view !== 'events') {
      const scroll = $('main').scrollTop, g = S.gen;
      await views[S.view].refresh();
      if (g === S.gen) $('main').scrollTop = scroll;
    }
  } catch (e) {
    setConn(false);
  } finally { polling = false; }
}

(async function init() {
  if (localStorage.getItem('nm-theme') === 'light') document.body.classList.add('light');
  $('#theme-btn').onclick = () => { document.body.classList.toggle('light'); localStorage.setItem('nm-theme', document.body.classList.contains('light') ? 'light' : 'dark'); };
  try { S.st = await api('GET', 'state'); S.st.settings = await api('GET', 'settings'); setConn(true); renderShell(); } catch (e) { setConn(false); }
  route();
  setInterval(poll, 3000);
  setInterval(async () => { try { if (S.st) S.st.settings = await api('GET', 'settings'); } catch (e) { } }, 30000);
})();
