// Страница телефона Zentrix CSL (push.go, 1.0.267): подключение пуш-
// уведомлений по одноразовому коду из QR панели и активные тревоги (по
// нажатию на уведомление). 1.0.269: кнопки «Подтвердить» / «Закрыть» у
// тревоги, по умолчанию только группы, выбранные для пушей («Ошибки
// серверов»), ссылки в тексте кликабельны, «Отключить телефон» — в ⚙.
'use strict';
const TOK = 'zx-push-token';
const ALL = 'zx-push-all';
const NAME = 'zx-push-name';
const $ = s => document.querySelector(s);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = t => { const d = new Date(t); return isNaN(d) ? '' : d.toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }); };
const dur = t => { const s = Math.max(0, (Date.now() - new Date(t)) / 1000); if (s < 3600) return Math.round(s / 60) + ' мин'; if (s < 86400) return Math.floor(s / 3600) + ' ч ' + Math.round(s % 3600 / 60) + ' мин'; return Math.floor(s / 86400) + ' д ' + Math.round(s % 86400 / 3600) + ' ч'; };

function b64ToU8(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  s += '='.repeat((4 - s.length % 4) % 4);
  const r = atob(s);
  return Uint8Array.from(r, c => c.charCodeAt(0));
}

async function api(method, path, body) {
  const h = { 'Content-Type': 'application/json' };
  const t = localStorage.getItem(TOK);
  if (t) h['X-Push-Token'] = t;
  let r;
  try {
    r = await fetch('/m/api/' + path, { method, headers: h, body: body ? JSON.stringify(body) : undefined, cache: 'no-store' });
  } catch (e) {
    const er = new Error('Нет связи с панелью — включите WireGuard или подключитесь к офисной сети');
    er.net = true;
    throw er;
  }
  const d = await r.json().catch(() => ({}));
  if (!r.ok) { const e = new Error(d.error || ('ошибка ' + r.status)); e.status = r.status; throw e; }
  return d;
}

const show = html => { $('#main').innerHTML = html; };
const msg = (text, err) => `<div class="msg${err ? ' err' : ''}">${esc(text)}</div>`;

function certHelp() {
  return `<div class="card"><h2>🔐 Сертификат панели</h2>
    <p class="small">Chrome включает уведомления только на странице с доверенным сертификатом. Его нужно установить один раз:</p>
    <ol class="small">
      <li><a class="btn" href="/m/ca.crt">⬇ Скачать сертификат</a></li>
      <li>Настройки Android → <b>Безопасность</b> → <b>Шифрование и учётные данные</b> (или «Другие настройки безопасности») → <b>Установить сертификат</b> → <b>Сертификат ЦС</b> → файл <b>zentrix-csl-phone-ca.crt</b>.</li>
      <li>Закройте Chrome и откройте ссылку из QR-кода заново.</li>
    </ol>
    <p class="small muted">Сертификат ограничен: он удостоверяет только адреса локальной сети и VPN и не действует ни для одного сайта в интернете. Отпечаток для сверки — в панели рядом с кнопкой «Сертификат».</p></div>`;
}

function phoneName() {
  const m = navigator.userAgent.match(/Android [\d.]+; ([^;)]+)/);
  return (m && m[1] && m[1] !== 'K' ? m[1].trim() : 'Телефон');
}

// ---------------------------------------------------------------- подключение

function pairView(code, note) {
  show(`${note ? msg(note, true) : ''}<div class="card"><h2>🔔 Уведомления о тревогах</h2>
    <p class="small">Телефон будет получать пуш-уведомления Zentrix CSL по выбранным в панели событиям. Текст шифруется от панели до телефона.</p>
    <label class="small muted">Название телефона (видно в панели)</label>
    <input type="text" id="nm" maxlength="60" value="${esc(phoneName())}">
    <p><button class="btn primary" id="go">Включить уведомления</button></p></div>
    ${certHelp()}`);
  $('#go').onclick = () => doPair(code, $('#nm').value.trim());
}

async function swReg() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) {
    throw Object.assign(new Error('Этот браузер не поддерживает пуш-уведомления — откройте ссылку в Chrome'), { fatal: true });
  }
  try {
    const reg = await navigator.serviceWorker.register('/m/sw.js', { scope: '/m/' });
    await navigator.serviceWorker.ready;
    return reg;
  } catch (e) {
    throw Object.assign(new Error('Chrome не доверяет сертификату панели (' + e.message + '). Установите сертификат — инструкция ниже.'), { cert: true });
  }
}

async function subscribe(reg) {
  const { key } = await api('GET', 'key');
  let sub = await reg.pushManager.getSubscription();
  if (sub) await sub.unsubscribe().catch(() => {}); // подписка могла быть с другим ключом
  sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64ToU8(key) });
  const j = sub.toJSON();
  return { endpoint: j.endpoint, p256dh: j.keys.p256dh, auth: j.keys.auth };
}

async function doPair(code, name) {
  const b = $('#go');
  b.disabled = true; b.textContent = 'Подключение…';
  try {
    const perm = await Notification.requestPermission();
    if (perm !== 'granted') throw new Error('Уведомления запрещены. Разрешите их: значок замка в адресной строке → Разрешения → Уведомления.');
    const reg = await swReg();
    const sub = await subscribe(reg);
    const r = await api('POST', 'pair', Object.assign({ code, name }, sub));
    localStorage.setItem(TOK, r.token);
    localStorage.setItem(NAME, r.name);
    history.replaceState(null, '', '/m/');
    api('POST', 'test').catch(() => {});
    alertsView('Телефон подключён ✅ — сейчас придёт проверочное уведомление.');
  } catch (e) {
    pairView(code, e.message);
  }
}

// ---------------------------------------------------------------- тревоги

let timer = 0;
let last = null; // последний ответ /alerts — для кнопок

// ссылки в тексте тревоги: экранированный текст + <a> только для http(s)
function linkify(text) {
  return esc(text).replace(/https?:\/\/[^\s<>"']+/g, u => {
    const clean = u.replace(/[.,;:!?)\]]+$/, '');
    return `<a href="${clean}" target="_blank" rel="noopener noreferrer">${clean}</a>${u.slice(clean.length)}`;
  });
}

async function subState() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) return { ok: false, why: 'браузер не поддерживает пуш-уведомления — нужен Chrome' };
  if (!window.isSecureContext) return { ok: false, why: 'Chrome не доверяет сертификату панели по этому адресу (значок ✖ в адресной строке) — установите сертификат или откройте адрес из QR-кода' };
  if (Notification.permission === 'denied') return { ok: false, why: 'уведомления запрещены в Chrome — значок слева от адреса → Разрешения → Уведомления' };
  if (Notification.permission !== 'granted') return { ok: false, why: 'разрешение на уведомления не выдано' };
  try {
    const reg = await navigator.serviceWorker.getRegistration('/m/');
    const sub = reg && await reg.pushManager.getSubscription();
    return sub ? { ok: true } : { ok: false, why: 'подписка на уведомления отсутствует', fix: true };
  } catch (e) { return { ok: false, why: e.message }; }
}

async function ensureSub() {
  const st = await subState();
  if (st.ok) return '';
  if (st.fix) {
    try {
      const reg = (await navigator.serviceWorker.getRegistration('/m/')) || await swReg();
      await api('POST', 'resub', await subscribe(reg));
      return '';
    } catch (e) { if (e.net) return ''; return 'Уведомления не работают: ' + e.message; }
  }
  return 'Уведомления не работают: ' + st.why + '. Подробнее — ⚙.';
}

// закрыть системное уведомление этой тревоги (тег = id тревоги, sw.js)
async function dropNotification(id) {
  try {
    const reg = await navigator.serviceWorker.getRegistration('/m/');
    if (reg) (await reg.getNotifications({ tag: id })).forEach(n => n.close());
  } catch (_) { /* нет SW — нечего закрывать */ }
}

function header(on) {
  $('#who').textContent = on ? (localStorage.getItem(NAME) || '') : '';
  $('#hrf').classList.toggle('hidden', !on);
  $('#hset').classList.toggle('hidden', !on);
}

function cardHTML(a, hl) {
  const kind = a.call ? '📞 заявка' : a.severity === 'critical' ? 'КРИТИЧНО' : 'ВАЖНО';
  const acts = a.call
    ? `${a.acked ? '' : `<button class="btn" data-act="ack" data-id="${esc(a.id)}">✔ Подтвердить</button>`}<button class="btn ok" data-act="done" data-id="${esc(a.id)}">✅ Выполнено</button>`
    : `<button class="btn" data-act="ack" data-id="${esc(a.id)}">✔ Подтвердить</button><button class="btn ok" data-act="close" data-id="${esc(a.id)}">✖ Закрыть</button>`;
  return `<div class="card al ${esc(a.severity)}${a.id === hl ? ' hl' : ''}" id="a-${esc(a.id)}">
    <div><span class="badge ${esc(a.severity)}">${kind}</span>${a.acked ? '<span class="badge ok">подтверждено</span>' : ''}${a.takenBy ? `<span class="badge ok">в работе: ${esc(a.takenBy)}</span>` : ''}</div>
    <div class="t">${esc(a.title)}</div>
    <div class="small muted">${a.client ? esc(a.client) + ' · ' : ''}${a.cat ? esc(a.cat) + ' · ' : ''}с ${fmt(a.since)} · ${dur(a.since)}</div>
    ${a.message ? `<div class="m">${linkify(a.message)}</div>` : ''}
    <div class="acts">${acts}</div></div>`;
}

const ACT_ASK = {
  ack: a => a.call ? null : `Подтвердить сработку «${a.title}»?\n\nКак кнопка «Подтвердить» в панели: сработка станет легитимной для ВСЕХ клиентов — такие же тревоги закроются и больше не появятся (база «✔ Подтверждённые» в панели).`,
  close: a => `Закрыть тревогу «${a.title}»?\n\nЗакрывается только эта сработка. Если проблема исчезнет и потом повторится — тревога придёт снова.`,
  done: a => `Заявка «${a.title}» выполнена?`,
};
const ACT_OK = { ack: 'Подтверждено', close: 'Тревога закрыта', done: 'Заявка выполнена' };

async function doAct(btn) {
  const id = btn.dataset.id, action = btn.dataset.act;
  const al = ((last && last.alerts) || []).find(x => x.id === id) || { title: '' };
  const ask = ACT_ASK[action] && ACT_ASK[action](al);
  if (ask && !confirm(ask)) return;
  btn.disabled = true;
  try {
    const r = await api('POST', 'act', { id, action });
    await dropNotification(id);
    alertsView(ACT_OK[action] + (r && r.closed > 1 ? ' — закрыто похожих тревог: ' + r.closed : '') + '.');
  } catch (e) {
    btn.disabled = false;
    alertsView(e.message, true);
  }
}

// ---------------------------------------------------------------- подтверждение действий
// 1.0.274 (phoneapprove.go): опасное действие в панели ждёт «Разрешить» на
// телефоне. Карточки — над тревогами; пока есть ждущие, опрос каждые 3 с.

function approveHTML(x, hl) {
  const left = Math.max(0, Math.round((new Date(x.until) - Date.now()) / 1000));
  return `<div class="card al critical${x.id === hl ? ' hl' : ''}" id="ap-${esc(x.id)}">
    <div><span class="badge critical">🔐 ПОДТВЕРДИТЕ ДЕЙСТВИЕ</span></div>
    <div class="t">${esc(x.what)}</div>
    ${x.detail ? `<div class="m">${esc(x.detail)}</div>` : ''}
    <div class="small muted">Кто: ${esc(x.who)}${x.from ? ' · адрес ' + esc(x.from) : ''} · ${fmt(x.created)} · осталось ${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}</div>
    <div class="acts"><button class="btn ok" data-ap="1" data-id="${esc(x.id)}">✅ Разрешить</button><button class="btn danger" data-ap="0" data-id="${esc(x.id)}">⛔ Запретить</button></div></div>`;
}

async function doApprove(btn) {
  const id = btn.dataset.id, ok = btn.dataset.ap === '1';
  const x = (lastAp || []).find(a => a.id === id) || { what: '' };
  if (!confirm(ok ? `Разрешить: «${x.what}»?\n\nКто: ${x.who || ''}\n\nРазрешайте, только если это действие сейчас выполняете вы.` : `Запретить: «${x.what}»?\n\nПанель и Telegram получат предупреждение.`)) return;
  document.querySelectorAll('[data-ap]').forEach(b => { if (b.dataset.id === id) b.disabled = true; });
  try {
    await api('POST', 'approve', { id, ok });
    await dropNotification('approve-' + id);
    if (location.hash.indexOf('approve=') >= 0) history.replaceState(null, '', '/m/');
    alertsView(ok ? 'Разрешено ✅ — действие выполнится в панели.' : 'Запрещено ⛔ — действие не выполнится.');
  } catch (e) {
    alertsView(e.message, true);
  }
}

let lastAp = [];

async function alertsView(note, noteErr) {
  header(true);
  clearTimeout(timer); timer = 0;
  const all = localStorage.getItem(ALL) === '1';
  let d;
  try {
    d = await api('GET', 'alerts' + (all ? '?all=1' : ''));
  } catch (e) {
    if (e.status === 401) {
      localStorage.removeItem(TOK);
      header(false);
      show(msg('Телефон отключён в панели. Подключите заново: панель → Настройки → «📱 Пуш на телефон» → «Подключить телефон».', true));
      return;
    }
    show(`${note ? msg(note, noteErr) : ''}${msg(e.message, true)}`);
    timer = setTimeout(() => alertsView(), 30000);
    return;
  }
  last = d;
  let aps = [];
  try { aps = (await api('GET', 'approvals')).approvals || []; } catch (_) { /* сервер старой версии */ }
  lastAp = aps;
  const apHl = (location.hash.match(/approve=([\w-]+)/) || [])[1] || '';
  const warn = await ensureSub();
  const hl = apHl ? '' : (location.hash.match(/a=([\w-]+)/) || [])[1] || '';
  const list = d.alerts || [];
  const others = Math.max(0, (d.total || 0) - list.length);
  show(`${note ? msg(note, noteErr) : ''}${warn ? msg(warn, true) : ''}
    ${aps.map(x => approveHTML(x, apHl)).join('')}
    ${apHl && !aps.some(x => x.id === apHl) ? msg('Этот запрос уже решён или устарел (ожидание — 3 минуты).') : ''}
    <h2>${all ? 'Все активные тревоги' : 'Ошибки серверов'}: ${list.length}</h2>
    <button class="toggle" id="tg">${all ? '← Только выбранные для пушей' : others ? `Показать все тревоги (ещё ${others})` : ''}</button>
    ${list.length ? list.map(a => cardHTML(a, hl)).join('') : `<div class="card muted">${all ? 'Активных тревог нет ✅' : 'Ошибок серверов нет ✅'}</div>`}
    ${hl && !list.some(a => a.id === hl) ? msg('Эта тревога уже закрыта' + (all ? '.' : ' или не входит в выбранные группы.')) : ''}
    <p class="small muted">Обновлено ${fmt(d.time)}.</p>`);
  const tg = $('#tg');
  if (!tg.textContent) tg.remove();
  else tg.onclick = () => { localStorage.setItem(ALL, all ? '0' : '1'); alertsView(); };
  document.querySelectorAll('[data-act]').forEach(b => { b.onclick = () => doAct(b); });
  document.querySelectorAll('[data-ap]').forEach(b => { b.onclick = () => doApprove(b); });
  if (hl) { const el = document.getElementById('a-' + hl); if (el) el.scrollIntoView({ block: 'center' }); }
  // пока ждёт подтверждение — чаще (новые запросы и таймер)
  timer = setTimeout(() => { if (document.visibilityState === 'visible' && route() === 'alerts') alertsView(); else timer = 0; }, aps.length ? 3000 : 30000);
}

// ---------------------------------------------------------------- настройки телефона

async function settingsView(note, noteErr) {
  header(true);
  clearTimeout(timer); timer = 0;
  const st = await subState();
  const all = localStorage.getItem(ALL) === '1';
  show(`${note ? msg(note, noteErr) : ''}
    <p><a class="link" href="#">← К тревогам</a></p>
    <h2>⚙ Настройки телефона</h2>
    <div class="card">
      <div class="row2"><span>Телефон</span><b>${esc(localStorage.getItem(NAME) || '—')}</b></div>
      <div class="row2"><span>Уведомления</span><span>${st.ok ? '<span class="badge ok">работают</span>' : `<span class="badge critical">не работают</span>`}</span></div>
      ${st.ok ? '' : `<div class="small muted" style="padding-bottom:8px">${esc(st.why)}</div>`}
      <div class="acts"><button class="btn" id="ts">🔔 Проверочное уведомление</button>${st.ok ? '' : '<button class="btn" id="fix">Включить заново</button>'}</div>
    </div>
    <div class="card">
      <label class="sw"><input type="checkbox" id="all" ${all ? 'checked' : ''}> Показывать на телефоне все активные тревоги, а не только выбранные для пушей</label>
      <p class="small muted">Какие события приходят пушем, выбирается в панели: Настройки → «📱 Пуш на телефон».</p>
    </div>
    <div class="card">
      <p class="small"><a class="btn" href="https://github.com/zigorminsk-debug/dashboard-client/raw/main/android/ZentrixCSL.apk" rel="noopener noreferrer">⬇ Приложение для Android</a></p>
      <p class="small muted">Полная панель монитора на телефоне через ваш WireGuard: приложение само включает туннель при пуше панели. Нужны приложение WireGuard с настроенным туннелем и строка подключения рабочего места (Настройки → «Сервер и рабочие места»). Ставьте только по этой ссылке.</p>
    </div>
    <div class="card">
      <p class="small"><a class="btn" href="/m/ca.crt">⬇ Сертификат панели</a></p>
      <p class="small muted">Нужен один раз (Настройки Android → Безопасность → Шифрование и учётные данные → Установить сертификат → Сертификат ЦС).</p>
    </div>
    <div class="card">
      <button class="btn danger" id="un">Отключить телефон</button>
      <p class="small muted">Уведомления на этот телефон перестанут приходить. Подключить снова — по QR-коду из панели.</p>
    </div>`);
  $('#all').onchange = e => localStorage.setItem(ALL, e.target.checked ? '1' : '0');
  $('#ts').onclick = async () => {
    try { const r = await api('POST', 'test'); const x = (r || [])[0] || {}; settingsView(x.ok ? 'Проверочное уведомление отправлено.' : 'Не отправлено: ' + (x.err || 'неизвестная ошибка'), !x.ok); } catch (e) { settingsView(e.message, true); }
  };
  const fix = $('#fix');
  if (fix) fix.onclick = async () => {
    try {
      if (Notification.permission !== 'granted' && await Notification.requestPermission() !== 'granted') throw new Error('разрешение на уведомления не выдано');
      const reg = await swReg();
      await api('POST', 'resub', await subscribe(reg));
      settingsView('Уведомления включены ✅');
    } catch (e) { settingsView(e.message, true); }
  };
  $('#un').onclick = async () => {
    if (!confirm('Отключить уведомления на этом телефоне?')) return;
    try { await api('POST', 'unpair'); } catch (_) { /* уже отключён */ }
    try { const reg = await navigator.serviceWorker.getRegistration('/m/'); const s = reg && await reg.pushManager.getSubscription(); if (s) await s.unsubscribe(); } catch (_) { /* нет подписки */ }
    localStorage.removeItem(TOK);
    header(false);
    history.replaceState(null, '', '/m/');
    show(msg('Телефон отключён. Подключить снова — по QR-коду из панели.'));
  };
}

// ---------------------------------------------------------------- маршруты

const route = () => location.hash === '#s' ? 'settings' : 'alerts';
function render() {
  if (!localStorage.getItem(TOK)) return;
  if (route() === 'settings') settingsView(); else alertsView();
}

document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && localStorage.getItem(TOK) && !timer && route() === 'alerts') alertsView(); });
window.addEventListener('hashchange', render);
$('#hrf').onclick = () => render();
$('#hset').onclick = () => { if (location.hash === '#s') render(); else location.hash = '#s'; };

// ---------------------------------------------------------------- старт

(function init() {
  const code = new URLSearchParams(location.search).get('pair');
  if (code) return pairView(code);
  if (localStorage.getItem(TOK)) return render();
  show(`<div class="card"><h2>📱 Пуш-уведомления Zentrix CSL</h2>
    <p class="small">Откройте ссылку с QR-кода: панель → <b>Настройки</b> → <b>«📱 Пуш на телефон»</b> → <b>«Подключить телефон»</b>.</p></div>${certHelp()}`);
})();
