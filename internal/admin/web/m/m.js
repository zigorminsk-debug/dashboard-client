// Страница телефона Zentrix CSL (push.go, 1.0.267): подключение пуш-
// уведомлений по одноразовому коду из QR панели и просмотр активных тревог
// (по нажатию на уведомление). Только чтение — менять с телефона ничего нельзя.
'use strict';
const TOK = 'zx-push-token';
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

async function ensureSub() {
  try {
    if (Notification.permission === 'denied') return 'Уведомления запрещены в Chrome — разрешите: значок замка → Разрешения → Уведомления.';
    const reg = await navigator.serviceWorker.getRegistration('/m/');
    const sub = reg && await reg.pushManager.getSubscription();
    if (!sub && Notification.permission === 'granted') {
      const r = reg || await swReg();
      await api('POST', 'resub', await subscribe(r));
    }
  } catch (e) { return e.net ? '' : 'Подписка не обновлена: ' + e.message; }
  return '';
}

async function alertsView(note) {
  $('#who').textContent = localStorage.getItem(NAME) || '';
  clearTimeout(timer);
  let d;
  try {
    d = await api('GET', 'alerts');
  } catch (e) {
    if (e.status === 401) {
      localStorage.removeItem(TOK);
      show(msg('Телефон отключён в панели. Подключите заново: панель → Настройки → «📱 Пуш на телефон» → «Подключить телефон».', true));
      return;
    }
    show(`${note ? msg(note) : ''}${msg(e.message, true)}<p><button class="btn" id="rf">Повторить</button></p>`);
    $('#rf').onclick = () => alertsView();
    timer = setTimeout(() => alertsView(), 30000);
    return;
  }
  const warn = await ensureSub();
  const hl = (location.hash.match(/a=([\w-]+)/) || [])[1] || '';
  const list = d.alerts || [];
  show(`${note ? msg(note) : ''}${warn ? msg(warn, true) : ''}
    <div class="row"><button class="btn" id="rf">⟳ Обновить</button><button class="btn" id="ts">🔔 Тест</button><button class="btn danger" id="un">Отключить телефон</button></div>
    <h2>Активные тревоги: ${list.length}</h2>
    ${list.length ? list.map(a => `<div class="card al ${a.severity}${a.id === hl ? ' hl' : ''}" id="a-${esc(a.id)}">
      <div><span class="badge ${a.severity}">${a.call ? '📞 заявка' : a.severity === 'critical' ? 'КРИТИЧНО' : 'ВАЖНО'}</span>${a.acked ? '<span class="badge ok">подтверждено</span>' : ''}${a.takenBy ? `<span class="badge ok">в работе: ${esc(a.takenBy)}</span>` : ''}</div>
      <div class="t">${esc(a.title)}</div>
      <div class="small muted">${a.client ? esc(a.client) + ' · ' : ''}с ${fmt(a.since)} · ${dur(a.since)}</div>
      ${a.message ? `<div class="m">${esc(a.message)}</div>` : ''}</div>`).join('') : '<div class="card muted">Активных тревог нет ✅</div>'}
    ${hl && !list.some(a => a.id === hl) ? msg('Эта тревога уже закрыта.') : ''}
    <p class="small muted">Обновлено ${fmt(d.time)}. Подтверждать и управлять — в панели.</p>`);
  $('#rf').onclick = () => alertsView();
  $('#ts').onclick = async () => {
    try { const r = await api('POST', 'test'); const x = (r || [])[0] || {}; alertsView(x.ok ? 'Проверочное уведомление отправлено.' : 'Не отправлено: ' + (x.err || 'неизвестная ошибка')); } catch (e) { alertsView(e.message); }
  };
  $('#un').onclick = async () => {
    if (!confirm('Отключить уведомления на этом телефоне?')) return;
    try { await api('POST', 'unpair'); } catch (_) { /* уже отключён */ }
    try { const reg = await navigator.serviceWorker.getRegistration('/m/'); const s = reg && await reg.pushManager.getSubscription(); if (s) await s.unsubscribe(); } catch (_) { /* нет подписки */ }
    localStorage.removeItem(TOK);
    show(msg('Телефон отключён. Подключить снова — по QR-коду из панели.'));
  };
  if (hl) { const el = document.getElementById('a-' + hl); if (el) el.scrollIntoView({ block: 'center' }); }
  timer = setTimeout(() => { if (document.visibilityState === 'visible') alertsView(); else timer = 0; }, 30000);
}

document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && localStorage.getItem(TOK) && !timer) alertsView(); });
window.addEventListener('hashchange', () => { if (localStorage.getItem(TOK)) alertsView(); });

// ---------------------------------------------------------------- старт

(function init() {
  const code = new URLSearchParams(location.search).get('pair');
  if (code) return pairView(code);
  if (localStorage.getItem(TOK)) return alertsView();
  show(`<div class="card"><h2>📱 Пуш-уведомления Zentrix CSL</h2>
    <p class="small">Откройте ссылку с QR-кода: панель → <b>Настройки</b> → <b>«📱 Пуш на телефон»</b> → <b>«Подключить телефон»</b>.</p></div>${certHelp()}`);
})();
