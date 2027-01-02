'use strict';
/* Zentrix CSL web UI — vanilla JS, no dependencies. */

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => Array.from(el.querySelectorAll(s));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const S = { st: null, view: null, filter: 'all', q: '', online: true, gen: 0 };

const KINDS = { server: ['🖥', 'Сервер'], router: ['📶', 'Роутер / MikroTik'], switch: ['🔀', 'Управляемый коммутатор'], nas: ['🗄', 'NAS'], camera: ['📹', 'IP-камеры'], nvr: ['📼', 'Видеорегистратор NVR/DVR'], ip_pbx: ['☎️', 'IP-АТС / IP-станция'], ip_phone: ['📞', 'IP-телефон'], pc: ['💻', 'Компьютер'], esxi: ['🧱', 'Хост VMware ESXi'], bmc: ['🔧', 'iDRAC / iLO (BMC)'], ups: ['🔋', 'ИБП'], printer: ['🖨', 'Принтер / МФУ'], other: ['⚙', 'Другое'] };
const HW_KINDS = { esxi: 'VMware ESXi / vCenter (vSphere API)', redfish: 'iDRAC / iLO / XCC / Supermicro (Redfish)', ssh: 'SSH: storcli, perccli, ssacli, mdadm' };
const HW_SHORT = { esxi: 'ESXi', redfish: 'Redfish', ssh: 'SSH' };
const HWB = { ok: 'ok', warning: 'warn', critical: 'err' }, HWT = { ok: 'норма', warning: 'внимание', critical: 'авария', unknown: 'неизвестно' };
function hwB(st, text) { return `<span class="badge ${HWB[st] || ''}">${esc(text || HWT[st] || st || '—')}</span>`; }
const CONN = { direct: 'Белый IP / DNS', vpn: 'Через VPN', auto: 'Белый IP, резерв — через VPN', agent: 'Через агента (локальная сеть клиента)' };
const isVpnConn = h => h.conn === 'vpn' || h.conn === 'auto';
// VPN products (filled from /api/state: package vpn on the server)
const vpnKinds = () => S.st?.vpn?.kinds || [{ id: 'radmin', title: 'Radmin VPN' }];
const vpnTitle = id => (vpnKinds().find(k => k.id === id) || {}).title || id || 'VPN';
const vpnShort = id => ({ radmin: 'Radmin', wireguard: 'WireGuard', openvpn: 'OpenVPN', zerotier: 'ZeroTier', tailscale: 'Tailscale', hamachi: 'Hamachi', kerio: 'Kerio', ideco: 'Ideco', softether: 'SoftEther', forticlient: 'Forti', anyconnect: 'AnyConnect', globalprotect: 'GlobalProtect', checkpoint: 'Check Point', openconnect: 'OpenConnect', netbird: 'NetBird', ras: 'VPN Windows', other: 'VPN' })[id] || 'VPN';
const vpnHostLabel = h => vpnShort(h.vpn) + (h.vpnAdapter ? ' (' + h.vpnAdapter + ')' : '');
// adapters of this computer that a host's VPN would use
function vpnUp(h) {
  const ads = S.st?.vpn?.adapters || [];
  if (h.vpnAdapter) return ads.some(a => a.name.toLowerCase() === h.vpnAdapter.toLowerCase());
  return ads.some(a => a.kind === h.vpn);
}
const STATE = { up: 'Доступен', down: 'Недоступен', unknown: 'Проверка…', paused: 'Обслуживание', disabled: 'Отключён', off: 'Выключен (рабочий компьютер — это нормально)' };
const SEV = { critical: 'СБОЙ', warning: 'ПРЕДУПР.', info: 'ИНФО', ok: 'ОК' };
// One scheme in all views (1.0.43): 🔴 a new accident (nobody acknowledged it),
// 🟠 an accident in work (acknowledged, taken or snoozed), 🟡 a warning.
const alRank = a => (a.severity === 'critical' ? 0 : 2) + (a.acked ? 1 : 0);
const alSort = (x, y) => alRank(x) - alRank(y) || new Date(y.since) - new Date(x.since);
const isSnoozed = a => !!a.snoozeUntil && new Date(a.snoozeUntil) > Date.now();
const alIcon = a => !a.active ? '✅' : a.severity === 'critical' ? (a.acked ? '🟠' : '🔴') : '🟡';
const stDot = s => ({ down: 'down', work: 'work', warn: 'warn', ok: 'up' }[s] || '');

// ---------------------------------------------------------------- helpers
async function api(method, url, body, timeoutMs, totpRetry, approveId) {
  const opt = { method, headers: { 'X-ZentrixCSL': '1' } };
  if (approveId) opt.headers['X-NM-Approve'] = approveId;
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  // таймаут: без него зависший запрос (пропала связь с сервером) оставлял
  // страницу на «Загрузка...» навсегда (1.0.58)
  const ctl = new AbortController();
  opt.signal = ctl.signal;
  const tmo = timeoutMs || 20000;
  const tm = setTimeout(() => ctl.abort(), tmo);
  let r;
  try { r = await fetch('/api/' + url, opt); }
  catch (e) {
    throw new Error(e && e.name === 'AbortError' ? 'сервер не отвечает (таймаут ' + Math.round(tmo / 1000) + ' с)' : ((e && e.message) || 'сеть недоступна'));
  }
  finally { clearTimeout(tm); }
  let data = null;
  try { data = await r.json(); } catch (e) { }
  if (data && data.totp && !totpRetry) {
    // опасная функция агентов: спросить код Google Authenticator и повторить
    const code = await totpPrompt('Опасная операция: введите 6-значный код Google Authenticator');
    if (code == null) throw new Error('Операция отменена: нужен код Google Authenticator');
    await api('POST', 'security/totp', { code }); // разблокировка на 15 минут
    return apiCore(method, url, body, timeoutMs, true, approveId);
  }
  if (data && data.approve && r.status === 401 && !approveId) {
    // опасное действие при включённом подтверждении на телефоне
    // (phoneapprove.go): ждать «Разрешить» и повторить тот же запрос.
    // Повтор — напрямую через apiCore: глобальное имя api переопределено
    // обёрткой рабочего места (remote.js), и её ошибка уже однажды теряла
    // заголовок X-NM-Approve (подтверждение по кругу, 1.0.276)
    await phoneApprove(data.approve, data.what);
    return apiCore(method, url, body, timeoutMs, true, data.approve);
  }
  if (!r.ok) throw new Error((data && data.error) || ('HTTP ' + r.status));
  return data;
}
// apiCore — исходная api (до обёртки remote.js) для повторов внутри неё.
const apiCore = api;
// Окно «Подтвердите на телефоне» (1.0.274): отдельный слой поверх всего —
// открытое окно (например, настроек) не закрывается. Опрос решения раз в
// 2 с; разрешено — промис выполняется, иначе — ошибка с причиной.
function phoneApprove(id, what) {
  return new Promise((ok, fail) => {
    const el = document.createElement('div');
    el.className = 'phone-wait';
    el.innerHTML = `<div class="phone-wait-box">
      <h2>📱 Подтвердите на телефоне</h2>
      <p><b>${esc(what || 'Опасное действие')}</b></p>
      <p class="small muted">На подключённый телефон отправлено уведомление «🔐 Подтвердите действие». Откройте его и нажмите «Разрешить». Ждём до 3 минут.</p>
      <p class="small" id="pw-st">⏳ Ожидание решения…</p>
      <div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn" id="pw-cancel">Отмена</button></div></div>`;
    document.body.appendChild(el);
    let done = false;
    const fin = err => {
      if (done) return;
      done = true; clearInterval(iv); el.remove();
      if (err) fail(new Error(err)); else ok();
    };
    el.querySelector('#pw-cancel').onclick = () => fin('Операция отменена: нет подтверждения на телефоне');
    const iv = setInterval(async () => {
      let d = null;
      try {
        const r = await fetch('/api/approve/' + encodeURIComponent(id), { headers: { 'X-ZentrixCSL': '1' } });
        d = await r.json();
      } catch (e) { return; }
      if (!d) return;
      if (d.state === 'ok') fin();
      else if (d.state === 'deny') fin('Действие запрещено на телефоне' + (d.device ? ' «' + d.device + '»' : ''));
      else if (d.state !== 'pending') fin('Время ожидания подтверждения на телефоне истекло — повторите действие');
    }, 2000);
  });
}
// Окно ввода кода Google Authenticator. Возвращает строку из 6 цифр или
// null (отмена / окно закрыли). Закрытие подложкой тоже отменяет — промис
// не должен висеть.
function totpPrompt(msg) {
  return new Promise(res => {
    let done = false;
    const fin = v => { if (done) return; done = true; res(v); };
    modal(`<h2>🔐 Код Google Authenticator</h2>
      <p class="small muted">${esc(msg || 'Введите 6-значный код из приложения')}</p>
      <input id="totp-code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000"
        style="letter-spacing:8px;font-size:20px;text-align:center;width:100%;box-sizing:border-box">
      <div class="row" style="justify-content:flex-end;margin-top:10px;gap:6px">
        <button class="btn" id="totp-cancel">Отмена</button>
        <button class="btn primary" id="totp-ok">Продолжить</button></div>`);
    const iv = setInterval(() => { if ($('#modal').classList.contains('hidden')) { clearInterval(iv); fin(null); } }, 400);
    const ok = () => {
      const v = ($('#totp-code').value || '').replace(/\D/g, '');
      if (v.length !== 6) { toast('Введите 6 цифр', 'err'); return; }
      clearInterval(iv); closeModal(); fin(v);
    };
    $('#totp-ok').onclick = ok;
    $('#totp-cancel').onclick = () => { clearInterval(iv); closeModal(); fin(null); };
    const inp = $('#totp-code');
    inp.focus();
    inp.onkeydown = e => { if (e.key === 'Enter') ok(); };
  });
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
  const rv = e.target.closest && e.target.closest('[data-reveal]');
  if (rv) { // аудит просмотра секретов (1.0.75): кто и что раскрыл
    api('POST', 'audit/reveal', { what: rv.dataset.reveal, clientId: rv.dataset.revealClient || '' }).catch(() => { });
  }
  const c = e.target.closest('[data-copy]');
  if (c) { e.stopPropagation(); e.preventDefault(); copy(c.getAttribute('data-copy')); }
  // «🧹 Очистить очередь (N)» у «Расширение на связи» (1.0.188): кнопка
  // рендерится в разных блоках ИИ — делегирование работает на любой странице
  const qb = e.target.closest && e.target.closest('[data-ai-clear]');
  if (qb) {
    e.preventDefault();
    if (typeof canEditServer === 'function' && !canEditServer()) { toast('Нет прав менять настройки сервера', 'err'); return; }
    qb.disabled = true;
    api('POST', 'ai/clear', {}).then(r => {
      toast('Очищено задач: ' + (r.cleared || 0), 'ok');
      route();
    }).catch(err => { qb.disabled = false; toast('Не удалось очистить очередь: ' + ((err && err.message) || err), 'err'); });
  }
});
// «Сохранить» в блоке «Установка агента» (1.0.96): блок рендерится и на Главной
// (#guide), и в карточке клиента. Раньше кнопка привязывалась только при
// отрисовке карточки клиента — на Главной клик молча ничего не делал, и IP/ключ
// не сохранялись (пустой конфиг при установке RustDesk). Делегирование работает
// на любой странице независимо от порядка рендера.
document.addEventListener('click', async e => {
  const b = e.target.closest && e.target.closest('.rd-save');
  if (!b) return;
  if (typeof canEditServer === 'function' && !canEditServer()) { toast('Нет прав менять настройки сервера', 'err'); return; }
  const card = b.closest('.card');
  const srv = (card.querySelector('.rd-srv') || { value: '' }).value.trim();
  const rkey = (card.querySelector('.rd-key') || { value: '' }).value.trim();
  const rpwd = (card.querySelector('.rd-pwd') || { value: '' }).value.trim();
  const s = Object.assign({}, S.st?.settings || {}, { rustdeskServer: srv, rustdeskKey: rkey, rustdeskPassword: rpwd });
  const r = await act(() => api('POST', 'settings', s), 'Настройки RustDesk сохранены');
  if (r && r.message) toast(r.message);
  if (S.st) S.st.settings = s;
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
// own free-space thresholds of a volume (1.0.41, diskrules.go): a.diskRules[mount] =
// {mode: 'pct' | 'gb' | 'off', warn, crit}; without a rule — the general thresholds
function diskRule(a, mount) { return (a && a.diskRules || {})[mount] || null; }
// Динамика здоровья диска (disktrend.go, 1.0.271): рост счётчиков ошибок
// за 7 дней и прогноз износа SSD — значки в таблицах физических дисков.
function diskTrendHTML(a, key) {
  const t = (a.diskTrends || []).find(x => x.key === String(key || '').trim());
  if (!t) return '';
  const grow = (t.grow || []).map(g => `${g.label}: ${g.was} → ${g.now}`).join('\n');
  let h = '';
  if (t.sev) {
    const link = (t.grow || []).length && (t.grow || []).every(g => g.class === 'link');
    const txt = t.sev === 'critical' ? 'быстро деградирует' : link ? 'ошибки интерфейса растут' : (t.grow || []).length ? 'ошибки растут' : 'нечитаемые сектора';
    h += ` <span class="badge ${t.sev === 'critical' ? 'err' : 'warn'}" title="${esc((grow ? 'Рост за 7 дней:\n' + grow : '') + (t.pending ? '\nОжидают переназначения: ' + t.pending : ''))}">📈 ${txt}</span>`;
  }
  if (t.wearDays >= 0) h += ` <span class="badge ${t.wearDays <= 90 ? 'warn' : 'info'}" title="Расход ресурса записи ≈ ${t.wearPerDay}% в сутки">ресурс ≈ ${Math.round(t.wearDays)} дн.</span>`;
  return h;
}
// Аппаратные ошибки WHEA-Logger (агент Windows 1.0.272, hwhealth.go):
// счётчики событий журнала System по кодам за сутки и 7 дней.
const WHEA_IDS = { 47: 'исправленная ошибка памяти (ECC)', 19: 'исправленная ошибка машинной проверки (процессор, кэш, шина или память)',
  17: 'исправленная ошибка PCI Express', 18: 'неисправимая ошибка — аварийная перезагрузка' };
function wheaCard(r) {
  if (!r || !r.wheaChecked) return '';
  const l = (r.whea || []).slice().sort((x, y) => y.day - x.day || y.week - x.week);
  const sev = w => w.id === 18 && w.day ? 'err' : (w.id === 47 || w.id === 19) && w.day ? 'warn' : '';
  return `<div class="card"><h2>Аппаратные ошибки (WHEA)</h2>${l.length ? `<table><tr><th>Событие</th><th>За сутки</th><th>За 7 дней</th><th>Последнее</th></tr>${l.map(w => `<tr><td><b>${w.id}</b> <span class="small">${esc(WHEA_IDS[w.id] || 'другое событие WHEA-Logger')}</span>${w.msg ? `<div class="small muted" title="${esc(w.msg)}">${esc(w.msg.length > 140 ? w.msg.slice(0, 140) + '…' : w.msg)}</div>` : ''}</td><td>${w.day ? `<span class="badge ${sev(w)}">${w.day}</span>` : '0'}</td><td>${w.week}</td><td class="small">${fmtTime(w.last, true)}</td></tr>`).join('')}</table>` : '<div class="small muted">За 7 дней событий WHEA-Logger нет — память и процессор ошибок не сообщали.</div>'}
    <div class="small muted" style="margin-top:6px">Журнал System, источник WHEA-Logger. Тревога — пока за последние сутки появляются исправленные ошибки памяти (47) или машинной проверки (19); неисправимая ошибка (18) — «КРИТИЧНО». На виртуальной машине эти ошибки обычно не видны — смотрите хост (Hyper-V, iDRAC/iLO).</div></div>`;
}
// Температура в серверной (hwhealth.go, 1.0.272): воздух на входе сервера
// по часам за 7 дней, обычная температура и другие серверы клиента.
function roomCardHTML(rm) {
  if (!rm) return '';
  const pts = rm.pts || [], thr = rm.thr || 30;
  const f = v => (Math.round(v * 10) / 10).toLocaleString('ru-RU') + ' °C';
  const cls = x => x.sev === 'critical' ? 'err' : x.sev === 'warning' ? 'warn' : 'ok';
  let chart = '';
  if (pts.length >= 2) {
    const w = 300, h = 60, vals = pts.map(p => p.c);
    const lo = Math.min(...vals, rm.base || 99) - 2, hi = Math.max(...vals, thr < 100 ? thr : 0) + 1;
    const t0 = new Date(pts[0].t).getTime(), t1 = Math.max(new Date(pts[pts.length - 1].t).getTime(), t0 + 1);
    const X = t => ((new Date(t).getTime() - t0) / (t1 - t0) * w).toFixed(1), Y = v => (h - (v - lo) / (hi - lo) * (h - 2) - 1).toFixed(1);
    const line = pts.map(p => X(p.t) + ',' + Y(p.c)).join(' ');
    chart = `<svg width="100%" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" style="height:${h}px;margin-top:6px">${thr < 100 ? `<line x1="0" x2="${w}" y1="${Y(thr)}" y2="${Y(thr)}" stroke="var(--err)" stroke-dasharray="4 3" stroke-width="1"/>` : ''}${rm.base ? `<line x1="0" x2="${w}" y1="${Y(rm.base)}" y2="${Y(rm.base)}" stroke="var(--muted)" stroke-dasharray="2 3" stroke-width="1"/>` : ''}<polyline points="${line}" fill="none" stroke="var(--accent)" stroke-width="1.5"/></svg><div class="small muted">7 дней, максимум за час; красный пунктир — порог ${thr < 100 ? thr + ' °C' : '(выключен)'}, серый — обычная температура</div>`;
  }
  const peers = rm.peers || [];
  return `<div class="card"><h2>Температура в серверной</h2>
    <div><span class="badge ${cls(rm)}" style="font-size:15px">${f(rm.now)}</span> <span class="small muted">на входе сервера · ${esc(rm.sensor || '')} · ${fmtTime(rm.at, true)}</span></div>
    <div class="small" style="margin-top:4px">${rm.base ? 'обычно ' + f(rm.base) + ' (медиана за 7 дней)' : 'обычная температура станет известна через сутки наблюдения'}${rm.min24 !== undefined ? ' · за сутки ' + f(rm.min24) + ' – ' + f(rm.max24) : ''}</div>
    ${chart}
    ${peers.length ? `<table style="margin-top:8px"><tr><th>Другие серверы клиента</th><th>Сейчас</th><th>Обычно</th></tr>${peers.map(p => `<tr><td><a href="#/agent/${esc(p.id)}">${esc(p.name)}</a></td><td><span class="badge ${cls(p)}">${f(p.now)}</span> <span class="small muted">${ago(p.at)}</span></td><td class="small">${p.base ? f(p.base) : '—'}</td></tr>`).join('')}</table><div class="small muted">Потеплело на всех серверах — причина в помещении (кондиционер); только на одном — в нём самом или в потоке воздуха вокруг.</div>` : ''}
  </div>`;
}
// фоновые проверки контроллера: Patrol Read и Consistency Check (1.0.273)
function raidTasksHTML(c) {
  if (!c.tasks) return '';
  const one = (name, mode, state, iter, next, hint) => mode ? `<div class="small ${mode === 'Disabled' && name === 'Patrol Read' ? 'warnc' : 'muted'}" title="${esc(hint)}">${name}: ${mode === 'Disabled' ? 'выключен' : esc(mode)}${state && !/^stopped$/i.test(state) ? ' · ' + esc(state) : ''}${mode !== 'Disabled' ? ' · проходов ' + (iter || 0) : ''}${next && mode !== 'Disabled' ? ' · следующий ' + esc(next) : ''}</div>` : '';
  return one('Patrol Read', c.patrolMode, c.patrolState, c.patrolIter, c.patrolNext, 'Фоновое чтение всех дисков: плохие сектора переназначаются заранее, а не при восстановлении массива') +
    one('Проверка целостности', c.ccMode, c.ccState, c.ccIter, c.ccNext, 'Consistency Check: сверка чётности / зеркала массива');
}
// журнал оборудования iDRAC SEL / iLO IML (1.0.273): предупреждения и аварии за 7 дней
// Материнская плата, BIOS, шасси и заглушки производителя (1.0.285): строки
// для сетки .kv карточки «Сервер» и печатного отчёта; mut — класс серого текста.
function hwBoardRows(x, mut) {
  const b = x.board || {}, row = (k, v) => v ? `<div>${k}</div><div>${v}</div>` : '';
  const small = t => t ? ` <span class="small ${mut}">${t}</span>` : '';
  const stub = raw => `<span class="${mut}">не заполнено производителем</span>${small(raw ? `(в BIOS: «${esc(raw)}»)` : '')}`;
  const ymd = d => /^\d{4}-\d{2}-\d{2}$/.test(d || '') ? d.split('-').reverse().join('.') : esc(d || '');
  const boardSub = [b.serial && !b.serialFromBoard ? 's/n ' + esc(b.serial) : '', b.part && b.part !== b.model ? 'P/N ' + esc(b.part) : '', b.version ? 'ревизия ' + esc(b.version) : ''].filter(Boolean).join(' · ');
  return row('Модель', x.model ? esc(x.model) : b.stubModel ? stub(b.stubModel) : '') +
    row('Серийный №', x.serial ? esc(x.serial) + (b.serialFromBoard ? small('— серийник материнской платы' + (b.stubSerial ? `; серийник системы не заполнен производителем (в BIOS: «${esc(b.stubSerial)}»)` : '')) : '') : b.stubSerial ? stub(b.stubSerial) : '') +
    row('Материнская плата', b.model ? esc([b.vendor, b.model].filter(Boolean).join(' ')) + small(boardSub) : '') +
    row('BIOS', b.biosVersion ? esc([b.biosVendor, b.biosVersion].filter(Boolean).join(' ')) + (b.biosDate ? ' от ' + ymd(b.biosDate) : '') : '') +
    row('Шасси', b.chassisModel || b.chassisSerial ? esc(b.chassisModel || '') + (b.chassisSerial ? small('s/n ' + esc(b.chassisSerial)) : '') : '') +
    row('Инвентарный №', esc(b.assetTag || '')) +
    row('UUID', b.uuid ? `<span class="small">${esc(b.uuid)}</span>` : '');
}

// Модули памяти (1.0.285): таблица; card — для карточки (значки состояния).
function hwDimmsHTML(x, card) {
  const l = x.dimms || [];
  if (!l.length) return '';
  const total = l.reduce((s, d) => s + (d.sizeMB || 0), 0);
  const gbv = v => v >= 1024 ? (v / 1024).toFixed(v % 1024 ? 1 : 0) + ' ГБ' : v + ' МБ';
  const st = d => card ? hwB(d.status || 'unknown') : esc(HWT[d.status] || d.status || '—');
  return `<table><tr><th>Слот</th><th>Объём</th><th>Тип</th><th>Производитель / P/N</th><th>S/N</th><th>Состояние</th></tr>${l.map(d => `<tr><td><b>${esc(d.slot)}</b></td><td>${d.sizeMB ? gbv(d.sizeMB) : '—'}</td><td class="small">${esc([d.type, d.speedMHz ? d.speedMHz + ' МГц' : ''].filter(Boolean).join(' ') || '—')}</td><td class="small">${esc([d.vendor, d.part].filter(Boolean).join(' · ') || '—')}</td><td class="small">${esc(d.serial || '—')}</td><td>${st(d)}</td></tr>`).join('')}</table><div class="small ${card ? 'muted' : 'mut'}">Модулей: ${l.length}, всего ${gbv(total)}. Опись обновляется раз в 6 часов; сбои памяти в промежутке видны по датчикам и журналу оборудования.</div>`;
}

function selCardHTML(x) {
  if (!x || !x.eventsRead) return '';
  const ev = x.events || [];
  return `<div class="card"><h2>Журнал оборудования (SEL / IML)</h2>${ev.length ? `<div class="tw"><table><tr><th style="width:110px">Время</th><th>Событие</th></tr>${ev.map(e => `<tr><td class="small">${fmtTime(e.time, true)}</td><td><span class="badge ${e.severity === 'critical' ? 'err' : 'warn'}">${e.severity === 'critical' ? 'авария' : 'предупр.'}</span> ${esc(e.message)}${e.sensor ? `<div class="small muted">${esc(e.sensor)}${e.log ? ' · ' + esc(e.log) : ''}</div>` : ''}</td></tr>`).join('')}</table></div>` : '<div class="small muted">За 7 дней предупреждений и аварий нет.</div>'}
    <div class="small muted" style="margin-top:6px">Читается не чаще раза в 30 минут. Записи за последние сутки поднимают тревогу (память, процессор и температура, прочее).</div></div>`;
}
// подробности батареи кэша RAID (storcli / perccli, 1.0.272)
function batteryDetailsHTML(c) {
  const p = [];
  if (c.batChargePct) p.push('заряд/ёмкость ' + c.batChargePct + '%');
  if (c.batHealthPct) p.push(`<span class="${c.batHealthPct < 60 ? 'warnc' : ''}" title="Полная ёмкость батареи от проектной (Full Charge / Design Capacity)">износ: ${c.batHealthPct}% от новой</span>`);
  if (c.batTempC) p.push(c.batTempC + ' °C');
  if (c.batLearn) p.push(`<span class="${c.batLearn === 'идёт' ? '' : 'warnc'}">калибровка: ${esc(c.batLearn)}</span>`);
  if (c.batNextLearn) p.push('следующая калибровка ' + esc(c.batNextLearn));
  let h = p.length ? `<div class="small muted">${p.join(' · ')}</div>` : '';
  if (c.batReplace) h += ' <span class="badge err">требуется замена</span>';
  if ((c.writeThrough || []).length) h += ` <span class="badge ${c.batLearn === 'идёт' ? 'info' : 'warn'}" title="Логические диски пишут без кэша записи (WriteThrough)${c.batLearn === 'идёт' ? ' — на время калибровки батареи это штатно' : ''}">кэш записи выключен: ${esc(c.writeThrough.join(', '))}</span>`;
  return h;
}
function smartCounters(p) {
  const c = [];
  if (p.attrs) c.push(`перен. ${p.realloc || 0}`, `ожид. ${p.pending || 0}`, `неиспр. ${(p.uncorr || 0) + (p.reportedUncorr || 0)}`, `CRC ${p.crc || 0}`);
  if (p.errCounts) c.push(`ошибки носителя ${p.mediaErr || 0}`, `прочие ${p.otherErr || 0}`, `Predictive ${p.predCount || 0}`);
  return c.length ? `<div class="small muted" title="Счётчики S.M.A.R.T. / контроллера: сервер тревожит при их росте">${esc(c.join(' · '))}</div>` : '';
}

function diskBar(a, dk, s) {
  const r = diskRule(a, dk.mount);
  let w = s.diskWarnPct || 15, c = s.diskCritPct || 5;
  if (r && r.mode === 'pct') { w = r.warn || 0; c = r.crit || 0; }
  if (r && r.mode === 'gb') { w = dk.total ? (r.warn || 0) * 1073741824 * 100 / dk.total : 0; c = dk.total ? (r.crit || 0) * 1073741824 * 100 / dk.total : 0; }
  if (r && r.mode === 'off') { w = 0; c = 0; }
  return bar(100 - dk.freePct, w ? 100 - w : 101, c ? 100 - c : 101);
}
function diskRuleText(r) {
  if (!r) return '';
  const u = r.mode === 'gb' ? ' ГБ' : '%';
  if (r.mode === 'off') return 'не следить за местом';
  const p = [];
  if (r.warn) p.push(`предупр. < ${r.warn}${u}`);
  if (r.crit) p.push(`сбой < ${r.crit}${u}`);
  return p.join(', ') || 'без тревог о месте';
}
// diskRuleBtn: the badge of the own thresholds and the ⚙ button (full rights only)
function diskRuleBtn(a, dk) {
  const r = diskRule(a, dk.mount);
  return `${r ? ` <span class="badge ${r.mode === 'off' ? '' : 'info'}" title="Свой порог для этого диска">${esc(diskRuleText(r))}</span>` : ''}${(typeof canEditServer === 'function' && !canEditServer()) ? '' : ` <button class="btn sm ghost" data-disk-rule="${esc(dk.mount)}" title="Свой порог места для ${esc(dk.label || dk.mount)} или не следить за ним">⚙</button>`}`;
}
function bindDiskRules(a, done) {
  $$('[data-disk-rule]').forEach(b => b.onclick = () => {
    const mount = b.dataset.diskRule, dk = (a.report?.disks || []).find(x => x.mount === mount) || { mount };
    const r = diskRule(a, mount) || { mode: '' }, s = S.st?.settings || {};
    const fmt = v => v ? String(v) : '';
    modal(`<h2>Место на ${esc(dk.label && dk.label !== mount ? dk.label + ' (' + mount + ')' : mount)}</h2>
      <p class="small muted">«${esc(a.hostname)}». Сейчас свободно ${dk.total ? `${gb(dk.free)} из ${gb(dk.total)} (${dk.freePct.toFixed(1)}%)` : '—'}. Общие пороги из настроек: предупреждение — свободно меньше ${s.diskWarnPct || 15}%, сбой — меньше ${s.diskCritPct || 5}%.</p>
      <div class="col" style="gap:6px">
        <label class="chk"><input type="radio" name="dr-mode" value="" ${!r.mode ? 'checked' : ''}><span>Общие пороги из настроек</span></label>
        <label class="chk"><input type="radio" name="dr-mode" value="pct" ${r.mode === 'pct' ? 'checked' : ''}><span>Свои пороги в процентах свободного места</span></label>
        <label class="chk"><input type="radio" name="dr-mode" value="gb" ${r.mode === 'gb' ? 'checked' : ''}><span>Свои пороги в гигабайтах свободного места — удобно для больших дисков и хранилищ VMware, которые намеренно заполнены на 90% и больше</span></label>
        <label class="chk"><input type="radio" name="dr-mode" value="off" ${r.mode === 'off' ? 'checked' : ''}><span>Не следить за местом на этом диске (без тревог о месте и прогноза заполнения; снимки VMware, RAID и другие диски остаются под контролем)</span></label>
      </div>
      <div class="grid2" id="dr-nums" style="margin-top:10px"><label class="f"><span>Предупреждение: свободно меньше, <b class="dr-u">%</b></span><input id="dr-warn" type="number" min="0" step="any" value="${fmt(r.mode === 'pct' || r.mode === 'gb' ? r.warn : '')}"></label>
        <label class="f"><span>Сбой: свободно меньше, <b class="dr-u">%</b></span><input id="dr-crit" type="number" min="0" step="any" value="${fmt(r.mode === 'pct' || r.mode === 'gb' ? r.crit : '')}"></label></div>
      <div class="small muted">Пустое поле или 0 — этого уровня тревоги нет.</div>
      <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="dr-ok">Сохранить</button></div>`);
    const sync = () => { const m = ($('input[name="dr-mode"]:checked') || {}).value || ''; $('#dr-nums').style.display = m === 'pct' || m === 'gb' ? '' : 'none'; $$('.dr-u').forEach(u => u.textContent = m === 'gb' ? 'ГБ' : '%'); };
    $$('input[name="dr-mode"]').forEach(x => x.onchange = sync); sync();
    $('#dr-ok').onclick = async () => {
      const mode = ($('input[name="dr-mode"]:checked') || {}).value || '';
      const body = { mount, mode, warn: +$('#dr-warn').value || 0, crit: +$('#dr-crit').value || 0 };
      if ((mode === 'pct' || mode === 'gb') && !body.warn && !body.crit) { toast('Укажите хотя бы один порог или выберите «Не следить»', 'err'); return; }
      try { await act(() => api('POST', `agents/${a.id}/disk-rule`, body), 'Сохранено'); } catch (e) { return; }
      closeModal(); done();
    };
  });
}
function spark(hist, w = 120, h = 22) {
  hist = (hist || []).slice(-40);
  if (!hist.length) return `<svg class="spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"></svg>`;
  const max = Math.max(5, ...hist.map(p => p.ms || 0));
  const bw = w / 40;
  let s = '';
  hist.forEach((p, i) => {
    const x = (40 - hist.length + i) * bw;
    const bh = p.ok ? Math.max(4, (p.ms || 0) / max * (h - 2)) : h;
    s += `<rect x="${x.toFixed(1)}" y="${(h - bh).toFixed(1)}" width="${(bw - 1).toFixed(1)}" height="${bh.toFixed(1)}" rx="1" fill="${p.ok ? 'var(--ok)' : 'var(--err)'}" opacity="${p.ok ? .75 : 1}"/>`;
  });
  return `<svg class="spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">${s}</svg>`;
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
// text cut by CSS (ellipsis, narrow buttons): show the full text on hover
document.addEventListener('mouseover', e => {
  const el = e.target.closest && e.target.closest('button, .btn, .chip, td, th, a, span, b, div');
  if (!el || el.hasAttribute('title') || el.dataset.autoTitle === '0') return;
  if (!el.clientWidth) return; // inline elements have no box to overflow
  const cs = getComputedStyle(el);
  if (/auto|scroll/.test(cs.overflowX + cs.overflowY)) return; // scrollable boxes are not "cut"
  if (el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 2 && cs.overflowY === 'hidden') {
    const t = el.innerText.trim();
    if (t && t.length < 500) { el.title = t; el.dataset.autoTitle = '1'; }
  }
}, true);
function modal(html) { $('#modal-body').innerHTML = html; $('#modal').classList.remove('hidden'); }

// searchModal — глобальный поиск (Ctrl+K / ⌘K, 1.0.253): клиенты, узлы,
// серверы и активные тревоги одним окном. Клиентский запрос владельца
// («глобальный поиск»): со списками навигация тяжелеет, сквозного поиска
// не было. Поиск живой (по вводу), Enter открывает первый результат.
function searchModal() {
  modal(`<h2>🔎 Поиск</h2><input id="gs-in" class="mono" style="width:100%;margin-top:8px" placeholder="Клиент, узел, сервер, тревога…  (Ctrl+K)" autocomplete="off"><div id="gs-out" style="margin-top:10px;max-height:60vh;overflow:auto"><div class="small muted">Начните печатать — результаты появятся здесь. Клиенты, узлы и серверы; активные тревоги. Enter — открыть первый результат.</div></div>`);
  const inp = $('#gs-in');
  const run = () => {
    const q = inp.value.trim().toLowerCase();
    const out = $('#gs-out');
    if (!q) {
      out.innerHTML = '<div class="small muted">Начните печатать — результаты появятся здесь.</div>';
      return;
    }
    const clName = id => ((S.st?.clients || []).find(c => c.id === id) || {}).name || '';
    let hits = [];
    for (const c of S.st?.clients || []) {
      if ((c.name || '').toLowerCase().includes(q)) hits.push({ g: 'Клиент', t: c.name, s: '', href: '#/client/' + c.id });
      for (const h of c.hosts || []) {
        if ((h.name || '').toLowerCase().includes(q) || (h.address || '').toLowerCase().includes(q)) {
          hits.push({ g: 'Узел', t: h.name || h.address, s: (h.address || '') + ' · ' + c.name, href: '#/client/' + c.id });
        }
      }
    }
    for (const a of S.st?.agents || []) {
      if ((a.hostname || '').toLowerCase().includes(q)) {
        hits.push({ g: 'Сервер', t: a.hostname, s: clName(a.clientId), href: '#/agent/' + a.id });
      }
    }
    for (const al of S.st?.alerts || []) {
      if (al.active && (al.title || '').toLowerCase().includes(q)) {
        hits.push({ g: 'Тревога', t: al.title, s: clName(al.clientId), href: al.agentId ? '#/agent/' + al.agentId : '#/client/' + (al.clientId || '') });
      }
    }
    if (hits.length > 40) hits = hits.slice(0, 40);
    out.innerHTML = hits.length
      ? hits.map(h => `<div class="hrow go" data-go="${esc(h.href)}" style="padding:6px 8px"><div><b>${esc(h.t)}</b>${h.s ? `<div class="small muted">${esc(h.g)}${h.s ? ' · ' + esc(h.s) : ''}</div>` : `<div class="small muted">${esc(h.g)}</div>`}</div></div>`).join('')
      : '<div class="small muted">Ничего не найдено.</div>';
    out.querySelectorAll('.hrow').forEach(r => r.onclick = () => { closeModal(); location.hash = r.dataset.go; });
    out._first = hits.length ? hits[0] : null;
  };
  inp.addEventListener('input', run);
  inp.addEventListener('keydown', e => {
    if (e.key === 'Enter' && out._first) { closeModal(); location.hash = out._first.href; }
    if (e.key === 'Escape') closeModal();
  });
  run();
  inp.focus();
}
function closeModal() {
  if (S.totpLock) return; // обязательная настройка Google Authenticator — окно не закрывается
  $('#modal').classList.add('hidden');
  const box = $('.modal-box');
  box.classList.remove('wide', 'br-modal', 'help-window', 'help-max');
  // Native resize writes inline width and height. Do not leak them to other dialogs.
  box.style.removeProperty('width');
  box.style.removeProperty('height');
}
// Audit A-03: the interface runs under Content-Security-Policy script-src
// 'self' — no inline handlers (onclick="…") in the templates. An element names
// its action in data-ui; one listener runs it.
const UI_ACTIONS = {
  close: () => closeModal(),
  radar: () => { if (typeof Radar !== 'undefined') Radar.show(); }, // radar.js: const Radar
  board: () => { if (typeof Board !== 'undefined') Board.show(); }, // board.js: const Board
  oncall: () => { location.hash = '#/oncall'; },
  focard: () => setTimeout(() => { const c = $('#fo-card'); if (c) c.scrollIntoView({ behavior: 'smooth' }); }, 300),
  cucard: () => { if (location.hash === '#/security/console') { const c = $('#cu-card'); if (c) c.scrollIntoView({ behavior: 'smooth' }); } else location.hash = '#/security/console'; },
  open: el => { const u = el.dataset.url || ''; if (u.startsWith('/')) window.open(u, '_blank'); },
  present: () => presentModal(),
  secreport: () => secReportModal(),
};
// Презентация для потенциальных клиентов (1.0.305, presentation.go): период и
// открыть в новой вкладке. Обезличивание — на сервере: вымышленные названия
// клиентов (новые при каждом открытии), без имён серверов, адресов и текстов тревог.
function presentModal() {
  const per = [[30, 'Месяц'], [90, '3 месяца'], [180, 'Полгода'], [365, 'Год']];
  let days = S.presentDays || 90;
  modal(`<h2>◈ Презентация для потенциальных клиентов</h2>
    <div class="small muted" style="margin-top:6px">Слайды по реальным событиям мониторинга: угрозы и инциденты, отказы оборудования и ПО, резервные копии, скорость реакции. На титульном слайде и внизу каждого — ваши контакты и разработчик.</div>
    <div class="small" style="margin-top:10px;padding:8px 10px;border:1px solid var(--line, #2a3a4d);border-radius:8px">🔒 Клиенты переименованы в случайные вымышленные названия (новые при каждом открытии). Имена серверов, IP-адреса, логины пользователей и тексты тревог в презентацию не попадают — только виды проблем, роли серверов («контроллер домена», «сервер 1С») и время.</div>
    <div class="row" style="gap:6px;margin-top:12px;flex-wrap:wrap"><span class="small muted" style="margin-right:4px">Период:</span>${per.map(p => `<button class="btn sm ${p[0] === days ? 'primary' : ''}" data-prd="${p[0]}">${p[1]}</button>`).join('')}</div>
    <div class="small muted" style="margin-top:10px">Управление: ← → — листать, F — полный экран, P — сохранить в PDF (каждый слайд — страница). «⬇ Скачать HTML» — та же интерактивная презентация одним файлом: отправьте его клиенту, он откроется в любом браузере без доступа к панели и интернету.</div>
    <div class="row" style="justify-content:flex-end;margin-top:14px;gap:8px"><button class="btn" data-ui="close">Отмена</button><button class="btn" id="prs-save" title="Один HTML-файл со всеми слайдами, анимацией и управлением — для отправки клиенту">⬇ Скачать HTML</button><button class="btn primary" id="prs-open">▶ Открыть презентацию</button></div>`);
  $$('[data-prd]').forEach(b => b.onclick = () => { days = +b.dataset.prd; S.presentDays = days; $$('[data-prd]').forEach(x => x.classList.toggle('primary', x === b)); });
  $('#prs-open').onclick = () => { closeModal(); window.open('/api/presentation?days=' + days, '_blank'); };
  // 1.0.307: автономный файл (стили, код, данные и логотип внутри)
  $('#prs-save').onclick = () => {
    const a = document.createElement('a');
    a.href = '/api/presentation?days=' + days + '&download=1';
    a.download = '';
    document.body.appendChild(a); a.click(); a.remove();
    toast('Презентация сохраняется файлом — проверьте папку загрузок');
  };
}
// Интерактивный отчёт по угрозам (1.0.305, secreport.go): период и клиент.
function secReportModal() {
  const per = [[7, 'Неделя'], [30, 'Месяц'], [90, '3 месяца'], [365, 'Год']];
  let days = S.secRepDays || 30;
  const cl = (S.st?.clients || []).slice().sort((a, b) => a.name.localeCompare(b.name, 'ru'));
  modal(`<h2>📊 Отчёт по угрозам</h2>
    <div class="small muted" style="margin-top:6px">Интерактивный отчёт с графиками и диаграммами: динамика, категории угроз, клиенты и серверы, время суток, скорость реакции, атакующие адреса и журнал событий. Щелчок по любому графику сужает весь отчёт до выбранного.</div>
    <div class="row" style="gap:6px;margin-top:12px;flex-wrap:wrap"><span class="small muted" style="margin-right:4px">Период:</span>${per.map(p => `<button class="btn sm ${p[0] === days ? 'primary' : ''}" data-srd="${p[0]}">${p[1]}</button>`).join('')}</div>
    <label class="f" style="margin-top:10px"><span>Клиент</span><select id="srm-client"><option value="">Все клиенты</option>${cl.map(c => `<option value="${esc(c.id)}" ${S.secRepClient === c.id ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select></label>
    <div class="row" style="justify-content:flex-end;margin-top:14px;gap:8px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="srm-open">📊 Открыть отчёт</button></div>`);
  $$('[data-srd]').forEach(b => b.onclick = () => { days = +b.dataset.srd; S.secRepDays = days; $$('[data-srd]').forEach(x => x.classList.toggle('primary', x === b)); });
  $('#srm-open').onclick = () => {
    const c = $('#srm-client').value; S.secRepClient = c;
    closeModal(); window.open('/api/security/report?days=' + days + (c ? '&client=' + encodeURIComponent(c) : ''), '_blank');
  };
}
document.addEventListener('click', e => {
  const el = e.target.closest && e.target.closest('[data-ui]');
  const f = el && UI_ACTIONS[el.dataset.ui];
  if (!f) return;
  if (el.dataset.ui !== 'focard') e.preventDefault(); // the link keeps going to #/settings
  f(el);
});
$('#modal').addEventListener('click', e => { if (e.target.id === 'modal') closeModal(); });
// Глобальный поиск (1.0.253): Ctrl+K / ⌘K из любого места панели
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && String(e.key).toLowerCase() === 'k') {
    e.preventDefault();
    searchModal();
  }
});
// 🟩 RustDesk (1.0.125): ссылка rustdesk://connection/new/ID открывает
// программу с подставленным ID клиента. Если протокол на ПК администратора
// не настроен, браузер ничего не делает и фокус остаётся на странице —
// через 1.5 с копируем ID и подсказываем, что делать. Когда программа
// открылась, фокус уходит из страницы и подсказка не появляется.
document.addEventListener('click', e => {
  const el = e.target.closest && e.target.closest('a[data-rd]');
  if (!el) return;
  const id = el.getAttribute('data-rd');
  setTimeout(() => {
    if (document.hasFocus()) {
      copy(id);
      toast('RustDesk не открылся — ID ' + id + ' скопирован. Вставьте его в программу: RustDesk → «Подключиться»', 'err');
    }
  }, 1500);
});

// 1.0.134: «🤖 ИИ» — отправить текст ошибки в Google в режиме ИИ (AI Mode).
// В запрос уходит ТОЛЬКО сама ошибка — без заголовков, клиентов и контекста.
function aiAsk(text) {
  const q = String(text || '').replace(/\s+/g, ' ').trim().slice(0, 1500);
  if (q) window.open('https://www.google.com/search?udm=50&q=' + encodeURIComponent(q), '_blank', 'noopener');
}
function aiBtn(text) {
  const t = String(text || '').replace(/\s+/g, ' ').trim();
  return t ? `<button class="btn sm ai-ask" data-ai="${esc(t)}" title="Отправить текст этой ошибки в Google (режим ИИ): что это значит и как чинить">🤖 ИИ</button>` : '';
}
// aiHwText — текст заметки или ошибки оборудования для «🤖 ИИ» без имён
// (1.0.277): префикс хоста vCenter («esx01.local: …»), имя и серийный номер
// сервера, адрес узла, IP-адреса и доменные имена заменяются словами — в
// Google уходит только суть (модель контроллера, драйвер, что не так).
function aiHwText(text, names) {
  let t = String(text || '').replace(/^[^\s:]{1,120}:\s+/, '');
  for (const n of names || []) {
    const v = String(n || '').trim();
    if (v.length > 2) t = t.split(v).join('сервер');
  }
  return t.replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b/g, 'адрес')
    .replace(/\b[\w-]+(?:\.[\w-]+)*\.(?:local|lan|corp|home|internal|intra|by|ru|com|net|org)\b/gi, 'сервер');
}
// Путь к скрипту-угрозе в тексте события → кнопка «🧩 Скрипт → ИИ»: файл
// читается с агента командой script-get и уходит в Google (режим ИИ) через
// расширение Chrome; ответ открывается модалкой по кнопке (канал aipanel.go).
// В тексте нет пути к файлу (amsi:\…\powershell.exe) — кнопки нет.
function aiScriptBtn(text, agentId) {
  const m = String(text || '').match(/[A-Za-z]:[\\/][^"'`\s;|<>,)]+\.(ps1|bat|cmd|vbs|js|wsf|jse|py|hta|sh)\b/i);
  if (!m || !agentId) return '';
  const path = m[0];
  const done = S.st?.ai?.answers && S.st.ai.answers['script:' + path];
  return `<button class="btn sm aichrome" data-aiscript="${esc(path)}" data-agent="${esc(agentId)}" title="Скачать скрипт с агента и отправить содержимое в Google (режим ИИ): вредоносная логика, ошибки и рекомендации">${done ? '💡 Разобран' : '🧩 Скрипт → ИИ'}</button>`;
}
// VirusTotal: тот же файл-угроза, что и «Скрипт → ИИ», — на проверку на
// virustotal.com (расширение само грузит файл); ответ — в эту же строку.
function vtBtn(text, agentId) {
  const m = String(text || '').match(/[A-Za-z]:[\\/][^"'`\s;|<>,)]+\.(ps1|bat|cmd|vbs|js|wsf|jse|py|hta|sh)\b/i);
  if (!m || !agentId) return '';
  const path = m[0];
  const ref = 'vt:' + path;
  const done = S.st?.ai?.answers && S.st.ai.answers[ref];
  return `<button class="btn sm aichrome" data-vt="${esc(path)}" data-agent="${esc(agentId)}" title="Проверить файл в VirusTotal: расширение загрузит его на virustotal.com и вернёт вердикт сюда. Анонимный предел — 4 загрузки в сутки">${done ? '🛡 VT ✓' : '🛡 VT'}</button>`;
}
// capture-phase: не даём клику по кнопке всплыть в навигацию строки (data-go)
document.addEventListener('click', e => {
  const t = e.target;
  const c = t.closest && t.closest('.aichrome');
  if (c) { e.preventDefault(); e.stopPropagation(); aiChromeSend(c); return; }
  const inv = t.closest && t.closest('[data-invest]');
  if (inv) { e.preventDefault(); e.stopPropagation(); investGo(inv.dataset.invest, inv.dataset.ialert); return; }
  const b = t.closest && t.closest('.ai-ask');
  if (!b) return;
  e.preventDefault(); e.stopPropagation();
  aiAsk(b.dataset.ai || '');
}, true);
// 1.0.135: «🧩 В Chrome» — в расширение уходит ТОЛЬКО текст ошибки (без
// клиентов и контекста); рекомендации возвращаются в state.ai.answers и
// показываются прямо в ошибке (aiAnsHTML).
function aiAnsHTML(ref) {
  const ai = S.st?.ai;
  const ans = ai?.answers && ai.answers[ref];
  if (ans) return `<div class="ai-ans small" style="margin-top:4px;border-left:3px solid var(--accent,#2f8fff);padding:4px 8px;background:rgba(47,143,255,.08);border-radius:0 6px 6px 0"><b>💡 Рекомендации ИИ:</b><br>${esc(ans).replace(/\n/g, '<br>')}</div>`;
  // задача в канале расширения — что сейчас происходит (а не «ничего»)
  const st = ai?.states && ai.states[ref];
  if (st === 'ready') return `<div class="small muted" style="margin-top:4px">⏳ В очереди: расширение Zentrix CSL ИИ откроет Chrome с текстом — рекомендации появятся здесь</div>`;
  if (st === 'wait-script') return `<div class="small muted" style="margin-top:4px">⏳ Скрипт запрошен у агента — после получения уйдёт в Chrome на анализ</div>`;
  if (st === 'sent') return `<div class="small muted" style="margin-top:4px">⏳ Ждём ответ Google — вкладку не закрывайте (до 90 секунд)</div>`;
  if (st === 'failed') return `<div class="small" style="margin-top:4px;color:var(--err)">❌ Рекомендации не пришли: проверьте расширение Zentrix CSL ИИ (ссылка панели и токен в его настройках) и ответ Google во вкладке. Нажмите кнопку ещё раз, чтобы повторить.</div>`;
  return '';
}
function aiScriptModal(path, ans, title) {
  modal(`<h2>${esc(title || '🔬 Анализ скрипта')}</h2><div class="small muted" style="word-break:break-all">${esc(path)}</div>
    <div style="margin-top:10px;white-space:pre-wrap">${esc(ans)}</div>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Закрыть</button></div>`);
}
function aiChromeSend(el) {
  const vp = el.dataset.vt;
  if (vp) {
    const vref = 'vt:' + vp;
    const vans = S.st?.ai?.answers && S.st.ai.answers[vref];
    if (vans) { aiScriptModal(vp, vans, '🛡 VirusTotal'); return; }
    api('POST', 'ai/ask', { kind: 'vt', agentId: el.dataset.agent || '', path: vp, ref: vref })
      .then(() => toast('Файл поставлен в очередь на VirusTotal (анонимный предел — 4 загрузки в сутки)'))
      .catch(e => toast(e.message, 'err'));
    return;
  }
  const path = el.dataset.aiscript;
  if (path) {
    const ref = 'script:' + path;
    const ans = S.st?.ai?.answers && S.st.ai.answers[ref];
    if (ans) { aiScriptModal(path, ans); return; }
    api('POST', 'ai/ask', { kind: 'script', agentId: el.dataset.agent || '', path, ref })
      .then(() => toast('Скрипт запрошен у агента — уйдёт в Chrome на анализ, результат откроется этой кнопкой'))
      .catch(e => toast(e.message, 'err'));
    return;
  }
  const ref = el.dataset.aichrome || '';
  const text = el.dataset.aichromeText || '';
  api('POST', 'ai/ask', { kind: 'error', ref, text })
    .then(() => toast('Текст ошибки отправлен в Chrome (режим ИИ) — рекомендации появятся здесь'))
    .catch(e => toast(e.message, 'err'));
}
// ---------------------------------------------------------------- разбор заражения (ИИ)
// Кнопка в карточке сервера: панель сама собирает журнал хоста (сервер,
// aireport.go), отправляет в Google ИИ через канал расширения (aipanel.go)
// и по ответу собирает интерактивный HTML-отчёт по плану: ВЫВОД /
// ХРОНОЛОГИЯ / ИСТОЧНИК / РАСПРОСТРАНЕНИЕ / РЕКОМЕНДАЦИИ / ИОК.
const AI_RSEC = ['ВЫВОД', 'ХРОНОЛОГИЯ', 'ИСТОЧНИК', 'РАСПРОСТРАНЕНИЕ', 'РЕКОМЕНДАЦИИ', 'ИОК'];
let aiRTimer = null;

// airLocal — локальный статус ожидания отчёта по ref: тост живёт секунды,
// а жалоба «нажал — и ничего не выводит» — главная, поэтому статус рисуется
// под кнопкой постоянно и переживает перерисовку страницы (1.0.171).
const airLocal = {}; // ref → {kind: 'wait'|'failed'|'timeout'|'done', at}
// airExtHTML — связь с расширением: state.ai.extSeen панель пишет при каждом
// опросе очереди (pending/ping). Свежее (≤90 с) — «на связи», иначе — где
// именно цепочка оборвалась и что делать.
function airExtHTML(live) {
  if (!live) return '';
  const seen = S.st?.ai?.extSeen || 0;
  const age = seen ? (Date.now() - seen) / 1000 : Infinity;
  if (age >= 90) return `<div class="small" style="color:var(--warn);margin-top:4px">⚠ Расширение Zentrix CSL ИИ не опрашивает панель${seen ? ' — последний раз ' + dur(age) + ' назад' : ' (ещё не опрашивало)'}: откройте его в Chrome, значок расширения → Настройки, проверьте ссылку панели и токен (кнопка «Проверить связь»).</div>`;
  // очередь (1.0.188): сколько задач ждёт Google; по кнопке хвост можно
  // сбросить, не перезапуская панель
  const q = S.st?.ai?.queued || 0;
  return `<div class="small muted" style="margin-top:4px">⏳ Расширение на связи (${dur(age)} назад) — ждём ответ Google…${q ? ` <button class="btn sm" data-ai-clear="1">🧹 Очистить очередь (${q})</button>` : ''}</div>`;
}
// airStatusHTML — постоянная строка состояния под кнопкой «Разбор заражения»:
// ответа ещё нет / расширение молчит / прошлый разбор упал — видно всегда,
// а не только в тосте на несколько секунд.
function airStatusHTML(a) {
  const ref = 'incident:' + a.id;
  const ai = S.st?.ai;
  const ans = ai?.answers && ai.answers[ref];
  const st = ai?.states && ai.states[ref];
  const loc = airLocal[ref];
  if (ans && (!loc || loc.kind === 'done')) return ''; // кнопка уже «📊 ИИ-отчёт готов»
  const err = m => `<div class="small" style="color:var(--err);margin-top:4px">${m}</div>`;
  if (loc && loc.kind === 'failed') return err('❌ Разбор не удался: расширение не получило ответ Google (вкладка закрылась или ответ не появился). Нажмите кнопку ещё раз.') + airExtHTML(true);
  if (loc && loc.kind === 'timeout') return err('❌ Ответ Google не пришёл за 4 минуты — нажмите кнопку разбора ещё раз.') + airExtHTML(true);
  if (st === 'failed') return err('❌ Последний разбор не удался — расширение не получило ответ Google. Нажмите кнопку ещё раз.') + airExtHTML(true);
  const live = st === 'ready' || st === 'sent' || st === 'wait-script' || (loc && loc.kind === 'wait');
  if (live) return airExtHTML(true);
  return '';
}
function aiReportGo(a, force) {
  const ref = 'incident:' + a.id;
  const ans = S.st?.ai?.answers && S.st.ai.answers[ref];
  if (ans && !force) { aiReportModal(ans, a); return; }
  delete airLocal[ref];
  api('POST', 'agents/' + a.id + '/ai-report', force ? { force: true } : {})
    .then(() => {
      airLocal[ref] = { kind: 'wait', at: Date.now() };
      toast('Журнал хоста отправлен в Google ИИ — отчёт откроется здесь (до ~2 минут; расширение Zentrix CSL ИИ должно быть запущено)');
      aiReportWait(a);
    })
    .catch(e => toast(e.message, 'err'));
}

// aiReportWait: ждём ответ из Chrome — state.ai обновляется при каждом опросе
function aiReportWait(a) {
  const ref = 'incident:' + a.id;
  if (aiRTimer) { clearInterval(aiRTimer); aiRTimer = null; }
  let ticks = 0;
  aiRTimer = setInterval(() => {
    const ai = S.st && S.st.ai;
    const ans = ai && ai.answers && ai.answers[ref];
    if (ans) {
      clearInterval(aiRTimer); aiRTimer = null;
      airLocal[ref] = { kind: 'done', at: Date.now() };
      aiReportModal(ans, a); return;
    }
    const st = ai && ai.states && ai.states[ref];
    if (st === 'failed') {
      clearInterval(aiRTimer); aiRTimer = null;
      airLocal[ref] = { kind: 'failed', at: Date.now() };
      toast('Разбор не удался: проверьте расширение Zentrix CSL ИИ (панель и токен в его настройках) и нажмите кнопку ещё раз', 'err');
      return;
    }
    if (++ticks > 96) {
      clearInterval(aiRTimer); aiRTimer = null;
      airLocal[ref] = { kind: 'timeout', at: Date.now() };
      toast('Ответ Google ИИ не пришёл за 4 минуты — нажмите кнопку разбора ещё раз', 'err');
    }
  }, 2500);
}

// aiReportParse: ответ Google разбираем на секции по заголовкам плана;
// markdown-обвязка (**, #) снимается, текст до первого заголовка — «Ответ ИИ».
function aiReportParse(ans) {
  const strip = s => String(s || '').replace(/[*_`]+/g, '').replace(/^#{1,6}\s*/, '').trim();
  const secs = [];
  let cur = null;
  for (const raw of String(ans || '').split(/\r?\n/)) {
    const s = strip(raw);
    if (!s) continue;
    const up = s.toUpperCase();
    const hit = AI_RSEC.find(h => {
      if (up === h) return true;
      if (!up.startsWith(h)) return false;
      const rest = up.slice(h.length);
      return /^[:(\s]/.test(rest) || rest.startsWith(' —') || rest.startsWith(' -') || (rest.startsWith(' ') && s.length <= 60);
    });
    if (hit) {
      const rest = s.slice(hit.length).replace(/^\s*[(（][^)]*[)）]\s*/, '').replace(/^[\s:—–-]+/, '');
      cur = { t: hit, lines: [] };
      secs.push(cur);
      if (rest) cur.lines.push(rest);
      continue;
    }
    if (!cur) { cur = { t: 'ОТВЕТ ИИ', lines: [] }; secs.push(cur); }
    cur.lines.push(s);
  }
  return secs.filter(x => x.lines.length);
}

const aiBullet = /^(?:[•·‣]|\d+[.)])\s+/;
// aiReportSecsHTML: секции отчёта — сворачиваемые (details), списки для
// рекомендаций и ИОК, кнопка копирования секции — только в модалке.
function aiReportSecsHTML(secs, openAll, withCopy) {
  return secs.map((sec, i) => {
    const asList = sec.lines.some(l => aiBullet.test(l)) || sec.t === 'РЕКОМЕНДАЦИИ' || sec.t === 'ИОК';
    const tag = sec.t === 'РЕКОМЕНДАЦИИ' ? 'ol' : 'ul';
    const body = asList
      ? `<${tag} class="air-l${sec.t === 'ИОК' ? ' air-ioc' : ''}">${sec.lines.map(l => `<li>${esc(l.replace(aiBullet, ''))}</li>`).join('')}</${tag}>`
      : sec.lines.map(l => `<p class="air-p">${esc(l)}</p>`).join('');
    const copy = withCopy ? ` <button class="btn sm air-copy" data-copy="${esc(sec.lines.join('\n'))}" title="Скопировать секцию">📋</button>` : '';
    return `<details class="air-sec"${openAll || i < 2 ? ' open' : ''}><summary>${esc(sec.t)}${copy}</summary><div class="air-body">${body}</div></details>`;
  }).join('');
}

function aiReportModal(ans, a) {
  const secs = aiReportParse(ans);
  if (!secs.length) { toast('Пустой ответ ИИ — нажмите «Пересобрать»', 'err'); return; }
  modal(`<h2>🧠 Разбор заражения — ${esc(a.hostname || a.id)}</h2>
    <div class="small muted">Отчёт собран Google ИИ по журналу безопасности этого сервера (канал расширения Zentrix CSL ИИ). ИИ может ошибаться — проверяйте факты.</div>
    <div class="air" style="margin-top:10px">${aiReportSecsHTML(secs, false, true)}</div>
    <div class="row" style="justify-content:flex-end;gap:8px;margin-top:14px">
      <button class="btn" id="air-dl" title="Скачать отчёт отдельным файлом HTML — можно отправить или распечатать">📥 Скачать HTML</button>
      <button class="btn" id="air-again" title="Собрать журнал заново и отправить в Google ИИ ещё раз">🔄 Пересобрать</button>
      <button class="btn" data-ui="close">Закрыть</button>
    </div>`);
  $$('.air-copy').forEach(b => b.onclick = e => {
    e.stopPropagation(); // не сворачивать секцию
    navigator.clipboard.writeText(b.dataset.copy || '').then(() => toast('Скопировано')).catch(() => toast('Не удалось скопировать', 'err'));
  });
  $('#air-dl').onclick = () => aiReportDownload(secs, a);
  $('#air-again').onclick = () => { closeModal(); aiReportGo(a, true); };
}

// aiReportDownload: тот же отчёт отдельным HTML-файлом (все секции открыты)
function aiReportDownload(secs, a) {
  const host = a.hostname || a.id;
  const css = 'body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;background:#0f141a;color:#e6edf3;padding:28px 22px}main{max-width:860px;margin:0 auto}h1{font-size:21px;margin:0 0 4px}.meta{color:#8b98a5;font-size:13px;margin-bottom:18px}details{background:#161d26;border:1px solid #232c38;border-radius:10px;margin:10px 0;padding:10px 16px}summary{cursor:pointer;font-weight:600;font-size:15px}ul,ol{margin:8px 0 6px;padding-left:22px}li{margin:5px 0;line-height:1.45}.air-p{margin:6px 0;line-height:1.5}.air-ioc li{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;word-break:break-all}footer{color:#8b98a5;font-size:12px;margin-top:22px;border-top:1px solid #232c38;padding-top:10px}';
  const doc = '<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>Разбор заражения — ' + esc(host) + '</title><style>' + css + '</style></head><body><main>' + docParties(a.clientId, '', true) +
    '<h1>🧠 Разбор заражения — ' + esc(host) + '</h1>' +
    '<div class="meta">Zentrix CSL · Google ИИ · ' + fmtTime(new Date().toISOString()) + '</div>' +
    aiReportSecsHTML(secs, true, false) +
    '<footer>Сформировано автоматически по журналу безопасности сервера. ИИ может ошибаться — проверяйте факты.</footer>' +
    docFoot(true) + '</main></body></html>';
  const url = URL.createObjectURL(new Blob([doc], { type: 'text/html;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'incident-' + String(host).replace(/[^\w.-]+/g, '_') + '-' + new Date().toISOString().slice(0, 10) + '.html';
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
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
  // a down host whose alert is acknowledged is «в работе», a host behind a fallen router follows the router
  const acked = new Set(al.filter(a => a.acked && a.hostId).map(a => a.hostId));
  const down = (c.hosts || []).filter(h => h.status.state === 'down');
  if (al.some(a => a.severity === 'critical' && !a.acked) || down.some(h => !h.status.dependent && !acked.has(h.id))) return 'down';
  if (down.length || al.some(a => a.severity === 'critical')) return 'work';
  if (al.length || (c.hosts || []).some(h => h.status.fails > 0 || h.status.lastError)) return 'warn';
  if ((c.hosts || []).length && (c.hosts || []).every(h => ['unknown', 'disabled'].includes(h.status.state)) && !clientAgents(c.id).length) return 'unknown';
  return 'ok';
}
const kindIcon = k => (KINDS[k] || KINDS.other)[0];
function hostAddr(h) {
  if (h.conn === 'agent') return `<span class="badge lan" title="Проверяет ${h.agent ? 'агент ' + esc(h.agent) : 'агент клиента'} изнутри локальной сети">LAN</span> <span class="mono">${esc(h.address)}</span>`;
  if (h.conn === 'vpn') return `<span class="badge vpn" title="${esc(vpnTitle(h.vpn))}${h.vpnAdapter ? ', адаптер ' + esc(h.vpnAdapter) : ''}">${esc(vpnHostLabel(h))}</span> <span class="mono">${esc(h.vpnIp)}</span>`;
  if (h.conn === 'auto') return `<span class="mono">${esc(h.address || '')}</span>${h.vpnIp ? ` <span class="badge vpn" title="Резерв через ${esc(vpnTitle(h.vpn))}: ${esc(h.vpnIp)}">+${esc(vpnShort(h.vpn))}</span>` : ''}`;
  return `<span class="mono">${esc(h.address)}</span>`;
}
function stateDot(st) { return `<span class="dot ${st === 'up' ? 'up' : st === 'down' ? 'down' : ''}" title="${esc(STATE[st] || st)}"></span>`; }

// ---------------------------------------------------------------- shell
function renderShell() {
  const st = S.st; if (!st) return;
  $('#ver').textContent = 'версия ' + st.version;
  // заявки «Позвать администратора» живут в отдельной вкладке «Help me please» (1.0.65)
  const active = (st.alerts || []).filter(a => a.active && !isCallA(a));
  const crit = active.filter(a => a.severity === 'critical' && !a.acked);
  // «новых / всего»: the number in red only while something is not acknowledged
  const fresh = active.filter(a => !a.acked).length, na = $('#nav-alerts');
  // в меню — только НОВЫЕ (не подтверждённые): подтверждённые и одобрённые
  // (✅ ОК) висеть в счётчике не должны; всего активных — в подсказке
  na.textContent = fresh ? String(fresh) : '';
  na.className = 'count' + (fresh ? (active.some(a => !a.acked && a.severity === 'critical') ? '' : ' warn') : ' muted');
  na.title = `Новых (не подтверждены): ${fresh}\nВсего активных: ${active.length}`;
  const calls = (st.alerts || []).filter(a => a.active && isCallA(a)), cfresh = calls.filter(a => !a.acked).length, nh = $('#nav-help');
  if (nh) {
    nh.textContent = calls.length ? (cfresh ? cfresh + ' / ' + calls.length : calls.length) : '';
    nh.className = 'count' + (cfresh ? '' : ' muted');
    nh.title = `Новых заявок «Позвать администратора»: ${cfresh}\nВсего активных заявок: ${calls.length}`;
  }
  const ns = $('#nav-sec'); if (ns && typeof secAlerts === 'function') ns.textContent = secAlerts(st).length || '';
  const ag = st.agents || [];
  // «Инциденты» — НОВЫЕ (открытые и не подтверждённые): одобренные (✅ ОК)
  // инциденты закрываются, разобранные — уходят из счётчика
  const ni = $('#nav-incidents');
  if (ni) {
    ni.textContent = st.incidents || '';
    ni.title = st.incidents ? `Новых (не подтверждено): ${st.incidents}\nОткрытых: ${st.incOpen != null ? st.incOpen : st.incidents}` : 'Нет неразобранных инцидентов';
  }
  const nd = $('#nav-deadlines'); if (nd) nd.textContent = st.deadlines || '';
  $('#nav-agents').textContent = ag.length ? ag.filter(a => a.online).length + '/' + ag.length : '';
  // «VM» — сколько всего ВМ на гипервизорах (ESXi + Hyper-V, 1.0.190)
  const nv = $('#nav-vm');
  if (nv) {
    const hv = ag.filter(a => a.hv || a.esxi);
    const nvm = hv.reduce((s, a) => s + (a.vmList ? a.vmList.length : (a.vms || 0)), 0);
    nv.textContent = hv.length ? nvm : '';
    nv.title = hv.length ? `Гипервизоров: ${hv.length}, виртуальных машин: ${nvm}` : '';
  }
  $('#nav-update').textContent = st.update?.available ? 'new' : '';
  // VPN adapters of this computer and VPNs required by hosts
  const ads = (st.vpn?.adapters || []).filter(a => a.kind);
  const need = {};
  (st.clients || []).forEach(c => (c.hosts || []).forEach(h => { if (isVpnConn(h) && h.enabled !== false && !vpnUp(h)) need[vpnHostLabel(h)] = 1; }));
  const missing = Object.keys(need);
  const rb = $('#vpn-badge');
  const cnt = {};
  ads.forEach(a => cnt[vpnShort(a.kind)] = (cnt[vpnShort(a.kind)] || 0) + 1);
  const names = Object.entries(cnt).map(([k, n]) => n > 1 ? k + ' ×' + n : k).join(', ');
  rb.className = 'pill clickable ' + (missing.length ? 'err' : ads.length ? 'ok' : '');
  rb.innerHTML = missing.length ? `○ Нет VPN: ${esc(missing.slice(0, 2).join(', '))}${missing.length > 2 ? '…' : ''}` : ads.length ? `● VPN: ${esc(names)}` : '○ VPN не найден';
  rb.title = (ads.length ? 'Подключены:\n' + ads.map(a => `${a.title}${a.name && a.name !== a.title ? ' (' + a.name + ')' : ''} — ${a.ip}`).join('\n') : 'VPN-адаптеры на этом компьютере не найдены') +
    (missing.length ? '\n\nНе подключены (узлы через них не проверяются): ' + missing.join(', ') : '') + '\n\nЩелчок — список сетевых адаптеров';
  rb.onclick = vpnAdaptersModal;
  const ob = $('#oncall-badge');
  if (ob) {
    const oc = st.onCall;
    ob.style.display = oc ? '' : 'none';
    if (oc) { ob.textContent = '⛨ Дежурит: ' + oc.name; ob.title = `Дежурный до ${fmtTime(oc.until)}${oc.phone ? '\nТелефон: ' + oc.phone : ''}\nЭскалация: ${oc.esc ? 'включена' : 'выключена'}\nЩелчок — график дежурств`; }
  }
  const qp = $('#quiet-badge');
  if (qp) { qp.style.display = st.quiet ? '' : 'none'; qp.title = 'Тихие часы: звук выключен, Telegram без звука (кроме VIP, если включено)'; }
  const hb = $('#hb-badge');
  if (hb) {
    const on = !!S.st?.settings?.heartbeatUrl;
    hb.style.display = on ? '' : 'none';
    hb.className = 'pill ' + (st.heartbeat?.error ? 'err' : 'ok');
    hb.textContent = st.heartbeat?.error ? '♥ Heartbeat: ошибка' : '♥ Heartbeat ' + (st.heartbeat?.last && !st.heartbeat.last.startsWith('0001') ? fmtTime(st.heartbeat.last) : '…');
    hb.title = st.heartbeat?.error || 'Внешний контроль работы Zentrix CSL';
  }
  const b = $('#banner');
  // код вкладки может остаться старым (SPA не перезагружается сама, а «О
  // программе» показывает версию сервера и потому не доказывает обновление):
  // сервер отдаёт index.html с версией в query у /app.js — сверяем при каждой
  // отрисовке и просим Ctrl+F5, пока вкладка не обновится (1.0.57)
  const uiTag = (document.querySelector('script[src^="/app.js"]')?.src || '').match(/v=([^&"']+)/);
  // чей код исполняется в этой вкладке: на сервере — сервер (st.version),
  // на рабочем месте — её собственный exe (S.local.version); версии рабочей
  // станции и сервера обновляются независимо и честно различаются (1.0.60)
  const own = (S.local && S.local.version) || st.version;
  const staleUI = !!uiTag && !!own && decodeURIComponent(uiTag[1]) !== String(own);
  const wsOld = !staleUI && isClientMode() && !!S.local?.version && !!st.version && S.local.version !== String(st.version);
  // обновление программы больше не требует Ctrl+F5 (1.0.66): вкладка с кодом
  // старее запущенной программы перезагружается сама — ОДИН раз на версию
  // (sessionStorage-страж: если новая страница снова устарела — не зацикливаемся,
  // показываем баннер 1.0.57) и только без несохранённых правок
  if (staleUI && !S.dirty) {
    let again = true;
    try {
      again = sessionStorage.getItem('nm-ui-reload') !== String(own);
      if (again) sessionStorage.setItem('nm-ui-reload', String(own));
    } catch (e) { again = false; } // хранилище недоступно — остаётся баннер
    if (again) { location.reload(); return; }
  }
  // баннеры собираются в одну строку и присваиваются ОДИН раз: переприсвоение
  // b.innerHTML поверх уже вставленного крит-баннера пересобирало DOM и убивало
  // навешенный обработчик «Подтвердить все» — при втором баннере (устаревшая
  // вкладка / рабочее место старее сервера) кнопки не реагировали (1.0.62).
  // Если разметка не изменилась — DOM не трогается вовсе.
  let bh = '';
  if (crit.length) bh += `<div class="banner"><span>🔴 ${crit.length === 1 && alertTarget(crit[0]) ? `<a href="${esc(alertTarget(crit[0]).href)}" style="color:inherit;text-decoration:underline">${esc(crit[0].title)}</a>` : crit.length === 1 ? esc(crit[0].title) : 'Неподтверждённых сбоев: ' + crit.length}</span><span class="grow"></span>${st.soundOff ? '<span class="small">звук выключен в трее</span>' : ''}<a class="btn sm" href="#/alerts">Подробнее</a><button class="btn sm" id="ack-all">Подтвердить все</button></div>`;
  if (staleUI) bh = `<div class="banner"><span>⏳ Интерфейс этой вкладки (${esc(decodeURIComponent(uiTag[1]))}) устарел: программа уже ${esc(own)}. Нажмите Ctrl+F5 (или F5), чтобы загрузить новый — часть страниц может не работать.</span></div>` + bh;
  else if (wsOld) bh = `<div class="banner"><span>ℹ️ Программа рабочего места (${esc(S.local.version)}) старее сервера (${esc(st.version)}) — обновите Zentrix CSL на этом компьютере (или дождитесь автообновления); пока часть новых функций сервера может не отображаться.</span></div>` + bh;
  if (b.__html !== bh) {
    b.innerHTML = bh; b.__html = bh;
    if (crit.length) $('#ack-all').onclick = async () => { if (await confirmBox(`Подтвердить все тревоги (${active.filter(a => !a.acked).length})? Сирена и эскалация по ним остановятся.`, 'Подтвердить все')) act(() => api('POST', 'ack', { id: '' }), 'Тревоги подтверждены').then(poll); };
  }
  document.title = (active.length ? `(${active.length}) ` : '') + 'Zentrix CSL';
}
function setConn(ok, err) {
  S.online = ok;
  if (ok) { S.failN = 0; S.connDownAt = 0; S.lastConnErr = ''; }
  else { S.lastConnErr = err || S.lastConnErr || 'нет ответа'; }
  const c = $('#conn');
  if (!c) return;
  c.className = 'pill ' + (ok ? 'ok' : 'err');
  c.textContent = ok ? '● Служба работает' : '● Нет связи с программой';
  const down = S.connDownAt ? ', ~' + Math.max(1, Math.round((Date.now() - S.connDownAt) / 1000)) + ' с' : '';
  c.title = ok ? 'Опрос состояния каждые 3 с' : 'Последняя ошибка: ' + S.lastConnErr + '. Неудачных опросов подряд: ' + (S.failN || 0) + down;
}

// ---------------------------------------------------------------- unsaved changes
// setDirty: a form (settings, client) has changes that are not saved yet — the
// floating bar «Сохранить / Отменить», a question before leaving the page.
function setDirty(on, save) {
  S.dirty = !!on;
  let bar = $('#dirty-bar');
  if (!on) { if (bar) bar.remove(); return; }
  if (!bar) {
    bar = document.createElement('div'); bar.id = 'dirty-bar'; bar.className = 'dirty-bar';
    bar.innerHTML = '<span>✎ Есть несохранённые изменения</span><span class="grow"></span><button class="btn sm" id="dirty-undo">Отменить</button><button class="btn primary sm" id="dirty-save">💾 Сохранить</button>';
    $('main').appendChild(bar);
    $('#dirty-undo').onclick = () => { setDirty(false); route(); };
  }
  if (save) $('#dirty-save').onclick = save;
}
window.addEventListener('beforeunload', e => { if (S.dirty) { e.preventDefault(); e.returnValue = ''; } });
// watchDirty: every change inside the view marks the form as changed
function watchDirty(save, sel) {
  const v = $('#view');
  const on = e => { if (!sel || e.target.closest(sel)) setDirty(true, save); };
  v.oninput = on; v.onchange = on;
}

// ---------------------------------------------------------------- views
const views = {};

// ---------------------------------------------------------------- трафик на «Обзоре»
// Плитка «Трафик» на «Обзоре» (1.0.152): схема расследования (бэкап это или
// вирусы) рисуется сразу при открытии вкладки — без кнопки «🔍 Расследовать»
// и модального окна, без лишних кнопок в подвале (обновление авто, разбор —
// по клику на адрес схемы). Выпадающий список — какой клиент мониторить.
// Своё состояние trDash (не trState — тот для модалки и вкладки «Трафик»)
// и ящик без класса .tr-box, чтобы общий trRender не затирал схему.
let trDash = { cid: '', v: null, err: '', ts: 0, load: false };
function trDashReset(cid) { trDash.cid = cid; trDash.v = null; trDash.err = ''; trDash.ts = 0; trDash.load = false; }
function trDashCard() {
  const clients = S.st?.clients || [];
  if (!clients.length) return '';
  if (!trDash.cid || !clients.some(c => c.id === trDash.cid)) {
    // по умолчанию — клиент с активной сетевой тревогой (там точно есть данные), иначе первый
    const ta = (S.st?.alerts || []).find(a => a.active && a.clientId &&
      ((a.key || '').includes('anomaly:net') || (a.key || '').includes('anom:snmp')));
    trDashReset((ta && ta.clientId) || clients[0].id);
  }
  const c = clients.find(x => x.id === trDash.cid) || clients[0];
  let body;
  if (trDash.err) body = `<div class="card"><div style="color:var(--err)">${esc(trDash.err)}</div></div>`;
  else if (!trDash.v) body = `<div class="card muted">Загрузка схемы трафика…</div>`;
  else body = trafficHTML(trDash.v, c, false, true);
  return `<div class="row" style="align-items:center;gap:8px;margin-bottom:6px">
    <span class="small muted">Расследование трафика: бэкап это или вирусы — схема сразу, без лишних кнопок</span>
    <span class="grow"></span>
    <label class="small">Клиент <select id="tr-dash-cid" style="width:220px">${clients.map(x => `<option value="${esc(x.id)}" ${x.id === trDash.cid ? 'selected' : ''}>${esc(x.name)}</option>`).join('')}</select></label>
  </div>
  <div id="tr-dash">${body}</div>`;
}
function bindTrDash() {
  const sel = $('#tr-dash-cid');
  if (sel) sel.onchange = () => { trDashReset(sel.value); views.dash.refresh(); };
  if (!$('#tr-dash')) return;
  if (trDash.v) { trGeoFill(trDash.v); trRepFill(trDash.v); } // страны и репутация — метки появятся при следующем рендере
  $$('#tr-dash [data-tr-node]').forEach(g => g.onclick = () => { views.client.trSel = views.client.trSel === g.dataset.trNode ? '' : g.dataset.trNode; views.dash.refresh(); });
  $$('#tr-dash [data-tr-clear]').forEach(b => b.onclick = () => { views.client.trSel = ''; views.dash.refresh(); });
  $$('#tr-dash [data-tr-reload]').forEach(b => b.onclick = () => { trDash.ts = 0; trDash.load = false; views.dash.refresh(); });
  $$('#tr-dash [data-tr-backup]').forEach(b => b.onclick = async e => { // ✅ это бэкапы
    e.stopPropagation();
    const match = b.dataset.trBackup, what = b.dataset.trWhat || match;
    const kind = /^[0-9a-f.:]+$/i.test(match) ? 'адрес' : 'процесс';
    if (!await confirmBox(`Считать «${what}» бэкапом? Тревоги на этот ${kind} больше не появятся. Фильтр можно удалить позже в «Безопасность → Фильтры».`, 'Это бэкапи')) return;
    const cid = trDash.cid;
    act(() => api('POST', 'security/filters', { kind: 'anomaly', match, note: 'бэкап — отмечено при расследовании трафика', scope: 'client:' + cid }), 'Отмечено как бэкап — больше не сигналить')
      .then(async () => { views.client.trSel = ''; await poll(); trDash.ts = 0; trDash.load = false; if (S.view === 'dash') views.dash.refresh(); })
      .catch(err => toast(err.message, 'err'));
  });
  // догрузка данных: сразу при открытии вкладки и дальше раз в минуту
  const stale = trDash.ts === 0 || Date.now() - trDash.ts > 60000;
  if (trDash.cid && !trDash.load && stale) {
    trDash.load = true;
    const cid = trDash.cid;
    api('GET', 'traffic/' + cid)
      .then(v => { if (trDash.cid === cid) { trDash.v = v; trDash.err = ''; trDash.ts = Date.now(); } })
      .catch(e => { if (trDash.cid === cid) { if (!trDash.v) trDash.err = e.message || String(e); trDash.ts = Date.now(); } })
      .finally(() => { if (trDash.cid === cid) { trDash.load = false; if (S.view === 'dash') views.dash.refresh(); } });
  }
}
views.dash = {
  mount() {
    setView(`
      <div class="toolbar"><h1>Обзор</h1><span class="grow"></span>
        <input class="search" id="q" placeholder="Поиск клиента, IP, телефона…" value="${esc(S.q)}">
        <button class="btn sm" id="gs-btn" title="Глобальный поиск: клиенты, узлы, серверы и тревоги одним окном (Ctrl+K)">🔎 Ctrl+K</button>
        <div class="chips" id="flt">
          <span class="chip" data-f="all">Все</span><span class="chip" data-f="problems">Проблемы</span><span class="chip" data-f="paused">Обслуживание</span>
        </div>
        <select id="dsort" style="width:auto" title="Порядок карточек">${[['state', 'Сначала проблемы'], ['name', 'По названию'], ['prio', 'По приоритету'], ['probs', 'По числу проблем']].map(([v, t]) => `<option value="${v}" ${(S.dsort || 'state') === v ? 'selected' : ''}>${t}</option>`).join('')}</select>
        <button class="btn radar-btn" data-ui="radar" title="Радар на весь экран: основные серверы клиентов, цвет — проблемы за сервером, наведите мышь — список проблем (клавиша R)">◎ Радар</button>
        <button class="btn" data-ui="board" title="Табло на весь экран: плитки клиентов цветом состояния — повесить на телевизор в офисе (клавиша B)">▤ Табло</button>
        <button class="btn" id="chk-all" title="Проверить все узлы сейчас">⟳ Проверить</button>
        <a class="btn primary" href="#/new">＋ Клиент</a>
      </div><div id="live"></div>`);
    $('#q').oninput = e => { S.q = e.target.value; this.refresh(); };
    if ($('#gs-btn')) $('#gs-btn').onclick = () => searchModal();
    $$('#flt .chip').forEach(ch => ch.onclick = () => { S.filter = ch.dataset.f; this.refresh(); });
    $('#dsort').onchange = e => { S.dsort = e.target.value; try { localStorage.setItem('nm-dsort', S.dsort); } catch (x) { } this.refresh(); };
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
    const active = (st.alerts || []).filter(a => a.active && !isCallA(a));
    const critNew = active.filter(a => a.severity === 'critical' && !a.acked).length;
    const critWork = active.filter(a => a.severity === 'critical' && a.acked).length;
    const warnN = active.length - critNew - critWork;
    const ag = st.agents || [];
    const q = S.q.trim().toLowerCase();
    let list = clients.map(c => ({ c, s: clientState(c) }));
    if (S.filter === 'problems') list = list.filter(x => x.s === 'down' || x.s === 'work' || x.s === 'warn');
    if (S.filter === 'paused') list = list.filter(x => x.s === 'paused');
    if (q) list = list.filter(({ c }) => [c.name, c.address, c.tags, c.phone, ...(c.hosts || []).flatMap(h => [h.name, h.address, h.vpnIp, h.vpnNetwork])].join(' ').toLowerCase().includes(q));
    const order = { down: 0, work: 1, warn: 2, unknown: 3, ok: 4, paused: 5 }, prio = { vip: 0, high: 1 };
    const nProbs = c => clientAlerts(c.id).length + (c.hosts || []).filter(h => h.status.state === 'down').length;
    const byName = (a, b) => a.c.name.localeCompare(b.c.name, 'ru');
    const srt = S.dsort || 'state';
    list.sort(srt === 'name' ? byName : srt === 'prio' ? (a, b) => (prio[a.c.priority] ?? 2) - (prio[b.c.priority] ?? 2) || order[a.s] - order[b.s] || byName(a, b)
      : srt === 'probs' ? (a, b) => nProbs(b.c) - nProbs(a.c) || order[a.s] - order[b.s] || byName(a, b)
      : (a, b) => order[a.s] - order[b.s] || (b.c.priority === 'vip') - (a.c.priority === 'vip') || byName(a, b));

    let html = `<div class="tiles">
      <a class="tile go" href="#/" data-flt="all" title="Показать всех клиентов"><b>${clients.length}</b><span>клиентов</span></a>
      <a class="tile go ${down ? 'err' : 'ok'}" href="#/" data-flt="problems" title="Показать только клиентов с проблемами"><b>${hostsUp}<small class="muted" style="font-size:15px"> / ${hostsTotal}</small></b><span>узлов доступно</span></a>
      <a class="tile go ${critNew ? 'err' : ''}" href="#/alerts/new" title="Открыть новые (не подтверждённые) сбои"><b>${critNew}</b><span>новых сбоев</span></a>
      <a class="tile go ${critWork ? 'work' : ''}" href="#/alerts/work" title="Сбои, которые подтверждены, взяты в работу или отложены"><b>${critWork}</b><span>сбоев в работе</span></a>
      <a class="tile go ${warnN ? 'warn' : ''}" href="#/alerts/warning" title="Открыть предупреждения"><b>${warnN}</b><span>предупреждений</span></a>
      <a class="tile go" href="#/agents" title="Открыть список агентов"><b>${ag.filter(a => a.online).length}<small class="muted" style="font-size:15px"> / ${ag.length}</small></b><span>агентов на связи</span></a>
    </div>`;
    if (typeof awayCard === 'function') html += awayCard(); // ux.js: «Пока вас не было»
    html += trDashCard(); // трафик: схема расследования сразу на «Обзоре» (1.0.152)
    if (!clients.length) {
      html += `<div class="card empty"><div class="big">🛰</div><h2>Клиентов пока нет</h2><p>Добавьте первого клиента: его серверы, роутеры и контакты для оперативного устранения сбоев.</p><a class="btn primary" href="#/new">＋ Добавить клиента</a></div>`;
    } else if (!list.length) {
      html += `<div class="empty">Ничего не найдено</div>`;
    } else {
      html += '<div class="clients masonry">' + list.map(({ c, s }) => clientCard(c, s)).join('') + '</div>';
    }
    setHTML($('#live'), html);
    $$('#live [data-flt]').forEach(t => t.onclick = e => { e.preventDefault(); S.filter = t.dataset.flt; this.refresh(); });
    bindTrDash();
    if (typeof bindAway === 'function') bindAway('#live');
    masonry();
    $$('#live .ccard').forEach(el => el.onclick = e => {
      if (e.target.closest('a,button,[data-copy]') || getSelection().toString()) return;
      const go = e.target.closest('[data-go]'); // a problem row opens the host / server itself
      location.hash = go ? go.dataset.go : '#/client/' + el.dataset.id;
    });
  }
};

// masonry: every client card spans as many 1px grid rows as it is tall (plus the gap), so the
// grid puts the next card into the column that frees up first — no holes under short cards.
// Re-run after each render, on window resize and when a card changes its height.
const MASONRY_GAP = 14;
let masonryObs = null;
function masonry() {
  const g = $('#live .clients.masonry'); if (!g) return;
  const cards = [...g.children];
  cards.forEach(el => { el.style.gridRowEnd = ''; });
  const hs = cards.map(el => el.getBoundingClientRect().height);
  if (hs.some(h => !h)) return; // hidden: leave the plain grid
  cards.forEach((el, i) => { el.style.gridRowEnd = 'span ' + Math.ceil(hs[i] + MASONRY_GAP); });
  if (window.ResizeObserver) {
    if (masonryObs) masonryObs.disconnect();
    let w = g.clientWidth;
    masonryObs = new ResizeObserver(() => { if (g.clientWidth !== w) { w = g.clientWidth; requestAnimationFrame(masonry); } });
    masonryObs.observe(g);
  }
}

// hosts in tree order: routers (network roots) first, each followed by what is behind it
function hostOrder(hosts) {
  const ids = new Set(hosts.map(h => h.id)), kids = {}, out = [], seen = new Set();
  hosts.forEach(h => { const p = h.parentId && ids.has(h.parentId) && h.parentId !== h.id ? h.parentId : ''; (kids[p] = kids[p] || []).push(h); });
  const rank = h => h.kind === 'router' ? 0 : (kids[h.id] || []).length ? 1 : 2;
  const walk = (p, depth) => (kids[p] || []).slice().sort((a, b) => rank(a) - rank(b) || (a.name || '').localeCompare(b.name || '', 'ru')).forEach(h => {
    if (seen.has(h.id)) return; seen.add(h.id); out.push({ h, depth }); walk(h.id, depth + 1);
  });
  walk('', 0);
  hosts.forEach(h => { if (!seen.has(h.id)) out.push({ h, depth: 0 }); }); // cycles
  return out;
}
const isMainHost = (h, hosts) => !h.parentId && (h.kind === 'router' || hosts.some(x => x.parentId === h.id));
function hostProblem(h, alertHosts) {
  const st = h.status || {};
  if (['paused', 'disabled'].includes(st.state)) return false;
  return st.state === 'down' || st.fails > 0 || !!st.lastError || alertHosts.has(h.id);
}
// A workstation (a.pc, pcrole.go, 1.0.48) may be switched off: grey, not an
// accident; silent longer than «pcStaleDays» — «давно не на связи».
const agDot = a => stateDot(a.online ? 'up' : a.pc ? 'off' : 'down');
const agOffBadge = a => a.online || !a.pc ? '' : a.stale
  ? ` <span class="badge warn" title="Рабочий компьютер не выходил на связь ${esc(String(a.offDays))} дн. — дольше порога в Настройках («Рабочий компьютер давно не на связи, дней»). Проверьте, не сломан ли он, не заменён ли и не переустановлена ли Windows без агента. Список — «Инвентаризация» → «Давно не на связи».">давно не на связи: ${esc(String(a.offDays))} дн.</span>`
  : ' <span class="badge" title="Рабочий компьютер выключен или не на связи — это нормально, тревоги нет. Windows 7/8/10/11 всегда считается рабочим компьютером; если это сервер под Windows Server, укажите тип: страница агента → «⚙ Что мониторить» → «Тип компьютера».">выключен</span>';
const agentProblem = a => (!a.online && !a.pc) || (a.diskMinPct != null && a.diskMinPct < 20) || a.cpu > 90 || a.mem > 92;

// Dashboard card: the router (main node) first and only the hosts with problems;
// everything that works is folded into one line of dots. Click opens the client.
function clientCard(c, s) {
  const al = clientAlerts(c.id);
  const alertHosts = new Set(al.map(a => a.hostId).filter(Boolean));
  const all = c.hosts || [];
  const hostRow = h => {
    const st = h.status;
    const lat = st.state === 'up' ? `<span class="small muted">${st.latencyMs < 1 ? '<1' : Math.round(st.latencyMs)} мс</span>` : st.state === 'down' ? `<span class="small" style="color:var(--err)">${esc(dur((Date.now() - new Date(st.since)) / 1000))}</span>` : `<span class="small muted">${esc(STATE[st.state] || '')}</span>`;
    const err = st.state !== 'up' && st.lastError ? errFold(st.lastError) : '';
    return `<div class="hrow go" data-go="#/client/${esc(c.id)}/host/${esc(h.id)}" title="${esc((st.lastError ? st.lastError + '\n' : '') + 'Открыть узел')}">${stateDot(st.state)}<span class="ic">${kindIcon(h.kind)}</span><div class="hmain"><div class="nm">${esc(h.name)}</div><div class="addr small muted">${hostAddr(h)}</div>${err}</div>${spark(st.history, 56, 18)}<span class="lat">${lat}</span></div>`;
  };
  const ordered = hostOrder(all).map(x => x.h);
  const main = ordered.filter(h => isMainHost(h, all));
  const shown = new Set(main.map(h => h.id));
  const behindDown = [], noVpn = {};
  let probs = ordered.filter(h => {
    if (shown.has(h.id) || !hostProblem(h, alertHosts)) return false;
    if (h.status.dependent) { behindDown.push(h); return false; } // folded: it is the router's fault
    if (h.status.state !== 'down' && isVpnConn(h) && h.enabled !== false && !vpnUp(h) && !alertHosts.has(h.id)) { // folded: VPN of this PC is off
      const t = vpnTitle(h.vpn); (noVpn[t] = noVpn[t] || []).push(h); return false;
    }
    return true;
  });
  probs.forEach(h => shown.add(h.id));
  // (1.0.68) PC не занимают строки на главном экране: их проблемы складываются
  // в одну строку «есть проблема с PC» со списком при наведении (где и что
  // случилось, переход к проблемному PC)
  const pcProbs = [];
  const pcHostText = h => {
    const st = h.status;
    let t = st.state === 'down' ? 'нет связи' : (STATE[st.state] || st.state || 'проблема');
    if (st.state !== 'up' && st.lastError) t += ' — ' + st.lastError.split('\n')[0];
    else if (st.fails > 0) t += ` — сбои: ${st.fails}`;
    return t;
  };
  const pcHosts = probs.filter(h => h.kind === 'pc');
  probs = probs.filter(h => h.kind !== 'pc');
  const folded = new Set([...behindDown, ...Object.values(noVpn).flat(), ...pcHosts].map(h => h.id));
  const rest = ordered.filter(h => !shown.has(h.id) && !folded.has(h.id));
  const pcIdx = new Map(); // href → entry: один ПК — одна строка списка, повторные — «(+N)»
  const pcAdd = (name, text, href) => {
    const e = href && pcIdx.get(href);
    if (e) { e.dup++; e.text = `${e.base} (+${e.dup - 1})`; return; }
    const ent = { name, text, href, base: text, dup: 1 };
    pcProbs.push(ent);
    if (href) pcIdx.set(href, ent);
  };
  pcHosts.forEach(h => pcAdd(h.name, pcHostText(h), `#/client/${esc(c.id)}/host/${esc(h.id)}`));
  const agents = clientAgents(c.id);
  const agentRow = a => `<div class="hrow go" data-go="#/agent/${esc(a.id)}" title="Открыть сервер">${agDot(a)}<span class="ic">⛁</span><span class="nm">${esc(a.hostname)}${a.online ? '' : a.pc ? agOffBadge(a) : ' <span class="small" style="color:var(--err)">агент не на связи</span>'}</span>
      <span class="metric">ЦП<b>${pct(a.cpu)}</b></span><span class="metric">ОЗУ<b>${pct(a.mem)}</b></span><span class="metric">${esc(a.diskMin || 'диск')}<b style="color:${a.diskMinPct < 10 ? 'var(--err)' : a.diskMinPct < 20 ? 'var(--warn)' : 'inherit'}">${pct(a.diskMinPct)}</b></span></div>`;
  const pcAgentText = a => {
    const t = [];
    if (!a.online) t.push('агент не на связи');
    if (a.cpu > 90) t.push('ЦП ' + pct(a.cpu));
    if (a.mem > 92) t.push('ОЗУ ' + pct(a.mem));
    if (a.diskMinPct != null && a.diskMinPct < 20) t.push(`${a.diskMin || 'диск'} ${pct(a.diskMinPct)}`);
    return t.join(', ') || 'проблема';
  };
  const pcAgentsBad = agents.filter(a => a.pc && agentProblem(a));
  pcAgentsBad.forEach(a => pcAdd(a.hostname, pcAgentText(a), '#/agent/' + esc(a.id)));
  const badAgents = agents.filter(a => !a.pc && agentProblem(a)), okAgents = agents.length - pcAgentsBad.length - badAgents.length;
  // summary of what is fine
  const dots = rest.map(h => `<i class="sd ${h.status.state === 'up' ? 'up' : h.status.state === 'down' ? 'down' : ''}" title="${esc(h.name + ' — ' + (STATE[h.status.state] || h.status.state))}"></i>`).join('');
  const upN = rest.filter(h => h.status.state === 'up').length, waitN = rest.length - upN;
  const sum = [];
  if (upN) sum.push(`${shown.size ? 'ещё ' : ''}${upN} в норме`);
  if (waitN) sum.push(`${waitN} ${rest.some(h => h.status.state === 'unknown') ? 'на проверке' : 'отключено'}`);
  if (behindDown.length) sum.push(`<span style="color:var(--err)" title="${esc(behindDown.map(h => h.name).join(', '))}">${behindDown.length} за упавшим роутером</span>`);
  Object.entries(noVpn).forEach(([t, hs]) => sum.push(`<span style="color:var(--warn)" title="${esc(hs.map(h => h.name).join(', '))}">${hs.length} не проверить — нет ${esc(t)}</span>`));
  if (okAgents) sum.push(`агентов ${okAgents} ✓`);
  const summary = sum.length ? `<div class="hsum">${dots ? `<span class="sdots">${dots}</span>` : ''}<span>${sum.join(' · ')}</span></div>` : '';
  const pr = c.priority === 'vip' ? '<span class="badge vip">VIP</span>' : c.priority === 'high' ? '<span class="badge high">высокий</span>' : '';
  const paused = c.paused ? `<span class="badge">обслуживание${c.pausedUntil && !c.pausedUntil.startsWith('0001') ? ' до ' + fmtTime(c.pausedUntil) : ''}</span>` : '';
  const hostAl0 = al.filter(a => !a.hostId || !shown.has(a.hostId) || h0(a));
  function h0(a) { const h = all.find(x => x.id === a.hostId); return h && h.status.state === 'up'; } // e.g. certificate warnings on a working host
  // (1.0.68) тревоги по PC — в тот же список «есть проблема с PC», не в строку ⚠
  const pcIds = new Set(pcHosts.map(h => h.id)), pcAgentIds = new Set(agents.filter(a => a.pc).map(a => a.id));
  const pcAlertName = a => {
    if (a.hostId) { const h = all.find(x => x.id === a.hostId); if (h) return h.name; }
    if (a.agentId) { const ag = agents.find(x => x.id === a.agentId); if (ag) return ag.hostname; }
    return c.name;
  };
  const hostAl = hostAl0.filter(a => {
    if ((a.hostId && pcIds.has(a.hostId)) || (a.agentId && pcAgentIds.has(a.agentId))) {
      const tg = alertTarget(a);
      pcAdd(pcAlertName(a), a.title.replace(c.name + ': ', '').replace(c.name + ' / ', ''), tg ? tg.href : '');
      return false;
    }
    return true;
  });
  const alTg = hostAl.length ? alertTarget(hostAl[0]) : null;
  const alTg2 = alTg;
  const alTitles = [...new Set(hostAl.map(a => a.title.replace(c.name + ': ', '').replace(c.name + ' / ', '')))];
  const alTip = (alTg2 ? 'Открыть: ' + alTg2.label + '\n' : '') + alTitles.join('\n');
  const alertLine = hostAl.length ? `<div class="small${alTg2 ? ' go' : ''}"${alTg2 ? ` data-go="${esc(alTg2.href)}"` : ''} title="${esc(alTip)}" style="color:${hostAl.some(a => a.severity === 'critical') ? 'var(--err)' : 'var(--warn)'};margin-top:6px">⚠ ${esc(hostAl[0].title.replace(c.name + ': ', '').replace(c.name + ' / ', ''))}${hostAl.length > 1 ? ' (+' + (hostAl.length - 1) + ')' : ''}</div>` : '';
  const pcLine = pcProbs.length ? `<div class="hrow pcprob"><span class="ic">💻</span><span class="nm" style="color:var(--warn)">есть проблема с PC${pcProbs.length > 1 ? ' — ' + pcProbs.length : ''}</span><span class="small muted pcarr">наведите — где и что ▾</span><div class="pcdrop">${pcProbs.map(p => `<div class="pcrow go" data-go="${esc(p.href)}"><span class="nm"><b>${esc(p.name)}</b></span><span class="small muted">${esc(p.text)}</span></div>`).join('')}</div></div>` : '';
  const body = main.map(hostRow).join('') + probs.map(hostRow).join('') + badAgents.map(agentRow).join('') + pcLine;
  return `<div class="ccard ${s}" data-id="${c.id}" title="Открыть: все узлы и сведения клиента">
    <div class="head"><span class="dot ${stDot(s)}"></span><b>${esc(c.name)}</b>${pr}${paused}<span class="grow"></span>
      ${c.phone ? `<span class="small muted copy" data-copy="${esc(c.phone)}" title="Скопировать телефон">📞 ${esc(c.phone)}</span>` : ''}</div>
    ${body || summary ? body + summary : '<div class="small muted">Нет узлов для мониторинга</div>'}${alertLine}
  </div>`;
}


// ---------------------------------------------------------------- расследование трафика
// Расследование аномального трафика: бэкапы это или вирусы. Схема движения
// (источник → внутренние узлы и пиры Zentrix CSL → внешние IP), адреса
// «ip:port ×n» из последнего отчёта агента, кнопки «✅ Это бэкапи» (фильтр
// уведомлений) и «🤖 Google AI» (рекомендации из Chrome — прямо сюда).
// Состояние одно на окно (модальное) и на вкладку «Трафик»: кнопка
// «🔍 Расследовать» открывает модальное окно сразу — искать вкладку не нужно.
let trState = null;   // {cid, c, v}
let trAITimer = null; // опрос ответа Google AI для открытого окна
const trCompact = () => !!document.querySelector('#modal:not(.hidden) .tr-box');
const trBoxVisible = () => Array.prototype.some.call(document.querySelectorAll('.tr-box'), b => b.offsetParent !== null);
// Автоокно расследования (1.0.142): новая сетевая тревога → окно открывается
// само. Не открываем, если вкладка неактивна (откроем, когда вернётесь), окно
// уже занято или вводят текст; настройка noInvestAuto выключает.
const trAutoSeen = new Set();
let trAutoInit = false;
function trafficAutoInvestigate() {
  if (!S.st || (S.st.settings && S.st.settings.noInvestAuto)) return;
  const list = (S.st.alerts || []).filter(a => a.active && a.clientId &&
    (((a.key || '').includes('anomaly:net')) || ((a.key || '').includes('anom:snmp')) ||
     /трафик|сетевая активность/i.test(a.title || '')));
  if (!trAutoInit) { // первая загрузка — базовая линия, старые тревоги не открываем
    list.forEach(a => trAutoSeen.add(a.id));
    trAutoInit = true;
    return;
  }
  const fresh = list.filter(a => !trAutoSeen.has(a.id));
  if (!fresh.length) return;
  if (!document.hasFocus()) return; // seen не ставим — откроем при возврате
  fresh.forEach(a => trAutoSeen.add(a.id));
  if (!$('#modal').classList.contains('hidden') || trBoxVisible()) return; // не затираем чужое окно
  const ae = document.activeElement;
  if (ae && (ae.tagName === 'INPUT' || ae.tagName === 'TEXTAREA' || ae.tagName === 'SELECT' || ae.isContentEditable)) return;
  fresh.sort((x, y) => String(y.since || '').localeCompare(String(x.since || '')));
  investOpen(fresh[0].clientId, true, fresh[0].id);
}
function trRender() {
  if (!trState) return;
  const boxes = $$('.tr-box').filter(b => b.offsetParent !== null);
  if (!boxes.length) return;
  // каждое окно рисует своё: в модалке — компактная схема одного хоста,
  // на вкладке — чекбоксы «что мониторить» и схемы отмеченных (1.0.160)
  boxes.forEach(b => setHTML(b, trafficHTML(trState.v, trState.c, !!b.closest('#modal'))));
  bindTraffic(trState.c, trState.v);
  trRenderActions(trState.cid, trState.aid);
  // страны и репутация внешних адресов всех схем — дозаполняются и
  // перерисовывают (кэш общий, грузим по каждому хосту клиента)
  trAllReports().forEach(x => { trGeoFill(x); trRepFill(x); });
}

function trAIText(v, only) {
  const parts = ['Аномальная сетевая активность на сервере Windows: исходящий трафик ' + (v.outMbps || 0) + ' Мбит/с.'];
  // адреса процесса: исходящие + входящие (входящие помечаем явно)
  const allAddrs = p => (p.addrs || []).map(a => ({ a, in: false })).concat((p.inAddrs || []).map(a => ({ a, in: true })));
  let procs = v.procs || [];
  if (only && only.ip) procs = procs.filter(p => allAddrs(p).some(x => x.a.ip === only.ip));
  procs.slice(0, 6).forEach(p => {
    let s = 'Процесс ' + p.name + (p.path ? ' (' + p.path + ')' : '') + ': соединений ' + (p.conns || 0) + ', внешних адресов ' + (p.remoteIps || 0);
    if (p.ports && p.ports.length) s += ', порты ' + p.ports.join(',');
    const lst = allAddrs(p);
    if (lst.length) s += '. Адреса: ' + lst.slice(0, 6).map(x => x.a.raw + (x.in ? ' (входящий)' : '')).join('; ');
    if (p.userDir) s += '. МЕТКА: процесс из пользовательской папки';
    if (p.new) s += '. МЕТКА: процесс появился менее суток назад';
    parts.push(s);
  });
  parts.push('Это бэкапы (резервное копирование, репликация) или вредоносная активность? Если бэкап — какой процесс и адреса нормальны. Если вирус — как найти источник и устранить.');
  return parts.join('\n').slice(0, 3800);
}
// Страны внешних адресов схемы (1.0.143): сервер спрашивает провайдера
// (ipwho.is) и кэширует; здесь — общий кэш для всех рендеров. Пустая строка =
// неизвестно или локальный адрес, повторно не спрашиваем.
const trGeo = {};
const trGeoPending = new Set();
const geoOf = ip => (trGeo[ip] && trGeo[ip].country) || '';
function trGeoFill(v) {
  if (!v) return;
  const ips = new Set();
  (v.procs || []).forEach(p => (p.addrs || []).forEach(a => { if (a.ext && a.ip) ips.add(a.ip); }));
  ips.forEach(ip => {
    if (ip in trGeo || trGeoPending.has(ip)) return;
    trGeoPending.add(ip);
    api('GET', 'geo?ip=' + encodeURIComponent(ip))
      .then(g => { trGeo[ip] = { country: (g && g.country) || '', cc: (g && g.cc) || '' }; })
      .catch(() => { trGeo[ip] = { country: '', cc: '' }; })
      .finally(() => { trGeoPending.delete(ip); trRender(); });
  });
}
// Репутация внешних адресов (1.0.161): сервер спрашивает AlienVault OTX
// (без ключа) и кэширует — насколько адрес известен как атакующий (сканы,
// ботнеты, малварь-списки). {count, names, bad, unknown} либо undefined —
// ещё не спрашивали; локальные адреса не запрашиваем.
const trRep = {};
const trRepPending = new Set();
const repOf = ip => trRep[ip];
// все схемы клиента — для стран и репутации (кэш общий на окно)
function trAllReports() {
  const v = trState && trState.v;
  if (!v) return [];
  return (v.hosts && v.hosts.length) ? v.hosts : [v];
}
function trRepFill(v) {
  if (!v) return;
  const ips = new Set();
  (v.procs || []).forEach(p => (p.addrs || []).forEach(a => { if (a.ext && a.ip) ips.add(a.ip); }));
  ips.forEach(ip => {
    if (ip in trRep || trRepPending.has(ip)) return;
    trRepPending.add(ip);
    api('GET', 'reputation?ip=' + encodeURIComponent(ip))
      .then(g => { trRep[ip] = { count: (g && g.count) || 0, names: (g && g.names) || [], bad: !!(g && g.bad), unknown: !!(g && g.unknown) }; })
      .catch(() => { trRep[ip] = { count: 0, names: [], bad: false, unknown: true }; })
      .finally(() => { trRepPending.delete(ip); trRender(); });
  });
}
// строка репутации в карточке выбранного внешнего адреса
function trRepLine(ip) {
  const rp = repOf(ip);
  if (!rp) return '<div class="small muted" style="margin-top:4px">Репутация: проверяется…</div>';
  if (rp.unknown) return '<div class="small muted" style="margin-top:4px">Репутация: данные недоступны (AlienVault OTX не ответил)</div>';
  if (rp.bad) return `<div class="small" style="margin-top:4px;color:var(--err)">⚠ Репутация: упоминается в ${rp.count} угрозах (AlienVault OTX)${rp.names && rp.names.length ? ' — ' + esc(rp.names.join('; ')) : ''}</div>`;
  return `<div class="small muted" style="margin-top:4px">✓ Репутация чистая: нет упоминаний в угрозных списках (OTX)</div>`;
}
// nfmt — Мбит/с с двумя значащими цифрами: до 10 — «7.51», до 100 — «23.6»,
// дальше — целое. Общий для схемы и списка «что мониторить».
const nfmt = x => x >= 10 ? (x >= 100 ? Math.round(x) : x.toFixed(1)) : x.toFixed(2);
// Чекбоксы «что мониторить» (1.0.160): серверы — всегда в списке (по
// умолчанию включены, пока есть данные), компьютеры — только при заражении
// или высоком трафике. Выбор запоминается на клиенте в localStorage.
const trMonKey = cid => 'nm-trmon:' + cid;
function trMonSaved(cid) {
  try { const s = localStorage.getItem(trMonKey(cid)); return s ? JSON.parse(s) : null; } catch (e) { return null; }
}
function trIsPC(h) {
  const a = (S.st?.agents || []).find(x => x.id === h.agentId);
  return !!(a && a.pc);
}
// trHostFlags: заражение (активная тревога об угрозе), высокий трафик
// (аномалия сети либо исходящий поток вдвое выше семидневной нормы),
// прочие аномалии — бейджи в списке и основание показать компьютер.
function trHostFlags(h) {
  const al = (S.st?.alerts || []).filter(a => a.active && a.agentId === h.agentId);
  const threat = al.some(a => (a.key || '').includes('threat:'));
  const net = al.some(a => (a.key || '').includes('anomaly:net'));
  const anom = !net && al.some(a => (a.key || '').includes('anomaly:'));
  // тайминг аномалии — когда она началась: бейдж в списке «что мониторить»
  // связывает хост с тревогой и журналом по времени
  const an = al.filter(a => (a.key || '').includes('anomaly:') && a.since && !String(a.since).startsWith('0001'));
  const since = an.length ? an.map(a => String(a.since)).sort()[0] : '';
  const hist = h.hist || [];
  const avg = hist.length ? hist.reduce((s, x) => s + x.v, 0) / hist.length : 0;
  const high = net || (avg > 0 && (h.outMbps || 0) >= Math.max(1, avg * 2));
  return { threat, high, anom, since };
}
function trMonOn(cid, h) {
  const saved = trMonSaved(cid);
  if (saved) return saved.includes(h.agentId);
  const f = trHostFlags(h);
  if (f.threat || f.high || f.anom) return true; // беда — показываем всегда
  if (trIsPC(h)) return false;
  return !!h.at && !String(h.at).startsWith('0001'); // сервер с данными — включён
}
function trPickerHTML(c, all) {
  const items = all.map(h => ({ h, f: trHostFlags(h) }))
    .filter(x => !trIsPC(x.h) || x.f.threat || x.f.high || x.f.anom)
    .sort((x, y) => {
      const fx = x.f.threat ? 2 : (x.f.high || x.f.anom) ? 1 : 0;
      const fy = y.f.threat ? 2 : (y.f.high || y.f.anom) ? 1 : 0;
      if (fx !== fy) return fy - fx;
      if (!!x.h.online !== !!y.h.online) return x.h.online ? -1 : 1;
      return String(x.h.hostname || '').localeCompare(String(y.h.hostname || ''));
    });
  if (items.length < 2) return ''; // выбирать не из чего — список не показываем
  const rows = items.map(({ h, f }) => {
    const fresh = h.at && !String(h.at).startsWith('0001');
    return `<label class="tr-mon"><input type="checkbox" data-tr-mon="${esc(h.agentId)}" ${trMonOn(c.id, h) ? 'checked' : ''}>
      <span class="tr-mon-n">${esc(h.hostname || h.agentId)}</span>
      ${h.online ? '' : '<span class="badge">не на связи</span>'}
      ${f.threat ? '<span class="badge err" title="Активная тревога об угрозе">🔴 заражение</span>' : ''}
      ${f.high ? `<span class="badge warn" title="Аномальный исходящий трафик${f.since ? ' — тревога с ' + esc(fmtTime(f.since)) : ''}">⚡ высокий трафик${f.since ? ' с ' + esc(fmtTime(f.since)) : ''}</span>` : ''}
      ${f.anom ? `<span class="badge warn" title="Активная аномалия${f.since ? ' — с ' + esc(fmtTime(f.since)) : ''}">⚡ аномалия${f.since ? ' с ' + esc(fmtTime(f.since)) : ''}</span>` : ''}
      <span class="small muted">${fresh ? nfmt(h.outMbps || 0) + ' Мбит/с' : 'нет данных'}</span></label>`;
  }).join('');
  return `<div class="card"><div class="row" style="align-items:center;gap:8px"><h2 style="margin:0">Что мониторить</h2><span class="small muted">отметьте компьютеры — их схемы трафика будут ниже</span></div>
    <div class="tr-mon-list">${rows}</div>
    <div class="small muted">Серверы включены по умолчанию. Компьютеры появляются в списке при заражении или высоком трафике.</div></div>`;
}
function trafficHTML(v, c, compact, dash) {
  // Все агенты клиента (1.0.160): на вкладке «Трафик» — чекбоксы и схемы
  // отмеченных; модальное окно расследования и плитка «Обзора» (compact /
  // dash) показывают один хост, как раньше.
  const all = (v && v.hosts) || [];
  if (!compact && !dash && all.length > 1) {
    const picker = trPickerHTML(c, all);
    const shown = all.filter(h => trMonOn(c.id, h));
    const schemes = shown.length
      ? shown.map(h => trSchemeHTML(h, c, false, false, h.hostname)).join('')
      : `<div class="card"><div class="muted">Ни один компьютер не отмечен — поставьте галочку выше.</div></div>`;
    return picker + schemes;
  }
  return trSchemeHTML(v, c, compact, dash);
}
function trSchemeHTML(v, c, compact, dash, hname) {
  const ref = 'traffic:' + c.id;
  const head = compact ? '' : `<h2>Трафик: ${esc(c.name)}${hname ? ' · ' + esc(hname) : ''}</h2>`;
  const wrap = sub => `<div class="card">${head}${sub}</div>`;
  if (!v || !v.agentId) return wrap(`<div class="muted">Нет данных о трафике: сведения о процессах и соединениях присылает агент 1.0.33+ (первые данные через 5–10 минут после установки).</div>`);
  if ((!v.at || String(v.at).startsWith('0001')) && !(v.procs || []).length) return wrap(`<div class="muted">Нет свежего отчёта о поведении с этого компьютера: отчёт о процессах и соединениях присылает агент 1.0.33+ (первые данные через 5–10 минут после установки).</div>`);
  const procs = v.procs || [];
  // узлы схемы: адрес → суммарные соединения, процессы, метки; входящие
  // (in) — кто обращался К процессу: серверы-приёмники без них не видны
  const byIP = {};
  const fold = (p, ad, inbound) => {
    let n = byIP[ad.ip];
    if (!n) n = byIP[ad.ip] = { ip: ad.ip, ext: !!ad.ext, peer: ad.peer || '', hits: 0, procs: [], raws: [], danger: false, in: false, out: false };
    if (inbound) n.in = true; else n.out = true;
    n.hits += ad.hits || 1;
    if (ad.peer && !n.peer) n.peer = ad.peer;
    if (p.userDir) n.danger = true;
    if (!n.procs.includes(p.name)) n.procs.push(p.name);
    if (!n.raws.includes(ad.raw)) n.raws.push(ad.raw);
  };
  procs.forEach(p => {
    (p.addrs || []).forEach(ad => fold(p, ad, false));
    (p.inAddrs || []).forEach(ad => fold(p, ad, true));
  });
  let nodes = Object.values(byIP).sort((a, b) => b.hits - a.hits);
  const rest = Math.max(0, nodes.length - 16);
  nodes = nodes.slice(0, 16);
  const selIP = views.client.trSel || '';
  const sel = nodes.find(n => n.ip === selIP) || null;
  const col = n => (n.danger || (repOf(n.ip) && repOf(n.ip).bad)) ? '#e5484d' : n.peer ? '#2fa84f' : (n.in && !n.out) ? '#a66dd4' : n.ext ? '#2f8fff' : '#8a93a3';
  const avg = (v.hist || []).length ? (v.hist.reduce((s, h) => s + h.v, 0) / v.hist.length) : 0;
  const meta = `<div class="small muted" style="margin-top:6px">${v.at && !String(v.at).startsWith('0001') ? fmtTime(v.at) : 'нет свежего отчёта'}${v.fresh ? '' : ' — <b style="color:var(--warn)">данные старые</b>'} · наружу <b>${nfmt(v.outMbps || 0)} Мбит/с</b>${avg ? `, обычно ~${nfmt(avg)} Мбит/с (7 дней)` : ''} · внешних адресов: ${nodes.filter(n => n.ext).length} · локальных: ${nodes.filter(n => !n.ext).length}${nodes.filter(n => n.in && !n.out).length ? ` · входящих: ${nodes.filter(n => n.in && !n.out).length}` : ''}</div>`;
  // схема SVG: источник слева, локальные узлы и пиры — в середине, внешние — справа
  let svg = '';
  if (nodes.length) {
    const W = Math.max(560, Math.min(980, (($('#cl-live') && $('#cl-live').clientWidth) || 700) - 34));
    const rowH = 30, top = 34;
    const H = Math.max(180, nodes.length * rowH + top + 10);
    const xInt = Math.round(W * 0.42), xExt = Math.round(W * 0.64);
    const maxHits = Math.max(1, ...nodes.map(n => n.hits));
    const sx = 60, sy = Math.round(H / 2);
    let yy = top;
    const placed = [];
    nodes.filter(n => !n.ext).forEach(n => { placed.push(Object.assign({}, n, { x: xInt, y: yy })); yy += rowH; });
    nodes.filter(n => n.ext).forEach(n => { placed.push(Object.assign({}, n, { x: xExt, y: yy })); yy += rowH; });
    const edge = n => {
      const w = (1.5 + 6 * Math.sqrt(n.hits / maxHits)).toFixed(1);
      return `<line x1="${sx}" y1="${sy}" x2="${n.x}" y2="${n.y}" stroke="${col(n)}" stroke-opacity=".5" stroke-width="${w}"><title>${esc(n.ip + ': ' + n.hits + ' соед. — ' + n.procs.join(', '))}</title></line>`;
    };
    const lbl = n => {
      const g = n.ext ? geoOf(n.ip) : '';
      const rp = repOf(n.ip);
      let t = (n.in && !n.out ? '← ' : '') + n.ip + (g ? ' · ' + g : '') + (n.peer ? ' ⇄ ' + n.peer : '') + (rp && rp.bad ? ' ⚠' : '') + ' ×' + n.hits;
      if (t.length > 34) t = t.slice(0, 33) + '…';
      return t;
    };
    svg = `<svg width="${W}" height="${H}" style="display:block;max-width:100%">
      <text x="4" y="16" font-size="12" font-weight="bold">⛁ ${esc(v.hostname || 'сервер')}</text>
      ${placed.map(edge).join('')}
      <circle cx="${sx}" cy="${sy}" r="9" fill="#111"/>
      ${placed.map(n => {
        const t = lbl(n);
        const w = Math.min(250, Math.round(t.length * 6.9) + 14);
        const px = Math.max(4, Math.min(n.x + 8, W - w - 2)); // не вылезать за край схемы
        const rp = n.ext ? repOf(n.ip) : null;
        const repT = !rp ? '' : rp.unknown ? ' · репутация неизвестна'
          : rp.bad ? ' · ⚠ известен как атакующий: упоминается в ' + rp.count + ' угрозах AlienVault OTX'
          : ' · репутация чистая (OTX)';
        return `<g class="tr-node" data-tr-node="${esc(n.ip)}" style="cursor:pointer">
        <title>${esc(n.ip + (n.peer ? ' — пир Zentrix CSL ' + n.peer : n.ext ? ' — внешний адрес' : ' — локальная сеть') + (n.in && !n.out ? ' — входящее соединение (к серверу обращались)' : '') + ': ' + n.hits + ' соед.; ' + n.procs.join(', ') + repT)}</title>
        <circle cx="${n.x}" cy="${n.y}" r="6" fill="${col(n)}" stroke="${sel && sel.ip === n.ip ? '#111' : '#fff'}" stroke-width="${sel && sel.ip === n.ip ? 2.5 : 1.5}"/>
        <rect x="${px}" y="${n.y - 8}" width="${w}" height="16" rx="4" fill="#0b0f14" fill-opacity=".85"/>
        <text x="${px + 6}" y="${n.y + 4}" font-size="12" fill="#e6edf3">${esc(t)}</text>
      </g>`;
      }).join('')}
    </svg>`;
  }
  const legend = nodes.length ? `<div class="small muted" style="margin-top:2px">🟢 пир Zentrix CSL (сервер↔сервер — обычно бэкап) · ⚪ локальная сеть · 🔵 внешний адрес · 🟣 входящий — к серверу обращались (без исходящих) · 🔴 процесс из пользовательской папки · ⚠ адрес известен как атакующий (AlienVault OTX) · толщина линии — число соединений${rest ? ` · и ещё ${rest} адресов (в таблице)` : ''}</div>` : '';
  const bar = sel ? `<div class="card" style="margin-top:8px;border-left:3px solid ${col(sel)}">
    <b>${esc(sel.ip)}</b> — ${sel.ext ? 'внешний адрес' + (geoOf(sel.ip) ? ` (${esc(geoOf(sel.ip))})` : '') : 'локальная сеть'}${sel.peer ? `, пир Zentrix CSL <b>${esc(sel.peer)}</b>` : ''} · ${sel.hits} соединений${sel.in && !sel.out ? ' (все входящие)' : ''} · процессы: ${esc(sel.procs.join(', '))}
    ${sel.ext ? trRepLine(sel.ip) : ''}
    <div class="row" style="margin-top:8px">
      <button class="btn sm" data-tr-backup="${esc(sel.ip)}" data-tr-what="${esc(sel.ip)}" title="Создать фильтр уведомлений: тревоги на этот адрес больше не появятся, активная тревога погаснет">✅ Это бэкапи — не сигналить</button>
      <button class="btn sm aichrome" data-aichrome="${esc(ref)}" data-aichrome-text="${esc(trAIText(v, sel))}" title="Отправить текст в Chrome (режим ИИ Google) — рекомендации появятся ниже">🤖 Google AI</button>
      <button class="btn sm" data-tr-clear>← Снять выбор</button>
    </div></div>` : '';
  const tbl = procs.length ? `<div class="tw" style="margin-top:8px"><table class="small"><tr><th>Процесс</th><th>Соединений</th><th>Внешних адресов</th><th>Порты</th><th>Адреса (← входящие)</th><th></th></tr>
    ${procs.map(p => `<tr><td class="mono" style="min-width:180px">${esc(p.name)}${p.path ? `<div class="muted" style="word-break:break-all">${esc(p.path)}</div>` : ''}${p.userDir ? ' <span style="color:var(--err)">⚠ из пользовательской папки</span>' : ''}${p.new ? ' <span class="muted">· новый</span>' : ''}</td>
      <td>${p.conns || 0}</td><td>${p.remoteIps || 0}</td><td class="mono">${(p.ports || []).join(', ') || '—'}</td>
      <td class="mono" style="min-width:150px;word-break:break-all">${(p.addrs || []).map(a => esc(a.raw) + (a.ext && geoOf(a.ip) ? ` <span class="muted">· ${esc(geoOf(a.ip))}</span>` : '') + (a.ext && repOf(a.ip) && repOf(a.ip).bad ? ` <span style="color:var(--err)" title="Известен как атакующий (AlienVault OTX)">⚠</span>` : '')).concat((p.inAddrs || []).map(a => '← ' + esc(a.raw) + (a.ext && geoOf(a.ip) ? ` <span class="muted">· ${esc(geoOf(a.ip))}</span>` : '') + (a.ext && repOf(a.ip) && repOf(a.ip).bad ? ` <span style="color:var(--err)" title="Известен как атакующий (AlienVault OTX)">⚠</span>` : ''))).join('<br>') || '—'}</td>
      <td><button class="btn sm" data-tr-backup="${esc(p.name)}" data-tr-what="${esc(p.name)}" title="Фильтр уведомлений: тревоги на этот процесс больше не появятся">✅ Бэкап</button></td></tr>`).join('')}
    </table></div>` : `<div class="small muted" style="margin-top:6px">Агент не присылает таблицу соединений (отчёт о поведении каждые 5 минут).</div>`;
  const noNodes = !nodes.length ? `<div class="small muted" style="margin-top:6px">В последнем отчёте нет адресов назначения.</div>` : '';
  return `<div class="card">${head}
    <div class="small muted">Расследование: бэкап это или вирусы. Щёлкните адрес на схеме — что делать дальше.</div>
    ${meta}
    ${svg}${legend}${noNodes}
    ${dash ? aiAnsHTML(ref) : `<div class="row" style="margin-top:8px">
      <button class="btn sm aichrome" data-aichrome="${esc(ref)}" data-aichrome-text="${esc(trAIText(v, null))}" title="Отправить текст о трафике в Chrome (режим ИИ Google) — рекомендации появятся ниже">🤖 Google AI — разобрать трафик</button>
      ${v.agentId ? `<button class="btn sm" data-tr-reload title="Перечитать последний отчёт агента">⟳ Обновить</button>` : ''}
    </div>
    ${aiAnsHTML(ref)}`}
    ${bar}
    ${tbl}
  </div>`;
}
function bindTraffic(c, v) {
  if (!v || !v.agentId) return;
  // чекбоксы «что мониторить»: запоминаем включённые и перерисовываем
  $$('.tr-box [data-tr-mon]').forEach(b => b.onchange = () => {
    const on = $$('.tr-box [data-tr-mon]').filter(x => x.checked).map(x => x.dataset.trMon);
    try { localStorage.setItem(trMonKey(trState.cid), JSON.stringify(on)); } catch (e) {}
    trRender();
    const nb = document.querySelector('.tr-box [data-tr-mon="' + CSS.escape(b.dataset.trMon) + '"]');
    if (nb) nb.focus(); // фокус на той же галочке — можно двигаться к следующей
  });
  $$('.tr-box [data-tr-node]').forEach(g => g.onclick = () => { views.client.trSel = views.client.trSel === g.dataset.trNode ? '' : g.dataset.trNode; trRender(); });
  $$('.tr-box [data-tr-clear]').forEach(b => b.onclick = () => { views.client.trSel = ''; trRender(); });
  $$('.tr-box [data-tr-reload]').forEach(b => b.onclick = () => views.client.loadTraffic(c));
  $$('.tr-box [data-tr-backup]').forEach(b => b.onclick = async e => { // ✅ это бэкапы
    e.stopPropagation();
    const match = b.dataset.trBackup, what = b.dataset.trWhat || match;
    const kind = /^[0-9a-f.:]+$/i.test(match) ? 'адрес' : 'процесс';
    const inModal = !!b.closest('#modal'); // confirmBox перезаписывает модалку — окно вернём
    const reopen = fresh => { if (inModal) investOpen(c.id, fresh); };
    if (!await confirmBox(`Считать «${what}» бэкапом? Тревоги на этот ${kind} больше не появятся. Фильтр можно удалить позже в «Безопасность → Фильтры».`, 'Это бэкапи')) { reopen(false); return; }
    act(() => api('POST', 'security/filters', { kind: 'anomaly', match, note: 'бэкап — отмечено при расследовании трафика', scope: 'client:' + c.id }), 'Отмечено как бэкап — больше не сигналить')
      .then(async () => { views.client.trSel = ''; await poll(); reopen(true); if (!inModal) trRender(); })
      .catch(err => { toast(err.message, 'err'); reopen(false); });
  });
  // рекомендации ИИ приходят из Chrome — перерисовываем окно, когда ответ появился
  const ref = 'traffic:' + c.id;
  if (trAITimer) { clearInterval(trAITimer); trAITimer = null; }
  if (!(S.st && S.st.ai && S.st.ai.answers && S.st.ai.answers[ref])) {
    trAITimer = setInterval(() => {
      const has = S.st && S.st.ai && S.st.ai.answers && S.st.ai.answers[ref];
      if (!has && !trBoxVisible()) { clearInterval(trAITimer); trAITimer = null; return; } // окно закрыли
      if (has) { clearInterval(trAITimer); trAITimer = null; trRender(); }
    }, 2500);
  }
}

// ---------------------------------------------------------------- журнал трафика (график)
// Отдельный журнал с графиком за день/неделю (вкладка «График трафика»,
// 1.0.166): линия исходящего трафика (Мбит/с) и внешних адресов (шт) по
// всем агентам клиента — точки GET traffic/chart; кружки сверху — события
// журнала «Трафик: …» за период; ниже — сам журнал списком.
function trChartSVG(d) {
  const pts = d.points || [];
  const W = 960, H = 250, L = 48, R = 46, T = 24, B = 26;
  if (!pts.length) {
    return `<div class="tc-empty muted small">Пока нет данных: график заполняется по мере отчётов агентов (история ведётся с установки сервера).</div>`;
  }
  const from = d.from * 1000, to = d.to * 1000;
  const x = t => L + (t - from) / Math.max(1, to - from) * (W - L - R);
  const nice = m => { if (m <= 0) return 1; const p = Math.pow(10, Math.floor(Math.log10(m))); const n = m / p; return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p; };
  const maxM = nice(Math.max(...pts.map(p => p.mbps)));
  const maxR = nice(Math.max(...pts.map(p => p.rips)));
  const yM = v => T + (1 - v / maxM) * (H - T - B);
  const yR = v => T + (1 - v / maxR) * (H - T - B);
  // линии ломаем на паузе длиннее 2.5 интервалов корзины (агент молчал)
  const step = (d.days === 7 ? 3600 : 300) * 2.5;
  const segs = [];
  pts.forEach((p, i) => {
    if (!i || p.t - pts[i - 1].t > step) segs.push([]);
    segs[segs.length - 1].push(p);
  });
  let lm = '', lr = '', ar = '';
  segs.forEach(sg => {
    const px = p => x(p.t * 1000).toFixed(1);
    if (sg.length === 1) { // один отчёт в сегменте — точка, не линия
      lm += `M${px(sg[0])},${yM(sg[0].mbps).toFixed(1)}l0.01,0`;
      lr += `M${px(sg[0])},${yR(sg[0].rips).toFixed(1)}l0.01,0`;
      return;
    }
    const line = sg.map((p, i) => `${i ? 'L' : 'M'}${px(p)},${yM(p.mbps).toFixed(1)}`).join('');
    lm += line;
    lr += sg.map((p, i) => `${i ? 'L' : 'M'}${px(p)},${yR(p.rips).toFixed(1)}`).join('');
    ar += line + `L${px(sg[sg.length - 1])},${H - B}L${px(sg[0])},${H - B}Z`;
  });
  // сетка + подписи осей: слева Мбит/с, справа шт
  let g = '';
  for (let i = 0; i <= 3; i++) {
    const y = T + i * (H - T - B) / 3;
    g += `<line x1="${L}" y1="${y}" x2="${W - R}" y2="${y}" stroke="var(--line)" stroke-width="1"/>`;
    g += `<text x="${L - 6}" y="${y + 3}" text-anchor="end" class="tc-ax">${(maxM * (1 - i / 3)).toFixed(maxM < 2 ? 1 : 0)}</text>`;
    g += `<text x="${W - R + 6}" y="${y + 3}" class="tc-ax">${(maxR * (1 - i / 3)).toFixed(0)}</text>`;
  }
  // ось времени: за сутки — каждые 3 часа, за неделю — по дням
  let xl = '';
  const pad2 = n => String(n).padStart(2, '0');
  if (d.days === 7) {
    const day = 86400000;
    for (let t = Math.ceil(from / day) * day; t <= to; t += day) {
      const dt = new Date(t);
      xl += `<text x="${x(t).toFixed(1)}" y="${H - 8}" text-anchor="middle" class="tc-ax">${pad2(dt.getDate())}.${pad2(dt.getMonth() + 1)}</text>`;
    }
  } else {
    const h3 = 10800000;
    for (let t = Math.ceil(from / h3) * h3; t <= to; t += h3) {
      const dt = new Date(t);
      xl += `<text x="${x(t).toFixed(1)}" y="${H - 8}" text-anchor="middle" class="tc-ax">${pad2(dt.getHours())}:00</text>`;
    }
  }
  // события журнала — кружки над графиком, наведение показывает запись
  const mk = (d.events || []).map(e => {
    const X = x(new Date(e.time).getTime());
    if (!(X >= L - 2 && X <= W - R + 2)) return '';
    const col = e.severity === 'critical' ? 'var(--err)' : e.severity === 'warning' ? 'var(--warn)' : 'var(--info)';
    const tip = esc(fmtTime(e.time) + ' — ' + e.title + (e.message ? ': ' + e.message : ''));
    return `<circle cx="${X.toFixed(1)}" cy="${T - 10}" r="4" fill="${col}"><title>${tip}</title></circle>`;
  }).join('');
  return `<svg class="tc-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="График исходящего трафика и внешних адресов">
    ${g}${xl}
    <path d="${ar}" fill="var(--accent)" opacity=".14"/>
    <path d="${lm}" fill="none" stroke="var(--accent)" stroke-width="2"/>
    <path d="${lr}" fill="none" stroke="var(--info)" stroke-width="1.6" stroke-dasharray="4 3"/>
    ${mk}
  </svg>`;
}
function trChartHTML(d, c) {
  const days = d.days === 7 ? 7 : 1;
  const evs = d.events || [];
  const chips = `<div class="chips">${[[1, 'За день'], [7, 'За неделю']].map(([v, t]) =>
    `<span class="chip${v === days ? ' active' : ''}" data-tcdays="${v}">${t}</span>`).join('')}</div>`;
  const rows = evs.map(e => `<div class="tc-row">
      <span class="sev ${e.severity === 'critical' ? 'critical' : e.severity === 'warning' ? 'warning' : 'info'}">${fmtTime(e.time)}</span>
      <div class="tc-msg"><b>${esc(e.title)}</b><div class="small muted">${esc(e.message || '')}</div></div>
    </div>`).join('');
  return `<div class="card">
    <div class="row" style="align-items:center;gap:10px;flex-wrap:wrap"><h2 style="margin:0">Журнал трафика</h2>${chips}<span class="grow"></span><button class="btn sm" data-tc-rep title="Интерактивный отчёт для детального анализа: поиск, сортировка по клику, фильтр важности — события журнала и точки графика за период">📄 Интерактивный отчёт</button><span class="small muted">${esc(c.name)}</span></div>
    <div class="small muted" style="margin-top:4px">Исходящий трафик и внешние адреса по всем серверам клиента; кружки сверху — события журнала за период (наведите — текст записи).</div>
    ${trChartSVG(d)}
    <div class="tc-legend small"><span class="tc-lg" style="background:var(--accent)"></span>исходящий, Мбит/с&nbsp;&nbsp;<span class="tc-lg" style="background:var(--info)"></span>внешние адреса, шт</div>
    <div class="row" style="margin-top:12px"><h3 style="margin:0">События за период: ${evs.length}</h3></div>
    ${rows ? `<div class="tc-list">${rows}</div>` : '<div class="muted small" style="margin-top:6px">Записей «Трафик: …» за период нет — они появляются, когда агент находит новые внешние адреса.</div>'}
  </div>`;
}
// Подробности записи журнала трафика (1.0.167): полный текст + провалиться
// в расследование трафика, на страницу сервера или проверить репутацию IP.
function trEventDetails(e, c) {
  const msg = e.message || '';
  const host = (msg.split(/[:←]/)[0] || '').trim();
  const ipM = msg.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
  const ip = ipM ? ipM[0] : '';
  const ag = (S.st?.agents || []).find(a => a.clientId === c.id && a.hostname && a.hostname.toLowerCase() === host.toLowerCase());
  const sev = e.severity === 'critical' ? 'critical' : e.severity === 'warning' ? 'warning' : 'info';
  modal(`<h2>📜 Подробности записи</h2>
    <div style="margin:8px 0"><span class="sev ${sev}">${fmtTime(e.time)}</span> <b>${esc(e.title)}</b></div>
    <div class="codebox" style="white-space:pre-wrap">${esc(msg)}</div>
    <div class="row" style="margin-top:12px;gap:6px;flex-wrap:wrap;justify-content:flex-end">
      <button class="btn sm" data-copy="${esc(e.title + ': ' + msg)}">📋 Копировать текст</button>
      ${ag ? `<button class="btn sm" data-ed="host">🖥 Открыть сервер</button>` : ''}
      ${ip ? `<button class="btn sm" data-ed="rep" data-ip="${esc(ip)}">🛡 Репутация</button>` : ''}
      <button class="btn sm primary" data-ed="invest">🔍 Расследование трафика</button>
      <button class="btn" data-ui="close">Закрыть</button>
    </div>`);
  $$('#modal [data-ed]').forEach(b => b.onclick = () => {
    const act = b.dataset.ed;
    if (act === 'host' && ag) { closeModal(); location.hash = '#/agent/' + ag.id; return; }
    if (act === 'invest') { investOpen(c.id, false, null); return; }
    if (act === 'rep') { trRepModal(b.dataset.ip); return; }
  });
}
// Репутация внешнего адреса: живая проверка AlienVault OTX (1.0.167)
function trRepModal(ip) {
  modal(`<h2>🛡 Репутация ${esc(ip)}</h2><div id="rep-body" class="muted">Проверяем AlienVault OTX…</div>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Закрыть</button></div>`);
  api('GET', 'reputation?ip=' + encodeURIComponent(ip))
    .then(rp => {
      const box = $('#rep-body'); if (!box) return;
      if (!rp || rp.unknown) { box.className = 'muted'; box.textContent = 'Данные недоступны (AlienVault OTX не ответил)'; return; }
      if (rp.bad) {
        box.className = '';
        box.innerHTML = `<span style="color:var(--err)">⚠ Упоминается в ${rp.count} угрозах (AlienVault OTX)</span>${rp.names && rp.names.length ? `<div class="small">${esc(rp.names.join('; '))}</div>` : ''}`;
        return;
      }
      box.className = 'muted';
      box.textContent = '✓ Чистая репутация: нет упоминаний в угрозных списках (OTX)';
    })
    .catch(err => { const box = $('#rep-body'); if (box) { box.className = ''; box.textContent = err.message; } });
}

// tplPickModal / tplSaveModal — шаблоны клиентов (templates.go, 1.0.255):
// «Шаблон» в редакторе нового клиента заполняет форму (узлы без адресов
// и паролей, службы, «что мониторить», окна обслуживания, правила копий
// без учётных данных консоли); «💾 Как шаблон» у существующего клиента
// создаёт шаблон из сохранённых данных.
async function tplPickModal() {
  let tpls = [];
  try { tpls = (await api('GET', 'clienttpls')).tpls || []; } catch (e) { toast(e.message, 'err'); return; }
  if (!tpls.length) {
    modal(`<h2>Шаблоны</h2><div class="small muted" style="margin-top:8px">Шаблонов пока нет. Откройте готовый клиента → «💾 Как шаблон» — и новые однотипные клиенты будут заводиться одним выбором.</div><div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Закрыть</button></div>`);
    return;
  }
  modal(`<h2>Шаблон нового клиента</h2><div class="small muted" style="margin-top:6px">Форма заполнится узлами, службами, «что мониторить», окнами обслуживания и правилами копий. Адреса и пароли впишете сами — в шаблоне их нет.</div>
    <div style="margin-top:10px">${tpls.map(t => `<div class="hrow go" data-tpl="${esc(t.id)}" style="padding:8px"><div><b>${esc(t.name)}</b><div class="small muted">создан ${new Date(t.created).toLocaleDateString('ru-RU')} <button class="btn sm" data-tpl-del="${esc(t.id)}" title="Удалить шаблон">🗑</button></div></div></div>`).join('')}</div>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Отмена</button></div>`);
  $$('#modal-body [data-tpl]').forEach(r => r.onclick = async e => {
    if (e.target.closest('[data-tpl-del]')) return;
    const t = tpls.find(x => x.id === r.dataset.tpl);
    if (!t) return;
    closeModal();
    views.edit.tplPending = t.data || t;
    views.edit.tplApplied = t.name;
    S.gen++;
    await views.edit.mount('');
  });
  $$('#modal-body [data-tpl-del]').forEach(b => b.onclick = async () => {
    if (!await confirmBox('Удалить шаблон? Клиенты, созданные из него, не затрагиваются.')) return;
    try { await api('DELETE', 'clienttpls/' + b.dataset.tplDel); toast('Шаблон удалён', 'ok'); } catch (e) { toast(e.message, 'err'); return; }
    closeModal();
    tplPickModal();
  });
}
function tplSaveModal(clientId) {
  modal(`<h2>💾 Шаблон из клиента</h2><div class="small muted" style="margin-top:6px">В шаблон уходят узлы (без адресов и паролей), службы, «что мониторить», окна обслуживания и правила копий (без учётных данных консоли Vinchin). Контакты, секреты, сроки и журнал работ не переносятся.</div>
    <label class="f" style="margin-top:10px"><span>Название шаблона</span><input id="tpl-name" value="Типовой клиент"></label>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="tpl-save">💾 Сохранить шаблон</button></div>`);
  $('#tpl-save').onclick = async () => {
    const name = $('#tpl-name').value.trim();
    if (!name) { toast('Укажите название шаблона', 'err'); return; }
    try { await api('POST', 'clienttpls', { name, clientId }); } catch (e) { toast(e.message, 'err'); return; }
    closeModal();
    toast('Шаблон «' + name + '» сохранён — «Шаблон» в редакторе нового клиента', 'ok');
  };
}

// clientReportDownload — «⬇ Выгрузить» на карточке клиента (1.0.255):
// HTML-отчёт — снимок состояния клиента на текущий момент (контакты/SLA,
// узлы с состоянием и ошибками, серверы с агентом, активные тревоги).
// Открывается в браузере и печатается в PDF; никуда не отправляется.
function clientReportDownload(c, d) {
  const escd = esc;
  const kinds = k => (KINDS[k] || KINDS.other)[1];
  const sev = s => s === 'critical' ? 'crit' : 'warn';
  const pct = v => v ? Math.round(v) + '%' : '—';
  const now = new Date();
  const hosts = (d?.hosts || []);
  const agents = (d?.agents || []);
  const alerts = (S.st?.alerts || []).filter(a => a.active && a.clientId === c.id);
  alerts.sort((x, y) => (x.severity === 'critical' ? 0 : 1) - (y.severity === 'critical' ? 0 : 1));
  const tbl = (head, rows) => rows.length ? `<table><tr>${head.map(h => `<th>${escd(h)}</th>`).join('')}</tr>${rows.map(rw => `<tr>${rw.map(x => `<td>${x}</td>`).join('')}</tr>`).join('')}</table>` : `<div class="mut">—</div>`;
  const stCls = s => s === 'down' ? 'crit' : s === 'up' ? 'ok' : 'mut';
  const contacts = (c.contacts || []).filter(x => x.name || x.phone || x.email)
    .map(x => [escd(x.name || ''), escd([x.phone, x.email].filter(Boolean).join(' · ')), escd(x.role || '')]).filter(r => r[0] || r[1]);
  const html = `<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Отчёт: ${escd(c.name)}</title><style>
body{font:14px/1.45 Segoe UI,Arial,sans-serif;color:#111;margin:24px;max-width:1000px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:22px 0 8px;border-bottom:2px solid #ddd;padding-bottom:4px}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #ccc;padding:5px 8px;text-align:left;vertical-align:top}th{background:#f2f4f7}
.kv{display:grid;grid-template-columns:200px 1fr;gap:3px 12px;margin:8px 0}.kv div:nth-child(odd){color:#555}
.mut{color:#777}.ok{color:#0a7d32;font-weight:600}.warn{color:#a05a00;font-weight:600}.crit{color:#c62828;font-weight:600}
.hd{color:#555;font-size:13px;margin-bottom:14px}.ft{color:#777;font-size:12px;margin-top:26px;border-top:1px solid #ddd;padding-top:8px}
@media print{body{margin:10mm}}
</style></head><body>
${docParties(c.id, '', false)}
<h1>Отчёт по клиенту: ${escd(c.name)}</h1>
<div class="hd">Составлен ${escd(now.toLocaleString('ru-RU'))} · панель Zentrix CSL · снимок текущего состояния</div>
<div class="kv">
<div>Юр. лицо</div><div>${escd(c.legalName || '—')}</div>
<div>Адрес</div><div>${escd(c.address || '—')}</div>
<div>Режим работы</div><div>${escd(c.workHours || '—')}</div>
<div>Договор / SLA</div><div>${escd([c.contract, c.sla].filter(Boolean).join(' · ') || '—')}</div>
${c.isp ? `<div>Интернет-провайдер</div><div>${escd(c.isp)}${c.ispPhone ? ' · ' + escd(c.ispPhone) : ''}</div>` : ''}
${c.externalIp ? `<div>Внешний IP</div><div>${escd(c.externalIp)}</div>` : ''}
${c.remoteAccess ? `<div>Удалённый доступ</div><div>${escd(c.remoteAccess)}</div>` : ''}
</div>
${contacts.length ? '<h2>Контакты</h2>' + tbl(['Кто', 'Связь', 'Роль'], contacts) : ''}
<h2>Узлы мониторинга (${hosts.length})</h2>
${tbl(['Узел', 'Тип', 'Адрес', 'Состояние', 'Задержка', 'Доступность 180 проверок'], hosts.map(h => {
    const st = h.status || {};
    return [escd(h.name || ''), kinds(h.kind), escd(h.address || ''),
      `<span class="${stCls(st.state)}">${escd(STATE[st.state] || st.state || '—')}</span>${st.lastError ? `<div class="crit">${escd(st.lastError)}</div>` : ''}`,
      st.state === 'up' && st.latencyMs ? Math.round(st.latencyMs) + ' мс' : '—',
      st.uptime != null ? Math.round(st.uptime) + '%' : '—'];
  }))}
<h2>Серверы с агентом (${agents.length})</h2>
${tbl(['Сервер', 'ОС', 'Версия агента', 'ЦП / ОЗУ', 'Диск', 'На связи'], agents.map(a => [
    escd(a.hostname || ''), escd(a.os || ''), a.version ? 'v' + escd(a.version) : '—',
    `${pct(a.cpu)} / ${pct(a.mem)}`,
    a.diskMin ? `${escd(a.diskMin)} ${pct(a.diskMinPct)}` : '—',
    `<span class="${a.online ? 'ok' : 'crit'}">${a.online ? 'онлайн' : 'нет связи с ' + escd(fmtTime(a.lastSeen))}</span>`]))
  }
<h2>Активные тревоги (${alerts.length})</h2>
${alerts.length ? tbl(['Важность', 'Тревога', 'С'], alerts.map(al => [`<span class="${sev(al.severity)}">${al.severity === 'critical' ? 'критическая' : 'предупреждение'}</span>`, escd(al.title || ''), escd(fmtTime(al.since))])) : '<div class="ok">Нет.</div>'}
<div class="ft">Отчёт составлен панелью Zentrix CSL по данным мониторинга. Состояние узлов — на момент составления отчёта; история и журналы — в панели. Файл отчёта никуда не отправляется.</div>
${docFoot(false)}
</body></html>`;
  const blob = new Blob(['\ufeff', html], { type: 'text/html;charset=utf-8' });
  const u = URL.createObjectURL(blob);
  const dl = document.createElement('a');
  dl.href = u;
  dl.download = 'otchet-' + String(c.name || 'client').replace(/[^\wа-яА-Я.-]+/g, '_') + '-' + now.toISOString().slice(0, 10) + '.html';
  document.body.appendChild(dl);
  dl.click();
  dl.remove();
  setTimeout(() => URL.revokeObjectURL(u), 5000);
  toast('Отчёт составлен и выгружен — откройте файл в браузере (печать → PDF, если нужен PDF)', 'ok');
}

views.client = {
  tab: 'main',
  worksMonth: '',
  // «График трафика»: период журнала (1 = сутки, 7 = неделя), запоминается
  trDays: localStorage.getItem('nm-tr-days') === '7' ? 7 : 1,
  tcData: null, // последний ответ traffic/chart {cid, days, …}
  async mount(id) {
    this.id = id;
    setView('<div class="muted">Загрузка…</div>');
    await this.refresh(true);
    if (this.focusHost && this.d && S.view === 'client' && this.id === id) {
      const hid = this.focusHost;
      this.focusHost = '';
      history.replaceState(null, '', '#/client/' + id); // the same link works again
      this.focus(hid);
    }
  },
  // focus: scrolls to the host, highlights it and opens its window (a click on
  // a problem of this host leads here).
  focus(hid) {
    const h = (this.d?.hosts || []).find(x => x.id === hid);
    if (!h) { toast('Узел не найден — возможно, он удалён', 'err'); return; }
    if (this.tab !== 'main') { this.tab = 'main'; this.renderLive(); }
    const el = $(`#cl-live [data-host="${CSS.escape(hid)}"]`);
    if (el) { el.scrollIntoView({ block: 'center' }); el.classList.add('flash'); setTimeout(() => el.classList.remove('flash'), 2600); }
    hostInfo(h);
  },
  async refresh(full) {
    let d;
    const g = S.gen;
    try { d = await api('GET', 'clients/' + this.id); } catch (e) { if (g !== S.gen) return; setView(`<div class="empty">${esc(e.message)}<br><br><button class="btn" id="retry-view">⟳ Повторить</button> &nbsp; <a href="#/">← К обзору</a></div>`); const rb = $('#retry-view'); if (rb) rb.onclick = () => this.refresh(true); return; }
    if (g !== S.gen) return;
    this.d = d;
    if (full || !$('#cl-live')) this.renderFull();
    else this.renderLive();
  },
  renderFull() {
    if (!this.onResize) {
      let t, w = 0;
      this.onResize = () => { clearTimeout(t); t = setTimeout(() => { const box = $('#cl-live'); if (box && this.tab === 'map' && this.d && box.clientWidth !== w) { w = box.clientWidth; this.renderLive(); } }, 150); };
      window.addEventListener('resize', this.onResize);
    }
    const { client: c } = this.d;
    const contacts = (c.contacts || []).filter(x => x.name || x.phone || x.email).map(x => `
      <div style="margin-bottom:8px"><b>${esc(x.name || '—')}</b> <span class="muted small">${esc(x.role || '')}</span><br>
      ${x.phone ? `<a href="tel:${esc(x.phone.replace(/[^+\d]/g, ''))}">📞 ${esc(x.phone)}</a> <span class="copy small" data-copy="${esc(x.phone)}">копировать</span><br>` : ''}
      ${x.email ? `<a href="mailto:${esc(x.email)}">✉ ${esc(x.email)}</a><br>` : ''}
      ${x.telegram ? `<span>✈ ${esc(x.telegram)}</span>` : ''}</div>`).join('') || '<span class="muted">Контакты не указаны</span>';
    const kv = (k, v, cp) => v ? `<div>${k}</div><div>${cp ? `<span class="copy" data-copy="${esc(v)}">${esc(v)}</span>` : `<span class="pre">${esc(v)}</span>`}</div>` : '';
    const info = kv('Юр. лицо', c.legalName) + kv('Адрес', c.address, true) + kv('Режим работы', c.workHours) + kv('Договор', c.contract) + kv('SLA', c.sla) +
      kv('Внешний IP', c.externalIp, true) + kv('Провайдер', c.isp) + kv('Тел. провайдера', c.ispPhone, true) + kv('Договор с пров.', c.ispContract, true) + kv('Теги', c.tags);
    const hasContacts = (c.contacts || []).some(x => x.name || x.phone || x.email);
    const top = [
      c.instructions ? `<div class="card cl-instr"><h2>⚡ Что делать при сбое</h2><div class="instr">${esc(c.instructions)}</div></div>` : '',
      hasContacts ? `<div class="card"><h2>Контакты</h2>${contacts}</div>` : '',
      info ? `<div class="card"><h2>Сведения</h2><div class="kv">${info}</div></div>` : '',
      c.remoteAccess ? `<div class="card"><h2>Удалённый доступ</h2><div class="pre mono small">${esc(c.remoteAccess)}</div><button class="btn sm" style="margin-top:8px" data-copy="${esc(c.remoteAccess)}" data-reveal="Удалённый доступ клиента (копирование)" data-reveal-client="${esc(c.id)}">Копировать</button></div>` : '',
      c.secrets ? `<div class="card"><h2>Учётные данные</h2><div id="sec" class="pre mono small">••••••••</div><div class="row" style="margin-top:8px"><button class="btn sm" id="sec-show" data-reveal="Учётные данные клиента" data-reveal-client="${esc(c.id)}">Показать</button><button class="btn sm" data-copy="${esc(c.secrets)}" data-reveal="Учётные данные клиента (копирование)" data-reveal-client="${esc(c.id)}">Копировать</button></div></div>` : '',
      c.notes ? `<div class="card"><h2>Заметки</h2><div class="pre">${esc(c.notes)}</div></div>` : '',
    ].filter(Boolean);
    const missing = [!hasContacts && 'контакты', !info && 'сведения'].filter(Boolean);
    setView(`
      <div class="toolbar"><a href="#/" class="btn sm" data-back title="Назад — на страницу, с которой вы пришли">←</a><a href="#/" class="btn sm" title="Домой: Обзор — карточки всех клиентов">⌂</a><h1 id="cl-title"></h1><span class="grow"></span>
        <button class="btn" id="cl-check">⟳ Проверить</button>
        <button class="btn" id="cl-msg" title="Показать окно с текстом на всех компьютерах клиента, где есть агент">💬 Сообщение</button>
        <button class="btn" id="cl-report" title="Ежемесячный отчёт для клиента (печать / PDF)">📄 Отчёт</button>
        <button class="btn" id="cl-report-dl" title="Составить и выгрузить HTML-отчёт по клиенту: узлы с состоянием, серверы с агентом, активные тревоги. Открывается в браузере, печатается в PDF">⬇ Выгрузить</button>
        <button class="btn" id="cl-pause"></button>
        <a class="btn primary" href="#/edit/${c.id}">✎ Редактировать</a>
        <button class="btn danger" id="cl-del">Удалить</button></div>
      <div id="cl-alerts"></div>
      ${top.length ? `<div class="cl-top">${top.join('')}</div>` : ''}
      ${missing.length ? `<div class="cl-missing small muted">Не заполнены ${missing.join(' и ')} — <a href="#/edit/${c.id}">добавить</a></div>` : ''}
      <div class="tabs" id="cl-tabs"><a href="#" data-t="main">Узлы и состояние</a><a href="#" data-t="map">Схема сети</a><a href="#" data-t="traffic">Трафик</a><a href="#" data-t="chart">График трафика</a><a href="#" data-t="incidents">Инциденты</a><a href="#" data-t="works">Учёт времени</a><a href="#" data-t="agent">Агент мониторинга</a><a href="#" data-t="lan">Устройства</a><a href="#" data-t="wpi">Программы</a><a href="#" data-t="sched">Шедулер</a><a href="#" data-t="events">Журнал</a></div>
      <div id="cl-live"></div>`);
    $('#cl-check').onclick = () => act(() => api('POST', 'check', { id: c.id }), 'Проверка запущена').then(() => setTimeout(() => this.refresh(), 2500));
    $('#cl-msg').onclick = () => msgModalClient(c);
    if ($('#cl-report-dl')) $('#cl-report-dl').onclick = () => clientReportDownload(c, this.d);
    $('#cl-del').onclick = async () => { if (await confirmBox(`Удалить клиента «${c.name}» со всеми узлами?`)) { await act(() => api('DELETE', 'clients/' + c.id), 'Клиент удалён'); location.hash = '#/'; } };
    $('#cl-pause').onclick = () => this.pauseMenu();
    $('#cl-report').onclick = () => { const n = new Date(), d = new Date(n.getFullYear(), n.getMonth() - (n.getDate() < 5 ? 1 : 0), 1); window.open(`/api/report?client=${c.id}&month=${d.getFullYear()}-${pad(d.getMonth() + 1)}`, '_blank'); };
    const ss = $('#sec-show'); if (ss) ss.onclick = () => { $('#sec').textContent = c.secrets; ss.remove(); };
    $$('#cl-tabs a').forEach(a => a.onclick = e => { e.preventDefault(); this.tab = a.dataset.t; this.renderLive(); });
    this.renderLive();
  },
  async loadLan(c) {
    if (this.lanBusy) return;
    this.lanBusy = true;
    try {
      const v = await api('GET', 'lan/' + c.id);
      this.lanData = { cid: c.id, v };
      const box = $('#lan-box');
      if (box && this.tab === 'lan') { setHTML(box, lanHTML(v, c)); bindLan(c, v, () => { this.lanData = null; this.loadLan(c); }); }
    } catch (e) { const box = $('#lan-box'); if (box) box.innerHTML = `<div class="card" style="color:var(--err)">${esc(e.message)}</div>`; }
    this.lanBusy = false;
  },
  async loadSched(c) {
    if (this.schedBusy) return;
    this.schedBusy = true;
    try {
      const v = await api('GET', 'clients/' + c.id + '/tasks');
      this.schedData = { cid: c.id, v };
      const box = $('#sched-box');
      if (box && this.tab === 'sched') setHTML(box, schedHTML(v, this.d && this.d.agents, this.d && this.d.hosts));
    } catch (e) { const box = $('#sched-box'); if (box) box.innerHTML = `<div class="card" style="color:var(--err)">${esc(e.message)}</div>`; }
    this.schedBusy = false;
  },
  // ⬇ Программы (WPI, 1.0.172): кэш списка папки главного агента. Повторные
  // перерисовки страницы не перезапрашивают список (поле папки и чекбоксы
  // не должны дёргаться) — обновление только по кнопке или опросу после неё.
  async loadWpi(c) {
    if (this.wpiData && this.wpiData.cid === c.id && $('#wpi-box')) return;
    if (this.wpiBusy) return;
    this.wpiBusy = true;
    try {
      const v = await api('GET', 'clients/' + c.id + '/wpi');
      this.wpiData = { cid: c.id, v };
      const box = $('#wpi-box');
      if (box && this.tab === 'wpi') { setHTML(box, wpiHTML(v, c, this.d && this.d.agents)); this.bindWpi(c, v); }
    } catch (e) { const box = $('#wpi-box'); if (box) box.innerHTML = `<div class="card" style="color:var(--err)">${esc(e.message)}</div>`; }
    this.wpiBusy = false;
  },
  bindWpi(c, v) {
    const sel = wpiSel(c.id);
    $$('[data-wpi-file]').forEach(b => b.onchange = () => { if (b.checked) sel.files.add(b.dataset.wpiFile); else sel.files.delete(b.dataset.wpiFile); wpiUpdBtn(); });
    $$('[data-wpi-ag]').forEach(b => b.onchange = () => { if (b.checked) sel.agents.add(b.dataset.wpiAg); else sel.agents.delete(b.dataset.wpiAg); wpiUpdBtn(); });
    wpiUpdBtn();
    const fs = $('#wpi-folder-save');
    if (fs) fs.onclick = async () => {
      const val = ($('#wpi-folder') || { value: '' }).value.trim();
      try {
        await api('POST', 'clients', Object.assign({}, c, { wpiFolder: val }));
        c.wpiFolder = val;
        if (this.wpiData) this.wpiData.v.folder = val; // перерисовка не откатит поле
        toast('Папка сохранена — нажмите «Обновить список»', 'ok');
      } catch (e) { toast(e.message, 'err'); }
    };
    const rf = $('#wpi-refresh');
    if (rf) rf.onclick = async () => {
      rf.disabled = true;
      try {
        const r = await api('POST', `clients/${c.id}/wpi/refresh`);
        toast(`Список запрошен у главного агента «${r.main}» — обновится в течение минуты`, 'ok');
        wpiPoll(this, c, this.wpiData ? this.wpiData.v : {});
      } catch (e) { toast(e.message, 'err'); rf.disabled = false; }
    };
    const ins = $('#wpi-inst');
    if (ins) ins.onclick = () => wpiInstall(c);
  },
  async loadTraffic(c) {
    if (this.trBusy) return;
    this.trBusy = true;
    try {
      const v = await api('GET', 'traffic/' + c.id);
      trState = { cid: c.id, c, v };
      trRender();
    } catch (e) { $$('.tr-box').forEach(b => setHTML(b, `<div class="card" style="color:var(--err)">${esc(e.message)}</div>`)); }
    this.trBusy = false;
  },
  // «График трафика»: журнал за день/неделю — точки истории + события
  // «Трафик: …» (GET traffic/chart). Рисуется сразу в #trchart-box, без
  // полной перерисовки страницы; период запоминается в localStorage.
  async loadChart(c) {
    if (this.tcBusy) return;
    this.tcBusy = true;
    try {
      const d = await api('GET', `traffic/chart?client=${encodeURIComponent(c.id)}&days=${this.trDays || 1}`);
      this.tcData = Object.assign({ cid: c.id }, d);
      const box = $('#trchart-box');
      if (box && this.tab === 'chart' && S.view === 'client' && this.id === c.id) {
        setHTML(box, trChartHTML(this.tcData, c));
        this.bindChart(c);
      }
    } catch (e) {
      const box = $('#trchart-box');
      if (box && this.tab === 'chart') setHTML(box, `<div class="card" style="color:var(--err)">${esc(e.message)}</div>`);
    }
    this.tcBusy = false;
  },
  bindChart(c) {
    $$('#trchart-box [data-tcdays]').forEach(ch => ch.onclick = () => {
      this.trDays = +ch.dataset.tcdays;
      localStorage.setItem('nm-tr-days', String(this.trDays));
      this.tcData = null;
      this.loadChart(c);
    });
    const rep = $('#trchart-box [data-tc-rep]');
    if (rep) rep.onclick = () => window.open('/api/traffic/chart/report?client=' + encodeURIComponent(c.id) + '&days=' + (this.trDays || 1), '_blank');
    // клик по записи журнала — подробности (полный текст + переходы)
    $$('#trchart-box .tc-row').forEach((row, i) => row.onclick = e => {
      if (e.target.closest('button,[data-copy]') || (window.getSelection && String(window.getSelection()))) return;
      const ev = ((this.tcData && this.tcData.events) || [])[i];
      if (ev) trEventDetails(ev, c);
    });
  },
  pauseMenu() {
    const c = this.d.client;
    if (c.paused) { act(() => api('POST', `clients/${c.id}/pause`, { paused: false }), 'Мониторинг возобновлён').then(() => this.refresh(true)); return; }
    modal(`<h2>Режим обслуживания</h2><p class="muted">На время работ уведомления и звук по клиенту «${esc(c.name)}» будут отключены.</p>
      <div class="row">${[[60, '1 час'], [240, '4 часа'], [720, '12 часов'], [1440, 'Сутки'], [0, 'До отмены']].map(([m, t]) => `<button class="btn" data-m="${m}">${t}</button>`).join('')}</div>
      <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Отмена</button></div>`);
    $$('#modal [data-m]').forEach(b => b.onclick = () => { closeModal(); act(() => api('POST', `clients/${c.id}/pause`, { paused: true, minutes: +b.dataset.m }), 'Включён режим обслуживания').then(() => this.refresh(true)); });
  },
  renderLive() {
    const { client: c, hosts, agents, events, incidents, expiry, deadlines, maintenance, maintActive, extscan, mailscan } = this.d;
    const cv = (S.st?.clients || []).find(x => x.id === c.id);
    const s = cv ? clientState(cv) : 'unknown';
    setHTML($('#cl-title'), `<span class="dot ${stDot(s)}"></span> ${esc(c.name)} ${c.priority === 'vip' ? '<span class="badge vip">VIP</span>' : c.priority === 'high' ? '<span class="badge high">высокий приоритет</span>' : ''}`);
    $('#cl-pause').textContent = c.paused ? '▶ Возобновить' : '⏸ Обслуживание';
    $$('#cl-tabs a').forEach(a => a.classList.toggle('active', a.dataset.t === this.tab));
    (this.tabs = this.tabs || {})[this.id] = this.tab; // вкладка этого клиента — для «←» (route)
    const al = clientAlerts(c.id);
    let html = '';
    if (this.tab === 'main') {
      if (c.paused) html += `<div class="alert warning"><div>⏸</div><div><div class="t">Режим обслуживания${c.pausedUntil && !c.pausedUntil.startsWith('0001') ? ' до ' + fmtTime(c.pausedUntil) : ''}</div><div class="small muted">Уведомления по клиенту отключены</div></div></div>`;
      else if (maintActive) html += `<div class="alert warning"><div>🛠</div><div><div class="t">Плановое окно обслуживания: ${esc(maintActive)}</div><div class="small muted">Проверки и уведомления приостановлены по расписанию</div></div></div>`;
      html += hostsOverview(hosts || [], agents || [], c);
      if (agents?.length) html += `<div class="card"><h2>Серверы с агентом</h2>${agentTable(agents, false)}</div>`;
      if (typeof deadlinesCard === 'function') html += deadlinesCard(c.id, deadlines);
      html += expiryCard(expiry);
      html += extPortsCard(c, extscan);
      html += mailCard(c, mailscan);
      if (maintenance?.length) html += `<div class="card"><h2>Плановые окна обслуживания</h2><div class="small">${maintenance.map(esc).join('<br>')}</div></div>`;
    } else if (this.tab === 'map') {
      html += `<div class="card"><h2>Схема сети: ${esc(c.name)}</h2>${netMap(hosts, c.name, ($('#cl-live')?.clientWidth || 600) - 34)}</div>`;
    } else if (this.tab === 'traffic') {
      html += `<div class="tr-box">${trState && trState.cid === c.id ? trafficHTML(trState.v, c, false) : '<div class="card muted">Загрузка…</div>'}</div>`;
    } else if (this.tab === 'chart') {
      html += `<div id="trchart-box">${this.tcData && this.tcData.cid === c.id ? trChartHTML(this.tcData, c) : '<div class="card muted">Загрузка…</div>'}</div>`;
    } else if (this.tab === 'incidents') {
      html += `<div class="card"><div class="row"><h2 class="grow" style="margin:0">Инциденты</h2><a class="btn sm" href="#/incidents">Весь журнал →</a></div><div style="margin-top:10px">${(incidents || []).map(i => incidentRow(i, false)).join('') || '<div class="muted">Инцидентов не было</div>'}</div></div>`;
    } else if (this.tab === 'works') {
      if (!this.worksMonth) this.worksMonth = wkMonthISO(new Date());
      const wt = worksTab(c, canEditServer());
      html += wt.html;
      this.worksBind = wt.bind;
    } else if (this.tab === 'lan') {
      html += `<div id="lan-box">${this.lanData && this.lanData.cid === c.id ? lanHTML(this.lanData.v, c) : '<div class="card muted">Загрузка…</div>'}</div>`;
    } else if (this.tab === 'sched') {
      html += `<div id="sched-box">${this.schedData && this.schedData.cid === c.id ? schedHTML(this.schedData.v, agents, hosts) : '<div class="card muted">Загрузка…</div>'}</div>`;
    } else if (this.tab === 'wpi') {
      html += `<div id="wpi-box">${this.wpiData && this.wpiData.cid === c.id ? wpiHTML(this.wpiData.v, c, agents) : '<div class="card muted">Загрузка…</div>'}</div>`;
    } else if (this.tab === 'agent') {
      html += `<div class="card"><h2>Серверы с агентом</h2>${agents?.length ? agentTable(agents, false) : '<div class="muted">Агенты этого клиента ещё не подключались.</div>'}</div>`;
      const free = (S.st?.agents || []).filter(x => (!x.clientId || !(S.st?.clients || []).some(k => k.id === x.clientId)) && x.online && !x.source);
      if (free.length) html += `<div class="card"><h2>Неназначенные агенты на связи</h2><div class="small muted" style="margin-bottom:6px">Эти агенты установлены с общим ключом и не привязаны ни к одному клиенту, поэтому не проверяют узлы «через агента», не сканируют сеть и не получают настройки бэкапов и служб. Если сервер этого клиента среди них — выберите клиента в колонке «Клиент».</div>${agentTable(free, true)}</div>`;
      html += agentTab(c);
    } else {
      html += `<div class="card"><div class="row"><h2 class="grow" style="margin:0">Журнал событий</h2><button class="btn sm" id="cl-evrep" title="Интерактивный отчёт: поиск, сортировка по клику на заголовок, фильтр по важности — все события клиента">📄 Интерактивный отчёт</button></div>${eventsTable(events || [])}</div>`;
    }
    // Поля RustDesk («Установка агента»): перерисовка вкладки не должна
    // затирать текст, введённый, но ещё не сохранённый (1.0.100) — значение
    // до перерисовки возвращается, если оно отличается от того, что пришло
    // из Настроек.
    const rdBefore = [$('#cl-live .rd-srv'), $('#cl-live .rd-key')];
    const rdVal = rdBefore.map(el => (el ? el.value : null));
    setHTML($('#cl-live'), html);
    [$('#cl-live .rd-srv'), $('#cl-live .rd-key')].forEach((el, i) => {
      if (el && rdBefore[i] && el.value !== rdVal[i]) el.value = rdVal[i];
    });
    const ca = $('#cl-alerts'); // the problems come first, above the contacts and the notes (1.0.43)
    if (ca) { setHTML(ca, clientAlertsFold(al)); bindAlerts('#cl-alerts'); }
    $$('#cl-live [data-relay-on]').forEach(b => b.onclick = () => act(() => api('POST', `agents/${b.dataset.relayOn}/relay`, { port: RELAY_PORT }), 'Агент станет главным со следующим отчётом (около минуты)').then(() => poll()));
    if (this.tab === 'lan') this.loadLan(c);
    if (this.tab === 'sched') this.loadSched(c);
    if (this.tab === 'wpi') { // ⬇ Программы (WPI, 1.0.172): список + установка
      this.loadWpi(c);
      if (this.wpiData && this.wpiData.cid === c.id) this.bindWpi(c, this.wpiData.v);
    } else if (this.wpiTimer) { clearInterval(this.wpiTimer); this.wpiTimer = null; }
    if (this.tab === 'traffic') this.loadTraffic(c);
    if (this.tab === 'chart') { // журнал трафика: перерисовка не сбрасывает период
      this.bindChart(c);
      if (!(this.tcData && this.tcData.cid === c.id && this.tcData.days === (this.trDays || 1))) this.loadChart(c);
    }
    if ($('#cl-evrep')) $('#cl-evrep').onclick = () => window.open('/api/clients/' + c.id + '/events/report', '_blank');
    $$('#cl-live [data-host]').forEach(b => b.onclick = () => hostInfo(hosts.find(h => h.id === b.dataset.host)));
    $$('#cl-live [data-node]').forEach(n => n.onclick = () => hostInfo(hosts.find(h => h.id === n.dataset.node)));
    bindQuick('#cl-live');
    bindComments('#cl-live', () => this.refresh());
    if ($('#dl-add')) {
      $('#dl-add').onclick = () => dlEdit(c.id, null, () => this.refresh(true));
      dlBind('#dl-card', deadlines || [], () => this.refresh(true));
    }
    if (this.tab === 'works' && this.worksBind) { const wb = this.worksBind; this.worksBind = null; wb(() => this.refresh(true)); }
    const ec = $('#exp-check'); if (ec) ec.onclick = () => act(() => api('POST', 'expiry/check'), 'Проверка запущена').then(() => setTimeout(() => this.refresh(), 5000));
    const es = $('#ext-rescan');
    if (es) es.onclick = async () => {
      es.disabled = true; es.textContent = 'Проверяем… (до 30 с)';
      try { await api('POST', 'portscan', { id: c.id }); await this.refresh(true); }
      catch (e) { toast(e.message, 'err'); es.disabled = false; es.textContent = '🔓 Проверить сейчас'; }
    };
    const ms = $('#mail-rescan');
    if (ms) ms.onclick = async () => {
      ms.disabled = true; ms.textContent = 'Проверяем… (до 15 с)';
      try { await api('POST', 'mailscan', { id: c.id }); await this.refresh(true); }
      catch (e) { toast(e.message, 'err'); ms.disabled = false; ms.textContent = '✉ Проверить сейчас'; }
    };
    $$('.mail-delist').forEach(b => b.onclick = () => mailDelistModal(c, b.dataset.target, b.dataset.name, () => this.refresh(true)));
    bindAlerts('#cl-live');
    bindAgentRows('#cl-live');
    const rk = $('#regen-key'); if (rk) rk.onclick = async () => { if (await confirmBox('Создать новый ключ? Уже установленные агенты этого клиента перестанут подключаться, пока не получат новый ключ.', 'Создать')) { await act(() => api('POST', `clients/${c.id}/regenkey`), 'Ключ обновлён'); this.refresh(true); } };
    // «Сохранить» в блоке «Установка агента» — см. глобальное делегирование
    // .rd-save выше (работает и на Главной, и в карточке клиента)
  }
};

// ---------------------------------------------------------------- client page: node tiles
function hostTile(h, hosts, nc) {
  const st = h.status || {};
  const down = st.state === 'down';
  const checks = (st.checks || []).map(ch => {
    // срок TLS-сертификата HTTPS-зонда (1.0.252): бейдж к проверке http
    let cert = '';
    if (ch.certDays != null) {
      const d = ch.certDays;
      cert = ` <span class="badge ${d <= 7 ? 'err' : d <= 14 ? 'warn' : 'ok'}" title="${d < 0 ? 'TLS-сертификат истёк ' + (-d) + ' дн. назад — обновите немедленно' : 'TLS-сертификат истекает через ' + d + ' дн.'}">🔑 ${d < 0 ? 'истёк' : d + ' дн.'}</span>`;
    }
    return `<span class="badge ${ch.ok ? 'ok' : 'err'}" title="${esc(ch.error || (ch.ms + ' мс'))}">${esc(ch.name)}${ch.ok ? ' ' + Math.round(ch.ms) + 'мс' : ''}</span>${cert}`;
  }).join(' ');
  const via = st.via ? (st.via === 'vpn' ? 'через ' + esc(st.viaLabel || 'VPN') : st.via === 'agent' ? esc(st.viaLabel || 'через агента') : 'напрямую') : '';
  const parent = h.parentId ? (hosts.find(x => x.id === h.parentId) || {}).name : '';
  const right = st.state === 'up' && st.latencyMs ? `<span class="nt-lat">${st.latencyMs < 1 ? '<1' : Math.round(st.latencyMs)} мс</span>`
    : down ? `<span class="nt-lat" style="color:var(--err)">${esc(dur((Date.now() - new Date(st.since)) / 1000))}</span>` : `<span class="nt-lat muted">${esc(STATE[st.state] || '')}</span>`;
  const vpnOff = isVpnConn(h) && h.enabled !== false && !vpnUp(h) && !/не подключ/.test(st.lastError || '');
  return `<div class="ntile ${down ? 'down' : st.state === 'up' ? (st.fails || st.lastError ? 'warn' : 'up') : 'idle'}" data-host="${h.id}" ${nc ? `style="--nc:${nc}"` : ''} title="Подробнее об узле">
    <div class="nt-h">${stateDot(st.state)}<span class="ic">${kindIcon(h.kind)}</span><b>${esc(h.name)}</b>${h.critical ? '<span class="badge high" title="Важный узел">важный</span>' : ''}<span class="grow"></span>${right}</div>
    <div class="nt-a">${hostAddr(h)}</div>
    <div class="small muted">${esc(STATE[st.state] || st.state || '')}${via ? ' · ' + via : ''}${parent ? ' · за «' + esc(parent) + '»' : ''}${h.model ? ' · ' + esc(h.model) : ''}</div>
    ${st.dependent ? `<div class="small"><span class="badge">недоступен из-за «${esc(st.dependent)}»</span></div>` : ''}
    ${vpnOff ? `<div class="small" style="color:var(--err)">${esc(vpnTitle(h.vpn))} не подключён</div>` : ''}
    ${checks ? `<div class="nt-c">${checks}</div>` : ''}
    ${st.lastError ? `<div class="small brk" style="color:var(--err)">${esc(st.lastError)}</div>` : ''}
    ${agentFixBtn(st)}${agentAltBtn(st, h.id)}
    ${snmpHTML(st.snmp)}${routerBadges(st.router)}${zabbixBadge(h)}${hwBadge(h)}${devBadge(h)}
    <div class="nt-f">${spark(st.history, 200, 22)}<span title="Доступность">${st.history?.length ? st.uptime.toFixed(1) + '%' : '—'}</span><span class="muted" title="Последняя проверка">${fmtTime(st.lastCheck, true)}</span></div>
    ${down && st.diag ? `<div class="small nt-diag" title="Вывод автоматической диагностики">🔎 ${esc(st.diag)}</div>` : ''}
    <div class="nt-act">${quickActions(h)}<span class="grow"></span>${down || st.fails ? `<button class="btn sm" data-diag="${h.id}" data-name="${esc(h.name)}" title="Выяснить причину: интернет, DNS, ping, порты, маршрут, агент клиента">🔎</button>` : ''}<button class="btn sm" data-host="${h.id}" title="Сведения и история">Подробнее</button></div>
  </div>`;
}
// agentFixBtn: «Привязать агент» on a host whose client has no working agent
// while a suitable agent is online unassigned or under another client
// (status.agentFix, agentfix.go). Bound globally by a click handler below.
function agentFixBtn(st) {
  const f = st && st.agentFix;
  if (!f) return '';
  return `<div class="small" style="margin-top:4px"><button class="btn sm primary" data-agentfix="${esc(f.id)}" data-name="${esc(f.name)}" data-from="${esc(f.client || '')}" data-to="${esc(f.to)}" title="${esc(f.why)}">🔗 Привязать агент ${esc(f.name)} к этому клиенту</button></div>`;
}
// agentAltBtn: «Проверять через …» — закреплённый агент узла не на связи, а
// другой агент ЭТОГО клиента на связи (status.agentAlt, agentfix.go). Связан
// с глобальным обработчиком ниже.
function agentAltBtn(st, hostId) {
  const f = st && st.agentAlt;
  if (!f || !hostId) return '';
  return `<div class="small" style="margin-top:4px"><button class="btn sm primary" data-host-agent="${esc(hostId)}" data-agent-id="${esc(f.id)}" data-name="${esc(f.name)}" title="${esc(f.why || '')}">🔁 Проверять через ${esc(f.name)}</button></div>`;
}
document.addEventListener('click', async e => {
  const b = e.target.closest('[data-agentfix]');
  if (!b) return;
  e.stopPropagation(); e.preventDefault();
  const cid = b.dataset.to;
  const from = b.dataset.from;
  const text = from ? `Перенести агент ${b.dataset.name} от клиента «${from}» к этому клиенту? У «${from}» он перестанет проверять узлы.` : `Привязать агент ${b.dataset.name} к этому клиенту? Он начнёт проверять узлы «через агента», сканировать сеть и следить за бэкапами и службами клиента.`;
  if (!await confirmBox(text, 'Привязать')) return;
  await act(() => api('POST', `agents/${b.dataset.agentfix}/assign`, { clientId: cid }), 'Агент привязан — проверка узлов начнётся с его следующим отчётом');
  poll();
}, true);
document.addEventListener('click', async e => {
  const b = e.target.closest('[data-host-agent]');
  if (!b) return;
  e.stopPropagation(); e.preventDefault();
  if (!await confirmBox(`Проверять узел через агента ${b.dataset.name}? Закреплённый агент будет заменён; вернуть прежнего — в настройках узла, поле «Какой агент проверяет».`, 'Проверять')) return;
  await act(() => api('POST', `hosts/${b.dataset.hostAgent}/agent`, { agentId: b.dataset.agentId }), `Узел проверяет агент ${b.dataset.name} — состояние обновится по результату его проверки`);
  poll();
}, true);
function hostsOverview(hosts, agents, c) {
  if (!hosts.length) return `<div class="card"><h2>Узлы</h2><div class="muted">Узлы не добавлены. <a href="#/edit/${c.id}">Добавить</a></div></div>`;
  const up = hosts.filter(h => h.status.state === 'up').length, down = hosts.filter(h => h.status.state === 'down').length;
  const hist = hosts.filter(h => h.status.history?.length);
  const avail = hist.length ? (hist.reduce((a, h) => a + h.status.uptime, 0) / hist.length).toFixed(1) + '%' : '—';
  const agOn = agents.filter(a => a.online).length;
  const stats = `<div class="cl-stats">
    <div class="tile"><b>${hosts.length}</b><span>узлов</span></div>
    <div class="tile"><b style="color:var(--ok)">${up}</b><span>в сети</span></div>
    <div class="tile"><b style="color:${down ? 'var(--err)' : 'inherit'}">${down}</b><span>недоступно</span></div>
    <div class="tile"><b>${avail}</b><span>доступность (история)</span></div>
    <div class="tile"><b>${agOn}<small> / ${agents.length}</small></b><span>агентов на связи</span></div></div>`;
  // group by network: a router (or a node with dependants) and everything behind it
  const ncm = netColorMap({ clients: [{ id: c.id, name: c.name, hosts }], agents: [] });
  const groups = [], byRoot = {};
  hostOrder(hosts).forEach(({ h }) => {
    const n = ncm[h.id], key = n ? n.root : '';
    if (!byRoot[key]) { byRoot[key] = { net: n, hosts: [] }; groups.push(byRoot[key]); }
    byRoot[key].hosts.push(h);
  });
  const sev = h => h.status.state === 'down' ? 0 : h.status.fails || h.status.lastError ? 1 : 2;
  groups.forEach(g => {
    const rootId = g.net && g.net.root;
    g.hosts = g.hosts.map((h, i) => ({ h, i })).sort((a, b) => (b.h.id === rootId) - (a.h.id === rootId) || sev(a.h) - sev(b.h) || a.i - b.i).map(x => x.h);
  });
  // global colours (the same as on the radar and the map)
  const gcm = S.st ? netColorMap(S.st) : {};
  const body = groups.map(g => {
    const root = g.net && hosts.find(h => h.id === g.net.root);
    const color = root && gcm[root.id] ? gcm[root.id].color : g.net ? g.net.color : '';
    const bad = g.hosts.filter(h => h.status.state === 'down').length;
    const head = root ? `<div class="ngh" style="--nc:${color}"><i></i>Сеть «${esc(root.name)}» <span class="mono small muted">${esc(root.address || root.vpnIp || '')}</span><span class="small muted">· ${plural(g.hosts.length, 'узел', 'узла', 'узлов')}${bad ? ` · <b style="color:var(--err)">недоступно ${bad}</b>` : ''}</span></div>`
      : groups.length > 1 ? `<div class="ngh"><i></i>Отдельные узлы <span class="small muted">· ${g.hosts.length}</span></div>` : '';
    return `<div class="ngroup">${head}<div class="ntiles">${g.hosts.map(h => hostTile(h, hosts, color)).join('')}</div></div>`;
  }).join('');
  return stats + `<div class="card"><h2>Узлы</h2>${body}</div>`;
}

function agentOptions(clientId, sel) {
  const names = [...new Set((S.st?.agents || []).filter(a => a.clientId === clientId).map(a => a.hostname))];
  if (sel && !names.some(n => n.toLowerCase() === sel.toLowerCase())) names.push(sel);
  return `<option value="">Любой агент клиента</option>` + names.map(n => `<option value="${esc(n)}" ${sel && sel.toLowerCase() === n.toLowerCase() ? 'selected' : ''}>${esc(n)}</option>`).join('');
}
// ---------------------------------------------------------------- local network devices
// remote installation of the agent through the main agent (1.0.31, install.go)
const INST_STEPS = [['copy', 'копирование'], ['wait', 'установка'], ['online', 'агент на связи']];
const INST_STAGE = { queued: 'ждёт главного агента', sent: 'команда у главного агента', pending: 'в очереди у главного агента', download: 'загрузка установщика', copy: 'копирование на компьютер', start: 'запуск установщика', 'start-svc': 'WMI закрыт — запуск через диспетчер служб', wait: 'установка', installed: 'установлен, ждём связи нового агента', online: 'агент на связи', error: 'ошибка' };
function instStep(st) { return { queued: 0, sent: 0, pending: 0, download: 0, copy: 0, start: 1, wait: 1, installed: 2, online: 3 }[st] ?? 0; }
function instLine(i) {
  if (i.stage === 'error') return `<div class="small" style="color:var(--err)">✕ Установка агента: ${esc(i.error || 'ошибка')}</div>${i.hint ? `<div class="small muted">${esc(i.hint)}</div>` : ''}`;
  if (i.stage === 'online') return `<div class="small" style="color:var(--ok)">✓ Агент на связи${i.agentId ? `: <a href="#/agent/${esc(i.agentId)}">${esc(i.agent || 'открыть')}</a>` : ''}</div>`;
  const n = instStep(i.stage);
  return `<div class="small inst-steps">${i.light ? '<span class="badge" title="Лёгкая версия агента — только мониторинг">Light</span> ' : ''}${INST_STEPS.map(([, t], k) => `<span class="${k < n ? 'done' : k === n ? 'cur' : ''}">${k < n ? '✓ ' : k === n ? '⟳ ' : ''}${t}</span>`).join(' → ')}<span class="muted"> · ${esc(INST_STAGE[i.stage] || i.stage)}</span></div>`;
}
// ticked computers for «Установить агента на выбранные» (1.0.40): kept apart
// from the markup, the table is rebuilt with every refresh
const LAN_SEL = { cid: '', keys: new Set() };
function lanSel(cid) { if (LAN_SEL.cid !== cid) { LAN_SEL.cid = cid; LAN_SEL.keys = new Set(); } return LAN_SEL.keys; }
// lanInstFree: the computers the agent can be installed on
function lanInstFree(v) {
  const agIP = new Set(v.agentIps || []), inst = {};
  (v.installs || []).forEach(i => { if (!inst[i.target]) inst[i.target] = i; });
  return (v.devices || []).filter(d => { const ins = inst[d.ip]; return d.ip && !agIP.has(d.ip) && !d.hw && !d.snmp && (!ins || ins.stage === 'error'); });
}
// schedWhy: причина пустого инвентаря планировщика приходит с сервера
// (reason, когда known=false) — называем её, а не общее «ждите пять минут».
// Общая для вкладки «Шедулер» и карточки хоста (1.0.160).
function schedWhy(v) {
  const ver = (v && v.agentVersions || []).join(', ');
  const WHY = {
    'sec-off': 'Безопасность этого клиента выключена — сервер данные агента не принимает, инвентарь не собирается. Включите безопасность в настройках клиента.',
    'threat-off': 'Анализ угроз выключен в настройках — именно он собирает инвентарь заданий планировщика. Включите его, и вкладка начнёт наполняться.',
    'no-agents': 'У клиента нет агентов — без них задания планировщика не собираются. Установите агента на вкладке «Агент мониторинга».',
    'old-agent': `Агент устарел${ver ? ' (' + esc(ver) + ')' : ''} — инвентарь заданий появился в версии 1.0.132. Обновите агента («⬆ Обновить агент» на странице компьютера); новые версии обновляются сами в течение получаса.`,
    'no-sec': `Агент на связи${ver ? ' (' + esc(ver) + ')' : ''}, но данные безопасности не приходят: обновите агента до последней версии и убедитесь, что сбор включён.`,
    'no-inventory': 'Данные безопасности есть, но инвентарь заданий не приходит: анализ угроз выключен на агенте, версия старше 1.0.132 либо сбор ещё ни разу не удался. Подробности — журнал агента (agent.log).',
    'tasks-error': 'Агент не смог собрать инвентарь: не работает ни команда Get-ScheduledTask, ни запасной способ через COM Schedule.Service.',
  };
  const base = (v && WHY[v.reason]) || 'Инвентарь ещё не собран: агент присылает задания планировщика раз в 5 минут.';
  // 41/2: текст ошибки сбора (поле tasksErr) — показываем прямо в причине,
  // иначе «не работает шедулер» остаётся без диагностики.
  if (v && v.reason === 'tasks-error' && v.tasksErr) return base + ' Текст ошибки: ' + esc(v.tasksErr) + '.';
  return base;
}
const SCHED_ST = { ready: ['готово', 'ok'], queued: ['в очереди', 'info'], running: ['выполняется', 'info'], disabled: ['отключено', 'err'] };
const schedStB = s => {
  const x = SCHED_ST[String(s || '').toLowerCase()];
  return x ? `<span class="badge ${x[1]}">${x[0]}</span>` : (s ? `<span class="badge">${esc(s)}</span>` : '<span class="muted">—</span>');
};
const schedResB = r => {
  if (r === undefined || r === null || r === '') return '<span class="muted">—</span>';
  if (String(r) === '0') return '<span class="badge ok">✓ 0</span>';
  return `<span class="badge err" title="LastTaskResult">${esc(String(r))}</span>`;
};
const schedTm = x => (x && !String(x).startsWith('0001')) ? fmtTime(x) : '<span class="muted">—</span>';
// schedHTML: вкладка «Шедулер» (1.0.162, пересборка по просьбе) — СЕКЦИИ ПО
// ХОСТАМ: список компьютеров клиента, под каждым его задания планировщика
// (кроме служебных Microsoft — их сервер отфильтровывает). Снимок собирается
// агентом раз в 5 минут. Общая таблица по всему клиенту ничего не говорила,
// где именно что настроено.
function schedHTML(v, agents, hosts) {
  const tasks = (v && v.tasks) || [];
  const why = v && v.known ? '' : schedWhy(v || {});
  const head = `<div class="card"><div class="row"><h2 class="grow" style="margin:0">Шедулер — задания планировщика по хостам</h2><span class="muted small">снимок ${v && v.at ? fmtTime(v.at) : '—'}</span></div>
    <div class="small muted" style="margin:6px 0 0">По каждому компьютеру клиента — задания его планировщика (кроме служебных Microsoft).</div>
    ${why ? `<div class="small" style="margin-top:6px;color:var(--warn)">${why}</div>` : ''}</div>`;
  // хосты: агенты клиента; хосты из заданий, чей агент уже не в списке, — тоже
  const byAg = {};
  tasks.forEach(t => {
    const k = t.agent || '?';
    (byAg[k] = byAg[k] || []).push(t);
  });
  const list = (agents || []).slice();
  const seen = new Set(list.map(a => a.id));
  Object.keys(byAg).forEach(id => {
    if (!seen.has(id)) list.push({ id, hostname: (byAg[id][0] || {}).host || id });
  });
  list.sort((a, b) => String(a.hostname || a.id).localeCompare(String(b.hostname || b.id), 'ru'));
  // Хосты клиента БЕЗ агента (41/2): они не присылают ни заданий, ни ошибки
  // сбора — раньше молча не показывались вовсе, и «Шедулер» выглядел пустым
  // без объяснения. Сверка по hostId агента и по имени хоста.
  const agHostIds = new Set(list.map(a => a.hostId).filter(Boolean));
  const agNames = new Set(list.map(a => String(a.hostname || a.id).toLowerCase()));
  const orphan = (hosts || []).filter(h => h && h.name && !agHostIds.has(h.id) && !agNames.has(String(h.name).toLowerCase()));
  const orphanCard = orphan.length ? `<div class="card"><div class="row"><h3 class="grow" style="margin:0;font-size:16px">⛔ Без агента</h3></div><div class="small muted">Эти компьютеры клиента не отправляют задания планировщика — агент Zentrix CSL на них не установлен: ${orphan.map(h => esc(h.name)).join(', ')}.</div></div>` : '';
  if (!list.length) {
    return head + (orphanCard || `<div class="card"><div class="muted">Ни одного компьютера клиента: задания появятся, когда агенты свяжутся с сервером.</div></div>`);
  }
  const blocks = list.map(ag => {
    const mine = byAg[ag.id] || [];
    let body;
    if (mine.length) {
      body = `<div class="tw"><table class="small"><tr><th>Задание</th><th>Действие</th><th>Кто</th><th>Состояние</th><th>Последний</th><th>Следующий</th><th>Результат</th><th>Источник</th></tr>${mine.map(t => `<tr>
        <td class="mono small">${esc(t.path || '')}</td>
        <td class="small"><span class="mono">${esc(t.exec || '')}</span>${t.args ? `<div class="mono muted small">${esc(t.args)}</div>` : ''}${t.dir ? `<div class="muted small">${esc(t.dir)}</div>` : ''}</td>
        <td class="small">${esc(t.user || '—')}${t.run ? `<div class="muted small">${esc(t.run)}</div>` : ''}</td>
        <td>${schedStB(t.state)}</td>
        <td class="small">${schedTm(t.last)}</td>
        <td class="small">${schedTm(t.next)}</td>
        <td>${schedResB(t.result)}</td>
        <td class="small muted">${esc(t.src || 'windows')}</td></tr>`).join('')}</table></div>`;
    } else {
      body = `<div class="small muted">${v && v.known ? 'Заданий нет (или все — служебные Microsoft).' : 'Данных с этого хоста ещё нет: агент присылает инвентарь каждые 5 минут.'}</div>`;
    }
    return `<div class="card"><div class="row"><h3 class="grow" style="margin:0;font-size:16px">⛁ ${esc(ag.hostname || ag.id)}</h3>${ag.online === false ? '<span class="badge">не на связи</span>' : ''}</div>${body}</div>`;
  }).join('');
  return head + blocks + orphanCard;
}
// Шедулер в карточке хоста (1.0.160): задания планировщика ИМЕННО этого
// компьютера — та же инвентарь, что на вкладке, но по одному хосту. Общие
// данные clients/<id>/tasks берём из кэша вкладки, если он есть.
async function hiSchedLoad(h, c, ag) {
  const box = $('#hi-sched'); if (!box) return;
  let v = views.client.schedData && views.client.schedData.cid === c.id ? views.client.schedData.v : null;
  if (!v) {
    try { v = await api('GET', 'clients/' + c.id + '/tasks'); views.client.schedData = { cid: c.id, v }; }
    catch (e) { box.innerHTML = `<h3>Шедулер</h3><div class="small" style="color:var(--err)">${esc(e.message)}</div>`; return; }
  }
  if (!$('#hi-sched')) return; // окно закрыли, пока грузилось
  const mine = (v.tasks || []).filter(t => t.agent === ag.id || t.host === ag.hostname || t.host === h.name);
  if (!mine.length) {
    const msg = v && v.known ? 'На этом компьютере заданий планировщика нет (или все — служебные Microsoft).' : schedWhy(v);
    box.innerHTML = `<h3>Шедулер — задания планировщика</h3><div class="small muted">${msg}</div>`;
    return;
  }
  box.innerHTML = `<h3>Шедулер — задания планировщика</h3>
    <div class="small muted" style="margin:2px 0 8px">Задания этого компьютера: состояние, кто запускает и результат последнего запуска.</div>
    <div class="tw"><table class="small"><tr><th>Задание</th><th>Действие</th><th>Кто</th><th>Состояние</th><th>Последний</th><th>Следующий</th><th>Результат</th></tr>
    ${mine.map(t => `<tr>
      <td class="mono small">${esc(t.path || '')}</td>
      <td class="small"><span class="mono">${esc(t.exec || '')}</span>${t.args ? `<div class="mono muted small">${esc(t.args)}</div>` : ''}${t.dir ? `<div class="muted small">${esc(t.dir)}</div>` : ''}</td>
      <td class="small">${esc(t.user || '—')}${t.run ? `<div class="muted small">${esc(t.run)}</div>` : ''}</td>
      <td>${schedStB(t.state)}</td>
      <td class="small">${schedTm(t.last)}</td>
      <td class="small">${schedTm(t.next)}</td>
      <td>${schedResB(t.result)}</td></tr>`).join('')}
    </table></div>`;
}

function lanHTML(v, c) {
  const mon = new Set(v.monitored || []), zon = new Set(v.zabbixOn || []), hon = new Set(v.hwOn || []);
  const devs = v.devices || [];
  const newN = devs.filter(d => d.new && !mon.has(d.ip)).length;
  const agIP = new Set(v.agentIps || []), inst = {};
  (v.installs || []).forEach(i => { if (!inst[i.target]) inst[i.target] = i; }); // newest first
  let head = '';
  if (!v.agents?.length) head = `<div class="alert warning"><div>ℹ</div><div><div class="t">У клиента нет агента — список устройств сети собирает агент</div><div class="small">${v.agentHint ? esc(v.agentHint.charAt(0).toUpperCase() + v.agentHint.slice(1)) + '.' : ''} Агент, установленный с ключом этого клиента, привязывается сам; агент с общим ключом привязывается автоматически, если его IP указан у узла этого клиента (и ни у кого больше), иначе — вручную (страница «Агенты», колонка «Клиент»). Если агента ещё нет — установите его на сервер или компьютер в офисе клиента (вкладка «Агент мониторинга»).</div>${agentFixBtn(v)}</div></div>`;
  else if (!v.scanOn) head = `<div class="alert warning"><div>⏸</div><div><div class="t">Сканирование сети выключено</div><div class="small">Включите его в настройках клиента («Изменить» → «Локальная сеть клиента»).</div></div></div>`;
  else if (!v.scans) {
    // why there is no scan yet: per agent — link, version
    const old = ver => { const p = String(ver || '0').split('.').map(Number); return (p[0] || 0) < 1 || (p[0] === 1 && (p[1] || 0) === 0 && (p[2] || 0) < 4); };
    const rows = (v.agentInfo || []).map(ag => `<li><a href="#/agent/${ag.id}"><b>${esc(ag.name)}</b></a> — ${ag.online ? 'на связи' : `<span style="color:var(--err)">нет связи с ${fmtTime(ag.lastSeen)}</span>`}, версия ${esc(ag.version || '?')}${old(ag.version) ? ' <span style="color:var(--warn)">— слишком старая, сканирование появилось в 1.0.4 (агент обновится сам в течение 6 ч или переустановите его)</span>' : ''}</li>`).join('');
    const anyOn = (v.agentInfo || []).some(ag => ag.online && !old(ag.version));
    head = `<div class="alert warning" style="border-left-color:var(--info)"><div>⟳</div><div><div class="t">Ожидание первого сканирования</div><div class="small">${anyOn ? 'Агент сканирует сеть примерно через минуту после очередного отчёта и затем раз в час; сканирование занимает до 5 минут. Если ожидание длится дольше 10 минут — откройте журнал агента на сервере (%ProgramData%\\NetMonitorAgent\\agent.log) или перезапустите службу NetMonitorAgent.' : 'Сканирование начнётся, когда подходящий агент выйдет на связь.'}</div>${rows ? `<ul class="small" style="margin:6px 0 0;padding-left:18px">${rows}</ul>` : ''}</div></div>`;
  }
  // two agents with the same name at one client: usually a namesake server of
  // another client attached here — its network shows up in this list
  const byName = {};
  (v.agentInfo || []).forEach(ag => { const k = String(ag.name).toLowerCase(); (byName[k] = byName[k] || []).push(ag); });
  const twins = Object.values(byName).filter(l => l.length > 1);
  if (twins.length) head = twins.map(l => `<div class="alert warning"><div>⚠</div><div><div class="t">У клиента два разных компьютера с именем ${esc(l[0].name)}</div><div class="small">Адреса: ${l.map(ag => `<a href="#/agent/${ag.id}">${esc(ag.remote || '?')}</a>`).join(', ')}. Обычно один из них — одноимённый сервер другого клиента, и в этом списке появляются устройства чужой сети. На странице «Агенты» назначьте ему правильного клиента (колонка «Клиент», различаются по адресу под именем). Найденные им устройства уйдут из этого списка сами.</div></div></div>`).join('') + head;
  const free = lanInstFree(v), freeKeys = new Set(free.map(d => d.key)), sel = lanSel(c.id);
  [...sel].forEach(k => { if (!freeKeys.has(k)) sel.delete(k); });
  const winFree = free.filter(d => d.smb), failed = free.filter(d => inst[d.ip]);
  const bulk = free.length ? `<div class="row" style="margin-top:10px;gap:6px;flex-wrap:wrap">
      <button class="btn sm" id="lan-sel-all" title="${winFree.length ? 'Отметить компьютеры без агента, у которых открыт общий доступ к файлам Windows (порт 445)' : 'Отметить все устройства без агента (кроме ИБП, принтеров, iDRAC/iLO и ESXi)'}">☑ Выбрать все ${winFree.length ? 'Windows (SMB) ' : ''}без агента (${winFree.length || free.length})</button>
      ${sel.size ? '<button class="btn sm ghost" id="lan-sel-none">Снять выбор</button>' : ''}
      ${failed.length ? `<button class="btn sm" id="lan-retry" title="Отметить компьютеры, где установка завершилась ошибкой, и повторить (логин нужно ввести заново)">↻ Повторить для ошибок (${failed.length})</button>` : ''}
      <button class="btn sm primary" id="lan-inst-sel" ${sel.size ? '' : 'disabled'}>⬇ Установить агента на выбранные (${sel.size})</button></div>` : '';
  const rows = devs.map(d => {
    const isMon = mon.has(d.ip);
    const st = (isMon ? '<span class="badge ok">в мониторинге</span>' : d.new ? '<span class="badge err">новое</span>' : '') +
      (d.zabbix ? (zon.has(d.ip) ? ' <span class="badge info" title="Данные получаются с Zabbix-агента">Zabbix</span>' : ` <span class="badge warn" title="На порту 10050 отвечает Zabbix-агент">Zabbix agent</span>`) : '') +
      (d.hw ? ` <span class="badge ${hon.has(d.ip) ? 'info' : 'warn'}" title="${esc(d.hwProduct || '')}">${hon.has(d.ip) ? 'RAID ✓' : d.hw === 'esxi' ? (/vcenter/i.test(d.hwProduct) ? 'vCenter' : 'ESXi') : 'iDRAC / iLO'}</span>` : '') +
      (d.snmp ? ` <span class="badge ${isMon ? 'info' : 'warn'}" title="${esc(d.snmpProduct || '')} — отвечает по SNMP (community «public»)">${d.snmp === 'ups' ? '🔋 ИБП' : '🖨 Принтер'}</span>` : '');
    const ins = inst[d.ip], canInst = freeKeys.has(d.key);
    return `<tr class="${d.new && !isMon ? 'lan-new' : ''}"><td>${canInst ? `<input type="checkbox" data-lan-sel="${esc(d.key)}" ${sel.has(d.key) ? 'checked' : ''} title="Отметить для установки агента">` : ''}</td><td class="mono">${esc(d.ip)}${d.smb ? ' <span class="badge" title="Открыт общий доступ к файлам Windows (порт 445): обычно компьютер или сервер Windows, иногда сетевое хранилище">SMB</span>' : ''}${d.ssh && !d.smb ? ' <span class="badge" title="Отвечает SSH (порт 22): обычно сервер Linux — агент ставится кнопкой «⬇ Агент» по SSH">SSH</span>' : ''}</td><td>${esc(d.name || '')}${agIP.has(d.ip) ? ' <span class="badge ok" title="На этом компьютере работает агент Zentrix CSL">агент</span>' : ''}${d.note ? `<div class="small muted">${esc(d.note)}</div>` : ''}${ins ? instLine(ins) : ''}</td><td>${esc(d.vendor || '')}</td>
      <td class="mono small">${esc(d.mac || '')}</td><td class="small">${d.ms ? Math.round(d.ms) + ' мс' : '<span class="muted" title="Не отвечает на ping, найдено по ARP">ARP</span>'}</td>
      <td class="small">${fmtTime(d.firstSeen)}</td><td class="small">${fmtTime(d.lastSeen)}</td><td>${st}</td>
      <td class="acts">${d.hw && !hon.has(d.ip) ? `<button class="btn sm primary" data-lan-hw="${esc(d.key)}" title="${esc(d.hwProduct || '')} — следить за RAID, дисками и датчиками сервера">Подключить RAID</button> ` : ''}${d.zabbix && isMon && !zon.has(d.ip) ? `<button class="btn sm primary" data-lan-zbx="${esc(d.key)}" title="Найден Zabbix agent — получать с него CPU, память, диски, службы">Подключить Zabbix</button> ` : ''}${isMon ? '' : `<button class="btn sm" data-lan-add="${esc(d.key)}">＋ В мониторинг</button>`}${d.new && !isMon ? ` <button class="btn sm" data-lan-known="${esc(d.key)}">Известное</button>` : ''}${d.mac ? ` <button class="btn sm" data-lan-wol="${esc(d.key)}" title="Включить компьютер по сети (Wake-on-LAN): агент клиента отправит magic-пакет на MAC. Нужно, чтобы Wake-on-LAN был включён в BIOS/UEFI и в свойствах сетевой карты, а какой-нибудь агент этого клиента был на связи">⏻ WOL</button>` : ''} ${canInst ? ` <button class="btn sm" data-lan-inst="${esc(d.key)}" title="${esc(v.installVia ? (d.ssh && !d.smb ? 'Главный агент ' + v.installVia + ' установит на этот сервер агента Zentrix CSL по SSH (нужен root или sudo)' : 'Главный агент ' + v.installVia + ' установит на этот компьютер агента Zentrix CSL (нужен логин администратора компьютера)') : 'Установить агента Zentrix CSL на этот компьютер')}">⬇ Агент</button>` : ''} <button class="btn sm ghost" data-lan-forget="${esc(d.key)}" title="Убрать из списка">✕</button></td></tr>`;
  });
  return head + `<div class="card"><div class="row"><h2 class="grow" style="margin:0">Устройства локальной сети</h2>
      ${v.installAgentId ? `<button class="btn sm" id="lan-scan" title="Сканировать сеть сейчас: главный агент ${esc(v.installVia || '')} опросит все адреса сети и пришлёт список устройств с ближайшим отчётом (до 5 минут). Работает и при выключенной автоустановке">📡 Сканировать сеть</button>` : ''}
      <button class="btn sm ${v.autoInstall ? 'primary' : ''}" id="lan-auto" title="Автоматически ставить агента на каждый новый компьютер сети: включите, укажите логин и пароль администратора — и появившееся устройство (не сервер Zentrix CSL, не в мониторинге, с открытым SMB) получит агента само">⚙ Автоустановка агентов${v.autoInstall ? ' · вкл' : ''}</button>
      <span class="small muted">${v.nets?.length ? 'Сеть: ' + esc(v.nets.join(', ')) + ' · ' : ''}${v.lastScan && !String(v.lastScan).startsWith('0001') ? 'сканирование: ' + fmtTime(v.lastScan) : ''}${devs.length ? ' · найдено: ' + devs.length : ''}${newN ? ` · <b style="color:var(--err)">новых: ${newN}</b>` : ''}</span></div>
    ${bulk}${devs.length ? `<table style="margin-top:10px"><tr><th></th><th>IP</th><th>Имя</th><th>Производитель</th><th>MAC</th><th>Ping</th><th>Впервые</th><th>Последний раз</th><th></th><th></th></tr>${moreBlock(rows, 'устройства', 12)}</table>` : '<div class="muted" style="margin-top:10px">Устройства ещё не найдены.</div>'}
    <p class="small muted" style="margin-top:10px">Устройства, добавленные в мониторинг, проверяет агент клиента изнутри сети: белый IP и VPN для них не нужны. «Новое» — устройство появилось после первого сканирования.</p></div>`;
}
// ⚙ Автоустановка агентов (1.0.117): глобальный режим — включается один
// раз, дальше каждый новый компьютер сети получает агента сам
// (server: autoinstall.go, маршрут /api/autoinstall).
async function autoInstallModal(reload) {
  let st = { on: false, user: '', hasPass: false, tries: [] };
  try { st = await api('GET', 'autoinstall'); } catch (e) { toast(e.message, 'err'); }
  const tries = (st.tries || []).map(t => `<li><b>${esc(t.device || t.ip)}</b> <span class="mono">${esc(t.ip)}</span>${t.client ? ' · ' + esc(t.client) : ''} — попыток: ${t.n}, ${t.done ? '<span class="badge ok">завершено</span>' : 'последняя: ' + fmtTime(t.last)}${t.why ? `<div class="small muted">${esc(t.why)}</div>` : ''}</li>`).join('');
  modal(`<h2>⚙ Автоустановка агентов</h2>
    <div class="small">Пока включена: в сети клиента появился <b>новый компьютер</b> (не в мониторинге, открыт общий доступ Windows — порт 445) — агент Zentrix CSL ставится на него автоматически, главным агентом клиента. Пропускаются: сам сервер Zentrix CSL, узлы в мониторинге, компьютеры где агент уже работает, ИБП, принтеры, ESXi и iDRAC/iLO.</div>
    <label class="row" style="gap:8px;align-items:center;margin-top:12px"><input type="checkbox" id="ai-on" ${st.on ? 'checked' : ''}> <b>Устанавливать агента на новые компьютеры автоматически</b></label>
    <div class="grid2" style="margin-top:10px"><label class="f"><span>Логин администратора</span><input id="ai-user" autocomplete="off" placeholder="ДОМЕН\\admin" value="${esc(st.user || '')}"></label>
      <label class="f"><span>Пароль</span><input id="ai-pass" type="password" autocomplete="new-password" placeholder="${st.hasPass ? 'сохранён — оставьте пустым' : 'пароль администратора'}"></label></div>
    <div class="small muted" style="margin-top:6px">🔒 Логин и пароль хранятся в файле данных сервера Zentrix CSL (как пароль RustDesk) и уходят главному агенту по защищённому каналу TLS вместе с каждой командой установки. Пустой пароль — оставить сохранённый. Нужна учётная запись администратора новых компьютеров (обычно администратор домена), на компьютерах — общий доступ к файлам (порт 445) и WMI.</div>
    ${tries.length ? `<div class="small" style="margin-top:10px"><b>Попытки:</b><ul class="small" style="max-height:160px;overflow:auto;padding-left:18px;margin:4px 0 0">${tries}</ul></div>` : ''}
    <div class="row" style="justify-content:flex-end;margin-top:14px;gap:8px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="ai-save">Сохранить</button></div>`);
  $('#ai-save').onclick = async () => {
    const body = { on: $('#ai-on').checked, user: $('#ai-user').value.trim(), password: $('#ai-pass').value };
    $('#ai-pass').value = '';
    try {
      await api('POST', 'autoinstall', body);
      body.password = '';
      closeModal();
      toast(body.on ? 'Автоустановка включена — новые компьютеры получат агента автоматически' : 'Автоустановка выключена', 'ok');
      reload();
    } catch (e) { body.password = ''; toast(e.message, 'err'); }
  };
}
// ---------------------------------------------------------------- ⬇ Программы (WPI, 1.0.172)
// Папка с установщиками живёт на компьютере ГЛАВНОГО агента: панель шлёт ему
// wpi-list (скан + sha256), показывает список с чекбоксами, а на выбранные
// компьютеры — sw-install: целевой агент качает файлы у главного по локальной
// сети (реле, пин TLS), проверяет контрольную сумму, ставит молча и сверяет
// установку со списком программ ПК. Панель файлы не хостит.
const WPI_SEL = { cid: '', files: new Set(), agents: new Set() };
function wpiSel(cid) {
  if (WPI_SEL.cid !== cid) { WPI_SEL.cid = cid; WPI_SEL.files = new Set(); WPI_SEL.agents = new Set(); }
  return WPI_SEL;
}
function wpiUpdBtn() {
  const b = $('#wpi-inst'); if (!b) return;
  const f = $$('[data-wpi-file]:checked').length, a = $$('[data-wpi-ag]:checked').length;
  b.disabled = !(f && a);
  b.textContent = f && a ? `Установить: ${f} × ${a}` : 'Установить';
}
// wpiPoll: после «Обновить список» опрашиваем кэш, пока не придёт новый at
// (у агента команда идёт до следующего отчёта — обычно 10–60 секунд).
function wpiPoll(st, c, prev) {
  if (st.wpiTimer) clearInterval(st.wpiTimer);
  const prevAt = prev.at || '';
  let n = 0;
  st.wpiTimer = setInterval(async () => {
    n++;
    if (st.tab !== 'wpi' || st.id !== c.id) { clearInterval(st.wpiTimer); st.wpiTimer = null; return; } // ушли со вкладки или клиента
    let v;
    try { v = await api('GET', `clients/${c.id}/wpi`); } catch (e) { return; }
    const changed = (v.at || '') !== prevAt;
    if (!changed && n < 45) return;
    clearInterval(st.wpiTimer); st.wpiTimer = null;
    st.wpiData = { cid: c.id, v };
    if (st.tab === 'wpi' && st.id === c.id) {
      const box = $('#wpi-box');
      if (box) { setHTML(box, wpiHTML(v, c, st.d && st.d.agents)); st.bindWpi(c, v); }
    }
    if (changed) toast(v.err ? 'Список папки: ' + v.err : 'Список программ обновлён', v.err ? 'err' : 'ok');
    else toast('Список ещё не пришёл — главный агент отчитается позже', 'err');
  }, 2000);
}
async function wpiInstall(c) {
  const sel = wpiSel(c.id);
  const files = [...sel.files], ags = [...sel.agents];
  if (!files.length || !ags.length) { toast('Отметьте программы и компьютеры', 'err'); return; }
  const nProg = files.length, nAg = ags.length;
  const pl = n => (n % 10 === 1 && n % 100 !== 11) ? 'у' : (n % 10 >= 2 && n % 10 <= 4 && (n % 100 < 12 || n % 100 > 14) ? 'ы' : 'ей');
  modal(`<h2>⬇ Установить ${nProg} программ${pl(nProg)} на ${nAg} ${nAg === 1 ? 'компьютер' : nAg < 5 ? 'компьютера' : 'компьютеров'}</h2>
    <div class="small" style="max-height:140px;overflow:auto;margin-bottom:8px">${files.map(esc).join('<br>')}</div>
    <p class="small muted">Каждый компьютер скачает файлы у главного агента по локальной сети, сверит контрольную сумму и установит молча; после установки компьютер сверяет программу со своим списком программ. Результат — в «Последних командах» на странице компьютера. Если файл в папке изменится после списка — установка честно остановится с ошибкой «файл изменился» (обновите список), остальные пачки ставятся.</p>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="wpi-ok">Установить на ${nAg}</button></div>`);
  $('#wpi-ok').onclick = async () => {
    closeModal();
    try {
      const r = await api('POST', `clients/${c.id}/wpi/install`, { files, agents: ags });
      sel.files.clear(); sel.agents.clear();
      if (r.queued && r.queued.length) toast(`Установка запущена на ${r.queued.length} — результат в «Последних командах»`, 'ok');
      const sk = r.skipped || [];
      if (sk.length) modal(`<h2>${r.queued && r.queued.length ? 'Запущено: ' + r.queued.length + ', пропущено: ' + sk.length : 'Установка не запущена'}</h2>
        <ul class="small" style="max-height:260px;overflow:auto;padding-left:18px">${sk.map(x => `<li>${esc(x.host)} — ${esc(x.why)}</li>`).join('')}</ul>
        <div class="row" style="justify-content:flex-end"><button class="btn primary" data-ui="close">Понятно</button></div>`);
      const st = views.client, box = $('#wpi-box');
      if (box && st.wpiData && st.wpiData.cid === c.id) { setHTML(box, wpiHTML(st.wpiData.v, c, st.d && st.d.agents)); st.bindWpi(c, st.wpiData.v); }
    } catch (e) { toast(e.message, 'err'); }
  };
}
function wpiHTML(v, c, agents) {
  const sel = wpiSel(c.id);
  const canEdit = typeof canEditServer === 'function' ? canEditServer() : true;
  const progs = v.programs || [];
  const ags = (agents || []).filter(a => !a.source);
  const mainOk = !!v.mainId;
  const mainLine = mainOk
    ? `Главный агент: <b>${esc(v.main)}</b> — папка должна быть на этом компьютере`
    : `<span style="color:var(--err)">${esc(v.mainWhy || 'нет главного агента')}</span>`;
  const at = v.at ? `список от ${fmtTime(v.at)}` : 'список ещё не запрашивался';
  const progRows = progs.map(p => {
    const quiet = (p.args && p.args.length) || p.file.toLowerCase().endsWith('.msi')
      ? '<span title="Тихая установка: msi /qn или аргументы из wpi.json">🔇</span>'
      : '<span style="color:var(--warn)" title="Для этого exe в wpi.json нет тихих аргументов — установка может показать окно">⚠️</span>';
    return `<label class="row" style="gap:8px;padding:3px 0;align-items:center"><input type="checkbox" data-wpi-file="${esc(p.file)}" ${sel.files.has(p.file) ? 'checked' : ''} ${canEdit && mainOk ? '' : 'disabled'}>
      <span class="grow">${esc(p.name)}</span><span class="small muted">${esc(p.file)}</span>
      <span class="small muted">${p.size ? (p.size / 1048576).toFixed(1) + ' МБ' : ''}</span>${quiet}</label>`;
  }).join('');
  const agRows = ags.map(a => {
    const old = !a.version || verLess(a.version, '1.0.172');
    const via = a.viaRelay && a.viaRelay === v.mainId;
    return `<label class="row" style="gap:8px;padding:3px 0;align-items:center"><input type="checkbox" data-wpi-ag="${esc(a.id)}" ${sel.agents.has(a.id) ? 'checked' : ''} ${canEdit && !old && mainOk ? '' : 'disabled'}>
      <span class="grow">${esc(a.hostname || a.id)}</span>
      ${old ? `<span class="small" style="color:var(--err)" title="Команды установки появились в 1.0.172 — обновите агента на этом компьютере">нужен 1.0.172+</span>` : `<span class="small muted">${esc(a.version)}</span>`}
      <span class="small">${a.online ? '🟢' : '⚪'}</span>
      <span class="small muted" title="${via ? 'Файлы качает у главного агента по локальной сети' : 'Файлы качает у главного агента по его адресу (реле)'}">${via ? 'через главного' : 'напрямую'}</span></label>`;
  }).join('');
  const notes = (v.notes || []).map(esc).join('<br>');
  return `<div class="card">
    <div class="row" style="align-items:center"><h2 class="grow" style="margin:0">⬇ Программы (папка WPI)</h2>
      <button class="btn sm" id="wpi-refresh" ${canEdit && mainOk ? '' : 'disabled'} title="Попросить главный агент пересканировать папку">⟳ Обновить список</button></div>
    <div class="small muted" style="margin-top:4px">${mainLine}. Панель не хостит файлы: установщики скачиваются с главного агента по локальной сети.</div>
    <div class="row" style="gap:8px;margin-top:8px;align-items:center">
      <input id="wpi-folder" style="flex:1" placeholder="Папка с установщиками, например D:\\WPI" value="${esc(v.folder || '')}" ${canEdit ? '' : 'disabled'}>
      <button class="btn sm" id="wpi-folder-save" ${canEdit ? '' : 'disabled'} title="Сохранить папку в настройках клиента">💾 Сохранить папку</button></div>
    ${v.err ? `<div class="alert danger" style="margin-top:8px"><div>⚠</div><div class="small">${esc(v.err)}</div></div>` : ''}
    <div class="small muted" style="margin-top:6px">${at}${notes ? '<br>' + notes : ''}</div>
    <div style="margin-top:10px"><b>Программы</b> <span class="small muted">— из папки .msi/.exe; тихие аргументы и подпись — из wpi.json</span></div>
    <div style="max-height:260px;overflow:auto">${progRows || '<div class="muted">Пока нет списка — укажите папку и нажмите «Обновить список».</div>'}</div>
    <div style="margin-top:10px"><b>Компьютеры</b></div>
    <div style="max-height:220px;overflow:auto">${agRows || '<div class="muted">У клиента нет агентов.</div>'}</div>
    <div class="row" style="margin-top:12px;gap:8px;align-items:center">
      <button class="btn primary" id="wpi-inst" disabled>Установить</button>
      <span class="small muted">Отметьте программы и компьютеры — файлы и параметры берутся из последнего списка.</span></div>
  </div>`;
}
function bindLan(c, v, reload) {
  const dev = k => (v.devices || []).find(d => d.key === k);
  const sel = lanSel(c.id), free = lanInstFree(v);
  const redraw = () => { const box = $('#lan-box'); if (box) { setHTML(box, lanHTML(v, c)); bindLan(c, v, reload); } };
  $$('[data-lan-sel]').forEach(b => b.onchange = () => { if (b.checked) sel.add(b.dataset.lanSel); else sel.delete(b.dataset.lanSel); redraw(); });
  const sa = $('#lan-sel-all'); if (sa) sa.onclick = () => { const w = free.filter(d => d.smb || d.ssh); (w.length ? w : free).slice(0, 50).forEach(d => sel.add(d.key)); redraw(); };
  const au = $('#lan-auto'); if (au) au.onclick = () => autoInstallModal(reload);
  const sc = $('#lan-scan'); if (sc) sc.onclick = () => act(() => api('POST', `agents/${v.installAgentId}/command`, { action: 'lan-scan' }), 'Сканирование сети запущено').then(reload);
  const sn = $('#lan-sel-none'); if (sn) sn.onclick = () => { sel.clear(); redraw(); };
  // Лёгкая версия агента (1.0.295): галочка в окнах установки — только
  // для Windows; по умолчанию включена, если у клиента уже есть лёгкие агенты
  const lightDef = (S.st?.agents || []).some(a => a.clientId === c.id && a.light);
  const lightChk = (on, note) => `<label class="chk" style="margin-top:8px" title="Только мониторинг: без удалённых команд, установки программ, RustDesk, удалённой помощи и самообновления — для организаций со строгой безопасностью"><input type="checkbox" id="li-light" ${on ? 'checked' : ''}> <b>Лёгкая версия агента (Light)</b> — только мониторинг сбоев и отказов оборудования, без удалённых команд и самообновления${note ? ' <span class="muted">' + note + '</span>' : ''}</label>`;
  const instMany = () => {
    const list = free.filter(d => sel.has(d.key));
    if (!list.length) return;
    if (list.length > 50) { toast('За один раз — не больше 50 компьютеров', 'err'); return; }
    if (!v.installVia) {
      modal(`<h2>⬇ Установка агента</h2><div class="alert warning"><div>⚠</div><div class="small">Сейчас установка невозможна: ${esc(v.installWhy || 'нет главного агента')}.</div></div>
        <div class="row" style="justify-content:flex-end"><button class="btn primary" data-ui="close">Понятно</button></div>`);
      return;
    }
    modal(`<h2>⬇ Установить агента на ${list.length} ${list.length === 1 ? 'компьютер' : list.length < 5 ? 'компьютера' : 'компьютеров'}</h2>
      <div class="small" style="max-height:140px;overflow:auto;margin-bottom:8px">${list.map(d => `<span class="mono">${esc(d.ip)}</span>${d.name ? ' ' + esc(d.name) : ''}${d.ssh && !d.smb ? ' <span class="badge">SSH</span>' : d.smb ? ' <span class="badge">SMB</span>' : ''}`).join('<br>')}</div>
      <div class="row" style="margin-bottom:8px"><label class="f" style="margin-right:12px"><span>Система</span><select id="li-os">
        <option value="auto" selected>Авто — по сканированию (SSH → Linux, SMB → Windows)</option>
        <option value="linux">Linux (по SSH)</option>
        <option value="win">Windows (SMB/WMI)</option>
      </select></label><span class="small muted">Сканер видит только порты — способ можно задать вручную</span></div>
      ${lightChk(lightDef, '(для Windows; на Linux ставится обычный агент)')}
      <p class="small muted">Главный агент <b>${esc(v.installVia)}</b> один раз скачает установщик (последний релиз, подпись проверяется) и установит агента на компьютеры по очереди — <b>по 3 одновременно</b>: на Windows — через ADMIN$ и WMI (если WMI закрыт брандмауэром — через диспетчер служб, как PsExec), на Linux — по SSH. Ошибка на одном компьютере не останавливает остальные. Новые агенты передают данные через главного агента.</p>
      <div class="grid2"><label class="f"><span>Логин (Windows: ДОМЕН\\admin, Linux: root)</span><input id="li-user" autocomplete="off" placeholder="ДОМЕН\\admin или root"></label>
      <label class="f"><span>Пароль</span><input id="li-pass" type="password" autocomplete="new-password"></label></div>
      <div class="small muted" style="margin-top:6px">🔒 Логин и пароль вводятся один раз для всех выбранных компьютеров, уходят главному агенту одной командой по защищённому каналу и <b>нигде не сохраняются</b>; агент забывает их, когда установка на последний компьютер закончится. Для Windows — учётная запись администратора (обычно администратор домена), на компьютерах — общий доступ к файлам (порт 445) и WMI; для Linux — root или sudo, вход по паролю разрешён, установлен curl или wget.</div>
      <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="li-ok">Установить на ${list.length}</button></div>`);
    $('#li-ok').onclick = async () => {
      const body = { keys: list.map(d => d.key), login: $('#li-user').value.trim(), password: $('#li-pass').value, method: $('#li-os') ? $('#li-os').value : 'auto', light: !!$('#li-light')?.checked };
      if (!body.login || !body.password) { toast('Укажите логин и пароль', 'err'); return; }
      $('#li-pass').value = '';
      closeModal();
      try {
        const r = await api('POST', `lan/${c.id}/install-batch`, body);
        body.password = '';
        sel.clear();
        const st = r.started || [], sk = r.skipped || [];
        if (st.length) toast(`Установка запущена на ${st.length} — главный агент получит команду со следующим отчётом`, 'ok');
        if (sk.length) modal(`<h2>${st.length ? 'Запущено: ' + st.length + ', пропущено: ' + sk.length : 'Установка не запущена'}</h2>
          <ul class="small" style="max-height:260px;overflow:auto;padding-left:18px">${sk.map(x => `<li><span class="mono">${esc(x.ip)}</span>${x.name ? ' ' + esc(x.name) : ''} — ${esc(x.why)}</li>`).join('')}</ul>
          <div class="row" style="justify-content:flex-end"><button class="btn primary" data-ui="close">Понятно</button></div>`);
      } catch (e) { body.password = ''; toast(e.message, 'err'); }
      reload();
    };
  };
  const is = $('#lan-inst-sel'); if (is) is.onclick = instMany;
  const rt = $('#lan-retry'); if (rt) rt.onclick = () => {
    const inst = {}; (v.installs || []).forEach(i => { if (!inst[i.target]) inst[i.target] = i; });
    sel.clear(); free.filter(d => inst[d.ip]).slice(0, 50).forEach(d => sel.add(d.key)); redraw(); instMany();
  };
  $$('[data-lan-inst]').forEach(b => b.onclick = () => {
    const d = dev(b.dataset.lanInst); if (!d) return;
    const linAuto = d.ssh && !d.smb;
    if (!v.installVia) {
      modal(`<h2>⬇ Установка агента на ${esc(d.ip)}</h2><div class="alert warning"><div>⚠</div><div class="small">Сейчас установка невозможна: ${esc(v.installWhy || 'нет главного агента')}.</div></div>
        <p class="small muted">Агента устанавливает главный агент клиента изнутри сети — VPN и белый IP компьютеру не нужны. Или установите агента вручную командой с вкладки «Агент мониторинга».</p>
        <div class="row" style="justify-content:flex-end"><button class="btn primary" data-ui="close">Понятно</button></div>`);
      return;
    }
    // выбор Windows/Linux (1.0.229): авто — по данным сканирования (SSH без
    // SMB → Linux); сканер мог ошибиться — способ можно задать вручную
    let m = 'auto', light = lightDef;
    const render = () => {
      const prev = { u: $('#li-user') ? $('#li-user').value : '', p: $('#li-pass') ? $('#li-pass').value : '' };
      const lin = m === 'linux' || (m === 'auto' && linAuto);
      const label = m === 'auto' ? 'авто (по сканированию: ' + (linAuto ? 'SSH — Linux)' : 'SMB — Windows)') : m === 'linux' ? 'Linux (SSH)' : 'Windows (SMB/WMI)';
      modal(`<h2>⬇ Установить агента на ${esc(d.name || d.ip)}</h2>
      <div class="row" style="margin-bottom:8px"><label class="f" style="margin-right:12px"><span>Система</span><select id="li-os">
        <option value="auto" ${m === 'auto' ? 'selected' : ''}>Авто — по сканированию (${linAuto ? 'SSH, Linux' : 'SMB, Windows'})</option>
        <option value="linux" ${m === 'linux' ? 'selected' : ''}>Linux (по SSH)</option>
        <option value="win" ${m === 'win' ? 'selected' : ''}>Windows (SMB/WMI)</option>
      </select></label><span class="small muted">Сканер видит только порты: если распознал неверно — задайте способ вручную</span></div>
      ${lin ? `<p class="small muted">${esc(d.ip)}${d.vendor ? ' · ' + esc(d.vendor) : ''}. Главный агент <b>${esc(v.installVia)}</b> подключится к серверу по SSH (порт 22), запишет скрипт установки и выполнит его: скрипт сам скачает архив агента у главного агента, сверит контрольную сумму и поставит службу systemd — интернет на сервере не нужен. Ключ SSH-хоста запоминается при первой установке (повторное подключение к подменённому серверу невозможно).</p>
      <div class="grid2"><label class="f"><span>Логин (root или sudo)</span><input id="li-user" autocomplete="off" placeholder="root"></label>
      <label class="f"><span>Пароль</span><input id="li-pass" type="password" autocomplete="new-password"></label></div>
      <div class="small muted" style="margin-top:6px">🔒 Логин и пароль используются один раз: передаются главному агенту по защищённому каналу вместе с командой и <b>нигде не сохраняются</b> — ни в Zentrix CSL, ни на агенте, ни в журналах. На сервере должен быть разрешён вход по паролю (PasswordAuthentication yes в /etc/ssh/sshd_config) и установлен curl или wget.</div>`
      : `${lightChk(light, '')}
      <p class="small muted">${esc(d.ip)}${d.vendor ? ' · ' + esc(d.vendor) : ''}. Главный агент <b>${esc(v.installVia)}</b> скопирует установщик ${light ? '<b>лёгкой версии</b> агента (ZentrixCSL-Agent-Light-Setup' : 'агента ('}, последний релиз, подпись проверяется) на компьютер через общий ресурс ADMIN$ и запустит его через WMI, а если WMI закрыт брандмауэром — через диспетчер служб. Новый агент будет передавать данные через главного агента — по локальной сети, без VPN.</p>
      <div class="grid2"><label class="f"><span>Администратор компьютера</span><input id="li-user" autocomplete="off" placeholder="ДОМЕН\\admin"></label>
      <label class="f"><span>Пароль</span><input id="li-pass" type="password" autocomplete="new-password"></label></div>
      <div class="small muted" style="margin-top:6px">🔒 Логин и пароль используются один раз: передаются главному агенту по защищённому каналу вместе с командой и <b>нигде не сохраняются</b> — ни в Zentrix CSL, ни на агенте, ни в журналах. Нужна учётная запись администратора этого компьютера (обычно администратор домена). На компьютере должны быть доступны общий доступ к файлам (порт 445) и WMI — в домене они обычно открыты.</div>`}
      <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="li-ok">Установить${!lin && light ? ' Light' : ''} (${esc(label)})</button></div>`);
      if (prev.u) $('#li-user').value = prev.u;
      if (prev.p) $('#li-pass').value = prev.p;
      $('#li-os').onchange = e => { m = e.target.value; render(); };
      const lc = $('#li-light'); if (lc) lc.onchange = e => { light = e.target.checked; render(); };
      $('#li-ok').onclick = () => {
        const body = { key: d.key, login: $('#li-user').value.trim(), password: $('#li-pass').value };
        if (!lin) body.light = light;
        if (!body.login || !body.password) { toast('Укажите логин и пароль', 'err'); return; }
        $('#li-pass').value = '';
        closeModal();
        act(() => api('POST', `lan/${c.id}/install${lin ? '-linux' : ''}`, body), lin ? 'SSH-установка запущена — главный агент получит команду со следующим отчётом' : 'Установка запущена — главный агент получит команду со следующим отчётом').then(reload, () => { });
      };
    };
    render();
  });
  $$('[data-lan-known]').forEach(b => b.onclick = () => act(() => api('POST', `lan/${c.id}/known`, { key: b.dataset.lanKnown }), 'Отмечено как известное').then(reload));
  $$('[data-lan-wol]').forEach(b => b.onclick = () => act(() => api('POST', `lan/${c.id}/wol`, { key: b.dataset.lanWol }), 'Magic-пакет отправлен — компьютер просыпается обычно 5–20 секунд').then(reload));
  $$('[data-lan-forget]').forEach(b => b.onclick = () => act(() => api('POST', `lan/${c.id}/forget`, { key: b.dataset.lanForget }), 'Убрано из списка').then(reload));
  $$('[data-lan-zbx]').forEach(b => b.onclick = async () => {
    const d = dev(b.dataset.lanZbx); if (!d) return;
    if (!await confirmBox(`Найден Zabbix agent на ${d.ip}. Подключить? Агент Zentrix CSL клиента будет опрашивать его (CPU, память, диски, службы, процессы 1С). В конфигурации Zabbix-агента в Server= должен быть указан IP компьютера с агентом Zentrix CSL.`, 'Подключить')) return;
    act(() => api('POST', `lan/${c.id}/zabbix`, { key: d.key }), 'Zabbix-агент подключён').then(() => { poll(); reload(); });
  });
  $$('[data-lan-hw]').forEach(b => b.onclick = () => {
    const d = dev(b.dataset.lanHw); if (!d) return;
    const esxi = d.hw === 'esxi', isMon = (v.monitored || []).includes(d.ip), tls = S.st?.settings?.agentTls;
    modal(`<h2>${esxi ? '🧱 Мониторинг RAID через ESXi' : '🔧 Мониторинг RAID через iDRAC / iLO'}</h2>
      <p class="small muted">${esc(d.ip)} · <b>${esc(d.hwProduct || '')}</b>. Опрашивать будет агент ${esc(d.agent || 'клиента')} изнутри сети (нужна версия 1.0.20+).${isMon ? ' Узел с этим адресом уже в мониторинге — к нему добавится опрос оборудования.' : ' Будет добавлен узел «' + (esxi ? 'Хост VMware ESXi' : 'iDRAC / iLO') + '».'}</p>
      ${tls ? '' : '<div class="alert warning"><div>⚠</div><div class="small"><b>TLS для агентов выключен.</b> Пароль устройства передаётся агенту только по защищённому каналу — включите «Шифрование TLS» в Настройки → «Агенты на серверах клиентов», иначе опрос не начнётся. Агенты, установленные с адресом http://, после этого перенастройте командой с вкладки «Агент мониторинга» («Изменить настройки уже установленного агента»).</div></div>'}
      <div class="grid2">${isMon ? '' : `<label class="f"><span>Название</span><input id="lh-name" value="${esc(d.name || '')}" placeholder="${esxi ? 'esx01' : 'iDRAC сервера 1С'}"></label>`}
      <label class="f"><span>Логин (только чтение)</span><input id="lh-login" autocomplete="off" placeholder="${esxi ? 'netmonitor' : 'monitor'}"></label>
      <label class="f"><span>Пароль</span><input id="lh-pass" type="password" autocomplete="new-password"></label></div>
      <div class="small muted" style="margin-top:6px">${esxi
        ? 'Заведите на ESXi отдельного пользователя: <b>Управление → Безопасность и пользователи → Пользователи → Добавить</b>, затем <b>Хост → Действия → Разрешения → Добавить</b> → этот пользователь, роль <b>Read-only</b>. RAID виден, если в «Монитор → Оборудование → Хранилище» есть контроллер и диски (нужен CIM-провайдер производителя — он есть в образах Dell/HPE/Lenovo).'
        : 'Заведите пользователя с правами только на чтение: iDRAC — <b>iDRAC Settings → Users → Local Users</b>, роль <b>Read Only</b>; iLO — <b>Administration → User Administration</b>, только «Login». Redfish должен быть включён (по умолчанию включён).'}</div>
      <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="lh-ok">Подключить</button></div>`);
    $('#lh-ok').onclick = () => {
      const body = { key: d.key, name: $('#lh-name')?.value.trim() || '', login: $('#lh-login').value.trim(), password: $('#lh-pass').value };
      if (!body.login || !body.password) { toast('Укажите логин и пароль', 'err'); return; }
      closeModal();
      act(() => api('POST', `lan/${c.id}/hw`, body), 'Мониторинг RAID подключён — данные появятся через 1–3 минуты (страница «Агенты»)').then(() => { poll(); reload(); });
    };
  });
  $$('[data-lan-add]').forEach(b => b.onclick = () => {
    const d = dev(b.dataset.lanAdd); if (!d) return;
    const guess = d.snmp === 'ups' || d.snmp === 'printer' ? d.snmp : d.hw === 'esxi' ? 'esxi' : d.hw ? 'bmc' : /hikvision|dahua/i.test(d.vendor) ? 'camera' : /synology/i.test(d.vendor) ? 'nas' : /mikrotik|keenetic|zyxel|tp-link|ubiquiti/i.test(d.vendor) ? 'router' : /виртуальная|supermicro/i.test(d.vendor) ? 'server' : 'other';
    modal(`<h2>Добавить в мониторинг</h2><p class="small muted">${esc(d.ip)}${d.vendor ? ' · ' + esc(d.vendor) : ''}${d.mac ? ' · ' + esc(d.mac) : ''}. Устройство будет проверять агент ${esc(d.agent || 'клиента')} (ping). Порты и HTTP-проверку можно добавить потом в настройках клиента.</p>
      <div class="grid2"><label class="f"><span>Название</span><input id="la-name" value="${esc(d.name || '')}" placeholder="Принтер бухгалтерии"></label>
      <label class="f"><span>Тип</span><select id="la-kind">${Object.entries(KINDS).map(([k, [ic, t]]) => `<option value="${k}" ${k === (d.zabbix && guess === 'other' ? 'server' : guess) ? 'selected' : ''}>${ic} ${t}</option>`).join('')}</select></label></div>
      ${d.snmp ? `<div class="small" style="margin-top:8px">${d.snmp === 'ups' ? '🔋' : '🖨'} <b>${esc(d.snmpProduct || '')}</b> отвечает по SNMP — агент будет опрашивать ${d.snmp === 'ups' ? 'заряд батареи, нагрузку, работу от батареи и необходимость замены батареи' : 'уровень тонера, счётчик страниц и ошибки (замятие, нет бумаги, открыта крышка)'}.</div>` : ''}
      ${d.zabbix ? `<label class="chk" style="margin-top:8px"><input type="checkbox" id="la-zbx" checked> <b>Найден Zabbix agent — получать с него данные мониторинга</b> (CPU, память, диски, службы; в Server= Zabbix-агента должен быть IP компьютера с агентом Zentrix CSL)</label>` : ''}
      <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="la-ok">Добавить</button></div>`);
    $('#la-ok').onclick = () => { const name = $('#la-name').value.trim(), kind = $('#la-kind').value, zabbix = !!$('#la-zbx')?.checked; closeModal(); act(() => api('POST', `lan/${c.id}/add`, { key: d.key, name, kind, zabbix }), 'Устройство добавлено в мониторинг').then(() => { poll(); reload(); }); };
  });
}
function vpnOptions(sel) {
  const ads = S.st?.vpn?.adapters || [];
  return vpnKinds().map(k => {
    const n = ads.filter(a => a.kind === k.id).length;
    return `<option value="${k.id}" ${sel === k.id ? 'selected' : ''}>${n ? '● ' : ''}${esc(k.title)}${n ? ' — подключён' + (n > 1 ? ' (' + n + ')' : '') : ''}</option>`;
  }).join('');
}
function vpnHint(kind) {
  const k = vpnKinds().find(x => x.id === kind) || {};
  return k.hint || 'IP узла в сети VPN';
}
function vpnAdaptersModal() {
  const ads = S.st?.vpn?.adapters || [];
  modal(`<h2>Сетевые адаптеры этого компьютера</h2>
    <p class="small muted">Через эти адаптеры Zentrix CSL проверяет узлы с подключением «Через VPN». Тип VPN определяется по имени и драйверу адаптера. Если ваш VPN не распознан, выберите у узла «Другой VPN» и укажите имя адаптера из этого списка.</p>
    <table><tr><th>Адаптер</th><th>VPN</th><th>IP</th><th>Драйвер</th></tr>${ads.map(a => `<tr><td><span class="copy" data-copy="${esc(a.name)}">${esc(a.name)}</span></td><td>${a.kind ? `<span class="badge vpn">${esc(a.title)}</span>` : '<span class="muted">—</span>'}</td><td class="mono">${esc(a.net || a.ip)}</td><td class="small muted">${esc(a.desc || '')}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">Активных адаптеров нет</td></tr>'}</table>
    <p class="small muted">Поддерживаются: ${vpnKinds().filter(k => k.id !== 'other').map(k => esc(k.title)).join(', ')}.</p>
    <div class="row" style="justify-content:flex-end"><button class="btn primary" data-ui="close">Закрыть</button></div>`);
  $('.modal-box').classList.add('wide');
}
function hostInfo(h) {
  if (!h) return;
  const kv = (k, v, cp) => v ? `<div>${k}</div><div>${cp ? `<span class="copy" data-copy="${esc(v)}">${esc(v)}</span>` : esc(v)}</div>` : '';
  $('.modal-box').classList.add('wide');
  const hal = (S.st?.alerts || []).filter(a => a.active && a.hostId === h.id).sort(alSort);
  const hcl = (S.st?.clients || []).find(c => (c.hosts || []).some(x => x.id === h.id));
  modal(`<h2>${kindIcon(h.kind)} ${esc(h.name)}</h2>
  ${hal.length ? `<div class="hi-alerts">${alertsHTML(hal)}</div>` : ''}
  <div class="row hi-top"><span id="hi-qa">${quickActions(h)}</span>${hcl && !hcl.paused && canMute() ? `<button class="btn sm" id="hi-pause" title="Обслуживание клиента «${esc(hcl.name)}» на 1 час: проверки и уведомления приостановлены">⏸ Обслуживание 1 ч</button>` : ''}</div>
  <div class="kv">
    ${kv('Тип', (KINDS[h.kind] || KINDS.other)[1])}${kv('Модель', h.model)}${kv('Подключение', CONN[h.conn] + (isVpnConn(h) ? ': ' + vpnTitle(h.vpn) : h.conn === 'agent' ? ' — ' + (h.agent || 'любой агент клиента') : ''))}
    ${kv(h.conn === 'agent' ? 'IP в локальной сети' : 'Белый IP / DNS', h.address, true)}${isVpnConn(h) ? kv('IP в сети VPN', h.vpnIp, true) + kv('VPN-адаптер', h.vpnAdapter) + kv('Сеть VPN', h.vpnNetwork) : ''}${kv('Последняя проверка', h.status.viaLabel)}
    ${kv('TCP-порты', h.tcpPorts)}${kv('HTTP', h.httpUrl)}${kv('Логин', h.login, true)}${kv('Пароль', h.password ? '••••••' : '')}
  </div>${h.password ? `<button class="btn sm" style="margin-top:8px" data-copy="${esc(h.password)}" data-reveal="Пароль узла «${esc(h.name || h.address)}»" data-reveal-client="${esc(c ? c.id : '')}">Копировать пароль</button>` : ''}
  ${h.notes ? `<h3>Заметки</h3><div class="pre">${esc(h.notes)}</div>` : ''}
  ${h.status.lastError ? `<h3>Последняя ошибка</h3><div class="pre" style="color:var(--err)">${esc(h.status.lastError)}</div>${agentFixBtn(h.status)}${agentAltBtn(h.status, h.id)}` : ''}
  ${hostAgentHTML(h)}
  ${hostAgent(h) ? '<div id="hi-sched"><h3>Шедулер</h3><div class="small muted">Загрузка заданий планировщика…</div></div>' : ''}
  ${zabbixHTML(h)}
  ${hwHTML(h)}
  ${devHTML(h)}
  ${h.status.snmp ? `<h3>SNMP</h3>${snmpHTML(h.status.snmp)}${h.status.snmp.sysDescr ? `<div class="small muted">${esc(h.status.snmp.sysDescr)}</div>` : ''}` : ''}
  ${h.cfg && h.conn !== 'agent' ? '<div id="hi-router"><h3>Состояние и копии конфигурации</h3><div class="muted small">Загрузка…</div></div>' : ''}
  <div class="row" style="margin-top:12px"><h3 class="grow" style="margin:0">История</h3><span id="hi-period">${periodChips(7)}</span></div><div id="hi-hist"></div>
  <div class="row" style="justify-content:flex-end;margin-top:14px">
    ${h.conn !== 'vpn' && h.address ? `<button class="btn" data-copy="mstsc /v:${esc(h.address)}">RDP-команда</button>` : ''}
    ${isVpnConn(h) && h.vpnIp ? `<button class="btn" data-copy="mstsc /v:${esc(h.vpnIp)}">RDP через ${esc(vpnShort(h.vpn))}</button>` : ''}
    <button class="btn" id="hi-diag" title="Выяснить причину недоступности">🔎 Диагностика</button><button class="btn" id="hi-check">⟳ Проверить</button><button class="btn primary" data-ui="close">Закрыть</button></div>`);
  $('#hi-check').onclick = () => { act(() => api('POST', 'check', { id: h.id }), 'Проверка запущена'); closeModal(); };
  $('#hi-diag').onclick = () => diagnose(h.id, h.name);
  bindAlerts('#modal .hi-alerts');
  const hp = $('#hi-pause'); if (hp) hp.onclick = () => { closeModal(); act(() => api('POST', `clients/${hcl.id}/pause`, { paused: true, minutes: 60 }), `«${hcl.name}»: обслуживание на 1 час`).then(poll); };
  bindQuick('#modal');
  $$('#hi-period .chip').forEach(c => c.onclick = () => hostHistory(h, +c.dataset.days));
  hostHistory(h, 7);
  if ($('#hi-router')) routerPanel(h);
  if ($('#hi-agent')) hostAgentDetails(h, $('#hi-agent').dataset.agent);
  if (hcl && $('#hi-sched')) { const ha = hostAgent(h); if (ha) hiSchedLoad(h, hcl, ha); }
}

// The agent installed on this host (agentSummary.hostId — the same computer,
// by name or IP): the host window shows what the agent sees — load, disks,
// security, open problems — and leads to the full server page. A server or PC
// without an agent gets a hint: only availability is visible.
function hostAgent(h) {
  return (S.st?.agents || []).find(a => a.hostId === h.id && !a.source);
}
function hostAgentHTML(h) {
  const a = hostAgent(h);
  if (!a) {
    if (!['server', 'pc'].includes(h.kind) || (S.st?.agents || []).some(x => x.hostId === h.id)) return '';
    const cl = (S.st?.clients || []).find(c => (c.hosts || []).some(x => x.id === h.id));
    return `<div class="hi-noagent small"><b>⛁ Агента на этом компьютере нет</b> — видна только доступность.
      Агент Zentrix CSL покажет диски, журнал безопасности, службы, 1С и резервные копии.
      ${cl ? `<a href="#/client/${esc(cl.id)}/agent" data-ui="close">Как установить агента →</a>` : ''}</div>`;
  }
  const al = (S.st?.alerts || []).filter(x => x.active && x.agentId === a.id);
  const diskC = a.diskMinPct < 10 ? 'errc' : a.diskMinPct < 20 ? 'warnc' : '';
  return `<div class="hi-agent" id="hi-agent" data-agent="${esc(a.id)}">
    <div class="row"><h3 class="grow" style="margin:0">⛁ Сервер с агентом: ${esc(a.hostname)}</h3>
      <a class="btn sm primary" href="#/agent/${esc(a.id)}">Открыть сервер →</a></div>
    <div class="small ${a.online || a.pc ? 'muted' : 'errc'}">${a.online ? 'на связи' : (a.pc ? 'выключен, не на связи с ' : 'агент не на связи с ') + fmtTime(a.lastSeen)}${a.os ? ' · ' + esc(a.os) : ''}${a.version ? ' · агент ' + esc(a.version) : ''}${a.uptime ? ' · работает ' + dur(a.uptime) : ''}${a.pendingReboot ? ' · <span class="warnc">требуется перезагрузка</span>' : ''}</div>
    <div class="hi-ag-tiles"><div><b>${pct(a.cpu)}</b><span>ЦП</span></div><div><b>${pct(a.mem)}</b><span>ОЗУ</span></div>
      <div><b class="${diskC}">${a.diskMinPct != null ? pct(a.diskMinPct) : '—'}</b><span>свободно ${esc(a.diskMin || 'на диске')}</span></div>
      <div><b class="${a.problems ? 'errc' : ''}">${a.problems || 0}</b><span>проблем</span></div></div>
    ${al.length ? `<div class="hi-ag-al">${al.slice(0, 6).map(x => `<div class="small"><span class="${x.severity === 'critical' ? 'errc' : 'warnc'}">●</span> ${esc(x.title.replace(/^[^:]*: /, ''))}${x.message ? ` <span class="muted">— ${esc(x.message.slice(0, 160))}</span>` : ''}</div>`).join('')}${al.length > 6 ? `<div class="small muted">и ещё ${al.length - 6}</div>` : ''}</div>` : ''}
    <div id="hi-ag-more" class="small muted">Загрузка дисков и безопасности…</div></div>`;
}
async function hostAgentDetails(h, id) {
  let d;
  try { d = await api('GET', 'agents/' + id); } catch (e) { const m = $('#hi-ag-more'); if (m) m.textContent = e.message; return; }
  const box = $('#hi-ag-more');
  if (!box || $('#hi-agent')?.dataset.agent !== id) return; // the window was closed or changed
  const r = d.agent?.report || {}, s = S.st?.settings || {}, v = d.security;
  const disks = (r.disks || []).map(dk => `<tr><td><b>${esc(dk.mount)}</b> <span class="muted">${esc(dk.label || '')}</span></td><td style="width:45%">${diskBar(d.agent, dk, s)}</td><td class="nowrap">${gb(dk.free)} из ${gb(dk.total)}</td></tr>`).join('');
  const SEC = { ok: ['ok', 'норма'], warn: ['warn', 'внимание'], bad: ['err', 'угроза'] };
  const sec = !v || v.off || v.status === 'none' || !SEC[v.status] ? '' :
    `<div class="small" style="margin-top:6px"><b>Безопасность:</b> <span class="badge ${SEC[v.status][0]}">${SEC[v.status][1]}</span>${v.failed ? ` · неудачных входов за час: <b>${+v.failed}</b>` : ''}
      ${(v.problems || []).length ? `<div style="color:var(--${v.status === 'bad' ? 'err' : 'warn'})">${problemsHTML(v.problems, 4, id)}</div>` : ''}</div>`;
  const stopped = (r.apps || []).filter(x => !/running/i.test(x.state || '') && (/auto/i.test(x.startMode || '') || x.watched || x.state === 'NotFound')); // as on the server page
  const apps = stopped.length ? `<div class="small" style="margin-top:6px"><b>Остановлены:</b> <span class="errc">${stopped.slice(0, 6).map(x => esc(x.display || x.name)).join(', ')}</span></div>` : '';
  box.className = '';
  box.innerHTML = (disks ? `<table class="hi-disks">${disks}</table>` : '<div class="small muted">Диски появятся после полного отчёта агента.</div>') + sec + apps;
}

// installGuide: how to install the agent. 1.0.17: the address for agents is
// chosen from all addresses of this computer (VPN, LAN, external) — before,
// the first VPN address (Radmin) was always used, and an agent on a server
// outside that VPN silently never appeared.
function agentAddrs() {
  const ai = S.st?.agentInfo || {};
  const list = (ai.addresses || []).slice();
  if (ai.address && !list.some(x => x.ip === ai.address)) list.unshift({ ip: ai.address, title: '' });
  return list;
}
function agentAddrChosen() {
  const ai = S.st?.agentInfo || {};
  const saved = localStorage.getItem('nm.agentAddr');
  return saved && agentAddrs().some(x => x.ip === saved) ? saved : ai.address || '';
}
function agentUrl(addr) {
  const ai = S.st?.agentInfo || {};
  return addr ? `${ai.scheme || 'https'}://${addr}:${ai.port || 8766}` : ai.url || '';
}
// The commands are for PowerShell (the admin console of Windows 10 / Server
// 2016+): a quoted path needs «& » there; cmd.exe does not accept it.
const PS_HINT = '<p class="small muted">Команды — для PowerShell от имени администратора. В обычной командной строке (cmd) уберите «&amp; » в начале и замените <span class="mono">$env:USERPROFILE</span> на <span class="mono">%USERPROFILE%</span>.</p>';
// the setup as downloaded by the browser: PowerShell does not run programs
// from the current folder (C:\Windows\system32 in an admin console) by name
function setupCmd(setup, args) { return `& "$env:USERPROFILE\\Downloads\\${setup}" ${args}`; }
// agentPS: one PowerShell line (admin) that brings the agent of any computer to
// the given parameters: an installed agent gets them with «config» (the service
// restarts); otherwise the setup is downloaded — from the main agent (o.relay:
// its certificate is pinned by the fingerprint, no internet needed) or from
// GitHub (o.url) —, checked against SHA256SUMS.txt of the release, run silently
// with /SERVER /KEY /FP and deleted. Both end with «check», which reports the
// connection. One line on purpose: a multi-line paste into an old console
// without PSReadLine would run line by line.
const AGENT_EXE = 'C:\\Program Files\\Zentrix CSL Agent\\NetMonitorAgent.exe';
const psq = v => "'" + String(v == null ? '' : v).replace(/'/g, "''") + "'";
function agentPS(o) {
  const hex = x => `(-join([Security.Cryptography.SHA256]::Create().ComputeHash(${x})|%{$_.ToString('x2')}))`;
  const L = [`& {$ErrorActionPreference='Stop'`, `if(-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Запустите PowerShell ОТ ИМЕНИ АДМИНИСТРАТОРА — установщик и настройка агента требуют прав администратора'}`,
    `$u=${psq(o.srv)}`, `$k=${psq(o.key)}`, `$fp=${psq(o.fp || '')}`, `$exe=${psq(AGENT_EXE)}`,
    `$log=Join-Path $env:TEMP 'nm-setup.log'`,
    `$cfg=@('--server',$u,'--key',$k); if($fp){$cfg+=@('--fp',$fp)}`,
    `$set=@('/VERYSILENT',"/SERVER=$u","/KEY=$k",('/LOG="' + $log + '"')); if($fp){$set+="/FP=$fp"}`,
    // лёгкая версия (1.0.293): установщик ставится всегда — он заменяет полную
    // версию агента (или обновляет лёгкую), настройки сохраняются
    o.light ? `'Устанавливаю лёгкую версию агента (только мониторинг): прежняя версия агента будет заменена, настройки сохранятся'; if(1){[Net.ServicePointManager]::SecurityProtocol=3072`
      : `if(Test-Path $exe){'Агент уже установлен: записываю новые параметры'; & $exe config @cfg} else {[Net.ServicePointManager]::SecurityProtocol=3072`];
  if (o.relay) {
    // gh: запасной путь (1.0.295) — главный агент не отдал установщик (лёгкий
    // главный агент файлов не раздаёт — 404, у главного агента нет связи с
    // GitHub) → установщик скачивается с GitHub самим компьютером, сумма —
    // из SHA256SUMS.txt релиза на GitHub. Имя установщика полной версии —
    // ZentrixCSL-Agent-Setup (копий NetMonitorAgent-Setup в релизе нет с 1.0.193).
    const gh = !!(o.name && o.url && o.sums);
    L.push(`$b="$u/api/v1/release"`,
      `[Net.ServicePointManager]::ServerCertificateValidationCallback={param($s,$c) ${hex('$c.GetRawCertData()')} -eq $fp}.GetNewClosure()`,
      `$n=''; try{$w=New-Object Net.WebClient; $n=[regex]::Match($w.DownloadString("$b/latest"),'${o.light ? 'ZentrixCSL-Agent-Light-Setup' : '(ZentrixCSL-Agent|NetMonitorAgent)-Setup'}-[0-9][^"/]*\\.exe').Value; if(!$n){throw 'главный агент не отдал установщик агента (нет связи с GitHub у главного агента${o.light ? ', или главный агент — сам лёгкой версии и файлов не раздаёт' : ''}?)'}; $f=Join-Path $env:TEMP $n; "Скачиваю $n с главного агента"; $w.DownloadFile("$b/asset/$n",$f); $sums=$w.DownloadString("$b/asset/SHA256SUMS.txt")}${gh ? ` catch {"Главный агент не отдал установщик ($($_.Exception.Message)) — скачиваю с GitHub"; $n=''}` : ''} finally {[Net.ServicePointManager]::ServerCertificateValidationCallback=$null}`);
    if (gh) L.push(`if(!$n){$w=New-Object Net.WebClient; $n=${psq(o.name)}; $f=Join-Path $env:TEMP $n; "Скачиваю $n с GitHub"; $w.DownloadFile(${psq(o.url)},$f); $sums=$w.DownloadString(${psq(o.sums)})}`);
  } else {
    L.push(`$w=New-Object Net.WebClient; $n=${psq(o.name)}; $f=Join-Path $env:TEMP $n; "Скачиваю $n с GitHub"; $w.DownloadFile(${psq(o.url)},$f); $sums=$w.DownloadString(${psq(o.sums)})`);
  }
  L.push(`$h=[regex]::Match($sums,'(?im)^([0-9a-f]{64})\\s+\\*?'+[regex]::Escape($n)+'\\s*$').Groups[1].Value`,
    `if(!$h -or ${hex('[IO.File]::ReadAllBytes($f)')} -ne $h){Remove-Item $f; throw "контрольная сумма $n не совпала с SHA256SUMS.txt релиза"}`,
    `'Устанавливаю агента'; $p=Start-Process $f -ArgumentList $set -Wait -PassThru; Remove-Item $f -ErrorAction SilentlyContinue; if($p.ExitCode){throw "установщик завершился с кодом $($p.ExitCode)"}`,
    // установщик мог вернуться раньше конца установки (запуск не из админской
    // консоли — Inno перезапускает себя elevated и сразу выходит) или файл
    // ещё проверяет антивирус: ждём появления exe, иначе ищем через службу
    `$t=0; while(!(Test-Path $exe) -and $t -lt 90){Start-Sleep 2; $t+=2}`,
    `if(!(Test-Path $exe)){$sv=Get-CimInstance Win32_Service -Filter "Name='NetMonitorAgent'" | Select-Object -First 1; $m=[regex]::Match($sv.PathName,'^"?([^"]+?NetMonitorAgent\\.exe)'); if($m.Success){$exe=$m.Groups[1].Value}}`,
    `if(!(Test-Path $exe)){$why=$(if(Test-Path $log){' Причина — в журнале установки ' + $log + ' (выведен выше).'}else{' Журнала нет — установщик даже не запустился: проверьте, что ' + $n + ' есть в %TEMP%, что PowerShell 64-битный ([Environment]::Is64BitProcess), и нет уже запущенной копии установщика.'}); if(Test-Path $log){'--- журнал установки (последние 25 строк) ---'; Get-Content $log -Tail 25; '--- конец журнала ---'}; throw ('Установщик завершился с кодом ' + $p.ExitCode + ', но файла агента нет и служба NetMonitorAgent не найдена.' + $why + ' Надёжный вариант: скачайте установщик из карточки клиента («Вариант 1») и запустите вручную без /VERYSILENT — окно покажет причину.')}`,
    `& $exe check}}`);
  // ВНИМАНИЕ: последняя строка закрывает ДВА блока — else «агента нет
  // (скачивание/установка)» и внешний & { … }. Потеря одной скобки
  // (1.0.243, #254) оставляла команду незакрытой: PowerShell висел
  // на приглашении продолжения «>>» и установка не начиналась —
  // на машинах, где агент УЖЕ был, else не открывался и бага не видно.
  return L.join('; ');
}
const SETUP_HINT = '<p class="small muted">Команда запускает установщик из папки «Загрузки». Если файл сохранён в другое место, замените путь в кавычках.</p>';
function installCmds(key, srv) {
  const ai = S.st?.agentInfo || {};
  const fp = ai.fingerprint || '';
  const args = `/SERVER=${srv} /KEY=${key}${fp ? ' /FP=' + fp : ''}`;
  const psArgs = `'/VERYSILENT','/SERVER=${srv}','/KEY=${key}'${fp ? `,'/FP=${fp}'` : ''}`;
  const setup = ai.setupName || 'NetMonitorAgent-Setup.exe';
  const ps = /\.exe$/i.test(ai.downloadUrl || '') ? agentPS({ srv, key, fp, name: setup, url: ai.downloadUrl, sums: ai.downloadUrl.replace(/[^/]+$/, 'SHA256SUMS.txt') }) : '';
  // лёгкая версия агента (1.0.293): второй скрипт установки
  const lsetup = ai.lightSetupName || '';
  const lps = lsetup && /\.exe$/i.test(ai.lightDownloadUrl || '') ? agentPS({ srv, key, fp, light: true, name: lsetup, url: ai.lightDownloadUrl, sums: ai.lightDownloadUrl.replace(/[^/]+$/, 'SHA256SUMS.txt') }) : '';
  const lightBlock = lps ? `<h3>Лёгкая версия агента — только мониторинг (Light)</h3>${LIGHT_ABOUT}
    <p class="small">Одна команда PowerShell (от администратора) на сервере клиента: скачает <a href="${esc(ai.lightDownloadUrl)}" target="_blank">${esc(lsetup)}</a> с GitHub, сверит контрольную сумму с SHA256SUMS.txt релиза, установит лёгкую версию с этими параметрами и проверит связь.</p>
    <div class="code">${esc(lps)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(lps)}">Копировать</button>
    <p class="small muted">Или скачайте установщик и запустите с параметрами:</p>
    <div class="code">${esc(setupCmd(lsetup, args))}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(setupCmd(lsetup, args))}">Копировать</button>` : '';
  const cli = `& "C:\\Program Files\\Zentrix CSL Agent\\NetMonitorAgent.exe" config --server ${srv} --key ${key}${fp ? ' --fp ' + fp : ''}`;
  const chk = `& "C:\\Program Files\\Zentrix CSL Agent\\NetMonitorAgent.exe" check`;
  // Агент для Linux (1.0.192): ссылки на архивы релиза той же версии, что и
  // установщик Windows (release содержит оба); без известной версии — страница релизов
  const lver = (ai.setupName.match(/1\.0\.\d+/) || [])[0] || '';
  const lbase = lver && /\.exe$/i.test(ai.downloadUrl || '') ? ai.downloadUrl.replace(/[^/]+$/, '') : '';
  const lhref = arch => lbase ? lbase + `ZentrixCSL-Agent-linux-${arch}-${lver}.tar.gz` : 'https://github.com/' + 'zigorminsk-debug/dashboard-client/releases';
  const linuxCmd = arch => `tar xzf ZentrixCSL-Agent-linux-${arch}-${lver}.tar.gz\nsudo ./install.sh --server ${srv} --key ${key}`;
  // 1.0.197: одна команда — скрипт install-agent.sh из того же релиза, его
  // целостность проверяется суммой, встроенной в команду (agentInfo)
  const lscript = lbase && ai.linuxScriptSha256 ? lbase + 'install-agent.sh' : '';
  // curl или wget (1.0.229): минимальные Rocky/RHEL-образы могут не нести curl —
  // без фолбэка команда падала ещё до скрипта («curl: command not found»)
  const linuxOne = lscript ? `(command -v curl >/dev/null 2>&1 && curl -fsSL -o /tmp/nm-install.sh ${lscript} || wget -q -O /tmp/nm-install.sh ${lscript}) && echo '${ai.linuxScriptSha256}  /tmp/nm-install.sh' | sha256sum -c - && sudo bash /tmp/nm-install.sh --server ${srv} --key ${key}${fp ? ' --fp ' + fp : ''} --from ${lbase} --file ZentrixCSL-Agent-linux-{arch}-${lver}.tar.gz && rm -f /tmp/nm-install.sh` : '';
  return `<h3>Вариант 1 — установщик (проще всего)</h3>
    <p class="small">Скачайте <a href="${esc(ai.downloadUrl)}" target="_blank">${esc(setup)}</a> и запустите на сервере клиента — адрес и ключ можно вставить в окне установки или запустить с параметрами (окно откроется уже заполненным):</p>
    <div class="code">${esc(setupCmd(setup, args))}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(setupCmd(setup, args))}">Копировать</button>${SETUP_HINT}
    <p class="small muted">В конце установщик сам проверяет связь с Zentrix CSL и говорит, что не так (нет ответа, неверный ключ, другой сертификат). Для тихой установки добавьте <span class="mono">/VERYSILENT</span>; чтобы разрешить удалённые команды (перезапуск службы, очистка временных файлов, перезагрузка — с подтверждением) — <span class="mono">/COMMANDS=1</span>.</p>
    ${ps ? `<h3>Вариант 2 — одна команда PowerShell (от администратора) на сервере клиента</h3>
    <p class="small">Команда сама скачает установщик агента с GitHub, сверит его контрольную сумму с SHA256SUMS.txt релиза, установит агента с этими параметрами и проверит связь. Если агент уже установлен — запишет ему эти параметры (служба перезапустится) и проверит связь.</p>
    <div class="code">${esc(ps)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(ps)}">Копировать</button>` : ''}
    ${lightBlock}
    <h3>Изменить настройки уже установленного агента</h3>
    <div class="code">${esc(cli)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(cli)}">Копировать</button>${PS_HINT}
    <h3>Агент не появляется в списке?</h3>
    <p class="small">Выполните на сервере клиента (от администратора) — агент проверит связь и напишет причину:</p>
    <div class="code">${esc(chk)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(chk)}">Копировать</button>
    <ul class="small" style="margin-top:8px">
      <li><b>Нет ответа</b> — сервер клиента не видит адрес <span class="mono">${esc(srv)}</span>. Адрес в VPN (Radmin 26.x, WireGuard, Kerio, Ideco…) работает, только если сервер подключён к той же VPN; иначе выберите выше другой адрес этого компьютера. Порт ${ai.port || 8766} должен быть открыт в брандмауэре этого ПК (Настройки → «Открыть порт в брандмауэре»).</li>
      <li><b>Неверный ключ</b> — попытка видна вверху страницы «Агенты» в «Отклонённых подключениях»; скопируйте ключ ещё раз.</li>
      <li><b>Сертификат не совпадает</b> — агент ставили с отпечатком другого (или переустановленного) Zentrix CSL: переустановите его командой отсюда.</li>
      <li>Агент появляется сразу как <b>«не назначен»</b>, если поставлен с общим ключом: выберите клиента в таблице агентов.</li>
    </ul>
    <h3>Агент для Linux (Rocky Linux 9.2 и другие, systemd)</h3>
    ${linuxOne ? `<p class="small">Одна команда на сервере Linux (от root) — сама скачает скрипт установки и архив агента релиза, проверит их контрольные суммы и поставит службу systemd:</p>
    <div class="code">${esc(linuxOne)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(linuxOne)}">Копировать</button>
    <p class="small muted">Скрипт сам определит архитектуру (amd64/arm64). Первая сумма в команде — контрольная сумма самого скрипта: если она не совпала, команда остановится, ничего не установив.</p>` : ''}
    <p class="small">Или вручную — скачайте архив под архитектуру сервера, распакуйте и выполните от root (подробно — в справке, раздел «🐧 Агент на Linux-серверах»):</p>
    <p class="small">amd64: <a href="${esc(lhref('amd64'))}" target="_blank">${esc(lbase ? 'ZentrixCSL-Agent-linux-amd64-' + lver + '.tar.gz' : 'страница релизов')}</a> · arm64: <a href="${esc(lhref('arm64'))}" target="_blank">${esc(lbase ? 'ZentrixCSL-Agent-linux-arm64-' + lver + '.tar.gz' : 'страница релизов')}</a></p>
    <div class="code">${esc(linuxCmd('amd64'))}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(linuxCmd('amd64'))}">Копировать</button>
    <p class="small muted">Агент для Linux обновляется сам (архив своего релиза, подпись проверяется). Мониторинг заданий Vinchin на том же сервере — тип «Vinchin» в «💾 Резервных копиях» клиента, поле «Сервер» = имя этого агента.</p>`;
}
function installGuide(key, clientName, clientId) {
  const ai = S.st?.agentInfo || {};
  const fp = ai.fingerprint || '';
  const addrs = agentAddrs();
  const cur = agentAddrChosen();
  const srv = agentUrl(cur);
  const warn = !ai.listen ? '<div class="alert warning"><div>⚠</div><div>Приём отчётов агентов выключен в настройках.</div></div>' : '';
  if (!key) return `<div class="card ig"><h2>Установка агента${clientName ? ' для «' + esc(clientName) + '»' : ''}</h2><p class="muted">Ключ агента скрыт: у этого рабочего места права «только просмотр». Команду установки выдаёт администратор с полным доступом.</p></div>`;
  const sel = addrs.length > 1 ? `<select class="ig-addr" style="max-width:460px;margin-bottom:4px;display:block" title="Адрес этого компьютера, по которому сервер клиента будет отправлять отчёты">${addrs.map(x => `<option value="${esc(x.ip)}" ${x.ip === cur ? 'selected' : ''}>${esc(x.ip)}${x.title ? ' — ' + esc(x.title) : ''}</option>`).join('')}</select> ` : '';
  return `<div class="card ig" data-key="${esc(key)}"><h2>Установка агента${clientName ? ' для «' + esc(clientName) + '»' : ''}</h2>${warn}
    <p class="muted small">Агент работает как служба Windows на сервере клиента и каждые ${S.st?.settings?.agentInterval || 60} секунд отправляет сюда: загрузку ЦП и памяти, свободное место и здоровье дисков (S.M.A.R.T.), критические события журналов, остановленные службы, необходимость перезагрузки, состояние антивируса и др. Агент сам обновляется с GitHub.</p>
    <div class="kv" style="margin:10px 0">
      <div>Адрес сервера</div><div>${sel}<span class="copy mono ig-srv" data-copy="${esc(srv)}">${esc(srv)}</span> <a href="#/settings" class="small">внешний адрес</a>
        <div class="small muted">Выберите адрес, который <b>виден с сервера клиента</b>: IP в той же VPN, что и сервер клиента, или белый IP/DNS-имя.</div></div>
      <div>Ключ ${clientId ? 'клиента' : 'общий'}</div><div><span class="copy mono" data-copy="${esc(key)}">${esc(key)}</span> ${clientId ? '<button class="btn sm" id="regen-key">Новый ключ</button>' : ''}</div>
      ${fp ? `<div>Отпечаток TLS</div><div class="mono small copy" data-copy="${esc(fp)}">${esc(fp.slice(0, 32))}…</div>` : ''}
      <div>RustDesk сервер</div><div><input class="rd-srv" style="max-width:340px" value="${esc(S.st?.settings?.rustdeskServer || '')}" placeholder="IP или домен корпоративного сервера (напр. 26.1.2.3)"> <span class="small muted">удалённый доступ для администратора — общий для всех клиентов</span></div>
      <div>RustDesk ключ</div><div class="row"><input class="rd-key" style="max-width:440px" value="${esc(S.st?.settings?.rustdeskKey || '')}" placeholder="public key сервера RustDesk"> <button class="btn sm primary rd-save">Сохранить</button> <span class="small muted">ставится с установкой RustDesk (опция установщика или кнопка «⬇ Установить RustDesk»)</span></div>
      <div>RustDesk пароль</div><div class="row"><input class="rd-pwd" type="password" style="max-width:340px" value="${esc(S.st?.settings?.rustdeskPassword || '')}" placeholder="постоянный пароль подключения" autocomplete="new-password"> <span class="small muted">ставится командой «⬇ Установить RustDesk» — подключение без подтверждения пользователя</span></div>
    </div>
    <div class="ig-cmds">${installCmds(key, srv)}</div>
  </div>`;
}
// The main agent (1.0.29, agent/relay.go): the agents of the other computers of the client
// network report to it over the LAN and it passes everything to Zentrix CSL. Only it needs a
// connection to this computer. The agents behind it pin its own certificate (/FP).
const RELAY_PORT = 8767;
const lanIP = ips => (ips || []).find(ip => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)) || (ips || [])[0] || '';
// the PowerShell line for a computer of the client network takes the setup from the main
// agent itself (agentPS with relay: no internet, certificate pinned by the fingerprint)
// ghSetup: установщик релиза на GitHub (имя, ссылка, SHA256SUMS.txt) — запасной
// путь скриптов через главного агента и единственный при лёгком главном агенте
function ghSetup(light) {
  const ai = S.st?.agentInfo || {};
  const name = light ? ai.lightSetupName : ai.setupName, url = light ? ai.lightDownloadUrl : ai.downloadUrl;
  return name && /\.exe$/i.test(url || '') ? { name, url, sums: url.replace(/[^/]+$/, 'SHA256SUMS.txt') } : {};
}
const relayPS = (srv, key, fp, light) => agentPS({ relay: true, srv, key, fp, light, ...ghSetup(light) });
// relayGhPS: главный агент — лёгкой версии (файлов не раздаёт): установщик
// скачивается с GitHub, а адрес и сертификат — главного агента (1.0.295)
const relayGhPS = (srv, key, fp, light) => { const g = ghSetup(light); return g.url ? agentPS({ srv, key, fp, light, ...g }) : ''; };
// isLightAgent: лёгкая версия агента (1.0.293) — только мониторинг
const isLightAgent = r => /light$/.test((r && r.agentVariant) || '');
// LIGHT_ABOUT: что такое лёгкая версия — общий текст для блоков установки
const LIGHT_ABOUT = '<p class="small">Для организаций со строгой политикой безопасности: агент только собирает состояние сервера (ЦП, память, диски, S.M.A.R.T., RAID, температуры, журналы событий, Hyper-V, резервные копии) и отправляет его в Zentrix CSL. <b>В нём нет</b> удалённых команд, установки программ и RustDesk, удалённой установки агентов на другие компьютеры, сканирования сети, монитора угроз, удалённой помощи и самообновления — того, на что реагируют антивирусы. Обновление — тем же установщиком новой версии (настройки сохраняются). Установка поверх полной версии заменяет её; обратно — установщиком полной версии.</p>';
// relayLight: второй скрипт — лёгкая версия агента (1.0.293) через главного
// агента. Установщик раздаёт только главный агент полной версии 1.0.293+
// (лёгкий главный агент файлов не раздаёт — там установщик скачивается вручную).
// lightNoFiles: лёгкий главный агент до 1.0.297 файлы не раздаёт; с 1.0.297
// он передаёт файлы релиза из зеркала Zentrix CSL (mirror.go) — установка и
// обновления агентов сети (Windows и Linux) идут через него, как через полного
function lightNoFiles(a, sv) {
  return (sv.light || isLightAgent(a.report)) && verLess(sv.version || a.version || a.report?.agentVersion || '', '1.0.297');
}
function relayLight(a, sv, srv, key, fp) {
  const ai = S.st?.agentInfo || {};
  if (!ai.lightSetupName) return '';
  if (lightNoFiles(a, sv)) {
    const gps = relayGhPS(srv, key, fp, true);
    return `<h3 style="margin-top:14px">Лёгкая версия агента — только мониторинг (Light)</h3>${LIGHT_ABOUT}
    <p class="small">«${esc(a.hostname)}» — сам лёгкой версии и файлы установки не раздаёт: команда скачивает установщик <b>с GitHub</b> (компьютеру нужен доступ к github.com; файл проверяется по SHA256SUMS.txt релиза), а подключает агента к «${esc(a.hostname)}» (сертификат — по отпечатку).</p>
    ${gps ? `<div class="code">${esc(gps)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(gps)}">Копировать</button>` : ''}
    <p class="small muted">Без интернета: скачайте <a href="${esc(ai.lightDownloadUrl)}" target="_blank">${esc(ai.lightSetupName)}</a> на другом компьютере и запустите с параметрами <span class="mono">/SERVER=${esc(srv)} /KEY=… /FP=${esc(fp)}</span>.</p>`;
  }
  if (verLess(sv.version || a.version || '', '1.0.293')) return `<p class="small muted" style="margin-top:10px">Скрипт установки лёгкой версии агента (только мониторинг) через «${esc(a.hostname)}» появится, когда этот главный агент обновится до 1.0.293.</p>`;
  const ps = relayPS(srv, key, fp, true);
  return `<h3 style="margin-top:14px">Лёгкая версия агента — только мониторинг (Light)</h3>${LIGHT_ABOUT}
    <p class="small">Команда для PowerShell от администратора: установщик лёгкой версии скачивается у «${esc(a.hostname)}» (интернет не нужен, сертификат — по отпечатку, файл — по SHA256SUMS.txt).</p>
    <div class="code">${esc(ps)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(ps)}">Копировать</button>`;
}
function relayCmds(a, key, ipSel) {
  const st = a.relay || a.report?.relay || {};
  // the summary (S.st.agents) carries the addresses ordered by the client's LAN (relay.go) and the
  // networks in the «Public» profile; the agent page passes the agent record itself
  const sv = (S.st?.agents || []).find(x => x.id === a.id) || a;
  const ips = (sv.relayIps && sv.relayIps.length ? sv.relayIps : (a.report?.ips || []).filter(x => lanIP([x]) === x && /^(10\.|192\.168\.|172\.)/.test(x)));
  const saved = localStorage.getItem('nm.relayAddr.' + a.id);
  const ip = ipSel || (saved && ips.includes(saved) ? saved : '') || sv.relayIp || lanIP(a.report?.ips);
  const pub = (sv.relayNets || []).map(n => `<div class="alert warning"><div>⚠</div><div><div class="t">Сеть «${esc(n.alias)}» (${esc(n.addr)}) в профиле «Общедоступная» (Public)</div>
    <div class="small">Компьютеры сети ${esc(n.subnet)} не подключатся к главному агенту: его правило брандмауэра работает только в профилях «Домен» и «Частная». Выполните на этом сервере в PowerShell от имени администратора — правило откроет порт только для этой подсети:</div>
    <div class="code" style="margin-top:6px">${esc(n.cmd)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(n.cmd)}">Копировать</button>
    ${n.alt ? `<div class="small muted" style="margin-top:6px">Или сделайте сеть частной: <span class="mono">${esc(n.alt)}</span> — тогда начнут действовать все правила профиля «Частная» (например, общий доступ к файлам, если он разрешён).</div>` : ''}
    <div class="small muted" style="margin-top:4px">Предупреждение исчезнет само, когда через эту сеть придёт первый отчёт (агент проверяет профили раз в 10 минут, Windows 8 / Server 2012 и новее).</div></div></div>`).join('');
  if (!st.fingerprint) return '<div class="small muted">Команда установки появится, когда главный агент пришлёт отчёт с открытым портом (обычно через минуту).</div>';
  if (!ip) return '<div class="small errc">У главного агента не найден адрес локальной сети (192.168.x.x, 10.x.x.x, 172.16–31.x.x) — агентам других компьютеров не к чему подключиться.</div>';
  const srv = `https://${ip}:${st.port}`;
  const setup = S.st?.agentInfo?.setupName || 'NetMonitorAgent-Setup.exe';
  const args = `/VERYSILENT /SERVER=${srv} /KEY=${key} /FP=${st.fingerprint}`;
  const cli = `& "C:\\Program Files\\Zentrix CSL Agent\\NetMonitorAgent.exe" config --server ${srv} --key ${key} --fp ${st.fingerprint}`;
  const sel = ips.length > 1 ? `<div class="row small" style="margin-bottom:6px"><span>Адрес главного агента в сети клиента:</span><select class="relay-addr" data-agent="${esc(a.id)}" data-key="${esc(key)}">${ips.map(x => `<option ${x === ip ? 'selected' : ''}>${esc(x)}</option>`).join('')}</select></div>` : '';
  // Агент для Linux через главного агента (1.0.198): одна команда — скрипт
  // install-agent.sh и архив релиза скачиваются у релея этого главного агента
  // (отдаёт скрипт с 1.0.198), сертификат сверяется с отпечатком, суммы — из
  // SHA256SUMS.txt. Раньше Linux-команда была только в «прямом» варианте
  // (скачивание с GitHub), и агенту на Linux-сервере без интернета было не
  // откуда взяться.
  const rver = sv.version || a.version || '';
  const lver = ((S.st?.agentInfo?.setupName || '').match(/1\.0\.\d+/) || [])[0] || '';
  const rsha = S.st?.agentInfo?.linuxScriptSha256 || '';
  const relayLinux = lver && rsha && !verLess(rver, '1.0.198')
    ? `(command -v curl >/dev/null 2>&1 && curl -kfsSL -o /tmp/nm-install.sh ${srv}/api/v1/release/asset/install-agent.sh || wget -q --no-check-certificate -O /tmp/nm-install.sh ${srv}/api/v1/release/asset/install-agent.sh) && echo '${rsha}  /tmp/nm-install.sh' | sha256sum -c - && sudo bash /tmp/nm-install.sh --from ${srv} --asset-prefix /api/v1/release/asset/ --fp ${st.fingerprint} --server ${srv} --key ${key} --file ZentrixCSL-Agent-linux-{arch}-${lver}.tar.gz && rm -f /tmp/nm-install.sh` : '';
  const linuxBlock = relayLinux
    ? `<p class="small muted" style="margin-top:14px">Агент для Linux (Rocky Linux 9.2 и другие, systemd) — одна команда на сервере Linux от root; скрипт и архив релиза скачиваются у «${esc(a.hostname)}», интернет на сервере не нужен:</p>
    <div class="code">${esc(relayLinux)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(relayLinux)}">Копировать</button>
    <p class="small muted">Первая сумма в команде — контрольная сумма самого скрипта (приходит из Zentrix CSL, поэтому первый curl можно без проверки сертификата); дальше скрипт сверяет сертификат «${esc(a.hostname)}» с отпечатком, скачивает архив у него же, проверяет сумму из SHA256SUMS.txt и ставит службу systemd, сам определив архитектуру (amd64/arm64). Агент будет передавать данные через «${esc(a.hostname)}», обновления получит через него.</p>`
    : (lver && rsha ? `<p class="small muted" style="margin-top:14px">Установка агента на Linux одной командой (без интернета — всё скачается у «${esc(a.hostname)}») появится, когда этот главный агент обновится до 1.0.198 (сейчас ${esc(rver || '?')}).</p>` : '');
  const lightMain = lightNoFiles(a, sv);
  const lightMirror = !lightMain && (sv.light || isLightAgent(a.report));
  // соответствие ключей (1.0.296): главный агент до 1.0.296 пропускает только
  // тот ключ, с которым установлен сам; с 1.0.296 Zentrix CSL сообщает ему
  // ключ клиента и общий ключ (Reply.RelayKeys, в виде хешей) — подходят оба
  const ownWord = (sv.relayGlobal || a.viaGlobalKey) ? 'общий ключ' : 'ключ клиента';
  const keyNote = st.keys > 0
    ? `<div class="small muted" style="margin-bottom:6px">Ключи: главный агент принимает ключ клиента и общий ключ (Zentrix CSL проверяет каждый отчёт сам).</div>`
    : `<div class="alert warning"><div>⚠</div><div class="small">Главный агент «${esc(a.hostname)}»${sv.version || a.version ? ' (версия ' + esc(sv.version || a.version) + ')' : ''} принимает <b>только ${ownWord}</b> — тот, с которым установлен сам; с другим ключом установщик ответит «сервер ответил 403: неверный ключ агента». Команды ниже уже содержат нужный ключ; при ручном вводе в установщике укажите именно его: <span class="mono">${esc(key)}</span>. Обновите главного агента до 1.0.296 (кнопка «Обновить агент» на его странице) — он будет принимать и ключ клиента, и общий ключ.</div></div>`;
  const mainPS = lightMain ? relayGhPS(srv, key, st.fingerprint, false) : relayPS(srv, key, st.fingerprint);
  const mainText = lightMain
    ? `<div class="alert warning"><div>⚠</div><div class="small">«${esc(a.hostname)}» — <b>лёгкой версии</b> (только мониторинг): отчёты агентов сети он пересылает, но файлы установки и обновления не раздаёт. Команда ниже скачивает установщик полной версии <b>с GitHub</b> — компьютеру нужен доступ к github.com (файл проверяется по SHA256SUMS.txt релиза); подключается агент к «${esc(a.hostname)}» с проверкой сертификата по отпечатку. Без интернета — скачайте установщик на другом компьютере и запустите его с параметрами ниже. Обновите «${esc(a.hostname)}» до лёгкой версии 1.0.297 (установщиком нового релиза): с ней он передаёт агентам сети файлы установки и обновлений (Windows и Linux) из зеркала релиза Zentrix CSL — тогда и агенты за ним обновляются сами.</div></div>`
    : '';
  return `<div class="relay-cmds">${pub}${sel}<div class="small" style="margin-bottom:6px">Адрес для агентов: <b class="mono">${esc(srv)}</b> — локальный адрес главного агента «${esc(a.hostname)}»</div>${keyNote}${mainText}${lightMirror ? `<div class="small muted" style="margin-bottom:6px">«${esc(a.hostname)}» — лёгкой версии: своей связи с GitHub у него нет, файлы установки и обновлений (Windows и Linux) он передаёт из зеркала релиза Zentrix CSL — Zentrix CSL нужен доступ к github.com.</div>` : ''}${lightMain ? '' : `<p class="small">На другом компьютере сети выполните в PowerShell от имени администратора — команда сама скачает установщик агента у «${esc(a.hostname)}» (интернет не нужен; сертификат главного агента проверяется по отпечатку, установщик — по контрольной сумме из SHA256SUMS.txt релиза), установит агента с этими параметрами и проверит связь. Если агент на компьютере уже установлен, команда ничего не скачивает: записывает ему эти параметры (переключает на «${esc(a.hostname)}») и проверяет связь. Агент будет передавать данные через «${esc(a.hostname)}», обновления он тоже получит через него. Если главный агент не отдаст установщик (например, у него нет связи с GitHub), команда скачает его с GitHub сама.</p>`}
    ${mainPS ? `<div class="code">${esc(mainPS)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(mainPS)}">Копировать</button>` : ''}
    ${relayLight(a, sv, srv, key, st.fingerprint)}
    <p class="small muted" style="margin-top:8px">Или запустите скачанный установщик с параметрами:</p>
    <div class="code">${esc(setupCmd(setup, args))}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(setupCmd(setup, args))}">Копировать</button>${SETUP_HINT}
    <p class="small muted" style="margin-top:8px">Уже установленный агент переключается на главного агента командой (от администратора):</p>
    <div class="code">${esc(cli)}</div><button class="btn sm" style="margin-top:6px" data-copy="${esc(cli)}">Копировать</button>${PS_HINT}${linuxBlock}</div>`;
}
document.addEventListener('change', e => {
  const el = e.target.closest && e.target.closest('.relay-addr');
  if (!el) return;
  localStorage.setItem('nm.relayAddr.' + el.dataset.agent, el.value);
  const a = (S.st?.agents || []).find(x => x.id === el.dataset.agent);
  if (a) el.closest('.relay-cmds').outerHTML = relayCmds(a, el.dataset.key, el.value);
});
// clientKey: the agent key of a client (the shared state has no keys — A-05; a workstation
// with the «view» role gets none, then the main-agent buttons are hidden).
const CKEY = {};
async function clientKey(id) {
  const c = CKEY[id];
  if (c && Date.now() - c.at < 60e3) return c.key;
  let key = '';
  try { key = (await api('GET', 'clients/' + id)).client?.agentKey || ''; } catch (e) { }
  CKEY[id] = { key, at: Date.now() };
  return key;
}
function relayCard(a, sm, cl, key) {
  if (a.source) return '';
  // installed with the common key and assigned to the client by hand: the agents behind it use
  // the common key too (the main agent accepts only its own key)
  if (a.viaGlobalKey) key = S.st?.agentInfo?.globalKey || '';
  const behind = (S.st?.agents || []).filter(x => x.viaRelay === a.id);
  if (a.relayId) {
    const m = (S.st?.agents || []).find(x => x.id === a.relayId);
    return `<div class="card"><h2>Связь через главного агента</h2><div class="small">Этот компьютер передаёт данные через главного агента ${m ? `<a href="#/agent/${esc(m.id)}"><b>${esc(m.hostname)}</b></a>` : ''} по локальной сети (адрес ${esc(a.remoteAddr)}).</div></div>`;
  }
  if (!a.relayPort) {
    return `<div class="card"><h2>Главный агент</h2><div class="small muted">Сделайте этот агент главным для сети клиента: агенты других компьютеров будут передавать данные через него по локальной сети, и доступ к Zentrix CSL понадобится только этому серверу.</div>
      ${key ? `<div class="row" style="margin-top:8px"><button class="btn sm primary" id="relay-on">Сделать главным агентом</button><span class="small muted">порт в локальной сети</span><input id="relay-port" type="number" min="1024" max="65535" value="${RELAY_PORT}" style="width:90px"></div>`
        : `<div class="small muted" style="margin-top:6px">${cl ? 'Недостаточно прав: у этого рабочего места роль «только просмотр».' : 'Сначала привяжите агента к клиенту (страница «Агенты»): главный агент передаёт данные компьютеров сети этого клиента.'}</div>`}</div>`;
  }
  const st = a.report?.relay;
  const state = !st ? '<span class="badge warn">ждём отчёт агента</span>'
    : st.listening && !st.err ? `<span class="badge ok">принимает на порту ${st.port}</span>` : `<span class="badge err">не принимает</span> <span class="small errc">${esc(st.err || '')}</span>`;
  const peers = (st?.peers || []).map(p => {
    const ag = behind.find(x => x.remoteAddr === p.ip);
    return `<tr><td class="mono small">${esc(p.ip)}</td><td>${ag ? `<a href="#/agent/${esc(ag.id)}">${esc(ag.hostname)}</a>` : p.host ? esc(p.host) : '<span class="muted">—</span>'}${p.version ? ` <span class="small muted">${esc(p.version)}</span>` : ''}</td><td class="small">${fmtTime(p.lastSeen, true)}</td><td class="small ${p.lastErr ? 'errc' : 'muted'}">${p.lastErr ? esc(p.lastErr) : 'отчётов: ' + (p.reports || 0)}</td></tr>`;
  }).join('');
  return `<div class="card"><h2>Главный агент ${state}</h2>
    <div class="kv small">${st?.fingerprint ? `<div>Отпечаток</div><div class="mono copy" data-copy="${esc(st.fingerprint)}">${esc(st.fingerprint.slice(0, 32))}…</div>` : ''}
      <div>Агентов за ним</div><div>${behind.length}</div>
      ${st ? `<div>Передано отчётов</div><div>${st.forwarded || 0}${st.updates ? ' · обновлений: ' + st.updates : ''}</div>` : ''}
      ${st?.rejected ? `<div>Отклонено</div><div>${st.rejected}${st.lastReject ? ` <span class="muted">(${esc(st.lastReject)})</span>` : ''}</div>` : ''}
      <div>Вход в консоль</div><div>${consoleSyncHTML(a)} <a href="#/security" data-ui="cucard">учётные записи</a></div></div>
    ${peers ? `<table class="hi-disks" style="margin-top:8px"><tr><th>Адрес</th><th>Компьютер</th><th>Последний отчёт</th><th></th></tr>${peers}</table>` : ''}
    ${key ? `<h3>Подключить компьютер сети</h3>${a.viaGlobalKey ? '<p class="small muted">Этот агент установлен с <b>общим ключом</b>, поэтому агенты за ним ставятся с общим ключом. Zentrix CSL сам привяжет их к этому клиенту.</p>' : ''}${relayCmds(a, key)}
      <div class="row" style="margin-top:10px"><button class="btn sm danger" id="relay-off">Больше не главный</button></div>` : ''}
    <div class="small muted" style="margin-top:8px">Порт открыт в брандмауэре Windows только для локальной подсети (профили «Домен» и «Частная»). Отчёты принимаются только с тем же ключом, что у главного агента, и только с адресов локальной сети.</div></div>`;
}
// the logins of the local console on a main agent (1.0.45, security.js)
const CONSOLE_SYNC = { ok: ['ok', 'учётные записи получены'], wait: ['warn', 'ждём отчёт агента'], old: ['err', 'агент старой версии — обновите'], notls: ['err', 'не передаются: включите TLS для агентов'] };
function consoleSyncHTML(a) {
  const s = CONSOLE_SYNC[a.consoleSync];
  if (!s) return '<span class="muted">без входа (учётных записей нет) — только права администратора Windows</span>';
  return `<span class="badge ${s[0]}">${esc(s[1])}</span>${a.consoleLogins ? ` <span class="muted">учётных записей: ${a.consoleLogins}</span>` : ''}`;
}
function bindRelay(a, done) {
  if ($('#relay-on')) $('#relay-on').onclick = () => act(() => api('POST', `agents/${a.id}/relay`, { port: +$('#relay-port').value || RELAY_PORT }), 'Агент станет главным со следующим отчётом').then(done);
  if ($('#relay-off')) $('#relay-off').onclick = async () => {
    const n = (S.st?.agents || []).filter(x => x.viaRelay === a.id).length;
    if (await confirmBox(n ? `За этим агентом ${n} агент(ов). Они перестанут выходить на связь, пока их не переключат на Zentrix CSL или на другого главного агента. Продолжить?` : 'Агент перестанет принимать отчёты других агентов. Продолжить?'))
      act(() => api('POST', `agents/${a.id}/relay`, { port: 0 }), 'Готово').then(done);
  };
}
// agentTab: installation on the client's «Агент мониторинга» tab. With a main agent the commands
// carry its LAN address first (the computers of the network report to it); the direct address of
// Zentrix CSL (VPN / external) is folded — it is for computers that see Zentrix CSL themselves.
// Without a main agent the tab offers to make one of the client's agents main in one click.
const IG_DIRECT = { open: false }; // the folded direct variant stays open across the live refresh
document.addEventListener('toggle', e => { if (e.target.classList?.contains('ig-direct')) IG_DIRECT.open = e.target.open; }, true);
function agentTab(c) {
  if (!c.agentKey) return installGuide(c.agentKey, c.name, c.id);
  const all = S.st?.agents || [];
  const mains = all.filter(x => x.clientId === c.id && x.relayPort);
  const direct = installGuide(c.agentKey, c.name, c.id);
  if (mains.length) {
    return mains.map(m => {
      const key = m.relayGlobal ? S.st?.agentInfo?.globalKey || '' : c.agentKey;
      return `<div class="card ig"><h2>Установка агента для «${esc(c.name)}» — через главного агента «${esc(m.hostname)}»</h2>
        <p class="small muted">Компьютеры сети клиента передают данные главному агенту по локальной сети, он пересылает их в Zentrix CSL. Доступ к Zentrix CSL и интернет им не нужны.</p>
        ${m.relayGlobal ? '<p class="small muted">Главный агент установлен с общим ключом — в командах общий ключ, Zentrix CSL сам привяжет агентов к этому клиенту.</p>' : ''}${key ? relayCmds(m, key) : ''}</div>`;
    }).join('') + `<details class="ig-direct" style="margin:12px 0"${IG_DIRECT.open ? ' open' : ''}><summary class="btn sm">Прямое подключение к Zentrix CSL (адрес VPN или внешний) — для самого главного агента и компьютеров, которые видят Zentrix CSL</summary>${direct}</details>`;
  }
  const cand = all.filter(x => x.clientId === c.id && !x.source && !x.viaRelay && x.online);
  return `<div class="card ig"><h2>Агенты внутри сети клиента</h2>
    <p class="small">Адрес в командах ниже — адрес <b>этого компьютера Zentrix CSL</b> (VPN или внешний): так агент подключается напрямую. Чтобы компьютеры сети клиента передавали данные локально, назначьте один сервер <b>главным агентом</b>. Тогда здесь появятся команды с его локальным адресом, и доступ к Zentrix CSL понадобится только ему.</p>
    ${cand.length ? `<div class="row" style="flex-wrap:wrap;gap:6px">${cand.map(x => `<button class="btn sm primary" data-relay-on="${esc(x.id)}">Сделать главным: ${esc(x.hostname)}</button>`).join('')}</div>`
      : '<div class="small muted">У клиента пока нет агента на связи: сначала установите агента на сервер, который видит Zentrix CSL (команды ниже), затем сделайте его главным.</div>'}</div>` + direct;
}

document.addEventListener('change', e => {
  const el = e.target.closest && e.target.closest('.ig-addr');
  if (!el) return;
  localStorage.setItem('nm.agentAddr', el.value);
  const card = el.closest('.ig'), srv = agentUrl(el.value);
  const s = card.querySelector('.ig-srv'); s.textContent = srv; s.dataset.copy = srv;
  card.querySelector('.ig-cmds').innerHTML = installCmds(card.dataset.key, srv);
});

// Agent lists are grouped by the main agent (1.0.27): Zabbix / hardware records (ESXi, vCenter,
// iDRAC…) are shown under the agent that polls them or under the client's main server
// (summary.parent, server.go groupAgentsLocked) and appear only when the main row is clicked.
const AG_OPEN = new Set(JSON.parse(localStorage.getItem('agOpen') || '[]'));
// sessCard: who is logged on to the computer now (agents 1.0.47+)
const SESS_ST = { active: 'активен', disconnected: 'отключён', idle: 'простаивает', connected: 'подключён', listen: 'ожидает', reset: 'сброшен', down: 'ошибка', init: 'инициализация', shadow: 'теневой', connectquery: 'подключается' };
function sessCard(r, a, sm) {
  if (a.source) return '';
  if (/linux/i.test(r.os || '')) return ''; // сеансы Windows (1.0.203): на Linux карточка вводила в заблуждение («агент старше 1.0.47»)
  const ss = r.sessions || [];
  const where = x => /^console$/i.test(x.station || '') ? 'за компьютером' : /^rdp/i.test(x.station || '') ? 'удалённый рабочий стол' + (x.client ? ' с ' + x.client : '') : (x.station || '');
  const idle = sec => !sec ? '—' : sec < 60 ? '< 1 мин' : sec < 3600 ? Math.round(sec / 60) + ' мин' : dur(sec);
  const body = !r.sessionsOk ? '<div class="muted small">Агент старше 1.0.47 не передаёт, кто вошёл в систему. Обновите агента: кнопка «⬆ Обновить агент» на этой странице.</div>'
    : !ss.length ? '<div class="muted">Сейчас никто не вошёл в систему</div>'
    : `<table><tr><th>Пользователь</th><th>Где</th><th>Состояние</th><th>Вход</th><th>Без действий</th></tr>${ss.map(x => `<tr><td><b>${esc(x.user)}</b></td><td class="small">${esc(where(x))}<div class="mono muted">${esc(x.station || '')}</div></td>
      <td><span class="badge ${x.state === 'active' ? 'ok' : x.state === 'disconnected' ? 'warn' : ''}">${esc(SESS_ST[x.state] || x.state)}</span></td><td class="small">${fmtTime(x.logonTime)}<div class="muted">${ago(x.logonTime)}</div></td><td class="small">${idle(x.idleSec)}</td></tr>`).join('')}</table>`;
  return `<div class="card"><h2>👤 Кто сейчас вошёл в систему</h2>${body}${sm && !sm.online ? '<div class="small muted" style="margin-top:6px">Агент не на связи: данные последнего отчёта.</div>' : ''}</div>`;
}
// logonsCard: the logon history (1.0.48, «История входов») and the power
// events of the server (1.0.177) — who, when, console or RDP, who rebooted
// or shut the server down; search over the list. The data is the Security
// log 4624 (console and RDP logons only) and System 1074/6008 collected by
// the agent every 15 minutes.
function logonsCard(r, sm) {
  if (sm && sm.source) return '';
  const all = r.logons || [];
  if (!all.length) return '';
  const q = (logonsCard.q || '').trim().toLowerCase();
  const rows = all.slice().reverse();
  const kind = x => x.kind === 'rdp' ? `<span class="badge info" title="Вход по удалённому рабочему столу${x.ip ? ' с ' + esc(x.ip) : ''}">RDP${x.ip ? ' · ' + esc(x.ip) : ''}</span>`
    : x.kind === 'reboot' ? '<span class="badge warn" title="Инициатор перезагрузки — журнал System, событие 1074">🔄 перезагрузка</span>'
    : x.kind === 'off' ? '<span class="badge warn" title="Инициатор выключения — журнал System, событие 1074">⏻ выключение</span>'
    : x.kind === 'emergency' ? '<span class="badge err" title="Внезапное выключение — журнал System, событие 6008: сбой питания или нажатие кнопки">⚡ аварийное</span>'
    : '<span class="badge ok" title="Вход за компьютером (локальная консоль)">консоль</span>';
  const hit = x => !q || [x.user, x.kind, x.ip, x.text || ''].join(' ').toLowerCase().includes(q);
  const n = rows.filter(hit).length;
  const body = `<div class="row" style="margin-bottom:8px"><input class="search" id="lg-q" placeholder="Поиск: пользователь, RDP, адрес, причина…" value="${esc(logonsCard.q || '')}" style="width:240px"><span class="small muted" id="lg-n">${n ? n + ' из ' + all.length : 'ничего не найдено'}</span></div>
    <table><tr><th>Вход</th><th>Пользователь</th><th>Как</th></tr><tbody id="lg-tbody">${rows.slice(0, 300).map(x => `<tr${hit(x) ? '' : ' style="display:none"'} data-hay="${esc([x.user, x.kind, x.ip, x.text || ''].join(' ').toLowerCase())}"><td class="small" data-sort="${-new Date(x.t)}">${fmtTime(x.t)}<div class="muted">${ago(x.t)}</div></td><td><b>${esc(x.user || '—')}</b></td><td>${kind(x)}${x.text ? `<div class="small muted">${esc(x.text)}</div>` : ''}</td></tr>`).join('')}</tbody></table>${rows.length > 300 ? '<div class="small muted">Показаны последние 300 записей (из ' + rows.length + ').</div>' : ''}`;
  return `<div class="card"><h2>👥 История входов и перезагрузок</h2>${body}<div class="small muted" style="margin-top:6px">Журнал Security Windows: вход за компьютером (консоль) и по RDP; выключения и перезагрузки — журнал System (1074 — с инициатором, 6008 — внезапное; агенты 1.0.177+). Поиск — по последним 500 записям, которые хранит Zentrix CSL (90 дней). Рабочие компьютеры в выходные обычно выключены — пропусков в истории это не создаёт: агент передаёт пропущенное при выходе на связь.</div></div>`;
}
// Сортировка таблиц агентов (кнопки-заголовки): состояние одно на все
// таблицы, живёт в localStorage — переживает перезагрузку панели.
// По умолчанию — по имени: список больше не «прыгает», даже если данные
// пришли в случайном порядке (главный критерий устойчивости — имя строк).
const agSort = (() => { try { return JSON.parse(localStorage.getItem('agSort')) || { k: 'name', d: 1 }; } catch (e) { return { k: 'name', d: 1 }; } })();
const agSortVal = (a, k) => ({
  name: (a.hostname || '').toLowerCase(),
  os: (a.os || '').toLowerCase(),
  cpu: a.cpu ?? -1, mem: a.mem ?? -1, disk: a.diskMinPct ?? -1,
  up: a.uptime ?? -1,
  seen: a.lastSeen ? +new Date(a.lastSeen) : 0,
  ver: (a.version || '').toLowerCase(),
}[k] ?? '');
function agentTable(agents, withClient, foldKey) {
  const ids = new Set(agents.map(a => a.id)), kids = {};
  agents.forEach(a => { if (a.parent && a.parent !== a.id && ids.has(a.parent)) (kids[a.parent] = kids[a.parent] || []).push(a); });
  // стабильный порядок: активный столбец, при равенстве — по имени
  const tie = (a, b) => String(a.hostname || '').toLowerCase().localeCompare(String(b.hostname || '').toLowerCase(), 'ru');
  // порядок по умолчанию (1.0.186): первыми гипервизоры — ESXi и Hyper-V,
  // затем главные агенты (за ними закреплены записи), остальные сервера,
  // рабочие компьютеры последними; клик по заголовку столбца включает
  // сортировку по этому столбцу, «Сервер» возвращает порядок по умолчанию
  const rank = a => ((a.source === 'hardware' && a.esxi) || a.hv) ? 0 : kids[a.id] ? 1 : a.pc ? 3 : 2;
  const srt = (a, b) => (agSort.k === 'name' ? rank(a) - rank(b) : 0)
    || (() => { const x = agSortVal(a, agSort.k), y = agSortVal(b, agSort.k); return (x < y ? -1 : x > y ? 1 : 0) * agSort.d; })()
    || tie(a, b);
  Object.keys(kids).forEach(k => kids[k].sort((a, b) => rank(a) - rank(b) || tie(a, b)));
  const bad = a => (!a.online && !a.pc) || a.problems > 0 || (a.hwState && HWB[a.hwState] && HWB[a.hwState] !== 'ok');
  const row = (a, kind) => {
    const ks = kids[a.id] || [], open = AG_OPEN.has(a.id), nBad = ks.filter(bad).length;
    const tog = kind === 'main' ? `<span class="ag-tog${open ? ' open' : ''}">▸</span>` : '';
    const name = kind === 'main' ? `<a href="#/agent/${a.id}" class="ag-name" title="Открыть страницу агента"><b>${esc(a.hostname)}</b></a>`
      : kind === 'kid' ? `<span class="ag-arrow">↳</span><b>${esc(a.hostname)}</b>${a.viaRelay ? ' <span class="small muted">через главного агента</span>' : a.parentVia ? ' <span class="small muted">через агента</span>' : ''}` : `<b>${esc(a.hostname)}</b>`;
    const ver = (a.version && !a.source ? ` <span class="badge info" title="Версия агента (релиз)">v${esc(String(a.version).replace(/^Zabbix /, ''))}</span>` : '')
      + (a.light ? ' <span class="badge" title="Лёгкая версия агента — только мониторинг: без удалённых команд, установки и самообновления">Light</span>' : '');
    const sum = kind === 'main' ? ` <span class="badge ${nBad ? 'err' : 'muted'} ag-cnt" title="Оборудование и Zabbix-узлы этого клиента, которые показываются под этим агентом. Щёлкните строку, чтобы ${open ? 'свернуть' : 'развернуть'}">${open ? '▾' : '▸'} за ним: ${ks.length}${nBad ? ` · с проблемами: ${nBad}` : ''}</span>` : '';
    const cls = kind === 'main' ? 'clickable ag-main' : kind === 'kid' ? `clickable ag-kid${AG_OPEN.has(a.parent) ? '' : ' ag-hid'}` : 'clickable';
    return `<tr class="${cls}" data-agent="${a.id}"${kind === 'main' ? ` data-kids="${a.id}"` : ''}${kind === 'kid' ? ` data-par="${a.parent}"` : ''}><td data-sort="${a.online ? (bad(a) ? 1 : 2) : a.pc ? (a.stale ? 1 : 3) : 0}">${tog}${agDot(a)}</td>
      <td>${name}${ver}${agOffBadge(a)}${sum}<div class="small muted">${esc(a.remoteAddr)}</div>${(a.users || []).length ? `<div class="small" title="Сейчас в системе (вход за компьютером или по удалённому рабочему столу)">👤 ${esc(a.users.join(', '))}</div>` : ''}${a.problems ? `<span class="badge err">проблем: ${a.problems}</span>` : ''}${a.pendingReboot ? ' <span class="badge warn">нужна перезагрузка</span>' : ''}${a.checksTodo ? ' <span class="badge info" title="Новый агент: откройте его и выберите галочками, что мониторить">⚙ выбрать проверки</span>' : ''}${a.dup ? ' <span class="badge warn" title="Под этим именем отчёты присылают два разных компьютера — откройте агента">⚠ два компьютера</span>' : ''}${a.namesake ? ` <span class="badge warn" title="У этого клиента есть ещё один компьютер с таким же именем (адрес ${esc(a.namesake)}). Обычно один из них — одноимённый сервер другого клиента: назначьте ему правильного клиента в колонке «Клиент». Устройства, которые он нашёл, уйдут из списка «Устройства» этого клиента.">⚠ одноимённый</span>` : ''}${a.partial ? ' <span class="badge info" title="Агент только что подключился и прислал быстрый первый отчёт. Полные данные (ОС, здоровье дисков, службы, журналы) появятся через 1–3 минуты">сбор данных…</span>' : ''}${a.vms ? ` <span class="badge ${a.vmsUp < a.vms ? 'warn' : 'info'}" title="Хост Hyper-V: работает ${a.vmsUp} из ${a.vms} виртуальных машин">ВМ ${a.vmsUp}/${a.vms}</span>` : ''}${a.hwText ? ' ' + hwB(a.hwState || 'unknown', a.hwText) : ''}${a.runsOn ? ` <span class="badge ${HWB[a.runsOn.state] === 'ok' ? 'info' : HWB[a.runsOn.state] || ''}" title="Виртуальная машина «${esc(a.runsOn.vm)}» на хосте ${esc(a.runsOn.name)}">на ${esc(a.runsOn.name)} · ${esc(a.runsOn.text)}</span>` : ''}</td>
      ${withClient ? `<td>${a.source ? esc((S.st?.clients || []).find(c => c.id === a.clientId)?.name || '') : clientSelect(a)}</td>` : ''}
      <td class="small">${esc(a.os)}</td>
      ${a.source === 'hardware' ? '<td class="muted">—</td><td class="muted">—</td>' : `<td data-sort="${a.cpu ?? ''}"><div class="metric"><b>${pct(a.cpu)}</b>${bar(a.cpu, 75, 90)}</div></td>
      <td><div class="metric"><b>${pct(a.mem)}</b>${bar(a.mem, 80, 92)}</div></td>`}
      <td data-sort="${a.diskMinPct ?? ''}"><div class="metric">${esc(a.diskMin)}<b>${pct(a.diskMinPct)}</b>${bar(a.diskMinPct, 15, 5, true)}</div></td>
      <td class="small" data-sort="${a.uptime || ''}">${a.uptime ? dur(a.uptime) : '—'}</td><td class="small">${a.source === 'zabbix' ? '<span class="badge info">Zabbix</span> ' : ''}${a.source === 'hardware' ? '<span class="badge info" title="Оборудование сервера: RAID, диски, датчики">Оборудование</span>' : ''}${esc(String(a.version || '').replace(/^Zabbix /, ''))}</td>
      <td class="small" data-sort="${a.lastSeen ? -new Date(a.lastSeen) : ''}">${ago(a.lastSeen)}</td>
      <td>${!a.source ? `<button class="btn sm" data-upd-agent="${a.id}" title="Обновить агента до последней версии: скачает релиз с GitHub, заменит себя и перезапустит службу (перерыв в мониторинге около минуты)">⬆</button>` : ''}${withClient && !a.source ? `<button class="btn sm danger" data-del-agent="${a.id}" title="Удалить">✕</button>` : ''}</td></tr>`;
  };
  const top = agents.filter(a => !(a.parent && a.parent !== a.id && ids.has(a.parent))).slice().sort(srt);
  const th = (sk, t, ti) => `<th${ti ? ` title="${esc(ti)}"` : ''}${sk ? ` data-sk="${sk}" class="ag-srt clickable"` : ''}>${t}${agSort.k === sk ? (agSort.d > 0 ? ' ▴' : ' ▾') : ''}</th>`;
  return `<table${foldKey ? ` data-fold-key="${esc(foldKey)}"` : ''}><tr><th title="Состояние">●</th>${th('name', 'Сервер')}${withClient ? '<th>Клиент</th>' : ''}${th('os', 'ОС')}${th('cpu', 'ЦП')}${th('mem', 'ОЗУ')}${th('disk', 'Мин. свободно')}${th('up', 'Аптайм')}${th('ver', 'Версия')}${th('seen', 'Связь')}<th></th></tr>
    ${top.map(a => kids[a.id] ? row(a, 'main') + kids[a.id].map(k => row(k, 'kid')).join('') : row(a, '')).join('')}</table>`;
}
function clientSelect(a) {
  return `<select data-assign="${a.id}" style="min-width:150px"><option value="">— не назначен —</option>${(S.st?.clients || []).map(c => `<option value="${c.id}" ${c.id === a.clientId ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select>`;
}
function bindAgentRows(root) {
  // заголовки-кнопки сортировки: клик меняет столбец/направление и
  // перерисовывает текущий экран (списки перезобираются из тех же данных)
  $$(root + ' .ag-srt').forEach(el => el.onclick = e => {
    e.preventDefault(); e.stopPropagation();
    const k = el.dataset.sk;
    if (agSort.k === k) agSort.d = -agSort.d; else { agSort.k = k; agSort.d = 1; }
    localStorage.setItem('agSort', JSON.stringify(agSort));
    if (S.view && views[S.view] && views[S.view].refresh) views[S.view].refresh();
  });
  $$(root + ' [data-agent]').forEach(tr => tr.onclick = e => {
    if (e.target.closest('select,button,a')) return;
    const id = tr.dataset.kids;
    if (!id) { location.hash = '#/agent/' + tr.dataset.agent; return; }
    // the main agent: show / hide the records behind it
    const open = !AG_OPEN.has(id);
    if (open) AG_OPEN.add(id); else AG_OPEN.delete(id);
    localStorage.setItem('agOpen', JSON.stringify([...AG_OPEN]));
    $$(root + ` [data-par="${id}"]`).forEach(k => k.classList.toggle('ag-hid', !open));
    const tg = tr.querySelector('.ag-tog'); if (tg) tg.classList.toggle('open', open);
    const c = tr.querySelector('.ag-cnt'); if (c) c.innerHTML = c.innerHTML.replace(/^[▸▾]/, open ? '▾' : '▸');
    fitSoon();
  });
  $$(root + ' [data-assign]').forEach(sel => sel.onchange = () => act(() => api('POST', `agents/${sel.dataset.assign}/assign`, { clientId: sel.value }), 'Агент назначен').then(poll));
  $$(root + ' [data-del-agent]').forEach(b => b.onclick = async () => { if (await confirmBox('Удалить агента из списка? Если он продолжит работать — снова появится.')) act(() => api('DELETE', 'agents/' + b.dataset.delAgent), 'Удалено').then(poll); });
  $$(root + ' [data-upd-agent]').forEach(b => b.onclick = async e => { // ⬆ обновить агента прямо из списка
    e.stopPropagation();
    if (!await confirmBox('Обновить агента до последней версии? Агент скачает релиз с GitHub (нужен доступ к github.com), заменит себя и перезапустит службу — перерыв в мониторинге около минуты.', 'Обновить')) return;
    const r = await act(() => api('POST', `agents/${b.dataset.updAgent}/command`, { action: 'update-agent' }), 'Команда обновления поставлена в очередь');
    if (r && r.waitSec) toast(`Команда поставлена в очередь — агент выполнит её при следующем отчёте (до ${r.waitSec} с)`, 'ok');
  });
}

// alertTarget: where a click on a problem leads — the server with the agent,
// else the host (the client card opens with the host window), else the client.
function alertTarget(a) {
  const ag = a.agentId && (S.st?.agents || []).find(x => x.id === a.agentId);
  // (1.0.69) рабочий компьютер в тревоге — «компьютер», а не «сервер»
  if (a.agentId && (ag || !a.clientId)) return { href: '#/agent/' + a.agentId, label: ag ? (ag.source === 'hardware' ? 'оборудование' : ag.source === 'zabbix' ? 'Zabbix-узел' : ag.pc ? 'компьютер' : 'сервер') + ' «' + ag.hostname + '»' : 'сервер' };
  if (a.hostId && a.clientId) {
    const h = ((S.st?.clients || []).find(c => c.id === a.clientId)?.hosts || []).find(x => x.id === a.hostId);
    return { href: `#/client/${a.clientId}/host/${a.hostId}`, label: h ? 'узел «' + h.name + '»' : 'узел' };
  }
  if (a.clientId) return { href: '#/client/' + a.clientId, label: 'карточка клиента' };
  return null;
}
// alertHTML: one alert. opt.full (the «Тревоги» page): a checkbox for the group
// actions, «⚡ Что делать» and the phone of the client, the quick actions of the
// host (RDP / Веб / Winbox) — everything to start fixing without leaving the page.
// alertFix: кнопка починки прямо в тревоге (1.0.51) — одна команда агенту:
// RDP без NLA → включить NLA, антивирус выключен → включить защиту,
// базы устарели → обновить базы. Только для активных тревог сервера
// с агентом на TLS и разрешёнными командами.
function alertFix(a) {
  if (!a.active || !a.agentId) return '';
  const ag = (S.st?.agents || []).find(x => x.id === a.agentId);
  if (!ag || ag.source || !ag.commandsEnabled) return '';
  // процессные угрозы (майнеры, боты, маскировка): кнопка лечения (1.0.90).
  // Ключи состояний: miner:, pool:, hotcpu:, masq:, scan:, syn:, spam:, peers:, flood.
  if (/:threat:(miner|pool|hotcpu|masq|scan|syn|spam|peers|flood)(?::|$)/.test(a.key || '')) {
    return btn('threat-heal', '🧹 Лечить', 'Лечение угрозы на этом сервере: завершить процессы (с проверкой пути), переместить их файлы в карантин, снять автозагрузку и запустить скан антивируса. Нужен агент 1.0.90+; если угроза вернётся — тревога «лечение не помогло»');
  }
  const m = (a.key || '').match(/:(rdp-nla|av-sig|av)$/);
  if (!m) return '';
  const btn = (action, label, title) => `<button class="btn sm" data-afix="${action}" data-afix-ag="${esc(a.agentId)}" title="${esc(title)}">${label}</button>`;
  switch (m[1]) {
    case 'rdp-nla': return btn('rdp-nla-on', '🔑 Включить NLA', 'Включить проверку учётных данных (NLA) в RDP на этом сервере — тревога закроется после следующего отчёта');
    case 'av': return btn('av-on', '🛡 Включить защиту', 'Включить защиту Microsoft Defender в реальном времени; если управляет политика или защита от подделки — в выводе команды будет отказ');
    case 'av-sig': return btn('av-update', '⬇ Обновить базы', 'Обновить базы антивируса (Update-MpSignature), обычно 1–2 минуты');
  }
  return '';
}
// alertCanAsk: можно ли показать на тревоге кнопку «Запросить доступ» (1.0.76) —
// тот же поток согласия «Разрешить?», что и кнопкой на странице агента (1.0.73).
// Нужен свой агент с TLS и включёнными удалёнными командами (zabbix-опрос,
// выключенные команды — нет: окно согласия агент показать не сможет).
function alertCanAsk(a) {
  const ag = (S.st?.agents || []).find(x => x.id === a.agentId);
  return ag && !ag.source && ag.commandsEnabled;
}
// callAgent: агент заявки «позвать администратора» (1.0.77, укреплено в 1.0.78).
// Обычно он приходит вместе с заявкой (agentId). Если привязки нет или агент не
// найден в списке — подбираем сами, по убыванию уверенности: имя компьютера из
// названия заявки («Позвать администратора: Клиент / SRV-HV01», FQDN у агента не
// мешает), явная привязка узла к агенту (узел → «Через агента»), имя узла из
// тревоги, единственный свой агент клиента. Не нашли — кнопки не будет
// (подключаться вслепую нельзя); zabbix-агенты не подключаются вовсе.
function callAgent(a) {
  const all = (S.st?.agents || []);
  if (a.agentId) {
    const byId = all.find(x => x.id === a.agentId);
    if (byId && !byId.source) return byId;
  }
  const ags = all.filter(x => !x.source && !x.viaRelay);
  const own = ags.filter(x => !a.clientId || x.clientId === a.clientId);
  const hn = x => (x.hostname || '').toLowerCase();
  const base = s => (s || '').toLowerCase().split('.')[0];
  // имя компьютера из названия заявки: «Позвать администратора: Клиент / SRV-HV01»,
  // у агента без клиента — «Позвать администратора: SRV-HV01»
  const t = (a.title || '').replace(/^Позвать администратора:\s*/, '');
  const slash = t.lastIndexOf(' / ');
  const want = (slash > 0 ? t.slice(slash + 3) : t).trim().toLowerCase();
  const eq = n => own.find(x => hn(x) === n) || own.find(x => hn(x) && base(hn(x)) === base(n)) || null;
  let hit = null;
  if (want) {
    // название называет zabbix-агент — подключать не к чему, чужой не подбираем
    if (all.find(x => x.source && (hn(x) === want || base(hn(x)) === base(want)))) return null;
    hit = eq(want);
  }
  const cv = (S.st?.clients || []).find(c => c.id === a.clientId);
  const host = cv && a.hostId ? (cv.hosts || []).find(h => h.id === a.hostId) : null;
  if (!hit && host && host.agent) hit = eq((host.agent || '').toLowerCase());
  if (!hit && host) hit = eq((host.name || '').toLowerCase());
  if (!hit && own.length === 1) hit = own[0];
  return hit || null;
}
// groupAlerts (1.0.132): одинаковые уведомления (заголовок+текст+активность) —
// одна строка: самое свежее (по since) + счётчик повторений; остальные — в .al-dups.
// Снимает «стену» одинаковых портянок: раньше каждое повторение рисовалось строкой.
function groupAlerts(list) {
  const m = new Map(), out = [];
  (list || []).forEach(a => {
    const k = JSON.stringify([a.title || '', a.message || '', !!a.active]);
    const g = m.get(k);
    if (!g) { const x = { main: a, rest: [] }; m.set(k, x); out.push(x); }
    else if (!a.since || !g.main.since || a.since > g.main.since) { g.rest.push(g.main); g.main = a; }
    else g.rest.push(a);
  });
  out.forEach(g => g.rest.sort((x, y) => String(y.since || '').localeCompare(String(x.since || ''))));
  return out;
}
// problemsHTML (1.0.133): одинаковые строки списка проблем — одна + счётчик ×N.
// Стена «За сутки: Антивирус обнаружил угрозы…» на странице агента — десятки
// одинаковых записей журнала; cap — уже по группам.
function problemsHTML(list, cap, agentId) {
  const m = new Map();
  (list || []).forEach(x => m.set(x, (m.get(x) || 0) + 1));
  let rows = [...m.entries()];
  if (cap && rows.length > cap) rows = rows.slice(0, cap);
  return rows.map(([t, n]) => esc(t) + aiBtn(t) + aiScriptBtn(t, agentId) + vtBtn(t, agentId) + (n > 1 ? ` <span class="badge info" title="Повторялось ${n} раз — строки одинаковы">×${n}</span>` : '')).join('<br>');
}
// journalGroups (1.0.133): одинаковые подряд записи журнала (важность+текст) —
// одна строка со временем самой свежей и ×N; остальные — скрытые строки под
// ней, раскрываются кликом по ×N (список идёт от свежих к старым).
function journalGroups(list) {
  const out = [];
  (list || []).forEach(n => {
    const g = out[out.length - 1];
    if (g && g.sev === n.sev && g.text === n.text) { g.n++; g.rest.push(n); }
    else out.push({ sev: n.sev, text: n.text, time: n.time, n: 1, rest: [] });
  });
  return out;
}
// clientAlertsFold — уведомления в карточке клиента всегда свёрнуты
// (просьба владельца): их бывает много, и до узлов приходилось долго
// листать. Видна одна строка-сводка: сколько, важность, в работе, самое
// важное; список — по щелчку. Раскрытие переживает живые перерисовки
// (setHTML) и возврат «←» на страницу, при новом входе — снова свёрнуто.
function clientAlertsFold(al) {
  if (!al.length) return '';
  const list = al.slice().sort(alSort);
  const crit = list.filter(a => a.severity === 'critical').length;
  const work = list.filter(a => a.takenBy || a.acked || isSnoozed(a)).length;
  const top = list[0];
  const sev = crit ? 'critical' : 'warning';
  return `<details class="al-fold ${sev}"><summary title="Показать все уведомления клиента">
    <span class="al-fold-n">🔔 Уведомления: <b>${list.length}</b></span>
    ${crit ? `<span class="badge err">критичных ${crit}</span>` : ''}${list.length - crit ? `<span class="badge warn">важных ${list.length - crit}</span>` : ''}${work ? `<span class="badge taken" title="Взяты в работу, подтверждены или отложены">в работе ${work}</span>` : ''}
    <span class="al-fold-top muted small">${alIcon(top)} ${esc(top.title || '')}</span><span class="al-fold-x small">показать ▾</span></summary>
    <div class="al-fold-body">${alertsHTML(list)}</div></details>`;
}
// alertsHTML: обёртка alertHTML — свёрнутые одинаковые (1.0.132). opt — объект
// или функция от главного уведомления (для «Тревог»: свои чекбоксы у каждого).
function alertsHTML(list, opt) {
  return groupAlerts(list).map(g => {
    const o = typeof opt === 'function' ? opt(g.main) : Object.assign({}, opt || {});
    o.dup = g.rest.length + 1;
    const dups = g.rest.length ? `<div class="al-dups" hidden>${g.rest.map(a => `<div class="small al-dup">${fmtTime(a.since)} · ${esc(a.title || '')}${a.acked ? ' <span class="badge">подтверждено</span>' : ''}${a.active && a.id ? ` <button class="btn sm" data-ack="${esc(a.id)}" title="Подтвердить это повторение">✓</button>` : ''}</div>`).join('')}</div>` : '';
    return `<div class="al-grp">${alertHTML(g.main, o)}${dups}</div>`;
  }).join('');
}
// alertBtns: полный набор кнопок строки тревоги — общий источник для
// «Тревог» (alertHTML), «Безопасности» (security.js) и «Инцидентов»
// (incidentRow): одни и те же ИИ/В Chrome/Расследовать/Не показывать/
// На экран/RustDesk/пауза/Беру в работу/Подтвердить/✅ ОК везде
// (просьба 1.0.169). a — объект тревоги или его точная копия
// (инцидент маппится в incidentRow: id тревоги, incidentId, acked…).
function alertBtns(a) {
  const isCall = (a.key || '').startsWith('call:');
  // «Подтвердить» (1.0.266) — сработка легитимна для всех клиентов и заносится в базу; «🚫 Не показывать», «🔕» и «✅ ОК» убраны как дубли
  const cag = isCall ? callAgent(a) : null; // агент заявки: свой или подобранный (1.0.77)
  // ID для ссылки 🔗: из заявки (заморожен при создании) или живой у агента,
  // как только отчёт его принёс (1.0.111)
  const agRd = (S.st?.agents || []).find(x => x.id === a.agentId);
  const rdId = a.callRustDeskId || (cag && cag.rustdeskId) || (agRd && agRd.rustdeskId) || '';
  const cv = a.clientId ? (S.st?.clients || []).find(c => c.id === a.clientId) : null;
  return `${aiBtn(a.message)}
    ${a.message ? `<button class="btn sm aichrome" data-aichrome="${esc(a.id)}" data-aichrome-text="${esc(a.message)}" title="Отправить ТОЛЬКО текст этой ошибки в Chrome (режим ИИ Google) и получить рекомендации прямо сюда">🧩 В Chrome</button>` : ''}
    ${aiScriptBtn(a.message, a.agentId)}${vtBtn(a.message, a.agentId)}
    ${investBtn(a)}
    ${a.active && a.agentId && !isCall ? `<button class="btn sm" data-screen-msg="${esc(a.agentId)}" title="Написать пользователю этого компьютера: на его экране появится окно «Сообщение администратора» (за компьютером и в RDP). Работает и для рабочих машин пользователей (1.0.68)">💬 На экран</button>` : ''}
    ${a.active && !isCall && rdId ? `<a class="btn sm" href="rustdesk://connection/new/${esc(rdId)}" data-rd="${esc(rdId)}" title="Открыть RustDesk и подставить ID ${esc(rdId)} (программа должна быть установлена на этом компьютере). Если протокол не настроен — ID скопируется">🟩 RustDesk</a>` : ''}
    ${a.incidentId ? `<button class="btn sm" data-comment="${a.incidentId}" data-title="${esc(a.title)}" title="Комментарий: что сделано (для журнала и «Учёта времени», пользователю не показывается)">💬</button>` : ''}
    ${a.incidentId && a.clientId && typeof canEditServer === 'function' && canEditServer() ? `<button class="btn sm" data-work="1" data-wclient="${esc(a.clientId)}" data-wincident="${esc(a.incidentId)}" data-wkey="${esc(a.key || '')}" data-wtitle="${esc(a.title)}" data-wsince="${esc(a.since)}" title="Добавить работу в «Учёт времени» (дата и длительность — из инцидента; попадёт в акт за месяц)">⏱</button>` : ''}
    ${isCall && a.active && a.clientId && cv ? `<button class="btn sm" data-call-msg="${esc(a.clientId)}" data-cname="${esc(cv.name)}" title="Показать сообщение на экранах компьютеров клиента (заявка пришла${a.callUser ? ' от ' + esc(a.callUser) : ''})">💬 Ответить на экране</button>` : ''}
    ${isCall && a.active ? `<button class="btn sm" data-call-done="${esc(a.id)}" title="Заявка обработана: тревога закроется, в Telegram уйдёт «выполнено»">✅ Выполнено</button>` : ''}
    ${isCall && cag && cag.rustdeskId ? `<span class="rd-open"><a class="btn sm" href="rustdesk://connection/new/${esc(cag.rustdeskId)}" data-rd="${esc(cag.rustdeskId)}" title="Открыть RustDesk и подставить ID ${esc(cag.rustdeskId)} (программа должна быть установлена на этом компьютере). Если протокол не настроен — ID скопируется">🟩 RustDesk</a><span class="small muted">ID: <span class="mono copy" data-copy="${esc(cag.rustdeskId)}" title="Нажмите, чтобы скопировать ID">${esc(cag.rustdeskId)}</span></span></span>` : ''}
    ${isCall && a.active && cag && cag.anydeskId ? `<a class="btn sm" href="anydesk://${esc(cag.anydeskId)}" title="Открыть AnyDesk и подключиться к ${esc(cag.hostname || '')} (ID ${esc(cag.anydeskId)})">🔴 AnyDesk</a>` : ''}
    ${a.active && a.hostId && !a.diag ? `<button class="btn sm" data-diag="${a.hostId}" title="Выяснить причину: интернет, DNS, ping, порты, маршрут, агент клиента">🔎</button>` : ''}

    ${a.active && a.clientId && cv && !cv.paused && canMute() ? `<button class="btn sm" data-pause1h="${esc(a.clientId)}" data-cname="${esc(cv.name)}" title="Обслуживание клиента «${esc(cv.name)}» на 1 час: проверки и уведомления по нему приостановлены">⏸ 1 ч</button>` : ''}
    ${a.active ? `<button class="btn sm" data-snooze="${a.id}" title="Отложить: до выбранного времени без сирены и эскалации, потом тревога снова станет новой">⏰</button>` : ''}
    ${a.active && a.takenBy ? `<button class="btn sm" data-untake="${a.id}" title="Вы больше не занимаетесь проблемой — тревога снова станет новой, её возьмёт другой администратор">↩ Снять с себя</button>` : ''}
    ${a.active && !a.takenBy ? `<button class="btn sm" data-take="${a.id}" title="Отметить, что вы занимаетесь этой проблемой — другие администраторы увидят">Беру в работу</button>` : ''}
    ${a.active && (!a.acked || !isCall) ? `<button class="btn sm" data-ack="${a.id}" title="${isCall ? 'Подтвердить заявку: сирена и эскалация остановятся' : 'Подтвердить сработку: она станет легитимной для ВСЕХ клиентов — такие же тревоги на всех серверах закроются, сработка занесётся в базу и больше не появится. Снять — «Тревоги → ✔ Подтверждённые»'}">Подтвердить</button>` : ''}
    ${!isCall ? `<button class="btn sm" data-del-alert="${a.id}" data-dtitle="${esc(a.title)}" title="Удалить тревогу из журнала (чистка старых ошибок). Если проблема ещё существует — при следующей проверке появится заново">🗑</button>` : ''}`;
}
function alertHTML(a, opt) {
  opt = opt && typeof opt === 'object' ? opt : {};
  const tg = alertTarget(a);
  const links = [tg ? `<a href="${esc(tg.href)}">${esc(tg.label)} →</a>` : '', tg && a.clientId && tg.href !== '#/client/' + a.clientId ? `<a href="#/client/${esc(a.clientId)}" class="muted">клиент →</a>` : ''].filter(Boolean).join(' · ');
  const cl = links;
  const cv = a.clientId ? (S.st?.clients || []).find(c => c.id === a.clientId) : null;
  const host = cv && a.hostId ? (cv.hosts || []).find(h => h.id === a.hostId) : null;
  const sn = a.active && isSnoozed(a);
  const help = opt.full && a.active && cv && (cv.instructions || cv.phone) ? `<div class="al-help small">
      ${cv.instructions ? `<details${a.severity === 'critical' && !a.acked ? ' open' : ''}><summary>⚡ Что делать при сбое — ${esc(cv.name)}</summary><div class="instr">${esc(cv.instructions)}</div></details>` : ''}
      ${cv.phone ? `<span>📞 <a href="tel:${esc(cv.phone.replace(/[^+\d]/g, ''))}">${esc(cv.phone)}</a> <span class="copy" data-copy="${esc(cv.phone)}">копировать</span></span>` : ''}</div>` : '';
  const qa = opt.full && a.active && host ? quickActions(host) : '';
  const rb = a.active && typeof runbookHTML === 'function' ? runbookHTML(a) : '';
  const shotURL = a.callShot && a.agentId && a.callNonce ? '/api/agents/' + encodeURIComponent(a.agentId) + '/calls/' + encodeURIComponent(a.callNonce) + '/shot' : '';
  const isCall = (a.key || '').startsWith('call:');
  const cag = isCall ? callAgent(a) : null; // агент заявки: свой или подобранный (1.0.77)
  // ID для ссылки 🔗: из заявки (заморожен при создании — установка часто
  // заканчивается ПОСЛЕ) или живой у агента, как только отчёт его принёс (1.0.111)
  const agRd = (S.st?.agents || []).find(x => x.id === a.agentId);
  const rdId = a.callRustDeskId || (cag && cag.rustdeskId) || (agRd && agRd.rustdeskId) || '';
  const afix = alertFix(a);
  return `<div class="alert ${a.severity} ${a.acked ? 'acked' : ''} ${a.active ? '' : 'resolved'}${tg ? ' al-go' : ''}${isCall ? ' call' : ''}"${tg ? ` data-go="${esc(tg.href)}" title="Открыть: ${esc(tg.label)}"` : ''} data-al="${esc(a.id)}">
    ${opt.sel && a.active ? `<label class="al-sel" title="Отметить для групповых действий"><input type="checkbox" data-sel="${esc(a.id)}" ${opt.checked ? 'checked' : ''}></label>` : ''}
    <div>${alIcon(a)}</div>
    <div class="grow"><div class="t">${esc(a.title)}${opt.dup > 1 ? `<span class="badge info al-dup-n" title="Одинаковых уведомлений: ${opt.dup} — показано самое свежее. Щёлкните, чтобы увидеть остальные">×${opt.dup}</span>` : ''}</div><div class="small al-msg${(a.message || '').length > 160 ? ' clamped' : ''}"${(a.message || '').length > 160 ? ' title="Щёлкните — показать полностью"' : ''}>${esc(a.message)}${(a.message || '').length > 160 ? ' <span class="al-x">▾</span>' : ''}</div>
      ${aiAnsHTML(a.id)}
      ${isCall && a.callPhone ? `<div class="small">📞 <a href="tel:${esc(a.callPhone.replace(/[^+\\d]/g, ''))}" title="Позвонить пользователю">${esc(a.callPhone)}</a> <span class="copy" data-copy="${esc(a.callPhone)}" title="Копировать телефон">копировать</span>${rdId ? ` <a href="rustdesk://connection/new/${esc(rdId)}" data-rd="${esc(rdId)}" title="Открыть RustDesk и подставить ID клиента; если программа не откроется — ID скопируется">🔗 RustDesk ${esc(rdId)}</a>` : ''}</div>` : ''}
      <div class="small muted">с ${fmtTime(a.since)}${a.active ? ' · ' + dur((Date.now() - new Date(a.since)) / 1000) : a.resolvedAt ? ' по ' + fmtTime(a.resolvedAt) : ''}${sn ? ' · <span class="badge work">⏰ отложено до ' + fmtTime(a.snoozeUntil) + '</span>' : a.acked && a.active && !a.takenBy ? ' · подтверждено' : ''}${a.silent ? ' · 🌙 тихие часы' : ''} ${cl ? '· ' + cl : ''}</div>
      ${a.takenBy ? `<div class="small"><span class="badge taken" title="${a.takenAt ? 'с ' + fmtTime(a.takenAt) : ''}">🛠 в работе: ${esc(a.takenBy)}</span></div>` : ''}
      ${help}
      ${shotURL ? `<a class="call-shot" href="${esc(shotURL)}" target="_blank" rel="noopener" title="Открыть снимок экрана целиком"><img src="${esc(shotURL)}" loading="lazy" alt="Снимок экрана пользователя" style="${shotStyle(shotURL)}"></a>` : ''}
      ${a.diag ? diagSummary(a.diag, a.hostId) : ''}
      ${rb}
      ${afix ? `<div class="row" style="margin-top:6px">${afix}</div>` : ''}
      ${qa ? `<div class="row al-qa">${qa}</div>` : ''}
      ${commentsHTML(a.comments)}</div>
    <div class="al-btns">${alertBtns(a)}</div></div>`;
}
// snoozeMenu: «⏰ Отложить» one or several alerts
function snoozeMenu(ids) {
  const now = new Date(), morning = new Date(now);
  const qt = S.st?.settings?.quietEnabled && /^\d\d:\d\d$/.test(S.st.settings.quietTo || '') ? S.st.settings.quietTo : '09:00';
  morning.setHours(+qt.slice(0, 2), +qt.slice(3), 0, 0);
  if (morning <= now) morning.setDate(morning.getDate() + 1);
  const toMorning = Math.round((morning - now) / 60000);
  modal(`<h2>⏰ Отложить${ids.length > 1 ? ' (' + ids.length + ')' : ''}</h2>
    <p class="small muted">До выбранного времени тревога не звонит, не эскалируется и считается «в работе» (оранжевая). Потом она снова станет новой. Если проблема устранится раньше — тревога просто закроется.</p>
    <div class="row">${[[60, '1 час'], [240, '4 часа'], [toMorning, 'До утра (' + qt + ')'], [1440, 'Сутки']].map(([m, t]) => `<button class="btn" data-sm="${m}">${t}</button>`).join('')}</div>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Отмена</button></div>`);
  $$('#modal [data-sm]').forEach(b => b.onclick = async () => {
    closeModal();
    let ok = 0;
    for (const id of ids) { try { await api('POST', 'snooze', { id, minutes: +b.dataset.sm }); ok++; } catch (e) { toast(e.message, 'err'); } }
    if (ok) toast(ok > 1 ? 'Отложено тревог: ' + ok : 'Тревога отложена', 'ok');
    poll();
  });
}
// «🔕 Не отслеживать» a backup source (alerts, the agent page, the overview of all backups):
// the name goes to the setting «Не отслеживать резервные копии» (backupjobs/ignore).
const canMute = () => typeof canEditServer !== 'function' || canEditServer();
function bkAlertName(a) { const i = (a.key || '').indexOf(':backup:'); return a.key && a.key.startsWith('agent:') && i > 0 ? a.key.slice(i + 8) : ''; }
// a task of the Task Scheduler made per user or per installation carries a SID or a hash
// at the end («Firefox Background Update S-1-5-21-… 308046B0AF4A39CB»): suggest the
// common beginning, so the same job is muted on every server
function bkIgnoreSuggest(name) {
  const m = name.match(/^(.*?)\s+(S-1-5-[\d-]+|\{?[0-9A-F]{8}-[0-9A-F-]{27,}\}?|[0-9A-F]{12,})(\s.*)?$/i);
  return m && m[1].trim().length > 9 ? m[1].trim() + '*' : name;
}
document.addEventListener('click', async e => {
  const b = e.target.closest && e.target.closest('[data-bk-ignore]');
  if (!b) return;
  e.preventDefault(); e.stopPropagation();
  const name = b.dataset.bkIgnore, sug = bkIgnoreSuggest(name);
  modal(`<h2>🔕 Не отслеживать резервную копию</h2>
    <p><b>${esc(name)}</b></p>
    <label class="f"><span>Не отслеживать (* в конце — все копии и задания, названия которых так начинаются, на всех серверах)</span><input id="bki-v" value="${esc(sug)}"></label>
    <p class="small muted">Тревога закроется сразу, новых не будет. Название добавится в Настройки → «Резервные копии, службы, 1С/SQL и прогнозы» → «Не отслеживать резервные копии» — чтобы вернуть, удалите его оттуда.</p>
    <div class="row" style="justify-content:flex-end"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="bki-ok">🔕 Не отслеживать</button></div>`);
  $('#bki-ok').onclick = async () => {
    const r = await act(() => api('POST', 'backupjobs/ignore', { name: $('#bki-v').value.trim() }));
    if (!r) return;
    closeModal();
    toast(`«${r.pattern}» больше не отслеживается${r.closed ? '; закрыто тревог: ' + r.closed : ''}`, 'ok');
    if (S.st?.settings) S.st.settings.ignoredBackups = [S.st.settings.ignoredBackups, r.pattern].filter(Boolean).join(', ');
    poll();
    if (S.view === 'reports' && views.reports.jobs) views.reports.jobs();
  };
}, true);
const DIAG_ICON = { ok: '✅', fail: '❌', warn: '⚠️', info: 'ℹ️' };
const DIAG_OPEN = {}; // expanded diagnostics survive the periodic re-render
// diagSummary: the verdict of the automatic diagnostics with details on demand
function diagSummary(d, hostId) {
  if (d.running) return `<div class="diag small muted">🔎 Диагностика выполняется…</div>`;
  return `<div class="diag"><div class="diag-v"><b>🔎 Вывод:</b> ${esc(d.verdict)}</div>
    ${d.advice ? `<div class="small"><b>Что делать:</b> ${esc(d.advice)}</div>` : ''}
    <details data-dk="${esc(hostId || d.hostId || '')}" ${DIAG_OPEN[hostId || d.hostId] ? 'open' : ''}><summary class="small">Подробности диагностики (${fmtTime(d.started, true)})</summary>${diagDetails(d)}
    ${hostId ? `<button class="btn sm" data-diag="${hostId}" style="margin-top:6px">⟳ Повторить диагностику</button>` : ''}</details></div>`;
}
function diagDetails(d) {
  const steps = (d.steps || []).map(s => `<div class="dstep ${s.status}"><span>${DIAG_ICON[s.status] || 'ℹ️'}</span><b>${esc(s.name)}</b><span class="muted">${esc(s.detail)}</span></div>`).join('');
  const hops = (d.hops || []).length ? `<div class="dhops"><div class="small muted">Маршрут до ${esc(d.target || '')}:</div>${d.hops.map(h => `<div class="dhop ${h.dest ? 'dest' : h.addr ? '' : 'silent'}"><span class="mono">${h.n}</span><span class="mono">${h.addr ? esc(h.addr) : '*'}</span><span class="muted small">${esc(h.name || '')}</span><span class="small">${h.addr ? (h.ms < 1 ? '<1' : Math.round(h.ms)) + ' мс' : 'нет ответа'}</span></div>`).join('')}</div>` : '';
  return `<div class="dsteps">${steps}</div>${hops}`;
}
// diagnose: run the diagnostics of a host now and show the result
async function diagnose(hostId, name) {
  $('.modal-box').classList.add('wide');
  modal(`<h2>🔎 Диагностика${name ? ': ' + esc(name) : ''}</h2><div id="dg-body"><div class="muted">Проверяем интернет этого компьютера, DNS, ping, порты, маршрут и агента клиента… Обычно это 5–20 секунд.</div><div class="dg-spin"></div></div>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn primary" data-ui="close">Закрыть</button></div>`);
  let d;
  try { d = await api('POST', 'diag', { id: hostId }); } catch (e) { $('#dg-body').innerHTML = `<div class="alert critical">${esc(e.message)}</div>`; return; }
  for (let i = 0; i < 60 && d && d.running; i++) {
    await new Promise(r => setTimeout(r, 1000));
    if (!$('#dg-body')) return;
    try { d = await api('GET', 'diag/' + hostId); } catch (e) { break; }
  }
  if (!$('#dg-body') || !d) return;
  $('#dg-body').innerHTML = d.running ? '<div class="muted">Диагностика ещё идёт — результат появится у тревоги.</div>'
    : `<div class="diag big"><div class="diag-v"><b>Вывод:</b> ${esc(d.verdict)}</div>${d.advice ? `<div><b>Что делать:</b> ${esc(d.advice)}</div>` : ''}</div>${diagDetails(d)}`;
  poll();
}
// Заметки оборудования «ℹ» (1.0.304): «✓ OK, больше не показывать» —
// подпись заметки в базу (hwnotes.go), для всех хостов всех клиентов;
// «скрытые заметки» — список с «Показать снова».
document.addEventListener('click', async e => {
  const ok = e.target.closest && e.target.closest('[data-hwnote-ok]');
  const ls = e.target.closest && e.target.closest('[data-hwnotes-list]');
  if (!ok && !ls) return;
  e.preventDefault(); e.stopPropagation();
  if (ls) { showHWNotesHidden(); return; }
  if (!await confirmBox('Больше не показывать эту заметку? Она скроется на всех хостах всех клиентов, где появится такая же ситуация. Тревоги о сломанных дисках и массивах это не отключает. Вернуть — «скрытые заметки оборудования» под заметками.', '✓ OK, больше не показывать')) return;
  const r = await act(() => api('POST', 'hw-notes/hide', { text: ok.dataset.hwnoteOk }), 'Заметка больше не показывается');
  if (r && S.view === 'agent' && views.agent.refresh) refreshKeep(views.agent);
}, true);
async function showHWNotesHidden() {
  let d;
  try { d = await api('GET', 'hw-notes/hidden'); } catch (e) { toast(e.message, 'err'); return; }
  const items = d.items || [];
  modal(`<h2>ℹ Скрытые заметки оборудования (${items.length})</h2>
    <div class="small muted" style="margin-top:6px">Скрыты кнопкой «✓ OK, больше не показывать» — на всех хостах всех клиентов. «Показать снова» — заметка вернётся при следующем открытии страницы.</div>
    <div style="margin-top:10px;max-height:60vh;overflow:auto">${items.length ? `<table class="bk"><tr><th>Заметка (пример)</th><th>Скрыта</th><th></th></tr>${items.map(h => `<tr><td class="small">${esc(h.text)}</td><td class="small muted nowrap">${fmtTime(h.at)}</td><td><button class="btn sm" data-hwnote-un="${esc(h.sig)}">Показать снова</button></td></tr>`).join('')}</table>` : '<div class="muted">Скрытых заметок нет.</div>'}</div>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Закрыть</button></div>`);
  $$('[data-hwnote-un]').forEach(b => b.onclick = () => act(() => api('POST', 'hw-notes/unhide', { sig: b.dataset.hwnoteUn }), 'Заметка снова показывается').then(() => {
    showHWNotesHidden();
    if (S.view === 'agent' && views.agent.refresh) refreshKeep(views.agent);
  }));
}
// showAlertLegit: база подтверждённых сработок (legit.go, 1.0.266) — список
// и снятие подтверждения (сработка снова отслеживается у всех клиентов).
async function showAlertLegit() {
  let d;
  try { d = await api('GET', 'alerts/legit'); } catch (e) { toast(e.message, 'err'); return; }
  const items = d.items || [];
  const sevOf = sig => sig.endsWith('|critical') ? '<span class="badge err">КРИТИЧНО</span>' : '<span class="badge warn">ВАЖНО</span>';
  const scope = sig => sig.startsWith('agent:*:') ? 'все серверы всех клиентов' : 'этот узел';
  modal(`<h2>✔ Подтверждённые сработки (${items.length})</h2>
    <div class="small muted" style="margin-top:6px">Легитимны и не появляются в уведомлениях. Заносятся кнопкой «Подтвердить» у тревоги. «Снять» — сработка снова отслеживается.</div>
    <div style="margin-top:10px;max-height:60vh;overflow:auto">${items.length ? `<table class="bk"><tr><th>Сработка</th><th>Действует</th><th>Подтверждено</th><th></th></tr>${items.map(l => `<tr><td>${sevOf(l.sig)} ${esc(l.title)}</td><td class="small">${scope(l.sig)}</td><td class="small muted">${fmtTime(l.at)}${l.client ? '<br>' + esc(l.client) : ''}</td><td><button class="btn sm" data-legit-rm="${esc(l.sig)}" title="Снять подтверждение: такие тревоги снова будут появляться">Снять</button></td></tr>`).join('')}</table>` : '<div class="muted">Подтверждённых сработок нет.</div>'}</div>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Закрыть</button></div>`);
  $$('[data-legit-rm]').forEach(b => b.onclick = () => act(() => api('POST', 'alerts/legit/remove', { sig: b.dataset.legitRm }), 'Подтверждение снято — сработка снова отслеживается').then(() => { poll(); showAlertLegit(); }));
}
// done — дополнительно перерисовать свою страницу после действия: журнал
// инцидентов poll намеренно не перерисовывает (views.incidents исключён из
// live-refresh), иначе обновление затирало бы поиск и выделение (1.0.169).
function bindAlerts(root, done) {
  const fin = () => { poll(); if (done) done(); };
  $$(root + ' [data-ack]').forEach(b => b.onclick = async e => {
    e.stopPropagation();
    // одна тревога (не заявка) — глобальное подтверждение (1.0.266): спрашиваем
    const al = (S.st?.alerts || []).find(x => x.id === b.dataset.ack);
    if (al && !isCallA(al)) {
      if (!await confirmBox(`Подтвердить сработку «${al.title || ''}»? Она станет легитимной для ВСЕХ клиентов: такие же тревоги на всех серверах закроются, сработка занесётся в базу «Подтверждённые» и больше не появится в уведомлениях. Если важность вырастет (ВАЖНО → КРИТИЧНО) — тревога появится снова. Снять подтверждение — «Тревоги → ✔ Подтверждённые».`, 'Подтвердить')) return;
      act(async () => { const r = await api('POST', 'ack', { id: b.dataset.ack }); toast(`Сработка подтверждена для всех клиентов${r && r.closed ? ' — закрыто тревог: ' + r.closed : ''}`); }).then(fin);
      return;
    }
    act(() => api('POST', 'ack', { id: b.dataset.ack })).then(fin);
  });
  $$(root + ' [data-approve]').forEach(b => b.onclick = () => act(() => api('POST', 'approve', { id: b.dataset.approve }), 'Сработка одобрена — закрыта, повтор при исчезновении проблемы появится заново').then(fin));
  $$(root + ' [data-del-alert]').forEach(b => b.onclick = async e => { // 🗑 удалить из журнала (чистка старых ошибок)
    e.stopPropagation();
    if (!await confirmBox(`Удалить тревогу «${b.dataset.dtitle || ''}» из журнала? Запись исчезнет совсем — для чистки старых ошибок, которые уже не актуальны. Если проблема ещё существует, при следующей проверке тревога появится заново.`, 'Удалить')) return;
    act(() => api('POST', 'alerts/delete', { id: b.dataset.delAlert }), 'Тревога удалена из журнала').then(fin);
  });
  $$(root + ' [data-mute]').forEach(b => b.onclick = async e => { // 🚫 ложное срабатывание
    e.stopPropagation();
    const t = b.dataset.mtitle || '';
    if (!await confirmBox(`Скрыть тревогу «${t}» и больше не показывать такие уведомления${b.dataset.mclient ? ' у этого клиента' : ''}? Нажимайте, только если срабатывание ложное.`, 'Не показывать')) return;
    act(() => api('POST', 'mute', { id: b.dataset.mute, title: t, clientId: b.dataset.mclient || '' }), 'Такие тревоги больше не будут появляться').then(fin);
  });
  $$(root + ' [data-take]').forEach(b => b.onclick = () => act(() => api('POST', 'take', { id: b.dataset.take }), 'Отмечено: вы занимаетесь этой проблемой').then(fin));
  $$(root + ' [data-untake]').forEach(b => b.onclick = e => { e.stopPropagation(); act(() => api('POST', 'untake', { id: b.dataset.untake }), 'Тревога снова новая — её увидят другие администраторы').then(fin); });
  $$(root + ' [data-snooze]').forEach(b => b.onclick = e => { e.stopPropagation(); snoozeMenu([b.dataset.snooze]); });
  $$(root + ' [data-pause1h]').forEach(b => b.onclick = e => { e.stopPropagation(); act(() => api('POST', `clients/${b.dataset.pause1h}/pause`, { paused: true, minutes: 60 }), `«${b.dataset.cname}»: обслуживание на 1 час`).then(fin); });
  $$(root + ' [data-call-msg]').forEach(b => b.onclick = e => { e.stopPropagation(); msgModalClient({ id: b.dataset.callMsg, name: b.dataset.cname || 'клиент' }); });
  $$(root + ' [data-screen-msg]').forEach(b => b.onclick = e => { // (1.0.69) написать пользователю компьютера прямо с тревоги
    e.stopPropagation();
    const ag = (S.st?.agents || []).find(x => x.id === b.dataset.screenMsg);
    if (ag) msgModal(ag); else toast('Агент не найден — откройте страницу компьютера', 'err');
  });
  $$(root + ' [data-call-done]').forEach(b => b.onclick = async e => { e.stopPropagation(); if (await confirmBox('Заявка выполнена? Тревога закроется, в Telegram уйдёт «выполнено».', 'Заявка выполнена')) act(() => api('POST', 'calls/close', { id: b.dataset.callDone }), 'Заявка закрыта').then(fin); });
  $$(root + ' [data-help-start]').forEach(b => b.onclick = e => { e.stopPropagation(); helpStart(b.dataset.helpStart, b.dataset.helpCall); });
  $$(root + ' [data-work]').forEach(b => b.onclick = e => { e.stopPropagation(); worksFromAlert({ client: b.dataset.wclient, key: b.dataset.wkey, title: b.dataset.wtitle, since: b.dataset.wsince, incident: b.dataset.wincident || b.dataset.work }); });
  $$(root + ' [data-diag]').forEach(b => b.onclick = e => { e.stopPropagation(); e.preventDefault(); diagnose(b.dataset.diag, b.dataset.name); });
  $$(root + ' [data-afix]').forEach(b => b.onclick = async e => {
    e.stopPropagation(); e.preventDefault();
    if (b.dataset.afix === 'threat-heal' && !(await confirmBox('Завершить процессы угроз, переместить их файлы в карантин и снять автозагрузку? Если угроза вернётся, придёт тревога «лечение не помогло».', '🧹 Лечить'))) return;
    act(() => api('POST', 'agents/' + b.dataset.afixAg + '/command', { action: b.dataset.afix, arg: '' }), 'Команда отправлена — результат в «Последних командах» страницы сервера').then(fin);
  });
  $$(root + ' details[data-dk]').forEach(d => d.ontoggle = () => { DIAG_OPEN[d.dataset.dk] = d.open; });
  $$(root + ' .alert[data-go]').forEach(el => el.onclick = e => {
    if (e.target.closest('a,button,details,summary,input,textarea,select,[data-copy]') || getSelection().toString()) return;
    e.stopPropagation();
    goTo(el.dataset.go);
  });
  bindComments(root, fin);
}
// goTo: opens a page; «#/client/<id>/host/<host>» on the page of that client
// opens the host window at once (no reload).
function goTo(href) {
  const m = /^#\/client\/([^/]+)\/host\/([^/]+)$/.exec(href);
  if (m && S.view === 'client' && views.client.id === m[1] && views.client.d) { views.client.focus(m[2]); return; }
  if (location.hash === href) route(); else location.hash = href;
}
// Навигация «←» (1.0.184): стек страниц SPA. «←» возвращает на ту страницу,
// с которой пришли; жёсткая ссылка из href — запасной путь, когда истории
// ещё нет (первый экран после запуска). «⌂» рядом — «домой»: карточка
// клиента (с любого сервера) или Обзор (с карточки клиента). Браузерную
// кнопку «назад» и жесты не трогаем — стек понимает и их.
const navHist = { stack: [location.hash || '#/'] };
window.addEventListener('hashchange', () => {
  const h = location.hash || '#/', st = navHist.stack;
  if (st.length >= 2 && st[st.length - 2] === h) { st.pop(); navHist.back = true; return; } // назад (браузер или наша кнопка): route вернёт прокрутку
  if (st[st.length - 1] !== h) { st.push(h); if (st.length > 60) st.shift(); } // вперёд
});
function navBack(fallback) {
  const st = navHist.stack;
  if (st.length && st[st.length - 1] !== (location.hash || '#/')) st[st.length - 1] = location.hash || '#/'; // replaceState-переходы (окно узла) до стека не доходит
  if (st.length >= 2) {
    st.pop(); // текущая страница
    if (st[st.length - 1] !== location.hash) { navHist.back = true; location.hash = st[st.length - 1]; return; }
  }
  if (location.hash !== (fallback || '#/')) { navHist.back = true; location.hash = fallback || '#/'; }
}
// клики по всем кнопкам «←» (SPA — делегирование, вешается один раз)
document.addEventListener('click', e => {
  const b = e.target.closest('[data-back]');
  if (!b) return;
  e.preventDefault();
  navBack(b.getAttribute('href') || '#/');
});
function eventsTable(ev) {
  if (!ev.length) return '<div class="muted">Событий нет</div>';
  const rows = ev.map(e => `<tr><td class="small">${fmtTime(e.time, true)}</td><td><span class="sev ${e.severity}">${SEV[e.severity] || e.severity}</span></td>
    <td>${e.clientId ? `<a href="#/client/${esc(e.clientId)}" class="ev-go" title="Открыть клиента"><b>${esc(e.title)}</b></a>` : `<b>${esc(e.title)}</b>`}${e.client && !e.title.includes(e.client) ? ` <span class="muted small">· ${esc(e.client)}</span>` : ''}${e.message ? `<div class="small muted">${esc(e.message)}</div>` : ''}</td></tr>`);
  return `<table><tr><th style="width:120px">Время</th><th style="width:80px"></th><th>Событие</th></tr>${moreBlock(rows, 'события', 50)}</table>`;
}

// ---------------------------------------------------------------- client edit
views.edit = {
  async mount(id) {
    S.editing = true;
    let c = { name: '', priority: 'normal', contacts: [{}], hosts: [], maintenance: [], backups: [] };
    let tplName = '';
    if (this.tplPending) {
      // применение шаблона (templates.go): данные без секретов уже на клиенте
      c = this.tplPending; this.tplPending = null;
      tplName = this.tplApplied || '';
      this.tplApplied = '';
      c.name = '';
      c.contacts = c.contacts && c.contacts.length ? c.contacts : [{}];
      // свежие ID узлов + переназначение связи «родитель» (ids глобальны)
      const map = {};
      (c.hosts || []).forEach(h => { map[h.id] = rid(); h.id = map[h.id]; });
      (c.hosts || []).forEach(h => { if (h.parentId && map[h.parentId]) h.parentId = map[h.parentId]; });
    } else if (id) {
      const g = S.gen;
      try { c = (await api('GET', 'clients/' + id)).client; } catch (e) { setView(esc(e.message)); return; }
      if (g !== S.gen) return;
      if (!c.contacts || !c.contacts.length) c.contacts = [{}];
      c.hosts = c.hosts || [];
    }
    c.maintenance = c.maintenance || [];
    c.backups = c.backups || [];
    c.hosts.forEach(h => { if (!h.id) h.id = rid(); });
    this.c = c;
    const f = (k, label, ph = '', type = 'text') => `<label class="f"><span>${label}</span><input data-k="${k}" type="${type}" value="${esc(c[k] ?? '')}" placeholder="${esc(ph)}"></label>`;
    const ta = (k, label, ph = '') => `<label class="f"><span>${label}</span><textarea data-k="${k}" placeholder="${esc(ph)}">${esc(c[k] ?? '')}</textarea></label>`;
    setView(`
      <div class="toolbar"><a href="${id ? '#/client/' + id : '#/'}" class="btn sm" data-back title="Назад — на страницу, с которой вы пришли">←</a><h1>${id ? 'Редактирование: ' + esc(c.name) : tplName ? 'Новый клиент — из шаблона «' + esc(tplName) + '»' : 'Новый клиент'}</h1><span class="grow"></span>
        ${!id ? '<button class="btn" id="tpl-pick" title="Заполнить форму из шаблона: узлы, службы, «что мониторить», окна обслуживания и правила копий. Адреса и пароли в шаблон не входят — впишете сами">Шаблон</button>' : '<button class="btn" id="save-tpl" title="Сохранить этого клиента как шаблон: узлы (без адресов и паролей), службы, «что мониторить», окна обслуживания и правила копий (без учётных данных консоли)">💾 Как шаблон</button>'}
        <a class="btn" href="${id ? '#/client/' + id : '#/'}">Отмена</a><button class="btn primary" id="save">💾 Сохранить</button></div>
      <div class="card section"><h2>Клиент</h2>
        <div class="grid3">${f('name', 'Название *', 'ООО «Ромашка», офис на Ленина')}${f('legalName', 'Юридическое лицо')}
          <label class="f"><span>Приоритет</span><select data-k="priority">${[['normal', 'Обычный'], ['high', 'Высокий'], ['vip', 'VIP']].map(([v, t]) => `<option value="${v}" ${c.priority === v ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
          ${f('address', 'Адрес', 'г. Минск, ул. ..., офис ...')}${f('workHours', 'Режим работы', 'пн-пт 9:00-18:00')}${f('tags', 'Теги', 'бухгалтерия, 1С')}
          ${f('contract', 'Договор обслуживания', '№ 12/2025 от ...')}${f('sla', 'SLA / время реакции', '2 часа')}${f('externalIp', 'Внешний IP офиса')}
          ${f('rate', 'Ставка за час (для акта, необязательно)', '35', 'number')}${f('hoursBudget', 'Часов в месяц по договору (для «Учёта времени», необязательно)', '40', 'number')}</div>
      </div>
      ${this.providerCard(c)}
      <div class="card section"><h2>Контактные лица</h2><div id="contacts"></div><button class="btn sm" id="add-contact">＋ Контакт</button></div>
      <div class="card section"><h2>Узлы для мониторинга (серверы, роутеры…)</h2>
        <p class="small muted">Если у узла нет белого IP, выберите подключение «Через VPN», укажите VPN (Radmin VPN, WireGuard, OpenVPN, Kerio, Ideco, ZeroTier, Tailscale, VPN-подключение Windows и др.) и адрес узла в этой сети — проверки пойдут через VPN-адаптер этого компьютера. Если туннелей одного типа несколько (например, WireGuard к разным офисам), укажите имя адаптера. Вариант «Белый IP, резерв — через VPN» сначала проверяет белый IP, а при недоступности — через VPN.</p>
        <div id="hosts"></div><button class="btn" id="add-host">＋ Добавить узел</button>
        <h3 style="margin-top:16px">Локальная сеть клиента</h3>
        <p class="small muted">Принтеры, камеры, коммутаторы и другие устройства без белого IP проверяет агент Zentrix CSL на сервере клиента: выберите у узла подключение «Через агента». Агент также раз в час находит все устройства сети — они видны на вкладке «Устройства» карточки клиента.</p>
        <div class="row"><label class="chk"><input type="checkbox" data-k="lanScanOff" data-inv="1" ${c.lanScanOff ? '' : 'checked'}> Агент сканирует локальную сеть</label>
        <label class="chk"><input type="checkbox" data-k="lanAlerts" ${c.lanAlerts ? 'checked' : ''}> Тревога при появлении нового устройства</label></div>
        <div class="row"><label class="chk"><input type="checkbox" data-k="secOff" data-inv="1" ${c.secOff ? '' : 'checked'}> Проверки безопасности серверов</label>
        <label class="chk"><input type="checkbox" data-k="secCanaryOff" data-inv="1" ${c.secCanaryOff ? '' : 'checked'}> Контрольные файлы-приманки в общих папках</label></div>
        <div class="row"><label class="chk" title="Выключено — RustDesk у этого клиента не ставится вообще: ни автоматически при обновлении агента на рабочих ПК, ни кнопкой «⬇ Установить RustDesk». Уже установленный RustDesk не удаляется — для этого кнопка «🗑 Удалить RustDesk» на странице компьютера"><input type="checkbox" data-k="rustdeskOff" data-inv="1" ${c.rustdeskOff ? '' : 'checked'}> Устанавливать RustDesk на рабочие ПК (автоматически и кнопкой)</label></div></div>
      <div class="card section"><h2>Информация для устранения сбоев</h2>
        <div class="grid3">${f('isp', 'Интернет-провайдер', 'Белтелеком / А1 / МТС…')}${f('ispPhone', 'Телефон техподдержки провайдера', '123')}${f('ispContract', 'Номер договора / лицевой счёт у провайдера')}</div>
        <div class="grid2" style="margin-top:12px">${ta('instructions', '⚡ Что делать при сбое (порядок действий)', '1. Позвонить ...\n2. Попросить перезагрузить роутер (серый шкаф в коридоре)\n3. Если не помогло — звонить провайдеру ...')}
          ${ta('remoteAccess', 'Удалённый доступ (AnyDesk, RDP, TeamViewer…)', 'AnyDesk: 123 456 789\nRDP: 26.1.2.3:3389')}
          ${ta('secrets', '🔒 Учётные данные (шифруются)', 'admin / пароль от роутера\nWi-Fi: ...')}${ta('notes', 'Заметки', 'Оборудование, схема сети, особенности…')}</div>
      </div>
      <div class="card section"><h2>🛠 Плановые окна обслуживания</h2>
        <p class="small muted">В эти часы проверки и уведомления по клиенту отключаются автоматически (обновления Windows, ночной бэкап, перезагрузка роутера по расписанию). Если не выбран ни один день — каждый день. Окно через полночь (23:00–01:00) относится к дню начала.</p>
        <div id="maint"></div><button class="btn sm" id="add-mw">＋ Окно</button></div>
      <div class="card section"><h2>🔒 SSL-сертификаты и домены</h2>
        <p class="small muted">Предупреждение за ${S.st?.settings?.certWarnDays || 30} и 14 дней, сбой — за ${S.st?.settings?.certCritDays || 7} дн. (меняется в настройках). Домены проверяются через RDAP/WHOIS раз в сутки (.by, .ru, .com и др.).</p>
        <div class="grid2">${ta('certHosts', 'Сайты/сервисы с HTTPS (адрес[:порт], через запятую или с новой строки)', 'mail.example.by\nvpn.example.by:4443\n93.84.1.2:8443')}${ta('domains', 'Домены (срок регистрации)', 'example.by\nexample.com')}</div></div>
      <div class="card section"><h2>📦 Программы</h2>
        <p class="small muted">Агенты (1.0.48+) раз в 6 часов составляют опись установленных программ и сообщают о запрещённых — установленных или запущенных без установки (переносные версии). Пишите часть названия, по одной в строке. Общий список для всех клиентов — Настройки → «Запрещённые программы»${S.st?.settings?.swBanned ? ': <b>' + esc(S.st.settings.swBanned) + '</b>' : ' (сейчас пуст)'}.</p>
        <div class="grid2">${ta('swBanned', 'Запрещены у этого клиента (дополнительно к общему списку)', 'AnyDesk\nTeamViewer\nRustDesk')}${ta('swAllowed', 'Разрешены у этого клиента (исключения из общего списка)', 'TeamViewer')}</div>
        <button class="btn sm" id="sw-preset" type="button" title="Добавить программы удалённого доступа, которыми часто пользуются злоумышленники и «помощники»">＋ AnyDesk, TeamViewer, RustDesk, Ammyy, Aeroadmin, LiteManager</button></div>
      <div class="card section"><h2>⚙ Службы на серверах (проверяет агент)</h2>
        <p class="small muted">Автоматически контролируются: сервер 1С, RAS, хранилище конфигураций, сервер лицензий 1С, HASP, MS SQL, PostgreSQL, Kerio, IIS/Apache (веб-публикация 1С), лицензирование RDS, шлюз RD, AD, DNS, DHCP — если служба с автозапуском остановлена, будет сбой. Здесь можно добавить свои службы: по ним тревога будет, даже если у службы ручной запуск.</p>
        <div class="grid2">${ta('watchServices', 'Дополнительные службы (имя или отображаемое имя, через запятую или с новой строки)', 'Kerio Operator\nVeeamBackupSvc\nMyAppService')}${ta('ignoreServices', 'Не следить за службами на всех серверах клиента (через запятую или с новой строки, можно маску «имя*»)', 'rt_client')}</div>
        <h3 style="margin-top:14px">Что мониторить на серверах клиента</h3>
        <p class="small muted">Группы проверок по умолчанию для всех серверов клиента — снимите галочки с того, о чём не нужно сообщать. У каждого сервера выбор можно изменить на его странице («⚙ Что мониторить»), там же — список его служб галочками.</p>
        <div class="wm-cats">${(S.st?.checkCats || []).map(k => `<label class="chk"><input type="checkbox" data-chkcat="${k.id}" ${(c.checksOff || []).includes(k.id) ? '' : 'checked'}><span><b>${esc(k.title)}</b><div class="small muted">${esc(k.hint)}</div></span></label>`).join('')}</div></div>
      <div class="card section"><h2>💾 Резервные копии (проверяет агент)</h2>
        <p class="small muted">Агент на сервере клиента находит самый свежий файл в папке (с подпапками) и сообщает, если копия старше нормы. Windows Server Backup и Veeam проверяются автоматически без настройки. Тип «Vinchin» — агент на сервере Vinchin (например, Rocky Linux 9.2) опрашивает API его консоли и проверяет каждый проект резервного копирования: последний запуск, ошибка, срок последней успешной копии.</p>
        <div id="brules"></div><button class="btn sm" id="add-br">＋ Папка или Vinchin</button></div>
      <div class="row" style="justify-content:flex-end"><button class="btn primary" id="save2">💾 Сохранить</button></div>`);
    this.renderContacts(); this.renderHosts(); this.renderExtra(); this.bindProvider();
    $('#add-mw').onclick = () => { this.collect(); this.c.maintenance.push({ days: [], from: '02:00', to: '04:00' }); this.renderExtra(); };
    $('#add-br').onclick = () => { this.collect(); this.c.backups.push({ maxAgeHours: 26 }); this.renderExtra(); };
    $('#sw-preset').onclick = () => {
      const t = $('[data-k="swBanned"]'), have = t.value.toLowerCase();
      const add = ['AnyDesk', 'TeamViewer', 'RustDesk', 'Ammyy', 'Aeroadmin', 'LiteManager'].filter(x => !have.includes(x.toLowerCase()));
      if (add.length) { t.value = (t.value.trim() ? t.value.trim() + '\n' : '') + add.join('\n'); t.dispatchEvent(new Event('input', { bubbles: true })); }
    };
    $('#add-contact').onclick = () => { this.collect(); this.c.contacts.push({}); this.renderContacts(); };
    $('#add-host').onclick = () => {
      this.collect();
      const router = this.c.hosts.find(h => h.kind === 'router');
      this.c.hosts.push({ id: rid(), kind: this.c.hosts.length ? 'server' : 'router', conn: 'direct', ping: true, enabled: true, parentId: router ? router.id : '' });
      this.renderHosts();
    };
    $('#save').onclick = $('#save2').onclick = () => this.save();
    // шаблоны клиентов (templates.go, 1.0.255)
    if ($('#tpl-pick')) $('#tpl-pick').onclick = () => tplPickModal();
    if ($('#save-tpl')) $('#save-tpl').onclick = () => tplSaveModal(id);
    watchDirty(() => this.save());
  },
  renderExtra() {
    $('#maint').innerHTML = maintEditor(this.c.maintenance);
    $('#brules').innerHTML = backupRulesEditor(this.c.backups, (S.st?.agents || []).filter(x => x.clientId === this.c.id));
    $$('[data-rm-mw]').forEach(b => b.onclick = () => { this.collect(); this.c.maintenance.splice(+b.dataset.rmMw, 1); this.renderExtra(); });
    $$('[data-rm-br]').forEach(b => b.onclick = () => { this.collect(); this.c.backups.splice(+b.dataset.rmBr, 1); this.renderExtra(); });
    // смена типа источника (папка ↔ Vinchin) — перерисовать поля строки
    $$('#brules select[data-b="kind"]').forEach(sel => sel.onchange = () => { this.collect(); this.renderExtra(); });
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
        <label class="f c-agent"><span>Какой агент проверяет</span><select data-h="agent">${agentOptions(this.c.id, h.agent)}</select></label>
        <div class="small muted c-agent c-mikrotik-config-status" style="grid-column:1/-1;display:none">
          <b>Сбор конфигурации MikroTik:</b> <span class="badge warn">не настроен</span>.
          SNMP и проверка доступности уже могут выполняться через агента. Резервное копирование RouterOS, история версий и сравнение изменений пока не подключены к агентскому каналу.
        </div>
        <label class="f c-direct"><span>Белый IP или DNS-имя</span><input data-h="address" value="${esc(h.address || '')}" placeholder="93.84.1.2 или office.example.by"></label>
        <label class="f c-vpn"><span>VPN</span><select data-h="vpn">${vpnOptions(h.vpn || 'radmin')}</select></label>
        <label class="f c-vpn"><span>IP узла в сети VPN</span><input data-h="vpnIp" value="${esc(h.vpnIp || '')}" placeholder="${esc(vpnHint(h.vpn || 'radmin'))}"></label>
        <label class="f c-vpn"><span>Адаптер <span class="muted">(если туннелей несколько)</span></span><input data-h="vpnAdapter" list="vpn-adapters" value="${esc(h.vpnAdapter || '')}" placeholder="любой адаптер этого VPN"></label>
        <label class="f c-vpn"><span>Сеть / примечание</span><input data-h="vpnNetwork" value="${esc(h.vpnNetwork || '')}" placeholder="clients-net, туннель «office»"></label>
        <label class="f"><span>TCP-порты (через запятую)</span><input data-h="tcpPorts" value="${esc(h.tcpPorts || '')}" placeholder="3389, 80, 8291"></label>
        <label class="f"><span>HTTP-проверка (URL, {host} = адрес)</span><input data-h="httpUrl" value="${esc(h.httpUrl || '')}" placeholder="http://{host}/"></label>
        <label class="f"><span>Интервал, с (0 = по умолчанию)</span><input data-h="interval" type="number" min="0" value="${h.interval || 0}"></label>
        <label class="f"><span>Таймаут, мс (0 = по умолч.)</span><input data-h="timeout" type="number" min="0" value="${h.timeout || 0}"></label>
        <label class="f"><span>Сбоев подряд до тревоги (0 = по умолч.)</span><input data-h="failThreshold" type="number" min="0" value="${h.failThreshold || 0}"></label>
        <label class="f"><span>Логин</span><input data-h="login" value="${esc(h.login || '')}" autocomplete="off"></label>
        <label class="f"><span>Пароль (шифруется)</span><input data-h="password" type="password" value="${esc(h.password || '')}" autocomplete="new-password"></label>
        <label class="f" style="grid-column:span 2"><span>Заметки по узлу</span><input data-h="notes" value="${esc(h.notes || '')}" placeholder="Где стоит, как перезагрузить…"></label>
        <label class="f"><span>Зависит от (за каким устройством стоит)</span><select data-h="parentId"><option value="">— напрямую в интернет —</option>${this.c.hosts.filter(x => x.id !== h.id).map(x => `<option value="${x.id}" ${h.parentId === x.id ? 'selected' : ''}>${kindIcon(x.kind)} ${esc(x.name || (KINDS[x.kind] || KINDS.other)[1])}</option>`).join('')}</select></label>
        <label class="f"><span>Веб-интерфейс (URL)</span><input data-h="webUrl" value="${esc(h.webUrl || '')}" placeholder="http://192.168.1.1 (пусто — по адресу узла)"></label>
        <label class="f"><span>Порт RDP (0 = 3389)</span><input data-h="rdpPort" type="number" min="0" value="${h.rdpPort || 0}"></label>
        <label class="chk" style="align-self:end"><input type="checkbox" data-h="snmp" ${h.snmp ? 'checked' : ''}> Опрос по SNMP v2c (MIB)</label>
        <label class="f c-snmp"><span>SNMP community</span><input data-h="snmpCommunity" value="${esc(h.snmpCommunity || '')}" placeholder="public" autocomplete="off"></label>
        <label class="f c-snmp"><span>SNMP порт (0 = 161)</span><input data-h="snmpPort" type="number" min="0" value="${h.snmpPort || 0}"></label>
        <label class="f c-snmp"><span>Профиль производителя</span><select data-h="snmpProfile"><option value="auto" ${!h.snmpProfile || h.snmpProfile === 'auto' ? 'selected' : ''}>Авто / стандартные MIB</option><option value="mikrotik" ${h.snmpProfile === 'mikrotik' ? 'selected' : ''}>MikroTik RouterOS</option><option value="cisco" ${h.snmpProfile === 'cisco' ? 'selected' : ''}>Cisco IOS</option><option value="custom" ${h.snmpProfile === 'custom' ? 'selected' : ''}>Пользовательские OID</option></select></label>
        <div class="small muted c-snmp" style="grid-column:span 2">Для роутеров, управляемых свитчей, NAS, IP-АТС, IP-телефонов, камер и NVR агент клиента собирает System/IF-MIB и HOST-RESOURCES-MIB: uptime, порты, трафик, ошибки, доступные CPU/RAM и хранилища. CPU/RAM/температура конкретной модели задаются OID производителя.</div>
        <label class="f c-snmp"><span>OID CPU (%)</span><input data-h="snmpCpuOid" value="${esc(h.snmpCpuOid || '')}" placeholder="1.3.6.1.…"></label>
        <label class="f c-snmp"><span>OID памяти занятой</span><input data-h="snmpMemUsedOid" value="${esc(h.snmpMemUsedOid || '')}" placeholder="числовое значение"></label>
        <label class="f c-snmp"><span>OID памяти всего</span><input data-h="snmpMemTotalOid" value="${esc(h.snmpMemTotalOid || '')}" placeholder="числовое значение"></label>
        <label class="f c-snmp"><span>OID температуры (°C)</span><input data-h="snmpTempOid" value="${esc(h.snmpTempOid || '')}" placeholder="1.3.6.1.…"></label>
        <label class="f c-snmp c-snmpif" style="grid-column:span 2"><span>Контролируемые интерфейсы (WAN1, резервный провайдер…)</span><input data-h="snmpIfs" value="${esc(h.snmpIfs || '')}" placeholder="ether1-isp1, ether2-isp2 или lte1 — тревога, если линк упал"></label>
        <div class="small muted c-snmpdev" style="grid-column:span 2">Для каждого сетевого устройства включите SNMP на самом устройстве и разрешите UDP/161 только от адреса опрашивающего сервера/агента. Узел «через агента» опрашивается агентом клиента; его результаты поступают в эту карточку. SNMP v2c не шифрует community — используйте отдельное read-only значение и ACL/VPN.</div>
        <label class="chk" style="align-self:end" title="Если на сервере уже настроен Zabbix-агент — Zentrix CSL будет брать с него загрузку ЦП, память, диски, службы (1С, SQL…) без установки своего агента"><input type="checkbox" data-h="zabbix" ${h.zabbix ? 'checked' : ''}> Данные с Zabbix-агента</label>
        <label class="f c-zbx"><span>Порт Zabbix-агента (0 = 10050)</span><input data-h="zabbixPort" type="number" min="0" value="${h.zabbixPort || 0}"></label>
        <label class="f c-zbx"><span>Адрес Zabbix-агента <span class="muted">(пусто — адрес узла)</span></span><input data-h="zabbixAddr" value="${esc(h.zabbixAddr || '')}" placeholder="адрес узла"></label>
        <div class="small muted c-zbx" style="grid-column:span 2">В конфигурации агента (zabbix_agentd.conf / zabbix_agent2.conf) в строку <span class="mono">Server=</span> добавьте IP этого компьютера (для узлов «через агента» IP сервера клиента с агентом Zentrix CSL) и перезапустите службу Zabbix Agent. Шифрование PSK не поддерживается: нужен <span class="mono">TLSAccept=unencrypted</span> (или <span class="mono">unencrypted,psk</span>).</div>
        <label class="chk" style="align-self:end" title="Состояние RAID-контроллера, массивов и физических дисков, датчики, хранилища и снимки VMware — с хоста ESXi, iDRAC/iLO или по SSH. Windows в виртуальной машине этих дисков не видит"><input type="checkbox" data-h="hw" ${h.hw ? 'checked' : ''}> Оборудование и RAID</label>
        <label class="f c-hw"><span>Источник данных</span><select data-h="hwKind">${Object.entries(HW_KINDS).map(([k, t]) => `<option value="${k}" ${(h.hwKind || (h.kind === 'bmc' ? 'redfish' : 'esxi')) === k ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
        <label class="f c-hw"><span>Адрес <span class="muted">(пусто — адрес узла)</span></span><input data-h="hwAddr" value="${esc(h.hwAddr || '')}" placeholder="адрес узла или IP iDRAC/iLO"></label>
        <label class="f c-hw"><span>Порт (0 = 443, для SSH 22)</span><input data-h="hwPort" type="number" min="0" value="${h.hwPort || 0}"></label>
        <label class="f c-hw"><span>Опрос раз в, мин (0 = 5)</span><input data-h="hwEvery" type="number" min="0" value="${h.hwEvery || 0}"></label>
        <div class="small muted c-hw" style="grid-column:1/-1">Используются логин и пароль узла (поля выше) — заведите отдельного пользователя только для чтения. <b>ESXi:</b> Хост → Управление → Безопасность и пользователи → Пользователи → «Добавить», затем на хосте «Разрешения» → роль <span class="mono">Read-only</span> (подходит и бесплатная лицензия; для vCenter — роль Read-only на уровне vCenter). RAID виден, только если в ESXi установлен CIM-провайдер производителя (образы Dell/HPE/Lenovo) — проверьте «Монитор → Оборудование → Хранилище». <b>iDRAC / iLO / XCC:</b> пользователь с правами «Read Only» / «Login», включён Redfish (iDRAC 8 2.40+, iLO 4 2.30+). <b>SSH:</b> на ESXi или Linux должны быть storcli / perccli / ssacli (или программный RAID mdadm); для ESXi включите службу SSH. Сертификат устройства запоминается при первом опросе. Для узлов «через агента» опрашивает агент клиента (1.0.20+), пароль передаётся ему только по TLS.</div>
        <label class="chk c-noagent" style="align-self:end"><input type="checkbox" data-h="cfg" ${h.cfg ? 'checked' : ''}> Копии конфигурации и состояние (SSH)</label>
        <label class="f c-cfg"><span>Устройство</span><select data-h="cfgType">${Object.entries(CFG_TYPES).map(([k, t]) => `<option value="${k}" ${(h.cfgType || 'mikrotik') === k ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
        <label class="f c-cfg"><span>Порт SSH (0 = 22)</span><input data-h="cfgPort" type="number" min="0" value="${h.cfgPort || 0}"></label>
        <label class="f c-cfg"><span>Тревога при температуре, °C (0 = 75)</span><input data-h="tempMax" type="number" min="0" value="${h.tempMax || 0}"></label>
        <label class="f c-cfg c-cfgcmd" style="grid-column:span 2"><span>Команда, которая выводит конфигурацию</span><input data-h="cfgCmd" value="${esc(h.cfgCmd || '')}" placeholder="show running-config  или  cat /etc/config/network"></label>
        <div class="small muted c-cfg" style="grid-column:1/-1">Используются логин и пароль узла (поля выше). Лучше завести отдельного пользователя только для чтения: MikroTik — <span class="copy mono" data-copy="/user add name=netmonitor group=read password=ПАРОЛЬ">/user add name=netmonitor group=read password=…</span>, Keenetic — пользователь с доступом к CLI по SSH (компонент «Сервер SSH»). Копия конфигурации снимается раз в сутки и сохраняется только при изменениях (пароли MikroTik в неё не попадают), температура, загрузка и версия прошивки — каждые 15 минут.</div>
      </div>
      <div class="row" style="margin-top:10px">
        <label class="chk"><input type="checkbox" data-h="ping" ${h.ping ? 'checked' : ''}> Ping (ICMP)</label>
        <span class="small muted" data-hint="checks" style="display:none"></span>
        <label class="chk"><input type="checkbox" data-h="enabled" ${h.enabled !== false ? 'checked' : ''}> Мониторинг включён</label>
        <span class="grow"></span><button class="btn sm c-cfg" data-ssh-test="${i}">Проверить SSH</button><button class="btn sm c-snmp" data-snmp-test="${i}">Проверить SNMP</button><button class="btn sm c-zbx" data-zbx-test="${i}">Проверить Zabbix</button><button class="btn sm c-hw" data-hw-test="${i}">Проверить оборудование</button><button class="btn sm danger" data-rm-host="${i}">Удалить узел</button></div>
    </div>`).join('') || '<div class="muted" style="margin-bottom:10px">Узлов нет — добавьте сервер или роутер клиента.</div>';
    $('#hosts').insertAdjacentHTML('beforeend', `<datalist id="vpn-adapters">${(S.st?.vpn?.adapters || []).map(a => `<option value="${esc(a.name)}">${esc((a.title || 'не VPN') + ' · ' + a.ip)}</option>`).join('')}</datalist>`);
    const sync = el => {
      const conn = $('[data-h=conn]', el).value;
      $$('.c-direct', el).forEach(x => x.style.display = conn === 'vpn' ? 'none' : '');
      $$('.c-vpn', el).forEach(x => x.style.display = conn === 'vpn' || conn === 'auto' ? '' : 'none');
      $('.c-agent', el).forEach(x => x.style.display = conn === 'agent' ? '' : 'none');
      const mkCfg = $('[data-h=kind]', el).value === 'router';
      const mkStatus = $('.c-mikrotik-config-status', el);
      if (mkStatus) mkStatus.style.display = conn === 'agent' && mkCfg ? '' : 'none';
      // честное предупреждение: пинг выключен и других проверок нет — узел
      // считается доступным без проверки (пинг больше не подменяется)
      const hp = $('[data-h=ping]', el), tp = $('[data-h=tcpPorts]', el), hu = $('[data-h=httpUrl]', el), ch = $('[data-hint=checks]', el);
      const updHint = () => {
        const none = hp && !hp.checked && (!tp || !tp.value.trim()) && (!hu || !hu.value.trim());
        if (!ch) return;
        ch.style.display = none ? '' : 'none';
        ch.textContent = none ? 'пинг выключен и других проверок нет — узел будет считаться доступным без проверки' : '';
      };
      if (hp) hp.onchange = updHint;
      if (tp) tp.oninput = updHint;
      if (hu) hu.oninput = updHint;
      updHint();
      const ad = $('[data-h=address]', el);
      ad.closest('label').querySelector('span').textContent = conn === 'agent' ? 'IP в локальной сети клиента' : 'Белый IP или DNS-имя';
      ad.placeholder = conn === 'agent' ? '192.168.1.50' : '93.84.1.2 или office.example.by';
      const kind = $('[data-h=vpn]', el).value;
      $('[data-h=vpnIp]', el).placeholder = vpnHint(kind);
      $('[data-h=vpnAdapter]', el).placeholder = kind === 'other' ? 'имя адаптера (обязательно)' : 'любой адаптер этого VPN';
      const sn = $('[data-h=snmp]', el).checked;
      $$('.c-snmp', el).forEach(x => x.style.display = sn ? '' : 'none');
      const dev = ['ups', 'printer'].includes($('[data-h=kind]', el).value);
      $$('.c-snmpif', el).forEach(x => x.style.display = sn && !dev ? '' : 'none');
      $$('.c-snmpdev', el).forEach(x => x.style.display = sn && dev ? '' : 'none');
      const zb = $('[data-h=zabbix]', el).checked;
      $$('.c-zbx', el).forEach(x => x.style.display = zb ? '' : 'none');
      const hw = $('[data-h=hw]', el).checked;
      $$('.c-hw', el).forEach(x => x.style.display = hw ? '' : 'none');
      $$('.c-noagent', el).forEach(x => x.style.display = conn === 'agent' ? 'none' : '');
      const cfg = $('[data-h=cfg]', el).checked && conn !== 'agent';
      $$('.c-cfg', el).forEach(x => x.style.display = cfg ? '' : 'none');
      $$('.c-cfgcmd', el).forEach(x => x.style.display = cfg && $('[data-h=cfgType]', el).value === 'cmd' ? '' : 'none');
    };
    $$('.hostedit').forEach(el => {
      sync(el); ['conn', 'snmp', 'zabbix', 'vpn', 'cfg', 'cfgType', 'hw'].forEach(k => $(`[data-h=${k}]`, el).onchange = () => sync(el));
      // «Хост VMware ESXi» / «iDRAC / iLO»: hardware monitoring is the point of such a node
      $('[data-h=kind]', el).addEventListener('change', e => {
        const k = e.target.value;
        if (k === 'ups' || k === 'printer') { $('[data-h=snmp]', el).checked = true; sync(el); return; }
        if (k !== 'esxi' && k !== 'bmc') { sync(el); return; }
        $('[data-h=hw]', el).checked = true;
        $('[data-h=hwKind]', el).value = k === 'bmc' ? 'redfish' : 'esxi';
        if (!$('[data-h=tcpPorts]', el).value) $('[data-h=tcpPorts]', el).value = '443';
        sync(el);
      });
    });
    $$('[data-hw-test]').forEach(b => b.onclick = async () => {
      this.collect();
      const h = this.c.hosts[+b.dataset.hwTest];
      b.disabled = true; b.textContent = 'Опрос…';
      try {
        const r = await api('POST', 'hw/test', Object.assign({ clientId: this.c.id }, h));
        modal(`<h2>Оборудование: ${esc(r.host || h.name || r.address)}</h2><p style="color:var(--ok)">✔ Вход выполнен (${esc(r.address)})</p>
          <div class="kv"><div>Устройство</div><div>${esc(r.product || '—')}</div><div>Модель</div><div>${esc(r.model || '—')}</div><div>RAID</div><div>${esc(r.state)}</div>
          <div>Найдено</div><div>контроллеров ${r.controllers}, массивов ${r.volumes}, дисков ${r.disks}, датчиков ${r.sensors}${r.datastores ? `, хранилищ ${r.datastores}` : ''}${r.vms ? `, ВМ ${r.vms}` : ''}</div></div>
          ${(r.notes || []).map(n => `<div class="alert warning" style="margin-top:8px"><div>⚠</div><div class="small">${esc(n)} ${aiBtn(aiHwText(n, [r.host, r.address, h.name, h.address]))}</div></div>`).join('')}
          <p class="small muted">После сохранения карточки сервер появится на странице «Агенты» с таблицей контроллеров, массивов и дисков; тревоги — в группе «Здоровье дисков».</p>
          <div class="row" style="justify-content:flex-end"><button class="btn primary" data-ui="close">OK</button></div>`);
      } catch (e) { toast(e.message, 'err'); }
      b.disabled = false; b.textContent = 'Проверить оборудование';
    });
    $$('[data-ssh-test]').forEach(b => b.onclick = async () => {
      this.collect();
      const h = this.c.hosts[+b.dataset.sshTest];
      b.disabled = true; b.textContent = 'Подключение…';
      try {
        const r = await api('POST', 'router/test', h);
        const i = r.info || {};
        modal(`<h2>SSH: ${esc(h.name || h.address)}</h2><p style="color:var(--ok)">✔ Вход выполнен</p>
          ${h.cfgType === 'cmd' ? '' : routerKV(i)}<div class="small muted" style="margin-top:8px">Ключ сервера: <span class="mono">${esc(r.hostKey || '')}</span> — запомнится при первой копии; если он потом изменится, Zentrix CSL предупредит.</div>
          <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn primary" data-ui="close">OK</button></div>`);
      } catch (e) { toast(e.message, 'err'); }
      b.disabled = false; b.textContent = 'Проверить SSH';
    });
    $$('[data-snmp-test]').forEach(b => b.onclick = async () => {
      this.collect();
      const h = this.c.hosts[+b.dataset.snmpTest];
      b.disabled = true; b.textContent = 'Опрос…';
      try {
        const r = await api('POST', 'snmp/test', h);
        if (h.kind === 'ups' || h.kind === 'printer') { devTestModal(h, r); b.disabled = false; b.textContent = 'Проверить SNMP'; return; }
        modal(`<h2>SNMP: ${esc(r.sysName || h.name)}</h2><div class="small muted">${esc(r.sysDescr || '')}</div><p>Работает: ${dur(r.uptimeSec)}</p>
          <table><tr><th>Интерфейс</th><th>Описание</th><th>Линк</th></tr>${(r.ifs || []).map(i => `<tr><td class="mono">${esc(i.name)}</td><td>${esc(i.alias || '')}</td><td><span class="badge ${i.up ? 'ok' : 'err'}">${i.up ? 'up' : 'down'}</span></td></tr>`).join('')}</table>
          <p class="small muted">Впишите нужные имена в поле «Контролируемые интерфейсы».</p><div class="row" style="justify-content:flex-end"><button class="btn primary" data-ui="close">OK</button></div>`);
      } catch (e) { toast(e.message, 'err'); }
      b.disabled = false; b.textContent = 'Проверить SNMP';
    });
    $$('[data-zbx-test]').forEach(b => b.onclick = async () => {
      this.collect();
      const h = this.c.hosts[+b.dataset.zbxTest];
      b.disabled = true; b.textContent = 'Опрос…';
      try {
        const r = await api('POST', 'zabbix/test', h);
        const i = r.info || {};
        modal(`<h2>Zabbix-агент: ${esc(i.hostname || h.name)}</h2><p style="color:var(--ok)">✔ Агент отвечает (${esc(r.address)}, ${Math.round(i.ms || 0)} мс)</p>
          <div class="kv"><div>Версия агента</div><div>${esc(i.version || '—')}</div><div>Имя хоста</div><div>${esc(i.hostname || '—')}</div><div>ОС</div><div>${esc(i.os || '—')}</div></div>
          <p class="small muted">После сохранения карточки данные (ЦП, память, диски, службы) появятся на странице «Агенты» в течение минуты.</p>
          <div class="row" style="justify-content:flex-end"><button class="btn primary" data-ui="close">OK</button></div>`);
      } catch (e) { toast(e.message, 'err'); }
      b.disabled = false; b.textContent = 'Проверить Zabbix';
    });
    $$('[data-rm-host]').forEach(b => b.onclick = () => { this.collect(); this.c.hosts.splice(+b.dataset.rmHost, 1); this.renderHosts(); });
  },
  // «Обслуживающая организация (исполнитель)» (1.0.287): кто указан исполнителем
  // в актах, пояснительных записках, отчётах и письмах по клиенту. Пусто —
  // по умолчанию (Настройки → «Учёт времени и акт» или «О программе»).
  providerCard(c) {
    const p = c.provider || {}, def = S.st?.provider || {};
    const pf = (k, label, ph) => `<label class="f"><span>${label}</span><input data-p="${k}" value="${esc(p[k] || '')}" placeholder="${esc(ph || '')}"></label>`;
    const others = (S.st?.clients || []).filter(x => x.id !== c.id && x.provider && (x.provider.name || x.provider.legal));
    const seen = new Set(), opts = others.filter(x => { const k = JSON.stringify(x.provider); if (seen.has(k)) return false; seen.add(k); return true; });
    return `<div class="card section" id="prov-card"><h2>Обслуживающая организация (исполнитель)</h2>
      <p class="small muted">Указывается во всех актах и заключениях по клиенту: сверху «Клиент», под ним «Исполнитель» — акт работ, пояснительная записка к счёту, отчёты, письмо о температуре. Пусто — по умолчанию: <b>${esc(provTitle(def) || '—')}</b> (Настройки → «Учёт времени и акт» или «О программе»).</p>
      <div class="grid3">${pf('name', 'Краткое название', def.name || 'CSL.BY')}${pf('legal', 'Юридическое лицо', def.legal || 'ООО «…»')}${pf('unp', 'УНП', '191234567')}
        ${pf('address', 'Юридический адрес', def.address || 'г. Минск, ул. …')}${pf('phone', 'Телефон', def.phone || '+375 …')}${pf('email', 'E-mail', def.email || 'info@…')}
        ${pf('site', 'Сайт', def.site || '')}${pf('bank', 'Банковские реквизиты (р/с, банк, БИК)', 'р/с BY… в ОАО «…», БИК …')}${pf('signer', 'Подписант (должность, Ф.И.О.)', 'Директор Иванов И. И.')}</div>
      <div class="row" style="margin-top:10px;gap:8px">
        <button class="btn sm" type="button" id="prov-def" title="Вписать организацию по умолчанию, чтобы дополнить УНП, реквизиты и подписанта">Заполнить по умолчанию</button>
        ${opts.length ? `<select id="prov-copy" title="Взять данные исполнителя из карточки другого клиента"><option value="">Взять у клиента…</option>${opts.map(x => `<option value="${esc(x.id)}">${esc(x.name)} — ${esc(provTitle(x.provider))}</option>`).join('')}</select>` : ''}
        <button class="btn sm" type="button" id="prov-clear" title="Очистить — в документах будет организация по умолчанию">Очистить</button></div></div>`;
  },
  bindProvider() {
    const fill = p => $$('[data-p]').forEach(el => { el.value = (p && p[el.dataset.p]) || ''; el.dispatchEvent(new Event('input', { bubbles: true })); });
    if ($('#prov-def')) $('#prov-def').onclick = () => fill(S.st?.provider || {});
    if ($('#prov-clear')) $('#prov-clear').onclick = () => fill({});
    if ($('#prov-copy')) $('#prov-copy').onchange = e => {
      const x = (S.st?.clients || []).find(y => y.id === e.target.value);
      if (x) fill(x.provider);
      e.target.value = '';
    };
  },
  collect() {
    const c = this.c;
    $$('[data-k]').forEach(el => c[el.dataset.k] = el.type === 'checkbox' ? (el.dataset.inv ? !el.checked : el.checked) : el.type === 'number' ? (+el.value || 0) : el.value);
    if ($$('[data-p]').length) {
      const p = {};
      $$('[data-p]').forEach(el => { const v = el.value.trim(); if (v) p[el.dataset.p] = v; });
      c.provider = Object.keys(p).length ? p : null;
    }
    if ($$('[data-chkcat]').length) c.checksOff = $$('[data-chkcat]').filter(el => !el.checked).map(el => el.dataset.chkcat);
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
    if ($('#maint')) c.maintenance = $$('.mw').map(el => ({ days: $$('[data-d]', el).filter(x => x.checked).map(x => +x.dataset.d), from: $('[data-w=from]', el).value, to: $('[data-w=to]', el).value, note: $('[data-w=note]', el).value.trim() }));
    if ($('#brules')) c.backups = $$('.br').map(el => { const o = {}; $$('[data-b]', el).forEach(x => o[x.dataset.b] = x.type === 'number' ? parseInt(x.value) || 0 : x.value.trim()); return o; });
  },
  async save() {
    this.collect();
    const c = this.c;
    c.contacts = c.contacts.filter(x => Object.values(x).some(v => v));
    // правило Vinchin (1.0.192) содержит пароль консоли: он уходит только
    // указанному серверу — без него правило не сохраняется
    const badVin = (c.backups || []).find(b => String(b.kind || '').toLowerCase() === 'vinchin' && !String(b.agent || '').trim() && !String(b.agentId || '').trim());
    if (badVin) {
      toast('Правило Vinchin «' + (badVin.name || 'без названия') + '»: выберите сервер — агент опрашивает консоль Vinchin с той же машины, пароль уходит только ему', 'err');
      return;
    }
    const noPath = (c.backups || []).find(b => String(b.kind || '').toLowerCase() === 'vinchin' && !String(b.path || '').trim());
    if (noPath) {
      toast('Правило Vinchin «' + (noPath.name || 'без названия') + '»: укажите адрес консоли с портом (например https://192.168.1.34:54445) — по нему агент отличает консоль v8 от v9', 'err');
      return;
    }
    let r;
    try { r = await act(() => api('POST', 'clients', c), 'Сохранено'); } catch (e) { return; } // error shown in a toast
    if (!r) return;
    setDirty(false);
    S.editing = false;
    location.hash = '#/client/' + r.id;
  }
};

// ---------------------------------------------------------------- agent detail
views.agent = {
  async mount(id) { this.id = id; logonsCard.q = ''; setView('<div class="muted">Загрузка…</div>'); await this.refresh(); },
  async refresh() {
    let d;
    const g = S.gen;
    try { d = await api('GET', 'agents/' + this.id); } catch (e) { if (g !== S.gen) return; setView(`<div class="empty">${esc(e.message)}<br><br><button class="btn" id="retry-view">⟳ Повторить</button> &nbsp; <a href="#/agents">← К агентам</a></div>`); const rb = $('#retry-view'); if (rb) rb.onclick = () => this.refresh(true); return; }
    if (g !== S.gen) return;
    const a = d.agent, r = a.report || {}, sm = d.summary;
    const cl = (S.st?.clients || []).find(c => c.id === a.clientId);
    const kv = (k, v) => v ? `<div>${k}</div><div>${esc(v)}</div>` : '';
    const s = S.st?.settings || {};
    if (a.source === 'hardware') {
      setView(hwAgentPage(d, cl, sm)); // место держит перехватчик innerHTML (якорь), сырой scrollTop поверх него давал отскок
      bindAlerts('#view');
      if ($('#ag-watch')) $('#ag-watch').onclick = () => watchModal(a, d, () => this.refresh());
      bindDiskRules(a, () => this.refresh());
      if ($('#hw-resetpin')) $('#hw-resetpin').onclick = async () => { if (await confirmBox('Забыть сертификат устройства? При следующем опросе будет запомнен тот, что предъявит устройство. Делайте это, только если сертификат обновляли или устройство меняли.')) act(() => api('POST', 'agents/' + a.id + '/hw-resetpin'), 'Сертификат сброшен').then(() => this.refresh()); };
      if ($('#hw-poll')) $('#hw-poll').onclick = async () => { // «Опросить сейчас» (1.0.247): сброс расписания + wake, панель опрашивает устройство сразу
        const b = $('#hw-poll');
        b.disabled = true; b.textContent = '⭯ Опрашиваю…';
        try {
          const rr = await api('POST', 'agents/' + a.id + '/hw-poll', {});
          if (rr.via === 'agent') {
            toast('Команда опроса отправлена агенту «' + esc(a.via || '') + '» — он переспросит устройство из своей сети, данные обновятся с ближайшим отчётом агента (обычно до минуты)', 'ok');
          } else {
            toast(rr.busy ? 'Опрос уже выполняется — сразу после него запущу ещё один' : 'Опрос запущен — данные обновятся, когда он завершится (обычно до минуты); если опрос не удастся, причина появится в красной плашке над таблицей', 'ok');
          }
          setTimeout(() => this.refresh(), 12000);
          setTimeout(() => this.refresh(), 45000);
          setTimeout(() => this.refresh(), 100000);
        } catch (e) { toast(e.message, 'err'); b.disabled = false; b.textContent = '⭯ Опросить сейчас'; }
      };
      if ($('#ai-esxi')) $('#ai-esxi').onclick = () => { const ans = S.st?.ai?.answers && S.st.ai.answers['esxi:' + a.id]; if (ans) aiEsxiModal(a, ans); else aiVMAsk(a.id, 'esxi', false); };
      if ($('#hw-report')) $('#hw-report').onclick = () => hwReportDownload(a, cl, d, r, sm);
      if ($('#ai-vmj')) $('#ai-vmj').onclick = () => { const ans = S.st?.ai?.answers && S.st.ai.answers['vmj:' + a.id]; if (ans) aiVMModal(a, 'vmj', ans); else aiVMJournalAsk(a.id, false); };
      bindAgentCommands(a); // ⬆ обновить агента-опылителя прямо из шапки устройства
      return;
    }
    // ck ДО agentExtras: в 1.0.201 порядок был обратный («Cannot access 'ck'
    // before initialization») — падало открытие любой страницы агента
    const ck = !a.source && cl ? await clientKey(cl.id) : '';
    const ex = agentExtras(a, r, d.backupVerdicts, !!(ck && cl));
    if (g !== S.gen) return;
    // версия агента (релиз): в отчёте (agentVersion) или в строке списка
    // (у записи страницы поля version нет — она есть только в списках)
    const lst = (S.st?.agents || []).find(x => x.id === a.id) || {};
    const pv = r.agentVersion || lst.version || ((S.st?.agents || []).find(x => x.id === lst.parent) || {}).version || '';
    setView(`
      <div class="toolbar"><a href="${cl ? '#/client/' + cl.id : '#/agents'}" class="btn sm" data-back title="Назад — на страницу, с которой вы пришли">←</a><a href="${cl ? '#/client/' + cl.id : '#/'}" class="btn sm" title="${cl ? 'Домой: карточка клиента «' + esc(cl.name) + '»' : 'Домой: Обзор'}">⌂</a><h1>${agDot(sm)} ${esc(a.hostname)}</h1>${agOffBadge(sm)}${pv ? ` <span class="badge info" title="${a.source === 'hardware' ? 'Версия агента-опылителя, который опрашивает это устройство' : 'Версия агента (релиз)'}">v${esc(String(pv).replace(/^Zabbix /, ''))}</span>` : ''}
        ${cl ? `<a href="#/client/${cl.id}" class="badge">${esc(cl.name)}</a>` : '<span class="badge warn">клиент не назначен</span>'}
        ${!a.source ? `<button class="btn sm" data-cmd="update-agent" title="Обновить агента до последней версии: скачает релиз с GitHub (нужен доступ к github.com), заменит себя и перезапустит службу — перерыв в мониторинге около минуты">⬆ Обновить</button>` : ''}${a.source === 'hardware' && a.parent ? `<button class="btn sm" data-upd="${esc(a.parent)}" title="Обновить агента-опылителя (родительского агента), который опрашивает это устройство">⬆ Обновить</button>` : ''}
        ${a.source === 'zabbix' ? `<span class="badge info" title="Данные получены от Zabbix-агента сервера${a.via ? ' (опрашивает агент ' + esc(a.via) + ')' : ''}">Zabbix</span>` : ''}
        <span class="grow"></span><span class="muted small">Отчёт: ${fmtTime(a.lastSeen, true)} (${ago(a.lastSeen)}) · ${esc(a.remoteAddr)}</span>
        ${a.source === 'zabbix' ? '' : `<button class="btn sm" id="ag-watch" title="Выбрать галочками, какие проверки и службы этого сервера вызывают тревоги">⚙ Что мониторить${(d.checksOff || []).length || (a.svcOff || []).length ? ` <span class="badge">${(d.checksOff || []).length + (a.svcOff || []).length} откл.</span>` : ''}</button>`}</div>
      ${a.source !== 'zabbix' && !a.checksSet ? `<div class="alert info"><div>⚙</div><div><div class="t">${Date.now() - new Date(a.firstSeen) < 72 * 3600e3 ? 'Новый сервер: выберите, что мониторить' : 'Выберите, что мониторить на этом сервере'}</div><div class="small">Отметьте галочками группы проверок (диски, службы, журнал, резервные копии, безопасность…) и службы этого сервера, за которыми нужно следить. Шумные службы (например, падающая каждые несколько секунд) можно снять одним щелчком. <button class="btn sm primary" id="ag-watch2" style="margin-left:6px">Выбрать</button></div></div></div>` : ''}
      ${a.dupAt && Date.now() - new Date(a.dupAt) < 3600e3 ? `<div class="alert warning"><div>⚠</div><div><div class="t">Под этим именем отчёты присылают два разных компьютера</div><div class="small">${esc(a.dupInfo || '')}. Обычно это серверы с одинаковым именем у разных клиентов или копия виртуальной машины вместе с агентом. ${a.machineId ? 'Компьютеру, подключившемуся позже, выдан новый идентификатор — он появится в списке отдельной строкой.' : 'Обновите агенты до 1.0.18 (кнопка «⬆ Обновить все агенты» на странице «Агенты»): у каждого компьютера будет свой идентификатор по UUID материнской платы. До обновления второй компьютер показывается отдельной строкой по адресу.'}</div></div></div>` : ''}
      ${d.vmHost ? `<div class="card small" style="padding:8px 12px;margin-bottom:12px">🧱 Работает на <a href="#/agent/${esc(d.vmHost.agentId)}"><b>${esc(d.vmHost.name)}</b></a> (виртуальная машина «${esc(d.vmHost.vm)}») · ${hwB(d.vmHost.state || 'unknown', d.vmHost.text)}</div>` : ''}
      ${alertsHTML(d.alerts || [])}
      <div class="tiles">
        <div class="tile ${r.cpu > 90 ? 'err' : ''}"><b>${pct(r.cpu)}</b><span>ЦП (макс. ${pct(r.cpuMax)}), ядер: ${r.cores || '—'}</span>${lineChart(a.cpuHistory, 300, 36)}</div>
        <div class="tile ${r.memPct > 92 ? 'err' : ''}"><b>${pct(r.memPct)}</b><span>ОЗУ: свободно ${gb(r.memFree || 0)} из ${gb(r.memTotal || 0)}</span>${lineChart(a.memHistory, 300, 36, 'var(--info)')}</div>
        <div class="tile"><b>${r.uptimeSec ? dur(r.uptimeSec) : '—'}</b><span>работает с ${fmtTime(r.bootTime)}</span>${r.pendingReboot ? '<div><span class="badge warn">требуется перезагрузка</span></div>' : ''}</div>
        <div class="tile"><b>${(r.events || []).filter(e => e.level === 1).length}<small class="muted" style="font-size:15px"> / ${(r.events || []).length}</small></b><span>критических / ошибок за 24 ч</span></div>
      </div>
      ${agentCharts(a, d.summary)}
      ${hvCard(a, r)}
      ${upsAgentCard(r)}
      <div class="detail eq" style="margin-top:14px">
        <div>
          ${sessCard(r, a, sm)}
          ${logonsCard(r, sm)}
          <div class="card"><h2>Система</h2><div class="kv">${kv('ОС', r.os)}${kv('Версия', r.osVersion)}${osLifeKv(d.osLife)}${kv('Домен', r.domain)}${kv('Производитель', r.manufacturer)}${kv('Модель', r.model)}${rdpKv(r.rdp)}${amsiKv(r.amsi)}${remoteKv(r)}${kv('Серийный №', r.serial)}${kv('UUID платы', r.hwUuid)}${a.source === 'zabbix' ? '' : kv('ID агента', a.machineId ? a.machineId.slice(0, 12) : 'по имени компьютера (агент до 1.0.18)')}${kv('Процессор', r.cpuName)}
            ${kv('IP-адреса', (r.ips || []).join(', '))}${kv('VPN', (r.vpns || []).map(v => `${v.title}${v.name && v.name !== v.title ? ' (' + v.name + ')' : ''}: ${v.ip}`).join(', ') || (r.radminIp ? 'Radmin VPN: ' + r.radminIp : ''))}${kv('Обновления', r.lastUpdate)}${kv('Агент', r.agentVersion ? r.agentVersion + (isLightAgent(r) ? ' · Light (только мониторинг)' : '') : '')}
            ${r.antivirus ? kv('Антивирус', `${r.antivirus.name}: ${r.antivirus.realTime ? 'защита включена' : 'ЗАЩИТА ВЫКЛЮЧЕНА'}, базы ${r.antivirus.sigAgeDays} дн.`) : ''}
            ${r.temps?.length ? kv('Температура', r.temps.map(t => t + ' °C').join(', ')) : ''}</div></div>
          ${netCard(a)}
          ${typeof wuCard === 'function' ? wuCard(a, r) : ''}
          ${typeof swCard === 'function' ? swCard(a, r, d) : ''}
          ${relayCard(a, sm, cl, ck)}
          <div class="card"><h2>Процессы (память)</h2><table>${(r.topProcs || []).map(p => `<tr><td>${esc(p.name)}</td><td style="text-align:right">${p.memMB.toFixed(0)} МБ</td></tr>`).join('') || '<tr><td class="muted">—</td></tr>'}</table></div>
          ${(r.errors || []).length ? `<div class="card"><h2>Ошибки сбора</h2><div class="small pre">${esc(r.errors.join('\n'))}</div></div>` : ''}
          <div class="card"><button class="btn danger sm" id="ag-del">Удалить агента из списка</button></div>
        </div>
        <div>
          <div class="card"><h2>Логические диски</h2><table><tr><th>Диск</th><th>Метка</th><th>ФС</th><th style="width:40%">Заполнение</th><th>Свободно</th></tr>
            ${(r.disks || []).map(dk => `<tr><td><b>${esc(dk.mount)}</b>${a.source === 'zabbix' ? '' : diskRuleBtn(a, dk)}</td><td>${esc(dk.label)}</td><td>${esc(dk.fs)}</td><td>${diskBar(a, dk, s)}</td><td>${gb(dk.free)} из ${gb(dk.total)} <b>(${dk.freePct.toFixed(1)}%)</b>${ex.fc[dk.mount] && ex.fc[dk.mount].days >= 0 ? `<div class="small ${ex.fc[dk.mount].days < (s.diskForecastDays || 14) ? 'errc' : 'muted'}">заполнится через ≈ ${ex.fc[dk.mount].days < 1 ? 'сутки' : Math.round(ex.fc[dk.mount].days) + ' дн.'} (+${ex.fc[dk.mount].growthGBPerDay.toFixed(2)} ГБ/сут)</div>` : ''}</td></tr>`).join('')}</table></div>
          ${ex.html}
          <div class="card"><h2>Физические диски и S.M.A.R.T.</h2><table><tr><th>Диск</th><th>Тип</th><th>Размер</th><th>Состояние</th><th>Темп.</th><th>Износ</th><th>Ошибки чт./зап.</th><th>Часы</th></tr>
            ${(r.physDisks || []).map(p => { const bad = p.predictFailure || (p.health && !/^(healthy|ok)$/i.test(p.health)); return `<tr><td><b>${esc(p.name)}</b><div class="small muted">${esc(p.serial || '')}</div></td><td>${esc([p.media, p.bus].filter(Boolean).join(' / '))}</td><td>${p.size ? gb(p.size) : '—'}</td>
              <td><span class="badge ${bad ? 'err' : 'ok'}">${esc(p.health || '—')}</span>${diskTrendHTML(a, p.serial || p.name)}${p.opStatus ? `<div class="small muted">${esc(p.opStatus)}</div>` : ''}${smartCounters(p)}</td><td>${p.temperature ? p.temperature + ' °C' : '—'}</td><td>${p.wear ? p.wear + '%' : '—'}</td>
              <td>${(p.readErrors || 0) + ' / ' + (p.writeErrors || 0)}</td><td>${p.powerOnHours || '—'}</td></tr>`; }).join('') || '<tr><td colspan="8" class="muted">Нет данных</td></tr>'}</table></div>
          ${wheaCard(r)}
          <div class="card"><h2>Остановленные службы (автозапуск)</h2>${(r.stoppedServices || []).length ? `<table>${r.stoppedServices.map(sv => `<tr><td>${esc(sv.display)}</td><td class="mono small muted">${esc(sv.name)}</td><td>${esc(sv.state)}</td></tr>`).join('')}</table>` : '<div class="muted">Все службы с автозапуском работают</div>'}</div>
          ${a.source === 'zabbix' ? `<div class="card"><h2>Источник данных — Zabbix-агент</h2><div class="small muted">Опрос ${a.via ? 'выполняет агент Zentrix CSL «' + esc(a.via) + '»' : 'выполняет этот компьютер'} по адресу <span class="mono">${esc(a.remoteAddr)}</span>.${a.pollErr ? ` <span style="color:var(--err)">Последняя ошибка: ${esc(a.pollErr)}</span>` : ''}<br>Журнал событий Windows, S.M.A.R.T., резервные копии, базы SQL и удалённые команды Zabbix-агент в пассивном режиме не отдаёт — для них установите агент Zentrix CSL.</div></div>` : ''}
          ${keyEventsCard(d.keyEvents)}
          <div class="card"><h2>Критические события и ошибки за 24 часа</h2>${(r.events || []).length ? `<div class="tw"><table><tr><th style="width:110px">Время</th><th>Источник</th><th>Сообщение</th></tr>${moreBlock(evGroups(r.events), 'события', 12)}</table></div>` : '<div class="muted">Нет событий</div>'}</div>
        </div>
      </div>
      ${secCard(d.security, a)}`);
    bindAlerts('#view');
    bindAgentCommands(a);
    if ($('#ag-ask')) $('#ag-ask').onclick = () => helpAskModal(a.id, a.hostname); // 1.0.73: доступ по запросу
    bindHV(a, () => this.refresh());
    if ($('#ai-hv')) $('#ai-hv').onclick = () => { const ans = S.st?.ai?.answers && S.st.ai.answers['hv:' + a.id]; if (ans) aiVMModal(a, 'hv', ans); else aiVMAsk(a.id, 'hv', false); };
    if ($('#ai-vmj')) $('#ai-vmj').onclick = () => { const ans = S.st?.ai?.answers && S.st.ai.answers['vmj:' + a.id]; if (ans) aiVMModal(a, 'vmj', ans); else aiVMJournalAsk(a.id, false); };
    const wm = () => watchModal(a, d, () => this.refresh());
    if ($('#ag-watch')) $('#ag-watch').onclick = wm;
    if ($('#ag-watch2')) $('#ag-watch2').onclick = wm;
    if ($('#ag-brules')) $('#ag-brules').onclick = () => backupRulesModal(a, () => this.refresh());
    if ($('#bj-reconcile')) $('#bj-reconcile').onclick = async () => { // 🔄 сверить задания с консолью Vinchin
      if (!await confirmBox('Сверить задания с консолью Vinchin? Агент переспросит историю сейчас, а тревоги заданий, которых в консоли больше нет (переименованы или удалены), будут закрыты. Действующие проблемы останутся.', 'Сверить')) return;
      const res = await act(() => api('POST', 'backupjobs/reconcile', { agentId: a.id }), 'Сверка выполнена');
      if (res) {
        const n = res.resolved || 0;
        toast(`Сверка: закрыто тревог исчезнувших заданий: ${n}${res.refreshed ? '. Консоль переспрошена — данные обновятся в следующем отчёте агента' : ''}`, 'ok');
      }
      this.refresh();
    };
    bindDiskRules(a, () => this.refresh());
    $$('#ag-period .chip').forEach(c => c.onclick = () => { agentHist.days = +c.dataset.days; agentHist.at = 0; agentHist.data = null; refreshKeep(this); });
    if ($('#ag-charts-toggle')) $('#ag-charts-toggle').onclick = () => { localStorage.setItem('agChartsOpen', agentChartsOpen() ? '0' : '1'); refreshKeep(this); };
    if ($('#lg-q')) $('#lg-q').oninput = e => { // the search filters the rows in place: no re-render, focus is kept
      const q = e.target.value.trim().toLowerCase();
      let n = 0;
      $$('#lg-tbody tr').forEach(tr => { const show = !q || (tr.dataset.hay || '').includes(q); tr.style.display = show ? '' : 'none'; if (show) n++; });
      $('#lg-n').textContent = `${n} из ${(r.logons || []).length}`;
      logonsCard.q = e.target.value;
    };
    bindRelay(a, () => this.refresh());
    bindSecLog(a, d.security, () => refreshKeep(this));
    bindScripts(a, () => refreshKeep(this));
    $('#ag-del').onclick = async () => { if (await confirmBox('Удалить агента из списка?')) { await act(() => api('DELETE', 'agents/' + a.id), 'Удалено'); location.hash = '#/agents'; } };
  }
};

// ---------------------------------------------------------------- alerts / agents / events
// isCallA: заявка «позвать администратора» (calls.go, ключ call:…). С 1.0.65
// она не показывается в «Тревогах» — у заявок отдельная вкладка «Help me please».
const isCallA = a => (a.key || '').startsWith('call:');
// «Тревоги» (1.0.43): the order «новые сбои → в работе → предупреждения», filters,
// grouping by client, group actions; every alert carries what is needed to fix it.
const AL_F = [['all', 'Все'], ['new', '🔴 Новые сбои'], ['work', '🟠 Сбои в работе'], ['warning', '🟡 Предупреждения'], ['unacked', 'Не подтверждены'], ['taken', '🛠 Взяты в работу'], ['snoozed', '⏰ Отложенные']];
const AL_TEST = { all: () => true, new: a => a.severity === 'critical' && !a.acked, work: a => a.severity === 'critical' && a.acked, warning: a => a.severity !== 'critical',
  unacked: a => !a.acked, taken: a => !!a.takenBy, snoozed: a => isSnoozed(a) };
views.alerts = {
  f: 'all', client: '', q: '', sel: new Set(),
  mount(arg) {
    if (AL_TEST[arg]) this.f = arg;
    if (arg === 'critical') this.f = 'new';
    this.sort = localStorage.getItem('nm-al-sort') || 'rank';
    this.group = localStorage.getItem('nm-al-group') === '1';
    const cl = S.st?.clients || [];
    setView(`<div class="toolbar"><h1>Тревоги</h1><span class="grow"></span>
        <input class="search" id="al-q" placeholder="Поиск по тексту…" value="${esc(this.q)}">
        <select id="al-cl" style="width:200px"><option value="">Все клиенты</option>${cl.map(c => `<option value="${c.id}" ${c.id === this.client ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select>
        <select id="al-sort" style="width:auto" title="Порядок">${[['rank', 'Сначала важные'], ['new', 'Сначала свежие'], ['old', 'Сначала давние'], ['client', 'По клиенту']].map(([v, t]) => `<option value="${v}" ${this.sort === v ? 'selected' : ''}>${t}</option>`).join('')}</select>
        <label class="chk small"><input type="checkbox" id="al-grp" ${this.group ? 'checked' : ''}> по клиентам</label>
        <button class="btn" id="al-legit" title="Подтверждённые сработки: легитимны для всех клиентов и не появляются в уведомлениях — здесь можно снять подтверждение">✔ Подтверждённые</button>
        <button class="btn" id="ack-all2">Подтвердить все</button></div>
      <div class="chips" id="al-f" style="margin-bottom:10px"></div>
      <div id="al-bulk"></div><div id="live"></div>`);
    $('#al-q').oninput = e => { this.q = e.target.value; this.refresh(); };
    $('#al-cl').onchange = e => { this.client = e.target.value; this.refresh(); };
    $('#al-sort').onchange = e => { this.sort = e.target.value; localStorage.setItem('nm-al-sort', this.sort); this.refresh(); };
    $('#al-grp').onchange = e => { this.group = e.target.checked; localStorage.setItem('nm-al-group', this.group ? '1' : ''); this.refresh(); };
    $('#al-legit').onclick = () => showAlertLegit();
    $('#ack-all2').onclick = async () => {
      const n = (S.st?.alerts || []).filter(a => a.active && !a.acked && !isCallA(a)).length;
      if (!n) { toast('Неподтверждённых тревог нет'); return; }
      if (await confirmBox(`Подтвердить все тревоги (${n})? Сирена и эскалация по ним остановятся.`, 'Подтвердить все')) act(() => api('POST', 'ack', { id: '' }), 'Подтверждено').then(poll);
    };
    this.refresh();
  },
  match(a) {
    if (this.client && a.clientId !== this.client) return false;
    const q = this.q.trim().toLowerCase();
    if (!q) return true;
    const cn = ((S.st?.clients || []).find(c => c.id === a.clientId) || {}).name || '';
    return (a.title + ' ' + a.message + ' ' + cn + ' ' + (a.takenBy || '')).toLowerCase().includes(q);
  },
  refresh() {
    // заявки «позвать администратора» здесь не показываются: вкладка «Help me please» (1.0.65)
    const al = S.st?.alerts || [];
    const base = al.filter(a => a.active && !isCallA(a) && this.match(a));
    const cnt = k => base.filter(AL_TEST[k]).length;
    $('#al-f').innerHTML = AL_F.map(([k, t]) => `<span class="chip ${this.f === k ? 'active' : ''}" data-f="${k}">${t}${k === 'all' || cnt(k) ? ' <b>' + cnt(k) + '</b>' : ''}</span>`).join('');
    $$('#al-f .chip').forEach(ch => ch.onclick = () => { this.f = ch.dataset.f; this.refresh(); });
    const cname = id => ((S.st?.clients || []).find(c => c.id === id) || {}).name || '';
    const ord = { rank: alSort, new: (x, y) => new Date(y.since) - new Date(x.since), old: (x, y) => new Date(x.since) - new Date(y.since),
      client: (x, y) => (cname(x.clientId) || '\uffff').localeCompare(cname(y.clientId) || '\uffff', 'ru') || alSort(x, y) }[this.sort] || alSort;
    const active = base.filter(AL_TEST[this.f] || AL_TEST.all).sort(ord);
    const ids = new Set(active.map(a => a.id));
    [...this.sel].forEach(id => { if (!ids.has(id)) this.sel.delete(id); });
    const oneOpt = a => ({ full: true, sel: true, checked: this.sel.has(a.id) }); // opt для alertsHTML (1.0.132)
    let body;
    if (this.group && active.length) {
      const groups = {};
      active.forEach(a => (groups[a.clientId || ''] = groups[a.clientId || ''] || []).push(a));
      body = Object.entries(groups).sort((x, y) => Math.min(...x[1].map(alRank)) - Math.min(...y[1].map(alRank)) || (cname(x[0]) || '\uffff').localeCompare(cname(y[0]) || '\uffff', 'ru'))
        .map(([cid, list]) => { const cv = (S.st?.clients || []).find(c => c.id === cid);
          return `<div class="al-group"><h3>${cv ? `<a href="#/client/${esc(cid)}">${esc(cv.name)}</a>` : 'Без клиента'} <span class="muted small">${list.length}</span>${cv && cv.phone ? ` <a class="small" href="tel:${esc(cv.phone.replace(/[^+\d]/g, ''))}">📞 ${esc(cv.phone)}</a>` : ''}</h3>${alertsHTML(list, oneOpt)}</div>`; }).join('');
    } else body = alertsHTML(active, oneOpt);
    const resolved = al.filter(a => !a.active && !isCallA(a) && this.match(a)).slice(0, 40);
    setHTML($('#live'), `<div class="row" style="margin:4px 0 6px"><h3 class="grow" style="margin:0">Активные (${active.length}${active.length !== base.length ? ' из ' + base.length : ''})</h3>
        ${active.length ? `<label class="chk small"><input type="checkbox" id="al-all" ${active.length && active.every(a => this.sel.has(a.id)) ? 'checked' : ''}> отметить все показанные</label>` : ''}</div>
      ${body || `<div class="card muted">${base.length ? 'Под этот фильтр ничего не подходит' : 'Всё работает ✅'}</div>`}
      <h3>Недавно устранённые</h3>${alertsHTML(resolved) || '<div class="muted">—</div>'}`);
    bindAlerts('#live');
    $$('#live [data-sel]').forEach(c => c.onchange = () => { c.checked ? this.sel.add(c.dataset.sel) : this.sel.delete(c.dataset.sel); this.bulk(); });
    const all = $('#al-all'); if (all) all.onchange = () => { active.forEach(a => all.checked ? this.sel.add(a.id) : this.sel.delete(a.id)); this.refresh(); };
    this.bulk();
  },
  // the bar of the group actions over the selected alerts
  bulk() {
    const el = $('#al-bulk'); if (!el) return;
    const ids = [...this.sel];
    if (!ids.length) { el.innerHTML = ''; return; }
    el.innerHTML = `<div class="bulkbar"><b>Выбрано: ${ids.length}</b><span class="grow"></span>
      <button class="btn sm" data-b="ack">Подтвердить</button><button class="btn sm" data-b="approve">✅ ОК</button><button class="btn sm" data-b="take">Беру в работу</button><button class="btn sm" data-b="snooze">⏰ Отложить</button><button class="btn sm" data-b="none">Снять отметку</button></div>`;
    $$('#al-bulk [data-b]').forEach(b => b.onclick = async () => {
      const k = b.dataset.b;
      if (k === 'none') { this.sel.clear(); this.refresh(); return; }
      if (k === 'snooze') { snoozeMenu(ids); this.sel.clear(); return; }
      let ok = 0;
      for (const id of ids) { try { await api('POST', k, { id }); ok++; } catch (e) { } }
      toast((k === 'approve' ? 'Одобрено: ' : k === 'ack' ? 'Подтверждено: ' : 'Взято в работу: ') + ok, 'ok');
      this.sel.clear(); poll();
    });
  }
};
// «Help me please» (1.0.65): заявки «Позвать администратора» — отдельная вкладка
// вместо общего списка «Тревоги»: группировка по организациям, телефон пользователя,
// «✅ Выполнено»/«💬 Ответить на экране» как раньше; новая заявка — свой звук.
const HM_F = [['all', 'Все'], ['new', '🆘 Новые'], ['work', '🛠 В работе'], ['done', '✅ Выполнены']];
views.helpme = {
  f: 'all',
  mount() {
    setView(`<div class="toolbar"><h1>Help me please</h1><span class="grow"></span><div class="chips" id="hm-f"></div></div><div id="live"></div>`);
    this.refresh();
  },
  test(a) {
    if (!isCallA(a)) return false;
    if (this.f === 'new') return a.active && !a.acked && !a.takenBy;
    if (this.f === 'work') return a.active && (a.acked || !!a.takenBy);
    if (this.f === 'done') return !a.active;
    return true;
  },
  refresh() {
    const el = $('#hm-f'); if (!el) return;
    const al = S.st?.alerts || [];
    const cnt = k => { const keep = this.f; this.f = k; const n = al.filter(a => this.test(a)).length; this.f = keep; return n; };
    el.innerHTML = HM_F.map(([k, t]) => `<span class="chip ${this.f === k ? 'active' : ''}" data-f="${k}">${t}${cnt(k) ? ' <b>' + cnt(k) + '</b>' : ''}</span>`).join('');
    $$('#hm-f .chip').forEach(ch => ch.onclick = () => { this.f = ch.dataset.f; this.refresh(); });
    const list = al.filter(a => this.test(a));
    const cv = id => (S.st?.clients || []).find(c => c.id === id);
    const groups = {};
    list.forEach(a => (groups[a.clientId || ''] = groups[a.clientId || ''] || []).push(a));
    // группировка по организациям: организация с самой свежей заявкой — сверху,
    // внутри организации активные заявки раньше выполненных, свежие раньше давних
    const body = Object.entries(groups)
      .sort((x, y) => Math.max(...y[1].map(a => +new Date(a.since))) - Math.max(...x[1].map(a => +new Date(a.since))))
      .map(([cid, g]) => {
        const c = cv(cid);
        const items = g.sort((x, y) => (Number(y.active) - Number(x.active)) || (new Date(y.since) - new Date(x.since)));
        return `<div class="al-group"><h3>${c ? `<a href="#/client/${esc(cid)}">${esc(c.name)}</a>` : 'Без клиента'} <span class="muted small">${g.length}</span>${c && c.phone ? ` <a class="small" href="tel:${esc(c.phone.replace(/[^+\\d]/g, ''))}">📞 ${esc(c.phone)}</a>` : ''}</h3>${alertsHTML(items)}</div>`;
      }).join('');
    setHTML($('#live'), `${body || '<div class="card muted">Заявок нет ✅ — пользователи ничего не прислали.</div>'}
      <p class="small muted">Заявки приходят с ярлыка «Позвать администратора» на компьютерах пользователей: сообщение, снимок экрана и телефон (обязателен, приводится к международному формату). Новая заявка — свой звуковой сигнал «динь-дон» и счётчик в меню; в общий список «Тревоги» заявки не попадают. Проверить сигнал: Настройки → «Уведомления и звук» → «▶ Заявка».</p>`);
    bindAlerts('#live');
  }
};
// Секции «Агенты по клиентам» (1.0.165): вместо одной общей таблицы — у
// каждого клиента своя карточка и своя таблица: свёртка «ещё N (всего M)» и
// её состояние раскрытия — per-клиент (data-fold-key), а не на всех сразу.
function agentGroups(ag) {
  const nameOf = cid => (S.st?.clients || []).find(c => c.id === cid)?.name || '';
  const by = new Map();
  ag.forEach(a => { const cid = a.clientId || ''; if (!by.has(cid)) by.set(cid, []); by.get(cid).push(a); });
  const out = [...by.entries()].map(([cid, list]) => ({ cid, name: cid ? (nameOf(cid) || 'Клиент ' + cid) : 'Не назначены', list }));
  // «Не назначены» в конце, остальные — по алфавиту
  out.sort((x, y) => (x.cid === '' ? 1 : 0) - (y.cid === '' ? 1 : 0) || x.name.localeCompare(y.name, 'ru'));
  return out;
}
// «VM» (1.0.190): все гипервизоры ESXi и Hyper-V по клиентам — как в
// «Агентах» гипервизоры первыми, но здесь сразу видны их виртуальные машины
// (vmList из agentSummary): питание, ЦП, память, давление ESXi, снимки.
// Быстрый доступ к журналу («📈 Журнал» — страница хоста) и анализу ИИ.
views.vm = {
  mount() {
    setView(`<div class="toolbar"><h1>Гипервизоры и виртуальные машины</h1><span class="grow"></span><span class="small muted">ESXi и Hyper-V по клиентам · данные последних отчётов</span></div><div id="vm-list"></div>`);
    this.refresh();
  },
  refresh() {
    if (document.activeElement && document.activeElement.tagName === 'SELECT') return;
    const el = $('#vm-list');
    if (!el) return;
    const ag = (S.st?.agents || []).filter(a => a.hv || (a.source === 'hardware' && a.esxi));
    if (!ag.length) {
      el.innerHTML = '<div class="muted">Гипервизоров нет: добавьте узел vCenter/ESXi (карточка клиента → «Оборудование и RAID») или сервер с ролью Hyper-V (агент 1.0.13+). После первого опроса виртуальные машины появятся здесь.</div>';
      return;
    }
    const clients = S.st?.clients || [];
    const clName = id => (clients.find(c => c.id === id) || {}).name || '— без клиента —';
    // версия агента-опылителя: у Hyper-V — сам агент, у ESXi-записи —
    // родительский агент, который опрашивает гипервизор (summary.parent)
    const byId = Object.fromEntries((S.st?.agents || []).map(x => [x.id, x]));
    const pollerVer = a => a.version || (a.parent && byId[a.parent] ? byId[a.parent].version : '') || '';
    const tie = (a, b) => String(a.hostname || '').toLowerCase().localeCompare(String(b.hostname || '').toLowerCase(), 'ru');
    // клиенты по имени, внутри клиента — гипервизоры по имени (стабильно)
    const byClient = {};
    ag.forEach(a => (byClient[a.clientId || ''] = byClient[a.clientId || ''] || []).push(a));
    const order = Object.keys(byClient).sort((x, y) => clName(x).localeCompare(clName(y), 'ru'));
    el.innerHTML = order.map(cid => {
      const hosts = byClient[cid].slice().sort((a, b) => tie(a, b));
      const cards = hosts.map(a => {
        const kind = a.esxi ? 'ESXi' : 'Hyper-V';
        const vms = a.vmList || [];
        const on = vms.filter(v => v.p === 'on').length;
        const fresh = a.online ? '<span class="badge ok">на связи</span>' : `<span class="badge err">нет связи ${ago(a.lastSeen)}</span>`;
        const poll = a.pollErr ? `<div class="small" style="color:var(--err)">⚠ Опрос: ${esc(a.pollErr)}</div>` : '';
        const pver = pollerVer(a);
        const updId = a.esxi && a.parent ? a.parent : a.id; // у ESXi-записи команду получает агент-опылитель
        // ресурсы самого хоста (1.0.299): ЦП и память сейчас, выдано работающим ВМ
        const hr = a.hostRes;
        const gbx = g => (g >= 10 ? Math.round(g) : g.toFixed(1)) + ' ГБ';
        const hostLine = hr ? `<div class="vm-host kv" style="margin:8px 0">
          <div>ЦП ${a.esxi && hr.multi ? 'хостов' : 'хоста'}</div><div><div class="metric"><b>${Math.round(hr.cpu || 0)}%</b>${bar(hr.cpu || 0, 75, 90)}</div><div class="small muted">${hr.vcpu ? `работающим ВМ выдано ${hr.vcpu} vCPU` : ''}${hr.thr ? `${hr.vcpu ? ' на ' : ''}${hr.thr} потоков${hr.vcpu ? ` (×${(hr.vcpu / hr.thr).toFixed(2)})` : ''}` : ''}</div></div>
          ${hr.memGB ? `<div>Память ${a.esxi && hr.multi ? 'хостов' : 'хоста'}</div><div><div class="metric"><b>${Math.round(hr.mem || 0)}%</b>${bar(hr.mem || 0, 85, 95)}</div><div class="small muted">занято ${gbx(hr.usedGB || 0)} из ${gbx(hr.memGB)}${hr.vmGB ? ` · работающим ВМ выдано ${gbx(hr.vmGB)} (${Math.round(hr.vmGB * 100 / hr.memGB)}% ОЗУ)${hr.vmGB > hr.memGB ? ' <span class="badge warn" title="ВМ выдано памяти больше, чем установлено на хосте: при одновременной нагрузке хост начнёт отбирать память (balloon) и выгружать её на диск (swap)">переподписка</span>' : ''}` : ''}</div></div>` : ''}
        </div>` : '';
        const rows = vms.length ? `<div class="tw"><table><tr><th>ВМ</th><th>Питание</th><th title="${a.esxi ? 'Сколько процессора хоста ВМ потребляет сейчас (% запаса хоста)' : 'Загрузка процессоров самой ВМ (% её vCPU)'}">ЦП${a.esxi ? ' хоста' : ''}</th><th title="${a.esxi ? 'Сколько физической памяти хоста ВМ занимает сейчас (% ОЗУ хоста); ниже — назначено ВМ' : 'Сколько ОЗУ хоста выделено ВМ сейчас (% ОЗУ хоста)'}">Память хоста</th><th>${a.esxi ? 'Balloon / Swap' : 'Дин. память'}</th><th>Снимки</th></tr>${vms.map(v => {
          const pw = v.p === 'on' ? '<span class="badge ok">включена</span>' : v.p === 'susp' ? '<span class="badge warn">приостановлена</span>' : '<span class="badge">выключена</span>';
          const cpu = v.c ? `<div class="metric"><b>${Math.round(v.c)}%</b>${bar(v.c, 75, 90)}</div>` : '<span class="muted">—</span>';
          // память — как ЦП (1.0.299): % ОЗУ хоста и полоса, ниже — ГБ
          const mem = v.hm ? `<div class="metric"><b>${v.hm < 10 ? v.hm.toFixed(1) : Math.round(v.hm)}%</b>${bar(v.hm, 50, 75)}</div><div class="small muted">${a.esxi ? `на хосте ${(v.hg || 0).toFixed(1)} ГБ${v.m ? ' из ' + v.m.toFixed(1) + ' ГБ назначенных' : ''}` : `выделено ${(v.hg || v.m || 0).toFixed(1)} ГБ`}</div>` : v.m ? `<span class="small">${v.m.toFixed(1)} ГБ</span>${a.esxi && v.p === 'on' ? '<div class="small muted" title="Агент-опылитель старее 1.0.299 не передаёт, сколько памяти хоста занимает ВМ">назначено</div>' : ''}` : '—';
          const press = a.esxi ? (v.bal || v.sw ? `${v.bal || 0} / ${v.sw || 0} МБ${v.bal || v.sw ? ' <span class="badge warn" title="ESXi отбирает память у ВМ (ballooning) или выгружает на диск хоста — ВМ работает медленнее">давление</span>' : ''}` : '<span class="muted">—</span>') : (v.ms && v.ms !== 'OK' ? `<span class="badge warn">${esc(v.ms)}</span>` : v.ms ? '<span class="badge ok">OK</span>' : '<span class="muted">—</span>');
          const sn = v.sn ? `<span class="${v.sn > 0 ? 'badge warn' : ''}" title="Снимки ВМ растут и тормозят диск; старше 7 дней — проверить">${v.sn}</span>` : '';
          const cons = v.cons ? ' <span class="badge err" title="Удаление снимка не слилось в основной диск — диск ВМ тормозит, при нехватке места ВМ остановится">⚠ консолидация</span>' : '';
          return `<tr${v.p !== 'on' ? ' style="opacity:.6"' : ''}><td><b>${esc(v.n)}</b>${v.g || v.ip ? `<div class="small muted">${esc([v.g, v.ip].filter(Boolean).join(' / '))}</div>` : ''}</td><td>${pw}</td><td>${cpu}</td><td>${mem}</td><td class="small">${press}</td><td class="small">${sn}${cons}</td></tr>`;
        }).join('')}</table></div>` : `<div class="muted small">В списке нет виртуальных машин${a.pollErr ? ' — опрос не проходит' : ' (опрос ещё не выполнялся или ВМ не заведены)'}.</div>`;
        return `<div class="card"><div class="row"><h2 style="margin:0"><a href="#/agent/${a.id}" title="Открыть страницу гипервизора: RAID, датчики, журнал, ИИ">${esc(a.hostname)}</a></h2><span class="badge info">${kind}</span>${pver ? `<span class="badge info" title="Версия агента-опылителя (релиз)">v${esc(pver)}</span>` : ''}${fresh}${vms.length ? `<span class="badge ${on < vms.length ? 'warn' : 'info'}" title="Включено из всех зарегистрированных ВМ">ВМ ${on}/${vms.length}</span>` : ''}${a.hwText ? ' ' + hwB(a.hwState || 'unknown', a.hwText) : ''}${a.problems ? `<span class="badge err">проблем: ${a.problems}</span>` : ''}${updId ? `<button class="btn sm" data-upd="${esc(updId)}" title="Обновить агента-опылителя до последней версии: скачает релиз с GitHub, заменит себя и перезапустит службу">⬆ Обновить</button>` : ''}</div>
          ${poll}${hostLine}${rows}
          <div class="row" style="margin-top:8px"><a class="btn sm" href="#/agent/${a.id}">📈 Журнал и сверка с гостями →</a><button class="btn sm" data-vmj-ai="${a.id}" title="Отправить журнал за 7 дней в Google ИИ: узкие места, сверка с гостями, рекомендации">🧠 Анализ журнала (ИИ)</button>${pver && verLess(pver, '1.0.183') ? `<span class="small" style="color:var(--warn)">агент-опылитель ${esc(pver)} старее 1.0.183 — журнал ВМ не наполняется</span>` : ''}</div></div>`;
      }).join('');
      return `<h2 style="margin:18px 0 8px">${esc(clName(cid))}</h2>${cards}`;
    }).join('');
    $$('#vm-list [data-upd]').forEach(b => b.onclick = async () => { // ⬆ обновить агента-опылителя гипервизора
      if (!await confirmBox('Обновить агента до последней версии? Агент скачает релиз с GitHub (нужен доступ к github.com), заменит себя и перезапустит службу — перерыв в мониторинге около минуты.', 'Обновить')) return;
      const rr = await act(() => api('POST', `agents/${b.dataset.upd}/command`, { action: 'update-agent' }), 'Команда обновления поставлена в очередь');
      if (rr && rr.waitSec) toast(`Команда поставлена в очередь — агент выполнит её при следующем отчёте (до ${rr.waitSec} с)`, 'ok');
      views.vm.refresh();
    });
    $$('#vm-list [data-vmj-ai]').forEach(b => b.onclick = () => {
      api('POST', 'agents/' + b.dataset.vmjAi + '/ai-journal', { days: 7 })
        .then(() => toast('Журнал за 7 дней отправлен в Google ИИ — отчёт появится на странице гипервизора'))
        .catch(e => toast(e.message, 'err'));
    });
  },
};
views.agents = {
  mount() {
    setView(`<div class="toolbar"><h1>Агенты на серверах клиентов</h1><span class="grow"></span><span id="ag-old" class="small muted"></span><button class="btn sm" id="ag-upd" title="Поставить команду «Обновить агент» всем устаревшим агентам">⬆ Обновить все агенты</button></div><div id="live"></div><div id="guide"></div>`);
    $('#ag-upd').onclick = () => updateAllAgents();
    this.refresh();
  },
  refresh() {
    if (document.activeElement && document.activeElement.tagName === 'SELECT') return;
    const ag = S.st?.agents || [];
    const old = ag.filter(a => !a.source && !a.light && agentOld(a.version));
    $('#ag-old').textContent = old.length ? `устаревших агентов: ${old.length} (текущая версия ${S.st.version})` : '';
    const rej = S.st?.agentInfo?.rejected || [];
    const rejHtml = rej.length ? `<div class="alert warning"><div>⚠</div><div><div class="t">Отклонённые подключения агентов за сутки: ${rej.length}</div>
      <div class="small">Эти серверы пытаются отправить отчёт, но Zentrix CSL его не принимает — такие агенты «не на связи». Чаще всего ключ агента не совпадает ни с одним ключом клиента (ключ сменили кнопкой «Новый ключ», ввели с ошибкой или взяли из другой программы). Исправить на сервере клиента: <span class="mono">NetMonitorAgent.exe config --key КЛЮЧ</span> (ключ — в карточке клиента, вкладка «Агент мониторинга»).</div>
      <table class="small" style="margin-top:6px"><tr><th>Сервер</th><th>Адрес</th><th>Версия</th><th>Причина</th><th>Последняя попытка</th><th>Попыток</th></tr>${rej.map(r => `<tr><td><b>${esc(r.host || '—')}</b></td><td class="mono">${esc(r.ip)}</td><td>${esc(r.version || '—')}</td><td>${esc(r.reason)}</td><td>${fmtTime(r.at)} (${ago(r.at)})</td><td>${r.count}</td></tr>`).join('')}</table></div></div>` : '';
    // секции по клиентам: у каждого своя таблица и своя свёртка (1.0.165)
    setHTML($('#live'), rejHtml + (ag.length ? agentGroups(ag).map(g =>
      `<div class="card"><h3>${esc(g.name)} <span class="muted small">${g.list.length}</span></h3>${agentTable(g.list, true, g.cid ? 'ag:' + g.cid : 'ag:none')}</div>`).join('')
      : '<div class="card"><div class="muted">Агенты ещё не подключались. Установите агент на сервер клиента — инструкция ниже или в карточке клиента (вкладка «Агент мониторинга»).</div></div>'));
    bindAgentRows('#live');
    if (!$('#guide').innerHTML) $('#guide').innerHTML = installGuide(S.st?.agentInfo?.globalKey || '', '', '') + '<p class="small muted">Общий ключ подходит для любого клиента — такие агенты появятся как «не назначен», и их можно привязать к клиенту в таблице выше. Ключ клиента (в карточке клиента) привязывает агента автоматически.</p>';
  }
};
views.events = {
  sev: '', q: '',
  mount() {
    setView(`<div class="toolbar"><h1>Журнал событий</h1><span class="grow"></span><input class="search" id="eq" placeholder="Поиск…" value="${esc(this.q)}">
      <div class="chips" id="esev">${[['', 'Все'], ['critical', 'Сбои'], ['warning', 'Предупреждения'], ['ok', 'Восстановления'], ['info', 'Инфо']].map(([v, t]) => `<span class="chip" data-v="${v}">${t}</span>`).join('')}</div></div><div class="card" id="live"></div>`);
    $('#eq').oninput = e => { this.q = e.target.value; this.refresh(); };
    $$('#esev .chip').forEach(ch => ch.onclick = () => { this.sev = ch.dataset.v; this.refresh(); });
    this.refresh();
  },
  async refresh() {
    $$('#esev .chip').forEach(ch => ch.classList.toggle('active', ch.dataset.v === this.sev));
    const g = S.gen;
    const ev = await api('GET', `events?limit=500&severity=${encodeURIComponent(this.sev)}&q=${encodeURIComponent(this.q)}`);
    if (g !== S.gen || S.view !== 'events') return;
    setHTML($('#live'), eventsTable(ev || []));
  }
};

// ---------------------------------------------------------------- rules (автодействия по правилам, 1.0.50)
// same list as ruleCommands in admin/rules.go (перезагрузка, обновление агента,
// установка агента и установка обновлений правилами запрещены — слишком серьёзно)
const RULE_ACTIONS = [
  ['service-restart', 'Перезапуск службы'],
  ['service-start', 'Запуск службы'],
  ['service-stop', 'Остановка службы'],
  ['clean-temp', 'Очистка временных файлов'],
  ['flush-dns', 'Сброс кэша DNS'],
  ['refresh', 'Обновление данных'],
  ['sw-scan', 'Опись установленных программ'],
  ['wu-scan', 'Проверка обновлений Windows'],
  ['msg', 'Сообщение пользователям на экран'],
  ['av-update', 'Обновление баз антивируса'],
  ['threat-heal', 'Лечение угрозы'],
];
const RULE_SEVS = [['', 'Любая'], ['warning', 'Предупреждение или сбой'], ['critical', 'Только сбои']];
function ruleActionText(r) {
  const t = (RULE_ACTIONS.find(a => a[0] === r.action) || ['', r.action])[1];
  return t + (r.arg && r.action !== 'msg' ? ': ' + r.arg : r.action === 'msg' ? ' «' + r.arg + '»' : '');
}
function ruleRow(r, ed) {
  const cl = (S.st?.clients || []).find(c => c.id === r.clientId);
  const cond = r.minSeverity === 'critical' ? 'только сбои, ' : r.minSeverity === 'warning' ? 'предупреждения и сбои, ' : '';
  const last = r.lastAt && !r.lastAt.startsWith('0001') ? `${fmtTime(r.lastAt, true)} (${ago(r.lastAt)})` : 'не срабатывало';
  const btns = ed === false ? '' : `<td style="white-space:nowrap"><button class="btn sm" data-rules-on="${esc(r.id)}" title="${r.enabled ? 'Выключить' : 'Включить'}">${r.enabled ? '⏸' : '▶'}</button> <button class="btn sm" data-rules-edit="${esc(r.id)}">✏️</button> <button class="btn sm danger" data-rules-del="${esc(r.id)}">🗑</button></td>`;
  return `<tr><td><b>${esc(r.name)}</b>${r.enabled ? '' : ' <span class="badge">выключено</span>'}</td>
    <td class="small">тревога содержит <span class="mono">«${esc(r.match)}»</span>, ${cond}${cl ? 'клиент «' + esc(cl.name) + '»' : 'все клиенты'}</td>
    <td class="small">${esc(ruleActionText(r))}</td>
    <td class="small muted">${r.cooldownMin || 30} мин · ${esc(last)} · раз: ${r.fireCount || 0}${r.lastResult ? '<br>' + esc(r.lastResult) : ''}</td>${btns}</tr>`;
}
async function rulesBlock() {
  const el = $('#rules-block');
  if (!el) return;
  let list = null;
  try { list = await api('GET', 'rules'); } catch (e) { /* нет соединения — блок останется «Загрузка…» */ }
  if (!$('#rules-block')) return;
  const ed = typeof canEditServer !== 'function' || canEditServer();
  el.innerHTML = `${list && list.length ? `<table class="nosort"><tr><th>Правило</th><th>Условие</th><th>Действие</th><th>Перезарядка · последнее срабатывание</th>${ed ? '<th></th>' : ''}</tr>${list.map(r => ruleRow(r, ed)).join('')}</table>` : '<div class="muted small">Правил нет. Пример: служба SQL остановилась — перезапустить её автоматически.</div>'}
    ${ed ? '<div class="row" style="margin-top:10px"><button class="btn primary" id="rules-add">＋ Добавить правило</button></div>' : '<div class="muted small">Рабочее место «только просмотр»: правила видны, менять их — с полными правами.</div>'}`;
  if (!ed) return;
  $('#rules-add').onclick = () => ruleEdit(null, rulesBlock);
  $$('[data-rules-on]').forEach(b => b.onclick = () => act(() => api('POST', `rules/${b.dataset.rulesOn}/toggle`), 'Готово').then(rulesBlock));
  $$('[data-rules-edit]').forEach(b => b.onclick = async () => { const l = await api('GET', 'rules'); ruleEdit((l || []).find(x => x.id === b.dataset.rulesEdit), rulesBlock); });
  $$('[data-rules-del]').forEach(b => b.onclick = async () => {
    if (await confirmBox('Удалить правило? Автодействие больше выполняться не будет.', 'Удалить')) { await act(() => api('DELETE', `rules/${b.dataset.rulesDel}`), 'Удалено'); rulesBlock(); }
  });
}
function ruleEdit(r, done) {
  const d = r || { name: '', enabled: true, clientId: '', match: '', minSeverity: '', action: 'service-restart', arg: '', cooldownMin: 30 };
  modal(`<h2>${r ? 'Изменить правило' : 'Новое автодействие'}</h2>
    <label class="f"><span>Название</span><input id="ru-name" value="${esc(d.name)}" placeholder="Перезапуск SQL при падении"></label>
    <div class="grid2">
      <label class="f"><span>Клиент</span><select id="ru-client"><option value="">Все клиенты</option>${(S.st?.clients || []).map(c => `<option value="${esc(c.id)}" ${c.id === d.clientId ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select></label>
      <label class="f"><span>Минимальная важность тревоги</span><select id="ru-sev">${RULE_SEVS.map(([v, t]) => `<option value="${v}" ${v === d.minSeverity ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
    </div>
    <label class="f"><span>Условие: что искать в тревоге (часть ключа или названия, без учёта регистра)</span><input id="ru-match" value="${esc(d.match)}" placeholder="stoppedServices" title="Например: «Служба MSSQLSERVER остановлена», «svc:», «диск заполнится». Тревоги видны в журнале — наведите на тревогу и посмотрите ключ в деталях."></label>
    <div class="grid2">
      <label class="f"><span>Действие</span><select id="ru-action">${RULE_ACTIONS.map(([v, t]) => `<option value="${v}" ${v === d.action ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
      <label class="f" id="ru-arg-wrap"><span>Имя службы</span><input id="ru-arg" value="${esc(d.arg || '')}"></label>
    </div>
    <label class="f"><span>Перезарядка, минут (0 — стандартные 30; не чаще раза за это время)</span><input type="number" id="ru-cd" min="0" max="1440" value="${d.cooldownMin || 30}"></label>
    <p class="small muted">Действие — та же команда, что и кнопки на странице сервера: работает только там, где разрешены удалённые команды; перезагрузка, обновление агента и установка обновлений правилами не выполняются. Клиент в режиме обслуживания тревог не поднимает — правило не сработает.</p>
    <div class="row" style="justify-content:flex-end"><button class="btn" id="ru-cancel">Отмена</button><button class="btn primary" id="ru-save">💾 Сохранить</button></div>`);
  const argWrap = () => {
    const a = $('#ru-action').value;
    const w = $('#ru-arg-wrap');
    w.style.display = ['clean-temp', 'flush-dns', 'refresh', 'sw-scan', 'wu-scan', 'av-update', 'threat-heal'].includes(a) ? 'none' : '';
    w.querySelector('span').textContent = a === 'msg' ? 'Текст сообщения пользователям (до 400 знаков)' : 'Имя службы';
  };
  argWrap();
  $('#ru-action').onchange = argWrap;
  $('#ru-cancel').onclick = closeModal;
  $('#ru-save').onclick = () => act(() => api('POST', 'rules', {
    id: r ? r.id : '', name: $('#ru-name').value, enabled: r ? r.enabled : true, clientId: $('#ru-client').value,
    match: $('#ru-match').value, minSeverity: $('#ru-sev').value, action: $('#ru-action').value,
    arg: $('#ru-arg').value, cooldownMin: +$('#ru-cd').value || 0
  }), 'Сохранено').then(() => { closeModal(); done(); });
  $('#ru-name').focus();
}

// ---------------------------------------------------------------- settings
const SETTINGS = [
  ['Мониторинг', [
    ['defaultInterval', 'Интервал проверки по умолчанию, с', 'number'],
    ['defaultTimeout', 'Таймаут ответа, мс', 'number'],
    ['failThreshold', 'Сбоев подряд до тревоги', 'number'],
  ], 'У отдельного узла можно задать свои интервал, таймаут и число сбоев — в редактировании клиента. Плановые окна обслуживания — там же.'],
  ['Уведомления и звук', [
    ['soundEnabled', 'Звуковой сигнал при сбое', 'bool'],
    ['soundRepeatMin', 'Повторять сигнал, пока сбой не подтверждён, каждые N мин (0 — не повторять)', 'number'],
    ['soundOnWarning', 'Звук для предупреждений', 'bool'],
    ['soundOnRecovery', 'Звук при восстановлении', 'bool'],
    ['notifyWarnings', 'Всплывающие уведомления о предупреждениях', 'bool'],
    ['noNotifyCritical', 'Всплывающие уведомления о критических сбоях (снимите — ничего не будет всплывать; звонок заявки «позвать администратора» приходит всегда)', 'boolinv'],
    ['notifyRecovery', 'Уведомлять о восстановлении', 'bool'],
    ['noInvestAuto', 'Автооткрывать окно расследования при новой сетевой тревоге', 'boolinv'],
    ['webhookUrl', 'Webhook URL — исходящие события тревог (JSON POST; несколько адресов — через запятую или с новой строки)', 'text'],
    ['webhookSecret', 'Webhook секрет — HMAC-SHA256 тела в X-Zentrix-Signature (необязательно)', 'password'],
  ]],
  ['Ideco UTM', [
    ['idecoUrl', 'Адрес Ideco (например https://ideco.local:8443 — веб-интерфейсу соответствует тот же адрес)', 'text'],
    ['idecoUser', 'Логин администратора (учётная запись без 2FA — с двухфакторной API не работает)', 'text'],
    ['idecoPass', 'Пароль администратора', 'password'],
  ], 'Интеграция с Ideco UTM / NGFW Novum: панель проверяет вход по официальному REST API (вход, права, разделы API этой версии из спецификации OpenAPI) и показывает, какие операции автоматизации доступны. Инструкция «чтобы Ideco не блокировал программу» — docs/ideco.md и кнопка «? Как это работает» в «Безопасности». Сертификат Ideco самоподписанный — принимается без проверки.'],
  ['Тихие часы', [
    ['quietEnabled', 'Включить тихие часы (ночью без звука, Telegram — беззвучно)', 'bool'],
    ['quietVipSound', 'VIP-клиенты будят всегда (звук и уведомление со звуком)', 'bool'],
    ['quietFrom', 'Начало', 'time'],
    ['quietTo', 'Окончание', 'time'],
  ], 'Кнопка «⏰ До утра» у тревоги откладывает её до окончания тихих часов.'],
  ['Telegram', [
    ['telegramEnabled', 'Дублировать уведомления в Telegram', 'bool'],
    ['telegramCommands', 'Управление через бота: кнопки «Подтвердить», «Обслуживание 1 ч», команды /status /ack /pause', 'bool'],
    ['telegramToken', 'Токен бота (от @BotFather)', 'password'],
    ['telegramChat', 'Chat ID (ваш или группы; несколько — через запятую). Команды принимаются только из этих чатов', 'text'],
    ['telegramDaily', 'Ежедневная сводка в (ЧЧ:ММ, пусто — не отправлять)', 'time'],
  ]],
  ['Почта (SMTP)', [
    ['mailEnabled', 'Отправка отчётов по почте (кнопка «Отправить по почте» на печатном отчёте «Инвентаризации»)', 'bool'],
    ['mailHost', 'Сервер исходящей почты (SMTP): smtp.yandex.by, smtp.office365.com, smtp.gmail.com…', 'text'],
    ['mailPort', 'Порт: 587 — STARTTLS, 465 — TLS, 25 — без шифрования (0 — 587)', 'number'],
    ['mailUser', 'Имя пользователя (обычно весь адрес)', 'text'],
    ['mailPass', 'Пароль (или «пароль приложения», если включена двухфакторная защита)', 'password'],
    ['mailFrom', 'Адрес отправителя «От» (пусто — имя пользователя)', 'text'],
    ['mailTo', 'Получатели по умолчанию (через запятую). Пусто — адреса из контактов клиента', 'text'],
    ['mailDelistAuto', 'Чёрные списки: письмо о выводе из Spamhaus SBL отправлять провайдеру (abuse, найденный по RDAP) автоматически — сразу при обнаружении, не чаще раза в 7 дней. Выключено — письмо готовится и приходит получателям по умолчанию, провайдеру отправляете вы кнопкой «✉ Письмо о выводе»', 'bool'],
  ], 'Кнопка «Отправить по почте» — на печатном отчёте «Инвентаризации» (кнопка «📄 Отчёт»). Сохраните настройки перед проверкой.'],
  ['SSL-сертификаты и домены', [
    ['certWarnDays', 'Предупреждать, когда до окончания осталось дней (плюс напоминание за 14)', 'number'],
    ['certCritDays', 'Сбой, когда осталось дней', 'number'],
    ['certCheckHours', 'Проверять сертификаты каждые N часов', 'number'],
    ['certLocalOff', 'Не отслеживать SSL-сертификаты локальных серверов: внутренние имена (*.local, *.lan, *.intra, *.internal, *.corp, одиночное имя без точки), приватные IP и сертификаты из хранилищ Windows с такими именами. Существующие тревоги по ним снимутся сами', 'bool'],
  ], 'Какие сайты и домены проверять — в редактировании клиента → «SSL-сертификаты и домены».'],
  ['Учёт времени и акт', [
    ['orgName', 'Организация-исполнитель в шапке акта: ООО «Ромашка-Сервис», CSL.BY…', 'text'],
  ], 'Работы ведутся на вкладке «Учёт времени» карточки клиента; печатный «Акт выполненных работ» — кнопка «🧾 Акт за месяц» там же. Ставка за час — в редактировании клиента.'],
  ['ИБП и принтеры', [
    ['printerLowPct', 'Принтеры: тревога, когда тонера (чернил) осталось N% и меньше (1–50)', 'number'],
  ], 'ИБП и принтеры добавляются как узлы клиента (редактирование клиента → «Узлы»), сводка — «Инвентаризация».'],
  ['Резервные копии, службы, 1С/SQL и прогнозы (данные агентов)', [
    ['backupMaxAgeHours', 'Windows Server Backup / Veeam: копия должна быть не старше, ч', 'number'],
    ['backupTasksOff', 'Проверять задания Планировщика Windows, похожие на бэкапы (скрипты выгрузки 1С, SQL, архивации): ошибка запуска — тревога', 'boolinv'],
    ['ignoredBackups', 'Не отслеживать резервные копии (названия через запятую, * в конце — начало названия; для заданий Планировщика «Задание: » можно не писать). Быстрее — кнопка 🔕 у тревоги или у копии', 'text'],
    ['legitBackups', 'Подтверждённые копии — сработки легитимны для всех клиентов, уведомлений нет (заполняется кнопкой «Подтвердить» на тревоге копии; удалите название, чтобы снова отслеживать)', 'text'],
    ['rphostWarnPct', 'Память 1С: все rphost вместе занимают больше N% ОЗУ (0 — 75%, 100 — не проверять)', 'number'],
    ['rphostProcMB', 'Память 1С: один процесс rphost больше N МБ (0 — не проверять)', 'number'],
    ['eventRulesOff', 'Важные события журнала Windows: неожиданная перезагрузка, синий экран, ошибки диска, падения служб и процессов 1С/SQL, ошибки SQL, удаление теневых копий', 'boolinv'],
    ['sqlBackupDays', 'MS SQL: полная резервная копия не старше, дней (0 — не проверять)', 'number'],
    ['diskForecastDays', 'Предупреждать, если по прогнозу диск заполнится раньше чем через N дней (0 — выкл.)', 'number'],
    ['ispLossPct', 'Интернет у клиента: предупреждать, если за 15 минут не прошло больше N% соединений (агенты 1.0.9+; 0 — 10%, 100 — не проверять)', 'number'],
    ['hvSnapDays', 'Снимки ВМ (Hyper-V и ESXi): предупреждать о снимке/контрольной точке старше N дней (0 — 7 дней, 1000 — не проверять; «требуется консолидация» ESXi — всегда)', 'number'],
    ['swBanned', 'Запрещённые программы на компьютерах всех клиентов (части названий через запятую, например: AnyDesk, TeamViewer, RustDesk; агенты 1.0.48+). Исключения и свои запреты — в редактировании клиента → «📦 Программы»', 'text'],
    ['wuDays', 'Обновления Windows: предупреждать, если обновления ждут установки, а последняя установка была больше N дней назад (агенты 1.0.48+; 0 — 45 дней, 1000 — не проверять)', 'number'],
  ], 'Правила копий для отдельного клиента (папки, срок) — в редактировании клиента → «Резервные копии», или на странице агента — кнопка «✏️ Правила копий» (1.0.200); кнопка 🔕 у тревоги добавляет копию в список «Не отслеживать». Всё отключённое — на странице «Исключения».'],
  ['Подключение агентов', [
    ['agentListen', 'Принимать отчёты агентов', 'bool'],
    ['agentCommands', 'Разрешать удалённые команды на агентах (перезапуск служб, очистка temp, установка агентов по сети, сообщения на экран). Снимите — команды будут запрещены на всех агентах; агент применит при следующем отчёте (нужен агент 1.0.49+). Отдельный компьютер можно переключить в его локальной консоли', 'bool'],
    ['agentPort', 'Порт для агентов', 'number'],
    ['agentTls', 'Шифрование TLS (рекомендуется)', 'bool'],
    ['publicAddress', 'Адрес этого ПК для агентов (белый IP, DNS или IP этого ПК в VPN). Пусто — определить автоматически', 'text'],
    ['agentInterval', 'Интервал отчётов агентов, с', 'number'],
    ['agentOfflineMin', 'Тревога, если агент сервера молчит дольше, мин', 'number'],
    ['pcStaleDays', 'Рабочий компьютер давно не на связи, дней (отметка в «Инвентаризации», без тревоги)', 'number'],
    ['rustdeskMsiUrl', 'RustDesk: ссылка на MSI (пусто — официальный с сайта разработчика) — по ней команда «⬇ Установить RustDesk» на странице агента качает и ставит его молча', 'text'],
    ['rustdeskServer', 'RustDesk: адрес корпоративного сервера (IP или домен, например 26.1.2.3) — установщик агента и команда «⬇ Установить RustDesk» настроят клиентов на ваш сервер (пусто — сервер RustDesk по умолчанию)', 'text'],
    ['rustdeskKey', 'RustDesk: ключ сервера (public key) — подпись подключения к корпоративному серверу', 'text'],
    ['rustdeskPassword', 'RustDesk: постоянный пароль — команда «⬇ Установить RustDesk» установит его на клиенте, подключение будет без подтверждения пользователя (пусто — не менять)', 'password'],
  ], 'Установка агента — страница «Агенты» или карточка клиента → «Агент мониторинга» (там же массовая установка по сети). Логины и пароли локальной консоли главных агентов — меню «🛡 Безопасность» → «🔑 Вход в консоль агентов».'],
  ['Пороги серверов: диски, ЦП, память, службы', [
    ['diskWarnPct', 'Предупреждение: свободно на диске меньше, %', 'number'],
    ['diskCritPct', 'Сбой: свободно на диске меньше, %', 'number'],
    ['cpuWarnPct', 'Предупреждение: загрузка ЦП выше, % (5 отчётов подряд)', 'number'],
    ['memWarnPct', 'Предупреждение: занято ОЗУ больше, %', 'number'],
    ['alertStoppedSvc', 'Предупреждать об остановленных службах с автозапуском', 'bool'],
    ['ignoredServices', 'Игнорируемые службы (через запятую, * — шаблон)', 'text'],
    ['alertCritEvents', 'Предупреждать о новых критических событиях в журнале', 'bool'],
    ['avSigAgeDays', 'Базы антивируса устарели, если не обновлялись N дней (0 — не проверять)', 'number'],
    ['roomTempC', 'Температура в серверной (воздух на входе сервера по данным iDRAC/iLO/ESXi): тревога с N °C, с N+5 — «КРИТИЧНО» (0 — 30 °C, 100 — не проверять порог; рост на 5 °C выше обычного проверяется всегда)', 'number'],
  ], 'Это общие значения для всех серверов. Свои пороги отдельного диска — на странице сервера (⚙ у диска); что проверять на конкретном сервере — там же, «⚙ Что мониторить»; службы клиента — в редактировании клиента. Всё отключённое собрано на странице «Исключения».'],
  ['Резервная копия базы Zentrix CSL', [
    ['dataBackupEnabled', 'Автоматически сохранять копию клиентов, настроек и журнала инцидентов', 'bool'],
    ['dataBackupHours', 'Каждые N часов', 'number'],
    ['dataBackupDir', 'Папка для копий (лучше облачная: OneDrive, Яндекс.Диск, Google Drive). Пусто — папка данных\\backups', 'text'],
    ['dataBackupKeep', 'Хранить последних копий', 'number'],
    ['dataBackupPassword', 'Пароль копий (без пароля копию можно восстановить только под этой учётной записью Windows)', 'password'],
  ]],
  ['Автодиагностика при сбое', [
    ['diagOff', 'Выяснять причину сбоя автоматически: интернет этого ПК, DNS, ping, порты, маршрут (трассировка), агент клиента, другие клиенты того же провайдера', 'boolinv'],
    ['diagTelegramOff', 'Присылать вывод диагностики в Telegram — ответом на сообщение о сбое, без звука', 'boolinv'],
  ]],
  ['Контроль работы Zentrix CSL', [
    ['watchAgents', 'Агенты-сторожа: если этот компьютер перестанет принимать отчёты (выключен, нет интернета, программа зависла), агенты двух клиентов сами напишут в Telegram. Для этого им передаётся токен бота (только по TLS)', 'bool'],
    ['watchAfterMin', 'Сторожа пишут, если сервер не отвечает дольше, мин', 'number'],
    ['downNotifyOff', 'После выключения, сбоя или сна сообщать в Telegram, сколько мониторинг не работал', 'boolinv'],
    ['heartbeatUrl', 'URL внешнего мониторинга (healthchecks.io, Uptime Kuma push…). Если этот ПК выключится или программа зависнет — сервис пришлёт вам уведомление', 'text'],
    ['heartbeatSec', 'Отправлять сигнал каждые N секунд', 'number'],
  ]],
  ['Быстрые действия', [
    ['winboxPath', 'Путь к winbox.exe (кнопка «W» у роутеров MikroTik)', 'text'],
  ]],
  ['Программа', [
    ['autoStart', 'Запускать вместе с Windows', 'bool'],
    ['openInAppWindow', 'Открывать панель в отдельном окне (Edge/Chrome)', 'bool'],
    ['autoUpdate', 'Автоматически устанавливать обновления с GitHub', 'bool'],
    ['updateHours', 'Проверять обновления каждые N часов', 'number'],
    ['guiPort', 'Порт панели (после перезапуска)', 'number'],
    ['guiNetwork', 'Панель доступна с других компьютеров (LAN/VPN, после перезапуска): панель слушает 0.0.0.0 — ссылка «🔗 Ссылка ИИ — другие компьютеры» из трея, «С других компьютеров» из этого блока и открытая по сети панель работают с других машин (расширение ИИ, браузер). После включения откройте порт: «Подключение агентов» → «🛡 Открыть порт в брандмауэре Windows» — правило «Zentrix CSL GUI» добавится вместе с портом агентов', 'bool'],
  ]],
];
// aiExtLinksBlock — готовые ссылки с токеном для настроек расширения
// «Zentrix CSL ИИ» (1.0.198): раньше ссылку давал только значок в трее на
// машине панели, и на рабочем месте её взять было неоткуда. Теперь их можно
// скопировать прямо из панели в браузере — в том числе открытой с другого
// компьютера (ссылка «с других компьютеров» — адрес сети/VPN из состояния).
function aiExtLinksBlock() {
  const local = (S.st?.ai?.localLink || '').trim() || (() => {
    try { const u = new URL(location.href); return u.searchParams.get('t') ? u.origin + '/?t=' + u.searchParams.get('t') : ''; } catch (e) { return ''; }
  })();
  const ext = (S.st?.ai?.extLink || '').trim();
  const row = (label, v, note) => v ? `<div class="row" style="margin-top:6px;align-items:baseline"><span class="small muted" style="min-width:180px">${label}</span><span class="mono small copy" data-copy="${esc(v)}">${esc(v)}</span> <button class="btn sm" data-copy="${esc(v)}">Копировать</button></div>${note ? `<div class="small muted" style="margin:2px 0 0 180px">${note}</div>` : ''}` : '';
  return `<div style="grid-column:1/-1;margin-top:14px;padding-top:10px;border-top:1px solid var(--line,#2a3947)">
    <h3 style="margin:0 0 4px">🔗 Ссылка для расширения «Zentrix CSL ИИ»</h3>
    <div class="small muted">Готовая ссылка с токеном — вставьте её в настройках расширения (chrome://extensions → «Zentrix CSL ИИ» → «Настройки» → «Ссылка панели»). Значок в трее панели даёт те же ссылки.</div>
    ${row('С этого компьютера:', local, 'Работает в браузере этой машины, панель править не нужно (внешний адрес из настроек с неё же часто не открывается — NAT).')}
    ${row('С других компьютеров:', ext, 'Адрес сети/VPN: работает с других машин, если включено «Панель доступна с других компьютеров» (ниже) и открыт порт — после перезапуска. Ссылка «с этого компьютера» на других машинах не откроется.')}
  </div>`;
}

views.settings = {
  async mount() {
    S.editing = true;
    const g = S.gen;
    const s = await api('GET', 'settings');
    if (g !== S.gen) return;
    this.s = s;
    const client = typeof isClientMode === 'function' && isClientMode(), editable = typeof canEditServer !== 'function' || canEditServer();
    this.server = Object.assign({}, s);
    if (client && S.local.sound) Object.assign(s, S.local.sound);
    const sections = SETTINGS.filter(([title]) => client ? editable || LOCAL_SECTIONS.includes(title) : editable)
      .map(([title, fields, hint]) => [title, client ? fields.filter(f => f[0] !== 'guiPort') : fields, hint]);
    const here = title => client && LOCAL_SECTIONS.includes(title) ? ' <span class="badge">этот компьютер</span>' : '';
    setView(`<div class="toolbar"><h1>Настройки${client ? ' <span class="small muted">· сервер ' + esc(S.local.state?.serverName || S.local.server) + '</span>' : ''}</h1><span class="grow"></span>${sections.length ? '<button class="btn primary" id="ss">💾 Сохранить</button>' : ''}</div>
      <div class="card section" id="rm-card"><h2>Сервер и рабочие места</h2><div id="rm-block"></div></div>
      <div class="card section" id="fo-card"><h2>🛟 Резервный сервер</h2><div id="fo-block"></div></div>
      ${editable ? '<div class="card section" id="push-card"><h2>📱 Пуш на телефон</h2><div id="push-block"></div></div>' : ''}
      <div class="card section"><div class="row"><h2 class="grow" style="margin:0">🛡 Безопасность</h2><a class="btn primary" href="#/security">Открыть «Безопасность»</a></div>
        <p class="small muted" style="margin:6px 0 0">Настройки безопасности (аудит создания процессов, поиск вредоносных программ, приманки, аномалии, подбор паролей), журналы серверов и чёрный список для MikroTik — в отдельном пункте меню «Безопасность». QR-код Google Authenticator — пункт «🔐 Google Authenticator (QR-код)» в меню слева.</p></div>
      ${!editable && !client ? '<div class="card section muted">Настройки сервера доступны только рабочим местам с полными правами.</div>' : ''}
      ${sections.map(([title, fields, hint]) => `<div class="card section" id="set-${SETTINGS.findIndex(x => x[0] === title)}"><h2>${title}${here(title)}</h2>${hint ? `<p class="small muted set-hint">ℹ ${esc(hint)}</p>` : ''}<div class="grid2">${fields.map(([k, label, t]) => t === 'bool' || t === 'boolinv'
        ? `<label class="chk"><input type="checkbox" data-s="${k}" ${t === 'boolinv' ? 'data-inv="1"' : ''} ${(t === 'boolinv' ? !s[k] : s[k]) ? 'checked' : ''}> ${label}</label>`
        : `<label class="f"><span>${label}</span><input data-s="${k}" type="${t === 'number' ? 'number' : t === 'password' ? 'password' : t === 'time' ? 'time' : 'text'}" value="${esc(s[k] ?? '')}" ${t === 'password' ? 'autocomplete="new-password"' : ''}></label>`).join('')}</div>
        ${title === 'Уведомления и звук' ? `<div class="row" style="margin-top:12px"><button class="btn sm" data-snd="alarm">▶ Сигнал сбоя</button><button class="btn sm" data-snd="warning">▶ Предупреждение</button><button class="btn sm" data-snd="recovery">▶ Восстановление</button><button class="btn sm" data-snd="call" title="Сигнал новой заявки «Позвать администратора» (вкладка Help me please)">▶ Заявка</button><button class="btn sm" id="t-notify">Проверить уведомление</button><button class="btn sm" id="t-webhook" title="Отправить тестовое событие на Webhook URL (сохраните настройки перед проверкой). Ответ покажет результат по каждому адресу">Проверить webhook</button></div>` : ''}
        ${title === 'Ideco UTM' ? `<div class="row" style="margin-top:12px"><button class="btn sm" id="t-ideco" title="Проверить вход в Ideco: логин/пароль, права администратора и разделы REST API этой версии (сохраните настройки перед проверкой)">Проверить Ideco</button><span class="small muted">Пароль хранится шифрованным. Для работы с API у администратора Ideco должна быть отключена двухфакторная аутентификация.</span></div>` : ''}
        ${title === 'Telegram' ? `<div class="row" style="margin-top:12px"><button class="btn sm" id="t-tg">Отправить тестовое сообщение</button><span class="small muted">Сохраните настройки перед проверкой. Команды бота: /status, /alerts, /ack, /pause клиент 2ч, /resume, /check, /client, /mute. Ответ на сообщение о сбое — комментарий к инциденту.</span></div>` : ''}
        ${title === 'Почта (SMTP)' ? `<div class="row" style="margin-top:12px"><button class="btn sm" id="t-mail">Отправить тестовое письмо</button><span class="small muted">Сохраните настройки перед проверкой. Письмо придёт на адрес из «Получателей по умолчанию».</span></div>` : ''}
        ${title === 'Резервная копия базы Zentrix CSL' ? `<div id="bk-block" style="margin-top:12px"></div>` : ''}
        ${title === 'Контроль работы Zentrix CSL' && !client ? `<div id="wd-block" style="margin-top:12px"></div>` : ''}
        ${title === 'Подключение агентов' && !client ? `<div class="row" style="margin-top:12px"><button class="btn sm" id="fw">🛡 Открыть порт в брандмауэре Windows</button>${s.agentKey ? `<span class="small muted">Общий ключ агентов: <span class="mono copy" data-copy="${esc(s.agentKey)}">${esc(s.agentKey)}</span></span>` : ''}</div>` : ''}
        ${title === 'Программа' && !client ? aiExtLinksBlock() : ''}
      </div>`).join('')}
      ${!client ? `<div class="card section"><h2>🤖 Автодействия по правилам</h2><p class="small muted set-hint">ℹ Тревога совпала с правилом — Zentrix CSL сам выполнит разрешённую команду агенту (перезапустить службу, написать пользователям…). Каждое срабатывание — в журнале и в Telegram; у правила есть «перезарядка», чтобы при флапе команда не уходила каждую минуту. Перечислено в журнале, как обычная команда агенту.</p><div id="rules-block"><div class="muted small">Загрузка…</div></div></div>` : ''}
      <div class="card section"><h2>Данные: перенос и выгрузка</h2><div id="tr-block"></div><div class="row">
        ${isBrowserRemote() ? '' : '<button class="btn" id="od">📁 Открыть папку данных</button>'}
        <span class="grow"></span>${isBrowserRemote() ? '' : `<button class="btn danger" id="quit">Завершить программу${client ? ' на этом компьютере' : ''}</button>`}</div></div>`);
    if ($('#ss')) $('#ss').onclick = () => this.save();
    this.toc();
    watchDirty(() => this.save(), '[data-s]');
    if ($('#bk-block')) backupsBlock();
    if ($('#wd-block')) watchBlock();
    remoteBlock();
    if (typeof failoverBlock === 'function') failoverBlock();
    if (typeof pushBlock === 'function') pushBlock();
    transferBlock();
    rulesBlock();
    const on = (sel, fn) => { const el = $(sel); if (el) el.onclick = fn; };
    $$('[data-snd]').forEach(b => b.onclick = () => api('POST', 'test/sound', { kind: b.dataset.snd }));
    on('#t-notify', () => act(() => api('POST', 'test/notify'), 'Уведомление отправлено'));
    on('#t-ideco', async () => {
      try {
        const r = await api('POST', 'ideco/check', {});
        if (!r.ok) { modal(`<h2>Ideco: ошибка</h2><div class="small" style="margin-top:8px">${esc(r.err || 'неизвестная ошибка')}</div><div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Закрыть</button></div>`); return; }
        const lis = (r.sections || []).map(x => `<div class="mono small">${esc(x)}</div>`).join('');
        modal(`<h2>Ideco: вход выполнен</h2>
          <div class="small" style="margin-top:8px">Администратор: <b>${esc(r.user || '—')}</b>${r.rights?.length ? ' · права: ' + esc(r.rights.join(', ')) : ''}</div>
          ${r.note ? `<div class="small muted" style="margin-top:8px">${esc(r.note)}</div>` : ''}
          ${lis ? `<div style="margin-top:8px;max-height:40vh;overflow:auto;border:1px solid var(--bd);padding:6px">${lis}</div>` : '<div class="small muted" style="margin-top:8px">Спецификация API недоступна (старая версия Ideco) — разделы показать нельзя, но вход и права проверены.</div>'}
          <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-ui="close">Закрыть</button></div>`);
      } catch (e) { toast(e.message, 'err'); }
    });
    on('#t-webhook', async () => {
      try {
        const r = await api('POST', 'test/webhook', {});
        const rows = (r.results || []).map(x => `${x.url} — ${x.ok ? '✅ доставлен' : '❌ ' + (x.err || 'ошибка')}`);
        toast(rows.join(' · ') || 'Нет адресов', r.results?.some(x => !x.ok) ? 'err' : 'ok');
      } catch (e) { toast(e.message, 'err'); }
    });
    on('#t-tg', () => act(() => api('POST', 'test/telegram'), 'Сообщение отправлено в Telegram'));
    on('#t-mail', () => act(() => api('POST', 'test/mail'), 'Письмо отправлено'));
    on('#fw', () => act(() => api('POST', 'firewall'), 'Подтвердите запрос прав администратора'));
    on('#od', () => api('POST', 'opendata'));
    on('#quit', async () => { if (await confirmBox(client ? 'Завершить Zentrix CSL на этом компьютере? Уведомления сюда приходить не будут, мониторинг на сервере продолжится.' : 'Завершить Zentrix CSL? Мониторинг будет остановлен до следующего запуска.', 'Завершить')) api('POST', 'quit'); });
  },
  // toc: the contents on the left and the search over all settings (1.0.43)
  toc() {
    const cards = $$('#view .card.section');
    cards.forEach((c, i) => { if (!c.id) c.id = 'set-x' + i; });
    const box = document.createElement('div');
    box.className = 'set-layout';
    const nav = document.createElement('aside');
    nav.className = 'set-toc';
    nav.innerHTML = `<input class="search" id="set-q" placeholder="Найти настройку…" value="${esc(this.q || '')}">` +
      cards.map(c => `<a href="#" data-to="${c.id}">${esc((c.querySelector('h2') || {}).textContent || '')}</a>`).join('') +
      '<a href="#/security/totp" class="set-exc">🔐 Google Authenticator (QR-код) →</a>' +
      '<a href="#/exceptions" class="set-exc">🔕 Исключения и отключения →</a>';
    const body = document.createElement('div');
    body.className = 'set-body';
    cards[0].parentNode.insertBefore(box, cards[0]);
    cards.forEach(c => body.appendChild(c));
    box.appendChild(nav); box.appendChild(body);
    $$('.set-toc [data-to]').forEach(a => a.onclick = e => { e.preventDefault(); const el = document.getElementById(a.dataset.to); if (el) { el.scrollIntoView({ behavior: 'smooth', block: 'start' }); el.classList.add('flash'); setTimeout(() => el.classList.remove('flash'), 1600); } });
    const q = $('#set-q');
    q.oninput = () => { this.q = q.value; this.filter(); };
    if (this.q) this.filter();
    if (this.focusKey) { const el = $(`[data-s="${CSS.escape(this.focusKey)}"]`); this.focusKey = ''; if (el) { const l = el.closest('label') || el; l.scrollIntoView({ block: 'center' }); l.classList.add('flash'); setTimeout(() => l.classList.remove('flash'), 2600); el.focus(); } }
  },
  filter() {
    const q = (this.q || '').trim().toLowerCase();
    $$('#view .card.section').forEach(c => {
      const title = ((c.querySelector('h2') || {}).textContent || '').toLowerCase();
      const fields = $$('.grid2 > label', c);
      let any = !q || title.includes(q);
      fields.forEach(l => { const hit = !q || title.includes(q) || l.textContent.toLowerCase().includes(q); l.style.display = hit ? '' : 'none'; any = any || hit; });
      if (!fields.length && q && c.textContent.toLowerCase().includes(q)) any = true;
      c.style.display = any ? '' : 'none';
      const a = $(`.set-toc [data-to="${c.id}"]`); if (a) a.style.display = any ? '' : 'none';
    });
  },
  async save() {
    const s = Object.assign({}, this.s);
    $$('[data-s]').forEach(el => { const k = el.dataset.s; s[k] = el.type === 'checkbox' ? (el.dataset.inv ? !el.checked : el.checked) : el.type === 'number' ? parseFloat(el.value) || 0 : el.value.trim(); });
    if (isClientMode()) { // sound and program settings stay on this computer
      const loc = {};
      LOCAL_KEYS.forEach(k => { loc[k] = s[k]; s[k] = this.server[k]; });
      await act(() => apiOrig('POST', 'local/sound', loc));
      S.local.sound = loc;
      if (!canEditServer()) { setDirty(false); toast('Настройки этого компьютера сохранены', 'ok'); return; }
    }
    const r = await act(() => api('POST', 'settings', s), 'Настройки сохранены');
    setDirty(false);
    if (r && r.message) toast(r.message);
    this.s = s;
    if (S.st) S.st.settings = s;
    if ($('#bk-block')) backupsBlock();
    if ($('#wd-block')) watchBlock();
  }
};

// ---------------------------------------------------------------- about
const isDevBuild = v => !v || String(v).startsWith('0.0.0');
async function checkUpdateNow() {
  if (S.updChecking) return;
  S.updChecking = true; views.about.refresh();
  try {
    // в режиме рабочего места проверяем обновления ЭТОГО компьютера
    // (LOCAL_EP перенаправит на local/update/check), не сервера (1.0.63)
    const u = await api('POST', 'update/check');
    const own = isClientMode() ? (S.local?.version || '') : (S.st?.version || '');
    if (u.error) toast('Не удалось проверить обновления: ' + u.error, 'err');
    else if (u.available) toast('Доступна новая версия ' + u.latest + ' — нажмите «Установить»', 'ok');
    else if (isDevBuild(own)) toast('Тестовая сборка: последняя версия на GitHub — ' + u.latest, 'ok');
    else toast('Обновлений нет: установлена последняя версия ' + (own || u.latest), 'ok');
  } catch (e) { toast('Не удалось проверить обновления: ' + e.message, 'err'); }
  S.updChecking = false;
  await poll();
  if (location.hash === '#/about') views.about.refresh();
}
// Developer of Zentrix CSL — data from https://csl.by (contacts page). Every contact is a link:
// tel: (call), mailto: (write), the site, the address on Yandex Maps; ⧉ copies the value.
const DEV = {
  name: 'CSL.BY', group: 'Группа компаний «Компьютерная безопасность»',
  about: 'Системное администрирование и ИТ-аутсорсинг в Минске и по всей Беларуси — более 10 лет. Удалённая помощь сразу после обращения, выезд специалиста на место аварии за 1–2 часа, HelpDesk с реакцией на заявку до 15 минут.',
  phone: '+375 29 337 14 12', tel: '+375293371412', phoneHours: 'пн–пт с 9:00 до 17:00',
  email: 'info@csl.by', emailHours: 'в любое время',
  site: 'https://csl.by', contacts: 'https://csl.by/contacts/',
  address: 'г. Минск, ул. Фабрициуса, 9', map: 'https://yandex.by/maps/?text=' + encodeURIComponent('улица Фабрициуса, 9, Минск'),
  hours: 'Понедельник — пятница с 9:00 до 17:00',
  services: [['Системное администрирование', 'administration/'], ['Заправка картриджей', 'print/'], ['Ремонт оргтехники', 'repair/'], ['Настройка АТС', 'telephony/'],
    ['Ремонт промышленной электроники', 'repair/electronics/'], ['Ремонт майнеров', 'repair/miners/'], ['Видеонаблюдение и СКУД', 'cctv/']],
};
// Шапка и подвал отчётов, которые панель собирает в браузере — то же, что
// partiesHead / reportFoot в internal/admin/letterhead.go (1.0.287): справа
// вверху «Клиент», под ним «Исполнитель» — обслуживающая организация из
// карточки клиента (сервер подставляет её по умолчанию: Настройки или «О
// программе»); внизу — строка о круглосуточном мониторинге и, продолжением,
// разработчик (DEV). clientId пусто — сводный документ. dark — тёмные отчёты.
function provTitle(p) {
  if (!p) return '';
  if (p.legal) return p.name && !p.legal.includes(p.name) ? p.legal + ' (' + p.name + ')' : p.legal;
  return p.name || '';
}
function docParties(clientId, made, dark) {
  const cl = clientId ? (S.st?.clients || []).find(c => c.id === clientId) : null;
  const d = DEV, c1 = dark ? '#3ecf8e' : '#13915f', c2 = dark ? '#9fb0c2' : '#44546a', ct = dark ? '#e6edf3' : '#1d2733';
  const p = (cl && cl.provider && (cl.provider.name || cl.provider.legal)) ? cl.provider : (S.st?.provider?.name || S.st?.provider?.legal) ? S.st.provider
    : { name: d.name, legal: d.group, address: d.address, phone: d.phone, email: d.email, site: d.site.replace(/^https?:\/\//, '') };
  const lbl = t => `<div style="font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;opacity:.8">${esc(t)}</div>`;
  const party = (label, title, lines, accent) => `<div class="nm-party" style="margin-bottom:8px">${lbl(label)}<div style="font-weight:700;font-size:14px;color:${accent ? c1 : ct}">${esc(title)}</div>` +
    lines.filter(Boolean).map(l => `<div>${esc(l)}</div>`).join('') + '</div>';
  let h = `<div class="nm-parties" style="float:right;text-align:right;max-width:46%;font:11.5px/1.45 'Segoe UI',Arial,sans-serif;color:${c2};margin:0 0 10px 24px">`;
  if (cl) {
    const t = cl.legalName && cl.legalName !== cl.name ? cl.legalName : cl.name;
    h += party('Клиент', t, [t !== cl.name ? cl.name : '', cl.address, cl.contract ? 'Договор обслуживания ' + cl.contract : ''], false);
  }
  h += party('Исполнитель — обслуживающая организация', provTitle(p),
    [p.unp ? 'УНП ' + p.unp : '', p.address, [p.phone ? 'тел. ' + p.phone : '', p.email, p.site].filter(Boolean).join(' · '), p.bank], true);
  return h + (made ? `<div style="opacity:.85">${esc(made)}</div>` : '') + '</div>';
}
function docFoot(dark) {
  const d = DEV;
  return `<div class="nm-rfoot" style="clear:both;margin-top:28px;padding-top:8px;border-top:1px solid ${dark ? '#2a3542' : '#d8e0e9'};font:12px/1.5 'Segoe UI',Arial,sans-serif;color:${dark ? '#9fb0c2' : '#44546a'}">` +
    'Информация получена в результате круглосуточного мониторинга программным комплексом <b>Zentrix CSL.</b> ' +
    esc(`${d.group}, ${d.address}, тел. ${d.phone} · ${d.email} · ${d.site.replace(/^https?:\/\//, '')}`) + '</div>';
}
function devCard() {
  const d = DEV, cp = v => `<button class="link dev-cp" data-copy="${esc(v)}" title="Копировать">⧉</button>`;
  return `<div class="card dev" id="dev"><h2>Разработчик</h2>
    <div class="dev-head"><a class="dev-logo" href="${d.site}" target="_blank" rel="noopener" title="Сайт разработчика">${esc(d.name)}</a>
      <div><div class="dev-name"><a href="${d.site}" target="_blank" rel="noopener">${esc(d.name)}</a></div><div class="small muted">${esc(d.group)}</div></div></div>
    <p class="small">${esc(d.about)}</p>
    <div class="dev-grid">
      <div class="dev-it"><a class="dev-c" href="tel:${d.tel}" title="Позвонить"><span class="dev-ic">📞</span><span><b>${esc(d.phone)}</b><small>${esc(d.phoneHours)}</small></span></a>${cp(d.phone)}</div>
      <div class="dev-it"><a class="dev-c" href="mailto:${d.email}?subject=${encodeURIComponent('Zentrix CSL')}" title="Написать письмо"><span class="dev-ic">✉</span><span><b>${esc(d.email)}</b><small>${esc(d.emailHours)}</small></span></a>${cp(d.email)}</div>
      <div class="dev-it"><a class="dev-c" href="${d.site}" target="_blank" rel="noopener" title="Открыть сайт"><span class="dev-ic">🌐</span><span><b>csl.by</b><small>сайт компании</small></span></a>${cp(d.site)}</div>
      <div class="dev-it"><a class="dev-c" href="${d.map}" target="_blank" rel="noopener" title="Открыть на Яндекс.Картах"><span class="dev-ic">📍</span><span><b>${esc(d.address)}</b><small>${esc(d.hours)} · на карте</small></span></a>${cp(d.address)}</div>
    </div>
    <div class="dev-svc"><span class="small muted">Услуги:</span> ${d.services.map(([t, p]) => `<a class="chip" href="${d.site}/services/${p}" target="_blank" rel="noopener">${esc(t)}</a>`).join('')}</div>
    <div class="row" style="margin-top:12px"><a class="btn primary" href="tel:${d.tel}">📞 Позвонить</a><a class="btn" href="mailto:${d.email}?subject=${encodeURIComponent('Zentrix CSL')}">✉ Написать</a><a class="btn" href="${d.contacts}" target="_blank" rel="noopener">Все контакты на сайте</a></div></div>`;
}
views.about = {
  mount() { setView('<div id="live"></div>'); this.refresh(); },
  async refresh() {
    const st = S.st; if (!st) return;
    // на рабочем месте карточка про ЭТОТ компьютер: своё состояние обновления
    // (local/update) и своя версия — st.update и st.version относятся к серверу
    // (раньше «Установлена последняя версия 1.0.62» показывалась на рабочем
    // месте с exe 1.0.61, а «⬆ Установить» обновлял сервер, 1.0.63)
    const ws = isClientMode();
    let u = st.update || {};
    if (ws) { try { u = await api('GET', 'local/update'); } catch (e) { u = { error: e.message }; } }
    // версия этого компьютера: на рабочем месте — её exe (S.local.version из
    // local/info, приходит с машины). st.version — версия СЕРВЕРА и в карточке
    // рабочего места показана только в строке «Сервер: …»
    const ver = ws ? (S.local?.version || '') : st.version;
    setHTML($('#live'), `<div class="toolbar"><h1>О программе</h1></div>
      <div class="card"><div class="row"><img src="/favicon.png" width="56"><div><h2 style="margin:0">Zentrix CSL ${esc(st.version)}</h2>
        ${isClientMode() && S.local?.version && S.local.version !== st.version ? `<div class="small">Программа на этом компьютере (рабочее место): <b>${esc(S.local.version)}</b> · сервер: <b>${esc(st.version)}</b>. Рабочее место обновляется отдельно (автообновление или «⬆ Установить» ниже).</div>` : ''}
        <div class="muted small">Мониторинг серверов и роутеров клиентов · сборка ${esc(st.buildDate || 'dev')} ${st.commit ? '· ' + esc(st.commit.slice(0, 7)) : ''}</div>
        <div class="small">Разработчик: <a href="${DEV.site}" target="_blank" rel="noopener">${esc(DEV.name)}</a> · <a href="tel:${DEV.tel}">${esc(DEV.phone)}</a> · <a href="mailto:${DEV.email}">${esc(DEV.email)}</a> · <a href="https://github.com/${esc(st.repo)}/releases" target="_blank">Релизы на GitHub</a></div></div></div></div>
      ${devCard()}
      <div class="card"><h2>${ws ? 'Обновления — этот компьютер (рабочее место)' : 'Обновления'}</h2>
        ${ws ? `<div class="small muted" style="margin-bottom:6px">Сервер: <b>${esc(st.version)}</b> — он обновляется отдельно, на компьютере сервера.</div>` : ''}
        ${u.available ? `<div class="alert warning" style="border-left-color:var(--info)"><div>⬆</div><div class="grow"><div class="t">Доступна версия ${esc(u.latest)}</div><div class="small">Программа загрузит обновление с GitHub, установит его и перезапустится.</div></div><button class="btn primary" id="u-inst" ${u.installing ? 'disabled' : ''}>${u.installing ? 'Установка…' : 'Установить'}</button></div>`
        : `<p>${isDevBuild(ver) ? 'Это тестовая сборка (не из релиза GitHub) — обновления для неё не устанавливаются.' : u.latest ? `Установлена последняя версия <b>${esc(ver)}</b>.` : 'Проверка ещё не выполнялась.'}</p>`}
        ${u.error ? `<p style="color:var(--err)">${esc(u.error)}</p>` : ''}
        <div class="kv" style="margin-bottom:10px"><div>Установлена</div><div>${esc(ver)}</div><div>Последняя на GitHub</div><div>${u.latest ? `<a href="${esc(u.url || `https://github.com/${st.repo}/releases`)}" target="_blank">${esc(u.latest)}</a>` : '—'}</div></div>
        <div class="row"><button class="btn" id="u-check" ${S.updChecking ? 'disabled' : ''}>${S.updChecking ? '⟳ Проверка…' : 'Проверить сейчас'}</button><span class="small muted">Последняя проверка: ${fmtTime(u.checkedAt)}</span></div>
        <p class="small muted">Новая версия появляется на GitHub после того, как изменения приняты в основную ветку (main): сборка получает следующий номер и публикуется как релиз. Программа проверяет релизы каждые ${esc(st.settings?.updateHours || 6)} ч и по этой кнопке.</p>
        ${u.notes ? `<h3>Что нового в ${esc(u.latest)}</h3><div class="md">${md(u.notes)}</div>` : ''}</div>`);
    $('#u-check').onclick = checkUpdateNow;
    if (location.hash === '#/about/dev') $('#dev').scrollIntoView({ block: 'start' });
    const ui = $('#u-inst'); if (ui) ui.onclick = () => act(() => api('POST', 'update/install'), 'Загрузка обновления этого компьютера…');
  }
};

// ---------------------------------------------------------------- 1.0.3 features: shared helpers
const rid = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join('');
const DAYS = ['', 'Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс'];
const COLORS = ['var(--accent)', 'var(--info)', 'var(--warn)', '#c77dff', '#ff7b9c', '#7bd3ff', '#ffd166', '#9be564'];
function fmtNum(v) {
  const a = Math.abs(v);
  if (a >= 1000) return (v / 1000).toFixed(a >= 10000 ? 0 : 1) + 'k';
  if (a >= 100) return v.toFixed(0);
  if (a >= 10) return v.toFixed(1).replace(/\.0$/, '');
  return v.toFixed(2).replace(/\.?0+$/, '') || '0';
}
function fmtBps(v) {
  if (!v) return '0';
  if (v >= 1e9) return (v / 1e9).toFixed(2) + ' Гбит/с';
  if (v >= 1e6) return (v / 1e6).toFixed(1) + ' Мбит/с';
  return (v / 1e3).toFixed(0) + ' кбит/с';
}
function fmtTick(t, span) {
  const d = new Date(t * 1000);
  if (span <= 2 * 86400) return pad(d.getHours()) + ':' + pad(d.getMinutes());
  return pad(d.getDate()) + '.' + pad(d.getMonth() + 1);
}
const fmtFullTick = t => { const d = new Date(t * 1000); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()); };
// tsChart renders time series: [{name, color, pts:[{t,v,max}]}]
function tsChart(series, opt = {}) {
  const W = opt.w || 720, H = opt.h || 170, pl = 46, pr = 10, pt = 10, pb = 22;
  series = series.filter(s => s.pts && s.pts.length);
  const all = series.flatMap(s => s.pts);
  if (!all.length) return `<div class="muted small chart-empty">Нет данных за период. История копится с момента установки версии 1.0.3.</div>`;
  const t0req = opt.from || Math.min(...all.map(p => p.t)), t1req = opt.to || Math.max(...all.map(p => p.t));
  // Пустую часть оси не рисуем: если данные покрывают меньше 80% запрошенного
  // периода с какой-то стороны, ось подрезается к данным (1.0.51) — когда
  // история копится меньше выбранного периода («Неделя», а данных полтора
  // дня), график остаётся крупным и читаемым, без пустого поля слева.
  let t0 = t0req, t1 = t1req, trimmed = false;
  const dmin = Math.min(...all.map(p => p.t)), dmax = Math.max(...all.map(p => p.t));
  const spanReq = Math.max(1, t1req - t0req);
  if (dmin - t0req > spanReq * 0.2) { t0 = dmin - spanReq * 0.06; trimmed = true; }
  if (t1req - dmax > spanReq * 0.2) { t1 = dmax + spanReq * 0.06; trimmed = true; }
  const span = Math.max(1, t1 - t0);
  let vmax = opt.max ?? Math.max(...all.map(p => p.v)) * 1.12;
  if (!vmax || vmax <= 0) vmax = 1;
  const vmin = opt.min ?? 0;
  const x = t => pl + (t - t0) / span * (W - pl - pr), y = v => pt + (1 - (v - vmin) / (vmax - vmin || 1)) * (H - pt - pb);
  let g = '';
  for (let i = 0; i <= 4; i++) {
    const v = vmin + (vmax - vmin) * i / 4, yy = y(v).toFixed(1);
    g += `<line x1="${pl}" x2="${W - pr}" y1="${yy}" y2="${yy}" class="grid"/><text x="${pl - 6}" y="${(+yy + 4).toFixed(1)}" text-anchor="end">${fmtNum(v)}${opt.unit || ''}</text>`;
  }
  for (let i = 0; i <= 5; i++) {
    const t = t0 + span * i / 5;
    g += `<text x="${x(t).toFixed(1)}" y="${H - 6}" text-anchor="${i === 0 ? 'start' : i === 5 ? 'end' : 'middle'}">${fmtTick(t, span)}</text>`;
  }
  let lines = '';
  series.forEach((s, si) => {
    const color = s.color || COLORS[si % COLORS.length];
    const pts = s.pts.slice().sort((a, b) => a.t - b.t);
    const step = pts.length > 1 ? Math.max(60, (pts[pts.length - 1].t - pts[0].t) / pts.length) : 300;
    let seg = [], segs = [];
    pts.forEach((p, i) => {
      if (i && p.t - pts[i - 1].t > step * 4) { segs.push(seg); seg = []; }
      seg.push(`${x(p.t).toFixed(1)},${y(Math.min(vmax, p.v)).toFixed(1)}`);
    });
    segs.push(seg);
    segs.forEach(sg => {
      if (sg.length === 1) lines += `<circle cx="${sg[0].split(',')[0]}" cy="${sg[0].split(',')[1]}" r="2" fill="${color}"/>`;
      else {
        if (opt.fill !== false && series.length === 1) lines += `<polygon points="${sg[0].split(',')[0]},${y(vmin)} ${sg.join(' ')} ${sg[sg.length - 1].split(',')[0]},${y(vmin)}" fill="${color}" opacity=".12"/>`;
        lines += `<polyline points="${sg.join(' ')}" fill="none" stroke="${color}" stroke-width="1.6"/>`;
      }
    });
  });
  const legend = series.length > 1 || opt.legend ? `<div class="legend">${series.map((s, si) => `<span><i style="background:${s.color || COLORS[si % COLORS.length]}"></i>${esc(s.name)}</span>`).join('')}</div>` : '';
  const note = trimmed ? `<div class="small muted" style="margin:0 0 4px">ℹ Данные за период есть с ${fmtFullTick(dmin)} по ${fmtFullTick(dmax)} — пустая часть оси не рисуется.</div>` : '';
  return `<svg class="tschart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" style="height:${H}px">${g}${lines}</svg>${legend}${note}`;
}
const toPts = (arr, k = 'v', mul = 1) => (arr || []).map(p => ({ t: p.t, v: p[k] * mul }));
function periodChips(cur, attr = 'data-days') {
  return `<div class="chips">${[[1, '24 ч'], [7, 'Неделя'], [30, 'Месяц'], [365, 'Год']].map(([d, t]) => `<span class="chip ${cur === d ? 'active' : ''}" ${attr}="${d}">${t}</span>`).join('')}</div>`;
}

// moreBlock: длинные списки свёрнуты по умолчанию («портянки», 1.0.51):
// первые limit строк на виду, остальные — в раскрывающемся блоке.
// 1.0.158: строки <tr> нельзя прятать в <details> — HTML-парсер выносит
// details из таблицы (foster parenting) и теряет вложенные <tr>: свёртки
// не было, сверху оставалась чужая подпись. Для таблиц метим лишние строки
// .mb-x и добавляем строку-переключатель .mb-t — класс свёртки и подпись
// держит foldPass (общий проход по всем экранам).
function markMBRow(r) {
  return r.replace(/^<tr\b([^>]*)>/i, (m, attrs) => {
    const cm = /\sclass="([^"]*)"/.exec(attrs);
    return cm ? `<tr class="mb-x ${cm[1]}"${attrs.replace(/\sclass="[^"]*"/, '')}>` : `<tr class="mb-x"${attrs}>`;
  });
}
function moreBlock(rows, what, limit = 8) {
  if (rows.length <= limit + 2) return rows.join('');
  if (/^\s*<tr[\s>]/i.test(rows[0])) {
    const cells = Math.max(1, (rows[0].match(/<(td|th)\b/gi) || []).length);
    return rows.slice(0, limit).join('') + rows.slice(limit).map(markMBRow).join('') +
      `<tr class="mb-t"><td colspan="${cells}" data-label="">${esc(what)}: ещё ${rows.length - limit} (всего ${rows.length})</td></tr>`;
  }
  return rows.slice(0, limit).join('') +
    `<details class="more-rows"><summary>${esc(what)}: ещё ${rows.length - limit} (всего ${rows.length})</summary>${rows.slice(limit).join('')}</details>`;
}

// errFold: причина недоступности узла — короткая фраза на виду, полный
// текст (совет, команды) по раскрытию, чтобы строка узла не превращалась
// в портянку (1.0.51).
function errFold(text) {
  const i = text.indexOf('. ');
  const short = i > 20 && i < 120 ? text.slice(0, i + 1) : text.length > 120 ? text.slice(0, 117) + '…' : text;
  if (short === text) return `<div class="small brk" style="color:var(--err)">${esc(text)}</div>`;
  return `<div class="small" style="color:var(--err)">${esc(short)}<details class="more-rows" style="margin:2px 0 0"><summary>причина полностью и что делать</summary><div class="brk" style="color:var(--err)">${esc(text)}</div></details></div>`;
}

// foldPass (1.0.158): любая длинная таблица во всех экранах свёрнута по
// умолчанию — первые FOLD_DFLT строк на виду, остальные раскрываются по
// строке-переключателю («ещё N (всего M)» / «свернуть»). Запускается той
// же очередью, что fitTables (после каждой перерисовки), идемпотентно:
// таблица со строкой .mb-t не трогается, раскрытая (data-more-open)
// остаётся раскрытой — восстановление раскрытия делает снимок до записи
// innerHTML. data-mb="off" — не сворачивать; data-mb="<N>" — свой предел.
const FOLD_DFLT = 10;
function foldPass() {
  const v = document.getElementById('view');
  if (!v) return;
  v.querySelectorAll('table').forEach(t => {
    if (t.dataset.mb === 'off') return;
    const rows = [...t.rows]; // строки этой таблицы, без вложенных
    if (!rows.some(r => r.classList.contains('mb-t'))) {
      const limit = Math.max(1, parseInt(t.dataset.mb, 10) || FOLD_DFLT);
      // шапка (первая строка с <th>) не считается: на виду limit строк данных,
      // как у moreBlock — иначе пределы вызывающих и общий проход расходятся
      const hdr = rows[0] && rows[0].querySelector('th') ? 1 : 0;
      const dataN = rows.length - hdr;
      if (dataN <= limit + 2) return;
      for (let i = hdr + limit; i < rows.length; i++) rows[i].classList.add('mb-x');
      const tr = document.createElement('tr');
      tr.className = 'mb-t';
      const td = document.createElement('td');
      td.colSpan = Math.max(1, rows[0].cells.length);
      td.setAttribute('data-label', ''); // в stack-режиме без подписи колонки
      td.textContent = `ещё ${dataN - limit} (всего ${dataN})`;
      td.dataset.fold = td.textContent;
      tr.appendChild(td);
      const last = rows[rows.length - 1];
      const host = last.parentNode;
      (host && host.nodeName === 'TBODY' ? host : t).appendChild(tr);
    }
    if (t.dataset.moreOpen) t.classList.remove('mb-folded');
    else t.classList.add('mb-folded');
  });
}
// раскрытие/свертка по клику; делегирование — переживает перерисовки
document.addEventListener('click', e => {
  const td = e.target.closest && e.target.closest('tr.mb-t > td');
  if (!td) return;
  const t = td.closest('table'); if (!t) return;
  if (t.classList.contains('mb-folded')) {
    t.classList.remove('mb-folded');
    t.dataset.moreOpen = '1';
    td.textContent = 'свернуть';
  } else {
    t.classList.add('mb-folded');
    delete t.dataset.moreOpen;
    td.textContent = td.dataset.fold || 'ещё';
  }
  saveBoot();
});

// incidents & comments
function commentsHTML(list) {
  return (list || []).map(c => `<div class="comment"><span class="muted small">${fmtTime(c.time)}${c.source === 'telegram' ? ' · Telegram' : ''}</span> ${esc(c.text)}</div>`).join('');
}
function commentBox(incidentId, title, done) {
  modal(`<h2>💬 Комментарий к инциденту</h2><p class="small muted">${esc(title || '')}</p>
    <textarea id="cm-text" placeholder="Что сделано: перезагрузили роутер, звонили провайдеру (заявка №…), заменили диск…" style="min-height:110px"></textarea>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="cm-ok">Сохранить</button></div>`);
  setTimeout(() => $('#cm-text')?.focus(), 30);
  $('#cm-ok').onclick = async () => {
    const text = $('#cm-text').value.trim(); if (!text) return;
    await act(() => api('POST', `incidents/${incidentId}/comment`, { text }), 'Комментарий добавлен');
    closeModal(); if (done) done();
  };
}
// 🔍 «Расследовать»: окно расследования клиента (схема движения трафика,
// быстрые действия над тревогой, разбор Google AI). Кнопка на ЛЮБОЙ тревоге
// или инциденте с клиентом — и угрозы, и сбои расследуются одинаково:
// схема показывает, куда ходил трафик. Заявки «позвать администратора» —
// без кнопки (у них свой поток).
function investBtn(o) {
  if (!o || !o.clientId) return '';
  if (String(o.key || '').startsWith('call:')) return '';
  return `<button class="btn sm" data-invest="${esc(o.clientId)}" data-ialert="${esc(o.id || '')}" title="Откроется окно расследования: схема движения трафика, быстрые действия (взять в работу, скрыть), разбор Google AI">🔍 Расследовать</button>`;
}
// Активная тревога по трафику этого клиента — для панели действий окна.
function trafficAlertOf(cid) {
  return (S.st?.alerts || []).find(a => a.active && a.clientId === cid &&
    (((a.key || '').includes('anomaly:net')) || ((a.key || '').includes('anom:snmp')) ||
     /трафик|сетевая активность/i.test(a.title || ''))) || null;
}
// Панель быстрых действий над тревогой — прямо в окне расследования:
// взять в работу и убрать ложное срабатывание, не выходя из разбора.
// alertId — тревога, по которой открыли окно (кнопка🔍); по клику из
// инцидента ищем тревогу с этим incidentId, иначе — активная тревога
// по трафику клиента.
function trRenderActions(cid, alertId) {
  const box = $('#tr-act');
  if (!box) return;
  let a = null;
  if (alertId) {
    const all = S.st?.alerts || [];
    a = all.find(x => x.id === alertId) || all.find(x => x.incidentId === alertId) || null;
  }
  if (!a) a = trafficAlertOf(cid);
  if (!a) { setHTML(box, '<span class="small muted">Активной тревоги нет.</span>'); return; }
  setHTML(box, `<span class="small">Тревога: <b>${esc(a.title)}</b></span>
    ${a.takenBy ? `<span class="badge taken">🛠 ${esc(a.takenBy)}</span>`
      : `<button class="btn sm" data-tr-take="${esc(a.id)}" title="Отметить, что вы занимаетесь этой проблемой">🛠 Взять в работу</button>`}
    <button class="btn sm" data-tr-mute="${esc(a.id)}" data-mtitle="${esc(a.title)}" data-mclient="${esc(cid)}" title="Ложное срабатывание: убрать эту тревогу и больше не показывать такие уведомления у этого клиента">🚫 Не показывать</button>`);
  const t = box.querySelector('[data-tr-take]');
  if (t) t.onclick = () => act(() => api('POST', 'take', { id: t.dataset.trTake }), 'Отмечено: вы занимаетесь этой проблемой')
    .then(() => poll()).then(() => setTimeout(() => trRenderActions(cid, alertId), 300));
  const m = box.querySelector('[data-tr-mute]');
  if (m) m.onclick = async () => {
    if (!await confirmBox(`Скрыть тревогу «${m.dataset.mtitle}» и больше не показывать такие уведомления у этого клиента? Нажимайте, только если срабатывание ложное.`, 'Не показывать')) return;
    act(() => api('POST', 'mute', { id: m.dataset.trMute, title: m.dataset.mtitle, clientId: m.dataset.mclient }), 'Такие тревоги больше не будут появляться')
      .then(() => poll()).then(() => setTimeout(() => trRenderActions(cid, alertId), 300));
  };
}
// Окно расследования: схема движения + быстрые действия. confirmBox живёт в
// той же модалке и перезаписывает её — после подтверждения/отмены окно
// открывается заново (reopen в bindTraffic).
function investOpen(cid, fresh, alertId) {
  if (!cid) return;
  const cl = (S.st?.clients || []).find(x => x.id === cid);
  const name = cl ? cl.name : 'клиент';
  // какую тревогу расследуем: явно переданную, иначе запомненную этого окна
  const aid = alertId || (trState && trState.cid === cid ? trState.aid : null);
  modal(`<h2>🔍 Расследование трафика</h2>
    <div class="small muted">${esc(name)} — бэкап это или вирусы: схема движения, отметка «✅ Это бэкапи», разбор Google AI.</div>
    <div id="tr-act" class="row" style="margin-top:8px;align-items:center;gap:6px;flex-wrap:wrap"></div>
    <div class="tr-box" style="margin-top:8px"><div class="muted">Загрузка…</div></div>
    <div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn" data-ui="close">Закрыть</button></div>`);
  const mb = $('.modal-box'); if (mb) mb.classList.add('wide'); // схеме нужно место
  trRenderActions(cid, aid);
  const fill = v => { trState = { cid, c: { id: cid, name }, v, aid }; trRender(); if (fresh) trSnapshot(cid, v); };
  if (!fresh && trState && trState.cid === cid) { fill(trState.v); return; }
  api('GET', 'traffic/' + cid).then(fill)
    .catch(e => $$('.tr-box').forEach(b => setHTML(b, `<div style="color:var(--err)">${esc(e.message)}</div>`)));
}
// Снапшот улик (1.0.142): тревоги не персистятся — при открытии окна
// фиксируем, что видно, комментарием в инциденте расследования. Один раз
// на тревогу; текст из свежих данных агента.
const trSnapDone = new Set();
function trSnapshot(cid, v) {
  try {
    if (!v || !(v.procs || []).length) return;
    const all = S.st?.alerts || [];
    const a = (trState && trState.aid ? all.find(x => x.id === trState.aid) : null) || trafficAlertOf(cid);
    if (!a || !a.incidentId || trSnapDone.has(a.id)) return;
    if ((a.comments || []).some(c => String(c.text || '').startsWith('Снапшот расследования'))) {
      trSnapDone.add(a.id);
      return;
    }
    trSnapDone.add(a.id);
    const d = new Date();
    const stamp = d.getDate() + '.' + (d.getMonth() + 1) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    const parts = (v.procs || []).slice(0, 6).map(p => {
      let t = p.name + (p.path ? ' (' + p.path + ')' : '') + ' — ' + (p.conns || 0) + ' соед.';
      const addrs = (p.addrs || []).slice(0, 4).map(x => x.raw).join(', ');
      if (addrs) t += ' → ' + addrs;
      if (p.userDir) t += ' [из пользовательской папки]';
      return t;
    });
    const text = ('Снапшот расследования (' + stamp + '): наружу ' + (v.outMbps || 0) + ' Мбит/с. ' + parts.join('; ')).slice(0, 1800);
    api('POST', 'incidents/' + a.incidentId + '/comment', { text }).catch(() => {});
  } catch (e) { /* снапшот — best effort */ }
}
// Кнопка «🔍 Расследовать» (тревоги и инциденты) — окно сразу, без вкладок.
function investGo(cid, alertId) { investOpen(cid, true, alertId); }
function incidentRow(i, withClient) {
  const d = i.durationSec;
  const tg = alertTarget(i); // the same fields as an alert: clientId, hostId, agentId
  // маппинг инцидента в объект тревоги для alertBtns (1.0.169): кнопки
  // «Беру в работу»/«Подтвердить»/«✅ ОК» работают с ТРЕВОГОЙ инцидента —
  // сервер принимает только её id (alertId из apiIncidents)
  const ab = Object.assign({}, i, {
    id: i.alertId || '', incidentId: i.id, acked: !!i.ackedAt, since: i.start,
    diag: i.diagnosis || null, resolvedAt: i.end || null, takenBy: i.takenBy || '',
  });
  return `<div class="incident ${i.severity} ${i.active ? 'open' : ''}${tg ? ' al-go' : ''}"${tg ? ` data-go="${esc(tg.href)}" title="Открыть: ${esc(tg.label)}"` : ''}>
    <div class="ic">${i.active ? (i.severity === 'critical' ? '🔴' : '🟡') : i.closed === 'silent' ? '⚪' : '✅'}</div>
    <div class="grow"><div class="t">${esc(i.title)}</div><div class="small">${esc(i.message || '')}${aiAnsHTML(ab.id)}</div>
      <div class="small muted">${fmtTime(i.start)} — ${i.active ? 'продолжается' : fmtTime(i.end)} · ${dur(d)}${i.ackedAt ? ' · подтверждено через ' + dur((new Date(i.ackedAt) - new Date(i.start)) / 1000) : ''}${i.closed === 'silent' ? ' · закрыт без уведомления (обслуживание/зависимость)' : ''}${withClient && i.client ? ` · <a href="#/client/${i.clientId}">${esc(i.client)}</a>` : ''}</div>
      ${i.takenBy ? `<div class="small"><span class="badge taken">🛠 ${esc(i.takenBy)}</span></div>` : ''}
      ${i.diagnosis ? `<div class="small diag-inc">🔎 ${esc(i.diagnosis)}</div>` : ''}
      ${commentsHTML(i.comments)}
      <div class="al-btns start">${alertBtns(ab)}</div></div></div>`;
}
// a click on an incident opens its host / server (links and buttons inside work as usual)
document.addEventListener('click', e => {
  const el = e.target.closest && e.target.closest('.incident[data-go]');
  if (!el || e.target.closest('a,button,details,summary,input,textarea,[data-copy]') || getSelection().toString()) return;
  goTo(el.dataset.go);
});
function bindComments(root, done) {
  $$(root + ' [data-comment]').forEach(b => b.onclick = () => commentBox(b.dataset.comment, b.dataset.title, done));
}

// quick actions
function quickActions(h) {
  const b = [];
  const ports = h.tcpPorts || '';
  if (['server', 'pc'].includes(h.kind) || /\b3389\b/.test(ports) || h.rdpPort) b.push(`<button class="btn sm" data-qa="rdp" data-qh="${h.id}" title="Подключиться по RDP (логин и пароль узла подставятся автоматически)">🖥 RDP</button>`);
  if (['router', 'switch', 'nas', 'camera', 'other'].includes(h.kind) || h.webUrl) b.push(`<button class="btn sm" data-qa="web" data-qh="${h.id}" title="Открыть веб-интерфейс">🌐 Веб</button>`);
  if (h.kind === 'router' && S.st?.settings?.winboxPath) b.push(`<button class="btn sm" data-qa="winbox" data-qh="${h.id}" title="Открыть в Winbox">W</button>`);
  return b.join(' ');
}
function bindQuick(root) {
  $$(root + ' [data-qa]').forEach(b => b.onclick = e => { e.stopPropagation(); act(() => api('POST', 'action', { host: b.dataset.qh, action: b.dataset.qa }), b.dataset.qa === 'rdp' ? 'Запуск подключения RDP…' : 'Открываю…'); });
}
// ---------------------------------------------------------------- routers over SSH
const CFG_TYPES = { mikrotik: 'MikroTik (RouterOS)', keenetic: 'Keenetic', cmd: 'Другое — своя команда' };
const tset = t => t && !String(t).startsWith('0001');
function routerBadges(r) {
  if (!r) return '';
  const b = [];
  if (r.error) b.push(`<span class="badge warn" title="${esc(r.error)}">SSH: ошибка</span>`);
  if (r.temp) b.push(`<span class="badge ${r.temp >= r.tempMax ? 'err' : r.temp >= r.tempMax - 10 ? 'warn' : ''}" title="Температура">🌡 ${Math.round(r.temp)}°</span>`);
  if (r.cpu >= 80) b.push(`<span class="badge warn" title="Загрузка процессора">ЦП ${r.cpu}%</span>`);
  if (r.update) b.push(`<span class="badge vpn" title="Установлена ${esc(r.version)}">⬆ ${esc(r.latest)}</span>`);
  if (r.backupError) b.push(`<span class="badge warn" title="${esc(r.backupError)}">копия: ошибка</span>`);
  else if (tset(r.lastBackup)) b.push(`<span class="badge" title="Последняя проверка конфигурации ${fmtTime(r.lastBackup)}${tset(r.lastChange) ? '; последнее изменение ' + fmtTime(r.lastChange) : ''}">💾 ${r.versions}</span>`);
  return b.length ? `<div class="ifs">${b.join(' ')}</div>` : '';
}
function routerKV(i) {
  const kv = (k, v) => v || v === 0 ? `<div>${k}</div><div>${v}</div>` : '';
  const temps = Object.entries(i.temps || {}).map(([k, v]) => `${esc(k.replace(/-?temperature/, '') || 'общая')}: ${Math.round(v)} °C`).join(', ');
  return `<div class="kv">${kv('Модель', esc(i.model || ''))}${kv('Имя', esc(i.identity || ''))}
    ${kv('Версия ПО', i.version ? esc(i.version) + (i.update || (i.latest && i.latest !== i.version && verLess(i.version, i.latest)) ? ` <span class="badge vpn">доступна ${esc(i.latest)}</span>` : i.latest ? ' <span class="muted small">актуальная</span>' : '') : '')}
    ${kv('RouterBOOT', i.firmware ? esc(i.firmware) + (i.fwUpgrade ? ` <span class="badge vpn">можно обновить до ${esc(i.fwUpgrade)}</span>` : '') : '')}
    ${kv('Работает', i.uptimeSec ? dur(i.uptimeSec) : '')}${kv('Процессор', i.cpu >= 0 ? i.cpu + ' %' : '')}${kv('Память', i.mem >= 0 ? i.mem + ' % занято' : '')}
    ${kv('Температура', i.temp ? `<b style="color:${i.temp >= (i.tempMax || 75) ? 'var(--err)' : 'inherit'}">${Math.round(i.temp)} °C</b>${temps && Object.keys(i.temps).length > 1 ? ' <span class="small muted">(' + temps + ')</span>' : ''}` : '')}
    ${kv('Напряжение', i.voltage ? i.voltage + ' В' : '')}</div>`;
}
function verLess(a, b) {
  const pa = (a.match(/\d+/g) || []).map(Number), pb = (b.match(/\d+/g) || []).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const x = pa[i] || 0, y = pb[i] || 0; if (x !== y) return x < y; }
  return false;
}
async function routerPanel(h) {
  const box = $('#hi-router'); if (!box) return;
  let v;
  try { v = await api('GET', 'router/' + h.id); } catch (e) { box.innerHTML = `<h3>Состояние и копии конфигурации</h3><div class="small" style="color:var(--err)">${esc(e.message)}</div>`; return; }
  if (!$('#hi-router')) return;
  const i = v.info || {};
  const vers = v.versions || [];
  const keyErr = /ключ SSH/.test(i.error || '') || /ключ SSH/.test(i.backupError || '');
  box.innerHTML = `<h3>Состояние (SSH)${tset(i.at) ? ` <span class="small muted">· ${fmtTime(i.at)}</span>` : ''}</h3>
    ${i.error ? `<div class="pre" style="color:var(--err)">${esc(i.error)}</div>` : ''}
    ${tset(i.at) && !i.error || i.version ? routerKV(i) : !i.error ? '<div class="small muted">Первое подключение — в течение минуты после сохранения настроек.</div>' : ''}
    <div class="row" style="margin-top:12px"><h3 class="grow" style="margin:0">Копии конфигурации</h3>
      ${keyErr ? '<button class="btn sm danger" id="rt-reset">Сбросить ключ SSH</button>' : ''}<button class="btn sm" id="rt-now">💾 Снять копию сейчас</button></div>
    ${i.backupError ? `<div class="small" style="color:var(--err);margin-top:6px">${esc(i.backupError)}</div>` : ''}
    ${tset(i.lastBackup) ? `<div class="small muted" style="margin-top:4px">Последняя проверка: ${fmtTime(i.lastBackup)} — сохраняются только версии с изменениями, хранится ${vers.length >= 60 ? 'последние 60' : 'вся история'}.</div>` : ''}
    ${vers.length ? `<table style="margin-top:8px"><tr><th>Версия от</th><th>Строк</th><th>Изменения</th><th></th></tr>${vers.map((x, k) => `<tr>
      <td>${fmtTime(x.at)}${k === 0 ? ' <span class="badge ok">текущая</span>' : ''}</td><td>${x.lines}</td>
      <td>${k === vers.length - 1 ? '<span class="muted small">первая копия</span>' : `<span style="color:var(--ok)">+${x.added}</span> <span style="color:var(--err)">−${x.removed}</span>`}</td>
      <td style="white-space:nowrap">${k < vers.length - 1 ? `<button class="btn sm" data-diff="${esc(x.file)}">Что изменилось</button> ` : ''}<a class="btn sm" href="/api/router/${h.id}/file/${encodeURIComponent(x.file)}" download>⬇ Скачать</a></td></tr>`).join('')}</table>`
      : '<div class="small muted" style="margin-top:6px">Копий пока нет.</div>'}
    ${v.hostKey ? `<div class="small muted" style="margin-top:6px">Ключ SSH: <span class="mono">${esc(v.hostKey)}</span></div>` : ''}`;
  $('#rt-now').onclick = () => act(() => api('POST', `router/${h.id}/backup`), 'Подключение к устройству…').then(() => setTimeout(() => routerPanel(h), 4000));
  const rr = $('#rt-reset');
  if (rr) rr.onclick = async () => { if (await confirmBox('Сбросить сохранённый ключ SSH? Делайте это, только если роутер меняли, сбрасывали или переустанавливали ПО: смена ключа без причины может означать перехват соединения.', 'Сбросить')) act(() => api('POST', `router/${h.id}/resetkey`), 'Ключ сброшен').then(() => setTimeout(() => routerPanel(h), 4000)); };
  $$('#hi-router [data-diff]').forEach(b => b.onclick = () => showDiff(h, b.dataset.diff));
}
async function showDiff(h, file) {
  let d;
  try { d = await api('GET', `router/${h.id}/diff?b=${encodeURIComponent(file)}`); } catch (e) { toast(e.message, 'err'); return; }
  const body = (d.hunks || []).map(hk => hk.lines.map(l => `<div class="dl ${l.k === '+' ? 'add' : l.k === '-' ? 'del' : ''}"><span class="ln">${l.a || ''}</span><span class="ln">${l.b || ''}</span><span class="mk">${l.k === ' ' ? '' : l.k === '-' ? '−' : '+'}</span>${esc(l.t)}</div>`).join('')).join('<div class="dl sep">⋯</div>');
  modal(`<h2>${esc(h.name)}: изменения конфигурации</h2>
    <p class="small muted">${d.a ? fmtTime(d.a.at) : '—'} → ${fmtTime(d.b.at)} · <span style="color:var(--ok)">добавлено строк: ${d.added}</span> · <span style="color:var(--err)">удалено: ${d.removed}</span></p>
    <div class="diff">${body || '<div class="muted">Различий нет.</div>'}</div>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="df-back">← Назад</button><button class="btn primary" data-ui="close">Закрыть</button></div>`);
  $('.modal-box').classList.add('wide');
  $('#df-back').onclick = () => hostInfo(S.st.clients.flatMap(c => c.hosts).find(x => x.id === h.id) || h);
}
function zabbixBadge(h) {
  const z = h.status?.zabbix;
  if (!h.zabbix || !z) return '';
  return `<div class="small">${z.ok ? `<a class="badge ok" href="#/agent/${esc(z.agentId)}" title="Данные Zabbix-агента: ЦП, память, диски, службы">Zabbix ✓</a>` : `<span class="badge err" title="${esc(z.error || '')}">Zabbix: нет данных</span>`}</div>`;
}
function zabbixHTML(h) {
  const z = h.status?.zabbix;
  if (!h.zabbix) return '';
  if (!z) return '<h3>Zabbix-агент</h3><div class="muted small">Опрос ещё не выполнялся</div>';
  return `<h3>Zabbix-агент</h3><div class="kv"><div>Состояние</div><div>${z.ok ? '<span class="badge ok">данные поступают</span>' : '<span class="badge err">ошибка</span>'} ${z.version ? esc(z.version) : ''}</div>
    <div>Опрос</div><div>${z.via ? 'агентом ' + esc(z.via) : 'с этого компьютера'}, ${fmtTime(z.at, true)}</div></div>
    ${z.error ? `<div class="pre small" style="color:var(--err)">${esc(z.error)}</div>` : ''}
    ${z.agentId ? `<a class="btn sm" href="#/agent/${esc(z.agentId)}" data-ui="close" style="margin-top:6px">ЦП, память, диски, службы →</a>` : ''}`;
}
function hwBadge(h) {
  const z = h.status?.hw;
  if (!h.hw) return '';
  if (!z) return '<div class="small"><span class="badge" title="Первый опрос RAID ещё не завершён: для узлов «через агента» данные приходят через 1–3 минуты после сохранения">RAID: ожидание</span></div>';
  return `<div class="small">${z.agentId ? `<a class="badge ${z.ok ? HWB[z.state] || 'ok' : 'err'}" href="#/agent/${esc(z.agentId)}" title="${esc(z.ok ? 'RAID, диски, датчики: ' + (HWT[z.state] || 'нет данных') : z.error || '')}">${z.ok ? 'RAID ' + (z.state === 'ok' ? '✓' : z.state === 'critical' ? '✕' : z.state === 'warning' ? '⚠' : '?') : 'RAID: ошибка опроса'}</a>` : `<span class="badge err" title="${esc(z.error || '')}">RAID: нет данных</span>`}</div>`;
}
function hwHTML(h) {
  const z = h.status?.hw;
  if (!h.hw) return '';
  if (!z) return `<h3>Оборудование и RAID</h3><div class="muted small">Опрос ещё не выполнялся. ${h.conn === 'agent' ? 'Узел опрашивает агент клиента (1.0.20+): он получит задание со следующим отчётом, данные появятся через 1–3 минуты.' : 'Первый опрос — в течение минуты после сохранения.'}</div>`;
  return `<h3>Оборудование и RAID</h3><div class="kv"><div>Состояние</div><div>${z.ok ? hwB(z.state || 'unknown', 'данные поступают · ' + (HWT[z.state] || 'нет данных RAID')) : '<span class="badge err">ошибка</span>'} ${esc(z.product || '')}</div>
    <div>Опрос</div><div>${esc(HW_SHORT[z.kind] || z.kind || '')}, ${z.via ? 'агентом ' + esc(z.via) : 'с этого компьютера'}, ${fmtTime(z.at, true)}</div></div>
    ${z.error ? `<div class="pre small" style="color:var(--err)">${esc(z.error)}</div>` : ''}
    ${z.agentId ? `<a class="btn sm" href="#/agent/${esc(z.agentId)}" data-ui="close" style="margin-top:6px">Контроллеры, массивы, диски →</a>` : ''}`;
}
// Журнал нагрузки ВМ и «Сверка с гостями» (vmjournal.go, 1.0.183): графики
// из /api/history по префиксу хоста, пары «хост vs гость» — из vm-journal.
// Один блок для страниц ESXi (hwAgentPage) и Hyper-V (карточка ВМ).
const vmJournal = { id: null, days: 7, vm: '', data: null, pairs: null };
function vmJournalCard(id, kind, diag) {
  if (vmJournal.id !== id) { vmJournal.id = id; vmJournal.data = null; vmJournal.pairs = null; vmJournal.vm = ''; vmJournal.loadingFor = null; vmJournal.pLoadingFor = null; }
  vmJournal.diag = diag || {};
  if (!vmJournal.data && vmJournal.loadingFor !== id) vmJournalFetch(id, kind);
  if (!vmJournal.pairs && vmJournal.pLoadingFor !== id) {
    vmJournal.pLoadingFor = id;
    api('GET', 'agents/' + id + '/vm-journal').then(d => { if (vmJournal.id === id) vmJournal.pairs = d; }).catch(() => {}).finally(() => {
      if (vmJournal.id !== id) return; // ушли на другой хост — ответ не наш
      vmJournal.pLoadingFor = null;
      const el = $('#vm-pairs'); if (el) el.innerHTML = vmPairsBody();
    });
  }
  return `<div class="card"><h2>📈 Журнал нагрузки ВМ</h2><div id="vm-journal" data-kind="${kind}">${vmJournalBody(id, kind)}</div>
    <div class="row" style="margin-top:8px"><button class="btn sm" id="ai-vmj" title="Отправить журнал за выбранный период (чипсы выше: 24 ч / неделя / месяц / год; средние и пики по ВМ, balloon/swap, сверка с гостями) в Google ИИ: узкие места и рекомендации по оптимальной настройке">${S.st?.ai?.answers && S.st.ai.answers['vmj:' + id] ? '🧠 Отчёт ИИ готов' : '🧠 Анализ журнала (ИИ)'}</button><span style="margin-left:8px">${aiVMState('vmj:' + id)}</span></div>
    <h3 style="margin-top:14px">⚖ Сверка с гостями (Windows внутри ВМ)</h3>
    <div class="small muted" style="margin-bottom:6px">Бывает: на хосте процессор, память и диски ВМ в норме, а Windows внутри тормозит. Здесь показания хоста сравниваются с показаниями агента внутри ВМ; balloon/swap — ESXi отбирает память у ВМ; «агент молчит» — гостевая ОС могла зависнуть.</div><div id="vm-pairs">${vmPairsBody()}</div></div>`;
}
function vmJournalFetch(id, kind) {
  vmJournal.loadingFor = id;
  const prefix = kind === 'hw' ? 'hw:' + id + ':vm:' : 'hv:' + id + ':vm:';
  api('GET', `history?prefix=${encodeURIComponent(prefix)}&days=${vmJournal.days}`).then(d => { if (vmJournal.id === id) vmJournal.data = d; }).catch(() => { if (vmJournal.id === id) vmJournal.data = { series: {} }; }).finally(() => {
    if (vmJournal.id !== id) return; // ушли на другой хост — ответ не наш
    vmJournal.loadingFor = null;
    const el = $('#vm-journal'); if (el) el.innerHTML = vmJournalBody(id, kind);
  });
}
// делегирование: выбор ВМ и периода внутри карточки журнала (SPA — вешается один раз)
document.addEventListener('change', e => {
  if (e.target.id !== 'vm-j-vm') return;
  vmJournal.vm = e.target.value;
  const el = $('#vm-journal');
  if (el) el.innerHTML = vmJournalBody(vmJournal.id, el.dataset.kind || 'hw');
});
document.addEventListener('click', e => {
  const c = e.target.closest('#vm-j-period .chip');
  if (!c) return;
  vmJournal.days = +c.dataset.days;
  vmJournal.data = null;
  const el = $('#vm-journal');
  if (el) { el.innerHTML = '<div class="muted small">Загрузка…</div>'; vmJournalFetch(vmJournal.id, el.dataset.kind || 'hw'); }
});
// vmJournalEmptyMsg — почему в журнале пусто (1.0.190): раньше была одна
// фраза «Данных ещё нет», и приходилось гадать. Причины известны панели:
// ошибка опроса гипервизора, старый агент-опылитель, отсутствие ВМ в отчёте.
function vmJournalEmptyMsg(diag) {
  diag = diag || {};
  const li = [];
  if (diag.pollErr) li.push(`опрос гипервизора не проходит: ${diag.pollErr}`);
  if (diag.hvErr) li.push(`Hyper-V сообщает об ошибке: ${diag.hvErr}`);
  if (diag.ver && verLess(diag.ver, '1.0.183')) li.push(`агент-опылитель ${diag.ver} старее 1.0.183 — обновите его (потребление ВМ ещё не собирается)`);
  if (diag.vmCount === 0) li.push('в последнем отчёте нет виртуальных машин');
  if (!li.length) return '<div class="muted small">Данных ещё нет — журнал наполняется с каждым опросом (агенты 1.0.183+). Первая запись появится после ближайшего успешного опроса.</div>';
  return `<div class="small" style="color:var(--warn)">Журнал пуст: ${li.map(x => esc(x)).join('; ')}.</div>`;
}
// vmHostMemHTML — память ВМ на хосте ESXi (1.0.299), как «Занято CPU»:
// занято физической памяти хоста (Consumed), % ОЗУ хоста ВМ, активно (Active).
// sensVal — показание датчика без «кодов состояния» (1.0.301): дискретные
// датчики ESXi старых агентов приходят как «64 error», «4 unspecified»,
// «1 Вт» у наличия блока питания — это не измерение, состояние и так в
// своей колонке. Скважность вентилятора («DutyCycle») — в процентах.
function sensVal(e) {
  const v = String(e.value || '');
  const m = v.match(/^(-?[\d.,]+)\s+(unspecified|unknown|other|error|discrete|none)$/i);
  if (m) return /duty|percent/i.test(e.name || '') ? m[1] + ' %' : '';
  if (/^[01] Вт$/.test(v) && !/output|input|consum|meter|usage|reading|level|draw/i.test(e.name || '')) return '';
  return v;
}
// sensSummary — строка свёрнутого списка датчиков в норме (1.0.301): по
// типам, самая высокая температура и мощность блоков питания сейчас —
// главное видно без раскрытия 50+ строк.
function sensSummary(ok, all) {
  const KIND = { temperature: 'температура', fan: 'вентиляторы', power: 'питание', voltage: 'напряжение', memory: 'память', cpu: 'процессор', battery: 'батареи' };
  const by = {};
  ok.forEach(e => { const k = KIND[e.kind] || 'прочие'; by[k] = (by[k] || 0) + 1; });
  const num = e => parseFloat(String(e.value || '').replace(',', '.'));
  const temps = all.filter(e => e.kind === 'temperature' && /°C$/.test(e.value || '')).map(num).filter(x => !isNaN(x));
  const watts = all.filter(e => /Вт$/.test(e.value || '') && /output|consum|meter|usage|input/i.test(e.name || '')).map(num).filter(x => !isNaN(x));
  const outW = all.filter(e => /Вт$/.test(e.value || '') && /output/i.test(e.name || '')).map(num).filter(x => !isNaN(x));
  const w = outW.length ? outW.reduce((s, x) => s + x, 0) : watts.length ? Math.max(...watts) : 0;
  return `в норме: ${ok.length} · ${Object.entries(by).map(([k, n]) => k + ' ' + n).join(', ')}${temps.length ? ` · макс. ${Math.max(...temps)} °C` : ''}${w ? ` · питание сейчас ${Math.round(w)} Вт` : ''} <span class="al-fold-x">показать ▾</span>`;
}
// vmAddrHTML — строка под именем ВМ ESXi (1.0.303): хост / IP гостя.
// Хост — у vCenter с несколькими хостами; IP — по VMware Tools или у
// агента внутри ВМ (vmIps с сервера).
function vmAddrHTML(v, ip) {
  ip = v.guestIp || ip || '';
  if (!v.host && !ip) return '';
  return `<div class="small muted">${v.host ? `<span title="Хост ESXi, на котором работает ВМ">${esc(v.host)}</span>` : ''}${v.host && ip ? ' / ' : ''}${ip ? `<span class="copy mono" data-copy="${esc(ip)}" title="IP гостевой ОС — нажмите, чтобы скопировать">${esc(ip)}</span>` : ''}</div>`;
}
function vmHostMemHTML(v, x, rich) {
  if (!v.hostMemMB) return '—';
  const ram = v.hostRamMB || ((x.vms || []).every(o => !o.host || o.host === v.host) ? x.memoryMB : 0);
  const p = ram ? v.hostMemMB * 100 / ram : 0;
  const gbs = (v.hostMemMB / 1024).toFixed(1) + ' ГБ';
  const pct = p ? (p < 10 ? p.toFixed(1) : Math.round(p)) + '% ОЗУ хоста' : '';
  const act = v.guestMemMB ? 'активно ' + (v.guestMemMB / 1024).toFixed(1) + ' ГБ' : '';
  if (!rich) return [gbs, pct, act].filter(Boolean).join(' · ');
  return `<b>${gbs}</b>${p ? bar(p, 50, 75) : ''}<div class="muted">${[pct, act].filter(Boolean).join(' · ')}</div>`;
}
function vmJournalBody(id, kind) {
  const d = vmJournal.data;
  if (!d) return '<div class="muted small">Загрузка…</div>';
  const s = d.series || {}, all = Object.keys(s);
  const vms = [...new Set(all.map(x => x.slice((kind === 'hw' ? 'hw:' + id + ':vm:' : 'hv:' + id + ':vm:').length).replace(/:(cpu|mem|balloon|swap)$/, '')))].sort((a, b) => a.localeCompare(b, 'ru'));
  if (!vms.length) return vmJournalEmptyMsg(vmJournal.diag);
  if (!vmJournal.vm || !vms.includes(vmJournal.vm)) vmJournal.vm = vms[0];
  const k = (kind === 'hw' ? 'hw:' + id + ':vm:' : 'hv:' + id + ':vm:') + vmJournal.vm;
  const sel = `<select id="vm-j-vm" style="max-width:240px">${vms.map(v => `<option ${v === vmJournal.vm ? 'selected' : ''}>${esc(v)}</option>`).join('')}</select> <span id="vm-j-period">${periodChips(vmJournal.days)}</span>`;
  const g = key => toPts(s[k + ':' + key] || []);
  const pk = toPts(s[k + ':cpu'] || [], 'max');
  let charts = `<h3>ЦП, %</h3>${tsChart([{ name: 'ЦП (сред.)', pts: g('cpu') }, { name: 'ЦП (пик)', pts: pk, color: 'rgba(46,232,165,.35)' }], { max: 100, unit: '%', from: d.from, to: d.to, legend: true })}`;
  if (kind === 'hw' && s[k + ':mem']) charts += `<h3>Память на хосте, ГБ</h3>${tsChart([{ name: 'ОЗУ (сред.)', pts: g('mem') }, { name: 'ОЗУ (пик)', pts: toPts(s[k + ':mem'] || [], 'max'), color: 'rgba(46,232,165,.35)' }], { unit: ' ГБ', from: d.from, to: d.to, legend: true })}`;
  if (kind === 'hw' && (s[k + ':balloon'] || s[k + ':swap'])) charts += `<h3>Давление памяти ESXi, МБ</h3>${tsChart([{ name: 'Balloon', pts: g('balloon'), color: 'var(--warn)' }, { name: 'Swap хоста', pts: g('swap'), color: 'var(--err)' }], { unit: ' МБ', from: d.from, to: d.to, legend: true })}`;
  if (kind === 'hv' && s[k + ':mem']) charts += `<h3>Назначено ОЗУ, ГБ</h3>${tsChart([{ name: 'ОЗУ', pts: g('mem') }], { unit: ' ГБ', from: d.from, to: d.to })}`;
  return `<div class="row" style="margin-bottom:8px">${sel}</div>${charts}`;
}
function vmPairsBody() {
  const d = vmJournal.pairs;
  if (!d) return '<div class="muted small">Загрузка…</div>';
  const rows = (d.pairs || []).map(p => {
    const v = guestVerdictsJS(p);
    const warn = v.some(x => /молчит|balloon|swap|мало vCPU|давление|свободно|мало памяти/.test(x));
    return `<tr><td><b>${esc(p.name)}</b>${p.agentId ? ` <a class="badge info" href="#/agent/${esc(p.agentId)}" title="Страница агента внутри ВМ">агент</a>` : ''}</td>
      <td class="small">${p.hostCpu != null ? pct(p.hostCpu) : '—'}</td><td class="small">${p.guestCpu != null ? pct(p.guestCpu) : '—'}</td><td class="small nowrap" title="${p.hostMemMB ? esc('ВМ на хосте: ' + (p.hostMemMB / 1024).toFixed(1) + ' ГБ' + (p.memMB ? ' из ' + (p.memMB / 1024).toFixed(1) + ' ГБ назначенных' : '')) : ''}">${p.hostMem ? pct(p.hostMem) + ` <span class="muted">· ${(p.hostMemMB / 1024).toFixed(1)} ГБ</span>` : '—'}</td><td class="small">${p.guestMem != null ? pct(p.guestMem) : '—'}</td>
      <td class="small">${v.length ? `<span class="${warn ? 'badge err' : 'badge'}" title="${esc(v.join('\n'))}">${esc(v[0].slice(0, 46))}${v[0].length > 46 ? '…' : ''}${v.length > 1 ? ` +${v.length - 1}` : ''}</span>` : '<span class="muted">—</span>'}</td></tr>`;
  }).join('');
  return `${(d.pairs || []).length ? `<table><tr><th>ВМ</th><th>ЦП хоста</th><th>ЦП внутри</th><th title="ESXi — сколько памяти хоста ВМ занимает сейчас; Hyper-V — сколько выделено ВМ (% ОЗУ хоста)">ОЗУ хоста</th><th>ОЗУ внутри</th><th>Расхождения</th></tr>${rows}</table>` : '<div class="muted small">Нет работающих ВМ или данных.</div>'}`;
}
function guestVerdictsJS(p) {
  const out = [];
  if (p.silentMin > 0) out.push(`агент молчит ${p.silentMin} мин — Windows внутри могла зависнуть`);
  if (p.balloonMB > 0) out.push(`balloon ${p.balloonMB} МБ — хост отбирает память ВМ`);
  if (p.swapMB > 0) out.push(`swap ${p.swapMB} МБ — выгрузка в файл хоста`);
  if (p.hostCpu > 0 && p.hostCpu < 50 && p.guestCpu > 80) out.push(`хост спокоен (${Math.round(p.hostCpu)}%), а внутри ВМ ЦП ${Math.round(p.guestCpu)}% — мало vCPU или переподписка`);
  if (p.memStatus && p.memStatus !== 'OK') out.push('давление динамической памяти: ' + p.memStatus);
  if (p.guestMem > 90 && !p.balloonMB && !p.swapMB && (!p.memStatus || p.memStatus === 'OK') && p.memMB > 0) out.push(`хост память не отбирает, а внутри ВМ занято ${Math.floor(p.guestMem)}% ОЗУ — ВМ назначено мало памяти (${(p.memMB / 1024).toFixed(1)} ГБ)`);
  if (p.guestDisk > 0 && p.guestDisk < 10) out.push(`внутри ВМ свободно ${Math.round(p.guestDisk)}% диска`);
  return out;
}
// aiEsxiAsk / aiEsxiModal — «🧠 Анализ ESXi (ИИ)» (aiesxi.go): отправка
// полной картины хоста в Google через канал расширения и открытие готового
// отчёта модальным окном («Пересобрать» — force, старый ответ стирается).
// aiVMAsk обобщает на Hyper-V (ai-hv, ref «hv:<id>»).
function aiVMState(ref) {
  const ai = S.st?.ai, ans = ai?.answers && ai.answers[ref], st = ai?.states && ai.states[ref];
  if (ans) return '<span class="small muted">💡 отчёт готов — нажмите кнопку</span>';
  if (st === 'ready') return '<span class="small muted">⏳ в очереди — расширение Zentrix CSL ИИ откроет Chrome</span>';
  if (st === 'sent') return '<span class="small muted">⏳ ждём ответ Google (вкладку не закрывайте)</span>';
  if (st === 'failed') return '<span class="small" style="color:var(--err)">❌ ответ не пришёл (Google отказал или вкладка закрылась, автоповтор не помог) — нажмите кнопку ещё раз</span>';
  return '';
}
function aiVMAsk(id, kind, force) {
  const ep = kind === 'hv' ? 'ai-hv' : 'ai-esxi';
  api('POST', 'agents/' + id + '/' + ep, force ? { force: true } : {})
    .then(() => toast(force ? 'Хост отправлен на пересбор — отчёт появится в этой кнопке' : 'Полная картина хоста отправлена в Google ИИ (режим ИИ) — отчёт появится в этой кнопке'))
    .catch(e => toast(e.message, 'err'));
}
function aiVMModal(a, kind, ans) {
  const title = kind === 'hv' ? '🧠 Анализ Hyper-V' : kind === 'vmj' ? '🧠 Анализ журнала' : '🧠 Анализ ESXi';
  // легенда — расшифровка обезличенных номеров («ВМ 1 = …»): в Google не
  // отправлялась, хранится только в панели (ainames.go, 1.0.251)
  const ref = (kind === 'hv' ? 'hv:' : kind === 'vmj' ? 'vmj:' : 'esxi:') + a.id;
  const leg = S.st?.ai?.legends && S.st.ai.legends[ref];
  modal(`<h2>${title} — ${esc(a.hostname || a.id)}</h2><div style="margin-top:10px;white-space:pre-wrap">${esc(ans)}</div>
    ${leg ? `<div class="small muted" style="margin-top:8px" title="Названия не отправляются в Google — промпт уходит с номерами («ВМ 1», «Хранилище 2»), расшифровка хранится только в панели">Расшифровка номеров: ${esc(leg)}</div>` : ''}
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" id="ai-vm-re">Пересобрать</button><button class="btn" data-ui="close">Закрыть</button></div>`);
  $('#ai-vm-re').onclick = () => { if (kind === 'vmj') aiVMJournalAsk(a.id, true); else aiVMAsk(a.id, kind, true); };
}
const aiEsxiAsk = (id, force) => aiVMAsk(id, 'esxi', force);
function aiEsxiModal(a, ans) { aiVMModal(a, 'esxi', ans); }
// «🧠 Анализ журнала (ИИ)» — журнал за выбранный период (чипсы карточки)
// и выбранная ВМ уходит в Google (ref «vmj:<id>», vmjournal.go).
function aiVMJournalAsk(id, force) {
  api('POST', 'agents/' + id + '/ai-journal', { days: vmJournal.days, vm: vmJournal.vm || '', force: !!force })
    .then(() => toast('Журнал за выбранный период отправлен в Google ИИ (режим ИИ) — отчёт появится в этой кнопке'))
    .catch(e => toast(e.message, 'err'));
}
// the page of a hardware record (Source "hardware", hardware.go)
function hwAgentPage(d, cl, sm) {
  const a = d.agent, r = a.report || {}, x = r.hardware || {}, s = S.st?.settings || {};
  // агент-опылитель и его версия — из списков (у записи страницы их нет)
  const lst = (S.st?.agents || []).find(y => y.id === a.id) || {};
  const poller = (S.st?.agents || []).find(y => y.id === lst.parent) || null;
  const pver = poller && poller.version ? poller.version : (r.agentVersion || '');
  const kv = (k, v) => v ? `<div>${k}</div><div>${esc(v)}</div>` : '';
  const size = b => !b ? '—' : b >= 1e12 ? (b / 1e12).toFixed(2) + ' ТБ' : (b / 1e9).toFixed(0) + ' ГБ';
  const bad = l => (l || []).filter(e => e.status === 'critical' || e.status === 'warning').length;
  const ctl = x.controllers || [], vols = x.volumes || [], disks = x.disks || [], sens = x.sensors || [], vms = x.vms || [];
  const fc = Object.fromEntries((a.forecasts || []).map(f => [f.mount, f]));
  const sensBad = sens.filter(e => e.status === 'critical' || e.status === 'warning'), sensOk = sens.filter(e => !sensBad.includes(e));
  // обычные обороты вентилятора (hwtrend.go, 1.0.273): медиана за 7 дней
  const fanUsual = e => { const f = e.kind === 'fan' && sensVal(e) && d.fans && d.fans[e.name]; if (!f) return '';
    const off = f.ratio <= 0.7 || f.ratio >= 1.3; return ` <span class="small ${off ? 'warnc' : 'muted'}" title="Обычные обороты — медиана за 7 дней">обычно ${Math.round(f.base)}${off ? ` (${f.ratio > 1 ? '+' : ''}${Math.round((f.ratio - 1) * 100)}%)` : ''}</span>`; };
  const sensRow = e => `<tr><td>${esc(e.name)}</td><td class="small muted">${esc({ temperature: 'температура', fan: 'вентилятор', power: 'питание', voltage: 'напряжение', memory: 'память', cpu: 'процессор' }[e.kind] || e.kind || '')}</td><td>${esc(sensVal(e))}${fanUsual(e)}</td><td>${hwB(e.status)}</td></tr>`;
  const dayMs = 864e5, vmAgents = d.vmAgents || {}, vmIps = d.vmIps || {};
  const cats = d.checksOff || [];
  // процессоры ESXi и их распределение на ВМ (1.0.178): физический запас,
  // потребление хоста сейчас, выданные vCPU; порог переподписки ×2 — как у Hyper-V
  const ghz = m => m ? (m / 1000).toFixed(m >= 10000 ? 1 : 2) + ' ГГц' : '';
  const vmsOn = vms.filter(v => v.power === 'poweredOn');
  const vcpuAll = vms.reduce((s, v) => s + (v.vcpu || 0), 0), vcpuUp = vmsOn.reduce((s, v) => s + (v.vcpu || 0), 0);
  const cpuCard = !x.cpuCores ? '' : `<div class="kv" style="margin-top:8px">
    <div>Процессоры</div><div>${x.cpuSockets > 1 ? x.cpuSockets + ' × ' : ''}${esc(x.cpuModel || '')}${x.cpuMhz ? ' @ ' + (x.cpuMhz / 1000).toFixed(2) + ' ГГц' : ''}<div class="small muted">${x.cpuCores} ядер / ${x.cpuThreads || x.cpuCores} потоков${x.cpuReserveMhz ? ' — запас ' + ghz(x.cpuReserveMhz) : ''}</div></div>
    ${x.cpuUsageMhz ? `<div>Занято сейчас</div><div><b>${ghz(x.cpuUsageMhz)}</b>${x.cpuReserveMhz ? ' — ' + Math.round(x.cpuUsageMhz * 100 / x.cpuReserveMhz) + '% запаса' : ''}</div>` : ''}
    ${vms.length ? `<div>Выдано на ВМ</div><div><b>${vcpuAll} vCPU</b> на ${vms.length} ВМ, у работающих — ${vcpuUp} vCPU${x.cpuThreads ? `, ×${(vcpuAll / x.cpuThreads).toFixed(2)} на поток` : ''}${x.cpuThreads && vcpuUp > x.cpuThreads * 2 ? ' <span class="badge warn" title="Работающим ВМ назначено vCPU больше, чем ×2 физических потоков — при пиковых нагрузках возможны задержки">большая переподписка</span>' : ''}</div>` : ''}
  </div>`;
  // память хоста(-ов) и выданная на ВМ (1.0.212); переподписка — как у CPU
  const vmemAll = vms.reduce((s, v) => s + (v.memMB || 0), 0);
  const gbM = mb => (mb / 1024).toFixed(mb >= 10240 ? 0 : 1) + ' ГБ';
  const memCard = !x.memoryMB ? (x.source === 'esxi' && x.cpuCores ? `<div class="small muted" style="margin-top:8px">Память хостов не получена — vSphere не отдал memorySize (см. заметку в карточке «Сервер»). Нажмите «⭯ Обновить данные»; агент узла-опылителя нужен 1.0.212+.</div>` : '') : `<div class="kv" style="margin-top:8px">
    <div>Память</div><div><b>${gbM(x.memoryMB)}</b>${x.memoryUsageMB ? ' — занято сейчас ' + gbM(x.memoryUsageMB) + ' (' + Math.round(x.memoryUsageMB * 100 / x.memoryMB) + '%)' : ''}</div>
    ${vmemAll ? `<div>Выдано на ВМ</div><div><b>${gbM(vmemAll)}</b> на ${vms.length} ВМ — ${Math.round(vmemAll * 100 / x.memoryMB)}% установленной${vmemAll > x.memoryMB ? ' <span class="badge warn" title="ВМ выделено памяти больше, чем установлено: работает за счёт прозрачного переиспользования страниц (TPS), сжатия и подкачки">переподписка</span>' : ''}</div>` : ''}
  </div>`;
  // физические сетевые карты хостов (1.0.212): vmnic, MAC, линк и скорость
  const nics = x.nics || [], multiNic = nics.some(n => n.host);
  const nicCard = nics.length ? `<table style="margin-top:10px"><tr><th>Сетевые карты</th>${multiNic ? '<th>Хост</th>' : ''}<th>MAC</th><th>Состояние</th></tr>${nics.map(n => `<tr><td class="mono">${esc(n.device)}</td>${multiNic ? `<td class="small">${esc(n.host || '')}</td>` : ''}<td class="mono small">${esc(n.mac || '—')}</td><td>${n.speed ? `<span class="badge ok" title="Линк поднят">подключена</span> <span class="small muted">${n.speed >= 1000 ? (n.speed / 1000).toFixed(n.speed % 1000 ? 1 : 0) + ' Гбит/с' : n.speed + ' Мбит/с'}</span>` : '<span class="badge err">нет линка</span>'}</td></tr>`).join('')}</table>` : '';
  // «🧠 Анализ ESXi (ИИ)» (1.0.179): полная картина хоста уходит в Google
  // через канал расширения (ai-esxi, aipanel.go), ответ — по ref esxi:<id>;
  // готовый открывается кнопкой, «Пересобрать» шлёт заново (force).
  const aiRef = 'esxi:' + a.id;
  const aiAns = S.st?.ai?.answers && S.st.ai.answers[aiRef];
  const aiStText = (() => { const st = S.st?.ai?.states && S.st.ai.states[aiRef];
    if (aiAns) return '<span class="small muted">💡 отчёт готов — нажмите кнопку</span>';
    if (st === 'ready') return '<span class="small muted">⏳ в очереди — расширение Zentrix CSL ИИ откроет Chrome</span>';
    if (st === 'sent') return '<span class="small muted">⏳ ждём ответ Google (вкладку не закрывайте)</span>';
    if (st === 'failed') return '<span class="small" style="color:var(--err)">❌ ответ не пришёл — нажмите кнопку ещё раз</span>';
    return ''; })();
  const aiCard = x.source !== 'esxi' || (!x.cpuCores && !vms.length) ? '' : `<div class="row" style="margin-top:10px"><button class="btn sm" id="ai-esxi" title="Отправить полную картину хоста (процессоры, vCPU, хранилища, снимки, сверка с гостями) в Google ИИ: оценка распределения, узкие места, рекомендации по реконфигурации">${aiAns ? '🧠 Отчёт ИИ готов' : '🧠 Анализ ESXi (ИИ)'}</button>${aiStText ? `<span style="margin-left:8px">${aiStText}</span>` : ''}</div>`;
  return `
    <div class="toolbar"><a href="${cl ? '#/client/' + cl.id : '#/agents'}" class="btn sm" data-back title="Назад — на страницу, с которой вы пришли">←</a><a href="${cl ? '#/client/' + cl.id : '#/'}" class="btn sm" title="${cl ? 'Домой: карточка клиента «' + esc(cl.name) + '»' : 'Домой: Обзор'}">⌂</a><h1>${stateDot(sm.online ? 'up' : 'down')} ${esc(a.hostname)}</h1>
      ${cl ? `<a href="#/client/${cl.id}" class="badge">${esc(cl.name)}</a>` : ''}
      <span class="badge info" title="${esc(HW_KINDS[x.source] || '')}">Оборудование · ${esc(HW_SHORT[x.source] || x.source || '')}</span>
      ${pver ? `<span class="badge info" title="Версия агента-опылителя, который опрашивает это устройство">v${esc(pver)}</span>` : ''}
      ${poller ? `<button class="btn sm" data-upd="${esc(poller.id)}" title="Обновить агента-опылителя (сейчас v${esc(pver || '?')}) до последней версии: скачает релиз с GitHub, заменит себя и перезапустит службу">⬆ Обновить</button>` : ''}
      <button class="btn sm" id="hw-poll" title="Опросить устройство сейчас, не дожидаясь планового опроса — список ВМ, хранилища, снимки и железо перечитаются заново. Интервал планового опроса — в редакторе узла, поле «Опрос раз в, мин» (по умолчанию 5)">⭯ Опросить сейчас</button>
      <button class="btn sm" id="hw-report" title="Составить и выгрузить отчёт по узлу (HTML-файл, можно открыть в браузере и распечатать в PDF): сервер, процессор и память, виртуальные машины, хранилища, RAID и диски, датчики, активные тревоги — снимок на момент последнего опроса">⬇ Отчёт</button>
      <span class="grow"></span><span class="muted small">Данные: ${fmtTime(a.lastSeen, true)} (${ago(a.lastSeen)}) · ${esc(a.remoteAddr)}</span>
      ${(d.hwNext && !isZeroT(d.hwNext)) || d.hwBusy ? `<span class="muted small" title="Время следующего ПЛАНОВОГО опроса узла — интервал задаётся в редакторе узла, поле «Опрос раз в, мин» (по умолчанию 5). Кнопка «⭯ Опросить сейчас» опрашивает немедленно, не дожидаясь расписания">· Опрос: ${d.hwBusy ? 'идёт сейчас' : 'через ' + dur(Math.round((new Date(d.hwNext) - Date.now()) / 1000))}</span>` : ''}
      <button class="btn sm" id="ag-watch" title="Отключить группы тревог для этого сервера">⚙ Что мониторить${cats.length ? ` <span class="badge">${cats.length} откл.</span>` : ''}</button></div>
    ${a.pollErr ? `<div class="alert warning"><div>⚠</div><div><div class="t">Последний опрос не удался</div><div class="small">${esc(a.pollErr)} ${aiBtn(aiHwText(a.pollErr, [x.host, x.serial, a.hostname, a.remoteAddr]))}${/сертификат/.test(a.pollErr) ? ' <button class="btn sm" id="hw-resetpin" style="margin-left:6px">Сбросить сертификат</button>' : ''}</div></div></div>` : ''}
    ${(d.hwNotes || (x.notes || []).map(t => ({ text: t }))).map(n => `<div class="alert warning hw-note"><div>ℹ</div><div class="small grow">${esc(n.text)} ${aiBtn(aiHwText(n.text, [x.host, x.serial, a.hostname, a.remoteAddr]))}</div>${n.sig && canMute() ? `<div class="al-btns"><button class="btn sm" data-hwnote-ok="${esc(n.text)}" title="Больше не показывать эту заметку — на всех хостах всех клиентов (подсказка, а не тревога: сломанный диск или массив по-прежнему поднимут тревогу). Вернуть — «Скрытые заметки»">✓ OK, больше не показывать</button></div>` : ''}</div>`).join('')}
    ${d.hwNotesHidden ? `<div class="small muted" style="margin:-2px 0 8px"><a href="#" data-hwnotes-list>ℹ скрытые заметки оборудования: ${d.hwNotesHidden}</a></div>` : ''}
    ${alertsHTML(d.alerts || [])}
    <div class="tiles">
      <div class="tile ${HWB[sm.hwState] === 'err' ? 'err' : ''}"><b>${esc((sm.hwText || 'RAID: нет данных').replace(/^RAID: /, ''))}</b><span>состояние RAID</span></div>
      <div class="tile"><b>${vols.length}${bad(vols) ? ` <small class="errc" style="font-size:15px">· проблем ${bad(vols)}</small>` : ''}</b><span>логических дисков (массивов)</span></div>
      <div class="tile"><b>${disks.length}${bad(disks) ? ` <small class="errc" style="font-size:15px">· проблем ${bad(disks)}</small>` : ''}</b><span>физических дисков</span></div>
      <div class="tile"><b class="${sensBad.length ? 'warnc' : ''}">${sens.length ? (sensBad.length || '✓') : '—'}</b><span>${sens.length ? `датчиков с проблемами из ${sens.length}` : 'датчики не переданы'}</span></div>
    </div>
    <div class="detail eq" style="margin-top:14px">
      <div>
        <div class="card"><h2>Сервер</h2><div class="kv">${kv('Источник', HW_KINDS[x.source])}${kv('Система', x.product)}${kv('Имя хоста', x.host)}${kv('Производитель', x.vendor)}${hwBoardRows(x, 'muted')}${kv('Общее состояние', x.overall ? HWT[x.overall] : '')}
          ${kv('Адрес', a.remoteAddr)}${kv('Опрос', a.via ? 'агентом Zentrix CSL «' + a.via + '»' : 'с этого компьютера')}${kv('Сертификат', a.hwPin ? a.hwPin.slice(0, 24) + '…' : '')}</div>
          ${cpuCard}
          ${memCard}
          ${nicCard}
          ${aiCard}
          ${(x.licenses || []).length ? `<div class="small" style="margin-top:8px"><b>Лицензии:</b> ${(x.licenses || []).map(l => `<span class="badge ${l.eval ? 'warn' : 'ok'}" title="${esc(l.key || '')}">${esc(l.name || 'ключ')}${l.eval && l.expires && !isZeroT(l.expires) ? ' · до ' + new Date(l.expires).toLocaleDateString('ru-RU') : ''}</span>`).join(' ')}</div>` : ''}
          ${a.hwPin && !/сертификат/.test(a.pollErr || '') ? '<button class="btn sm" id="hw-resetpin" style="margin-top:8px" title="Если сертификат устройства обновили или устройство заменили">Сбросить сертификат</button>' : ''}
          <div class="small muted" style="margin-top:8px">Узел и логин настраиваются в карточке клиента (узел «${esc(a.hostname.replace(/ \(.*\)$/, ''))}», галочка «Оборудование и RAID»). Чтобы убрать сервер из списка, снимите эту галочку.</div></div>
        ${roomCardHTML(d.room)}
        <div class="card"><h2>Датчики</h2>${sens.length ? `<table>${sensBad.map(sensRow).join('')}</table>${sensOk.length ? `<details><summary class="small muted" title="Показать все датчики в норме">${sensSummary(sensOk, sens)}</summary><table>${sensOk.map(sensRow).join('')}</table></details>` : ''}` : '<div class="muted small">Нет данных</div>'}</div>
      </div>
      <div>
        <div class="card"><h2>RAID-контроллеры</h2>${ctl.length ? `<table><tr><th>Контроллер</th><th>Прошивка</th><th>Состояние</th><th>Батарея кэша</th></tr>${ctl.map(c => `<tr><td><b>${esc(c.name)}</b>${c.model && !c.name.includes(c.model) ? `<div class="small muted">${esc(c.model)}</div>` : ''}</td><td class="small">${esc(c.firmware || '—')}</td><td>${hwB(c.status, c.state && c.state !== 'Enabled' ? c.state : '')}${raidTasksHTML(c)}</td><td>${c.battery || c.batteryStatus ? hwB(c.batteryStatus || 'unknown') + `<div class="small muted">${esc(c.battery || '')}</div>` + batteryDetailsHTML(c) : '<span class="muted">—</span>'}</td></tr>`).join('')}</table>` : '<div class="muted small">Нет данных</div>'}</div>
        ${selCardHTML(x)}
        ${(x.dimms || []).length ? `<div class="card"><h2>Модули памяти</h2>${hwDimmsHTML(x, true)}</div>` : ''}
        <div class="card"><h2>Логические диски (массивы)</h2>${vols.length ? `<table><tr><th>Массив</th><th>Уровень</th><th>Размер</th><th>Состояние</th></tr>${vols.map(v => `<tr><td><b>${esc(v.name)}</b></td><td>${esc(v.raid || '—')}</td><td>${size(v.size)}</td><td>${hwB(v.status, v.state && v.state !== 'Enabled' ? v.state : '')}</td></tr>`).join('')}</table>` : '<div class="muted small">Нет данных</div>'}</div>
        <div class="card"><h2>Физические диски</h2>${disks.length ? `<table><tr><th>Диск</th><th>Тип</th><th>Размер</th><th>Состояние</th><th>Темп.</th><th>Ресурс</th></tr>${disks.map(k => `<tr><td><b>${esc(k.name)}</b><div class="small muted">${esc([k.model, k.serial].filter(Boolean).join(' · '))}</div></td><td>${esc(k.media || '—')}</td><td>${size(k.size)}</td><td>${hwB(k.status, k.state && k.state !== 'Enabled' ? k.state : '')}${k.predicted ? ' <span class="badge warn" title="Диск сам предсказывает отказ">прогноз отказа</span>' : ''}${diskTrendHTML(a, k.serial || k.id)}${smartCounters(k)}</td><td>${k.tempC ? k.tempC + ' °C' : '—'}</td><td class="${k.lifeLeft >= 0 && k.lifeLeft <= 10 ? 'warnc' : ''}">${k.lifeLeft >= 0 ? k.lifeLeft + '%' : '—'}</td></tr>`).join('')}</table>` : '<div class="muted small">Нет данных</div>'}</div>
        ${(r.disks || []).length ? `<div class="card"><h2>Хранилища VMware</h2><table><tr><th>Хранилище</th><th>Тип</th><th style="width:40%">Заполнение</th><th>Свободно</th></tr>
          ${r.disks.map(dk => `<tr><td><b>${esc(dk.label || dk.mount)}</b>${diskRuleBtn(a, dk)}</td><td>${esc(dk.fs || '')}</td><td>${diskBar(a, dk, s)}</td><td>${gb(dk.free)} из ${gb(dk.total)} <b>(${dk.freePct.toFixed(1)}%)</b>${fc[dk.mount] && fc[dk.mount].days >= 0 ? `<div class="small ${fc[dk.mount].days < (s.diskForecastDays || 14) ? 'errc' : 'muted'}">заполнится через ≈ ${fc[dk.mount].days < 1 ? 'сутки' : Math.round(fc[dk.mount].days) + ' дн.'}</div>` : ''}</td></tr>`).join('')}</table>
          ${(x.datastores || []).filter(z => !z.ok).map(z => `<div class="small errc">Хранилище «${esc(z.name)}» недоступно</div>`).join('')}</div>` : ''}
      </div>
    </div>
    <!-- ВМ и журнал — на всю ширину (1.0.300): в половине колонки таблица ломалась в 3–4 строки -->
  ${vms.length ? `<div class="card"><h2>Виртуальные машины</h2><table><tr><th>ВМ</th><th>Питание</th><th>vCPU</th><th>Занято CPU</th><th>RAM</th><th title="Сколько физической памяти хоста ВМ занимает сейчас (Consumed) и % ОЗУ её хоста; «активно» — с чем ВМ реально работает (Active)">Занято ОЗУ на хосте</th><th>Снимки</th><th>Снимок</th></tr>${vms.map(v => { const age = v.snapshot && !isZeroT(v.snapshot) ? (Date.now() - new Date(v.snapshot)) / dayMs : -1; const ss = v.snaps || []; const oldest = ss.length ? Math.min(...ss.map(s => new Date(s.created))) : 0; const od = oldest ? Math.floor((Date.now() - oldest) / dayMs) : -1; return `<tr><td>${vmAgents[v.name] ? `<a href="#/agent/${esc(vmAgents[v.name])}"><b>${esc(v.name)}</b></a> <span class="badge info" title="В этой ВМ работает агент Zentrix CSL">агент</span>` : `<b>${esc(v.name)}</b>`}${v.consolidate ? ' <span class="badge err" title="Удаление снимка не слилось в основной диск — диск ВМ тормозит, при нехватке места ВМ остановится. Snapshots → Consolidate disks">⚠ консолидация</span>' : ''}${vmAddrHTML(v, vmIps[v.name])}</td><td>${v.power === 'poweredOn' ? '<span class="badge ok">включена</span>' : v.power === 'suspended' ? '<span class="badge warn">приостановлена</span>' : '<span class="badge">выключена</span>'}</td><td class="small">${v.vcpu || '—'}</td><td class="small">${v.cpuMhz ? ghz(v.cpuMhz) : '—'}</td><td class="small">${v.memMB ? (v.memMB / 1024).toFixed(1) + ' ГБ' : '—'}</td><td class="small">${vmHostMemHTML(v, x, true)}</td><td class="small">${ss.length ? `<span class="${od > 7 ? 'badge warn' : ''}" title="${esc(ss.map(s => s.name + ' — ' + new Date(s.created).toLocaleDateString('ru-RU')).join('\n'))}">${ss.length} · старейший ${od} дн.</span>` : '<span class="muted">—</span>'}</td><td class="small ${age > 7 ? 'warnc' : ''}">${age >= 0 ? fmtTime(v.snapshot) + ` (${Math.floor(age)} дн.)` : '—'}</td></tr>`; }).join('')}</table>${x.cpuCores ? `<div class="small muted" style="margin-top:6px">vCPU и «Занято CPU» — назначенные процессоры и потребление по данным ESXi (агенты 1.0.178+). «Занято ОЗУ на хосте» — физическая память хоста, которую ВМ занимает сейчас, и её доля в ОЗУ хоста (агенты 1.0.299+). Сумма vCPU работающих ВМ выше ×2 физических потоков — «большая переподписка». Снимки поимённо — подсказка при наведении; «⚠ консолидация» — зависшие снимки, выполните Consolidate disks.</div>` : ''}</div>` : ''}
    ${x.source === 'esxi' ? vmJournalCard(a.id, 'hw', { pollErr: a.pollErr, ver: (a.report || {}).agentVersion, vmCount: vms.length }) : ''}`;
}
// hwReportDownload / hwReportHTML — «⬇ Отчёт» на странице узла оборудования
// (запрос владельца, 1.0.251): составить и выгрузить самодостаточный
// HTML-файл — снимок узла на момент последнего опроса (сервер, CPU/память,
// ВМ, хранилища, RAID, диски, датчики, активные тревоги). Файл открывается
// в браузере и печатается в PDF; ничего никуда не отправляется.
function hwReportDownload(a, cl, d, r, sm) {
  const html = hwReportHTML(a, cl, d, r, sm);
  const blob = new Blob(['\ufeff', html], { type: 'text/html;charset=utf-8' });
  const u = URL.createObjectURL(blob);
  const dl = document.createElement('a');
  dl.href = u;
  dl.download = 'otchet-' + String(a.hostname || a.id).replace(/[^\wа-яА-Я.-]+/g, '_') + '-' + new Date().toISOString().slice(0, 10) + '.html';
  document.body.appendChild(dl);
  dl.click();
  dl.remove();
  setTimeout(() => URL.revokeObjectURL(u), 5000);
  toast('Отчёт составлен и выгружен — откройте файл в браузере (печать → PDF, если нужен PDF)', 'ok');
}
function hwReportHTML(a, cl, d, r, sm) {
  const x = r.hardware || {};
  const dayMs = 864e5;
  const ghz = m => m ? (m / 1000).toFixed(m >= 10000 ? 1 : 2) + ' ГГц' : '—';
  const size = b => !b ? '—' : b >= 1e12 ? (b / 1e12).toFixed(2) + ' ТБ' : (b / 1e9).toFixed(0) + ' ГБ';
  const mb = v => v ? (v / 1024).toFixed(v >= 10240 ? 0 : 1) + ' ГБ' : '—';
  const tbl = (head, rows) => rows.length ? `<table><tr>${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr>${rows.map(rw => `<tr>${rw.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</table>` : '';
  const sev = s => s === 'critical' ? 'crit' : s === 'warning' ? 'warn' : 'ok';
  const pw = p => p === 'poweredOn' ? '<span class="ok">включена</span>' : p === 'suspended' ? '<span class="warn">приостановлена</span>' : '<span class="mut">выключена</span>';
  const vms = x.vms || [], vols = x.volumes || [], disks = x.disks || [], ctl = x.controllers || [], nics = x.nics || [], sens = x.sensors || [];
  const vcpuAll = vms.reduce((s, v) => s + (v.vcpu || 0), 0);
  const alerts = (d.alerts || []).filter(al => al.active);
  alerts.sort((a1, a2) => (a1.severity === 'critical' ? 0 : 1) - (a2.severity === 'critical' ? 0 : 1));
  const hws = (S.st?.agents || []).find(y => y.id === a.id) || {};
  const poller = (S.st?.agents || []).find(y => y.id === hws.parent) || null;
  const pver = poller && poller.version ? poller.version : (r.agentVersion || '');
  const cpuLine = x.cpuCores ? `${x.cpuSockets > 1 ? x.cpuSockets + ' × ' : ''}${esc(x.cpuModel || '')} — ${x.cpuCores} ядер/${x.cpuThreads || x.cpuCores} потоков${x.cpuMhz ? ' @ ' + ghz(x.cpuMhz) : ''}${x.cpuReserveMhz ? `, суммарный запас ${ghz(x.cpuReserveMhz)}` : ''}` : '';
  const now = new Date();
  return `<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Отчёт: ${esc(a.hostname || a.id)}</title><style>
body{font:14px/1.45 Segoe UI,Arial,sans-serif;color:#111;margin:24px;max-width:1000px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:22px 0 8px;border-bottom:2px solid #ddd;padding-bottom:4px}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #ccc;padding:5px 8px;text-align:left;vertical-align:top}th{background:#f2f4f7}
.kv{display:grid;grid-template-columns:220px 1fr;gap:3px 12px;margin:8px 0}.kv div:nth-child(odd){color:#555}
.mut{color:#777}.ok{color:#0a7d32;font-weight:600}.warn{color:#a05a00;font-weight:600}.crit{color:#c62828;font-weight:600}
.hd{color:#555;font-size:13px;margin-bottom:14px}.ft{color:#777;font-size:12px;margin-top:26px;border-top:1px solid #ddd;padding-top:8px}
.note{background:#fff7e0;border:1px solid #e6d38a;border-radius:6px;padding:8px 12px;margin:10px 0}
@media print{body{margin:10mm}}
</style></head><body>
${docParties((cl && cl.id) || a.clientId, '', false)}
<h1>Отчёт по узлу: ${esc(a.hostname || a.id)}</h1>
<div class="hd">${cl ? esc(cl.name) + ' · ' : ''}${esc(HW_KINDS[x.source] || 'Оборудование')}${pver ? ' · агент-опылитель v' + esc(pver) : ''} · данные на ${esc(fmtTime(a.lastSeen, true))} (${esc(ago(a.lastSeen))}) · отчёт составлен ${esc(now.toLocaleString('ru-RU'))}</div>
${a.pollErr ? `<div class="note"><b>⚠ Последний опрос не удался:</b> ${esc(a.pollErr)} — таблицы ниже показывают данные последнего успешного опроса.</div>` : ''}
<h2>Сервер</h2>
<div class="kv">
<div>Система</div><div>${esc(x.product || '—')}</div>
<div>Имя хоста</div><div>${esc(x.host || '—')}</div>
${x.vendor ? `<div>Производитель</div><div>${esc(x.vendor)}</div>` : ''}
${hwBoardRows(x, 'mut')}
${x.overall ? `<div>Общее состояние</div><div>${esc(HWT[x.overall] || x.overall)}</div>` : ''}
${cpuLine ? `<div>Процессор</div><div>${cpuLine}</div>` : ''}
${x.cpuUsageMhz ? `<div>Потребление сейчас</div><div>${ghz(x.cpuUsageMhz)}${x.cpuReserveMhz ? ' (' + Math.round(x.cpuUsageMhz * 100 / x.cpuReserveMhz) + '% запаса)' : ''}${vms.length ? ` · выдано ${vcpuAll} vCPU на ${vms.length} ВМ${x.cpuThreads ? `, переподписка ×${(vcpuAll / x.cpuThreads).toFixed(2)} на поток` : ''}` : ''}</div>` : ''}
${x.memoryMB ? `<div>Память</div><div>${mb(x.memoryMB)}${x.memoryUsageMB ? ', занято ' + mb(x.memoryUsageMB) + ' (' + Math.round(x.memoryUsageMB * 100 / x.memoryMB) + '%)' : ''}</div>` : ''}
<div>Опрос</div><div>${a.via ? 'агентом «' + esc(a.via) + '»' : 'с компьютера панели'} · адрес узла ${esc(a.remoteAddr || '—')}</div>
</div>
${nics.length ? '<h2>Сетевые карты</h2>' + tbl(['Карта', 'MAC', 'Состояние'], nics.map(n => [`<span class="mono">${esc(n.device)}</span>`, `<span class="mono">${esc(n.mac || '—')}</span>`, n.speed ? `<span class="ok">подключена</span>, ${n.speed >= 1000 ? (n.speed / 1000).toFixed(n.speed % 1000 ? 1 : 0) + ' Гбит/с' : n.speed + ' Мбит/с'}` : '<span class="crit">нет линка</span>'])) : ''}
${(x.dimms || []).length ? '<h2>Модули памяти</h2>' + hwDimmsHTML(x, false) : ''}
${vms.length ? `<h2>Виртуальные машины (${vms.length})</h2>` + tbl(['ВМ', 'Питание', 'vCPU', 'Занято CPU', 'RAM', 'Занято ОЗУ на хосте', 'Снимки', 'Снимок'], vms.map(v => { const ss = v.snaps || []; const oldest = ss.length ? Math.min(...ss.map(s => new Date(s.created))) : 0; const od = oldest ? Math.floor((Date.now() - oldest) / dayMs) : -1; return [esc(v.name) + (v.consolidate ? ' <span class="crit">⚠ требуется консолидация снимков</span>' : '') + ((v.host || (d.vmIps || {})[v.name] || v.guestIp) ? `<div class="mut">${esc([v.host, v.guestIp || (d.vmIps || {})[v.name]].filter(Boolean).join(' / '))}</div>` : ''), pw(v.power), v.vcpu || '—', v.cpuMhz ? ghz(v.cpuMhz) : '—', v.memMB ? mb(v.memMB) : '—', vmHostMemHTML(v, x, false), ss.length ? `${ss.length} · старейший ${od} дн.` : '—', v.snapshot && !isZeroT(v.snapshot) ? esc(fmtTime(v.snapshot)) : '—']; })) : ''}
${(r.disks || []).length ? `<h2>Хранилища</h2>` + tbl(['Хранилище', 'Тип', 'Свободно', 'Заполнение'], (r.disks || []).map(dk => [esc(dk.label || dk.mount), esc(dk.fs || ''), `${gb(dk.free)} из ${gb(dk.total)}`, `${dk.freePct.toFixed(1)}%`])) : ''}
${(x.datastores || []).filter(z => !z.ok).map(z => `<div class="note">Хранилище «${esc(z.name)}» недоступно</div>`).join('')}
${ctl.length ? '<h2>RAID-контроллеры</h2>' + tbl(['Контроллер', 'Прошивка и состояние', 'Батарея кэша'], ctl.map(c => [esc(c.name) + (c.model && !c.name.includes(c.model) ? ` <span class="mut">${esc(c.model)}</span>` : ''), esc(c.firmware || '—') + ' · ' + esc(HWT[c.status] || c.status || '—'), c.battery ? esc(c.battery) + ' · ' + esc(HWT[c.batteryStatus] || c.batteryStatus || '') : '—'])) : ''}
${vols.length ? '<h2>Логические диски (массивы)</h2>' + tbl(['Массив', 'Уровень', 'Размер', 'Состояние'], vols.map(v => [esc(v.name), esc(v.raid || '—'), size(v.size), esc(HWT[v.status] || v.status || '—')])) : ''}
${disks.length ? '<h2>Физические диски</h2>' + tbl(['Диск', 'Тип', 'Размер', 'Состояние', 'Темп.', 'Ресурс'], disks.map(k => [esc(k.name) + ([k.model, k.serial].filter(Boolean).length ? `<div class="mut">${esc([k.model, k.serial].filter(Boolean).join(' · '))}</div>` : ''), esc(k.media || '—'), size(k.size), esc(HWT[k.status] || k.status || '—') + (k.predicted ? ' <span class="warn">прогноз отказа</span>' : ''), k.tempC ? k.tempC + ' °C' : '—', k.lifeLeft >= 0 ? k.lifeLeft + '%' : '—'])) : ''}
${sens.length ? '<h2>Датчики</h2>' + tbl(['Датчик', 'Тип', 'Значение', 'Состояние'], sens.map(e => [esc(e.name), esc({ temperature: 'температура', fan: 'вентилятор', power: 'питание', voltage: 'напряжение', memory: 'память', cpu: 'процессор' }[e.kind] || e.kind || ''), esc(sensVal(e)), `<span class="${sev(e.status)}">${esc(HWT[e.status] || e.status || '')}</span>`])) : ''}
${alerts.length ? `<h2>Активные тревоги (${alerts.length})</h2>` + tbl(['Важность', 'Тревога', 'Подробнее'], alerts.map(al => [`<span class="${sev(al.severity)}">${al.severity === 'critical' ? 'критическая' : 'предупреждение'}</span>`, esc(al.title || ''), esc([al.msg, fmtTime(al.since)].filter(Boolean).join(' · '))])) : '<h2>Активные тревоги</h2><div class="mut">Нет.</div>'}
<div class="ft">Отчёт составлен панелью Zentrix CSL — снимок состояния узла на момент последнего опроса (${esc(fmtTime(a.lastSeen, true))}). Данные опрашивает ${poller ? 'агент «' + esc(poller.hostname || poller.id) + '»' : 'панель'}; файл отчёта никуда не отправляется.</div>
${docFoot(false)}
</body></html>`;
}
function snmpHTML(sn) {
  if (!sn) return '';
  const ifs = (sn.ifs || []).filter(i => i.watched || (i.up && (i.inBps || i.outBps)) || !i.up).slice(0, 8);
  const storage = (sn.storage || []).filter(x => x.usedPct >= 80).slice(0, 3);
  const hasMetrics = !!(sn.sysName || sn.uptimeSec || sn.cpuPercent || sn.memTotalBytes || sn.temperatureC || ifs.length || storage.length);
  if (sn.error && !hasMetrics) return `<div class="small" style="color:var(--warn)">SNMP: ${esc(sn.error)}</div>`;
  return `<div class="small muted">SNMP${sn.sysName ? ' · ' + esc(sn.sysName) : ''}${sn.uptimeSec ? ' · работает ' + dur(sn.uptimeSec) : ''}${sn.cpuPercent ? ' · CPU ' + sn.cpuPercent + '%' : ''}${sn.memTotalBytes ? ' · RAM ' + Math.round(sn.memUsedBytes * 100 / sn.memTotalBytes) + '%' : ''}${sn.temperatureC ? ' · ' + sn.temperatureC + ' °C' : ''}${sn.reboots ? ` · <span style="color:var(--warn)">перезагрузок: ${sn.reboots}</span>` : ''}${sn.error ? ` · <span style="color:var(--warn)">${esc(sn.error)}</span>` : ''}</div>
    ${storage.length ? `<div class="small muted">${storage.map(x => esc(x.description) + ': ' + Math.round(x.usedPct) + '%').join(' · ')}</div>` : ''}
    ${ifs.length ? `<div class="ifs">${ifs.map(i => `<span class="badge ${i.up ? (i.watched ? 'ok' : '') : 'err'}" title="${esc(i.alias || '')}">${i.up ? '▲' : '▼'} ${esc(i.name)}${i.alias ? ' (' + esc(i.alias) + ')' : ''}${i.up ? ` ↓${fmtBps(i.inBps)} ↑${fmtBps(i.outBps)}` : ' нет линка'}${i.inErrors || i.outErrors ? ` · err ${i.inErrors || 0}/${i.outErrors || 0}` : ''}</span>`).join(' ')}</div>` : ''}`;
}
function expiryCard(list) {
  if (!list || !list.length) return '';
  const row = e => {
    const cls = e.error ? 'warn' : e.daysLeft < 0 ? 'err' : e.daysLeft <= (S.st?.settings?.certCritDays || 7) ? 'err' : e.daysLeft <= (S.st?.settings?.certWarnDays || 30) ? 'warn' : 'ok';
    const state = !e.expires || e.expires.startsWith('0001') ? (e.error ? esc(e.error) : 'проверка…') : e.daysLeft < 0 ? 'ИСТЁК ' + fmtTime(e.expires) : `до ${new Date(e.expires).toLocaleDateString('ru-RU')} · осталось ${e.daysLeft} дн.`;
    return `<tr><td>${e.kind === 'cert' ? '🔒 SSL' : e.kind === 'esxi' ? '🔑 ESXi' : '🌐 Домен'}</td><td class="mono">${esc(e.target)}</td><td><span class="badge ${cls}">${state}</span>${e.warning ? `<div class="small" style="color:var(--warn)">${esc(e.warning)}</div>` : ''}</td>
      <td class="small muted">${esc(e.kind === 'cert' ? e.issuer || '' : e.registrar || '')}${e.source === 'store' ? ' · хранилище Windows' : e.source ? ' · ' + e.source.toUpperCase() : ''}</td></tr>`;
  };
  return `<div class="card"><div class="row"><h2 class="grow" style="margin:0">Сертификаты и домены</h2><button class="btn sm" id="exp-check">⟳ Проверить</button></div><table style="margin-top:8px">${list.map(row).join('')}</table></div>`;
}

// extPortsCard: результат проверки внешних портов офиса (portscan.go,
// 1.0.50) — карточка под «Сертификатами и доменами» на вкладке
// «Узлы и состояние». scan — ExtScanResult или null.
function extPortsCard(c, scan) {
  const hasIP = !!(c.externalIp || '').trim();
  if (!hasIP && !scan) return '';
  const where = scan ? (scan.inside ? '⚠️ адрес приватный — проверка выполнена не из интернета, результат может отличаться от того, что видят снаружи'
    : scan.vpn ? '⚠️ адрес в сети VPN (Radmin/CGNAT) — проверка идёт по туннелю, а не из интернета' : '') : '';
  let body = '';
  if (!scan) {
    body = `<div class="muted small">Проверка ещё не выполнялась. Zentrix CSL сам постучится в типовые порты (RDP, SMB, Winbox, базы данных…) на адресе офиса — как это сделал бы взломщик из интернета. Сторонние сервисы не используются.</div>`;
  } else {
    const danger = [], other = [], filtered = [];
    (scan.ports || []).forEach(p => {
      if (p.open) (p.danger ? danger : other).push(p);
      else if (p.filtered) filtered.push(p);
    });
    const closedN = (scan.ports || []).length - danger.length - other.length - filtered.length;
    const badge = p => `<span class="badge ${p.danger ? 'err' : 'warn'}" title="Открыт из интернета${p.danger ? ' — такому порту там не место' : ''}">${p.port} ${esc(p.name)}</span>`;
    const fbadge = p => `<span class="badge" title="Нет ответа за таймаут — обычно так выглядит закрытый файрволом порт">${p.port} ${esc(p.name)} · фильтруется</span>`;
    const badgeLine = [];
    if (danger.length) badgeLine.push(danger.map(badge).join(' '));
    if (other.length) badgeLine.push(other.map(badge).join(' '));
    if (filtered.length) badgeLine.push(filtered.map(fbadge).join(' '));
    body = `<div class="small" style="margin-bottom:6px">Проверено ${fmtTime(scan.at, true)} (${dur((Date.now() - new Date(scan.at)) / 1000)} назад${scan.source === 'auto' ? ', автоматически' : ''}) · адрес <span class="mono">${esc(scan.target)}</span> · ${scan.durationMs < 1000 ? '<1' : Math.round(scan.durationMs / 1000)} с · закрыто: ${closedN}</div>
      ${badgeLine.length ? `<div class="row" style="gap:6px;margin:6px 0">${badgeLine.join(' ')}</div>` : '<div class="okc small">Опасных открытых портов не видно.</div>'}
      ${where ? `<div class="small warnc" style="margin-top:6px">${esc(where)}</div>` : ''}
      ${danger.length ? `<div class="small" style="margin-top:6px">Эти службы не должны быть видны из интернета: закройте их (пробросьте VPN, ограничьте доступ по IP в файрволе). Тревога по ним поднимается автоматически.</div>` : ''}`;
  }
  return `<div class="card"><div class="row"><h2 class="grow" style="margin:0">Внешние порты</h2>
    ${hasIP ? `<button class="btn sm" id="ext-rescan">🔓 Проверить сейчас</button>` : ''}
    </div>
    ${!hasIP ? `<div class="small muted" style="margin-bottom:6px">Внешний IP офиса не задан: «Редактировать» → «Внешний IP офиса». Отсканированный список портов:</div>` : ''}
    ${body}
    <p class="small muted" style="margin:8px 0 0">Список портов фиксированный (типовые службы Windows, MikroTik, СУБД). Проверяет сам Zentrix CSL, раз в неделю повторяет автоматически; открытые снаружи опасные порты — тревога «предупреждение».</p></div>`;
}

// mailCard: «Почта и репутация» (1.0.75) — SPF/DMARC/DKIM доменов клиента и
// DNSBL внешнего IP; механика как у «Внешних портов».
function mailCard(c, scan) {
  const hasDomains = !!(c.domains || '').trim();
  const hasIP = !!(c.externalIp || '').trim();
  if (!hasDomains && !hasIP && !scan) return '';
  let body = '';
  if (!scan) {
    body = `<div class="muted small">Проверка ещё не выполнялась. Zentrix CSL проверит по DNS: SPF, DMARC и DKIM доменов клиента, MX-записи и чёрные списки (DNSBL) внешнего IP офиса. Сторонние сервисы не используются — только DNS-запросы.</div>`;
  } else {
    const badge = chk => {
      if (chk.found && chk.bad) return '<span class="badge err" title="Есть проблема">есть проблема</span>';
      if (chk.bad) return '<span class="badge err">есть проблема</span>';
      if (chk.ok) return '<span class="badge" style="color:var(--ok)">ок</span>';
      if (chk.found) return '<span class="badge">найдено</span>';
      return '<span class="badge warn" title="Проверьте настройку">не настроено</span>';
    };
    const dom = (scan.domains || []).map(d => `<tr><td class="mono">${esc(d.domain)}</td>
      <td>${badge(d.spf)}<div class="small muted">${esc(d.spf.note || '')}</div></td>
      <td>${badge(d.dmarc)}<div class="small muted">${esc(d.dmarc.note || '')}</div></td>
      <td>${badge(d.dkim)}<div class="small muted">${esc(d.dkim.note || '')}</div></td>
      <td class="small muted">${(d.mx || []).map(esc).join('<br>') || '—'}</td></tr>`).join('');
    const bl = (scan.dnsbl || []);
    // 1.0.284: листинги с расшифровкой Spamhaus, свои почтовые серверы, PTR,
    // письмо о выводе (maildelist.go)
    const tgt = b => b.target || scan.ip;
    const kindRu = { office: 'IP офиса', mx: 'почтовый сервер', domain: 'домен' };
    const sentNote = b => (scan.delist || []).filter(d => d.target === tgt(b) && d.name === b.name).slice(-1)
      .map(d => `<div class="small okc">письмо ${fmtTime(d.at, true)} → ${esc(d.to)}${d.auto ? ' (автоматически)' : ''}</div>`).join('');
    const blRows = bl.map(b => `<tr><td class="mono">${esc(tgt(b))}</td><td class="small">${esc(kindRu[b.kind] || 'IP офиса')}</td>
      <td><b>${esc(b.name)}</b>${b.list ? ' ' + esc(b.list) : ''}${b.code ? `<div class="small muted mono">${esc(b.code)}</div>` : ''}</td>
      <td>${b.soft ? '<span class="small muted">справочно: адрес из абонентского диапазона провайдера — важно, только если почта уходит прямо с него</span>'
        : `<button class="btn sm mail-delist" data-target="${esc(tgt(b))}" data-name="${esc(b.name)}">✉ Письмо о выводе</button>`}${sentNote(b)}</td></tr>`).join('');
    const ips = [scan.ip, ...(scan.mxIps || [])].filter(Boolean);
    const ptr = scan.ptr || {};
    const ipLine = ips.length ? `<div class="small muted" style="margin-top:6px">Проверены по чёрным спискам: ${ips.map(ip => `<span class="mono">${esc(ip)}</span>${ip !== scan.ip ? ' (почтовый сервер)' : ' (офис)'}${ptr[ip] ? ' — PTR ' + esc(ptr[ip]) : ''}`).join(', ')}${(scan.domains || []).length ? '; домены — по Spamhaus DBL' : ''}.</div>` : '';
    const noPtr = (scan.noPtr || []).length ? `<div class="small warnc">Нет обратной записи (PTR) у почтового сервера ${(scan.noPtr || []).map(esc).join(', ')} — его письма уходят в спам. PTR настраивает провайдер, которому принадлежит адрес.</div>` : '';
    const errs = (scan.errors || []).length ? `<div class="small warnc" style="margin-top:4px">⚠ Проверка чёрных списков недостоверна: ${(scan.errors || []).map(esc).join('; ')}</div>` : '';
    body = `<div class="small" style="margin-bottom:6px">Проверено ${fmtTime(scan.at, true)} (${dur((Date.now() - new Date(scan.at)) / 1000)} назад${scan.source === 'auto' ? ', автоматически' : ''})${scan.ip ? ` · IP <span class="mono">${esc(scan.ip)}</span>` : ''} · ${scan.durationMs < 1000 ? '<1' : Math.round(scan.durationMs / 1000)} с</div>
      ${dom ? `<table><thead><tr><th style="width:130px">Домен</th><th>SPF</th><th>DMARC</th><th>DKIM</th><th>MX</th></tr></thead><tbody>${dom}</tbody></table>` : '<div class="muted small">Домены не заданы.</div>'}
      ${bl.length ? `<div class="small warnc" style="margin-top:6px">В чёрных списках — письма попадают в спам или не доходят. Устраните причину (взломанный ящик, заражённый компьютер, рассылка), затем отправьте письмо о выводе.</div>
        <table style="margin-top:4px"><thead><tr><th>Адрес / домен</th><th>Что это</th><th>Список</th><th></th></tr></thead><tbody>${blRows}</tbody></table>`
        : ips.length ? '<div class="okc small" style="margin-top:6px">Не в чёрных списках.</div>' : '<div class="small muted">DNSBL не проверялся: нет внешнего IP офиса.</div>'}
      ${ipLine}${noPtr}${errs}`;
  }
  return `<div class="card"><div class="row"><h2 class="grow" style="margin:0">Почта и репутация</h2>
    ${hasDomains || hasIP ? `<button class="btn sm" id="mail-rescan">✉ Проверить сейчас</button>` : ''}</div>
    ${!hasDomains ? `<div class="small muted" style="margin-bottom:6px">Домены не заданы: «Редактировать» → «Домены (почта, сайт)» — через запятую, до 3 (по ним проверяются SPF/DMARC/DKIM).${hasIP ? '' : ' Внешний IP офиса — для проверки чёрных списков.'}</div>` : ''}
    ${body}
    <p class="small muted" style="margin:8px 0 0">DKIM проверяется по типовым селекторам (google, default, selector1/2, mail, k1, s1, dkim) — со своим селектором он может быть настроен. Чёрные списки: Spamhaus (SBL, CSS, XBL, PBL, DBL), Barracuda, SpamCop, PSBL — для IP офиса, своих почтовых серверов (MX в доменах клиента) и доменов. Проверяет сам Zentrix CSL, раз в неделю повторяет автоматически; проблемы — тревога «предупреждение», на новый листинг письмо о выводе готовится и уходит вам на почту.</p></div>`;
}

// mailDelistModal — письмо о выводе из чёрного списка (1.0.284, maildelist.go):
// SBL/DROP — провайдеру (abuse найден по RDAP), CSS/XBL/PBL/DBL, Barracuda,
// PSBL — текст для формы на сайте списка, SpamCop — истечёт сам.
async function mailDelistModal(c, target, name, done) {
  modal('<h2>✉ Письмо о выводе из чёрного списка</h2><p class="muted">Готовим письмо… (поиск abuse-адреса провайдера — до 10 с)</p>');
  let d;
  try { d = await api('GET', `mailscan/delist?client=${encodeURIComponent(c.id)}&target=${encodeURIComponent(target)}&name=${encodeURIComponent(name)}`); }
  catch (e) { closeModal(); toast(e.message, 'err'); return; }
  const L = d.letter, p = L.plan, lst = d.listing || {};
  const sent = (d.sent || []).map(x => `${fmtTime(x.at, true)} → ${esc(x.to)}${x.auto ? ' (автоматически)' : ''}`).join('<br>');
  const toHint = p.who === 'isp' ? 'abuse-служба провайдера, которому принадлежит IP' : 'например, себе — чтобы вставить текст в форму на сайте';
  modal(`<h2>✉ Письмо о выводе: <span class="mono">${esc(target)}</span> — ${esc(name)}${lst.list ? ' ' + esc(lst.list) : ''}</h2>
    <p class="small">${esc(p.how)}</p>
    ${p.url ? `<p class="small">Сайт: <a href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">${esc(p.url)}</a></p>` : ''}
    ${sent ? `<p class="small okc">Уже отправлено: ${sent}</p>` : ''}
    ${p.who === 'wait' ? '' : `
    <label class="small">Кому (${toHint})</label>
    <input id="dl-to" value="${esc(L.to || '')}" placeholder="abuse@provider.by" style="width:100%">
    ${L.toNote ? `<div class="small muted">${esc(L.toNote)}</div>` : ''}
    <label class="small">Тема</label>
    <input id="dl-subj" value="${esc(L.subject || '')}" maxlength="200" style="width:100%">
    <label class="small">Текст — впишите, что сделано (строки «Принятые меры» / «Remediation»): без этого Spamhaus запрос не примет</label>
    <textarea id="dl-text" rows="16" style="width:100%;font-family:ui-monospace,Consolas,monospace;font-size:12.5px">${esc(L.text || '')}</textarea>`}
    <div class="row" style="justify-content:flex-end;gap:8px;margin-top:10px">
      ${p.who === 'wait' ? '' : '<button class="btn" id="dl-copy">📋 Скопировать текст</button><button class="btn primary" id="dl-send">Отправить</button>'}
      <button class="btn" data-ui="close">Закрыть</button></div>`);
  const cp = $('#dl-copy'); if (cp) cp.onclick = () => copy($('#dl-text').value);
  const sb = $('#dl-send');
  if (sb) sb.onclick = async () => {
    const to = $('#dl-to').value.trim();
    if (!to) { toast('Укажите адрес получателя', 'err'); return; }
    sb.disabled = true; sb.textContent = 'Отправляем…';
    try {
      await api('POST', 'mailscan/delist', { client: c.id, target, name, to, subject: $('#dl-subj').value, text: $('#dl-text').value });
      toast('Письмо отправлено: ' + to, 'ok'); closeModal(); if (done) done();
    } catch (e) { toast(e.message, 'err'); sb.disabled = false; sb.textContent = 'Отправить'; }
  };
}

// Network colours: every router (or any host other devices depend on) starts its own
// network; the devices behind it share its colour. The same colours are used on the
// radar and on the network map of the client. Colours avoid the status colours
// (green / red / yellow / grey).
const NET_COLORS = ['#4da3ff', '#c084fc', '#ff7ad9', '#2fd5e0', '#ff9a3c', '#a3e635', '#818cf8', '#f9a8d4', '#14b8a6', '#fcd9a8', '#93c5fd', '#e879f9'];
function netColorMap(state) {
  const out = {};
  let k = 0;
  const agentsBy = {};
  ((state && state.agents) || []).forEach(a => (agentsBy[a.clientId || ''] = agentsBy[a.clientId || ''] || []).push(a));
  [...((state && state.clients) || [])].sort((a, b) => a.name.localeCompare(b.name, 'ru')).forEach(c => {
    const hs = c.hosts || [], ids = new Set(hs.map(h => h.id)), kids = {}, seen = new Set(), roots = [];
    hs.forEach(h => { const p = h.parentId && ids.has(h.parentId) && h.parentId !== h.id ? h.parentId : ''; (kids[p] = kids[p] || []).push(h); });
    const walk = (p, net) => (kids[p] || []).slice().sort((x, y) => (y.kind === 'router') - (x.kind === 'router') || (x.name || '').localeCompare(y.name || '', 'ru')).forEach(h => {
      if (seen.has(h.id)) return;
      seen.add(h.id);
      let n = net;
      if (h.kind === 'router' || (kids[h.id] || []).length) { n = { color: NET_COLORS[k++ % NET_COLORS.length], root: h.id, name: h.name, client: c.name }; roots.push(n); }
      if (n) out[h.id] = n;
      walk(h.id, n);
    });
    walk('', null);
    // with a single network, LAN hosts checked by the agent and the agents themselves are in it
    if (roots.length === 1) {
      hs.forEach(h => { if (!out[h.id] && h.conn === 'agent') out[h.id] = roots[0]; });
      (agentsBy[c.id] || []).forEach(a => out['agent:' + a.id] = roots[0]);
    }
  });
  return out;
}
// address lines of a node on the network map (one or two)
function mapAddr(h) {
  if (h.conn === 'agent') return ['LAN ' + (h.address || '')];
  if (h.conn === 'vpn') return [(vpnShort(h.vpn) + ' ' + (h.vpnIp || '')).trim()];
  if (h.conn === 'auto' && h.vpnIp) return [h.address || '', vpnShort(h.vpn) + ' ' + h.vpnIp].filter(Boolean);
  return h.address ? [h.address] : [];
}
// netMap draws the dependency tree. avail is the width of the container: if a level
// does not fit into one row the map is drawn as an indented tree, so nodes never
// shrink and the text stays readable.
function netMap(hosts, clientName, avail) {
  if (!hosts || !hosts.length) return '<div class="muted">Нет узлов</div>';
  const byId = Object.fromEntries(hosts.map(h => [h.id, h]));
  const nets = netColorMap(S.st && S.st.clients && S.st.clients.some(c => (c.hosts || []).some(h => byId[h.id])) ? S.st : { clients: [{ name: clientName || '', hosts }] });
  const kids = {};
  hosts.forEach(h => { const p = byId[h.parentId] ? h.parentId : '_inet'; (kids[p] = kids[p] || []).push(h); });
  const levels = [];
  const walk = (id, depth) => (kids[id] || []).forEach(h => { (levels[depth] = levels[depth] || []).push(h); walk(h.id, depth + 1); });
  walk('_inet', 0);
  const placed = new Set(levels.flat().map(h => h.id));
  hosts.filter(h => !placed.has(h.id)).forEach(h => (levels[0] = levels[0] || []).push(h)); // cycles (should not happen)
  // node width fits the longest name / address (SVG text does not wrap)
  const longest = Math.max(...hosts.map(h => Math.max(h.name.length * 8.1, ...mapAddr(h).map(a => a.length * 7.2))));
  const lines = Math.max(1, ...hosts.map(h => mapAddr(h).length));
  avail = Math.max(avail || 0, 300);
  const NW = Math.round(Math.min(Math.max(longest + 52, 168), 360, avail - 8)), NH = 52 + lines * 16, GX = 22, GY = 46;
  const perRow = Math.max(1, Math.floor((avail - GX) / (NW + GX)));
  // a wrapped grid would look like a chain of dependencies — use an indented tree instead
  const tree = levels.some(l => l.length > perRow);
  const pos = {};
  const linkCls = h => 'link' + (h.status.state === 'down' ? ' down' : '');
  const linkCol = h => h.status.state !== 'down' && nets[h.id] ? ` style="stroke:${nets[h.id].color}"` : '';
  let W, H, svg = '', NWn = NW;
  if (!tree) {
    const maxN = Math.max(...levels.map(l => l.length));
    W = Math.max(maxN * (NW + GX) + GX, Math.min(400, avail));
    pos._inet = { x: W / 2, y: 24 };
    levels.forEach((l, d) => {
      const total = l.length * NW + (l.length - 1) * GX;
      l.forEach((h, i) => pos[h.id] = { x: (W - total) / 2 + i * (NW + GX) + NW / 2, y: 70 + d * (NH + GY) + NH / 2 });
    });
    H = 70 + levels.length * (NH + GY);
    hosts.forEach(h => {
      const p = pos[byId[h.parentId] ? h.parentId : '_inet'], c = pos[h.id];
      if (!p || !c) return;
      const y1 = p.y + (p === pos._inet ? 14 : NH / 2), y2 = c.y - NH / 2, my = (y1 + y2) / 2;
      svg += `<path d="M${p.x},${y1} C${p.x},${my} ${c.x},${my} ${c.x},${y2}" class="${linkCls(h)}"${linkCol(h)}/>`;
    });
  } else {
    const IND = 28, X0 = 44, order = [], depth = {};
    const dfs = (id, d) => (kids[id] || []).forEach(h => { if (depth[h.id] !== undefined) return; depth[h.id] = d; order.push(h); dfs(h.id, d + 1); });
    dfs('_inet', 0);
    hosts.filter(h => depth[h.id] === undefined).forEach(h => { depth[h.id] = 0; order.push(h); });
    const maxD = Math.max(...order.map(h => depth[h.id]));
    NWn = Math.max(160, Math.min(NW, avail - X0 - maxD * IND - 4));
    W = X0 + maxD * IND + NWn + 4;
    pos._inet = { x: 22, y: 24 };
    let y = 56;
    order.forEach(h => { const left = X0 + depth[h.id] * IND; pos[h.id] = { x: left + NWn / 2, y: y + NH / 2, left }; y += NH + 14; });
    H = y;
    order.forEach(h => {
      const p = pos[byId[h.parentId] ? h.parentId : '_inet'], c = pos[h.id];
      const px = p === pos._inet ? 22 : p.left + 14, y1 = p === pos._inet ? 40 : p.y + NH / 2;
      svg += `<path d="M${px},${y1} V${c.y - 6} Q${px},${c.y} ${px + 6},${c.y} H${c.left}" class="${linkCls(h)}"${linkCol(h)}/>`;
    });
  }
  const ix = pos._inet.x;
  svg += `<g class="inet"><circle cx="${ix}" cy="24" r="16"/><text x="${ix}" y="29" text-anchor="middle">🌐</text><text x="${ix + 24}" y="28" class="lbl">Интернет</text></g>`;
  hosts.forEach(h => {
    const c = pos[h.id]; if (!c) return;
    const st = h.status.state, net = nets[h.id];
    const sub = st === 'down' ? (h.status.dependent ? 'за «' + h.status.dependent + '»' : 'НЕДОСТУПЕН ' + dur((Date.now() - new Date(h.status.since)) / 1000)) : st === 'up' ? (h.status.latencyMs < 1 ? '<1' : Math.round(h.status.latencyMs)) + ' мс' : STATE[st] || st;
    const fit = (s, px) => { const n = Math.floor((NWn - 46) / px); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
    const addr = mapAddr(h);
    const oy = 8 * (lines - addr.length); // centre the text block vertically
    const ips = addr.map((a, i) => `<text x="36" y="${oy + 38 + i * 16}" class="ip">${esc(fit(a, 7.2))}</text>`).join('');
    const bar = net ? `<rect class="netbar" width="${net.root === h.id ? 7 : 4}" height="${NH - 16}" x="${net.root === h.id ? 1 : 2}" y="8" rx="2" style="fill:${net.color};stroke:none"/>` : '';
    svg += `<g class="node ${st} ${h.status.dependent ? 'dep' : ''}" data-node="${h.id}" transform="translate(${c.x - NWn / 2},${c.y - NH / 2})">
      <title>${esc(h.name)}${addr.length ? '\n' + esc(addr.join('\n')) : ''}${net ? '\nСеть: ' + esc(net.name) : ''}${h.status.lastError ? '\n' + esc(h.status.lastError) : ''}</title>
      <rect width="${NWn}" height="${NH}" rx="9"/>${bar}<text x="12" y="${oy + 22}" class="ic">${kindIcon(h.kind)}</text>
      <text x="36" y="${oy + 21}" class="nm">${esc(fit(h.name, 8.1))}</text>${ips}<text x="36" y="${oy + 40 + addr.length * 16}" class="sub">${esc(fit(sub, 6.4))}</text></g>`;
  });
  return `<div class="netmap"><svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">${svg}</svg></div>
    <p class="small muted">Цвет полоски слева — сеть: роутер и устройства за ним (те же цвета на радаре). Связи задаются в редактировании узла: поле «Зависит от». Если вышестоящий узел (обычно роутер) недоступен, тревоги по устройствам за ним объединяются в одну: «офис недоступен».</p>`;
}

// 1.0.134: «📊 Отчёт» журнала инцидентов — ВСЕ записи за период. Страница
// ограничена 500 строками (плитка «500 инцидентов» — это лимит, а не счётчик);
// отчёт выгружает журнал кусками offset=5000, пока сервер не отдаст всё.
// Интерактивный HTML (поиск, фильтры, сортировка, печать) — автономный файл,
// открывается в любом браузере без сервера.
async function incidentsReport(opt) {
  const rows = [];
  const base = 'incidents?limit=5000&days=' + (opt.days || 0) + '&client=' + encodeURIComponent(opt.client || '') + '&q=' + encodeURIComponent(opt.q || '');
  for (let off = 0; rows.length < 100000; off += 5000) {
    const chunk = await api('GET', base + '&offset=' + off, undefined, 60000);
    if (!Array.isArray(chunk) || !chunk.length) break;
    rows.push.apply(rows, chunk);
    if (chunk.length < 5000) break;
  }
  if (!rows.length) { toast('За выбранный период инцидентов нет'); return; }
  const data = rows.map(i => ({
    t: i.title || '', m: i.message || '', c: i.client || '', sev: i.severity || 'warning',
    open: !!i.active, st: i.active ? 'открыт' : (i.closed === 'silent' ? 'закрыт без уведомления' : 'закрыт'),
    s: i.start || '', d: Math.round(i.durationSec || 0),
    tb: i.takenBy || '', dg: i.diagnosis || '',
    cm: (i.comments || []).map(c => (c.time ? fmtTime(c.time) + ': ' : '') + (c.text || '')).join(' | '),
  }));
  const j = JSON.stringify(data).replace(/<\//g, '<\\/');
  const html = `<!doctype html><html lang="ru"><head><meta charset="utf-8">
<title>Журнал инцидентов — отчёт</title>
<style>
body{font:14px/1.45 system-ui,sans-serif;margin:0;background:#0f141a;color:#dde5ee}
header{padding:14px 18px;background:#17202b;border-bottom:1px solid #263343}
h1{font-size:18px;margin:0 0 8px}.ctl{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
input,select,button{background:#0f141a;color:#dde5ee;border:1px solid #33465c;border-radius:6px;padding:6px 9px;font:inherit}
table{border-collapse:collapse;width:100%}th,td{padding:6px 9px;border-bottom:1px solid #22303f;vertical-align:top;text-align:left}
th{background:#17202b;cursor:pointer;user-select:none;position:sticky;top:0}th:hover{color:#7fd0ff}
tr:hover td{background:#141c25}.sev{font-weight:700}.sev.critical{color:#ff6b6b}.sev.warning{color:#ffb454}
.muted{color:#8fa3b8}.mono{font-family:ui-monospace,monospace}
@media print{body{background:#fff;color:#000}.ctl{display:none}th{position:static}}
</style></head><body>
<header>${docParties('', '', true)}<h1>Журнал инцидентов — интерактивный отчёт</h1>
<div class="ctl"><input id="q" placeholder="Поиск: событие, клиент, комментарий…" style="min-width:280px">
<select id="sev"><option value="">все важности</option><option value="critical">критические</option><option value="warning">важные</option></select>
<select id="st"><option value="">все статусы</option><option value="open">открытые</option><option value="closed">закрытые</option></select>
<span id="cnt" class="muted"></span><span style="flex:1"></span><button id="prn">🖨 Печать / PDF</button></div></header>
<table><thead><tr><th data-k="s">Когда</th><th data-k="d">Длит.</th><th data-k="sev">Важность</th><th data-k="st">Статус</th><th data-k="c">Клиент</th><th data-k="t">Событие</th><th data-k="tb">В работе</th></tr></thead><tbody id="tb"></tbody></table>
<div style="padding:0 16px 16px">${docFoot(true)}</div>
${'<' + 'script>'}
var D=${j},sortK='s',sortD=-1;
function esc(x){return String(x==null?'':x).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}
function fmt(t){return t?new Date(t).toLocaleString('ru-RU'):''}
function dur(s){s=Math.max(0,Math.round(s));var h=Math.floor(s/3600),m=Math.floor(s%3600/60);return h?h+' ч '+m+' м':m?m+' м':s+' с'}
function render(){
 var q=(document.getElementById('q').value||'').toLowerCase(),sv=document.getElementById('sev').value,st=document.getElementById('st').value;
 var rows=D.filter(function(r){
  if(sv&&r.sev!==sv)return false;
  if(st==='open'&&!r.open)return false;
  if(st==='closed'&&r.open)return false;
  if(q&&(r.t+' '+r.m+' '+r.c+' '+r.tb+' '+r.dg+' '+r.cm).toLowerCase().indexOf(q)<0)return false;
  return true;});
 rows.sort(function(a,b){var x=a[sortK],y=b[sortK];if(typeof x==='number')return(x-y)*sortD;return String(x||'').localeCompare(String(y||''),'ru')*sortD});
 document.getElementById('cnt').textContent='показано '+rows.length+' из '+D.length;
 document.getElementById('tb').innerHTML=rows.map(function(r){
  return '<tr><td class="mono">'+fmt(r.s)+'</td><td>'+dur(r.d)+'</td><td class="sev '+esc(r.sev)+'">'+(r.sev==='critical'?'КРИТ.':'ВАЖНО')+'</td><td>'+(r.open?'🔴 открыт':'✅ '+esc(r.st))+'</td><td>'+esc(r.c)+'</td><td><b>'+esc(r.t)+'</b>'+(r.m?'<div class="muted">'+esc(r.m)+'</div>':'')+(r.dg?'<div class="muted">🔎 '+esc(r.dg)+'</div>':'')+(r.cm?'<div class="muted">💬 '+esc(r.cm)+'</div>':'')+'</td><td>'+esc(r.tb||'—')+'</td></tr>';}).join('');
}
document.getElementById('prn').onclick=function(){window.print()};
document.getElementById('q').oninput=render;
document.getElementById('sev').onchange=render;
document.getElementById('st').onchange=render;
Array.prototype.forEach.call(document.querySelectorAll('th'),function(th){th.onclick=function(){var k=th.dataset.k;if(sortK===k)sortD=-sortD;else{sortK=k;sortD=1}render()}});
render();
</script></body></html>`;
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = 'incidents-' + new Date().toISOString().slice(0, 10) + '.html';
  document.body.appendChild(link); link.click(); link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 10000);
  toast('Отчёт сохранён: ' + rows.length + ' инцидентов');
}

// ---------------------------------------------------------------- incidents view
views.incidents = {
  client: '', q: '', days: 30,
  mount() {
    const cl = S.st?.clients || [];
    setView(`<div class="toolbar"><h1>Журнал инцидентов</h1><span class="grow"></span>
      <input class="search" id="iq" placeholder="Поиск по тексту и комментариям…" value="${esc(this.q)}">
      <select id="icl" style="width:220px"><option value="">Все клиенты</option>${cl.map(c => `<option value="${c.id}" ${c.id === this.client ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select>
      <select id="idays" style="width:140px">${[[7, '7 дней'], [30, '30 дней'], [90, '90 дней'], [365, 'Год']].map(([d, t]) => `<option value="${d}" ${d === this.days ? 'selected' : ''}>${t}</option>`).join('')}</select>
      <select id="isort" style="width:auto" title="Порядок">${[['new', 'Сначала новые'], ['old', 'Сначала старые'], ['long', 'Самые долгие'], ['open', 'Сначала открытые'], ['client', 'По клиенту']].map(([v, t]) => `<option value="${v}" ${(this.sort || 'new') === v ? 'selected' : ''}>${t}</option>`).join('')}</select><button class="btn" id="i-rep" title="Весь журнал за период — без лимита 500 строк: записи выгружаются постранично. Интерактивный HTML-отчёт: поиск, фильтры важности и статуса, сортировка по кликабельным заголовкам, печать в PDF">📊 Отчёт</button></div>
      <div id="live"></div>`);
    $('#iq').oninput = e => { this.q = e.target.value; this.refresh(); };
    $('#icl').onchange = e => { this.client = e.target.value; this.refresh(); };
    $('#idays').onchange = e => { this.days = +e.target.value; this.refresh(); };
    $('#isort').onchange = e => { this.sort = e.target.value; this.refresh(); };
    $('#i-rep').onclick = () => incidentsReport({ days: this.days, client: this.client, q: this.q }).catch(e => toast(e.message || e, 'err'));
    this.refresh();
  },
  async refresh() {
    if (document.activeElement && ['SELECT', 'INPUT'].includes(document.activeElement.tagName) && !['iq', 'isort', 'icl', 'idays'].includes(document.activeElement.id)) return;
    const g = S.gen;
    const list = await api('GET', `incidents?limit=500&days=${this.days}&client=${encodeURIComponent(this.client)}&q=${encodeURIComponent(this.q)}`);
    if (g !== S.gen || S.view !== 'incidents') return;
    const srt = { old: (a, b) => new Date(a.start) - new Date(b.start), long: (a, b) => b.durationSec - a.durationSec, open: (a, b) => b.active - a.active || new Date(b.start) - new Date(a.start),
      client: (a, b) => (a.client || '\uffff').localeCompare(b.client || '\uffff', 'ru') || new Date(b.start) - new Date(a.start) }[this.sort];
    if (srt) list.sort(srt);
    const total = list.reduce((s, i) => s + (i.severity === 'critical' ? i.durationSec : 0), 0);
    setHTML($('#live'), `<div class="tiles"><div class="tile"><b>${list.length}</b><span>инцидентов за период</span></div>
      <div class="tile ${list.some(i => i.active) ? 'err' : 'ok'}"><b>${list.filter(i => i.active).length}</b><span>открыто сейчас</span></div>
      <div class="tile"><b>${dur(total)}</b><span>суммарная длительность сбоев</span></div>
      <div class="tile"><b>${list.filter(i => (i.comments || []).length).length}</b><span>с комментариями</span></div></div>
      <div class="card">${list.length ? moreBlock(list.map(i => incidentRow(i, true)), 'инциденты', 15) : '<div class="muted">Инцидентов нет 🎉</div>'}</div>`);
    bindAlerts('#live', () => this.refresh());
  }
};

// ---------------------------------------------------------------- reports view
views.reports = {
  mount() {
    const now = new Date();
    const prev = new Date(now.getFullYear(), now.getMonth() - (now.getDate() < 5 ? 1 : 0), 1);
    const m = prev.getFullYear() + '-' + pad(prev.getMonth() + 1);
    const cl = S.st?.clients || [];
    setView(`<div class="toolbar"><h1>Отчёты</h1></div>
      <div id="an-root"></div>
      <div class="card section" id="bj-card"><div class="row"><h2 style="margin:0">Резервные копии всех клиентов</h2><span class="grow"></span>
        <label class="chk small"><input type="checkbox" id="bj-bad" ${S.bjBad ? 'checked' : ''}> только проблемы</label></div><div id="bj" class="muted small">Загрузка…</div></div>
      <div class="card section"><div class="row"><h2 class="grow" style="margin:0">🛡 Безопасность серверов и чёрный список для MikroTik</h2><a class="btn" href="#/security">Открыть «Безопасность»</a></div></div>
      <div class="card section" id="isp-card"><div class="row"><h2 style="margin:0">Качество интернета у клиентов</h2><span class="grow"></span>
        <div class="chips" id="isp-period">${[[1, '24 ч'], [7, 'Неделя'], [30, 'Месяц']].map(([d, t]) => `<span class="chip ${d === (S.ispDays || 7) ? 'active' : ''}" data-isp-days="${d}">${t}</span>`).join('')}</div>
        <label class="chk small"><input type="checkbox" id="isp-bad" ${S.ispBad ? 'checked' : ''}> только проблемы</label></div><div id="isp" class="muted small">Загрузка…</div></div>
      <div class="card section" id="fc-card"><div class="row"><h2 style="margin:0">Прогноз заполнения дисков и рост баз</h2><span class="grow"></span>
        <label class="chk small"><input type="checkbox" id="fc-all" ${S.fcAll ? 'checked' : ''}> все диски</label></div><div id="fc" class="muted small">Загрузка…</div></div>
      <div class="card section" id="wu-card"><div class="row"><h2 style="margin:0">🔄 Обновления Windows</h2><span class="grow"></span>
        <label class="chk small"><input type="checkbox" id="wu-bad" ${S.wuAll ? '' : 'checked'}> только требующие внимания</label></div><div id="wu" class="muted small">Загрузка…</div></div>
      <div class="card section" id="mod-card"><div class="row"><h2 style="margin:0">🧭 Устаревшие ОС и план модернизации</h2><span class="grow"></span>
        <label class="chk small"><input type="checkbox" id="mod-bad" ${S.modAll ? '' : 'checked'}> только требующие внимания</label></div><div id="mod" class="muted small">Загрузка…</div></div>
      <div class="card section"><h2>Ежемесячный отчёт для клиента</h2>
        <p class="small muted">Доступность каждого узла (%), простои, журнал инцидентов с комментариями, диски и прогноз заполнения, резервные копии и базы данных. Отчёт открывается в отдельном окне — его можно распечатать или сохранить в PDF и отправить клиенту.</p>
        <div class="grid3" style="max-width:820px"><label class="f"><span>Клиент</span><select id="r-client"><option value="all">Все клиенты (сводный)</option>${cl.map(c => `<option value="${c.id}">${esc(c.name)}</option>`).join('')}</select></label>
          <label class="f"><span>Месяц</span><input type="month" id="r-month" value="${m}"></label>
          <label class="f"><span>&nbsp;</span><button class="btn primary" id="r-open">📄 Открыть отчёт</button></label></div></div>
      <div class="card"><h2>Быстрые ссылки</h2><div class="row">${[0, 1, 2].map(i => { const d = new Date(now.getFullYear(), now.getMonth() - i, 1); const v = d.getFullYear() + '-' + pad(d.getMonth() + 1); return `<button class="btn" data-month="${v}">Все клиенты · ${d.toLocaleDateString('ru-RU', { month: 'long', year: 'numeric' })}</button>`; }).join('')}</div></div>`);
    const open = (client, month) => window.open(`/api/report?client=${encodeURIComponent(client)}&month=${encodeURIComponent(month)}`, '_blank');
    $('#r-open').onclick = () => open($('#r-client').value, $('#r-month').value);
    $$('[data-month]').forEach(b => b.onclick = () => open('all', b.dataset.month));
    $('#bj-bad').onchange = e => { S.bjBad = e.target.checked; this.jobs(); };
    $$('[data-isp-days]').forEach(b => b.onclick = () => { S.ispDays = +b.dataset.ispDays; $$('[data-isp-days]').forEach(x => x.classList.toggle('active', x === b)); this.isp(); });
    $('#isp-bad').onchange = e => { S.ispBad = e.target.checked; this.isp(); };
    $('#fc-all').onchange = e => { S.fcAll = e.target.checked; this.fc(); };
    $('#mod-bad').onchange = e => { S.modAll = !e.target.checked; this.mod(); };
    $('#wu-bad').onchange = e => { S.wuAll = !e.target.checked; if (this.wu) this.wu(); };
    this.jobs(); this.isp(); this.fc(); this.mod(); if (this.wu) this.wu();
    if (this.analytics) this.analytics(); // рейтинг, выписка оборудования, температура (analytics.js)
  },
  async isp() {
    let d;
    const days = S.ispDays || 7;
    try { d = await api('GET', 'isp?days=' + days); } catch (e) { if ($('#isp')) $('#isp').textContent = e.message; return; }
    const el = $('#isp'); if (!el) return;
    const all = d.items || [];
    const measured = all.filter(x => x.verdict !== 'none');
    const bad = measured.filter(x => x.verdict !== 'good');
    const list = S.ispBad ? bad : all;
    if (!all.length) { el.innerHTML = 'Клиентов пока нет.'; return; }
    const V = { good: 'ok', fair: 'warn', bad: 'err', none: '' };
    const ms = v => v ? (v < 10 ? v.toFixed(1) : v.toFixed(0)) + ' мс' : '—';
    el.classList.remove('muted', 'small');
    el.innerHTML = `<div class="small muted" style="margin:4px 0 8px">${d.period}: ${measured.length ? (bad.length ? `<b style="color:var(--err)">проблемы у ${bad.length} из ${measured.length}</b>` : '<b style="color:var(--ok)">все каналы в норме</b>') : 'данных пока нет'}.
        «Из сети клиента» — измерение агентом 1.0.9+ (каждые 15 с, точнее всего); «с Zentrix CSL» — по проверкам роутера с этого компьютера (без потерь и джиттера).</div>
      ${list.length ? `<table class="isp"><tr><th>Клиент · провайдер</th><th>Измерение</th><th>Доступность</th><th>Обрывы</th><th>Задержка</th><th>Потери</th><th>Джиттер</th><th>Оценка</th><th></th></tr>
      ${list.map(x => `<tr><td><a href="#/client/${x.clientId}"><b>${esc(x.client)}</b></a>${x.isp ? `<div class="small muted">${esc(x.isp)}${x.ispPhone ? ' · ' + esc(x.ispPhone) : ''}</div>` : ''}</td>
        <td class="small">${x.source === 'agent' ? `из сети клиента<div class="muted"><a href="#/agent/${x.agentId}">${esc(x.point)}</a>${x.since ? ` · с ${fmtTime(x.since)}` : ''}${x.coverage >= 0 && x.coverage < 90 ? ` · измерено ${x.coverage.toFixed(0)}%` : ''}</div>` : x.source === 'server' ? `с Zentrix CSL<div class="muted">${esc(x.point)}</div>` : '<span class="muted">нет агента и роутера</span>'}</td>
        <td>${x.hasAvail ? `<b class="${x.avail >= 99.8 ? 'okc' : x.avail >= 99 ? 'warnc' : 'errc'}">${x.avail.toFixed(2)}%</b>` : '—'}</td>
        <td>${x.outages ? `<b>${x.outages}</b><div class="small muted">всего ${dur(x.downSec)}${x.outages > 1 ? ', макс. ' + dur(x.longestSec) : ''}</div>` : (x.hasAvail ? '<span class="okc">нет</span>' : '—')}</td>
        <td>${ms(x.avgMs)}${x.peakHour >= 0 && x.peakMs > x.avgMs * 1.5 ? `<div class="small muted">в ${pad(x.peakHour)}–${pad((x.peakHour + 1) % 24)} ч: ${ms(x.peakMs)}</div>` : ''}</td>
        <td>${x.hasLoss ? `<span class="${x.loss >= 3 ? 'errc' : x.loss >= 1 ? 'warnc' : ''}">${x.loss.toFixed(1)}%</span>` : '—'}</td>
        <td>${x.jit ? ms(x.jit) : '—'}</td>
        <td><span class="badge ${V[x.verdict]}">${esc(x.verdictText)}</span>${(x.problems || []).length ? `<div class="small muted">${esc(x.problems.join(', '))}</div>` : ''}</td>
        <td>${x.verdict !== 'none' ? `<button class="btn sm" data-isp-rep="${x.clientId}" title="Печатный отчёт для обращения к провайдеру">📄</button>` : ''}</td></tr>`).join('')}</table>` : '<div class="muted">Проблем нет.</div>'}`;
    $$('[data-isp-rep]').forEach(b => b.onclick = () => window.open(`/api/isp/report?client=${b.dataset.ispRep}&days=${Math.max(days, 7)}`, '_blank'));
  },
  async fc() {
    let d;
    try { d = await api('GET', 'forecasts'); } catch (e) { if ($('#fc')) $('#fc').textContent = e.message; return; }
    const el = $('#fc'); if (!el) return;
    const s = S.st?.settings || {}, warn = d.warnDays || 14;
    const soon = d.disks.filter(x => x.days >= 0 && x.basedOnDays >= 3 && x.days <= 90);
    const low = x => !!x.level; // own thresholds of the volume or the general ones (diskrules.go)
    const list = S.fcAll ? d.disks : d.disks.filter(x => (x.days >= 0 && x.basedOnDays >= 3 && x.days <= 90) || low(x));
    const dbs = d.databases.filter(x => x.basedOnDays >= 3 && x.growth30MB > 0).slice(0, 15);
    if (!d.disks.length) { el.innerHTML = 'Данных о дисках пока нет — они приходят от агентов Zentrix CSL и Zabbix.'; return; }
    el.classList.remove('muted', 'small');
    const daysTxt = x => x.days < 0 || x.basedOnDays < 3 ? '<span class="muted">не растёт</span>' : x.days < 1 ? '<b class="errc">менее суток</b>' : `<b class="${x.days <= warn ? 'errc' : x.days <= 60 ? 'warnc' : ''}">≈ ${Math.round(x.days)} дн.</b><div class="small muted">${new Date(Date.now() + x.days * 864e5).toLocaleDateString('ru-RU')}</div>`;
    el.innerHTML = `<div class="small muted" style="margin:4px 0 8px">Дисков: ${d.disks.length}; заполнятся в ближайшие 90 дней: ${soon.length ? `<b style="color:var(--warn)">${soon.length}</b>` : '<b style="color:var(--ok)">ни один</b>'}. Прогноз — по росту занятого места за последние 3 недели (нужно не меньше 3 дней данных); предупреждение — раньше чем через ${warn} дн.</div>
      ${list.length ? `<table><tr><th>Клиент · сервер</th><th>Диск</th><th>Свободно</th><th>Рост в сутки</th><th>Заполнится через</th></tr>
      ${list.map(x => `<tr><td><a href="#/client/${x.clientId}"><b>${esc(x.client)}</b></a><div class="small"><a href="#/agent/${x.agentId}">${esc(x.agent)}</a>${x.online ? '' : ' <span class="badge warn">не на связи</span>'}</div></td>
        <td><b>${esc(x.mount)}</b>${x.label ? `<div class="small muted">${esc(x.label)}</div>` : ''}${x.rule ? `<div class="small muted">свой порог: ${esc(x.rule)}</div>` : ''}</td>
        <td><span class="${x.level === 'critical' ? 'errc' : low(x) ? 'warnc' : ''}">${x.freeGB.toFixed(1)} ГБ (${x.freePct.toFixed(0)}%)</span><div class="small muted">из ${x.totalGB.toFixed(0)} ГБ</div></td>
        <td>${x.growthGBPerDay > 0 ? '+' + x.growthGBPerDay.toFixed(2) + ' ГБ' : '—'}</td><td>${daysTxt(x)}</td></tr>`).join('')}</table>` : '<div class="muted">Ни один диск не заполнится в ближайшие 90 дней и места везде достаточно.</div>'}
      ${dbs.length ? `<h3>Базы данных: рост за 30 дней (прогноз)</h3><table><tr><th>Клиент · сервер</th><th>База</th><th>Размер</th><th>Рост в сутки</th><th>За 30 дней</th></tr>
        ${dbs.map(x => `<tr><td><a href="#/client/${x.clientId}"><b>${esc(x.client)}</b></a><div class="small"><a href="#/agent/${x.agentId}">${esc(x.agent)}</a></div></td><td>${esc(x.name)}</td>
          <td>${gbAuto(x.sizeMB * 1048576)}</td><td>+${gbAuto(x.growthMBPerDay * 1048576)}</td><td><b class="${x.growth30MB > 10240 ? 'warnc' : ''}">+${gbAuto(x.growth30MB * 1048576)}</b></td></tr>`).join('')}</table>` : ''}`;
  },
  async mod() {
    let d;
    try { d = await api('GET', 'modernize'); } catch (e) { if ($('#mod')) $('#mod').textContent = e.message; return; }
    const el = $('#mod'); if (!el) return;
    const cl = d.items || [];
    const hosts = cl.flatMap(c => c.hosts.map(h => Object.assign({ clientId: c.clientId, client: c.client }, h)));
    if (!hosts.length) { el.innerHTML = 'Данных пока нет — план строится по отчётам агентов Zentrix CSL (версия Windows, диски, память).'; return; }
    const sum = k => cl.reduce((n, c) => n + c[k], 0);
    const LV = { crit: ['err', 'срочно'], warn: ['warn', 'в течение года'], info: ['info', 'рекомендация'], ok: ['ok', 'в порядке'] };
    const RANK = { ok: 0, info: 1, warn: 2, crit: 3 };
    const list = S.modAll ? hosts : hosts.filter(h => h.level === 'crit' || h.level === 'warn');
    const osTd = o => `<td data-sort="${o.end || '9999'}">${o.end ? `<span class="${o.state === 'expired' ? 'errc' : o.state === 'soon' ? 'warnc' : ''}">${new Date(o.end + 'T00:00').toLocaleDateString('ru-RU')}</span><div class="small muted">${o.state === 'expired' ? 'поддержка закончилась' : o.state === 'soon' ? 'осталось ' + o.daysLeft + ' дн.' : 'поддерживается'}</div>` : `<span class="muted">${o.state === 'ok' ? 'поддерживается' : 'неизвестно'}</span>`}</td>`;
    el.classList.remove('muted', 'small');
    el.innerHTML = `<div class="small muted" style="margin:4px 0 8px">Компьютеров: ${hosts.length}; Windows без поддержки Microsoft: ${sum('osExpired') ? `<b style="color:var(--err)">${sum('osExpired')}</b>` : '<b style="color:var(--ok)">нет</b>'}; поддержка заканчивается в течение года: <b>${sum('osSoon')}</b>.
        Срок поддержки — по версии и редакции Windows (данные Microsoft); диски — по S.M.A.R.T. (износ SSD, наработка HDD), память и место — по отчётам агентов. «📄 План» — печатный документ для клиента.</div>
      <table><tr><th>Клиент</th><th>Компьютеров</th><th>Срочно</th><th>В течение года</th><th>Рекомендации</th><th>Windows без поддержки</th><th></th></tr>
      ${cl.filter(c => c.computers).map(c => `<tr><td><a href="#/client/${c.clientId}"><b>${esc(c.client)}</b></a></td><td>${c.computers}</td>
        <td>${c.crit ? `<b class="errc">${c.crit}</b>` : '—'}</td><td>${c.warn ? `<b class="warnc">${c.warn}</b>` : '—'}</td><td>${c.info || '—'}</td>
        <td>${c.osExpired ? `<b class="errc">${c.osExpired}</b>` : '<span class="okc">нет</span>'}${c.osSoon ? `<div class="small muted">ещё ${c.osSoon} в течение года</div>` : ''}</td>
        <td><button class="btn sm" data-mod-rep="${c.clientId}" title="Печатный план модернизации для клиента">📄 План</button></td></tr>`).join('')}</table>
      ${list.length ? `<h3>Компьютеры${S.modAll ? '' : ', требующие внимания'}</h3><table><tr><th>Клиент · компьютер</th><th>Операционная система</th><th>Поддержка до</th><th>ОЗУ</th><th>Что не так → что сделать</th><th>Срочность</th></tr>
      ${list.map(h => `<tr><td><a href="#/client/${h.clientId}"><b>${esc(h.client)}</b></a><div class="small"><a href="#/agent/${h.agentId}">${esc(h.name)}</a>${h.type === 'server' ? ' · сервер' : ''}${h.virtual ? ' · ВМ' : ''}${h.online ? '' : ' <span class="badge warn">не на связи</span>'}</div></td>
        <td>${esc(h.os.product || '—')}</td>${osTd(h.os)}<td data-sort="${h.ramGB}">${h.ramGB ? h.ramGB + ' ГБ' : '—'}</td>
        <td class="small">${h.findings.map(f => `<div><span class="badge ${LV[f.level][0]}">${esc(LV[f.level][1])}</span> ${esc(f.problem)}<div class="muted">→ ${esc(f.action)}</div></div>`).join('') || '<span class="muted">—</span>'}</td>
        <td data-sort="${RANK[h.level]}"><span class="badge ${LV[h.level][0]}">${esc(LV[h.level][1])}</span></td></tr>`).join('')}</table>` : '<div class="muted">Компьютеров, требующих внимания, нет.</div>'}`;
    $$('[data-mod-rep]').forEach(b => b.onclick = () => window.open(`/api/modernize/report?client=${encodeURIComponent(b.dataset.modRep)}`, '_blank'));
  },
  async jobs() {
    let d;
    try { d = await api('GET', 'backupjobs'); } catch (e) { if ($('#bj')) $('#bj').textContent = e.message; return; }
    const el = $('#bj'); if (!el) return;
    const s = S.st?.settings || {}, all = d.jobs || [];
    const bad = all.filter(j => j.verdict.sev !== 'ok');
    const list = S.bjBad ? bad : all;
    if (!all.length) { el.innerHTML = 'Агенты пока не нашли резервных копий. Папки с бэкапами и задания Vinchin задаются в карточке клиента (Редактировать → «Резервные копии»); Windows Server Backup, Veeam и задания Планировщика определяются автоматически.'; return; }
    el.classList.remove('muted', 'small');
    el.innerHTML = `<div class="small muted" style="margin:4px 0 8px">Всего ${all.length}: ${bad.length ? `<b style="color:var(--err)">с проблемами ${bad.length}</b>` : '<b style="color:var(--ok)">все в норме</b>'}. Обновляется по отчётам агентов (папки — раз в 30 минут).</div>
      ${list.length ? `<table class="bk"><tr><th>Клиент · сервер</th><th>Задание</th><th>Последняя копия</th><th>Файл и размер</th><th>Состояние</th></tr>
      ${list.map(j => backupRow(j, j.verdict, s, `<td><a href="#/client/${j.clientId}"><b>${esc(j.client || '—')}</b></a><div class="small"><a href="#/agent/${j.agentId}">${esc(j.agent)}</a>${j.online ? '' : ' <span class="badge warn">не на связи</span>'}</div></td>`)).join('')}</table>` : '<div class="muted">Проблем нет.</div>'}`;
  }
};

// ---------------------------------------------------------------- backups view
// «Бэкапы» (1.0.213): все источники Vinchin всех клиентов на одной странице
// (kind=vinchin из GET backupjobs) — правило задаётся на клиенте, а его
// источник раньше был виден только в карточке конкретного агента.
views.backups = {
  mount() {
    setView(`<div class="toolbar"><h1>Бэкапы — серверы Vinchin <span id="bk-cnt" class="bk-cnt" title="Ошибок копий красным, предупреждений жёлтым — подтверждение сработки делает её легитимной для всех клиентов"></span></h1><span class="grow"></span>
      <a class="btn" href="#/reports" title="Резервные копии всех клиентов (не только Vinchin) — на странице «Отчёты»">Резервные копии всех клиентов →</a></div>
      <div id="bk-list" class="muted small">Загрузка…</div>`);
    this.refresh();
  },
  refresh() {
    const el = $('#bk-list');
    if (!el) return;
    api('GET', 'backupjobs').then(d => {
      const s = S.st?.settings || {};
      const vin = (d.jobs || []).filter(j => j.kind === 'vinchin');
      const clients = S.st?.clients || [];
      const clName = id => (clients.find(c => c.id === id) || {}).name || '— без клиента —';
      if (!vin.length) {
        el.classList.add('muted');
        el.innerHTML = `<div class="card"><h2>Vinchin-серверов нет</h2><div class="muted">Добавьте правило: страница агента → «✏️ Правила копий» (или карточка клиента → Редактировать → «Резервные копии»): тип Vinchin, адрес консоли (как открывается в браузере, с портом), логин и пароль. Источник появится здесь после следующего отчёта агента (~5 минут). Существующие источники с ошибками тоже показываются здесь — по тревоге видно, что именно ответила консоль.</div></div>`;
        return;
      }
      el.classList.remove('muted', 'small');
      const bad = vin.filter(j => j.verdict && j.verdict.sev !== 'ok');
      // счётчик в шапке (1.0.264): красным — ошибки (критические), через
      // дробь жёлтым — предупреждения
      const crit = bad.filter(j => j.verdict.sev === 'critical').length;
      const warn = bad.length - crit;
      const cnt = $('#bk-cnt');
      if (cnt) cnt.innerHTML = bad.length ? ` <span class="badge err" title="Ошибок копий">${crit}</span><span class="muted">/</span><span class="badge warn" title="Предупреждений">${warn}</span>` : ' <span class="badge ok">0/0</span>';
      const byClient = {};
      vin.forEach(j => (byClient[j.clientId || ''] = byClient[j.clientId || ''] || []).push(j));
      const order = Object.keys(byClient).sort((x, y) => clName(x).localeCompare(clName(y), 'ru'));
      el.innerHTML = `<div class="small muted" style="margin:4px 0 8px">Vinchin-серверов: ${vin.length} из ${clients.length} клиентов. Обновляется по отчётам агентов (Vinchin — раз в 5 минут). Подтверждение сработки (кнопка «Подтвердить» на тревоге) делает её легитимной для всех клиентов.</div>` +
        order.map(cid => `<h2 style="margin:14px 0 8px"><a href="#/client/${cid}">${esc(clName(cid))}</a></h2><div class="card"><table class="bk"><tr><th>Сервер</th><th>Задание</th><th>Последняя копия</th><th>Файл и размер</th><th>Состояние</th></tr>${byClient[cid].map(j => backupRow(j, j.verdict, s, `<td><a href="#/agent/${j.agentId}" title="Страница агента: правила копий, журнал, действия">${esc(j.agent || '—')}</a>${j.online ? '' : ' <span class="badge warn">не на связи</span>'}</td>`)).join('')}</table></div>`).join('');
    }).catch(e => { el.textContent = e.message; });
  },
};

// support of the agent's Windows (modernize.go) — a row of «Система»
// rdpKv: статус удалённого рабочего стола из отчёта агента (1.0.51)
function rdpKv(rdp) {
  if (!rdp) return '';
  const kv = (k, v) => v ? `<div>${k}</div><div>${v}</div>` : ''; // как в соседних функциях: значение содержит разметку, esc не нужен (1.0.59)
  const port = rdp.port && rdp.port !== 3389 ? ':' + rdp.port : '';
  return kv('RDP', rdp.enabled ? `включён${port} · ${rdp.nla ? 'NLA ✓' : '<span style="color:var(--warn)">NLA выключен ⚠</span>'}` : `выключен${port}`);
}
// amsiKv: состояние AMSI из отчёта агента (1.0.169) — строка «Система».
// Цвет по состоянию, как в панели действий: включён — норма, выключен — красным.
function amsiKv(amsi) {
  if (!amsi) return '';
  const kv = (k, v) => v ? `<div>${k}</div><div>${v}</div>` : '';
  return kv('AMSI', amsi.enabled ? `включён · провайдеров: ${amsi.providers}` : '<span style="color:var(--err)">выключен</span>');
}
// remoteKv: ID удалённого доступа из отчёта агента (1.0.90) — ссылка открывает
// установленную на рабочем месте администратора программу подключения.
function remoteKv(r) {
  const row = (k, v, scheme) => v ? `<div>${k}</div><div><a href="${scheme}://${esc(v)}" title="Открыть в программе подключения — она должна быть установлена на этом компьютере">${esc(v)}</a> <span class="copy" data-copy="${esc(v)}" title="Копировать ID">копировать</span></div>` : '';
  return row('RustDesk ID', r.rustdeskId, 'rustdesk') + row('AnyDesk ID', r.anydeskId, 'anydesk');
}
function osLifeKv(o) {
  if (!o) return '';
  const d = o.end ? new Date(o.end + 'T00:00').toLocaleDateString('ru-RU') : '';
  const t = o.state === 'expired' ? `<b class="errc">закончилась${d ? ' ' + d : ''}</b>` : o.state === 'soon' ? `<b class="warnc">до ${d} (осталось ${o.daysLeft} дн.)</b>` : d ? `до ${d}` : 'поддерживается';
  return `<div>Поддержка ОС</div><div>${t}${o.action ? `<div class="small muted">${esc(o.action)}</div>` : ''}</div>`;
}
// ---------------------------------------------------------------- agent extras
const CMD_TITLES = { 'service-restart': 'Перезапуск службы', 'service-start': 'Запуск службы', 'service-stop': 'Остановка службы', 'clean-temp': 'Очистка временных файлов', 'spooler-clean': 'Очистка очереди печати', 'rustdesk-install': 'Установить RustDesk', reboot: 'Перезагрузка', 'reboot-cancel': 'Отмена перезагрузки', 'flush-dns': 'Сброс кэша DNS', refresh: 'Обновить данные', 'update-agent': 'Обновление агента', 'lan-scan': 'Сканировать сеть',
  'wu-scan': 'Проверка обновлений Windows', 'wu-install': 'Установка обновлений Windows', 'wu-cancel': 'Отмена установки обновлений Windows', 'sw-scan': 'Опись программ', 'sw-uninstall': 'Удаление программы', msg: 'Сообщение пользователям', 'rdp-on': 'Включение RDP', 'rdp-off': 'Выключение RDP', 'rdp-nla-on': 'Включение NLA в RDP', 'av-on': 'Включение защиты', 'av-off': 'Выключение защиты', 'amsi-on': 'Включение AMSI', 'amsi-off': 'Выключение AMSI', 'av-update': 'Обновление баз антивируса', 'av-scan': 'Быстрая проверка', 'rustdesk-uninstall': 'Удаление RustDesk', 'threat-heal': 'Лечение угрозы', 'ps-as': 'PowerShell от имени администратора' };
// msgArg encodes the message command: «<sec>|<text>» (the agent parses it).
const msgArg = (sec, text) => sec + '|' + text;
// msgModal: the on-screen message for the users of one agent (💬 on the agent
// page) — the text, the auto-close time; the result comes with the command.
function msgModal(agent, onDone) {
  modal(`<h2>💬 Сообщение пользователям «${esc(agent.hostname || '')}»</h2>
    <p class="small muted">Появится окно «Сообщение администратора» с текстом в каждом сеансе вошедшего пользователя — за компьютером и в RDP. Отправить можно на любой компьютер, включая рабочие машины пользователей (1.0.68); рассылка из карточки клиента по-прежнему идёт только на серверы. Выполняет только показ текста, ничего не запускает.</p>
    <label class="f"><span>Текст сообщения (до 1000 знаков)</span><textarea id="mm-text" rows="4" maxlength="1000" placeholder="Например: В 18:00 сервер будет перезагружен. Сохраните документы."></textarea></label>
    <label class="f"><span>Закрыть само</span><select id="mm-time"><option value="300">через 5 минут</option><option value="60">через 1 минуту</option><option value="1800">через 30 минут</option><option value="0">только кнопкой «ОК»</option></select></label>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="mm-no">Отмена</button><button class="btn primary" id="mm-ok">Показать</button></div>`);
  $('#mm-text').focus();
  $('#mm-no').onclick = closeModal;
  $('#mm-ok').onclick = async () => {
    const text = $('#mm-text').value.trim();
    if (!text) { $('#mm-text').focus(); return; }
    $('#mm-ok').disabled = true;
    try {
      await api('POST', `agents/${agent.id}/command`, { action: 'msg', arg: msgArg(+$('#mm-time').value, text) });
      closeModal();
      toast(`Сообщение поставлено в очередь — пользователь${agent.hostname ? 'ы компьютера «' + agent.hostname + '»' : 'и'} увидят его со следующим отчётом агента (до минуты)`, 'ok');
      if (onDone) onDone();
    } catch (e) { $('#mm-ok').disabled = false; toast(e.message, 'err'); }
  };
}
// psAsModal: выполнение скрипта PowerShell на компьютере от имени учётной
// записи, которую администратор вводит в окне (1.0.113). Логин и пароль
// уходят одной командой по защищённому каналу и нигде не сохраняются —
// как при установке агента.
function psAsModal(agent, onDone) {
  modal(`<h2>⌨ PowerShell-консоль «${esc(agent.hostname || '')}»</h2>
    <p class="small muted">Команды выполняются на компьютере <b>от имени учётной записи ниже</b> — её права и профиль, в том числе доступ к её сетевым ресурсам (служба агента работает от SYSTEM). Логин и пароль уходят с каждой командой по защищённому каналу и <b>нигде не сохраняются</b>; закроете окно — пароль забудется. Результат дописывается сюда, когда агент выполнит команду при ближайшем отчёте (обычно до минуты). Нужен агент 1.0.113+.</p>
    <div class="row" style="gap:8px;align-items:flex-end;margin-bottom:8px">
      <label class="f" style="flex:1;margin:0"><span>Логин</span><input id="pc-user" autocomplete="off" placeholder="DOMAIN\\admin или admin@domain.local"></label>
      <label class="f" style="flex:1;margin:0"><span>Пароль</span><input id="pc-pass" type="password" autocomplete="new-password"></label>
      <button class="btn sm" id="pc-forget" title="Очистить логин и пароль в этом окне">Забыть</button>
    </div>
    <div id="pc-out" class="mono small" style="height:300px;overflow:auto;background:rgba(0,0,0,.25);border-radius:8px;padding:10px;white-space:pre-wrap;word-break:break-word"></div>
    <div class="row" style="gap:8px;margin-top:8px">
      <input id="pc-cmd" class="mono" style="flex:1" spellcheck="false" autocomplete="off" placeholder="Команду PowerShell, например: Get-Service | Where-Object Status -eq 'Stopped'">
      <button class="btn primary" id="pc-run" title="Enter или эта кнопка — выполнить; ↑/↓ — история команд">▶ Выполнить</button>
    </div>
    <div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn" id="pc-close">Закрыть</button></div>`);
  const out = $('#pc-out'), input = $('#pc-cmd');
  const hist = [];
  let hi = -1, sent = false;
  const pend = new Map(); // id команды -> элемент статуса в выводе
  const line = html => { out.insertAdjacentHTML('beforeend', html); out.scrollTop = out.scrollHeight; };
  // стартовый вывод: команды ps-as из журнала команд агента
  const seed = (agent.commands || []).filter(c => c.action === 'ps-as').slice(-6);
  for (const c of seed) {
    const body = c.status === 'pending' || c.status === 'sent' ? '<span style="color:#aaa">⏳ в очереди…</span>'
      : c.status === 'expired' ? '<span style="color:#f66">агент не принял команду</span>'
      : c.ok ? esc(c.output || '(без вывода)') : '<span style="color:#f66">' + esc(c.output || 'ошибка') + '</span>';
    line(`<div style="opacity:.7"><span style="color:#8ad">$ ${esc(c.arg || '')}</span>\n${body}</div>`);
  }
  const poll = setInterval(async () => {
    if (!document.contains(out)) { clearInterval(poll); return; } // окно закрыли
    if (!pend.size) return;
    let d;
    try { d = await api('GET', 'agents/' + agent.id); } catch (e) { return; }
    const list = (d.agent && d.agent.commands) || [];
    for (const [id, st] of [...pend]) {
      const c = list.find(x => x.id === id);
      if (!c || (c.status !== 'done' && c.status !== 'expired')) continue;
      pend.delete(id);
      st.innerHTML = c.status === 'expired'
        ? '<span style="color:#f66">⏳ агент не принял команду (офлайн?) — повторите позже</span>'
        : c.ok ? esc(c.output || '(без вывода)')
        : '<span style="color:#f66">' + esc(c.output || 'ошибка') + '</span>';
      out.scrollTop = out.scrollHeight;
      if (onDone) onDone(); // обновить таблицу команд на странице агента
    }
  }, 4000);
  const run = async () => {
    const cmd = input.value.trim();
    const user = $('#pc-user').value.trim(), password = $('#pc-pass').value;
    if (!cmd) return;
    if (!user || !password) { toast('Укажите логин и пароль', 'err'); return; }
    input.value = '';
    hist.push(cmd); hi = -1;
    const st = document.createElement('span');
    st.style.color = '#aaa';
    st.textContent = '⏳ отправлено — агент выполнит при следующем отчёте…';
    line(`<div><span style="color:#8ad">$ ${esc(cmd)}</span>\n</div>`);
    out.lastElementChild.appendChild(st);
    out.scrollTop = out.scrollHeight;
    sent = true;
    try {
      const r = await api('POST', `agents/${agent.id}/command`, { action: 'ps-as', arg: cmd, cred: { user, password } });
      const cid = r.command && r.command.id;
      if (cid) pend.set(cid, st);
      else st.textContent = '⏳ отправлено (нет id команды — результат в таблице команд)';
    } catch (e) {
      st.innerHTML = '<span style="color:#f66">' + esc(e.message) + '</span>';
    }
  };
  input.onkeydown = e => {
    if (e.key === 'Enter') { e.preventDefault(); run(); }
    else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (hist.length && hi < hist.length - 1) { hi++; input.value = hist[hist.length - 1 - hi]; }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (hi > 0) { hi--; input.value = hist[hist.length - 1 - hi]; }
      else if (hi === 0) { hi = -1; input.value = ''; }
    }
  };
  $('#pc-run').onclick = run;
  $('#pc-forget').onclick = () => { $('#pc-user').value = ''; $('#pc-pass').value = ''; $('#pc-pass').focus(); };
  $('#pc-close').onclick = () => { clearInterval(poll); closeModal(); if (sent && onDone) onDone(); };
  input.focus();
}
// agents run "update-agent" since 1.0.12; verLess is defined above
const devBuild = () => String(S.st?.version || '').startsWith('0.0.0');
const agentOld = v => !!v && !devBuild() && verLess(String(v), String(S.st?.version || ''));
const APP_KIND = { '1c': '1С:Предприятие', '1c-rphost': '1С rphost', '1c-ras': '1С: сервер администрирования (RAS)', '1c-crserver': '1С: хранилище конфигураций',
  '1c-license': '1С: сервер лицензий', hasp: 'HASP (ключи 1С)', mssql: 'MS SQL Server', 'mssql-agent': 'SQL Agent', postgres: 'PostgreSQL',
  'kerio-connect': 'Kerio Connect (почта)', 'kerio-vpn': 'Kerio VPN', kerio: 'Kerio', iis: 'IIS (веб-публикация)', apache: 'Apache (веб-публикация)',
  'rds-license': 'Лицензирование RDS', rdgateway: 'Шлюз RD', ad: 'Active Directory', dns: 'DNS-сервер', dhcp: 'DHCP-сервер', custom: 'Служба' };
const APP_STATE = { Running: 'работает', Stopped: 'остановлена', NotFound: 'не найдена', 'Start Pending': 'запускается', 'Stop Pending': 'останавливается', Paused: 'приостановлена' };
async function updateAllAgents() {
  if (!(await confirmBox(`Обновить все агенты старше ${S.st?.version || ''}? Каждый агент при следующем отчёте скачает новую версию с GitHub и перезапустит службу (перерыв около минуты).`, 'Обновить'))) return;
  const r = await act(() => api('POST', 'agents/update-all'));
  const li = (t, l) => l.length ? `<h3>${t}: ${l.length}</h3><ul class="small">${l.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : '';
  modal(`<h2>Обновление агентов до ${esc(r.target)}</h2>
    ${r.queued.length + r.old.length + r.noCmd.length + (r.light || []).length ? '' : '<p>Все агенты уже последней версии.</p>'}
    ${li('Лёгкая версия (только мониторинг) — сама не обновляется: запустите на сервере установщик лёгкой версии нового релиза (скрипт — в карточке клиента, вкладка «Агент мониторинга»)', r.light || [])}
    ${li('Команда поставлена в очередь', r.queued)}${r.offline.length ? `<p class="small muted">Из них сейчас не на связи: ${r.offline.length} — обновятся, когда выйдут на связь.</p>` : ''}
    ${li('Старше 1.0.12 — обновятся сами (через 2 минуты после запуска службы и каждые 6 часов) или после перезапуска службы NetMonitorAgent', r.old)}
    ${li('Удалённые команды на сервере выключены (так по умолчанию при установке) или нет TLS — команду поставить нельзя, но агент обновится сам', r.noCmd)}${r.noCmd.length ? `<p class="small muted">Автообновление агента не зависит от удалённых команд. Агенты 1.0.38 и новее узнают о новой версии из ответа Zentrix CSL и обновляются в течение получаса после её выхода (агенты за главным агентом — тоже, файлы берутся через него). Более старые проверяют обновление раз в 6 часов и через 2 минуты после запуска службы — чтобы обновить сразу, перезапустите службу NetMonitorAgent или выполните на сервере <code>NetMonitorAgent.exe update</code>. Разрешить команды: переустановить агент с галочкой «Разрешить удалённые команды» или <code>NetMonitorAgent.exe config --commands true</code>.</p>` : ''}
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn primary" id="au-ok">OK</button></div>`);
  $('#au-ok').onclick = closeModal;
  views.agents.refresh();
}
// msgModalClient: the message to all computers of the client (💬 on the
// client card): one text — the server queues the command for every agent.
function msgModalClient(c) {
  modal(`<h2>💬 Сообщение пользователям «${esc(c.name)}»</h2>
    <p class="small muted">Появится окно «Сообщение администратора» с текстом на серверах клиента, где установлен агент, — в каждом сеансе вошедшего пользователя (1.0.67: на компьютеры пользователей плашки не выводятся). Показывается только текст, ничего не запускается.</p>
    <label class="f"><span>Текст сообщения (до 1000 знаков)</span><textarea id="mm-text" rows="4" maxlength="1000" placeholder="Например: Сегодня в 19:00 будет отключён интернет на 10 минут."></textarea></label>
    <label class="f"><span>Закрыть само</span><select id="mm-time"><option value="300">через 5 минут</option><option value="60">через 1 минуту</option><option value="1800">через 30 минут</option><option value="0">только кнопкой «ОК»</option></select></label>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="mm-no">Отмена</button><button class="btn primary" id="mm-ok">Показать</button></div>`);
  $('#mm-text').focus();
  $('#mm-no').onclick = closeModal;
  $('#mm-ok').onclick = async () => {
    const text = $('#mm-text').value.trim();
    if (!text) { $('#mm-text').focus(); return; }
    $('#mm-ok').disabled = true;
    try {
      const r = await api('POST', `clients/${c.id}/msg`, { text, timeout: +$('#mm-time').value });
      closeModal();
      const n = (r.queued || []).length;
      toast(n ? `Сообщение отправлено на ${n} комп.: ${r.queued.join(', ')}` : 'Компьютеров с агентом не нашлось', n ? 'ok' : 'warn');
    } catch (e) { $('#mm-ok').disabled = false; toast(e.message, 'err'); }
  };
}
// helpAskModal: запрос согласия пользователя на удалённое управление (1.0.73).
// Администратор не ждёт заявки «Позвать администратора»: на экране пользователя
// появляется окно «Разрешить?» (Да/Нет, 2 минуты); «Да» открывает панель
// управления, «Нет»/таймаут — отказ, запросить можно снова.
async function helpAskModal(agentId, name) {
  if (HELP) { toast('Уже открыта панель удалённого управления — закройте её сначала', 'warn'); return; }
  let token = '';
  try {
    const r = await api('POST', `help/${encodeURIComponent(agentId)}/ask`, {});
    token = r.token || '';
  } catch (e) { toast(e.message, 'err'); return; }
  modal(`<h2>🔓 Запрос доступа: <span class="mono">${esc(name)}</span></h2>
    <p class="small muted">На экране пользователя (за компьютером и в RDP) появится окно «Разрешить?» с кнопками «Да» и «Нет», закроется само через 2 минуты. Пока пользователь не ответил, экран и управление недоступны.</p>
    <p id="ha-state" class="small">⏳ Ожидание ответа пользователя…</p>
    <div class="row" style="justify-content:flex-end"><button class="btn" id="ha-close">Отмена</button></div>`);
  $('#ha-close').onclick = closeModal;
  const t0 = Date.now();
  const timer = setInterval(async () => {
    if ($('#modal').classList.contains('hidden') || !token) { clearInterval(timer); return; }
    if (Date.now() - t0 > 170000) { clearInterval(timer); return; } // сервер сам закроет запрос
    let st;
    try { st = await api('GET', `help/${encodeURIComponent(agentId)}/access`); } catch (e) { return; }
    if (!st || st.token !== token) return;
    if (st.state === 'granted') {
      clearInterval(timer);
      closeModal();
      toast('Пользователь разрешил доступ — открываю управление', 'ok');
      // Direct consent is bound to the session that answered the box. Pass
      // the call id from the server so help/start reopens exactly that
      // consented session instead of guessing a caller.
      helpStart(agentId, st.callId || '');
    } else if (st.state === 'denied') {
      clearInterval(timer);
      $('#ha-state').innerHTML = '<b style="color:var(--err)">Пользователь отказал в доступе.</b> Окно закрыто; запросить снова можно в любой момент кнопкой «🔓 Запросить доступ».';
      $('#ha-close').textContent = 'Закрыть';
    } else if (st.state === 'timeout') {
      clearInterval(timer);
      $('#ha-state').innerHTML = '<b>Нет ответа за 2 минуты</b> — пользователь не нажал кнопку (ушёл от компьютера или не увидел окно). Можно запросить снова.';
      $('#ha-close').textContent = 'Закрыть';
    }
  }, 2000);
}
// helpStart: открыть панель удалённого управления компьютером из заявки
// «Help me please» (1.0.67). Подключается к экрану, даёт мышь/клавиатуру,
// терминал и чат — всё по существующему защищённому каналу агента, как
// AnyDesk, но без сторонних программ. Пользователь давал согласие, отправляя
// заявку; может отменить доступ со своей стороны.
let HELP = null; // active pane state { agentId, gen, sid, screenW, screenH, timer }

// frameStaleText (1.0.80): кадры экрана не приходят, хотя сессия жива — раньше
// панель молчала на «экран…» навсегда. Честный статус: агент старше 1.0.67
// (поток экрана не умеет) или кадры прервались.
function frameStaleText(H) {
  if (!H || !H.screenOn) return '';
  const now = Date.now();
  // коротко: подробная причина живёт в строке диагностики под экраном (#hp-diag),
  // длинный текст в бейдже смял заголовок панели (1.0.83)
  if (H.frameAt) return now - H.frameAt > 60000 ? 'кадры не приходят' : '';
  return now - H.started > 30000 ? 'кадры не приходят' : '';
}
async function helpStart(agentId, callId = "") {
  if (HELP) { toast('Уже открыта панель удалённого управления — закройте её сначала', 'warn'); return; }
  let sid = '';
  try {
    const r = await api('POST', 'help/start', { agentId, callId });
    sid = r.sid || '';
  } catch (e) { toast(e.message, 'err'); return; }
  const ag = (S.st?.agents || []).find(x => x.id === agentId);
  const name = ag ? (ag.hostname || ag.id) : agentId;
  const gen = ++S.gen;
  HELP = { agentId, gen, sid, screenW: 0, screenH: 0, screenAt: 0, started: Date.now(), frameAt: 0, screenOn: true };
  const tooOld = ag && ag.version && verLess(ag.version, '1.0.67');
  modal(`<div class="help-pane">
    <div class="help-bar">
      <h2>🖥 Удалённое управление: <span class="mono">${esc(name)}</span></h2>
      <span class="grow"></span>
      <span class="badge" id="hp-status">подключение…</span>
      <button class="btn sm" id="hp-refresh" title="Обновить экран">🔄</button>
      <button class="btn sm" id="hp-size" aria-pressed="false" title="Развернуть окно удалённого управления">⛶ Развернуть</button>
      <button class="btn sm" id="hp-end" title="Завершить сессию: администратор больше не видит экран и не управляет компьютером">⏹ Завершить</button>
      <button class="btn sm" id="hp-close">✕</button>
    </div>
    <div class="small muted help-resize-hint">Размер окна: потяните за правый нижний угол или нажмите «Развернуть».</div>
      ${tooOld ? `<div class="banner" id="hp-warn"><span>⚠ Агент ${esc(ag.version)} старше 1.0.67 — поток экрана ещё не умеет. Нажмите «⬆ Обновить агент» на странице этого компьютера, дождитесь перезапуска агента и подключитесь снова.</span></div>` : ''}
    <div class="help-grid">
      <div class="help-screen">
        <div class="help-screen-ph" id="hp-ph">экран…</div>
        <img id="hp-img" class="hidden" alt="Экран компьютера">
        <div class="small muted" id="hp-info">щёлкните по экрану, чтобы кликнуть в этой точке (масштаб учтён автоматически)</div>
        <div class="small" id="hp-diag" style="min-height:16px"></div>
      </div>
      <div class="help-side">
        <div class="help-box">
          <div class="help-h">Терминал</div>
          <pre class="help-term" id="hp-term">— введите команду и нажмите «Выполнить» —</pre>
          <div class="row"><input class="search" id="hp-cmd" placeholder="например: ipconfig /all" autocomplete="off"><button class="btn sm primary" id="hp-run">Выполнить</button></div>
        </div>
        <div class="help-box">
          <div class="help-h">Клавиатура и ввод</div>
          <div class="row"><input class="search" id="hp-text" placeholder="набрать текст на компьютере" autocomplete="off"><button class="btn sm" id="hp-type">Ввести</button></div>
          <div class="row" style="margin-top:6px">
            ${['enter', 'esc', 'tab', 'del', 'f5'].map(k => `<button class="btn sm" data-hp-key="${esc(k)}" title="Нажать ${esc(k)}">${esc(k)}</button>`).join('')}
          </div>
        </div>
        <div class="help-box">
          <div class="help-h">Буфер обмена</div>
          <div class="row"><button class="btn sm" id="hp-clip-get" title="Скопировать содержимое буфера обмена компьютера">📥 Скопировать с компьютера</button>
          <span class="small muted" id="hp-clip-info">—</span></div>
          <div class="row" style="margin-top:6px"><input class="search" id="hp-clip" placeholder="текст для буфера обмена компьютера" autocomplete="off"><button class="btn sm" id="hp-clip-set">📤 Поместить в буфер</button></div>
        </div>
        <div class="help-box">
          <div class="help-h">Сообщения пользователю</div>
          <textarea id="hp-chat" rows="2" placeholder="сообщение появится на экране компьютера пользователя"></textarea>
          <div class="row" style="margin-top:6px"><button class="btn sm" id="hp-chat-send">Отправить</button></div>
        </div>
      </div>
    </div>
  </div>`);
  const helpBox = $('.modal-box');
  helpBox.classList.add('help-window');
  const H = HELP, A = H.agentId;
  $('#hp-size').onclick = () => {
    const expanded = helpBox.classList.toggle('help-max');
    const button = $('#hp-size');
    button.setAttribute('aria-pressed', String(expanded));
    button.textContent = expanded ? '❐ Восстановить' : '⛶ Развернуть';
    button.title = expanded ? 'Восстановить размер окна' : 'Развернуть окно удалённого управления';
  };

  function setStatus(t, cls) { const e = $('#hp-status'); if (e) { e.textContent = t; e.className = 'badge ' + (cls || ''); } }

  async function poll() {
    if (HELP !== H || S.gen !== gen) return;
    // screen
    try {
      const sc = await api('GET', `help/${encodeURIComponent(A)}/screen`);
      if (HELP !== H || S.gen !== gen) return;
      if (sc && sc.screen && sc.at !== H.screenAt) {
        H.screenAt = sc.at; H.screenW = sc.w; H.screenH = sc.h; H.frameAt = Date.now();
        const img = $('#hp-img');
        img.src = 'data:image/jpeg;base64,' + sc.screen;
        img.classList.remove('hidden');
        const ph = $('#hp-ph'); if (ph) ph.classList.add('hidden');
        const info = $('#hp-info');
        if (info) info.textContent = `размер ${sc.w}×${sc.h} · щёлкните по экрану — клик, потяните мышью — перенос указателя`;
      }
    } catch (e) { /* no frame yet */ }
    // state
    try {
      const st = await api('GET', `help/${encodeURIComponent(A)}/state`);
      if (HELP !== H || S.gen !== gen) return;
      if (!st) { setStatus('сессия завершена', 'down'); stop(); return; }
      if (st.aborted) { setStatus('пользователь отменил доступ', 'warn'); stop(); return; }
      if (st.termOut !== undefined && st.termOut) { $('#hp-term').textContent = st.termOut; }
      if (st.termDone) { $('#hp-term').textContent += '\n[готово]'; }
      if (st.clipboard !== undefined && st.clipboard) { $('#hp-clip-info').textContent = 'буфер: ' + st.clipboard; }
      H.screenOn = st.screenOn;
      setStatus(st.screenOn ? 'экран он, управление' : 'просмотр', st.screenOn ? 'taken' : 'work');
      const stale = frameStaleText(H); // 1.0.80: не молчать, когда кадры не идут
      if (stale) setStatus(stale, 'warn');
      // 1.0.82: диагностика воркера — «ничего не работает» теперь называет причину
      const dg = $('#hp-diag');
      if (dg) {
        if (st.worker === undefined) { dg.textContent = '⚠ сервер Zentrix CSL старше 1.0.82 — точной диагностики нет. Обновите сервер; причина обычно — нет активного сеанса на компьютере (подробно: журнал агента)'; dg.style.color = 'var(--warn)'; }
        else if (st.workerErr) { dg.textContent = '⚠ воркер: ' + st.workerErr; dg.style.color = 'var(--warn)'; }
        else if (!st.worker) { dg.textContent = '⚠ воркер управления не отвечает — кадры не появятся (подробности в журнале агента)'; dg.style.color = 'var(--warn)'; }
        else { dg.textContent = `воркер: сеанс ${st.workerSid || '?'}${st.workerWho ? ' · ' + st.workerWho : ''}`; dg.style.color = ''; }
      }
    } catch (e) { setStatus('нет связи', 'warn'); }
  }

  function stop() {
    if (H.timer) clearInterval(H.timer);
    H.timer = null;
    if (HELP === H) { HELP = null; closeModal(); poll(); }
  }

  $('#hp-close').onclick = () => { stop(); };
  $('#hp-refresh').onclick = () => poll();
  $('#hp-end').onclick = async () => {
    try { await api('POST', `help/${encodeURIComponent(A)}/end`, {}); toast('Сессия удалённого управления завершена', 'ok'); } catch (e) { toast(e.message, 'err'); }
    stop();
  };
  // click on the screen -> click at the mapped screen coordinates
  const img = $('#hp-img');
  img.addEventListener('click', e => {
    if (!H.screenW || !H.screenH) return;
    const r = img.getBoundingClientRect();
    const sx = Math.round((e.clientX - r.left) * H.screenW / r.width);
    const sy = Math.round((e.clientY - r.top) * H.screenH / r.height);
    if (sx < 0 || sy < 0) return;
    api('POST', `help/${encodeURIComponent(A)}/input`, { kind: 'click', x: sx, y: sy }).catch(() => {});
  });
  // drag the screen to move the pointer (mouse move follows)
  let dragging = false;
  img.addEventListener('mousedown', e => { dragging = true; });
  window.addEventListener('mousemove', e => {
    if (!dragging) return;
    const r = img.getBoundingClientRect();
    if (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom) return;
    const sx = Math.round((e.clientX - r.left) * H.screenW / r.width);
    const sy = Math.round((e.clientY - r.top) * H.screenH / r.height);
    api('POST', `help/${encodeURIComponent(A)}/input`, { kind: 'move', x: sx, y: sy }).catch(() => {});
  });
  window.addEventListener('mouseup', () => { dragging = false; });

  $('#hp-run').onclick = () => {
    const line = $('#hp-cmd').value.trim();
    if (!line) return;
    $('#hp-term').textContent = '$ ' + line + '\n…';
    api('POST', `help/${encodeURIComponent(A)}/term`, { line }).catch(e => toast(e.message, 'err'));
    $('#hp-cmd').value = '';
  };
  $('#hp-cmd').addEventListener('keydown', e => { if (e.key === 'Enter') $('#hp-run').click(); });
  $('#hp-type').onclick = () => {
    const t = $('#hp-text').value;
    if (!t) return;
    api('POST', `help/${encodeURIComponent(A)}/input`, { kind: 'text', text: t }).catch(e => toast(e.message, 'err'));
    $('#hp-text').value = '';
  };
  $('#hp-text').addEventListener('keydown', e => { if (e.key === 'Enter') $('#hp-type').click(); });
  $$('#modal [data-hp-key]').forEach(b => b.onclick = () => {
    api('POST', `help/${encodeURIComponent(A)}/input`, { kind: 'key', key: b.dataset.hpKey }).catch(() => {});
  });
  $('#hp-chat-send').onclick = () => {
    const t = $('#hp-chat').value.trim();
    if (!t) return;
    api('POST', `help/${encodeURIComponent(A)}/chat`, { text: t }).catch(e => toast(e.message, 'err'));
    $('#hp-chat').value = '';
  };
  $('#hp-clip-get').onclick = () => {
    api('GET', `help/${encodeURIComponent(A)}/clipboard`).then(() => toast('Запрос на чтение буфера обмена отправлен', 'ok')).catch(e => toast(e.message, 'err'));
  };
  $('#hp-clip-set').onclick = () => {
    const t = $('#hp-clip').value;
    if (!t) return;
    api('POST', `help/${encodeURIComponent(A)}/clipboard`, { text: t }).then(() => { toast('Текст отправлен в буфер обмена компьютера', 'ok'); $('#hp-clip').value = ''; }).catch(e => toast(e.message, 'err'));
  };
  $('#hp-clip').addEventListener('keydown', e => { if (e.key === 'Enter') $('#hp-clip-set').click(); });

  poll();
  H.timer = setInterval(poll, 2000);
}

async function agentCommand(agent, action, arg) {
  if (action === 'msg') return msgModal(agent, () => views.agent.refresh());
  if (action === 'ps-as') return psAsModal(agent, () => views.agent.refresh());
  const host = agent.hostname;
  const title = CMD_TITLES[action] + (arg ? ' «' + arg + '»' : '');
  if (action === 'reboot') {
    const ok = await new Promise(res => {
      modal(`<h2>⚠ Перезагрузка сервера</h2><p>Сервер <b>${esc(host)}</b> будет перезагружен через 2 минуты (пользователи увидят предупреждение). Отменить можно кнопкой «Отменить перезагрузку».</p>
        <label class="f"><span>Для подтверждения введите имя сервера: ${esc(host)}</span><input id="rb-name" autocomplete="off"></label>
        <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="rb-no">Отмена</button><button class="btn danger solid" id="rb-yes" disabled>Перезагрузить</button></div>`);
      $('#rb-name').oninput = e => $('#rb-yes').disabled = e.target.value.trim().toLowerCase() !== host.toLowerCase();
      $('#rb-no').onclick = () => { closeModal(); res(false); };
      $('#rb-yes').onclick = () => { closeModal(); res(true); };
    });
    if (!ok) return;
  } else if (action === 'update-agent') {
    if (!(await confirmBox(`Обновить агент на сервере ${host}? Агент скачает новую версию с GitHub (нужен доступ сервера к github.com), заменит себя и перезапустит службу — перерыв в мониторинге около минуты.`, 'Обновить'))) return;
  } else if (action === 'sw-uninstall') {
    if (!(await confirmBox(`Удалить программу «${arg}» с компьютера ${host}? Агент найдёт её в реестре Windows и запустит удаление (для MSI — тихую деинсталляцию). После запуска отменить нельзя — при необходимости переустанавливайте.`, 'Удалить'))) return;
  } else if (action !== 'refresh' && !(await confirmBox(`${title} на сервере ${host}?`, 'Выполнить'))) return;
  const r = await act(() => api('POST', `agents/${agent.id}/command`, { action, arg }));
  toast(`Команда поставлена в очередь — агент выполнит её при следующем отчёте (до ${r.waitSec} с)`, 'ok');
  views.agent.refresh();
}
// backup sources: kind names, row of the agent page, the verdict badge
const BK_KIND = { folder: 'папка', wsb: 'Windows Server Backup', veeam: 'Veeam', task: 'Планировщик заданий', vinchin: 'Vinchin Backup' };
const isZeroT = t => !t || String(t).startsWith('0001');
function bkSize(b) {
  if (!b.sized && !b.size) return '';
  const parts = [];
  if (b.sized) parts.push(`последний: <b>${b.growing ? 'записывается…' : gbAuto(b.newestSize || 0)}</b>`);
  if (b.typicalSize) parts.push(`обычно ${gbAuto(b.typicalSize)}`);
  if (b.files > 1) parts.push(`всего ${gbAuto(b.size)} в ${b.files} файлах`);
  if (b.total) parts.push(`свободно ${gbAuto(b.free)} из ${gbAuto(b.total)}`);
  return parts.join(' · ');
}
function bkBadge(v, b, s) {
  if (!v) { // old server answer: age only
    const maxH = b.maxAgeHours || s.backupMaxAgeHours || 30;
    const age = isZeroT(b.last) ? Infinity : (Date.now() - new Date(b.last)) / 3600e3;
    v = b.error ? { sev: 'warning', status: b.error } : /fail/i.test(b.result || '') ? { sev: 'critical', status: 'ошибка' } : age > maxH ? { sev: 'warning', status: 'устарела' } : { sev: 'ok', status: 'в норме' };
  }
  return `<span class="badge ${v.sev === 'ok' ? 'ok' : v.sev === 'critical' ? 'err' : 'warn'}">${esc(v.status)}</span>`;
}
function backupRow(b, v, s, extra) {
  const maxH = b.maxAgeHours || s.backupMaxAgeHours || 30;
  const last = isZeroT(b.last) && b.kind === 'task' ? b.lastRun : b.last;
  const age = isZeroT(last) ? Infinity : (Date.now() - new Date(last)) / 3600e3;
  const norm = b.noAge ? (isZeroT(b.next) ? '' : 'следующий запуск ' + fmtTime(b.next)) : `норма: не старше ${maxH} ч${b.minMB ? ', не меньше ' + b.minMB + ' МБ' : ''}`;
  return `<tr>${extra || ''}<td><b>${esc(b.name)}</b><div class="small muted">${BK_KIND[b.kind] || esc(b.kind)}${b.path ? ' · ' + esc(b.path) : ''}</div></td>
    <td>${fmtTime(last)}<div class="small muted">${age < Infinity ? dur(age * 3600) + ' назад' : ''}</div>${b.kind === 'vinchin' && !isZeroT(b.lastRun) && !isZeroT(last) && Math.abs(new Date(b.lastRun) - new Date(last)) > 6e4 ? `<div class="small muted">последний запуск: ${fmtTime(b.lastRun)}</div>` : ''}</td>
    <td>${b.newest ? `<span class="mono small">${esc(b.newest)}</span>` : ''}<div class="small muted">${bkSize(b)}</div></td>
    <td>${bkBadge(v, b, s)}${canMute() ? ` <button class="btn sm" data-bk-ignore="${esc(b.name)}" title="Больше не отслеживать эту резервную копию (навсегда)">🔕</button>` : ''}${v && v.message ? `<div class="small">${esc(v.message)}</div>` : b.message ? `<div class="small muted">${esc(b.message)}</div>` : ''}${b.error ? `<div class="small" style="color:var(--err)">${esc(b.error)}</div>` : ''}<div class="small muted">${norm}</div></td></tr>`;
}
const gbAuto = v => v >= 1 << 30 ? (v / (1 << 30)).toFixed(1) + ' ГБ' : v >= 1 << 20 ? (v / (1 << 20)).toFixed(1) + ' МБ' : v >= 1024 ? Math.round(v / 1024) + ' КБ' : v + ' Б';

// agentExtras: карточка агента — «Удалённые действия», службы, базы.
// Цвета кнопок-состояний (RDP / Защита / AMSI, 1.0.169): 🟢 primary —
// состояние БЕЗОПАСНО (защита включена, RDP выключен, AMSI включён),
// 🔴 — небезопасно. Раньше «Защита включена — выключить» горела красным,
// как будто включённая защита — проблема; пользователь просил логику.
function agentExtras(a, r, verdicts, brEdit) {
  const s = S.st?.settings || {};
  // рабочий ПК (та же логика, что agentIsPC на сервере): RustDesk ставится
  // и проверяется только на ПК (1.0.163); на серверах его убирают при
  // обновлении агента
  const isPc = a.kind === 'pc' || (a.kind !== 'server' && !/server/i.test(r.os || ''));
  // 1.0.291: у клиента выключено распространение RustDesk — кнопки установки нет
  const rdOff = !!((S.st?.clients || []).find(c => c.id === a.clientId) || {}).rustdeskOff;
  // Linux-агент (1.0.203): Windows-only карточки и действия не показываются —
  // на Vinchin и других Linux-серверах у них не было данных и они только путали
  const isLinux = /linux/i.test(r.os || '');
  const fc = Object.fromEntries((a.forecasts || []).map(f => [f.mount, f]));
  const backups = (r.backups || []).map(b => backupRow(b, verdicts?.[b.name], s)).join('');
  const memTotalMB = (r.memTotal || 0) / 1048576;
  const apps = (r.apps || []).map(ap => {
    const run = /running/i.test(ap.state), auto = /auto/i.test(ap.startMode || '');
    const bad = !run && (auto || ap.watched || ap.state === 'NotFound');
    const mem = ap.memMB ? (ap.memMB >= 1024 ? (ap.memMB / 1024).toFixed(1) + ' ГБ' : ap.memMB.toFixed(0) + ' МБ') : '';
    const share = ap.kind === '1c-rphost' && memTotalMB ? Math.round(ap.memMB * 100 / memTotalMB) : 0;
    return `<tr><td><b>${esc(ap.kind === 'custom' ? ap.display || ap.name : APP_KIND[ap.kind] || ap.kind)}</b>${ap.watched ? ' <span class="badge" title="Из списка служб в карточке клиента">в списке</span>' : ''}<div class="small muted">${esc(ap.display || ap.name)}${ap.startMode && !auto ? ' · запуск: ' + esc({ Manual: 'вручную', Disabled: 'отключена' }[ap.startMode] || ap.startMode) : ''}</div></td>
    <td><span class="badge ${run ? 'ok' : bad ? 'err' : 'warn'}">${esc(APP_STATE[ap.state] || ap.state || '')}</span>${ap.count ? ` <span class="small">процессов: ${ap.count}</span>` : ''}</td>
    <td class="small">${ap.version ? esc(ap.version) : ''}</td>
    <td class="small">${mem}${share ? ` <span class="${share >= (S.st?.settings?.rphostWarnPct || 75) ? 'warnc' : 'muted'}">(${share}% ОЗУ)</span>` : ''}${ap.maxMB ? `<div class="muted">самый большой: ${(ap.maxMB / 1024).toFixed(1)} ГБ</div>` : ''}</td>
    <td>${ap.kind !== '1c-rphost' && ap.state !== 'NotFound' && r.commandsEnabled ? `<button class="btn sm" data-cmd="${run ? 'service-restart' : 'service-start'}" data-arg="${esc(ap.name)}" title="${run ? 'Перезапустить' : 'Запустить'} службу «${esc(ap.display || ap.name)}» (имя службы: ${esc(ap.name)})">${run ? '⟳ Перезапустить' : '▶ Запустить'}</button>` : ''}</td></tr>`;
  });
  const dbs = (r.databases || []).map(db => `<tr><td><b>${esc(db.name)}</b><div class="small muted">${esc(db.instance === '.' ? 'MSSQLSERVER' : db.instance)} · ${esc(db.recovery || '')}</div></td>
    <td><span class="badge ${!db.state || /online/i.test(db.state) ? 'ok' : 'err'}">${esc(db.state || '')}</span></td>
    <td>${(db.dataMB / 1024).toFixed(2)} ГБ</td><td class="${db.logMB > 1024 && db.logMB > db.dataMB ? 'warnc' : ''}">${(db.logMB / 1024).toFixed(2)} ГБ</td>
    <td class="small">${db.backupKnown ? fmtTime(db.lastFull) : '<span class="muted">нет доступа к msdb</span>'}${db.recovery === 'FULL' && db.backupKnown ? `<div class="muted">журнал: ${fmtTime(db.lastLog)}</div>` : ''}</td></tr>`);
  const cmds = (a.commands || []).slice().reverse().slice(0, 12).map(c => `<tr><td class="small">${fmtTime(c.created, true)}</td><td><b>${esc(CMD_TITLES[c.action] || c.action)}</b>${c.arg ? ' <span class="mono small" title="' + esc(c.arg) + '">' + esc(c.action === 'msg' ? c.arg.replace(/^\d+\|/, '') : c.arg.length > 300 ? c.arg.slice(0, 300) + '…' : c.arg) + '</span>' : ''}</td>
    <td><span class="badge ${c.status === 'done' ? (c.ok ? 'ok' : 'err') : c.status === 'expired' ? 'err' : 'warn'}">${{ pending: 'в очереди', sent: 'выполняется', done: c.ok ? 'выполнено' : 'ошибка', expired: 'агент не забрал' }[c.status] || c.status}</span></td>
    <td class="small pre">${esc(c.output || '')}</td></tr>`);
  const stoppedBtns = r.commandsEnabled ? (r.stoppedServices || []).slice(0, 8).map(sv => `<button class="btn sm" data-cmd="service-start" data-arg="${esc(sv.name)}" title="Запустить службу «${esc(sv.display)}» (имя службы: ${esc(sv.name)})">▶ ${esc(sv.display)}</button>`).join(' ') : '';
  return {
    fc,
    html: `
    ${backups || r.backupsChecked || brEdit ? `<div class="card"><div class="row"><h2 style="margin:0">Резервные копии</h2><span class="grow"></span>${!a.source && r.commandsEnabled ? `<button class="btn sm primary" data-cmd="refresh" title="Запросить у агента полный отчёт сейчас: задания резервного копирования, состояние сервера, службы и диски. Результат появится после следующего отчёта агента">📄 Запросить отчёт</button>` : ''}${(r.backups || []).some(b => b.kind === 'vinchin') ? `<button class="btn sm" id="bj-reconcile" title="Сверить задания с консолью Vinchin: агент переспросит историю сейчас, а тревоги заданий, которых в консоли больше нет (переименованы или удалены), будут закрыты">🔄 Сверить задания</button>` : ''}${brEdit ? `<button class="btn sm" id="ag-brules" title="Правила резервных копий клиента (папки и Vinchin) — редактируются прямо здесь">✏️ Правила копий</button>` : ''}</div>${backups ? `<table class="bk"><tr><th>Задание</th><th>Последняя копия</th><th>Файл и размер</th><th>Состояние</th></tr>${backups}</table>` : `<div class="muted">Заданий нет. ${brEdit ? 'Нажмите «✏️ Правила копий»: правило Vinchin (логин и пароль консоли) задаётся прямо здесь — агент начнёт проверять каждый проект резервного копирования.' : 'Папки с бэкапами и задания Vinchin задаются в карточке клиента (Редактировать → «Резервные копии»);'} Windows Server Backup, Veeam и задания Планировщика с бэкапами определяются автоматически.</div>`}</div>` : ''}
    ${!isLinux && (apps || dbs || r.dbError) ? `<div class="card"><h2>Службы, 1С и базы данных</h2>${apps ? `<table><tr><th>Служба</th><th>Состояние</th><th>Версия</th><th>Память</th><th></th></tr>${moreBlock(apps, 'службы', 8)}</table>` : ''}
      ${dbs ? `<h3>Базы MS SQL</h3><table><tr><th>База</th><th>Состояние</th><th>Данные</th><th>Журнал</th><th>Полная копия</th></tr>${moreBlock(dbs, 'базы', 8)}</table>` : ''}
      ${r.dbError ? `<div class="small" style="color:var(--warn);margin-top:6px">SQL: ${esc(r.dbError)}. Агент работает от имени LocalSystem — дайте ему права на чтение (роль public + VIEW SERVER STATE) или игнорируйте.</div>` : ''}</div>` : ''}
    ${a.source ? '' : `<div class="card"><h2>Удалённые действия</h2>
      ${r.commandsEnabled ? `<div class="row">
        <button class="btn sm" data-cmd="refresh" title="Агент сразу соберёт полные данные (диски, службы, бэкапы, обновления) и пришлёт их со следующим отчётом">⟳ Обновить данные</button>${isLinux ? '' : '<button class="btn sm" data-cmd="flush-dns" title="Очистить кэш DNS на сервере (ipconfig /flushdns) — если сервер «не видит» сайт или компьютер после смены адреса">Сброс DNS</button>'}
        ${verLess(r.agentVersion || '', '1.0.12') ? '' : `<button class="btn sm${agentOld(r.agentVersion) ? ' primary' : ''}" data-cmd="update-agent" title="Агент сразу проверит GitHub и, если есть новая версия, обновится и перезапустится">⬆ Обновить агент${agentOld(r.agentVersion) ? ' до ' + esc(S.st.version) : ''}</button>`}
        ${isLinux ? '' : '<button class="btn sm" data-cmd="clean-temp" title="Удалить временные файлы старше суток из папок TEMP Windows и пользователей — освобождает место на диске C:">🧹 Очистить TEMP (старше суток)</button>'}
        ${r.rdp ? (r.rdp.enabled
          ? `<button class="btn sm" data-cmd="rdp-off" title="Выключить удалённый рабочий стол: fDenyTSConnections=1 и правила брандмауэра «Удалённый рабочий стол». Сейчас: RDP включён (порт ${r.rdp.port || 3389}${r.rdp.nla ? ', NLA ✓' : ', без NLA ⚠'})">🔴 RDP включён — выключить</button>`
          : `<button class="btn sm primary" data-cmd="rdp-on" title="Включить удалённый рабочий стол (fDenyTSConnections=0) и правила брандмауэра «Удалённый рабочий стол». Сейчас: RDP выключен">🟢 RDP выключен — включить</button>`) : ''}
        ${r.rdp && !r.rdp.nla ? `<button class="btn sm" data-cmd="rdp-nla-on" title="Включить проверку учётных данных на уровне сети (NLA) в RDP: подбор пароля станет невозможен до входа. Старые клиенты (Windows XP/7 без обновлений) подключаться не смогут">🔑 Включить NLA в RDP</button>` : ''}
        ${r.antivirus && r.antivirus.name ? (r.antivirus.enabled && r.antivirus.realTime
          ? `<button class="btn sm primary" data-cmd="av-off" title="Выключить защиту в реальном времени (Set-MpPreference -DisableRealtimeMonitoring $true). Сейчас: защита включена. Команда из панели не поднимет тревогу «отключение защиты» — она останется в журнале команд. Откажет политика или защита от подделки — причина будет в выводе">🟢 Защита включена — выключить</button>`
          : `<button class="btn sm" data-cmd="av-on" title="Включить защиту Microsoft Defender в реальном времени (Set-MpPreference -DisableRealtimeMonitoring $false); если служба остановлена — запустить. Сейчас: защита ВЫКЛЮЧЕНА. Откажет, если защитой управляет политика или другой антивирус">🔴 Защита выключена — включить</button>`)
          + `<button class="btn sm" data-cmd="av-update" title="Обновить базы Microsoft Defender (Update-MpSignature), обычно 1–2 минуты">⬇ Обновить базы</button><button class="btn sm" data-cmd="av-scan" title="Запустить быструю проверку Microsoft Defender — в фоне, отчёт агента не задерживается">🔍 Быстрая проверка</button>` : ''}
        ${r.amsi ? (r.amsi.enabled
          ? `<button class="btn sm primary" data-cmd="amsi-off" title="Выключить AMSI: переименовать ключ провайдеров HKLM\\SOFTWARE\\Microsoft\\AMSI\\Providers в Providers.disabled — новые процессы (PowerShell и другие) сканирование не получат. Сейчас: AMSI включён (провайдеров: ${r.amsi.providers}). Защита от подделки может запретить — причина будет в выводе. Нужен агент 1.0.169+">🟢 AMSI включён — выключить</button>`
          : `<button class="btn sm" data-cmd="amsi-on" title="Включить AMSI обратно: переименовать Providers.disabled на место, а если его нет — восстановить провайдер Microsoft Defender. Сейчас: AMSI ВЫКЛЮЧЕН${r.amsi.providers === 0 ? ' (ключ провайдеров пуст)' : ' (ключ провайдеров отсутствует)'}. Нужен агент 1.0.169+">🔴 AMSI выключен — включить</button>`) : ''}
        ${isLinux ? '' : (() => {
          const w = r.winUpdate, scanning = !!(w && w.scanning);
          const pend = w && w.pending != null ? w.pending : -1;
          const checked = w && w.checkedAt && !String(w.checkedAt).startsWith('0001') ? new Date(w.checkedAt) : null;
          const stale = !checked || Date.now() - checked.getTime() > 48 * 3600e3;
          const hint = scanning ? '⏳ скан обновлений идёт'
            : pend < 0 ? '⚪ обновления ещё не проверялись'
            : pend > 0 ? `⚠ ждут установки: ${pend}${w.security ? ` (безопасности: ${w.security})` : ''}`
            : `✓ ожидающих нет${stale ? ' · проверка старая' : ''}`;
          const hot = scanning || (!stale && pend === 0) ? '' : ' primary';
          const col = scanning || (pend >= 0 && pend === 0 && !stale) ? 'muted' : 'style="color:var(--warn)"';
          return `<button class="btn sm${hot}" data-cmd="wu-scan" title="Проверить обновления Windows (Microsoft.Update.Session): агент найдёт ожидающие установки и пришлёт их в раздел «Обновления Windows». Сейчас: ${esc(hint)}">🔄 Проверить обновления Windows</button> <span class="small ${col === 'muted' ? 'muted' : ''}" ${col === 'muted' ? '' : col}>${hint}</span>`;
        })()}
        ${r.commandsEnabled && !isLinux ? `<button class="btn sm" data-cmd="msg" title="Показать окно с текстом всем вошедшим пользователям этого компьютера (за компьютером и в RDP)">💬 Сообщение пользователям</button>
        <button class="btn sm primary" id="ag-ask" title="Запросить согласие пользователя на удалённое управление: на его экране появится окно «Разрешить?» (1.0.73). После «Да» откроется панель управления">🔓 Запросить доступ</button>` : ''}
        ${isLinux ? '' : '<button class="btn sm" data-cmd="service-restart" data-ask="1" title="Перезапустить любую службу Windows на этом сервере: откроется окно, где службу можно выбрать из списка или ввести её имя">⟳ Перезапустить службу (выбрать)</button>'}
        ${isLinux ? '' : '<button class="btn sm" data-cmd="spooler-clean" title="Если печать встала: остановить диспетчер печати, удалить файлы из C:\Windows\System32\spool\PRINTERS и запустить службу заново. В выводе команды — сколько файлов удалено и состояние Spooler (нужен агент 1.0.90+)">🖨 Очистить очередь печати</button>'}
        ${isLinux ? '' : '<button class="btn sm" data-cmd="ps-as" title="Консоль PowerShell на этом компьютере: вводите команды и видите результат под каждой. Выполняются от имени введённой вами учётной записи — свои права, профиль, сетевые ресурсы домена; логин и пароль живут только в открытом окне и никуда не сохраняются (нужен агент 1.0.113+)">⌨ PowerShell-консоль</button>'}
        ${isPc && !rdOff ? `<button class="btn sm" data-cmd="rustdesk-install" title="Скачать MSI RustDesk (официальный с сайта разработчика, или свой — ссылка в Настройках) и установить молча. Если заданы адрес сервера и ключ (Настройки → «Подключение агентов»), запишет их в конфиг RustDesk и перезапустит службу. После установки ID появится в карточке «Система». При обновлении агента на этом ПК сервер запрашивает установку RustDesk автоматически, если он не установлен (агент 1.0.90+). Ставится только на рабочие ПК">⬇ Установить RustDesk</button>` : (r.rustdeskId ? `<span class="small muted" title="RustDesk ставится и проверяется только на рабочих ПК (1.0.163)">RustDesk на сервере не нужен — будет удалён при следующем обновлении агента</span>` : '')}
        ${r.rustdeskId && r.commandsEnabled && !isLinux ? '<button class="btn sm" data-cmd="rustdesk-uninstall" title="Удалить RustDesk с этого компьютера: служба и программа снимаются тихо (агент 1.0.163+). Чтобы RustDesk у клиента больше не ставился, снимите флажок «Устанавливать RustDesk» в карточке клиента">🗑 Удалить RustDesk</button>' : ''}
        ${r.rustdeskId ? `<span class="rd-open"><a class="btn sm" href="rustdesk://connection/new/${esc(r.rustdeskId)}" data-rd="${esc(r.rustdeskId)}" title="Открыть RustDesk и подставить ID ${esc(r.rustdeskId)} в окно подключения (программа должна быть установлена на этом компьютере). Если протокол не настроен и программа не откроется — ID автоматически скопируется">🟩 RustDesk</a><span class="small muted">ID: <span class="mono copy" data-copy="${esc(r.rustdeskId)}" title="Нажмите, чтобы скопировать ID клиента">${esc(r.rustdeskId)}</span></span></span>` : ''}
        <span class="grow"></span>${isLinux ? '' : '<button class="btn sm danger" data-cmd="reboot" title="Перезагрузить сервер через 2 минуты (пользователи увидят предупреждение); потребуется ввести имя сервера">⏻ Перезагрузить</button><button class="btn sm" data-cmd="reboot-cancel" title="Отменить назначенную перезагрузку, пока не прошли 2 минуты">Отменить перезагрузку</button>'}</div>
        ${stoppedBtns ? `<div class="row" style="margin-top:8px"><span class="small muted">Запустить остановленные:</span>${stoppedBtns}</div>` : ''}
        ${agentOld(r.agentVersion) && verLess(r.agentVersion || '', '1.0.12') ? `<p class="small" style="color:var(--warn)">Агент ${esc(r.agentVersion)} старше Zentrix CSL ${esc(S.st.version)}. Кнопки «Обновить агент» в этой версии ещё нет — агент обновляется сам с GitHub через 2 минуты после запуска службы и затем каждые 6 часов. Чтобы ускорить: перезапустите службу NetMonitorAgent (Перезапустить службу… → NetMonitorAgent) или переустановите агент.</p>` : ''}
        <p class="small muted">${isLinux ? 'Linux-сервер: доступны «⟳ Обновить данные» и «⬆ Обновить агент», остальные действия — Windows-only.' : 'Фиксированный набор безопасных действий; произвольные команды агент не выполняет — исключение: «⌨ PowerShell-консоль» (команды, логин и пароль вводите вы в открытом окне; учётные данные уходят с каждой командой и нигде не сохраняются).'} Команда выполняется при следующем отчёте агента.</p>`
        : isLightAgent(r) ? `<div class="small"><span class="badge">Light</span> На этом компьютере <b>лёгкая версия агента</b> — только мониторинг: удалённых команд, установки программ и самообновления в ней нет. Обновление — установщиком лёгкой версии нового релиза (вкладка «Агент мониторинга» в карточке клиента); для управления поставьте полную версию.</div>`
        : `<div class="muted small">Удалённые команды недоступны: нужен агент версии 1.0.3+, подключённый по TLS, с разрешёнными командами (<span class="mono">NetMonitorAgent.exe config --commands=true</span>).</div>`}
      ${cmds ? `<h3>Последние команды</h3><div class="tw"><table>${moreBlock(cmds, 'команды', 4)}</table></div>` : ''}</div>`}`
  };
}
// ---------------------------------------------------------------- Hyper-V
// Virtual machines of a Hyper-V host (agent 1.0.13+). Rows open a detail
// panel; the open rows survive the periodic refresh (hvOpen).
const hvOpen = new Set();
const HV_HB = { OkApplicationsHealthy: ['OK', 'ok'], OkApplicationsUnknown: ['OK', 'ok'], LostCommunication: ['нет связи', 'err'], NoContact: ['нет контакта', 'err'], Paused: ['пауза', 'warn'], Error: ['ошибка', 'err'], ApplicationCritical: ['сбой приложения', 'err'] };
const HV_ST = { Running: 'работает', Off: 'выключена', Saved: 'сохранена', Paused: 'приостановлена', Starting: 'запускается', Stopping: 'выключается', Saving: 'сохраняется', Pausing: 'приостанавливается', Resuming: 'возобновляется', FastSaved: 'сохранена', Reset: 'перезагружается', Hibernated: 'гибернация', Other: 'неизвестно' };
const HV_AUTO = { Nothing: 'не запускать', StartIfRunning: 'если работала до выключения хоста', Start: 'всегда запускать', TurnOff: 'выключить', Save: 'сохранить состояние', ShutDown: 'завершить работу ОС' };
const HV_DT = { Fixed: 'фиксированный', Dynamic: 'динамический', Differencing: 'разностный' };
function hvState(vm) {
  const crit = /Critical$/.test(vm.state), base = vm.state.replace(/Critical$/, '');
  const cls = crit ? 'err' : base === 'Running' ? 'ok' : base === 'Paused' ? 'err' : base === 'Off' || base === 'Saved' ? 'warn' : 'info';
  return `<span class="badge ${cls}">${esc(HV_ST[base] || base)}${crit ? ' — нет доступа к файлам' : ''}</span>`;
}
function hvVolumes(r) {
  // per host volume: VM files, how much the dynamic disks may still grow, free space
  const vol = {};
  for (const vm of r.hyperv.vms || []) for (const d of vm.disks || []) {
    const m = /^([A-Za-z]:)/.exec(d.path || ''); if (!m || !d.size) continue;
    const k = m[1].toUpperCase(), v = vol[k] || (vol[k] = { file: 0, grow: 0 });
    v.file += d.file || 0;
    if (d.type === 'Dynamic' || d.type === 'Differencing') v.grow += Math.max(0, (d.size || 0) - (d.file || 0));
  }
  return Object.entries(vol).map(([k, v]) => { const dk = (r.disks || []).find(x => (x.mount || '').toUpperCase().startsWith(k)); return { mount: k, ...v, free: dk ? dk.free : null }; });
}
// ---------------------------------------------------------------- «Что мониторить» (1.0.18)
// d = GET agents/{id}: checkCats, checksOff (effective), svcChoices.
function watchModal(a, d, done) {
  const cats = d.checkCats || [], off = new Set(d.checksOff || []), svcs = d.svcChoices || [];
  const cl = (S.st?.clients || []).find(c => c.id === a.clientId);
  const others = cl ? (S.st?.agents || []).filter(x => x.clientId === cl.id && x.id !== a.id && !x.source).length : 0;
  const stopped = sv => sv.state && !/^running$/i.test(sv.state);
  const stRu = { stopped: 'остановлена', startpending: 'запускается', stoppending: 'останавливается', paused: 'приостановлена', unknown: 'неизвестно' };
  const svcRow = sv => {
    const fixed = sv.global || sv.client;
    const badges = [
      sv.crashes ? `<span class="badge err">падала ${sv.crashes} раз за сутки</span>` : '',
      stopped(sv) ? `<span class="badge warn">${esc(stRu[sv.state.toLowerCase().replace(/\s/g, '')] || sv.state)}</span>` : '',
      sv.app ? '<span class="badge info">1С / SQL / важная</span>' : '',
      sv.global ? '<span class="badge" title="Список «Игнорируемые службы» в Настройках — действует для всех клиентов">игнорируется везде</span>' : '',
      sv.client ? '<span class="badge" title="Карточка клиента → «Не следить за службами»">игнорируется у клиента</span>' : '',
    ].join(' ');
    // Описание службы (Win32_Service, агент 1.0.174+) — подсказка при
    // наведении: для чего служба нужна. Старые агенты не присылают —
    // атрибута title нет.
    const hint = sv.desc ? ` title="${esc(sv.desc)}"` : '';
    return `<label class="chk wm-svc"${hint} data-q="${esc((sv.display + ' ' + sv.name).toLowerCase())}"><input type="checkbox" data-svc="${esc(sv.name)}" ${!sv.off && !fixed ? 'checked' : ''} ${fixed ? 'disabled' : ''}>
      <span><b>${esc(sv.display || sv.name)}</b> ${sv.display && sv.display !== sv.name ? `<span class="mono small muted">${esc(sv.name)}</span>` : ''} ${badges}</span></label>`;
  };
  modal(`<h2>Что мониторить на «${esc(a.hostname)}»</h2>
    <p class="small muted">Снимите галочки с того, о чём не нужно сообщать. Данные по-прежнему собираются и видны на странице сервера — отключаются только тревоги и уведомления.${a.checksSet ? '' : cl && (cl.checksOff || []).length ? ' Сейчас отмечено по умолчанию из карточки клиента.' : ''}</p>
    ${a.source ? '' : `<h3>Тип компьютера</h3>
    <select id="wm-kind" style="max-width:100%">
      <option value="" ${a.kind ? '' : 'selected'}>Определить автоматически (сейчас — ${d.autoPc ? 'рабочий компьютер' : 'сервер'})</option>
      <option value="server" ${a.kind === 'server' ? 'selected' : ''}>Сервер — тревога, если агент не на связи</option>
      <option value="pc" ${a.kind === 'pc' ? 'selected' : ''}>Рабочий компьютер — может быть выключен, тревоги нет</option></select>
    <p class="small muted" style="margin-top:4px">Рабочий компьютер выключают на ночь и в выходные, поэтому «агент не выходит на связь» для него не тревога: в списках он серый, «выключен». Если он молчит дольше ${esc(String(d.pcStaleDays || 30))} дн. (Настройки → «Подключение агентов»), в «Инвентаризации» появится отметка «давно не на связи». Автоматически сервером считаются Windows Server и главный агент, через которого работают другие. Windows 7/8/10/11 — всегда рабочий компьютер: тип «Сервер» на ней не действует (1.0.68).</p>`}
    <h3>Проверки</h3>
    <div class="wm-cats">${cats.map(c => `<label class="chk"><input type="checkbox" data-cat="${c.id}" ${off.has(c.id) ? '' : 'checked'}><span><b>${esc(c.title)}</b><div class="small muted">${esc(c.hint)}</div></span></label>`).join('')}</div>
    <h3 style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">Службы <span class="muted small">(${svcs.length})</span><span class="grow"></span>
      <input id="wm-q" placeholder="Поиск службы…" style="max-width:220px"><button class="btn sm" id="wm-all">Отметить все</button><button class="btn sm" id="wm-none">Снять все</button></h3>
    <p class="small muted" style="margin-top:0">Отмеченные службы контролируются: тревога, если служба с автозапуском остановлена или неожиданно завершилась. Список в алфавитном порядке — позиции не меняются; падавшие и остановленные помечены значками, при наведении — описание службы. ${(a.report || {}).autoServices ? '' : 'Полный список служб с автозапуском присылает агент 1.0.18 и новее — сейчас видны только остановленные, важные и падавшие службы.'}</p>
    <div class="wm-list" id="wm-list">${svcs.map(svcRow).join('') || '<div class="muted">Список служб появится после полного отчёта агента.</div>'}</div>
    ${others ? `<label class="chk" style="margin-top:10px"><input type="checkbox" id="wm-same"> Применить и к другим серверам клиента «${esc(cl.name)}» (${others}): те же группы проверок; снятые службы добавятся к их списку</label>` : ''}
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="wm-cancel">Отмена</button><button class="btn primary solid" id="wm-save">Сохранить</button></div>`);
  $('.modal-box').classList.add('wide');
  const syncSvc = () => { const on = $('[data-cat="services"]')?.checked !== false; $('#wm-list').style.opacity = on ? '' : '.45'; };
  $('[data-cat="services"]') && ($('[data-cat="services"]').onchange = syncSvc); syncSvc();
  $('#wm-q').oninput = e => { const q = e.target.value.trim().toLowerCase(); $$('.wm-svc').forEach(l => l.style.display = !q || l.dataset.q.includes(q) ? '' : 'none'); };
  const setAll = v => $$('.wm-svc').filter(l => l.style.display !== 'none').forEach(l => { const i = $('input', l); if (!i.disabled) i.checked = v; });
  $('#wm-all').onclick = () => setAll(true);
  $('#wm-none').onclick = () => setAll(false);
  $('#wm-cancel').onclick = closeModal;
  $('#wm-save').onclick = async () => {
    const body = {
      checksOff: $$('[data-cat]').filter(i => !i.checked).map(i => i.dataset.cat),
      svcOff: $$('[data-svc]').filter(i => !i.checked && !i.disabled).map(i => i.dataset.svc),
      sameClient: !!$('#wm-same')?.checked,
    };
    let r;
    const kind = $('#wm-kind') ? $('#wm-kind').value : null;
    if (kind !== null && kind !== (a.kind || '')) {
      try { await api('POST', 'agents/' + a.id + '/kind', { kind }); } catch (e) { toast(e.message, 'err'); return; }
    }
    try { r = await act(() => api('POST', 'agents/' + a.id + '/checks', body), 'Сохранено'); } catch (e) { return; }
    if (r) { closeModal(); if (r.others) toast('Применено ещё к серверам клиента: ' + r.others); done && done(); }
  };
}

function hvCard(a, r) {
  const hv = r.hyperv; if (!hv) return '';
  const vms = hv.vms || [], up = vms.filter(v => v.state === 'Running');
  const vcpu = up.reduce((n, v) => n + (v.vcpu || 0), 0), mem = up.reduce((n, v) => n + (v.mem || 0), 0);
  const exp = a.vmExpect || {};
  const hosts = []; for (const c of S.st?.clients || []) for (const h of c.hosts || []) if (h.address) hosts.push({ c, h });
  const vols = hvVolumes(r);
  const rows = vms.map(vm => {
    const ips = (vm.nics || []).flatMap(n => n.ips || []).filter(ip => !ip.includes(':'));
    const dfile = (vm.disks || []).reduce((n, d) => n + (d.file || 0), 0), dsize = (vm.disks || []).reduce((n, d) => n + (d.size || 0), 0);
    const hb = HV_HB[vm.hb]; const snaps = vm.snaps || [];
    const oldest = snaps.filter(x => x.type !== 'Replica').map(x => x.created).sort()[0];
    const old = oldest && (Date.now() - new Date(oldest)) / 864e5 > ((S.st?.settings?.hvSnapDays || 0) > 0 ? S.st.settings.hvSnapDays : 7);
    const repl = vm.repl ? `<span class="badge ${vm.replHealth === 'Critical' ? 'err' : vm.replHealth === 'Warning' ? 'warn' : 'ok'}" title="Репликация: ${esc(vm.repl)}${vm.replLast ? ', последняя ' + fmtTime(vm.replLast) : ''}">${vm.replMode === 'Replica' ? 'реплика' : esc(vm.replHealth || vm.repl)}</span>` : '<span class="muted">—</span>';
    const watched = exp[vm.id] !== undefined;
    const open = hvOpen.has(vm.id);
    return `<tr class="hv-row${open ? ' open' : ''}" data-vm="${esc(vm.id)}" title="Щёлкните, чтобы показать все сведения о ВМ">
      <td>${hvState(vm)}${vm.state !== 'Running' && watched ? `<div><button class="btn sm" data-vmoff="${esc(vm.id)}" title="ВМ выключена специально: закрыть тревогу и не следить, пока её снова не запустят">Выключена намеренно</button></div>` : ''}</td>
      <td><b>${open ? '▾' : '▸'} ${esc(vm.name)}</b><div class="small muted">${esc(vm.os || '')}${vm.fqdn ? ' · ' + esc(vm.fqdn) : ''}</div></td>
      <td class="small">${vm.state === 'Running' && vm.uptime ? dur(vm.uptime) : '—'}</td>
      <td class="small">${vm.state === 'Running' ? pct(vm.cpu || 0) : '—'}<div class="muted">${vm.vcpu || '?'} vCPU</div></td>
      <td class="small">${vm.mem ? gb(vm.mem) : '—'}${vm.dynMem ? `<div class="muted" title="Динамическая память: сколько просит гостевая ОС">${vm.memDemand && vm.state === 'Running' ? 'нужно ' + gb(vm.memDemand) : 'динамическая'}</div>` : ''}</td>
      <td class="small">${dsize ? gb(dfile) + ' / ' + gb(dsize) : (vm.disks || []).length ? (vm.disks || []).length + ' шт.' : '—'}${(vm.disks || []).some(d => d.missing) ? '<div><span class="badge err">файл не найден</span></div>' : ''}</td>
      <td class="small mono">${esc(ips.slice(0, 2).join(', ')) || '<span class="muted">—</span>'}${ips.length > 2 ? ` <span class="muted">+${ips.length - 2}</span>` : ''}</td>
      <td>${vm.state === 'Running' ? (hb ? `<span class="badge ${hb[1]}" title="Heartbeat: ${esc(vm.hb)}">${hb[0]}</span>` : '<span class="muted small" title="Сигнал Heartbeat выключен или службы интеграции не установлены">—</span>') : ''}</td>
      <td>${repl}</td>
      <td class="small">${snaps.length ? `<span class="${old ? 'badge warn' : ''}" title="Самая старая: ${fmtTime(oldest)}">${snaps.length}${oldest ? ' · ' + ago(oldest) : ''}</span>` : '<span class="muted">—</span>'}</td>
    </tr>${open ? `<tr class="hv-detail"><td colspan="10">${hvDetail(vm, hosts)}</td></tr>` : ''}`;
  }).join('');
  return `<div class="card" style="margin-top:14px"><h2>Виртуальные машины Hyper-V <span class="muted small">${vms.length} ВМ, работают ${up.length}</span></h2>
    ${hv.error ? `<div class="alert warning"><div>⚠</div><div><div class="t">Нет полных данных Hyper-V</div><div class="small">${esc(hv.error)}</div></div></div>` : ''}
    ${hv.basic ? '<div class="small" style="color:var(--warn);margin-bottom:8px">На сервере нет модуля Hyper-V для PowerShell — видны только имена и состояния ВМ. Установите его: <span class="mono">Install-WindowsFeature RSAT-Hyper-V-Tools</span> (Windows Server) или компонент «Модуль Hyper-V для Windows PowerShell».</div>' : ''}
    ${hv.lcpu || hv.memTotal ? `<div class="kv" style="margin-bottom:8px">
      ${hv.lcpu ? `<div>Процессоры</div><div>работающим ВМ выделено <b>${vcpu}</b> vCPU на ${hv.lcpu} логических процессоров хоста${vcpu > hv.lcpu * 2 ? ' <span class="badge warn">большая переподписка</span>' : ''}</div>` : ''}
      ${hv.memTotal ? `<div>Память</div><div>работающим ВМ выделено <b>${gb(mem)}</b> из ${gb(hv.memTotal)} ОЗУ хоста (${pct(mem * 100 / hv.memTotal)})</div>` : ''}
      ${vols.map(v => `<div>Диск ${esc(v.mount)}</div><div>файлы ВМ ${gb(v.file)}${v.grow ? `, динамические диски могут вырасти ещё на <b>${gb(v.grow)}</b>` : ''}${v.free != null ? `, свободно ${gb(v.free)}` : ''}${v.free != null && v.grow > v.free ? ' <span class="badge warn" title="Если динамические диски ВМ заполнятся, места на хосте не хватит — Hyper-V приостановит ВМ">места может не хватить</span>' : ''}</div>`).join('')}
      ${hv.vmPath ? `<div>Папки</div><div class="small mono">ВМ: ${esc(hv.vmPath)}${hv.vhdPath ? '<br>диски: ' + esc(hv.vhdPath) : ''}</div>` : ''}
    </div>` : ''}
    ${vms.length ? `<div class="tw"><table class="hv"><tr><th>Состояние</th><th>ВМ</th><th>Работает</th><th>ЦП</th><th>Память</th><th>Диски (занято / макс.)</th><th>IP</th><th>Отклик</th><th>Репликация</th><th>Контр. точки</th></tr>${rows}</table></div>` : '<div class="muted">Виртуальных машин нет.</div>'}
    <p class="small muted">Тревоги: работавшая ВМ выключилась или приостановилась, нет доступа к файлам ВМ, гостевая ОС не отвечает, ошибка репликации, контрольная точка старше ${(S.st?.settings?.hvSnapDays || 0) > 0 ? S.st.settings.hvSnapDays : 7} дн., не найден файл диска. Сведения о ВМ обновляются примерно раз в 5 минут.</p>
    <div class="row" style="margin-top:6px"><button class="btn sm" id="ai-hv" title="Отправить полную картину хоста (vCPU, память, ВМ, сверка с гостями) в Google ИИ: оценка распределения и рекомендации по оптимальной настройке">${(S.st?.ai?.answers || {})['hv:' + a.id] ? '🧠 Отчёт ИИ готов' : '🧠 Анализ Hyper-V (ИИ)'}</button><span id="ai-hv-st" style="margin-left:8px">${aiVMState('hv:' + a.id)}</span></div></div>
    ${vmJournalCard(a.id, 'hv', { ver: (a.report || {}).agentVersion, vmCount: (hv.vms || []).length, hvErr: hv.error })}`;
}
function hvDetail(vm, hosts) {
  const kv = (k, v) => v ? `<div>${k}</div><div>${v}</div>` : '';
  const ips = (vm.nics || []).flatMap(n => n.ips || []);
  const mon = hosts.filter(x => ips.includes(x.h.address) || (vm.fqdn && x.h.address.toLowerCase() === vm.fqdn.toLowerCase()) || x.h.address.toLowerCase() === vm.name.toLowerCase());
  const mem = vm.dynMem ? `динамическая: при запуске ${gb(vm.memStartup || 0)}, от ${gb(vm.memMin || 0)} до ${gb(vm.memMax || 0)}${vm.memDemand && vm.state === 'Running' ? ', запрос ОС ' + gb(vm.memDemand) : ''}${vm.memStatus && vm.memStatus !== 'OK' ? ' — ' + esc(vm.memStatus) : ''}` : vm.memStartup ? 'статическая ' + gb(vm.memStartup) : '';
  return `<div class="hv-grid">
    <div><h3>Общие сведения</h3><div class="kv">
      ${kv('Состояние', hvState(vm) + (vm.status ? ' <span class="small muted">' + esc(vm.status) + '</span>' : ''))}
      ${kv('Гостевая ОС', esc(vm.os || ''))}${kv('Имя в сети', esc(vm.fqdn || ''))}
      ${kv('В мониторинге', mon.map(x => `<a href="#/client/${x.c.id}">${esc(x.c.name)} → ${esc(x.h.name)}</a>`).join(', '))}
      ${kv('Процессоры', vm.vcpu ? vm.vcpu + ' vCPU' + (vm.state === 'Running' ? ', загрузка ' + pct(vm.cpu || 0) : '') : '')}
      ${kv('Память', mem + (vm.mem ? ` (выделено ${gb(vm.mem)})` : ''))}
      ${kv('Работает', vm.state === 'Running' && vm.uptime ? dur(vm.uptime) : '')}
      ${kv('Поколение, версия', [vm.gen ? vm.gen + '-е поколение' : '', vm.ver ? 'версия конфигурации ' + esc(vm.ver) : ''].filter(Boolean).join(', '))}
      ${kv('Службы интеграции', vm.is === 'UpdateRequired' ? '<span class="badge warn">требуется обновление</span>' : esc(vm.is === 'UpToDate' ? 'актуальны' : vm.is || ''))}
      ${kv('Heartbeat', esc(vm.hb || ''))}
      ${kv('Репликация', vm.repl ? esc(`${vm.repl}, ${vm.replHealth || ''}${vm.replMode ? ', ' + (vm.replMode === 'Replica' ? 'это реплика' : 'основная') : ''}${vm.replLast ? ', последняя ' + fmtTime(vm.replLast) : ''}`) : '')}
      ${kv('При запуске хоста', esc(HV_AUTO[vm.autoStart] || vm.autoStart || ''))}${kv('При выключении хоста', esc(HV_AUTO[vm.autoStop] || vm.autoStop || ''))}
      ${kv('Создана', vm.created ? fmtTime(vm.created) : '')}${kv('Папка', vm.path ? '<span class="mono small">' + esc(vm.path) + '</span>' : '')}
      ${kv('Заметки', esc(vm.notes || ''))}${kv('ID', '<span class="mono small">' + esc(vm.id) + '</span>')}
    </div></div>
    <div>
      <h3>Виртуальные диски</h3>${(vm.disks || []).length ? `<table><tr><th>Контроллер</th><th>Файл</th><th>Тип</th><th>Занято / макс.</th></tr>${vm.disks.map(d => `<tr><td class="small">${esc(d.ctrl || '')}</td><td class="small mono">${esc(d.path)}${d.parent ? `<div class="muted">родитель: ${esc(d.parent)}</div>` : ''}${d.missing ? ' <span class="badge err">файл не найден</span>' : ''}</td><td class="small">${esc(HV_DT[d.type] || d.type || '')}</td><td class="small">${d.size ? gb(d.file || 0) + ' / ' + gb(d.size) : '—'}</td></tr>`).join('')}</table>` : '<div class="muted small">нет</div>'}
      <h3>Сетевые адаптеры</h3>${(vm.nics || []).length ? `<table><tr><th>Адаптер</th><th>Коммутатор</th><th>MAC</th><th>IP</th><th>VLAN</th></tr>${vm.nics.map(n => `<tr><td class="small">${esc(n.name || '')}${n.status && !/^ok$/i.test(n.status) ? ` <span class="muted">${esc(n.status)}</span>` : ''}</td><td class="small">${esc(n.switch || 'не подключён')}</td><td class="small mono">${esc(n.mac || '')}</td><td class="small mono">${esc((n.ips || []).join(', ')) || '—'}</td><td class="small">${n.vlan || '—'}</td></tr>`).join('')}</table>` : '<div class="muted small">нет</div>'}
      <h3>Контрольные точки</h3>${(vm.snaps || []).length ? `<table><tr><th>Название</th><th>Создана</th><th>Тип</th></tr>${vm.snaps.map(x => `<tr><td class="small">${esc(x.name)}</td><td class="small">${fmtTime(x.created)} <span class="muted">(${ago(x.created)})</span></td><td class="small">${esc(x.type || '')}</td></tr>`).join('')}</table>` : '<div class="muted small">нет</div>'}
    </div></div>`;
}
function bindHV(a, refresh) {
  $$('#view .hv-row').forEach(tr => tr.onclick = e => {
    if (e.target.closest('button, a')) return;
    const id = tr.dataset.vm; hvOpen.has(id) ? hvOpen.delete(id) : hvOpen.add(id); refresh();
  });
  $$('#view [data-vmoff]').forEach(b => b.onclick = async () => {
    if (!(await confirmBox('ВМ выключена намеренно? Тревога закроется; Zentrix CSL снова начнёт следить за ВМ, когда её запустят.', 'Да, намеренно'))) return;
    await act(() => api('POST', `agents/${a.id}/vm-off`, { vm: b.dataset.vmoff }), 'Тревога закрыта');
    refresh();
  });
}
// agentServiceList: services known from the report (1С, SQL, watched, stopped) for the restart dialog
function agentServiceList(r) {
  const m = new Map();
  for (const x of r.apps || []) if (x.name) m.set(x.name.toLowerCase(), { name: x.name, display: x.display || x.name, state: x.state || '' });
  for (const x of r.stoppedServices || []) if (x.name && !m.has(x.name.toLowerCase())) m.set(x.name.toLowerCase(), { name: x.name, display: x.display || x.name, state: x.state || 'Stopped' });
  return [...m.values()].sort((x, y) => x.display.localeCompare(y.display));
}
function bindAgentCommands(a) {
  $$('#view [data-upd]').forEach(b => b.onclick = async () => { // ⬆ обновить агента-опылителя (страница устройства «Оборудование»)
    if (!await confirmBox('Обновить агента-опылителя до последней версии? Агент скачает релиз с GitHub (нужен доступ к github.com), заменит себя и перезапустит службу — перерыв в мониторинге около минуты.', 'Обновить')) return;
    const rr = await act(() => api('POST', `agents/${b.dataset.upd}/command`, { action: 'update-agent' }), 'Команда обновления поставлена в очередь');
    if (rr && rr.waitSec) toast(`Команда поставлена в очередь — агент выполнит её при следующем отчёте (до ${rr.waitSec} с)`, 'ok');
    views.agent.refresh();
  });
  $$('#view [data-cmd]').forEach(b => b.onclick = async () => {
    let arg = b.dataset.arg || '';
    if (b.dataset.ask) {
      const list = agentServiceList(a.report || {});
      const st = x => /run/i.test(x.state) ? 'работает' : /stop/i.test(x.state) ? 'остановлена' : x.state;
      arg = await new Promise(res => {
        modal(`<h2>Перезапуск службы на ${esc(a.hostname || '')}</h2>
          ${list.length ? `<div class="small muted">Известные службы этого сервера — щелчок подставит имя:</div>
          <div class="svc-pick">${list.map(x => `<button class="btn sm" data-svc="${esc(x.name)}" title="Имя службы: ${esc(x.name)}${x.state ? ' — ' + esc(st(x)) : ''}"><span class="svc-d">${esc(x.display)}</span><span class="svc-n">${x.display !== x.name ? esc(x.name) : ''}${x.state ? (x.display !== x.name ? ' · ' : '') + esc(st(x)) : ''}</span></button>`).join('')}</div>` : ''}
          <label class="f"><span>Имя службы (не отображаемое имя), например MSSQLSERVER, Spooler, «1C:Enterprise 8.3 Server Agent (x86-64)». Имя видно в «Службы» Windows → свойства службы → «Имя службы».</span><input id="svc-name" autocomplete="off"></label>
          <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="svc-no">Отмена</button><button class="btn primary" id="svc-ok">Далее</button></div>`);
        $$('#modal [data-svc]').forEach(x => x.onclick = () => { $('#svc-name').value = x.dataset.svc; $('#svc-name').focus(); });
        $('#svc-no').onclick = () => { closeModal(); res(''); };
        $('#svc-ok').onclick = () => { const v = $('#svc-name').value.trim(); closeModal(); res(v); };
      });
      if (!arg) return;
    }
    agentCommand(a, b.dataset.cmd, arg).catch(() => { });
  });
}
// internet channel measured by the agent (agents 1.0.9+, isp.go)
function netCard(a) {
  if (a.source) return '';
  const n = a.net;
  if (!n) return `<div class="card"><h2>Интернет из сети клиента</h2><div class="small muted">Качество канала измеряют агенты версии 1.0.9 и новее — агент обновится автоматически.</div></div>`;
  if (n.blocked) return `<div class="card"><h2>Интернет из сети клиента</h2><div class="small" style="color:var(--warn)">Измерение невозможно: с этого сервера закрыты исходящие соединения на порт 443 (${esc((n.targets || []).join(', '))}). Канал оценивается по проверкам с компьютера Zentrix CSL.</div></div>`;
  const day = Date.now() - 864e5;
  const outs = (a.netOutages || []).filter(o => isZeroT(o.end) || new Date(o.end) > day);
  const downSec = outs.reduce((t, o) => t + ((isZeroT(o.end) ? Date.now() : +new Date(o.end)) - Math.max(+new Date(o.start), day)) / 1000, 0);
  const thr = S.st?.settings?.ispLossPct || 10;
  const lossCls = n.loss15 >= thr ? 'errc' : n.loss15 >= 1 ? 'warnc' : '';
  return `<div class="card"><div class="row"><h2 class="grow" style="margin:0">Интернет из сети клиента</h2>${a.clientId ? `<button class="btn sm" data-ui="open" data-url="/api/isp/report?client=${esc(encodeURIComponent(a.clientId))}&amp;days=30">📄 Отчёт для провайдера</button>` : ''}</div>
    <div class="kv" style="margin-top:8px"><div>Задержка (15 мин)</div><div><b>${n.ms15 ? n.ms15.toFixed(0) + ' мс' : '—'}</b>${n.ms ? ` <span class="muted small">сейчас ${n.ms.toFixed(0)} мс, джиттер ${n.jit.toFixed(0)} мс</span>` : ''}</div>
      <div>Потери (15 мин)</div><div class="${lossCls}"><b>${(n.loss15 || 0).toFixed(1)}%</b></div>
      <div>Обрывы за сутки</div><div>${outs.length ? `<b class="errc">${outs.length}</b> · без связи ${dur(downSec)}` : '<span class="okc">не было</span>'}</div>
      <div>Последнее измерение</div><div>${n.at && !isZeroT(n.at) ? fmtTime(n.at) : '—'}${n.down ? ' <span class="badge err">нет интернета</span>' : ''}</div></div>
    ${outs.length ? `<table class="small" style="margin-top:6px">${outs.slice(-8).reverse().map(o => `<tr><td>${fmtTime(o.start)}</td><td>${isZeroT(o.end) ? 'продолжается' : '— ' + fmtTime(o.end)}</td><td style="text-align:right">${dur(((isZeroT(o.end) ? Date.now() : +new Date(o.end)) - new Date(o.start)) / 1000)}</td></tr>`).join('')}</table>` : ''}
    <div class="small muted" style="margin-top:6px">Каждые 15 с агент соединяется с ${esc((n.targets || []).join(', '))}. Графики — в «Истории нагрузки» выше.</div></div>`;
}
// security of the server (agents 1.0.10+, security.go)
function secCard(v, a) {
  if (a.source || !v) return '';
  const head = '<h2>Безопасность</h2>';
  if (v.off) return `<div class="card">${head}<div class="small muted">Проверки безопасности выключены (настройки или карточка клиента).</div></div>`;
  if (v.status === 'none') return `<div class="card">${head}<div class="small muted">Данные безопасности собирает агент версии 1.0.10 и новее — агент обновится автоматически (первые данные — через несколько минут после запуска).</div></div>`;
  const B = { ok: ['ok', 'норма'], warn: ['warn', 'внимание'], bad: ['err', 'угроза'] }[v.status];
  const fails = v.fails || [], cn = v.canaries || [];
  const kindTxt = { attack: '<span class="badge err">атака</span>', stale: '<span class="badge warn">старый пароль?</span>', '': '' };
  const canTxt = { ok: '<span class="okc">в порядке</span>', changed: '<b class="errc">ИЗМЕНЁН</b>', renamed: '<b class="errc">ПЕРЕИМЕНОВАН</b>', deleted: '<b class="errc">УДАЛЁН</b>', error: '<span class="muted">не создан</span>' };
  const sevC = { critical: 'critical', warning: 'warning', info: 'info' };
  const remote = (v.logons || []).slice().sort((x, y) => new Date(y.time) - new Date(x.time));
  // «Разбор заражения (ИИ)»: готовый ответ лежит в state.ai по ref incident:<id>
  const airRef = 'incident:' + a.id;
  const airAns = S.st?.ai?.answers && S.st.ai.answers[airRef];
  const airSt = S.st?.ai?.states && S.st.ai.states[airRef];
  const airWait = airSt === 'ready' || airSt === 'sent' || airSt === 'wait-script';
  const airLbl = airAns ? '📊 ИИ-отчёт готов' : airWait ? '⏳ ИИ считает…' : '🧠 Разбор заражения (ИИ)';
  const airHave = (v.journal || []).length || (v.threats || []).length;
  return `<div class="card"><div class="row"><h2 class="grow" style="margin:0">Безопасность</h2><span class="badge ${B[0]}">${B[1]}</span></div>
    ${(v.problems || []).length ? `<div class="small" style="margin-top:6px;color:var(--${v.status === 'bad' ? 'err' : 'warn'})">${problemsHTML(v.problems, 0, a && a.id)}</div>` : ''}
    <div class="kv" style="margin-top:8px">
      <div>Неудачных входов за час</div><div><b class="${fails.some(f => f.kind === 'attack') ? 'errc' : ''}">${v.failed}</b> <span class="muted small">порог атаки — ${v.threshold} с адреса</span></div>
      <div>Администраторы</div><div>${v.adminsOk ? (v.admins || []).map(m => esc(m.name)).join(', ') || '—' : '<span class="muted">не удалось получить</span>'}</div>
      <div>Теневые копии</div><div>${v.shadows >= 0 ? (v.shadows ? v.shadows : '<span class="warnc">нет</span>') : '—'}</div>
      <div>RDP</div><div>${v.rdp ? (v.rdp.enabled ? `включён, порт ${v.rdp.port}, ${v.rdp.nla ? 'NLA' : '<span class="warnc">без NLA</span>'}${canEditServer() ? ` <button class="btn sm" data-afix="rdp-nla-on" data-afix-ag="${esc(a.id)}" title="Включить проверку учётных данных (NLA) в RDP прямо сейчас">🔑 Включить NLA</button>` : ''}` : 'выключен') : '—'}</div>
      <div>Аудит входов</div><div>${v.audit == null ? '<span class="muted">неизвестно</span>' : v.audit ? 'неудачные входы записываются' : '<span class="warnc">выключен</span>'}</div>
      <div>Контрольные файлы</div><div>${cn.length ? `${cn.filter(c => c.state === 'ok').length} из ${cn.length} в порядке` : '<span class="muted">нет (выключены или нет общих папок)</span>'}</div>
      <div>Проверено</div><div>${fmtTime(v.at)}</div></div>
    ${fails.length ? `<h3>Неудачные входы за час</h3><table class="small"><tr><th>Адрес</th><th>Попыток</th><th>Учётные записи</th><th></th></tr>${fails.slice(0, 10).map(f => `<tr><td class="mono">${esc(f.ip || '—')}${f.workstation ? `<div class="muted">${esc(f.workstation)}</div>` : ''}</td><td><b>${f.count}</b><div class="muted">${(f.types || []).map(t => t === 10 ? 'RDP' : t === 3 ? 'сеть' : 'тип ' + t).join(', ')}</div></td><td>${esc((f.users || []).join(', ') || '—')}</td><td>${kindTxt[f.kind || '']}</td></tr>`).join('')}</table>` : ''}
    ${remote.length ? `<h3>Удалённые входы за сутки</h3><table class="small">${remote.slice(0, 10).map(l => `<tr><td>${fmtTime(l.time)}</td><td>${esc(l.user)}</td><td class="mono">${esc(l.ip || '—')}</td><td>${l.type === 10 ? 'RDP' : 'сеть'}${l.count > 1 ? ' ×' + l.count : ''}${l.afterFails ? ` <span class="badge err">после ${l.afterFails} неудачных</span>` : ''}</td></tr>`).join('')}</table>` : ''}
    ${(v.ransom || []).length ? `<h3 class="errc">Признаки шифровальщика</h3><div class="small">${v.ransom.map(x => `<b>${esc(x.folder)}</b>: ${(x.notes || []).length ? 'записки о выкупе ' + esc(x.notes.map(n => n.split(/[\\/]/).pop()).join(', ')) + '; ' : ''}${x.encFiles ? 'зашифрованных файлов ' + x.encFiles + '; ' : ''}${x.garbled ? 'недавно изменённых документов с зашифрованным содержимым ' + x.garbled + ' (' + esc((x.garbledSamples || []).map(n => n.split(/[\\/]/).pop()).join(', ')) + '); ' : ''}${x.newExtFiles ? 'файлов с новым расширением .' + esc(x.newExt) + ': ' + x.newExtFiles : ''}`).join('<br>')}</div>` : ''}
    ${secBehaviour(v, a)}
    ${cn.length ? `<h3>Контрольные файлы-приманки</h3><table class="small">${cn.map(c => `<tr><td class="mono">${esc(c.path)}</td><td>${canTxt[c.state] || esc(c.state)}${c.info ? `<div class="muted">${esc(c.info)}</div>` : ''}</td></tr>`).join('')}</table>` : ''}
    ${(v.journal || []).length ? `<h3>Журнал безопасности (7 дней)</h3><table class="small">${journalGroups(v.journal).slice(0, 15).map(g => { const badge = `<span class="sev ${sevC[g.sev] || ''}">${g.sev === 'critical' ? 'КРИТ.' : g.sev === 'warning' ? 'ВНИМ.' : 'ИНФО'}</span>`; return `<tr><td style="width:96px">${fmtTime(g.time)}</td><td>${badge}</td><td>${esc(g.text)}${g.n > 1 ? ` <span class="badge info al-jn" title="Ещё ${g.n - 1} такой же записи — щёлкните, показать">×${g.n}</span>` : ''}${g.sev === 'critical' || g.sev === 'warning' ? ' ' + aiBtn(g.text) : ''}</td></tr>` + g.rest.map(r => `<tr class="jdx" hidden><td style="width:96px">${fmtTime(r.time)}</td><td>${badge}</td><td>${esc(r.text)}${g.sev === 'critical' || g.sev === 'warning' ? ' ' + aiBtn(r.text) : ''}</td></tr>`).join(''); }).join('')}</table>` : ''}
    <h3>Журнал на сервере и фильтры шума <a class="small" href="#/security" style="font-weight:normal">все серверы и настройки — «Безопасность»</a></h3>
    <div class="small">Уведомления безопасности записываются и на самом сервере: хранятся <b>${v.logDays} дн.</b> ${v.logOwn ? '(свой срок этого сервера)' : '(как в настройках)'}${v.filtered ? ` · в последнем отчёте скрыто фильтрами: <b>${v.filtered}</b>` : ''}${(v.filters || []).length ? ` · фильтров: ${v.filters.length}` : ''}</div>
    <div class="row" style="margin-top:6px">${airHave ? `<button class="btn sm" id="ai-report" title="Собрать журнал этого сервера и отправить в Google ИИ (режим ИИ): отчёт — откуда пришло заражение, как оно проходило и что делать">${airLbl}</button>` : ''}<button class="btn sm" id="sl-open" title="Записи журнала безопасности, который ведёт агент на этом сервере (агенты 1.0.33+)">📜 Журнал сервера</button><button class="btn sm" id="sl-days" title="Сколько дней сервер хранит свой журнал безопасности">🗓 Срок хранения</button><button class="btn sm" id="sl-filters" title="Уведомления, которые не являются угрозой: агент не присылает их в Zentrix CSL (нет тревог), но пишет в свой журнал с пометкой «скрыто»">🔇 Фильтры шума${(v.filters || []).length ? ' (' + v.filters.length + ')' : ''}</button></div>
    ${airStatusHTML(a)}
    ${(v.hints || []).length ? `<div class="small muted" style="margin-top:8px">💡 ${v.hints.map(esc).join('<br>💡 ')}</div>` : ''}
    ${(v.errors || []).length ? `<div class="small muted" style="margin-top:6px">${esc(v.errors.join('; '))}</div>` : ''}</div>`;
}

// behaviour of the server: findings of the agent's rules, activity compared
// with the usual level (threats.go), the busiest processes
const THREAT_KIND = { miner: 'майнер', ransomware: 'шифровальщик', ddos: 'DDoS-бот', scan: 'сканирование / червь', spam: 'спам-бот', masquerade: 'маскировка', lolbin: 'подозрительная команда', credential: 'кража паролей', tamper: 'отключение защиты', exploit: 'эксплойт', persist: 'автозагрузка', script: 'скрипт', access: 'доступ' };
function secBehaviour(v, a) {
  if (v.threatOff && v.anomalyOff) return '<h3>Поведение сервера</h3><div class="small muted">Проверки поведения и аномалий выключены в меню «Безопасность».</div>';
  const th = v.threats || [], an = v.anomalies || [], act = v.activity;
  if (!th.length && !an.length && !act) return '<h3>Поведение сервера</h3><div class="small muted">Данные о поведении (процессы, сеть, файлы) присылает агент 1.0.33 и новее — первые данные через 5–10 минут после обновления.</div>';
  const num = x => x >= 100 || x === Math.trunc(x) ? Math.round(x) : x >= 10 ? x.toFixed(1) : x.toFixed(2);
  const unit = u => u ? ' ' + esc(u) : '';
  const proc = p => `<td class="mono" style="min-width:200px">${esc(p.name)}${p.path ? `<div class="muted" style="word-break:break-all">${esc(p.path)}</div>` : ''}</td>`;
  const marks = p => `${p.userDir ? ' <span class="badge warn" title="Запущен из папки, куда может писать любой пользователь (Temp, AppData, Public…)">польз. папка</span>' : ''}${p.new ? ' <span class="badge warn" title="Программа впервые замечена менее суток назад">новый</span>' : ''}`;
  let h = '<h3>Поведение сервера: вредоносные программы и аномалии</h3>';
  if (th.length) {
    h += `<div class="tw"><table class="small">${th.slice(0, 15).map(t => `<tr><td style="width:96px">${fmtTime(t.time)}${t.event ? '' : '<div class="muted">длится</div>'}</td><td><span class="sev ${t.sev === 'critical' ? 'critical' : 'warning'}">${esc(THREAT_KIND[t.kind] || t.kind)}</span></td><td class="brk"><b>${esc(t.title)}</b><div>${esc(t.detail || '')}</div>${t.cmd ? `<div class="mono muted" style="word-break:break-all">${esc(t.cmd)}</div>` : ''}${t.pid ? `<div class="muted">PID ${t.pid}${t.path ? ' · ' + esc(t.path) : ''}</div>` : ''}</td></tr>`).join('')}</table></div>`;
  } else if (!v.threatOff && act) {
    h += '<div class="small okc">Признаков майнеров, шифровальщиков, ботов и кражи паролей не найдено.</div>';
  }
  const sc = v.scripts || [];
  if (sc.length) {
    h += '<div style="margin-top:10px"><b>📜 Скрипты: контроль исполнения</b> <span class="muted small">— каждый запуск файла-скрипта; новый без исключения поднимает тревогу</span></div>';
    h += `<div class="tw"><table class="small"><tr><th>Скрипт</th><th>Родитель</th><th>Последний запуск</th><th>Запусков</th><th>Статус</th></tr>${sc.slice(0, 15).map((x, i) => `<tr><td class="mono brk" style="word-break:break-all;min-width:220px">${esc(x.path)}${x.hash ? `<div class="muted">sha256 ${esc(x.hash.slice(0, 12))}…</div>` : ''}</td><td>${esc(x.parent || '—')}</td><td>${fmtTime(x.last)}</td><td>${x.count}</td><td>${x.own ? `<span class="badge ok" title="Служебные скрипты самой панели Zentrix CSL (мониторинг служб, «PowerShell от имени администратора», проверки обновлений): они выполняются с панели — тревоги не поднимают, запуски считаются здесь одной строкой">своя операция</span>` : x.allowed ? `<span class="badge ok" title="Исключение действует">✓ разрешён</span> <button class="btn sm" data-scdel="${esc(x.allowId || '')}">Убрать</button>` : `<span class="sev warning" title="Ни одно исключение не покрывает этот скрипт">⚠ новый</span> <button class="btn sm" data-scall="${i}">Разрешить</button>`}${a && !x.own ? `<button class="btn sm aichrome" data-aiscript="${esc(x.path)}" data-agent="${esc(a.id)}" title="Запросить скрипт у агента и отправить на анализ в Chrome (режим ИИ): вредоносная логика, ошибки, рекомендации">${S.st?.ai?.answers && S.st.ai.answers['script:' + x.path] ? '💡 Готово' : '🔬 ИИ'}</button> <button class="btn sm aichrome" data-vt="${esc(x.path)}" data-agent="${esc(a.id)}" title="Проверить файл в VirusTotal: расширение загрузит его на virustotal.com и вернёт вердикт сюда. Анонимный предел — 4 загрузки в сутки">${S.st?.ai?.answers && S.st.ai.answers['vt:' + x.path] ? '🛡 VT ✓' : '🛡 VT'}</button>` : ''}</td></tr>`).join('')}</table></div>`;
    window._scRows = sc;
  }
  if (an.length && !v.anomalyOff) {
    const learning = an.every(x => x.learning || x.noData);
    const row = x => `<tr><td>${esc(x.title)}</td><td>${x.noData ? '<span class="muted">нет данных</span>' : `<b class="${x.hit ? 'errc' : ''}">${num(x.cur)}</b>${unit(x.unit)}`}</td><td>${x.learning ? `<span class="muted" title="Обычный уровень строится по средним за час в это же время суток за 14 дней">изучаю (${x.hours} из 8 ч)</span>` : num(x.base) + unit(x.unit)}</td><td class="muted">${x.learning ? '—' : num(x.threshold) + unit(x.unit)}</td></tr>`;
    const anOk = an.filter(x => !x.noData && !x.learning), anIdle = an.filter(x => x.noData || x.learning);
    if (anOk.length) h += `<table class="small" style="margin-top:6px"><tr><th>Показатель</th><th>Сейчас (15 мин)</th><th>Обычно в это время</th><th>Порог</th></tr>${anOk.map(row).join('')}</table>`;
    if (anIdle.length) h += `<details class="more-rows" style="margin-top:4px"><summary>показатели без данных (ещё изучаются): ${anIdle.length}</summary><table class="small"><tr><th>Показатель</th><th>Сейчас (15 мин)</th><th>Обычно в это время</th><th>Порог</th></tr>${anIdle.map(row).join('')}</table></details>`;
    if (learning) h += '<div class="small muted">Сервер изучается: сравнение с обычным уровнем начнётся примерно через 3 суток наблюдения.</div>';
  }
  if (act) {
    h += `<div class="small muted" style="margin-top:6px">Сеть: передача ${act.netOk ? num(act.outMbps) + ' Мбит/с, ' + num(act.outPps) + ' пак/с' : '—'}, приём ${act.netOk ? num(act.inMbps) + ' Мбит/с' : '—'} · соединений ${act.conns}, внешних адресов ${act.remoteIps}, безответных попыток ${act.synSent} · изменённых файлов в общих папках за 5 мин: ${act.fileChanges} · процессов ${act.procs}</div>`;
    if ((act.cpuTop || []).length) h += `<div class="tw"><table class="small" style="margin-top:4px"><tr><th>Процессор (за 5 мин)</th><th>ЦП</th><th>Память</th></tr>${act.cpuTop.map(p => `<tr>${proc(p)}<td><b>${num(p.cpu)}%</b>${marks(p)}</td><td>${p.memMB ? num(p.memMB) + ' МБ' : ''}</td></tr>`).join('')}</table></div>`;
    if ((act.netTop || []).length) h += `<div class="tw"><table class="small" style="margin-top:4px"><tr><th>Соединения</th><th>Соединений</th><th>Внешних адресов</th><th>Порты</th><th>Адреса</th></tr>${act.netTop.map(p => `<tr>${proc(p)}<td>${p.conns}${marks(p)}</td><td>${p.remoteIps}</td><td class="mono" style="min-width:84px">${(p.ports || []).join(', ')}</td><td class="mono" style="min-width:150px;word-break:break-all">${(p.remoteAddrs || []).map(esc).join('<br>') || '—'}</td></tr>`).join('')}</table></div>`;
  }
  return h;
}

// контроль исполнения скриптов (1.0.128): «Разрешить» добавляет исключение
// с хешем содержимого — изменённый файл по тому же пути снова поднимет
// тревогу; «Убрать» исключение удаляет.
function bindScripts(a, refresh) {
  $$('#view [data-scall]').forEach(b => b.onclick = async () => {
    const x = (window._scRows || [])[+b.dataset.scall];
    if (!x) return;
    if (!await confirmBox(`Разрешить запуск скрипта?\n${x.path}\n\nНовые запуски этого файла больше не будут поднимать тревогу. Если файл изменят — тревога поднимется снова.`, 'Разрешить')) return;
    try {
      await act(() => api('POST', 'security/scripts', { path: x.path, hash: x.hash || '', note: 'разрешён из карточки' }), 'Разрешён');
      refresh();
    } catch (e) { toast(e.message, 'err'); }
  });
  $$('#view [data-scdel]').forEach(b => b.onclick = async () => {
    if (!b.dataset.scdel) return;
    if (!await confirmBox('Убрать исключение? Следующий запуск скрипта снова поднимет тревогу.', 'Убрать')) return;
    try {
      await act(() => api('DELETE', 'security/scripts/' + encodeURIComponent(b.dataset.scdel)), 'Исключение убрано');
      refresh();
    } catch (e) { toast(e.message, 'err'); }
  });
}

// ---------------------------------------------------------------- local security log of a server, noise filters
const SEC_KINDS = {
  brute: 'Подбор паролей — адрес, имя компьютера или учётная запись',
  logon: 'Удалённый вход — адрес или учётная запись (вход после подбора не скрывается)',
  lockout: 'Блокировка учётной записи',
  'user-created': 'Новая учётная запись',
  'group-add': 'Добавление в группу (администраторы не скрываются)',
  'log-cleared': 'Очистка журнала Windows',
  av: 'Находка антивируса — название угрозы или файл',
  service: 'Установка службы — имя службы',
  canary: 'Контрольный файл — путь к папке',
  threat: 'Признак вредоносной программы — путь или имя программы, часть команды (шифровальщик и кража паролей не скрываются)',
  anomaly: 'Аномалия — cpu, net или files (группа), netout, pps, peers, syn (показатель) или имя процесса; для роутеров — имя узла или интерфейса',
};
const SEC_KIND_ALL = { lockout: 1, service: 1, logon: 1 }; // may hide every notification of the kind
function bindSecLog(a, v, refresh) {
  if (!v || !$('#sl-open')) return;
  $('#sl-open').onclick = () => secLogModal(a);
  if ($('#ai-report')) $('#ai-report').onclick = () => aiReportGo(a);
  $$('#view [data-afix]').forEach(b => b.onclick = e => { e.stopPropagation(); act(() => api('POST', 'agents/' + b.dataset.afixAg + '/command', { action: b.dataset.afix, arg: '' }), 'Команда отправлена — результат в «Последних командах»').then(() => refresh && refresh()); });
  $('#sl-days').onclick = () => secLogDaysModal(a, v, refresh);
  $('#sl-filters').onclick = () => secFiltersModal(a, refresh);
}
function secLogDaysModal(a, v, refresh) {
  const def = S.st?.settings?.secLogDays || 365;
  modal(`<h2>Срок хранения журнала безопасности</h2>
    <div class="small muted">Агент на сервере <b>${esc(a.hostname)}</b> хранит записи этого срока и удаляет более старые (файлы по дням в папке агента <span class="mono">%ProgramData%\\NetMonitorAgent\\seclog</span>). Общий срок для всех серверов — ${def} дн. (Настройки → Безопасность).</div>
    <label class="f"><span>Хранить, дней (1–3650; 0 — как в общих настройках)</span><input type="number" id="sl-d" min="0" max="3650" value="${v.logOwn ? v.logDays : 0}"></label>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="sl-no">Отмена</button><button class="btn primary" id="sl-ok">Сохранить</button></div>`);
  $('#sl-no').onclick = closeModal;
  $('#sl-ok').onclick = async () => {
    const days = Math.max(0, parseInt($('#sl-d').value, 10) || 0);
    await act(() => api('POST', 'agents/' + a.id + '/seclog-days', { days }), 'Сохранено: агент применит срок со следующим отчётом');
    closeModal(); refresh && refresh();
  };
}
const secLogUI = { id: '', timer: 0, data: null, sev: '', q: '' };
async function secLogModal(a) {
  const U = secLogUI;
  if (U.id !== a.id) { U.id = a.id; U.data = null; U.sev = ''; U.q = ''; }
  clearTimeout(U.timer);
  modal(`<h2>Журнал безопасности сервера ${esc(a.hostname)}</h2>
    <div class="small muted">Журнал ведёт агент на самом сервере (агенты 1.0.33+): все уведомления безопасности, в том числе скрытые фильтрами шума. На сервере его можно прочитать командой <span class="mono">NetMonitorAgent.exe seclog --days 7</span> (от имени администратора) или открыть файлы в папке <span class="mono">%ProgramData%\\NetMonitorAgent\\seclog</span>.</div>
    <div class="row" style="margin-top:8px">
      <label class="small">За <select id="sl-days-sel">${[1, 7, 30, 90, 365, 3650].map(d => `<option value="${d}"${d === 7 ? ' selected' : ''}>${d === 3650 ? 'весь срок' : d + ' дн.'}</option>`).join('')}</select></label>
      <label class="small"><input type="checkbox" id="sl-hidden"> со скрытыми фильтрами</label>
      <button class="btn sm primary" id="sl-load">⬇ Загрузить с сервера</button>
      <span class="grow"></span>
      <select id="sl-sev" class="small"><option value="">все</option><option value="warning">важные и критичные</option><option value="critical">только критичные</option></select>
      <input id="sl-q" placeholder="поиск" style="width:140px">
      <button class="btn sm" id="sl-csv">CSV</button>
    </div>
    <div id="sl-body" style="margin-top:8px;max-height:60vh;overflow:auto"><div class="muted small">Загрузка…</div></div>`);
  $('.modal-box').classList.add('wide');
  $('#sl-sev').value = U.sev; $('#sl-q').value = U.q;
  $('#sl-sev').onchange = () => { U.sev = $('#sl-sev').value; secLogRender(a); };
  $('#sl-q').oninput = () => { U.q = $('#sl-q').value; secLogRender(a); };
  $('#sl-csv').onclick = () => secLogCSV(a);
  $('#sl-load').onclick = async () => {
    const st = await act(() => api('POST', 'agents/' + a.id + '/seclog', { days: +$('#sl-days-sel').value, hidden: $('#sl-hidden').checked }));
    secLogPoll(a, st);
  };
  try { secLogPoll(a, await api('GET', 'agents/' + a.id + '/seclog')); }
  catch (e) { $('#sl-body').innerHTML = `<div class="muted">${esc(e.message)}</div>`; }
}
function secLogPoll(a, st) {
  const U = secLogUI, box = $('#sl-body');
  if (!box || U.id !== a.id) return;
  if (st.data) U.data = st.data, U.at = st.receivedAt;
  if (st.pending) {
    box.innerHTML = `<div class="small">⏳ Запрос отправлен ${fmtTime(st.requestedAt, true)}. Агент пришлёт журнал со следующим отчётом (отчёты — примерно раз в ${st.interval || 60} с; через главного агента — так же).</div>${U.data ? '<div class="small muted">Ниже — журнал, полученный ранее.</div>' + secLogTable(a) : ''}`;
    U.timer = setTimeout(() => api('GET', 'agents/' + a.id + '/seclog').then(x => secLogPoll(a, x)).catch(() => { }), 3000);
    return;
  }
  if (st.error) toast(st.error, 'err');
  secLogRender(a);
}
function secLogRows() {
  const U = secLogUI, d = U.data;
  if (!d) return [];
  const rank = { info: 0, warning: 1, critical: 2 }, min = rank[U.sev] || 0, q = (U.q || '').toLowerCase();
  return (d.entries || []).filter(e => (rank[e.sev] || 0) >= min && (!q || (e.text + ' ' + (e.subj || '') + ' ' + (e.hidden || '')).toLowerCase().includes(q)));
}
// secLogGroups (1.0.133): одинаковые подряд записи журнала сервера (важность,
// вид, объект, текст) — одна строка с ×N; остальные — скрытые строки под ней
// (раскрытие — клик по ×N). Экспорт в CSV идёт по сырому списку — без групп.
function secLogGroups(rows) {
  const out = [];
  rows.forEach((e, i) => {
    const g = out[out.length - 1];
    if (g && g.e.sev === e.sev && g.e.kind === e.kind && g.e.text === e.text &&
      (g.e.subj || '') === (e.subj || '') && (g.e.hidden || '') === (e.hidden || '')) {
      g.n++; g.rest.push({ e, i });
    } else out.push({ e, i, n: 1, rest: [] });
  });
  return out;
}
function secLogTable(a) {
  const d = secLogUI.data, rows = secLogRows();
  const sevC = { critical: 'critical', warning: 'warning', info: 'info' };
  return `<div class="small muted">Получено ${fmtTime(secLogUI.at, true)}: за ${d.days} дн. записей ${d.total}${d.hidden ? `, скрытых фильтрами ${d.hidden}` : ''}${d.truncated ? ' (показаны последние ' + d.entries.length + ')' : ''} · на сервере хранится ${d.keepDays} дн.${d.error ? ' · ошибка: ' + esc(d.error) : ''}</div>
    ${rows.length ? `<table class="small">${moreBlock(secLogGroups(rows.slice(0, 1500)).map(g => {
      const e = g.e;
      const tr = (x, idx, hidden) => `<tr${x.hidden ? ' style="opacity:.6"' : ''}${hidden ? ' class="jdx" hidden' : ''}><td style="width:118px">${fmtTime(x.time, true)}</td><td><span class="sev ${sevC[x.sev] || ''}">${x.sev === 'critical' ? 'КРИТ.' : x.sev === 'warning' ? 'ВНИМ.' : 'ИНФО'}</span></td><td>${esc(x.text)}${x.hidden ? `<div class="muted">🔇 скрыто: ${esc(x.hidden)}</div>` : ''}</td><td>${!hidden && (x.sev === 'critical' || x.sev === 'warning') ? aiBtn(x.text) : ''}${!hidden && SEC_KINDS[x.kind] && !x.hidden && x.subj ? `<button class="btn sm" data-slhide="${idx}" title="Это не угроза — больше не присылать такие уведомления">🔇</button>` : ''}${!hidden && g.n > 1 ? ` <span class="badge info al-jn" title="Ещё ${g.n - 1} такой же записи — щёлкните, показать">×${g.n}</span>` : ''}</td></tr>`;
      return tr(e, g.i, false) + g.rest.map(r => tr(r.e, r.i, true)).join('');
    }), 'записи', 50)}</table>` : '<div class="muted small" style="margin-top:6px">Записей нет.</div>'}`;
}
function secLogRender(a) {
  const box = $('#sl-body'); if (!box) return;
  if (!secLogUI.data) { box.innerHTML = '<div class="muted small">Журнал ещё не загружался — выберите период и нажмите «Загрузить с сервера».</div>'; return; }
  box.innerHTML = secLogTable(a);
  const rows = secLogRows();
  $$('#sl-body [data-slhide]').forEach(b => b.onclick = () => { const e = rows[+b.dataset.slhide]; secFiltersModal(a, null, { kind: e.kind, match: e.subj }); });
}
function secLogCSV(a) {
  const rows = secLogRows();
  if (!rows.length) { toast('Нет записей для сохранения', 'err'); return; }
  const cell = v => { v = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; };
  const lines = ['Время;Важность;Вид;Объект;Скрыто фильтром;Описание'].concat(rows.map(e => [fmtTime(e.time, true), e.sev, e.kind, e.subj, e.hidden, e.text].map(cell).join(';')));
  const blob = new Blob(['\ufeff' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8' });
  const l = document.createElement('a'); l.href = URL.createObjectURL(blob);
  l.download = 'seclog-' + a.hostname.replace(/[^A-Za-z0-9_.-]/g, '_') + '.csv';
  document.body.appendChild(l); l.click(); setTimeout(() => { URL.revokeObjectURL(l.href); l.remove(); }, 1000);
}
async function secFiltersModal(a, refresh, pre) {
  let d;
  try { d = await api('GET', 'security/filters'); } catch (e) { toast(e.message, 'err'); return; }
  const applies = f => !f.scope || f.scope === 'all' || f.scope === 'agent:' + a.id || (a.clientId && f.scope === 'client:' + a.clientId);
  const scopeTxt = f => {
    if (!f.scope || f.scope === 'all') return 'все серверы';
    if (f.scope.startsWith('client:')) { const c = (S.st?.clients || []).find(x => x.id === f.scope.slice(7)); return 'клиент ' + (c ? c.name : '?'); }
    if (f.scope === 'agent:' + a.id) return 'этот сервер';
    return 'другой сервер';
  };
  const list = (d.filters || []).slice().sort((x, y) => applies(y) - applies(x));
  const cl = a.clientId && (S.st?.clients || []).find(x => x.id === a.clientId);
  modal(`<h2>Фильтры шума уведомлений безопасности</h2>
    <div class="small muted">Фильтр скрывает уведомления, которые не являются угрозой (например, служба <span class="mono">MpKslDrv</span>, которую Microsoft Defender ставит при каждом обновлении, или блокировки учётной записи, у которой на телефоне сохранён старый пароль). Агент <b>не присылает</b> такие уведомления в Zentrix CSL — нет тревог и записей в журнале Zentrix CSL, — но записывает их в журнал на сервере с пометкой «скрыто». Новых администраторов, удаление теневых копий и признаки шифровальщика в общих папках скрыть нельзя. В шаблоне <span class="mono">*</span> — любой текст; без <span class="mono">*</span> — часть текста.</div>
    <table class="small" style="margin-top:8px"><tr><th>Вид</th><th>Что скрывать</th><th>Где</th><th>Почему</th><th></th></tr>
      ${list.map(f => `<tr${applies(f) ? '' : ' style="opacity:.55"'}><td>${esc((SEC_KINDS[f.kind] || f.kind).split(' — ')[0])}</td><td class="mono">${esc(f.match || 'все')}</td><td>${esc(scopeTxt(f))}</td><td>${esc(f.note || '')}${f.by ? `<div class="muted">${esc(f.by)}, ${fmtTime(f.created)}</div>` : `<div class="muted">${fmtTime(f.created)}</div>`}</td><td><button class="btn sm danger" data-fdel="${esc(f.id)}">✕</button></td></tr>`).join('') || '<tr><td class="muted" colspan="5">Фильтров нет</td></tr>'}</table>
    <h3>Добавить фильтр</h3>
    <label class="f"><span>Вид уведомлений</span><select id="sf-kind">${Object.keys(SEC_KINDS).map(k => `<option value="${k}">${esc(SEC_KINDS[k])}</option>`).join('')}</select></label>
    <label class="f"><span id="sf-mlabel">Что скрывать</span><input id="sf-match" placeholder="например MpKsl* или 192.168.1.50"></label>
    <label class="f"><span>Почему это не угроза (для коллег)</span><input id="sf-note" placeholder="например драйвер проверки Microsoft Defender"></label>
    <label class="f"><span>Где действует</span><select id="sf-scope"><option value="agent:${esc(a.id)}">только этот сервер (${esc(a.hostname)})</option>${cl ? `<option value="client:${esc(cl.id)}">все серверы клиента ${esc(cl.name)}</option>` : ''}<option value="all">все серверы всех клиентов</option></select></label>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="sf-close">Закрыть</button><button class="btn primary" id="sf-add">Добавить</button></div>`);
  $('.modal-box').classList.add('wide');
  const hint = () => { $('#sf-mlabel').textContent = SEC_KIND_ALL[$('#sf-kind').value] ? 'Что скрывать (пусто — все уведомления этого вида)' : 'Что скрывать (обязательно)'; };
  $('#sf-kind').onchange = hint;
  if (pre) { $('#sf-kind').value = pre.kind; $('#sf-match').value = pre.match || ''; }
  hint();
  let changed = false;
  $('#sf-close').onclick = () => { closeModal(); if (changed && refresh) refresh(); };
  $$('[data-fdel]').forEach(b => b.onclick = async () => {
    await act(() => api('DELETE', 'security/filters/' + encodeURIComponent(b.dataset.fdel)), 'Фильтр удалён');
    changed = true; if (refresh) refresh(); secFiltersModal(a, refresh);
  });
  $('#sf-add').onclick = async () => {
    await act(() => api('POST', 'security/filters', { kind: $('#sf-kind').value, match: $('#sf-match').value, note: $('#sf-note').value, scope: $('#sf-scope').value }),
      'Фильтр добавлен: агенты применят его со следующим отчётом');
    if (refresh) refresh(); secFiltersModal(a, refresh);
  };
}
const agentHist = { id: '', days: 7, at: 0, data: null, loading: false };
// Графики скрыты по умолчанию (1.0.51): вместо пяти диаграмм на весь экран —
// одна строка-сводка; графики открываются кнопкой, выбор запоминается.
function agentChartsOpen() { return localStorage.getItem('agChartsOpen') === '1'; }
function agentCharts(a, s) {
  s = s || a; // сводка — из agentSummary страницы агента (d.summary), не из записи
  const H = agentHist, open = agentChartsOpen();
  if (H.id !== a.id) { H.id = a.id; H.data = null; H.at = 0; }
  if (open && !H.loading && Date.now() - H.at > 60000) {
    H.loading = true;
    api('GET', `history?prefix=${encodeURIComponent('agent:' + a.id + ':')}&days=${H.days}`).then(d => { H.data = d; H.at = Date.now(); }).catch(() => { }).finally(() => {
      H.loading = false;
      const el = $('#ag-charts'); if (el && S.view === 'agent' && agentChartsOpen()) el.innerHTML = agentChartsBody(a);
    });
  }
  const summary = `<div class="small muted" style="margin-top:4px">Сейчас: ЦП ${pct(s.cpu)} · ОЗУ ${pct(s.mem)}${s.diskMinPct != null && isFinite(s.diskMinPct) ? ` · свободно на ${esc(s.diskMin || 'диске')} ${pct(s.diskMinPct)}` : ''}</div>`;
  return `<div class="card"><div class="row"><h2 class="grow" style="margin:0">История нагрузки и дисков</h2>${open ? `<span id="ag-period">${periodChips(H.days)}</span>` : ''}<button class="btn sm" id="ag-charts-toggle" title="${open ? 'Скрыть графики — останется строка-сводка' : 'Показать графики ЦП, памяти, дисков и интернета за выбранный период'}">${open ? '▾ Скрыть графики' : '📈 Показать графики'}</button></div>${open ? `<div id="ag-charts">${agentChartsBody(a)}</div>` : summary}</div>`;
}
function agentChartsBody(a) {
  const d = agentHist.data;
  if (!d) return '<div class="muted small">Загрузка…</div>';
  const s = d.series || {}, k = 'agent:' + a.id + ':';
  const disks = Object.keys(s).filter(x => x.startsWith(k + 'diskused:'));
  const dbs = Object.keys(s).filter(x => x.startsWith(k + 'db:'));
  const tot = Object.fromEntries((a.report?.disks || []).map(dk => [dk.mount, dk.total / (1 << 30)]));
  const fcs = (a.forecasts || []).filter(f => f.days >= 0);
  return `<h3>ЦП и память, %</h3>${tsChart([{ name: 'ЦП (сред.)', pts: toPts(s[k + 'cpu']) }, { name: 'ЦП (пик)', pts: toPts(s[k + 'cpu'], 'max'), color: 'rgba(46,232,165,.35)' }, { name: 'ОЗУ', pts: toPts(s[k + 'mem']), color: 'var(--info)' }], { max: 100, unit: '%', from: d.from, to: d.to, legend: true })}
    ${disks.length ? `<h3>Занято на дисках, ГБ</h3>${tsChart(disks.map(x => ({ name: x.slice((k + 'diskused:').length) + (tot[x.slice((k + 'diskused:').length)] ? ' (из ' + tot[x.slice((k + 'diskused:').length)].toFixed(0) + ' ГБ)' : ''), pts: toPts(s[x]) })), { unit: '', from: d.from, to: d.to, legend: true, min: undefined })}` : ''}
    ${fcs.length ? `<div class="row small">${fcs.map(f => `<span class="badge ${f.days < (S.st?.settings?.diskForecastDays || 14) ? 'err' : f.days < 60 ? 'warn' : ''}">${esc(f.mount)}: +${f.growthGBPerDay.toFixed(2)} ГБ/сут · заполнится через ≈ ${f.days < 1 ? 'сутки' : Math.round(f.days) + ' дн.'}</span>`).join(' ')}</div>` : ''}
    ${s[k + 'net:up'] ? `<h3>Интернет из сети клиента: задержка, мс</h3>${tsChart([{ name: 'Задержка', pts: toPts(s[k + 'net:ms']) }, { name: 'Джиттер', pts: toPts(s[k + 'net:jit']), color: 'var(--info)' }], { unit: '', from: d.from, to: d.to, legend: true })}
      <h3>Потери и время без интернета, %</h3>${tsChart([{ name: 'Потери', pts: toPts(s[k + 'net:loss']), color: 'var(--warn)' }, { name: 'Без интернета', pts: toPts((s[k + 'net:up'] || []).map(p => ({ ...p, v: 1 - p.v, max: 1 - p.v })), 'v', 100), color: 'var(--err)' }], { unit: '%', from: d.from, to: d.to, legend: true })}` : ''}
    ${dbs.length ? `<h3>Размер баз данных, МБ</h3>${tsChart(dbs.map(x => ({ name: x.slice((k + 'db:').length).replace(/^\.\//, ''), pts: toPts(s[x]) })), { from: d.from, to: d.to, legend: true })}` : ''}`;
}

// host history (modal)
async function hostHistory(h, days = 7) {
  const box = $('#hi-hist'); if (!box) return;
  $$('#hi-period .chip').forEach(c => c.classList.toggle('active', +c.dataset.days === days));
  box.innerHTML = '<div class="muted small">Загрузка…</div>';
  try {
    const d = await api('GET', `history?key=${encodeURIComponent('host:' + h.id + ':up')}&key=${encodeURIComponent('host:' + h.id + ':ms')}&days=${days}`);
    const up = d.series['host:' + h.id + ':up'] || [], ms = d.series['host:' + h.id + ':ms'] || [];
    const n = up.reduce((s, p) => s + p.n, 0), ok = up.reduce((s, p) => s + p.v * p.n, 0);
    box.innerHTML = `<div class="small">Доступность за период: <b>${n ? (ok / n * 100).toFixed(2) + '%' : '—'}</b> (${n} проверок)</div>
      <h3>Доступность, %</h3>${tsChart([{ name: 'Доступность', pts: toPts(up, 'v', 100), color: 'var(--ok)' }], { max: 100, unit: '%', from: d.from, to: d.to, w: 520, h: 110 })}
      <h3>Время отклика, мс</h3>${tsChart([{ name: 'Отклик', pts: toPts(ms) }, { name: 'Пик', pts: toPts(ms, 'max'), color: 'rgba(46,232,165,.35)' }], { unit: '', from: d.from, to: d.to, w: 520, h: 110 })}`;
  } catch (e) { box.innerHTML = `<div class="muted">${esc(e.message)}</div>`; }
}

// ---------------------------------------------------------------- settings: data backups
async function backupsBlock() {
  const el = $('#bk-block'); if (!el) return;
  let d;
  try { d = await api('GET', 'backups'); } catch (e) { el.innerHTML = esc(e.message); return; }
  el.innerHTML = `<div class="row"><button class="btn sm" id="bk-now">💾 Создать копию сейчас</button><button class="btn sm" id="bk-open">📁 Открыть папку</button>
      <label class="btn sm">⬆ Восстановить из файла…<input type="file" id="bk-file" accept=".nmbak,.json" hidden></label>
      <span class="small muted">Папка: <span class="mono">${esc(d.dir)}</span> ${d.lastBackup ? ' · последняя копия: ' + fmtTime(d.lastBackup) : ''}${d.nextBackup ? ' · следующая: ' + fmtTime(d.nextBackup) : ''}</span></div>
    ${d.error ? `<div class="small" style="color:var(--err)">${esc(d.error)}</div>` : ''}
    ${d.files.length ? `<table style="margin-top:8px"><tr><th>Файл</th><th>Дата</th><th>Размер</th><th>Шифрование</th><th></th></tr>${d.files.slice(0, 15).map(f => `<tr><td class="mono small">${esc(f.name)}</td><td class="small">${fmtTime(f.time)}</td><td class="small">${(f.size / 1024).toFixed(0)} КБ</td>
      <td class="small">${{ password: '🔒 паролем', windows: '🪟 этой учётной записью Windows', none: '⚠ без шифрования' }[f.encrypted]}</td><td><button class="btn sm" data-restore="${esc(f.path)}" data-enc="${f.encrypted}">Восстановить</button></td></tr>`).join('')}</table>` : '<div class="muted small" style="margin-top:6px">Копий пока нет</div>'}`;
  $('#bk-now').onclick = () => act(() => api('POST', 'backups/create'), 'Копия создана').then(backupsBlock);
  $('#bk-open').onclick = () => api('POST', 'backups/open');
  $$('[data-restore]').forEach(b => b.onclick = () => restoreFlow({ path: b.dataset.restore }, b.dataset.enc === 'password'));
  $('#bk-file').onchange = async e => {
    const f = e.target.files[0]; if (!f) return;
    const buf = new Uint8Array(await f.arrayBuffer());
    let bin = ''; for (let i = 0; i < buf.length; i += 32768) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 32768));
    const head = String.fromCharCode.apply(null, buf.subarray(0, 8));
    restoreFlow({ data: btoa(bin) }, head === 'NMBAK1\nP');
  };
}
async function restoreFlow(src, needPwd) {
  let password = '';
  if (needPwd) {
    password = await new Promise(res => {
      modal(`<h2>Пароль резервной копии</h2><label class="f"><span>Пароль, заданный в настройках при создании копии</span><input type="password" id="rp-pwd"></label>
        <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="rp-no">Отмена</button><button class="btn primary" id="rp-ok">Далее</button></div>`);
      setTimeout(() => $('#rp-pwd')?.focus(), 30);
      $('#rp-no').onclick = () => { closeModal(); res(null); };
      $('#rp-ok').onclick = () => { const v = $('#rp-pwd').value; closeModal(); res(v); };
    });
    if (password === null) return;
  }
  let p;
  try { p = await api('POST', 'backups/restore', Object.assign({ password, preview: true }, src)); } catch (e) { toast(e.message, 'err'); return; }
  const when = p.created && !p.created.startsWith('0001') ? fmtTime(p.created) : 'неизвестно';
  if (!(await confirmBox(`Восстановить базу из копии от ${when}? Клиентов: ${p.clients}, узлов: ${p.hosts}, инцидентов: ${p.incidents}. Текущие данные будут заменены (их копия сохранится в папке данных).`, 'Восстановить'))) return;
  await act(() => api('POST', 'backups/restore', Object.assign({ password }, src)), 'База восстановлена');
  setTimeout(() => location.reload(), 800);
}

// ---------------------------------------------------------------- client edit: maintenance, certificates, backups
function maintEditor(list) {
  return (list || []).map((w, i) => `<div class="mw row" data-i="${i}">
    <div class="days">${[1, 2, 3, 4, 5, 6, 7].map(d => `<label class="day"><input type="checkbox" data-d="${d}" ${(w.days || []).includes(d) ? 'checked' : ''}><span>${DAYS[d]}</span></label>`).join('')}</div>
    <input type="time" data-w="from" value="${esc(w.from || '02:00')}" style="width:110px"> — <input type="time" data-w="to" value="${esc(w.to || '04:00')}" style="width:110px">
    <input data-w="note" value="${esc(w.note || '')}" placeholder="Комментарий (обновления Windows, бэкап…)" style="flex:1;min-width:200px">
    <button class="btn sm danger" data-rm-mw="${i}">✕</button></div>`).join('') || '<div class="muted small">Окон нет</div>';
}
// backupRulesModal — правка правил резервных копий клиента прямо со страницы
// агента (1.0.200): правило Vinchin с логином и паролем консоли жило только в
// «✎ Редактировать» клиента, и его искали на странице Linux-агента (Vinchin).
// Модальное окно, а не встроенный блок: страница агента обновляется вживую и
// стёрла бы недосохранённый ввод. Правила общие для клиента; этот агент
// выполняет те, у которых «Сервер (имя ПК)» — его имя или пусто.
async function backupRulesModal(a, after) {
  let c;
  try { c = (await api('GET', 'clients/' + a.clientId)).client; } catch (e) { toast(e.message, 'err'); return; }
  // A hostname is editable/display-only and is not a reliable target key.
  // Migrate rules opened from this agent to its stable ID so a Vinchin
  // password is delivered to the intended agent even after a rename.
  const targetID = String(a.id || '').trim();
  const targetHost = String(a.hostname || '').trim().toLowerCase();
  const clientAgents = (S.st?.agents || []).filter(x => x.clientId === a.clientId);
  // Миграция старых правил без привязки: ТОЛЬКО когда у клиента один агент
  // или правило явно названо этим агентом. Раньше правило прилипало к тому
  // агенту, со страницы которого открыли модалку, — с двумя серверами Vinchin
  // (v8 и v9) оно перепривязывалось к последней открытой карточке.
  const soleAgent = clientAgents.length <= 1;
  (c.backups || []).forEach(b => {
    if (String(b.kind || '').toLowerCase() !== 'vinchin' || !targetID || b.agentId) return;
    const oldHost = String(b.agent || '').trim().toLowerCase();
    if (oldHost === targetHost || (!oldHost && soleAgent)) {
      b.agentId = targetID;
      b.agent = a.hostname || b.agent || '';
    }
  });
  // СВОЯ карточка опроса (запрос владельца, 1.0.244): показываем и правим
  // только правила этого агента. У двух серверов Vinchin имена бывают оди-
  // наковые (SRV-VINCHIN.local на 192.168.36.111 и на 10.0.1.2) — общий
  // список выглядел как «одна карточка на всех», и правило уезжало не тому.
  const appliesHere = b => {
    const k = String(b.kind || '').toLowerCase();
    const h = String(b.agent || '').trim().toLowerCase();
    if (k === 'vinchin') return String(b.agentId || '').trim() === targetID || (!String(b.agentId || '').trim() && h === targetHost);
    return !h || h === targetHost; // папки без привязки — общие для всех агентов
  };
  // черновик правок живёт локально: «Отмена» ничего не оставляет в памяти,
  // в клиент он попадает только по «Сохранить»
  let draft = JSON.parse(JSON.stringify((c.backups || []).filter(appliesHere)));
  const collect = () => $$('#vm-brules .br').map(el => { const o = {}; $$('[data-b]', el).forEach(x => o[x.dataset.b] = x.type === 'number' ? parseInt(x.value) || 0 : x.value.trim()); return o; });
  $('.modal-box').classList.add('br-modal'); // ширина и перенос полей (app.css, 1.0.204)
  const render = list => {
    modal(`<h2>💾 Резервные копии агента «${esc(a.hostname)}» — клиент «${esc(c.name)}»</h2>
    <p class="small muted">Своя карточка опроса этого агента: показаны только правила, которые он выполняет. Правило Vinchin бьёт по адресу из «Адрес консоли» (localhost — консоль на самой машине агента, удалённая — https://IP:порт) и проверяет каждый проект резервного копирования — последний запуск, ошибку, срок последней успешной копии. Одна консоль = одно правило: для второй консоли (другой сервер или подсеть) добавьте отдельное правило кнопкой «＋». Пароль/ключ консоли уходят только этому агенту, нигде не сохраняются. Правила других агентов — на их страницах; полный список клиента — в «Редактировать» карточки клиента.</p>
    <div id="vm-brules">${backupRulesEditor(list, [a])}</div>
    <div class="small muted" style="margin-top:6px">Одинаковые имена агентов различаются по IP рядом с именем в списке «Выполняет агент». Если консоль на другой подсети — с сервера агента адрес должен открываться: curl -k https://IP:порт/login.php.</div>
    <div class="row" style="margin-top:10px"><button class="btn sm" id="vm-br-add">＋ Папка или Vinchin</button><span class="grow"></span><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="vm-br-save">💾 Сохранить</button></div>`);
    $('#vm-br-add').onclick = () => { draft = collect(); draft.push({ kind: 'vinchin', name: 'Vinchin', agent: a.hostname, agentId: targetID, path: 'https://localhost:54445', maxAgeHours: 26 }); render(draft); };
    $$('#vm-brules select[data-b="kind"]').forEach(sel => sel.onchange = () => { draft = collect(); render(draft); });
    $$('[data-rm-br]').forEach(b => b.onclick = () => { draft = collect(); draft.splice(+b.dataset.rmBr, 1); render(draft); });
    $$('#vm-brules select[data-b="agentId"]').forEach(sel => sel.onchange = () => {
      const hid = sel.closest('.br') && sel.closest('.br').querySelector('input[data-b="agent"]');
      const opt = sel.selectedIndex >= 0 ? sel.options[sel.selectedIndex] : null;
      if (hid && opt) hid.value = opt.dataset.host || '';
    });
    $('#vm-br-save').onclick = async () => {
      draft = collect();
      // merge: заменяем только правила ЭТОГО агента — правила других агентов
      // остаются как были (карточка одного агента не трогает чужие)
      c.backups = (c.backups || []).filter(b => !appliesHere(b)).concat(draft);
      const badVin = draft.find(b => String(b.kind || '').toLowerCase() === 'vinchin' && !String(b.agent || '').trim() && !String(b.agentId || '').trim());
      if (badVin) { toast('Правило Vinchin «' + (badVin.name || 'без названия') + '»: выберите в «Выполняет агент», кто опрашивает консоль — пароль уходит только ему', 'err'); return; }
      const noPath = draft.find(b => String(b.kind || '').toLowerCase() === 'vinchin' && !String(b.path || '').trim());
      if (noPath) { toast('Правило Vinchin «' + (noPath.name || 'без названия') + '»: укажите адрес консоли с портом (например https://192.168.1.34:54445) — по нему агент отличает консоль v8 от v9', 'err'); return; }
      if (await act(() => api('POST', 'clients', c), 'Сохранено')) { closeModal(); if (after) after(); }
    };
  };
  render(draft);
}

function backupRulesEditor(list, agents) {
  return (list || []).map((b, i) => {
    const isV = String(b.kind || '').toLowerCase() === 'vinchin';
    const ags = agents || [];
    const bindSel = isV && ags.length ? `<label class="f" title="Правило выполняет ВЫБРАННЫЙ агент: он опрашивает консоль по адресу из правила. Список правил общий для клиента и виден на страницах всех агентов — здесь видно и меняется, кто выполняет каждое правило"><span>Выполняет агент</span><select data-b="agentId">${ags.map(x => `<option value="${esc(x.id || '')}" data-host="${esc(x.hostname || x.id)}" title="${esc(((x.report || {}).ips || []).join(', '))}" ${String(b.agentId || '') === String(x.id || '') ? 'selected' : ''}>${esc(x.hostname || x.id)}${((x.report || {}).ips || []).length ? ' — ' + esc(x.report.ips.join(', ')) : ''}</option>`).join('')}${ags.some(x => String(b.agentId || '') === String(x.id || '')) ? '' : `<option value="${esc(b.agentId || '')}" selected>${esc(b.agentId ? (b.agent || b.agentId) + ' (нет в списке)' : '— не привязано —')}</option>`}</select><input type="hidden" data-b="agent" value="${esc(b.agent || '')}"></label>`
      : `<label class="f" title="${isV ? 'Привязка правила по ID агента. Выберите агента в списке «Выполняет агент» — он опрашивает консоль по адресу из правила' : 'Пусто — задача всем агентам клиента'}"><span>${isV ? 'Выполняет агент' : 'Сервер (имя ПК, пусто — все)'}</span><input data-b="agent" value="${esc(b.agent || '')}" placeholder="SRV-1C" ${isV && String(b.agentId || '').trim() ? 'readonly' : ''}></label>`;
    return `<div class="br grid4" data-i="${i}" style="grid-template-columns:.8fr 1fr 1fr 2fr ${isV ? '1fr 1fr 1fr 1.3fr' : '1fr 1fr .7fr .7fr'} auto;margin-bottom:8px">
    ${isV && ags.length ? '' : `<input type="hidden" data-b="agentId" value="${esc(b.agentId || '')}">`}
    <label class="f" title="Тип источника: папка с копиями на сервере — агент смотрит свежесть последнего файла; Vinchin — агент на сервере Vinchin опрашивает API его консоли и проверяет каждый проект резервного копирования"><span>Тип</span><select data-b="kind">${isV ? '<option value="folder">Папка</option><option value="vinchin" selected>Vinchin</option>' : '<option value="folder" selected>Папка</option><option value="vinchin">Vinchin</option>'}</select></label>
    <label class="f"><span>Название</span><input data-b="name" value="${esc(b.name || '')}" placeholder="${isV ? 'Vinchin' : 'Бэкап 1С'}"></label>
    ${bindSel}
    <label class="f" title="Адрес консоли Vinchin — тот же, по которому веб-консоль открывается в браузере, С ПОРТОМ: у Vinchin 9 обычно https://IP:54445. Консоль на той же машине — https://localhost:54445. Для удалённой консоли трафик идёт по TLS с самоподписанным сертификатом консоли — доверяйте только в изолированной сети. Консоли в разных подсетях: с сервера агента адрес должен открываться (проверка: curl -k https://IP:порт/login.php — должен вернуть HTML). Агент пишет в журнал версию ответившей консоли — по ней видно, какая из двух отвечает по этому адресу"><span>Адрес консоли Vinchin</span><input data-b="path" value="${esc(b.path || '')}" placeholder="${isV ? 'https://localhost' : 'D:\\\\Backup\\\\1C'}"></label>
    ${isV ? `<label class="f"><span>Логин консоли</span><input data-b="user" value="${esc(b.user || '')}" placeholder="admin"></label>
    <label class="f"><span>Пароль консоли</span><input data-b="pass" type="password" value="${esc(b.pass || '')}"></label>
    <label class="f" title="Необязательно. Если в консоли Vinchin выдан ключ API (управление пользователями и интеграции), вход идёт им — заголовок X-API-Key, без логина, пароля и сессии; достаточно ключа и адреса. Ключ, как пароль, уходит только выбранному агенту. Без ключа — вход по логину и паролю"><span>Ключ API (если есть)</span><input data-b="apiKey" type="password" value="${esc(b.apiKey || '')}" placeholder="X-API-Key"></label>
    <label class="f" title="Срок считается по последней успешной копии задания. Ставьте чуть больше интервала копий: раз в сутки — 24–26 ч, раз в неделю — 170–190 ч, два раза в месяц — 360–384 ч, раз в месяц — 745–780 ч. При сроке меньше интервала задание будет всегда «устарела»"><span>Не старше, ч</span><input data-b="maxAgeHours" type="number" min="1" value="${b.maxAgeHours || 26}"></label>`
      : `<label class="f"><span>Маска файлов</span><input data-b="mask" value="${esc(b.mask || '')}" placeholder="*.zip;*.bak"></label>
    <label class="f" title="Срок считается по дате последнего файла в папке. Ставьте чуть больше интервала копий: раз в сутки — 24–26 ч, раз в неделю — 170–190 ч, два раза в месяц — 360–384 ч, раз в месяц — 745–780 ч"><span>Не старше, ч</span><input data-b="maxAgeHours" type="number" min="1" value="${b.maxAgeHours || 26}"></label>
    <label class="f" title="Последний файл меньше — тревога. 0 — не проверять (подозрительно маленькая копия по сравнению с предыдущими определяется автоматически)"><span>Не меньше, МБ</span><input data-b="minMB" type="number" min="0" value="${b.minMB || 0}"></label>`}
    <button class="btn sm danger" style="align-self:end" data-rm-br="${i}">✕</button></div>`;
  }).join('') || '<div class="muted small">Папок нет</div>';
}

// ---------------------------------------------------------------- router & polling
function route() {
  // unsaved changes of the settings or of a client (1.0.43): ask before leaving
  if (S.dirty && location.hash !== S.curHash) {
    if (!confirm('Есть несохранённые изменения. Уйти без сохранения?')) {
      history.replaceState(null, '', S.curHash || '#/');
      // отменённый переход убираем из стека (или возвращаем, если это был «назад»)
      const st = navHist.stack, cur = S.curHash || '#/';
      if (st.length >= 2 && st[st.length - 1] !== cur && st[st.length - 2] === cur) st.pop(); else if (st[st.length - 1] !== cur) st.push(cur);
      navHist.back = false;
      return;
    }
    setDirty(false);
  }
  // место на странице, с которой уходим (1.0.300): «←» вернёт туда же —
  // к той же прокрутке и раскрытым спискам, а не в начало страницы
  const back = navHist.back; navHist.back = false;
  if (S.curHash !== undefined && S.curHash !== location.hash) saveBootNow(S.curHash);
  S.curHash = location.hash;
  // слот читаем ДО открытия: пока страница грузится, обнуление прокрутки
  // (scrollTop = 0 ниже) успевает затереть его через saveBoot
  const backSlot = back ? readBoot(location.hash) : null;
  $('#view').oninput = $('#view').onchange = null; // watchDirty of the previous page
  const h = location.hash.replace(/^#\/?/, '');
  const [name, id, sub, subId] = h.split('/');
  S.editing = false;
  let v = 'dash', arg;
  // вкладка клиента (1.0.300): своя у каждого клиента — «←» и повторный
  // вход возвращают ту, на которой были (раньше — одна на всех клиентов)
  if (name === 'client' && id) { v = 'client'; arg = id; views.client.focusHost = sub === 'host' ? subId : ''; views.client.tab = sub === 'agent' ? 'agent' : (views.client.tabs || {})[id] || 'main'; }
  else if (name === 'edit' && id) { v = 'edit'; arg = id; }
  else if (name === 'new') { v = 'edit'; }
  else if (name === 'agent' && id) { v = 'agent'; arg = id; }
  // страницы группировки по клиентам контроля действий (1.0.130):
  // #/security/clients — список, #/security/clients/<id> — клиент
  else if (name === 'security' && id === 'clients' && sub) { v = 'uacr'; arg = sub; }
  else if (name === 'security' && id === 'clients') { v = 'uac'; }
  else if (name === 'security' && id === 'vulns') { v = 'vulns'; } // контроль уязвимостей (1.0.306)
  else if (name === 'security' && id === 'netguard') { v = 'netguard'; arg = sub; } // контроль локальной сети (1.0.309)
  else if (views[name]) { v = name; arg = id; }
  S.view = v;
  S.gen++;
  $('#view').classList.toggle('wide', v === 'dash' || v === 'agents' || v === 'agent' || v === 'vm');
  const navKey = { client: 'dash', edit: 'dash', agent: 'agents', software: 'inventory', uac: 'security', uacr: 'security' }[v] || v;
  closeModal();
  $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.r === navKey));
  $('main').scrollTop = 0;
  S.scrollAnchor = null;
  // ошибка открытия страницы не должна оставлять «Загрузка...» навсегда (1.0.58)
  // (Promise.resolve().then — чтобы поймать и синхронный бросок mount)
  const g = S.gen;
  const firstBoot = !S.booted;
  S.booted = true;
  Promise.resolve().then(() => views[v].mount(arg)).then(() => {
    // F5 (1.0.158): вернуть прокрутку и раскрытые списки этой страницы —
    // один раз при самой первой загрузке; переходы по меню начинают с верха
    // «←» назад (1.0.300) — тоже: возвращаемся туда, откуда ушли
    if ((firstBoot || backSlot) && g === S.gen) { try { bootScrollRestore(backSlot); } catch (x) { } }
  }).catch(e => {
    if (g !== S.gen) return;
    setView(`<div class="empty">Не удалось открыть страницу: ${esc(e && e.message || String(e))}<br><br><button class="btn" id="retry-view">⟳ Повторить</button></div>`);
    const rb = $('#retry-view');
    if (rb) rb.onclick = () => { if (!S.dirty) route(); };
  });
}
window.addEventListener('hashchange', route);

// Окно приложения одно (1.0.130): раньше по иконке в меню можно было открыть
// вторую копию — ctrl/⌘/shift+клик, средняя кнопка, «открыть в новой вкладке»
// из контекстного меню (долгое нажатие на телефоне). Иконка ведёт только в
// текущую вкладку.
function navIcon(e) {
  return e.target.closest && e.target.closest('#nav a[href^="#/"]');
}
document.addEventListener('click', e => {
  if (navIcon(e) && (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey)) e.preventDefault();
});
document.addEventListener('mousedown', e => { if (e.button === 1 && navIcon(e)) e.preventDefault(); });
document.addEventListener('auxclick', e => { if (e.button === 1 && navIcon(e)) e.preventDefault(); });
document.addEventListener('contextmenu', e => { if (navIcon(e)) e.preventDefault(); });

// 1.0.132: свёртка уведомлений — одна строка текста (клик разворачивает) и
// счётчик одинаковых ×N (показывает остальные повторения). Capture-фаза +
// stopPropagation: клик не должен уходить в data-go-навигацию уведомления.
document.addEventListener('click', e => {
  const m = e.target.closest && e.target.closest('.al-msg.clamped');
  if (!m) return;
  const sl = window.getSelection ? window.getSelection() : null;
  if (sl && !sl.isCollapsed) return; // идёт выделение текста — не мешаем
  e.stopPropagation();
  m.classList.toggle('open');
  const x = m.querySelector('.al-x');
  if (x) x.textContent = m.classList.contains('open') ? '▴' : '▾';
}, true);
document.addEventListener('click', e => {
  const n = e.target.closest && e.target.closest('.al-dup-n');
  if (!n) return;
  e.stopPropagation();
  const box = n.closest('.al-grp') && n.closest('.al-grp').querySelector('.al-dups');
  if (box) box.hidden = !box.hidden;
}, true);
// ×N в журнале безопасности — раскрыть/скрыть одинаковые записи (1.0.133)
document.addEventListener('click', e => {
  const n = e.target.closest && e.target.closest('.al-jn');
  if (!n) return;
  e.stopPropagation();
  const tr = n.closest('tr');
  let el = tr && tr.nextElementSibling;
  while (el && el.classList.contains('jdx')) {
    el.hidden = !el.hidden;
    el = el.nextElementSibling;
  }
}, true);

// Responsive tables: every table is wrapped into a box that does not overflow the card
// (overflow-x: clip — auto делал бы .tw скролл-контейнером и ломал sticky-шапки).
// A table that does not fit first gets a compact style; if it still does not fit, its rows
// are shown as cards ("label: value"), so nothing is cut at any window size.
function fitTables() {
  document.querySelectorAll('table').forEach(t => {
    let w = t.parentElement;
    if (!w.classList.contains('tw')) {
      w = document.createElement('div'); w.className = 'tw';
      t.parentNode.insertBefore(w, t); w.appendChild(t);
    }
    const head = t.rows[0] && [...t.rows[0].cells].every(c => c.tagName === 'TH') ? t.rows[0] : null;
    if (!head) return;
    if (!t.dataset.lbl) {
      const names = [...head.cells].map(c => c.textContent.trim());
      [...t.rows].slice(1).forEach(r => [...r.cells].forEach((c, i) => { if (!c.hasAttribute('data-label')) c.setAttribute('data-label', c.colSpan > 1 ? '' : names[i] || ''); }));
      t.dataset.lbl = '1';
    }
    if (!w.clientWidth) { w.classList.add('pending'); return; } // hidden: .tw скроллится до пересчёта
    w.classList.remove('stack', 'tight', 'pending');
    if (t.scrollWidth <= w.clientWidth + 2) return;
    w.classList.add('tight');
    if (t.scrollWidth > w.clientWidth + 2) { w.classList.remove('tight'); w.classList.add('stack'); }
  });
}
let fitPending = false;
const fitSoon = () => { if (fitPending) return; fitPending = true; requestAnimationFrame(() => { fitPending = false; tablesObs.disconnect(); fitTables(); foldPass(); tablesObs.observe(document.body, { childList: true, subtree: true }); }); };
const tablesObs = new MutationObserver(fitSoon);
tablesObs.observe(document.body, { childList: true, subtree: true });
window.addEventListener('resize', fitSoon);

let polling = false;
// setHTML: обновить блок, только если разметка изменилась. Полная пересборка
// #view по таймеру (poll каждые 3 с) сбрасывала прокрутку и схлопывала
// раскрытые списки <details> — теперь неизменённый DOM не трогается вовсе,
// а при реальной пересборке открытые списки переоткрываются (1.0.51).
function openKey(d, box) {
  const parts = []; let el = d;
  while (el && el !== box) {
    const p = el.parentElement; if (!p) return null;
    // .tw (обёртка fitTables) прозрачна для пути: снимок «до перерисовки»
    // видит таблицу уже в .tw, восстановление «после записи» — ещё без
    // обёртки (fitTables отработает позже); без пропуска глубина путей
    // расходилась и раскрытие «ещё N» терялось на каждой живой перерисовке
    if (p !== box && p.classList && p.classList.contains('tw')) { el = p; continue; }
    parts.unshift([...p.children].indexOf(el)); el = p;
  }
  return el === box && parts.length ? parts.join('/') : null;
}
// innerHTML-перехватчик (1.0.158): прокрутка и раскрытые списки переживают
// перерисовку любого блока внутри #view — не только полный setView, но и
// локальные обновления (списки, журналы, карточки), которые пишут innerHTML
// напрямую. Снимок — перед записью, возврат — сразу после, синхронно: пока
// не отработал следующий кадр, высота блока не «уехала». Для самого #view
// дополнительно возвращаем место на странице: якорь scrollInfo, а если он не
// найден — прежний scrollTop целиком.
const _ihSet = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML').set;
const _ihGet = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML').get;
Object.defineProperty(Element.prototype, 'innerHTML', {
  set(v) {
    const view = document.getElementById('view');
    const own = this === view;
    const inView = !!view && (own || view.contains(this));
    let opens = null, scrolls = null, a = null, raw = 0;
    const m = $('main');
    if (inView) {
      opens = snapOpen(this);
      scrolls = snapScroll(this);
      // якорь — ЖИВОЙ, снятый прямо перед записью (1.0.301): раньше брался
      // запомненный до сетевого запроса, и если за это время прокрутили —
      // страница отскакивала назад. И для любого блока, а не только #view:
      // список выше экрана вырос/сжался — экран остаётся на месте.
      raw = m ? m.scrollTop : 0;
      a = raw >= 4 ? scrollInfo() : null;
    }
    _ihSet.call(this, v);
    if (!inView) return;
    // кэш кандидатов якоря (scrollInfo) указывает на отстыкованные узлы —
    // их rect = 0 и якорь получается «первый блок вместо текущего»; после
    // прямой записи innerHTML (мимо setHTML) кэш сбрасываем принудительно
    view.__scan = null;
    restoreOpen(opens, this);
    restoreScroll(scrolls, this);
    if (m && raw >= 4) {
      if (!(a && restoreAnchor(a)) && own) m.scrollTop = raw;
      S.scrollAnchor = scrollInfo();
    }
  },
  get() { return _ihGet.call(this); },
});
// снимок раскрытых списков и прокруток внутри блока; ключи — путь детей от
// самого блока (блок переживает замену содержимого, путь стабилен)
function snapOpen(root) {
  const out = [];
  root.querySelectorAll('details[open], table[data-more-open]').forEach(el => {
    // data-fold-key (1.0.165): секции «Агенты по клиентам» дают таблицам
    // постоянный ключ — раскрытие переживает пересортировку и появление
    // соседних секций, в отличие от пути-«координат»
    const fk = el.dataset.foldKey;
    const k = fk ? 'k:' + fk : openKey(el, root);
    if (k) out.push([el.nodeName === 'DETAILS' ? 'd' : 't', k]);
  });
  return out;
}
function restoreOpen(snap, root) {
  (snap || []).forEach(p => {
    let el = elemByKey(root, p[1]);
    if (!el) return;
    // путь мог «застрять» в строке, соседнем узле или самой обёртке .tw,
    // если структура между снимком и записью сдвинулась — поднимаемся к
    // узлу ожидаемого типа (в .tw лежит ровно одна таблица — ныряем)
    const want = p[0] === 'd' ? 'details' : 'table';
    if (el.nodeName.toLowerCase() !== want) el = el.closest(want) ||
      (el.classList && el.classList.contains('tw') ? el.querySelector(want) : null);
    if (!el || !root.contains(el)) return;
    if (p[0] === 'd') { if (!el.open) el.open = true; }
    else el.dataset.moreOpen = '1';
  });
}
function snapScroll(root) {
  const out = [];
  if (root.scrollTop > 0 && root.scrollHeight > root.clientHeight + 4) out.push(['', root.scrollTop]);
  root.querySelectorAll('*').forEach(el => {
    if (el.scrollTop > 0 && el.scrollHeight > el.clientHeight + 4) {
      const k = openKey(el, root); if (k) out.push([k, el.scrollTop]);
    }
  });
  return out;
}
function restoreScroll(snap, root) {
  (snap || []).forEach(p => {
    const el = p[0] ? elemByKey(root, p[0]) : root;
    if (el) el.scrollTop = Math.min(p[1], Math.max(0, el.scrollHeight - el.clientHeight));
  });
}
function setHTML(box, html) {
  if (!box || box.__html === html) return false;
  const open = [...box.querySelectorAll('details[open]')].map(d => openKey(d, box)).filter(Boolean);
  box.innerHTML = html; box.__html = html;
  S.viewVer = (S.viewVer || 0) + 1; // сбросить кэш кандидатов якоря (scrollInfo)
  if (open.length) box.querySelectorAll('details').forEach(d => { const k = openKey(d, box); if (k && open.includes(k) && !d.open) d.open = true; });
  updateStick(); // высоты липких шапок могли измениться (перенос строк)
  return true;
}
// Высоты липких слоёв шапок при прокрутке (app.css: .toolbar, .tabs,
// заголовки карточек, шапки таблиц). Считаются после каждой перерисовки
// и при изменении окна: на узлом экране шапка и вкладки переносятся в
// несколько строк — фиксированная высота врала бы и прятала данные.
// --hh у каждой карточки свой (1.0.123): шапка таблицы встаёт под
// заголовком своей карточки, а не первой на странице (на 4K ≥1900px
// .detail в две колонки — заголовки колонок разные).
function updateStick() {
  const tb = document.querySelector('#view .toolbar');
  const tabs = document.querySelector('#view .tabs');
  const s1 = tb ? tb.offsetHeight : 0;
  const s2 = s1 + (tabs ? tabs.offsetHeight : 0);
  const rs = document.documentElement.style;
  rs.setProperty('--stick', s1 + 'px');
  rs.setProperty('--stick2', s2 + 'px');
  const hh = el => el ? el.offsetHeight + (parseFloat(getComputedStyle(el).marginBottom) || 0) : 0;
  let def = 32; // запас, если заголовков ещё нет
  for (const el of [document.querySelector('#view .card h2'), document.querySelector('#view .card h3')]) {
    def = Math.max(def, hh(el));
  }
  rs.setProperty('--hh', Math.round(def) + 'px');
  document.querySelectorAll('#view .card').forEach(card => {
    // липнет .row с h2 (app.css), иначе сам h2, иначе h3 — как в CSS
    const head = card.querySelector(':scope > .row:has(> h2), :scope > h2, :scope > h3') ||
      card.querySelector('h2, h3');
    card.style.setProperty('--hh', Math.round(Math.max(32, hh(head))) + 'px');
  });
}
window.addEventListener('resize', updateStick);
// шрифты и полная загрузка страницы меняют высоты строк уже после
// setHTML — пересчитываем, когда они готовы
if (document.fonts && document.fonts.ready) document.fonts.ready.then(updateStick);
window.addEventListener('load', updateStick);
function setView(html) { if (setHTML($('#view'), html)) S.viewWritten = true; }
// «место на экране»: какой блок был у верхней кромки и насколько он был ниже
// неё; после пересборки возвращаем именно этот блок на то же место — отскока
// нет, даже если пользователь прокручивал экран прямо во время обновления.
function scrollInfo() {
  const m = $('main'), v = $('#view');
  if (!m || !v || m.scrollTop < 4) return null;
  const y = m.scrollTop, vtop = v.getBoundingClientRect().top;
  let best = null, bestTop = 0;
  // кандидаты кэшируются на одну отрисовку экрана: без кэша поиск блоков
  // на каждый кадр прокрутки подтормаживал скролл на больших экранах
  if (!v.__scan || v.__scanVer !== S.viewVer) { v.__scanVer = S.viewVer; v.__scan = [...v.querySelectorAll('.card,.alert,.tile,.ccard,table,h1,h2,.toolbar')]; }
  v.__scan.forEach(el => {
    if (!el.isConnected) return; // узел заменён мимо innerHTML — его rect = 0
    const t = el.getBoundingClientRect().top - vtop;
    // строго больше: при одинаковых top берём внешний блок (идёт раньше) —
    // он устойчивее и для него есть якорь data-al / data-id
    if (t <= y + 8 && (best === null || t > bestTop)) { best = el; bestTop = t; }
  });
  if (!best) return null;
  // плашки тревог и карточки клиентов якорим по их id, а не по номеру в
  // списке (1.0.79): новый сбой сверху или пересортировка не уводят возврат
  // на чужую плашку
  let key = openKey(best, v);
  if (best.dataset && best.dataset.al) key = 'al:' + best.dataset.al;
  else if (best.dataset && best.classList.contains('ccard') && best.dataset.id) key = 'cl:' + best.dataset.id;
  return { key, pkey: best.parentElement ? openKey(best.parentElement, v) : null, off: y - bestTop };
}
// restoreAnchor возвращает true, если место найдено; freezeUntil (1.0.158)
// вместо флага freezeScroll: прокрутка, которую вызывает сама перерисовка
// (сжатие контента), затирала якорь следующим кадром — и обновление через
// 3 с уводило экран вверх. Окно заморозки кончается само (нет «застрявшего»
// флага при ошибке refresh) и перекрывает кадр восстановления.
function restoreAnchor(a) {
  const m = $('main'), v = $('#view');
  a = a || S.scrollAnchor;
  if (!m || !v || !a || !a.key) return false;
  const el = elemByKey(v, a.key) || (a.pkey ? elemByKey(v, a.pkey) : null);
  if (!el) return false;
  const t = el.getBoundingClientRect().top - v.getBoundingClientRect().top + a.off;
  if (Math.abs(m.scrollTop - t) > 1) {
    S.freezeUntil = Date.now() + 400;
    m.scrollTop = Math.max(0, t);
  }
  return true;
}
function elemByKey(root, key) {
  // устойчивые якоря (1.0.79): плашка тревоги и карточка клиента ищутся по
  // своему id — они переживают пересортировку списка
  if (key.startsWith('al:')) return root.querySelector('.alert[data-al="' + CSS.escape(key.slice(3)) + '"]');
  if (key.startsWith('cl:')) return root.querySelector('.ccard[data-id="' + CSS.escape(key.slice(3)) + '"]');
  // постоянный ключ свёртки (1.0.165): таблица-секция ищется по data-fold-key
  if (key.startsWith('k:')) return root.querySelector('[data-fold-key="' + CSS.escape(key.slice(2)) + '"]');
  let el = root;
  for (const i of (key || '').split('/')) { if (!key) return null; el = el.children[+i]; if (!el) return null; }
  return el;
}
// снимки экрана в заявках: запоминаем размер каждой картинки при первой
// загрузке и резервируем место стилем aspect-ratio — при каждом обновлении
// (innerHTML каждые 3 с) картинка больше не «прыгает», раздвигая список
const SHOT_DIMS = {};
function learnShotDims(url, img) { if (img && img.naturalWidth && img.naturalHeight) SHOT_DIMS[url] = { w: img.naturalWidth, h: img.naturalHeight }; }
function shotStyle(url) {
  const d = SHOT_DIMS[url]; if (!d) return '';
  const ar = d.w / d.h, w = Math.round(Math.min(d.w, 240 * ar));
  return `aspect-ratio:${ar.toFixed(3)};width:min(100%,${w}px)`;
}
// load у img не всплывает — ловим на захвате
document.addEventListener('load', e => {
  const t = e.target;
  if (t && t.tagName === 'IMG' && t.parentElement && t.parentElement.classList.contains('call-shot')) learnShotDims(t.getAttribute('src'), t);
}, true);
function watchScroll() {
  const m = $('main'); if (!m || m.__sc) return; m.__sc = 1;
  let raf = 0;
  m.addEventListener('scroll', () => {
    if (raf) return;
    raf = requestAnimationFrame(() => {
      raf = 0;
      // во время перерисовки и в кадре восстановления прокрутку-«отскок»
      // не считаем местом пользователя (иначе якорь затирается наверх)
      if (Date.now() < (S.freezeUntil || 0)) return;
      S.scrollAnchor = scrollInfo();
      saveBoot();
    });
  }, { passive: true });
}
// сохранённое место страницы для F5: слот на каждый hash
// (nm-boot-scroll:<hash> = {y, o: раскрытые списки}) — восстанавливается
// один раз при первой загрузке (bootScrollRestore); переход по меню
// по-прежнему открывает страницу сверху.
const BOOT_KEY = 'nm-boot-scroll:';
let bootT = 0;
function saveBoot() {
  clearTimeout(bootT);
  bootT = setTimeout(() => saveBootNow(location.hash), 250);
}
// saveBootNow — сразу, без задержки: route зовёт её при уходе со страницы
// (DOM ещё старый), чтобы «←» вернул на то же место (1.0.300). Раскрытые
// списки запоминаются и у верха страницы (свёрнутые уведомления клиента).
function saveBootNow(hash) {
  clearTimeout(bootT);
  try {
    const m = $('main'), v = document.getElementById('view');
    if (!m || !v) return;
    const key = BOOT_KEY + (hash || '#/'); // свой слот на каждую страницу
    const o = [];
    v.querySelectorAll('details[open]').forEach(el => { const k = openKey(el, v); if (k) o.push(['d', k]); });
    v.querySelectorAll('table[data-more-open]').forEach(el => { const k = openKey(el, v); if (k) o.push(['t', k]); });
    if (m.scrollTop < 4 && !o.length) { sessionStorage.removeItem(key); return; }
    sessionStorage.setItem(key, JSON.stringify({ y: Math.round(m.scrollTop), o }));
  } catch (e) { /* приватный режим и т.п. — не критично */ }
}
function readBoot(hash) {
  try { return JSON.parse(sessionStorage.getItem(BOOT_KEY + (hash || '#/')) || 'null'); } catch (e) { return null; }
}
function bootScrollRestore(slot) {
  const s = slot || readBoot(location.hash);
  if (!s) return;
  const v = document.getElementById('view'), m = $('main');
  if (!v || !m) return;
  restoreOpen(s.o, v);
  if (!(s.y > 0)) return;
  const set = () => { if (m.scrollTop < 4) { m.scrollTop = s.y; S.scrollAnchor = scrollInfo(); } };
  set();
  // второй шаг через два кадра: foldPass досвёртывает длинные таблицы,
  // высота и высота строк над местом меняются — возвращаем якорем
  requestAnimationFrame(() => requestAnimationFrame(() => {
    if (S.scrollAnchor) restoreAnchor(S.scrollAnchor); else set();
  }));
  // данные вкладки догружаются позже (сеть, расписание, трафик) — страница
  // была короче нужного места: дотягиваем, если пользователь не прокручивал сам
  const g = S.gen;
  let last = m.scrollTop;
  [400, 1200].forEach(ms => setTimeout(() => {
    if (g !== S.gen || Math.abs(m.scrollTop - last) > 2 || m.scrollTop >= s.y - 4) return;
    m.scrollTop = s.y; last = m.scrollTop; S.scrollAnchor = scrollInfo();
  }, ms));
}
// раскрытый <details> тоже запоминаем для F5 (toggle не всплывает — на захвате)
document.addEventListener('toggle', e => { if (e.target && e.target.nodeName === 'DETAILS') saveBoot(); }, true);
// перерисовать текущий экран, сохранив место прокрутки и раскрытые списки.
// Якорь читаем ДО перерисовки и возвращаем ПОСЛЕ каждой, включая периодические
// (1.0.79): раньше возврат был только после полной перерисовки страницы
// (setView), а списки, обновляющиеся через setHTML каждые 3 с, прыгали вверх.
// 1.0.301: место держит перехватчик innerHTML — по живому якорю, снятому в
// момент каждой записи. Раньше якорь запоминался ДО сетевого запроса
// (S.refreshing глушил прокрутку на всё ожидание), и после ответа экран
// возвращался туда, где был до запроса, — «отскок» после прокрутки.
async function refreshKeep(view) {
  S.viewWritten = false;
  await view.refresh();
}
// Обязательная настройка Google Authenticator после обновления: сервер
// присылает totpForce (версия сменилась, ключа нет) — окно не закрывается
// ни кнопкой, ни Esc, ни кликом мимо, пока код не введён. Каждая новая
// попытка (включая после F5) открывает окно заново — пока флаг не снят.
function totpForceCheck() {
  if (!S.st || !S.st.totpForce) {
    if (S.totpLock) { S.totpLock = false; closeModal(); }
    return;
  }
  if (typeof canEditServer === 'function' && !canEditServer()) return; // «только просмотр» не настраивает
  if (S.totpLock) return;
  if (!$('#modal').classList.contains('hidden')) return; // чужое окно — закроется, вернёмся
  S.totpLock = true;
  totpForceOpen();
}
async function totpForceOpen() {
  let d;
  try {
    d = await api('POST', 'security/totp', { action: 'new' });
  } catch (e) {
    modal(`<h2>🔐 Обязательная настройка Google Authenticator</h2>
      <p class="small">После обновления нужно включить подтверждение кодом — пока ключ не введён, панель заблокирована.</p>
      <p class="small" style="color:var(--err)">${esc(e.message)}</p>
      <div class="row" style="justify-content:flex-end"><button class="btn primary" id="tf-retry">Повторить</button></div>`);
    if ($('#tf-retry')) $('#tf-retry').onclick = () => totpForceOpen();
    return;
  }
  modal(`<h2>🔐 Обязательная настройка Google Authenticator</h2>
    <p class="small muted">После обновления включите подтверждение кодом: опасные операции будут ждать 6-значный код из приложения. Наведите камеру телефона на QR-код (<b>＋ → Сканер</b>) или введите ключ вручную (<b>＋ → Ввести ключ</b>).</p>
    <div style="text-align:center;margin:10px 0"><span id="totp-qr" style="display:inline-block;background:#fff;padding:10px;border-radius:8px;line-height:0"></span></div>
    <div class="code" style="user-select:all;letter-spacing:2px;font-size:15px">${esc(d.secret)}</div>
    <div class="row" style="margin-top:8px"><button class="btn sm" data-copy="${esc(d.secret)}">📋 Копировать ключ</button></div>
    <label class="f" style="margin-top:10px"><span>Код из приложения (6 цифр)</span><input id="tf-code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000" style="letter-spacing:6px"></label>
    <div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn primary" id="tf-ok">Включить и продолжить</button></div>`);
  const go = async () => {
    const code = ($('#tf-code').value || '').replace(/\D/g, '');
    if (code.length !== 6) { toast('Введите 6 цифр из приложения', 'err'); return; }
    try {
      await act(() => api('POST', 'security/totp', { action: 'enable', code }), 'Google Authenticator включён — панель разблокирована');
      S.totpLock = false;
      if (S.st) S.st.totpForce = false; // сервер снимет флаг своим ответом
      closeModal();
    } catch (e) { toast(e.message, 'err'); }
  };
  if ($('#tf-ok')) $('#tf-ok').onclick = go;
  const inp = $('#tf-code');
  if (inp) { inp.focus(); inp.onkeydown = e => { if (e.key === 'Enter') go(); }; }
  try {
    const qr = qrcode(0, 'L');
    qr.addData(d.otpauth || ('otpauth://totp/Zentrix CSL?secret=' + d.secret + '&issuer=Zentrix CSL'));
    qr.make();
    const z = $('#totp-qr');
    if (z) z.innerHTML = qr.createSvgTag(4, 2, 'QR-код ключа Google Authenticator');
  } catch (e) {
    const z = $('#totp-qr');
    if (z && z.parentElement) z.parentElement.remove(); // без QR остаётся ключ текстом
  }
}

async function poll() {
  if (polling) return;
  polling = true;
  try {
    let netOK = false;
    try {
      const st = await api('GET', 'state', undefined, 10000);
      st.settings = st.settings || S.st?.settings;
      S.st = st;
      try { trafficAutoInvestigate(); } catch (e) { /* автоокно — best effort */ }
      try { totpForceCheck(); } catch (e) { /* обязательный TOTP — best effort */ }
      if (S.offlineToast) { S.offlineToast = false; toast('Связь с сервером восстановлена'); }
      setConn(true);
      netOK = true;
    } catch (e) {
      S.failN = (S.failN || 0) + 1;
      if (S.failN === 1) S.connDownAt = Date.now();
      if (S.failN >= 2) { // один потерянный пакет не превращает пилюлю в красную (1.0.58)
        if (!S.offlineToast) { S.offlineToast = true; toast('Нет связи с сервером: ' + (e.message || e), 'err'); }
        setConn(false, e.message);
      }
      return;
    }
    renderShell();
    // Не перерисовываем страницу, пока в её полях вводят текст (1.0.100):
    // раньше live-refresh каждые 3 с затирал вставленный/набранный текст в
    // полях «RustDesk сервер/ключ» блока «Установка агента» — данные
    // «не вставлялись», а «Сохранить» уходил с пустыми полями.
    const ae = document.activeElement;
    const typing = !!ae && (ae.tagName === 'INPUT' || ae.tagName === 'TEXTAREA' || ae.tagName === 'SELECT' || ae.isContentEditable);
    // Не перерисовываем, пока выделен текст (1.0.132): раньше live-refresh
    // затирал выделение каждые 3 с — копировать из интерфейса было нельзя.
    const sl = window.getSelection ? window.getSelection() : null;
    if (!S.editing && !typing && !(sl && String(sl)) && S.view && views[S.view].refresh && S.view !== 'events' && S.view !== 'incidents' && $('#modal').classList.contains('hidden')) {
      const g = S.gen;
      await refreshKeep(views[S.view]);
      if (g !== S.gen) return;
    }
  } catch (e) {
    // ошибка отрисовки текущей страницы — не проблема связи (1.0.61): раньше
    // любой сбой renderLive считался «нет связи» (красная пилюля и ложные
    // уведомления) и проглатывался без текста. Теперь: пилюля честна, а текст
    // ошибки виден — его можно прислать разработчику.
    console.error('view refresh:', e);
    const msg = (e && e.message) || String(e);
    if (S.viewErrKey !== S.view + '|' + msg) {
      S.viewErrKey = S.view + '|' + msg;
      toast('Ошибка страницы «' + (S.view || '') + '»: ' + msg, 'err');
    }
  } finally { polling = false; }
}

async function init() {
  if (typeof loadLocal === 'function') await loadLocal();
  if (localStorage.getItem('nm-theme') === 'light') document.body.classList.add('light');
  $('#theme-btn').onclick = () => { document.body.classList.toggle('light'); localStorage.setItem('nm-theme', document.body.classList.contains('light') ? 'light' : 'dark'); };
  try { S.st = await api('GET', 'state'); S.st.settings = await api('GET', 'settings').catch(() => ({})); setConn(true); renderShell(); } catch (e) { setConn(false); }
  try { totpForceCheck(); } catch (e) { /* обязательный TOTP — best effort */ }

  try { S.dsort = localStorage.getItem('nm-dsort') || 'state'; } catch (e) { }
  route();
  watchScroll();
  setInterval(poll, 3000);
  setInterval(async () => { try { if (S.st) S.st.settings = await api('GET', 'settings'); } catch (e) { } }, 30000);
}
// remote.js (loaded after this file) must be ready before the first render
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();

// watchBlock: who watches Zentrix CSL itself (settings → «Контроль работы»)
async function watchBlock() {
  let w;
  try { w = await api('GET', 'watch'); } catch (e) { return; }
  const el = $('#wd-block'); if (!el) return;
  const st = S.st?.settings || {};
  const role = r => r === 0 ? 'основной' : 'резервный, +5 мин';
  const ag = w.watchers.map(x => `<b>${esc(x.name)}</b> <span class="muted">(${esc(x.client)}, ${role(x.role)}${x.active ? '' : ', получит настройку со следующим отчётом'}${x.sent && !x.sent.startsWith('0001') ? ', последнее сообщение ' + fmtTime(x.sent) : ''})</span>${x.error ? ` <span style="color:var(--err)">ошибка Telegram: ${esc(x.error)}</span>` : ''}`).join(', ');
  el.innerHTML = `<div class="wd"><div class="small"><b>Кто сообщит, если этот компьютер перестанет работать:</b></div>
    <ul class="small wd-list">
      <li>${w.ready ? '✅' : w.enabled ? '⚠️' : '○'} Агенты-сторожа: ${w.enabled ? (ag || '—') : 'выключены'}${w.problem ? ` <span class="muted">— ${esc(w.problem)}</span>` : ''}</li>
      <li>${st.telegramDaily && st.telegramEnabled ? '✅ Ежедневная сводка в ' + esc(st.telegramDaily) + ': если утром её нет — Zentrix CSL не работает' : '○ Ежедневная сводка выключена (раздел Telegram). С ней отсутствие утреннего сообщения — тоже сигнал'}</li>
      <li>${st.heartbeatUrl ? '✅ Внешний heartbeat настроен' : '○ Внешний heartbeat не настроен (самый надёжный вариант — бесплатный healthchecks.io)'}</li>
      <li>✅ Рабочие места администраторов предупреждают звуком, если сервер не отвечает минуту</li>
    </ul></div>`;
}

// evGroups: одинаковые события (журнал+источник+ID) за сутки — одной строкой
// с пометкой «×N», чтобы 15 повторов CAP2/7031 не занимали экран (1.0.51).
function evGroups(evs) {
  const g = new Map();
  evs.forEach(e => { const k = e.log + '|' + e.source + '|' + e.id; const x = g.get(k); if (x) x.n++; else g.set(k, { e, n: 1 }); });
  return [...g.values()].map(x => `<tr><td class="small">${fmtTime(x.e.time)}<div><span class="sev ${x.e.level === 1 ? 'critical' : 'warning'}">${x.e.level === 1 ? 'КРИТ.' : 'ОШИБКА'}</span></div></td><td class="small"><b>${esc(x.e.source)}</b><div class="muted">${esc(x.e.log)} · ID ${x.e.id}</div></td><td class="small brk">${esc(x.e.message)}${x.n > 1 ? ` <span class="badge err" title="Одинаковых событий (журнал, источник, ID) за 24 часа: ${x.n}. Время последнего — в строке">×${x.n}</span>` : ''} ${aiBtn(x.e.message)}</td></tr>`);
}
// important Windows events (server rules): reboot, BSOD, disk, crashes ...
function keyEventsCard(list) {
  if (!list || !list.length) return '';
  const groups = {};
  list.forEach(e => (groups[e.rule] = groups[e.rule] || []).push(e));
  return `<div class="card"><h2>Важные события за 24 часа</h2>${Object.values(groups).map(g => {
    const e = g[0];
    return `<div class="kev ${e.sev}"><div class="row" style="gap:8px"><span class="sev ${e.sev}">${e.sev === 'critical' ? 'СБОЙ' : 'ВНИМАНИЕ'}</span><b>${esc(e.title)}</b> ${aiBtn(e.title)}
      <span class="grow"></span><span class="small muted">${g.length > 1 ? g.length + (g.length % 10 >= 2 && g.length % 10 <= 4 && (g.length % 100 < 12 || g.length % 100 > 14) ? ' раза' : ' раз') + ', последнее ' : ''}${fmtTime(e.time)}</span></div>
      <div class="small">${esc(e.advice)}</div>
      <details class="small"><summary class="muted">События (${g.length})</summary>${g.slice(0, 10).map(x => `<div class="kev-ev"><span class="muted">${fmtTime(x.time)} · ${esc(x.source)} ${x.id}</span> ${esc(x.message)}</div>`).join('')}${g.length > 10 ? `<div class="muted small">… и ещё ${g.length - 10} за сутки — см. журнал событий</div>` : ''}</details></div>`;
  }).join('')}</div>`;
}
