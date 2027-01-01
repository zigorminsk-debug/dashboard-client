// --- Контроль локальной сети (1.0.309) ---------------------------------------
// #/security/netguard[/<клиент>] — подраздел «Безопасности» (netguard.go):
// включение по организациям, выбор общих папок под контроль (опрос агентом),
// журнал на главном агенте 90–365 дней, отчёт для расследования по запросу
// (поиск, фильтры, сводки, графики) и последние события.
const NG_KIND = {
  'share-access': ['Доступ к папке', '#3aa0ff'],
  'share-deny': ['Отказ в доступе', '#ffb020'],
  'logon-fail': ['Неудачный вход', '#ff8a3d'],
  'lockout': ['Блокировка учётной записи', '#ff4d5e'],
  'log-cleared': ['Очистка журнала', '#c86bff'],
  'device-new': ['Новое устройство', '#2ee8a5'],
  'device-mac': ['Адрес у другого MAC', '#ffd54a'],
  'share-new': ['Новая общая папка', '#7b8ea3'],
  'share-gone': ['Общая папка удалена', '#a07bff'],
};
const NG_ORDER = ['log-cleared', 'lockout', 'logon-fail', 'share-deny', 'device-new', 'device-mac', 'share-gone', 'share-new', 'share-access'];
const ngKind = k => (NG_KIND[k] || [k, '#7b8ea3']);
const ngBadge = (k, n) => `<span class="ng-k" style="--c:${ngKind(k)[1]}">${esc(ngKind(k)[0])}${n != null ? ` <b>${Number(n).toLocaleString('ru-RU')}</b>` : ''}</span>`;
const ngSize = b => b >= 1 << 30 ? (b / (1 << 30)).toFixed(1) + ' ГБ' : b >= 1 << 20 ? (b / (1 << 20)).toFixed(1) + ' МБ' : Math.max(1, Math.round((b || 0) / 1024)) + ' КБ';
const ngYMD = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
const ngSev = s => s === 'critical' ? 'var(--err)' : s === 'warning' ? 'var(--warn)' : 'var(--muted)';

views.netguard = {
  client: '', d: null, at: 0, sel: null, q: null,
  async mount(arg) {
    if (arg !== undefined) this.client = arg || '';
    this.sel = null;
    if (!this.q) { const t = new Date(), f = new Date(t.getTime() - 30 * 864e5); this.q = { from: ngYMD(f), to: ngYMD(t), q: '', kind: '', user: '', ip: '', share: '', host: '' }; }
    setView(`<div class="toolbar"><h1>⌖ Контроль локальной сети</h1><span class="grow"></span>
      <select id="ng-client" title="Организация"><option value="">Все организации</option></select>
      <button class="btn primary" id="ng-rep" title="Интерактивный отчёт в новой вкладке по последним данным главного агента: сводки, графики, поиск и фильтры, печать в PDF">📊 Отчёт для расследования</button>
      <a class="btn" href="#/security">🛡 Безопасность</a><a class="btn" href="#/guide/netguard">? Как это работает</a></div>
      <p class="small muted" style="margin-top:0">Новые устройства в сети, попытки доступа к общим папкам без прав, подбор паролей изнутри сети, блокировки учётных записей и очистка журнала. Журнал хранится на главном агенте организации (90–365 дней) и доставляется в программу по запросу. Цепочка: чужое устройство или заражённый компьютер → подбор пароля → доступ к папкам → кража или шифрование данных.</p>
      <div id="ng-body" class="muted small">Загрузка…</div>`);
    $('#ng-client').onchange = e => { location.hash = '#/security/netguard' + (e.target.value ? '/' + encodeURIComponent(e.target.value) : ''); };
    $('#ng-rep').onclick = () => {
      if (!this.client) { toast('Выберите организацию', 'err'); return; }
      window.open('/api/security/netguard?client=' + encodeURIComponent(this.client), '_blank', 'noopener');
    };
    await this.load(true);
  },
  async load(full) {
    let d;
    try { d = await api('GET', 'security/netguard.json' + (this.client ? '?client=' + encodeURIComponent(this.client) : '')); }
    catch (e) { if ($('#ng-body')) $('#ng-body').textContent = e.message; return; }
    const prev = this.d;
    this.d = d; this.at = Date.now();
    const sel = $('#ng-client');
    if (sel && sel.options.length <= 1) {
      const on = new Set((d.clients || []).filter(c => c.on).map(c => c.id));
      sel.innerHTML = '<option value="">Все организации</option>' + (d.all || []).map(c => `<option value="${esc(c.id)}" ${c.id === this.client ? 'selected' : ''}>${on.has(c.id) ? '● ' : ''}${esc(c.name)}</option>`).join('');
    }
    if (full || !prev || !$('#ng-cfg')) { this.draw(); return; }
    this.drawLive();
  },
  // каждые 3 с из app.js: перечитать только пока ждём агента, иначе раз в 30 с
  async refresh() {
    const dt = this.d && this.d.detail;
    const waiting = dt && (dt.scanPending || dt.queryPending);
    if (Date.now() - this.at < (waiting ? 5000 : 30000)) return;
    await this.load(false);
  },
  draw() {
    const el = $('#ng-body'); if (!el || !this.d) return;
    el.classList.remove('muted', 'small');
    if (!this.d.detail) { el.innerHTML = this.overview(); return; }
    const dt = this.d.detail, c = dt.client;
    el.innerHTML = `<div id="ng-kpi" class="vu-kpis"></div>
      <div id="ng-warn"></div>
      <div class="ng-grid">
        <div class="card section" id="ng-cfg">${this.cfgHTML(dt)}</div>
        <div class="card section" id="ng-shares"></div>
      </div>
      <div class="card section" id="ng-query"></div>
      <div class="card section"><div class="row"><h2 style="margin:0">Последние события</h2><span class="small muted">(в Zentrix CSL — последние 300; весь журнал — на главном агенте)</span><span class="grow"></span><input id="ng-rfind" placeholder="Поиск в последних" style="max-width:240px"></div><div id="ng-recent"></div></div>`;
    this.bindCfg(c);
    $('#ng-rfind').oninput = () => this.drawRecent();
    this.sigS = this.sigQ = this.sigR = '';
    this.drawLive();
  },
  drawLive() {
    const dt = this.d && this.d.detail; if (!dt) { const el = $('#ng-body'); if (el) el.innerHTML = this.overview(); return; }
    const c = dt.client;
    const k = (v, t, col) => `<div class="vu-kpi" style="--c:${col}"><b>${esc(String(v))}</b><span>${esc(t)}</span></div>`;
    const m = c.month || {}, w = c.week || {};
    const wk = Object.values(w).reduce((s, n) => s + n, 0);
    const st = c.store;
    $('#ng-kpi').innerHTML = k(c.on ? 'включён' : 'выключен', c.on && tset(c.since) ? 'контроль с ' + new Date(c.since).toLocaleDateString('ru-RU') : 'контроль сети', c.on ? 'var(--ok)' : 'var(--muted)') +
      k(wk, 'событий за 7 дней', 'var(--accent)') + k(m['share-deny'] || 0, 'отказов в доступе за 30 дней', '#ffb020') +
      k((m['logon-fail'] || 0) + (m['lockout'] || 0), 'неудачных входов и блокировок за 30 дней', '#ff4d5e') + k(m['device-new'] || 0, 'новых устройств за 30 дней', '#2ee8a5') +
      k(c.watched, 'общих папок под контролем', '#3aa0ff') + k(st ? st.days + ' дн.' : '—', st ? 'журнал на ' + (c.storeHost || 'главном агенте') + ' · ' + ngSize(st.size) + (st.oldest ? ', с ' + st.oldest.split('-').reverse().join('.') : '') : 'журнал ещё не заведён', '#a07bff');
    const warn = [];
    if (c.on && c.storeWhy) warn.push(c.storeWhy);
    if (c.lost) warn.push(`потеряно событий: ${c.lost} — главный агент долго не принимал журнал, очередь Zentrix CSL переполнилась`);
    if (c.pending > 0 && c.on) warn.push(`ждут записи на главном агенте: ${c.pending}`);
    $('#ng-warn').innerHTML = warn.length ? `<div class="ng-warn">${warn.map(x => '⚠ ' + esc(x)).join('<br>')}</div>` : '';
    // перерисовываем только изменившееся: отметки папок, быстрый поиск в
    // таблице и раскрытые списки не сбрасываются каждые 30 с
    const sigS = JSON.stringify([dt.agents, dt.scan && dt.scan.at, dt.scanPending, dt.scanErr, this.sel]);
    if (sigS !== this.sigS || !$('#ng-shares').innerHTML) { this.sigS = sigS; this.drawShares(); }
    const sigQ = JSON.stringify([dt.queryPending, dt.queryErr, dt.dataAt, this.q]);
    if (sigQ !== this.sigQ || !$('#ng-qres')) { this.sigQ = sigQ; this.drawQuery(); }
    const sigR = JSON.stringify((dt.recent || []).slice(0, 1).concat([(dt.recent || []).length]));
    if (sigR !== this.sigR || !$('#ng-recent').innerHTML) { this.sigR = sigR; this.drawRecent(); }
  },
  overview() {
    const list = this.d.clients || [];
    const rows = list.map(c => {
      const st = c.store, w = c.week || {};
      const badges = NG_ORDER.filter(k => w[k]).map(k => ngBadge(k, w[k])).join(' ') || '<span class="muted">событий нет</span>';
      return `<tr><td><a href="#/security/netguard/${esc(c.id)}"><b>${esc(c.name)}</b></a>${c.alerts ? ` <span class="badge high">${c.alerts} тревог</span>` : ''}</td>
        <td>${c.on ? '<span style="color:var(--ok)">● включён</span>' : '<span class="muted">выключен</span>'}<div class="small muted">хранение ${c.keep} дн.</div></td>
        <td>${c.storeHost ? esc(c.storeHost) : '—'}${c.storeOk ? '' : `<div class="small" style="color:var(--warn)">${esc(c.storeWhy || '')}</div>`}${st ? `<div class="small muted">${st.days} дн. · ${ngSize(st.size)}</div>` : ''}</td>
        <td>${c.watched}</td><td>${badges}</td></tr>`;
    }).join('');
    return `<div class="card section"><h2 style="margin-top:0">Организации с контролем сети</h2>${list.length ? `<table class="vu-tbl"><thead><tr><th>Организация</th><th>Контроль</th><th>Журнал (главный агент)</th><th>Папок</th><th>События за 7 дней</th></tr></thead><tbody>${rows}</tbody></table>` : '<div class="muted">Контроль сети ещё не включён ни у одной организации. Выберите организацию вверху — настройка и выбор общих папок откроются там.</div>'}</div>`;
  },
  cfgHTML(dt) {
    const c = dt.client, mains = (dt.agents || []).filter(a => a.main);
    const keeps = [90, 180, 270, 365];
    if (!keeps.includes(c.keep)) keeps.push(c.keep);
    return `<h2 style="margin-top:0">Настройка — ${esc(c.name)}</h2>
      <label class="ng-chk"><input type="checkbox" id="ng-on" ${c.on ? 'checked' : ''}> <b>Контролировать локальную сеть этой организации</b></label>
      <div class="row" style="gap:8px;flex-wrap:wrap;margin:8px 0">
        <label class="small">Хранить журнал <select id="ng-keep">${keeps.sort((a, b) => a - b).map(d => `<option value="${d}" ${d === c.keep ? 'selected' : ''}>${d === 365 ? '1 год' : d + ' дней'}</option>`).join('')}</select></label>
        <label class="small">Главный агент (журнал) <select id="ng-store"><option value="">${mains.length ? 'автоматически' : 'нет главного агента'}</option>${mains.map(a => `<option value="${esc(a.id)}" ${a.id === c.storeSet ? 'selected' : ''}>${esc(a.host)}${a.light ? ' (лёгкая)' : ''}${a.online ? '' : ' — нет связи'}</option>`).join('')}</select></label>
      </div>
      <label class="ng-chk small"><input type="checkbox" id="ng-audit" ${c.audit ? 'checked' : ''}> Агенты сами включают аудит Windows (неудачные входы; для выбранных папок — доступ и отказы). Снимите, если аудит задаёт групповая политика домена. Лёгкая версия агента аудит не меняет.</label>
      <div class="row" style="margin-top:10px"><button class="btn primary" id="ng-save">💾 Сохранить</button><span class="small muted" id="ng-dirty"></span></div>
      <p class="small muted" style="margin-bottom:0">Выключение, уменьшение срока, снятие папок и отказ от аудита ослабляют защиту — нужен код Google Authenticator и разрешение телефона (если включены).</p>`;
  },
  bindCfg(c) {
    const mark = () => { const e = $('#ng-dirty'); if (e) e.textContent = 'есть несохранённые изменения'; };
    ['#ng-on', '#ng-keep', '#ng-store', '#ng-audit'].forEach(s => { const e = $(s); if (e) e.onchange = mark; });
    $('#ng-save').onclick = () => this.save();
  },
  watchedNow() {
    if (this.sel) return this.sel;
    const m = {};
    ((this.d.detail || {}).agents || []).forEach(a => { if ((a.watched || []).length) m[a.id] = a.watched.slice(); });
    this.sel = m;
    return m;
  },
  async save() {
    const c = this.d.detail.client;
    const body = { client: c.id, on: $('#ng-on').checked, keep: +$('#ng-keep').value || 90, audit: $('#ng-audit').checked, store: $('#ng-store').value, shares: this.watchedNow() };
    try {
      await act(() => api('POST', 'security/netguard/cfg', body), 'Настройка контроля сети сохранена — агенты получат её со следующим отчётом');
      this.sel = null;
      const sel = $('#ng-client'); if (sel) sel.innerHTML = '';
      await this.load(true);
    } catch (e) { }
  },
  drawShares() {
    const el = $('#ng-shares'), dt = this.d.detail; if (!el) return;
    const sel = this.watchedNow(), agents = dt.agents || [], byId = {};
    agents.forEach(a => { byId[a.id] = a; });
    // папки по компьютерам: свои (из отчётов агентов) + найденные опросом
    const groups = new Map();
    const add = (key, host, agentId, s) => {
      if (!groups.has(key)) groups.set(key, { host, agentId, shares: new Map() });
      const g = groups.get(key), k = s.name.toLowerCase();
      if (!g.shares.has(k)) g.shares.set(k, s);
    };
    agents.forEach(a => (a.shares || []).forEach(s => add('a:' + a.id, a.host, a.id, s)));
    const scan = dt.scan;
    if (scan) (scan.shares || []).forEach(s => { if (s.agent && byId[s.agent]) add('a:' + s.agent, byId[s.agent].host, s.agent, s); else add('h:' + (s.ip || s.host), s.host, '', s); });
    Object.keys(sel).forEach(id => (sel[id] || []).forEach(n => { if (byId[id]) add('a:' + id, byId[id].host, id, { name: n }); }));
    const rows = [...groups.values()].sort((x, y) => (y.agentId ? 1 : 0) - (x.agentId ? 1 : 0) || x.host.localeCompare(y.host, 'ru'));
    const agentNote = a => {
      if (!a) return '<span class="small" style="color:var(--warn)">нет агента — доступ к папкам этого компьютера контролировать нельзя: установите агента (полная версия)</span>';
      const p = [];
      if (!a.online) p.push('<span style="color:var(--warn)">нет связи</span>');
      if (a.light) p.push('<span style="color:var(--warn)">лёгкая версия — журнал не читает</span>');
      else if (!a.collect) p.push('<span style="color:var(--warn)">агент старше 1.0.309 — обновите</span>');
      if (a.auditOk === false) p.push('<span style="color:var(--err)" title="' + esc(Object.entries(a.audit || {}).map(([k, v]) => k + ': ' + v).join('\n')) + '">аудит Windows выключен — событий не будет</span>');
      else if (a.auditOk) p.push('<span style="color:var(--ok)">аудит включён</span>');
      if (tset(a.readAt)) p.push('журнал прочитан ' + esc(fmtTime(a.readAt)));
      if (a.err) p.push('<span style="color:var(--warn)">' + esc(a.err) + '</span>');
      if (a.dropped) p.push('<span style="color:var(--err)">потеряно на агенте: ' + a.dropped + '</span>');
      return '<span class="small muted">' + p.join(' · ') + '</span>';
    };
    const can = a => a && a.collect && !a.light;
    const body = rows.length ? rows.map(g => {
      const a = g.agentId ? byId[g.agentId] : null, list = [...g.shares.values()].sort((x, y) => x.name.localeCompare(y.name, 'ru'));
      return `<div class="ng-host"><div><b>${esc(g.host)}</b> ${a && a.main ? '<span class="badge info">главный агент</span>' : ''} ${agentNote(a)}</div>
        <div class="ng-shl">${list.map(s => {
          const on = a && (sel[a.id] || []).some(n => n.toLowerCase() === s.name.toLowerCase());
          return `<label class="ng-sh ${on ? 'on' : ''}" title="${esc([s.path, s.remark].filter(Boolean).join(' — '))}"><input type="checkbox" data-ng-a="${esc(g.agentId)}" data-ng-s="${esc(s.name)}" ${on ? 'checked' : ''} ${can(a) || on ? '' : 'disabled'}> 📁 ${esc(s.name)}${s.path ? ` <span class="muted">${esc(s.path)}</span>` : ''}</label>`;
        }).join('')}</div></div>`;
    }).join('') : `<div class="muted small">Общие папки ещё не известны. Нажмите «Опросить общие папки»${dt.client.on ? '' : ' или включите контроль — агенты пришлют свои папки в течение 5 минут'}.</div>`;
    const sp = dt.scanPending ? '<span class="small muted">⏳ агент опрашивает папки — ответ придёт со следующим отчётом…</span>' : dt.scanErr ? `<span class="small" style="color:var(--warn)">${esc(dt.scanErr)}</span>` : scan ? `<span class="small muted">опрос ${esc(fmtTime(scan.at))}, найдено ${(scan.shares || []).length}</span>` : '';
    el.innerHTML = `<div class="row"><h2 style="margin:0">Общие папки под контролем</h2><span class="grow"></span><button class="btn" id="ng-scan" title="Агент перечислит свои общие папки и папки компьютеров сети с открытым портом 445 (по последнему сканированию сети${dt.smbHosts ? ': ' + dt.smbHosts + ' комп.' : ''}). Только список — к папкам агент не подключается.">🔍 Опросить общие папки</button></div>
      <div style="margin:4px 0 8px">${sp}</div>${body}
      ${scan && (scan.errors || []).length ? `<details class="small"><summary>Не удалось опросить: ${scan.errors.length}</summary><div class="muted">${scan.errors.map(esc).join('<br>')}</div><div class="muted">«Доступ запрещён» — у учётной записи компьютера с агентом нет прав на список папок (рабочая группа без домена). Установите агента на тот компьютер — он пришлёт свои папки сам.</div></details>` : ''}
      <p class="small muted" style="margin-bottom:0">Отмеченные папки — после «💾 Сохранить» в блоке «Настройка». Служебные (C$, ADMIN$, IPC$) и принтеры не показываются.</p>`;
    $('#ng-scan').onclick = async () => {
      try { const r = await act(() => api('POST', 'security/netguard/scan', { client: dt.client.id })); toast(`Опрос поручен агенту ${r.agent}: компьютеров сети с портом 445 — ${r.hosts}`, 'ok'); this.at = 0; await this.load(false); } catch (e) { }
    };
    $$('#ng-shares [data-ng-s]').forEach(cb => cb.onchange = () => {
      const id = cb.dataset.ngA, n = cb.dataset.ngS, m = this.watchedNow();
      const l = (m[id] || []).filter(x => x.toLowerCase() !== n.toLowerCase());
      if (cb.checked) l.push(n);
      if (l.length) m[id] = l; else delete m[id];
      cb.closest('.ng-sh').classList.toggle('on', cb.checked);
      const e = $('#ng-dirty'); if (e) e.textContent = 'есть несохранённые изменения';
    });
  },
  drawQuery() {
    const el = $('#ng-query'), dt = this.d.detail; if (!el) return;
    const q = this.q, data = dt.data;
    if (!$('#ng-qform')) {
      el.innerHTML = `<div class="row"><h2 style="margin:0">Отчёт для расследования</h2><span class="small muted">журнал главного агента — за любой период хранения</span></div>
        <form id="ng-qform" class="ng-qf">
          <label>С <input type="date" id="ng-from" value="${esc(q.from)}"></label><label>по <input type="date" id="ng-to" value="${esc(q.to)}"></label>
          <input id="ng-q" placeholder="Поиск: учётная запись, адрес, папка, файл, MAC…" value="${esc(q.q)}" style="flex:1;min-width:220px">
          <select id="ng-kind"><option value="">Все события</option>${NG_ORDER.map(k => `<option value="${k}" ${q.kind === k ? 'selected' : ''}>${esc(ngKind(k)[0])}</option>`).join('')}</select>
          <button class="btn primary" type="submit">Сформировать</button>
        </form><div id="ng-qflt" class="small"></div><div id="ng-qres"></div>`;
      $('#ng-qform').onsubmit = e => { e.preventDefault(); this.q.from = $('#ng-from').value; this.q.to = $('#ng-to').value; this.q.q = $('#ng-q').value.trim(); this.q.kind = $('#ng-kind').value; this.run(); };
    }
    const f = [['user', 'учётная запись'], ['ip', 'адрес'], ['share', 'папка'], ['host', 'компьютер']].filter(([k]) => q[k]);
    $('#ng-qflt').innerHTML = f.length ? 'Фильтры: ' + f.map(([k, t]) => `<span class="ng-f">${t}: <b>${esc(q[k])}</b> <a href="#" data-ng-unf="${k}">✕</a></span>`).join(' ') : '';
    $$('#ng-qflt [data-ng-unf]').forEach(a => a.onclick = e => { e.preventDefault(); this.q[a.dataset.ngUnf] = ''; this.run(); });
    const res = $('#ng-qres');
    if (dt.queryPending) { res.innerHTML = `<div class="muted small" style="margin:10px 0">⏳ Запрос отправлен главному агенту ${esc(dt.client.storeHost || '')} ${tset(dt.queryAt) ? esc(fmtTime(dt.queryAt)) : ''} — ответ придёт со следующим его отчётом.</div>` + (data ? this.result(data, dt.dataAt, true) : ''); return; }
    if (dt.queryErr) { res.innerHTML = `<div class="small" style="color:var(--warn);margin:10px 0">${esc(dt.queryErr)}</div>` + (data ? this.result(data, dt.dataAt) : ''); this.bindResult(); return; }
    res.innerHTML = data ? this.result(data, dt.dataAt) : '<div class="muted small" style="margin:10px 0">Отчёт ещё не формировался. Укажите период и условия и нажмите «Сформировать».</div>';
    this.bindResult();
  },
  async run() {
    const c = this.d.detail.client, q = this.q;
    try { await act(() => api('POST', 'security/netguard/query', Object.assign({ client: c.id }, q))); this.at = 0; await this.load(false); } catch (e) { }
  },
  result(d, at, stale) {
    const kinds = NG_ORDER.filter(k => (d.kinds || {})[k]);
    const days = Object.keys(d.byDay || {}).sort();
    const max = Math.max(1, ...days.map(x => Object.values(d.byDay[x]).reduce((s, n) => s + n, 0)));
    const bars = days.map(x => {
      let y = 0;
      const seg = NG_ORDER.filter(k => d.byDay[x][k]).map(k => { const h = d.byDay[x][k] / max * 100; const s = `<i style="height:${h}%;background:${ngKind(k)[1]}"></i>`; y += h; return s; }).join('');
      return `<div class="ng-bar" title="${esc(x.split('-').reverse().join('.'))}: ${Object.entries(d.byDay[x]).map(([k, n]) => ngKind(k)[0] + ' ' + n).join(', ')}">${seg}</div>`;
    }).join('');
    const hmax = Math.max(1, ...(d.byHour || []));
    const hours = (d.byHour || []).map((n, h) => `<div class="ng-hr" title="${h}:00–${h}:59 — ${n}"><i style="height:${n / hmax * 100}%;${h < 8 || h >= 20 ? 'background:#c86bff' : ''}"></i><span>${h % 3 === 0 ? h : ''}</span></div>`).join('');
    const top = (t, list, key) => `<div class="ng-top"><h4>${t}</h4>${(list || []).slice(0, 8).map(x => `<a href="#" data-ng-f="${key}" data-ng-v="${esc(x.key)}" title="${esc(Object.entries(x.k || {}).map(([k, n]) => ngKind(k)[0] + ': ' + n).join('\n'))}"><span>${esc(x.key)}</span><b>${x.n.toLocaleString('ru-RU')}</b></a>`).join('') || '<div class="muted small">—</div>'}</div>`;
    return `<div class="small muted" style="margin:8px 0">${stale ? 'Предыдущий отчёт: ' : ''}${esc(new Date(d.from).toLocaleDateString('ru-RU'))} — ${esc(new Date(d.to).toLocaleDateString('ru-RU'))} · событий <b>${d.total.toLocaleString('ru-RU')}</b> (записей ${d.rows.toLocaleString('ru-RU')}${d.trunc ? ', в таблице — последние ' + d.items.length : ''}) · получен ${esc(fmtTime(at))}${d.err ? ` · <span style="color:var(--warn)">${esc(d.err)}</span>` : ''}</div>
      <div class="ng-kinds">${kinds.map(k => `<a href="#" data-ng-kind="${k}">${ngBadge(k, d.kinds[k])}</a>`).join(' ') || '<span class="muted small">Событий за период нет</span>'}</div>
      ${days.length ? `<div class="ng-charts"><div><h4>По дням</h4><div class="ng-bars">${bars}</div></div><div><h4>По часам суток <span class="muted small">(фиолетовое — ночь)</span></h4><div class="ng-hours">${hours}</div></div></div>` : ''}
      <div class="ng-tops">${top('Учётные записи', d.users, 'user')}${top('Откуда (адрес)', d.ips, 'ip')}${top('Общие папки', d.shares, 'share')}${top('Компьютеры', d.hosts, 'host')}</div>
      <div class="row" style="margin-top:8px"><input id="ng-tfind" placeholder="Быстрый поиск в таблице" style="max-width:280px"><span class="grow"></span><span class="small muted" id="ng-tcount"></span></div>
      <div id="ng-table">${this.table(d.items || [])}</div>`;
  },
  table(items, q) {
    q = (q || '').toLowerCase();
    const list = q ? items.filter(e => [ngKind(e.k)[0], e.host, e.user, e.ip, e.ws, e.share, e.path, e.mac, e.text].join(' ').toLowerCase().includes(q)) : items;
    const c = $('#ng-tcount'); if (c) c.textContent = q ? `найдено ${list.length} из ${items.length}` : '';
    if (!list.length) return '<div class="muted small">Нет записей</div>';
    return `<table class="vu-tbl ng-tbl"><thead><tr><th>Когда</th><th>Событие</th><th>Компьютер</th><th>Кто</th><th>Откуда</th><th>Папка / файл</th><th>Подробности</th></tr></thead><tbody>${list.slice(0, 1000).map(e => `<tr>
      <td class="nowrap">${esc(fmtTime(e.t))}${tset(e.last) && e.last !== e.t ? `<div class="small muted">до ${esc(new Date(e.last).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' }))}</div>` : ''}</td>
      <td>${ngBadge(e.k, e.n > 1 ? e.n : null)}</td><td>${esc(e.host || '—')}</td><td>${esc(e.user || '—')}</td>
      <td>${esc(e.ip || '')}${e.ws ? `<div class="small muted">${esc(e.ws)}</div>` : ''}${e.mac ? `<div class="small muted mono">${esc(e.mac)}</div>` : ''}</td>
      <td>${e.share ? '📁 ' + esc(e.share) : ''}${e.path ? `<div class="small mono" style="word-break:break-all">${esc(e.path)}</div>` : ''}</td>
      <td class="small" style="color:${ngSev(e.sev)}">${esc(e.text || '')}</td></tr>`).join('')}</tbody></table>${list.length > 1000 ? '<div class="small muted">Показаны первые 1000 — уточните поиск или откройте отчёт в новой вкладке</div>' : ''}`;
  },
  bindResult() {
    const d = this.d.detail.data; if (!d) return;
    $$('#ng-qres [data-ng-kind]').forEach(a => a.onclick = e => { e.preventDefault(); this.q.kind = this.q.kind === a.dataset.ngKind ? '' : a.dataset.ngKind; const s = $('#ng-kind'); if (s) s.value = this.q.kind; this.run(); });
    $$('#ng-qres [data-ng-f]').forEach(a => a.onclick = e => { e.preventDefault(); this.q[a.dataset.ngF] = a.dataset.ngV; this.run(); });
    const f = $('#ng-tfind'); if (f) f.oninput = () => { $('#ng-table').innerHTML = this.table(d.items || [], f.value); };
  },
  drawRecent() {
    const el = $('#ng-recent'), dt = this.d.detail; if (!el) return;
    const q = ($('#ng-rfind')?.value || '').toLowerCase();
    const items = (dt.recent || []).filter(e => !q || [ngKind(e.k)[0], e.host, e.user, e.ip, e.ws, e.share, e.path, e.mac, e.text].join(' ').toLowerCase().includes(q));
    el.innerHTML = items.length ? `<table class="vu-tbl ng-tbl"><thead><tr><th>Когда</th><th>Событие</th><th>Компьютер</th><th>Кто</th><th>Откуда</th><th>Папка / файл</th><th>Подробности</th></tr></thead><tbody>${items.slice(0, 100).map(e => `<tr>
      <td class="nowrap">${esc(fmtTime(e.t))}</td><td>${ngBadge(e.k, e.n > 1 ? e.n : null)}</td><td>${esc(e.host || '—')}</td><td>${esc(e.user || '—')}</td>
      <td>${esc(e.ip || '')}${e.ws ? ` <span class="small muted">${esc(e.ws)}</span>` : ''}</td><td>${e.share ? '📁 ' + esc(e.share) : ''}${e.path ? ` <span class="small mono">${esc(e.path)}</span>` : ''}</td>
      <td class="small" style="color:${ngSev(e.sev)}">${esc(e.text || '')}</td></tr>`).join('')}</tbody></table>${items.length > 100 ? `<div class="small muted">… ещё ${items.length - 100} — весь журнал в «Отчёте для расследования»</div>` : ''}` : '<div class="muted small">Событий пока нет</div>';
  },
};
