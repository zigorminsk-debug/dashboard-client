'use strict';
/* Zentrix CSL: moving hosts between computers (export / import / CSV) and the
   "server + administrator workstations" mode. Loaded after app.js. */

// ---------------------------------------------------------------- mode of this window
// S.local.mode: "server" — monitoring runs here; "client" — Zentrix CSL in
// workstation mode (API goes to the server); "remote" — a browser opened the
// server directly.
const isClientMode = () => S.local?.mode === 'client';
const isBrowserRemote = () => S.local?.mode === 'remote';
const remoteRole = () => isClientMode() ? (S.local.state?.role || '') : isBrowserRemote() ? S.local.role : '';
const canEditServer = () => remoteRole() !== 'view';
const ROLE_NAMES = { full: 'полный доступ', view: 'только просмотр' };
// keys of the settings that belong to this computer in workstation mode
const LOCAL_KEYS = ['soundEnabled', 'soundRepeatMin', 'soundOnWarning', 'soundOnRecovery', 'notifyWarnings', 'notifyRecovery', 'noNotifyCritical', 'quietEnabled', 'quietFrom', 'quietTo', 'autoStart', 'openInAppWindow', 'autoUpdate', 'updateHours'];
const LOCAL_SECTIONS = ['Уведомления и звук', 'Тихие часы', 'Программа'];

async function loadLocal() {
  try { S.local = await api('GET', 'local/info'); } catch (e) { S.local = S.local || null; }
  renderRemoteBadge();
}

function renderRemoteBadge() {
  let b = $('#srv-badge');
  if (!b) {
    b = document.createElement('div'); b.id = 'srv-badge'; b.className = 'pill'; b.style.cursor = 'pointer';
    b.onclick = () => { location.hash = '#/settings'; setTimeout(() => $('#rm-card')?.scrollIntoView({ behavior: 'smooth' }), 300); };
    const foot = $('.side-foot'); foot.insertBefore(b, foot.firstChild);
  }
  const L = S.local;
  b.classList.remove('ok', 'err');
  if (!L) { b.style.display = 'none'; return; }
  b.style.display = '';
  if (L.mode === 'client') {
    const st = L.state || {};
    b.textContent = (st.connected ? '🖧 ' : '⚠ ') + 'Сервер: ' + (st.serverName || L.server);
    b.classList.add(st.connected ? 'ok' : 'err');
    b.title = st.connected ? `Рабочее место «${st.user}» (${ROLE_NAMES[st.role] || st.role}). Данные и проверки — на сервере ${L.server}` : 'Нет связи с сервером ' + L.server + (st.error ? ': ' + st.error : '');
  } else if (L.mode === 'remote') {
    b.innerHTML = `🖧 ${esc(L.serverName)} · ${esc(L.user)} <a href="/logout" title="Выйти" style="margin-left:4px">⏏</a>`;
    b.classList.add('ok');
    b.title = 'Подключено к серверу Zentrix CSL через браузер, права: ' + (ROLE_NAMES[L.role] || L.role);
  } else if (L.remoteAllow) {
    b.textContent = '🖧 Сервер · мест: ' + L.users;
    b.title = 'Этот компьютер — сервер мониторинга, к нему могут подключаться рабочие места администраторов';
  } else b.style.display = 'none';
}

// workstation: actions on this computer itself are not sent to the server
const LOCAL_EP = { quit: 'local/quit', opendata: 'local/opendata', 'test/sound': 'local/test/sound', 'test/notify': 'local/test/sound', 'update/check': 'local/update/check', 'update/install': 'local/update/install' };
const apiOrig = api;
// eslint-disable-next-line no-func-assign
// Все аргументы передаются дальше: до 1.0.276 обёртка теряла totpRetry и
// approveId, и после «Разрешить» на телефоне панель повторяла запрос БЕЗ
// X-NM-Approve — сервер считал его новым и снова просил подтверждение (по
// кругу), а после кода Google Authenticator — снова спрашивала код.
api = function (method, url, body, timeoutMs, totpRetry, approveId) {
  if (isClientMode() && LOCAL_EP[url]) url = LOCAL_EP[url];
  return apiOrig(method, url, body, timeoutMs, totpRetry, approveId);
};
setInterval(() => { if (isClientMode() || !S.local) loadLocal(); }, 10000);

// ---------------------------------------------------------------- file helpers
async function download(url, body, fallbackName, approveId) {
  const opt = { method: body ? 'POST' : 'GET', headers: { 'X-ZentrixCSL': '1' } };
  if (approveId) opt.headers['X-NM-Approve'] = approveId;
  if (body) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const r = await fetch('/api/' + url, opt);
  if (!r.ok) {
    let d = null; try { d = await r.json(); } catch (e) { }
    if (d && d.totp && !approveId) {
      const code = await totpPrompt('Опасная операция: введите 6-значный код Google Authenticator');
      if (code == null) throw new Error('Операция отменена: нужен код Google Authenticator');
      await api('POST', 'security/totp', { code });
      return download(url, body, fallbackName, approveId);
    }
    if (d && d.approve && r.status === 401 && !approveId) {
      await phoneApprove(d.approve, d.what); // подтверждение на телефоне (app.js)
      return download(url, body, fallbackName, d.approve);
    }
    throw new Error((d && d.error) || 'HTTP ' + r.status);
  }
  const blob = await r.blob();
  const m = /filename="([^"]+)"/.exec(r.headers.get('Content-Disposition') || '');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = m ? m[1] : fallbackName;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  return a.download;
}
function fileB64(f) {
  return new Promise((ok, fail) => {
    const rd = new FileReader();
    rd.onload = () => ok(String(rd.result).replace(/^data:[^,]*,/, ''));
    rd.onerror = () => fail(new Error('не удалось прочитать файл'));
    rd.readAsDataURL(f);
  });
}
function pickFile(accept) {
  return new Promise(ok => {
    const i = document.createElement('input'); i.type = 'file'; i.accept = accept;
    i.onchange = () => ok(i.files[0] || null); i.click();
  });
}
const plural = (n, a, b, c) => { const m = n % 10, h = n % 100; return n + ' ' + (m === 1 && h !== 11 ? a : m >= 2 && m <= 4 && (h < 10 || h >= 20) ? b : c); };

// ---------------------------------------------------------------- transfer (block «Данные»)
function transferBlock() {
  const el = $('#tr-block'); if (!el) return;
  if (!canEditServer()) { el.innerHTML = '<p class="small muted">Выгрузка и загрузка хостов доступны рабочим местам с полными правами.</p>'; return; }
  el.innerHTML = `<div class="tr-grid">
    <div class="tr-box"><h3>Перенос на другой компьютер</h3>
      <p class="small muted">Клиенты, узлы с паролями, ключи агентов и сертификат сервера — в одном файле. На новом компьютере: «Загрузить из файла», и агенты сами переключатся на него (если у нового ПК тот же адрес или вы обновите адрес у агентов).</p>
      <div class="row"><button class="btn primary" id="tr-exp">⬇ Выгрузить хосты…</button><button class="btn" id="tr-imp">⬆ Загрузить из файла…</button></div></div>
    <div class="tr-box"><h3>Таблица (Excel)</h3>
      <p class="small muted">Список узлов в CSV: открывается в Excel, можно дописать узлы строками и загрузить обратно. Клиенты и узлы сопоставляются по названию.</p>
      <div class="row"><button class="btn" id="tr-csv">⬇ Скачать CSV</button><button class="btn" id="tr-csv-imp">⬆ Загрузить CSV…</button></div></div>
  </div>`;
  $('#tr-exp').onclick = exportDialog;
  $('#tr-imp').onclick = async () => { const f = await pickFile('.nmexport,.json,.nmbak'); if (f) importDialog(f); };
  $('#tr-csv').onclick = csvExportDialog;
  $('#tr-csv-imp').onclick = async () => { const f = await pickFile('.csv,.txt,.tsv'); if (f) csvImportDialog(f); };
}

function exportDialog() {
  const clients = (S.st?.clients || []).slice().sort((a, b) => a.name.localeCompare(b.name, 'ru'));
  $('.modal-box').classList.add('wide');
  modal(`<h2>Выгрузка хостов</h2>
    <div class="tr-list" id="ex-list">
      <label class="chk tr-all"><input type="checkbox" id="ex-all" checked> <b>Все клиенты</b> <span class="muted">(${plural(clients.length, 'клиент', 'клиента', 'клиентов')}, ${plural(clients.reduce((n, c) => n + (c.hosts || []).length, 0), 'узел', 'узла', 'узлов')})</span></label>
      ${clients.map(c => `<label class="chk"><input type="checkbox" data-ex="${esc(c.id)}" checked> ${esc(c.name)} <span class="muted">· ${(c.hosts || []).length}</span></label>`).join('') || '<p class="muted">Клиентов нет</p>'}
    </div>
    <div class="tr-opts">
      <label class="chk"><input type="checkbox" id="ex-sec" checked><span>Пароли узлов и заметки клиентов</span></label>
      <label class="chk"><input type="checkbox" id="ex-srv" checked><span>Ключи агентов и сертификат сервера <span class="muted small">— для переноса сервера: агентов не нужно перенастраивать</span></span></label>
      <label class="chk"><input type="checkbox" id="ex-set"><span>Настройки программы <span class="muted small">— Telegram, звук, пороги, агенты</span></span></label>
    </div>
    <label class="f" style="margin-top:10px"><span>Пароль файла (рекомендуется). С паролем файл зашифрован (.nmexport, AES-256); без пароля — обычный JSON, пароли в нём видны</span>
      <input type="password" id="ex-pw" autocomplete="new-password" placeholder="не шифровать"></label>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" id="ex-no">Отмена</button><button class="btn primary" id="ex-ok">⬇ Выгрузить</button></div>`);
  const boxes = $$('[data-ex]');
  $('#ex-all').onchange = e => boxes.forEach(b => b.checked = e.target.checked);
  boxes.forEach(b => b.onchange = () => { $('#ex-all').checked = boxes.every(x => x.checked); });
  $('#ex-no').onclick = closeModal;
  $('#ex-ok').onclick = async () => {
    const sel = boxes.filter(b => b.checked).map(b => b.dataset.ex);
    if (!sel.length) return toast('Выберите хотя бы одного клиента', 'err');
    const pw = $('#ex-pw').value, sec = $('#ex-sec').checked, srv = $('#ex-srv').checked;
    const req = { clients: sel.length === boxes.length ? [] : sel, secrets: sec, server: srv, settings: $('#ex-set').checked, password: pw };
    if (!pw && (sec || srv) && !await confirmBox('Файл без пароля будет содержать пароли узлов и ключи в открытом виде. Продолжить без шифрования?', 'Выгрузить без пароля')) return;
    try {
      const name = await download('transfer/export', req, 'netmonitor-export.json');
      closeModal(); toast('Сохранено: ' + name, 'ok');
    } catch (e) { toast(e.message, 'err'); }
  };
}

async function importDialog(file, password = '') {
  let data;
  try { data = await fileB64(file); } catch (e) { return toast(e.message, 'err'); }
  let pv;
  try { pv = await apiOrig('POST', 'transfer/import', { data, password, preview: true }); }
  catch (e) {
    if (/парол/i.test(e.message)) return askImportPassword(file, password ? 'Неверный пароль' : '');
    return toast(e.message, 'err');
  }
  const cl = pv.clients || [];
  $('.modal-box').classList.add('wide');
  modal(`<h2>Загрузка: ${esc(file.name)}</h2>
    <p class="small muted">${pv.from ? 'Выгружено с компьютера <b>' + esc(pv.from) + '</b>' : 'Файл'}${pv.created && !String(pv.created).startsWith('0001') ? ', ' + esc(fmtTime(pv.created)) : ''}${pv.encrypted ? ' · 🔒 зашифрован' : ''}${pv.hasPasswords ? ' · с паролями' : ' · без паролей'}. В файле ${plural(cl.length, 'клиент', 'клиента', 'клиентов')}, ${plural(pv.hosts, 'узел', 'узла', 'узлов')}; здесь сейчас ${plural(pv.local, 'клиент', 'клиента', 'клиентов')}.</p>
    <div class="tr-list">
      <label class="chk tr-all"><input type="checkbox" id="im-all" checked> <b>Все клиенты из файла</b></label>
      ${cl.map(c => `<label class="chk"><input type="checkbox" data-im="${esc(c.id)}" checked> ${esc(c.name)}
        <span class="small ${c.match ? 'warn-t' : 'ok-t'}">${c.match ? `обновит «${esc(c.match)}»: ${c.update} обновится, ${c.new} новых` : 'новый, ' + plural(c.hosts, 'узел', 'узла', 'узлов')}</span></label>`).join('')}
    </div>
    <div class="grid2" style="margin-top:12px">
      <label class="f"><span>Как загрузить</span><select id="im-mode">
        <option value="merge">Объединить с текущими</option>
        <option value="replace">Заменить всех клиентов</option></select>
        <span class="small muted" id="im-mode-d">Новое добавится, совпадающее (по названию) обновится, ничего не удаляется.</span></label>
      <div class="tr-opts" style="margin-top:0">
        ${pv.hasServer ? `<label class="chk"><input type="checkbox" id="im-srv"><span>Установить ключи агентов и сертификат из файла <span class="muted small">— этот компьютер заменяет старый сервер, агенты подключатся без перенастройки</span></span></label>` : ''}
        ${pv.hasSettings ? `<label class="chk"><input type="checkbox" id="im-set"><span>Загрузить настройки программы <span class="muted small">— кроме настроек этого компьютера: рабочие места, путь к Winbox, резервный сервер</span></span></label>
          ${(pv.settingsChanges || []).length ? `<div class="small warn-t" style="margin:4px 0 0 24px">С настройками изменится:<ul style="margin:2px 0 0 18px;padding:0">${pv.settingsChanges.map(x => `<li>${esc(x)}</li>`).join('')}</ul>Загружайте настройки только из своего файла.</div>` : ''}` : ''}
      </div>
    </div>
    <p class="small muted">Перед загрузкой текущие данные сохраняются в папку данных (data.before-import-*.json).</p>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" id="im-no">Отмена</button><button class="btn primary" id="im-ok">⬆ Загрузить</button></div>`);
  const boxes = $$('[data-im]');
  $('#im-mode').onchange = e => { $('#im-mode-d').textContent = e.target.value === 'replace' ? 'Все клиенты на этом компьютере будут удалены и заменены клиентами из файла.' : 'Новое добавится, совпадающее (по названию) обновится, ничего не удаляется.'; };
  $('#im-all').onchange = e => boxes.forEach(b => b.checked = e.target.checked);
  boxes.forEach(b => b.onchange = () => { $('#im-all').checked = boxes.every(x => x.checked); });
  $('#im-no').onclick = closeModal;
  $('#im-ok').onclick = async () => {
    const sel = boxes.filter(b => b.checked).map(b => b.dataset.im), mode = $('#im-mode').value;
    if (!sel.length) return toast('Выберите клиентов', 'err');
    const req = { data, password, mode, clients: sel.length === boxes.length ? [] : sel, server: !!$('#im-srv')?.checked, settings: !!$('#im-set')?.checked };
    if (mode === 'replace' && !await confirmBox(`Удалить здесь всех клиентов (${pv.local}) и заменить данными из файла?`, 'Заменить')) return;
    try {
      const r = await apiOrig('POST', 'transfer/import', req);
      closeModal();
      const parts = [];
      if (r.added) parts.push('новых клиентов: ' + r.added);
      if (r.updated) parts.push('обновлено клиентов: ' + r.updated);
      if (r.removed) parts.push('удалено: ' + r.removed);
      parts.push('узлов добавлено: ' + (r.hostsAdded || 0) + ', обновлено: ' + (r.hostsUpdated || 0));
      toast('Загружено — ' + parts.join('; '), 'ok');
      poll();
    } catch (e) { toast(e.message, 'err'); }
  };
}
function askImportPassword(file, err) {
  modal(`<h2>Файл защищён паролем</h2>
    <p class="small muted">${esc(file.name)} зашифрован. Введите пароль, указанный при выгрузке.</p>
    ${err ? `<p class="small" style="color:var(--err)">${esc(err)}</p>` : ''}
    <label class="f"><span>Пароль</span><input type="password" id="ip-pw" autofocus></label>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" id="ip-no">Отмена</button><button class="btn primary" id="ip-ok">Открыть</button></div>`);
  const go = () => { const pw = $('#ip-pw').value; if (pw) { closeModal(); importDialog(file, pw); } };
  $('#ip-no').onclick = closeModal; $('#ip-ok').onclick = go;
  $('#ip-pw').onkeydown = e => { if (e.key === 'Enter') go(); };
  setTimeout(() => $('#ip-pw')?.focus(), 50);
}

function csvExportDialog() {
  modal(`<h2>Скачать таблицу узлов</h2>
    <p class="small muted">Файл CSV (разделитель «;», UTF-8) открывается в Excel двойным щелчком. Колонки: Клиент, Узел, Тип, Адрес, Подключение, VPN, VPN IP, Агент, Зависит от, проверки, модель, логин, пароль, примечание.</p>
    <label class="chk"><input type="checkbox" id="cx-pw"><span>Включить пароли узлов <span class="muted small">(в открытом виде)</span></span></label>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" id="cx-no">Отмена</button><button class="btn primary" id="cx-ok">⬇ Скачать</button></div>`);
  $('#cx-no').onclick = closeModal;
  $('#cx-ok').onclick = async () => {
    try { const n = await download('transfer/csv?passwords=' + ($('#cx-pw').checked ? 1 : 0), null, 'netmonitor-hosts.csv'); closeModal(); toast('Сохранено: ' + n, 'ok'); }
    catch (e) { toast(e.message, 'err'); }
  };
}

async function csvImportDialog(file) {
  let data, pv;
  try { data = await fileB64(file); pv = await apiOrig('POST', 'transfer/csv', { data, preview: true }); }
  catch (e) { return toast(e.message, 'err'); }
  const ch = pv.changes || [];
  const ACT = { 'new-client': ['ok-t', 'новый клиент'], add: ['ok-t', 'добавить'], update: ['warn-t', 'обновить'] };
  $('.modal-box').classList.add('wide');
  modal(`<h2>Загрузка таблицы: ${esc(file.name)}</h2>
    <p class="small muted">Новых клиентов: ${pv.newClients || 0}, узлов добавится: ${pv.added || 0}, обновится: ${pv.updated || 0}. Пустые ячейки не стирают существующие значения.</p>
    ${ch.length ? `<div class="tr-list"><table class="tbl"><tr><th>Клиент</th><th>Узел</th><th>Действие</th></tr>
      ${ch.slice(0, 300).map(c => `<tr><td>${esc(c.client)}</td><td>${esc(c.host)}</td><td class="${(ACT[c.action] || [''])[0]}">${(ACT[c.action] || ['', c.action])[1]}</td></tr>`).join('')}</table>
      ${ch.length > 300 ? `<p class="small muted">…и ещё ${ch.length - 300}</p>` : ''}</div>` : '<p>Изменений нет — все узлы из таблицы уже совпадают.</p>'}
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" id="ci-no">Отмена</button>${ch.length ? '<button class="btn primary" id="ci-ok">⬆ Применить</button>' : ''}</div>`);
  $('#ci-no').onclick = closeModal;
  if ($('#ci-ok')) $('#ci-ok').onclick = async () => {
    try { const r = await apiOrig('POST', 'transfer/csv', { data }); closeModal(); toast(`Готово: узлов добавлено ${r.added || 0}, обновлено ${r.updated || 0}, новых клиентов ${r.newClients || 0}`, 'ok'); poll(); }
    catch (e) { toast(e.message, 'err'); }
  };
}

// ---------------------------------------------------------------- server and workstations
const fmtSeen = s => !s ? '<span class="muted">не подключалось</span>' :
  `${(Date.now() - new Date(s.time)) < 30000 ? '<span class="ok-t">● онлайн</span>' : esc(fmtTime(s.time))} <span class="muted small">${esc(s.ip)} · ${s.via === 'browser' ? 'браузер' : 'Zentrix CSL'}</span>`;

async function remoteBlock() {
  const el = $('#rm-block'); if (!el) return;
  const L = S.local || {};
  if (L.mode === 'client') {
    const st = L.state || {};
    el.innerHTML = `<p>Этот компьютер — <b>рабочее место</b>. Мониторинг, агенты, Telegram и проверки выполняет сервер, здесь — панель, всплывающие уведомления и звук.</p>
      <div class="kv"><span>Сервер</span><b class="mono">${esc(L.server)}</b>
        <span>Компьютер</span><b>${esc(st.serverName || '—')}${st.serverVersion ? ' · Zentrix CSL ' + esc(st.serverVersion) : ''}</b>
        <span>Связь</span><b class="${st.connected ? 'ok-t' : 'bad-t'}">${st.connected ? '● подключено' : '● нет связи' + (st.error ? ' — ' + esc(st.error) : '')}</b>
        <span>Рабочее место</span><b>${esc(st.user || '—')} · ${esc(ROLE_NAMES[st.role] || st.role || '—')}</b></div>
      <div class="row" style="margin-top:12px"><button class="btn" id="rm-change">Сменить сервер…</button><button class="btn danger" id="rm-off">Сделать этот компьютер сервером</button></div>
      <p class="small muted">Звук, тихие часы, автозапуск и обновления ниже настраиваются для этого компьютера. Остальные разделы — настройки сервера${canEditServer() ? '' : ' (доступны только с полными правами)'}.</p>`;
    $('#rm-change').onclick = connectDialog;
    $('#rm-off').onclick = async () => {
      if (!await confirmBox('Отключиться от сервера и вести мониторинг на этом компьютере? Здесь будут показаны клиенты, которые были на этом компьютере до подключения. Чтобы взять клиентов сервера — выгрузите их там и загрузите здесь.', 'Отключиться')) return;
      try { await apiOrig('POST', 'local/disconnect'); restartWait('Перезапуск в режиме сервера…'); } catch (e) { toast(e.message, 'err'); }
    };
    return;
  }
  if (L.mode === 'remote') {
    el.innerHTML = `<p>Вы подключены к серверу <b>${esc(L.serverName)}</b> через браузер как «${esc(L.user)}» (${esc(ROLE_NAMES[L.role] || L.role)}). Рабочими местами управляет администратор на самом сервере.</p>
      <div class="row"><a class="btn" href="/logout">⏏ Выйти</a></div>`;
    return;
  }
  let d;
  try { d = await apiOrig('GET', 'remote'); } catch (e) { el.innerHTML = `<p class="bad-t">${esc(e.message)}</p>`; return; }
  el.innerHTML = `<p class="small muted">Один компьютер (этот) ведёт мониторинг и принимает отчёты агентов. Другие администраторы подключаются к нему: программой Zentrix CSL в режиме «рабочее место» (уведомления и звук на их компьютере) или просто браузером. Подключение идёт на порт агентов <b>${d.port}</b>${d.tls ? ' с шифрованием TLS' : ' <span class="bad-t">без шифрования — включите TLS в разделе агентов</span>'}.</p>
    <label class="chk"><input type="checkbox" id="rm-allow" ${d.allow ? 'checked' : ''}> <b>Разрешить подключение рабочих мест к этому компьютеру</b></label>
    ${d.allow ? `
    <table class="tbl" style="margin-top:10px"><tr><th>Рабочее место</th><th>Права</th><th>Последнее подключение</th><th></th></tr>
      ${d.users.map(u => `<tr><td><b>${esc(u.name)}</b><div class="small muted">создано ${esc(fmtTime(u.created))}</div></td>
        <td><select data-role="${esc(u.id)}"><option value="full" ${u.role !== 'view' ? 'selected' : ''}>полный доступ</option><option value="view" ${u.role === 'view' ? 'selected' : ''}>только просмотр</option></select></td>
        <td>${fmtSeen(u.seen)}</td><td class="nowrap"><button class="btn sm danger" data-rmdel="${esc(u.id)}" title="Ключ перестанет действовать">Удалить</button></td></tr>`).join('') || '<tr><td colspan="4" class="muted">Рабочих мест пока нет</td></tr>'}
    </table>
    <div class="row" style="margin-top:10px"><button class="btn primary" id="rm-add">＋ Добавить рабочее место</button>
      <button class="btn" id="rm-fw">🛡 Открыть порт ${d.port} в брандмауэре</button>
      <span class="small muted">Через браузер: <span class="mono copy" data-copy="${esc(d.browserUrl)}">${esc(d.browserUrl)}</span>${d.localIPs && d.localIPs.length ? ' · адреса этого ПК: ' + d.localIPs.map(esc).join(', ') : ''}</span></div>` : ''}
    <div class="row" style="margin-top:14px;border-top:1px solid var(--line);padding-top:12px"><span class="small muted grow">Этот компьютер должен быть рабочим местом другого сервера?</span><button class="btn" id="rm-conn">Подключиться к серверу…</button></div>`;
  $('#rm-allow').onchange = async e => {
    try { await apiOrig('POST', 'remote/allow', { allow: e.target.checked }); await loadLocal(); remoteBlock(); }
    catch (err) { toast(err.message, 'err'); e.target.checked = !e.target.checked; }
  };
  $('#rm-conn').onclick = connectDialog;
  if (!d.allow) return;
  $('#rm-add').onclick = addUserDialog;
  $('#rm-fw').onclick = () => act(() => apiOrig('POST', 'firewall'), 'Подтвердите запрос прав администратора');
  $$('[data-role]').forEach(s => s.onchange = () => act(() => apiOrig('POST', 'remote/users/' + s.dataset.role, { role: s.value }), 'Права изменены'));
  $$('[data-rmdel]').forEach(b => b.onclick = async () => {
    if (!await confirmBox('Удалить рабочее место? Его ключ сразу перестанет действовать.', 'Удалить')) return;
    await act(() => apiOrig('DELETE', 'remote/users/' + b.dataset.rmdel), 'Рабочее место удалено');
    loadLocal(); remoteBlock();
  });
}

function addUserDialog() {
  modal(`<h2>Новое рабочее место</h2>
    <label class="f"><span>Название (кто или какой компьютер)</span><input id="ru-name" placeholder="Иван — ноутбук"></label>
    <label class="f"><span>Права</span><select id="ru-role"><option value="full">Полный доступ — как на сервере</option><option value="view">Только просмотр — состояние, проверка, подтверждение тревог (без паролей и настроек)</option></select></label>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" id="ru-no">Отмена</button><button class="btn primary" id="ru-ok">Создать ключ</button></div>`);
  $('#ru-no').onclick = closeModal;
  setTimeout(() => $('#ru-name')?.focus(), 50);
  $('#ru-ok').onclick = async () => {
    const name = $('#ru-name').value.trim();
    if (!name) return toast('Укажите название', 'err');
    let r;
    try { r = await apiOrig('POST', 'remote/users', { name, role: $('#ru-role').value }); } catch (e) { return toast(e.message, 'err'); }
    $('.modal-box').classList.add('wide');
  modal(`<h2>Рабочее место «${esc(r.user.name)}» создано</h2>
      <p><b>1. Программой Zentrix CSL</b> (уведомления и звук на том компьютере): установите Zentrix CSL, откройте Настройки → «Сервер и рабочие места» → «Подключиться к серверу» и вставьте строку:</p>
      <div class="codebox mono copy" data-copy="${esc(r.connect)}">${esc(r.connect)}</div>
      <p style="margin-top:12px"><b>2. Браузером</b> (с любого компьютера в той же сети или VPN): откройте <span class="mono copy" data-copy="${esc(r.browserUrl)}">${esc(r.browserUrl)}</span> и введите ключ:</p>
      <div class="codebox mono copy" data-copy="${esc(r.token)}">${esc(r.token)}</div>
      <p class="small muted">Браузер предупредит о самоподписанном сертификате — это нормально (программа Zentrix CSL проверяет отпечаток сертификата сервера автоматически). Ключ показывается один раз — сохраните его. Если адрес сервера в строке неверный (например, нужен адрес в VPN), исправьте его в разделе агентов («Адрес этого ПК для агентов») и создайте ключ заново или поправьте адрес вручную.</p>
      <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" data-copy="${esc(r.connect)}">Скопировать строку</button><button class="btn primary" id="ru-done">Готово</button></div>`);
    $('#ru-done').onclick = closeModal;
    loadLocal(); remoteBlock();
  };
}

function connectDialog() {
  modal(`<h2>Подключиться к серверу Zentrix CSL</h2>
    <p class="small muted">На сервере: Настройки → «Сервер и рабочие места» → «Добавить рабочее место». Скопируйте строку подключения (начинается с nmsrv://) и вставьте сюда.</p>
    <label class="f"><span>Строка подключения</span><input id="cn-str" class="mono" placeholder="nmsrv://192.168.1.10:8766/?t=…&fp=…"></label>
    <div id="cn-res" class="small" style="min-height:20px;margin-top:6px"></div>
    <p class="small muted">После подключения этот компьютер перестанет сам вести мониторинг: панель покажет данные сервера, а тревоги будут приходить сюда уведомлениями со звуком. Свои клиенты на этом компьютере сохранятся, и к ним можно вернуться кнопкой «Сделать этот компьютер сервером».</p>
    <div class="row" style="justify-content:flex-end;margin-top:14px"><button class="btn" id="cn-no">Отмена</button><button class="btn" id="cn-test">Проверить</button><button class="btn primary" id="cn-ok">Подключиться</button></div>`);
  const str = () => $('#cn-str').value.trim(), res = $('#cn-res');
  setTimeout(() => $('#cn-str')?.focus(), 50);
  $('#cn-no').onclick = closeModal;
  $('#cn-test').onclick = async () => {
    res.className = 'small muted'; res.textContent = 'Проверка…';
    try { const w = await apiOrig('POST', 'local/test', { connect: str() }); res.className = 'small ok-t'; res.textContent = `✔ Сервер ${w.serverName} (Zentrix CSL ${w.serverVersion}), рабочее место «${w.user}», ${ROLE_NAMES[w.role] || w.role}`; }
    catch (e) { res.className = 'small bad-t'; res.textContent = e.message; }
  };
  $('#cn-ok').onclick = async () => {
    res.className = 'small muted'; res.textContent = 'Подключение…';
    try { await apiOrig('POST', 'local/connect', { connect: str() }); closeModal(); restartWait('Перезапуск в режиме рабочего места…'); }
    catch (e) { res.className = 'small bad-t'; res.textContent = e.message; }
  };
}

// the program restarts itself after switching the mode: wait and reload
function restartWait(text) {
  modal(`<h2>${esc(text)}</h2><p class="muted">Страница обновится автоматически.</p>`);
  let n = 0;
  const t = setInterval(async () => {
    if (++n < 3) return;
    try { const r = await fetch('/api/local/info', { headers: { 'X-ZentrixCSL': '1' } }); if (r.ok) { clearInterval(t); location.reload(); } } catch (e) { }
    if (n > 60) { clearInterval(t); closeModal(); toast('Программа не запустилась — запустите Zentrix CSL вручную', 'err'); }
  }, 1000);
}
