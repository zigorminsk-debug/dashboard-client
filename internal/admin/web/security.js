// ---------------------------------------------------------------- security page (1.0.35)
// Everything about the security of the servers in one place, a separate menu item:
// the switches that matter most (the process-creation audit first — without it the
// short commands of ransomware are not seen), every server with its audit state and
// its own security log («📜 Журнал сервера», agents 1.0.33+), the black list for
// MikroTik and the rest of the security settings. Before 1.0.35 they were spread over
// Settings, Reports and the pages of the servers.
const SEC_MAIN = [ // [key, title, text, type]; boolinv — the setting is «…Off»
  ['secProcAudit', 'Аудит создания процессов с командной строкой', 'Агенты сами включают на серверах аудит создания процессов (журнал Security, событие 4688) с командной строкой и увеличивают журнал Security до 256 МБ. Без него короткие команды шифровальщиков — удаление теневых копий и бэкапов (vssadmin, wbadmin, bcdedit) — выполняются за секунды и могут остаться незамеченными.', 'bool'],
  ['secOff', 'Проверки безопасности серверов', 'Подбор паролей, новые администраторы, признаки шифровальщика, очистка журналов, состояние RDP и теневых копий.', 'boolinv'],
  ['secThreatOff', 'Поиск вредоносных программ по поведению', 'Агенты 1.0.33+: майнеры, подготовка шифровальщика, массовое шифрование документов, кража паролей, отключение защиты, сканирование сети, DDoS- и спам-боты.', 'boolinv'],
  ['secCanaryOff', 'Контрольные файлы-приманки', 'Скрытый файл «!Zentrix CSL-canary-ИМЯ.docx» в общих папках серверов. Его изменение — первый признак шифровальщика.', 'boolinv'],
  ['anomalyOff', 'Аномалии', 'Сравнение загрузки ЦП, трафика, соединений и изменений файлов серверов, трафика роутеров (SNMP) и MikroTik с обычным уровнем для этого времени суток (изучение — около 3 суток).', 'boolinv'],
  ['threatFeedsOff', 'Новости об угрозах и каталог CISA KEV', 'Сервер панели сам (не браузер) загружает заголовки Securelist и блога «Лаборатории Касперского», новости Anti-Malware.ru и каталог эксплуатируемых уязвимостей CISA KEV: сноски «обстановка на момент выгрузки» в презентации и сопоставление с ролями серверов в «Контроле уязвимостей». Только https, только заголовки, ссылки и даты; без интернета — последние полученные данные с датой.', 'boolinv'],
  ['secLanAll', 'Новые устройства в сети — у всех клиентов', 'Тревога о новом устройстве в локальной сети любого клиента (кроме устройств со случайным MAC — телефоны в Wi-Fi). Иначе — по галочке в карточке клиента.', 'bool'],
];
const SEC_MORE = [
  ['secFailsPerHour', 'Подбор паролей: тревога при N и более неудачных входах за час с одного адреса (0 — 20)', 'number'],
  ['secIgnoreIps', 'Не считать атакой адреса (через запятую, * в конце — начало адреса, например 192.168.5.*)', 'text'],
  ['anomalyFactor', 'Аномалия — если показатель 15 минут подряд в N раз выше обычного (2–50; 0 — 4). Меньше — чувствительнее', 'number'],
  ['secBlacklistDays', 'Чёрный список для MikroTik: хранить атакующий адрес N дней после последней попытки (0 — 30)', 'number'],
  ['secLogDays', 'Журнал безопасности на самих серверах (агенты 1.0.33+): хранить N дней (0 — 365). Свой срок сервера — кнопкой «🗓» в таблице серверов', 'number'],
  ['secWatchPaths', 'Пути контроля — файл, задание планировщика или запись реестра, чьё появление на сервере означает заражение (по одному на строку; tsched:\\ — задание, reg:\\ — реестр; proc:\\ и pmem:\\ не проверяются — системные процессы есть всегда)', 'ta'],
];
const SECLOG_CMD = '& "C:\\Program Files\\Zentrix CSL Agent\\NetMonitorAgent.exe" seclog --days 7';
const SEC_KEYS = SEC_MAIN.map(f => f[0]).concat(SEC_MORE.map(f => f[0]));
// manual commands for a server where the agent cannot turn the audit on (or without an agent)
const SEC_AUDIT_CMDS = [
  'auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable',
  'reg add HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f',
  'auditpol /set /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}" /failure:enable',
  'wevtutil sl Security /ms:268435456',
];
// active alerts of the security and threats groups of the agents (watchsel.go)
const SEC_ALERT_RE = /^agent:[^:]+:(brute|ransom)$|^agent:[^:]+:(breach|newuser|newadmin|canary|logclear|lockouts|shadows|avthreat|threat|anomaly|task|taskchg):/;
const secAlerts = st => (st?.alerts || []).filter(a => a.active && SEC_ALERT_RE.test(a.key || ''));
// audit state of a server: '' unknown, 'ok', 'off'
function secProcState(x) {
  const act = x.activity;
  if (!act || act.procAudit == null) return '';
  return act.sysmon || (act.procAudit && act.cmdLineAudit) ? 'ok' : 'off';
}
// --- контроль действий: группировка по клиентам (1.0.130) -------------------
// uaGroups: отказы и шары по клиентам; у групп без id — «Без клиента».
function uaGroups(d) {
  const names = {};
  (S.st?.clients || []).forEach(c => names[c.id] = c.name);
  const m = new Map();
  const put = (arr, key) => (arr || []).forEach(x => {
    const id = x.clientId || '';
    if (!m.has(id)) m.set(id, { id, name: names[id] || x.client || (id || 'Без клиента'), denies: [], shares: [], tasks: [] });
    m.get(id)[key].push(x);
  });
  put(d.denies, 'denies');
  put(d.shares, 'shares');
  put(d.tasks, 'tasks');
  return [...m.values()].sort((a, b) => a.name.localeCompare(b.name, 'ru'));
}
const uaPlural = n => {
  const n10 = n % 10, n100 = n % 100;
  if (n10 === 1 && n100 !== 11) return 'запись';
  if (n10 >= 2 && n10 <= 4 && (n100 < 12 || n100 > 14)) return 'записи';
  return 'записей';
};
// uaDeniesTable / uaSharesTable: общие таблицы для карточки, списка клиентов
// и страницы клиента (по 30 строк, как было в карточке).
function uaDeniesTable(dn) {
  if (!dn.length) return '<div class="small muted">Повторных отказов в доступе не зафиксировано (агенты не присылали отказов — или аудит доступа к файлам выключен).</div>';
  return `<h3>Повторные отказы в доступе (${dn.length})</h3><table class="small"><tr><th>Сервер</th><th>Пользователь</th><th>Файл или папка</th><th>Попыток</th><th>Первая — последняя</th></tr>` +
    dn.slice(0, 30).map(x => `<tr><td><a href="#/agent/${esc(x.agent)}"><b>${esc(x.host)}</b></a><div class="muted">${esc(x.client)}</div></td><td>${esc(x.user || '—')}</td><td class="mono" style="word-break:break-all">${esc(x.path)}</td><td><b>${x.count}</b></td><td>${fmtTime(x.first)} — ${fmtTime(x.last)}</td></tr>`).join('') +
    `</table>${dn.length > 30 ? `<div class="muted small">… и ещё ${dn.length - 30}</div>` : ''}`;
}
function uaSharesTable(sh) {
  if (!sh.length) return '<div class="small muted">Общие папки ещё не инвентаризированы — нужен агент Zentrix CSL на Windows-сервере.</div>';
  return `<h3>Сетевые диски (общие папки) — пользователи с доступом (${sh.length})</h3><table class="small"><tr><th>Сервер</th><th>Шара</th><th>Папка</th><th>Пользователи с доступом</th></tr>` +
    sh.slice(0, 30).map(x => `<tr><td><a href="#/agent/${esc(x.agent)}"><b>${esc(x.host)}</b></a><div class="muted">${esc(x.client)}</div></td><td><b>${esc(x.name)}</b></td><td class="mono" style="word-break:break-all">${esc(x.path)}</td><td>${(x.users || []).length ? x.users.map(u => `<span class="badge ${u.deny ? 'err' : 'info'}" title="${esc(u.right || '')}">${esc(u.user)}${u.deny ? ' ✗' : ''}</span>`).join(' ') : '<span class="muted">нет пользователей</span>'}</td></tr>`).join('') +
    `</table>${sh.length > 30 ? `<div class="muted small">… и ещё ${sh.length - 30}</div>` : ''}`;
}
// uaTasksTable (1.0.132): задания планировщика (Windows-задачи и cron/systemd)
// — инвентарь сервера: что, кто и когда запускается по расписанию.
function uaTasksTable(tk) {
  if (!tk.length) return '<div class="small muted">Задания планировщика ещё не инвентаризированы — снимок собирается раз в 5 минут.</div>';
  return `<h3>Задания планировщика (${tk.length})</h3><table class="small"><tr><th>Сервер</th><th>Задание</th><th>Действие</th><th>Кто запускает</th><th>Последний запуск</th></tr>` +
    tk.slice(0, 30).map(x => {
      let last = x.last ? fmtTime(x.last) : '<span class="muted">не запускалось</span>';
      if (x.result && x.result !== '0') last += ' <span class="badge err" title="код возврата задания">!</span>';
      return `<tr><td><a href="#/agent/${esc(x.agent)}"><b>${esc(x.host)}</b></a><div class="muted">${esc(x.client)}</div></td><td class="mono" style="word-break:break-all" title="${esc(x.path)}">${esc(x.path)}</td><td class="mono" style="word-break:break-all" title="${esc(x.args || '')}">${esc((x.exec || '') + (x.args ? ' ' + x.args : ''))}</td><td>${esc(x.user || '—')}</td><td>${last}</td></tr>`;
    }).join('') +
    `</table>${tk.length > 30 ? `<div class="muted small">… и ещё ${tk.length - 30}</div>` : ''}`;
}
// uaGroupHTML: свёрнутая группа клиента; по имени клиента — новая вкладка
// со всеми его шарами и отчётом (data-uac-open, обработчик ниже).
function uaGroupHTML(g) {
  const total = g.denies.length + g.shares.length + g.tasks.length;
  const open = g.id
    ? `<a href="#/security/clients/${encodeURIComponent(g.id)}" data-uac-open="${esc(g.id)}"><b>${esc(g.name)}</b></a>`
    : `<b>${esc(g.name)}</b>`;
  let h = `<details data-keep><summary>📁 ${open} <span class="muted">· ${total} ${uaPlural(total)}</span></summary>`;
  h += g.id
    ? `<div class="row" style="margin:8px 0 4px"><a class="btn sm" data-uac-open="${esc(g.id)}">↗ Шары и отчёт клиента — в новой вкладке</a><span class="small muted">внутри группы — списки этого клиента</span></div>`
    : `<div class="small muted" style="margin:8px 0">События без привязки к клиенту.</div>`;
  h += uaSharesTable(g.shares) + uaTasksTable(g.tasks) + uaDeniesTable(g.denies);
  return h + '</details>';
}
// data-uac-open: новая вкладка браузера; если popup заблокирован — страница
// клиента в текущей вкладке.
document.addEventListener('click', e => {
  const b = e.target.closest && e.target.closest('[data-uac-open]');
  if (!b) return;
  e.preventDefault();
  e.stopPropagation();
  const hash = '#/security/clients/' + b.dataset.uacOpen;
  const w = window.open(location.pathname + location.search + hash, '_blank');
  if (!w) location.hash = hash;
});

views.security = {
  mount(arg) {
    const cl = S.st?.clients || [];
    setView(`<div class="toolbar"><h1>🛡 Безопасность</h1><span class="grow"></span><button class="btn primary" data-ui="secreport" title="Интерактивный отчёт с графиками и диаграммами по клиентам: динамика, категории угроз, серверы, время суток, скорость реакции, атакующие адреса">📊 Отчёт по угрозам</button><a class="btn" href="#/security/vulns" title="Какие роли подняты на серверах и как они защищены обновлениями и настройками; интерактивный отчёт по клиентам и за период">🧩 Контроль уязвимостей</a><button class="btn" data-ui="cucard" title="Логины и пароли локальной консоли главных агентов">🔑 Вход в консоль агентов</button><a class="btn" href="${esc(S.st?.agentInfo?.kesExeUrl || '/api/kes-exclusions.ps1')}" download title="Исключения антивируса для машины панели и агентов одним файлом: скачайте, запустите двойным кликом — сам запросит права администратора (UAC), добавит исключения Defender и применит их к Kaspersky через avp.com (при неудаче — инструкция и список в буфер). Запасной текстовый вариант: ссылка .ps1 рядом">⬇ Скрипт антивируса (EXE)</a><a class="btn sm" href="/api/kes-exclusions.ps1" download="kes-exclusions.ps1" title="Текстовый вариант скрипта (для запуска вручную: powershell -ExecutionPolicy Bypass -File .\\kes-exclusions.ps1 от администратора)">.ps1</a><a class="btn" href="#/guide/security">? Как это работает</a></div>
      <div id="sec-alerts"></div>
      <div class="card section sec-main" id="secm-card"><h2>Главные настройки</h2><div id="secm" class="muted small">Загрузка…</div></div>
      <div class="card section" id="cu-card"><div class="row"><h2 style="margin:0">🔑 Вход в консоль главных агентов</h2><span class="grow"></span><span id="cu-add-wrap"></span></div><div id="cu" class="muted small">Загрузка…</div></div>
      <div class="card section" id="totp-card"><div class="row"><h2 style="margin:0">🔐 Google Authenticator</h2><span class="grow"></span></div><div id="totp" class="muted small">Загрузка…</div></div>
      <div class="card section" id="gtok-card"><h2>🔑 Ключ панели и защита от кражи паролей</h2><div id="gtok" class="small"></div></div>
      <div class="card section" id="sec-card"><div class="row"><h2 style="margin:0">Серверы</h2><span class="grow"></span>
        <label class="chk small"><input type="checkbox" id="sec-bad" ${S.secBad === true ? 'checked' : ''}> только замечания</label></div><div id="sec" class="muted small">Загрузка…</div></div>
      <div class="card section" id="ua-card"><div class="row"><h2 style="margin:0">👤 Контроль действий пользователей</h2><span class="grow"></span><a class="btn sm" href="#/security/clients" title="Все списки свёрнуты по клиенту; по клик — новая вкладка с его шарами и отчётом">📁 Клиенты</a><a class="btn sm" href="/api/security/users/report" title="Интерактивный HTML-отчёт: поиск и сортировка таблиц, скачивается файлом">📄 HTML-отчёт</a></div><div id="ua" class="muted small">Загрузка…</div></div>
      <div class="card section" id="bl-card"><div class="row"><h2 style="margin:0">Чёрный список для MikroTik</h2><span class="grow"></span>
        <select id="bl-client" style="width:auto"><option value="all">Все клиенты</option>${cl.map(c => `<option value="${c.id}" ${S.blClient === c.id ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select>
        <label class="small" title="Через сколько дней роутер сам удалит адрес (timeout). 0 — не удалять: список обновляется повторным импортом">срок на роутере, дн. <input type="number" id="bl-timeout" min="0" max="3650" value="${S.blTimeout || 0}" style="width:70px"></label></div>
        <div id="bl" class="muted small">Загрузка…</div></div>
      <div class="card section" id="secs-card"><h2>Настройки безопасности</h2><div id="secs" class="muted small">Загрузка…</div></div>`);
    $('#sec-bad').onchange = e => { S.secBad = e.target.checked; this.sec(); };
    $('#bl-client').onchange = e => { S.blClient = e.target.value; this.bl(); };
    $('#bl-timeout').onchange = e => { S.blTimeout = Math.max(0, Math.min(3650, +e.target.value || 0)); this.bl(); };
    this.alerts(); this.form(); this.sec(); this.bl(); this.cu(); this.ua(); this.totp(); this.gtok();
    // #/security/console — straight to the logins of the console (menu button, search, agent page)
    if (arg === 'console') setTimeout(() => { const c = $('#cu-card'); if (c) c.scrollIntoView({ behavior: 'smooth', block: 'start' }); }, 150);
    if (arg === 'totp') setTimeout(() => { const c = $('#totp-card'); if (c) c.scrollIntoView({ behavior: 'smooth', block: 'start' }); }, 150);
  },
  refresh() { // the settings form is not redrawn while being edited
    this.alerts(); this.sec();
    if (Date.now() - (this.cuAt || 0) > 15000) this.cu();
    if (Date.now() - (this.uaAt || 0) > 15000) this.ua();
  },
  // logins of the local console of the main agents (1.0.45, consoleusers.go): created, deleted
  // and given new passwords only here; Zentrix CSL keeps only the hashes and sends them to the agents
  async cu() {
    this.cuAt = Date.now();
    let d;
    try { d = await api('GET', 'console-users'); } catch (e) { if ($('#cu')) $('#cu').textContent = e.message; return; }
    const el = $('#cu'); if (!el) return;
    const ro = typeof canEditServer === 'function' && !canEditServer();
    const cl = S.st?.clients || [];
    const cname = id => (cl.find(c => c.id === id) || {}).name || 'удалённый клиент';
    const scope = u => u.clients.length ? u.clients.map(cname).map(esc).join(', ') : '<span class="muted">все клиенты</span>';
    const ag = d.agents || [], users = d.users || [];
    const AGS = { ok: ['ok', 'получены'], wait: ['warn', 'ждём отчёт'], old: ['err', 'старая версия агента'], notls: ['err', 'нет TLS'], none: ['', 'без входа'] };
    $('#cu-add-wrap').innerHTML = ro ? '' : '<button class="btn primary sm" id="cu-add">＋ Учётная запись</button>';
    el.classList.remove('muted', 'small');
    el.innerHTML = `<div class="small muted" style="margin:4px 0 8px">Локальная консоль главного агента («Zentrix CSL Agent — локальная консоль» на сервере) открывается только у администратора Windows. Когда здесь есть хотя бы одна учётная запись, консоль дополнительно спрашивает логин и пароль. Создать, удалить учётную запись и сменить пароль можно <b>только здесь</b>: на агенте этого сделать нельзя. Zentrix CSL хранит только хеш пароля и передаёт его главным агентам со следующим отчётом (только по TLS), поэтому вход работает и без связи с Zentrix CSL. Сеанс завершается через 30 минут без действий; после 5 неверных паролей — пауза.</div>
      ${!d.tls && users.length ? '<div class="small warnc" style="margin-bottom:8px;padding:8px 10px;border:1px solid var(--warn);border-radius:8px">⚠ Шифрование TLS для агентов выключено («Настройки» → «Подключение агентов»): учётные записи не передаются агентам и не удаляются с них. Агент, который их ещё не получал, открывает консоль без входа.</div>' : ''}
      ${users.length ? `<table class="small"><tr><th>Логин</th><th>Действует у клиентов</th><th>Примечание</th><th>Пароль задан</th><th>Кем</th><th></th></tr>
        ${users.map(u => `<tr><td class="mono"><b>${esc(u.login)}</b></td><td>${scope(u)}</td><td>${esc(u.note || '')}</td><td>${fmtTime(u.changed)}</td><td>${esc(u.by || '')}</td>
          <td style="white-space:nowrap">${ro ? '' : `<button class="btn sm" data-cu-pass="${esc(u.id)}" title="Задать новый пароль">🔑 Пароль</button> <button class="btn sm" data-cu-edit="${esc(u.id)}" title="Клиенты и примечание">✎</button> <button class="btn sm danger" data-cu-del="${esc(u.id)}" title="Удалить учётную запись">✕</button>`}</td></tr>`).join('')}</table>`
        : '<div class="muted">Учётных записей нет — консоли главных агентов открываются без логина, только с правами администратора Windows.</div>'}
      <h3>Главные агенты</h3>
      ${ag.length ? `<table class="small"><tr><th>Агент</th><th>Клиент</th><th>Версия</th><th>Учётных записей</th><th>Состояние</th></tr>
        ${ag.map(a => { const s = AGS[a.state] || AGS.none; return `<tr><td><a href="#/agent/${esc(a.id)}"><b>${esc(a.hostname)}</b></a>${a.online ? '' : ' <span class="badge">не на связи</span>'}</td><td>${esc(cname(a.clientId))}</td><td>${esc(a.version || '')}</td><td>${a.logins}</td><td><span class="badge ${s[0]}">${esc(s[1])}</span></td></tr>`; }).join('')}</table>`
        : '<div class="muted small">Главных агентов нет. Учётные записи действуют только на главных агентах (страница агента → «Сделать главным агентом»).</div>'}`;
    const find = id => users.find(u => u.id === id);
    const again = () => { this.cu(); };
    if ($('#cu-add')) $('#cu-add').onclick = () => consoleUserModal(null, d, again);
    $$('[data-cu-pass]').forEach(b => b.onclick = () => consoleUserModal(find(b.dataset.cuPass), d, again, true));
    $$('[data-cu-edit]').forEach(b => b.onclick = () => consoleUserModal(find(b.dataset.cuEdit), d, again));
    $$('[data-cu-del]').forEach(b => b.onclick = async () => {
      const u = find(b.dataset.cuDel); if (!u) return;
      const last = users.length === 1;
      if (!(await confirmBox(`Удалить учётную запись «${u.login}»? На главных агентах она перестанет действовать после их следующего отчёта.${last ? ' Это последняя учётная запись: консоли главных агентов снова будут открываться без логина, только с правами администратора Windows.' : ''}`, 'Удалить'))) return;
      try { await act(() => api('POST', 'console-users', { op: 'delete', id: u.id }), 'Учётная запись удалена'); } catch (e) { /* toast */ }
      again();
    });
  },
  // Ключ панели (1.0.274, phoneapprove.go): вход в панель по ссылке с ключом
  // живёт сутки и продлевается, пока панель открыта; заменить ключ — только
  // на самом сервере (старые ссылки, входы браузеров и расширение ИИ
  // перестают действовать).
  gtok() {
    const el = $('#gtok'); if (!el) return;
    const local = !(typeof isClientMode === 'function' && isClientMode()) && !(typeof isBrowserRemote === 'function' && isBrowserRemote());
    el.innerHTML = `<div class="muted">Пароли и ключи в файле данных зашифрованы ключом этой учётной записи Windows (DPAPI): украденный файл без этого компьютера бесполезен. Вход в панель живёт сутки и продлевается, пока панель открыта. Открытие панели с другого компьютера и подключение рабочего места с нового адреса — предупреждение в журнал, на телефон и в Telegram. Самая сильная защита от вируса на этом компьютере — <a href="#/settings" class="link">«🔐 Подтверждение опасных действий на телефоне»</a> (Настройки → «📱 Пуш на телефон»).</div>
      ${local ? '<div class="row" style="margin-top:8px"><button class="btn sm" id="gtok-new">🔑 Новый ключ панели</button><span class="small muted">— если есть подозрение, что ссылка на панель или браузер украдены</span></div>' : ''}`;
    const b = $('#gtok-new');
    if (b) b.onclick = async () => {
      if (!await confirmBox('Заменить ключ панели? Старые ссылки на панель, входы браузеров на других компьютерах и ссылка расширения Zentrix CSL ИИ перестанут действовать (расширение нужно будет настроить заново). Эта панель останется открытой.', 'Заменить')) return;
      try { await act(() => api('POST', 'security/guitoken'), 'Ключ панели заменён'); } catch (e) { return; }
      setTimeout(() => location.reload(), 800);
    };
  },
  // Google Authenticator (1.0.142): опасные функции агентов (команды,
  // скрипты, передачи файлов, обновления, пауза мониторинга, настройки)
  // выполняются только с кодом с телефона. Смена и выключение требуют
  // текущий код — чужой доступ к API ключ не подменит.
  async totp() {
    let d;
    try { d = await api('GET', 'security/totp'); } catch (e) { if ($('#totp')) $('#totp').textContent = e.message; return; }
    const el = $('#totp'); if (!el) return;
    const ro = typeof canEditServer === 'function' && !canEditServer();
    el.classList.remove('muted', 'small');
    if (d.enabled) {
      el.innerHTML = `<div class="small muted">Включён. Опасные действия — команды и скрипты агентов, файловые передачи, обновления, пауза мониторинга, смена настроек — ждут 6-значный код из приложения. Один ввод действует 15 минут; 5 неверных кодов подряд — пауза 5 минут.</div>${ro ? '' : '<div class="row" style="margin-top:8px"><button class="btn sm danger" id="totp-off">Выключить</button></div>'}`;
      if ($('#totp-off')) $('#totp-off').onclick = async () => {
        const code = await totpPrompt('Выключение Google Authenticator: введите текущий код');
        if (code == null) return;
        try { await act(() => api('POST', 'security/totp', { action: 'disable', code }), 'Google Authenticator выключен'); this.totp(); } catch (e) { toast(e.message, 'err'); }
      };
    } else {
      el.innerHTML = `<div class="small muted">Не включён. Включите — и при вторжении в программу злоумышленник без телефона не выполнит опасные функции агентов.</div>${ro ? '' : '<div class="row" style="margin-top:8px"><button class="btn primary sm" id="totp-on">Включить</button></div>'}`;
      if ($('#totp-on')) $('#totp-on').onclick = () => this.totpEnable();
    }
  },
  async totpEnable() {
    let d;
    try { d = await api('POST', 'security/totp', { action: 'new' }); } catch (e) { toast(e.message, 'err'); return; }
    modal(`<h2>🔐 Google Authenticator</h2>
      <p class="small muted">Наведите камеру телефона на QR-код (в приложении: <b>＋ → Сканер</b>). Нет камеры — введите ключ вручную: <b>＋ → Ввести ключ</b>.</p>
      <div style="text-align:center;margin:10px 0"><span id="totp-qr" style="display:inline-block;background:#fff;padding:10px;border-radius:8px;line-height:0"></span></div>
      <div class="code" style="user-select:all;letter-spacing:2px;font-size:15px">${esc(d.secret)}</div>
      <div class="row" style="margin-top:8px"><button class="btn sm" data-copy="${esc(d.secret)}">📋 Копировать ключ</button></div>
      <label class="f" style="margin-top:10px"><span>Код из приложения (6 цифр)</span><input id="totp-code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000" style="letter-spacing:6px"></label>
      <div class="row" style="justify-content:flex-end;margin-top:10px;gap:6px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="totp-ok">Включить</button></div>`);
    const go = async () => {
      const code = ($('#totp-code').value || '').replace(/\D/g, '');
      if (code.length !== 6) { toast('Введите 6 цифр из приложения', 'err'); return; }
      try { await act(() => api('POST', 'security/totp', { action: 'enable', code }), 'Google Authenticator включён'); closeModal(); this.totp(); } catch (e) { toast(e.message, 'err'); }
    };
    if ($('#totp-ok')) $('#totp-ok').onclick = go;
    const inp = $('#totp-code');
    if (inp) { inp.focus(); inp.onkeydown = e => { if (e.key === 'Enter') go(); }; }
    // QR-код otpauth-ссылки (qr.js, MIT): телефон сканирует и добавляет
    // ключ одним касанием; без генератора остаётся ручной ввод.
    try {
      const qr = qrcode(0, 'L');
      qr.addData(d.otpauth || ('otpauth://totp/Zentrix CSL?secret=' + d.secret + '&issuer=Zentrix CSL'));
      qr.make();
      const z = $('#totp-qr');
      if (z) z.innerHTML = qr.createSvgTag(4, 2, 'QR-код ключа Google Authenticator');
    } catch (e) {
      const z = $('#totp-qr');
      if (z && z.parentElement) z.parentElement.remove();
    }
  },
  alerts() {
    const el = $('#sec-alerts'); if (!el) return;
    const al = secAlerts(S.st);
    // Полный набор кнопок тревоги (1.0.169, просьба «кнопки и в
    // безопасности»): общий alertBtns + те же обработчики bindAlerts.
    el.innerHTML = al.length ? `<div class="card section"><h2>Тревоги безопасности (${al.length})</h2>${al.slice(0, 20).map(a => `<div class="small" style="margin:4px 0"><span class="sev ${a.severity === 'critical' ? 'critical' : 'warning'}">${a.severity === 'critical' ? 'КРИТ.' : 'ВАЖНО'}</span> ${a.agentId ? `<a href="#/agent/${esc(a.agentId)}"><b>${esc(a.title)}</b></a>` : `<b>${esc(a.title)}</b>`} <span class="muted">${fmtTime(a.since)}</span>${a.message ? `<div class="muted al-msg${a.message.length > 160 ? ' clamped' : ''}">${esc(a.message)}${a.message.length > 160 ? ' <span class="al-x">▾</span>' : ''}</div>` : ''}${aiAnsHTML(a.id)}<div class="al-btns start">${alertBtns(a)}</div></div>`).join('')}${al.length > 20 ? `<div class="small muted">… и ещё ${al.length - 20} — на странице «Тревоги»</div>` : ''}</div>` : '';
    if (al.length && typeof bindAlerts === 'function') bindAlerts('#sec-alerts');
  },
  // the security settings live on this page (the «Безопасность» section of Settings before 1.0.35)
  async form() {
    let s;
    try { s = await api('GET', 'settings'); } catch (e) { if ($('#secm')) $('#secm').textContent = e.message; return; }
    const m = $('#secm'), o = $('#secs'); if (!m || !o) return;
    const ro = typeof canEditServer === 'function' && !canEditServer();
    const dis = ro ? 'disabled' : '';
    const val = (k, t) => t === 'boolinv' ? !s[k] : !!s[k];
    m.classList.remove('muted', 'small'); o.classList.remove('muted', 'small');
    m.innerHTML = `${ro ? '<p class="small muted">Изменять настройки может только рабочее место с полными правами.</p>' : ''}
      <div class="sec-sw">${SEC_MAIN.map(([k, title, text, t]) => `<label class="sec-it ${val(k, t) ? 'on' : 'off'}"><input type="checkbox" data-sec="${k}" ${t === 'boolinv' ? 'data-inv="1"' : ''} ${val(k, t) ? 'checked' : ''} ${dis}>
        <span><b>${esc(title)}</b>${k === 'secProcAudit' ? ' <span class="badge warn">важно</span>' : ''}<small>${esc(text)}</small></span></label>`).join('')}</div>
      <details class="small" style="margin-top:10px"><summary><b>Включить аудит вручную</b> (сервер без агента, или аудит выключает групповая политика)</summary>
        <p class="muted" style="margin:6px 0">Командная строка от имени администратора на сервере. В домене включите в групповой политике «Аудит создания процессов» и «Включать командную строку в события создания процессов», иначе политика снова выключит аудит.</p>
        ${SEC_AUDIT_CMDS.map(c => `<div class="code">${esc(c)}</div>`).join('')}<button class="btn sm" style="margin-top:6px" data-copy="${esc(SEC_AUDIT_CMDS.join('\r\n'))}">Копировать все команды</button>
        <p class="muted" style="margin:6px 0 0">1 — аудит создания процессов; 2 — командная строка в событиях 4688; 3 — аудит неудачных входов (подбор паролей); 4 — журнал Security 256 МБ.</p></details>
      ${ro ? '' : '<div class="row" style="margin-top:10px"><button class="btn primary" data-sec-save>💾 Сохранить</button><span class="small muted">Агенты применят настройки со следующим отчётом.</span></div>'}`;
    o.innerHTML = `<div class="grid2">${SEC_MORE.map(([k, label, t]) => t === 'ta'
      ? `<label class="f" style="grid-column:1/-1"><span>${esc(label)}</span><textarea data-sec="${k}" rows="5" placeholder="C:\\Windows\\Temp\\iis.exe&#10;tsched:\\Mysal&#10;reg:\\HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\TaskCache\\Tasks\\{GUID}:Actions" ${dis}>${esc(s[k] ?? '')}</textarea></label>`
      : `<label class="f"><span>${esc(label)}</span><input data-sec="${k}" type="${t === 'number' ? 'number' : 'text'}" value="${esc(s[k] ?? '')}" ${dis}></label>`).join('')}</div>
      <p class="small muted">Свои проверки для клиента — галочки «Проверки безопасности серверов» в его карточке. Свой срок журнала и фильтры шума для сервера — кнопки в таблице «Серверы».</p>
      ${ro ? '' : '<div class="row" style="margin-top:10px"><button class="btn primary" data-sec-save>💾 Сохранить</button></div>'}`;
    $$('[data-sec]').forEach(el => { if (el.type === 'checkbox') el.onchange = () => { const it = el.closest('.sec-it'); it.classList.toggle('on', el.checked); it.classList.toggle('off', !el.checked); }; });
    $$('[data-sec-save]').forEach(b => b.onclick = () => this.save());
    if (!ro && typeof watchDirty === 'function') watchDirty(() => this.save(), '[data-sec]'); // 1.0.43: «Есть несохранённые изменения»
  },
  async save() {
    // the current settings of the server: only the fields of this page change
    const s = await act(() => api('GET', 'settings'));
    if (!s) return;
    $$('[data-sec]').forEach(el => { const k = el.dataset.sec; if (!SEC_KEYS.includes(k)) return; s[k] = el.type === 'checkbox' ? (el.dataset.inv ? !el.checked : el.checked) : el.type === 'number' ? parseFloat(el.value) || 0 : el.value.trim(); });
    const r = await act(() => api('POST', 'settings', s), 'Настройки безопасности сохранены');
    if (!r) return;
    if (typeof setDirty === 'function') setDirty(false);
    if (r.message) toast(r.message);
    if (S.st) S.st.settings = s;
    this.sec(); this.bl();
  },
  async sec() {
    let d;
    try { d = await api('GET', 'security'); } catch (e) { if ($('#sec')) $('#sec').textContent = e.message; return; }
    const el = $('#sec'); if (!el) return;
    if (d.off) { el.innerHTML = 'Проверки безопасности выключены — включите их в «Главных настройках» выше.'; return; }
    const all = d.items || [], probs = all.filter(x => x.status === 'bad' || x.status === 'warn');
    const none = all.filter(x => x.status === 'none' && !x.off).length;
    const noAudit = all.filter(x => secProcState(x) === 'off').length;
    const list = S.secBad === true ? probs : all;
    const lanN = (d.lan || []).reduce((t, x) => t + x.devices.length, 0);
    if (!all.length) { el.innerHTML = 'Агентов пока нет — данные безопасности собирает агент Zentrix CSL 1.0.10+ на серверах Windows.'; return; }
    const ok = v => v ? '<span class="okc">✓</span>' : '<span class="warnc">✗</span>';
    const audit = x => { const p = secProcState(x); return `<div>процессы ${p ? ok(p === 'ok') : '<span class="muted">?</span>'}</div><div>входы ${x.audit == null ? '<span class="muted">?</span>' : ok(x.audit)}</div>`; };
    el.classList.remove('muted', 'small');
    el.innerHTML = `<div class="small muted" style="margin:4px 0 8px">Серверов: ${all.length}; ${probs.length ? `<b style="color:var(--err)">с замечаниями ${probs.length}</b>` : '<b style="color:var(--ok)">признаков атак нет</b>'}${none ? ` · нет данных (агент старше 1.0.10 или выключено): ${none}` : ''}${noAudit ? ` · <b class="warnc">без аудита создания процессов: ${noAudit}</b>${S.st?.settings?.secProcAudit ? ' (агент включает его сам — если он снова выключен, его выключает групповая политика домена)' : ' — включите «Аудит создания процессов» выше'}` : ''}.
        Подбор паролей — от ${d.threshold} неудачных входов за час с одного адреса; новые администраторы, шифровальщики (контрольные файлы, записки о выкупе, удаление теневых копий), очистка журналов.</div>
      ${list.length ? `<table><tr><th>Клиент · сервер</th><th>Неудачных входов за час</th><th>Администраторы</th><th>Теневые копии</th><th>RDP</th><th>Аудит</th><th>Состояние</th><th>Журнал сервера</th></tr>
      ${list.map(x => `<tr><td>${x.clientId ? `<a href="#/client/${x.clientId}"><b>${esc(x.client)}</b></a>` : '<span class="muted">без клиента</span>'}<div class="small"><a href="#/agent/${x.agentId}">${esc(x.host)}</a></div></td>
        <td>${x.status === 'none' ? '—' : `<b class="${(x.fails || []).some(f => f.kind === 'attack') ? 'errc' : ''}">${x.failed}</b>${(x.fails || []).filter(f => f.kind === 'attack').slice(0, 3).map(f => `<div class="small mono">${esc(f.ip || f.workstation || '?')} — ${f.count}</div>`).join('')}`}</td>
        <td>${x.adminsOk ? (x.admins || []).length : '—'}</td>
        <td>${x.shadows >= 0 ? `<span class="${x.shadows === 0 ? 'warnc' : ''}">${x.shadows}</span>` : '—'}</td>
        <td class="small">${x.rdp ? (x.rdp.enabled ? `порт ${x.rdp.port}${x.rdp.nla ? '' : ' · <span class="warnc">без NLA</span>'}` : 'выключен') : '—'}</td>
        <td class="small">${x.status === 'none' ? '—' : audit(x)}</td>
        <td>${x.off ? '<span class="badge">выключено</span>' : x.status === 'none' ? '<span class="muted small">нет данных</span>' : `<span class="badge ${{ ok: 'ok', warn: 'warn', bad: 'err' }[x.status]}">${{ ok: 'норма', warn: 'внимание', bad: 'угроза' }[x.status]}</span>${(x.problems || []).length ? `<div class="small muted">${esc(x.problems.join('; '))}</div>` : ''}`}</td>
        <td style="white-space:nowrap">${x.status === 'none' ? '' : `<button class="btn sm" data-sl-open="${esc(x.agentId)}" title="Журнал безопасности, который ведёт агент на этом сервере (агенты 1.0.33+)">📜 Журнал</button> <button class="btn sm" data-sl-days="${esc(x.agentId)}" title="Срок хранения журнала на сервере: ${x.logDays} дн.${x.logOwn ? ' (свой)' : ''}">🗓 ${x.logDays}</button> <button class="btn sm" data-sl-filters="${esc(x.agentId)}" title="Фильтры шума">🔇${(x.filters || []).length ? ' ' + x.filters.length : ''}</button>`}</td></tr>`).join('')}</table>` : '<div class="muted">Замечаний нет.</div>'}
      <p class="small muted" style="margin-top:8px">«📜 Журнал» — все уведомления безопасности, которые агент записал на самом сервере, в том числе скрытые фильтрами и пока не было связи. На сервере его можно прочитать и без Zentrix CSL: <span class="mono copy" data-copy="${esc(SECLOG_CMD)}" title="Скопировать команду для PowerShell">NetMonitorAgent.exe seclog --days 7</span> (PowerShell от имени администратора; <span class="mono">--all</span> — со скрытыми, <span class="mono">--csv файл.csv</span> — в файл).</p>
      ${lanN ? `<h3>Новые устройства в сетях клиентов (${lanN})</h3><div class="small muted" style="margin-bottom:6px">Устройства, появившиеся после первого сканирования и ещё не отмеченные как известные. Отметить — на вкладке «Устройства» в карточке клиента.</div>
        <table><tr><th>Клиент</th><th>Устройства</th></tr>${d.lan.map(x => `<tr><td><a href="#/client/${x.clientId}"><b>${esc(x.client)}</b></a></td><td class="small">${x.devices.slice(0, 8).map(v => `${esc(v.ip)}${v.name ? ' (' + esc(v.name) + ')' : ''}${v.vendor ? ' · ' + esc(v.vendor) : ''} <span class="muted">с ${fmtTime(v.firstSeen)}</span>`).join('<br>')}${x.devices.length > 8 ? `<br>… и ещё ${x.devices.length - 8}` : ''}</td></tr>`).join('')}</table>` : ''}`;
    const agent = id => (S.st?.agents || []).find(a => a.id === id);
    const item = id => all.find(x => x.agentId === id);
    const again = () => this.sec();
    $$('[data-sl-open]').forEach(b => b.onclick = () => { const a = agent(b.dataset.slOpen); if (a) secLogModal(a); });
    $$('[data-sl-days]').forEach(b => b.onclick = () => { const a = agent(b.dataset.slDays); if (a) secLogDaysModal(a, item(a.id), again); });
    $$('[data-sl-filters]').forEach(b => b.onclick = () => { const a = agent(b.dataset.slFilters); if (a) secFiltersModal(a, again); });
  },
  // black list of the addresses that guessed passwords (blacklist.go)
  async bl() {
    const cid = S.blClient || 'all', to = S.blTimeout || 0;
    const qs = `client=${encodeURIComponent(cid)}&timeout=${to}`;
    let d;
    try { d = await api('GET', 'security/blacklist?' + qs); } catch (e) { if ($('#bl')) $('#bl').textContent = e.message; return; }
    const el = $('#bl'); if (!el) return;
    const items = d.items || [], ex = d.excluded || [];
    const typ = t => (t || []).map(x => x === 10 ? 'RDP' : x === 3 ? 'сеть' : x === 8 ? 'открытый пароль' : 'тип ' + x).join(', ');
    el.classList.remove('muted', 'small');
    el.innerHTML = `<div class="small muted" style="margin:4px 0 8px">Адреса из интернета, с которых агенты зафиксировали подбор паролей (порог — в «Настройках безопасности» ниже). Адрес хранится <b>${d.days} дн.</b> после последней попытки (настройка «Чёрный список: хранить адрес» ниже). Локальные адреса, «Не считать атакой», адреса, с которых подключаются агенты, и адреса узлов в список не попадают.</div>
      <div class="row" style="gap:6px;flex-wrap:wrap;margin-bottom:8px">
        <button class="btn primary" id="bl-zip" ${items.length ? '' : 'disabled'}>⬇ Скачать для MikroTik (архив с инструкцией)</button>
        <button class="btn" id="bl-rsc" ${items.length ? '' : 'disabled'} title="Только скрипт netmonitor-blacklist.rsc">⬇ .rsc</button>
        <button class="btn" id="bl-txt" ${items.length ? '' : 'disabled'} title="Адреса списком, по одному в строке — для других межсетевых экранов">⬇ .txt</button>
        <button class="btn" id="bl-copy" ${items.length ? '' : 'disabled'} title="Скопировать скрипт, чтобы вставить в New Terminal роутера">📋 Скопировать скрипт</button></div>
      <details class="small" style="margin-bottom:8px"><summary><b>Как добавить в MikroTik</b></summary><ol style="margin:6px 0 0 18px;padding:0">
        <li>Скачайте архив и распакуйте. В нём <span class="mono">netmonitor-blacklist.rsc</span>, <span class="mono">blacklist.txt</span> и <span class="mono">ИНСТРУКЦИЯ.txt</span>.</li>
        <li>Winbox → <b>Files</b> → перетащите <span class="mono">netmonitor-blacklist.rsc</span>.</li>
        <li><b>New Terminal</b>: <span class="mono" data-copy="/import file-name=netmonitor-blacklist.rsc" style="cursor:pointer" title="Скопировать">/import file-name=netmonitor-blacklist.rsc</span>. В конце появится «Zentrix CSL: addresses in ${esc(d.list)}: N».<br>Без файла: «📋 Скопировать скрипт» и вставьте текст в New Terminal.</li>
        <li>Скрипт заменяет записи списка <span class="mono">${esc(d.list)}</span>, которые добавил Zentrix CSL (ваши записи не трогает), и один раз добавляет первым правилом в <b>IP → Firewall → Raw</b> (prerouting) правило drop для этого списка. Так закрыт и роутер, и серверы за ним, в том числе RDP через dst-nat.</li>
        <li>Обновляйте: скачайте свежий файл и импортируйте снова (например, раз в неделю). Отменить всё: <span class="mono">/ip firewall raw remove [find comment="Zentrix CSL: drop bruteforce"]</span> и <span class="mono">/ip firewall address-list remove [find list=${esc(d.list)} comment~"^Zentrix CSL"]</span> (ваши записи списка останутся).</li></ol></details>
      ${items.length ? `<table class="small"><tr><th>Адрес</th><th>Попыток за час (макс.)</th><th>Серверы</th><th>Учётные записи</th><th>Первая — последняя попытка</th><th></th></tr>
        ${items.map(x => `<tr><td class="mono"><b>${esc(x.ip)}</b></td><td><b class="${x.peak >= 100 ? 'errc' : ''}">${x.peak}</b><div class="muted">${esc(typ(x.types))}</div></td>
          <td>${x.servers.map(esc).join('<br>')}</td><td>${esc(x.users.join(', ')) || '—'}</td><td>${fmtTime(x.first)} — ${fmtTime(x.last)}</td>
          <td><button class="btn sm" data-bl-ex="${esc(x.ip)}" title="Не блокировать и не считать атакой (адрес добавится в «Не считать атакой»)">Исключить</button></td></tr>`).join('')}</table>`
        : '<div class="muted">Атакующих адресов из интернета пока нет.</div>'}
      ${ex.length ? `<h3>Не попали в файл (${ex.length})</h3><table class="small">${ex.map(x => `<tr><td class="mono">${esc(x.ip)}</td><td>${x.peak} попыток/ч · ${x.servers.map(esc).join(', ')}</td><td class="muted">${esc(x.excluded)}</td></tr>`).join('')}</table>` : ''}`;
    const dl = ext => window.open(`/api/security/blacklist.${ext}?${qs}`, '_blank');
    if (items.length) {
      $('#bl-zip').onclick = () => dl('zip'); $('#bl-rsc').onclick = () => dl('rsc'); $('#bl-txt').onclick = () => dl('txt');
      $('#bl-copy').onclick = () => copy(d.script);
    }
    $$('[data-bl-ex]').forEach(b => b.onclick = async () => {
      const ip = b.dataset.blEx;
      if (!(await confirmBox(`Исключить ${ip}? Адрес добавится в «Не считать атакой» (настройки ниже на этой странице): он не попадёт в чёрный список и не будет вызывать тревогу о подборе паролей. С роутера адрес уберётся при следующем импорте.`, 'Исключить'))) return;
      await act(() => api('POST', 'security/blacklist/exclude', { ip }), 'Адрес исключён');
      this.bl(); this.form();
    });
  },
  // 1.0.129/1.0.130: повторные отказы и инвентарь шар — списки свёрнуты по клиенту
  async ua() {
    this.uaAt = Date.now();
    let d;
    try { d = await api('GET', 'security/users'); } catch (e) { if ($('#ua')) $('#ua').textContent = e.message; return; }
    const el = $('#ua'); if (!el) return;
    let h = '';
    if ((d.auditOff || []).length) h += `<div class="small" style="background:#fff6e5;border:1px solid #f0d9a8;border-radius:8px;padding:8px 10px;margin:6px 0">⚠ Аудит доступа к файлам, похоже, выключен: <b>${esc(d.auditOff.join(', '))}</b> — отказы в доступе не записываются. Включите «Аудит доступа к файлам» (успех и отказ): редактирование групповой политики → Конфигурация компьютера → Конфигурация Windows → Безопасность Windows → Локальные политики → Параметры аудита.</div>`;
    const groups = uaGroups(d);
    h += groups.length
      ? groups.map(uaGroupHTML).join('')
      : '<div class="small muted">Событий за 30 дней нет: агенты не присылали отказов, общие папки и задания планировщика не инвентаризированы.</div>';
    // setHTML: открытые группы клиентов не закрываются при перерисовке опросом
    setHTML(el, h);
  },
};

// --- страницы группировки по клиентам (1.0.130) ----------------------------
// #/security/clients — все клиенты со свёрнутыми списками; по имени клиента
// открывается новая вкладка (#/security/clients/<id>): все шары + отчёт.
views.uac = {
  async mount() {
    setView(`<div class="toolbar"><h1>📁 Клиенты — контроль действий</h1><span class="grow"></span><a class="btn" href="#/security">🛡 Безопасность</a></div>
      <p class="small muted">Все списки свёрнуты по клиенту. Нажатие на имя клиента открывает новую вкладку: все сетевые диски (общие папки) клиента и его отчёт. Внутри группы — списки только этого клиента.</p>
      <div class="card section" id="uac-card"><div id="uac" class="muted small">Загрузка…</div></div>`);
    await this.refresh();
  },
  async refresh() {
    const el = $('#uac'); if (!el) return;
    let d;
    try { d = await api('GET', 'security/users'); } catch (e) { if ($('#uac')) $('#uac').textContent = e.message; return; }
    const el2 = $('#uac'); if (!el2) return;
    const groups = uaGroups(d);
    // setHTML: открытые группы (details[open]) переживают перерисовку опросом
    setHTML(el2, groups.length
      ? groups.map(uaGroupHTML).join('')
      : '<div class="muted">Событий за 30 дней нет.</div>');
  },
};

// #/security/clients/<id> — «новая вкладка» по клику на клиента: все шары
// клиента и его отчёт (HTML-отчёт скачивается фильтрованным ?client=).
views.uacr = {
  async mount(cid) {
    this.cid = cid;
    const c = (S.st?.clients || []).find(x => x.id === cid);
    if (!c) {
      setView(`<div class="empty">Клиент не найден<br><br><a href="#/security/clients">← Все клиенты</a></div>`);
      return;
    }
    setView(`<div class="toolbar"><h1>📁 ${esc(c.name)} — шары и отчёт</h1><span class="grow"></span>
      <a class="btn" href="#/security/clients">← Клиенты</a><a class="btn" href="#/security">🛡 Безопасность</a></div>
      <div class="row" style="margin-bottom:10px"><button class="btn primary" id="uacr-rep" title="Интерактивный HTML-отчёт только по этому клиенту, скачивается файлом">📄 HTML-отчёт по клиенту</button><span class="small muted">шары, задания планировщика и отказы клиента — ниже</span></div>
      <div class="card section" id="uacr-card"><div id="uacr" class="muted small">Загрузка…</div></div>`);
    $('#uacr-rep').onclick = () => { location.href = '/api/security/users/report?client=' + encodeURIComponent(cid); };
    await this.refresh();
  },
  async refresh() {
    const el = $('#uacr'); if (!el) return;
    const cid = this.cid;
    const c = (S.st?.clients || []).find(x => x.id === cid);
    let d;
    try { d = await api('GET', 'security/users'); } catch (e) { if ($('#uacr')) $('#uacr').textContent = e.message; return; }
    const el2 = $('#uacr'); if (!el2) return;
    const dn = (d.denies || []).filter(x => x.clientId === cid);
    const sh = (d.shares || []).filter(x => x.clientId === cid);
    const tk = (d.tasks || []).filter(x => x.clientId === cid);
    let h = '';
    if (c && (d.auditOff || []).some(s => s.startsWith(c.name + ' · '))) {
      const off = d.auditOff.filter(s => s.startsWith(c.name + ' · '));
      h += `<div class="small" style="background:#fff6e5;border:1px solid #f0d9a8;border-radius:8px;padding:8px 10px;margin:6px 0">⚠ Аудит доступа к файлам, похоже, выключен: <b>${esc(off.join(', '))}</b> — отказы в доступе не записываются. Включите «Аудит доступа к файлам» (успех и отказ): редактирование групповой политики → Конфигурация компьютера → Конфигурация Windows → Безопасность Windows → Локальные политики → Параметры аудита.</div>`;
    }
    h += `<h3 style="margin-top:0">Все сетевые диски клиента (${sh.length})</h3>`;
    h += sh.length ? uaSharesTable(sh).replace(/^<h3>[^<]*<\/h3>/, '') : '<div class="small muted">Общие папки ещё не инвентаризированы — нужен агент Zentrix CSL на Windows-сервере.</div>';
    h += uaTasksTable(tk);
    h += uaDeniesTable(dn);
    setHTML(el2, h);
  },
};
// consoleUserModal: a new account (u = null), a new password (pass) or the clients and the note
function consoleUserModal(u, d, done, pass) {
  const cl = S.st?.clients || [];
  const min = d.minPassword || 8;
  const isNew = !u, sel = new Set((u && u.clients) || []);
  const pw = isNew || pass;
  const title = isNew ? 'Новая учётная запись консоли' : pass ? `Новый пароль «${u.login}»` : `Учётная запись «${u.login}»`;
  modal(`<h2>${esc(title)}</h2>
    ${isNew ? `<label class="f"><span>Логин (латинские буквы, цифры, «.», «-», «_»)</span><input id="cu-login" maxlength="32" autocomplete="off" autocapitalize="none" spellcheck="false"></label>` : ''}
    ${pw ? `<div class="grid2"><label class="f"><span>Пароль (не меньше ${min} символов)</span><input id="cu-pass" type="password" maxlength="128" autocomplete="new-password"></label>
      <label class="f"><span>Пароль ещё раз</span><input id="cu-pass2" type="password" maxlength="128" autocomplete="new-password"></label></div>
      <div class="row small" style="margin-top:6px"><button class="btn sm" id="cu-gen" type="button">🎲 Придумать пароль</button><span id="cu-gen-out" class="mono"></span></div>
      <p class="small muted">Пароль не хранится и больше нигде не показывается — запишите его или передайте администратору. Забытый пароль не восстановить: задайте новый.</p>` : ''}
    ${pass ? '' : `<label class="f"><span>Примечание (кто это, зачем)</span><input id="cu-note" maxlength="200" value="${esc((u && u.note) || '')}"></label>
      <div class="f" style="margin-top:8px"><span class="small muted">Действует на главных агентах</span>
        <label class="chk small" style="margin:4px 0"><input type="checkbox" id="cu-all" ${sel.size ? '' : 'checked'}> всех клиентов</label>
        <div id="cu-cl" class="small" style="max-height:200px;overflow:auto;${sel.size ? '' : 'display:none'}">${cl.length ? cl.map(c => `<label class="chk"><input type="checkbox" data-cu-cl="${esc(c.id)}" ${sel.has(c.id) ? 'checked' : ''}> ${esc(c.name)}</label>`).join('') : '<span class="muted">Клиентов нет</span>'}</div></div>`}
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" data-ui="close">Отмена</button><button class="btn primary" id="cu-ok">${isNew ? 'Создать' : 'Сохранить'}</button></div>`);
  if ($('#cu-all')) $('#cu-all').onchange = e => { $('#cu-cl').style.display = e.target.checked ? 'none' : ''; };
  if ($('#cu-gen')) $('#cu-gen').onclick = () => {
    const abc = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789', r = new Uint32Array(14);
    crypto.getRandomValues(r);
    const p = Array.from(r, x => abc[x % abc.length]).join('').replace(/(.{4})(?=.)/g, '$1-');
    $('#cu-pass').value = $('#cu-pass2').value = p;
    $('#cu-gen-out').innerHTML = `${esc(p)} <a data-copy="${esc(p)}" style="cursor:pointer">копировать</a>`;
  };
  setTimeout(() => { const f = $('#cu-login') || $('#cu-pass') || $('#cu-note'); if (f) f.focus(); }, 0);
  $('#cu-ok').onclick = async () => {
    const body = { op: isNew ? 'add' : pass ? 'password' : 'edit', id: u ? u.id : '' };
    if (isNew) body.login = $('#cu-login').value.trim().toLowerCase();
    if (pw) {
      body.password = $('#cu-pass').value;
      if (body.password.length < min) return toast(`Пароль: не меньше ${min} символов`, 'err');
      if (body.password !== $('#cu-pass2').value) return toast('Пароли не совпадают', 'err');
    }
    if (!pass) {
      body.note = $('#cu-note').value.trim();
      body.clients = $('#cu-all').checked ? [] : $$('[data-cu-cl]').filter(x => x.checked).map(x => x.dataset.cuCl);
      if (!$('#cu-all').checked && !body.clients.length) return toast('Выберите клиентов или «всех клиентов»', 'err');
    }
    $('#cu-ok').disabled = true;
    try {
      await act(() => api('POST', 'console-users', body), isNew ? 'Учётная запись создана — главные агенты получат её со следующим отчётом' : pass ? 'Пароль изменён — главные агенты получат его со следующим отчётом' : 'Сохранено');
      closeModal(); done();
    } catch (e) { $('#cu-ok').disabled = false; }
  };
}

// --- Контроль уязвимостей (1.0.306) -----------------------------------------
// #/security/vulns — подраздел «Безопасности»: какие роли подняты на серверах
// и как они защищены обновлениями и настройками (vulns.go). Здесь — сводка;
// подробный интерактивный отчёт по клиенту и за период открывается в новой
// вкладке (/api/security/vulns, графики — /vulns.js).
const VU_SHORT = { os: 'ОС без поддержки', wu: 'нет обновлений', wuerr: 'Центр обновления', reboot: 'ждёт перезагрузки', av: 'антивирус', amsi: 'AMSI выключен', rdp: 'RDP', audit: 'нет аудита', shadows: 'нет теневых копий', shares: 'папки открыты всем', kev: 'атакуемые уязвимости' };
views.vulns = {
  days: 30, client: '',
  async mount() {
    const cl = (S.st?.clients || []).slice().sort((a, b) => a.name.localeCompare(b.name, 'ru'));
    setView(`<div class="toolbar"><h1>🧩 Контроль уязвимостей</h1><span class="grow"></span>
      <select id="vu-client" title="Клиент"><option value="">Все клиенты</option>${cl.map(c => `<option value="${esc(c.id)}" ${c.id === this.client ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select>
      <select id="vu-days" title="Период отчёта">${[[7, 'Неделя'], [30, 'Месяц'], [90, 'Квартал'], [365, 'Год']].map(([d, t]) => `<option value="${d}" ${d === this.days ? 'selected' : ''}>${t}</option>`).join('')}</select>
      <button class="btn primary" id="vu-rep" title="Интерактивный отчёт в новой вкладке: роли, матрица защиты, динамика находок за период, эксплуатируемые уязвимости CISA KEV, журнал; печать в PDF">📊 Интерактивный отчёт</button>
      <button class="btn" id="vu-re" title="Проверить заново">⟳</button>
      <a class="btn" href="#/security">🛡 Безопасность</a><a class="btn" href="#/guide/vulns">? Как это работает</a></div>
      <p class="small muted" style="margin-top:0">Какие роли подняты на серверах (контроллер домена, 1С, SQL, RDP, файловый сервер, Hyper-V, IIS, Exchange, VMware ESXi…) и закрыты ли они обновлениями и настройками. Каждая находка — звено цепочки: маленькая брешь → вход злоумышленника → остановка бизнеса.</p>
      <div id="vu-kpi" class="vu-kpis"></div>
      <div class="card section"><div class="row"><h2 style="margin:0">Серверы — сначала самые уязвимые</h2><span class="grow"></span><input id="vu-find" placeholder="Поиск: сервер, клиент, роль" style="max-width:260px"></div><div id="vu-list" class="muted small">Проверяем серверы…</div></div>`);
    $('#vu-client').onchange = e => { this.client = e.target.value; this.load(); };
    $('#vu-days').onchange = e => { this.days = +e.target.value || 30; this.load(); };
    $('#vu-re').onclick = () => this.load();
    $('#vu-rep').onclick = () => window.open('/api/security/vulns?days=' + this.days + (this.client ? '&client=' + encodeURIComponent(this.client) : ''), '_blank', 'noopener');
    $('#vu-find').oninput = () => this.draw();
    await this.load();
  },
  async load() {
    let d;
    try { d = await api('GET', 'security/vulns.json?days=' + this.days + (this.client ? '&client=' + encodeURIComponent(this.client) : '')); } catch (e) { if ($('#vu-list')) $('#vu-list').textContent = e.message; return; }
    this.d = d;
    this.draw();
  },
  draw() {
    const d = this.d, el = $('#vu-list'); if (!d || !el) return;
    const roles = {}; (d.roles || []).forEach(r => { roles[r.id] = r; });
    const cl = {}; (d.clients || []).forEach(c => { cl[c.id] = c.name; });
    const hs = d.hosts || [];
    let crit = 0, warn = 0, sec = 0, bad = 0, sum = 0;
    hs.forEach(x => { crit += x.crit; warn += x.warn; sum += x.score; if (x.wu && x.wu.security > 0) sec++; if (x.score < 60) bad++; });
    const avg = hs.length ? Math.round(sum / hs.length) : 0;
    const k = (v, t, c) => `<div class="vu-kpi" style="--c:${c}"><b>${esc(String(v))}</b><span>${esc(t)}</span></div>`;
    $('#vu-kpi').innerHTML = k(hs.length, 'серверов под контролем', 'var(--accent)') + k(avg + ' / 100', 'средний балл защищённости', avg >= 90 ? 'var(--ok)' : avg >= 60 ? 'var(--warn)' : 'var(--err)') +
      k(bad, 'под угрозой (балл < 60)', 'var(--err)') + k(crit, 'критичных находок', 'var(--err)') + k(warn, 'важных находок', 'var(--warn)') + k(sec, 'ждут обновлений безопасности', 'var(--info)') +
      k((d.kev || []).length, 'атакуемых уязвимостей (CISA KEV) по ролям за период', '#c86bff');
    const q = ($('#vu-find')?.value || '').trim().toLowerCase();
    const list = hs.filter(x => !q || (x.host + ' ' + (cl[x.cid] || '') + ' ' + x.roles.map(r => (roles[r.id] || {}).title).join(' ')).toLowerCase().includes(q));
    el.classList.remove('muted', 'small');
    el.innerHTML = list.length ? `<table class="vu-tbl"><thead><tr><th>Балл</th><th>Сервер</th>${d.client ? '' : '<th>Клиент</th>'}<th>Роли</th><th>Находки</th><th>Обновления</th></tr></thead><tbody>${list.map(x => {
      const c = x.score >= 90 ? 'var(--ok)' : x.score >= 60 ? 'var(--warn)' : 'var(--err)';
      const bads = (x.checks || []).filter(ch => ch.s === 'crit' || ch.s === 'warn');
      const wu = x.wu ? (x.wu.security ? `<b style="color:var(--err)">${x.wu.security} безоп.</b> из ${x.wu.pending}` : x.wu.pending ? `${x.wu.pending} необяз.` : '<span style="color:var(--ok)">всё</span>') + (x.wu.last ? `<div class="small muted">посл. ${esc(x.wu.last)}</div>` : '') : '<span class="muted">—</span>';
      return `<tr><td><span class="vu-sc" style="--c:${c}">${x.score}</span></td><td><a href="#/agent/${esc(x.id)}"><b>${esc(x.host)}</b></a>${x.online ? '' : ' <span class="badge vip">нет связи</span>'}<div class="small muted">${esc(x.os || '')}</div></td>${d.client ? '' : `<td>${esc(cl[x.cid] || '—')}</td>`}
        <td>${x.roles.map(r => `<span class="badge" title="${esc((roles[r.id] || {}).risk || '')}">${esc((roles[r.id] || {}).title || r.id)}</span>`).join(' ')}</td>
        <td>${bads.length ? bads.map(ch => `<span class="badge ${ch.s === 'crit' ? 'high' : 'vip'}" title="${esc(ch.d)}">${esc(VU_SHORT[ch.id] || ch.id)}</span>`).join(' ') : '<span style="color:var(--ok)">✓ всё закрыто</span>'}</td><td>${wu}</td></tr>`;
    }).join('')}</tbody></table>` : '<div class="muted">Серверов нет</div>';
  },
};
