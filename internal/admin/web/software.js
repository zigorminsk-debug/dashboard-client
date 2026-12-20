// Installed software (software.go): the card of the agent page and the page
// «Инвентаризация» → «📦 Программы» (#/software, #/software/<query>).
const swEdit = () => typeof canEditServer !== 'function' || canEditServer();
const SW_ACT = { ok: 'ok', kms: 'warn', bad: 'err' };
const swPcs = n => { const m = n % 10, h = n % 100; return n + ' ' + (m === 1 && h !== 11 ? 'компьютер' : m >= 2 && m <= 4 && (h < 10 || h >= 20) ? 'компьютера' : 'компьютеров'); };
const swDate = d => d && d.length === 8 ? `${d.slice(6, 8)}.${d.slice(4, 6)}.${d.slice(0, 4)}` : '';
function swActBadges(list) {
  return (list || []).map(x => `<span class="badge ${SW_ACT[x.state] || ''}" title="${esc(x.detail || '')}">${esc(x.text)}</span>`).join(' ');
}
function swBanText(b) {
  return `${esc(b.name)}${b.version ? ' <span class="small muted">' + esc(b.version) + '</span>' : ''}
    ${b.portable ? '<span class="badge err">запущена без установки</span>' : b.running ? '<span class="badge err">запущена</span>' : '<span class="badge warn">установлена</span>'}
    ${b.user ? `<span class="small muted">для ${esc(b.user)}</span>` : ''}`;
}
// the card of the agent page (d — /api/agents/<id>)
function swCard(a, r, d) {
  const inv = r.software;
  // Linux-агент не ведёт опись программ Windows (см. wuCard в updates.js)
  if (a.source || !inv || /linux/i.test(r.os || '')) return '';
  const items = inv.items || [], bans = d.swBanned || [], act = d.activation || [];
  const btn = r.commandsEnabled && swEdit() ? `<button class="btn sm" data-cmd="sw-scan" title="Агент сразу составит опись программ и проверит активацию (до минуты)">⟳ Опись сейчас</button>` : '';
  // «🗑 Удалить» (деинсталляция, 1.0.175): только агент, знающий команду
  // sw-uninstall; строки «для одного пользователя» — без кнопки (агент ищет
  // запись в машинных hive, для чужого профиля удаление из службы не работает)
  const canUn = !!r.commandsEnabled && swEdit() && typeof verLess === 'function' && !verLess(r.agentVersion || '', '1.0.175');
  return `<div class="card" id="sw-card"><div class="row"><h2 class="grow" style="margin:0">📦 Программы <span class="muted small">${items.length}</span></h2>${btn}</div>
    <div class="kv" style="margin-top:8px">
      ${act.length ? `<div>Активация</div><div>${swActBadges(act)}${act.filter(x => x.state !== 'ok').map(x => `<div class="small muted">${esc(x.detail)}</div>`).join('')}</div>` : inv.actError ? `<div>Активация</div><div class="small muted">не удалось узнать: ${esc(inv.actError)}</div>` : ''}
      ${bans.length ? `<div>Запрещённые</div><div>${bans.map(b => `<div>⛔ ${swBanText(b)}</div>`).join('')}</div>` : ''}
      <div>Опись</div><div>${fmtTime(inv.checkedAt)}${inv.error ? `<div class="small errc">${esc(inv.error)}</div>` : ''}</div></div>
    ${items.length ? `<details style="margin-top:6px" id="sw-det"><summary class="small">Список программ (${items.length})</summary>
      <input id="sw-f" placeholder="Фильтр: название, издатель…" style="margin:6px 0;width:100%">
      <table id="sw-tbl"><tr><th>Программа</th><th>Версия</th><th>Издатель</th><th>Установлена</th>${canUn ? '<th></th>' : ''}</tr>
      ${items.map(i => `<tr data-q="${esc((i.name + ' ' + (i.publisher || '')).toLowerCase())}"><td class="small">${esc(i.name)}${i.user ? ` <span class="badge" title="Установлена только для этого пользователя">${esc(i.user)}</span>` : ''}</td>
        <td class="small mono">${esc(i.version || '')}</td><td class="small">${esc(i.publisher || '')}</td><td class="small" data-sort="${esc(i.installed || '')}">${swDate(i.installed)}</td>${canUn ? `<td>${i.user ? '' : `<button class="btn sm" data-cmd="sw-uninstall" data-arg="${esc(i.name)}" title="Удалить программу с компьютера: агент найдёт её в реестре Windows и запустит удаление (для MSI — тихую деинсталляцию). Нужен агент 1.0.175+. Результат — в «Последних командах»">🗑</button>`}</td>` : ''}</tr>`).join('')}</table></details>` : ''}
    <p class="small muted" style="margin:6px 0 0">Опись — раз в 6 часов. Поиск по всем компьютерам: <a href="#/software">Инвентаризация → 📦 Программы</a>. Запрещённые программы задаются в настройках (для всех клиентов) и в редактировании клиента.</p></div>`;
}
document.addEventListener('input', e => {
  if (!e.target || e.target.id !== 'sw-f') return;
  const q = e.target.value.trim().toLowerCase();
  $$('#sw-tbl tr[data-q]').forEach(tr => { tr.style.display = !q || tr.dataset.q.includes(q) ? '' : 'none'; });
});

// ---------------------------------------------------------------- «📦 Программы»
views.software = {
  client: '', q: '',
  mount(arg) {
    if (arg !== undefined) { try { this.q = decodeURIComponent(arg); } catch (e) { this.q = arg; } }
    const cl = S.st?.clients || [];
    setView(`<div class="toolbar"><h1>Программы на компьютерах</h1>
      <a class="btn sm" href="#/inventory" title="Серверы, компьютеры, ИБП, принтеры">▥ Оборудование</a><span class="grow"></span>
      <input id="sw-q" placeholder="Найти программу: AnyDesk, 1С, Office…" style="width:260px" value="${esc(this.q)}">
      <select id="sw-cl" style="width:200px"><option value="">Все клиенты</option>${cl.map(c => `<option value="${esc(c.id)}" ${c.id === this.client ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select>
      <a class="btn" id="sw-csv" title="Таблица для Excel (CSV, разделитель «;»): программы всех компьютеров или только найденные">⤓ Excel (CSV)</a></div><div id="live"></div>`);
    const csv = () => { $('#sw-csv').href = `/api/software.csv?client=${encodeURIComponent(this.client)}&q=${encodeURIComponent(this.q)}`; };
    csv();
    let tm;
    $('#sw-q').oninput = e => { this.q = e.target.value; csv(); clearTimeout(tm); tm = setTimeout(() => this.refresh(), 300); };
    $('#sw-cl').onchange = e => { this.client = e.target.value; csv(); this.refresh(); };
    this.refresh();
  },
  async refresh() {
    const g = S.gen;
    let d;
    try { d = await api('GET', `software?client=${encodeURIComponent(this.client)}&q=${encodeURIComponent(this.q.trim())}`); } catch (e) { $('#live').textContent = e.message; return; }
    if (g !== S.gen || S.view !== 'software') return;
    this.d = d;
    this.draw();
  },
  draw() {
    const d = this.d, comps = d.computers || [], one = !!this.client;
    const rep = comps.filter(c => c.reported), bans = comps.filter(c => (c.banned || []).length);
    const actBad = comps.filter(c => (c.activation || []).some(x => x.state !== 'ok'));
    const clientTd = c => one ? '' : `<td><a href="#/client/${esc(c.clientId)}">${esc(c.client)}</a></td>`;
    const clientTh = one ? '' : '<th>Клиент</th>';
    const pc = c => `<a href="#/agent/${esc(c.agentId)}">${esc(c.agent)}</a>${c.online ? '' : ' <span class="badge" title="Агент сейчас не на связи — данные последней описи">не на связи</span>'}`;
    let main;
    if (d.query) {
      const l = d.installs || [];
      main = `<div class="card"><h2>«${esc(d.query)}»: ${l.length ? swPcs(new Set(l.map(x => x.agentId)).size) : 'не найдено'}</h2>
        ${l.length ? `<table><thead><tr><th>Компьютер</th>${clientTh}<th>Программа</th><th>Версия</th><th>Издатель</th><th>Установлена</th><th>Состояние</th></tr></thead><tbody>
        ${l.map(x => `<tr><td>${pc(x)}</td>${clientTd(x)}<td>${esc(x.name)}${x.user ? ` <span class="badge" title="Только для этого пользователя">${esc(x.user)}</span>` : ''}</td>
          <td class="small mono">${esc(x.version || '')}</td><td class="small">${esc(x.publisher || '')}</td><td class="small" data-sort="${esc(x.installed || '')}">${swDate(x.installed)}</td>
          <td>${x.portable ? '<span class="badge warn" title="Программа не установлена, но была запущена во время описи (переносная версия)">запущена без установки</span>' : x.running ? '<span class="badge info">запущена</span>' : ''}${x.banned ? ' <span class="badge err">запрещена</span>' : ''}</td></tr>`).join('')}</tbody></table>` : `<p class="small muted">Ищется по названию и издателю среди установленных программ и по именам запущенных процессов (переносные версии без установки).</p>`}
        ${d.truncated ? '<p class="small muted">Показаны первые 3000 — уточните запрос или скачайте CSV.</p>' : ''}</div>`;
    } else {
      const p = d.programs || [];
      main = `<div class="card"><h2>Все программы <span class="muted small">${p.length}</span></h2>
        ${p.length ? `<table><thead><tr><th>Программа</th><th>Издатель</th><th>Компьютеров</th><th>Версии</th></tr></thead><tbody>
        ${p.map(x => `<tr><td><a href="#/software/${encodeURIComponent(x.name)}" title="Где установлена">${esc(x.name)}</a>${x.banned ? ' <span class="badge err">запрещена</span>' : ''}</td><td class="small">${esc(x.publisher || '')}</td>
          <td data-sort="${x.count}">${x.count}</td><td class="small mono">${esc((x.versions || []).join(', '))}</td></tr>`).join('')}</tbody></table>`
        : `<div class="muted">Описей программ пока нет.</div><p class="small muted">Опись присылают агенты 1.0.48 и новее — раз в 6 часов, первая через 4 минуты после запуска службы. Агенты обновляются автоматически.</p>`}
        ${d.truncated ? '<p class="small muted">Показаны первые 2000.</p>' : ''}</div>`;
    }
    $('#live').innerHTML = `<div class="tiles">
        <div class="tile"><b>${rep.length}<small class="muted" style="font-size:15px"> / ${comps.length}</small></b><span>компьютеров с описью программ</span></div>
        <div class="tile ${bans.length ? 'err' : ''}"><b>${bans.length}</b><span>с запрещёнными программами</span></div>
        <div class="tile ${actBad.length ? 'warn' : ''}"><b>${actBad.length}</b><span>с проблемами активации Windows / Office</span></div></div>
      ${bans.length ? `<div class="card"><h2>⛔ Запрещённые программы</h2><table><thead><tr><th>Компьютер</th>${clientTh}<th>Что найдено</th></tr></thead><tbody>
        ${bans.map(c => `<tr><td>${pc(c)}</td>${clientTd(c)}<td>${c.banned.map(b => `<div>${swBanText(b)}</div>`).join('')}</td></tr>`).join('')}</tbody></table>
        <p class="small muted">Список запрещённых: Настройки → «Программы на компьютерах» (для всех клиентов) и редактирование клиента → «📦 Программы» (свои запреты и исключения).</p></div>` : ''}
      ${actBad.length ? `<div class="card"><h2>🔑 Активация Windows и Office</h2><table><thead><tr><th>Компьютер</th>${clientTh}<th>Состояние</th><th>Подробно</th></tr></thead><tbody>
        ${actBad.map(c => `<tr><td>${pc(c)}</td>${clientTd(c)}<td>${swActBadges(c.activation)}</td><td class="small muted">${esc(c.activation.filter(x => x.state !== 'ok').map(x => x.detail).join('; '))}</td></tr>`).join('')}</tbody></table></div>` : ''}
      ${main}
      <details class="card"><summary><b>Компьютеры</b> <span class="muted small">${comps.length}</span></summary>
        <table><thead><tr><th>Компьютер</th>${clientTh}<th>ОС</th><th>Программ</th><th>Активация</th><th>Опись</th></tr></thead><tbody>
        ${comps.map(c => `<tr><td>${pc(c)}</td>${clientTd(c)}<td class="small">${esc(c.os || '')}</td><td data-sort="${c.reported ? c.count : -1}">${c.reported ? c.count : '<span class="muted small">нет (агент старше 1.0.48 или опись ещё не готова)</span>'}</td>
          <td>${swActBadges(c.activation)}</td><td class="small" data-sort="${esc(c.checkedAt || '')}">${c.checkedAt ? fmtTime(c.checkedAt) : '—'}${c.error ? `<div class="errc">${esc(c.error)}</div>` : ''}</td></tr>`).join('')}</tbody></table></details>`;
    if (typeof fitTables === 'function') fitTables();
  }
};
