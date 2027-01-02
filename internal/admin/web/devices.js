'use strict';
// ---------------------------------------------------------------- UPS, printers, inventory
// 1.0.21 (item 10 of the plan). Hosts of the kinds «ИБП» and «Принтер / МФУ»
// with «Опрос по SNMP» (status.dev, devices.go), UPSes on USB of an agent's
// server (report.ups) and the page «Инвентаризация» (#/inventory,
// /api/inventory, inventory.go).
const UPS_BATT = { normal: 'норма', low: 'разряжена', depleted: 'разряжена полностью', unknown: 'неизвестно' };
const PRN_STATUS = { idle: 'готов', printing: 'печатает', warmup: 'прогрев', other: 'другое', unknown: 'неизвестно' };
const INV_ICON = { server: '🖥', pc: '💻', esxi: '🧱', bmc: '🔧', ssh: '🖥', ups: '🔋', printer: '🖨', lan: '🔌', router: '📶', switch: '🔀', managed_switch: '🔀', nas: '🗄', camera: '📹', nvr: '📼', ip_pbx: '☎️', ip_phone: '📞' };
const INV_STATE = { ok: ['ok', 'в порядке'], warn: ['warn', 'внимание'], err: ['err', 'проблема'] };

function upsClass(u) {
  if (u.fault || (u.onBattery && (u.batteryStatus === 'low' || u.batteryStatus === 'depleted'))) return 'err';
  if (u.onBattery || u.replaceBattery || u.overload || u.selfTest === 'failed' || (u.alarms || []).length) return 'warn';
  return 'ok';
}
function upsShort(u) {
  if (u.fault) return 'неисправность';
  if (u.onBattery) return 'от батареи' + (u.batteryPct >= 0 ? ' · ' + u.batteryPct + '%' : '') + (u.runtimeMin >= 0 ? ' · ' + u.runtimeMin + ' мин' : '');
  if (u.replaceBattery) return 'замените батарею';
  return 'от сети' + (u.loadPct >= 0 ? ' · нагрузка ' + u.loadPct + '%' : '');
}
// vendorModel: «HP» + «HP LaserJet …» → «HP LaserJet …».
function vendorModel(v, m) { return v && m && m.toLowerCase().startsWith(v.toLowerCase()) ? m : [v, m].filter(Boolean).join(' '); }
function lowPct() { return S.st?.settings?.printerLowPct || 10; }
function supplyClass(s) {
  if (s.waste) return s.pct >= 90 ? 'err' : s.pct >= 75 ? 'warn' : 'ok';
  return s.pct === 0 ? 'err' : s.pct > 0 && s.pct <= lowPct() ? 'warn' : 'ok';
}
function printerClass(p) {
  const bad = ['jam', 'door', 'nopaper', 'trayEmpty', 'notoner', 'service', 'offline', 'supplyMissing', 'outputFull'];
  if ((p.errors || []).some(e => bad.includes(e))) return 'err';
  if ((p.errors || []).length || (p.supplies || []).some(s => supplyClass(s) !== 'ok')) return 'warn';
  return 'ok';
}
function printerShort(p) {
  const low = (p.supplies || []).filter(s => !s.waste && s.pct >= 0 && (s.kind === 'toner' || s.kind === 'ink')).sort((a, b) => a.pct - b.pct)[0];
  return (PRN_STATUS[p.status] || p.status || '') + (low ? ` · ${low.color || low.name} ${low.pct}%` : '') + ((p.errors || []).length ? ' · ошибок: ' + p.errors.length : '');
}

// devBadge: the line on the host tile.
function devBadge(h) {
  if (h.kind !== 'ups' && h.kind !== 'printer') return '';
  if (!h.snmp) return '<div class="small"><span class="badge" title="Включите «Опрос по SNMP» в карточке узла — Zentrix CSL покажет заряд батареи, нагрузку, тонер и ошибки">SNMP выключен</span></div>';
  const d = h.status?.dev;
  if (!d) return '<div class="small"><span class="badge" title="Первый опрос по SNMP ещё не выполнен (для узлов «через агента» — 1–2 минуты после сохранения)">SNMP: ожидание</span></div>';
  const err = d.error ? ` <span class="badge err" title="${esc(d.error)}">нет ответа SNMP</span>` : '';
  if (d.ups) return `<div class="small"><span class="badge ${upsClass(d.ups)}">🔋 ${esc(upsShort(d.ups))}</span>${err}</div>`;
  if (d.printer) return `<div class="small"><span class="badge ${printerClass(d.printer)}">🖨 ${esc(printerShort(d.printer))}</span>${err}</div>`;
  return `<div class="small">${err}</div>`;
}

function upsKV(u) {
  const kv = (k, v) => v || v === 0 ? `<div>${k}</div><div>${v}</div>` : '';
  return `<div class="kv">
    ${kv('Модель', esc(vendorModel(u.manufacturer, u.model)))}${kv('Серийный №', esc(u.serial || ''))}${kv('Прошивка', esc(u.firmware || ''))}
    ${kv('Питание', u.onBattery ? '<span class="badge warn">от батареи</span>' : '<span class="badge ok">от сети</span>')}
    ${kv('Батарея', `${u.batteryPct >= 0 ? u.batteryPct + '% · ' : ''}${esc(UPS_BATT[u.batteryStatus] || u.batteryStatus || '—')}${u.replaceBattery ? ' <span class="badge err">замените батарею</span>' : ''}`)}
    ${u.batteryPct >= 0 ? kv('Заряд', bar(u.batteryPct, 50, 25, true)) : ''}
    ${u.runtimeMin >= 0 ? kv('Автономия', u.runtimeMin + ' мин') : ''}
    ${u.loadPct >= 0 ? kv('Нагрузка', bar(u.loadPct, 75, 90) + `<span class="small">${u.loadPct}%${u.overload ? ' <span class="badge err">перегрузка</span>' : ''}</span>`) : ''}
    ${u.inputV ? kv('Вход / выход', `${u.inputV.toFixed(0)} В / ${(u.outputV || 0).toFixed(0)} В`) : ''}
    ${u.tempC ? kv('Температура батареи', u.tempC.toFixed(0) + ' °C') : ''}
    ${kv('Батарея установлена', esc(u.batteryDate || ''))}
    ${u.selfTest ? kv('Самотест', (u.selfTest === 'ok' ? '<span class="badge ok">пройден</span>' : '<span class="badge err">не пройден</span>') + (u.selfTestDate ? ' ' + esc(u.selfTestDate) : '')) : ''}
    ${u.fault ? kv('Состояние', '<span class="badge err">неисправность ИБП</span>') : ''}
    ${(u.alarms || []).length ? kv('Аварии', u.alarms.map(a => `<span class="badge warn">${esc(a)}</span>`).join(' ')) : ''}
  </div>`;
}
function printerKV(p) {
  const kv = (k, v) => v ? `<div>${k}</div><div>${v}</div>` : '';
  const sup = (p.supplies || []).map(s => {
    const lvl = s.pct >= 0 ? `${bar(s.waste ? s.pct : 100 - s.pct, s.waste ? 75 : 100 - lowPct(), s.waste ? 90 : 100)}<span class="small">${s.waste ? 'заполнен ' : 'осталось '}${s.pct}%</span>`
      : `<span class="small muted">${s.pct === -2 ? 'есть (принтер не сообщает сколько)' : s.pct === -3 ? 'не установлен' : 'неизвестно'}</span>`;
    return `<tr><td>${esc(s.name)}<div class="small muted">${esc({ toner: 'тонер', ink: 'чернила', drum: 'фотобарабан', waste: 'отработанный тонер', fuser: 'печка', other: '' }[s.kind] || '')}${s.color ? ' · ' + esc(s.color) : ''}</div></td><td style="width:45%">${lvl}</td></tr>`;
  }).join('');
  return `<div class="kv">${kv('Модель', esc(vendorModel(p.manufacturer, p.model)))}${kv('Серийный №', esc(p.serial || ''))}
    ${kv('Состояние', `<span class="badge ${printerClass(p)}">${esc(PRN_STATUS[p.status] || p.status || '—')}</span>`)}
    ${(p.errors || []).length ? kv('Ошибки', p.errors.map(e => `<span class="badge warn">${esc(PRN_ERR[e] || e)}</span>`).join(' ')) : ''}
    ${kv('На панели', esc(p.console || ''))}${p.pages ? kv('Счётчик страниц', p.pages.toLocaleString('ru-RU')) : ''}</div>
    ${sup ? `<table style="margin-top:8px"><tr><th>Расходный материал</th><th>Уровень</th></tr>${sup}</table>` : ''}`;
}
const PRN_ERR = { lowpaper: 'мало бумаги', nopaper: 'нет бумаги', lowtoner: 'мало тонера', notoner: 'закончился тонер', door: 'открыта крышка', jam: 'замятие бумаги', offline: 'offline', service: 'требуется обслуживание', trayMissing: 'нет лотка', outputMissing: 'нет выходного лотка', supplyMissing: 'не установлен расходник', outputNearFull: 'выходной лоток почти полон', outputFull: 'выходной лоток полон', trayEmpty: 'лоток пуст', maintenance: 'плановое обслуживание' };

// devHTML: the section of the host details window.
function devHTML(h) {
  if (h.kind !== 'ups' && h.kind !== 'printer') return '';
  const title = h.kind === 'ups' ? 'ИБП' : 'Принтер';
  if (!h.snmp) return `<h3>${title}</h3><div class="small muted">Включите «Опрос по SNMP v2c» в карточке узла (Клиенты → Изменить). На ИБП нужна сетевая карта (APC Network Management Card, Eaton Network-M2, Ippon NMC), SNMP v1/v2c с community только для чтения.</div>`;
  const d = h.status?.dev;
  if (!d) return `<h3>${title}</h3><div class="small muted">Опрос ещё не выполнялся. ${h.conn === 'agent' ? 'Устройство опрашивает агент клиента (1.0.20+): данные придут со следующим отчётом.' : 'Первый опрос — в течение минуты после сохранения.'}</div>`;
  return `<h3>${title} <span class="small muted">— опрос ${d.via ? esc(d.via) : 'с этого компьютера'}, ${fmtTime(d.at, true)}</span></h3>
    ${d.error ? `<div class="pre small" style="color:var(--err)">${esc(d.error)}</div>` : ''}
    ${d.ups ? upsKV(d.ups) + battDeadlineBtn(h.clientId || ((S.st?.clients || []).find(c => (c.hosts || []).some(x => x.id === h.id)) || {}).id, h.name, d.ups) : ''}${d.printer ? printerKV(d.printer) : ''}`;
}

// battDeadlineBtn: «＋ Напомнить о замене батареи» → a «Сроки» entry.
function battDeadlineBtn(clientId, name, u) {
  if (!clientId || typeof dlEdit !== 'function') return '';
  return `<button class="btn sm" style="margin-top:8px" data-batt="${esc(JSON.stringify({ c: clientId, n: name || u.model || 'ИБП', d: u.batteryDate || '' }))}" title="Батарея ИБП служит 3–5 лет: добавить в «Сроки» напоминание о плановой замене">＋ Напомнить о замене батареи</button>`;
}
// battDate: «03/14/2023», «03/14/23», «2023-03-14» → ISO date + 4 years.
function battDue(s) {
  let m = /^(\d{1,2})\/(\d{1,2})\/(\d{2,4})$/.exec(s || ''), y, mo, d;
  if (m) { mo = +m[1]; d = +m[2]; y = +m[3]; if (y < 100) y += 2000; }
  else if ((m = /^(\d{4})-(\d{2})-(\d{2})/.exec(s || ''))) { y = +m[1]; mo = +m[2]; d = +m[3]; }
  else return '';
  return `${y + 4}-${pad(mo)}-${pad(Math.min(d, 28))}`;
}
document.addEventListener('click', e => {
  const b = e.target.closest('[data-batt]'); if (!b) return;
  const x = JSON.parse(b.dataset.batt);
  closeModal();
  dlEdit(x.c, null, () => toast('Напоминание добавлено в «Сроки»'), {
    kind: 'warranty', title: 'Замена батареи: ' + x.n, date: battDue(x.d), repeat: '', warnDays: 30,
    notes: x.d ? `Батарея установлена ${x.d} (по данным ИБП). Ресурс — обычно 3–5 лет.` : 'Ресурс батареи — обычно 3–5 лет. Укажите дату по наклейке на батарее.'
  });
});

// devTestModal: the result of «Проверить SNMP» for a UPS / printer.
function devTestModal(h, r) {
  modal(`<h2>SNMP: ${esc(h.name || h.address)}</h2><p style="color:var(--ok)">✔ Устройство отвечает</p>
    ${r.ups ? upsKV(r.ups) : ''}${r.printer ? printerKV(r.printer) : ''}
    <p class="small muted">После сохранения карточки Zentrix CSL будет опрашивать устройство раз в минуту; тревоги — в общем списке и в Telegram.</p>
    <div class="row" style="justify-content:flex-end"><button class="btn primary" data-ui="close">OK</button></div>`);
}

// upsAgentCard: UPSes on USB of the agent's server (agent page).
function upsAgentCard(r) {
  const l = r.ups || [];
  if (!l.length) return '';
  return `<div class="card"><h2>ИБП (USB)</h2>${l.map(u => upsKV(u)).join('<hr>')}
    <div class="small muted">ИБП подключён к этому серверу кабелем USB (данные Windows: Win32_Battery и состояние питания). Заряд и автономию Windows знает не для всех моделей; для полной картины подключите сетевую карту ИБП и добавьте его узлом «ИБП».</div></div>`;
}

// ---------------------------------------------------------------- «Инвентаризация»
views.inventory = {
  client: '', lan: false, type: '', q: '', stale: false,
  mount() {
    const cl = S.st?.clients || [];
    setView(`<div class="toolbar"><h1>Инвентаризация</h1><a class="btn sm" href="#/software" title="Установленные программы всех компьютеров: поиск, запрещённые программы, активация Windows и Office">📦 Программы</a><span class="grow"></span>
      <input id="inv-q" placeholder="Поиск: модель, серийный номер, имя…" style="width:240px" value="${esc(this.q)}">
      <select id="inv-type" style="width:170px"><option value="">Всё оборудование</option>${Object.entries({ server: 'Серверы', pc: 'Компьютеры', ip_pbx: 'IP-АТС / IP-станции', ip_phone: 'IP-телефоны', router: 'Маршрутизаторы', switch: 'Управляемые коммутаторы', managed_switch: 'Управляемые коммутаторы (SNMP)', camera: 'IP-камеры', nvr: 'Видеорегистраторы', nas: 'NAS', esxi: 'ESXi', bmc: 'iDRAC / iLO', ups: 'ИБП', printer: 'Принтеры', lan: 'Прочие устройства' }).map(([k, t]) => `<option value="${k}" ${k === this.type ? 'selected' : ''}>${t}</option>`).join('')}</select>
      <select id="inv-cl" style="width:200px"><option value="">Все клиенты</option>${cl.map(c => `<option value="${esc(c.id)}" ${c.id === this.client ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select>
      <label class="chk" title="Добавить устройства, найденные сканированием сети агентами (без мониторинга)"><input type="checkbox" id="inv-lan" ${this.lan ? 'checked' : ''}> + найденные в сети</label>
      <a class="btn" id="inv-csv" title="Таблица для Excel (CSV, разделитель «;»)">⤓ Excel (CSV)</a>
      <a class="btn" id="inv-rep" title="Печатный отчёт по выбранному клиенту: оборудование, программы и активация, обновления Windows, сроки, активные проблемы. С печатью и отправкой по почте">📄 Отчёт</a></div><div id="live"></div>`);
    const csv = () => { $('#inv-csv').href = `/api/inventory.csv?client=${encodeURIComponent(this.client)}${this.lan ? '&lan=1' : ''}`; };
    csv();
    $('#inv-rep').onclick = () => window.open(`/api/inventory/report?client=${encodeURIComponent(this.client)}`, '_blank');
    $('#inv-cl').onchange = e => { this.client = e.target.value; csv(); this.refresh(); };
    $('#inv-lan').onchange = e => { this.lan = e.target.checked; csv(); this.refresh(); };
    $('#inv-type').onchange = e => { this.type = e.target.value; this.draw(); };
    $('#inv-q').oninput = e => { this.q = e.target.value; this.draw(); };
    this.refresh();
  },
  async refresh() {
    const g = S.gen;
    let d;
    try { d = await api('GET', `inventory?client=${encodeURIComponent(this.client)}${this.lan ? '&lan=1' : ''}`); } catch (e) { $('#live').textContent = e.message; return; }
    if (g !== S.gen || S.view !== 'inventory') return;
    this.items = d.items || [];
    this.draw();
  },
  draw() {
    const all = this.items || [];
    const q = this.q.trim().toLowerCase();
    const stale = all.filter(it => it.stale);
    if (!stale.length) this.stale = false;
    const items = all.filter(it => (!this.stale || it.stale) && (!this.type || it.type === this.type) && (!q || [it.name, it.model, it.vendor, it.serial, it.address, it.client, it.software].join(' ').toLowerCase().includes(q)));
    const n = t => all.filter(it => it.type === t).length;
    $('#live').innerHTML = `<div class="tiles">
        <div class="tile"><b>${n('server') + n('esxi') + n('bmc') + n('ssh')}</b><span>серверов</span></div>
        <div class="tile"><b>${n('pc')}</b><span>компьютеров с агентом</span></div>
        <div class="tile go ${stale.length ? 'warn' : ''}" id="inv-stale" title="Рабочие компьютеры, которые не выходили на связь дольше порога из Настроек («Рабочий компьютер давно не на связи, дней»). Щёлкните, чтобы показать только их."><b>${stale.length}</b><span>${this.stale ? '✓ ' : ''}давно не на связи</span></div>
        <div class="tile ${all.some(it => it.type === 'ups' && it.state !== 'ok') ? 'warn' : ''}"><b>${n('ups')}</b><span>ИБП</span></div>
        <div class="tile ${all.some(it => it.type === 'printer' && it.state !== 'ok') ? 'warn' : ''}"><b>${n('printer')}</b><span>принтеров</span></div></div>
      <div class="card">${items.length ? `<table><thead><tr><th>Устройство</th>${this.client ? '' : '<th>Клиент</th>'}<th>Модель</th><th>Серийный №</th><th>ПО / прошивка</th><th>Характеристики</th><th>Данные на</th></tr></thead><tbody>
        ${items.map(it => `<tr><td>${INV_ICON[it.type] || '⚙'} ${it.link ? `<a href="${esc(it.link)}">${esc(it.name)}</a>` : esc(it.name)} ${it.stale ? `<span class="badge warn" title="Не выходил на связь ${esc(String(it.offDays))} дн.: проверьте, не сломан ли компьютер, не заменён ли и не переустановлена ли Windows без агента">давно не на связи: ${esc(String(it.offDays))} дн.</span>` : it.off ? '<span class="badge" title="Рабочий компьютер выключен или не на связи — это нормально">выключен</span>' : it.state ? `<span class="badge ${INV_STATE[it.state][0]}">${INV_STATE[it.state][1]}</span>` : ''}<div class="small muted">${esc(it.typeName)}${it.address ? ' · ' + esc(it.address) : ''}</div></td>
          ${this.client ? '' : `<td><a href="#/client/${esc(it.clientId)}">${esc(it.client)}</a></td>`}
          <td>${esc(vendorModel(it.vendor, it.model) || '—')}</td><td class="mono small">${esc(it.serial || '—')}</td><td class="small">${esc(it.software || '')}</td>
          <td class="small">${esc(it.details || '')}${it.type === 'ups' && it.clientId ? ' ' + battDeadlineBtn(it.clientId, it.name, { batteryDate: it.batteryDate, model: it.model }).replace('margin-top:8px', 'margin-top:2px') : ''}</td>
          <td class="small muted" data-sort="${it.seen ? -new Date(it.seen) : ''}">${it.seen ? fmtTime(it.seen) : '—'}</td></tr>`).join('')}</tbody></table>`
        : `<div class="muted">${all.length ? 'Ничего не найдено.' : 'Оборудования пока нет.'}</div><p class="small muted">Сюда автоматически попадает всё, что знает Zentrix CSL: компьютеры и серверы с агентом, IP-АТС/IP-станции, IP-телефоны, маршрутизаторы, управляемые коммутаторы, IP-камеры и видеорегистраторы (при регистрации как узлов клиента), NAS, ESXi и iDRAC/iLO, ИБП и принтеры. IP-адрес, доступность, TCP-порты и HTTP-проверки задаются в карточке узла; специализированные SNMP-метрики зависят от типа устройства и поддерживаемого профиля. Отметьте «+ найденные в сети», чтобы добавить устройства из сканирования сети агентами.</p>`}</div>`;
    if ($('#inv-stale')) $('#inv-stale').onclick = () => { if (stale.length) { this.stale = !this.stale; this.draw(); } };
    if (typeof fitTables === 'function') fitTables();
  }
};
