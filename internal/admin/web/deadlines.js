'use strict';
// ---------------------------------------------------------------- deadlines
// «Сроки» (#/deadlines, 1.0.20): licences, contracts, warranties and
// subscriptions entered by hand + SSL certificates and domains found by
// Zentrix CSL. Reminders: 30 → 14 → 7 days (Настройки) or «за N дней» of the
// entry. Server side: internal/admin/deadlines.go, /api/deadlines.
const DL_KINDS = [['license', '🔑 Лицензия'], ['contract', '📄 Договор'], ['warranty', '🛡 Гарантия'], ['payment', '💳 Оплата / подписка'], ['other', '📅 Другое']];
const DL_ICON = { license: '🔑', contract: '📄', warranty: '🛡', payment: '💳', other: '📅', cert: '🔒', domain: '🌐' };
const DL_REPEAT = { '': 'не повторяется', month: 'каждый месяц', quarter: 'каждый квартал', year: 'каждый год' };
const DL_STATE = { expired: 'err', crit: 'err', warn: 'warn', ok: 'ok' };

function dlDate(s) { const [y, m, d] = s.split('-'); return `${d}.${m}.${y}`; }
function dlLeft(it) {
  if (it.daysLeft < 0) return `истёк ${-it.daysLeft} дн. назад`;
  if (it.daysLeft === 0) return 'истекает сегодня';
  if (it.daysLeft === 1) return 'завтра';
  return `через ${it.daysLeft} дн.`;
}

// dlTable: the rows of the calendar; withClient — the common page.
function dlTable(items, withClient) {
  if (!items.length) return '';
  return `<table><thead><tr><th>Дата</th><th>Осталось</th>${withClient ? '<th>Клиент</th>' : ''}<th>Что</th><th></th></tr></thead><tbody>${items.map(it => `<tr>
    <td class="mono">${dlDate(it.date)}</td>
    <td><span class="badge ${DL_STATE[it.state]}">${dlLeft(it)}</span></td>
    ${withClient ? `<td><a href="#/client/${esc(it.clientId)}">${esc(it.client)}</a></td>` : ''}
    <td>${DL_ICON[it.kind] || '📅'} <b>${esc(it.title)}</b> <span class="small muted">${esc(it.kindName || '')}${it.repeat ? ' · ' + DL_REPEAT[it.repeat] : ''}${it.detail ? ' · ' + esc(it.detail) : ''}${it.auto ? ' · проверяется автоматически' : ''}</span>
      ${it.notes ? `<div class="small muted">${esc(it.notes)}</div>` : ''}</td>
    <td style="white-space:nowrap;text-align:right">${it.auto ? '' : `${it.state !== 'ok' ? `<button class="btn sm primary" data-dl-renew="${esc(it.clientId)}/${esc(it.id)}">✓ Продлено</button> ` : ''}<button class="btn sm" data-dl-edit="${esc(it.clientId)}/${esc(it.id)}" title="Изменить">✎</button> <button class="btn sm danger" data-dl-rm="${esc(it.clientId)}/${esc(it.id)}" title="Удалить">✕</button>`}</td></tr>`).join('')}</tbody></table>`;
}

// dlEdit opens the add / edit form; done() is called after saving.
function dlEdit(clientId, it, done, preset) {
  const cl = S.st?.clients || [];
  const d = it || preset || { kind: 'license', title: '', date: '', repeat: '', warnDays: 0, notes: '' };
  modal(`<h2>${it ? 'Изменить срок' : 'Новый срок'}</h2>
    <div class="grid2">
      <label class="f"><span>Клиент</span><select id="dl-client" ${it ? 'disabled' : ''}>${cl.map(c => `<option value="${esc(c.id)}" ${c.id === clientId ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select></label>
      <label class="f"><span>Тип</span><select id="dl-kind">${DL_KINDS.map(([k, t]) => `<option value="${k}" ${k === d.kind ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
    </div>
    <label class="f"><span>Что истекает</span><input id="dl-title" value="${esc(d.title)}" placeholder="1С:Предприятие ПРОФ, 10 пользователей · Kaspersky на 25 ПК · договор с провайдером"></label>
    <div class="grid3">
      <label class="f"><span>Действует до</span><input type="date" id="dl-date" value="${esc(d.date)}"></label>
      <label class="f"><span>Повтор</span><select id="dl-repeat">${Object.entries(DL_REPEAT).map(([k, t]) => `<option value="${k}" ${k === (d.repeat || '') ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
      <label class="f" title="Пусто — как для сертификатов: за ${S.st?.settings?.certWarnDays || 30}, 14 и ${S.st?.settings?.certCritDays || 7} дней (Настройки → Сертификаты и домены)"><span>Напомнить за, дней</span><input type="number" id="dl-warn" min="0" max="365" value="${d.warnDays || ''}" placeholder="${S.st?.settings?.certWarnDays || 30}"></label>
    </div>
    <label class="f"><span>Заметка</span><textarea id="dl-notes" rows="3" placeholder="Где купить, номер лицензии, кто платит, телефон менеджера…">${esc(d.notes || '')}</textarea></label>
    <p class="small muted">Напоминания приходят тревогами (и в Telegram), как о сертификатах: предупреждение за ${S.st?.settings?.certWarnDays || 30} и 14 дней, сбой — за ${S.st?.settings?.certCritDays || 7} дней и после окончания. Когда продлите — нажмите «✓ Продлено»: тревога закроется, повторяющийся срок сдвинется на следующий период.</p>
    <div class="row" style="justify-content:flex-end"><button class="btn" id="dl-cancel">Отмена</button><button class="btn primary" id="dl-save">💾 Сохранить</button></div>`);
  $('#dl-cancel').onclick = closeModal;
  $('#dl-save').onclick = () => act(() => api('POST', 'deadlines', {
    clientId: it ? clientId : $('#dl-client').value,
    deadline: { id: it ? it.id : '', kind: $('#dl-kind').value, title: $('#dl-title').value, date: $('#dl-date').value, repeat: $('#dl-repeat').value, warnDays: +$('#dl-warn').value || 0, notes: $('#dl-notes').value }
  }), 'Сохранено').then(() => { closeModal(); done(); });
  $('#dl-title').focus();
}

function dlRenew(it, done) {
  const t = new Date(it.date + 'T00:00:00');
  const next = new Date(t);
  if (it.repeat === 'month') next.setMonth(next.getMonth() + 1);
  else if (it.repeat === 'quarter') next.setMonth(next.getMonth() + 3);
  else next.setFullYear(next.getFullYear() + 1);
  const iso = `${next.getFullYear()}-${pad(next.getMonth() + 1)}-${pad(next.getDate())}`;
  modal(`<h2>Продлено: ${esc(it.title)}</h2>
    <p class="small">Было до <b>${dlDate(it.date)}</b>. Укажите новую дату окончания — напоминание закроется, в журнале останется запись.</p>
    <label class="f" style="max-width:220px"><span>Новая дата</span><input type="date" id="dlr-date" value="${it.repeat ? '' : iso}" placeholder="${iso}"></label>
    ${it.repeat ? `<p class="small muted">Пусто — следующий период (${DL_REPEAT[it.repeat]}): до ${dlDate(iso)}.</p>` : ''}
    <div class="row" style="justify-content:flex-end"><button class="btn" id="dlr-cancel">Отмена</button><button class="btn primary" id="dlr-ok">✓ Продлено</button></div>`);
  $('#dlr-cancel').onclick = closeModal;
  $('#dlr-ok').onclick = () => act(() => api('POST', `deadlines/${encodeURIComponent(it.clientId)}/${encodeURIComponent(it.id)}/renew`, { date: $('#dlr-date').value }), 'Продлено').then(() => { closeModal(); done(); });
}

// dlBind wires the buttons of dlTable inside `root`.
function dlBind(root, items, done) {
  const find = v => items.find(it => it.clientId + '/' + it.id === v);
  $$(root + ' [data-dl-edit]').forEach(b => b.onclick = () => { const it = find(b.dataset.dlEdit); if (it) dlEdit(it.clientId, it, done); });
  $$(root + ' [data-dl-renew]').forEach(b => b.onclick = () => { const it = find(b.dataset.dlRenew); if (it) dlRenew(it, done); });
  $$(root + ' [data-dl-rm]').forEach(b => b.onclick = async () => {
    const it = find(b.dataset.dlRm); if (!it) return;
    if (!await confirmBox(`Удалить «${it.title}» (${it.client})?`)) return;
    act(() => api('DELETE', `deadlines/${encodeURIComponent(it.clientId)}/${encodeURIComponent(it.id)}`), 'Удалено').then(done);
  });
}

// deadlinesCard: the block on the main tab of the client card.
function deadlinesCard(clientId, items) {
  items = items || [];
  return `<div class="card" id="dl-card"><div class="row"><h2 class="grow" style="margin:0">Сроки: лицензии, договоры, гарантии</h2>
    <a class="btn sm" href="#/deadlines">Все клиенты →</a><button class="btn sm primary" id="dl-add">＋ Добавить</button></div>
    <div style="margin-top:8px">${dlTable(items.filter(it => !it.auto), false) || '<div class="small muted">Добавьте, что у клиента истекает: лицензии 1С и антивируса, договоры с провайдером, гарантию серверов, подписки — Zentrix CSL напомнит заранее. SSL-сертификаты и домены (поля в карточке клиента) проверяются автоматически и показаны ниже в «Сертификаты и домены».</div>'}</div></div>`;
}

views.deadlines = {
  client: '', days: 90,
  mount() {
    const cl = S.st?.clients || [];
    setView(`<div class="toolbar"><h1>Сроки</h1><span class="grow"></span>
      <div class="chips" id="dl-days">${[[30, '30 дней'], [90, '3 месяца'], [365, 'Год'], [0, 'Все']].map(([d, t]) => `<span class="chip ${d === this.days ? 'active' : ''}" data-days="${d}">${t}</span>`).join('')}</div>
      <select id="dl-cl" style="width:220px"><option value="">Все клиенты</option>${cl.map(c => `<option value="${esc(c.id)}" ${c.id === this.client ? 'selected' : ''}>${esc(c.name)}</option>`).join('')}</select>
      <a class="btn" href="/api/deadlines.ics" title="Файл календаря с напоминаниями: откройте в Outlook, Google Календаре или на телефоне">📆 В календарь (.ics)</a>
      <button class="btn primary" id="dl-new">＋ Добавить</button></div><div id="live"></div>`);
    $$('#dl-days [data-days]').forEach(b => b.onclick = () => { this.days = +b.dataset.days; $$('#dl-days .chip').forEach(x => x.classList.toggle('active', x === b)); this.refresh(); });
    $('#dl-cl').onchange = e => { this.client = e.target.value; this.refresh(); };
    $('#dl-new').onclick = () => {
      if (!cl.length) { toast('Сначала добавьте клиента', 'err'); return; }
      dlEdit(this.client || cl[0].id, null, () => this.refresh());
    };
    this.refresh();
  },
  async refresh() {
    const g = S.gen;
    let d;
    try { d = await api('GET', 'deadlines?client=' + encodeURIComponent(this.client)); } catch (e) { $('#live').textContent = e.message; return; }
    if (g !== S.gen || S.view !== 'deadlines') return;
    const all = d.items || [];
    const items = this.days ? all.filter(it => it.daysLeft <= this.days) : all;
    const n = st => all.filter(it => it.state === st).length;
    const later = all.length - items.length;
    $('#live').innerHTML = `<div class="tiles">
        <div class="tile ${n('expired') ? 'err' : 'ok'}"><b>${n('expired')}</b><span>просрочено</span></div>
        <div class="tile ${n('crit') ? 'err' : 'ok'}"><b>${n('crit')}</b><span>до ${d.critDays || 7} дней</span></div>
        <div class="tile ${n('warn') ? 'warn' : 'ok'}"><b>${n('warn')}</b><span>до ${d.warnDays || 30} дней</span></div>
        <div class="tile"><b>${all.length}</b><span>всего сроков</span></div></div>
      <div class="card">${dlTable(items, !this.client) || (all.length ? `<div class="muted">В ближайшие ${this.days} дней ничего не истекает 🎉</div>` : `<div class="muted">Сроков пока нет.</div><p class="small muted">Нажмите «＋ Добавить» и внесите лицензии (1С, антивирус, Windows Server CAL, Microsoft 365), договоры с провайдером, гарантию серверов и ИБП, оплату хостинга. SSL-сертификаты и домены появятся здесь сами — укажите их в карточке клиента (поля «Сертификаты» и «Домены»).</p>`)}
      ${later ? `<div class="small muted" style="margin-top:8px">Ещё ${later} — позже; выберите «Все», чтобы увидеть.</div>` : ''}</div>`;
    dlBind('#live', all, () => this.refresh());
    if (typeof recurringOverdueBlock === 'function') recurringOverdueBlock().then(html => { if (html && S.view === 'deadlines' && $('#live')) { $('#live').insertAdjacentHTML('beforeend', html); } });
    if (typeof fitTables === 'function') fitTables();
  }
};
