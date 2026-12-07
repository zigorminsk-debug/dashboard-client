'use strict';
// ---------------------------------------------------------------- recurring
// Регламент работ (1.0.74): повторяющиеся обязанности по клиенту — «проверить
// восстановление из резервной копии», «ревизия дисков», «сменить пароль
// роутера». Правила живут на вкладке «Учёт времени» карточки клиента; сводка
// просроченных — на странице «Сроки». Отметка «✓ Выполнено» пишет работу в
// «Учёт времени» (источник «регламент») и попадает в акт за месяц.
// Server side: internal/admin/recurring.go, Client.Recurring.
const RC_PRESETS = [[7, 'раз в неделю'], [14, 'раз в 2 недели'], [30, 'раз в месяц'], [60, 'раз в 2 месяца'], [90, 'раз в квартал'], [180, 'раз в полгода'], [365, 'раз в год']];

function rcBadge(s, overdue) {
  if (s === 'ok') return '<span class="badge" style="color:var(--ok)">в графике</span>';
  if (s === 'overdue') return `<span class="badge" style="color:var(--err)" title="Срок истёк — выполните и отметьте «✓»">просрочено${overdue ? ' ' + esc(overdue) : ''}</span>`;
  return '<span class="badge warn" title="Правило ещё ни разу не отмечали выполненным">не выполнялось</span>';
}

// recurringCard: блок «Регламент» на вкладке «Учёт времени» карточки клиента.
function recurringCard(c, editable) {
  const now = Date.now();
  const items = (c.recurring || []).map(t => {
    let s = 'never';
    if (t.lastDone) {
      const d = new Date(t.lastDone + 'T00:00:00');
      s = (now - d.getTime()) > t.everyDays * 864e5 ? 'overdue' : 'ok';
    }
    return { t, s, last: t.lastDone ? wkDate(t.lastDone) : '' };
  });
  items.sort((a, b) => (a.s === 'ok') - (b.s === 'ok') || a.t.title.localeCompare(b.t.title, 'ru'));
  const rows = items.map(({ t, s, last }) => `<tr>
    <td>${esc(t.title)}${t.note ? ` <span class="muted small" title="${esc(t.note)}">ⓘ</span>` : ''}</td>
    <td class="mono">каждые ${t.everyDays} дн.</td>
    <td>${last || '<span class="muted">—</span>'}</td>
    <td>${rcBadge(s)}</td>
    <td style="white-space:nowrap;text-align:right">${editable ? `<button class="btn sm" data-rc-done="${esc(t.id)}" title="Отметить выполненным: дата (сегодня) и время подставятся в «Учёт времени», в акт за месяц">✓</button> <button class="btn sm" data-rc-edit="${esc(t.id)}" title="Изменить">✎</button> <button class="btn sm danger" data-rc-rm="${esc(t.id)}" title="Удалить правило">✕</button>` : ''}</td></tr>`);
  return `<div class="card" id="rc-card">
    <div class="row"><h2 class="grow" style="margin:0">Регламент</h2>
      ${editable ? `<button class="btn sm" id="rc-add">＋ Правило</button>` : ''}</div>
    ${rows.length ? `<div style="margin-top:6px"><table><thead><tr><th>Правило</th><th style="width:130px">Периодичность</th><th style="width:110px">Последний раз</th><th style="width:150px">Состояние</th><th></th></tr></thead><tbody>${rows.join('')}</tbody></table></div>`
      : `<div class="muted">Правил регламента нет. Добавьте повторяющиеся обязанности: проверка восстановления из резервных копий, ревизия дисков и лицензий, смена паролей роутеров. Просроченные видны на странице «Сроки» и в отчёте клиенту.</div>`}
    <p class="small muted" style="margin-bottom:0">Кнопка «✓» отмечает правило выполненным: дата и время попадают в «Учёт времени» (источник «регламент») и в акт за месяц, а в отчёте клиенту появляется раздел «Регламент».</p></div>`;
}

// recurringBind: привязка кнопок блока (вызывается из bind вкладки works).
function recurringBind(c, editable, refresh) {
  const card = $('#rc-card');
  if (!card) return;
  if ($('#rc-add')) $('#rc-add').onclick = () => recurringModal(c.id, null, refresh);
  $$('#rc-card [data-rc-edit]').forEach(b => b.onclick = () => {
    const t = (c.recurring || []).find(x => x.id === b.dataset.rcEdit);
    if (t) recurringModal(c.id, t, refresh);
  });
  $$('#rc-card [data-rc-rm]').forEach(b => b.onclick = async () => {
    const t = (c.recurring || []).find(x => x.id === b.dataset.rcRm);
    if (!t) return;
    if (!await confirmBox(`Удалить правило «${t.title}»?`)) return;
    act(() => api('DELETE', `recurring/${encodeURIComponent(c.id)}/${encodeURIComponent(t.id)}`), 'Правило удалено').then(refresh);
  });
  $$('#rc-card [data-rc-done]').forEach(b => b.onclick = () => {
    const t = (c.recurring || []).find(x => x.id === b.dataset.rcDone);
    if (t) recurringDoneModal(c, t, refresh);
  });
}

// recurringModal: добавить/изменить правило.
function recurringModal(clientId, t, done) {
  const editable = typeof canEditServer !== 'function' || canEditServer();
  if (!editable) { toast('Нет прав: рабочее место только для просмотра', 'err'); return; }
  const p = t || {};
  const preset = RC_PRESETS.find(([d]) => d === (+p.everyDays || 30));
  modal(`<h2>${t ? 'Изменить правило' : 'Правило регламента'}</h2>
    <label class="f"><span>Что делать (до 200 знаков)</span><input id="rc-title" maxlength="200" value="${esc(p.title || '')}" placeholder="Например: Проверить восстановление из резервной копии 1С"></label>
    <div class="grid3">
      <label class="f"><span>Периодичность</span><select id="rc-every">${RC_PRESETS.map(([d, nm]) => `<option value="${d}" ${preset && preset[0] === d ? 'selected' : ''}>${nm}</option>`).join('')}<option value="0" ${!preset ? 'selected' : ''}>другое…</option></select></label>
      <label class="f"><span>Дней между выполнениями</span><input type="number" id="rc-days" min="1" max="3650" value="${+p.everyDays || 30}"></label>
    </div>
    <label class="f"><span>Заметка (необязательно)</span><input id="rc-note" maxlength="300" value="${esc(p.note || '')}" placeholder="Например: пароль суперпользователя — в карточке клиента"></label>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="rc-cancel">Отмена</button><button class="btn primary" id="rc-save">💾 Сохранить</button></div>`);
  $('#rc-days').style.display = preset ? 'none' : '';
  $('#rc-every').onchange = e => { $('#rc-days').style.display = e.target.value === '0' ? '' : 'none'; if (e.target.value !== '0') $('#rc-days').value = e.target.value; };
  $('#rc-cancel').onclick = closeModal;
  $('#rc-save').onclick = () => {
    const title = $('#rc-title').value.trim();
    if (!title) { $('#rc-title').focus(); return; }
    const every = +($('#rc-every').value === '0' ? $('#rc-days').value : $('#rc-every').value) || 0;
    if (every < 1 || every > 3650) { $('#rc-days').focus(); toast('Периодичность — от 1 до 3650 дней', 'err'); return; }
    $('#rc-save').disabled = true;
    act(() => api('POST', 'recurring', { clientId, task: {
      id: t ? t.id : '', title, everyDays: every, note: $('#rc-note').value.trim()
    } }), 'Сохранено').then(() => { closeModal(); if (done) done(); }).catch(() => { $('#rc-save').disabled = false; });
  };
  $('#rc-title').focus();
}

// recurringDoneModal: отметить выполненным — дата и время уйдут в «Учёт времени».
function recurringDoneModal(c, t, done) {
  const editable = typeof canEditServer !== 'function' || canEditServer();
  if (!editable) { toast('Нет прав: рабочее место только для просмотра', 'err'); return; }
  modal(`<h2>✓ Выполнено: ${esc(t.title)}</h2>
    <div class="grid3">
      <label class="f"><span>Дата выполнения</span><input type="date" id="rcd-date" value="${wkToday()}"></label>
      <label class="f"><span>Время, минут</span><input type="number" id="rcd-min" min="0" max="1440" step="15" value="15" title="0 — не добавлять запись в «Учёт времени», только обновить дату"></label>
    </div>
    <p class="small muted">Запись «Регламент: …» с источником «регламент» появится в журнале работ и в акте за месяц.</p>
    <div class="row" style="justify-content:flex-end"><button class="btn" id="rcd-cancel">Отмена</button><button class="btn primary" id="rcd-ok">✓ Выполнено</button></div>`);
  $('#rcd-cancel').onclick = closeModal;
  $('#rcd-ok').onclick = () => {
    $('#rcd-ok').disabled = true;
    act(() => api('POST', `recurring/${encodeURIComponent(c.id)}/${encodeURIComponent(t.id)}/done`, {
      date: $('#rcd-date').value, minutes: Math.round(+$('#rcd-min').value) || 0
    }), 'Правило отмечено выполненным').then(() => { closeModal(); if (done) done(); if (typeof poll === 'function') poll(); }).catch(() => { $('#rcd-ok').disabled = false; });
  };
}

// recurringOverdueSummary: сводка просроченных правил по всем клиентам —
// блок на странице «Сроки». Возвращает HTML (или ''), когда всё в графике.
async function recurringOverdueBlock() {
  let d;
  try { d = await api('GET', 'recurring'); } catch (e) { return ''; }
  const items = (d.items || []).filter(t => t.state !== 'ok');
  if (!items.length) return '';
  const byClient = {};
  items.forEach(t => (byClient[t.clientId || ''] = byClient[t.clientId || ''] || []).push(t));
  const rows = Object.entries(byClient).map(([cid, list]) => {
    const name = list[0].client || 'Без клиента';
    return `<tr><td><a href="#/client/${esc(cid)}">${esc(name)}</a></td><td>${list.map(t =>
      `<div>${esc(t.title)} <span class="mono small muted">каждые ${t.everyDays} дн.</span> ${rcBadge(t.state, t.overdue)}</div>`).join('')}</td></tr>`;
  }).join('');
  return `<div class="card" id="rc-summary"><h2>⏱ Регламент: просрочено ${items.length}</h2>
    <table><tr><th style="width:220px">Клиент</th><th>Правила</th></tr>${rows}</table>
    <p class="small muted">Выполните правило на вкладке «Учёт времени» карточки клиента (кнопка «✓») — оно уйдёт из этого списка, а работа попадёт в журнал и акт.</p></div>`;
}
