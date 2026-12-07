'use strict';
// ---------------------------------------------------------------- works
// «Учёт времени» (1.0.50, пункт 7 плана): журнал работ по клиенту — дата,
// что сделано, сколько времени. Записи добавляются руками или кнопкой «⏱»
// на тревоге (инцидент, заявка «позвать администратора»): длительность и
// описание подставляются. Раз в месяц — печатный «Акт выполненных работ»
// (/api/works/report) и письмо с ним (/api/works/email).
// Server side: internal/admin/works.go, Client.Works, Client.Rate.
const WK_MONTHS = ['Январь', 'Февраль', 'Март', 'Апрель', 'Май', 'Июнь', 'Июль', 'Август', 'Сентябрь', 'Октябрь', 'Ноябрь', 'Декабрь'];
const WK_SRC = { '': '', incident: 'инцидент', call: 'заявка', recurring: 'регламент' };

function wkMonthISO(d) { return d.getFullYear() + '-' + pad(d.getMonth() + 1); }
function wkMonthName(iso) { const [y, m] = iso.split('-'); return WK_MONTHS[+m - 1] + ' ' + y; }
function wkPrev(iso) { const d = new Date(+iso.slice(0, 4), +iso.slice(5, 7) - 2, 1); return wkMonthISO(d); }
function wkNext(iso) { const d = new Date(+iso.slice(0, 4), +iso.slice(5, 7), 1); return wkMonthISO(d); }
function wkToday() { const d = new Date(); return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()); }
function wkDate(s) { if (!/^\d{4}-\d{2}-\d{2}$/.test(s || '')) return s || ''; const [y, m, d] = s.split('-'); return `${d}.${m}.${y}`; }
function wkHours(min) {
  const h = Math.floor(min / 60), m = min % 60;
  return h && m ? h + ' ч ' + m + ' мин' : h ? h + ' ч' : m + ' мин';
}
function wkHoursDec(min) { return (min / 60).toFixed(1).replace('.', ','); }
function wkMoney(v) { return (Math.round(v * 100) / 100).toString().replace('.', ','); }

// worksTab: содержимое вкладки «Учёт времени» карточки клиента. Возвращает
// {html, bind} — привязка отдельно, чтобы view передал refresh.
function worksTab(c, editable) {
  const iso = views.client.worksMonth || wkMonthISO(new Date());
  const works = (c.works || []).filter(w => (w.date || '').startsWith(iso)).sort((a, b) => a.date < b.date ? -1 : a.date > b.date ? 1 : 0);
  const total = works.reduce((s, w) => s + (+w.minutes || 0), 0);
  const rate = +c.rate || 0;
  const money = rate ? ` · <b>${wkMoney(total / 60 * rate)} руб.</b> по ставке ${wkMoney(rate)} руб./ч` : '';
  // бюджет часов по договору (1.0.73): остаток, приближение к лимиту и перерасход
  const budget = +c.hoursBudget || 0;
  let budgetHtml = '';
  if (budget > 0) {
    const dec = v => v.toFixed(1).replace('.', ',');
    const used = total / 60, left = budget - used, pct = Math.round(used / budget * 100);
    const cls = used > budget ? 'err' : used >= budget * 0.8 ? 'warn' : '';
    const tail = left >= 0 ? `осталось <b>${wkHours(Math.max(0, Math.round(left * 60)))}</b>` : `перерасход <b style="color:var(--err)">+${wkHours(Math.round(-left * 60))}</b> сверх договора`;
    budgetHtml = ` · <span class="badge ${cls}" title="Часов в месяц по договору — поле в «Редактировании» клиента. Свыше 80% — предупреждение, перерасход — красный.">бюджет: ${dec(Math.min(used, budget))} из ${dec(budget)} ч (${pct}%) · ${tail}</span>`;
  }
  let rows = works.map(w => `<tr>
    <td class="mono">${wkDate(w.date)}</td>
    <td>${esc(w.title).replace(/\n/g, '<br>')}</td>
    <td class="num">${wkHoursDec(w.minutes)}</td>
    <td>${WK_SRC[w.source] ? '<span class="badge">' + WK_SRC[w.source] + '</span>' : '<span class="muted small">вручную</span>'}</td>
    <td style="white-space:nowrap;text-align:right">${editable ? `<button class="btn sm" data-wk-edit="${esc(w.id)}" title="Изменить">✎</button> <button class="btn sm danger" data-wk-rm="${esc(w.id)}" title="Удалить">✕</button>` : ''}</td></tr>`);
  rows = moreBlock(rows, 'записи', 20);
  const html = `<div class="card" id="wk-card">
    <div class="row"><h2 class="grow" style="margin:0">Учёт времени: ${wkMonthName(iso)}</h2>
      <button class="btn sm" data-wk-month="${wkPrev(iso)}" title="Предыдущий месяц">‹</button>
      <span class="mono">${iso}</span>
      <button class="btn sm" data-wk-month="${wkNext(iso)}" title="Следующий месяц">›</button></div>
    <div class="row" style="margin:10px 0 4px">
      <span class="small">Работ: <b>${works.length}</b> · времени: <b>${wkHours(total)}</b>${money}${budgetHtml}</span>
      <span class="grow"></span>
      ${editable ? `<button class="btn sm primary" id="wk-add">＋ Добавить работу</button>` : ''}
      <button class="btn sm" id="wk-act" title="Печатный «Акт выполненных работ» за выбранный месяц (Печать / сохранить в PDF, отправить по почте)">🧾 Акт за месяц</button></div>
    <div style="margin-top:6px">${works.length ? `<table><thead><tr><th style="width:90px">Дата</th><th>Что сделано</th><th style="width:70px">Часы</th><th style="width:90px">Источник</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
      : `<div class="muted">За этот месяц работ нет. Добавьте работу вручную или кнопкой «⏱» на карточке тревоги — дата, длительность и описание подставятся из инцидента.</div>`}</div>
    <p class="small muted" style="margin-bottom:0">В акт попадают работы выбранного месяца. Ставка за час — в карточке клиента («Редактировать»); без неё в акте только часы. Организация-исполнитель в шапке акта — Настройки → «Учёт времени и акт».</p></div>
    ${typeof recurringCard === 'function' ? recurringCard(c, editable) : ''}`;
  const bind = refresh => {
    if (typeof recurringBind === 'function') recurringBind(c, editable, refresh);
    $$('#wk-card [data-wk-month]').forEach(b => b.onclick = () => { views.client.worksMonth = b.dataset.wkMonth; refresh(); });
    const add = $('#wk-add');
    if (add) add.onclick = () => worksModal(c.id, null, refresh);
    $('#wk-act').onclick = () => window.open(`/api/works/report?client=${encodeURIComponent(c.id)}&month=${iso}`, '_blank');
    $$('#wk-card [data-wk-edit]').forEach(b => b.onclick = () => { const w = (c.works || []).find(x => x.id === b.dataset.wkEdit); if (w) worksModal(c.id, w, refresh); });
    $$('#wk-card [data-wk-rm]').forEach(b => b.onclick = async () => {
      const w = (c.works || []).find(x => x.id === b.dataset.wkRm); if (!w) return;
      if (!await confirmBox(`Удалить запись «${wkDate(w.date)} — ${w.title.split('\n')[0]}»?`)) return;
      act(() => api('DELETE', `works/${encodeURIComponent(c.id)}/${encodeURIComponent(w.id)}`), 'Удалено').then(refresh);
    });
  };
  return { html, bind };
}

// worksModal: добавить или изменить запись. prefill — {date, minutes, title,
// source, refId} (кнопка «⏱» на тревоге подставляет из инцидента).
function worksModal(clientId, w, done, prefill) {
  const p = w || prefill || {};
  const editable = typeof canEditServer !== 'function' || canEditServer();
  if (!editable) { toast('Нет прав: рабочее место только для просмотра', 'err'); return; }
  const mins = +p.minutes || 60;
  modal(`<h2>${w ? 'Изменить работу' : 'Добавить работу'}</h2>
    <div class="grid3">
      <label class="f"><span>Дата</span><input type="date" id="wk-date" value="${esc(p.date || wkToday())}"></label>
      <label class="f"><span>Время, минут</span><input type="number" id="wk-min" min="1" max="1440" step="15" value="${mins}"></label>
      <label class="f"><span>Источник</span><select id="wk-src">${Object.entries(WK_SRC).map(([k, t]) => `<option value="${k}" ${k === (p.source || '') ? 'selected' : ''}>${t || 'вручную'}</option>`).join('')}</select></label>
    </div>
    <label class="f"><span>Что сделано (до 500 знаков)</span><textarea id="wk-title" rows="4" placeholder="Например: перезапуск службы 1С, замена картриджа, настройка VPN…">${esc(p.title || '')}</textarea></label>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="wk-cancel">Отмена</button><button class="btn primary" id="wk-save">💾 Сохранить</button></div>`);
  $('#wk-cancel').onclick = closeModal;
  $('#wk-save').onclick = () => {
    const title = $('#wk-title').value.trim();
    if (!title) { $('#wk-title').focus(); return; }
    $('#wk-save').disabled = true;
    act(() => api('POST', 'works', { clientId, work: {
      id: w ? w.id : '', date: $('#wk-date').value, minutes: Math.round(+$('#wk-min').value) || 0,
      title, source: $('#wk-src').value, refId: p.refId || (w ? w.refId : '') || ''
    } }), 'Сохранено').then(() => { closeModal(); if (done) done(); }).catch(() => { $('#wk-save').disabled = false; });
  };
  $('#wk-title').focus();
}

// worksFromAlert: кнопка «⏱» на тревоге — подставить инцидент (дата —
// сегодня, время — длительность сбоя с округлением вверх до 15 минут).
function worksFromAlert(d) {
  const started = new Date(d.since).getTime();
  let mins = Math.ceil((Date.now() - started) / 60000 / 15) * 15;
  if (!isFinite(mins) || mins <= 0) mins = 15;
  if (mins > 1440) mins = 1440;
  let title = (d.title || '').replace(/^Позвать администратора:\s*/, '');
  title = d.key && d.key.startsWith('call:') ? 'Заявка пользователя: ' + title : 'Устранение: ' + title;
  worksModal(d.client, null, () => { if (typeof poll === 'function') poll(); }, {
    minutes: mins, title, source: d.key && d.key.startsWith('call:') ? 'call' : 'incident', refId: d.incident || d.key || ''
  });
}
