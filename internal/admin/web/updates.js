// Windows Update (winupdate.go): the card of the agent page, the dialog of
// the night installation (one or several computers) and the card in
// «Отчёты» → «Обновления Windows».
const WU_JOB = { scheduled: ['warn', 'запланирована'], running: ['info', 'устанавливаются'], rebooting: ['warn', 'перезагрузка'], done: ['ok', 'выполнено'], failed: ['err', 'ошибка'], missed: ['err', 'пропущено'], cancelled: ['', 'отменено'] };
const wuEdit = () => typeof canEditServer !== 'function' || canEditServer();
const wuZero = t => !t || String(t).startsWith('0001');
function wuSince(w) { return !w || wuZero(w.lastInstall) ? -1 : Math.floor((Date.now() - new Date(w.lastInstall)) / 864e5); }
function wuJobHtml(j) {
  if (!j) return '';
  const [cls, txt] = WU_JOB[j.state] || ['', j.state];
  let when = '';
  if (j.state === 'scheduled') when = ' на ' + fmtTime(j.at) + (j.reboot ? `, с перезагрузкой (предупреждение за ${j.warnMin || 0} мин.)` : ', без перезагрузки');
  else if (j.state === 'running') when = ' с ' + fmtTime(j.started);
  else if (!wuZero(j.finished)) when = ' ' + fmtTime(j.finished);
  return `<span class="badge ${cls}">${esc(txt)}</span><span class="small">${esc(when)}</span>${j.message ? `<div class="small muted">${esc(j.message)}</div>` : ''}`;
}
function wuSinceHtml(w, warn) {
  const d = wuSince(w);
  if (d < 0) return '<span class="muted">неизвестно</span>';
  return `${fmtTime(w.lastInstall)}<div class="small ${d >= (warn || 45) ? 'errc' : d >= 30 ? 'warnc' : 'muted'}">${d === 0 ? 'сегодня' : d + ' дн. назад'}</div>`;
}
// the card of the agent page
function wuCard(a, r) {
  const w = r.winUpdate;
  // Linux-агент не проверяет Windows Update (монитор запускается только там,
  // 1.0.203); карточка от агента 1.0.202 и старше с ошибкой заглушки («какие
  // обновления Windows на линукс?») не показывается
  if (a.source || !w || /linux/i.test(r.os || '')) return '';
  const warn = (S.st?.settings?.wuDays || 0) > 0 ? S.st.settings.wuDays : 45;
  const j = w.job, active = j && (j.state === 'scheduled' || j.state === 'rebooting');
  const btns = r.commandsEnabled && wuEdit() ? `<button class="btn sm" data-cmd="wu-scan" title="Агент сразу спросит Центр обновления Windows, каких обновлений не хватает (1–5 минут)">🔍 Проверить сейчас</button>
    <button class="btn sm primary" data-wu-install="${esc(a.id)}" data-wu-client="${esc(a.clientId || '')}" title="Установить обновления в выбранное время (по умолчанию — ночью или в окно обслуживания клиента) и перезагрузить, если нужно, предупредив пользователей">🌙 Установить ночью</button>
    ${active ? `<button class="btn sm" data-cmd="wu-cancel" title="Отменить запланированную установку или назначенную перезагрузку">Отменить установку</button>` : ''}` : '';
  const items = w.items || [];
  return `<div class="card"><div class="row"><h2 class="grow" style="margin:0">🔄 Обновления Windows</h2>${btns}</div>
    <div class="kv" style="margin-top:8px"><div>Не установлено</div><div>${w.scanning && wuZero(w.checkedAt) ? '<span class="muted">идёт первая проверка…</span>' : w.pending ? `<b class="${w.security ? 'errc' : 'warnc'}">${w.pending}</b>${w.security ? ` · безопасности: <b class="errc">${w.security}</b>` : ''}` : '<span class="okc">все установлены</span>'}</div>
      <div>Последняя установка</div><div>${wuSinceHtml(w, warn)}${w.lastTitle ? `<div class="small muted">${esc(w.lastTitle)}</div>` : ''}</div>
      <div>Проверено</div><div>${w.scanning ? '<span class="badge info">идёт проверка…</span> ' : ''}${wuZero(w.checkedAt) ? '—' : fmtTime(w.checkedAt)}${w.wsus ? `<div class="small muted">обновления берутся с WSUS: ${esc(w.wsus)}</div>` : ''}</div>
      ${w.error ? `<div>Ошибка</div><div class="errc">${esc(w.error)}</div>` : ''}
      ${j ? `<div>Установка по заданию</div><div>${wuJobHtml(j)}</div>` : ''}</div>
    ${items.length ? `<details style="margin-top:6px"><summary class="small">Список (${items.length}${w.pending > items.length ? ' из ' + w.pending : ''})</summary><table><tr><th>Обновление</th><th>KB</th><th>Размер</th><th></th></tr>
      ${items.map(i => `<tr><td class="small">${esc(i.title)}</td><td class="small mono">${esc(i.kb || '')}</td><td class="small" data-sort="${i.sizeMB || 0}">${i.sizeMB ? (i.sizeMB >= 1024 ? (i.sizeMB / 1024).toFixed(1) + ' ГБ' : Math.round(i.sizeMB) + ' МБ') : ''}</td>
        <td>${i.security ? '<span class="badge err">безопасность</span>' : ''}${i.downloaded ? ' <span class="badge info">скачано</span>' : ''}${i.reboot ? ' <span class="badge warn">перезагрузка</span>' : ''}</td></tr>`).join('')}</table></details>` : ''}
    <p class="small muted" style="margin:6px 0 0">Агент проверяет обновления раз в 6 часов. Тревога — если обновления ждут установки, а последняя установка была больше ${warn} дн. назад (Настройки). Обновления определений Microsoft Defender и драйверы не считаются.</p></div>`;
}
// next 02:00 (local time of the browser)
function wuDefaultAt() {
  const d = new Date(); d.setSeconds(0, 0);
  const t = new Date(d); t.setHours(2, 0, 0, 0);
  if (t <= d) t.setDate(t.getDate() + 1);
  return t;
}
const wuLocalInput = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
// the dialog: rows from /api/winupdates; pre — agent IDs to tick (default: computers with updates)
async function wuInstallDialog(clientId, pre) {
  let d;
  try { d = await api('GET', 'winupdates' + (clientId ? '?client=' + encodeURIComponent(clientId) : '')); } catch (e) { toast(e.message, 'err'); return; }
  const rows = (d.items || []).filter(x => x.reported);
  if (!rows.length) { toast('Нет компьютеров, сообщающих об обновлениях Windows (нужен агент 1.0.48+)', 'err'); return; }
  const tick = x => pre ? pre.includes(x.agentId) : (x.wu?.pending > 0);
  const mn = rows.map(x => x.maintNext).filter(Boolean).sort()[0];
  const at = mn ? new Date(mn * 1000) : wuDefaultAt();
  const maint = [...new Set(rows.filter(x => (x.maint || []).length).map(x => x.client + ': ' + x.maint.join(', ')))];
  modal(`<h2>🌙 Установка обновлений Windows</h2>
    <p class="small muted">В назначенное время агент скачает и установит все обновления, которым не нужен ответ пользователя (драйверы не ставятся). Если обновлениям нужна перезагрузка, пользователи, вошедшие в систему, увидят предупреждение, и через указанное время компьютер перезагрузится. Пока компьютер перезагружается после обновлений (до часа), тревога «агент не выходит на связь» не поднимается.</p>
    <div class="grid3"><label class="f"><span>Когда начать</span><input type="datetime-local" id="wu-at" value="${wuLocalInput(at)}"></label>
      <label class="f"><span>Предупредить пользователей за, мин.</span><input type="number" id="wu-warn" min="0" max="120" value="15"></label>
      <label class="f"><span>&nbsp;</span><label class="chk"><input type="checkbox" id="wu-reboot" checked> перезагрузить, если нужно</label></label></div>
    ${maint.length ? `<div class="small muted">Окна обслуживания: ${maint.map(esc).join('; ')}${mn ? ' — время подставлено по ближайшему окну' : ''}.</div>` : '<div class="small muted">Окон обслуживания у клиента нет — по умолчанию ближайшие 02:00.</div>'}
    <h3>Компьютеры</h3><div style="max-height:300px;overflow:auto"><table class="nosort"><tr><th></th><th>Клиент · компьютер</th><th>Не установлено</th><th>Сейчас в системе</th></tr>
    ${rows.map(x => `<tr><td><input type="checkbox" data-wu-ag="${esc(x.agentId)}" ${tick(x) && x.commands ? 'checked' : ''} ${x.commands ? '' : 'disabled title="Удалённые команды на этом компьютере запрещены"'}></td>
      <td><b>${esc(x.client)}</b> · ${esc(x.agent)}${x.online ? '' : ' <span class="badge warn">не на связи</span>'}${x.commands ? '' : ' <span class="badge">команды запрещены</span>'}${x.wu?.job?.state === 'scheduled' ? ' <span class="badge warn">уже запланировано</span>' : ''}</td>
      <td>${x.wu?.pending ? `<b>${x.wu.pending}</b>${x.wu.security ? ` <span class="small errc">(безоп. ${x.wu.security})</span>` : ''}` : '<span class="okc">0</span>'}</td>
      <td class="small">${(x.users || []).length ? '👤 ' + esc(x.users.join(', ')) : '<span class="muted">никого</span>'}</td></tr>`).join('')}</table></div>
    <div class="row" style="justify-content:flex-end;margin-top:12px"><button class="btn" id="wu-no">Отмена</button><button class="btn primary" id="wu-ok">Запланировать</button></div>`);
  $('#wu-no').onclick = closeModal;
  $('#wu-ok').onclick = async () => {
    const ids = $$('#modal [data-wu-ag]').filter(c => c.checked).map(c => c.dataset.wuAg);
    const t = new Date($('#wu-at').value);
    if (!ids.length) { toast('Выберите компьютеры', 'err'); return; }
    if (isNaN(t)) { toast('Укажите время', 'err'); return; }
    const r = await act(() => api('POST', 'winupdates/install', { agents: ids, at: Math.floor(t / 1000), reboot: $('#wu-reboot').checked, warn: +$('#wu-warn').value || 0 }));
    closeModal();
    if (r.failed.length) modal(`<h2>Установка обновлений</h2>${r.queued.length ? `<p>Запланировано: ${r.queued.map(esc).join(', ')}.</p>` : ''}<h3>Не удалось</h3><ul class="small">${r.failed.map(x => `<li>${esc(x)}</li>`).join('')}</ul><div class="row" style="justify-content:flex-end"><button class="btn primary" id="wu-f-ok">OK</button></div>`), $('#wu-f-ok').onclick = closeModal;
    else toast(`Установка запланирована на ${t.toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' })}: ${r.queued.join(', ')}. Агенты получат задание со следующим отчётом`, 'ok');
    if (S.view === 'agent' && views.agent.refresh) views.agent.refresh();
    if (S.view === 'reports' && views.reports.wu) views.reports.wu();
  };
}
document.addEventListener('click', e => {
  const b = e.target.closest && e.target.closest('[data-wu-install]');
  if (!b) return;
  e.preventDefault();
  wuInstallDialog(b.dataset.wuClient || '', b.dataset.wuInstall ? [b.dataset.wuInstall] : null);
});
// «Отчёты» → «Обновления Windows»
if (typeof views !== 'undefined' && views.reports) views.reports.wu = async function () {
  let d;
  try { d = await api('GET', 'winupdates'); } catch (e) { if ($('#wu')) $('#wu').textContent = e.message; return; }
  const el = $('#wu'); if (!el) return;
  const all = d.items || [], warn = d.warnDays || 45;
  const rep = all.filter(x => x.reported), bad = rep.filter(x => x.state === 'err' || x.state === 'warn'), old = all.filter(x => !x.reported);
  const list = S.wuAll ? all : bad;
  if (!all.length) { el.innerHTML = 'Данных пока нет.'; return; }
  el.classList.remove('muted', 'small');
  const ST = { err: ['err', 'давно не обновлялся'], warn: ['warn', 'есть обновления'], ok: ['ok', 'в порядке'], unknown: ['', 'нет данных'] };
  el.innerHTML = `<div class="small muted" style="margin:4px 0 8px">Компьютеров с данными: ${rep.length}; ${bad.length ? `<b style="color:var(--warn)">требуют внимания: ${bad.length}</b>` : '<b style="color:var(--ok)">все обновлены</b>'}${old.length ? `; агент старше 1.0.48 (об обновлениях не сообщает): ${old.length}` : ''}. «Давно не обновлялся» — обновления ждут, а последняя установка была больше ${warn} дн. назад.</div>
    ${wuEdit() && rep.some(x => x.commands && x.wu?.pending) ? '<div class="row" style="margin-bottom:8px"><button class="btn sm primary" data-wu-install="" title="Выбрать компьютеры и время установки">🌙 Установить обновления ночью…</button></div>' : ''}
    ${list.length ? `<table><tr><th>Клиент · компьютер</th><th>Не установлено</th><th>Последняя установка</th><th>Проверено</th><th>Задание</th><th>Состояние</th><th></th></tr>
    ${list.map(x => { const w = x.wu || {}; return `<tr><td><a href="#/client/${esc(x.clientId)}"><b>${esc(x.client)}</b></a><div class="small"><a href="#/agent/${esc(x.agentId)}">${esc(x.agent)}</a>${x.online ? '' : ' <span class="badge warn">не на связи</span>'}</div><div class="small muted">${esc(x.os || '')}</div></td>
      <td data-sort="${x.reported ? w.pending * 1000 + w.security : -1}">${!x.reported ? '<span class="muted">агент старше 1.0.48</span>' : w.pending ? `<b>${w.pending}</b>${w.security ? `<div class="small errc">безопасности: ${w.security}</div>` : ''}` : '<span class="okc">0</span>'}</td>
      <td data-sort="${x.sinceDays}">${x.reported ? wuSinceHtml(w, warn) : '—'}</td>
      <td class="small">${w.scanning ? '<span class="badge info">идёт…</span> ' : ''}${wuZero(w.checkedAt) ? '—' : fmtTime(w.checkedAt)}${w.error ? `<div class="errc">${esc(w.error)}</div>` : ''}</td>
      <td>${wuJobHtml(w.job) || '<span class="muted">—</span>'}</td>
      <td><span class="badge ${ST[x.state][0]}">${ST[x.state][1]}</span></td>
      <td>${wuEdit() && x.commands && x.reported ? `<button class="btn sm" data-wu-install="${esc(x.agentId)}" data-wu-client="${esc(x.clientId)}" title="Установить обновления ночью">🌙</button>` : ''}</td></tr>`; }).join('')}</table>` : '<div class="muted">Все компьютеры обновлены.</div>'}`;
};
