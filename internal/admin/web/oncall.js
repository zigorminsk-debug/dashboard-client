'use strict';
// ---------------------------------------------------------------- on-call
// «Дежурства» (#/oncall, 1.0.16): staff with personal Telegram chats, the
// rotation (day / week, handover time), overrides, escalation timings and a
// 4-week calendar. Server side: internal/admin/oncall.go, /api/oncall.
views.oncall = {
  async mount() {
    S.editing = true;
    const g = S.gen;
    const d = await api('GET', 'oncall');
    if (g !== S.gen) return;
    this.d = d;
    this.c = JSON.parse(JSON.stringify(d.cfg || {}));
    ['staff', 'rotation', 'overrides'].forEach(k => this.c[k] = this.c[k] || []);
    this.render();
  },
  render() {
    const c = this.c, d = this.d;
    const name = id => (c.staff.find(s => s.id === id) || {}).name || '—';
    const ro = typeof canEditServer === 'function' && !canEditServer();
    const fmt = t => new Date(t).toLocaleString('ru-RU', { weekday: 'short', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
    const up = d.upcoming || [];
    const now = up[0];
    const opts = (sel, empty) => `${empty ? `<option value="">${empty}</option>` : ''}${c.staff.map(s => `<option value="${esc(s.id)}" ${s.id === sel ? 'selected' : ''}>${esc(s.name)}</option>`).join('')}`;
    const local = t => { if (!t) return ''; const x = new Date(t); x.setMinutes(x.getMinutes() - x.getTimezoneOffset()); return x.toISOString().slice(0, 16); };
    const warnTg = !d.telegram ? '<div class="alert warning"><div>⚠</div><div><div class="t">Telegram не настроен</div><div class="small">Личные сообщения дежурным отправляет бот NetMonitor: укажите токен бота в «Настройки → Telegram».</div></div></div>'
      : !d.commands ? '<div class="alert warning"><div>ℹ</div><div class="small">Включите «Управление через бота» (Настройки → Telegram), иначе в сообщениях дежурным не будет кнопок «Беру в работу» и «Подтвердить», а команды /oncall и /дежурю не работают.</div></div>' : '';
    $('#view').innerHTML = `<div class="toolbar"><h1>Дежурства и эскалация</h1><span class="grow"></span>${ro ? '' : '<button class="btn primary" id="oc-save">💾 Сохранить</button>'}</div>
      ${warnTg}
      <div class="grid2">
        <div class="card"><h2>Сейчас</h2>${now ? `<div class="oc-now"><div class="oc-who">🛡 ${esc(now.name)}</div><div class="small muted">${now.phone ? '📞 <span class="copy" data-copy="' + esc(now.phone) + '">' + esc(now.phone) + '</span> · ' : ''}до ${fmt(now.to)}${now.override ? ' · подмена' + (now.note ? ': ' + esc(now.note) : '') : ''}</div></div>
          ${up.length > 1 ? `<div class="small" style="margin-top:8px"><b>Далее:</b> ${up.slice(1).map(x => `${fmt(x.from)} — ${esc(x.name)}`).join(' · ')}</div>` : ''}
          <div class="small muted" style="margin-top:8px">${c.escOn ? `Эскалация: сразу — дежурному, через ${c.escL2Min} мин — ${esc(d.backup || 'следующему по графику')}, через ${c.escL3Min} мин — всем${c.escGroup ? ' и в общий чат' : ''}.` : 'Эскалация выключена: тревоги приходят как раньше, в общие чаты Telegram.'}</div>`
          : '<div class="muted">График не настроен: добавьте сотрудников и отметьте, кто входит в график.</div>'}</div>
        <div class="card"><h2>Как это работает</h2><div class="small">
          <p>Сбой, который никто не подтвердил и не взял в работу, поднимается выше: <b>сразу</b> — личное сообщение дежурному (со звуком, даже в тихие часы), <b>через N минут</b> — резервному сотруднику, <b>ещё позже</b> — всем сотрудникам и в общий чат.</p>
          <p>Кнопки «🛠 Беру в работу» или «✅ Подтвердить» в сообщении останавливают эскалацию, остальные получают «Ольга взяла в работу». О восстановлении узнают все, кому писали. Вся история — в комментариях инцидента.</p>
          <p>Chat ID сотрудника: пусть он напишет боту NetMonitor <code>/id</code> — бот ответит номером. Из личного чата работают <code>/oncall</code> (кто дежурит) и <code>/дежурю</code> (взять смену на себя).</p></div></div>
      </div>
      <div class="card section"><h2>Сотрудники</h2>
        <table class="oc-staff"><tr><th>Имя</th><th>Telegram Chat ID</th><th>Телефон</th><th title="В графике дежурств">В графике</th><th title="Отпуск, уволился — не дежурит и не получает эскалацию">Не беспокоить</th><th></th></tr>
        ${c.staff.map((s, i) => `<tr data-i="${i}"><td><input data-k="name" value="${esc(s.name)}" placeholder="Имя"></td><td><input data-k="tgChat" value="${esc(s.tgChat || '')}" placeholder="напр. 123456789" class="mono"></td><td><input data-k="phone" value="${esc(s.phone || '')}" placeholder="+375…"></td>
          <td class="c"><input type="checkbox" data-rot ${c.rotation.includes(s.id) ? 'checked' : ''}></td><td class="c"><input type="checkbox" data-k="off" ${s.off ? 'checked' : ''}></td>
          <td class="acts">${c.rotation.includes(s.id) ? `<button class="btn sm ghost" data-up="${i}" title="Раньше в графике">↑</button><button class="btn sm ghost" data-down="${i}" title="Позже в графике">↓</button>` : ''}<button class="btn sm ghost" data-del="${i}" title="Удалить">✕</button></td></tr>`).join('')}
        </table>
        <div class="row" style="margin-top:8px"><button class="btn sm" id="oc-add">＋ Сотрудник</button><span class="small muted">Порядок в графике: ${c.rotation.length ? c.rotation.map(name).map(esc).join(' → ') : 'никто не отмечен'}</span></div>
      </div>
      <div class="grid2">
        <div class="card section"><h2>График</h2><div class="grid2">
          <label class="f"><span>Смена длится</span><select id="oc-period"><option value="week" ${c.period !== 'day' ? 'selected' : ''}>неделю</option><option value="day" ${c.period === 'day' ? 'selected' : ''}>сутки</option></select></label>
          <label class="f"><span>Передача смены в</span><input type="time" id="oc-hand" value="${esc(c.handover || '09:00')}"></label>
          <label class="f"><span>Первая смена (первый в графике) начинается</span><input type="date" id="oc-start" value="${esc(c.start || '')}"></label>
        </div></div>
        <div class="card section"><h2>Эскалация</h2><div class="grid2">
          <label class="chk"><input type="checkbox" id="oc-esc" ${c.escOn ? 'checked' : ''}> Включить эскалацию сбоев</label>
          <label class="chk"><input type="checkbox" id="oc-warn" ${c.escWarnings ? 'checked' : ''}> Эскалировать и предупреждения (не только сбои)</label>
          <label class="f"><span>Резервному сотруднику через, мин</span><input type="number" id="oc-l2" value="${c.escL2Min || 15}" min="1"></label>
          <label class="f"><span>Всем через, мин</span><input type="number" id="oc-l3" value="${c.escL3Min || 30}" min="2"></label>
          <label class="f"><span>Резервный сотрудник</span><select id="oc-backup">${opts(c.escBackup, 'следующий по графику')}</select></label>
          <label class="chk"><input type="checkbox" id="oc-group" ${c.escGroup ? 'checked' : ''}> На последнем уровне писать и в общие чаты Telegram</label>
        </div></div>
      </div>
      <div class="card section"><h2>Подмены</h2><div class="small muted" style="margin-bottom:6px">На время подмены дежурит указанный сотрудник, график после неё продолжается как обычно. Команда <code>/дежурю</code> в Telegram добавляет подмену до конца текущей смены.</div>
        <table><tr><th>Кто</th><th>С</th><th>По</th><th>Заметка</th><th></th></tr>
        ${c.overrides.map((o, i) => `<tr data-o="${i}"><td><select data-ok="staffId">${opts(o.staffId)}</select></td><td><input type="datetime-local" data-ok="from" value="${local(o.from)}"></td><td><input type="datetime-local" data-ok="to" value="${local(o.to)}"></td><td><input data-ok="note" value="${esc(o.note || '')}" placeholder="отпуск, болезнь…"></td><td><button class="btn sm ghost" data-odel="${i}">✕</button></td></tr>`).join('') || '<tr><td colspan="5" class="muted">Подмен нет</td></tr>'}
        </table><div class="row" style="margin-top:8px"><button class="btn sm" id="oc-oadd" ${c.staff.length ? '' : 'disabled'}>＋ Подмена</button></div>
      </div>
      <div class="card section"><h2>Календарь на 4 недели</h2><div class="small muted" style="margin-bottom:6px">Кто дежурит в полдень каждого дня (после сохранения).</div>
        <div class="oc-cal">${['пн', 'вт', 'ср', 'чт', 'пт', 'сб', 'вс'].map(x => `<div class="h">${x}</div>`).join('')}${(d.days || []).map(x => `<div class="d${x.today ? ' today' : ''}${x.over ? ' over' : ''}"><span>${x.date.slice(8)}.${x.date.slice(5, 7)}</span><b>${esc(x.name || '—')}</b></div>`).join('')}</div>
      </div>`;
    this.bind(ro);
  },
  collect() {
    const c = this.c;
    $$('.oc-staff tr[data-i]').forEach(tr => {
      const s = c.staff[+tr.dataset.i];
      tr.querySelectorAll('[data-k]').forEach(el => { s[el.dataset.k] = el.type === 'checkbox' ? el.checked : el.value.trim(); });
      const inRot = tr.querySelector('[data-rot]').checked;
      if (inRot && !c.rotation.includes(s.id)) c.rotation.push(s.id);
      if (!inRot) c.rotation = c.rotation.filter(x => x !== s.id);
    });
    $$('tr[data-o]').forEach(tr => {
      const o = c.overrides[+tr.dataset.o];
      tr.querySelectorAll('[data-ok]').forEach(el => {
        const k = el.dataset.ok;
        o[k] = el.type === 'datetime-local' ? (el.value ? new Date(el.value).toISOString() : '') : el.value.trim();
      });
    });
    c.overrides = c.overrides.filter(o => o.staffId && o.from && o.to);
    const v = id => $(id);
    c.period = v('#oc-period').value; c.handover = v('#oc-hand').value || '09:00'; c.start = v('#oc-start').value;
    c.escOn = v('#oc-esc').checked; c.escWarnings = v('#oc-warn').checked; c.escGroup = v('#oc-group').checked;
    c.escL2Min = parseInt(v('#oc-l2').value) || 15; c.escL3Min = parseInt(v('#oc-l3').value) || 30;
    c.escBackup = v('#oc-backup').value;
  },
  bind(ro) {
    const c = this.c;
    const re = fn => () => { this.collect(); fn(); this.render(); };
    const on = (sel, fn) => { const el = $(sel); if (el) el.onclick = fn; };
    on('#oc-add', re(() => { const id = 'n' + Date.now().toString(36); c.staff.push({ id, name: 'Новый сотрудник' }); c.rotation.push(id); }));
    on('#oc-oadd', re(() => {
      const from = new Date(); from.setMinutes(0, 0, 0);
      c.overrides.push({ staffId: c.staff[0].id, from: from.toISOString(), to: new Date(from.getTime() + 86400000).toISOString(), note: '' });
    }));
    $$('[data-del]').forEach(b => b.onclick = re(() => { const s = c.staff.splice(+b.dataset.del, 1)[0]; c.rotation = c.rotation.filter(x => x !== s.id); c.overrides = c.overrides.filter(o => o.staffId !== s.id); }));
    $$('[data-odel]').forEach(b => b.onclick = re(() => c.overrides.splice(+b.dataset.odel, 1)));
    const move = (i, dir) => { const id = c.staff[i].id, k = c.rotation.indexOf(id), j = k + dir; if (k < 0 || j < 0 || j >= c.rotation.length) return; [c.rotation[k], c.rotation[j]] = [c.rotation[j], c.rotation[k]]; };
    $$('[data-up]').forEach(b => b.onclick = re(() => move(+b.dataset.up, -1)));
    $$('[data-down]').forEach(b => b.onclick = re(() => move(+b.dataset.down, 1)));
    $$('[data-rot]').forEach(b => b.onchange = re(() => { }));
    on('#oc-save', async () => {
      this.collect();
      if (c.staff.some(s => s.tgChat && !/^-?\d+$/.test(s.tgChat))) { toast('Chat ID — это число (напишите боту /id, он ответит номером)', 'err'); return; }
      const r = await act(() => api('POST', 'oncall', c), 'График дежурств сохранён');
      if (r && r.cfg) { this.d = r; this.c = JSON.parse(JSON.stringify(r.cfg)); ['staff', 'rotation', 'overrides'].forEach(k => this.c[k] = this.c[k] || []); this.render(); }
    });
    if (ro) $$('#view input, #view select').forEach(el => el.disabled = true);
  }
};
