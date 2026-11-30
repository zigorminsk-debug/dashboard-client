'use strict';
/* NetMonitor: standby server (failover). Loaded after remote.js.
   Server: Settings → «Резервный сервер» — the plan of candidates.
   Workstation: the state of replication / election, «Стать сервером».
   Everywhere: a banner while a standby server works. */

const foT = iso => iso && !String(iso).startsWith('0001') ? fmtTime(iso) : '—';
const foAgo = iso => iso && !String(iso).startsWith('0001') ? ago(iso) : 'нет';

// ---------------------------------------------------------------- banner
function foBanner() {
  let b = $('#fo-banner');
  if (!b) { b = document.createElement('div'); b.id = 'fo-banner'; $('main').insertBefore(b, $('main').firstChild); }
  const sb = S.st?.standby, F = S.local?.failover || {};
  let html = '';
  if (sb && sb.from && !sb.from.startsWith('0001')) {
    const mine = F.active;
    if (sb.returning) {
      html = `<div class="banner fo ok-b"><span>✔ Основной сервер восстановлен — ${sb.returnTo ? 'данные передаются резервному серверу «' + esc(sb.returnTo) + '»' : 'агенты возвращаются, данные передаются, резерв скоро выключится'}</span><span class="grow"></span></div>`;
    } else {
      html = `<div class="banner fo"><span>🛟 ${mine ? '<b>Этот компьютер работает как резервный сервер</b>' : 'Работает <b>резервный сервер «' + esc(sb.name) + '»</b> (' + esc(sb.host) + ')'}: основной не отвечает с ${esc(foT(sb.mainDown))}. Настройки и клиенты — только для чтения.</span><span class="grow"></span><a class="btn sm" href="#/settings" onclick="setTimeout(()=>$('#fo-card')?.scrollIntoView({behavior:'smooth'}),300)">Подробнее</a></div>`;
    }
  } else if (isClientMode() && F.state && !F.active) {
    html = `<div class="banner fo warn-b"><span>🛟 ${esc(F.state)}</span><span class="grow"></span><a class="btn sm" href="#/settings" onclick="setTimeout(()=>$('#fo-card')?.scrollIntoView({behavior:'smooth'}),300)">Подробнее</a></div>`;
  }
  if (b.innerHTML !== html) b.innerHTML = html;
}
const foRenderShellOrig = renderShell;
// eslint-disable-next-line no-func-assign
renderShell = function () { foRenderShellOrig.apply(this, arguments); foBanner(); };
const foRenderBadgeOrig = renderRemoteBadge;
// eslint-disable-next-line no-func-assign
renderRemoteBadge = function () { foRenderBadgeOrig.apply(this, arguments); foBanner(); };

// ---------------------------------------------------------------- settings card
async function failoverBlock() {
  const el = $('#fo-block'); if (!el) return;
  const L = S.local || {};
  if (L.mode === 'client') return foWorkstationBlock(el);
  if (L.mode === 'remote') {
    $('#fo-card').style.display = 'none';
    return;
  }
  let d;
  try { d = await apiOrig('GET', 'remote'); } catch (e) { el.innerHTML = `<p class="bad-t">${esc(e.message)}</p>`; return; }
  const f = d.failover || {};
  const peers = f.peers || [];
  const full = (d.users || []).filter(u => u.role !== 'view').length;
  el.innerHTML = `<p class="small muted">Если этот компьютер (основной сервер) перестанет отвечать, роль сервера автоматически возьмёт одно из рабочих мест администраторов — то, у которого <b>лучший канал связи</b> с клиентами. Агенты и остальные рабочие места переключатся на него сами, на резерве появится уведомление, в Telegram придёт сообщение. Когда основной сервер вернётся, резерв передаст ему всё, что произошло (инциденты, журнал, отчёты агентов), и выключится.</p>
    ${!d.allow || !full ? `<p class="warn-t">Нужны рабочие места с полным доступом: разрешите подключение рабочих мест выше и добавьте хотя бы одно с правами «полный доступ».</p>` : ''}
    ${!d.tls ? `<p class="bad-t">Для резервного сервера нужен TLS на порту агентов: копия данных с паролями передаётся только по шифрованному каналу.</p>` : ''}
    <div class="row" style="gap:16px;flex-wrap:wrap">
      <label class="chk"><input type="checkbox" id="fo-on" ${!f.off ? 'checked' : ''}> <b>Резервный сервер включён</b></label>
      <label class="chk">Резерв берёт роль после <input type="number" id="fo-after" min="30" max="3600" step="10" value="${f.afterSec || 60}" style="width:80px"> с молчания сервера</label>
      <button class="btn sm" id="fo-save">Сохранить</button>
    </div>
    <div class="small muted" style="margin:8px 0">Агентов, умеющих переключаться на резерв: <b>${f.agentsCapable || 0}</b> из ${f.agentsTotal || 0}${f.agentsCapable < f.agentsTotal ? ' — остальные получат эту возможность после автообновления до версии 1.0.8' : ''}.</div>
    <table class="tbl"><tr><th>№</th><th>Рабочее место</th><th>Агенты его видят</th><th>Оно видит узлы</th><th>Оценка</th><th>Копия данных</th><th>Состояние</th></tr>
    ${peers.map(p => `<tr><td><b>${p.rank || '—'}</b></td>
      <td><b>${esc(p.name)}</b><div class="small muted">${esc(p.host || '')} · ${(p.addrs || []).map(esc).join(', ') || 'адрес неизвестен'}:${p.port || ''}${p.version ? ' · ' + esc(p.version) : ''}</div></td>
      <td>${p.agentsTotal ? `${p.agentsOk} из ${p.agentsTotal}${p.agentsMs ? ' · ' + p.agentsMs.toFixed(0) + ' мс' : ''}` : '<span class="muted">нет данных</span>'}</td>
      <td>${p.hostsTotal ? `${p.hostsOk} из ${p.hostsTotal}${p.hostsMs ? ' · ' + p.hostsMs.toFixed(0) + ' мс' : ''}` : '<span class="muted">нет данных</span>'}</td>
      <td>${p.score != null ? p.score.toFixed(0) : '—'}</td>
      <td>${foAgo(p.replicaAt)}</td>
      <td>${p.rank ? `<span class="ok-t">● готово${p.rank === 1 ? ' — первый резерв' : ''}</span>` : `<span class="warn-t">${esc(p.why || '—')}</span>`}<div class="small muted">на связи ${foAgo(p.hello)}</div></td></tr>`).join('') || '<tr><td colspan="7" class="muted">Рабочие места ещё не выходили на связь (нужен NetMonitor 1.0.8 или новее на рабочих местах)</td></tr>'}
    </table>
    <p class="small muted">Оценка канала: 70% — доля агентов, которые достучались до рабочего места, 30% — доля узлов клиентов, доступных с него; при равенстве выбирается меньшая задержка. Каждое рабочее место должно принимать подключения на порт ${d.port} (на нём кнопка «Открыть порт в брандмауэре»).</p>
    ${f.last ? `<p class="small">Последний раз резервный сервер «${esc(f.last.standby)}» работал с ${esc(foT(f.last.from))} по ${esc(foT(f.last.to))}; передано инцидентов: ${f.last.incidents}, записей журнала: ${f.last.events}, отчётов агентов: ${f.last.agents}.</p>` : ''}`;
  $('#fo-save').onclick = async () => {
    await act(() => apiOrig('POST', 'remote/failover', { off: !$('#fo-on').checked, afterSec: +$('#fo-after').value || 60 }), 'Сохранено');
    failoverBlock();
  };
  $('#fo-on').onchange = () => $('#fo-save').click();
}

async function foWorkstationBlock(el) {
  let f;
  try { f = await apiOrig('GET', 'local/failover'); } catch (e) { el.innerHTML = `<p class="bad-t">${esc(e.message)}</p>`; return; }
  const plan = f.plan || [];
  const sb = f.standby;
  const rankTxt = f.standbyOff ? 'выключено на этом компьютере' : f.rank ? `резерв №${f.rank} из ${plan.length}` : (f.notWhy || f.helloErr || 'нет данных от сервера');
  el.innerHTML = `${f.active ? `<p class="bad-t"><b>🛟 Этот компьютер сейчас работает как резервный сервер</b> с ${esc(foT(sb?.from))} (${sb?.reason === 'manual' ? 'включено вручную' : 'автоматически'}): мониторинг клиентов, приём агентов, Telegram. Агентов на связи: ${f.standbyAgents || 0}.</p>` : ''}
    ${f.usingName ? `<p class="warn-t"><b>Основной сервер недоступен</b> — это рабочее место работает через резервный сервер «${esc(f.usingName)}».</p>` : ''}
    ${f.state && !f.active ? `<p class="warn-t">${esc(f.state)}</p>` : ''}
    <p class="small muted">Если основной сервер перестанет отвечать, его роль автоматически возьмёт рабочее место с лучшим каналом связи. Для этого рабочее место держит зашифрованную копию данных сервера и принимает подключения на порт агентов.</p>
    <label class="chk"><input type="checkbox" id="fo-can" ${!f.standbyOff ? 'checked' : ''}> <b>Это рабочее место может стать резервным сервером</b></label>
    <div class="kv" style="margin-top:10px">
      <span>Основной сервер</span><b class="${f.mainOk ? 'ok-t' : 'bad-t'}">${f.mainOk ? '● отвечает' : '● не отвечает' + (f.mainDown && !f.mainDown.startsWith('0001') ? ' с ' + esc(foT(f.mainDown)) : '') + (f.mainErr ? ' — ' + esc(f.mainErr) : '')}</b>
      <span>Очередь резерва</span><b>${esc(rankTxt)}</b>
      <span>Копия данных</span><b>${f.replicaAt && !f.replicaAt.startsWith('0001') ? 'от ' + esc(foT(f.replicaAt)) : 'нет'}${f.replicaErr ? ` <span class="bad-t">— ${esc(f.replicaErr)}</span>` : ''}</b>
      <span>Порт ${f.port || ''}</span><b>${f.listening ? '<span class="ok-t">● принимает подключения</span>' : `<span class="muted">не открыт${f.listenErr ? ' — ' + esc(f.listenErr) : ''}</span>`}</b>
      <span>Связь с клиентами</span><b>${f.hostsTotal ? `доступно узлов ${f.hostsOk} из ${f.hostsTotal}${f.hostsMs ? ', ' + f.hostsMs.toFixed(0) + ' мс' : ''} (${esc(foAgo(f.hostsAt))})` : '—'}</b>
      <span>План резерва</span><b>${plan.length ? plan.map(p => `${p.rank}. ${esc(p.name)}`).join(' · ') : 'нет кандидатов'}</b>
    </div>
    ${(f.peers || []).length ? `<div class="small muted" style="margin-top:6px">Другие рабочие места: ${(f.peers || []).map(p => `${esc(p.name)} — ${p.ok ? (p.status?.standby ? 'резервный сервер' : p.status?.seesServer ? 'видит основной сервер' : 'на связи') : 'нет связи'}`).join('; ')}</div>` : ''}
    <div class="row" style="margin-top:12px;flex-wrap:wrap">
      <button class="btn" id="fo-repl">⟳ Обновить копию данных</button>
      <button class="btn" id="fo-fw">🛡 Открыть порт ${f.port || 8766} в брандмауэре</button>
      ${!f.active && !f.mainOk ? '<button class="btn danger" id="fo-take">🛟 Стать сервером</button>' : ''}
      ${f.active && f.mainOk ? '<button class="btn primary" id="fo-release">Вернуть роль основному серверу</button>' : ''}
    </div>`;
  $('#fo-can').onchange = async e => { await act(() => apiOrig('POST', 'local/failover/prefs', { standbyOff: !e.target.checked }), 'Сохранено'); failoverBlock(); };
  $('#fo-repl').onclick = async () => { await act(() => apiOrig('POST', 'local/failover/replica'), 'Копия данных обновлена'); failoverBlock(); };
  $('#fo-fw').onclick = () => act(() => apiOrig('POST', 'local/failover/firewall'), 'Подтвердите запрос прав администратора');
  if ($('#fo-take')) $('#fo-take').onclick = async () => {
    if (!await confirmBox('Основной сервер не отвечает. Сделать этот компьютер резервным сервером сейчас? Он начнёт мониторинг клиентов и приём агентов с последней копией данных; остальные рабочие места и агенты переключатся на него.', 'Стать сервером')) return;
    await act(() => apiOrig('POST', 'local/failover/takeover'), 'Этот компьютер стал резервным сервером');
    loadLocal(); failoverBlock();
  };
  if ($('#fo-release')) $('#fo-release').onclick = async () => {
    await act(() => apiOrig('POST', 'local/failover/release'), 'Данные будут переданы основному серверу примерно через минуту');
    failoverBlock();
  };
}
