// «📱 Пуш на телефон» в Настройках (push.go, 1.0.267): включение порта
// телефона, чекбоксы событий («чтобы приходили только самые важные»),
// сертификат, подключение по QR, список телефонов с проверкой и отключением.
async function pushBlock() {
  const el = $('#push-block'); if (!el) return;
  let d;
  try { d = await api('GET', 'push'); } catch (e) { el.innerHTML = `<p class="bad-t">${esc(e.message)}</p>`; return; }
  const client = typeof isClientMode === 'function' && isClientMode();
  const local = !client && !(typeof isBrowserRemote === 'function' && isBrowserRemote());
  // рабочее место: своя точка подключения телефонов (push_relay.go, 1.0.268)
  let rl = null;
  if (client) { try { rl = await api('GET', 'local/push'); } catch (e) { rl = { err: e.message, urls: [] }; } }
  const viaRelay = !!(rl && rl.running && (rl.urls || []).length);
  const onCats = new Set(d.on || []);
  const catBox = c => `<label class="chk" title="${esc(c.hint || '')}"><input type="checkbox" data-pu-cat="${esc(c.id)}" ${onCats.has(c.id) ? 'checked' : ''}> ${esc(c.title)}</label>`;
  const devs = d.devices || [];
  const ago = t => t && !String(t).startsWith('0001') ? fmtTime(t) : '—';
  el.innerHTML = `
    <p class="small muted set-hint">ℹ Уведомления приходят на Android через службу Google (FCM), но текст шифруется от панели до телефона — Google видит только зашифрованный блок. Аккаунт Google/Firebase не нужен, в интернет ничего не открывается: панель только отправляет исходящие запросы на fcm.googleapis.com. По нажатию на уведомление открывается тревога — нужен доступ к панели (офисная сеть или WireGuard).</p>
    <div class="grid2">
      <label class="chk"><input type="checkbox" id="pu-en" ${d.enabled ? 'checked' : ''}> Включить пуш-уведомления</label>
      <label class="f"><span>Порт телефона (HTTPS, только из локальной сети и VPN)</span><input id="pu-port" type="number" value="${esc(d.port || 8767)}"></label>
      <label class="f"><span>Дополнительные адреса для сертификата — IP панели в WireGuard и других VPN, через запятую (адреса сетевых карт добавляются сами)</span><input id="pu-names" type="text" value="${esc(d.names || '')}" placeholder="например 10.8.0.1"></label>
    </div>
    <h3 style="margin:14px 0 6px">Ошибки серверов — присылаются при любой важности</h3>
    <div class="grid2">${(d.cats || []).filter(c => c.server).map(catBox).join('')}</div>
    <p class="small muted" style="margin:6px 0 0">Перегрев и ошибки процессора и памяти приходят от датчиков сервера (опрос оборудования ESXi, iDRAC/iLO, SSH) — агент Windows их не собирает. Тот же выбор определяет, какие тревоги показывает страница телефона (там есть «Показать все»).</p>
    <details style="margin-top:10px"><summary class="small">Другие события (по умолчанию выключены)</summary>
      <div class="grid2" style="margin-top:6px">
        <label class="chk"><input type="checkbox" id="pu-warn" ${d.warning ? 'checked' : ''}> 🟡 Для этих групп присылать и «ВАЖНО» (иначе только КРИТИЧНО; заявки — всегда)</label>
      </div>
      <div class="grid2">${(d.cats || []).filter(c => !c.server).map(catBox).join('')}</div>
    </details>
    <div class="grid2" style="margin-top:8px"><label class="chk"><input type="checkbox" id="pu-rec" ${d.recovered ? 'checked' : ''}> ✅ Присылать «Восстановлено» (проблема ушла)</label></div>
    <div class="row" style="margin-top:12px"><button class="btn primary" id="pu-save">Сохранить</button>
      ${d.enabled ? (d.running ? '<span class="badge ok">порт телефона работает</span>' : `<span class="badge err" title="${esc(d.err || '')}">порт не запущен${d.err ? ': ' + esc(d.err) : ''}</span>`) : ''}</div>
    ${client && d.enabled ? `
    <h3 style="margin:16px 0 6px">Точка подключения телефонов в офисе этого рабочего места</h3>
    <p class="small muted set-hint">ℹ Для телефонов, которые не достают до сервера (другой офис). Телефон подключается к этому компьютеру, а он передаёт запросы на сервер по своему защищённому каналу рабочего места. Пуши по-прежнему отправляет сервер — они приходят, даже когда этот компьютер выключен; он нужен для подключения телефона и чтобы открыть тревогу по нажатию. Сертификат на телефоне тот же.</p>
    <div class="grid2">
      <label class="chk"><input type="checkbox" id="pu-rl-en" ${rl && rl.enabled ? 'checked' : ''}> Принимать телефоны на этом компьютере</label>
      <label class="f"><span>Порт телефона на этом компьютере</span><input id="pu-rl-port" type="number" value="${esc((rl && rl.port) || 8767)}"></label>
      <label class="f"><span>Дополнительные адреса этого компьютера (WireGuard и т.п.), через запятую</span><input id="pu-rl-names" type="text" value="${esc((rl && rl.names) || '')}"></label>
    </div>
    <div class="row" style="margin-top:8px"><button class="btn sm primary" id="pu-rl-save">Сохранить</button><button class="btn sm" id="pu-rl-fw" title="Разрешить порт телефона в брандмауэре Windows этого компьютера — только из локальных сетей и VPN">🛡 Открыть порт в брандмауэре этого компьютера</button>
      ${rl && rl.enabled ? (rl.running ? '<span class="badge ok">точка работает</span>' : `<span class="badge err">не запущена${rl.err ? ': ' + esc(rl.err) : ''}</span>`) : ''}</div>
    ${viaRelay ? `<div class="small muted">Адреса для телефонов этого офиса: ${rl.urls.map(u => `<span class="mono">${esc(u)}</span>`).join(' · ')}</div>` : ''}` : ''}
    ${d.enabled && (d.running || viaRelay) ? `
    <h3 style="margin:16px 0 6px">Подключение телефона</h3>
    <ol class="small" style="margin:0 0 8px 18px;padding:0">
      ${local ? '<li><button class="btn sm" id="pu-fw" title="Разрешить порт телефона в брандмауэре Windows — только из локальных сетей и VPN (10.x, 172.16–31.x, 192.168.x, 100.64.x)">🛡 Открыть порт в брандмауэре</button> — один раз (Ideco: разрешить WireGuard-подсети доступ к этому порту, в интернет НЕ пробрасывать).</li>' : ''}
      <li>Сертификат на телефон — один раз: <a class="btn sm" href="/api/push/ca.crt" download="zentrix-csl-phone-ca.crt">⬇ Сертификат</a> или со страницы телефона (ссылка в QR). Android: Настройки → Безопасность → Шифрование и учётные данные → Установить сертификат → <b>Сертификат ЦС</b>. Отпечаток SHA-256: <span class="mono small copy" data-copy="${esc(d.caFp || '')}" title="Нажмите, чтобы скопировать">${esc(d.caFp || '—')}</span>. Сертификат удостоверяет только адреса локальных сетей и VPN — для сайтов интернета он недействителен.</li>
      <li><button class="btn sm primary" id="pu-pair">📱 Подключить телефон</button> — QR со ссылкой (одноразовый код, 15 минут). Откройте в Chrome на телефоне (${viaRelay ? 'в Wi-Fi этого офиса' : 'в офисной Wi-Fi сервера или с включённым WireGuard'}) → «Включить уведомления».</li>
    </ol>
    <div class="small muted">${viaRelay ? 'QR ведёт на этот компьютер. Адреса сервера' : 'Адреса страницы телефона'}: ${(d.urls || []).map(u => `<span class="mono">${esc(u)}</span>`).join(' · ') || '—'}</div>` : ''}
    <h3 style="margin:16px 0 6px">Подключённые телефоны: ${devs.length}</h3>
    ${devs.length ? `<table class="bk"><tr><th>Устройство</th><th>Подключено</th><th>Последний пуш</th><th></th></tr>${devs.map(x => `<tr>
      <td>${esc(x.name)}<div class="small muted">был на связи: ${ago(x.lastSeen)}</div></td><td class="small">${ago(x.created)}</td>
      <td class="small">${ago(x.lastOk)}${x.lastErr ? `<div style="color:var(--err)">${esc(x.lastErr)}</div>` : ''}</td>
      <td><button class="btn sm" data-pu-test="${esc(x.id)}">🔔 Тест</button><button class="btn sm danger" data-pu-rm="${esc(x.id)}" data-pu-name="${esc(x.name)}">Отключить</button></td></tr>`).join('')}</table>
      <div class="row" style="margin-top:8px"><button class="btn sm" id="pu-testall">🔔 Тест на все</button></div>` : '<div class="small muted">Пока нет.</div>'}
    <h3 style="margin:16px 0 6px">🔐 Подтверждение опасных действий на телефоне</h3>
    <p class="small muted set-hint">ℹ Защита от вируса, укравшего пароли и вход в панель: команды агентам (кроме безопасных — обновить, опросить, просканировать), установка программ и агентов, изменение настроек, доступа рабочих мест и пушей, восстановление копии, перенос данных, новый телефон и смена Google Authenticator выполняются только после «✅ Разрешить» на подключённом телефоне. На телефон приходит пуш «🔐 Подтвердите действие» с описанием, кто и что делает; «⛔ Запретить» — предупреждение в журнал, на телефоны и в Telegram. Выключить защиту можно только с разрешения телефона. Если все телефоны потеряны — закройте Zentrix CSL, удалите в файле данных строку <span class="mono">"approve": true</span> и запустите снова.</p>
    <div class="row">${d.approve
      ? '<span class="badge ok">включено</span><button class="btn sm" id="pu-ap-off">Выключить</button>'
      : `<span class="badge">выключено</span><button class="btn sm primary" id="pu-ap-on" ${devs.length && d.running ? '' : 'disabled title="Сначала включите пуш и подключите телефон"'}>Включить</button>`}</div>`;

  $('#pu-save').onclick = () => act(async () => {
    const cats = $$('[data-pu-cat]').filter(c => c.checked).map(c => c.dataset.puCat);
    await api('POST', 'push', { enabled: $('#pu-en').checked, port: parseInt($('#pu-port').value, 10) || 8767, names: $('#pu-names').value.trim(), warning: $('#pu-warn').checked, recovered: $('#pu-rec').checked, cats });
    pushBlock();
  }, 'Настройки пушей сохранены');
  const on = (sel, fn) => { const b = $(sel); if (b) b.onclick = fn; };
  on('#pu-fw', () => act(() => api('POST', 'push/firewall'), 'Подтвердите запрос прав администратора'));
  on('#pu-rl-save', () => act(async () => {
    const x = await api('POST', 'local/push', { enabled: $('#pu-rl-en').checked, port: parseInt($('#pu-rl-port').value, 10) || 8767, names: $('#pu-rl-names').value.trim() });
    if (x.enabled && !x.running && x.err) toast('Точка подключения не запущена: ' + x.err, 'err');
    pushBlock();
  }, 'Сохранено'));
  on('#pu-rl-fw', () => act(() => api('POST', 'local/push/firewall'), 'Подтвердите запрос прав администратора'));
  on('#pu-pair', async () => {
    let r;
    try { r = await api('POST', 'push/pair'); } catch (e) { toast(e.message, 'err'); return; }
    // на рабочем месте с точкой подключения — QR на этот компьютер, код — от сервера
    const urls = viaRelay ? rl.urls.map(u => u + '?pair=' + encodeURIComponent(r.code || '')) : (r.urls || []);
    const qrs = urls.map(u => { const q = qrcode(0, 'M'); q.addData(u); q.make(); return `<div style="display:inline-block;margin:6px;text-align:center;vertical-align:top"><div style="background:#fff;padding:8px;border-radius:8px;width:220px">${q.createSvgTag(4, 2, 'QR-код подключения телефона')}</div><div class="mono small" style="max-width:240px;word-break:break-all">${esc(u.replace(/\?pair=.*/, ''))}</div></div>`; }).join('');
    modal(`<h2>📱 Подключить телефон</h2>
      <p class="small">Отсканируйте камерой телефона и откройте в <b>Chrome</b>. ${viaRelay ? 'Телефон должен быть в Wi-Fi офиса этого рабочего места.' : 'Телефон должен быть в офисной Wi-Fi или с включённым <b>WireGuard</b>.'} Если адресов несколько — берите тот, что доступен телефону.</p>
      <div>${qrs || '<span class="muted">Нет адресов</span>'}</div>
      <p class="small muted">Код одноразовый, действует до ${esc(fmtTime(r.until))}. Если Chrome пишет «Подключение не защищено» — сначала установите сертификат (страница телефона подскажет), затем откройте QR снова.</p>
      <div class="row" style="justify-content:flex-end;margin-top:10px"><button class="btn" data-ui="close">Готово</button></div>`);
  });
  const test = id => act(async () => {
    const r = await api('POST', 'push/test', { id });
    const res = r.results || [];
    const bad = res.filter(x => !x.ok);
    if (bad.length) toast(bad.map(x => `${x.name}: ${x.err}`).join('; '), 'err');
    else toast(`Отправлено: ${res.map(x => x.name).join(', ')}`);
    pushBlock();
  });
  $$('[data-pu-test]').forEach(b => b.onclick = () => test(b.dataset.puTest));
  on('#pu-testall', () => test(''));
  on('#pu-ap-on', async () => {
    if (!await confirmBox('Включить подтверждение опасных действий на телефоне? Проверьте, что пуш «🔔 Тест» на телефон приходит: без телефона опасные действия станут недоступны.', 'Включить')) return;
    act(() => api('POST', 'push/approve', { on: true }), 'Подтверждение на телефоне включено').then(pushBlock);
  });
  on('#pu-ap-off', () => act(() => api('POST', 'push/approve', { on: false }), 'Подтверждение на телефоне выключено').then(pushBlock));
  $$('[data-pu-rm]').forEach(b => b.onclick = async () => {
    if (!await confirmBox(`Отключить телефон «${b.dataset.puName}» от пуш-уведомлений? Подключить снова можно по QR.`, 'Отключить')) return;
    act(() => api('POST', 'push/remove', { id: b.dataset.puRm }), 'Телефон отключён').then(pushBlock);
  });
}
