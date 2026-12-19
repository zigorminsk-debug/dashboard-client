const $ = id => document.getElementById(id);

// Страница, открытая файлом с диска (file://): chrome.* API расширения
// недоступны, скрипт падал молча — статус оставался «—», а кнопки «не
// работали». Говорим об этом явно и просим открыть страницу через расширение.
if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) {
  $('status').textContent = 'Страница открыта как файл — расширению она недоступна. Откройте настройки через расширение: chrome://extensions → «Zentrix CSL ИИ» → «Настройки» (или значок расширения → «Настройки»).';
  document.querySelectorAll('button').forEach(b => { b.disabled = true; });
  throw new Error('chrome.storage недоступен: options.html открыта не через расширение');
}

chrome.storage.local.get(['panel', 'token']).then(o => {
  if (o.panel) $('url').value = o.panel + '/?t=' + (o.token || '');
});

$('save').onclick = async () => {
  const v = $('url').value.trim();
  try {
    const u = new URL(v);
    const t = u.searchParams.get('t');
    if (!u.origin || u.origin === 'null') throw new Error('не похоже на ссылку панели');
    if (!t) throw new Error('в ссылке нет токена ?t=…');
    await chrome.storage.local.set({ panel: u.origin, token: t });
    // 127.0.0.1/localhost работает только на этом же компьютере: на клиентах
    // панель обычно на другом сервере — подсказываем, где взять рабочую ссылку
    const loop = u.hostname === 'localhost' || u.hostname === '::1' || /^127\./.test(u.hostname);
    $('st').textContent = 'Сохранено: ' + u.origin + (loop
      ? ' — 127.0.0.1 работает только на этом же компьютере. Если панель на другом сервере: в панели Настройки → «Программа» → «🔗 Ссылка для расширения "Zentrix CSL ИИ"» → «С других компьютеров» (или в трее панели → «🔗 Ссылка ИИ — другие компьютеры»); ссылку можно скопировать, открыв панель в браузере на этом компьютере.'
      : '');
    showStatus();
    chrome.runtime.sendMessage({ nmRefresh: true }).catch(() => {}); // значок на панели инструментов
  } catch (e) {
    $('st').textContent = 'Ошибка: ' + e.message;
  }
};

// Состояние канала (1.1.1): где именно цепочка оборвалась — опрос панели,
// задача ушла в Google или ответ не дошёл.
const fmtTs = ts => (ts ? new Date(ts).toLocaleTimeString() : '');
async function showStatus() {
  const o = await chrome.storage.local.get(['panel', 'token', 'lastPoll', 'lastTask', 'lastResult']);
  const out = [];
  if (!o.panel || !o.token) out.push('Ссылка панели не сохранена.');
  const p = o.lastPoll;
  out.push(p
    ? 'Опрос панели (' + fmtTs(p.ts) + '): ' + (p.ok ? 'идёт' : (p.err || ('HTTP ' + p.status)))
    : 'Опрос панели ещё не выполнялся.');
  const t = o.lastTask;
  if (t) out.push('Последняя задача (' + fmtTs(t.ts) + '): ' + (t.kind === 'vt' ? 'файл → VirusTotal' : 'текст → Google'));
  const lr = o.lastResult;
  if (lr) {
    let s;
    if (lr.ok && lr.answer) s = 'ответ принят панелью ✓';
    else if (lr.ok) s = 'вкладка закрыта без ответа Google';
    else if (lr.err) s = lr.err;
    else if (lr.status) s = 'HTTP ' + lr.status;
    // панель приняла доставку (HTTP 200), но текста ответа не было:
    // Google отказался отвечать или не уложился в таймаут — раньше это
    // печаталось как «HTTP undefined» (нет номера ошибки — нечему быть)
    else s = 'доставлено панели, но ответа от Google нет (отказ или таймаут)';
    out.push('Последний ответ (' + fmtTs(lr.ts) + '): ' + s);
  }
  $('status').textContent = out.join(' · ');
}
showStatus();

// Проверка связи: ping отвечает, не выдавая задачу из очереди (в отличие
// от pending). На старой панели — 404, это тоже ответ. Результат — рядом с
// кнопкой (#chk), а удачный ping обновляет «Состояние канала».
// версия расширения (1.1.7): видно, какие файлы установлены — значок/повторы
// появляются только после обновления файлов и перезагрузки (chrome://extensions → ⟳)
$('ver').textContent = 'Расширение: v' + chrome.runtime.getManifest().version;

// очистка очереди панели (1.1.7): накопленный хвост задач (пока расширение
// было отключено) открывал Google сам — кнопка сбрасывает без перезапуска
$('clearq').onclick = async () => {
  const o = await chrome.storage.local.get(['panel', 'token']);
  if (!o.panel || !o.token) {
    $('chk').textContent = 'Сначала сохраните ссылку панели';
    return;
  }
  try {
    const r = await fetch(o.panel + '/api/ai/clear?t=' + encodeURIComponent(o.token), {
      method: 'POST', headers: { 'X-ZentrixCSL': '1' },
    });
    if (!r.ok) {
      $('chk').textContent = 'Панель ответила HTTP ' + r.status + ' (нужна панель 1.0.188+)';
      return;
    }
    const j = await r.json();
    $('chk').textContent = 'Очищено задач: ' + (j.cleared || 0);
    chrome.runtime.sendMessage({ nmRefresh: true }).catch(() => {}); // значок сразу пересчитать
  } catch (e) {
    $('chk').textContent = 'Панель недоступна: ' + ((e && e.message) || e);
  }
};

$('check').onclick = async () => {
  const o = await chrome.storage.local.get(['panel', 'token']);
  if (!o.panel || !o.token) {
    $('chk').textContent = 'Сначала сохраните ссылку панели';
    return;
  }
  const remember = async v => {
    try { await chrome.storage.local.set({ lastPoll: v }); showStatus(); } catch (e) { /* best effort */ }
    // состояние канала изменилось — пересчитать значок расширения
    chrome.runtime.sendMessage({ nmRefresh: true }).catch(() => {});
  };
  try {
    const r = await fetch(o.panel + '/api/ai/ping?t=' + encodeURIComponent(o.token));
    if (!r.ok) {
      await remember({ ts: Date.now(), ok: false, status: r.status });
      $('chk').textContent = 'Панель ответила HTTP ' + r.status + ' — проверьте токен и версию панели';
      return;
    }
    const j = await r.json();
    await remember({ ts: Date.now(), ok: true, status: r.status });
    $('chk').textContent = 'Связь есть, задач в очереди: ' + (j.queued || 0);
  } catch (e) {
    await remember({ ts: Date.now(), ok: false, err: 'панель не отвечает' });
    $('chk').textContent = 'Панель недоступна: ' + ((e && e.message) || e)
      + ' — если только что обновили расширение, перезагрузите его (chrome://extensions → «Zentrix CSL ИИ» → ⟳) и проверьте, что адрес панели открывается в браузере с этого компьютера';
  }
};
