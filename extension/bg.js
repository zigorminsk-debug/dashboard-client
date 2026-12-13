// NetMonitor ИИ — фоновая служба расширения.
// Опрашивает панель (/api/ai/pending), открывает Google в режиме ИИ (udm=50)
// с текстом ошибки; content.js забирает ответ и шлёт /api/ai/result.
// Наружу уходит только то, что прислала панель: текст ошибки или скрипт —
// без клиентов и прочего контекста.

const AI_URL = 'https://www.google.com/search?udm=50&q=';

function ensureAlarm() {
  chrome.alarms.create('nm-poll', { periodInMinutes: 0.5, delayInMinutes: 0.1 });
}
chrome.runtime.onInstalled.addListener(ensureAlarm);
chrome.runtime.onStartup.addListener(ensureAlarm);
chrome.alarms.onAlarm.addListener(a => { if (a.name === 'nm-poll') poll().catch(() => {}); });

async function cfg() {
  const o = await chrome.storage.local.get(['panel', 'token']);
  return o.panel && o.token ? o : null;
}

async function poll() {
  const c = await cfg();
  if (!c) return;
  let r;
  try {
    r = await fetch(c.panel + '/api/ai/pending?t=' + encodeURIComponent(c.token));
  } catch (e) {
    // панель не отвечает — попробуем позже; причину пишем для настроек
    await chrome.storage.local.set({ lastPoll: { ts: Date.now(), ok: false, err: 'панель не отвечает' } });
    return;
  }
  await chrome.storage.local.set({ lastPoll: { ts: Date.now(), ok: r.ok, status: r.status } });
  if (!r.ok) return;
  let req;
  try { req = await r.json(); } catch (e) { return; }
  if (!req || !req.id) return;
  const vt = req.kind === 'vt';
  await chrome.storage.local.set({
    active: { id: req.id, kind: req.kind, ts: Date.now(), name: req.name || '', content: req.content || '' },
    lastTask: { ts: Date.now(), kind: req.kind, name: req.name || '' },
  });
  // vt — страница загрузки VirusTotal; иначе — Google в режиме ИИ
  const url = vt ? 'https://www.virustotal.com/gui/home/upload' : AI_URL + encodeURIComponent(req.prompt || '');
  // одна вкладка на сервис: если уже открыта — переключаем её, не плодим вкладки
  const tabs = await chrome.tabs.query({ url: vt ? 'https://www.virustotal.com/*' : 'https://www.google.com/*' });
  if (tabs.length) await chrome.tabs.update(tabs[0].id, { url, active: true });
  else await chrome.tabs.create({ url });
}

// ответ из content.js (Google или VirusTotal) → панель
chrome.runtime.onMessage.addListener((msg, _sender, send) => {
  if (!msg || (msg.nmResult !== true && msg.nmVT !== true)) return;
  sendResult(msg).then(() => send({ ok: true })).catch(() => send({ ok: false }));
  return true; // асинхронный ответ
});

async function sendResult(msg) {
  const c = await cfg();
  if (!c) throw new Error('расширение не настроено');
  let r;
  try {
    r = await fetch(c.panel + '/api/ai/result?t=' + encodeURIComponent(c.token), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-NetMonitor': '1' },
      body: JSON.stringify({ id: msg.id, answer: msg.answer || '', ok: !!msg.ok }),
    });
  } catch (e) {
    await chrome.storage.local.set({ lastResult: { ts: Date.now(), ok: false, err: 'панель не отвечает' } });
    throw e;
  }
  if (!r.ok) {
    await chrome.storage.local.set({ lastResult: { ts: Date.now(), ok: false, status: r.status } });
    throw new Error('HTTP ' + r.status);
  }
  await chrome.storage.local.remove('active');
  await chrome.storage.local.set({ lastResult: { ts: Date.now(), ok: !!msg.ok, answer: !!msg.answer } });
}
