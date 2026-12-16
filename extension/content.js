// NetMonitor ИИ — контентный скрипт на страницах Google.
// Ждёт ответа в режиме ИИ (AI Mode / AI Overview), забирает текст и отправляет
// в панель NetMonitor (/api/ai/result). Работает только для вкладки, которую
// открыло расширение (active в storage, свежий ts, udm=50).

(async () => {
  const o = await chrome.storage.local.get('active');
  const act = o.active;
  if (!act || !act.id) return;
  if (act.kind === 'vt') return; // этим занимается vt.js на virustotal.com
  if (Date.now() - (act.ts || 0) > 5 * 60 * 1000) return; // устарело — не наша вкладка

  // Страница согласия Google: кликаем «Отклонить» и ждём целевую страницу —
  // в адресе согласия нет udm=50, поэтому эта проверка должна идти ПОСЛЕ
  // (раньше она возвращала раньше и согласие никогда не нажималось).
  if (location.host === 'consent.google.com') {
    const b = document.querySelector('#rejectAll, #submitApprove, button[data-consent-answer]');
    if (b) b.click();
    return;
  }
  if (!location.search.includes('udm=50')) return;

  const started = Date.now();
  // kind=report (разбор заражения): Google пишет длинный отчёт дольше обычного
  // ответа — бюджет 3 минуты; и не отправляем обрывок, пока текст растёт
  // (раньше брался первый блок >80 знаков — в модалке оказывался хвост).
  const budget = act.kind === 'report' ? 180000 : 90000;
  const stableFor = act.kind === 'report' ? 6000 : 2500;
  let lastTxt = '', lastChange = Date.now();
  function grab() {
    // VwiC3b — классический AI Overview; data-md — блоки AI Mode/Gemini.
    // Берём самый длинный блок: ответ обычно самый крупный на странице.
    for (const sel of ['div.VwiC3b', 'main [data-md]', '#rcnt [data-md]']) {
      let best = '';
      for (const el of document.querySelectorAll(sel)) {
        const t = (el.innerText || '').trim();
        if (t.length > best.length) best = t;
      }
      if (best.length > 80) return best.slice(0, 12000);
    }
    return '';
  }

  const timer = setInterval(async () => {
    const text = grab();
    const now = Date.now();
    if (text !== lastTxt) { lastTxt = text; lastChange = now; }
    const timeout = now - started > budget;
    if (!timeout) {
      if (!text) return;
      if (now - lastChange < stableFor) return; // ответ ещё дописывается — ждём
    }
    clearInterval(timer);
    await chrome.storage.local.remove('active');
    for (let i = 0; i < 3; i++) {
      try {
        const r = await chrome.runtime.sendMessage({ nmResult: true, id: act.id, answer: text, ok: !!text });
        if (r && r.ok) return;
      } catch (e) { /* сервис-воркер просыпается — повторяем */ }
      await new Promise(res => setTimeout(res, 1500));
    }
  }, 1500);
})();
