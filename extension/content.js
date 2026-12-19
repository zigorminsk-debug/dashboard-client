// Zentrix CSL ИИ — контентный скрипт на страницах Google.
// Ждёт ответа в режиме ИИ (AI Mode / AI Overview), забирает текст и отправляет
// в панель Zentrix CSL (/api/ai/result). Работает только для вкладки, которую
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
  // Google в режиме ИИ иногда отказывается отвечать на длинный технический
  // запрос: «Не удается дать ответ на этот поисковый запрос» — а при
  // повторном открытии того же текста отвечает (1.1.7). Отказ — не результат:
  // в отчёт он попасть не должен, вместо него — автоповтор.
  const REFUSAL_RE = /Не уд(?:ает|ё)тся дать ответ на этот (?:поиск|запрос)/i;
  let refusal = false;
  function grab() {
    refusal = false;
    // VwiC3b — классический AI Overview; data-md — блоки AI Mode/Gemini.
    // Берём самый длинный блок: ответ обычно самый крупный на странице.
    for (const sel of ['div.VwiC3b', 'main [data-md]', '#rcnt [data-md]']) {
      let best = '';
      for (const el of document.querySelectorAll(sel)) {
        const t = (el.innerText || '').trim();
        if (t.length > best.length) best = t;
      }
      if (best.length > 80) {
        if (REFUSAL_RE.test(best)) { refusal = true; return ''; }
        return best.slice(0, 12000);
      }
    }
    // блок отказа бывает короче 80 знаков и вне селекторов ответа — ищем
    // фразу по всей странице, чтобы не пропустить
    if (document.body && REFUSAL_RE.test(document.body.innerText || '')) refusal = true;
    return '';
  }

  let timer;
  async function finish(ok, text) {
    clearInterval(timer);
    await chrome.storage.local.remove('active');
    for (let i = 0; i < 3; i++) {
      try {
        const r = await chrome.runtime.sendMessage({ nmResult: true, id: act.id, answer: text, ok });
        if (r && r.ok) return;
      } catch (e) { /* сервис-воркер просыпается — повторяем */ }
      await new Promise(res => setTimeout(res, 1500));
    }
  }

  timer = setInterval(async () => {
    const text = grab();
    const now = Date.now();
    if (text !== lastTxt) { lastTxt = text; lastChange = now; }
    if (refusal) {
      // автоповтор (1.1.7): перезагружаем вкладку с тем же запросом — то, что
      // человек делает руками; не более 2 попыток (tries пишет bg.js = 0,
      // здесь наращиваем), после — честный «ответ не пришёл»
      clearInterval(timer);
      const tries = (act.tries || 0) + 1;
      if (tries <= 2) {
        await chrome.storage.local.set({ active: Object.assign({}, act, { tries }) });
        setTimeout(() => location.reload(), 800);
        return;
      }
      await finish(false, '');
      return;
    }
    const timeout = now - started > budget;
    if (!timeout) {
      if (!text) return;
      if (now - lastChange < stableFor) return; // ответ ещё дописывается — ждём
    }
    await finish(!!text, text);
  }, 1500);
})();
