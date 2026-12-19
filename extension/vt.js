// Zentrix CSL ИИ — VirusTotal (virustotal.com/gui/home/upload).
// Панель прислала содержимое файла (агент, команда script-get): подсовываем
// его в input[type=file] страницы загрузки, ждём переход на /gui/file/<hash>/
// detection и возвращаем вердикт в панель (POST /api/ai/result).
// Работает только для вкладки, которую открыло расширение (active.kind=vt).
// Анонимный предел VirusTotal — 4 загрузки в сутки; капчу/вход content-скрипт
// не проходит — об этом вернётся понятный ответ.

(async () => {
  const o = await chrome.storage.local.get('active');
  const act = o.active;
  if (!act || act.kind !== 'vt' || !act.id) return;
  if (Date.now() - (act.ts || 0) > 5 * 60 * 1000) return; // устарело
  if (location.hostname !== 'www.virustotal.com') return;

  const send = async (ok, answer) => {
    await chrome.storage.local.remove('active');
    for (let i = 0; i < 3; i++) {
      try {
        const r = await chrome.runtime.sendMessage({ nmVT: true, id: act.id, ok, answer });
        if (r && r.ok) return;
      } catch (e) { /* сервис-воркер просыпается — повторяем */ }
      await new Promise(res => setTimeout(res, 1500));
    }
  };
  const fail = why => send(false, 'VirusTotal: ' + why);

  const captchaWall = () =>
    !!document.querySelector('iframe[src*="captcha"], iframe[src*="recaptcha"], .h-captcha, #challenge-form');

  // уже на странице результата (вкладку не перезагружали) — сразу вердикт
  if (/\/gui\/file\//.test(location.href)) {
    return reportVerdict();
  }

  if (location.pathname.includes('login') || captchaWall()) {
    return fail('страница просит вход или капчу — пройдите её вручную и повторите кнопку');
  }

  // 1. форма загрузки (SPA может рендерить её с задержкой)
  const t0 = Date.now();
  let input = null;
  while (!input && Date.now() - t0 < 30000) {
    input = document.querySelector('input[type="file"]');
    if (!input) await new Promise(r => setTimeout(r, 500));
  }
  if (!input) return fail('не найдена форма загрузки на странице — откройте virustotal.com/gui/home/upload вручную');
  if (captchaWall()) return fail('VirusTotal показал капчу — пройдите её вручную');

  // 2. файл из панели → input (байты текста восстанавливаются TextEncoder'ом)
  let file;
  try {
    const bytes = new TextEncoder().encode(act.content || '');
    file = new File([bytes], act.name || 'sample.txt', { type: 'application/octet-stream' });
    const dt = new DataTransfer();
    dt.items.add(file);
    input.files = dt.files;
  } catch (e) {
    return fail('браузер не дал подставить файл: ' + e.message);
  }
  input.dispatchEvent(new Event('change', { bubbles: true }));
  input.dispatchEvent(new Event('input', { bubbles: true }));

  // 3. кнопка подтверждения, если страница её показывает (иначе стартует сама)
  await new Promise(r => setTimeout(r, 1500));
  const go = [...document.querySelectorAll('button, [role="button"]')]
    .find(b => /^(upload|scan|confirm|загрузить|сканировать|подтвердить)\b/i.test((b.textContent || '').trim()));
  if (go) go.click();

  // 4. ждём страницу файла — VT переходит на /gui/file/<hash>/… без перезагрузки
  const t1 = Date.now();
  while (!/\/gui\/file\//.test(location.href)) {
    if (Date.now() - t1 > 150000) {
      return fail('за 2,5 минуты результат не появился (анонимный предел — 4 загрузки в сутки, попробуйте завтра или войдите в аккаунт)');
    }
    if (captchaWall()) return fail('VirusTotal показал капчу — пройдите её вручную');
    await new Promise(r => setTimeout(r, 1500));
  }
  await new Promise(r => setTimeout(r, 2500)); // счёт детектов дорисовывается
  return reportVerdict();

  // вердикт со страницы детектов: крупное «X/70» или «не распознано»
  async function reportVerdict() {
    const url = location.href.split('?')[0];
    const txt = (document.body.innerText || '').slice(0, 6000);
    const m = txt.match(/\b(\d{1,2})\s*\/\s*(\d{1,3})\b/);
    if (m && +m[1] > 0) {
      return send(true, `VirusTotal: ${m[1]} из ${m[2]} движков распознали угрозу\n${url}`);
    }
    if (/no engines|not detected|undetected|clean|не обнаружен/i.test(txt)) {
      return send(true, `VirusTotal: ни один движок не распознал угрозу\n${url}`);
    }
    return send(true, `VirusTotal: сканирование завершено, счёт не прочитался — откройте вкладку\n${url}`);
  }
})();
