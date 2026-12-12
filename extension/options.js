const $ = id => document.getElementById(id);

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
    $('st').textContent = 'Сохранено: ' + u.origin;
  } catch (e) {
    $('st').textContent = 'Ошибка: ' + e.message;
  }
};
