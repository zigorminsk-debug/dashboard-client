// The «Print / save as PDF» button of the HTML reports (audit A-03: no inline
// handlers under Content-Security-Policy script-src 'self').
(function () {
  var b = document.getElementById('nm-print');
  if (b) b.addEventListener('click', function () { window.print(); });
  // «Отправить по почте» on the inventory report (1.0.48): the letter is
  // assembled server-side (HTML body + CSV attachment), the address is the
  // input next to the button or the recipients of the settings.
  var m = document.getElementById('nm-mail');
  if (m) m.addEventListener('click', function () {
    var to = (document.getElementById('nm-mail-to') || {}).value || '';
    m.disabled = true; m.textContent = 'Отправляем…';
    var url = m.dataset.mailUrl || '/api/inventory/email';
    fetch(url + '?client=' + encodeURIComponent(m.dataset.client || '') + '&to=' + encodeURIComponent(to) + (m.dataset.month ? '&month=' + encodeURIComponent(m.dataset.month) : ''), { method: 'POST', headers: { 'X-NetMonitor': '1' } })
      .then(function (r) { return r.text().then(function (t) { return { ok: r.ok, t: t }; }); })
      .then(function (res) { m.textContent = res.ok ? '✓ Отправлено' : '✗ ' + (res.t || 'ошибка').slice(0, 120); })
      .catch(function (e) { m.textContent = '✗ ' + e.message; })
      .then(function () { setTimeout(function () { m.disabled = false; m.textContent = 'Отправить по почте'; }, 4000); });
  });
})();
