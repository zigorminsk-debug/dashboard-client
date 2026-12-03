// The «Print / save as PDF» button of the HTML reports (audit A-03: no inline
// handlers under Content-Security-Policy script-src 'self').
(function () {
  var b = document.getElementById('nm-print');
  if (b) b.addEventListener('click', function () { window.print(); });
})();
