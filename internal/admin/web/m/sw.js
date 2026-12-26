// Service worker страницы телефона Zentrix CSL (push.go, 1.0.267):
// показывает пуш-уведомление и по нажатию открывает тревогу.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

self.addEventListener('push', e => {
  let d = {};
  try { d = e.data ? e.data.json() : {}; } catch (_) { d = { title: 'Zentrix CSL', body: e.data ? e.data.text() : '' }; }
  const crit = d.sev === 'critical' && !d.rec;
  const opt = {
    body: d.body || '',
    icon: '/m/icon.png',
    badge: '/m/icon.png',
    silent: !!d.silent,
    requireInteraction: crit, // критичное не исчезает само
    timestamp: Date.now(),
    data: { url: d.url || '/m/' },
  };
  if (d.tag) { opt.tag = d.tag; opt.renotify = true; } // повтор той же тревоги заменяет уведомление
  if (!d.silent) opt.vibrate = crit ? [400, 150, 400, 150, 400] : [200];
  e.waitUntil(self.registration.showNotification(d.title || 'Zentrix CSL', opt));
});

self.addEventListener('notificationclick', e => {
  e.notification.close();
  const url = new URL((e.notification.data && e.notification.data.url) || '/m/', self.location.origin).href;
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(ws => {
    for (const w of ws) {
      if (w.url.startsWith(self.location.origin + '/m/')) {
        return w.focus().then(f => (f || w).navigate ? (f || w).navigate(url) : null).catch(() => self.clients.openWindow(url));
      }
    }
    return self.clients.openWindow(url);
  }));
});
