'use strict';
// ---------------------------------------------------------------- board
// Табло (1.0.73): полноэкранный режим для телевизора в офисе — плитки
// клиентов цветом состояния, без меню и карточек. Механика как у Радара:
// свой оверлей поверх интерфейса, Esc — закрыть, F — во весь экран,
// автообновление каждые 5 секунд из общего цикла опроса (S.st).
// Клик по плитке открывает клиента.
const Board = (function () {
  let el = null, timer = null, open = false;

  function mount() {
    el = document.createElement('div');
    el.id = 'board';
    el.className = 'hidden';
    el.innerHTML = `<div class="bd-head"><span class="bd-title"><img src="/favicon.png" alt=""> Zentrix CSL · Табло</span>
      <span class="bd-clock"></span><span class="bd-hint">Esc — закрыть · F — во весь экран</span></div>
      <div class="bd-grid"></div>`;
    document.body.appendChild(el);
    el.onclick = e => {
      if (e.target.closest('.bd-hint')) return;
      const t = e.target.closest('[data-bc]');
      if (!t) return;
      close();
      location.hash = '#/client/' + t.dataset.bc;
    };
  }

  // boardHTML: плитки клиентов (чистая функция — для проверок и рендера).
  // Цвет плитки — состояние клиента (clientState), как на «Обзоре».
  function boardHTML(st) {
    const clients = (st?.clients || []).map(c => ({ c, s: clientState(c) }));
    const order = { down: 0, work: 1, warn: 2, unknown: 3, ok: 4, paused: 5 };
    const al = (st?.alerts || []).filter(a => a.active);
    clients.sort((a, b) => order[a.s] - order[b.s] || (b.c.priority === 'vip') - (a.c.priority === 'vip') || a.c.name.localeCompare(b.c.name, 'ru'));
    const NAME = { down: ['Проблема', 'err'], work: ['В работе', 'work'], warn: ['Предупреждение', 'warn'], ok: ['Всё работает', 'ok'], unknown: ['Нет данных', 'unknown'], paused: ['Обслуживание', 'paused'] };
    return clients.map(({ c, s }) => {
      const hosts = c.hosts || [], total = hosts.length;
      const up = hosts.filter(h => h.status.state === 'up').length;
      const ags = (st.agents || []).filter(a => a.clientId === c.id);
      const agOn = ags.filter(a => a.online).length;
      const probs = al.filter(a => a.clientId === c.id).length;
      const vip = c.priority === 'vip' ? ' <span class="bd-vip">VIP</span>' : '';
      const paused = s === 'paused' ? ' <span class="badge">пауза</span>' : '';
      return `<div class="bd-tile ${NAME[s][1]}" data-bc="${esc(c.id)}" title="Открыть клиента (Esc выйдет из табло)">
        <div class="bd-state">${NAME[s][0]}${vip}${paused}</div>
        <div class="bd-name">${esc(c.name)}</div>
        <div class="bd-nums">${total ? `узлы <b>${up}/${total}</b>` : 'узлов нет'}${ags.length ? ` · агенты <b class="${agOn < ags.length ? 'bd-warn-num' : ''}">${agOn}/${ags.length}</b>` : ''}${probs ? ` · проблем: <b>${probs}</b>` : ''}</div>
      </div>`;
    }).join('') || '<div class="bd-empty">Клиентов нет — добавьте первого на «Обзоре».</div>';
  }

  function clock() {
    const c = el && el.querySelector('.bd-clock');
    if (c) { const d = new Date(); c.textContent = d.toLocaleDateString('ru-RU', { weekday: 'long', day: '2-digit', month: 'long' }) + ' · ' + d.toLocaleTimeString('ru-RU'); }
  }

  function render() {
    if (!open) return;
    const g = el.querySelector('.bd-grid');
    if (g) g.innerHTML = boardHTML(S.st);
  }

  function fullscreen(on) {
    try { if (on && !document.fullscreenElement) document.documentElement.requestFullscreen(); else if (!on && document.fullscreenElement) document.exitFullscreen(); } catch (e) { }
  }

  function show() {
    if (open) return;
    if (!el) mount();
    open = true;
    el.classList.remove('hidden');
    document.body.classList.add('board-open');
    render(); clock();
    clearInterval(timer);
    timer = setInterval(() => { render(); clock(); }, 5000);
    if (typeof poll === 'function') poll(); // свежие данные для следующего тика
  }

  function close() {
    if (!open) return;
    open = false;
    clearInterval(timer);
    fullscreen(false);
    el.classList.add('hidden');
    document.body.classList.remove('board-open');
  }

  document.addEventListener('keydown', e => {
    if (!open) return;
    if (e.key === 'Escape' && !document.fullscreenElement) { e.preventDefault(); close(); }
    else if (e.key === 'Escape') { fullscreen(false); }
    else if (e.key === 'f' || e.key === 'F' || e.key === 'а' || e.key === 'А') { e.preventDefault(); fullscreen(!document.fullscreenElement); }
  });
  document.addEventListener('keydown', e => {
    if (open || e.ctrlKey || e.altKey || e.metaKey) return;
    const tg = e.target && e.target.tagName;
    if (tg === 'INPUT' || tg === 'TEXTAREA' || tg === 'SELECT' || !$('#modal').classList.contains('hidden')) return;
    if (e.key === 'b' || e.key === 'B' || e.key === 'и' || e.key === 'И') { e.preventDefault(); show(); }
  });

  return { show, close, get open() { return open; }, boardHTML };
})();
