'use strict';
// ---------------------------------------------------------------- radar
// Full-screen animated radar: every main server monitoring goes through is a
// blip (1.0.38: the agents, hosts and hardware behind it are not drawn; their
// problems colour the server and are listed in its tooltip). The rotating beam
// "polls" the servers it passes (a real check is requested for every host
// behind it), the blip flashes with the result.
const Radar = (() => {
  const C = { face: '#0a224a', face2: '#061633', rim: '#142a5c', acc: '#2ee8a5', up: '#2ee8a5', down: '#ff4d5e', work: '#ff8c3a', warn: '#ffc94d', off: '#6f7f9f', chk: '#e8fff6' };
  const TAU = Math.PI * 2;
  const SPEEDS = { slow: 20, normal: 10, fast: 5 };
  const pref = (k, d) => { try { const v = localStorage.getItem('radar.' + k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } };
  const setPref = (k, v) => { try { localStorage.setItem('radar.' + k, JSON.stringify(v)); } catch (e) { } };

  let el, cv, ctx, raf = 0, timer = 0, open = false;
  let W = 0, H = 0, DPR = 1, cx = 0, cy = 0, R = 0;
  let st = null, nodes = [], sectors = [], byId = {};
  let t0 = 0, beam = 0, prevBeam = 0, rev = 0, polledRev = 0, polledLast = 0;
  let speed = pref('speed', 'normal'), poll = pref('poll', true), sound = pref('sound', false), vol = pref('vol', 0.7), labels = pref('labels', true), sea = pref('sea', true);
  let hover = null, sprites = {}, audio = null, queue = [], sending = false, lastDown = 0;
  let nets = [], hlNet = null; // networks: a router and the devices behind it, each with its own colour

  // ---- data ------------------------------------------------------------
  function colorOf(n) {
    return { up: C.up, down: C.down, dep: C.down, work: C.work, warn: C.warn, unk: C.warn, off: C.off }[n.state] || C.off;
  }
  // build places the main servers (1.0.38): only the servers monitoring goes
  // through are drawn — an agent that reports to Zentrix CSL itself (a main
  // agent with the agents of the LAN behind it, or a single agent). Everything
  // else is behind one of them: the agents reporting through a main agent,
  // hardware and Zabbix records it polls, the hosts of the client. The colour of
  // a server is the worst problem of itself and of everything behind it; the
  // tooltip lists the problems. A client without agents is one node of its own
  // (its hosts are checked by Zentrix CSL directly). Positions stay stable
  // between refreshes as long as the set of servers does not change.
  function build(state) {
    st = state;
    const old = byId;
    const clients = [...(state.clients || [])].sort((a, b) => a.name.localeCompare(b.name, 'ru'));
    const agents = state.agents || [], agById = {};
    agents.forEach(a => agById[a.id] = a);
    const isMain = a => !a.source && !(a.viaRelay && agById[a.viaRelay]);
    const mainsBy = {};
    agents.filter(isMain).forEach(a => (mainsBy[a.clientId || ''] = mainsBy[a.clientId || ''] || []).push(a));
    // the primary server of a client: its main agent (relay), else online, else by name
    Object.values(mainsBy).forEach(l => l.sort((x, y) => (y.relayPort > 0) - (x.relayPort > 0) || y.online - x.online || x.hostname.localeCompare(y.hostname, 'ru')));
    const groups = clients.map(c => ({ id: c.id, name: c.name, paused: c.paused, c, mains: mainsBy[c.id] || [] }));
    if ((mainsBy[''] || []).length) groups.push({ id: '', name: 'Без клиента', paused: false, c: null, mains: mainsBy[''] });
    const list = groups.filter(g => g.mains.length || (g.c && (g.c.hosts || []).length));
    // node of every thing: main agent id -> node, client -> its primary node
    const items = [];
    for (const g of list) {
      const its = g.mains.length ? g.mains.map(m => ({ type: 'srv', id: 'agent:' + m.id, ag: m, g }))
        : [{ type: 'client', id: 'client:' + g.id, ag: null, g }];
      its.forEach(it => { it.behind = { agents: [], hosts: [] }; it.probs = []; });
      g.items = its;
      items.push(...its);
    }
    const nodeOfAgent = {}, nodeOfHost = {}, primary = {};
    for (const g of list) {
      primary[g.id] = g.items[0];
      g.items.forEach(it => { if (it.ag) nodeOfAgent[it.ag.id] = it; });
    }
    // agents behind: through a main agent, or polled by one (Parent), else the client's primary
    for (const a of agents) {
      if (nodeOfAgent[a.id] && nodeOfAgent[a.id].ag === a) continue;
      // the main agent at the top of the relay chain
      const top = x => { for (let k = 0; x && k < 6; k++) { const m = nodeOfAgent[x.id]; if (m && m.ag === x) return m; x = agById[x.viaRelay]; } return null; };
      let it = (a.viaRelay && top(agById[a.viaRelay])) || null;
      if (!it && a.parent) it = top(agById[a.parent]);
      if (!it) it = primary[a.clientId || ''] || null;
      if (!it) continue;
      nodeOfAgent[a.id] = it;
      it.behind.agents.push(a);
    }
    for (const g of list) {
      for (const h of (g.c && g.c.hosts) || []) {
        const ag = agents.find(a => a.hostId === h.id);
        const it = (ag && nodeOfAgent[ag.id]) || primary[g.id];
        nodeOfHost[h.id] = it; it.behind.hosts.push(h);
      }
    }
    // problems: the active alerts, a host that is down before its alert is raised,
    // an agent behind that is silent
    const SEV = { critical: 2, warning: 1 };
    // the colour of a point (1.0.43, one scheme in all views): a new accident
    // is red, an acknowledged / taken / snoozed one is orange («в работе»,
    // no blinking), a warning is yellow; the list keeps «✓ подтв.»
    const rank = p => p.sev === 2 ? (p.acked ? 2 : 3) : p.sev;
    const seen = new Set();
    for (const al of (state.alerts || [])) {
      if (!al.active) continue;
      const it = (al.agentId && nodeOfAgent[al.agentId]) || (al.hostId && nodeOfHost[al.hostId]) || (al.clientId && primary[al.clientId]) || null;
      if (!it) continue;
      const ag = al.agentId && agById[al.agentId];
      let h = null;
      if (!ag && al.hostId && it.g.c) h = (it.g.c.hosts || []).find(x => x.id === al.hostId) || null;
      const where = ag ? ag.hostname : h ? h.name : '';
      // the title starts with «Клиент / сервер: » or «Клиент: » — both are shown apart
      let text = al.title || '';
      for (const pre of [it.g.name + ' / ' + where + ': ', it.g.name + ': ', where + ': ']) if (pre.length > 2 && text.startsWith(pre)) { text = text.slice(pre.length); break; }
      if (where && text.startsWith(where + ' ')) text = text.slice(where.length + 1); // «Клиент: узел не отвечает»
      it.probs.push({ sev: SEV[al.severity] || 1, where, self: !!(ag && it.ag && ag.id === it.ag.id), text, msg: al.message || '', since: al.since, acked: al.acked });
      if (al.hostId) seen.add('h:' + al.hostId);
      if (al.agentId) seen.add('a:' + al.agentId);
    }
    for (const it of items) {
      for (const h of it.behind.hosts) {
        const s = h.status || {};
        if (h.enabled !== false && s.state === 'down' && !seen.has('h:' + h.id))
          it.probs.push({ sev: s.dependent ? 1 : 2, where: h.name, text: s.dependent ? 'недоступен (за упавшим «' + s.dependent + '»)' : 'недоступен', msg: s.lastError || '', since: s.since });
      }
      for (const a of [it.ag].concat(it.behind.agents)) {
        if (a && !a.online && !a.source && !a.pc && !seen.has('a:' + a.id)) // a switched-off workstation is not a problem (1.0.48)
          it.probs.push({ sev: a === it.ag ? 2 : 1, where: a.hostname, self: a === it.ag, text: 'агент не на связи', msg: '', since: a.lastSeen });
      }
      // an acknowledged accident is ranked as a warning: someone is already on it
      it.probs.sort((x, y) => rank(y) - rank(x) || (x.self ? -1 : 0) - (y.self ? -1 : 0) || new Date(y.since || 0) - new Date(x.since || 0));
    }
    const total = list.reduce((s, g) => s + g.items.length, 0) || 1;
    const gap = list.length > 1 ? Math.min(0.06, 0.5 / list.length) : 0;
    let a = 0;
    nodes = []; sectors = []; byId = {}; nets = [];
    for (const g of list) {
      const n = g.items.length, w = TAU * n / total;
      const start = a + gap / 2, width = w - gap;
      g.items.forEach((it, i) => {
        const ang = start + (i + 0.5) / n * width;
        const r = n === 1 ? 0.6 : 0.5 + (i % 3) * 0.17; // several servers of a client: three rings
        const prev = old[it.id] || {};
        const nd = Object.assign(prev, { type: it.type, id: it.id, ag: it.ag, ang, r, client: g.name, clientId: g.id, net: null, isRoot: it.ag ? it.ag.relayPort > 0 : false,
          behind: it.behind, probs: it.probs, parentId: '' });
        const worst = it.probs.reduce((m, p) => Math.max(m, rank(p)), 0);
        nd.state = g.paused ? 'off' : worst === 3 ? 'down' : worst === 2 ? 'work' : worst === 1 ? 'warn' : 'up';
        nd.name = it.ag ? it.ag.hostname : g.name;
        nd.icon = it.ag ? '⛁' : '🏢';
        nd.addr = it.probs.length ? `${it.probs.length} ${plural(it.probs.length, 'проблема', 'проблемы', 'проблем')}` : '';
        // the beam polls the hosts behind the server; the result flash when a check ends
        nd.hostIds = it.behind.hosts.filter(h => h.enabled !== false).map(h => h.id);
        const lc = it.behind.hosts.reduce((m, h) => { const t = (h.status || {}).lastCheck || ''; return t > m ? t : m; }, '');
        if (prev.lastCheck && lc && lc !== prev.lastCheck && prev.pending) { nd.resultAt = performance.now(); nd.pending = false; }
        nd.lastCheck = lc;
        nd.checking = it.behind.hosts.some(h => h.status && h.status.checking);
        nodes.push(nd); byId[it.id] = nd;
      });
      sectors.push({ start: a, end: a + w, mid: start + width / 2, name: g.name, id: g.id, bad: g.items.some(it => byId[it.id].state === 'down'), paused: g.paused });
      a += w;
    }
    hlNet = null;
    hud();
  }
  function plural(n, one, few, many) {
    const m10 = n % 10, m100 = n % 100;
    return m10 === 1 && m100 !== 11 ? one : m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14) ? few : many;
  }

  // ---- HUD panels: labels must not run under them ------------------------
  let hudRects = [], hudAt = 0;
  function huds(now) {
    if (now - hudAt < 500) return hudRects;
    hudAt = now;
    const base = el.getBoundingClientRect();
    hudRects = [...el.querySelectorAll('.rd-hud')].map(h => {
      const r = h.getBoundingClientRect();
      return r.width && r.height ? { x1: r.left - base.left - 14, y1: r.top - base.top - 6, x2: r.right - base.left + 14, y2: r.bottom - base.top + 6 } : null;
    }).filter(Boolean);
    return hudRects;
  }
  const hit = (a, b) => a.x1 < b.x2 && a.x2 > b.x1 && a.y1 < b.y2 && a.y2 > b.y1;

  // ---- geometry --------------------------------------------------------
  const xy = (ang, r) => [cx + Math.sin(ang) * r * R, cy - Math.cos(ang) * r * R];
  function resize() {
    DPR = Math.min(window.devicePixelRatio || 1, 2);
    W = el.clientWidth; H = el.clientHeight;
    cv.width = W * DPR; cv.height = H * DPR;
    cv.style.width = W + 'px'; cv.style.height = H + 'px';
    cx = W / 2; cy = H / 2 + 6;
    R = Math.max(80, Math.min(W, H) / 2 - Math.max(46, Math.min(W, H) * 0.075));
    sprites = {};
  }
  function sprite(color) {
    const k = color + '|' + Math.round(R);
    if (sprites[k]) return sprites[k];
    const s = Math.max(28, Math.round(R * 0.09)) * DPR;
    const c = document.createElement('canvas'); c.width = c.height = s * 2;
    const g = c.getContext('2d');
    const gr = g.createRadialGradient(s, s, 0, s, s, s);
    gr.addColorStop(0, color); gr.addColorStop(0.18, color); gr.addColorStop(0.32, hexA(color, 0.45)); gr.addColorStop(1, hexA(color, 0));
    g.fillStyle = gr; g.fillRect(0, 0, s * 2, s * 2);
    return (sprites[k] = { c, s: s / DPR });
  }
  function hexA(hex, a) {
    const n = parseInt(hex.slice(1), 16);
    return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`;
  }


  // ---- drawing ---------------------------------------------------------
  function drawBackground(now) {
    // the sea around the sonar screen (sea.js), or the plain dark field
    if (sea) Sea.draw(ctx, now, { W, H, DPR, cx, cy, R, acc: C.acc, huds: huds(performance.now()) });
    else {
      const bg = ctx.createRadialGradient(cx, cy, R * 0.2, cx, cy, Math.max(W, H) * 0.75);
      bg.addColorStop(0, '#0b1d40'); bg.addColorStop(1, '#020814');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, W, H);
    }
  }
  // while the wreck is explored the radar shrinks to a mini screen at the bottom centre
  function miniT(m) {
    const rm = Math.max(64, Math.min(120, H * 0.13)), e = m, s = 1 - e * (1 - rm / R);
    return { s, x: lerp(cx, W / 2, e), y: lerp(cy, H - rm * 1.1 - 14, e), r: rm };
  }
  const lerp = (a, b, t) => a + (b - a) * t;
  function inMini(mx, my) {
    const t = miniT(1);
    return Math.hypot(mx - t.x, my - t.y) < t.r * 1.12;
  }
  function drawStatic(now, mini) {
    // bezel
    ctx.beginPath(); ctx.arc(cx, cy, R * 1.075, 0, TAU);
    const rim = ctx.createLinearGradient(0, cy - R, 0, cy + R);
    rim.addColorStop(0, '#1d3b7a'); rim.addColorStop(1, '#0e1f45');
    ctx.fillStyle = rim; ctx.fill();
    ctx.beginPath(); ctx.arc(cx, cy, R * 1.02, 0, TAU); ctx.fillStyle = '#05112a'; ctx.fill();
    // face
    ctx.beginPath(); ctx.arc(cx, cy, R, 0, TAU);
    const fg = ctx.createRadialGradient(cx, cy, 0, cx, cy, R);
    fg.addColorStop(0, '#0e2a5a'); fg.addColorStop(1, C.face2);
    ctx.fillStyle = fg; ctx.fill();
    if (sea && Sea.night) { // (1.0.67) ночью экран сонара темнеет вместе с морем
      const n = Sea.night();
      if (n > 0.02) { ctx.fillStyle = `rgba(2,10,26,${(0.28 * n).toFixed(3)})`; ctx.fill(); }
    }
    // degree ticks on the bezel
    ctx.save(); ctx.translate(cx, cy);
    for (let d = 0; d < 360; d += 5) {
      const a = d / 180 * Math.PI, long = d % 30 === 0;
      ctx.strokeStyle = hexA(C.acc, long ? 0.7 : 0.3); ctx.lineWidth = long ? 1.6 : 1;
      ctx.beginPath(); ctx.moveTo(Math.sin(a) * R * 1.022, -Math.cos(a) * R * 1.022);
      ctx.lineTo(Math.sin(a) * R * (long ? 1.055 : 1.04), -Math.cos(a) * R * (long ? 1.055 : 1.04)); ctx.stroke();
    }
    ctx.restore();
    // rings and cross
    ctx.strokeStyle = hexA(C.acc, 0.32); ctx.lineWidth = 1.2;
    for (const k of [0.25, 0.5, 0.75, 1]) { ctx.beginPath(); ctx.arc(cx, cy, R * k, 0, TAU); ctx.stroke(); }
    ctx.beginPath(); ctx.moveTo(cx - R, cy); ctx.lineTo(cx + R, cy); ctx.moveTo(cx, cy - R); ctx.lineTo(cx, cy + R); ctx.stroke();
    ctx.strokeStyle = hexA(C.acc, 0.12); ctx.setLineDash([3, 6]);
    ctx.beginPath();
    for (const a of [Math.PI / 4, 3 * Math.PI / 4]) { const [x1, y1] = xy(a, 1), [x2, y2] = xy(a + Math.PI, 1); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); }
    ctx.stroke(); ctx.setLineDash([]);
    // client sectors
    if (sectors.length > 1) {
      ctx.strokeStyle = hexA(C.acc, 0.22); ctx.lineWidth = 1; ctx.setLineDash([2, 5]);
      ctx.beginPath();
      for (const s of sectors) { const [x1, y1] = xy(s.start, 0.16), [x2, y2] = xy(s.start, 1); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); }
      ctx.stroke(); ctx.setLineDash([]);
    }
    // networks: a translucent band in the colour of the router, from the router to its devices
    for (const t of nets) {
      if (t.n < 2) continue;
      const a1 = t.a1 - t.pad - Math.PI / 2, a2 = t.a2 + t.pad - Math.PI / 2;
      const r1 = Math.max(0.2, t.r1 - 0.075) * R, r2 = Math.min(0.985, t.r2 + 0.075) * R;
      const dim = hlNet && hlNet !== t.id;
      ctx.beginPath(); ctx.arc(cx, cy, r2, a1, a2); ctx.arc(cx, cy, r1, a2, a1, true); ctx.closePath();
      ctx.fillStyle = hexA(t.color, dim ? 0.02 : hlNet === t.id ? 0.16 : 0.075); ctx.fill();
      ctx.strokeStyle = hexA(t.color, dim ? 0.08 : 0.4); ctx.lineWidth = 1; ctx.setLineDash([4, 4]); ctx.stroke(); ctx.setLineDash([]);
    }
    if (mini) return;
    // client labels outside the bezel
    const fs = Math.max(11, Math.min(15, R * 0.035));
    ctx.font = `600 ${fs}px Segoe UI, system-ui, sans-serif`;
    ctx.textBaseline = 'middle';
    const hr = huds(performance.now());
    const fit = (text, w) => {
      if (ctx.measureText(text).width <= w) return text;
      while (text.length > 3 && ctx.measureText(text + '…').width > w) text = text.slice(0, -1);
      return text + '…';
    };
    for (const s of sectors) {
      const arc = (s.end - s.start) * R * 1.13;
      if (sectors.length > 1 && arc < 34) continue;
      const full = (s.paused ? '⏸ ' : '') + s.name;
      let [x, y] = xy(s.mid, 1.13);
      const sx = Math.sin(s.mid);
      let align = Math.abs(sx) < 0.3 ? 'center' : sx > 0 ? 'left' : 'right';
      // free horizontal room: up to the screen edge or a HUD panel on the same height
      const y1 = y - fs * 0.7, y2 = y + fs * 0.7;
      let lo = 8, hi = W - 8;
      for (const r of hr) {
        if (y2 < r.y1 || y1 > r.y2) continue;
        if (r.x2 <= x) lo = Math.max(lo, r.x2); else if (r.x1 >= x) hi = Math.min(hi, r.x1);
        else { lo = hi = x; } // the anchor itself is under a panel
      }
      let room = align === 'left' ? hi - x : align === 'right' ? x - lo : 2 * Math.min(x - lo, hi - x);
      const want = sectors.length > 1 ? Math.max(arc * 1.6, 90) : W;
      if (room < Math.min(70, ctx.measureText(full).width)) {
        // no room outside: write the name on the bezel, centred over the sector
        [x, y] = xy(s.mid, 1.065); align = 'center'; room = Math.max(40, arc * 0.95);
      }
      const name = fit(full, Math.min(room, want));
      ctx.textAlign = align;
      ctx.lineWidth = 3; ctx.strokeStyle = 'rgba(4,14,34,.8)'; ctx.lineJoin = 'round'; ctx.strokeText(name, x, y);
      ctx.fillStyle = s.bad ? C.down : s.paused ? C.off : hexA(C.acc, 0.85);
      ctx.fillText(name, x, y);
    }
  }

  function drawSweep() {
    const trail = 1.15; // radians of afterglow behind the beam
    ctx.save();
    ctx.beginPath(); ctx.arc(cx, cy, R, 0, TAU); ctx.clip();
    if (ctx.createConicGradient) {
      const g = ctx.createConicGradient(beam - trail - Math.PI / 2, cx, cy);
      const f = trail / TAU;
      g.addColorStop(0, hexA(C.acc, 0)); g.addColorStop(f * 0.6, hexA(C.acc, 0.08)); g.addColorStop(f * 0.97, hexA(C.acc, 0.42));
      g.addColorStop(f, hexA(C.acc, 0.55)); g.addColorStop(Math.min(1, f + 0.001), hexA(C.acc, 0)); g.addColorStop(1, hexA(C.acc, 0));
      ctx.fillStyle = g; ctx.fillRect(cx - R, cy - R, R * 2, R * 2);
    } else {
      for (let i = 0; i < 40; i++) {
        const a1 = beam - trail * (i + 1) / 40, a2 = beam - trail * i / 40;
        ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, a1 - Math.PI / 2, a2 - Math.PI / 2); ctx.closePath();
        ctx.fillStyle = hexA(C.acc, 0.5 * Math.pow(1 - i / 40, 2) / 4); ctx.fill();
      }
    }
    // leading edge
    const [ex, ey] = xy(beam, 1);
    ctx.shadowColor = C.acc; ctx.shadowBlur = 14;
    ctx.strokeStyle = '#a9ffe0'; ctx.lineWidth = 2.2;
    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(ex, ey); ctx.stroke();
    ctx.restore();
    // hub
    ctx.beginPath(); ctx.arc(cx, cy, Math.max(3, R * 0.012), 0, TAU); ctx.fillStyle = '#a9ffe0'; ctx.fill();
  }

  function drawNodes(now) {
    const dot = Math.max(3.5, Math.min(8, R * 0.017));
    // links parent -> child
    ctx.lineWidth = 1.2;
    for (const n of nodes) {
      if (n.type !== 'host' || !n.parentId) continue;
      const p = byId[n.parentId]; if (!p) continue;
      const [x1, y1] = xy(p.ang, p.r), [x2, y2] = xy(n.ang, n.r);
      const bad = p.state === 'down';
      const nc = n.net && n.net.color;
      const dimL = hlNet && (!n.net || n.net.root !== hlNet);
      ctx.lineWidth = nc ? 1.6 : 1.2;
      ctx.strokeStyle = bad ? hexA(C.down, dimL ? 0.12 : 0.45) : nc ? hexA(nc, dimL ? 0.1 : 0.6) : hexA(C.acc, dimL ? 0.06 : 0.2);
      ctx.setLineDash(bad ? [4, 4] : []);
      ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
    }
    ctx.setLineDash([]);
    const fs = Math.max(10, Math.min(13, R * 0.028));
    ctx.font = `${fs}px Segoe UI, system-ui, sans-serif`; ctx.textBaseline = 'middle';
    const showLabels = labels && nodes.length <= 80;
    const pend = [];
    for (const n of nodes) {
      const [x, y] = xy(n.ang, n.r);
      n.x = x; n.y = y;
      const col = colorOf(n);
      const nc = n.net && n.net.color;
      ctx.globalAlpha = 1;
      const dimN = hlNet && (!n.net || n.net.root !== hlNet) && n !== hover;
      ctx.save();
      if (dimN) ctx.globalAlpha = 0.22;
      // network colour: a halo and a double ring for the router, a ring for the devices behind it
      if (nc) {
        if (n.isRoot) {
          ctx.beginPath(); ctx.arc(x, y, dot * 2.7, 0, TAU); ctx.fillStyle = hexA(nc, 0.2); ctx.fill();
          ctx.strokeStyle = nc; ctx.lineWidth = 1.2; ctx.beginPath(); ctx.arc(x, y, dot * 2.7, 0, TAU); ctx.stroke();
        }
        ctx.strokeStyle = nc; ctx.lineWidth = n.isRoot ? 2.6 : 1.9;
        ctx.beginPath(); ctx.arc(x, y, dot * (n.isRoot ? 1.85 : 1.6), 0, TAU); ctx.stroke();
      }
      let d = beam - n.ang; d = ((d % TAU) + TAU) % TAU;            // radians since the beam passed
      let glow = 0.28 + 0.72 * Math.pow(Math.max(0, 1 - d / (TAU * 0.85)), 2.2);
      const down = n.state === 'down';
      if (down) glow = Math.max(glow, 0.65 + 0.35 * Math.sin(now / 160));
      if (n.state === 'off') glow = Math.min(glow, 0.5);
      // pulsing alarm rings
      if (down) {
        const k = (now % 1400) / 1400;
        ctx.strokeStyle = hexA(C.down, 0.7 * (1 - k)); ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(x, y, dot * (1.4 + 3.2 * k), 0, TAU); ctx.stroke();
      }
      // ripple when the beam hits the node
      if (n.hitAt && now - n.hitAt < 900) {
        const k = (now - n.hitAt) / 900;
        ctx.strokeStyle = hexA(C.acc, 0.8 * (1 - k)); ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.arc(x, y, dot * (1 + 4 * k), 0, TAU); ctx.stroke();
      }
      // result flash
      if (n.resultAt && now - n.resultAt < 1200) {
        const k = (now - n.resultAt) / 1200;
        ctx.strokeStyle = hexA(n.state === 'up' ? '#b6ffe6' : C.down, 0.95 * (1 - k)); ctx.lineWidth = 3 * (1 - k) + 1;
        ctx.beginPath(); ctx.arc(x, y, dot * (1.3 + 1.8 * k), 0, TAU); ctx.stroke();
        glow = 1;
      }
      const sp = sprite(col);
      const ga = dimN ? 0.22 : 1;
      ctx.globalAlpha = glow * ga;
      const s = sp.s * (down ? 1.25 : 1) * (dot / 6);
      ctx.drawImage(sp.c, x - s, y - s, s * 2, s * 2);
      ctx.globalAlpha = ga;
      ctx.beginPath(); ctx.arc(x, y, dot * (n.isRoot ? 1.3 : 1), 0, TAU);
      ctx.fillStyle = col; ctx.globalAlpha = Math.max(0.55, glow) * ga; ctx.fill(); ctx.globalAlpha = ga;
      if (n.ag) { ctx.strokeStyle = col; ctx.lineWidth = 1.2; ctx.strokeRect(x - dot * 1.25, y - dot * 1.25, dot * 2.5, dot * 2.5); }
      // polling in progress
      if (n.pending && now - n.sentAt > 12000) n.pending = false;
      if (n.checking || n.pending) {
        const a = now / 180;
        ctx.strokeStyle = hexA(C.chk, 0.85); ctx.lineWidth = 1.6;
        ctx.beginPath(); ctx.arc(x, y, dot * 1.9, a, a + 1.6); ctx.stroke();
      }
      if (n === hover) { ctx.strokeStyle = '#fff'; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(x, y, dot * 2.4, 0, TAU); ctx.stroke(); }
      if ((showLabels || down || n === hover) && !(dimN && !down)) {
        const right = Math.sin(n.ang) >= -0.05, below = n.r < 0.45; // inner ring: label under the dot
        const k = 0.35 + 0.6 * glow;
        const nameCol = down ? '#ffb3ba' : n.state === 'off' ? hexA('#c9d4ea', 0.5) : nc ? hexA(nc, Math.max(0.75, k)) : hexA('#d8fff1', k);
        const parts = [[n.name, nameCol, n.isRoot ? '600 ' : '']];
        if (n.addr) parts.push(['  ' + n.addr, down ? 'rgba(255,179,186,.8)' : n.state === 'work' ? hexA(C.work, Math.max(0.75, k)) : n.state === 'warn' ? hexA(C.warn, Math.max(0.7, k)) : hexA('#c9d4ea', n.state === 'off' ? 0.45 : Math.max(0.6, k)), '']);
        pend.push({ n, parts, x, y, right, below, alpha: ctx.globalAlpha, prio: n === hover ? 4 : down ? 3 : n.isRoot ? 2 : 1 });
      }
      ctx.restore();
    }
    placeLabels(pend, dot, fs, now);
  }

  // placeLabels draws the node captions so that they do not cover each other,
  // other dots or the HUD: preferred side, other side, below, above; then the
  // name without the address; a caption that fits nowhere is hidden (except for
  // failed nodes and the one under the mouse).
  function placeLabels(pend, dot, fs, now) {
    const font = w => `${w}${fs}px Segoe UI, system-ui, sans-serif`;
    const width = parts => parts.reduce((a, [t, , w]) => { ctx.font = font(w); return a + ctx.measureText(t).width; }, 0);
    const taken = huds(now).slice();
    for (const n of nodes) { const r = dot * (n.isRoot ? 1.9 : 1.5); taken.push({ x1: n.x - r, y1: n.y - r, x2: n.x + r, y2: n.y + r, n }); }
    pend.sort((a, b) => b.prio - a.prio);
    for (const p of pend) {
      const off = p.n.isRoot ? dot * 2.9 : dot * 2, vOff = (p.n.isRoot ? dot * 2.7 : dot) + fs * 0.95;
      const variants = [p.parts];
      if (p.parts.length > 1) variants.push(p.parts.slice(0, 2), p.parts.slice(0, 1));
      let done = false;
      for (const parts of variants) {
        const w = width(parts), h = fs * 1.25;
        const cands = [];
        const side = r => ({ x: p.x + (r ? off : -off), y: p.y, align: r ? 'left' : 'right' });
        if (p.below) cands.push({ x: p.x, y: p.y + vOff, align: 'center' });
        cands.push(side(p.right), side(!p.right));
        if (!p.below) cands.push({ x: p.x, y: p.y + vOff, align: 'center' });
        cands.push({ x: p.x, y: p.y - vOff, align: 'center' });
        for (const c of cands) {
          const x1 = c.align === 'left' ? c.x : c.align === 'right' ? c.x - w : c.x - w / 2;
          const box = { x1, y1: c.y - h / 2, x2: x1 + w, y2: c.y + h / 2 };
          if (box.x1 < 4 || box.x2 > W - 4 || box.y1 < 4 || box.y2 > H - 4) continue;
          if (taken.some(t => t.n !== p.n && hit(box, t))) continue;
          taken.push(box);
          ctx.globalAlpha = p.alpha; label(parts, c.x, c.y, c.align, fs); ctx.globalAlpha = 1;
          done = true; break;
        }
        if (done) break;
      }
      if (!done && p.prio >= 3) { // failed nodes are always signed
        const c = p.below ? { x: p.x, y: p.y + vOff, align: 'center' } : { x: p.x + (p.right ? off : -off), y: p.y, align: p.right ? 'left' : 'right' };
        ctx.globalAlpha = p.alpha; label(p.parts.slice(0, 2), c.x, c.y, c.align, fs); ctx.globalAlpha = 1;
      }
    }
  }

  // label draws one line of text made of differently coloured parts
  function label(parts, x, y, align, fs) {
    const font = w => `${w}${fs}px Segoe UI, system-ui, sans-serif`;
    const ws = parts.map(([t, , w]) => { ctx.font = font(w); return ctx.measureText(t).width; });
    const total = ws.reduce((a, b) => a + b, 0);
    let px = align === 'left' ? x : align === 'right' ? x - total : x - total / 2;
    ctx.textAlign = 'left';
    // dark outline keeps the text readable over links and bands
    parts.forEach(([t, c, w], i) => {
      ctx.font = font(w);
      ctx.lineWidth = 3; ctx.strokeStyle = 'rgba(4,14,34,.75)'; ctx.lineJoin = 'round'; ctx.strokeText(t, px, y);
      ctx.fillStyle = c; ctx.fillText(t, px, y);
      px += ws[i];
    });
    ctx.font = font('');
  }

  // ---- beam polling ----------------------------------------------------
  function crossed(a) {
    // did the beam pass angle a between the previous and the current frame?
    const span = ((beam - prevBeam) % TAU + TAU) % TAU;
    const d = ((beam - a) % TAU + TAU) % TAU;
    return d <= span && span < Math.PI;
  }
  function sweepHits(now) {
    for (const n of nodes) {
      if (!crossed(n.ang)) continue;
      n.hitAt = now;
      if (sound) Sonar.echo(n, now);
      if (!poll || !(n.hostIds || []).length || n.state === 'off') continue;
      const gap = Math.max(4000, SPEEDS[speed] * 800);
      if (n.sentAt && now - n.sentAt < gap) continue;
      if (n.checking) continue;
      n.sentAt = now; n.pending = true; polledRev++;
      queue.push(...n.hostIds);
    }
    if (queue.length && !sending) flush();
  }
  async function flush() {
    sending = true;
    while (queue.length && open) {
      const batch = queue.splice(0, 6).filter(Boolean); // an empty id would check everything
      await Promise.all(batch.map(id => api('POST', 'check', { id }).catch(() => { })));
    }
    sending = false;
  }
  // ---- sonar sound (1.0.15) ---------------------------------------------
  // Like the sonar of a submarine: a ping at every revolution of the beam
  // (when it passes «12 o'clock») and an echo from every node the beam
  // passes. The echo returns later and quieter from distant nodes; its tone
  // tells the state: a clear high «tink» — in service, a double tone —
  // warning / check, a low rough tone — down. Synthesised with Web Audio
  // (no sound files). Off by default; muted in quiet hours and when the
  // sound is switched off in the tray.
  const Sonar = (() => {
    const GAIN_MAX = 2.4;
    let ac = null, master = null, bus = null, verb = null, dry = null, lastEcho = 0, echoes = 0, echoWin = 0;
    function ctxOk() {
      try {
        if (!ac) {
          ac = new (window.AudioContext || window.webkitAudioContext)();
          // 1.0.16: was too quiet even at maximum. Now the voices are ~4× louder
          // and pass a compressor (overlapping echoes do not clip); the slider
          // sets the output gain up to GAIN_MAX.
          // a limiter at the very end keeps the loudest setting free of clipping
          const lim = ac.createDynamicsCompressor();
          lim.threshold.value = -1; lim.knee.value = 0; lim.ratio.value = 20; lim.attack.value = 0.001; lim.release.value = 0.1;
          lim.connect(ac.destination);
          master = ac.createGain(); master.gain.value = vol * GAIN_MAX; master.connect(lim);
          const comp = ac.createDynamicsCompressor();
          comp.threshold.value = -10; comp.knee.value = 6; comp.ratio.value = 4; comp.attack.value = 0.003; comp.release.value = 0.25;
          comp.connect(master);
          bus = comp;
          dry = ac.createGain(); dry.gain.value = 1; dry.connect(bus);
          // reverb: decaying noise impulse — the «water»
          const len = Math.floor(ac.sampleRate * 2.6), ir = ac.createBuffer(2, len, ac.sampleRate);
          for (let ch = 0; ch < 2; ch++) {
            const d = ir.getChannelData(ch);
            for (let i = 0; i < len; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / len, 3.2);
          }
          verb = ac.createConvolver(); verb.buffer = ir;
          const wet = ac.createGain(); wet.gain.value = 0.6;
          verb.connect(wet); wet.connect(bus);
          buildOcean(); // океан: прибой и киты на тех же шинах (1.0.67)
        }
        if (ac.state === 'suspended') ac.resume().catch(() => { });
        return ac.state !== 'closed';
      } catch (e) { return false; }
    }
    const muted = () => !!(st && (st.quiet || st.soundOff));
    // tone: one voice with an attack, a pitch glide and an exponential tail
    function tone(f, f2, at, dur, gain, type, wet) {
      const o = ac.createOscillator(), g = ac.createGain(), p = ac.createStereoPanner ? ac.createStereoPanner() : null;
      o.type = type || 'sine';
      o.frequency.setValueAtTime(f, at);
      if (f2 && f2 !== f) o.frequency.exponentialRampToValueAtTime(f2, at + dur);
      g.gain.setValueAtTime(0.0001, at);
      g.gain.exponentialRampToValueAtTime(gain, at + 0.012);
      g.gain.exponentialRampToValueAtTime(0.0001, at + dur);
      o.connect(g);
      let out = g;
      if (p) { p.pan.value = tone.pan || 0; g.connect(p); out = p; }
      out.connect(dry);
      if (wet !== false) out.connect(verb);
      o.start(at); o.stop(at + dur + 0.05);
    }
    // the ping of the beam: a long sine with a slight downward glide
    function ping() {
      if (!sound || muted() || !ctxOk()) return;
      const t = ac.currentTime + 0.01;
      tone.pan = 0;
      tone(1180, 1120, t, 1.6, 0.9, 'sine');
      tone(2360, 2240, t, 0.5, 0.14, 'sine'); // overtone: the metallic «пиу»
    }
    // the echo of a node; the beam angle sets the stereo position
    function echo(n, now) {
      if (!sound || muted() || n.state === 'off' || !ctxOk()) return;
      // many nodes in one sector: at most ~12 echoes a second, problems first
      if (now - echoWin > 1000) { echoWin = now; echoes = 0; }
      const bad = n.state === 'down' || n.state === 'dep' || n.state === 'work' || n.state === 'warn' || n.state === 'unk';
      if (!bad && (echoes >= 12 || now - lastEcho < 45)) return;
      echoes++; lastEcho = now;
      const t = ac.currentTime + 0.05 + n.r * 0.35; // distant nodes answer later
      const g = 0.6 * (1.15 - n.r * 0.6);           // ...and quieter
      tone.pan = Math.max(-0.8, Math.min(0.8, Math.sin(n.ang) * 0.8));
      if (n.state === 'down') {
        tone(330, 250, t, 0.55, g * 1.25, 'triangle');
        tone(165, 140, t, 0.6, g * 0.6, 'sine');
      } else if (n.state === 'dep') {
        tone(392, 330, t, 0.35, g * 0.7, 'triangle');
      } else if (bad) {
        tone(740, 700, t, 0.18, g * 0.8, 'sine');
        tone(740, 700, t + 0.16, 0.22, g * 0.7, 'sine');
      } else {
        tone(n.ag ? 1320 : 1560, 1500, t, 0.22, g * 0.7, 'sine');
      }
    }
    function setVol(v) { if (master) master.gain.setTargetAtTime(v * GAIN_MAX, ac.currentTime, 0.05); }
    function test() { if (ctxOk()) { ping(); echo({ state: 'up', r: 0.4, ang: -0.6 }, performance.now() + 2000); echo({ state: 'down', r: 0.7, ang: 0.8 }, performance.now() + 4000); } }
    function wake() { if (sound && ac && ac.state === 'suspended') ac.resume().catch(() => { }); }
    // ---- океан: прибой и «пение китов» (1.0.67, просьба владельца) -----------
    // Тот же выключатель звука и те же тихие часы, что у сонара: непрерывный
    // фильтрованный шум с медленным «дыханием» (волны) и редкие китовые
    // стоны — синусы с долгим глиссандо через общий реверб «воды».
    let oceanG = null, oceanM = null, nextWhale = 0;
    function buildOcean() {
      if (oceanG) return;
      const len = Math.floor(ac.sampleRate * 4), buf = ac.createBuffer(2, len, ac.sampleRate);
      for (let ch = 0; ch < 2; ch++) { // мягкий «коричневый» шум — шум прибоя
        const d = buf.getChannelData(ch); let l = 0;
        for (let i = 0; i < len; i++) { l = l * 0.965 + (Math.random() * 2 - 1) * 0.035; d[i] = l * 3.4; }
      }
      const src = ac.createBufferSource(); src.buffer = buf; src.loop = true;
      const lp = ac.createBiquadFilter(); lp.type = 'lowpass'; lp.frequency.value = 420; lp.Q.value = 0.3;
      oceanG = ac.createGain(); oceanG.gain.value = 0.5;
      // «дыхание» волн: два медленных колебания громкости разной частоты
      for (const [f, dep] of [[0.07, 0.22], [0.021, 0.16]]) {
        const lfo = ac.createOscillator(), lg = ac.createGain();
        lfo.frequency.value = f; lg.gain.value = dep;
        lfo.connect(lg); lg.connect(oceanG.gain); lfo.start();
      }
      oceanM = ac.createGain(); oceanM.gain.value = 0; // общий уровень: 0 — тихо
      src.connect(lp); lp.connect(oceanG); oceanG.connect(oceanM);
      oceanM.connect(dry); oceanM.connect(verb);
      src.start();
    }
    function whale() { // один китовый стон: долгий глиссандо-синус
      const t = ac.currentTime + 0.05, f = 140 + Math.random() * 190, dur = 2.2 + Math.random() * 2.3;
      const g = ac.createGain(), p = ac.createStereoPanner ? ac.createStereoPanner() : null;
      g.gain.setValueAtTime(0.0001, t);
      g.gain.exponentialRampToValueAtTime(0.34 + Math.random() * 0.2, t + dur * 0.3);
      g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
      const mk = (fq, gg) => {
        const o = ac.createOscillator(); o.type = 'sine';
        o.frequency.setValueAtTime(fq, t);
        o.frequency.exponentialRampToValueAtTime(fq * (Math.random() < 0.5 ? 0.62 : 1.45), t + dur); // вниз или вверх — «кит» свой
        o.connect(gg); o.start(t); o.stop(t + dur + 0.1);
        return o;
      };
      const g2 = ac.createGain(); g2.gain.value = 0.3; g2.connect(g); // октава потише
      mk(f, g); mk(f * 2, g2);
      g.connect(dry);
      let out = g;
      if (p) { p.pan.value = (Math.random() * 1.4 - 0.7); g.connect(p); out = p; }
      out.connect(verb); // больше «воды»
    }
    function tick(now) { // вызывается из frame(): включает прибой и планирует китов
      if (!sound || muted()) {
        if (oceanM && ac) oceanM.gain.setTargetAtTime(0, ac.currentTime, 0.6);
        return;
      }
      if (!ctxOk()) return;
      oceanM.gain.setTargetAtTime(0.14, ac.currentTime, 1.5);
      if (now >= nextWhale) { whale(); nextWhale = now + 16000 + Math.random() * 26000; } // стон раз в 16–42 с
    }
    // hush — радар закрыт (1.0.302): прибой гасим и звук останавливаем.
    // Раньше громкость прибоя менял только кадр анимации (tick), а после
    // закрытия кадров нет — море шумело, пока не закроешь программу.
    function hush() {
      if (!ac) return;
      try {
        if (oceanM) { oceanM.gain.cancelScheduledValues(ac.currentTime); oceanM.gain.setTargetAtTime(0, ac.currentTime, 0.12); }
      } catch (e) { /* контекст уже закрыт */ }
      nextWhale = 0;
      // после затухания — пауза всего звука (киты и эхо, уже поставленные
      // в очередь, тоже замолкают); wake()/ctxOk() возобновят при открытии
      setTimeout(() => { if (!open && ac && ac.state === 'running') ac.suspend().catch(() => { }); }, 700);
    }
    return { ping, echo, setVol, test, wake, muted, ctxOk, tick, hush };
  })();
  function setSound(on) {
    sound = on; setPref('sound', sound);
    if (sound) { Sonar.ctxOk(); Sonar.test(); }
    controls();
  }

  // ---- loop --------------------------------------------------------------
  function frame() {
    if (!open) return;
    const now = performance.now();
    raf = requestAnimationFrame(frame);
    if (document.hidden) return;
    Sonar.tick(now); // прибой и киты (1.0.67)
    const period = SPEEDS[speed] * 1000;
    const pos = (now - t0) / period;
    prevBeam = beam;
    beam = (pos % 1) * TAU;
    const r = Math.floor(pos);
    if (r !== rev) { rev = r; polledLast = polledRev; polledRev = 0; hudRev(); Sonar.ping(); if (sea) Sea.ping(); }
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    drawBackground(now);
    // a node went down while the wreck is explored — back to the radar
    const downN = nodes.filter(n => n.state === 'down').length;
    if (downN > lastDown && sea && Sea.exploring()) Sea.leave();
    lastDown = downN;
    const m = sea ? Sea.zoom() : 0, keepLabels = labels;
    if (m > 0) {
      const t = miniT(m);
      ctx.setTransform(DPR * t.s, 0, 0, DPR * t.s, DPR * (t.x - cx * t.s), DPR * (t.y - cy * t.s));
      if (m > 0.3) labels = false;
    }
    drawStatic(now, m > 0.3);
    drawSweep();
    drawNodes(now);
    sweepHits(now);
    labels = keepLabels;
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    if (m > 0.6) { // hint under the mini radar
      ctx.globalAlpha = (m - 0.6) / 0.4; ctx.fillStyle = 'rgba(216,255,241,.7)'; ctx.textAlign = 'center'; ctx.textBaseline = 'alphabetic';
      ctx.font = '11px Segoe UI, system-ui, sans-serif'; const t = miniT(m);
      ctx.fillText('щелчок — назад к радару', t.x, Math.min(H - 4, t.y + t.r * 1.1 + 13)); ctx.globalAlpha = 1;
    }
    if (!nodes.length && m === 0) {
      ctx.fillStyle = hexA('#d8fff1', 0.7); ctx.textAlign = 'center'; ctx.font = '15px Segoe UI, system-ui, sans-serif';
      ctx.fillText('Серверов пока нет — добавьте клиентов, их узлы и агентов', cx, cy + R * 0.5);
    }
  }
  async function refresh() {
    try { build(await api('GET', 'state')); } catch (e) { }
  }

  // ---- HUD ---------------------------------------------------------------
  function hud() {
    if (!el) return;
    const cnt = k => nodes.filter(n => n.state === k).length;
    const down = nodes.filter(n => n.state === 'down');
    const nAg = nodes.reduce((m, n) => m + (n.ag ? 1 : 0) + n.behind.agents.filter(a => !a.source).length, 0);
    const onAg = nodes.reduce((m, n) => m + (n.ag && n.ag.online ? 1 : 0) + n.behind.agents.filter(a => !a.source && a.online).length, 0);
    const nHosts = nodes.reduce((m, n) => m + n.behind.hosts.length, 0);
    el.querySelector('.rd-stats').innerHTML = `
      <div><b>${nodes.length}</b><span>серверов</span></div>
      <div class="ok"><b>${cnt('up')}</b><span>без проблем</span></div>
      <div class="${down.length ? 'bad' : ''}"><b>${down.length}</b><span>авария</span></div>
      <div class="${cnt('work') ? 'work' : ''}"><b>${cnt('work')}</b><span>в работе</span></div>
      <div class="${cnt('warn') ? 'warn' : ''}"><b>${cnt('warn')}</b><span>предупреждения</span></div>
      <div><b>${cnt('off')}</b><span>обслуживание</span></div>
      ${nAg ? `<div><b>${onAg}/${nAg}</b><span>агентов на связи</span></div>` : ''}
      ${nHosts ? `<div><b>${nHosts}</b><span>узлов за ними</span></div>` : ''}`;
    const ago = t => t && !String(t).startsWith('0001') ? dur(Math.max(0, (Date.now() - new Date(t)) / 1000)) : '';
    el.querySelector('.rd-down').innerHTML = down.length
      ? `<h4>Авария</h4>${down.slice(0, 14).map(n => { const p = n.probs[0] || {}; return `<a data-node="${esc(n.id)}" title="${esc((p.where ? p.where + ': ' : '') + (p.text || ''))}"><i></i>${esc(n.client)} · ${esc(n.name)}${ago(p.since) ? `<span>${ago(p.since)}</span>` : ''}</a>`; }).join('')}${down.length > 14 ? `<div class="more">и ещё ${down.length - 14}</div>` : ''}`
      : `<h4 class="okh">Аварий нет</h4>`;
    el.querySelectorAll('.rd-down [data-node]').forEach(a => a.onclick = () => go(byId[a.dataset.node]));
    el.querySelector('.rd-nets').innerHTML = '';
  }
  function hudRev() {
    if (!el) return;
    el.querySelector('.rd-rev').textContent = `оборот ${rev + 1} · луч ${SPEEDS[speed]} с` + (poll ? ` · опрошено за прошлый оборот: ${polledLast}` : ' · опрос выключен');
  }
  function controls() {
    el.querySelectorAll('[data-speed]').forEach(b => b.classList.toggle('on', b.dataset.speed === speed));
    el.querySelector('[data-t=poll]').classList.toggle('on', poll);
    const sb = el.querySelector('[data-t=sound]'), mu = sound && Sonar.muted();
    sb.classList.toggle('on', sound);
    sb.textContent = !sound ? '🔈 Сонар' : mu ? '🔇 Сонар (тишина)' : '🔊 Сонар';
    sb.title = mu ? 'Звук сонара включён, но сейчас тихие часы или звук выключен в трее' : 'Звук как у сонара подводной лодки: «пинг» на каждом обороте луча и эхо от каждого узла (клавиша S)';
    const vr = el.querySelector('.rd-vol');
    vr.style.display = sound ? '' : 'none';
    vr.querySelector('input').value = Math.round(vol * 100);
    el.querySelector('[data-t=labels]').classList.toggle('on', labels);
    el.querySelector('[data-t=sea]').classList.toggle('on', sea);
    hudRev();
  }
  // tip: the server and the table of the problems of itself and of everything
  // behind it (1.0.38)
  function tip(n, mx, my) {
    const t = el.querySelector('.rd-tip');
    if (!n) { t.style.display = 'none'; return; }
    const ago = v => v && !String(v).startsWith('0001') ? dur(Math.max(0, (Date.now() - new Date(v)) / 1000)) : '';
    const b = n.behind, ags = b.agents.filter(a => !a.source).length, hw = b.agents.length - ags;
    const parts = [];
    if (ags) parts.push(`агентов: ${ags}`);
    if (hw) parts.push(`оборудование / Zabbix: ${hw}`);
    if (b.hosts.length) parts.push(`узлов: ${b.hosts.length}`);
    let head;
    if (n.ag) {
      head = `<b>⛁ ${esc(n.name)}</b><div class="c">${esc(n.client)} · ${n.ag.relayPort > 0 ? 'главный агент' : 'сервер с агентом'}</div>
        <div class="m">${n.ag.online ? 'на связи' : n.ag.pc ? 'выключен, нет связи с ' + fmtTime(n.ag.lastSeen) : '<span style="color:' + C.down + '">нет связи с ' + fmtTime(n.ag.lastSeen) + '</span>'} · ЦП ${Math.round(n.ag.cpu || 0)}% · ОЗУ ${Math.round(n.ag.mem || 0)}%</div>`;
    } else {
      head = `<b>🏢 ${esc(n.name)}</b><div class="c">клиент без агента — узлы проверяет Zentrix CSL</div>`;
    }
    if (parts.length) head += `<div class="m">за ним: ${parts.join(' · ')}</div>`;
    let body;
    if (n.state === 'off') body = '<div class="m">клиент на обслуживании — оповещения выключены</div>';
    if (!n.probs.length) body = (body || '') + `<div class="ok">✓ Проблем нет</div>`;
    else {
      const max = 12, sev = p => `<i class="sv${p.sev}"></i>`;
      body = (body || '') + `<table class="rd-pt"><tr><th></th><th>Где</th><th>Проблема</th><th>Сколько</th></tr>${n.probs.slice(0, max).map(p =>
        `<tr class="s${p.sev}"><td>${sev(p)}</td><td>${p.self ? 'этот сервер' : esc(p.where || '—')}</td><td>${esc(p.text.slice(0, 110))}${p.msg ? `<div class="m">${esc(p.msg.split('\n')[0].slice(0, 110))}</div>` : ''}${p.acked ? ' <span class="m">✓ подтв.</span>' : ''}</td><td>${ago(p.since)}</td></tr>`).join('')}</table>
        ${n.probs.length > max ? `<div class="m">и ещё ${n.probs.length - max}</div>` : ''}`;
    }
    t.innerHTML = head + body + `<div class="m">щелчок — ${n.ag ? 'страница сервера' : 'карточка клиента'}</div>`;
    t.classList.add('wide');
    t.style.display = 'block';
    const w = t.offsetWidth, h = t.offsetHeight;
    t.style.left = Math.max(10, Math.min(W - w - 10, mx + 16)) + 'px';
    t.style.top = Math.max(10, Math.min(H - h - 10, my + 14)) + 'px';
  }
  function tipText(html, mx, my) {
    const t = el.querySelector('.rd-tip');
    if (!html) { t.style.display = 'none'; return; }
    t.innerHTML = html; t.classList.remove('wide'); t.style.display = 'block';
    t.style.left = Math.min(W - t.offsetWidth - 10, mx + 16) + 'px';
    t.style.top = Math.min(H - t.offsetHeight - 10, my + 14) + 'px';
  }
  function pick(mx, my) {
    let best = null, bd = 18 * 18;
    for (const n of nodes) { const d = (n.x - mx) ** 2 + (n.y - my) ** 2; if (d < bd) { bd = d; best = n; } }
    return best;
  }
  function go(n, shift) {
    if (!n) return;
    close();
    if (n.ag && !shift) { location.hash = '#/agent/' + n.ag.id; return; }
    location.hash = '#/client/' + n.clientId; // Shift+click: the client card
  }

  // ---- open / close --------------------------------------------------------
  function mount() {
    el = document.createElement('div');
    el.id = 'radar';
    el.innerHTML = `<canvas></canvas>
      <div class="rd-hud tl"><div class="rd-title"><img src="/favicon.png" alt="">РАДАР <span>Zentrix CSL</span></div><div class="rd-clock"></div><div class="rd-rev"></div><div class="rd-nets"></div></div>
      <div class="rd-hud tr">
        <div class="rd-row"><button data-speed="slow">Медленно</button><button data-speed="normal">Обычно</button><button data-speed="fast">Быстро</button></div>
        <div class="rd-row"><button data-t="poll" title="Луч запрашивает проверку узлов за каждым сервером, над которым проходит">📡 Опрос лучом</button><button data-t="labels">🏷 Подписи</button><button data-t="sound">🔈 Сонар</button><button data-t="sea" title="Подводный мир вокруг экрана сонара: коралловый риф, водолазы, затонувший пароход — щёлкните по нему, чтобы исследовать (клавиша W)">🐟 Подводный мир</button></div>
        <div class="rd-row rd-vol"><label title="Громкость сонара">🔉 <input type="range" min="5" max="100" step="5"></label><button data-t="sndtest" title="Прослушать: пинг, эхо от узла в сети и от недоступного">▶ Проба</button></div>
        <div class="rd-row"><button data-t="full" title="Во весь экран (F)">⛶</button><button data-t="close" class="x" title="Закрыть (Esc)">✕ Закрыть</button></div>
      </div>
      <div class="rd-hud bl"><div class="rd-stats"></div><div class="rd-legend"><span><i style="background:${C.up}"></i>проблем нет</span><span><i style="background:${C.warn}"></i>предупреждение</span><span><i style="background:${C.down}"></i>авария / нет связи</span><span><i style="background:${C.work}"></i>авария в работе (подтверждена)</span><span><i style="background:${C.off}"></i>обслуживание</span><span><i class="sq"></i>сервер с агентом (крупнее — главный)</span><span>наведите на точку — список проблем</span></div></div>
      <div class="rd-hud br rd-down"></div>
      <div class="rd-tip"></div>`;
    document.body.appendChild(el);
    cv = el.querySelector('canvas'); ctx = cv.getContext('2d');
    el.querySelectorAll('[data-speed]').forEach(b => b.onclick = () => {
      const now = performance.now(), frac = beam / TAU;
      speed = b.dataset.speed; setPref('speed', speed);
      t0 = now - frac * SPEEDS[speed] * 1000; // keep the beam where it is
      rev = Math.floor((now - t0) / (SPEEDS[speed] * 1000));
      controls();
    });
    el.querySelector('[data-t=poll]').onclick = () => { poll = !poll; setPref('poll', poll); controls(); };
    el.querySelector('[data-t=sound]').onclick = () => setSound(!sound);
    el.querySelector('[data-t=sndtest]').onclick = () => Sonar.test();
    el.querySelector('.rd-vol input').oninput = e => { vol = Math.max(0.05, Math.min(1, e.target.value / 100)); setPref('vol', vol); Sonar.setVol(vol); };
    el.addEventListener('pointerdown', () => Sonar.wake()); // browsers start audio only after a user gesture
    el.querySelector('[data-t=labels]').onclick = () => { labels = !labels; setPref('labels', labels); controls(); };
    el.querySelector('[data-t=sea]').onclick = toggleSea;
    el.querySelector('[data-t=full]').onclick = () => fullscreen(!document.fullscreenElement);
    el.querySelector('[data-t=close]').onclick = close;
    cv.onmousemove = e => {
      const r = cv.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
      if (sea && Sea.zoom() > 0) { // exploring the wreck: finds and the mini radar
        hover = null;
        if (!Sea.exploring()) { cv.style.cursor = 'default'; tip(null); return; } // the camera is on its way back
        if (inMini(mx, my)) { cv.style.cursor = 'pointer'; tipText('<b>◎ Радар</b><div class="m">щелчок — вернуться к радару (Esc)</div>', mx, my); return; }
        const s = Sea.hover(mx, my);
        cv.style.cursor = s ? 'pointer' : 'default';
        tipText(s ? `<b>${esc(s.t)}</b><div class="m">щелчок — рассмотреть</div>` : '', mx, my);
        return;
      }
      hover = pick(mx, my);
      if (!hover && sea && Sea.hitShip(mx, my)) { cv.style.cursor = 'pointer'; tipText('<b>🚢 Затонувший пароход «Надежда»</b><div class="m">щелчок — исследовать корабль</div>', mx, my); return; }
      cv.style.cursor = hover ? 'pointer' : 'default'; tip(hover, mx, my);
    };
    cv.onmouseleave = () => { hover = null; tip(null); };
    cv.onclick = e => {
      const r = cv.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
      if (sea && Sea.zoom() > 0) { if (!Sea.exploring()) return; if (inMini(mx, my)) { Sea.leave(); tip(null); } else Sea.click(mx, my); return; }
      const n = pick(mx, my);
      if (!n && sea && Sea.hitShip(mx, my)) { Sea.enter(); tip(null); return; }
      go(n, e.shiftKey);
    };
  }
  function toggleSea() {
    if (sea) Sea.leave();
    sea = !sea; setPref('sea', sea); controls();
  }
  function fullscreen(on) {
    try {
      if (on && !document.fullscreenElement && el.requestFullscreen) el.requestFullscreen().catch(() => { });
      else if (!on && document.fullscreenElement) document.exitFullscreen().catch(() => { });
    } catch (e) { }
  }
  function onKey(e) {
    if (!open) return;
    if (e.key === 'Escape' && sea && Sea.exploring()) { e.preventDefault(); Sea.leave(); tip(null); }
    else if (e.key === 'Escape' && !document.fullscreenElement) { e.preventDefault(); close(); }
    else if (e.key === 'f' || e.key === 'F' || e.key === 'а' || e.key === 'А') fullscreen(!document.fullscreenElement);
    else if (e.key === ' ') { e.preventDefault(); poll = !poll; setPref('poll', poll); controls(); }
    else if (e.key === 's' || e.key === 'S' || e.key === 'ы' || e.key === 'Ы') { e.preventDefault(); setSound(!sound); }
    else if (e.key === 'w' || e.key === 'W' || e.key === 'ц' || e.key === 'Ц') { e.preventDefault(); toggleSea(); }
  }
  function clock() {
    const c = el && el.querySelector('.rd-clock');
    if (c) { const d = new Date(); c.textContent = d.toLocaleDateString('ru-RU', { weekday: 'short', day: '2-digit', month: '2-digit' }) + ' · ' + d.toLocaleTimeString('ru-RU'); }
  }
  function show() {
    if (open) return;
    if (!el) mount();
    open = true;
    el.style.display = 'block';
    document.body.classList.add('radar-open');
    resize();
    t0 = performance.now(); beam = prevBeam = 0; rev = 0; polledRev = polledLast = 0;
    controls();
    if (S.st) build(S.st);
    refresh();
    clearInterval(timer);
    timer = setInterval(() => { refresh(); clock(); if (sound) controls(); }, 1500);
    if (sound) Sonar.wake();
    clock();
    fullscreen(true);
    raf = requestAnimationFrame(frame);
  }
  function close() {
    if (!open) return;
    open = false;
    cancelAnimationFrame(raf); clearInterval(timer);
    fullscreen(false);
    el.style.display = 'none';
    document.body.classList.remove('radar-open');
    hover = null; tip(null);
    queue = [];
    Sonar.hush(); // звук моря и китов — тоже выключить (1.0.302)
  }
  window.addEventListener('resize', () => { if (open) resize(); });
  document.addEventListener('keydown', onKey);
  document.addEventListener('keydown', e => {
    if (open || e.ctrlKey || e.altKey || e.metaKey) return;
    const tg = e.target && e.target.tagName;
    if (tg === 'INPUT' || tg === 'TEXTAREA' || tg === 'SELECT' || !$('#modal').classList.contains('hidden')) return;
    if (e.key === 'r' || e.key === 'R' || e.key === 'к' || e.key === 'К') { e.preventDefault(); show(); }
  });
  return { show, close, get open() { return open; } };
})();
