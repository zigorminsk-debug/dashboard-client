'use strict';
// ---------------------------------------------------------------- radar
// Full-screen animated radar: every host of every client is a blip, the
// rotating beam "polls" the nodes it passes (a real check is requested for
// each host), the blip flashes with the result.
const Radar = (() => {
  const C = { face: '#0a224a', face2: '#061633', rim: '#142a5c', acc: '#2ee8a5', up: '#2ee8a5', down: '#ff4d5e', warn: '#ffc94d', off: '#6f7f9f', chk: '#e8fff6' };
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

  // address shown next to the name: the IP (or host name) the node is checked by
  function addrOf(h) {
    let a = h.conn === 'vpn' ? h.vpnIp : h.address || h.vpnIp || '';
    a = String(a || '');
    return a.length > 30 ? a.slice(0, 29) + '…' : a;
  }

  // ---- data ------------------------------------------------------------
  function nodeState(h) {
    const s = h.status || {};
    if (!h.enabled || s.state === 'disabled') return 'off';
    if (s.state === 'paused') return 'off';
    if (s.state === 'down') return s.dependent ? 'dep' : 'down';
    if (s.state === 'up') return (s.snmp && s.snmp.ifs || []).some(i => i.watched && !i.up) ? 'warn' : 'up';
    return 'unk';
  }
  function colorOf(n) {
    return { up: C.up, down: C.down, dep: C.down, warn: C.warn, unk: C.warn, off: C.off }[n.state] || C.off;
  }
  // build places every node; positions stay stable between refreshes as long
  // as the set of nodes does not change
  function build(state) {
    st = state;
    const old = byId;
    const clients = [...(state.clients || [])].sort((a, b) => a.name.localeCompare(b.name, 'ru'));
    const agentsBy = {};
    (state.agents || []).forEach(a => (agentsBy[a.clientId || ''] = agentsBy[a.clientId || ''] || []).push(a));
    // an agent installed on a monitored server is drawn as that server's node
    // (hostId comes from the server: same address, VPN address or name)
    const groups = clients.map(c => {
      const hosts = c.hosts || [], hid = new Set(hosts.map(h => h.id)), on = {};
      const agents = (agentsBy[c.id] || []).filter(ag => { if (ag.hostId && hid.has(ag.hostId) && !on[ag.hostId]) { on[ag.hostId] = ag; return false; } return true; });
      return { id: c.id, name: c.name, paused: c.paused, hosts, agents, on };
    });
    if (agentsBy[''] && agentsBy[''].length) groups.push({ id: '', name: 'Без клиента', hosts: [], agents: agentsBy[''], on: {} });
    const list = groups.filter(g => g.hosts.length + g.agents.length);
    const total = list.reduce((s, g) => s + Math.max(1, g.hosts.length + g.agents.length), 0) || 1;
    const gap = list.length > 1 ? Math.min(0.06, 0.5 / list.length) : 0;
    let a = 0;
    const netOf = netColorMap(state);
    const netBy = {};
    nodes = []; sectors = []; byId = {}; nets = [];
    for (const g of list) {
      const n = g.hosts.length + g.agents.length;
      const w = TAU * Math.max(1, n) / total;
      const start = a + gap / 2, width = w - gap;
      // order hosts as a tree (children next to their parent), depth -> ring
      const ids = new Set(g.hosts.map(h => h.id));
      const kids = {};
      g.hosts.forEach(h => { const p = h.parentId && ids.has(h.parentId) && h.parentId !== h.id ? h.parentId : ''; (kids[p] = kids[p] || []).push(h); });
      const order = [], seen = new Set();
      const walk = (p, d) => (kids[p] || []).sort((x, y) => (y.kind === 'router') - (x.kind === 'router') || (x.name || '').localeCompare(y.name || '', 'ru')).forEach(h => {
        if (seen.has(h.id)) return; seen.add(h.id); order.push([h, d]); walk(h.id, d + 1);
      });
      walk('', 0);
      g.hosts.forEach(h => { if (!seen.has(h.id)) order.push([h, 1]); });
      const items = order.map(([h, d]) => ({ type: 'host', id: h.id, h, depth: d }))
        .concat(g.agents.map(ag => ({ type: 'agent', id: 'agent:' + ag.id, ag, depth: 3 })));
      // tree layout: leaves take evenly spaced slots, a parent sits at the
      // middle of its children (a fan from the router to its devices)
      const hasKids = it => it.type === 'host' && (kids[it.h.id] || []).some(k => seen.has(k.id));
      const leaves = items.filter(it => !hasKids(it));
      const angOf = {};
      leaves.forEach((it, i) => angOf[it.id] = start + (i + 0.5) / leaves.length * width);
      const place = id => {
        if (angOf[id] !== undefined) return angOf[id];
        const ch = (kids[id] || []).filter(k => seen.has(k.id)).map(k => place(k.id));
        return (angOf[id] = ch.length ? ch.reduce((x, y) => x + y, 0) / ch.length : start + width / 2);
      };
      items.forEach((it, i) => {
        const ang = place(it.id);
        let r;
        if (it.type === 'agent') r = 0.88;
        else if (it.depth === 0) r = it.h.kind === 'router' || kids[it.h.id] ? 0.34 : 0.6;
        else r = [0.34, 0.6, 0.8, 0.88][Math.min(it.depth, 3)];
        if (leaves.length > 6 && !hasKids(it)) r += (leaves.indexOf(it) % 2 ? 0.035 : -0.035);
        const prev = old[it.id] || {};
        const net = netOf[it.id] || null;
        const nd = Object.assign(prev, it, { ang, r, client: g.name, clientId: g.id, net, isRoot: !!(net && it.type === 'host' && net.root === it.h.id) });
        if (net) {
          const t = netBy[net.root] || (netBy[net.root] = { id: net.root, color: net.color, name: net.name, client: g.name, a1: ang, a2: ang, r1: r, r2: r, n: 0, pad: width / Math.max(1, leaves.length) * 0.45 });
          t.a1 = Math.min(t.a1, ang); t.a2 = Math.max(t.a2, ang); t.r1 = Math.min(t.r1, r); t.r2 = Math.max(t.r2, r); t.n++;
        }
        if (it.type === 'host') {
          nd.state = g.paused ? 'off' : nodeState(it.h);
          nd.ag = g.on[it.h.id] || null;
          if (nd.ag && nd.state === 'up' && (!nd.ag.online || nd.ag.problems)) nd.state = 'warn';
          nd.name = it.h.name || (KINDS[it.h.kind] || KINDS.other)[1];
          nd.icon = kindIcon(it.h.kind);
          nd.addr = addrOf(it.h);
          const lc = it.h.status && it.h.status.lastCheck;
          if (prev.lastCheck && lc && lc !== prev.lastCheck) { nd.resultAt = performance.now(); nd.pending = false; }
          nd.lastCheck = lc;
          nd.checking = !!(it.h.status && it.h.status.checking);
          nd.parentId = it.h.parentId || '';
        } else {
          nd.state = !it.ag.online ? 'down' : it.ag.problems ? 'warn' : 'up';
          nd.name = it.ag.hostname;
          nd.icon = '⛁';
          nd.addr = it.ag.remoteAddr || '';
        }
        nodes.push(nd); byId[it.id] = nd;
      });
      const bad = items.some(it => byId[it.id].state === 'down');
      sectors.push({ start: a, end: a + w, mid: start + width / 2, name: g.name, id: g.id, bad, paused: g.paused });
      a += w;
    }
    nets = Object.values(netBy);
    nets.forEach(t => { t.root = byId[t.id]; t.down = !!(t.root && t.root.state === 'down'); });
    if (hlNet && !netBy[hlNet]) hlNet = null;
    hud();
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
      ctx.beginPath(); ctx.arc(x, y, dot * (n.type === 'agent' ? 0.7 : n.isRoot ? 1.3 : 1), 0, TAU);
      ctx.fillStyle = col; ctx.globalAlpha = Math.max(0.55, glow) * ga; ctx.fill(); ctx.globalAlpha = ga;
      if (n.type === 'agent' || n.ag) { ctx.strokeStyle = col; ctx.lineWidth = 1.2; ctx.strokeRect(x - dot * 1.25, y - dot * 1.25, dot * 2.5, dot * 2.5); }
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
        if (n.addr) parts.push(['  ' + n.addr, down ? 'rgba(255,179,186,.8)' : hexA('#c9d4ea', n.state === 'off' ? 0.45 : Math.max(0.6, k)), '']);
        if (n.type === 'host' && n.state === 'up' && n.h.status && n.h.status.latencyMs) parts.push(['  ' + (n.h.status.latencyMs < 1 ? '<1' : Math.round(n.h.status.latencyMs)) + ' мс', hexA('#d8fff1', 0.45 + 0.4 * glow), '']);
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
      if (!poll || n.type !== 'host' || n.state === 'off') continue;
      const gap = Math.max(4000, SPEEDS[speed] * 800);
      if (n.sentAt && now - n.sentAt < gap) continue;
      if (n.checking) continue;
      n.sentAt = now; n.pending = true; polledRev++;
      queue.push(n.id);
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
      const bad = n.state === 'down' || n.state === 'dep' || n.state === 'warn' || n.state === 'unk';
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
        tone(n.type === 'agent' || n.ag ? 1320 : 1560, 1500, t, 0.22, g * 0.7, 'sine');
      }
    }
    function setVol(v) { if (master) master.gain.setTargetAtTime(v * GAIN_MAX, ac.currentTime, 0.05); }
    function test() { if (ctxOk()) { ping(); echo({ state: 'up', r: 0.4, ang: -0.6 }, performance.now() + 2000); echo({ state: 'down', r: 0.7, ang: 0.8 }, performance.now() + 4000); } }
    function wake() { if (sound && ac && ac.state === 'suspended') ac.resume().catch(() => { }); }
    return { ping, echo, setVol, test, wake, muted, ctxOk };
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
      ctx.fillText('Узлов пока нет — добавьте клиентов и их оборудование', cx, cy + R * 0.5);
    }
  }
  async function refresh() {
    try { build(await api('GET', 'state')); } catch (e) { }
  }

  // ---- HUD ---------------------------------------------------------------
  function hud() {
    if (!el) return;
    const hosts = nodes.filter(n => n.type === 'host'), ags = nodes.filter(n => n.type === 'agent' || n.ag);
    const cnt = s => hosts.filter(n => n.state === s).length;
    const down = nodes.filter(n => n.state === 'down');
    el.querySelector('.rd-stats').innerHTML = `
      <div><b>${hosts.length}</b><span>узлов</span></div>
      <div class="ok"><b>${cnt('up')}</b><span>в сети</span></div>
      <div class="${down.length ? 'bad' : ''}"><b>${down.length}</b><span>недоступно</span></div>
      <div><b>${cnt('dep')}</b><span>за упавшим роутером</span></div>
      <div><b>${cnt('off')}</b><span>обслуживание / откл.</span></div>
      ${ags.length ? `<div><b>${ags.filter(n => (n.ag || {}).online).length}/${ags.length}</b><span>агентов на связи</span></div>` : ''}`;
    el.querySelector('.rd-down').innerHTML = down.length
      ? `<h4>Недоступны</h4>${down.slice(0, 14).map(n => `<a data-node="${esc(n.id)}"><i></i>${esc(n.client)} · ${esc(n.name)}${n.h && n.h.status && n.h.status.since ? `<span>${dur((Date.now() - new Date(n.h.status.since)) / 1000)}</span>` : ''}</a>`).join('')}${down.length > 14 ? `<div class="more">и ещё ${down.length - 14}</div>` : ''}`
      : `<h4 class="okh">Все узлы на связи</h4>`;
    el.querySelectorAll('.rd-down [data-node]').forEach(a => a.onclick = () => go(byId[a.dataset.node]));
    const box = el.querySelector('.rd-nets');
    box.innerHTML = nets.length ? `<h4>Сети</h4>${nets.map(t => `<a data-net="${esc(t.id)}" class="${t.down ? 'bad' : ''}" title="${esc(t.client)} · ${esc(t.name)}${t.root && t.root.addr ? ' · ' + esc(t.root.addr) : ''} — устройств за ним: ${t.n - 1}"><i style="background:${t.color};box-shadow:0 0 8px ${t.color}"></i><b>${esc(t.name)}</b>${t.root && t.root.addr ? `<em>${esc(t.root.addr)}</em>` : ''}<span>${esc(t.client)}</span></a>`).join('')}` : '';
    box.querySelectorAll('[data-net]').forEach(a => {
      a.onmouseenter = () => { hlNet = a.dataset.net; };
      a.onmouseleave = () => { hlNet = null; };
      a.onclick = () => { const t = nets.find(x => x.id === a.dataset.net); if (t && t.root) go(t.root); };
    });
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
  function tip(n, mx, my) {
    const t = el.querySelector('.rd-tip');
    if (!n) { t.style.display = 'none'; return; }
    let body;
    if (n.type === 'host') {
      const s = n.h.status || {};
      const stt = n.state === 'dep' ? 'недоступен (за упавшим «' + s.dependent + '»)' : (STATE[s.state] || s.state || '');
      body = `<b>${n.icon} ${esc(n.name)}</b><div class="c">${esc(n.client)}</div>
        <div>${esc(stt)}${s.state === 'up' && s.latencyMs ? ' · ' + (s.latencyMs < 1 ? '<1' : s.latencyMs.toFixed(0)) + ' мс' : ''}</div>
        ${n.h.address || n.h.vpnIp ? `<div class="m">${esc(n.h.conn === 'vpn' ? vpnHostLabel(n.h) + ' ' + n.h.vpnIp : n.h.address)}${s.via === 'vpn' && n.h.conn !== 'vpn' ? ' · через ' + esc(s.viaLabel || 'VPN') : ''}</div>` : ''}
        ${s.lastCheck && !s.lastCheck.startsWith('0001') ? `<div class="m">проверен ${fmtTime(s.lastCheck)}</div>` : ''}
        ${s.lastError && s.state === 'down' ? `<div class="e">${esc(s.lastError.slice(0, 140))}</div>` : ''}
        ${n.ag ? `<div>⛁ агент ${esc(n.ag.hostname)}: ${n.ag.online ? 'на связи' : '<span style="color:' + C.down + '">нет связи с ' + fmtTime(n.ag.lastSeen) + '</span>'}</div><div class="m">ЦП ${Math.round(n.ag.cpu || 0)}% · ОЗУ ${Math.round(n.ag.mem || 0)}%${n.ag.problems ? ' · проблем: ' + n.ag.problems : ''}</div>` : ''}
        <div class="m">щелчок — открыть карточку${n.ag ? ', Shift+щелчок — страница агента' : ''}</div>`;
    } else {
      body = `<b>⛁ ${esc(n.name)}</b><div class="c">${esc(n.client)} · агент</div><div>${n.ag.online ? 'на связи' : 'нет связи с ' + fmtTime(n.ag.lastSeen)}</div>
        <div class="m">ЦП ${Math.round(n.ag.cpu || 0)}% · ОЗУ ${Math.round(n.ag.mem || 0)}%${n.ag.problems ? ' · проблем: ' + n.ag.problems : ''}</div>`;
    }
    t.innerHTML = body; t.style.display = 'block';
    const w = t.offsetWidth, h = t.offsetHeight;
    t.style.left = Math.min(W - w - 10, mx + 16) + 'px';
    t.style.top = Math.min(H - h - 10, my + 14) + 'px';
  }
  function tipText(html, mx, my) {
    const t = el.querySelector('.rd-tip');
    if (!html) { t.style.display = 'none'; return; }
    t.innerHTML = html; t.style.display = 'block';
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
    if (n.type === 'agent' || (n.ag && shift)) { location.hash = '#/agent/' + n.ag.id; return; }
    location.hash = '#/client/' + n.clientId;
    setTimeout(() => { const h = n.h; if (h && typeof hostInfo === 'function') hostInfo(h); }, 700);
  }

  // ---- open / close --------------------------------------------------------
  function mount() {
    el = document.createElement('div');
    el.id = 'radar';
    el.innerHTML = `<canvas></canvas>
      <div class="rd-hud tl"><div class="rd-title"><img src="/favicon.png" alt="">РАДАР <span>NetMonitor</span></div><div class="rd-clock"></div><div class="rd-rev"></div><div class="rd-nets"></div></div>
      <div class="rd-hud tr">
        <div class="rd-row"><button data-speed="slow">Медленно</button><button data-speed="normal">Обычно</button><button data-speed="fast">Быстро</button></div>
        <div class="rd-row"><button data-t="poll" title="Луч запрашивает проверку каждого узла, над которым проходит">📡 Опрос лучом</button><button data-t="labels">🏷 Подписи</button><button data-t="sound">🔈 Сонар</button><button data-t="sea" title="Подводный мир вокруг экрана сонара: коралловый риф, водолазы, затонувший пароход — щёлкните по нему, чтобы исследовать (клавиша W)">🐟 Подводный мир</button></div>
        <div class="rd-row rd-vol"><label title="Громкость сонара">🔉 <input type="range" min="5" max="100" step="5"></label><button data-t="sndtest" title="Прослушать: пинг, эхо от узла в сети и от недоступного">▶ Проба</button></div>
        <div class="rd-row"><button data-t="full" title="Во весь экран (F)">⛶</button><button data-t="close" class="x" title="Закрыть (Esc)">✕ Закрыть</button></div>
      </div>
      <div class="rd-hud bl"><div class="rd-stats"></div><div class="rd-legend"><span><i style="background:${C.up}"></i>в сети</span><span><i style="background:${C.down}"></i>недоступен</span><span><i style="background:${C.warn}"></i>проверка / предупр.</span><span><i style="background:${C.off}"></i>обслуживание</span><span><i class="sq"></i>агент / сервер с агентом</span><span><i class="ring"></i>цвет кольца — сеть (роутер и всё за ним)</span></div></div>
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
