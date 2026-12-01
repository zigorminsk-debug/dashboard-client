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
  let hover = null, sprites = {}, audio = null, queue = [], sending = false;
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


  // ---- underwater world (1.0.25): the radar is the sonar screen of a
  // submarine — around it the sea: light rays, marine snow, fish, jellyfish,
  // seaweed on the seabed, and the submarine itself cruising past (it sends
  // a sonar ring on every revolution of the beam). Toggle «🐟 Подводный мир».
  const Sea = (() => {
    let built = '', snow = [], fish = [], schools = [], jelly = [], weeds = [], corals = [], bubbles = [], rings = [], vents = [];
    let last = 0, subX = -1, subDir = 1;
    const rnd = (a, b) => a + Math.random() * (b - a);
    const FISH = ['#f2a65a', '#7fd1c7', '#e8d36a', '#9fb7ff', '#f58ca0'];
    const floor = (x, t) => H - (H * 0.06 + 16 * Math.sin(x * 0.006 + 1.3) + 9 * Math.sin(x * 0.019 + 0.4) + 4 * Math.sin(x * 0.05 + t * 0.0002));
    function seed() {
      built = W + 'x' + H;
      const area = W * H / 1e6;
      snow = Array.from({ length: Math.round(60 + 50 * area) }, () => ({ x: rnd(0, W), y: rnd(0, H), r: rnd(0.4, 1.8), v: rnd(4, 14), a: rnd(0.15, 0.55), p: rnd(0, 6) }));
      fish = Array.from({ length: Math.round(5 + 3 * area) }, () => newFish(true));
      schools = Array.from({ length: 2 }, () => newSchool(true));
      jelly = Array.from({ length: 3 }, () => ({ x: rnd(0, W), y: rnd(H * 0.25, H * 0.8), s: rnd(14, 26), p: rnd(0, 6), v: rnd(5, 10), hue: rnd(280, 330) }));
      weeds = []; corals = []; vents = [];
      for (let x = rnd(0, 30); x < W; x += rnd(22, 70)) weeds.push({ x, h: rnd(H * 0.05, H * 0.16), p: rnd(0, 6), w: rnd(2, 4.5), c: Math.random() < 0.7 ? '#0f5a48' : '#1d6b3a' });
      for (let i = 0; i < Math.max(3, W / 260); i++) corals.push({ x: rnd(0, W), s: rnd(14, 30), c: ['#b24a6a', '#d0785a', '#8a5bb0'][i % 3], seed: Math.random() * 1000 });
      for (let i = 0; i < 2; i++) vents.push({ x: rnd(W * 0.05, W * 0.95), t: 0 });
      bubbles = []; rings = [];
      if (subX < 0) subX = -W * 0.15;
    }
    function newFish(any) {
      const dir = Math.random() < 0.5 ? 1 : -1;
      return { x: any ? rnd(0, W) : dir > 0 ? -60 : W + 60, y: rnd(H * 0.12, H * 0.82), dir, v: rnd(18, 55), s: rnd(7, 16), p: rnd(0, 6), c: FISH[Math.floor(Math.random() * FISH.length)] };
    }
    function newSchool(any) {
      const dir = Math.random() < 0.5 ? 1 : -1, n = 7 + Math.floor(Math.random() * 8);
      return { x: any ? rnd(0, W) : dir > 0 ? -140 : W + 140, y: rnd(H * 0.15, H * 0.7), dir, v: rnd(30, 60), p: rnd(0, 6),
        m: Array.from({ length: n }, () => ({ dx: rnd(-60, 60), dy: rnd(-22, 22), p: rnd(0, 6) })) };
    }
    function drawFish(x, y, s, dir, c, ph, alpha) {
      ctx.save(); ctx.translate(x, y); ctx.scale(dir, 1); ctx.globalAlpha = alpha;
      const wag = Math.sin(ph) * s * 0.35;
      ctx.fillStyle = c;
      ctx.beginPath(); ctx.ellipse(0, 0, s, s * 0.45, 0, 0, TAU); ctx.fill();
      ctx.beginPath(); ctx.moveTo(-s * 0.8, 0); ctx.lineTo(-s * 1.55, -s * 0.5 + wag); ctx.lineTo(-s * 1.55, s * 0.5 + wag); ctx.closePath(); ctx.fill();
      ctx.fillStyle = 'rgba(2,10,24,.8)'; ctx.beginPath(); ctx.arc(s * 0.55, -s * 0.08, Math.max(1, s * 0.11), 0, TAU); ctx.fill();
      ctx.restore();
    }
    function drawSub(x, y, dir, t) {
      const L = Math.max(120, Math.min(230, W * 0.12)), h = L * 0.22;
      ctx.save(); ctx.translate(x, y); ctx.scale(dir, 1);
      // searchlight cone from the nose
      ctx.globalCompositeOperation = 'lighter';
      const cone = ctx.createRadialGradient(L * 0.5, 0, 2, L * 0.5, 0, L * 1.6);
      cone.addColorStop(0, 'rgba(255,240,190,.28)'); cone.addColorStop(1, 'rgba(255,240,190,0)');
      ctx.fillStyle = cone; ctx.beginPath(); ctx.moveTo(L * 0.5, -h * 0.1); ctx.lineTo(L * 2.1, -h * 2.2); ctx.lineTo(L * 2.1, h * 2.6); ctx.closePath(); ctx.fill();
      ctx.globalCompositeOperation = 'source-over';
      // hull
      const hg = ctx.createLinearGradient(0, -h, 0, h);
      hg.addColorStop(0, '#5d7489'); hg.addColorStop(0.45, '#344a5f'); hg.addColorStop(1, '#16222f');
      ctx.fillStyle = hg;
      ctx.beginPath(); ctx.ellipse(0, 0, L * 0.5, h * 0.5, 0, 0, TAU); ctx.fill();
      // sail (conning tower) and periscope
      ctx.beginPath(); ctx.moveTo(-L * 0.06, -h * 0.42); ctx.lineTo(-L * 0.02, -h * 1.05); ctx.lineTo(L * 0.14, -h * 1.05); ctx.lineTo(L * 0.18, -h * 0.42); ctx.closePath(); ctx.fill();
      ctx.strokeStyle = '#4a6176'; ctx.lineWidth = Math.max(1.5, L * 0.012);
      ctx.beginPath(); ctx.moveTo(L * 0.08, -h * 1.05); ctx.lineTo(L * 0.08, -h * 1.45); ctx.lineTo(L * 0.13, -h * 1.45); ctx.stroke();
      // tail fins
      ctx.fillStyle = '#22313f';
      ctx.beginPath(); ctx.moveTo(-L * 0.36, 0); ctx.lineTo(-L * 0.5, -h * 0.75); ctx.lineTo(-L * 0.44, 0); ctx.lineTo(-L * 0.5, h * 0.75); ctx.closePath(); ctx.fill();
      // propeller
      const sp = Math.abs(Math.sin(t * 0.02));
      ctx.fillStyle = '#8a9aa8';
      ctx.beginPath(); ctx.ellipse(-L * 0.53, 0, L * 0.012, h * 0.45 * (0.3 + 0.7 * sp), 0, 0, TAU); ctx.fill();
      // portholes
      for (let i = 0; i < 4; i++) {
        const px = -L * 0.2 + i * L * 0.12;
        ctx.fillStyle = 'rgba(255,214,120,.95)'; ctx.beginPath(); ctx.arc(px, h * 0.02, h * 0.11, 0, TAU); ctx.fill();
        ctx.strokeStyle = '#1b2733'; ctx.lineWidth = 1.2; ctx.stroke();
      }
      // a highlight along the top of the hull
      ctx.strokeStyle = 'rgba(200,230,255,.25)'; ctx.lineWidth = 1.5;
      ctx.beginPath(); ctx.ellipse(0, 0, L * 0.47, h * 0.42, 0, Math.PI * 1.15, Math.PI * 1.85); ctx.stroke();
      ctx.restore();
      return L;
    }
    function draw(now) {
      if (built !== W + 'x' + H) seed();
      const dt = Math.min(0.1, last ? (now - last) / 1000 : 0); last = now;
      // water
      const wg = ctx.createLinearGradient(0, 0, 0, H);
      wg.addColorStop(0, '#0b4466'); wg.addColorStop(0.35, '#073252'); wg.addColorStop(1, '#020b19');
      ctx.fillStyle = wg; ctx.fillRect(0, 0, W, H);
      // light rays from the surface
      ctx.save(); ctx.globalCompositeOperation = 'lighter';
      for (let i = 0; i < 6; i++) {
        const bx = W * (0.08 + i * 0.17) + Math.sin(now * 0.00013 + i * 1.7) * W * 0.04, w = W * (0.025 + 0.02 * ((i * 7) % 3));
        const rg = ctx.createLinearGradient(0, 0, 0, H * 0.85);
        rg.addColorStop(0, 'rgba(140,210,255,.07)'); rg.addColorStop(1, 'rgba(140,210,255,0)');
        ctx.fillStyle = rg;
        ctx.beginPath(); ctx.moveTo(bx - w * 0.4, 0); ctx.lineTo(bx + w * 0.4, 0); ctx.lineTo(bx + w * 2.2 + W * 0.05, H * 0.85); ctx.lineTo(bx - w * 0.6 + W * 0.05, H * 0.85); ctx.closePath(); ctx.fill();
      }
      ctx.restore();
      // jellyfish (far, translucent)
      for (const j of jelly) {
        j.p += dt * 1.6; j.y -= dt * j.v * (0.4 + 0.6 * Math.max(0, Math.sin(j.p))); j.x += Math.sin(j.p * 0.3) * dt * 4;
        if (j.y < -60) { j.y = H + 40; j.x = rnd(0, W); }
        const pulse = 1 + 0.12 * Math.sin(j.p), s = j.s;
        ctx.save(); ctx.globalCompositeOperation = 'lighter';
        ctx.fillStyle = `hsla(${j.hue},80%,70%,.22)`;
        ctx.beginPath(); ctx.ellipse(j.x, j.y, s * pulse, s * 0.7 / pulse, 0, Math.PI, 0); ctx.closePath(); ctx.fill();
        ctx.strokeStyle = `hsla(${j.hue},80%,75%,.22)`; ctx.lineWidth = 1.2;
        for (let k = -2; k <= 2; k++) {
          ctx.beginPath(); ctx.moveTo(j.x + k * s * 0.3, j.y);
          for (let q = 1; q <= 6; q++) ctx.lineTo(j.x + k * s * 0.3 + Math.sin(j.p + q * 0.8 + k) * 3, j.y + q * s * 0.32);
          ctx.stroke();
        }
        ctx.restore();
      }
      // schools of small fish and single fish
      for (let i = 0; i < schools.length; i++) {
        const sc = schools[i];
        sc.x += sc.dir * sc.v * dt; sc.p += dt * 9; sc.y += Math.sin(now * 0.0007 + i) * dt * 6;
        if (sc.x < -220 || sc.x > W + 220) schools[i] = newSchool(false);
        for (const m of sc.m) drawFish(sc.x + m.dx + Math.sin(sc.p * 0.2 + m.p) * 4, sc.y + m.dy + Math.cos(sc.p * 0.15 + m.p) * 3, 5, sc.dir, '#9fd8ea', sc.p + m.p, 0.55);
      }
      for (let i = 0; i < fish.length; i++) {
        const f = fish[i];
        f.x += f.dir * f.v * dt; f.p += dt * (6 + f.v * 0.08); f.y += Math.sin(f.p * 0.15) * dt * 5;
        if (f.x < -80 || f.x > W + 80) fish[i] = newFish(false);
        drawFish(f.x, f.y, f.s, f.dir, f.c, f.p, 0.8);
      }
      // the submarine crosses the scene, turns and comes back
      const L0 = Math.max(120, Math.min(230, W * 0.12));
      subX += subDir * Math.max(26, W / 55) * dt;
      if (subX > W + L0 * 1.5) subDir = -1; else if (subX < -L0 * 1.5) subDir = 1;
      const subY = cy + R * 0.42 + Math.sin(now * 0.0006) * 6;
      drawSub(subX, subY, subDir, now);
      if (Math.random() < dt * 9) bubbles.push({ x: subX - subDir * L0 * 0.55, y: subY + rnd(-4, 4), r: rnd(1.2, 3.5), v: rnd(18, 40), p: rnd(0, 6) });
      for (const g of rings) {
        g.r += dt * 160; g.a -= dt * 0.35;
        if (g.a > 0) { ctx.strokeStyle = hexA(C.acc, g.a * 0.6); ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(g.x, g.y, g.r, 0, TAU); ctx.stroke(); }
      }
      rings = rings.filter(g => g.a > 0);
      sub = { x: subX, y: subY };
      // seabed: far ridge, near floor, corals, seaweed, vents
      ctx.fillStyle = '#04182b';
      ctx.beginPath(); ctx.moveTo(0, H);
      for (let x = 0; x <= W; x += 16) ctx.lineTo(x, floor(x * 0.7 + 400, now) - H * 0.035);
      ctx.lineTo(W, H); ctx.closePath(); ctx.fill();
      const fl = ctx.createLinearGradient(0, H * 0.85, 0, H);
      fl.addColorStop(0, '#0a2236'); fl.addColorStop(1, '#030c16');
      ctx.fillStyle = fl;
      ctx.beginPath(); ctx.moveTo(0, H);
      for (let x = 0; x <= W; x += 12) ctx.lineTo(x, floor(x, now));
      ctx.lineTo(W, H); ctx.closePath(); ctx.fill();
      for (const c of corals) {
        const by = floor(c.x, now) + 2;
        ctx.strokeStyle = c.c; ctx.lineCap = 'round';
        const branch = (x, y, a, len, d, k) => {
          if (d > 3 || len < 3) return;
          const x2 = x + Math.sin(a) * len, y2 = y - Math.cos(a) * len;
          ctx.lineWidth = Math.max(1, 4 - d); ctx.beginPath(); ctx.moveTo(x, y); ctx.lineTo(x2, y2); ctx.stroke();
          branch(x2, y2, a - 0.45 - ((k * 13) % 5) * 0.04, len * 0.72, d + 1, k * 3 + 1);
          branch(x2, y2, a + 0.4 + ((k * 7) % 5) * 0.04, len * 0.7, d + 1, k * 5 + 2);
        };
        branch(c.x, by, 0, c.s, 0, Math.floor(c.seed));
      }
      for (const w of weeds) {
        const by = floor(w.x, now) + 3, sway = Math.sin(now * 0.0011 + w.p) * w.h * 0.18;
        ctx.strokeStyle = w.c; ctx.lineWidth = w.w; ctx.lineCap = 'round';
        ctx.beginPath(); ctx.moveTo(w.x, by);
        ctx.bezierCurveTo(w.x + sway * 0.3, by - w.h * 0.35, w.x - sway * 0.5, by - w.h * 0.7, w.x + sway, by - w.h);
        ctx.stroke();
      }
      for (const v of vents) if (Math.random() < dt * 2.5) bubbles.push({ x: v.x + rnd(-4, 4), y: floor(v.x, now), r: rnd(1, 3), v: rnd(20, 45), p: rnd(0, 6) });
      // bubbles rise and wobble
      ctx.strokeStyle = 'rgba(190,235,255,.55)'; ctx.lineWidth = 1;
      for (const b of bubbles) {
        b.y -= b.v * dt; b.p += dt * 4; b.x += Math.sin(b.p) * dt * 8;
        ctx.beginPath(); ctx.arc(b.x, b.y, b.r, 0, TAU); ctx.stroke();
      }
      bubbles = bubbles.filter(b => b.y > -10).slice(-260);
      // marine snow drifting with the current
      ctx.fillStyle = '#d6f2ff';
      for (const s of snow) {
        s.y += s.v * dt * 0.35; s.x += (Math.sin(now * 0.0004 + s.p) * 6 - 3) * dt; s.p += dt;
        if (s.y > H) { s.y = -2; s.x = rnd(0, W); }
        if (s.x < -2) s.x = W + 2;
        ctx.globalAlpha = s.a; ctx.beginPath(); ctx.arc(s.x, s.y, s.r, 0, TAU); ctx.fill();
      }
      ctx.globalAlpha = 1;
    }
    let sub = null;
    // a sonar ring from the submarine on every revolution of the beam
    function ping() { if (sub) rings.push({ x: sub.x, y: sub.y, r: 10, a: 1 }); }
    return { draw, ping };
  })();

  // ---- drawing ---------------------------------------------------------
  function drawStatic(now) {
    // background: the sea around the sonar screen, or the plain dark field
    if (sea) Sea.draw(now);
    else {
      const bg = ctx.createRadialGradient(cx, cy, R * 0.2, cx, cy, Math.max(W, H) * 0.75);
      bg.addColorStop(0, '#0b1d40'); bg.addColorStop(1, '#020814');
      ctx.fillStyle = bg; ctx.fillRect(0, 0, W, H);
    }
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
    drawStatic(now);
    drawSweep();
    drawNodes(now);
    sweepHits(now);
    if (!nodes.length) {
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
        <div class="rd-row"><button data-t="poll" title="Луч запрашивает проверку каждого узла, над которым проходит">📡 Опрос лучом</button><button data-t="labels">🏷 Подписи</button><button data-t="sound">🔈 Сонар</button><button data-t="sea" title="Подводный мир вокруг экрана сонара: подлодка, рыбы, медузы, водоросли (клавиша W)">🐟 Подводный мир</button></div>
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
    el.querySelector('[data-t=sea]').onclick = () => { sea = !sea; setPref('sea', sea); controls(); };
    el.querySelector('[data-t=full]').onclick = () => fullscreen(!document.fullscreenElement);
    el.querySelector('[data-t=close]').onclick = close;
    cv.onmousemove = e => { const r = cv.getBoundingClientRect(); const mx = e.clientX - r.left, my = e.clientY - r.top; hover = pick(mx, my); cv.style.cursor = hover ? 'pointer' : 'default'; tip(hover, mx, my); };
    cv.onmouseleave = () => { hover = null; tip(null); };
    cv.onclick = e => { const r = cv.getBoundingClientRect(); go(pick(e.clientX - r.left, e.clientY - r.top), e.shiftKey); };
  }
  function fullscreen(on) {
    try {
      if (on && !document.fullscreenElement && el.requestFullscreen) el.requestFullscreen().catch(() => { });
      else if (!on && document.fullscreenElement) document.exitFullscreen().catch(() => { });
    } catch (e) { }
  }
  function onKey(e) {
    if (!open) return;
    if (e.key === 'Escape' && !document.fullscreenElement) { e.preventDefault(); close(); }
    else if (e.key === 'f' || e.key === 'F' || e.key === 'а' || e.key === 'А') fullscreen(!document.fullscreenElement);
    else if (e.key === ' ') { e.preventDefault(); poll = !poll; setPref('poll', poll); controls(); }
    else if (e.key === 's' || e.key === 'S' || e.key === 'ы' || e.key === 'Ы') { e.preventDefault(); setSound(!sound); }
    else if (e.key === 'w' || e.key === 'W' || e.key === 'ц' || e.key === 'Ц') { e.preventDefault(); sea = !sea; setPref('sea', sea); controls(); }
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
