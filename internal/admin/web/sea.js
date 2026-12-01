'use strict';
// ---------------------------------------------------------------- sea
// The underwater world around the radar (the radar is the sonar screen of a
// submarine): a sunlit coral reef in layers like a film shot — far reef in
// the blue haze, a dune with the wreck of the steamer «Надежда», the near
// reef, light rays, caustics, marine snow and a vignette in front of the lens.
//
// Divers roam the reef on their own (a random choice of what to do next:
// wander, look at corals, photograph fish, follow the turtle, explore the
// wreck, hunt another diver). When two of them meet, they fight. A fight is
// put together from random moves (circling, punches, fin kicks, grappling,
// pulling off the mask, tugging the hose, shoving, chasing, sand in the face,
// taunts) with random attackers, timing, power and outcome, so no two fights
// look the same. The loser swims away or sulks on the sand, a third diver
// may come and separate them.
//
// A click on the wreck opens it for exploring: the camera dives to the ship,
// the radar shrinks to a mini screen at the bottom (a click on it or Esc —
// back), the finds on the ship can be clicked.
//
// radar.js calls Sea.draw(ctx, now, view) every frame before the radar and
// Sea.ping() on every revolution of the beam.
const Sea = (() => {
  const TAU = Math.PI * 2;
  let ctx = null, W = 0, H = 0, DPR = 1, cx = 0, cy = 0, R = 0, ACC = '#2ee8a5', HUDS = [];
  const rnd = (a, b) => a + Math.random() * (b - a);
  const pickOf = a => a[Math.floor(Math.random() * a.length)];
  const clamp = (v, a, b) => v < a ? a : v > b ? b : v;
  const lerp = (a, b, t) => a + (b - a) * t;
  const ease = t => t < 0.5 ? 2 * t * t : 1 - (-2 * t + 2) ** 2 / 2;
  const sgn = v => v < 0 ? -1 : 1;
  const wrapA = a => a - TAU * Math.round(a / TAU);
  function weighted(list) { // [[item, weight], …] → a random item, likelier with a bigger weight
    let s = 0;
    for (const it of list) s += Math.max(0, it[1]);
    let r = Math.random() * s;
    for (const it of list) if ((r -= Math.max(0, it[1])) <= 0 && it[1] > 0) return it[0];
    return list.find(it => it[1] > 0)[0];
  }
  function hexA(hex, a) {
    const n = parseInt(hex.slice(1), 16);
    return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${a})`;
  }
  function shade(hex, f) {
    const n = parseInt(hex.slice(1), 16);
    return `rgb(${Math.round((n >> 16 & 255) * f)},${Math.round((n >> 8 & 255) * f)},${Math.round((n & 255) * f)})`;
  }
  function canvas(w, h, k) {
    const c = document.createElement('canvas');
    c.width = Math.max(1, Math.round(w * k)); c.height = Math.max(1, Math.round(h * k));
    return c;
  }
  function rrect(g, x, y, w, h, r) {
    g.beginPath(); g.moveTo(x + r, y); g.arcTo(x + w, y, x + w, y + h, r); g.arcTo(x + w, y + h, x, y + h, r);
    g.arcTo(x, y + h, x, y, r); g.arcTo(x, y, x + w, y, r); g.closePath();
  }

  let built = '', far = null, mid = null, near = null, vign = null, caus = [], causPat = [], softSand = null, softInk = null, softDot = null;
  let nearPath = null, midPath = null;
  let snow = [], fish = [], schools = [], jelly = [], kelp = [], anem = [], bubbles = [], rings = [], vents = [], silt = [], fx = [], bokeh = [], fronds = [];
  let turtle = null, ray = null, last = 0, subX = -1, subDir = 1, sub = null;
  let divers = [], fight = null, ship = null;
  let exp = false, expP = 0, cam = null, found = {}, msg = null, hot = null, hintAt = 0;

  // the near seabed, and the far dune where the wreck lies
  const floorY = x => H - (H * 0.075 + 18 * Math.sin(x * 0.005 + 1.3) + 10 * Math.sin(x * 0.017 + 0.4) + 5 * Math.sin(x * 0.043));
  const duneY = x => H * 0.755 - 9 * Math.sin(x * 0.0042 + 2) - 5 * Math.sin(x * 0.013 + 1);
  const KINDS = ['clown', 'tang', 'yellow', 'angel', 'parrot', 'tang', 'yellow', 'butterfly'];

  // ---- corals (drawn once into the layers) -------------------------------
  function cluster(g, x, y, k) {
    const rw = 34 * k, rh = 20 * k;
    const rg = g.createLinearGradient(0, y - rh, 0, y + 4);
    rg.addColorStop(0, '#5d7f86'); rg.addColorStop(1, '#2a434c');
    g.fillStyle = rg;
    g.beginPath(); g.ellipse(x, y, rw, rh, 0, Math.PI, 0); g.closePath(); g.fill();
    const items = [brain, staghorn, fan, sponges, table, staghorn, fan, brain];
    const n = 2 + Math.floor(Math.random() * 3);
    for (let i = 0; i < n; i++) pickOf(items)(g, x + rnd(-rw * 0.8, rw * 0.8), y - rh * rnd(0.2, 0.8), k * rnd(0.7, 1.2));
  }
  function brain(g, x, y, k) {
    const r = 15 * k, col = pickOf([['#e3b04b', '#9c6b1e'], ['#c9d66b', '#6f7a22'], ['#e98aa0', '#8e3a52']]);
    const gr = g.createRadialGradient(x - r * 0.3, y - r * 0.6, 1, x, y - r * 0.3, r * 1.2);
    gr.addColorStop(0, col[0]); gr.addColorStop(1, col[1]);
    g.fillStyle = gr; g.beginPath(); g.ellipse(x, y, r, r * 0.8, 0, Math.PI, 0); g.closePath(); g.fill();
    g.strokeStyle = 'rgba(60,30,10,.35)'; g.lineWidth = 1;
    for (let i = 1; i < 4; i++) { g.beginPath(); for (let a = Math.PI; a <= TAU; a += 0.12) { const rr = r * (1 - i * 0.22) + Math.sin(a * 9 + i) * 1.4; g.lineTo(x + Math.cos(a) * rr, y + Math.sin(a) * rr * 0.8); } g.stroke(); }
  }
  function staghorn(g, x, y, k) {
    const col = pickOf(['#ff8c69', '#f0a5ff', '#ffb36b', '#7fe0d0', '#ff6f91']);
    g.strokeStyle = col; g.lineCap = 'round';
    const br = (x0, y0, a, len, d) => {
      if (d > 4 || len < 3) return;
      const x1 = x0 + Math.sin(a) * len, y1 = y0 - Math.cos(a) * len;
      g.lineWidth = Math.max(1.6, (5 - d) * 1.4 * k); g.beginPath(); g.moveTo(x0, y0); g.lineTo(x1, y1); g.stroke();
      if (d >= 3) { g.fillStyle = 'rgba(255,255,255,.55)'; g.beginPath(); g.arc(x1, y1, Math.max(1, 1.6 * k), 0, TAU); g.fill(); }
      br(x1, y1, a - rnd(0.3, 0.6), len * rnd(0.62, 0.8), d + 1);
      br(x1, y1, a + rnd(0.3, 0.6), len * rnd(0.62, 0.8), d + 1);
    };
    br(x, y, rnd(-0.2, 0.2), 16 * k, 0);
  }
  function fan(g, x, y, k) {
    const col = pickOf(['#c04dff', '#ff4f6d', '#ff9f1c', '#e94fb0']);
    g.strokeStyle = col; g.globalAlpha = 0.9; g.lineCap = 'round';
    const br = (x0, y0, a, len, d) => {
      if (d > 6) return;
      const x1 = x0 + Math.sin(a) * len, y1 = y0 - Math.cos(a) * len;
      g.lineWidth = Math.max(0.6, (2.6 - d * 0.35) * Math.min(1, k * 1.4)); g.beginPath(); g.moveTo(x0, y0); g.lineTo(x1, y1); g.stroke();
      br(x1, y1, a - 0.32, len * 0.8, d + 1); br(x1, y1, a + 0.32, len * 0.8, d + 1);
    };
    br(x, y, 0, 12 * k, 0);
    g.globalAlpha = 1;
  }
  function sponges(g, x, y, k) {
    const col = pickOf([['#ffb347', '#c46a10'], ['#a35bd6', '#5b2a85'], ['#ff6b6b', '#9e2a2a']]);
    for (let i = 0; i < 3; i++) {
      const w = 6 * k, h = (16 + i * 6 + rnd(-3, 3)) * k, sx = x + (i - 1) * w * 1.6;
      const gr = g.createLinearGradient(sx - w, 0, sx + w, 0);
      gr.addColorStop(0, col[1]); gr.addColorStop(0.5, col[0]); gr.addColorStop(1, col[1]);
      g.fillStyle = gr; g.beginPath(); g.moveTo(sx - w, y); g.lineTo(sx - w * 0.85, y - h); g.lineTo(sx + w * 0.85, y - h); g.lineTo(sx + w, y); g.closePath(); g.fill();
      g.fillStyle = 'rgba(20,10,20,.7)'; g.beginPath(); g.ellipse(sx, y - h, w * 0.7, w * 0.3, 0, 0, TAU); g.fill();
    }
  }
  function table(g, x, y, k) {
    const col = pickOf(['#7fd0a8', '#9ad46b', '#d6c46b']);
    g.fillStyle = '#4c6e64'; g.fillRect(x - 2 * k, y - 12 * k, 4 * k, 12 * k);
    const gr = g.createLinearGradient(0, y - 18 * k, 0, y - 10 * k);
    gr.addColorStop(0, col); gr.addColorStop(1, '#2f5c4c');
    g.fillStyle = gr; g.beginPath(); g.ellipse(x, y - 13 * k, 20 * k, 5 * k, 0, 0, TAU); g.fill();
  }
  function starfish(g, x, y, r, col) {
    g.fillStyle = col; g.beginPath();
    for (let i = 0; i < 10; i++) { const a = i * Math.PI / 5 - Math.PI / 2, rr = i % 2 ? r * 0.42 : r; g.lineTo(x + Math.cos(a) * rr, y + Math.sin(a) * rr * 0.6); }
    g.closePath(); g.fill();
    g.fillStyle = 'rgba(255,240,200,.5)'; g.beginPath(); g.arc(x, y, r * 0.15, 0, TAU); g.fill();
  }
  function urchin(g, x, y, r) {
    g.strokeStyle = '#1b1530'; g.lineWidth = 1;
    for (let a = Math.PI; a <= TAU; a += 0.2) { g.beginPath(); g.moveTo(x, y); g.lineTo(x + Math.cos(a) * r * 2, y + Math.sin(a) * r * 1.6); g.stroke(); }
    g.fillStyle = '#2a1f45'; g.beginPath(); g.ellipse(x, y, r, r * 0.7, 0, Math.PI, 0); g.fill();
  }

  // ---- layers ------------------------------------------------------------
  function ridgeAt(x, base, amp, f, s) {
    return base - amp * (Math.sin(x * f + s) * 0.6 + Math.sin(x * f * 2.7 + s * 2) * 0.3 + Math.max(0, Math.sin(x * f * 0.5 + s)) * 0.8);
  }
  function paintFar() {
    // the distant reef: soft silhouettes lost in the blue
    const top = H * 0.42, k = 0.6;
    const c = canvas(W, H - top, k), g = c.getContext('2d');
    g.scale(k, k); g.translate(0, -top);
    if ('filter' in g) g.filter = 'blur(1.5px)';
    const layer = (base, amp, f, s, col, heads) => {
      g.fillStyle = col;
      g.beginPath(); g.moveTo(0, H);
      for (let x = 0; x <= W; x += 8) g.lineTo(x, ridgeAt(x, base, amp, f, s));
      g.lineTo(W, H); g.closePath(); g.fill();
      for (let x = rnd(0, 40); x < W; x += rnd(30, 90)) {
        const y = ridgeAt(x, base, amp, f, s);
        if (Math.random() < 0.6) { g.beginPath(); g.ellipse(x, y + 2, rnd(8, 22) * heads, rnd(6, 16) * heads, 0, Math.PI, 0); g.fill(); }
        else { g.strokeStyle = col; g.lineWidth = 3 * heads; g.lineCap = 'round'; g.beginPath(); g.moveTo(x, y + 2); g.quadraticCurveTo(x + rnd(-8, 8), y - 30 * heads, x + rnd(-6, 6), y - rnd(40, 80) * heads); g.stroke(); }
      }
    };
    layer(H * 0.68, 34, 0.0055, 3, 'rgba(40,128,160,.38)', 0.8);
    layer(H * 0.745, 26, 0.008, 7, 'rgba(26,98,132,.55)', 1);
    return { c, top };
  }
  function paintMid() {
    // the dune behind the near reef: sparse corals in the haze, the wreck lies here
    const top = H * 0.6;
    const c = canvas(W, H - top, DPR), g = c.getContext('2d');
    g.scale(DPR, DPR); g.translate(0, -top);
    const sg = g.createLinearGradient(0, H * 0.74, 0, H);
    sg.addColorStop(0, '#53959c'); sg.addColorStop(1, '#2c5e6c');
    g.fillStyle = sg; g.fill(midPath);
    g.strokeStyle = 'rgba(230,255,245,.07)'; g.lineWidth = 1.2;
    for (let i = 0; i < W / 30; i++) { const x = rnd(0, W), y = rnd(duneY(x) + 6, H), w = rnd(16, 40); g.beginPath(); g.moveTo(x, y); g.quadraticCurveTo(x + w / 2, y - 3, x + w, y); g.stroke(); }
    for (let x = rnd(0, 80); x < W; x += rnd(80, 190)) {
      if (ship && Math.abs(x - ship.x) < ship.L * 0.66) continue;
      cluster(g, x, duneY(x) + 3, rnd(0.38, 0.62));
    }
    g.globalCompositeOperation = 'source-atop'; // the haze tints everything toward the water colour
    g.fillStyle = 'rgba(30,104,134,.4)'; g.fillRect(0, top, W, H - top);
    return { c, top };
  }
  function paintNear() {
    const top = H * 0.7;
    const c = canvas(W, H - top, DPR), g = c.getContext('2d');
    g.scale(DPR, DPR); g.translate(0, -top);
    const sand = g.createLinearGradient(0, H * 0.8, 0, H);
    sand.addColorStop(0, '#77aea8'); sand.addColorStop(0.5, '#4f838a'); sand.addColorStop(1, '#2a4f5a');
    g.fillStyle = sand; g.fill(nearPath);
    g.fillStyle = 'rgba(230,240,220,.18)';
    for (let i = 0; i < W * 0.6; i++) { const x = rnd(0, W), y = rnd(floorY(x) + 4, H); g.fillRect(x, y, 1.2, 1.2); }
    g.strokeStyle = 'rgba(255,255,240,.07)'; g.lineWidth = 1.5;
    for (let i = 0; i < W / 40; i++) { const x = rnd(0, W), y = rnd(floorY(x) + 10, H - 6), w = rnd(20, 50); g.beginPath(); g.moveTo(x, y); g.quadraticCurveTo(x + w / 2, y - 4, x + w, y); g.stroke(); }
    for (let x = rnd(10, 60); x < W; x += rnd(60, 150)) cluster(g, x, floorY(x) + 6, rnd(0.7, 1.35));
    for (let i = 0; i < Math.max(4, W / 220); i++) { const x = rnd(0, W); starfish(g, x, rnd(floorY(x) + 10, H - 8), rnd(6, 11), pickOf(['#ff5a36', '#ff8a3d', '#e2405f', '#f2c14e'])); }
    for (let i = 0; i < Math.max(3, W / 300); i++) { const x = rnd(0, W); urchin(g, x, floorY(x) + rnd(6, 16), rnd(5, 8)); }
    return { c, top };
  }
  function causticTile(n, pts) {
    // a seamless web of light: bright where two Voronoi cells meet
    const c = canvas(n, n, 1), g = c.getContext('2d'), img = g.createImageData(n, n), d = img.data;
    const P = Array.from({ length: pts }, () => [Math.random() * n, Math.random() * n]);
    const k = TAU / n, ph = [rnd(0, 6), rnd(0, 6), rnd(0, 6), rnd(0, 6)];
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) {
      let d1 = 1e9, d2 = 1e9;
      // warp the plane with periodic waves: curved lines, the tile stays seamless
      const wx = (x + n * 0.06 * Math.sin(y * k * 2 + ph[0]) + n * 0.03 * Math.sin(y * k * 3 + ph[1]) + n) % n;
      const wy = (y + n * 0.06 * Math.sin(x * k * 2 + ph[2]) + n * 0.03 * Math.sin(x * k * 3 + ph[3]) + n) % n;
      for (const p of P) {
        let dx = Math.abs(wx - p[0]), dy = Math.abs(wy - p[1]);
        if (dx > n / 2) dx = n - dx;
        if (dy > n / 2) dy = n - dy;
        const q = dx * dx + dy * dy;
        if (q < d1) { d2 = d1; d1 = q; } else if (q < d2) d2 = q;
      }
      const v = Math.max(0, 1 - (Math.sqrt(d2) - Math.sqrt(d1)) / (n * 0.045)), i = (y * n + x) * 4;
      d[i] = 205; d[i + 1] = 255; d[i + 2] = 245; d[i + 3] = Math.round(v * v * v * 220);
    }
    g.putImageData(img, 0, 0);
    return c;
  }
  function soft(rgb) {
    const c = canvas(64, 64, 1), g = c.getContext('2d'), gr = g.createRadialGradient(32, 32, 0, 32, 32, 32);
    gr.addColorStop(0, `rgba(${rgb},1)`); gr.addColorStop(0.5, `rgba(${rgb},.45)`); gr.addColorStop(1, `rgba(${rgb},0)`);
    g.fillStyle = gr; g.fillRect(0, 0, 64, 64);
    return c;
  }
  function paintVignette() {
    const k = 0.25, c = canvas(W, H, k), g = c.getContext('2d');
    g.scale(k, k);
    const gr = g.createRadialGradient(W / 2, H * 0.45, Math.min(W, H) * 0.3, W / 2, H * 0.5, Math.max(W, H) * 0.78);
    gr.addColorStop(0, 'rgba(0,8,20,0)'); gr.addColorStop(1, 'rgba(0,6,16,.62)');
    g.fillStyle = gr; g.fillRect(0, 0, W, H);
    return c;
  }

  // ---- the wreck of the steamer «Надежда» ---------------------------------
  // ship-local coordinates are fractions of the length L, the bow towards +x,
  // the keel on the sand at y = 0; face = −1 mirrors the ship.
  const BREACH = [[-0.27, -0.035], [-0.255, -0.095], [-0.225, -0.122], [-0.185, -0.11], [-0.152, -0.134], [-0.112, -0.117], [-0.074, -0.127], [-0.052, -0.09], [-0.062, -0.052], [-0.042, -0.03], [-0.1, -0.022], [-0.16, -0.031], [-0.215, -0.02]];
  const SPOTS = [
    { id: 'bell', x: 0.4, y: -0.232, r: 0.03, t: 'Судовой колокол', d: 'На бронзе выбито «НАДЕЖДА · 1912». По колоколу водолазы опознают затонувшие суда: бронза почти не боится морской воды.' },
    { id: 'wheel', x: 0.122, y: -0.222, r: 0.028, t: 'Штурвал', d: 'Рулевая рубка обрушилась, но дубовый штурвал с латунной ступицей уцелел — и даже ещё крутится.' },
    { id: 'chest', x: -0.15, y: -0.052, r: 0.034, t: 'Сундук казначея', d: 'В пробоине трюма — сундук с жалованьем экипажа. Золото не ржавеет: монеты блестят так же, как в день отплытия.' },
    { id: 'eel', x: 0.3, y: -0.13, r: 0.026, t: 'Мурена', d: 'В иллюминаторе поселилась мурена. Она не злится — просто так дышит, открывая пасть. Но пальцы туда лучше не совать.' },
    { id: 'octo', x: -0.02, y: -0.19, r: 0.034, t: 'Осьминог', d: 'Хозяин палубы. Меняет цвет за доли секунды, а если его напугать — выпускает облако чернил и прячется.' },
    { id: 'anchor', x: 0.545, y: -0.025, r: 0.034, t: 'Якорь', d: 'Якорь Холла весом около двух тонн. Цепь так и уходит в клюз: пароход затонул, стоя на якоре во время шторма.' },
    { id: 'bottle', x: -0.53, y: -0.022, r: 0.03, t: 'Бутылка с запиской', d: '«Кто найдёт эту записку — передайте привет CSL.BY. Все узлы на связи. Капитан». Бумага почти истлела.' },
  ];
  function hullPath(g, L) {
    g.beginPath();
    g.moveTo(-0.45 * L, 0); g.lineTo(0.41 * L, 0);
    g.quadraticCurveTo(0.47 * L, -0.05 * L, 0.5 * L, -0.205 * L); // raked stem
    g.lineTo(0.47 * L, -0.21 * L);
    g.quadraticCurveTo(0.2 * L, -0.172 * L, -0.1 * L, -0.165 * L); // sheer
    g.quadraticCurveTo(-0.35 * L, -0.168 * L, -0.45 * L, -0.185 * L);
    g.lineTo(-0.5 * L, -0.17 * L); // counter stern
    g.quadraticCurveTo(-0.5 * L, -0.07 * L, -0.45 * L, 0);
    g.closePath();
  }
  function breachPath(g, L) {
    g.beginPath();
    BREACH.forEach((p, i) => i ? g.lineTo(p[0] * L, p[1] * L) : g.moveTo(p[0] * L, p[1] * L));
    g.closePath();
  }
  function buildShip() {
    const sideW = Math.max(170, cx - R * 1.075 - 12);
    const L = clamp(sideW * 0.86, 150, 420), face = Math.random() < 0.5 ? 1 : -1;
    const x = clamp(sideW / 2 + 6 - face * 0.03 * L, L * 0.58, W - L * 0.58);
    const y = duneY(x) + L * 0.012;
    const tilt = Math.atan2(duneY(x + L * 0.4) - duneY(x - L * 0.4), L * 0.8) * 0.7 + rnd(-0.025, 0.025);
    const zoom = Math.max(1.2, Math.min(2.6, W * 0.8 / (L * 1.12), H * 0.52 / (L * 0.5)));
    const k = DPR * zoom;
    const s = { L, face, x, y, tilt, zoom, k, ox: 0.68 * L, oy: 0.46 * L, cw: 1.36 * L, ch: 0.52 * L };
    s.fx = x + face * 0.03 * L * Math.cos(tilt); s.fy = y - L * 0.15;
    s.hold = canvas(s.cw, s.ch, k); s.hull = canvas(s.cw, s.ch, k);
    paintHold(s); paintHull(s);
    s.bell = { a: 0, v: 0 }; s.wheel = { a: 0, v: 0 }; s.eel = { lunge: 0 }; s.octo = { hide: 0, flash: 0, ph: rnd(0, 6) }; s.chest = { open: 0, want: 0 };
    return s;
  }
  function paintHold(s) {
    const L = s.L, g = s.hold.getContext('2d');
    g.scale(s.k, s.k); g.translate(s.ox, s.oy); g.scale(s.face, 1);
    breachPath(g, L); g.clip();
    const bg = g.createLinearGradient(0, -0.14 * L, 0, 0);
    bg.addColorStop(0, '#0d1d26'); bg.addColorStop(1, '#04090d');
    g.fillStyle = bg; g.fillRect(-0.3 * L, -0.15 * L, 0.27 * L, 0.15 * L);
    g.strokeStyle = '#1f2c30'; g.lineWidth = 0.007 * L; // frames of the hull inside
    for (let x = -0.29; x < -0.03; x += 0.024) { g.beginPath(); g.moveTo(x * L, -0.15 * L); g.lineTo(x * L, 0); g.stroke(); }
    g.strokeStyle = 'rgba(40,58,60,.8)'; g.lineWidth = 0.004 * L;
    g.beginPath(); g.moveTo(-0.3 * L, -0.105 * L); g.lineTo(-0.03 * L, -0.11 * L); g.stroke();
    const crate = (x, y, w, h, a) => {
      g.save(); g.translate(x * L, y * L); g.rotate(a);
      g.fillStyle = '#3b3122'; g.fillRect(-w * L / 2, -h * L, w * L, h * L);
      g.strokeStyle = '#211a12'; g.lineWidth = 0.003 * L; g.strokeRect(-w * L / 2, -h * L, w * L, h * L);
      g.beginPath(); g.moveTo(-w * L / 2, -h * L); g.lineTo(w * L / 2, 0); g.stroke();
      g.restore();
    };
    crate(-0.235, -0.025, 0.04, 0.035, -0.08); crate(-0.2, -0.03, 0.03, 0.028, 0.12); crate(-0.09, -0.028, 0.035, 0.03, 0.05);
    g.strokeStyle = '#2b2620'; g.lineWidth = 0.008 * L; // a fallen beam
    g.beginPath(); g.moveTo(-0.26 * L, -0.08 * L); g.lineTo(-0.06 * L, -0.045 * L); g.stroke();
  }
  function paintHull(s) {
    const L = s.L, g = s.hull.getContext('2d');
    g.scale(s.k, s.k); g.translate(s.ox, s.oy);
    // scour shadow on the sand
    const sh = g.createRadialGradient(0, 0, L * 0.05, 0, 0, L * 0.55);
    sh.addColorStop(0, 'rgba(8,25,35,.5)'); sh.addColorStop(1, 'rgba(8,25,35,0)');
    g.save(); g.scale(1, 0.12); g.fillStyle = sh; g.beginPath(); g.arc(0, 0, L * 0.55, 0, TAU); g.fill(); g.restore();
    g.save(); g.scale(s.face, 1);
    g.lineCap = 'round';
    // broken masts and rigging behind the hull
    g.strokeStyle = '#3a423d'; g.lineWidth = 0.011 * L;
    g.beginPath(); g.moveTo(0.32 * L, -0.19 * L); g.lineTo(0.37 * L, -0.4 * L); g.stroke();
    g.lineWidth = 0.006 * L; g.beginPath(); g.moveTo(0.33 * L, -0.33 * L); g.lineTo(0.4 * L, -0.345 * L); g.stroke();
    g.strokeStyle = 'rgba(60,70,62,.7)'; g.lineWidth = 0.0025 * L;
    g.beginPath(); g.moveTo(0.37 * L, -0.4 * L); g.lineTo(0.48 * L, -0.21 * L); g.moveTo(0.37 * L, -0.4 * L); g.quadraticCurveTo(0.2 * L, -0.25 * L, 0.06 * L, -0.24 * L); g.stroke();
    g.strokeStyle = '#3a423d'; g.lineWidth = 0.011 * L;
    g.beginPath(); g.moveTo(-0.3 * L, -0.17 * L); g.lineTo(-0.31 * L, -0.255 * L); g.lineTo(-0.3 * L, -0.262 * L); g.stroke();
    // the funnel, leaning back
    g.save(); g.translate(-0.06 * L, -0.168 * L); g.rotate(-0.38);
    const fg = g.createLinearGradient(-0.03 * L, 0, 0.03 * L, 0);
    fg.addColorStop(0, '#2c2826'); fg.addColorStop(0.5, '#4a403a'); fg.addColorStop(1, '#2a2522');
    g.fillStyle = fg; g.fillRect(-0.028 * L, -0.13 * L, 0.056 * L, 0.13 * L);
    g.fillStyle = 'rgba(120,48,36,.85)'; g.fillRect(-0.028 * L, -0.105 * L, 0.056 * L, 0.022 * L);
    g.fillStyle = '#121414'; g.beginPath(); g.ellipse(0, -0.13 * L, 0.028 * L, 0.007 * L, 0, 0, TAU); g.fill();
    g.restore();
    // the bridge house, its roof half collapsed
    g.fillStyle = '#4b5247';
    g.beginPath(); g.moveTo(0.06 * L, -0.17 * L); g.lineTo(0.06 * L, -0.245 * L); g.lineTo(0.1 * L, -0.255 * L); g.lineTo(0.135 * L, -0.238 * L);
    g.lineTo(0.17 * L, -0.26 * L); g.lineTo(0.22 * L, -0.25 * L); g.lineTo(0.225 * L, -0.175 * L); g.closePath(); g.fill();
    g.fillStyle = '#0c1519';
    for (let x = 0.07; x < 0.21; x += 0.032) if (Math.abs(x - 0.1) > 0.02) g.fillRect(x * L, -0.238 * L, 0.018 * L, 0.014 * L);
    g.fillRect(0.103 * L, -0.243 * L, 0.04 * L, 0.04 * L); // the broken window with the wheel behind it
    // hull
    hullPath(g, L);
    const hg = g.createLinearGradient(0, -0.21 * L, 0, 0);
    hg.addColorStop(0, '#5b6652'); hg.addColorStop(0.25, '#5d4c3c'); hg.addColorStop(0.7, '#4a382c'); hg.addColorStop(1, '#2e231d');
    g.fillStyle = hg; g.fill();
    g.save(); hullPath(g, L); g.clip();
    for (let i = 0; i < 46; i++) { // rust streaks
      const x = rnd(-0.46, 0.46) * L, y0 = rnd(-0.17, -0.07) * L, h = rnd(0.03, 0.1) * L, w = rnd(0.003, 0.012) * L;
      const rg = g.createLinearGradient(0, y0, 0, y0 + h);
      rg.addColorStop(0, 'rgba(150,80,38,.4)'); rg.addColorStop(1, 'rgba(150,80,38,0)');
      g.fillStyle = rg; g.fillRect(x, y0, w, h);
    }
    g.strokeStyle = 'rgba(25,18,14,.45)'; g.lineWidth = 0.0018 * L; // plate seams and rivets
    for (const y of [-0.06, -0.11, -0.15]) { g.beginPath(); g.moveTo(-0.5 * L, y * L); g.lineTo(0.5 * L, y * L); g.stroke(); }
    for (let x = -0.44; x < 0.45; x += 0.07) { g.beginPath(); g.moveTo(x * L, -0.2 * L); g.lineTo(x * L, 0); g.stroke(); }
    g.fillStyle = 'rgba(200,170,130,.18)';
    for (const y of [-0.06, -0.11, -0.15]) for (let x = -0.45; x < 0.46; x += 0.012) { g.beginPath(); g.arc(x * L, (y + 0.004) * L, 0.0016 * L, 0, TAU); g.fill(); }
    for (let i = 0; i < 26; i++) { // growth along the deck edge
      const x = rnd(-0.46, 0.46) * L;
      g.fillStyle = `rgba(${pickOf(['96,130,76', '120,110,70', '140,90,110'])},.4)`;
      g.beginPath(); g.ellipse(x, -0.168 * L + rnd(0, 0.025) * L, rnd(0.008, 0.025) * L, rnd(0.004, 0.012) * L, 0, 0, TAU); g.fill();
    }
    g.restore();
    // portholes
    const hole = (x, y) => {
      g.fillStyle = '#081217'; g.beginPath(); g.arc(x * L, y * L, 0.011 * L, 0, TAU); g.fill();
      g.strokeStyle = '#8c7c4c'; g.lineWidth = 0.0035 * L; g.stroke();
      g.fillStyle = 'rgba(200,230,255,.15)'; g.beginPath(); g.arc((x - 0.003) * L, (y - 0.003) * L, 0.004 * L, 0, TAU); g.fill();
    };
    for (const x of [0.2, 0.24, 0.28, 0.32, 0.36]) hole(x, x === 0.32 ? -0.133 : -0.13);
    hole(0.3, -0.13);
    for (const x of [-0.42, -0.38, -0.34]) hole(x, -0.122);
    // the breach: cut out, jagged bent plates around it
    g.save(); g.globalCompositeOperation = 'destination-out'; breachPath(g, L); g.fill(); g.restore();
    breachPath(g, L); g.strokeStyle = '#2a1e18'; g.lineWidth = 0.008 * L; g.lineJoin = 'round'; g.stroke();
    g.fillStyle = '#5a4030';
    for (let i = 0; i < BREACH.length; i++) {
      if (Math.random() < 0.4) continue;
      const p = BREACH[i], q = BREACH[(i + 1) % BREACH.length], mx = (p[0] + q[0]) / 2 * L, my = (p[1] + q[1]) / 2 * L;
      g.beginPath(); g.moveTo(p[0] * L, p[1] * L); g.lineTo(mx + rnd(-0.01, 0.01) * L, my + rnd(-0.012, 0.012) * L); g.lineTo(q[0] * L, q[1] * L); g.closePath(); g.fill();
    }
    // bell gallows on the forecastle
    g.strokeStyle = '#3e3a30'; g.lineWidth = 0.004 * L;
    g.beginPath(); g.moveTo(0.385 * L, -0.198 * L); g.lineTo(0.385 * L, -0.245 * L); g.lineTo(0.415 * L, -0.245 * L); g.lineTo(0.415 * L, -0.2 * L); g.stroke();
    // the railing
    g.strokeStyle = 'rgba(70,80,70,.8)'; g.lineWidth = 0.0022 * L;
    g.beginPath(); g.moveTo(-0.44 * L, -0.2 * L); g.quadraticCurveTo(-0.2 * L, -0.185 * L, 0.05 * L, -0.183 * L); g.moveTo(0.23 * L, -0.188 * L); g.quadraticCurveTo(0.35 * L, -0.198 * L, 0.46 * L, -0.225 * L); g.stroke();
    for (let x = -0.43; x < 0.46; x += 0.035) if (x < 0.05 || x > 0.23) { g.beginPath(); g.moveTo(x * L, -0.172 * L + (x > 0.2 ? -(x - 0.2) * 0.12 * L : 0)); g.lineTo(x * L, -0.19 * L + (x > 0.2 ? -(x - 0.2) * 0.12 * L : 0)); g.stroke(); }
    // corals settled on the wreck
    fan(g, -0.38 * L, -0.183 * L, 0.32 * L / 100); staghorn(g, -0.22 * L, -0.168 * L, 0.3 * L / 100); fan(g, 0.27 * L, -0.185 * L, 0.28 * L / 100);
    sponges(g, 0.45 * L, -0.2 * L, 0.18 * L / 100); sponges(g, -0.47 * L, -0.03 * L, 0.2 * L / 100);
    // anchor chain from the hawse pipe, the anchor on the sand
    g.fillStyle = '#0d1012'; g.beginPath(); g.ellipse(0.445 * L, -0.172 * L, 0.008 * L, 0.006 * L, 0, 0, TAU); g.fill();
    g.strokeStyle = '#2d2a26'; g.lineWidth = 0.0035 * L;
    for (let t = 0; t <= 1; t += 0.045) {
      const u = 1 - t, x = (u * u * 0.445 + 2 * u * t * 0.53 + t * t * 0.535) * L, y = (u * u * -0.172 + 2 * u * t * -0.06 + t * t * -0.03) * L;
      g.beginPath(); g.ellipse(x, y, 0.005 * L, 0.0032 * L, t * 3, 0, TAU); g.stroke();
    }
    g.save(); g.translate(0.545 * L, -0.02 * L); g.rotate(1.25);
    g.strokeStyle = '#2b2a28'; g.lineWidth = 0.009 * L;
    g.beginPath(); g.moveTo(0, -0.03 * L); g.lineTo(0, 0.03 * L); g.stroke();
    g.beginPath(); g.moveTo(-0.022 * L, 0.025 * L); g.quadraticCurveTo(0, 0.04 * L, 0.022 * L, 0.025 * L); g.stroke();
    g.fillStyle = '#2b2a28'; g.beginPath(); g.moveTo(-0.026 * L, 0.018 * L); g.lineTo(-0.018 * L, 0.03 * L); g.lineTo(-0.03 * L, 0.03 * L); g.fill();
    g.beginPath(); g.moveTo(0.026 * L, 0.018 * L); g.lineTo(0.018 * L, 0.03 * L); g.lineTo(0.03 * L, 0.03 * L); g.fill();
    g.beginPath(); g.arc(0, -0.032 * L, 0.006 * L, 0, TAU); g.lineWidth = 0.003 * L; g.stroke();
    g.restore();
    // the bottle half buried by the stern
    g.save(); g.translate(-0.53 * L, -0.02 * L); g.rotate(-0.35);
    g.fillStyle = 'rgba(120,190,140,.75)'; rrect(g, -0.016 * L, -0.006 * L, 0.026 * L, 0.012 * L, 0.004 * L); g.fill();
    g.fillRect(0.009 * L, -0.003 * L, 0.01 * L, 0.006 * L);
    g.fillStyle = '#7a5a3a'; g.fillRect(0.018 * L, -0.0028 * L, 0.004 * L, 0.0056 * L);
    g.fillStyle = 'rgba(240,225,190,.8)'; g.fillRect(-0.011 * L, -0.003 * L, 0.014 * L, 0.006 * L);
    g.restore();
    g.restore(); // mirror off
    // the sand piled along the keel
    g.beginPath(); g.moveTo(-0.6 * L, 0.04 * L);
    for (let x = -0.6; x <= 0.6; x += 0.02) g.lineTo(x * L, (-0.028 - 0.012 * Math.sin(x * 23) - 0.02 * Math.max(0, 1 - Math.abs(x) * 1.6) * 0.5) * L * Math.min(1, (0.62 - Math.abs(x)) * 6));
    g.lineTo(0.6 * L, 0.04 * L); g.closePath();
    const sg = g.createLinearGradient(0, -0.04 * L, 0, 0.04 * L);
    sg.addColorStop(0, '#5c9ea3'); sg.addColorStop(1, '#3d7682');
    g.fillStyle = sg; g.fill();
    // the name on the bow — never mirrored, so it always reads left to right
    g.save(); g.translate(s.face * 0.36 * L, -0.178 * L); g.rotate(s.face * 0.035);
    g.font = `700 ${0.021 * L}px Georgia, 'Times New Roman', serif`; g.textAlign = 'center'; g.textBaseline = 'middle';
    g.fillStyle = 'rgba(225,212,180,.6)'; g.fillText('НАДЕЖДА', 0, 0);
    g.restore();
    // the water between the camera and the wreck
    g.globalCompositeOperation = 'source-atop';
    g.fillStyle = 'rgba(30,104,134,.17)'; g.fillRect(-s.ox, -s.oy, s.cw, s.ch);
  }
  function shipLocal(wx, wy) {
    const s = ship, dx = wx - s.x, dy = wy - s.y, c = Math.cos(s.tilt), n = Math.sin(s.tilt);
    return [(dx * c + dy * n) * s.face / s.L, (-dx * n + dy * c) / s.L];
  }
  function shipWorld(lx, ly) {
    const s = ship, px = lx * s.L * s.face, py = ly * s.L, c = Math.cos(s.tilt), n = Math.sin(s.tilt);
    return [s.x + px * c - py * n, s.y + px * n + py * c];
  }
  const shipT = () => { ctx.translate(ship.x, ship.y); ctx.rotate(ship.tilt); };
  function drawShip(now, dt) {
    const s = ship, L = s.L;
    ctx.save(); shipT();
    ctx.drawImage(s.hold, -s.ox, -s.oy, s.cw, s.ch);
    ctx.scale(s.face, 1);
    drawChest(s, now, dt);
    ctx.restore();
    // divers inside the hold are seen through the breach only
    const ins = divers.filter(d => d.st === 'inship');
    if (ins.length) {
      const base = ctx.getTransform();
      ctx.save(); shipT(); ctx.scale(s.face, 1); breachPath(ctx, L); ctx.clip();
      ctx.setTransform(base);
      for (const d of ins) drawDiver(d, now);
      ctx.restore();
    }
    ctx.save(); shipT();
    ctx.drawImage(s.hull, -s.ox, -s.oy, s.cw, s.ch);
    ctx.scale(s.face, 1);
    // the bell sways in the current, rings when clicked
    const b = s.bell;
    b.v += (-38 * (b.a - Math.sin(now * 0.0009) * 0.05) - 1.1 * b.v) * dt; b.a += b.v * dt;
    ctx.save(); ctx.translate(0.4 * L, -0.243 * L); ctx.rotate(b.a);
    const bg = ctx.createLinearGradient(-0.012 * L, 0, 0.012 * L, 0);
    bg.addColorStop(0, '#6a5226'); bg.addColorStop(0.45, '#b08a44'); bg.addColorStop(1, '#5a4420');
    ctx.fillStyle = bg;
    ctx.beginPath(); ctx.moveTo(-0.006 * L, 0.004 * L); ctx.quadraticCurveTo(-0.008 * L, 0.016 * L, -0.013 * L, 0.024 * L); ctx.lineTo(0.013 * L, 0.024 * L);
    ctx.quadraticCurveTo(0.008 * L, 0.016 * L, 0.006 * L, 0.004 * L); ctx.closePath(); ctx.fill();
    ctx.restore();
    // the wheel behind the broken window
    const wh = s.wheel; wh.a += wh.v * dt; wh.v *= Math.exp(-0.9 * dt);
    ctx.save(); ctx.translate(0.122 * L, -0.222 * L); ctx.rotate(wh.a);
    ctx.strokeStyle = '#6b4a2a'; ctx.lineWidth = 0.003 * L;
    ctx.beginPath(); ctx.arc(0, 0, 0.012 * L, 0, TAU); ctx.stroke();
    for (let i = 0; i < 8; i++) { const a = i * TAU / 8; ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(Math.cos(a) * 0.017 * L, Math.sin(a) * 0.017 * L); ctx.stroke(); }
    ctx.fillStyle = '#a8894a'; ctx.beginPath(); ctx.arc(0, 0, 0.003 * L, 0, TAU); ctx.fill();
    ctx.restore();
    drawEel(s, now, dt);
    drawOcto(s, now, dt);
    // a hovered find glows
    if (hot && expP > 0.95) {
      ctx.strokeStyle = hexA(ACC, 0.55 + 0.35 * Math.sin(now * 0.008)); ctx.lineWidth = Math.max(0.8, L * 0.003);
      ctx.beginPath(); ctx.arc(hot.x * L, hot.y * L, hot.r * L * 1.25, 0, TAU); ctx.stroke();
    }
    ctx.restore();
  }
  function drawChest(s, now, dt) {
    const L = s.L, c = s.chest, w = 0.045 * L, h = 0.024 * L;
    c.open += (c.want - c.open) * Math.min(1, dt * 3);
    ctx.save(); ctx.translate(-0.15 * L, -0.034 * L);
    if (c.open > 0.02) {
      ctx.save(); ctx.globalCompositeOperation = 'lighter';
      const gl = ctx.createRadialGradient(0, -h, 1, 0, -h, w * 1.3);
      gl.addColorStop(0, `rgba(255,210,90,${0.55 * c.open})`); gl.addColorStop(1, 'rgba(255,210,90,0)');
      ctx.fillStyle = gl; ctx.beginPath(); ctx.arc(0, -h, w * 1.3, 0, TAU); ctx.fill();
      ctx.restore();
      ctx.fillStyle = '#e6b84a';
      for (let i = 0; i < 7; i++) { ctx.beginPath(); ctx.ellipse(-w * 0.38 + i * w * 0.13, -h - 0.002 * L * Math.sin(i * 2), 0.006 * L, 0.003 * L, 0, 0, TAU); ctx.fill(); }
    }
    ctx.fillStyle = '#5a4328'; ctx.fillRect(-w / 2, -h, w, h);
    ctx.fillStyle = '#9a8650'; ctx.fillRect(-w / 2, -h * 0.62, w, h * 0.12); ctx.fillRect(-w * 0.3, -h, w * 0.08, h); ctx.fillRect(w * 0.22, -h, w * 0.08, h);
    ctx.save(); ctx.translate(-w / 2, -h); ctx.rotate(-c.open * 1.75); // the lid opens on the back hinge
    ctx.fillStyle = '#634a2c';
    ctx.beginPath(); ctx.moveTo(0, 0); ctx.lineTo(0, -h * 0.25); ctx.quadraticCurveTo(w / 2, -h * 0.75, w, -h * 0.25); ctx.lineTo(w, 0); ctx.closePath(); ctx.fill();
    ctx.fillStyle = '#9a8650'; ctx.fillRect(w * 0.45, -h * 0.5, w * 0.1, h * 0.5);
    ctx.restore();
    ctx.restore();
  }
  function drawEel(s, now, dt) {
    const L = s.L, e = s.eel;
    e.lunge = Math.max(0, e.lunge - dt * 0.6);
    const out = Math.max(e.lunge > 0 ? 1 : 0, Math.max(0, Math.sin(now * 0.00045 + 1)) ** 2 * 0.6);
    if (out < 0.05) return;
    const x0 = 0.3 * L, y0 = -0.13 * L, hx = x0 + out * 0.045 * L, hy = y0 + out * 0.016 * L;
    ctx.strokeStyle = '#5f6b34'; ctx.lineWidth = 0.011 * L; ctx.lineCap = 'round';
    ctx.beginPath(); ctx.moveTo(x0, y0); ctx.quadraticCurveTo((x0 + hx) / 2, y0 - 0.012 * L * out, hx, hy); ctx.stroke();
    const jaw = 0.25 + 0.25 * Math.sin(now * 0.004) + e.lunge * 0.5;
    ctx.save(); ctx.translate(hx, hy); ctx.rotate(0.3);
    ctx.fillStyle = '#6c7a3a';
    ctx.beginPath(); ctx.moveTo(-0.004 * L, -0.006 * L); ctx.lineTo(0.016 * L, -0.002 * L - jaw * 0.004 * L); ctx.lineTo(0.004 * L, 0.001 * L); ctx.closePath(); ctx.fill();
    ctx.beginPath(); ctx.moveTo(-0.004 * L, 0.005 * L); ctx.lineTo(0.014 * L, 0.003 * L + jaw * 0.004 * L); ctx.lineTo(0.004 * L, 0.001 * L); ctx.closePath(); ctx.fill();
    ctx.fillStyle = '#e8e2a0'; ctx.beginPath(); ctx.arc(0.004 * L, -0.0035 * L, 0.0017 * L, 0, TAU); ctx.fill();
    ctx.fillStyle = 'rgba(40,45,20,.6)';
    for (let i = 0; i < 4; i++) { ctx.beginPath(); ctx.arc(-0.01 * L * i * 0.4 - 0.002 * L, 0.001 * L * (i % 2 ? 1 : -1), 0.0012 * L, 0, TAU); ctx.fill(); }
    ctx.restore();
  }
  function drawOcto(s, now, dt) {
    const L = s.L, o = s.octo;
    o.flash = Math.max(0, o.flash - dt * 0.7); o.hide = Math.max(0, o.hide - dt);
    const vis = o.hide > 0 ? Math.max(0, 1 - o.hide * 2) * (o.hide < 0.5 ? 1 : 0) : 1;
    if (vis <= 0.02) return;
    const z = 0.03 * L, hue = 12 + 18 * Math.sin(now * 0.00035 + o.ph);
    const col = o.flash > 0 ? `hsl(${hue},${30 + 40 * (1 - o.flash)}%,${45 + 40 * o.flash}%)` : `hsl(${hue},62%,42%)`;
    ctx.save(); ctx.translate(-0.02 * L, -0.168 * L); ctx.globalAlpha *= vis;
    ctx.strokeStyle = col; ctx.lineCap = 'round';
    for (let i = 0; i < 6; i++) {
      const side = i < 3 ? -1 : 1, k = (i % 3) + 1;
      ctx.beginPath(); ctx.moveTo(0, -z * 0.15);
      for (let q = 1; q <= 5; q++) {
        const nx = side * k * z * 0.22 * q + Math.sin(now * 0.002 + i + q) * z * 0.08, ny = -z * 0.1 + Math.sin(q * 0.9 + i) * z * 0.05 - (q === 5 ? z * 0.1 : 0);
        ctx.lineWidth = z * 0.16 * (1 - q * 0.15); ctx.lineTo(nx, ny); ctx.stroke(); ctx.beginPath(); ctx.moveTo(nx, ny);
      }
    }
    ctx.fillStyle = col;
    ctx.beginPath(); ctx.ellipse(-z * 0.1, -z * 0.75, z * 0.42, z * 0.6, -0.35 + Math.sin(now * 0.0015) * 0.08, 0, TAU); ctx.fill();
    ctx.beginPath(); ctx.ellipse(0, -z * 0.25, z * 0.34, z * 0.22, 0, 0, TAU); ctx.fill();
    for (const ex of [-0.14, 0.16]) {
      ctx.fillStyle = '#f2e6c8'; ctx.beginPath(); ctx.arc(ex * z, -z * 0.33, z * 0.07, 0, TAU); ctx.fill();
      ctx.fillStyle = '#111'; ctx.fillRect(ex * z - z * 0.05, -z * 0.34, z * 0.1, z * 0.025);
    }
    ctx.restore();
  }

  // ---- living things -------------------------------------------------------
  function seed() {
    built = W + 'x' + H + '@' + DPR + '/' + Math.round(R);
    nearPath = new Path2D(); nearPath.moveTo(0, H);
    for (let x = 0; x <= W; x += 10) nearPath.lineTo(x, floorY(x));
    nearPath.lineTo(W, H); nearPath.closePath();
    midPath = new Path2D(); midPath.moveTo(0, H);
    for (let x = 0; x <= W; x += 10) midPath.lineTo(x, duneY(x));
    midPath.lineTo(W, H); midPath.closePath();
    ship = buildShip();
    far = paintFar(); mid = paintMid(); near = paintNear(); vign = paintVignette();
    if (!caus.length) caus = [causticTile(160, 13), causticTile(160, 9)];
    causPat = []; waterC = null; causC = null;
    if (!softSand) { softSand = soft('150,140,112'); softInk = soft('28,20,48'); softDot = soft('200,240,255'); }
    const area = W * H / 1e6;
    snow = Array.from({ length: Math.round(50 + 35 * area) }, () => ({ x: rnd(0, W), y: rnd(0, H), r: rnd(0.4, 1.6), v: rnd(4, 12), a: rnd(0.15, 0.45), p: rnd(0, 6) }));
    bokeh = Array.from({ length: 12 }, () => ({ x: rnd(0, W), y: rnd(0, H), r: rnd(10, 34), v: rnd(3, 9), a: rnd(0.04, 0.1), p: rnd(0, 6) }));
    fish = Array.from({ length: Math.round(12 + 8 * area) }, () => newFish(true));
    schools = Array.from({ length: 3 }, (_, i) => newSchool(true, i === 0));
    jelly = Array.from({ length: 3 }, () => ({ x: rnd(0, W), y: rnd(H * 0.15, H * 0.65), s: rnd(12, 22), p: rnd(0, 6), v: rnd(5, 9) }));
    kelp = [];
    for (let x = rnd(0, 40); x < W; x += rnd(35, 110)) {
      const tall = Math.random() < 0.35;
      kelp.push({ x, h: tall ? rnd(H * 0.16, H * 0.3) : rnd(H * 0.05, H * 0.11), p: rnd(0, 6), w: tall ? rnd(3, 5) : rnd(2, 3), tall,
        c: tall ? pickOf(['#6f8f2a', '#7c9a36', '#5f7f24']) : pickOf(['#2f9a5a', '#3fb36a', '#2c8a63']) });
    }
    fronds = [];
    for (const side of [ship.x < W / 2 ? 1 : 0]) for (let i = 0; i < 3; i++) fronds.push({ x: side ? W - rnd(0, W * 0.04) : rnd(0, W * 0.04), h: rnd(H * 0.3, H * 0.6), w: rnd(9, 18), p: rnd(0, 6) });
    anem = [];
    for (let i = 0; i < Math.max(2, Math.round(W / 450)); i++) {
      const x = rnd(W * 0.04, W * 0.96);
      anem.push({ x, y: floorY(x) + 4, r: rnd(14, 22), p: rnd(0, 6), c: pickOf([['#ff7ab8', '#ffd1e8'], ['#b6ff6b', '#ff7ae0'], ['#ffa94d', '#fff1c1']]) });
    }
    anem.forEach(a => { for (let i = 0; i < 2; i++) fish.push({ kind: 'clown', home: a, x: a.x, y: a.y - a.r, dir: 1, v: 0, s: rnd(6, 8), p: rnd(0, 6), z: 1, q: rnd(0, 6) }); });
    vents = Array.from({ length: 2 }, () => ({ x: rnd(W * 0.05, W * 0.95) }));
    turtle = { x: rnd(0, W), y: H * rnd(0.22, 0.4), dir: Math.random() < 0.5 ? 1 : -1, p: 0 };
    ray = { x: rnd(0, W), y: H * rnd(0.1, 0.2), dir: Math.random() < 0.5 ? 1 : -1, p: 0 };
    bubbles = []; rings = []; silt = []; fx = [];
    if (subX < 0) subX = -W * 0.15;
    fight = null;
    divers = Array.from({ length: W > 1400 ? 4 : 3 }, (_, i) => newDiver(i, false));
  }
  function newFish(any) {
    const dir = Math.random() < 0.5 ? 1 : -1, z = rnd(0.5, 1);
    return { kind: pickOf(KINDS), x: any ? rnd(0, W) : dir > 0 ? -70 : W + 70, y: rnd(H * 0.12, H * 0.82), dir, v: rnd(16, 45) * z, s: rnd(12, 21) * z, p: rnd(0, 6), z, flee: 0 };
  }
  function newSchool(any, farAway) {
    const dir = Math.random() < 0.5 ? 1 : -1, n = 12 + Math.floor(Math.random() * 12);
    return { x: any ? rnd(0, W) : dir > 0 ? -170 : W + 170, y: rnd(H * 0.15, H * 0.6), dir, v: rnd(30, 55) * (farAway ? 0.6 : 1), p: rnd(0, 6), far: !!farAway,
      col: farAway ? '#7fc4dc' : pickOf(['#4fd8ff', '#8fe3ff', '#c9f2ff']), s: farAway ? 3.5 : 5,
      m: Array.from({ length: n }, () => ({ dx: rnd(-75, 75), dy: rnd(-28, 28), p: rnd(0, 6), x: null, y: null, d: dir })) };
  }
  // a fish facing +x at the origin; s = half length, w = tail swing
  let lastBody = null;
  function body(s, hgt, fill) {
    lastBody = [s, hgt];
    ctx.fillStyle = fill;
    ctx.beginPath(); ctx.moveTo(s, 0);
    ctx.bezierCurveTo(s * 0.7, -hgt, -s * 0.5, -hgt, -s * 0.85, 0);
    ctx.bezierCurveTo(-s * 0.5, hgt, s * 0.7, hgt, s, 0);
    ctx.fill();
  }
  function tail(s, hgt, w, fill) {
    ctx.fillStyle = fill;
    ctx.beginPath(); ctx.moveTo(-s * 0.8, 0); ctx.lineTo(-s * 1.4, -hgt + w); ctx.quadraticCurveTo(-s * 1.2, w * 0.5, -s * 1.4, hgt + w); ctx.closePath(); ctx.fill();
  }
  function eye(s, y) {
    ctx.fillStyle = '#fff'; ctx.beginPath(); ctx.arc(s * 0.55, y, Math.max(1.2, s * 0.12), 0, TAU); ctx.fill();
    ctx.fillStyle = '#111'; ctx.beginPath(); ctx.arc(s * 0.58, y, Math.max(0.8, s * 0.07), 0, TAU); ctx.fill();
  }
  function drawFish(f) {
    const s = f.s, w = Math.sin(f.p) * s * 0.25;
    ctx.save(); ctx.translate(f.x, f.y); ctx.scale(f.dir, 1);
    ctx.rotate(Math.sin(f.p * 0.5) * 0.04); // the whole body sways a little with the tail
    ctx.globalAlpha = 0.4 + 0.6 * f.z;
    let gr;
    switch (f.kind) {
      case 'clown':
        tail(s, s * 0.45, w, '#ff7a1a');
        body(s, s * 0.5, '#ff7a1a');
        ctx.fillStyle = '#fff'; ctx.strokeStyle = '#1a1a1a'; ctx.lineWidth = Math.max(0.6, s * 0.06);
        for (const bx of [0.42, -0.05, -0.55]) { ctx.beginPath(); ctx.ellipse(s * bx, 0, s * 0.1, s * 0.42 * (1 - Math.abs(bx) * 0.5), 0, 0, TAU); ctx.fill(); ctx.stroke(); }
        eye(s, -s * 0.08);
        break;
      case 'tang': // blue tang
        tail(s, s * 0.5, w, '#ffd21f');
        gr = ctx.createLinearGradient(0, -s * 0.6, 0, s * 0.6); gr.addColorStop(0, '#2a6fe8'); gr.addColorStop(1, '#173fa8');
        body(s, s * 0.62, gr);
        ctx.strokeStyle = '#0b1440'; ctx.lineWidth = Math.max(1, s * 0.12);
        ctx.beginPath(); ctx.moveTo(s * 0.45, -s * 0.15); ctx.quadraticCurveTo(-s * 0.1, -s * 0.5, -s * 0.7, -s * 0.05); ctx.stroke();
        eye(s, -s * 0.1);
        break;
      case 'yellow': // yellow tang
        tail(s, s * 0.5, w, '#ffcc00');
        ctx.fillStyle = '#ffd60a';
        ctx.beginPath(); ctx.moveTo(s * 0.2, -s * 0.55); ctx.lineTo(-s * 0.6, -s * 0.85); ctx.lineTo(-s * 0.75, -s * 0.2); ctx.closePath(); ctx.fill();
        ctx.beginPath(); ctx.moveTo(s * 0.2, s * 0.55); ctx.lineTo(-s * 0.6, s * 0.85); ctx.lineTo(-s * 0.75, s * 0.2); ctx.closePath(); ctx.fill();
        body(s, s * 0.75, '#ffe14d');
        eye(s, -s * 0.15);
        break;
      case 'angel': // tall striped angelfish
        ctx.fillStyle = '#e9e2c8';
        ctx.beginPath(); ctx.moveTo(s * 0.1, -s * 0.5); ctx.lineTo(-s * 0.9, -s * 1.5); ctx.lineTo(-s * 0.6, -s * 0.2); ctx.closePath(); ctx.fill();
        ctx.beginPath(); ctx.moveTo(s * 0.1, s * 0.5); ctx.lineTo(-s * 0.9, s * 1.5); ctx.lineTo(-s * 0.6, s * 0.2); ctx.closePath(); ctx.fill();
        tail(s, s * 0.4, w, '#e9e2c8');
        body(s, s * 0.8, '#f2ecd8');
        ctx.fillStyle = '#1d1d24';
        for (const bx of [0.35, -0.1, -0.5]) ctx.fillRect(s * bx - s * 0.06, -s * 0.7, s * 0.12, s * 1.4);
        eye(s, -s * 0.1);
        break;
      case 'school': // small silvery-blue reef fish (chromis)
        tail(s, s * 0.4, w, f.col);
        body(s, s * 0.45, f.col);
        ctx.fillStyle = 'rgba(255,255,255,.5)'; ctx.fillRect(-s * 0.4, -s * 0.12, s * 0.9, s * 0.1);
        break;
      case 'butterfly': // butterflyfish: yellow with an eye bar
        tail(s, s * 0.4, w, '#f7c948');
        body(s, s * 0.7, '#fff6d6');
        ctx.fillStyle = 'rgba(247,180,30,.9)'; ctx.beginPath(); ctx.ellipse(-s * 0.25, 0, s * 0.5, s * 0.62, 0, 0, TAU); ctx.fill();
        ctx.fillStyle = '#222'; ctx.fillRect(s * 0.48, -s * 0.5, s * 0.12, s * 0.9);
        eye(s, -s * 0.12);
        break;
      default: // parrotfish
        tail(s, s * 0.45, w, '#ff6fae');
        gr = ctx.createLinearGradient(s, 0, -s, 0); gr.addColorStop(0, '#36c9b4'); gr.addColorStop(0.6, '#2aa3e0'); gr.addColorStop(1, '#7b5cff');
        body(s * 1.1, s * 0.48, gr);
        ctx.strokeStyle = '#ff6fae'; ctx.lineWidth = Math.max(0.8, s * 0.08);
        ctx.beginPath(); ctx.moveTo(s * 0.6, -s * 0.3); ctx.quadraticCurveTo(0, -s * 0.5, -s * 0.7, -s * 0.2); ctx.stroke();
        eye(s * 1.05, -s * 0.08);
    }
    if (f.kind !== 'school' && f.z > 0.7 && lastBody) { // counter-shading: lit back, darker belly
      const sh = ctx.createLinearGradient(0, -lastBody[1], 0, lastBody[1]);
      sh.addColorStop(0, 'rgba(255,255,255,.14)'); sh.addColorStop(0.5, 'rgba(255,255,255,0)'); sh.addColorStop(1, 'rgba(0,20,40,.3)');
      body(lastBody[0], lastBody[1], sh);
    }
    lastBody = null;
    ctx.restore();
  }
  function drawTurtle(t) {
    const s = Math.max(30, Math.min(55, W * 0.03)), fl = Math.sin(t.p) * 0.6;
    ctx.save(); ctx.translate(t.x, t.y); ctx.scale(t.dir, 1); ctx.globalAlpha = 0.95;
    ctx.fillStyle = '#7d8a5a';
    const flip = (x, y, a, len, wid) => { ctx.save(); ctx.translate(x, y); ctx.rotate(a); ctx.beginPath(); ctx.ellipse(len / 2, 0, len / 2, wid, 0, 0, TAU); ctx.fill(); ctx.restore(); };
    flip(s * 0.35, -s * 0.35, -1.9 + fl, s * 0.75, s * 0.13);
    flip(s * 0.35, s * 0.35, 1.9 - fl, s * 0.75, s * 0.13);
    flip(-s * 0.45, -s * 0.3, -2.6 - fl * 0.4, s * 0.35, s * 0.1);
    flip(-s * 0.45, s * 0.3, 2.6 + fl * 0.4, s * 0.35, s * 0.1);
    ctx.beginPath(); ctx.ellipse(s * 0.82, 0, s * 0.2, s * 0.15, 0, 0, TAU); ctx.fill();
    const sh = ctx.createRadialGradient(-s * 0.1, -s * 0.1, 2, 0, 0, s * 0.7);
    sh.addColorStop(0, '#8a7a3a'); sh.addColorStop(1, '#4a4a1e');
    ctx.fillStyle = sh; ctx.beginPath(); ctx.ellipse(0, 0, s * 0.65, s * 0.45, 0, 0, TAU); ctx.fill();
    ctx.strokeStyle = 'rgba(230,210,140,.45)'; ctx.lineWidth = 1.2;
    for (let i = -1; i <= 1; i++) { ctx.beginPath(); ctx.ellipse(i * s * 0.28, 0, s * 0.16, s * 0.2, 0, 0, TAU); ctx.stroke(); }
    ctx.fillStyle = '#111'; ctx.beginPath(); ctx.arc(s * 0.92, -s * 0.05, 1.6, 0, TAU); ctx.fill();
    ctx.restore();
  }
  function drawRay(r) {
    // a manta ray seen from above, gliding with slow wing beats
    const s = Math.max(50, Math.min(110, W * 0.06)), fl = Math.sin(r.p) * 0.18;
    ctx.save(); ctx.translate(r.x, r.y); ctx.scale(r.dir, 1); ctx.globalAlpha = 0.55;
    const tip = s * (1 + fl), tx = -s * (0.05 + fl * 0.4);
    const gr = ctx.createRadialGradient(0, 0, 2, 0, 0, s);
    gr.addColorStop(0, '#2a5f86'); gr.addColorStop(1, '#173d5c');
    ctx.fillStyle = gr;
    ctx.beginPath(); ctx.moveTo(s * 0.45, 0);
    ctx.quadraticCurveTo(s * 0.35, -s * 0.55, tx, -tip);
    ctx.quadraticCurveTo(-s * 0.22, -s * 0.42, -s * 0.45, -s * 0.07);
    ctx.lineTo(-s * 0.45, s * 0.07);
    ctx.quadraticCurveTo(-s * 0.22, s * 0.42, tx, tip);
    ctx.quadraticCurveTo(s * 0.35, s * 0.55, s * 0.45, 0);
    ctx.fill();
    ctx.beginPath(); ctx.ellipse(s * 0.5, -s * 0.11, s * 0.1, s * 0.04, 0.3, 0, TAU); ctx.ellipse(s * 0.5, s * 0.11, s * 0.1, s * 0.04, -0.3, 0, TAU); ctx.fill();
    ctx.fillStyle = 'rgba(220,235,245,.35)';
    ctx.beginPath(); ctx.ellipse(s * 0.12, -s * 0.22, s * 0.16, s * 0.05, -0.6, 0, TAU); ctx.ellipse(s * 0.12, s * 0.22, s * 0.16, s * 0.05, 0.6, 0, TAU); ctx.fill();
    ctx.strokeStyle = '#173d5c'; ctx.lineWidth = 2;
    ctx.beginPath(); ctx.moveTo(-s * 0.45, 0); ctx.quadraticCurveTo(-s * 0.8, Math.sin(r.p * 0.7) * 6, -s * 1.15, Math.sin(r.p * 0.7 + 1) * 4); ctx.stroke();
    ctx.restore();
  }
  function drawSub(x, y, dir, t) {
    const L = Math.max(130, Math.min(240, W * 0.125)), h = L * 0.22;
    ctx.save(); ctx.translate(x, y); ctx.scale(dir, 1);
    ctx.globalCompositeOperation = 'lighter'; // searchlight
    const cone = ctx.createRadialGradient(L * 0.5, 0, 2, L * 0.5, 0, L * 1.6);
    cone.addColorStop(0, 'rgba(255,240,190,.3)'); cone.addColorStop(1, 'rgba(255,240,190,0)');
    ctx.fillStyle = cone; ctx.beginPath(); ctx.moveTo(L * 0.5, -h * 0.1); ctx.lineTo(L * 2.1, -h * 2.2); ctx.lineTo(L * 2.1, h * 2.6); ctx.closePath(); ctx.fill();
    ctx.globalCompositeOperation = 'source-over';
    const hg = ctx.createLinearGradient(0, -h, 0, h);
    hg.addColorStop(0, '#6e8599'); hg.addColorStop(0.45, '#3c5468'); hg.addColorStop(1, '#18242f');
    ctx.fillStyle = hg;
    ctx.beginPath(); ctx.ellipse(0, 0, L * 0.5, h * 0.5, 0, 0, TAU); ctx.fill();
    ctx.beginPath(); ctx.moveTo(-L * 0.06, -h * 0.42); ctx.lineTo(-L * 0.02, -h * 1.05); ctx.lineTo(L * 0.14, -h * 1.05); ctx.lineTo(L * 0.18, -h * 0.42); ctx.closePath(); ctx.fill();
    ctx.strokeStyle = '#4a6176'; ctx.lineWidth = Math.max(1.5, L * 0.012);
    ctx.beginPath(); ctx.moveTo(L * 0.08, -h * 1.05); ctx.lineTo(L * 0.08, -h * 1.45); ctx.lineTo(L * 0.13, -h * 1.45); ctx.stroke();
    ctx.strokeStyle = 'rgba(190,50,50,.85)'; ctx.lineWidth = Math.max(1.5, h * 0.09); // red waterline stripe
    ctx.beginPath(); ctx.ellipse(0, 0, L * 0.49, h * 0.42, 0, Math.PI * 0.12, Math.PI * 0.88); ctx.stroke();
    ctx.fillStyle = '#22313f';
    ctx.beginPath(); ctx.moveTo(-L * 0.36, 0); ctx.lineTo(-L * 0.5, -h * 0.75); ctx.lineTo(-L * 0.44, 0); ctx.lineTo(-L * 0.5, h * 0.75); ctx.closePath(); ctx.fill();
    const sp = Math.abs(Math.sin(t * 0.02));
    ctx.fillStyle = '#c9a54a';
    ctx.beginPath(); ctx.ellipse(-L * 0.53, 0, L * 0.012, h * 0.45 * (0.3 + 0.7 * sp), 0, 0, TAU); ctx.fill();
    for (let i = 0; i < 3; i++) {
      const px = -L * 0.34 + i * L * 0.1;
      ctx.fillStyle = 'rgba(255,214,120,.95)'; ctx.beginPath(); ctx.arc(px, -h * 0.02, h * 0.1, 0, TAU); ctx.fill();
      ctx.strokeStyle = '#1b2733'; ctx.lineWidth = 1.2; ctx.stroke();
    }
    ctx.strokeStyle = 'rgba(200,230,255,.25)'; ctx.lineWidth = 1.5;
    ctx.beginPath(); ctx.ellipse(0, 0, L * 0.47, h * 0.42, 0, Math.PI * 1.15, Math.PI * 1.85); ctx.stroke();
    ctx.restore();
    // the name — drawn without the mirror, so it reads left to right in both directions
    const fs = Math.max(10, h * 0.42);
    ctx.save();
    ctx.font = `800 ${fs}px Segoe UI, system-ui, sans-serif`;
    ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    const tx = x + dir * L * 0.13, ty = y - h * 0.02;
    ctx.lineWidth = Math.max(2, fs * 0.16); ctx.strokeStyle = 'rgba(10,20,30,.85)'; ctx.lineJoin = 'round';
    ctx.strokeText('CSL.BY', tx, ty);
    ctx.fillStyle = '#f4f7fa'; ctx.fillText('CSL.BY', tx, ty);
    ctx.restore();
    return L;
  }

  // ---- divers ----------------------------------------------------------------
  const SUITS = [
    { suit: '#1c2230', acc: '#ffcf33', tank: '#e8c22e', fin: '#ffcf33' },
    { suit: '#2c2026', acc: '#ff5a4f', tank: '#c3c9d1', fin: '#262a33' },
    { suit: '#16262c', acc: '#2ee8a5', tank: '#d9534a', fin: '#2ee8a5' },
    { suit: '#1f1e2c', acc: '#4da3ff', tank: '#eef1f4', fin: '#4da3ff' },
  ];
  const STYLES = ['brawler', 'wrestler', 'trickster'];
  const SWIM = { fs: 2.75, fe: 0.35, ns: 2.85, ne: 0.3, amp: 0.45, kf: 7 };
  function newDiver(i, enter) {
    const k = SUITS[i % SUITS.length], side = Math.random() < 0.5 ? -1 : 1, u = clamp(H * 0.075, 40, 72) * rnd(0.92, 1.08);
    const d = Object.assign({
      i, u, z: 1, tz: 1, x: enter ? (side < 0 ? -u * 2 : W + u * 2) : rnd(W * 0.06, W * 0.94), y: rnd(H * 0.25, H * 0.66),
      vx: 0, vy: 0, kx: 0, ky: 0, dir: side < 0 ? 1 : -1, rot: 0, rotT: 0, spin: 0, spinV: 0, ph: rnd(0, TAU),
      st: 'swim', act: 'wander', at: 0, dur: 0, tx: 0, ty: 0, calm: rnd(5, 12), breath: rnd(1, 4), mask: 1, maskT: 0,
      lamp: 0, lampOn: false, hurt: 0, stam: 100, style: pickOf(STYLES), speed: rnd(32, 50), gone: 0, hand: [60, 10],
      pose: Object.assign({}, SWIM), want: Object.assign({}, SWIM),
    }, k);
    d.dark = shade(k.suit, 0.7); d.finDark = shade(k.fin, 0.6);
    if (enter) { d.act = 'wander'; target(d, rnd(W * 0.15, W * 0.85), rnd(H * 0.25, H * 0.62)); d.dur = 15; }
    else { d.act = 'wander'; const p = freeSpot(d); target(d, p[0], p[1]); d.dur = rnd(4, 9); }
    return d;
  }
  function target(d, x, y) { d.tx = x; d.ty = y; }
  const maxY = (d, x) => floorY(x) - d.u * 0.45;
  function outsideRadar(x, y, pad) { return Math.hypot(x - cx, y - cy) > R * 1.1 + (pad || 0); }
  function freeSpot(d) {
    let x = 0, y = 0;
    for (let i = 0; i < 8; i++) {
      x = rnd(d.u, W - d.u); y = rnd(H * 0.18, maxY(d, x) - d.u * 0.3);
      if (outsideRadar(x, y, d.u)) break;
    }
    return [x, y];
  }
  function visible(x, y) {
    if (cam && expP > 0.5) { const sx = (x - cam.fx) * cam.Z + W / 2, sy = (y - cam.fy) * cam.Z + H / 2; return sx > 40 && sx < W - 40 && sy > 60 && sy < H - 60; }
    return x > 40 && x < W - 40 && y > 40 && outsideRadar(x, y, 30);
  }
  const free = d => d.st === 'swim' && d.z > 0.9 && !['victory', 'flee', 'sulk', 'ship', 'leaveship', 'referee'].includes(d.act);
  function nextAct(d) {
    const others = divers.filter(o => o !== d && free(o));
    const shipBusy = divers.some(o => o !== d && (o.act === 'ship' || o.st === 'inship' || o.act === 'leaveship'));
    d.act = weighted([['wander', 3], ['inspect', 1.4], ['rest', 0.6], ['photo', 0.9],
      ['ship', ship && !shipBusy ? 0.9 : 0], ['follow', 0.7],
      ['hunt', others.length && d.calm <= 0 ? (d.style === 'brawler' ? 3 : 1.6) : 0]]);
    d.at = 0; d.tz = 1; d.lampOn = false; d.hold = 0;
    switch (d.act) {
      case 'wander': { const p = freeSpot(d); target(d, p[0], p[1]); d.dur = rnd(5, 12); break; }
      case 'inspect': { let x = rnd(W * 0.04, W * 0.96); for (let i = 0; i < 6 && !outsideRadar(x, floorY(x) - d.u, 0); i++) x = rnd(W * 0.04, W * 0.96); target(d, x, floorY(x) - d.u * rnd(0.75, 1.05)); d.dur = rnd(4, 9); break; }
      case 'rest': target(d, d.x + rnd(-30, 30), Math.min(maxY(d, d.x), d.y + rnd(10, 30))); d.dur = rnd(3, 6); break;
      case 'photo': d.dur = rnd(3.5, 6); d.subject = pickOf(fish.filter(f => !f.home && f.z > 0.7).concat([turtle])); d.shots = [rnd(1, 1.6), rnd(2, 2.6), rnd(2.9, 3.4)]; break;
      case 'ship': { const p = shipWorld(-0.155, -0.075); target(d, p[0], p[1]); d.tz = 0.45; d.dur = 30; break; }
      case 'follow': d.dur = rnd(6, 12); d.off = [rnd(60, 110), rnd(-40, 10)]; break;
      case 'hunt': d.prey = others.reduce((a, b) => Math.hypot(b.x - d.x, b.y - d.y) < Math.hypot(a.x - d.x, a.y - d.y) ? b : a); d.dur = rnd(8, 14); break;
    }
  }
  function steer(d, tx, ty, sp, dt) {
    const dx = tx - d.x, dy = ty - d.y, dist = Math.hypot(dx, dy) || 1;
    const v = sp * Math.min(1, dist / (d.u * 1.2));
    d.vx += (dx / dist * v - d.vx) * Math.min(1, dt * 1.6);
    d.vy += (dy / dist * v - d.vy) * Math.min(1, dt * 1.6);
    return dist;
  }
  function dWorld(d, lx, ly) {
    const s = d.u * d.z / 100, a = d.rot + d.spin, c = Math.cos(a), n = Math.sin(a), x = lx * s, y = ly * s;
    return [d.x + d.dir * (x * c - y * n), d.y + (x * n + y * c)];
  }
  function burst(x, y, n, k) {
    k = k || 1;
    for (let i = 0; i < n; i++) bubbles.push({ x: x + rnd(-4, 4) * k, y: y + rnd(-4, 4) * k, r: rnd(1, 3.2) * k, v: rnd(25, 60), p: rnd(0, 6) });
  }
  function puff(x, y, n, spr, spread, up, k) {
    k = k || 1;
    for (let i = 0; i < n; i++) silt.push({ x: x + rnd(-spread, spread) * 0.3, y: y + rnd(-6, 6) * k, vx: rnd(-spread, spread), vy: rnd(-up, up * 0.2), r: rnd(8, 18) * k, g: rnd(10, 26) * k, a: rnd(0.35, 0.6) * (spr === softInk ? 0.7 : 1), t: 0, life: rnd(2.5, 4.5), spr });
  }
  function scare(x, y, r) {
    for (const f of fish) if (!f.home && Math.abs(f.x - x) < r && Math.abs(f.y - y) < r) { f.dir = f.x < x ? -1 : 1; f.flee = rnd(1.2, 2.2); }
  }
  function pose(d, p) { Object.assign(d.want, p); }
  function updDiver(d, dt, now) {
    if (d.st === 'gone') {
      if ((d.gone -= dt) <= 0) { const n = newDiver(d.i, true); for (const k in n) d[k] = n[k]; }
      return;
    }
    d.at += dt;
    if (d.st === 'swim') {
      if (d.calm > 0) d.calm -= dt;
      const sp = d.speed * d.z;
      pose(d, SWIM); pose(d, { amp: 0.3 + 0.5 * Math.min(1, Math.hypot(d.vx, d.vy) / 50), kf: 5 + Math.hypot(d.vx, d.vy) * 0.09 });
      d.rotT = clamp(Math.atan2(d.vy, Math.abs(d.vx) + 10), -0.6, 0.6);
      switch (d.act) {
        case 'wander':
          if (steer(d, d.tx, d.ty, sp, dt) < d.u * 0.4 || d.at > d.dur) nextAct(d);
          break;
        case 'inspect':
          if (steer(d, d.tx, d.ty, sp * 0.8, dt) < d.u * 0.5) {
            d.hold += dt; d.lampOn = true; d.rotT = 0.45;
            pose(d, { ns: 0.7, ne: -0.6, fs: 2.5, fe: 0.3, amp: 0.15, kf: 3 });
          }
          if (d.hold > d.dur || d.at > d.dur + 15) nextAct(d);
          break;
        case 'rest':
          steer(d, d.tx, d.ty, sp * 0.3, dt); d.rotT = 0.05;
          pose(d, { ns: 1.6, ne: 0.25, fs: 1.8, fe: 0.3, amp: 0.08, kf: 2 });
          if (d.at > d.dur) nextAct(d);
          break;
        case 'photo': {
          const sj = d.subject;
          if (!sj || d.at > d.dur) { nextAct(d); break; }
          d.vx *= Math.exp(-2 * dt); d.vy *= Math.exp(-2 * dt);
          d.dir = sj.x >= d.x ? 1 : -1; d.rotT = clamp(Math.atan2(sj.y - d.y, Math.abs(sj.x - d.x) + 1), -0.5, 0.5);
          pose(d, { ns: 0.12, ne: -0.25, fs: 0.22, fe: -0.35, amp: 0.12, kf: 3 });
          while (d.shots.length && d.at > d.shots[0]) {
            d.shots.shift();
            const p = dWorld(d, d.hand[0] + 6, d.hand[1]);
            fx.push({ k: 'flash', x: p[0], y: p[1], t: 0 });
          }
          return integrate(d, dt, now, true);
        }
        case 'ship': {
          const dist = steer(d, d.tx, d.ty, d.speed * 1.1, dt);
          if (dist < d.u * 0.35 && d.z < 0.6) { d.st = 'inship'; d.at = 0; d.dur = rnd(6, 12); d.lampOn = true; const p = shipWorld(rnd(-0.23, -0.09), rnd(-0.1, -0.055)); target(d, p[0], p[1]); }
          else if (d.at > d.dur) nextAct(d);
          break;
        }
        case 'leaveship':
          steer(d, d.tx, d.ty, d.speed, dt);
          if (d.z > 0.92) nextAct(d);
          break;
        case 'follow': {
          if (d.at > d.dur) { nextAct(d); break; }
          const tx = clamp(turtle.x - turtle.dir * d.off[0], d.u, W - d.u), ty = clamp(turtle.y + d.off[1], H * 0.12, maxY(d, turtle.x));
          steer(d, tx, ty, sp * 1.1, dt);
          break;
        }
        case 'hunt': {
          const p = d.prey;
          if (!p || !free(p) || d.at > d.dur) { nextAct(d); break; }
          // the prey notices the hunter and turns to face him
          if (steer(d, p.x, p.y, sp * 1.2, dt) < d.u * 3 && p.act !== 'face' && free(p)) { p.act = 'face'; p.at = 0; p.dur = rnd(2, 4); p.foe = d; }
          break;
        }
        case 'face': {
          const o = d.foe;
          d.vx *= Math.exp(-2.5 * dt); d.vy *= Math.exp(-2.5 * dt);
          if (o) d.dir = o.x >= d.x ? 1 : -1;
          d.rotT = -0.4; pose(d, { ns: 0.25, ne: -1.9, fs: 0.1, fe: -1.8, amp: 0.4, kf: 6 });
          if (d.at > d.dur || !o || o.st !== 'swim') nextAct(d);
          return integrate(d, dt, now);
        }
        case 'victory': {
          d.vx *= Math.exp(-3 * dt); d.vy *= Math.exp(-3 * dt);
          const t = d.at;
          if (d.cel === 'fist') { d.rotT = -1.05; pose(d, { ns: -1.45 + Math.sin(t * 10) * 0.3, ne: -0.25, fs: -1.3 + Math.sin(t * 10 + 1) * 0.3, fe: -0.3, amp: 0.3, kf: 6 }); }
          else if (d.cel === 'flex') { d.rotT = -0.9; pose(d, { ns: -0.85, ne: -1.9, fs: -0.7, fe: -1.95, amp: 0.25, kf: 5 }); }
          else if (d.cel === 'dance') { d.rotT = -0.6 + Math.sin(t * 6) * 0.35; d.vy = Math.sin(t * 6) * 25; pose(d, { ns: -1 + Math.sin(t * 8) * 0.9, ne: -0.6, fs: -1 - Math.sin(t * 8) * 0.9, fe: -0.6, amp: 0.4, kf: 8 }); }
          else if (d.cel === 'ok') { d.rotT = -0.4; pose(d, { ns: 0.05, ne: -1.0, fs: 2.6, fe: 0.4, amp: 0.2, kf: 4 }); }
          else if (d.at < 0.1) d.spinV = TAU * 1.6; // 'spin': a somersault
          if (d.at > d.dur) nextAct(d);
          break;
        }
        case 'flee':
          steer(d, d.tx, d.ty, d.speed * 1.9, dt);
          if (Math.random() < dt * 4) { const p = dWorld(d, 50, 4); burst(p[0], p[1], 3); }
          if (d.x < -d.u * 2 || d.x > W + d.u * 2 || d.y < -d.u * 2) { d.st = 'gone'; d.gone = rnd(6, 14); }
          break;
        case 'sulk':
          if (steer(d, d.tx, d.ty, sp * 0.6, dt) < d.u * 0.3) { d.hold += dt; d.rotT = -0.15; pose(d, { ns: 0.95, ne: -2.3, fs: 1.15, fe: -2.3, amp: 0.05, kf: 2 }); }
          if (d.hold > d.dur || d.at > d.dur + 12) nextAct(d);
          break;
        case 'apart':
          if (steer(d, d.tx, d.ty, sp, dt) < d.u * 0.4 || d.at > d.dur) nextAct(d);
          break;
        case 'referee':
          d.vx *= Math.exp(-3 * dt); d.vy *= Math.exp(-3 * dt); d.rotT = -0.5;
          pose(d, { ns: -0.05, ne: -1.45, fs: 0.1, fe: -1.4, amp: 0.3, kf: 4 }); // «стоп!» — both palms forward
          if (d.at > 1.8) nextAct(d);
          break;
      }
    } else if (d.st === 'inship') {
      if (steer(d, d.tx, d.ty, 12, dt) < 6) { const p = shipWorld(rnd(-0.23, -0.09), rnd(-0.1, -0.055)); target(d, p[0], p[1]); }
      d.rotT = clamp(Math.atan2(d.vy, Math.abs(d.vx) + 6), -0.4, 0.4) + 0.15;
      pose(d, { ns: 0.6, ne: -0.5, fs: 2.6, fe: 0.3, amp: 0.15, kf: 3 });
      if (d.at > d.dur) { d.st = 'swim'; d.act = 'leaveship'; d.at = 0; d.at = 0; d.tz = 1; d.lampOn = false; const p = shipWorld(-0.15, -0.32); target(d, p[0], Math.min(p[1], maxY(d, p[0]))); }
    } else if (d.st === 'ref') {
      const f = fight;
      if (!f) { d.st = 'swim'; nextAct(d); }
      else steer(d, f.x, f.y - d.u * 0.75, d.speed * 1.5, dt);
    }
    if (d.st !== 'fight') {
      if (Math.abs(d.vx) > 6 && d.act !== 'referee' && d.act !== 'victory') d.dir = d.vx > 0 ? 1 : -1;
    }
    integrate(d, dt, now, false);
  }
  function integrate(d, dt, now) {
    if (d.st !== 'fight') { d.x += d.vx * dt; d.y += d.vy * dt; }
    d.x += d.kx * dt; d.y += d.ky * dt;
    const kd = Math.exp(-2.6 * dt); d.kx *= kd; d.ky *= kd;
    if (Math.abs(d.spinV) > 0.7) { d.spin += d.spinV * dt; d.spinV *= Math.exp(-1.5 * dt); } // a blow turns him over…
    else { d.spinV = 0; const t = Math.round(d.spin / TAU) * TAU; d.spin += (t - d.spin) * Math.min(1, dt * 4); if (Math.abs(t - d.spin) < 0.01) d.spin = 0; } // …then he rights himself
    if (!d.rotLock) d.rot = wrapA(d.rot + wrapA(d.rotT - d.rot) * Math.min(1, dt * 3));
    for (const k in d.want) d.pose[k] += (d.want[k] - d.pose[k]) * Math.min(1, dt * 9);
    d.ph += dt * d.pose.kf;
    d.hurt = Math.max(0, d.hurt - dt);
    if (d.maskT > 0 && (d.maskT -= dt) <= 0) { d.mask = 1; const p = dWorld(d, 48, -4); burst(p[0], p[1], 6, 0.8); } // mask back on and cleared
    d.lamp += ((d.lampOn ? 1 : 0) - d.lamp) * Math.min(1, dt * 3);
    d.z += (d.tz - d.z) * Math.min(1, dt * 0.8);
    if (d.st !== 'inship' && d.z > 0.8 && d.act !== 'flee') d.y = Math.min(d.y, maxY(d, d.x));
    d.y = Math.max(d.y, -d.u * 3);
    if ((d.breath -= dt) <= 0) { // exhale
      const p = dWorld(d, 52, 4);
      burst(p[0], p[1], Math.round(rnd(5, 10) * d.z), 0.9 * d.z);
      d.breath = d.st === 'fight' ? rnd(0.7, 1.4) : rnd(2.8, 4.6);
    }
  }

  // ---- the fight engine ---------------------------------------------------
  // A fight is a chain of moves chosen at random. The attacker is picked
  // in proportion to the strength left, the move by weights that depend on
  // the attacker's style (brawler / wrestler / trickster) and the place
  // (sand in the face only near the bottom), the same move rarely twice in a
  // row; durations, angles, power and damage are random as well.
  const MOVE_DUR = { circle: [1.1, 2.3], lunge: [0.8, 1.3], kick: [1.0, 1.5], grapple: [2.0, 3.6], mask: [1.2, 1.8], hose: [1.3, 2.1], shove: [1.4, 2.4], chase: [1.4, 2.6], tumble: [0.9, 1.4], silt: [1.2, 1.8], taunt: [1.0, 1.6] };
  function startFight(a, b) {
    fight = { a, b, x: (a.x + b.x) / 2, y: (a.y + b.y) / 2, t: 0, len: rnd(7, 14), mv: null, prev: '', n: 0, ref: null, forced: null };
    for (const d of [a, b]) { d.st = 'fight'; d.act = 'fight'; d.stam = rnd(55, 100); d.lampOn = false; d.vx = d.vy = 0; d.breath = rnd(0.2, 0.8); }
    scare(fight.x, fight.y, 260);
    nextMove();
  }
  function centre(f) {
    // keep the fight where it can be seen: outside the radar screen and on the screen
    const ua = (f.a.u + f.b.u) / 2;
    f.x = (f.a.x + f.b.x) / 2; f.y = (f.a.y + f.b.y) / 2;
    if (!(cam && expP > 0.5)) {
      const dx = f.x - cx, dy = f.y - cy, d = Math.hypot(dx, dy) || 1, min = R * 1.1 + ua * 1.9;
      if (d < min) { f.x = cx + dx / d * min; f.y = cy + dy / d * min; }
    }
    f.x = clamp(f.x, ua * 1.2, W - ua * 1.2);
    f.y = clamp(f.y, H * 0.14, Math.min(maxY(f.a, f.x), maxY(f.b, f.x)) - ua * 0.2);
  }
  function nextMove() {
    const f = fight, a = f.a, b = f.b;
    if (f.mv) f.prev = f.mv.k;
    f.n++;
    centre(f);
    let k, atk, def;
    if (f.forced) { k = f.forced.k; atk = f.forced.atk; def = f.forced.def; f.forced = null; }
    else {
      atk = Math.random() < a.stam / (a.stam + b.stam) ? a : b; def = atk === a ? b : a;
      const st = atk.style, low = f.y > floorY(f.x) - atk.u * 1.7;
      const W8 = [
        ['circle', f.n === 1 ? 5 : 1.1], ['lunge', st === 'brawler' ? 3.2 : 1.8], ['kick', st === 'brawler' ? 2.2 : 1.3],
        ['grapple', st === 'wrestler' ? 3 : 1.3], ['mask', st === 'trickster' ? 2.2 : 0.8], ['hose', st === 'wrestler' ? 1.8 : 0.7],
        ['shove', 1.1], ['chase', 0.9], ['tumble', st === 'trickster' ? 1.4 : 0.5], ['silt', low ? (st === 'trickster' ? 2.6 : 1.2) : 0], ['taunt', 0.6]];
      do { k = weighted(W8); } while (k === f.prev && Math.random() < 0.8);
    }
    const D = MOVE_DUR[k];
    f.mv = { k, t: 0, dur: rnd(D[0], D[1]), atk, def, sg: Math.random() < 0.5 ? -1 : 1, ang: Math.atan2(def.y - atk.y, def.x - atk.x),
      hit: false, r: rnd(0.55, 0.85), w: rnd(1.4, 2.6), la: rnd(2, 10), lb: rnd(2, 10), init: false };
    // a third diver may come to separate them
    if (!f.ref && f.n > 2 && Math.random() < 0.1) {
      const r = divers.find(d => d !== a && d !== b && free(d));
      if (r) { f.ref = r; r.st = 'ref'; r.act = 'ref'; }
    }
  }
  function guard(d, now) {
    if (d.hurt > 0 && d.mask < 1) pose(d, { ns: -0.75, ne: -2.3, fs: -0.6, fe: -2.4, amp: 0.95, kf: 15 }); // hands to the face
    else if (d.hurt > 0) pose(d, { ns: Math.sin(now * 0.012 + d.i) * 1.4 - 0.6, ne: Math.sin(now * 0.009 + d.i) * 0.9 - 0.7, fs: Math.cos(now * 0.011 + d.i) * 1.3 - 0.5, fe: -0.8, amp: 0.95, kf: 15 });
    else pose(d, { ns: 0.25, ne: -1.9, fs: 0.1, fe: -1.8, amp: 0.45, kf: 7 });
  }
  function hit(m, A, B, ux, uy, pow) {
    m.hit = true;
    B.kx += ux * rnd(130, 230) * pow; B.ky += uy * rnd(90, 190) * pow + rnd(-40, 40);
    B.spinV += sgn(Math.random() - 0.5) * rnd(1, 4) * pow;
    B.hurt = Math.max(B.hurt, 0.55 * pow);
    B.stam -= rnd(8, 17) * pow * (A.style === 'brawler' ? 1.15 : 1);
    const p = dWorld(B, 50, 5); burst(p[0], p[1], 10 + Math.round(8 * pow), 1.25);
    fx.push({ k: 'hit', x: B.x - ux * B.u * 0.3, y: B.y - uy * B.u * 0.3, t: 0 });
    scare(B.x, B.y, 160);
  }
  function updFight(dt, now) {
    const f = fight, m = f.mv, A = m.atk, B = m.def, ua = (A.u + B.u) / 2;
    f.t += dt; m.t += dt;
    const q = Math.min(1, m.t / m.dur);
    guard(A, now); guard(B, now);
    A.dir = B.x >= A.x ? 1 : -1; B.dir = A.x >= B.x ? 1 : -1;
    const tilt = d => { const o = d === A ? B : A; d.rotT = -0.45 + clamp(Math.atan2(o.y - d.y, Math.abs(o.x - d.x) + 1), -0.6, 0.6) * 0.6; };
    tilt(A); tilt(B);
    A.rotLock = B.rotLock = false;
    let ta = null, tb = null, k = 6;
    const dx = B.x - A.x, dy = B.y - A.y, dd = Math.hypot(dx, dy) || 1, ux = dx / dd, uy = dy / dd;
    switch (m.k) {
      case 'circle': { // squaring up, circling each other
        m.ang += m.sg * m.w * dt;
        const ox = Math.cos(m.ang) * ua * m.r, oy = Math.sin(m.ang) * ua * m.r * 0.55;
        ta = [f.x - ox, f.y - oy]; tb = [f.x + ox, f.y + oy]; k = 4;
        break;
      }
      case 'lunge': { // wind up, charge, punch
        if (q < 0.35) { ta = [f.x - ux * ua * 0.85, f.y - uy * ua * 0.85]; pose(A, { ns: Math.PI - 0.5, ne: -1.9 }); }
        else { ta = [B.x - ux * ua * 0.55, B.y - uy * ua * 0.55]; k = 14; pose(A, { ns: 0.02, ne: 0, amp: 0.9, kf: 14 }); }
        if (q > 0.5 && !m.hit) hit(m, A, B, ux, uy, 1);
        tb = m.hit ? null : [f.x + ux * ua * 0.4, f.y + uy * ua * 0.4];
        break;
      }
      case 'kick': { // turns away and lashes out with the fins
        A.dir = -A.dir;
        ta = [B.x - ux * ua * 1.2, B.y - uy * ua * 1.2]; k = 5;
        pose(A, { ns: 2.6, ne: 0.3, fs: 2.4, fe: 0.4, amp: q < 0.3 ? 0.4 : 1.05, kf: 16 });
        if (q > 0.5 && !m.hit) {
          hit(m, A, B, ux, uy, 1.2); B.spinV = sgn(Math.random() - 0.5) * rnd(5, 9);
          if (f.y > floorY(f.x) - ua * 1.6) puff(B.x, floorY(B.x) - 6, 8, softSand, 50, 30);
        }
        tb = m.hit ? null : [B.x, B.y];
        break;
      }
      case 'grapple': { // locked together and rolling over
        if (!m.init) { m.init = true; m.phi = Math.atan2(dy, dx); m.om = m.sg * rnd(2.2, 4.8); }
        m.phi += m.om * dt * Math.min(1, m.t / 0.4);
        f.x += Math.sin(f.t * 1.7) * 14 * dt; f.y += Math.cos(f.t * 1.3) * 10 * dt;
        const r = ua * 0.2, c = Math.cos(m.phi), s = Math.sin(m.phi);
        ta = [f.x - c * r, f.y - s * r]; tb = [f.x + c * r, f.y + s * r]; k = 10;
        A.dir = 1; B.dir = -1; A.rot = wrapA(m.phi); B.rot = wrapA(-m.phi); A.rotLock = B.rotLock = true;
        pose(A, { ns: 0.35, ne: -0.5, fs: 0.2, fe: -0.4, amp: 0.9, kf: 13 }); pose(B, { ns: 0.3, ne: -0.6, fs: 0.15, fe: -0.45, amp: 0.9, kf: 13 });
        if (Math.random() < dt * 14) { const d = Math.random() < 0.5 ? A : B, p = dWorld(d, 50, 4); burst(p[0], p[1], 2); }
        if (f.y > floorY(f.x) - ua * 1.4 && Math.random() < dt * 5) puff(f.x, floorY(f.x) - 4, 1, softSand, 40, 20);
        A.stam -= m.la * dt; B.stam -= m.lb * dt;
        if (q >= 1) { A.kx -= c * 150; A.ky -= s * 150; B.kx += c * 150; B.ky += s * 150; }
        break;
      }
      case 'mask': { // reaches out and pulls the mask off
        const hx = B.x + B.dir * B.u * 0.42, hy = B.y - B.u * 0.05;
        ta = [hx - A.dir * A.u * 0.62, hy + A.u * 0.02]; k = q < 0.45 ? 6 : 3;
        pose(A, { ns: -0.15, ne: -0.15, amp: 0.6, kf: 10 });
        if (q > 0.45 && !m.hit) {
          m.hit = true; B.mask = 0; B.maskT = rnd(1.4, 2.2); B.hurt = B.maskT; B.stam -= rnd(12, 22);
          const p = dWorld(B, 50, 0); burst(p[0], p[1], 26, 1.4); fx.push({ k: 'hit', x: hx, y: hy, t: 0 });
        }
        tb = [B.x, B.y];
        break;
      }
      case 'hose': { // grabs the regulator hose: a free-flow of bubbles, dragged along
        if (!m.init) { m.init = true; m.dx = sgn(Math.random() - 0.5); }
        ta = [B.x - B.dir * B.u * 0.1, B.y - B.u * 0.48]; k = q < 0.3 ? 6 : 9;
        if (q > 0.3) {
          m.hit = true;
          tb = [B.x + m.dx * 45 * dt * 6, B.y]; k = 9;
          pose(A, { ns: -1.25, ne: -0.8, amp: 0.8, kf: 12 });
          B.hurt = Math.max(B.hurt, 0.3); B.stam -= rnd(5, 11) * dt;
          if (Math.random() < dt * 30) { const p = dWorld(B, 50, 4); burst(p[0], p[1], 2, 1.2); }
        } else tb = [B.x, B.y];
        break;
      }
      case 'shove': { // palms to palms, pushing
        if (!m.init) { m.init = true; m.c = Math.cos(m.ang); m.s = Math.sin(m.ang) * 0.4; m.loser = Math.random() < 0.5 ? A : B; }
        const d0 = ua * (0.5 + Math.sin(m.t * m.w * 3) * 0.12);
        ta = [f.x - m.c * d0, f.y - m.s * d0]; tb = [f.x + m.c * d0, f.y + m.s * d0]; k = 8;
        pose(A, { ns: 0.05, ne: -0.6, fs: -0.1, fe: -0.5, amp: 0.8, kf: 12 }); pose(B, { ns: 0.05, ne: -0.6, fs: -0.1, fe: -0.5, amp: 0.8, kf: 12 });
        if (q > 0.85 && !m.hit) {
          m.hit = true; const L = m.loser, sx = L === A ? -1 : 1;
          L.kx += sx * m.c * 210; L.ky += sx * m.s * 120; L.stam -= rnd(5, 12); L.spinV += rnd(-2, 2); L.hurt = 0.4;
        }
        if (m.hit) { if (m.loser === A) ta = null; else tb = null; }
        break;
      }
      case 'chase': { // one breaks away, the other chases
        if (!m.init) {
          m.init = true; m.sx = f.x; m.sy = f.y;
          let a0 = Math.atan2(uy, ux) + rnd(-0.8, 0.8), ex = 0, ey = 0;
          for (let i = 0; i < 6; i++) {
            ex = clamp(f.x + Math.cos(a0) * ua * 2.4, ua, W - ua); ey = clamp(f.y + Math.sin(a0) * ua * 1.2, H * 0.14, maxY(B, ex) - ua * 0.2);
            if (visible(ex, ey)) break;
            a0 += rnd(1, 2.5);
          }
          m.ex = ex; m.ey = ey;
        }
        const p = ease(q), pa = ease(Math.max(0, q - 0.2) / 0.8);
        tb = [lerp(m.sx, m.ex, p) + ux * ua * 0.4, lerp(m.sy, m.ey, p) + uy * ua * 0.4];
        ta = [lerp(m.sx, m.ex, pa) - ux * ua * 0.4, lerp(m.sy, m.ey, pa) - uy * ua * 0.4]; k = 7;
        B.dir = m.ex >= m.sx ? 1 : -1;
        pose(B, { ns: 2.85, ne: 0.3, fs: 2.75, fe: 0.35, amp: 0.95, kf: 14 });
        pose(A, { ns: 0.1, ne: -0.2, amp: 0.95, kf: 14 });
        if (q >= 1) { f.x = m.ex; f.y = m.ey; }
        break;
      }
      case 'tumble': { // both roll over — a moment of comedy
        if (!m.init) { m.init = true; m.ra = A.rot; m.rb = B.rot; const p = dWorld(A, 50, 4); burst(p[0], p[1], 8); }
        const e = ease(Math.min(1, q * 1.1));
        A.rot = wrapA(m.ra + m.sg * e * TAU); B.rot = wrapA(m.rb - m.sg * e * TAU); A.rotLock = B.rotLock = true;
        ta = [f.x - ux * ua * 0.6, f.y - uy * ua * 0.6]; tb = [f.x + ux * ua * 0.6, f.y + uy * ua * 0.6]; k = 3;
        pose(A, { ns: -1.2, ne: -0.4, fs: -1.0, fe: -0.5 }); pose(B, { ns: -1.2, ne: -0.4, fs: -1.0, fe: -0.5 });
        break;
      }
      case 'silt': { // fins sweep sand into the other's face
        A.dir = B.x > A.x ? -1 : 1; A.rotT = 0.55;
        const gx = B.x - sgn(B.x - A.x) * ua * 1.1;
        ta = [gx, Math.min(maxY(A, gx), B.y + ua * 0.2)]; k = 5;
        pose(A, { ns: 2.6, ne: 0.3, fs: 2.4, fe: 0.4, amp: 1.05, kf: 16 });
        if (q > 0.35 && q < 0.75 && Math.random() < dt * 30) { const p = dWorld(A, -95, 0); silt.push({ x: p[0], y: p[1], vx: sgn(B.x - A.x) * rnd(40, 90), vy: rnd(-30, 5), r: rnd(8, 16), g: rnd(14, 28), a: rnd(0.4, 0.6), t: 0, life: rnd(2.5, 4), spr: softSand }); }
        if (q > 0.55 && !m.hit) { m.hit = true; B.hurt = 1.4; B.stam -= rnd(5, 10); B.kx += sgn(B.x - A.x) * 50; }
        tb = [B.x, B.y];
        break;
      }
      case 'taunt': { // beckons: «come on!» — and the other charges
        A.rotT = -0.75;
        pose(A, { ns: -0.35 + Math.sin(m.t * 11) * 0.5, ne: -1.4, fs: 1.2, fe: -2.2, amp: 0.3, kf: 5 });
        ta = [A.x, A.y]; tb = [B.x, B.y]; k = 2;
        if (q >= 1) f.forced = { k: 'lunge', atk: B, def: A };
        break;
      }
    }
    if (ta) { A.x += (ta[0] - A.x) * Math.min(1, dt * k); A.y += (ta[1] - A.y) * Math.min(1, dt * k); }
    if (tb) { B.x += (tb[0] - B.x) * Math.min(1, dt * k); B.y += (tb[1] - B.y) * Math.min(1, dt * k); }
    integrate(A, dt, now); integrate(B, dt, now);
    if (f.ref && Math.hypot(f.ref.x - f.x, f.ref.y - (f.y - f.ref.u * 0.75)) < f.ref.u * 0.6) return endFight(true);
    if (q >= 1) {
      A.rotLock = B.rotLock = false;
      if (A.stam <= 0 || B.stam <= 0 || f.t > f.len) endFight(false);
      else nextMove();
    }
  }
  function endFight(separated) {
    const f = fight, a = f.a, b = f.b;
    fight = null;
    let win = null, lose = null;
    if (!separated && (Math.abs(a.stam - b.stam) > 6 || Math.random() < 0.6)) { win = a.stam > b.stam ? a : b; lose = win === a ? b : a; }
    for (const d of [a, b]) { d.st = 'swim'; d.hurt = 0; d.rotLock = false; d.calm = rnd(10, 26); d.at = 0; d.hold = 0; d.vx = d.vy = 0; d.lampOn = false; if (d.mask < 1) { d.mask = 1; d.maskT = 0; } }
    if (win) {
      win.act = 'victory'; win.cel = pickOf(['spin', 'fist', 'flex', 'dance', 'ok']); win.dur = rnd(2.2, 3.4);
      if (Math.random() < 0.65) { lose.act = 'flee'; target(lose, lose.x < W / 2 ? -lose.u * 3 : W + lose.u * 3, H * rnd(0.06, 0.3)); }
      else { lose.act = 'sulk'; const x = clamp(lose.x + rnd(-90, 90), 30, W - 30); target(lose, x, maxY(lose, x) + lose.u * 0.05); lose.dur = rnd(5, 9); }
    } else {
      for (const d of [a, b]) {
        const o = d === a ? b : a, sx = sgn(d.x - o.x);
        d.act = 'apart'; d.dur = rnd(4, 7);
        const x = clamp(d.x + sx * rnd(150, 300), 30, W - 30);
        target(d, x, clamp(d.y + rnd(-60, 60), H * 0.18, maxY(d, x)));
      }
    }
    if (f.ref && f.ref.st === 'ref') {
      const r = f.ref;
      r.st = 'swim'; r.at = 0;
      if (separated) { r.act = 'referee'; r.dir = a.x > r.x ? 1 : -1; } else nextAct(r);
    }
  }

  // ---- drawing a diver -----------------------------------------------------
  // local frame: facing +x, belly down (+y), 100 units ≈ the size u
  function seg(x1, y1, x2, y2) { ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke(); }
  function arm(x, y, a1, a2, col) {
    const x1 = x + Math.cos(a1) * 19, y1 = y + Math.sin(a1) * 19, a = a1 + a2, x2 = x1 + Math.cos(a) * 17, y2 = y1 + Math.sin(a) * 17;
    ctx.strokeStyle = col; ctx.lineCap = 'round';
    ctx.lineWidth = 7.5; seg(x, y, x1, y1); ctx.lineWidth = 6.5; seg(x1, y1, x2, y2);
    ctx.fillStyle = '#14171c'; ctx.beginPath(); ctx.arc(x2, y2, 4.4, 0, TAU); ctx.fill();
    return [x2, y2];
  }
  function leg(x, y, P, k, col, fin) {
    const a1 = Math.PI + 0.1 + k * P.amp * 0.45, a2 = 0.15 + Math.max(0, -k) * P.amp * 0.5;
    const x1 = x + Math.cos(a1) * 24, y1 = y + Math.sin(a1) * 24, a = a1 + a2, x2 = x1 + Math.cos(a) * 22, y2 = y1 + Math.sin(a) * 22;
    ctx.strokeStyle = col; ctx.lineCap = 'round';
    ctx.lineWidth = 9; seg(x, y, x1, y1); ctx.lineWidth = 7.5; seg(x1, y1, x2, y2);
    const fa = a - k * P.amp * 0.6, nx = -Math.sin(fa), ny = Math.cos(fa), ex = x2 + Math.cos(fa) * 30, ey = y2 + Math.sin(fa) * 30;
    ctx.fillStyle = fin;
    ctx.beginPath(); ctx.moveTo(x2 + nx * 3.5, y2 + ny * 3.5); ctx.lineTo(ex + nx * 8, ey + ny * 8); ctx.lineTo(ex - nx * 8, ey - ny * 8); ctx.lineTo(x2 - nx * 3.5, y2 - ny * 3.5); ctx.closePath(); ctx.fill();
  }
  function drawDiver(d, now) {
    const P = d.pose, s = d.u * d.z / 100;
    ctx.save();
    ctx.translate(d.x, d.y); ctx.scale(d.dir, 1); ctx.rotate(d.rot + d.spin); ctx.scale(s, s);
    if (d.z < 0.8) ctx.globalAlpha = 0.85;
    const k1 = Math.sin(d.ph), k2 = Math.sin(d.ph + Math.PI);
    // far side: leg and arm behind the body
    leg(-24, 2, P, k2, d.dark, d.finDark);
    arm(24, -1, P.fs, P.fe, d.dark);
    // the tank on the back and the hoses
    ctx.fillStyle = d.tank; rrect(ctx, -20, -22, 42, 12, 6); ctx.fill();
    ctx.fillStyle = 'rgba(255,255,255,.3)'; ctx.fillRect(-15, -20, 32, 2.5);
    ctx.fillStyle = 'rgba(0,0,0,.25)'; ctx.fillRect(-8, -22, 3, 12);
    ctx.fillStyle = '#a2a8b0'; ctx.fillRect(22, -19, 5, 6);
    ctx.strokeStyle = '#111'; ctx.lineWidth = 2.2; ctx.lineCap = 'round';
    ctx.beginPath(); ctx.moveTo(26, -16); ctx.bezierCurveTo(37, -25, 54, -12, 51, 3); ctx.stroke();
    ctx.strokeStyle = d.acc; ctx.lineWidth = 1.6;
    ctx.beginPath(); ctx.moveTo(24, -13); ctx.quadraticCurveTo(22, 6, 12, 15); ctx.stroke();
    ctx.fillStyle = '#d8dde2'; ctx.beginPath(); ctx.arc(12, 15, 3, 0, TAU); ctx.fill();
    // torso
    const tg = ctx.createLinearGradient(0, -11, 0, 11);
    tg.addColorStop(0, shade(d.suit.length === 7 ? d.suit : '#202020', 1.35)); tg.addColorStop(1, d.suit);
    ctx.fillStyle = tg; ctx.beginPath(); ctx.ellipse(2, 0, 31, 11, 0, 0, TAU); ctx.fill();
    ctx.strokeStyle = d.acc; ctx.lineWidth = 2.2;
    ctx.beginPath(); ctx.moveTo(-24, 3); ctx.quadraticCurveTo(0, 6.5, 27, 2); ctx.stroke();
    ctx.fillStyle = '#0d0f12'; ctx.fillRect(-14, -10.5, 5, 21);
    ctx.fillStyle = '#b8bec6'; ctx.fillRect(-14, 2, 5, 4);
    // head: hood, mask, regulator, lamp
    ctx.fillStyle = d.suit; ctx.beginPath(); ctx.arc(43, -3, 9.5, 0, TAU); ctx.fill();
    if (d.mask > 0.5) {
      ctx.fillStyle = 'rgba(150,215,245,.92)'; rrect(ctx, 45, -10.5, 8.5, 9, 2.2); ctx.fill();
      ctx.strokeStyle = '#0e0e10'; ctx.lineWidth = 1.7; ctx.stroke();
      ctx.strokeStyle = 'rgba(255,255,255,.7)'; ctx.lineWidth = 1; seg(47, -9, 49.5, -6.5);
    } else {
      ctx.fillStyle = '#d9a98c'; ctx.beginPath(); ctx.arc(48.5, -5.5, 4.3, 0, TAU); ctx.fill();
      ctx.strokeStyle = '#3a2418'; ctx.lineWidth = 1.1; seg(47, -7, 50.5, -6.2);
      ctx.save(); ctx.translate(60, -20 - Math.sin(now * 0.004) * 3); ctx.rotate(0.6 + Math.sin(now * 0.003) * 0.4);
      ctx.fillStyle = 'rgba(150,215,245,.85)'; rrect(ctx, -4, -4.5, 8.5, 9, 2.2); ctx.fill(); ctx.strokeStyle = '#0e0e10'; ctx.lineWidth = 1.5; ctx.stroke();
      ctx.restore();
    }
    ctx.strokeStyle = '#0e0e10'; ctx.lineWidth = 1.6; ctx.beginPath(); ctx.arc(43, -3, 9.6, -2.6, -0.55); ctx.stroke();
    ctx.fillStyle = '#20242a'; ctx.beginPath(); ctx.arc(51, 3, 3.7, 0, TAU); ctx.fill();
    ctx.fillStyle = d.acc; ctx.beginPath(); ctx.arc(52.5, 3, 1.3, 0, TAU); ctx.fill();
    ctx.fillStyle = d.lamp > 0.1 ? '#fff6d8' : '#c9ced6'; ctx.fillRect(40, -14.5, 6, 3.2);
    // near side: leg and arm in front
    leg(-26, 1, P, k1, d.suit, d.fin);
    d.hand = arm(26, 0, P.ns, P.ne, d.suit);
    if (d.act === 'photo' && d.st === 'swim') { // an underwater camera in the hands
      ctx.fillStyle = '#202328'; rrect(ctx, d.hand[0] - 4, d.hand[1] - 7, 14, 11, 2); ctx.fill();
      ctx.fillStyle = '#5a6a7a'; ctx.beginPath(); ctx.arc(d.hand[0] + 10, d.hand[1] - 1.5, 3.2, 0, TAU); ctx.fill();
    }
    if (d.lamp > 0.03) { // the head lamp
      ctx.globalCompositeOperation = 'lighter';
      const lg = ctx.createLinearGradient(46, 0, 300, 0);
      lg.addColorStop(0, `rgba(255,244,205,${0.32 * d.lamp})`); lg.addColorStop(1, 'rgba(255,244,205,0)');
      ctx.fillStyle = lg; ctx.beginPath(); ctx.moveTo(46, -13); ctx.lineTo(300, -85); ctx.lineTo(300, 60); ctx.closePath(); ctx.fill();
    }
    ctx.restore();
  }

  // ---- the frame ---------------------------------------------------------------
  function update(dt, now) {
    for (const d of divers) if (d.st !== 'fight') updDiver(d, dt, now);
    if (fight) updFight(dt, now);
    else if (expP < 0.05 || expP > 0.95) {
      for (let i = 0; i < divers.length && !fight; i++) for (let j = i + 1; j < divers.length && !fight; j++) {
        const a = divers[i], b = divers[j];
        if (!free(a) || !free(b) || a.calm > 0 || b.calm > 0) continue;
        // anywhere on the reef: the fight then moves out from under the radar screen by itself (centre);
        // while the wreck is explored only in view of the camera
        if (Math.hypot(a.x - b.x, a.y - b.y) < (a.u + b.u) * 0.75 && (expP < 0.05 || visible((a.x + b.x) / 2, (a.y + b.y) / 2))) startFight(a, b);
      }
    }
    // fish
    for (let i = 0; i < fish.length; i++) {
      const f = fish[i];
      f.p += dt * (6 + f.v * 0.08);
      if (f.home) {
        f.q += dt * 0.7;
        const tx = f.home.x + Math.cos(f.q) * f.home.r * 0.9, ty = f.home.y - f.home.r * 1.1 + Math.sin(f.q * 1.3) * f.home.r * 0.35;
        f.dir = tx > f.x ? 1 : -1; f.x += (tx - f.x) * dt * 1.5; f.y += (ty - f.y) * dt * 1.5;
        continue;
      }
      if (f.flee > 0) { f.flee -= dt; f.p += dt * 8; }
      f.x += f.dir * f.v * (f.flee > 0 ? 3 : 1) * dt; f.y += Math.sin(f.p * 0.15) * dt * 5;
      if (f.x < -90 || f.x > W + 90) fish[i] = newFish(false);
    }
    // schools: each fish keeps its place in the shoal and shies away from divers
    for (let i = 0; i < schools.length; i++) {
      const sc = schools[i];
      sc.x += sc.dir * sc.v * dt; sc.p += dt * 9; sc.y += Math.sin(now * 0.0007 + i) * dt * 6;
      if (sc.x < -260 || sc.x > W + 260) { schools[i] = newSchool(false, sc.far); continue; }
      for (const m of sc.m) {
        let tx = sc.x + m.dx + Math.sin(sc.p * 0.2 + m.p) * 4, ty = sc.y + m.dy + Math.cos(sc.p * 0.15 + m.p) * 3;
        if (!sc.far) for (const d of divers) {
          if (d.st === 'gone' || d.z < 0.8) continue;
          const ex = tx - d.x, ey = ty - d.y, q = ex * ex + ey * ey, rr = (d.u * 1.7) ** 2;
          if (q < rr) { const l = Math.sqrt(q) + 1, s = (1 - q / rr) * d.u * 1.7 / l; tx += ex * s; ty += ey * s; }
        }
        if (m.x === null) { m.x = tx; m.y = ty; }
        const mvx = (tx - m.x) * Math.min(1, dt * 3);
        m.x += mvx; m.y += (ty - m.y) * Math.min(1, dt * 3);
        m.d = mvx * sc.dir < -0.8 ? -sc.dir : sc.dir;
      }
    }
    turtle.x += turtle.dir * dt * 16; turtle.p += dt * 1.8; turtle.y += Math.sin(turtle.p * 0.3) * dt * 4;
    if (turtle.x < -120 || turtle.x > W + 120) { turtle.dir = -turtle.dir; turtle.y = H * rnd(0.2, 0.45); }
    ray.x += ray.dir * dt * 22; ray.p += dt * 1.4;
    if (ray.x < -200 || ray.x > W + 200) { ray.dir = -ray.dir; ray.y = H * rnd(0.08, 0.22); }
    // ship life
    if (ship && ship.chest.open > 0.5 && Math.random() < dt * 3) { const p = shipWorld(-0.15 + rnd(-0.018, 0.018), -0.06); fx.push({ k: 'spark', x: p[0], y: p[1], t: 0, s: 0.4 }); }
    if (exp && expP > 0.95 && now - hintAt > 3500) {
      hintAt = now;
      const left = SPOTS.filter(s => !found[s.id]);
      if (left.length) { const s = pickOf(left), p = shipWorld(s.x, s.y); fx.push({ k: 'spark', x: p[0], y: p[1], t: 0, s: 0.5 }); }
    }
  }
  // the water, the surface and the light rays change slowly: they are painted
  // at half resolution about 11 times a second and stretched over the screen
  let waterC = null, waterPat = null, waterAt = -1e9, waterE = -1;
  function water(now, e) {
    if (!waterC) { waterC = canvas(W, H, 0.5); waterPat = null; waterAt = -1e9; }
    if (now - waterAt > 90 || Math.abs(e - waterE) > 0.03) { waterAt = now; waterE = e; paintWater(waterC.getContext('2d'), now, e); }
    ctx.drawImage(waterC, 0, 0, W, H);
  }
  function paintWater(g, now, e) {
    g.setTransform(0.5 * waterC.width / (W * 0.5), 0, 0, 0.5 * waterC.height / (H * 0.5), 0, 0);
    g.globalCompositeOperation = 'source-over'; g.globalAlpha = 1;
    const wg = g.createLinearGradient(0, 0, 0, H);
    wg.addColorStop(0, '#22a9cc'); wg.addColorStop(0.22, '#0f76a5'); wg.addColorStop(0.55, '#08497a'); wg.addColorStop(1, '#03213d');
    g.fillStyle = wg; g.fillRect(0, 0, W, H);
    g.save(); g.globalCompositeOperation = 'lighter';
    if (e < 0.98) { // the surface seen from below: a rippling bright band
      if (!waterPat) waterPat = g.createPattern(caus[0], 'repeat');
      g.globalAlpha = (1 - e) * 0.3;
      const bh = H * 0.07;
      g.save(); g.beginPath(); g.rect(0, 0, W, bh); g.clip();
      const ox = (now * 0.02) % 352;
      g.translate(ox, 0); g.scale(2.2, 0.35); g.fillStyle = waterPat; g.fillRect(-ox / 2.2 - 200, 0, W / 2.2 + 400, bh / 0.35);
      g.restore();
      const sg = g.createLinearGradient(0, 0, 0, bh * 1.6);
      sg.addColorStop(0, 'rgba(210,250,255,.22)'); sg.addColorStop(1, 'rgba(210,250,255,0)');
      g.fillStyle = sg; g.fillRect(0, 0, W, bh * 1.6);
      g.globalAlpha = 1;
    }
    // light rays fanning out from the sun above, softly flickering
    const sx = W * 0.38, sy = -H * 0.9;
    for (let i = 0; i < 8; i++) {
      const bx = W * (0.02 + i * 0.135) + Math.sin(now * 0.00012 + i * 1.7) * W * 0.03;
      const w = W * (0.018 + 0.02 * ((i * 7) % 3)) * (1 + 0.25 * Math.sin(now * 0.0004 + i));
      const fl = 0.75 + 0.25 * Math.sin(now * 0.0011 + i * 2.3) * Math.sin(now * 0.0007 + i);
      const ang = Math.atan2(bx - sx, -sy), len = H * 1.05, dx = Math.sin(ang) * len, dy = Math.cos(ang) * len;
      for (const [wk, a] of [[2.2, 0.05], [1, 0.11]]) {
        const rg = g.createLinearGradient(0, 0, 0, len * 0.9);
        rg.addColorStop(0, `rgba(175,240,255,${a * fl})`); rg.addColorStop(1, 'rgba(175,240,255,0)');
        g.fillStyle = rg;
        g.beginPath(); g.moveTo(bx - w * 0.3 * wk, 0); g.lineTo(bx + w * 0.3 * wk, 0);
        g.lineTo(bx + dx + w * 1.6 * wk, dy); g.lineTo(bx + dx - w * 0.9 * wk, dy); g.closePath(); g.fill();
      }
    }
    g.restore();
  }
  // caustics on the sand of the dune and of the near reef, at half resolution,
  // repainted about 14 times a second
  let causC = null, causAt = -1e9;
  function caustics(now) {
    const top = mid.top;
    if (!causC) { causC = canvas(W, H - top, 0.5); causPat = []; causAt = -1e9; }
    if (now - causAt > 70) {
      causAt = now;
      const g = causC.getContext('2d');
      if (!causPat.length) causPat = caus.map(t => g.createPattern(t, 'repeat'));
      g.setTransform(causC.width / W, 0, 0, causC.height / (H - top), 0, -top * causC.height / (H - top));
      g.globalCompositeOperation = 'source-over'; g.globalAlpha = 1; g.clearRect(0, top, W, H - top);
      paintCaustics(g, midPath, top, now, 0.1, 0.45);
      g.save(); g.globalCompositeOperation = 'destination-out'; g.fill(nearPath); g.restore();
      paintCaustics(g, nearPath, near.top, now, 0.17, 0.55);
    }
    ctx.save(); ctx.globalCompositeOperation = 'lighter';
    ctx.drawImage(causC, 0, top, W, H - top);
    ctx.restore();
  }
  function paintCaustics(g, path, top, now, a, sy) {
    g.save(); g.clip(path); g.globalAlpha = a;
    for (let i = 0; i < 2; i++) {
      const sc = i ? 1.9 : 1.5, ox = (now * (i ? -0.011 : 0.008)) % (160 * sc), oy = (now * (i ? 0.004 : -0.005)) % (160 * sc * sy);
      g.save(); g.translate(ox, top + oy); g.scale(sc, sc * sy);
      g.globalCompositeOperation = 'lighter'; g.fillStyle = causPat[i];
      g.fillRect(-ox / sc - 200, -oy / (sc * sy) - 200, W / sc + 400, (H - top) / (sc * sy) + 400);
      g.restore();
    }
    g.restore();
  }
  function drawSchool(sc) {
    for (const m of sc.m) if (m.x !== null) drawFish({ kind: 'school', x: m.x, y: m.y, s: sc.s, dir: m.d, p: sc.p + m.p, z: sc.far ? 0.45 : 0.7, col: sc.col });
  }
  function jellies(dt) {
    for (const j of jelly) {
      j.p += dt * 1.6; j.y -= dt * j.v * (0.4 + 0.6 * Math.max(0, Math.sin(j.p))); j.x += Math.sin(j.p * 0.3) * dt * 4;
      if (j.y < -60) { j.y = H + 40; j.x = rnd(0, W); }
      const pulse = 1 + 0.12 * Math.sin(j.p), s = j.s;
      ctx.save(); ctx.globalCompositeOperation = 'lighter';
      const jg = ctx.createRadialGradient(j.x, j.y - s * 0.3, 1, j.x, j.y, s * 1.2);
      jg.addColorStop(0, 'rgba(255,220,250,.4)'); jg.addColorStop(1, 'rgba(200,160,255,.06)');
      ctx.fillStyle = jg;
      ctx.beginPath(); ctx.ellipse(j.x, j.y, s * pulse, s * 0.7 / pulse, 0, Math.PI, 0); ctx.closePath(); ctx.fill();
      ctx.strokeStyle = 'rgba(255,190,230,.3)'; ctx.lineWidth = 1.2;
      for (let k = 0; k < 4; k++) { ctx.beginPath(); ctx.arc(j.x + (k - 1.5) * s * 0.3, j.y - s * 0.25, s * 0.12, 0, TAU); ctx.stroke(); }
      for (let k = -2; k <= 2; k++) {
        ctx.beginPath(); ctx.moveTo(j.x + k * s * 0.3, j.y);
        for (let q = 1; q <= 7; q++) ctx.lineTo(j.x + k * s * 0.3 + Math.sin(j.p + q * 0.8 + k) * 3, j.y + q * s * 0.32);
        ctx.stroke();
      }
      ctx.restore();
    }
  }
  function kelps(now) {
    for (const k of kelp) {
      const by = floorY(k.x) + 4, sway = Math.sin(now * 0.0009 + k.p) * k.h * 0.16;
      ctx.strokeStyle = k.c; ctx.lineWidth = k.w; ctx.lineCap = 'round';
      ctx.beginPath(); ctx.moveTo(k.x, by);
      ctx.bezierCurveTo(k.x + sway * 0.3, by - k.h * 0.35, k.x - sway * 0.5, by - k.h * 0.7, k.x + sway, by - k.h);
      ctx.stroke();
      if (k.tall) {
        ctx.fillStyle = k.c;
        for (let q = 0.3; q < 1; q += 0.17) {
          const lx = k.x + sway * q * q, ly = by - k.h * q, side = (q * 10) % 2 > 1 ? 1 : -1;
          ctx.beginPath(); ctx.ellipse(lx + side * 6, ly, 7, 2.6, side * 0.5 + sway * 0.01, 0, TAU); ctx.fill();
        }
      }
    }
  }
  function anemones(now) {
    for (const a of anem) {
      ctx.lineCap = 'round';
      for (let i = 0; i < 26; i++) {
        const ang = -Math.PI + (i + 0.5) / 26 * Math.PI, sw = Math.sin(now * 0.002 + a.p + i * 0.4) * 0.25;
        const len = a.r * (0.8 + 0.3 * Math.sin(i * 1.7));
        const x1 = a.x + Math.cos(ang) * a.r * 0.5, y1 = a.y + Math.sin(ang) * a.r * 0.25;
        const x2 = x1 + Math.cos(ang + sw) * len, y2 = y1 + Math.sin(ang + sw) * len - len * 0.4;
        ctx.strokeStyle = a.c[0]; ctx.lineWidth = 3;
        ctx.beginPath(); ctx.moveTo(x1, y1); ctx.quadraticCurveTo((x1 + x2) / 2 + sw * 8, (y1 + y2) / 2, x2, y2); ctx.stroke();
        ctx.fillStyle = a.c[1]; ctx.beginPath(); ctx.arc(x2, y2, 2, 0, TAU); ctx.fill();
      }
    }
  }
  function effects(dt) {
    for (const p of silt) {
      p.t += dt; p.x += p.vx * dt; p.y += p.vy * dt; p.vx *= Math.exp(-1.2 * dt); p.vy = p.vy * Math.exp(-1.2 * dt) + 4 * dt; p.r += p.g * dt;
      ctx.globalAlpha = p.a * Math.max(0, 1 - p.t / p.life);
      ctx.drawImage(p.spr, p.x - p.r, p.y - p.r, p.r * 2, p.r * 2);
    }
    ctx.globalAlpha = 1;
    silt = silt.filter(p => p.t < p.life).slice(-220);
    ctx.save(); ctx.globalCompositeOperation = 'lighter';
    for (const e of fx) {
      e.t += dt;
      const z = e.s || 1;
      if (e.k === 'hit') { // impact: a burst of light and a ring
        const q = e.t / 0.35, r = 6 + q * 26;
        ctx.globalAlpha = Math.max(0, 1 - q);
        ctx.drawImage(softDot, e.x - r, e.y - r, r * 2, r * 2);
        ctx.strokeStyle = 'rgba(255,250,220,.9)'; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(e.x, e.y, r * 0.8, 0, TAU); ctx.stroke();
        for (let i = 0; i < 6; i++) { const a = i * TAU / 6 + e.x; seg(e.x + Math.cos(a) * r * 0.5, e.y + Math.sin(a) * r * 0.5, e.x + Math.cos(a) * r * 1.1, e.y + Math.sin(a) * r * 1.1); }
      } else if (e.k === 'flash') { // camera flash
        const q = e.t / 0.3, r = 30 + q * 90;
        ctx.globalAlpha = Math.max(0, 1 - q) * 0.9;
        ctx.drawImage(softDot, e.x - r, e.y - r, r * 2, r * 2);
      } else if (e.k === 'spark') { // a glint on gold, brass or glass
        const q = e.t / 0.9, r = (3 + Math.sin(q * Math.PI) * 6) * z;
        ctx.globalAlpha = Math.sin(q * Math.PI);
        ctx.strokeStyle = 'rgba(255,245,200,1)'; ctx.lineWidth = 1.3 * z;
        seg(e.x - r, e.y, e.x + r, e.y); seg(e.x, e.y - r, e.x, e.y + r);
        ctx.drawImage(softDot, e.x - r, e.y - r, r * 2, r * 2);
      } else if (e.k === 'ring') { // the bell rings
        const q = e.t / 1.4;
        ctx.globalAlpha = Math.max(0, 1 - q) * 0.7; ctx.strokeStyle = 'rgba(255,230,160,1)'; ctx.lineWidth = 1.5 * z;
        for (let i = 0; i < 3; i++) { const r = (6 + (q * 40 + i * 9)) * z; ctx.beginPath(); ctx.arc(e.x, e.y, r, -0.9, 0.9); ctx.stroke(); ctx.beginPath(); ctx.arc(e.x, e.y, r, Math.PI - 0.9, Math.PI + 0.9); ctx.stroke(); }
      }
    }
    ctx.restore();
    fx = fx.filter(e => e.t < (e.k === 'ring' ? 1.4 : e.k === 'spark' ? 0.9 : 0.35));
  }
  function front(now, dt) {
    // in front of the lens: marine snow, dark fronds at the edges, soft bokeh, the vignette
    ctx.fillStyle = '#e6fbff';
    for (const s of snow) {
      s.y += s.v * dt * 0.3; s.x += (Math.sin(now * 0.0004 + s.p) * 6 - 3) * dt; s.p += dt;
      if (s.y > H) { s.y = -2; s.x = rnd(0, W); }
      if (s.x < -2) s.x = W + 2;
      ctx.globalAlpha = s.a; ctx.beginPath(); ctx.arc(s.x, s.y, s.r, 0, TAU); ctx.fill();
    }
    ctx.globalAlpha = 1;
    ctx.lineCap = 'round';
    for (const f of fronds) {
      const sway = Math.sin(now * 0.0006 + f.p) * f.h * 0.12;
      ctx.strokeStyle = 'rgba(2,16,26,.82)'; ctx.lineWidth = f.w;
      ctx.beginPath(); ctx.moveTo(f.x, H + 10);
      ctx.bezierCurveTo(f.x + sway * 0.3, H - f.h * 0.4, f.x - sway * 0.4, H - f.h * 0.75, f.x + sway, H - f.h);
      ctx.stroke();
    }
    ctx.save(); ctx.globalCompositeOperation = 'lighter';
    for (const b of bokeh) {
      b.y -= b.v * dt; b.x += Math.sin(now * 0.0003 + b.p) * dt * 5;
      if (b.y < -40) { b.y = H + 40; b.x = rnd(0, W); }
      ctx.globalAlpha = b.a; ctx.drawImage(softDot, b.x - b.r, b.y - b.r, b.r * 2, b.r * 2);
    }
    ctx.restore();
    ctx.globalAlpha = 1;
    ctx.drawImage(vign, 0, 0, W, H);
  }
  function wrapText(text, w) {
    const out = []; let line = '';
    for (const word of text.split(' ')) {
      const t = line ? line + ' ' + word : word;
      if (ctx.measureText(t).width > w && line) { out.push(line); line = word; } else line = t;
    }
    if (line) out.push(line);
    return out;
  }
  function caption(a) {
    // the exploring panel at the top, between the HUD panels
    const n = SPOTS.filter(s => found[s.id]).length, total = SPOTS.length;
    let lo = 16, hi = W - 16, y = 16;
    for (const r of HUDS) {
      if (r.y1 > 160) continue;
      if (r.x2 < W / 2) lo = Math.max(lo, r.x2); else if (r.x1 > W / 2) hi = Math.min(hi, r.x1); else y = Math.max(y, r.y2 + 6);
    }
    let w = Math.min(600, hi - lo - 12), x = lo + (hi - lo - w) / 2;
    if (w < 300) { w = Math.min(600, W - 40); x = (W - w) / 2; for (const r of HUDS) if (r.y1 < 160) y = Math.max(y, r.y2 + 6); }
    ctx.save(); ctx.globalAlpha = a;
    ctx.font = '13px Segoe UI, system-ui, sans-serif';
    const lines = wrapText(msg ? msg.d : '', w - 28), h = 22 + 20 + lines.length * 18 + 26;
    rrect(ctx, x, y, w, h, 10); ctx.fillStyle = 'rgba(5,17,42,.84)'; ctx.fill();
    ctx.strokeStyle = hexA(ACC, 0.35); ctx.lineWidth = 1; ctx.stroke();
    ctx.textAlign = 'left'; ctx.textBaseline = 'alphabetic';
    ctx.fillStyle = '#e8fff6'; ctx.font = '600 15px Segoe UI, system-ui, sans-serif';
    ctx.fillText((msg && msg.icon || '🚢') + ' ' + (msg ? msg.t : ''), x + 14, y + 26);
    ctx.fillStyle = 'rgba(216,255,241,.86)'; ctx.font = '13px Segoe UI, system-ui, sans-serif';
    lines.forEach((l, i) => ctx.fillText(l, x + 14, y + 48 + i * 18));
    ctx.fillStyle = hexA(ACC, 0.85); ctx.font = '11px Segoe UI, system-ui, sans-serif';
    ctx.fillText(`Находки: ${n} из ${total}${n === total ? ' — корабль исследован полностью 🏆' : ''} · Esc или щелчок по радару — вернуться`, x + 14, y + h - 12);
    ctx.restore();
  }
  function draw(c, now, v) {
    ctx = c; W = v.W; H = v.H; DPR = v.DPR; cx = v.cx; cy = v.cy; R = v.R; HUDS = v.huds || []; if (v.acc) ACC = v.acc;
    if (built !== W + 'x' + H + '@' + DPR + '/' + Math.round(R)) { seed(); exp = false; expP = 0; }
    const dt = Math.min(0.1, last ? (now - last) / 1000 : 0); last = now;
    expP = clamp(expP + (exp ? dt : -dt) / 1.3, 0, 1);
    const e = ease(expP);
    cam = null;
    if (e > 0 && ship) { // the camera dives to the wreck, never looking past the edges of the scene
      const Z = lerp(1, ship.zoom, e), hw = W / (2 * Z), hh = H / (2 * Z);
      cam = { Z, fx: clamp(lerp(W / 2, ship.fx, e), hw, W - hw), fy: clamp(lerp(H / 2, ship.fy, e), hh, H - hh) };
    }
    update(dt, now);
    water(now, e);
    ctx.save();
    if (cam) { ctx.translate(W / 2, H / 2); ctx.scale(cam.Z, cam.Z); ctx.translate(-cam.fx, -cam.fy); }
    // far plane: the distant reef, the manta, jellyfish, a far shoal, small far fish
    ctx.drawImage(far.c, 0, far.top, W, H - far.top);
    drawRay(ray);
    jellies(dt);
    for (const sc of schools) if (sc.far) drawSchool(sc);
    for (const f of fish) if (!f.home && f.z < 0.72) drawFish(f);
    // mid plane: the dune and the wreck, divers who swam over to it
    ctx.drawImage(mid.c, 0, mid.top, W, H - mid.top);
    if (ship) drawShip(now, dt);
    for (const d of divers) if (d.st !== 'gone' && d.st !== 'inship' && d.z < 0.8) drawDiver(d, now);
    // near plane: the reef, its inhabitants, the submarine, the divers
    ctx.drawImage(near.c, 0, near.top, W, H - near.top);
    caustics(now);
    kelps(now); anemones(now);
    drawTurtle(turtle);
    for (const sc of schools) if (!sc.far) drawSchool(sc);
    for (const f of fish) if (f.home || f.z >= 0.72) drawFish(f);
    const L0 = Math.max(130, Math.min(240, W * 0.125));
    subX += subDir * Math.max(26, W / 55) * dt;
    if (subX > W + L0 * 1.5) subDir = -1; else if (subX < -L0 * 1.5) subDir = 1;
    const subY = cy + R * 0.42 + Math.sin(now * 0.0006) * 6;
    drawSub(subX, subY, subDir, now);
    sub = { x: subX, y: subY };
    if (Math.random() < dt * 9) bubbles.push({ x: subX - subDir * L0 * 0.55, y: subY + rnd(-4, 4), r: rnd(1.2, 3.5), v: rnd(18, 40), p: rnd(0, 6) });
    for (const g of rings) {
      g.r += dt * 160; g.a -= dt * 0.35;
      if (g.a > 0) { ctx.strokeStyle = hexA(ACC, g.a * 0.6); ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(g.x, g.y, g.r, 0, TAU); ctx.stroke(); }
    }
    rings = rings.filter(g => g.a > 0);
    for (const d of divers) if (d.st !== 'gone' && d.st !== 'inship' && d.z >= 0.8) drawDiver(d, now);
    effects(dt);
    for (const vt of vents) if (Math.random() < dt * 2.5) bubbles.push({ x: vt.x + rnd(-4, 4), y: floorY(vt.x), r: rnd(1, 3), v: rnd(20, 45), p: rnd(0, 6) });
    ctx.strokeStyle = 'rgba(210,245,255,.6)'; ctx.lineWidth = 1;
    for (const b of bubbles) {
      b.y -= b.v * dt; b.p += dt * 4; b.x += Math.sin(b.p) * dt * 8;
      ctx.beginPath(); ctx.arc(b.x, b.y, b.r, 0, TAU); ctx.stroke();
    }
    bubbles = bubbles.filter(b => b.y > -10).slice(-320);
    ctx.restore();
    front(now, dt);
    if (expP > 0.6) caption((expP - 0.6) / 0.4);
  }

  // ---- interaction -------------------------------------------------------------
  function toWorld(mx, my) { return cam ? [(mx - W / 2) / cam.Z + cam.fx, (my - H / 2) / cam.Z + cam.fy] : [mx, my]; }
  function spotAt(mx, my) {
    if (!ship || expP < 0.95) return null;
    const w = toWorld(mx, my), l = shipLocal(w[0], w[1]);
    let best = null, bd = 1e9;
    for (const s of SPOTS) { const d = (l[0] - s.x) ** 2 + (l[1] - s.y) ** 2; if (d < (s.r * 1.35) ** 2 && d < bd) { bd = d; best = s; } }
    return best;
  }
  // the wreck under the mouse when not exploring (and not under the radar screen)
  function hitShip(mx, my) {
    if (!ship || expP > 0 || !outsideRadar(mx, my, 0)) return false;
    const l = shipLocal(mx, my);
    return l[0] > -0.52 && l[0] < 0.58 && l[1] > -0.3 && l[1] < 0.02;
  }
  function hover(mx, my) { hot = spotAt(mx, my); return hot; }
  function click(mx, my) {
    const s = spotAt(mx, my);
    if (!s) return false;
    const first = !found[s.id];
    found[s.id] = 1;
    msg = { t: s.t, d: s.d, icon: { bell: '🔔', wheel: '☸', chest: '💰', eel: '🐍', octo: '🐙', anchor: '⚓', bottle: '🍾' }[s.id] };
    if (SPOTS.every(p => found[p.id]) && first) msg.d += ' Вы нашли всё, что было на корабле!';
    const p = shipWorld(s.x, s.y), sh = ship;
    switch (s.id) {
      case 'bell': sh.bell.v += 3.2; fx.push({ k: 'ring', x: p[0], y: p[1] + sh.L * 0.012, t: 0, s: 0.4 }); break;
      case 'wheel': sh.wheel.v = 7 * (Math.random() < 0.5 ? -1 : 1); break;
      case 'chest': sh.chest.want = sh.chest.want ? 0 : 1; if (sh.chest.want) for (let i = 0; i < 6; i++) fx.push({ k: 'spark', x: p[0] + rnd(-6, 6), y: p[1] + rnd(-5, 2), t: rnd(-0.4, 0), s: 0.45 }); break;
      case 'eel': sh.eel.lunge = 1.5; burst(p[0], p[1], 6, 0.7); break;
      case 'octo': sh.octo.flash = 1; sh.octo.hide = 3; puff(p[0], p[1], 14, softInk, 16, 10, 0.4); break;
      case 'anchor': puff(p[0], p[1], 10, softSand, 18, 10, 0.4); break;
      case 'bottle': fx.push({ k: 'spark', x: p[0], y: p[1], t: 0, s: 0.45 }); break;
    }
    return true;
  }
  function enter() {
    if (!ship) return;
    exp = true; hintAt = 0;
    if (!msg) msg = { t: 'Затонувший пароход «Надежда»', d: `Пароход затонул в шторм 1912 года и лежит на глубине 30 метров. Щёлкайте по находкам — их здесь ${SPOTS.length}.` };
  }
  function leave() { exp = false; hot = null; }
  // a sonar ring from the submarine on every revolution of the beam
  function ping() { if (sub) rings.push({ x: sub.x, y: sub.y, r: 10, a: 1 }); }
  return {
    draw, ping, hitShip, hover, click, enter, leave,
    exploring: () => exp,
    zoom: () => ease(expP), // 0 — the radar, 1 — the camera at the wreck
  };
})();
