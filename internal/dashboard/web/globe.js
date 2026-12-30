'use strict';
(() => {
  const E = window.__ev;
  if (!E) return;

  const DEG = Math.PI / 180;

  // ISO-2 country centroids [lat, lon]
  const COORDS = {
    US: [39.0, -98.5], CA: [56.1, -106.3], MX: [23.6, -102.5], BR: [-14.2, -51.9],
    AR: [-38.4, -63.6], CL: [-35.7, -71.5], CO: [4.6, -74.1], PE: [-9.2, -75.0],
    VE: [6.4, -66.6], EC: [-1.8, -78.2], UY: [-32.5, -55.8], PA: [8.5, -80.8],
    GB: [54.0, -2.5], IE: [53.1, -7.7], FR: [46.2, 2.2], DE: [51.2, 10.4],
    NL: [52.1, 5.3], BE: [50.5, 4.5], CH: [46.8, 8.2], AT: [47.5, 14.5],
    ES: [40.4, -3.7], PT: [39.4, -8.2], IT: [41.9, 12.6], SE: [60.1, 18.6],
    NO: [60.5, 8.5], FI: [61.9, 25.7], DK: [56.3, 9.5], PL: [51.9, 19.1],
    CZ: [49.8, 15.5], SK: [48.7, 19.7], HU: [47.2, 19.5], RO: [45.9, 25.0],
    BG: [42.7, 25.5], GR: [39.1, 21.8], UA: [48.4, 31.2], BY: [53.7, 27.9],
    LT: [55.2, 23.9], LV: [56.9, 24.6], EE: [58.6, 25.0], MD: [47.4, 28.4],
    RS: [44.0, 21.0], HR: [45.1, 15.2], SI: [46.2, 14.9], LU: [49.8, 6.1],
    IS: [64.9, -19.0], RU: [60.0, 90.0], TR: [39.0, 35.2], IL: [31.0, 34.8],
    AE: [23.4, 53.8], SA: [23.9, 45.1], QA: [25.3, 51.2], IR: [32.4, 53.7],
    IQ: [33.2, 43.7], EG: [26.8, 30.8], ZA: [-30.6, 22.9], NG: [9.1, 8.7],
    KE: [-0.0, 37.9], MA: [31.8, -7.1], DZ: [28.0, 1.7], TN: [33.9, 9.5],
    CN: [35.8, 104.2], HK: [22.3, 114.2], TW: [23.7, 121.0], MO: [22.2, 113.5],
    JP: [36.2, 138.3], KR: [35.9, 127.8], SG: [1.35, 103.8], MY: [4.2, 101.9],
    ID: [-0.8, 113.9], TH: [15.9, 100.9], VN: [14.1, 108.3], PH: [12.9, 121.8],
    IN: [20.6, 79.0], PK: [30.4, 69.3], BD: [23.7, 90.4], LK: [7.9, 80.8],
    NP: [28.4, 84.1], MM: [21.9, 96.0], KH: [12.6, 105.0], KZ: [48.0, 66.9],
    UZ: [41.4, 64.6], MN: [46.9, 103.8], AU: [-25.3, 133.8], NZ: [-40.9, 174.9],
    SC: [-4.6, 55.5], CY: [35.1, 33.4], GE: [42.3, 43.4], AM: [40.1, 45.0],
    AZ: [40.1, 47.6],
  };

  // Simplified world continent outlines ([lat, lon] polygons)
  const LAND = [
    // North America
    [[70,-162],[71,-140],[68,-122],[62,-94],[58,-78],[52,-56],[45,-62],[41,-70],[35,-76],[25,-80],[29,-84],[29,-95],[21,-97],[18,-88],[14,-84],[8,-78],[10,-85],[16,-95],[22,-106],[32,-117],[40,-124],[49,-125],[57,-136],[60,-150],[56,-162],[64,-166]],
    // Greenland
    [[82,-34],[78,-18],[70,-22],[60,-44],[66,-54],[76,-68],[81,-56]],
    // South America
    [[11,-74],[10,-62],[5,-52],[0,-49],[-6,-35],[-15,-39],[-23,-43],[-34,-53],[-42,-64],[-54,-68],[-52,-75],[-38,-73],[-20,-70],[-5,-81],[4,-77]],
    // Europe + Eurasia + Asia
    [[36,-9],[43,-9],[44,-2],[48,-5],[51,2],[54,8],[58,6],[62,5],[70,20],[70,32],[66,42],[69,62],[73,82],[75,105],[72,128],[68,158],[66,178],[60,164],[52,157],[55,136],[44,135],[38,129],[35,127],[40,122],[35,120],[31,122],[22,114],[20,106],[12,109],[8,105],[13,100],[7,100],[2,103],[6,100],[16,97],[22,90],[16,80],[8,77],[21,72],[25,67],[25,56],[16,52],[13,44],[20,40],[30,33],[36,36],[37,27],[41,29],[41,20],[45,14],[40,18],[44,9],[42,3],[37,-2]],
    // UK + Ireland
    [[58,-5],[58,-2],[53,1],[50,-5],[54,-5]],
    // Africa
    [[35,-6],[37,10],[32,15],[31,32],[22,37],[12,44],[11,51],[2,45],[-10,40],[-25,35],[-34,25],[-34,18],[-20,13],[-6,12],[4,9],[5,-4],[10,-15],[20,-17],[30,-10]],
    // Madagascar
    [[-12,49],[-16,50],[-25,47],[-24,44],[-16,45]],
    // Japan
    [[44,144],[41,141],[36,140],[33,130],[35,132],[39,139]],
    // Taiwan
    [[25,121.8],[22,120.8],[23.5,120.1]],
    // Philippines
    [[18,121],[14,122],[8,126],[9,123],[14,120]],
    // Indonesia (Sumatra / Java / Borneo)
    [[5,95],[-5,105],[-8,115],[-7,106],[1,100]],
    [[6,117],[1,118],[-3,115],[-2,110],[3,112]],
    // Australia
    [[-12,131],[-12,136],[-16,145],[-26,153],[-37,150],[-38,140],[-33,134],[-34,115],[-22,114],[-15,124]],
    // New Zealand
    [[-35,173],[-41,175],[-46,168],[-42,171]],
  ];

  // Honeypot home node (East Asia hub so global arcs sweep gracefully across the sphere)
  const HOME = { lat: 31.2, lon: 121.5, name: '蜜罐核心节点' };

  function hashStr(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    // Murmur3 finalizer avalanche so consecutive keys distribute uniformly
    h ^= h >>> 16;
    h = Math.imul(h, 0x85ebca6b);
    h ^= h >>> 13;
    h = Math.imul(h, 0xc2b2ae35);
    h ^= h >>> 16;
    return (h >>> 0) / 4294967295;
  }

  function toVec(lat, lon) {
    const p = lat * DEG, l = lon * DEG;
    const cp = Math.cos(p);
    return [cp * Math.sin(l), Math.sin(p), cp * Math.cos(l)];
  }

  function slerp(a, b, t) {
    let dot = a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
    dot = Math.max(-0.9999, Math.min(0.9999, dot));
    const om = Math.acos(dot);
    if (om < 0.001) return [a[0], a[1], a[2]];
    const s = Math.sin(om);
    const wa = Math.sin((1 - t) * om) / s;
    const wb = Math.sin(t * om) / s;
    return [wa * a[0] + wb * b[0], wa * a[1] + wb * b[1], wa * a[2] + wb * b[2]];
  }

  function countryPos(code, ip) {
    const c = (code && COORDS[code.toUpperCase()]) || null;
    const h1 = hashStr(ip || code || 'x');
    const h2 = hashStr((ip || code || 'x') + ':b');
    if (c) {
      return [
        Math.max(-72, Math.min(76, c[0] + (h1 - 0.5) * 4.6)),
        c[1] + (h2 - 0.5) * 6.0,
      ];
    }
    // Fallback deterministic placement over northern/mid latitudes when GeoIP is private/unknown
    return [12 + h1 * 42, -110 + h2 * 240];
  }

  function classPalette(cls, light) {
    if (cls === 'ai_agent') return { line: light ? 'rgba(220,38,70,.52)' : 'rgba(255,77,109,.56)', head: '#ff4d6d', glow: 'rgba(255,77,109,.52)', core: '#fff0c2', width: 1.65 };
    if (cls === 'likely_ai_agent') return { line: light ? 'rgba(217,119,6,.48)' : 'rgba(245,176,65,.50)', head: '#f5b041', glow: 'rgba(245,176,65,.46)', core: '#fff6d6', width: 1.35 };
    if (cls === 'scanner') return { line: light ? 'rgba(14,116,144,.32)' : 'rgba(56,189,248,.28)', head: '#38bdf8', glow: 'rgba(56,189,248,.38)', core: '#e0f2fe', width: 0.9 };
    return { line: light ? 'rgba(79,70,229,.24)' : 'rgba(130,175,255,.22)', head: '#8eb6ff', glow: 'rgba(130,175,255,.32)', core: '#eef4ff', width: 0.8 };
  }

  // Precompute land unit vectors & dot-matrix sample points
  const LAND_VECS = LAND.map((poly) => poly.map(([la, lo]) => toVec(la, lo)));
  const LAND_DOTS = [];
  for (const poly of LAND) {
    let minLa = 90, maxLa = -90, minLo = 180, maxLo = -180;
    for (const [la, lo] of poly) {
      if (la < minLa) minLa = la; if (la > maxLa) maxLa = la;
      if (lo < minLo) minLo = lo; if (lo > maxLo) maxLo = lo;
    }
    const step = 2.8;
    for (let la = Math.ceil(minLa / step) * step; la <= maxLa; la += step) {
      for (let lo = Math.ceil(minLo / step) * step; lo <= maxLo; lo += step) {
        if (pointInPoly(la, lo, poly)) LAND_DOTS.push(toVec(la, lo));
      }
    }
  }
  function pointInPoly(y, x, poly) {
    let inside = false;
    for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
      const yi = poly[i][0], xi = poly[i][1], yj = poly[j][0], xj = poly[j][1];
      if (((yi > y) !== (yj > y)) && (x < (xj - xi) * (y - yi) / (yj - yi + 1e-9) + xi)) inside = !inside;
    }
    return inside;
  }

  const STARS = Array.from({ length: 95 }, (_, i) => ({
    x: hashStr('sx' + i), y: hashStr('sy' + i),
    r: 0.5 + hashStr('sr' + i) * 1.15,
    a: 0.15 + hashStr('sa' + i) * 0.45,
    tw: 1.5 + hashStr('st' + i) * 3.0,
  }));

  class ThreatGlobe {
    constructor(host, opts) {
      this.host = host;
      this.opts = opts || {};
      this.canvas = document.createElement('canvas');
      this.canvas.className = 'globe-canvas';
      this.tip = document.createElement('div');
      this.tip.className = 'globe-tip hidden';
      host.append(this.canvas, this.tip);
      this.ctx = this.canvas.getContext('2d');

      this.rotLon = 72 * DEG;
      this.rotLat = 24 * DEG;
      this._cl = Math.cos(this.rotLon);
      this._sl = Math.sin(this.rotLon);
      this._ca = Math.cos(this.rotLat);
      this._sa = Math.sin(this.rotLat);
      this.targetLon = null;
      this.targetLat = null;
      this.paused = false;
      this.aiOnly = false;
      this.countryFilter = '';
      this.arcs = [];
      this.screenNodes = [];
      this.hovered = null;
      this.dragging = false;
      this.dragMoved = false;
      this.lastPtr = null;
      this.impacts = [];
      this.raf = 0;
      this.lastTs = 0;
      this.destroyed = false;

      this.homeVec = toVec(HOME.lat, HOME.lon);
      this._bind();
      this._resize();
      this._ro = new ResizeObserver(() => this._resize());
      this._ro.observe(host);
      this.raf = requestAnimationFrame((ts) => this._frame(ts));
    }

    _bind() {
      const c = this.canvas;
      c.addEventListener('pointerdown', (ev) => {
        this.dragging = true;
        this.dragMoved = false;
        this.targetLon = null;
        this.targetLat = null;
        this.lastPtr = [ev.clientX, ev.clientY];
        c.setPointerCapture(ev.pointerId);
        c.classList.add('grabbing');
      });
      c.addEventListener('pointermove', (ev) => {
        const rect = c.getBoundingClientRect();
        const mx = ev.clientX - rect.left, my = ev.clientY - rect.top;
        if (this.dragging && this.lastPtr) {
          const dx = ev.clientX - this.lastPtr[0];
          const dy = ev.clientY - this.lastPtr[1];
          if (Math.abs(dx) + Math.abs(dy) > 2) this.dragMoved = true;
          this.rotLon -= dx * 0.0062;
          this.rotLat = Math.max(-60 * DEG, Math.min(68 * DEG, this.rotLat + dy * 0.0052));
          this.lastPtr = [ev.clientX, ev.clientY];
          this.tip.classList.add('hidden');
          return;
        }
        this._hitTest(mx, my);
      });
      const endDrag = () => {
        this.dragging = false;
        this.lastPtr = null;
        c.classList.remove('grabbing');
      };
      c.addEventListener('pointerup', (ev) => {
        const wasDrag = this.dragMoved;
        endDrag();
        if (!wasDrag && this.hovered && this.hovered.ip && this.opts.onSelectIP) {
          this.opts.onSelectIP(this.hovered.ip);
        }
      });
      c.addEventListener('pointercancel', endDrag);
      c.addEventListener('pointerleave', () => {
        if (!this.dragging) { this.hovered = null; this.tip.classList.add('hidden'); }
      });
      c.addEventListener('dblclick', () => this.resetView());
    }

    _resize() {
      const rect = this.host.getBoundingClientRect();
      this.w = Math.max(300, Math.floor(rect.width));
      this.h = Math.max(320, Math.floor(rect.height));
      const dpr = Math.min(2, window.devicePixelRatio || 1);
      this.dpr = dpr;
      this.canvas.width = Math.floor(this.w * dpr);
      this.canvas.height = Math.floor(this.h * dpr);
      this.canvas.style.width = this.w + 'px';
      this.canvas.style.height = this.h + 'px';
    }

    resetView() {
      this.targetLon = 72 * DEG;
      this.targetLat = 24 * DEG;
    }

    focusCountry(code) {
      this.countryFilter = code || '';
      if (code && COORDS[code.toUpperCase()]) {
        const [la, lo] = COORDS[code.toUpperCase()];
        this.targetLon = lo * DEG;
        this.targetLat = Math.max(-45 * DEG, Math.min(55 * DEG, la * DEG));
      }
    }

    setAIOnly(v) { this.aiOnly = !!v; }
    setPaused(v) { this.paused = !!v; }

    updateData(overview, events) {
      const byIP = new Map();
      const push = (item) => {
        if (!item || !item.ip) return;
        const prev = byIP.get(item.ip);
        if (!prev) { byIP.set(item.ip, item); return; }
        const rank = (cl) => cl === 'ai_agent' ? 3 : cl === 'likely_ai_agent' ? 2 : cl === 'scanner' ? 1 : 0;
        if (rank(item.class) > rank(prev.class)) prev.class = item.class;
        if ((item.heldMs || 0) > (prev.heldMs || 0)) prev.heldMs = item.heldMs;
        if ((item.requests || 0) > (prev.requests || 0)) prev.requests = item.requests;
        if (!prev.countryCode && item.countryCode) prev.countryCode = item.countryCode;
        if (!prev.country && item.country) prev.country = item.country;
        if (!prev.flag && item.flag) prev.flag = item.flag;
        if (!prev.behavior && item.behavior) prev.behavior = item.behavior;
        if (!prev.agentType && item.agentType) prev.agentType = item.agentType;
      };

      for (const r of (overview.held || []).slice(0, 60)) {
        push({
          ip: r.ip, country: r.country || '', countryCode: r.country_code || '', flag: r.flag || '',
          class: r.class || 'unknown', agentType: r.agent_type || '', stage: r.stage || '',
          heldMs: r.held_ms || (r.held_seconds || 0) * 1000, requests: r.requests || 1,
          behavior: r.behavior || '',
        });
      }
      for (const ev of (events || []).slice(0, 30)) {
        push({
          ip: ev.source, country: ev.country || '', countryCode: ev.country_code || '', flag: ev.flag || '',
          class: ev.class || 'unknown', agentType: ev.agent_type || '', stage: ev.stage || '',
          heldMs: ev.held_ms || 0, requests: 1,
          behavior: ev.alert_reason || ev.uri || ev.protocol || '',
        });
      }
      // Ensure every top country has at least one visible arc even when top held IPs concentrate in a few countries
      for (const c of (overview.countries || []).slice(0, 20)) {
        if (!c.code || c.code === '??') continue;
        let has = false;
        for (const v of byIP.values()) if (v.countryCode === c.code) { has = true; break; }
        if (!has) {
          push({
            ip: '', key: 'cc-' + c.code, country: c.name, countryCode: c.code, flag: c.flag,
            class: 'unknown', stage: 'recon', heldMs: 0, requests: c.count, behavior: c.count + ' 个独立攻击源',
          });
        }
      }

      const prevPhase = new Map(this.arcs.map((a) => [a.key, a.phase]));
      const list = [...byIP.values()];
      // Prioritize AI agents & likely AI first, then highest held/requests
      const rank = (cl) => cl === 'ai_agent' ? 3 : cl === 'likely_ai_agent' ? 2 : cl === 'scanner' ? 1 : 0;
      list.sort((a, b) => rank(b.class) - rank(a.class) || (b.heldMs - a.heldMs) || (b.requests - a.requests));

      // Curate up to 18 clean, non-overlapping arcs: always keep AI/疑似 AI, then diversify across countries
      const curated = [];
      const perCountry = new Map();
      const maxArcs = 18;
      for (const item of list) {
        if (curated.length >= maxArcs) break;
        const isAI = item.class === 'ai_agent' || item.class === 'likely_ai_agent';
        const cc = item.countryCode || '??';
        const n = perCountry.get(cc) || 0;
        if (!isAI && n >= 2) continue;
        curated.push(item);
        perCountry.set(cc, n + 1);
      }
      if (curated.length < Math.min(maxArcs, list.length)) {
        const picked = new Set(curated.map((x) => x.key || x.ip));
        for (const item of list) {
          if (curated.length >= maxArcs) break;
          const k = item.key || item.ip;
          if (picked.has(k)) continue;
          curated.push(item);
          picked.add(k);
        }
      }

      const ARC_STEPS = 32;
      this.arcs = curated.map((item, idx) => {
        const key = item.key || item.ip;
        const [lat, lon] = countryPos(item.countryCode, item.ip || key);
        const srcVec = toVec(lat, lon);
        const dot = srcVec[0] * this.homeVec[0] + srcVec[1] * this.homeVec[1] + srcVec[2] * this.homeVec[2];
        const dist = Math.acos(Math.max(-0.9999, Math.min(0.9999, dot)));
        const maxAlt = Math.min(0.22, 0.075 + dist * 0.075);
        // Precompute elevated curve vectors once so _draw() does zero trig per arc point
        const samples = new Array(ARC_STEPS + 1);
        for (let i = 0; i <= ARC_STEPS; i++) {
          const u = i / ARC_STEPS;
          const v = slerp(srcVec, this.homeVec, u);
          const alt = 1 + Math.sin(Math.PI * u) * maxAlt;
          samples[i] = [v[0] * alt, v[1] * alt, v[2] * alt, alt];
        }
        return {
          ...item, key, lat, lon, srcVec, dist, samples,
          phase: prevPhase.has(key) ? prevPhase.get(key) : hashStr('ph' + key + idx),
          speed: item.class === 'ai_agent' ? 0.22 : item.class === 'likely_ai_agent' ? 0.18 : 0.11 + hashStr('sp' + key) * 0.07,
        };
      });
      return this.arcs.length;
    }

    _project(vec, alt) {
      const a = alt || 1;
      const x0 = vec[0] * this._cl - vec[2] * this._sl;
      const y0 = vec[1];
      const z0 = vec[0] * this._sl + vec[2] * this._cl;
      const x = x0;
      const y = y0 * this._ca - z0 * this._sa;
      const z = y0 * this._sa + z0 * this._ca;
      const s = this.R * a;
      return {
        x: this.cx + x * s,
        y: this.cy - y * s,
        z,
        outside: (x * x + y * y) * a * a > 1.0,
      };
    }

    _projectPre(sv) {
      const x0 = sv[0] * this._cl - sv[2] * this._sl;
      const y0 = sv[1];
      const z0 = sv[0] * this._sl + sv[2] * this._cl;
      const x = x0;
      const y = y0 * this._ca - z0 * this._sa;
      const z = y0 * this._sa + z0 * this._ca;
      return {
        x: this.cx + x * this.R,
        y: this.cy - y * this.R,
        z,
        outside: x * x + y * y > 1.0,
      };
    }

    _hitTest(mx, my) {
      let best = null, bestD = 18;
      for (const n of this.screenNodes) {
        const d = Math.hypot(n.x - mx, n.y - my);
        if (d < bestD) { bestD = d; best = n; }
      }
      this.hovered = best;
      if (!best) {
        this.tip.classList.add('hidden');
        this.canvas.style.cursor = this.dragging ? 'grabbing' : 'grab';
        return;
      }
      this.canvas.style.cursor = best.ip ? 'pointer' : 'grab';
      const tr = E.t || ((zh) => zh);
      const clsName = E.CLASS[best.class] ? E.classLabel(best.class, best.agentType) : tr('未分类', 'Unknown');
      this.tip.textContent = '';
      const addRow = (k, v, cls) => {
        const d = document.createElement('div');
        d.className = 'gt-r';
        const s1 = document.createElement('span'); s1.textContent = k;
        const s2 = document.createElement('b'); s2.textContent = v; if (cls) s2.className = cls;
        d.append(s1, s2);
        this.tip.append(d);
      };
      const head = document.createElement('div');
      head.className = 'gt-h';
      head.textContent = (best.flag ? best.flag + ' ' : '') + (best.ip || best.country || tr('未知来源', 'Unknown Source'));
      this.tip.append(head);
      if (best.country) addRow(tr('地区', 'Country'), best.country);
      addRow(tr('研判', 'Verdict'), clsName, best.class);
      if (best.requests) addRow(tr('请求/命中', 'Hits'), E.fmtN(best.requests));
      if (best.heldMs) addRow(tr('累计迟滞', 'Held'), E.fmtHeld(best.heldMs));
      if (best.behavior) addRow(tr('主要行为', 'Behavior'), best.behavior.slice(0, 34));
      this.tip.classList.remove('hidden');
      const left = Math.min(this.w - 230, Math.max(10, best.x + 14));
      const top = Math.min(this.h - 135, Math.max(10, best.y - 16));
      this.tip.style.left = left + 'px';
      this.tip.style.top = top + 'px';
    }

    _frame(ts) {
      if (this.destroyed) return;
      const dt = this.lastTs ? Math.min(0.05, (ts - this.lastTs) / 1000) : 0.016;
      this.lastTs = ts;

      if (this.targetLon !== null && !this.dragging) {
        let dl = this.targetLon - this.rotLon;
        while (dl > Math.PI) dl -= 2 * Math.PI;
        while (dl < -Math.PI) dl += 2 * Math.PI;
        const da = this.targetLat - this.rotLat;
        this.rotLon += dl * Math.min(1, dt * 4.5);
        this.rotLat += da * Math.min(1, dt * 4.5);
        if (Math.abs(dl) < 0.008 && Math.abs(da) < 0.008) {
          this.targetLon = null;
          this.targetLat = null;
        }
      } else if (!this.paused && !this.dragging) {
        this.rotLon += dt * 0.075;
      }

      for (const a of this.arcs) {
        a.phase += dt * a.speed;
        if (a.phase >= 1) {
          a.phase -= 1;
          this.impacts.push({ age: 0, color: a.class === 'ai_agent' ? '#ff4d6d' : a.class === 'likely_ai_agent' ? '#f5b041' : '#38bdf8' });
          if (this.impacts.length > 14) this.impacts.shift();
        }
      }
      for (let i = this.impacts.length - 1; i >= 0; i--) {
        this.impacts[i].age += dt * 1.1;
        if (this.impacts[i].age >= 1) this.impacts.splice(i, 1);
      }

      this._draw(ts / 1000);
      this.raf = requestAnimationFrame((t) => this._frame(t));
    }

    _draw(t) {
      const ctx = this.ctx;
      const w = this.w, h = this.h;
      const light = document.documentElement.getAttribute('data-theme') === 'light';
      ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      this._cl = Math.cos(this.rotLon);
      this._sl = Math.sin(this.rotLon);
      this._ca = Math.cos(this.rotLat);
      this._sa = Math.sin(this.rotLat);

      // Refined commercial proportion: generous negative space above footer & below legend
      this.cx = w * 0.5;
      this.cy = h * 0.49;
      this.R = Math.min(w * 0.315, h * 0.335);
      const cx = this.cx, cy = this.cy, R = this.R;

      // Subtle tactical corner frame brackets
      ctx.strokeStyle = light ? 'rgba(29,79,145,.15)' : 'rgba(125,211,252,.16)';
      ctx.lineWidth = 1;
      const m = 14, br = 10;
      ctx.beginPath();
      ctx.moveTo(m, m + br); ctx.lineTo(m, m); ctx.lineTo(m + br, m);
      ctx.moveTo(w - m - br, m); ctx.lineTo(w - m, m); ctx.lineTo(w - m, m + br);
      ctx.moveTo(m, h - 54 - br); ctx.lineTo(m, h - 54); ctx.lineTo(m + br, h - 54);
      ctx.moveTo(w - m - br, h - 54); ctx.lineTo(w - m, h - 54); ctx.lineTo(w - m, h - 54 - br);
      ctx.stroke();

      // Subtle starfield (dark mode)
      if (!light) {
        for (const st of STARS) {
          const a = st.a * (0.45 + 0.45 * Math.sin(t * st.tw + st.x * 12));
          ctx.fillStyle = `rgba(186,218,255,${a.toFixed(3)})`;
          ctx.fillRect(st.x * w, st.y * h, st.r * 1.3, st.r * 1.3);
        }
      }

      // Outer atmospheric halo
      const halo = ctx.createRadialGradient(cx, cy, R * 0.88, cx, cy, R * 1.38);
      if (light) {
        halo.addColorStop(0, 'rgba(29,79,145,.14)');
        halo.addColorStop(0.55, 'rgba(56,189,248,.07)');
        halo.addColorStop(1, 'rgba(56,189,248,0)');
      } else {
        halo.addColorStop(0, 'rgba(56,189,248,.20)');
        halo.addColorStop(0.45, 'rgba(37,99,235,.09)');
        halo.addColorStop(0.78, 'rgba(14,165,233,.03)');
        halo.addColorStop(1, 'rgba(7,12,24,0)');
      }
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(cx, cy, R * 1.38, 0, Math.PI * 2);
      ctx.fill();

      // Delicate rotating holographic orbital radar ring (fits cleanly inside stage!)
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(-t * 0.04);
      ctx.strokeStyle = light ? 'rgba(29,79,145,.14)' : 'rgba(96,196,255,.15)';
      ctx.lineWidth = 0.8;
      ctx.setLineDash([3, 7]);
      ctx.beginPath();
      ctx.arc(0, 0, R * 1.11, 0, Math.PI * 2);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.strokeStyle = light ? 'rgba(29,79,145,.20)' : 'rgba(125,211,252,.22)';
      for (let i = 0; i < 36; i++) {
        const ang = (i * Math.PI) / 18;
        const len = i % 3 === 0 ? 5 : 2.2;
        ctx.beginPath();
        ctx.moveTo(Math.cos(ang) * (R * 1.11), Math.sin(ang) * (R * 1.11));
        ctx.lineTo(Math.cos(ang) * (R * 1.11 + len), Math.sin(ang) * (R * 1.11 + len));
        ctx.stroke();
      }
      ctx.restore();

      // Faint outer orbit circle
      ctx.strokeStyle = light ? 'rgba(29,79,145,.07)' : 'rgba(96,165,250,.08)';
      ctx.lineWidth = 0.7;
      ctx.beginPath();
      ctx.arc(cx, cy, R * 1.19, 0, Math.PI * 2);
      ctx.stroke();

      // Sphere ocean base
      const ocean = ctx.createRadialGradient(cx - R * 0.34, cy - R * 0.34, R * 0.08, cx, cy, R);
      if (light) {
        ocean.addColorStop(0, '#eef5fc');
        ocean.addColorStop(0.62, '#d8e7f8');
        ocean.addColorStop(1, '#b4ceeb');
      } else {
        ocean.addColorStop(0, '#162c4d');
        ocean.addColorStop(0.55, '#0b172c');
        ocean.addColorStop(1, '#040914');
      }
      ctx.save();
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.fillStyle = ocean;
      ctx.fill();
      ctx.clip();

      // Graticule lines
      ctx.lineWidth = 0.6;
      ctx.strokeStyle = light ? 'rgba(29,79,145,.10)' : 'rgba(96,165,250,.095)';
      for (let lat = -60; lat <= 60; lat += 30) {
        ctx.beginPath();
        let down = false;
        for (let lon = -180; lon <= 180; lon += 6) {
          const p = this._project(toVec(lat, lon), 1);
          if (p.z > 0) {
            if (!down) { ctx.moveTo(p.x, p.y); down = true; } else ctx.lineTo(p.x, p.y);
          } else down = false;
        }
        ctx.stroke();
      }
      for (let lon = -180; lon < 180; lon += 30) {
        ctx.beginPath();
        let down = false;
        for (let lat = -84; lat <= 84; lat += 6) {
          const p = this._project(toVec(lat, lon), 1);
          if (p.z > 0) {
            if (!down) { ctx.moveTo(p.x, p.y); down = true; } else ctx.lineTo(p.x, p.y);
          } else down = false;
        }
        ctx.stroke();
      }

      // Continents: filled silhouettes + dual-pass luminous coastline
      ctx.fillStyle = light ? 'rgba(29,79,145,.15)' : 'rgba(46,134,222,.16)';
      for (const poly of LAND_VECS) {
        const pts = poly.map((v) => this._project(v, 1));
        if (!pts.some((p) => p.z > 0)) continue;
        ctx.beginPath();
        for (let i = 0; i < pts.length; i++) {
          let px = pts[i].x, py = pts[i].y;
          if (pts[i].z < 0) {
            const dx = px - cx, dy = py - cy;
            const d = Math.hypot(dx, dy) || 1;
            px = cx + (dx / d) * R;
            py = cy + (dy / d) * R;
          }
          if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
        }
        ctx.closePath();
        ctx.fill();

        const traceCoast = () => {
          ctx.beginPath();
          let pen = false;
          for (let i = 0; i <= pts.length; i++) {
            const p = pts[i % pts.length];
            if (p.z > 0) {
              if (!pen) { ctx.moveTo(p.x, p.y); pen = true; } else ctx.lineTo(p.x, p.y);
            } else pen = false;
          }
          ctx.stroke();
        };
        if (!light) {
          ctx.strokeStyle = 'rgba(56,189,248,.18)';
          ctx.lineWidth = 2.6;
          traceCoast();
        }
        ctx.strokeStyle = light ? 'rgba(29,79,145,.44)' : 'rgba(125,211,252,.56)';
        ctx.lineWidth = 0.9;
        traceCoast();
      }

      // Fine depth-attenuated dot-matrix continent texture (3-bucket batched for 60fps efficiency)
      const b0 = [], b1 = [], b2 = [];
      for (const v of LAND_DOTS) {
        const p = this._project(v, 1);
        if (p.z <= 0.05) continue;
        if (p.z < 0.38) b0.push(p.x, p.y);
        else if (p.z < 0.72) b1.push(p.x, p.y);
        else b2.push(p.x, p.y);
      }
      const buckets = [
        [b0, light ? 'rgba(29,79,145,.18)' : 'rgba(147,219,255,.17)'],
        [b1, light ? 'rgba(29,79,145,.28)' : 'rgba(147,219,255,.32)'],
        [b2, light ? 'rgba(29,79,145,.38)' : 'rgba(165,228,255,.48)'],
      ];
      for (const [arr, col] of buckets) {
        if (!arr.length) continue;
        ctx.fillStyle = col;
        for (let i = 0; i < arr.length; i += 2) ctx.fillRect(arr[i] - 0.6, arr[i + 1] - 0.6, 1.2, 1.2);
      }

      // Inner Fresnel atmospheric rim + night-side terminator shading
      const limb = ctx.createRadialGradient(cx - R * 0.26, cy - R * 0.24, R * 0.42, cx, cy, R);
      limb.addColorStop(0, 'rgba(255,255,255,0)');
      limb.addColorStop(0.72, light ? 'rgba(29,79,145,.04)' : 'rgba(3,8,20,.20)');
      limb.addColorStop(0.93, light ? 'rgba(29,79,145,.18)' : 'rgba(3,8,20,.62)');
      limb.addColorStop(1, light ? 'rgba(56,189,248,.22)' : 'rgba(56,189,248,.26)');
      ctx.fillStyle = limb;
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();

      // Atmospheric crisp rim ring
      ctx.strokeStyle = light ? 'rgba(29,79,145,.34)' : 'rgba(110,206,255,.52)';
      ctx.lineWidth = 1.25;
      ctx.beginPath();
      ctx.arc(cx, cy, R, 0, Math.PI * 2);
      ctx.stroke();

      // Filter arcs by AI Only / Country
      const activeArcs = this.arcs.filter((a) => {
        if (this.aiOnly && a.class !== 'ai_agent' && a.class !== 'likely_ai_agent') return false;
        if (this.countryFilter && a.countryCode !== this.countryFilter) return false;
        return true;
      });

      // Draw great-circle 3D attack arcs + animated comet missiles
      this.screenNodes = [];
      let calloutArc = null;
      let calloutPt = null;

      for (const a of activeArcs) {
        const pal = classPalette(a.class, light);
        const samples = a.samples;
        const nSteps = samples.length - 1;
        const proj = new Array(samples.length);
        for (let i = 0; i <= nSteps; i++) proj[i] = this._projectPre(samples[i]);

        // Static faint trajectory curve
        ctx.lineWidth = pal.width;
        ctx.strokeStyle = pal.line;
        ctx.beginPath();
        let down = false;
        for (let i = 0; i <= nSteps; i++) {
          const p = proj[i];
          if (p.z > -0.05 || p.outside) {
            if (!down) { ctx.moveTo(p.x, p.y); down = true; } else ctx.lineTo(p.x, p.y);
          } else down = false;
        }
        ctx.stroke();

        // Moving glowing comet trail (interpolated from precomputed samples)
        const trailLen = a.class === 'ai_agent' ? 0.24 : 0.17;
        const headT = a.phase;
        const tailT = Math.max(0, headT - trailLen);
        const interpProj = (u) => {
          const fi = u * nSteps;
          const i0 = Math.min(nSteps, Math.floor(fi));
          const i1 = Math.min(nSteps, i0 + 1);
          const f = fi - i0;
          const p0 = proj[i0], p1 = proj[i1];
          return {
            x: p0.x + (p1.x - p0.x) * f,
            y: p0.y + (p1.y - p0.y) * f,
            z: p0.z + (p1.z - p0.z) * f,
            outside: p0.outside || p1.outside,
          };
        };
        const segs = 9;
        for (let i = 0; i < segs; i++) {
          const p0 = interpProj(tailT + ((headT - tailT) * i) / segs);
          const p1 = interpProj(tailT + ((headT - tailT) * (i + 1)) / segs);
          if ((p0.z > -0.05 || p0.outside) && (p1.z > -0.05 || p1.outside)) {
            const frac = (i + 1) / segs;
            ctx.strokeStyle = pal.head;
            ctx.globalAlpha = frac * 0.88;
            ctx.lineWidth = pal.width + frac * (a.class === 'ai_agent' ? 2.0 : 1.1);
            ctx.beginPath();
            ctx.moveTo(p0.x, p0.y);
            ctx.lineTo(p1.x, p1.y);
            ctx.stroke();
          }
        }
        ctx.globalAlpha = 1;

        // Glowing missile head
        const hp = interpProj(headT);
        if (hp.z > -0.04 || hp.outside) {
          const hr = a.class === 'ai_agent' ? 4.0 : a.class === 'likely_ai_agent' ? 3.2 : 2.3;
          const g = ctx.createRadialGradient(hp.x, hp.y, 0, hp.x, hp.y, hr * 3.0);
          g.addColorStop(0, pal.core);
          g.addColorStop(0.35, pal.head);
          g.addColorStop(1, 'rgba(0,0,0,0)');
          ctx.fillStyle = g;
          ctx.beginPath();
          ctx.arc(hp.x, hp.y, hr * 3.0, 0, Math.PI * 2);
          ctx.fill();
        }

        // Source node dot + breathing pulse ring on front hemisphere
        const sp = this._project(a.srcVec, 1.005);
        if (sp.z > 0.04) {
          const r = a.class === 'ai_agent' ? 4.3 : a.class === 'likely_ai_agent' ? 3.5 : 2.6;
          if (a.class === 'ai_agent' || a.class === 'likely_ai_agent') {
            const pulse = (t * (a.class === 'ai_agent' ? 1.15 : 0.85) + a.phase) % 1;
            ctx.strokeStyle = pal.head;
            ctx.globalAlpha = (1 - pulse) * 0.65;
            ctx.lineWidth = 1.2;
            ctx.beginPath();
            ctx.arc(sp.x, sp.y, r + pulse * 13, 0, Math.PI * 2);
            ctx.stroke();
            ctx.globalAlpha = 1;
          }
          ctx.fillStyle = pal.glow;
          ctx.beginPath();
          ctx.arc(sp.x, sp.y, r * 2.2, 0, Math.PI * 2);
          ctx.fill();
          ctx.fillStyle = pal.head;
          ctx.beginPath();
          ctx.arc(sp.x, sp.y, r, 0, Math.PI * 2);
          ctx.fill();

          this.screenNodes.push({ ...a, x: sp.x, y: sp.y });
          if (!calloutArc && (a.class === 'ai_agent' || a.class === 'likely_ai_agent')) {
            calloutArc = a;
            calloutPt = sp;
          }
        }
      }

      // Honeypot Home Node + Radar Pulse Rings
      const homePt = this._project(this.homeVec, 1.01);
      if (homePt.z > 0) {
        for (let k = 0; k < 2; k++) {
          const p = (t * 0.55 + k * 0.5) % 1;
          ctx.strokeStyle = `rgba(255,214,102,${((1 - p) * 0.72).toFixed(3)})`;
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.arc(homePt.x, homePt.y, 6 + p * 22, 0, Math.PI * 2);
          ctx.stroke();
        }
        for (const imp of this.impacts) {
          ctx.strokeStyle = imp.color;
          ctx.globalAlpha = Math.max(0, (1 - imp.age) * 0.65);
          ctx.lineWidth = 1.4;
          ctx.beginPath();
          ctx.arc(homePt.x, homePt.y, 5 + imp.age * 28, 0, Math.PI * 2);
          ctx.stroke();
        }
        ctx.globalAlpha = 1;

        const hg = ctx.createRadialGradient(homePt.x, homePt.y, 0, homePt.x, homePt.y, 14);
        hg.addColorStop(0, '#ffffff');
        hg.addColorStop(0.4, '#ffd166');
        hg.addColorStop(1, 'rgba(255,209,102,0)');
        ctx.fillStyle = hg;
        ctx.beginPath();
        ctx.arc(homePt.x, homePt.y, 14, 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = '#fff';
        ctx.beginPath();
        ctx.arc(homePt.x, homePt.y, 3.6, 0, Math.PI * 2);
        ctx.fill();

        // Compact label (auto-flips left when near right edge)
        const tr = E.t || ((zh) => zh);
        ctx.font = '600 11px "PingFang SC", -apple-system, sans-serif';
        const label = tr('蜜罐节点', 'Honeypot');
        const tw = ctx.measureText(label).width;
        let lx = homePt.x + 10;
        if (lx + tw + 14 > w) lx = homePt.x - tw - 22;
        lx = Math.max(8, Math.min(w - tw - 16, lx));
        const ly = Math.max(54, Math.min(h - 46, homePt.y - 16));
        ctx.fillStyle = light ? 'rgba(255,252,248,.9)' : 'rgba(11,18,32,.84)';
        ctx.strokeStyle = 'rgba(255,209,102,.55)';
        ctx.lineWidth = 1;
        roundRect(ctx, lx, ly - 12, tw + 12, 18, 5);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = light ? '#8a6230' : '#ffe39b';
        ctx.fillText(label, lx + 6, ly + 1);
      }

      // Floating AI Agent HUD callout card (commercial SOC highlight)
      if (calloutArc && calloutPt) {
        this._drawCallout(ctx, calloutArc, calloutPt, light);
      }

      // Subtle live orbital coordinate HUD readout
      let degLon = ((this.rotLon / DEG) % 360 + 540) % 360 - 180;
      const degLat = this.rotLat / DEG;
      const hud = `LAT ${Math.abs(degLat).toFixed(1)}°${degLat >= 0 ? 'N' : 'S'}  ·  LON ${Math.abs(degLon).toFixed(1)}°${degLon >= 0 ? 'E' : 'W'}`;
      ctx.font = '500 10px ui-monospace, Menlo, monospace';
      ctx.fillStyle = light ? 'rgba(29,79,145,.50)' : 'rgba(148,179,218,.48)';
      ctx.fillText(hud, 22, h - 60);
    }

    _drawCallout(ctx, a, pt, light) {
      const tr = E.t || ((zh) => zh);
      const kind = a.agentType ? E.classLabel(a.class, a.agentType) : (a.class === 'ai_agent' ? 'AI Agent' : tr('疑似 AI', 'Likely AI'));
      const title = kind + ' · ' + (a.ip || a.country);
      const sub = [a.country || tr('未知地区', 'Unknown'), a.heldMs ? tr('迟滞 ', 'Held ') + E.fmtHeld(a.heldMs) : E.fmtN(a.requests) + tr(' 次命中', ' hits')].join(' · ');
      ctx.font = '700 11.5px ui-monospace, Menlo, sans-serif';
      const w1 = ctx.measureText(title).width;
      ctx.font = '500 10.5px "PingFang SC", sans-serif';
      const w2 = ctx.measureText(sub).width;
      const bw = Math.max(w1, w2) + 22;
      const bh = 38;
      let bx = pt.x + 22;
      let by = pt.y - 46;
      if (bx + bw > this.w - 14) bx = pt.x - bw - 22;
      bx = Math.max(12, Math.min(this.w - bw - 12, bx));
      if (by < 48) by = pt.y + 18;
      by = Math.max(48, Math.min(this.h - bh - 56, by));

      // Leader line
      ctx.strokeStyle = a.class === 'ai_agent' ? 'rgba(255,77,109,.75)' : 'rgba(245,176,65,.75)';
      ctx.lineWidth = 1.1;
      ctx.beginPath();
      ctx.moveTo(pt.x, pt.y);
      ctx.lineTo(bx + (bx > pt.x ? 0 : bw), by + bh * 0.5);
      ctx.stroke();

      // Glass pill
      ctx.fillStyle = light ? 'rgba(255,252,248,.94)' : 'rgba(13,20,36,.88)';
      ctx.strokeStyle = a.class === 'ai_agent' ? 'rgba(255,77,109,.65)' : 'rgba(245,176,65,.6)';
      ctx.lineWidth = 1;
      roundRect(ctx, bx, by, bw, bh, 8);
      ctx.fill();
      ctx.stroke();

      // Left accent bar
      ctx.fillStyle = a.class === 'ai_agent' ? '#ff4d6d' : '#f5b041';
      roundRect(ctx, bx + 4, by + 6, 3, bh - 12, 2);
      ctx.fill();

      ctx.font = '700 11.5px ui-monospace, Menlo, sans-serif';
      ctx.fillStyle = light ? '#1b1712' : '#f3f6fc';
      ctx.fillText(title, bx + 13, by + 16);
      ctx.font = '500 10.5px "PingFang SC", sans-serif';
      ctx.fillStyle = a.class === 'ai_agent' ? (light ? '#b4233a' : '#ff99a8') : (light ? '#9a5b00' : '#f8ca7a');
      ctx.fillText(sub, bx + 13, by + 31);
    }

    destroy() {
      this.destroyed = true;
      cancelAnimationFrame(this.raf);
      if (this._ro) this._ro.disconnect();
    }
  }

  function roundRect(ctx, x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }

  E.ThreatGlobe = ThreatGlobe;
})();
