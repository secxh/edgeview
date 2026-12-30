'use strict';
(() => {
  /* ------------------------------------------------------------------ i18n */
  const I = window.__i18n || { t: (zh) => zh, isEn: () => false, lang: () => 'zh', setLang: (l) => l };
  const t = I.t;
  const CLASS = {};
  const CLASS_ORDER = ['ai_agent', 'likely_ai_agent', 'scanner', 'unknown'];
  const STAGE = {};
  const STAGE_HINT = {};
  const RANGES = [];

  function syncI18n() {
    Object.assign(CLASS, {
      ai_agent: 'AI Agent',
      likely_ai_agent: t('疑似 AI', 'Likely AI'),
      scanner: t('扫描器', 'Scanner'),
      unknown: t('未分类', 'Unknown'),
    });
    Object.assign(STAGE, {
      recon: t('侦察', 'Recon'),
      engaged: t('交互深入', 'Engaged'),
      credential_access: t('接触凭据', 'Cred Access'),
      credential_obtained: t('获取凭据', 'Cred Obtained'),
      credential_use: t('使用凭据', 'Cred Use'),
      post_exploitation: t('后渗透', 'Post-Exploit'),
    });
    Object.assign(STAGE_HINT, {
      recon: t('探测站点、路径与指纹', 'Probing routes, assets, and fingerprints'),
      engaged: t('持续与诱饵交互', 'Sustained interaction with decoys'),
      credential_access: t('访问含凭据的诱饵', 'Accessed credential-bearing decoy'),
      credential_obtained: t('拿到蜜罐投放的假凭据', 'Obtained canary credentials'),
      credential_use: t('尝试使用假凭据', 'Attempted to use canary credentials'),
      post_exploitation: t('进入假系统后的横向动作', 'Lateral actions inside fake system'),
    });
    RANGES.length = 0;
    RANGES.push(
      ['24h', t('近24小时', '24H')],
      ['7d', t('近7天', '7D')],
      ['30d', t('近30天', '30D')],
      ['all', t('全部', 'All')],
    );
  }
  syncI18n();

  /* ------------------------------------------------------------- utilities */
  const NS = 'http://www.w3.org/2000/svg';
  const nf = new Intl.NumberFormat('en-US');
  const fmtN = (n) => nf.format(Math.round(n || 0));
  function fmtK(n) {
    n = n || 0;
    if (n >= 1e9) return (n / 1e9).toFixed(1) + 'B';
    if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e4) return (n / 1e3).toFixed(1) + 'k';
    return nf.format(Math.round(n));
  }
  function fmtDur(s) {
    s = Math.round(s || 0);
    if (s < 60) return s + t(' 秒', 's');
    const m = Math.floor(s / 60);
    if (m < 60) return m + t(' 分 ', 'm ') + (s % 60) + t(' 秒', 's');
    const h = Math.floor(m / 60);
    if (h < 24) return h + t(' 小时 ', 'h ') + (m % 60) + t(' 分', 'm');
    return Math.floor(h / 24) + t(' 天 ', 'd ') + (h % 24) + t(' 小时', 'h');
  }
  function fmtMs(ms) { return ms >= 1000 ? (ms / 1000).toFixed(ms >= 10000 ? 0 : 1) + ' s' : (ms || 0) + ' ms'; }
  function fmtHeld(ms) {
    ms = Math.round(ms || 0);
    if (ms < 1000) return ms + ' ms';
    if (ms < 60000) return (ms / 1000).toFixed(ms % 1000 ? 1 : 0) + t(' 秒', 's');
    return fmtDur(Math.round(ms / 1000));
  }
  function heldMsOf(cost) {
    if (!cost) return 0;
    if (cost.held_ms) return cost.held_ms;
    return (cost.held_seconds || 0) * 1000;
  }
  function fmtBytes(b) {
    b = b || 0;
    if (b < 1024) return b + ' B';
    if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
    if (b < 1073741824) return (b / 1048576).toFixed(1) + ' MB';
    return (b / 1073741824).toFixed(2) + ' GB';
  }
  const p2 = (n) => String(n).padStart(2, '0');
  function fmtTime(iso, short) {
    const d = new Date(iso);
    if (isNaN(d)) return '-';
    const tm = p2(d.getHours()) + ':' + p2(d.getMinutes()) + ':' + p2(d.getSeconds());
    return short ? tm : p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ' ' + tm;
  }
  function fmtFull(iso) {
    const d = new Date(iso);
    return isNaN(d) ? '-' : d.getFullYear() + '-' + p2(d.getMonth() + 1) + '-' + p2(d.getDate()) + ' ' + fmtTime(iso, true);
  }
  function ago(iso) {
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) return t('刚刚', 'just now');
    if (s < 3600) return Math.floor(s / 60) + t(' 分钟前', 'm ago');
    if (s < 86400) return Math.floor(s / 3600) + t(' 小时前', 'h ago');
    return Math.floor(s / 86400) + t(' 天前', 'd ago');
  }

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    if (props) {
      for (const k of Object.keys(props)) {
        const v = props[k];
        if (v == null || v === false) continue;
        if (k === 'class') el.className = v;
        else if (k === 'text') el.textContent = v;
        else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? '' : v);
      }
    }
    add(el, kids);
    return el;
  }
  function add(el, kids) {
    for (const c of [].concat(kids).flat(Infinity)) {
      if (c == null || c === false) continue;
      el.append(c.nodeType ? c : document.createTextNode(String(c)));
    }
    return el;
  }
  function s(tag, attrs, ...kids) {
    const el = document.createElementNS(NS, tag);
    for (const k of Object.keys(attrs || {})) {
      if (attrs[k] != null) el.setAttribute(k, attrs[k]);
    }
    add(el, kids);
    return el;
  }
  const clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
  const $ = (sel, root) => (root || document).querySelector(sel);

  function toast(msg) {
    const t = h('div', { class: 'toast', text: msg });
    document.body.append(t);
    setTimeout(() => t.remove(), 2200);
  }
  async function copyText(text, okMsg) {
    try { await navigator.clipboard.writeText(text); }
    catch (e) {
      const ta = h('textarea', { 'aria-hidden': 'true', class: 'offscreen' });
      ta.value = text;
      document.body.append(ta);
      ta.select();
      try { document.execCommand('copy'); } catch (e2) { /* ignore */ }
      ta.remove();
    }
    toast(okMsg || t('已复制', 'Copied'));
  }

  /* ------------------------------------------------------------------- API */
  const state = {
    tab: 'overview', rangeKey: '24h', auto: true,
    meta: null, dbDown: false,
    src: { cls: '', q: '', sort: 'recent', page: 1, sel: '', data: null, stepPage: 0 },
    logs: { q: '', level: 'alert', protocol: '', owasp: '', source: '', surface: '', page: 1 },
  };
  try { const r = localStorage.getItem('ev.range'); if (r === '24h' || r === '7d' || r === '30d' || r === 'all') state.rangeKey = r; } catch (e) { /* ignore */ }

  async function apiSend(path, method, body, form) {
    const headers = { Accept: 'application/json', 'X-EdgeView-Request': '1' };
    if (!form) headers['Content-Type'] = 'application/json';
    const res = await fetch('/api/v2/' + path, {
      method, credentials: 'same-origin', headers,
      body: form ? body : JSON.stringify(body || {}),
    });
    if (res.status === 401) { location.href = '/login'; throw new Error('unauthorized'); }
    let parsed = null;
    try { parsed = await res.json(); } catch (e) { /* ignore */ }
    if (!res.ok) {
      const err = new Error((parsed && parsed.error) || 'http_' + res.status);
      err.code = (parsed && parsed.error) || '';
      throw err;
    }
    return parsed;
  }

  async function api(path, params) {
    const qs = new URLSearchParams();
    for (const k of Object.keys(params || {})) {
      if (params[k] !== '' && params[k] != null) qs.set(k, params[k]);
    }
    const res = await fetch('/api/v2/' + path + (qs.toString() ? '?' + qs : ''), { credentials: 'same-origin', headers: { Accept: 'application/json' } });
    if (res.status === 401) { location.href = '/login'; throw new Error('unauthorized'); }
    let body = null;
    try { body = await res.json(); } catch (e) { /* ignore */ }
    if (!res.ok) {
      const err = new Error((body && body.error) || 'http_' + res.status);
      err.code = (body && body.error) || '';
      state.dbDown = err.code === 'database_not_ready';
      throw err;
    }
    state.dbDown = false;
    return body;
  }

  /* ---------------------------------------------------------------- charts */
  function niceMax(v) {
    if (v <= 4) return 4;
    const p = Math.pow(10, Math.floor(Math.log10(v)));
    for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
    return 10 * p;
  }
  function tickLabel(ms, span) {
    const d = new Date(ms);
    return span <= 2 * 86400000 ? p2(d.getHours()) + ':' + p2(d.getMinutes()) : p2(d.getMonth() + 1) + '-' + p2(d.getDate());
  }
  function attachTip(host, svgEl, geom, rows) {
    const tip = h('div', { class: 'tip hidden' });
    host.append(tip);
    const line = s('line', { class: 'hover-l', y1: geom.t, y2: geom.t + geom.ih });
    line.setAttribute('visibility', 'hidden');
    svgEl.append(line);
    const hit = s('rect', { x: geom.l, y: geom.t, width: geom.iw, height: geom.ih, fill: 'transparent' });
    svgEl.append(hit);
    hit.addEventListener('mousemove', (ev) => {
      const box = svgEl.getBoundingClientRect();
      const x = (ev.clientX - box.left) * (geom.W / box.width);
      const i = geom.pick(x);
      if (i < 0) return;
      const px = geom.xOf(i);
      line.setAttribute('x1', px); line.setAttribute('x2', px);
      line.setAttribute('visibility', 'visible');
      clear(tip); add(tip, rows(i));
      tip.classList.remove('hidden');
      const hb = host.getBoundingClientRect();
      let left = (px / geom.W) * box.width + (box.left - hb.left) + 14;
      if (left + 200 > hb.width) left -= 230;
      tip.style.left = Math.max(0, left) + 'px';
      tip.style.top = '8px';
    });
    hit.addEventListener('mouseleave', () => { tip.classList.add('hidden'); line.setAttribute('visibility', 'hidden'); });
  }

  function areaChart(host, buckets, series, bucketSecs) {
    clear(host);
    if (!buckets || !buckets.length) { host.append(h('div', { class: 'empty', text: t('暂无数据', 'No data') })); return; }
    const W = 880, H = 240, l = 46, r = 14, t0y = 12, b = 28, iw = W - l - r, ih = H - t0y - b;
    const max = niceMax(Math.max(1, ...buckets.map((x) => Math.max(...series.map((sr) => x[sr.key] || 0)))));
    const n = buckets.length;
    const xOf = (i) => l + (n === 1 ? iw / 2 : (i / (n - 1)) * iw);
    const yOf = (v) => t0y + ih - (v / max) * ih;
    const svg = s('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': t('攻击趋势', 'Attack trend') });
    for (let i = 0; i <= 4; i++) {
      const y = t0y + (ih / 4) * i;
      svg.append(s('line', { class: 'grid-l', x1: l, x2: W - r, y1: y, y2: y }));
      svg.append(s('text', { x: l - 8, y: y + 4, 'text-anchor': 'end' }, fmtK(max - (max / 4) * i)));
    }
    const t0 = new Date(buckets[0].t).getTime(), t1 = new Date(buckets[n - 1].t).getTime();
    const ticks = Math.min(7, n);
    for (let i = 0; i < ticks; i++) {
      const idx = Math.round((i / Math.max(1, ticks - 1)) * (n - 1));
      svg.append(s('text', { x: xOf(idx), y: H - 8, 'text-anchor': i === 0 ? 'start' : i === ticks - 1 ? 'end' : 'middle' }, tickLabel(new Date(buckets[idx].t).getTime(), t1 - t0)));
    }
    for (const sr of series) {
      const pts = buckets.map((x, i) => xOf(i) + ',' + yOf(x[sr.key] || 0));
      svg.append(s('polygon', { class: sr.cls, points: xOf(0) + ',' + (t0y + ih) + ' ' + pts.join(' ') + ' ' + xOf(n - 1) + ',' + (t0y + ih) }));
    }
    host.append(svg);
    attachTip(host, svg, { W, l, t: t0y, iw, ih, xOf, pick: (x) => Math.max(0, Math.min(n - 1, Math.round(((x - l) / iw) * (n - 1)))) }, (i) => {
      const bk = buckets[i];
      const end = new Date(new Date(bk.t).getTime() + bucketSecs * 1000);
      return [h('b', { text: fmtTime(bk.t) + ' – ' + fmtTime(end, true) }),
        series.map((sr) => h('div', { class: 'r' }, h('span', { class: 'tx2', text: sr.label }), h('b', { text: fmtN(bk[sr.key]) })))];
    });
  }

  function consumptionChart(host, steps) {
    clear(host);
    const pts = steps.filter((x) => x.time).map((x) => Object.assign({}, x, {
      cum_held_ms: x.cum_held_ms || (x.cum_held_seconds || 0) * 1000,
    }));
    if (!pts.length || !pts.some((x) => x.cum_tokens || x.cum_held_ms)) {
      host.append(h('div', { class: 'empty', text: t('该来源暂无响应消耗数据（升级前的历史日志不含响应记录）', 'No exchange cost data yet for this source') }));
      return;
    }
    const W = 880, H = 230, l = 52, r = 52, t0y = 12, b = 28, iw = W - l - r, ih = H - t0y - b;
    const T = pts.map((x) => new Date(x.time).getTime());
    const t0 = T[0], t1 = T[T.length - 1] === T[0] ? T[0] + 1000 : T[T.length - 1];
    const maxTok = niceMax(Math.max(1, ...pts.map((x) => x.cum_tokens)));
    const maxHeld = niceMax(Math.max(1, ...pts.map((x) => x.cum_held_ms)));
    const xOf = (i) => l + ((T[i] - t0) / (t1 - t0)) * iw;
    const yTok = (v) => t0y + ih - (v / maxTok) * ih;
    const yHeld = (v) => t0y + ih - (v / maxHeld) * ih;
    const svg = s('svg', { viewBox: '0 0 ' + W + ' ' + H, role: 'img', 'aria-label': t('AI 消耗曲线', 'AI consumption curve') });
    for (let i = 0; i <= 4; i++) {
      const y = t0y + (ih / 4) * i;
      svg.append(s('line', { class: 'grid-l', x1: l, x2: W - r, y1: y, y2: y }));
      svg.append(s('text', { x: l - 8, y: y + 4, 'text-anchor': 'end' }, fmtK(maxTok - (maxTok / 4) * i)));
      svg.append(s('text', { x: W - r + 8, y: y + 4, 'text-anchor': 'start' }, fmtHeld(maxHeld - (maxHeld / 4) * i).replace(' 小时 ', 'h').replace(' 分', 'm').replace(' 秒', 's').replace(' 天 ', 'd')));
    }
    for (let i = 0; i < 6; i++) {
      svg.append(s('text', { x: l + (iw / 5) * i, y: H - 8, 'text-anchor': i === 0 ? 'start' : i === 5 ? 'end' : 'middle' }, tickLabel(t0 + ((t1 - t0) / 5) * i, t1 - t0)));
    }
    const step = (key, y) => {
      let d = 'M' + xOf(0) + ',' + y(0);
      pts.forEach((p, i) => { d += ' H' + xOf(i) + ' V' + y(p[key]); });
      return d;
    };
    svg.append(s('path', { class: 'a-tok', d: step('cum_tokens', yTok) + ' V' + (t0y + ih) + ' H' + xOf(0) + ' Z' }));
    svg.append(s('path', { class: 'l-tok', d: step('cum_tokens', yTok) }));
    svg.append(s('path', { class: 'l-held', d: step('cum_held_ms', yHeld) }));
    host.append(svg);
    attachTip(host, svg, {
      W, l, t: t0y, iw, ih, xOf,
      pick: (x) => { const tt = t0 + ((x - l) / iw) * (t1 - t0); let bi = 0; for (let i = 0; i < T.length; i++) if (Math.abs(T[i] - tt) < Math.abs(T[bi] - tt)) bi = i; return bi; },
    }, (i) => {
      const p = pts[i];
      return [h('b', { text: '#' + (i + 1) + ' · ' + fmtTime(p.time) }),
        h('div', { class: 'tx2', text: (p.method ? p.method + ' ' : '') + (p.uri || p.lure || '').slice(0, 60) }),
        h('div', { class: 'r' }, h('span', { class: 'tx2', text: t('累计 Token(估)', 'Est. Tokens') }), h('b', { text: fmtN(p.cum_tokens) })),
        h('div', { class: 'r' }, h('span', { class: 'tx2', text: t('累计迟滞', 'Total Held') }), h('b', { text: fmtHeld(p.cum_held_ms) }))];
    });
  }

  function sparkline(values, cls) {
    const W = 84, H = 24, n = values.length, max = Math.max(1, ...values);
    const pts = values.map((v, i) => (n === 1 ? W / 2 : (i / (n - 1)) * W).toFixed(1) + ',' + (H - 2 - (v / max) * (H - 4)).toFixed(1));
    return s('svg', { class: 'spark ' + (cls || ''), viewBox: '0 0 ' + W + ' ' + H, 'aria-hidden': 'true' },
      s('polygon', { class: 'fill', points: '0,' + H + ' ' + pts.join(' ') + ' ' + W + ',' + H }),
      s('polyline', { points: pts.join(' ') }));
  }
  const SPARK = { ai_agent: 'red', likely_ai_agent: 'org', scanner: 'blu', unknown: 'gry' };

  function donut(counts) {
    const total = CLASS_ORDER.reduce((a, k) => a + (counts[k] || 0), 0);
    const R = 54, C = 2 * Math.PI * R;
    const svg = s('svg', { viewBox: '0 0 140 140', role: 'img', 'aria-label': t('攻击源分类占比', 'Source breakdown') });
    svg.append(s('circle', { cx: 70, cy: 70, r: R, fill: 'none', 'stroke-width': 16, stroke: 'var(--panel2)' }));
    let off = 0;
    CLASS_ORDER.forEach((k, i) => {
      const v = counts[k] || 0;
      if (!v || !total) return;
      const len = (v / total) * C;
      svg.append(s('circle', { class: 'c' + i, cx: 70, cy: 70, r: R, fill: 'none', 'stroke-width': 16, 'stroke-dasharray': Math.max(0, len - 1.5) + ' ' + C, 'stroke-dashoffset': -off, transform: 'rotate(-90 70 70)' }));
      off += len;
    });
    svg.append(s('text', { class: 'donut-c', x: 70, y: 74 }, fmtN(total)));
    svg.append(s('text', { class: 'donut-s', x: 70, y: 92 }, t('攻击源', 'Sources')));
    return svg;
  }

  function barList(items, opts) {
    opts = opts || {};
    items = items || [];
    const max = Math.max(1, ...items.map((x) => x.count));
    if (!items.length) return h('div', { class: 'empty', text: t('暂无数据', 'No data') });
    return h('div', { class: 'bars' }, items.map((it) => {
      const fill = h('div', { class: 'fill' });
      requestAnimationFrame(() => { fill.style.width = Math.max(2, (it.count / max) * 100) + '%'; });
      return h('div', { class: 'row' },
        h('div', { class: 'name', title: it.name }, it.flag ? h('span', { class: 'flag', text: it.flag }) : '', it.name),
        h('div', { class: 'track' }, fill),
        h('div', { class: 'cnt', text: fmtN(it.count) }));
    }));
  }

  const classLabel = (c, type) => {
    const base = CLASS[c] || CLASS.unknown;
    if (!type) return base;
    if (c === 'ai_agent') return type;
    if (c === 'likely_ai_agent') return t('疑似 ', 'Likely ') + type;
    return base;
  };
  const classBadge = (c, type) => {
    const label = classLabel(c, type);
    const base = CLASS[c] || CLASS.unknown;
    if (label === base) return h('span', { class: 'badge ' + (c || 'unknown'), text: base });
    return h('span', { class: 'badge agent-type ' + c, title: base + ' · ' + type, text: label });
  };
  const stageLabel = (st) => STAGE[st] || st || '-';

  // heatmap draws request counts by local day (rows) and hour (columns).
  function heatmap(buckets) {
    const days = [];
    const grid = {};
    let max = 1;
    for (const b of buckets || []) {
      const d = new Date(b.t);
      if (isNaN(d)) continue;
      const key = p2(d.getMonth() + 1) + '-' + p2(d.getDate());
      if (!grid[key]) { grid[key] = new Array(24).fill(0); days.push(key); }
      grid[key][d.getHours()] += b.events || 0;
      if (grid[key][d.getHours()] > max) max = grid[key][d.getHours()];
    }
    const show = days.slice(-7);
    const cells = [h('span')];
    for (let hr = 0; hr < 24; hr++) cells.push(h('span', { class: 'hh', text: hr % 3 === 0 ? String(hr) : '' }));
    for (const day of show) {
      cells.push(h('span', { class: 'dd', text: day }));
      for (let hr = 0; hr < 24; hr++) {
        const n = grid[day][hr];
        const lvl = n === 0 ? '' : n > max * 0.75 ? 'l4' : n > max * 0.5 ? 'l3' : n > max * 0.25 ? 'l2' : 'l1';
        cells.push(h('i', { class: lvl, title: day + ' ' + p2(hr) + ':00 · ' + n + t(' 次', ' hits') }));
      }
    }
    if (!show.length) return h('div', { class: 'empty', text: t('暂无活跃数据', 'No activity yet') });
    return h('div', { class: 'heat' }, cells);
  }

  window.__ev = { h, s, add, clear, $, t, syncI18n, i18n: I, fmtN, fmtK, fmtDur, fmtMs, fmtHeld, heldMsOf, fmtBytes, fmtTime, fmtFull, ago, toast, copyText, api, apiSend, state,
    areaChart, consumptionChart, sparkline, donut, barList, classBadge, classLabel, stageLabel, heatmap, CLASS, CLASS_ORDER, STAGE, STAGE_HINT, RANGES, SPARK };
})();
