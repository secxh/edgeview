'use strict';
(() => {
  const E = window.__ev;
  const { h, s, add, clear, t, syncI18n, i18n, fmtN, fmtK, fmtDur, fmtMs, fmtHeld, heldMsOf, fmtBytes, fmtTime, fmtFull, ago, toast, copyText, api, apiSend, state,
    areaChart, consumptionChart, sparkline, donut, barList, classBadge, classLabel, stageLabel, heatmap, CLASS, CLASS_ORDER, STAGE, STAGE_HINT, RANGES, SPARK } = E;

  const outcomeLabel = (k) => ({
    ok: t('模型已应答', 'LLM responded'),
    error: t('模型调用失败', 'LLM call failed'),
    rate_limited: t('模型调用被限流', 'LLM rate-limited'),
    decoy: t('确定性诱饵（未调用模型）', 'Deterministic decoy (no LLM)'),
    fallback: t('模型失败，已回退静态页', 'LLM failed; static fallback'),
  })[k] || k;

  let root, viewEl, bannerEl, railEl, timer = null, loadSeq = 0, metaReq = null;
  function fetchMeta() {
    if (state.meta) return Promise.resolve(state.meta);
    if (!metaReq) metaReq = api('meta').then((m) => { state.meta = m; return m; }).catch(() => null);
    return metaReq;
  }
  const getTypes = () => [
    ['', t('全部类型', 'All Categories')],
    ['A01:2021', t('访问控制', 'Broken Access Control')],
    ['A02:2021', t('加密失效', 'Cryptographic Failures')],
    ['A03:2021', t('注入', 'Injection')],
    ['A04:2021', t('不安全设计', 'Insecure Design')],
    ['A05:2021', t('配置错误', 'Security Misconfiguration')],
    ['A06:2021', t('过时组件', 'Vulnerable Components')],
    ['A07:2021', t('认证失效', 'Auth Failures')],
    ['A08:2021', t('完整性失效', 'Integrity Failures')],
    ['A09:2021', t('日志监控', 'Logging & Monitoring')],
    ['A10:2021', t('请求伪造', 'SSRF')],
  ];
  const typeName = (id) => (getTypes().find((x) => x[0] === id) || [])[1] || '';
  const owaspBadge = (e) => e && (e.attack_type || e.owasp_name)
    ? h('span', { class: 'badge owasp', title: e.owasp_name || e.attack_type, text: e.attack_type || e.owasp_name })
    : h('span', { class: 'mu', text: '—' });
  const pageHead = (kicker, title, sub) => h('div', { class: 'pagehead' },
    h('div', { class: 'kicker', text: kicker }), h('h2', { text: title }), h('p', { text: sub }));
  const flagIcon = (flag, country) => h('span', {
    class: 'flag', title: country || t('未知地区', 'Unknown'), 'aria-label': country || t('未知地区', 'Unknown'), text: flag || '🌐',
  });
  const ipLine = (ip, flag, country) => h('span', { class: 'ipl' }, flagIcon(flag, country), h('span', { class: 'mono', text: ip || '-' }));
  const getTabs = () => [
    ['overview', t('攻击态势', 'Threat Posture')],
    ['sources', t('攻击溯源', 'Attribution')],
    ['surfaces', t('诱饵资产', 'Decoy Assets')],
    ['logs', t('威胁日志', 'Threat Logs')],
    ['settings', t('系统配置', 'Settings')],
  ];
  const TAB_KEYS = ['overview', 'sources', 'surfaces', 'logs', 'settings'];

  /* ------------------------------------------------------------ icons / shell */
  const icon = (d) => s('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' }, s('path', { d }));
  const ICON = {
    sun: 'M12 3v2M12 19v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M3 12h2M19 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z',
    out: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9',
    dl: 'M12 3v12m0 0l-4-4m4 4l4-4M4 21h16',
    refresh: 'M21 12a9 9 0 1 1-3-6.7M21 4v5h-5',
  };

  function logo() {
    return s('svg', { viewBox: '0 0 48 48', 'aria-hidden': 'true' },
      s('path', { d: 'M24 6 41 16v16L24 42 7 32V16z', fill: 'none', stroke: 'var(--ac)', 'stroke-width': 2.6, 'stroke-linejoin': 'round' }),
      s('circle', { cx: 24, cy: 24, r: 6.5, fill: 'var(--ac)' }), s('circle', { cx: 24, cy: 24, r: 2.5, fill: 'var(--bg2)' }));
  }

  function switchLang() {
    const next = i18n.isEn() ? 'zh' : 'en';
    i18n.setLang(next);
    syncI18n();
    destroyOverview();
    closeDrawer();
    buildShell();
    reload();
  }

  function buildShell() {
    document.title = t('EdgeView · AI 欺骗防御与攻击态势平台', 'EdgeView · AI Deception & Threat Posture Platform');
    root = document.getElementById('app');
    clear(root);
    bannerEl = h('div');
    railEl = h('div', { class: 'rail' });
    viewEl = h('main');

    const nav = h('nav', { class: 'nav' }, getTabs().map(([k, label]) => h('button', { 'data-tab': k, onclick: () => go(k), text: label })));
    const rangeSeg = h('div', { class: 'seg', role: 'group', 'aria-label': t('时间范围', 'Time Range') }, RANGES.map(([k, label]) =>
      h('button', { 'data-range': k, text: label, onclick: () => { state.rangeKey = k; try { localStorage.setItem('ev.range', k); } catch (e) { /* ignore */ } syncChrome(); reload(); } })));
    const langBtn = h('button', {
      class: 'langbtn', id: 'lang-switch', type: 'button',
      title: t('切换为英文 (English)', 'Switch to Chinese (中文)'),
      onclick: switchLang, text: i18n.isEn() ? '中文' : 'EN',
    });
    const autoBtn = h('button', { class: 'iconbtn', id: 'auto', title: t('自动刷新（15 秒）', 'Auto refresh (15s)'), onclick: () => { state.auto = !state.auto; syncChrome(); schedule(); } }, icon(ICON.refresh));
    const themeBtn = h('button', { class: 'iconbtn', title: t('切换明暗主题', 'Toggle light / dark theme'), onclick: () => {
      const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', cur);
      try { localStorage.setItem('ev.theme', cur); } catch (e) { /* ignore */ }
    } }, icon(ICON.sun));
    const out = h('a', { class: 'iconbtn', href: '/logout', title: t('退出登录', 'Sign Out') }, icon(ICON.out));

    add(root, [
      h('header', { class: 'topbar' }, h('div', { class: 'topbar-inner' },
        h('div', { class: 'brand' }, logo(), h('div', null, 'EdgeView', h('small', { text: 'Deception Intelligence' }))),
        nav, h('div', { class: 'spacer' }), rangeSeg, langBtn, autoBtn, themeBtn, out)),
      bannerEl, railEl, viewEl,
    ]);
    syncChrome();
  }

  function syncChrome() {
    for (const b of root.querySelectorAll('[data-tab]')) b.classList.toggle('on', b.dataset.tab === state.tab);
    for (const b of root.querySelectorAll('[data-range]')) b.classList.toggle('on', b.dataset.range === state.rangeKey);
    const rangeSeg = root.querySelector('.seg');
    if (rangeSeg) rangeSeg.hidden = state.tab === 'settings';
    $auto().classList.toggle('on', state.auto);
    $auto().style.color = state.auto ? 'var(--grn)' : '';
    const m = state.meta;
    clear(bannerEl);
    if (state.dbDown) bannerEl.append(h('div', { class: 'banner', text: t('分析库暂时不可用，正在自动重连。蜜罐仍在记录。', 'Analytics database temporarily unavailable; reconnecting automatically. Honeypot remains active.') }));
    else if (m && m.storage === 'memory') bannerEl.append(h('div', { class: 'banner', text: t('当前未启用长期分析库，页面只显示最近记录。', 'Persistent analytics DB not enabled; showing recent in-memory records only.') }));
  }
  const $auto = () => root.querySelector('#auto');

  /* ------------------------------------------------------------- routing */
  function parseHash() {
    const raw = location.hash.replace(/^#\/?/, '');
    const [path] = raw.split('?');
    const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
    return { tab: TAB_KEYS.includes(parts[0]) ? parts[0] : 'overview', arg: parts.slice(1).join('/') };
  }
  function go(tab, arg) {
    const hash = '#/' + tab + (arg ? '/' + encodeURIComponent(arg) : '');
    if (location.hash === hash) { route(); return; }
    location.hash = hash;
  }
  function route() {
    const { tab, arg } = parseHash();
    state.tab = tab;
    if (tab === 'sources' && arg) { state.src.sel = arg; state.src.pinned = true; }
    syncChrome();
    reload();
    if (tab !== 'overview') refreshRail();
  }
  function refreshRail() {
    api('overview', { range: state.rangeKey }).then((o) => {
      const ai = (o.by_class.ai_agent || 0) + (o.by_class.likely_ai_agent || 0);
      drawRail(o, ai);
    }).catch(() => {});
  }
  function reload() {
    closeDrawer();
    destroyOverview();
    viewEl.classList.toggle('soc-mode', state.tab === 'overview');
    clear(viewEl);
    const v = { overview: viewOverview, sources: viewSources, surfaces: viewSurfaces, logs: viewLogs, settings: viewSettings }[state.tab];
    v();
    schedule();
  }
  function schedule() {
    clearInterval(timer);
    if (!state.auto) return;
    timer = setInterval(() => { if (!document.hidden && !$drawer()) refresh(); }, 15000);
  }
  function refresh() {
    if (state.tab === 'settings') return;
    const v = { overview: viewOverview, sources: refreshSources, surfaces: viewSurfaces, logs: refreshLogs }[state.tab];
    v(true);
  }

  async function guard(fn, host, silent) {
    const seq = ++loadSeq;
    try { await fn(seq); }
    catch (e) {
      syncChrome();
      if (e.message === 'unauthorized') return;
      if (silent) return;
      clear(host);
      host.append(h('div', { class: 'card empty' }, e.code === 'database_not_ready'
        ? t('数据库连接中，请稍候…', 'Connecting to analytics database…')
        : e.code === 'busy' ? t('系统繁忙，请稍后重试', 'Server busy, please retry shortly')
        : e.code === 'query_timeout' ? t('查询超时，请缩小时间范围', 'Query timed out; try a shorter time range')
        : t('加载失败：', 'Load failed: ') + (e.code || e.message)));
    }
  }
  const stale = (seq) => seq !== loadSeq;

  /* ------------------------------------------------------------ drawer */
  const $drawer = () => document.querySelector('.drawer');
  function closeDrawer() { for (const el of document.querySelectorAll('.drawer, .scrim')) el.remove(); }
  function openDrawer(title, bodyFn) {
    closeDrawer();
    const body = h('div', { class: 'content' }, h('div', { class: 'skeleton' }), h('div', { class: 'skeleton' }), h('div', { class: 'skeleton' }));
    const head = h('header', null, h('h3', { text: title }), h('div', { class: 'spacer' }), h('button', { class: 'btn', onclick: closeDrawer, text: t('关闭 (Esc)', 'Close (Esc)') }));
    const d = h('aside', { class: 'drawer', role: 'dialog', 'aria-label': title }, head, body);
    document.body.append(h('div', { class: 'scrim', onclick: closeDrawer }), d);
    bodyFn(body, head).catch((e) => { clear(body); body.append(h('div', { class: 'empty', text: e.code === 'not_found' ? t('记录不存在或已过保留期', 'Record not found or expired') : t('加载失败：', 'Load failed: ') + (e.code || e.message) })); });
  }
  document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape') closeDrawer(); });

  const kv = (rows) => h('div', { class: 'kv' }, rows.filter((r) => r[1] != null && r[1] !== '').map(([k, v]) => [h('div', { class: 'k', text: k }), h('div', { class: 'v' }, v)]));
  const pre = (text) => h('pre', { class: 'code', text: text || '' });
  const sec = (title, body, extra) => h('div', { class: 'dsec' }, h('h5', null, title, h('span', { class: 'spacer' }), extra || null), body);

  function openEvent(id) {
    openDrawer(t('事件详情', 'Event Details'), async (body, head) => {
      const d = await api('events/' + encodeURIComponent(id));
      const raw = d.raw || {};
      const md = raw.Metadata || {};
      clear(body);
      head.firstChild.textContent = t('事件详情 · ', 'Event · ') + (d.method ? d.method + ' ' : '') + (d.uri || d.protocol);
      const verdict = h('span', null, classBadge(d.class, d.agent_type), ' ', md.agent_score ? t('得分 ', 'Score ') + md.agent_score : '', ' ', d.stage ? t(' · 阶段 ', ' · Stage ') + stageLabel(d.stage) : '');
      add(body, [
        sec(t('概览', 'Summary'), kv([
          [t('时间', 'Time'), fmtFull(d.time)], [t('事件 ID', 'Event ID'), h('span', { class: 'mono', text: d.id })],
          [t('来源', 'Source'), h('span', null, ipLine(d.source + (raw.SourcePort ? ':' + raw.SourcePort : ''), d.flag, d.country), d.country ? h('span', { class: 'mu', text: '  ' + d.country }) : null)],
          [t('协议 / 入口', 'Protocol / Surface'), d.protocol + (d.surface ? ' · ' + d.surface : '')], [t('命中诱饵', 'Decoy Handler'), raw.Handler], ['Host', raw.HostHTTPRequest], ['TLS SNI', raw.TLSServerName],
          ['User-Agent', raw.UserAgent], [t('研判', 'Verdict'), md.agent_class ? verdict : null], [t('特征信号', 'Signals'), md.agent_signals],
          [t('级别', 'Level'), h('span', { class: 'badge ' + (d.level === 'alert' ? 'alert' : 'noise'), text: d.level === 'alert' ? t('攻击事件', 'Alert') : t('普通流量', 'Normal') })],
          [t('类型', 'Category'), d.owasp_id ? h('span', null, h('span', { class: 'badge owasp', text: d.attack_type || d.owasp_name || t('已分类', 'Classified') }), d.owasp_name && d.attack_type && d.owasp_name !== d.attack_type ? h('span', { class: 'mu', text: '  ' + d.owasp_name }) : null) : null],
          [t('告警原因', 'Alert Reason'), d.alert_reason],
        ]), h('button', { class: 'btn', onclick: () => { state.logs.source = d.source; state.logs.page = 1; go('logs'); }, text: t('该来源全部日志', 'All logs from source') })),
        d.exchange ? sec(t('攻击链路 · 这次交互消耗了什么', 'Exchange · Cost Breakdown'), flow(d.exchange)) : sec(t('攻击链路', 'Exchange'), h('div', { class: 'mu', text: t('该事件没有响应记录（升级前的历史日志，或蜜罐未能应答）。', 'No exchange telemetry recorded for this event.') })),
      ]);
      if (d.exchange && d.exchange.resp_preview) {
        body.append(sec(t('蜜罐返回给攻击方的内容', 'Deception Response Sent') + (d.exchange.resp_truncated ? t('（仅保留开头）', ' (truncated)') : ''), pre(d.exchange.resp_preview),
          h('button', { class: 'btn', onclick: () => copyText(d.exchange.resp_preview, t('已复制响应内容', 'Response copied')), text: t('复制', 'Copy') })));
      }
      if (raw.Headers || raw.HeadersMap) body.append(sec(t('请求头', 'Request Headers'), pre(raw.Headers || Object.entries(raw.HeadersMap || {}).map(([k, v]) => k + ': ' + [].concat(v).join(', ')).join('\n'))));
      if (raw.Cookies) body.append(sec('Cookies', pre(raw.Cookies)));
      if (raw.Body) body.append(sec(t('请求体', 'Request Body'), pre(raw.Body)));
      if (raw.Command) body.append(sec(t('命令 / 工具调用', 'Command / Tool Call'), pre(raw.Command)));
      if (raw.User || raw.Password) body.append(sec(t('提交的凭据', 'Submitted Credentials'), kv([[t('用户名', 'Username'), raw.User], [t('密码', 'Password'), raw.Password]])));
      if (raw.CommandOutput) body.append(sec(t('蜜罐输出', 'Honeypot Output'), pre(raw.CommandOutput)));
      if (Object.keys(md).length) body.append(sec(t('研判元数据', 'Detection Metadata'), kv(Object.entries(md).map(([k, v]) => [k, h('span', { class: 'mono', text: v })]))));
      const shown = orderKeys(raw);
      delete shown.owasp_id;
      delete shown.owasp_name;
      const json = JSON.stringify(shown, null, 2);
      body.append(sec(t('原始 JSON', 'Raw JSON'), pre(json), h('button', { class: 'btn', onclick: () => copyText(json, t('已复制原始 JSON', 'Raw JSON copied')), text: t('复制', 'Copy') })));
    });
  }

  const KEY_ORDER = ['ID', 'DateTime', 'Protocol', 'SourceIp', 'SourcePort', 'RemoteAddr', 'Description', 'Handler', 'HTTPMethod', 'RequestURI',
    'HostHTTPRequest', 'TLSServerName', 'UserAgent', 'Headers', 'HeadersMap', 'Cookies', 'Body', 'Command', 'CommandOutput', 'User', 'Password',
    'Status', 'Msg', 'level', 'alert_reason', 'Metadata'];
  function orderKeys(o) {
    const out = {};
    for (const k of KEY_ORDER) if (k in o) out[k] = o[k];
    for (const k of Object.keys(o).sort()) if (!(k in out)) out[k] = o[k];
    return out;
  }

  function flow(x) {
    const model = x.llm_outcome
      ? h('div', { class: 'node' }, h('small', { text: t('我方模型', 'Our LLM') }), h('b', { text: outcomeLabel(x.llm_outcome) }),
        h('small', { text: (x.llm_provider || '') + (x.llm_model ? ' · ' + x.llm_model : '') + (x.llm_calls ? ' · ' + x.llm_calls + t(' 次调用', ' calls') : '') }),
        h('small', { text: x.llm_prompt_tokens || x.llm_completion_tokens ? t('输入 ', 'In ') + fmtN(x.llm_prompt_tokens) + t(' / 输出 ', ' / Out ') + fmtN(x.llm_completion_tokens) + ' tok · ' + fmtMs(x.llm_ms) : (x.llm_ms ? fmtMs(x.llm_ms) : t('未产生模型调用', 'No LLM call')) }))
      : h('div', { class: 'node' }, h('small', { text: t('蜜罐处理', 'Honeypot') }), h('b', { text: fmtMs(x.held_ms) }), h('small', { text: t('含刻意迟滞与慢速发送', 'Includes adaptive tarpit delay') }));
    return h('div', null,
      h('div', { class: 'chainbox' },
        h('div', { class: 'node' }, h('small', { text: t('1 · 攻击方发出', '1 · Attacker Sent') }), h('b', { text: fmtBytes(x.req_bytes) }), h('small', { text: '≈ ' + fmtN(Math.round((x.req_bytes || 0) / 4)) + t(' Token（其模型生成）', ' tok (generated)') })),
        h('div', { class: 'arrow', text: '⟶' }),
        model,
        h('div', { class: 'arrow', text: '⟶' }),
        h('div', { class: 'node' }, h('small', { text: t('3 · 蜜罐返回', '3 · Decoy Returned') + (x.resp_status ? ' · HTTP ' + x.resp_status : '') }), h('b', { text: fmtBytes(x.resp_bytes) }), h('small', { text: '≈ ' + fmtN(x.est_tokens) + t(' Token（其模型读取）· 耗时 ', ' tok (read) · ') + fmtMs(x.held_ms) }))),
      h('div', { class: 'note' }, t('攻击方 Token 按 4 字节/Token 估算，取决于对方的分词器，仅供量化参考。我方模型的 Token 为供应商回报的实测值。', 'Attacker tokens are estimated at ~4 bytes/token for reference. Our LLM tokens reflect provider-reported usage.')));
  }

  /* -------------------------------------------------------------- overview */
  const soc = { globe: null, aiOnly: false, country: '', paused: false, dockLeft: 'owasp', dockMid: 'class', els: null, data: null };

  function destroyOverview() {
    if (soc.globe) { soc.globe.destroy(); soc.globe = null; }
    soc.els = null;
  }

  function socKpi(label, value, sub, cls, onclick, title) {
    return h(onclick ? 'button' : 'div', {
      class: 'soc-kpi ' + (cls || '') + (onclick ? ' clickable' : ''),
      type: onclick ? 'button' : null,
      onclick, title,
    }, h('div', { class: 'l', text: label }), h('div', { class: 'v', text: value }), h('div', { class: 's', text: sub || '\u00a0' }));
  }

  async function copyAllIPs(cls) {
    const res = await fetch('/api/v2/export/ips?range=' + state.rangeKey + (cls ? '&class=' + cls : ''), { credentials: 'same-origin' });
    if (!res.ok) { toast(t('获取失败', 'Fetch failed')); return; }
    const text = await res.text();
    const n = text ? text.split(',').length : 0;
    if (!n) { toast(t('当前范围内没有攻击源', 'No sources in this time range')); return; }
    copyText(text, t('已复制 ' + n + ' 个 IP（逗号分隔）', 'Copied ' + n + ' IPs (comma-separated)'));
  }

  function buildSocShell() {
    const board = h('div', { class: 'soc-board' });
    const aiBtn = h('button', {
      class: 'soc-toggle' + (soc.aiOnly ? ' on' : ''), type: 'button',
      onclick: () => {
        soc.aiOnly = !soc.aiOnly;
        aiBtn.classList.toggle('on', soc.aiOnly);
        if (soc.globe) soc.globe.setAIOnly(soc.aiOnly);
        if (soc.data) renderSocStream(soc.data);
      },
    }, h('span', { class: 'dot' }), t('AI 优先', 'AI Priority'));
    const fsBtn = h('button', {
      class: 'btn', type: 'button', text: t('全屏大屏', 'Fullscreen'),
      onclick: () => {
        if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
        else if (board.requestFullscreen) board.requestFullscreen().catch(() => {});
      },
    });
    const bar = h('div', { class: 'soc-bar' },
      h('div', { class: 'soc-title' },
        h('span', { class: 'pill ok live' }, h('span', { class: 'dot' }), t('实时监测', 'LIVE')),
        h('h2', { text: t('全球攻击态势感知', 'Global Threat Posture') }),
        h('span', { class: 'soc-sub', text: t('3D 动态诱捕地球 · 拖拽旋转视角 · 点击节点进入攻击溯源', 'Interactive 3D deception globe · Drag to orbit · Click node to investigate') })),
      h('div', { class: 'spacer' }),
      h('div', { class: 'soc-actions' }, aiBtn, fsBtn));

    // Left column
    const kpiBox = h('div', { class: 'soc-kpis' });
    const countryBox = h('div', { class: 'body' });
    const countryClear = h('button', {
      class: 'btn hidden', type: 'button', text: t('清除筛选', 'Clear'),
      onclick: () => selectSocCountry(''),
    });
    const leftCol = h('div', { class: 'soc-col soc-col-left' },
      kpiBox,
      h('div', { class: 'soc-card' },
        h('header', null, h('h3', { text: t('攻击来源地区 TOP 6', 'Top Source Regions') }), h('div', { class: 'spacer' }), countryClear),
        countryBox));

    // Center 3D Globe
    const arcCount = h('span', { class: 'mu', text: t('飞线 0 条', '0 arcs') });
    const globeStage = h('div', { class: 'globe-stage' });
    const pauseBtn = h('button', {
      class: 'gbtn', type: 'button', text: soc.paused ? t('继续旋转', 'Resume') : t('暂停旋转', 'Pause'),
      onclick: () => {
        soc.paused = !soc.paused;
        pauseBtn.textContent = soc.paused ? t('继续旋转', 'Resume') : t('暂停旋转', 'Pause');
        if (soc.globe) soc.globe.setPaused(soc.paused);
      },
    });
    const resetBtn = h('button', {
      class: 'gbtn', type: 'button', text: t('重置视角', 'Reset View'),
      onclick: () => { selectSocCountry(''); if (soc.globe) soc.globe.resetView(); },
    });
    const liveStamp = h('span', { class: 'mu mono', text: t('实时同步中', 'Syncing…') });
    const centerCard = h('div', { class: 'soc-globe-card' },
      h('div', { class: 'globe-legend' }, h('div', { class: 'gl-pill' },
        h('span', { class: 'gl-it' }, h('i', { class: 'gl-hm' }), t('蜜罐节点', 'Honeypot')),
        h('span', { class: 'gl-it' }, h('i', { class: 'gl-ai' }), 'AI Agent'),
        h('span', { class: 'gl-it' }, h('i', { class: 'gl-lai' }), t('疑似 AI', 'Likely AI')),
        h('span', { class: 'gl-it' }, h('i', { class: 'gl-sc' }), t('扫描器', 'Scanner')),
        h('span', { class: 'gl-it' }, h('i', { class: 'gl-ot' }), t('其他告警', 'Other')),
        arcCount)),
      globeStage,
      h('div', { class: 'globe-foot' },
        pauseBtn,
        h('span', { class: 'pill ok live' }, h('span', { class: 'dot' }), t('实时', 'LIVE')),
        h('div', { class: 'gtrack' }, h('i')),
        liveStamp,
        resetBtn));

    // Right column
    const streamFilterTag = h('span', { class: 'sub' });
    const streamBox = h('div', { class: 'body' });
    const topSrcBox = h('div', { class: 'body' });
    const rightCol = h('div', { class: 'soc-col soc-col-right' },
      h('div', { class: 'soc-card' },
        h('header', null, h('h3', { text: t('实时事件流', 'Live Threat Stream') }), h('div', { class: 'spacer' }), streamFilterTag),
        streamBox),
      h('div', { class: 'soc-card' },
        h('header', null, h('h3', { text: t('攻击源 TOP 5', 'Top Attackers') }), h('div', { class: 'spacer' }),
          h('button', { class: 'btn', type: 'button', text: t('全部', 'View All'), onclick: () => go('sources') })),
        topSrcBox));

    // Bottom 3-card analytical dock
    const leftDockBody = h('div', { class: 'body' });
    const leftSeg = h('div', { class: 'mini-seg' }, [
      ['owasp', t('漏洞类型', 'OWASP')], ['feat', t('命中特征', 'Signals')],
    ].map(([k, lbl]) => h('button', {
      type: 'button', 'data-k': k, class: soc.dockLeft === k ? 'on' : '', text: lbl,
      onclick: () => {
        soc.dockLeft = k;
        for (const b of leftSeg.querySelectorAll('button')) b.classList.toggle('on', b.dataset.k === k);
        if (soc.data) renderSocDockLeft(soc.data.o);
      },
    })));
    const midDockBody = h('div', { class: 'body' });
    const midSeg = h('div', { class: 'mini-seg' }, [
      ['class', t('来源构成', 'Classes')], ['stage', t('攻击链阶段', 'Kill Chain')],
    ].map(([k, lbl]) => h('button', {
      type: 'button', 'data-k': k, class: soc.dockMid === k ? 'on' : '', text: lbl,
      onclick: () => {
        soc.dockMid = k;
        for (const b of midSeg.querySelectorAll('button')) b.classList.toggle('on', b.dataset.k === k);
        if (soc.data) renderSocDockMid(soc.data.o);
      },
    })));
    const trendChart = h('div', { class: 'chart' });
    const dock = h('div', { class: 'soc-dock' },
      h('div', { class: 'soc-card' }, h('header', null, h('h3', { text: t('攻击类型与特征', 'Attack Categories & Signals') }), h('div', { class: 'spacer' }), leftSeg), leftDockBody),
      h('div', { class: 'soc-card' }, h('header', null, h('h3', { text: t('攻击源画像', 'Attacker Profile') }), h('div', { class: 'spacer' }), midSeg), midDockBody),
      h('div', { class: 'soc-card' },
        h('header', null, h('h3', { text: t('攻击趋势', 'Traffic & Alert Trend') }), h('div', { class: 'spacer' }),
          h('div', { class: 'legend' }, h('span', null, h('i', { class: 'lg1' }), t('全部请求', 'All Requests')), h('span', null, h('i', { class: 'lg2' }), t('攻击事件', 'Alerts')))),
        h('div', { class: 'body' }, trendChart)));

    add(board, [bar, h('div', { class: 'soc-stage' }, leftCol, centerCard, rightCol), dock]);
    clear(viewEl);
    viewEl.append(board);

    if (E.ThreatGlobe) {
      soc.globe = new E.ThreatGlobe(globeStage, {
        onSelectIP: (ip) => { state.src.sel = ip; state.src.pinned = true; go('sources', ip); },
      });
      soc.globe.setAIOnly(soc.aiOnly);
      soc.globe.setPaused(soc.paused);
      if (soc.country) soc.globe.focusCountry(soc.country);
    }
    soc.els = { kpiBox, countryBox, countryClear, arcCount, liveStamp, streamFilterTag, streamBox, topSrcBox, leftDockBody, midDockBody, trendChart };
  }

  function selectSocCountry(code) {
    soc.country = soc.country === code ? '' : (code || '');
    if (soc.globe) soc.globe.focusCountry(soc.country);
    if (soc.data) {
      renderSocCountries(soc.data.o);
      renderSocStream(soc.data);
    }
  }

  function renderSocCountries(o) {
    if (!soc.els) return;
    const { countryBox, countryClear } = soc.els;
    countryClear.classList.toggle('hidden', !soc.country);
    clear(countryBox);
    const top6 = (o.countries || []).slice(0, 6);
    const maxC = Math.max(1, ...top6.map((c) => c.count || 0));
    const list = top6.length ? h('div', { class: 'rank-list' }, top6.map((c, idx) => {
      const fill = h('i');
      fill.style.width = Math.max(4, Math.round((c.count / maxC) * 100)) + '%';
      return h('button', {
        type: 'button', class: 'rank-row' + (soc.country && soc.country === c.code ? ' on' : ''),
        onclick: () => selectSocCountry(c.code || ''),
        title: t('点击在地球上聚焦该地区攻击流', 'Click to focus this region on the 3D globe'),
      },
        h('span', { class: 'rk', text: String(idx + 1).padStart(2, '0') }),
        h('span', { class: 'rn' }, flagIcon(c.flag, c.name), h('span', { text: c.name || t('未知', 'Unknown') })),
        h('span', { class: 'rv', text: fmtN(c.count) }),
        h('span', { class: 'rbar' }, fill));
    }))
      : h('div', { class: 'empty', text: t('暂无地区分布数据', 'No geographic data yet') });
    const foot = h('div', { class: 'soc-foot-meta' },
      h('button', { type: 'button', class: 'sf-btn', onclick: () => go('surfaces') }, t('诱饵资产', 'Decoys'), h('b', { text: fmtN(o.surfaces) })),
      h('div', null, t('交互次数', 'Exchanges'), h('b', { text: fmtN(o.cost.exchanges || 0) })),
      h('div', null, t('消耗 Token', 'Est. Tokens'), h('b', { text: fmtK(o.cost.est_tokens_read) })));
    add(countryBox, [list, foot]);
  }

  function renderSocStream(data) {
    if (!soc.els) return;
    const { streamBox, streamFilterTag } = soc.els;
    const allEvs = data.evs || [];
    let rows = allEvs.filter((e) => !String(e.id || '').startsWith('ipreg-'));
    if (!rows.length) rows = allEvs;
    if (soc.aiOnly) rows = rows.filter((e) => e.class === 'ai_agent' || e.class === 'likely_ai_agent');
    if (soc.country) rows = rows.filter((e) => e.country_code === soc.country);
    const tags = [];
    if (soc.aiOnly) tags.push(t('AI 优先', 'AI Priority'));
    if (soc.country) tags.push(t('地区 ', 'Region ') + soc.country);
    streamFilterTag.textContent = tags.length ? tags.join(' · ') : t('最新 ' + rows.slice(0, 10).length + ' 条', 'Latest ' + rows.slice(0, 10).length);
    clear(streamBox);
    if (!rows.length) {
      streamBox.append(h('div', { class: 'empty', text: soc.aiOnly ? t('当前范围暂无 AI 实时事件', 'No AI events in this window') : t('当前范围暂无实时攻击事件', 'No live threat events in this window') }));
      return;
    }
    streamBox.append(h('div', { class: 'stream-list' }, rows.slice(0, 10).map((e) => {
      const isAI = e.class === 'ai_agent' || e.class === 'likely_ai_agent';
      const tone = e.class === 'ai_agent' ? ' ai' : e.class === 'likely_ai_agent' ? ' lai' : e.class === 'scanner' ? ' sc' : '';
      const detail = [e.protocol, e.method, e.uri || e.alert_reason || t('探测', 'probe')].filter(Boolean).join(' ');
      const pill = isAI ? classBadge(e.class, e.agent_type)
        : (e.held_ms >= 500 ? h('span', { class: 'badge s-ok', text: t('迟滞 ', 'Held ') + fmtHeld(e.held_ms) }) : classBadge(e.class || 'unknown'));
      return h('button', { type: 'button', class: 'stream-item' + tone, onclick: () => openEvent(e.id) },
        h('span', { class: 'st-t', text: fmtTime(e.time, true) }),
        h('span', { class: 'st-m' },
          h('span', { class: 'st-ip' }, flagIcon(e.flag, e.country), h('span', { class: 'mono', text: e.source || '-' }), e.country ? h('small', { text: e.country }) : null),
          h('span', { class: 'st-u', title: detail, text: detail })),
        pill);
    })));
  }

  function renderSocTopSources(srcs) {
    if (!soc.els) return;
    const { topSrcBox } = soc.els;
    clear(topSrcBox);
    if (!srcs || !srcs.length) {
      topSrcBox.append(h('div', { class: 'empty', text: t('暂无攻击源', 'No sources yet') }));
      return;
    }
    topSrcBox.append(h('div', { class: 'topsrc-list' }, srcs.slice(0, 5).map((r, i) => h('button', {
      type: 'button', class: 'topsrc-row', onclick: () => { state.src.sel = r.ip; state.src.pinned = true; go('sources', r.ip); },
    },
      h('span', { class: 'rk', text: String(i + 1) }),
      h('span', { class: 'ts-main' },
        h('span', { class: 'ts-ip' }, flagIcon(r.flag, r.country), h('span', { text: r.ip })),
        h('span', { class: 'ts-sub', text: [r.country || t('未知地区', 'Unknown'), stageLabel(r.stage), fmtN(r.requests) + t(' 次', ' hits')].filter(Boolean).join(' · ') })),
      h('span', { class: 'ts-end' },
        classBadge(r.class, r.agent_type),
        h('small', { text: heldMsOf(r.cost) > 0 ? t('迟滞 ', 'Held ') + fmtHeld(heldMsOf(r.cost)) : (r.agent_score ? r.agent_score + t(' 分', ' pts') : fmtN(r.alerts) + t(' 告警', ' alerts')) }))))));
  }

  function renderSocDockLeft(o) {
    if (!soc.els) return;
    const host = soc.els.leftDockBody;
    clear(host);
    if (soc.dockLeft === 'owasp') {
      const items = (o.owasp || []).slice(0, 5);
      if (!items.length) { host.append(h('div', { class: 'empty', text: t('当前范围暂无 OWASP 漏洞分类', 'No OWASP categories in this window') })); return; }
      const max = Math.max(1, ...items.map((x) => x.count));
      host.append(h('div', { class: 'rank-list' }, items.map((x, idx) => {
        const fill = h('i');
        fill.style.width = Math.max(4, Math.round((x.count / max) * 100)) + '%';
        return h('button', {
          type: 'button', class: 'rank-row',
          onclick: () => { state.logs.owasp = x.id; state.logs.level = ''; state.logs.page = 1; go('logs'); },
          title: t('点击按该漏洞类别筛选威胁日志', 'Filter Threat Logs by this OWASP category'),
        },
          h('span', { class: 'rk', text: String(idx + 1).padStart(2, '0') }),
          h('span', { class: 'rn', text: (i18n.isEn() ? (typeName(x.id) || x.id) : x.name) + (!i18n.isEn() && x.technique ? ' · ' + x.technique : '') }),
          h('span', { class: 'rv', text: fmtN(x.count) }),
          h('span', { class: 'rbar' }, fill));
      })));
      return;
    }
    host.append(barList((o.features || []).slice(0, 6)));
  }

  function renderSocDockMid(o) {
    if (!soc.els) return;
    const host = soc.els.midDockBody;
    clear(host);
    if (soc.dockMid === 'class') {
      const tot = Math.max(1, CLASS_ORDER.reduce((a, k) => a + (o.by_class[k] || 0), 0));
      host.append(h('div', { class: 'donut-wrap' }, donut(o.by_class), h('div', { class: 'dl' }, CLASS_ORDER.map((k) => {
        const n = o.by_class[k] || 0;
        const pct = Math.round((n / tot) * 100);
        return h('div', { class: 'r' }, h('i', { class: k }), h('span', { text: CLASS[k] }),
          h('span', { class: 'n', text: fmtN(n) + ' (' + pct + '%)' }));
      }))));
      return;
    }
    const stages = (state.meta && state.meta.stages) || Object.keys(STAGE);
    host.append(barList(stages.map((k) => ({ name: stageLabel(k), count: o.by_stage[k] || 0 }))));
  }

  async function viewOverview(silent) {
    viewEl.classList.add('soc-mode');
    if (!soc.els || !viewEl.contains(soc.els.kpiBox)) buildSocShell();
    await guard(async (seq) => {
      const [o, evPage, srcPage, meta] = await Promise.all([
        api('overview', { range: state.rangeKey }),
        api('events', { range: state.rangeKey, level: 'alert', page: 1, size: 24 }).catch(() => ({ rows: [] })),
        api('sources', { range: state.rangeKey, sort: 'score', page: 1, size: 5 }).catch(() => ({ rows: [] })),
        fetchMeta(),
      ]);
      if (stale(seq)) return;
      if (meta) state.meta = meta;
      syncChrome();
      o.by_class = o.by_class || {};
      o.by_stage = o.by_stage || {};
      o.cost = o.cost || {};
      o.countries = o.countries || [];
      o.features = o.features || [];
      o.trend = o.trend || [];
      o.owasp = o.owasp || [];
      o.held = o.held || [];
      const evs = (evPage && evPage.rows) || [];
      const srcs = (srcPage && srcPage.rows) || [];
      const ai = (o.by_class.ai_agent || 0) + (o.by_class.likely_ai_agent || 0);
      drawRail(o, ai);

      if (!soc.els || !viewEl.contains(soc.els.kpiBox)) buildSocShell();
      soc.data = { o, evs, srcs };

      const { kpiBox, arcCount, liveStamp, trendChart } = soc.els;
      clear(kpiBox);
      add(kpiBox, [
        socKpi(t('攻击事件', 'Alert Events'), fmtN(o.alerts), t('全部请求 ', 'Total Req ') + fmtN(o.events), 'red', () => { state.logs.level = 'alert'; state.logs.page = 1; go('logs'); }, t('查看告警威胁日志', 'Open alert threat logs')),
        socKpi(t('独立攻击源', 'Unique Sources'), fmtN(o.sources), t('点击复制全部 IP', 'Click to copy all IPs'), 'org', () => copyAllIPs(''), t('复制当前范围内全部命中 IP（逗号分隔）', 'Copy all hit IPs in window (comma-separated)')),
        socKpi(t('AI Agent / 疑似', 'AI / Likely AI'), fmtN(ai), 'AI ' + fmtN(o.by_class.ai_agent || 0) + t(' · 疑似 ', ' · Likely ') + fmtN(o.by_class.likely_ai_agent || 0), 'red', () => {
          state.src.cls = (o.by_class.ai_agent || 0) > 0 ? 'ai_agent' : ((o.by_class.likely_ai_agent || 0) > 0 ? 'likely_ai_agent' : '');
          state.src.page = 1; state.src.sel = ''; go('sources');
        }, t('进入攻击溯源查看 AI 攻击源', 'Inspect AI sources in Attribution')),
        socKpi(t('累计迟滞时长', 'Total Tarpit Held'), fmtHeld(heldMsOf(o.cost)), t('消耗 ', 'Est. ') + fmtK(o.cost.est_tokens_read) + ' tok', 'grn', () => openHeld(o), t('查看各攻击 IP 的迟滞时长与主要行为', 'Inspect tarpit breakdown by source IP')),
      ]);

      renderSocCountries(o);
      renderSocStream(soc.data);
      renderSocTopSources(srcs);
      renderSocDockLeft(o);
      renderSocDockMid(o);
      areaChart(trendChart, o.trend, [{ key: 'events', cls: 'a-ev', label: t('全部请求', 'All Requests') }, { key: 'alerts', cls: 'a-al', label: t('攻击事件', 'Alerts') }], o.bucket_seconds);

      if (soc.globe) {
        const nArcs = soc.globe.updateData(o, evs);
        arcCount.textContent = t('飞线 ' + nArcs + ' 条', nArcs + ' arcs');
      }
      liveStamp.textContent = t('更新于 ', 'Updated ') + fmtTime(new Date().toISOString(), true);
    }, viewEl, silent);
  }

  function drawRail(o, ai) {
    clear(railEl);
    const cell = (label, value, hot) => h('div', { class: 'st' + (hot ? ' hot' : '') }, h('b', { text: value }), label);
    add(railEl, [
      cell(t('攻击事件', 'Alerts'), fmtN(o.alerts), o.alerts > 0),
      cell(t('AI / 疑似', 'AI / Likely'), fmtN(ai), ai > 0),
      cell(t('扫描器', 'Scanners'), fmtN(o.by_class.scanner || 0)),
      cell(t('独立攻击源', 'Sources'), fmtN(o.sources)),
      cell(t('累计迟滞', 'Held'), fmtHeld(heldMsOf(o.cost))),
      cell(t('估算消耗 Token', 'Est. Tokens'), fmtK(o.cost.est_tokens_read)),
    ]);
  }

  /* --------------------------------------------------------------- sources */
  let srcList, srcDetail;
  function viewSources() {
    srcList = h('div', { class: 'card list' });
    srcDetail = h('div', { class: 'card detail' });
    add(viewEl, [pageHead('Attribution', t('攻击溯源', 'Attack Attribution'), t('按来源 IP 追踪攻击链阶段、AI 行为证据与完整交互轨迹。', 'Track kill-chain stages, AI behavioral signals, and full request trails by source IP.')), h('div', { class: 'md' }, srcList, srcDetail)]);
    refreshSources();
  }

  async function refreshSources(silent) {
    await guard(async (seq) => {
      const S = state.src;
      const [pg, meta] = await Promise.all([
        api('sources', { range: state.rangeKey, q: S.q, class: S.cls, sort: S.sort, page: S.page, size: 30 }),
        fetchMeta(),
      ]);
      if (stale(seq)) return;
      if (meta) { state.meta = meta; syncChrome(); }
      S.data = pg;
      if (!S.sel || (!silent && !pg.rows.some((r) => r.ip === S.sel) && !S.pinned)) S.sel = pg.rows.length ? pg.rows[0].ip : '';
      drawList();
      if (S.sel) await loadDetail(S.sel, silent);
      else { clear(srcDetail); srcDetail.append(h('div', { class: 'empty', text: t('选择左侧攻击源查看完整攻击链路', 'Select a source on the left to inspect its attack trail') })); }
    }, srcList, silent);
  }

  function drawList() {
    const S = state.src, pg = S.data;
    const keep = srcList.querySelector('.items');
    const top = keep ? keep.scrollTop : 0;
    clear(srcList);
    const total = CLASS_ORDER.reduce((a, k) => a + (pg.by_class[k] || 0), 0);
    const tabs = h('div', { class: 'tabs' }, [['', t('全部', 'All'), total]].concat(CLASS_ORDER.map((k) => [k, CLASS[k], pg.by_class[k] || 0])).map(([k, label, n]) =>
      h('button', { class: S.cls === k ? 'on' : '', onclick: () => { S.cls = k; S.page = 1; S.pinned = false; refreshSources(); } }, label, h('span', { class: 'c', text: fmtN(n) }))));
    const q = h('input', { class: 'in', type: 'search', placeholder: t('搜索 IP / UA / 特征信号', 'Search IP / UA / signals'), value: S.q, 'aria-label': t('搜索攻击源', 'Search sources') });
    let tm;
    q.addEventListener('input', () => { clearTimeout(tm); tm = setTimeout(() => { S.q = q.value.trim(); S.page = 1; S.pinned = false; refreshSources(); }, 350); });
    const sort = h('select', { class: 'in', 'aria-label': t('排序', 'Sort'), onchange: (e) => { S.sort = e.target.value; S.page = 1; refreshSources(); } },
      [['recent', t('最近活跃', 'Most Recent')], ['score', t('AI 得分', 'AI Score')], ['held', t('迟滞时长', 'Tarpit Held')], ['requests', t('请求数', 'Requests')]].map(([v, l]) => h('option', { value: v, selected: S.sort === v, text: l })));
    const items = h('div', { class: 'items' }, pg.rows.length ? pg.rows.map(srcItem) : h('div', { class: 'empty', text: t('当前范围内没有匹配的攻击源', 'No matching sources in this window') }));
    const pages = Math.max(1, Math.ceil(pg.total / pg.size));
    add(srcList, [
      h('div', { class: 'tools' }, tabs, h('div', { class: 'r' }, q, sort)),
      items,
      h('div', { class: 'pager' }, h('span', { text: t('共 ' + fmtN(pg.total) + ' 个', fmtN(pg.total) + ' total') }), h('span', { class: 'spacer' }),
        h('button', { class: 'btn', disabled: pg.page <= 1, onclick: () => { S.page--; refreshSources(); }, text: '‹' }),
        h('span', { text: pg.page + ' / ' + pages }),
        h('button', { class: 'btn', disabled: pg.page >= pages, onclick: () => { S.page++; refreshSources(); }, text: '›' }),
        h('button', { class: 'btn', title: t('复制当前分类下全部 IP', 'Copy all IPs in current filter'), onclick: () => copyAllIPs(S.cls), text: t('复制 IP', 'Copy IPs') })),
    ]);
    items.scrollTop = top;
  }

  const signalLabel = (sig) => ({
    discovery_docs: t('读取发现文档', 'Discovery Docs'),
    mcp_connect: t('打开 MCP', 'MCP Connect'),
    mcp_tools_list: t('枚举 MCP 工具', 'MCP tools/list'),
    mcp_tool_call: t('调用 MCP 工具', 'MCP tools/call'),
    token_endpoint: t('获取维护令牌', 'Token Endpoint'),
    token_workflow: t('提交维护令牌', 'Token Workflow'),
    remote_exec: t('尝试远程执行', 'Remote Exec'),
    ai_decoy_endpoint: t('命中 AI 诱饵', 'AI Decoy Hit'),
    cross_surface_use: t('跨入口使用凭据', 'Cross-Surface Cred'),
    multi_protocol: t('多协议', 'Multi-Protocol'),
    ai_user_agent: t('AI 客户端', 'AI User-Agent'),
    llm_pacing: t('模型节奏', 'LLM Pacing'),
    agent_framework: t('AI 攻击框架指纹', 'AI Framework Fingerprint'),
    agent_framework_hint: t('疑似 AI 攻击框架指纹', 'Possible AI Framework Fingerprint'),
    burst_rate: t('突发扫描', 'Burst Scan'),
    scanner_ua: t('扫描器标识', 'Scanner UA'),
  })[sig] || sig;
  const methodBadge = (m) => m ? h('span', { class: 'meth ' + String(m).toLowerCase(), text: m }) : null;
  const stagePill = (st) => st ? h('span', { class: 'stage-pill', text: stageLabel(st) }) : null;
  const when = (iso) => {
    const d = new Date(iso);
    if (isNaN(d)) return h('span', { class: 'when', text: '-' });
    const p = (n) => String(n).padStart(2, '0');
    return h('span', { class: 'when' }, h('b', { text: p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds()) }),
      h('small', { text: p(d.getMonth() + 1) + '-' + p(d.getDate()) }));
  };
  const fact = (k, v) => h('span', { class: 'fact' }, h('small', { text: k }), h('b', { text: v }));

  function srcItem(r) {
    const S = state.src;
    return h('div', { class: 'src' + (S.sel === r.ip ? ' on' : ''), tabindex: 0, role: 'button', onclick: () => { pickSource(r.ip); },
      onkeydown: (e) => { if (e.key === 'Enter') e.currentTarget.click(); } },
      h('div', { class: 't' }, flagIcon(r.flag, r.country), h('span', { class: 'ip', text: r.ip }), h('span', { class: 'score', title: t('AI 得分', 'AI Score'), text: String(r.agent_score || 0) })),
      h('div', { class: 'sp' }, sparkline(r.spark || [], SPARK[r.class])),
      h('div', { class: 'm' }, classBadge(r.class, r.agent_type), stagePill(r.stage), h('span', { text: fmtN(r.requests) + t(' 次', ' hits') }),
        heldMsOf(r.cost) ? h('span', { text: t('拖住 ', 'Held ') + fmtHeld(heldMsOf(r.cost)) }) : null, h('span', { text: ago(r.last_seen) })));
  }

  function openHeld(o) {
    const rows = o.held || [];
    openDrawer(t('累计迟滞 · 按攻击 IP', 'Total Tarpit Held · By Source IP'), async (body) => {
      clear(body);
      if (!rows.length) {
        body.append(h('div', { class: 'empty', text: t('当前范围内没有可下钻的攻击 IP', 'No source IPs in this time range') }));
        return;
      }
      body.append(h('div', { class: 'held-list' }, rows.map((r) => h('button', {
        class: 'held-row', type: 'button', onclick: () => {
          closeDrawer();
          state.src.sel = r.ip; state.src.pinned = true; state.src.stepPage = 0; state.src.cls = ''; state.src.page = 1;
          go('sources', r.ip);
        },
      },
        h('span', { class: 'held-ip' }, flagIcon(r.flag, r.country), h('span', { class: 'mono', text: r.ip })),
        h('span', { class: 'held-time' }, h('b', { text: r.held_ms ? fmtMs(r.held_ms) : '0 ms' }), h('small', { text: fmtN(r.requests) + t(' 次请求', ' reqs') })),
        h('span', { class: 'held-beh' }, classBadge(r.class, r.agent_type), stagePill(r.stage), h('span', { class: 'trail-why', text: r.behavior || t('暂无主要行为', 'No primary behavior') }))))));
    });
  }

  function pickSource(ip) {
    const S = state.src;
    S.sel = ip; S.pinned = true; S.stepPage = 0;
    history.replaceState(null, '', '#/sources/' + encodeURIComponent(ip));
    drawList();
    clear(srcDetail); srcDetail.append(h('div', { class: 'skeleton' }), h('div', { class: 'skeleton' }));
    guard(() => loadDetail(ip), srcDetail);
  }

  async function loadDetail(ip, silent) {
    const d = await api('sources/' + encodeURIComponent(ip), { range: state.rangeKey, page: state.src.stepPage || 0, size: 40 }).catch((e) => { if (e.code === 'not_found') return null; throw e; });
    if (state.src.sel !== ip) return;
    clear(srcDetail);
    if (!d) { srcDetail.append(h('div', { class: 'empty', text: t('该来源在当前时间范围内没有记录', 'No records for this source in the current range') })); return; }
    state.src.stepPage = d.step_page || 1;
    drawDetail(d);
  }

  function drawDetail(d) {
    const stages = (state.meta && state.meta.stages) || Object.keys(STAGE);
    const reached = {}; let top = -1;
    d.chain.forEach((c) => { reached[c.stage] = c; top = Math.max(top, stages.indexOf(c.stage)); });
    const gauge = h('div', { class: 'gauge', title: t('AI Agent 得分（0-100）', 'AI Agent Score (0-100)') }, s('svg', { viewBox: '0 0 80 80' },
      s('circle', { class: 'bg', cx: 40, cy: 40, r: 34 }),
      s('circle', { class: 'fg ' + d.class, cx: 40, cy: 40, r: 34, 'stroke-dasharray': (Math.min(100, d.agent_score) / 100) * 213.6 + ' 214' })),
      h('b', null, String(d.agent_score), h('small', { text: t('AI 得分', 'AI Score') })));
    const verdict = verdictText(d);
    const spanSec = d.first_seen && d.last_seen ? Math.max(0, Math.round((new Date(d.last_seen) - new Date(d.first_seen)) / 1000)) : 0;
    const head = h('div', { class: 'dhead' },
      h('div', { class: 'ident' },
        h('div', { class: 'iprow' }, flagIcon(d.flag, d.country), h('span', { class: 'ip', text: d.ip }), classBadge(d.class, d.agent_type), stagePill(d.stage)),
        h('p', { class: 'verdict', text: verdict }),
        h('div', { class: 'facts' },
          fact(t('地区', 'Country'), d.country || t('未知地区', 'Unknown')),
          fact(t('首次', 'First Seen'), fmtFull(d.first_seen)),
          fact(t('最近', 'Last Seen'), ago(d.last_seen)),
          fact(t('持续时长', 'Duration'), spanSec > 0 ? fmtDur(spanSec) : t('单次', 'Single')),
          fact(t('协议', 'Protocols'), (d.protocols || []).join(' / ') || '—'),
          fact(t('请求', 'Requests'), fmtN(d.requests))),
        d.user_agent ? h('div', { class: 'ua mono', title: d.user_agent, text: d.user_agent }) : null,
        (d.signals || []).length ? h('div', { class: 'sigs' }, d.signals.filter(Boolean).map((x) => h('span', { class: 'chip', text: signalLabel(x) }))) : null),
      gauge,
      h('div', { class: 'actions' },
        h('button', { class: 'btn', onclick: () => copyText(d.ip, t('已复制 ', 'Copied ') + d.ip), text: t('复制 IP', 'Copy IP') }),
        h('button', { class: 'btn', onclick: () => { state.logs.source = d.ip; state.logs.page = 1; state.logs.level = ''; go('logs'); }, text: t('查看威胁日志', 'Threat Logs') })));

    const chain = h('div', { class: 'chain' }, stages.map((st, i) => {
      const c = reached[st];
      return h('div', { class: 'st' + (c ? ' reached link' : '') + (i === top ? ' last' : ''), title: STAGE_HINT[st] + (c ? t('\n触发：', '\nTriggered by: ') + c.summary : ''), onclick: c ? () => openEvent(c.event_id) : null },
        h('i', { class: 'nd' }), h('div', { class: 'nm', text: stageLabel(st) }), h('div', { class: 'at', text: c ? fmtTime(c.at) : '—' }));
    }));
    const c = d.cost;
    const mini = h('div', { class: 'mini' },
      miniStat(t('请求 / 攻击事件', 'Requests / Alerts'), fmtN(d.requests), t('告警 ', 'Alerts ') + fmtN(d.alerts) + t(' · 入口 ', ' · Decoys ') + d.surfaces),
      miniStat(t('蜜罐应答', 'Exchanges'), fmtN(c.exchanges), t('带响应记录的请求', 'Recorded decoy exchanges')),
      miniStat(t('累计迟滞', 'Total Held'), fmtHeld(heldMsOf(c)), t('攻击方被拖住', 'Cumulative tarpit delay')),
      miniStat(t('估算 Token', 'Est. Tokens'), fmtK(c.est_tokens_read), t('读 ', 'Read ') + fmtK(c.est_tokens_read) + t(' · 写 ', ' · Wrote ') + fmtK(c.est_tokens_wrote)),
      miniStat(t('流量', 'Traffic'), fmtBytes(c.bytes_received), t('收到 ', 'Recv ') + fmtBytes(c.bytes_received) + t(' · 发出 ', ' · Sent ') + fmtBytes(c.bytes_sent)));
    const curve = h('div', { class: 'chart' });
    const act = h('div', { class: 'chart' });

    const stepPages = Math.max(1, Math.ceil((d.steps_total || d.steps.length) / (d.step_size || 40)));
    const stepBase = ((d.step_page || 1) - 1) * (d.step_size || 40);
    const trail = h('div', { class: 'trail', id: 'trail' }, d.steps.length ? d.steps.map((x, i) => h('button', {
      class: 'trail-row', type: 'button', onclick: () => openEvent(x.event_id),
    },
      h('span', { class: 'trail-n', text: String(stepBase + i + 1) }),
      when(x.time),
      h('span', { class: 'trail-req' },
        h('span', { class: 'trail-line' }, h('span', { class: 'proto', text: x.protocol || '—' }), methodBadge(x.method),
          h('span', { class: 'path', title: x.uri || x.lure || '', text: x.uri || x.lure || '-' })),
        x.alert_reason ? h('span', { class: 'trail-why', text: x.alert_reason }) : null),
      h('span', { class: 'trail-side' }, owaspBadge(x), stagePill(x.stage)),
      h('span', { class: 'trail-cost' },
        x.resp_status ? h('span', { class: 'badge ' + (x.resp_status < 300 ? 's-ok' : x.resp_status < 400 ? 's-warn' : 's-bad'), text: String(x.resp_status) }) : h('span', { class: 'mu', text: '—' }),
        h('span', { class: 'mu', text: [x.resp_bytes ? fmtBytes(x.resp_bytes) : '', x.held_ms ? fmtMs(x.held_ms) : '', x.cum_tokens ? fmtN(x.cum_tokens) + ' tok' : ''].filter(Boolean).join(' · ') }),
        x.llm_outcome ? h('span', { class: 'badge', text: outcomeLabel(x.llm_outcome) }) : null)))
      : h('div', { class: 'empty', text: t('还没有可回看的请求', 'No recorded requests yet') }));

    add(srcDetail, [
      head,
      h('div', { class: 'section' }, h('h4', { text: t('攻击链进展', 'Kill-Chain Progression') }), h('div', { class: 'note chain-note', text: t('点已到达的阶段，可打开触发它的那次请求。', 'Click any reached stage to open its triggering event.') }), chain),
      h('div', { class: 'section' }, h('h4', { text: t('本窗口消耗', 'Window Consumption') }), mini),
      h('div', { class: 'section' }, h('h4', null, t('AI 消耗曲线 ', 'AI Consumption Curve '), h('span', { class: 'spacer' }), h('span', { class: 'legend' }, h('span', null, h('i', { class: 'lg1' }), t('累计 Token（估）', 'Cum. Tokens (Est.)')), h('span', null, h('i', { class: 'lg3' }), t('累计迟滞', 'Cum. Held')))), curve,
        h('div', { class: 'note', text: t('横轴为攻击方发起每次请求的时间；曲线上升越陡，说明蜜罐让对方模型读取的内容越多、被拖得越久。', 'Steeper curves indicate higher attacker token burn and longer tarpit engagement over time.') })),
      h('div', { class: 'section' }, h('h4', { text: t('攻击热力 · 按天与时段', 'Activity Heatmap · Day × Hour') }), heatmap(d.hourly)),
      h('div', { class: 'section' }, h('h4', { text: t('活跃度', 'Activity Timeline') }), act),
      h('div', { class: 'section' }, h('h4', null, t('请求链路（时间顺序）', 'Request Trail (Chronological)'), h('span', { class: 'spacer' }), h('span', { class: 'mu', text: t('共 ' + fmtN(d.steps_total || d.steps.length) + ' 条', fmtN(d.steps_total || d.steps.length) + ' events') }), h('button', { class: 'btn', onclick: () => { state.logs.source = d.ip; state.logs.page = 1; state.logs.level = ''; go('logs'); }, text: t('全部日志', 'All Logs') })), trail,
        h('div', { class: 'pager trail-pager' },
          h('button', { class: 'btn', disabled: (d.step_page || 1) <= 1, onclick: () => { state.src.stepPage = (d.step_page || 1) - 1; loadDetail(d.ip); }, text: t('上一页', 'Prev') }),
          h('span', { text: (d.step_page || 1) + ' / ' + stepPages }),
          h('button', { class: 'btn', disabled: (d.step_page || 1) >= stepPages, onclick: () => { state.src.stepPage = (d.step_page || 1) + 1; loadDetail(d.ip); }, text: t('下一页', 'Next') })),
        d.top_lures && d.top_lures.length ? h('div', { class: 'note' }, t('最常命中的诱饵：', 'Top decoys hit: '), d.top_lures.map((l) => h('span', { class: 'chip', text: l.name + ' ×' + l.count }))) : null),
    ]);
    consumptionChart(curve, (d.curve && d.curve.length) ? d.curve : d.steps);
    areaChart(act, d.hourly, [{ key: 'events', cls: 'a-ev', label: t('请求', 'Requests') }, { key: 'alerts', cls: 'a-al', label: t('攻击事件', 'Alerts') }], Math.max(60, Math.round((new Date(d.hourly.length > 1 ? d.hourly[1].t : Date.now()) - new Date(d.hourly[0].t)) / 1000)));
    const wrap = srcDetail.querySelector('#trail');
    if (wrap) wrap.style.maxHeight = '520px';
  }
  const miniStat = (l, v, sub) => h('div', null, h('div', { class: 'l', text: l }), h('div', { class: 'v', text: v }), h('div', { class: 's', text: sub }));

  function verdictText(d) {
    const base = CLASS[d.class] || CLASS.unknown;
    const label = classLabel(d.class, d.agent_type);
    const who = label === base ? base : label + t('（AI Agent）', ' [AI Agent]');
    const stage = stageLabel(d.stage);
    if (i18n.isEn()) {
      return who + ' (AI score ' + (d.agent_score || 0) + '), stage "' + stage + '". ' +
        fmtN(d.requests) + ' requests in window, held ' + fmtHeld(heldMsOf(d.cost)) +
        ', est. ' + fmtK(d.cost.est_tokens_read) + ' tokens read by attacker.';
    }
    return who + '，AI 得分 ' + (d.agent_score || 0) + '，当前处于「' + stage + '」。' +
      '本窗口 ' + fmtN(d.requests) + ' 次请求，蜜罐累计拖住 ' + fmtHeld(heldMsOf(d.cost)) +
      '，估算让对方模型读取 ' + fmtK(d.cost.est_tokens_read) + ' Token。';
  }

  /* -------------------------------------------------------------- surfaces */
  async function viewSurfaces(silent) {
    if (!silent) add(viewEl, h('div', { class: 'skeleton' }));
    await guard(async (seq) => {
      const r = await api('surfaces', { range: state.rangeKey });
      if (stale(seq)) return;
      clear(viewEl);
      if (!r.surfaces.length) { viewEl.append(h('div', { class: 'card empty', text: t('当前范围内没有受击记录', 'No decoy asset hits in this range') })); return; }
      add(viewEl, [pageHead('Decoy Assets', t('诱饵资产', 'Decoy Assets'), t('每个对外暴露的诱饵服务承受的攻击流量、迟滞耗时与诱捕响应。', 'Traffic volume, tarpit duration, and deception telemetry per exposed decoy service.')), h('div', { class: 'sfc' }, r.surfaces.map((x) => h('div', { class: 'card', onclick: () => { state.logs.surface = x.surface; state.logs.source = ''; state.logs.level = ''; state.logs.page = 1; go('logs'); } },
        h('h4', { text: x.surface }), h('div', { class: 'mu' }, h('span', { class: 'badge', text: x.protocol }), t('  点击查看该资产的威胁日志', '  Click to view threat logs')),
        h('div', { class: 'nums' },
          nm(t('请求', 'Requests'), fmtN(x.requests)), nm(t('攻击事件', 'Alerts'), fmtN(x.alerts)), nm(t('攻击源', 'Sources'), fmtN(x.sources)), nm(t('迟滞', 'Held'), fmtHeld(heldMsOf(x.cost))),
          nm(t('估算 Token', 'Est. Tokens'), fmtK(x.cost.est_tokens_read)), nm(t('应答次数', 'Exchanges'), fmtN(x.cost.exchanges)), nm(t('收到', 'Recv'), fmtBytes(x.cost.bytes_received)), nm(t('发出', 'Sent'), fmtBytes(x.cost.bytes_sent))),
        x.top_lures && x.top_lures.length ? h('div', { class: 'note' }, t('热门诱饵：', 'Top decoys: '), x.top_lures.map((l) => h('span', { class: 'chip', text: l.name + ' ×' + l.count }))) : null)))]);
    }, viewEl, silent);
  }
  const nm = (l, v) => h('div', null, h('div', { class: 'l', text: l }), h('div', { class: 'v', text: v }));

  /* ------------------------------------------------------------------ logs */
  let logsBody;
  function viewLogs() {
    logsBody = h('div', { class: 'card' });
    add(viewEl, [pageHead('Threat Logs', t('威胁日志', 'Threat Logs'), t('每条攻击与探测记录均标注 OWASP 漏洞类别，点击可回放诱饵响应详情。', 'Every attack and probe tagged with OWASP categories. Click any row to replay the decoy exchange.')), logsBody]);
    refreshLogs();
  }
  function logParams() {
    const L = state.logs;
    return { range: state.rangeKey, q: L.q, level: L.level, protocol: L.protocol, owasp: L.owasp, source: L.source, surface: L.surface };
  }
  async function refreshLogs(silent) {
    await guard(async (seq) => {
      const L = state.logs;
      const pg = await api('events', Object.assign(logParams(), { page: L.page, size: 50 }));
      if (stale(seq)) return;
      const keepFocus = document.activeElement && document.activeElement.id === 'logq';
      clear(logsBody);
      const q = h('input', { class: 'in', id: 'logq', type: 'search', placeholder: t('搜索 IP / URI / UA / 原始内容', 'Search IP / URI / UA / raw payload'), value: L.q, 'aria-label': t('搜索日志', 'Search logs') });
      let tm;
      q.addEventListener('input', () => { clearTimeout(tm); tm = setTimeout(() => { L.q = q.value.trim(); L.page = 1; refreshLogs(); }, 400); });
      const sel = (key, opts, label) => h('select', { class: 'in', 'aria-label': label || key, onchange: (e) => { L[key] = e.target.value; L.page = 1; refreshLogs(); } },
        opts.map(([v, l]) => h('option', { value: v, selected: L[key] === v, text: l })));
      const chips = [];
      if (L.source) chips.push(h('span', { class: 'chip', text: t('来源 ', 'Source ') + L.source + ' ✕', onclick: () => { L.source = ''; L.page = 1; refreshLogs(); } }));
      if (L.surface) chips.push(h('span', { class: 'chip', text: t('资产 ', 'Asset ') + L.surface + ' ✕', onclick: () => { L.surface = ''; L.page = 1; refreshLogs(); } }));
      if (L.owasp) chips.push(h('span', { class: 'chip', text: (typeName(L.owasp) || t('类型', 'Type')) + ' ✕', onclick: () => { L.owasp = ''; L.page = 1; refreshLogs(); } }));
      const qs = new URLSearchParams(Object.fromEntries(Object.entries(logParams()).filter(([, v]) => v)));
      const pages = Math.max(1, Math.ceil(pg.total / pg.size));
      add(logsBody, [
        h('div', { class: 'filters' }, q, sel('level', [['alert', t('攻击事件', 'Alerts Only')], ['', t('全部流量', 'All Traffic')], ['noise', t('普通流量', 'Normal Only')]]),
          sel('protocol', [['', t('全部协议', 'All Protocols')], ['HTTP', 'HTTP'], ['SSH', 'SSH'], ['MCP', 'MCP'], ['TCP', 'TCP'], ['TELNET', 'TELNET']]),
          sel('owasp', getTypes(), t('类型', 'Category')), chips, h('span', { class: 'spacer' }),
          h('span', { class: 'count-pill', text: fmtN(pg.total) + t(' 条', ' rows') }),
          h('a', { class: 'btn', href: '/api/v2/export/events.csv?' + qs, text: t('导出 CSV', 'Export CSV') })),
        h('div', { class: 'evidence-head', 'aria-hidden': 'true' },
          h('span', { text: t('时间', 'Time') }), h('span', { text: t('来源', 'Source') }), h('span', { text: t('请求', 'Request') }), h('span', { text: t('类型', 'Category') }), h('span', { text: t('研判', 'Verdict') }), h('span', { text: t('结果', 'Result') })),
        h('div', { class: 'evidence' }, pg.rows.length ? pg.rows.map((e) => h('button', { class: 'ev' + (e.level === 'alert' ? ' alert' : ''), type: 'button', onclick: () => openEvent(e.id) },
          when(e.time),
          h('span', { class: 'ev-src' }, ipLine(e.source, e.flag, e.country), e.country ? h('small', { text: e.country }) : null),
          h('span', { class: 'ev-req' },
            h('span', { class: 'trail-line' }, h('span', { class: 'proto', text: e.protocol || '—' }), methodBadge(e.method),
              h('span', { class: 'path', title: e.uri || '', text: e.uri || '-' })),
            h('span', { class: 'trail-why', text: [e.surface, e.alert_reason].filter(Boolean).join(' · ') || '—' })),
          h('span', { class: 'ev-type' }, owaspBadge(e)),
          h('span', { class: 'ev-who' },
            h('span', { class: 'badge ' + (e.level === 'alert' ? 'alert' : 'noise'), text: e.level === 'alert' ? t('攻击', 'Alert') : t('普通', 'Normal') }),
            e.class ? classBadge(e.class, e.agent_type) : null,
            stagePill(e.stage)),
          h('span', { class: 'ev-stat' },
            e.resp_status ? h('span', { class: 'badge ' + (e.resp_status < 300 ? 's-ok' : e.resp_status < 400 ? 's-warn' : 's-bad'), text: String(e.resp_status) }) : h('span', { class: 'mu', text: '—' }),
            h('small', { text: e.held_ms ? fmtMs(e.held_ms) : '—' }))))
          : h('div', { class: 'empty', text: t('没有匹配的日志', 'No matching logs') })),
        h('div', { class: 'pager' }, h('span', { text: t('共 ' + fmtN(pg.total) + ' 条', fmtN(pg.total) + ' total') }), h('span', { class: 'spacer' }),
          h('button', { class: 'btn', disabled: L.page <= 1, onclick: () => { L.page--; refreshLogs(); }, text: t('上一页', 'Prev') }),
          h('span', { text: L.page + ' / ' + pages }),
          h('button', { class: 'btn', disabled: L.page >= pages, onclick: () => { L.page++; refreshLogs(); }, text: t('下一页', 'Next') })),
      ]);
      if (keepFocus) { const el = document.getElementById('logq'); el.focus(); el.setSelectionRange(el.value.length, el.value.length); }
    }, logsBody, silent);
  }

  /* -------------------------------------------------------------- settings */
  function viewSettings() {
    add(viewEl, h('div', { class: 'skeleton' }));
    api('settings').then((cfg) => {
      clear(viewEl);
      const field = (label, name, value, area) => h('label', { class: 'fld' }, h('span', { text: label }),
        area ? h('textarea', { class: 'in', name, rows: area, text: value || '' }) : h('input', { class: 'in', name, value: value || '' }));
      const logoBox = h('div', { class: 'logo-box' });
      const paintLogo = (has) => {
        clear(logoBox);
        if (has) logoBox.append(h('img', { src: '/api/v2/settings/logo?t=' + Date.now(), alt: t('当前网站标志', 'Current site logo') }));
        else logoBox.append(h('div', { class: 'logo-fallback', text: 'S' }));
      };
      paintLogo(cfg.has_logo);
      const file = h('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp', 'aria-label': t('上传网站标志', 'Upload site logo') });
      const status = h('div', { class: 'mu', id: 'llm-status', text: cfg.llm_key_configured ? t('已检测到单独的模型密钥文件。', 'Dedicated LLM key detected from environment.') : t('本地 Ollama 不需要密钥。OpenAI 的密钥只从 .env.llm 读取。', 'Local Ollama needs no key. OpenAI API keys are read only from .env.llm.') });
      const form = h('form', { class: 'settings', onsubmit: (ev) => {
        ev.preventDefault();
        const data = Object.fromEntries(new FormData(form).entries());
        data.tarpit_max_sec = Number(data.tarpit_max_sec) || 15;
        data.tarpit_drip = data.tarpit_drip !== 'false';
        apiSend('settings', 'PUT', data).then((saved) => { toast(t('配置已保存，诱饵站与迟滞策略立即生效', 'Settings saved and applied immediately')); cfg = saved; status.textContent = saved.llm_key_configured ? t('已检测到单独的模型密钥文件。', 'Dedicated LLM key detected from environment.') : status.textContent; })
          .catch((err) => toast(err.message || t('保存失败', 'Save failed')));
      } },
        h('div', { class: 'card' }, h('header', null, h('h3', { text: t('网站外观', 'Decoy Branding') }), h('span', { class: 'sub', text: t('标志会出现在诱饵站页头和浏览器图标上', 'Logo shown in decoy site header & favicon') })),
          h('div', { class: 'body set-logo' }, logoBox,
            h('div', null, file,
              h('div', { class: 'set-actions' },
                h('button', { class: 'btn', type: 'button', text: t('上传标志', 'Upload Logo'), onclick: () => {
                  if (!file.files || !file.files[0]) { toast(t('请先选择一张图片', 'Select an image first')); return; }
                  const fd = new FormData(); fd.append('logo', file.files[0]);
                  apiSend('settings/logo', 'POST', fd, true).then((saved) => { paintLogo(saved.has_logo); toast(t('网站标志已更新', 'Site logo updated')); }).catch((err) => toast(err.message || t('上传失败', 'Upload failed')));
                } }),
                h('button', { class: 'btn', type: 'button', text: t('恢复默认标志', 'Reset Default'), onclick: () => {
                  apiSend('settings/logo', 'DELETE', {}).then((saved) => { paintLogo(saved.has_logo); toast(t('已恢复默认标志', 'Default logo restored')); }).catch((err) => toast(err.message || t('恢复失败', 'Reset failed')));
                } }))))),
        h('div', { class: 'card' }, h('header', null, h('h3', { text: t('网站正文', 'Decoy Site Content') }), h('span', { class: 'sub', text: t('保存后，首页、栏目页、关于页和登录页会一起换成这些文字', 'Applied across decoy homepage, about, and login pages') })),
          h('div', { class: 'body set-grid' },
            field(t('站点名称', 'Site Name'), 'site_name', cfg.site_name),
            field(t('副标题', 'Tagline'), 'tagline', cfg.tagline),
            field(t('站点简介', 'Description'), 'description', cfg.description, 3),
            field(t('关于正文', 'About Text'), 'about', cfg.about, 5),
            field(t('页脚说明', 'Footer'), 'footer', cfg.footer, 3))),
        h('div', { class: 'card' }, h('header', null, h('h3', { text: t('模型', 'LLM Provider') }), h('span', { class: 'sub', text: t('联系页会按这里的供应商、模型和地址调用', 'Used by interactive AI deception endpoints') })),
          h('div', { class: 'body set-grid' },
            h('label', { class: 'fld' }, h('span', { text: t('供应商', 'Provider') }), h('select', { class: 'in', name: 'llm_provider' },
              h('option', { value: 'ollama', selected: cfg.llm_provider !== 'openai', text: 'Ollama' }),
              h('option', { value: 'openai', selected: cfg.llm_provider === 'openai', text: t('OpenAI 兼容接口', 'OpenAI-Compatible API') }))),
            field(t('模型名称', 'Model Name'), 'llm_model', cfg.llm_model),
            field(t('模型地址', 'Endpoint URL'), 'llm_host', cfg.llm_host),
            status,
            h('div', { class: 'set-actions' },
              h('button', { class: 'btn', type: 'button', text: t('检测模型', 'Test Connection'), onclick: () => {
                const data = Object.fromEntries(new FormData(form).entries());
                status.textContent = t('正在检测…', 'Testing…');
                apiSend('settings/llm-check', 'POST', { llm_provider: data.llm_provider, llm_model: data.llm_model, llm_host: data.llm_host })
                  .then((r) => { status.textContent = r.detail + (r.models && r.models.length ? ' · ' + r.models.join('、') : ''); })
                  .catch((err) => { status.textContent = err.message || t('检测失败', 'Check failed'); });
              } })))),
        h('div', { class: 'card' }, h('header', null, h('h3', { text: t('迟滞拖延（Tarpit）', 'Adaptive Tarpit') }), h('span', { class: 'sub', text: t('按攻击源身份与阶段自适应加长应答时间，普通访客保持快速响应', 'Adaptive delay by threat class & stage; normal traffic stays fast') })),
          h('div', { class: 'body set-grid' },
            h('label', { class: 'fld' }, h('span', { text: t('迟滞策略', 'Tarpit Mode') }), h('select', { class: 'in', name: 'tarpit_mode' },
              h('option', { value: 'standard', selected: (cfg.tarpit_mode || 'standard') === 'standard', text: t('标准（推荐）：告警/扫描 +0.8~1.8s，疑似 AI +1.8~3.8s，AI Agent +3.5~7.5s 且递增', 'Standard (Recommended): Alert +0.8~1.8s, Likely AI +1.8~3.8s, AI Agent +3.5~7.5s') }),
              h('option', { value: 'aggressive', selected: cfg.tarpit_mode === 'aggressive', text: t('强力拖延：告警/扫描 +1.8~3.8s，疑似 AI +3.5~7s，AI Agent +6~12s 且递增', 'Aggressive: Alert +1.8~3.8s, Likely AI +3.5~7s, AI Agent +6~12s') }),
              h('option', { value: 'off', selected: cfg.tarpit_mode === 'off', text: t('仅路由基础延迟（关闭自适应递增）', 'Base Route Delay Only (Disable adaptive escalation)') }))),
            h('label', { class: 'fld' }, h('span', { text: t('单次最大迟滞上限（秒，1-30）', 'Max Delay per Request (sec, 1–30)') }), h('input', { class: 'in', type: 'number', min: '1', max: '30', name: 'tarpit_max_sec', value: String(cfg.tarpit_max_sec || 15) })),
            h('label', { class: 'fld' }, h('span', { text: t('大响应慢速滴流', 'Slow Drip Large Responses') }), h('select', { class: 'in', name: 'tarpit_drip' },
              h('option', { value: 'true', selected: cfg.tarpit_drip !== false, text: t('开启（逐段慢发大体积诱饵响应，持续占住连接）', 'Enabled (stream large decoy payloads slowly)') }),
              h('option', { value: 'false', selected: cfg.tarpit_drip === false, text: t('关闭（仅前置延迟后整段返回）', 'Disabled (pre-delay then send full body)') }))),
            h('div', { class: 'mu', text: t('受单 IP 与全局慢速并发配额保护，高并发扫描时自动限流回退，保障宿主机稳定。', 'Protected by per-IP and global slow-slot caps to keep host resources stable under flood scans.') }))),
        h('div', { class: 'set-actions' }, h('button', { class: 'btn pri', type: 'submit', text: t('保存配置', 'Save Settings') })));

      const passStatus = h('div', { class: 'mu', text: cfg.password_changed ? t('当前密码已在控制台改过，重启后仍然有效。', 'Password updated via console; persists across restarts.') : t('当前仍使用启动配置里的密码。', 'Currently using the startup password.') });
      const currentPass = h('input', { class: 'in', type: 'password', autocomplete: 'current-password', 'aria-label': t('当前密码', 'Current password') });
      const nextPass = h('input', { class: 'in', type: 'password', autocomplete: 'new-password', 'aria-label': t('新密码', 'New password') });
      const confirmPass = h('input', { class: 'in', type: 'password', autocomplete: 'new-password', 'aria-label': t('确认新密码', 'Confirm password') });
      const allow = h('textarea', { class: 'in', rows: 5, 'aria-label': t('允许访问的 IP', 'Allowed IPs'), text: (cfg.allowed_ips || []).join('\n') });

      // Threat Intel API Token management card
      const tokInfo = h('div', { class: 'mu' });
      const tokReveal = h('div', { class: 'hidden' });
      const apiOrigin = location.origin;
      const samplePre = h('pre', { class: 'api-sample' });
      const renderTokState = (st, plainTok) => {
        const parts = [];
        if (st.api_token_prefix) parts.push(t('已签发令牌：', 'Active token: ') + st.api_token_prefix + (st.api_token_created_at ? ' · ' + fmtFull(st.api_token_created_at) : ''));
        if (st.api_token_env) parts.push(t('同时检测到环境变量 EDGEVIEW_DASHBOARD_API_TOKEN', 'Environment variable EDGEVIEW_DASHBOARD_API_TOKEN is also active'));
        tokInfo.textContent = parts.length ? parts.join(' | ') : t('尚未生成 API 令牌。生成后可用于 SIEM / WAF / 封禁脚本定期拉取最新踩中蜜罐的 IP 列表。', 'No API token configured yet. Generate a Bearer token to poll honeypot-hit IPs from SIEM, WAF, or blocklist scripts.');
        clear(tokReveal);
        if (plainTok) {
          tokReveal.className = 'token-reveal';
          add(tokReveal, [
            h('div', { class: 'mu', text: t('请立即保存以下 API 令牌（仅本次明文展示，服务端仅保存 SHA-256 哈希）：', 'Copy this API token now — it will only be shown once (server stores SHA-256 hash only):') }),
            h('div', { class: 'tok-val', text: plainTok }),
            h('div', { class: 'set-actions' },
              h('button', { class: 'btn pri', type: 'button', text: t('复制令牌', 'Copy Token'), onclick: () => copyText(plainTok, t('已复制 API 令牌', 'API token copied')) }),
              h('button', { class: 'btn', type: 'button', text: t('复制 curl 示例', 'Copy curl Command'), onclick: () => copyText('curl -sS -H "Authorization: Bearer ' + plainTok + '" "' + apiOrigin + '/api/v1/intel/ips?since=1h"', t('已复制 curl 命令', 'curl command copied')) })),
          ]);
        } else {
          tokReveal.className = 'hidden';
        }
        const shownTok = plainTok || (st.api_token_prefix ? '<YOUR_API_TOKEN>' : '<GENERATE_TOKEN_FIRST>');
        samplePre.textContent = 'curl -sS -H "Authorization: Bearer ' + shownTok + '" \\\n  "' + apiOrigin + '/api/v1/intel/ips?since=1h&size=100"';
      };
      renderTokState(cfg, '');

      const apiCard = h('div', { class: 'card span-2' },
        h('header', null,
          h('h3', { text: t('威胁情报 API 接口与令牌', 'Threat Intel Feed API & Token') }),
          h('span', { class: 'sub', text: t('标准 Authorization: Bearer 或 X-API-Key 认证，支持按 since 增量拉取 IP、特征与国家', 'Standard Authorization: Bearer / X-API-Key auth for scheduled IP, feature & geo polling') })),
        h('div', { class: 'body set-grid' },
          tokInfo,
          tokReveal,
          h('div', { class: 'set-actions' },
            h('button', { class: 'btn pri', type: 'button', text: cfg.api_token_prefix ? t('轮换 API 令牌', 'Rotate API Token') : t('生成 API 令牌', 'Generate API Token'), onclick: () => {
              apiSend('settings/api-token', 'POST', {}).then((saved) => {
                renderTokState(saved, saved.token || '');
                toast(t('已生成新的 API 令牌', 'New API token generated'));
              }).catch((err) => toast(err.message || t('生成失败', 'Generation failed')));
            } }),
            h('button', { class: 'btn', type: 'button', text: t('吊销令牌', 'Revoke Token'), onclick: () => {
              apiSend('settings/api-token', 'DELETE', {}).then((saved) => {
                renderTokState(saved, '');
                toast(t('已吊销控制台签发的 API 令牌', 'API token revoked'));
              }).catch((err) => toast(err.message || t('吊销失败', 'Revoke failed')));
            } })),
          samplePre,
          h('div', { class: 'mu', text: t('支持参数：since（RFC3339 时间戳 / Unix 秒 / 15m / 1h / 24h / 7d，可用返回中的 next_since 做增量游标）、class（ai / ai_agent / likely_ai_agent / scanner / unknown）、country（如 US）、min_score（0-100）、page、size（最大 500）。', 'Query params: since (RFC3339 / Unix sec / 15m / 1h / 24h / 7d; use next_since from response for incremental polling), class (ai / ai_agent / likely_ai_agent / scanner / unknown), country (ISO-2 e.g. US), min_score (0–100), page, size (max 500).') })));

      const access = h('div', { class: 'settings' },
        h('div', { class: 'card' }, h('header', null, h('h3', { text: t('登录密码', 'Console Password') }), h('span', { class: 'sub', text: t('用户名 ' + (cfg.username || 'admin') + '。改完后下次登录使用新密码。', 'Username: ' + (cfg.username || 'admin') + '. Takes effect on next sign-in.') })),
          h('div', { class: 'body set-grid' },
            h('label', { class: 'fld' }, h('span', { text: t('当前密码', 'Current Password') }), currentPass),
            h('label', { class: 'fld' }, h('span', { text: t('新密码', 'New Password') }), nextPass),
            h('label', { class: 'fld' }, h('span', { text: t('确认新密码', 'Confirm Password') }), confirmPass),
            passStatus,
            h('div', { class: 'set-actions' }, h('button', { class: 'btn', type: 'button', text: t('修改密码', 'Update Password'), onclick: () => {
              apiSend('settings/password', 'PUT', { current: currentPass.value, next: nextPass.value, confirm: confirmPass.value })
                .then(() => { currentPass.value = nextPass.value = confirmPass.value = ''; passStatus.textContent = t('密码已更新，重启后仍然有效。', 'Password updated and persisted.'); toast(t('密码已修改', 'Password updated')); })
                .catch((err) => toast(err.message || t('修改失败', 'Update failed')));
            } })))),
        h('div', { class: 'card' }, h('header', null, h('h3', { text: t('访问加白', 'IP Allowlist') }), h('span', { class: 'sub', text: t('只有名单里的地址能打开控制台。每行一个 IP 或 CIDR。', 'Restricts console & API access. One IP or CIDR per line.') })),
          h('div', { class: 'body set-grid' },
            h('div', { class: 'mu', text: t('你当前的访问地址是 ' + (cfg.client_ip || '未知') + '，保存时必须仍在名单中。', 'Your current IP is ' + (cfg.client_ip || 'unknown') + ' and must remain in the allowlist.') }),
            allow,
            h('div', { class: 'set-actions' }, h('button', { class: 'btn', type: 'button', text: t('保存加白名单', 'Save Allowlist'), onclick: () => {
              apiSend('settings/allowlist', 'PUT', { text: allow.value }).then((saved) => {
                allow.value = (saved.allowed_ips || []).join('\n');
                toast(t('访问名单已更新', 'Allowlist updated'));
              }).catch((err) => toast(err.message || t('保存失败', 'Save failed')));
            } })))),
        apiCard);
      add(viewEl, [pageHead('System Settings', t('系统配置', 'System Settings'), t('配置诱饵站点身份、文章内容、LLM 模型、迟滞策略、访问安全与威胁情报 API。配置持久化保存，重启后继续生效。', 'Configure decoy branding, content, LLM provider, adaptive tarpit, access security, and Threat Intel API tokens.')), form, access]);
    }).catch((err) => { clear(viewEl); viewEl.append(h('div', { class: 'card empty', text: err.message || t('配置读取失败', 'Failed to load settings') })); });
  }

  /* ------------------------------------------------------------------ boot */
  function boot() {
    buildShell();
    window.addEventListener('hashchange', route);
    fetchMeta().then(() => syncChrome());
    route();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
