'use strict';
(() => {
  let cur = 'zh';
  try {
    const saved = localStorage.getItem('ev.lang');
    if (saved === 'en' || saved === 'zh') cur = saved;
  } catch (e) { /* ignore */ }

  function syncDocLang() {
    document.documentElement.lang = cur === 'en' ? 'en' : 'zh-CN';
  }
  syncDocLang();

  function setLang(next) {
    cur = next === 'en' ? 'en' : 'zh';
    try { localStorage.setItem('ev.lang', cur); } catch (e) { /* ignore */ }
    syncDocLang();
    return cur;
  }

  const t = (zh, en) => (cur === 'en' ? en : zh);
  const isEn = () => cur === 'en';
  const lang = () => cur;

  function applyLoginPage() {
    if (!document.body || !document.body.classList.contains('login')) return;
    document.title = t('EdgeView · 登录', 'EdgeView · Sign In');
    for (const el of document.querySelectorAll('[data-zh][data-en]')) {
      el.textContent = cur === 'en' ? el.dataset.en : el.dataset.zh;
    }
    const btn = document.getElementById('login-lang-btn');
    if (btn) btn.textContent = cur === 'en' ? '中文' : 'EN';
  }

  document.addEventListener('DOMContentLoaded', () => {
    const btn = document.getElementById('login-lang-btn');
    if (btn) {
      btn.addEventListener('click', () => {
        setLang(cur === 'en' ? 'zh' : 'en');
        applyLoginPage();
      });
      applyLoginPage();
    }
  });

  window.__i18n = { lang, setLang, isEn, t, applyLoginPage };
})();
