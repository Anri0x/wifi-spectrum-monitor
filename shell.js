/* Shared UI shell, navigation, theme, i18n & live status for dedicated pages */
(() => {
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const store = {
    get: (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } },
    set: (k, v) => localStorage.setItem(k, JSON.stringify(v)),
  };

  const NAV_ITEMS = [
    { id: 'home', href: '/', key: 'nav.home', icon: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>' },
    { id: 'doctor', href: '/doctor', key: 'nav.doctor', icon: '<path d="M4.8 2.3A.3.3 0 1 0 5 2H4a2 2 0 0 0-2 2v5a6 6 0 0 0 6 6v0a6 6 0 0 0 6-6V4a2 2 0 0 0-2-2h-1a.2.2 0 1 0 .3.3"/><path d="M8 15v1a6 6 0 0 0 6 6v0a6 6 0 0 0 6-6v-4"/><circle cx="20" cy="10" r="2"/>' },
    { id: 'isp', href: '/isp-report', key: 'nav.isp', icon: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5"/>' },
    { id: 'heatmap', href: '/heatmap', key: 'nav.heatmap', icon: '<polygon points="1 6 1 22 8 18 16 22 23 18 23 2 16 6 8 2 1 6"/><line x1="8" y1="2" x2="8" y2="18"/><line x1="16" y1="6" x2="16" y2="22"/>' },
    { id: 'qr', href: '/wifi-qr', key: 'nav.qr', icon: '<rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/><path d="M14 14h3v3h-3zM18 18h3v3h-3zM14 19h2v2h-2zM19 14h2v2h-2z"/>' },
    { id: 'gaming', href: '/gaming', key: 'nav.gaming', icon: '<line x1="6" y1="12" x2="10" y2="12"/><line x1="8" y1="10" x2="8" y2="14"/><line x1="15" y1="13" x2="15.01" y2="13"/><line x1="18" y1="11" x2="18.01" y2="11"/><rect x="2" y="6" width="20" height="12" rx="4"/>' },
    { id: 'dns', href: '/dns', key: 'nav.dns', icon: '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>' },
    { id: 'cameras', href: '/cameras', key: 'nav.cameras', icon: '<path d="M23 19a2 2 0 0 1-2 2H3a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4l2-3h6l2 3h4a2 2 0 0 1 2 2z"/><circle cx="12" cy="13" r="4"/>' },
  ];

  const codes = (window.LANGS || [{ code: 'en', name: 'English', short: 'EN' }]).map((l) => l.code);
  const guess = (navigator.language || 'en').slice(0, 2);
  let lang = store.get('lang', codes.includes(guess) ? guess : 'en');
  if (!codes.includes(lang)) lang = 'en';

  const langCbs = [];
  const themeCbs = [];
  const metricsCbs = [];
  let latestMetrics = null;

  const t = (key, ...args) => {
    const table = window.I18N || { en: {} };
    const v = (table[lang] && table[lang][key]) ?? (table.en && table.en[key]) ?? key;
    return typeof v === 'function' ? v(...args) : v;
  };

  function mountShell() {
    const host = $('#siteShell');
    if (!host) return;
    const activePage = document.body.dataset.page || '';
    host.innerHTML = `
      <header class="topbar">
        <a class="brand brand-link" href="/">
          <svg class="brand-mark" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 8.8a15 15 0 0 1 20 0M5.5 12.4a10 10 0 0 1 13 0M9 16a5 5 0 0 1 6 0"/><circle cx="12" cy="19.5" r="1.2"/></svg>
          <div>
            <h1 data-i18n="app.title">Wi-Fi Monitor</h1>
            <p id="adapterLine" class="muted">—</p>
          </div>
        </a>
        <div class="tools">
          <span class="live" id="livePill"><i></i><span id="liveText">…</span></span>
          <div class="dropdown" id="langDrop">
            <button class="ghost" id="langBtn" type="button" aria-haspopup="listbox" aria-expanded="false">
              <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>
              <span id="langShort">EN</span>
              <svg class="caret" viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>
            </button>
            <ul class="menu" id="langMenu" role="listbox"></ul>
          </div>
          <button class="ghost icon" id="themeBtn" type="button" data-i18n-attr="title:theme" aria-label="Theme">
            <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>
          </button>
        </div>
      </header>
      <div class="sitenav-wrap">
        <nav class="sitenav" aria-label="Site navigation">
          ${NAV_ITEMS.map((item) => `
            <a href="${item.href}" class="nav-link${item.id === activePage ? ' active' : ''}" data-nav="${item.id}">
              <svg viewBox="0 0 24 24" aria-hidden="true">${item.icon}</svg>
              <span data-i18n="${item.key}"></span>
            </a>
          `).join('')}
        </nav>
      </div>
    `;
  }

  function applyI18n() {
    document.documentElement.lang = lang;
    $$('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
    $$('[data-i18n-attr]').forEach((el) => {
      el.dataset.i18nAttr.split(',').forEach((pair) => {
        const [attr, key] = pair.split(':');
        if (attr && key) el.setAttribute(attr, t(key));
      });
    });
    const langObj = (window.LANGS || []).find((l) => l.code === lang);
    if ($('#langShort') && langObj) $('#langShort').textContent = langObj.short;
    $$('#langMenu li').forEach((li) => li.setAttribute('aria-selected', li.dataset.code === lang));
    renderHeartbeat();
    langCbs.forEach((cb) => { try { cb(lang); } catch (e) { console.error(e); } });
  }

  function initControls() {
    const drop = $('#langDrop');
    const menu = $('#langMenu');
    const btn = $('#langBtn');
    if (menu && btn && drop) {
      menu.innerHTML = (window.LANGS || []).map((l) =>
        `<li role="option" data-code="${l.code}"><span>${l.name}</span><small>${l.short}</small></li>`).join('');
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const open = drop.classList.toggle('open');
        btn.setAttribute('aria-expanded', open);
      });
      menu.addEventListener('click', (e) => {
        const li = e.target.closest('li');
        if (!li) return;
        lang = li.dataset.code;
        store.set('lang', lang);
        drop.classList.remove('open');
        btn.setAttribute('aria-expanded', 'false');
        applyI18n();
      });
      document.addEventListener('click', () => {
        drop.classList.remove('open');
        btn.setAttribute('aria-expanded', 'false');
      });
    }

    const setTheme = (name) => {
      document.documentElement.dataset.theme = name;
      store.set('theme', name);
      themeCbs.forEach((cb) => { try { cb(name); } catch (e) { console.error(e); } });
    };
    setTheme(store.get('theme', matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));
    const themeBtn = $('#themeBtn');
    if (themeBtn) {
      themeBtn.addEventListener('click', () =>
        setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));
    }
  }

  function toast(message, kind = '') {
    let box = $('#toasts');
    if (!box) {
      box = document.createElement('div');
      box.id = 'toasts';
      box.className = 'toasts';
      document.body.appendChild(box);
    }
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = message;
    box.appendChild(el);
    setTimeout(() => el.remove(), 5500);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      toast(t('common.copied'), 'good');
      return true;
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
      toast(t('common.copied'), 'good');
      return true;
    }
  }

  async function apiGet(url) {
    const r = await fetch(url, { cache: 'no-store' });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    return r.json();
  }

  async function apiPost(url, body = {}) {
    const r = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'wifi-monitor',
      },
      body: JSON.stringify(body),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok || data.ok === false) throw new Error(data.error || `HTTP ${r.status}`);
    return data;
  }

  const fmtTime = (ms) => new Date(ms).toLocaleString(lang === 'ka' ? 'ka-GE' : 'en-GB',
    { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });

  const fmtDur = (sec) => {
    const s = Math.max(0, Math.round(sec));
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
    return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  };

  function renderHeartbeat() {
    const pill = $('#livePill');
    const txt = $('#liveText');
    const adp = $('#adapterLine');
    if (!pill || !txt) return;
    if (!latestMetrics) {
      txt.textContent = t('booting');
      return;
    }
    if (latestMetrics._offline) {
      pill.classList.add('off');
      txt.textContent = t('offline');
      return;
    }
    pill.classList.remove('off');
    const timeStr = new Date(latestMetrics.ts || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    txt.textContent = t('updated', timeStr);
    if (adp) {
      const parts = [latestMetrics.ssid || latestMetrics.adapter, latestMetrics.ip, latestMetrics.signalPct >= 0 ? `${latestMetrics.signalPct}% (${latestMetrics.rssi} dBm)` : ''].filter(Boolean);
      adp.textContent = parts.join(' · ') || '—';
    }
    if ($('#footer') && latestMetrics.os) {
      $('#footer').textContent = t('footer', latestMetrics.os, latestMetrics.python || '');
    }
  }

  async function pollHeartbeat() {
    try {
      const m = await apiGet('/api/metrics');
      if (!m.booting) {
        latestMetrics = m;
        renderHeartbeat();
        metricsCbs.forEach((cb) => { try { cb(m); } catch (e) { console.error(e); } });
      }
    } catch {
      latestMetrics = { _offline: true };
      renderHeartbeat();
    }
  }

  mountShell();
  initControls();
  applyI18n();
  pollHeartbeat();
  setInterval(pollHeartbeat, 2500);

  window.WM = {
    $, $$, esc, store, t, applyI18n, toast, copyText, apiGet, apiPost, fmtTime, fmtDur,
    get lang() { return lang; },
    get metrics() { return latestMetrics; },
    onLangChange: (cb) => langCbs.push(cb),
    onThemeChange: (cb) => themeCbs.push(cb),
    onMetrics: (cb) => metricsCbs.push(cb),
  };
})();
