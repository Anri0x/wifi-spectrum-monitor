(() => {
  const $ = (sel) => document.querySelector(sel);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const store = {
    get: (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } },
    set: (k, v) => localStorage.setItem(k, JSON.stringify(v)),
  };

  /* ---------------- shared state ---------------- */
  let metrics = null;
  let devData = null;
  let chData = null;
  let secAudit = null;
  let specBand = '2.4';
  let specFilter = 'all';
  let specPhase = 0;
  let histData = null;
  let events = null;
  let speed = null;
  let scanning = false;
  let histRange = '1h';
  let alertsOn = store.get('alerts', false);
  let marks = store.get('marks', null);
  if (!marks) {
    marks = {};
    store.get('trusted', []).forEach((m) => { marks[m] = 'mine'; });
    store.set('marks', marks);
  }
  let known = store.get('known', []);
  let rooms = store.get('rooms', []);
  const rxHist = new Array(60).fill(0);
  const txHist = new Array(60).fill(0);
  const proxHist = [];
  let envN = Number(store.get('envN', 3.0)) || 3.0;
  let calRef = store.get('calRef', null);
  let ready = false;

  /* ---------------- i18n ---------------- */
  const codes = LANGS.map((l) => l.code);
  const guess = (navigator.language || 'en').slice(0, 2);
  let lang = store.get('lang', codes.includes(guess) ? guess : 'en');
  if (!codes.includes(lang)) lang = 'en';
  const t = (key, ...args) => {
    const v = (I18N[lang] && I18N[lang][key]) ?? I18N.en[key] ?? key;
    return typeof v === 'function' ? v(...args) : v;
  };

  function applyI18n() {
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
    document.querySelectorAll('[data-i18n-attr]').forEach((el) => {
      el.dataset.i18nAttr.split(',').forEach((pair) => {
        const [attr, key] = pair.split(':');
        el.setAttribute(attr, t(key));
      });
    });
    $('#langShort').textContent = LANGS.find((l) => l.code === lang).short;
    document.querySelectorAll('#langMenu li').forEach((li) =>
      li.setAttribute('aria-selected', li.dataset.code === lang));
    renderAlertBtn();
    renderMetrics();
    renderDevices();
    renderSecurity();
    renderChannels();
    renderHistory();
    renderEvents();
    renderRooms();
    renderSpeed();
  }

  const drop = $('#langDrop');
  $('#langMenu').innerHTML = LANGS.map((l) =>
    `<li role="option" data-code="${l.code}"><span>${l.name}</span><small>${l.short}</small></li>`).join('');
  $('#langBtn').addEventListener('click', (e) => {
    e.stopPropagation();
    const open = drop.classList.toggle('open');
    $('#langBtn').setAttribute('aria-expanded', open);
  });
  $('#langMenu').addEventListener('click', (e) => {
    const li = e.target.closest('li');
    if (!li) return;
    lang = li.dataset.code;
    store.set('lang', lang);
    drop.classList.remove('open');
    $('#langBtn').setAttribute('aria-expanded', 'false');
    applyI18n();
  });
  document.addEventListener('click', () => {
    drop.classList.remove('open');
    $('#langBtn').setAttribute('aria-expanded', 'false');
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') drop.classList.remove('open'); });

  const setTheme = (name) => {
    document.documentElement.dataset.theme = name;
    store.set('theme', name);
    if (ready) { drawChart(); renderHistory(); drawProxChart(); }
  };
  setTheme(store.get('theme', matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));
  $('#themeBtn').addEventListener('click', () =>
    setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));

  /* ---------------- helpers ---------------- */
  const fmtBytes = (b) => {
    if (b < 1024) return `${Math.round(b)} B`;
    if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1073741824) return `${(b / 1048576).toFixed(1)} MB`;
    return `${(b / 1073741824).toFixed(2)} GB`;
  };
  const fmtRate = (b) => `${fmtBytes(b)}/s`;
  const fmtDur = (ms) => {
    const s = Math.max(1, Math.round(ms / 1000));
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
    return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  };
  const fmtTime = (ms) => new Date(ms).toLocaleString(lang === 'ka' ? 'ka-GE' : 'en-GB',
    { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });

  function toast(message, kind = '') {
    const el = document.createElement('div');
    el.className = `toast ${kind}`;
    el.textContent = message;
    $('#toasts').appendChild(el);
    setTimeout(() => el.remove(), 7000);
  }

  function beep() {
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine'; osc.frequency.value = 880;
      gain.gain.setValueAtTime(0.15, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.35);
      osc.connect(gain); gain.connect(ctx.destination);
      osc.start(); osc.stop(ctx.currentTime + 0.36);
    } catch { /* audio unavailable */ }
  }

  /* ---------------- live metrics ---------------- */
  function quality(pct) {
    if (pct >= 75) return ['excellent', ''];
    if (pct >= 55) return ['good', ''];
    if (pct >= 35) return ['fair', 'warn'];
    return ['weak', 'bad'];
  }

  function calcDistance(rssi, is5) {
    const ref = calRef != null ? calRef : (is5 ? -47 : -40);
    const d = Math.pow(10, (ref - rssi) / (10 * envN));
    return Math.round(Math.max(0.5, Math.min(60, d)) * 10) / 10;
  }

  const radarState = { targetDist: 2.0, curDist: 2.0, angle: 0, blips: [] };

  function distToRadius(dist, maxR) {
    const clamped = Math.max(0.5, Math.min(25, dist));
    const frac = Math.log10(clamped / 0.5) / Math.log10(25 / 0.5);
    return maxR * (0.14 + frac * 0.78);
  }

  function hashAngle(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) h = Math.imul(h ^ str.charCodeAt(i), 16777619);
    // Avoid overlapping 'You' at -PI/2 (top) by distributing devices around the lower/side arcs
    const deg = 35 + (Math.abs(h) % 290);
    return (deg * Math.PI) / 180;
  }

  function renderProximity(m, dist) {
    const chip = $('#proxTrend');
    const p = m.proximity || { trend: 'steady', deltaM: 0 };
    radarState.targetDist = dist;

    $('#proxDistBig').textContent = `≈ ${dist} m`;
    const sign = p.deltaM > 0 ? '+' : '';
    $('#proxDelta').textContent = `${sign}${p.deltaM} m · ${m.rssi} dBm · ${m.signalPct}%`;

    if (p.trend === 'closer') {
      chip.className = 'chip good';
      chip.textContent = `← ${t('prox.closer')}`;
    } else if (p.trend === 'away') {
      chip.className = 'chip warn';
      chip.textContent = `${t('prox.away')} →`;
    } else {
      chip.className = 'chip';
      chip.textContent = t('prox.steady');
    }
    $('#calResetBtn').classList.toggle('hidden', calRef == null);
    drawProxChart();
  }

  function drawRadar() {
    const canvas = $('#radarCanvas');
    if (!canvas) return;
    const c = prepCanvas(canvas);
    if (!c) return;
    const { ctx, W, H } = c;
    const cx = W / 2, cy = H / 2, maxR = Math.min(W, H) / 2 - 12;
    const css = getComputedStyle(document.documentElement);
    const col = (v) => css.getPropertyValue(v).trim();
    const accent = col('--accent'), good = col('--good'), warn = col('--warn'), bad = col('--bad'), muted = col('--muted'), line = col('--line');

    // Smoothly glide your dot toward real live distance
    radarState.curDist += (radarState.targetDist - radarState.curDist) * 0.12;
    radarState.angle = (radarState.angle + 0.022) % (Math.PI * 2);

    ctx.clearRect(0, 0, W, H);

    // Concentric rings (1m, 5m, 10m, 20m)
    const rings = [1, 5, 10, 20];
    ctx.strokeStyle = line;
    ctx.lineWidth = 1;
    ctx.font = '10px ' + css.getPropertyValue('--font');
    ctx.fillStyle = muted;
    ctx.textAlign = 'center';
    rings.forEach((m) => {
      const r = distToRadius(m, maxR);
      ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.stroke();
      ctx.fillText(`${m}m`, cx, cy + r - 3);
    });

    // Crosshairs
    ctx.beginPath();
    ctx.moveTo(cx - maxR, cy); ctx.lineTo(cx + maxR, cy);
    ctx.moveTo(cx, cy - maxR); ctx.lineTo(cx, cy + maxR);
    ctx.stroke();

    // Sweeping radar cone
    ctx.save();
    ctx.translate(cx, cy);
    ctx.rotate(radarState.angle);
    const grad = ctx.createRadialGradient(0, 0, 4, 0, 0, maxR);
    grad.addColorStop(0, accent + '28');
    grad.addColorStop(1, accent + '04');
    ctx.beginPath();
    ctx.moveTo(0, 0);
    ctx.arc(0, 0, maxR, -0.55, 0);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.beginPath();
    ctx.moveTo(0, 0); ctx.lineTo(maxR, 0);
    ctx.strokeStyle = accent + '88'; ctx.lineWidth = 1.4; ctx.stroke();
    ctx.restore();

    // Center Router node
    ctx.beginPath(); ctx.arc(cx, cy, 6, 0, Math.PI * 2);
    ctx.fillStyle = accent; ctx.fill();
    ctx.beginPath(); ctx.arc(cx, cy, 11, 0, Math.PI * 2);
    ctx.strokeStyle = accent + '55'; ctx.lineWidth = 1.5; ctx.stroke();

    // Blips list for hover hit-testing
    const blips = [];

    // Plot real discovered LAN devices
    if (devData && devData.devices) {
      devData.devices.filter((d) => d.role === 'device').forEach((d, idx) => {
        const ang = hashAngle(d.mac || d.ip);
        const r = maxR * (0.46 + ((idx % 3) * 0.14));
        const x = cx + Math.cos(ang) * r;
        const y = cy + Math.sin(ang) * r;
        const isSus = marks[d.mac] === 'sus';
        const dCol = isSus ? bad : warn;
        ctx.beginPath(); ctx.arc(x, y, 5, 0, Math.PI * 2);
        ctx.fillStyle = dCol; ctx.fill();
        ctx.beginPath(); ctx.arc(x, y, 9, 0, Math.PI * 2);
        ctx.strokeStyle = dCol + '55'; ctx.lineWidth = 1.2; ctx.stroke();
        const label = d.name || d.vendor || d.ip;
        blips.push({ x, y, text: `${label} · ${d.ip}` });
      });
    }

    // Plot 'You' live beacon at top axis (-PI/2)
    const youR = distToRadius(radarState.curDist, maxR);
    const yx = cx, yy = cy - youR;
    const youCol = radarState.curDist <= 4 ? good : radarState.curDist <= 12 ? warn : bad;
    ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(yx, yy);
    ctx.strokeStyle = youCol + '66'; ctx.setLineDash([4, 4]); ctx.lineWidth = 1.5; ctx.stroke();
    ctx.setLineDash([]);

    ctx.beginPath(); ctx.arc(yx, yy, 7, 0, Math.PI * 2);
    ctx.fillStyle = youCol; ctx.fill();
    ctx.beginPath(); ctx.arc(yx, yy, 13, 0, Math.PI * 2);
    ctx.strokeStyle = youCol + '55'; ctx.lineWidth = 1.5; ctx.stroke();

    blips.push({ x: yx, y: yy, text: `${t('prox.you')} · ≈ ${radarState.curDist.toFixed(1)} m` });
    radarState.blips = blips;
  }

  (function radarLoop() {
    if (ready) { drawRadar(); drawSpectrum(); }
    requestAnimationFrame(radarLoop);
  })();

  const rCanvas = $('#radarCanvas');
  if (rCanvas) {
    rCanvas.addEventListener('mousemove', (e) => {
      const rect = rCanvas.getBoundingClientRect();
      const mx = e.clientX - rect.left, my = e.clientY - rect.top;
      const hit = radarState.blips.find((b) => Math.hypot(b.x - mx, b.y - my) < 14);
      const tip = $('#radarTip');
      if (hit) {
        tip.textContent = hit.text;
        tip.style.left = `${Math.min(rect.width - 140, Math.max(8, hit.x + 10))}px`;
        tip.style.top = `${Math.max(8, hit.y - 28)}px`;
        tip.classList.remove('hidden');
      } else {
        tip.classList.add('hidden');
      }
    });
    rCanvas.addEventListener('mouseleave', () => $('#radarTip').classList.add('hidden'));
  }

  function drawProxChart() {
    if (proxHist.length < 2) return;
    const css = getComputedStyle(document.documentElement);
    const max = niceMax(Math.max(4, ...proxHist) * 1.2);
    lineChart($('#proxChart'), [{ values: proxHist, color: css.getPropertyValue('--accent').trim() }],
      { min: 0, max, format: (v) => `${v.toFixed(1)} m`, leftLabel: `−${proxHist.length}s` });
  }

  function renderMetrics() {
    const live = $('#livePill');
    if (!metrics || metrics.booting) {
      live.classList.toggle('off', !!window.__offline);
      $('#liveText').textContent = window.__offline ? t('offline') : t('booting');
      return;
    }
    const m = metrics;
    const stale = Date.now() - m.ts > 9000;
    live.classList.toggle('off', stale);
    $('#liveText').textContent = stale ? t('stale')
      : t('updated', new Date(m.ts).toLocaleTimeString(lang === 'ka' ? 'ka-GE' : 'en-GB'));
    $('#adapterLine').textContent = [m.adapter, m.os, m.status].filter(Boolean).join(' · ');
    $('#locBanner').classList.toggle('hidden', !m.locationBlocked);
    const vpnBanner = $('#vpnBanner');
    vpnBanner.classList.toggle('hidden', !(m.vpn && m.ping == null));
    if (m.vpn) vpnBanner.textContent = t('vpn.notice', m.vpn);

    const [q, cls] = quality(m.signalPct);
    $('#kSignal').textContent = `${m.signalPct}%`;
    $('#kSignalSub').textContent =
      `${t('q.' + q)} · ${m.rssi} dBm · ${t(m.signalSource === 'os' ? 'src.os' : 'src.estimated')}`;
    const bars = $('#bars');
    bars.className = `bars ${cls}`;
    [...bars.children].forEach((b, i) => b.classList.toggle('on', i < Math.ceil(m.signalPct / 20)));

    const liveDist = calcDistance(m.rssi, m.is5Ghz);
    $('#kDistance').textContent = `≈ ${liveDist} m`;
    renderProximity(m, liveDist);
    $('#kPing').textContent = m.ping == null ? '—' : `${m.ping} ms`;
    $('#kGateway').textContent = m.ping == null ? t(m.vpn ? 'ping.vpn' : 'ping.none') : (m.gateway || '—');
    $('#kLink').textContent = m.linkRx || m.linkTx ? `${m.linkRx} / ${m.linkTx}` : '—';
    $('#kRadio').textContent = `Mbps${m.radio ? ' · ' + m.radio : ''}`;
    $('#kRx').textContent = fmtRate(m.traffic.rxRate);
    $('#kTx').textContent = fmtRate(m.traffic.txRate);
    const pk = (n) => (n ? ` · ${n.toLocaleString()} ${t('traffic.packets')}` : '');
    $('#kRxTotal').textContent = `${t('traffic.total')}: ${fmtBytes(m.traffic.rxBytes)}${pk(m.traffic.rxPackets)}`;
    $('#kTxTotal').textContent = `${t('traffic.total')}: ${fmtBytes(m.traffic.txBytes)}${pk(m.traffic.txPackets)}`;

    const band = [m.band, m.channel ? `#${m.channel}` : ''].filter(Boolean).join(' · ');
    const facts = [
      ['link.adapter', m.adapter], ['link.network', m.ssid], ['link.band', band],
      ['link.standard', m.radio], ['link.ip', m.ip], ['link.gateway', m.gateway], ['link.mac', m.mac],
    ].filter(([, v]) => v);
    $('#facts').innerHTML = facts.map(([k, v]) => `<dt>${t(k)}</dt><dd>${esc(v)}</dd>`).join('');
    $('#footer').textContent = t('footer', m.os, m.python);

    const conns = m.connections || [];
    $('#connCount').textContent = t('conn.count', conns.length);
    const byApp = {};
    conns.forEach((c) => { const n = c.Process || 'system'; byApp[n] = (byApp[n] || 0) + 1; });
    $('#apps').innerHTML = Object.entries(byApp).sort((a, b) => b[1] - a[1]).slice(0, 8)
      .map(([n, c]) => `<span class="chip">${esc(n)}<b>${c}</b></span>`).join('');
    $('#connBody').innerHTML = conns.length
      ? conns.map((c) => `<tr><td data-label="${t('conn.col.process')}"><strong>${esc(c.Process || 'system')}</strong></td><td data-label="${t('conn.col.local')}" class="mono">${esc(c.LocalPort)}</td><td data-label="${t('conn.col.remote')}" class="mono">${esc(c.RemoteAddress)}</td><td data-label="${t('conn.col.port')}" class="mono">${esc(c.RemotePort)}</td></tr>`).join('')
      : `<tr><td class="empty" colspan="4">${t('conn.empty')}</td></tr>`;
  }

  async function poll() {
    try {
      const data = await (await fetch('/api/metrics', { cache: 'no-store' })).json();
      window.__offline = false;
      metrics = data;
      if (!data.booting) {
        rxHist.push(data.traffic.rxRate); rxHist.shift();
        txHist.push(data.traffic.txRate); txHist.shift();
        proxHist.push(calcDistance(data.rssi, data.is5Ghz));
        if (proxHist.length > 30) proxHist.shift();
        drawChart();
      }
    } catch {
      window.__offline = true;
      metrics = null;
      $('#livePill').classList.add('off');
    }
    renderMetrics();
  }

  /* ---------------- charts ---------------- */
  function niceMax(v) {
    const pow = Math.pow(10, Math.floor(Math.log10(v)));
    const n = v / pow;
    return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * pow;
  }

  function prepCanvas(canvas) {
    const rect = canvas.getBoundingClientRect();
    if (!rect.width) return null;
    const dpr = window.devicePixelRatio || 1;
    canvas.width = rect.width * dpr;
    canvas.height = rect.height * dpr;
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, W: rect.width, H: rect.height };
  }

  /* generic multi-series line chart. series: [{ values:[number|null], color }] */
  function lineChart(canvas, series, { max, min = 0, format, leftLabel = '', rightLabel = '0' }) {
    const c = prepCanvas(canvas);
    if (!c) return;
    const { ctx, W, H } = c;
    const css = getComputedStyle(document.documentElement);
    const col = (v) => css.getPropertyValue(v).trim();
    const L = 58, R = 6, T = 8, B = 20;
    ctx.font = '11px ' + css.getPropertyValue('--font');
    ctx.fillStyle = col('--muted');
    ctx.strokeStyle = col('--grid');
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = T + ((H - T - B) / 4) * i;
      ctx.beginPath(); ctx.moveTo(L, y); ctx.lineTo(W - R, y); ctx.stroke();
      ctx.textAlign = 'right'; ctx.textBaseline = 'middle';
      ctx.fillText(format(min + (max - min) * (1 - i / 4)), L - 8, y);
    }
    ctx.textBaseline = 'alphabetic';
    ctx.textAlign = 'left'; ctx.fillText(leftLabel, L, H - 4);
    ctx.textAlign = 'right'; ctx.fillText(rightLabel, W - R, H - 4);

    series.forEach(({ values, color }) => {
      const n = values.length;
      if (n < 2) return;
      const x = (i) => L + (i / (n - 1)) * (W - L - R);
      const y = (v) => T + (1 - (v - min) / (max - min || 1)) * (H - T - B);
      ctx.beginPath();
      let pen = false;
      values.forEach((v, i) => {
        if (v == null) { pen = false; return; }
        if (!pen) { ctx.moveTo(x(i), y(v)); pen = true; } else ctx.lineTo(x(i), y(v));
      });
      ctx.strokeStyle = color; ctx.lineWidth = 1.8; ctx.lineJoin = 'round'; ctx.stroke();
      if (values.every((v) => v != null)) {
        ctx.lineTo(x(n - 1), H - B); ctx.lineTo(x(0), H - B); ctx.closePath();
        const g = ctx.createLinearGradient(0, T, 0, H - B);
        g.addColorStop(0, color + '33'); g.addColorStop(1, color + '00');
        ctx.fillStyle = g; ctx.fill();
      }
    });
  }

  function drawChart() {
    const css = getComputedStyle(document.documentElement);
    const max = niceMax(Math.max(2048, ...rxHist, ...txHist) * 1.1);
    lineChart($('#chart'),
      [{ values: rxHist, color: css.getPropertyValue('--rx').trim() },
       { values: txHist, color: css.getPropertyValue('--tx').trim() }],
      { max, format: fmtRate, leftLabel: '−2 min' });
  }

  /* ---------------- history ---------------- */
  async function loadHistory() {
    try { histData = (await (await fetch('/api/history?range=' + histRange)).json()).points; } catch { histData = []; }
    renderHistory();
  }

  function renderHistory() {
    const empty = !histData || histData.length < 2;
    $('#histEmpty').classList.toggle('hidden', !empty);
    if (empty) {
      $('#histSignalNow').textContent = '—';
      $('#histPingNow').textContent = '—';
      return;
    }
    const css = getComputedStyle(document.documentElement);
    const span = histData[histData.length - 1][0] - histData[0][0];
    const left = '−' + fmtDur(span);
    const last = histData[histData.length - 1];
    $('#histSignalNow').textContent = `${last[1]}%`;
    $('#histPingNow').textContent = last[2] < 0 ? '—' : `${last[2]} ms`;
    lineChart($('#histSignal'), [{ values: histData.map((p) => p[1]), color: css.getPropertyValue('--good').trim() }],
      { min: 0, max: 100, format: (v) => `${Math.round(v)}%`, leftLabel: left });
    const pings = histData.map((p) => (p[2] < 0 ? null : p[2]));
    const pmax = niceMax(Math.max(10, ...pings.filter((v) => v != null)) * 1.15);
    lineChart($('#histPing'), [{ values: pings, color: css.getPropertyValue('--warn').trim() }],
      { min: 0, max: pmax, format: (v) => `${Math.round(v)} ms`, leftLabel: left });
  }

  $('#histRange').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-range]');
    if (!b) return;
    histRange = b.dataset.range;
    document.querySelectorAll('#histRange button').forEach((x) => x.classList.toggle('on', x === b));
    loadHistory();
  });

  /* ---------------- outages ---------------- */
  async function loadEvents() {
    try { events = (await (await fetch('/api/events')).json()).events; } catch { events = []; }
    renderEvents();
  }

  function renderEvents() {
    const box = $('#eventList');
    if (!events) { box.innerHTML = ''; return; }
    if (!events.length) { box.innerHTML = `<li><span class="muted">${t('out.none')}</span></li>`; return; }
    box.innerHTML = events.map((e) => {
      const live = e.end == null;
      const dur = fmtDur((e.end ?? Date.now()) - e.start);
      return `<li><div><div>${t('out.' + e.kind)}</div><div class="when">${fmtTime(e.start)}</div></div>
        <span class="dur ${live ? 'live' : ''}">${live ? t('out.ongoing') + ' · ' : ''}${dur}</span></li>`;
    }).join('');
  }

  /* ---------------- Wi-Fi channels ---------------- */
  async function loadChannels() {
    chData = null;
    renderChannels();
    $('#chBtn').disabled = true;
    try { chData = await (await fetch('/api/channels')).json(); } catch { chData = { blocked: false, networks: [] }; }
    $('#chBtn').disabled = false;
    renderChannels();
  }

  function renderChannels() {
    const box = $('#chBody');
    if (!chData) { box.innerHTML = `<p class="ch-hint">${t('ch.loading')}</p>`; return; }
    if (chData.blocked) {
      box.innerHTML = `<p class="ch-hint">${t('ch.blocked')}</p><button class="ghost small" style="margin-top:10px" type="button" id="chLocBtn">${t('loc.open')}</button>`;
      $('#chLocBtn').addEventListener('click', () => {
        fetch('/api/open-location', { method: 'POST', headers: { 'X-Requested-With': 'wifi-monitor' } })
          .then((r) => { if (r.ok) toast(t('loc.opened'), 'good'); }).catch(() => {});
      });
      return;
    }

    const ours = chData.ours || {};
    const mineCh = ours.channel;
    const rec = specBand === '5' ? chData.rec5 : chData.rec24;
    const overlapN = chData.overlappingCount || 0;
    const idealCh = ours.band === '5' ? chData.rec5 : chData.rec24;
    const isOptimal = Boolean(mineCh && idealCh && mineCh === idealCh);

    const bandNets = chData.networks.filter((n) => n.band === specBand);
    const clashNets = bandNets.filter((n) => n.overlapsUs);
    const openNets = chData.networks.filter((n) => n.isOpen && !n.isOurs);
    const shownNets = specFilter === 'clash' ? clashNets : specFilter === 'open' ? openNets : bandNets;

    const netRows = shownNets.length
      ? shownNets.slice(0, 30).map((n) => {
          const openTag = n.isOpen ? `<span class="chip warn">${t('ch.tagOpen')}</span>` : '';
          const tag = n.isOurs
            ? `<span class="chip good">${t('ch.tagOurs')}</span>`
            : n.overlapsUs
              ? `<span class="chip bad">${t('ch.tagClash')}</span>`
              : `<span class="chip">${t('ch.tagClear')}</span>`;
          return `<li class="${n.isOurs ? 'is-ours' : n.overlapsUs ? 'is-clash' : ''}">
            <span class="net-name">${esc(n.ssid || t('ch.hidden'))}</span>
            ${openTag}${tag}
            <span class="chip">Ch ${n.channel}</span>
            <span class="net-sig"><i style="width:${Math.min(100, n.signal)}%"></i><b>${n.signal}%</b></span>
          </li>`;
        }).join('')
      : `<li><span class="muted">${specFilter === 'open' ? t('ch.noOpen') : t('ch.noBand')}</span></li>`;

    // 3 main non-overlapping 2.4GHz channels comparison strip
    let strip = '';
    if (specBand === '2.4') {
      const c24 = chData.counts24 || {};
      const pills = [1, 6, 11].map((ch) => {
        const cnt = c24[String(ch)] || 0;
        const cls = ch === chData.rec24 ? 'good' : (ch === mineCh && overlapN > 0 ? 'bad' : '');
        const star = ch === chData.rec24 ? '★ ' : '';
        return `<span class="chip ${cls}">${star}Ch ${ch}: ${t('ch.nets', cnt)}</span>`;
      }).join('');
      const free24 = (chData.free24 || []).join(', ');
      const free5 = (chData.free5 || []).join(', ');
      const tip5 = overlapN >= 3 ? `<div class="tip-5g">💡 ${t('ch.tip5g', chData.rec5)}${free5 ? ' · ' + t('ch.freeChannels', free5) : ''}</div>` : '';
      const free24Line = free24 ? `<div class="ch-free-line">${t('ch.freeChannels', free24)}</div>` : '';
      const bestOpen = chData.bestOpen ? `<div class="tip-open">🔓 ${t('ch.bestOpen', chData.bestOpen.ssid || t('ch.hidden'), chData.bestOpen.channel, chData.bestOpen.signal)}</div>` : '';
      strip = `<div class="ch-strip">${pills}</div>${free24Line}${tip5}${bestOpen}`;
    } else {
      const free5 = (chData.free5 || []).join(', ');
      strip = free5 ? `<div class="tip-5g">✓ ${t('ch.freeChannels', free5)}</div>` : '';
    }

    box.innerHTML = `
      <div class="spec-verdict">
        <div class="v-box">
          <small>${t('ch.yours')}</small>
          <strong>${esc(ours.ssid || 'Wi-Fi')} · Ch ${mineCh || '—'}</strong>
          <span class="${overlapN ? 'txt-warn' : 'txt-good'}">${overlapN ? t('ch.overlap', overlapN) : t('ch.clean')}</span>
        </div>
        <div class="v-box ${isOptimal ? 'v-good' : 'v-warn'}">
          <small>${t('ch.ideal')}</small>
          <strong>${isOptimal ? '✓ ' + t('ch.alreadyBest', idealCh) : '⚡ ' + t('ch.switchTo', idealCh)}</strong>
          <span class="muted">${t('ch.neighbors', chData.neighborCount || 0)}</span>
        </div>
      </div>
      <div class="spec-bar">
        <div class="seg" id="bandSeg">
          <button type="button" data-band="2.4" class="${specBand === '2.4' ? 'on' : ''}">2.4 GHz</button>
          <button type="button" data-band="5" class="${specBand === '5' ? 'on' : ''}">5 GHz</button>
        </div>
        <div class="ch-legend">
          <span><i class="s-dot ours"></i>${t('ch.tagOurs')}</span>
          <span><i class="s-dot neigh"></i>${t('ch.tagClash')}</span>
          <span><i class="s-dot clear"></i>${t('ch.tagClear')}</span>
          <span><i class="s-dot best"></i>${t('ch.leg.rec')} (${rec})</span>
        </div>
      </div>
      <div class="spec-canvas-wrap"><canvas id="specCanvas"></canvas></div>
      ${strip}
      <div class="ch-filter-row">
        <button type="button" class="btn-mini ${specFilter === 'all' ? 'good' : ''}" data-sfilter="all">${t('ch.filterAll', bandNets.length)}</button>
        ${clashNets.length ? `<button type="button" class="btn-mini ${specFilter === 'clash' ? 'bad' : ''}" data-sfilter="clash">${t('ch.filterClash', clashNets.length)}</button>` : ''}
        <button type="button" class="btn-mini ${specFilter === 'open' ? 'warn' : ''}" data-sfilter="open">${t('ch.filterOpen', openNets.length)}</button>
      </div>
      <ul class="net-list">${netRows}</ul>`;

    drawSpectrum();
  }

  function drawSpectrum() {
    const canvas = $('#specCanvas');
    if (!canvas || !chData || chData.blocked) return;
    const c = prepCanvas(canvas);
    if (!c) return;
    const { ctx, W, H } = c;
    const css = getComputedStyle(document.documentElement);
    const col = (v) => css.getPropertyValue(v).trim();
    const accent = col('--accent'), good = col('--good'), bad = col('--bad'), muted = col('--muted'), line = col('--line');

    specPhase += 0.04;
    const L = 14, R = 14, T = 26, B = 24;
    const plotW = W - L - R, plotH = H - T - B;
    const channels = specBand === '5' ? [36, 40, 44, 48, 149, 153, 157, 161] : [1,2,3,4,5,6,7,8,9,10,11,12,13];
    const xOf = (ch) => {
      const idx = channels.indexOf(ch);
      if (idx >= 0) return L + ((idx + 0.5) / channels.length) * plotW;
      return L + plotW / 2;
    };

    ctx.clearRect(0, 0, W, H);

    ctx.strokeStyle = line; ctx.lineWidth = 1;
    for (let i = 0; i <= 3; i++) {
      const y = T + (plotH / 3) * i;
      ctx.beginPath(); ctx.moveTo(L, y); ctx.lineTo(W - R, y); ctx.stroke();
    }

    const rec = specBand === '5' ? chData.rec5 : chData.rec24;
    if (rec && channels.includes(rec)) {
      const rx = xOf(rec);
      const rw = plotW / channels.length;
      const pulse = 0.10 + 0.05 * Math.sin(specPhase);
      ctx.fillStyle = good + Math.round(pulse * 255).toString(16).padStart(2, '0');
      ctx.fillRect(rx - rw * 0.65, T, rw * 1.3, plotH);
      ctx.strokeStyle = good + '66'; ctx.setLineDash([3, 3]);
      ctx.beginPath(); ctx.moveTo(rx, T); ctx.lineTo(rx, H - B); ctx.stroke();
      ctx.setLineDash([]);
    }

    // Strict color semantics: Blue = You, Red = Interfering with you, Slate/Purple = Non-interfering
    const bandNets = chData.networks.filter((n) => n.band === specBand);
    const chLabelCount = {};
    let nIdx = 0;

    // Draw non-interfering first, then interfering, then yours on top so yours is always clearly visible
    const ordered = [
      ...bandNets.filter((n) => !n.isOurs && !n.overlapsUs),
      ...bandNets.filter((n) => !n.isOurs && n.overlapsUs),
      ...bandNets.filter((n) => n.isOurs),
    ];

    ordered.forEach((n) => {
      if (!channels.includes(n.channel)) return;
      const cx = xOf(n.channel);
      const halfW = specBand === '5' ? (plotW / channels.length) * 0.55 : (plotW / channels.length) * 2.1;
      const breathe = 1 + 0.015 * Math.sin(specPhase + nIdx * 1.1);
      const peakH = Math.max(12, (n.signal / 100) * (plotH - 6) * breathe);
      const stroke = n.isOurs ? accent : (n.overlapsUs ? bad : '#8b95a8');
      nIdx++;

      ctx.beginPath();
      const steps = 36;
      for (let i = 0; i <= steps; i++) {
        const u = -1 + (2 * i) / steps;
        const x = cx + u * halfW;
        const bell = Math.cos((u * Math.PI) / 2);
        const y = H - B - peakH * bell * bell;
        if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = stroke;
      ctx.lineWidth = n.isOurs ? 2.6 : (n.overlapsUs ? 1.8 : 1.3);
      ctx.stroke();

      ctx.lineTo(cx + halfW, H - B);
      ctx.lineTo(cx - halfW, H - B);
      ctx.closePath();
      const grad = ctx.createLinearGradient(0, H - B - peakH, 0, H - B);
      grad.addColorStop(0, stroke + (n.isOurs ? '44' : (n.overlapsUs ? '22' : '16')));
      grad.addColorStop(1, stroke + '03');
      ctx.fillStyle = grad;
      ctx.fill();
    });

    // Draw one clean label per occupied channel (at highest peak)
    channels.forEach((ch) => {
      const onCh = bandNets.filter((x) => x.channel === ch);
      if (!onCh.length) return;
      const oursOnCh = onCh.find((x) => x.isOurs);
      const top = oursOnCh || onCh[0];
      const maxSig = Math.max(...onCh.map((x) => x.signal));
      const cx = xOf(ch);
      const peakH = Math.max(12, (maxSig / 100) * (plotH - 6));
      const stroke = oursOnCh ? accent : (top.overlapsUs ? bad : muted);
      const suffix = onCh.length > 1 ? ` (+${onCh.length - 1})` : '';
      const rawName = (top.ssid || t('ch.hidden')).slice(0, 12);
      ctx.font = (oursOnCh ? '600 11px ' : '10.5px ') + css.getPropertyValue('--font');
      ctx.fillStyle = stroke;
      ctx.textAlign = 'center';
      ctx.fillText(rawName + suffix, Math.max(L + 42, Math.min(W - R - 42, cx)), Math.max(14, H - B - peakH - 6));
    });

    ctx.font = '11px ' + css.getPropertyValue('--font');
    ctx.textAlign = 'center';
    channels.forEach((ch) => {
      const x = xOf(ch);
      const isRec = ch === rec;
      const isMine = chData.ours && ch === chData.ours.channel;
      ctx.fillStyle = isMine ? accent : isRec ? good : muted;
      ctx.fillText(isRec ? `★${ch}` : String(ch), x, H - 7);
    });
  }

  $('#chBody').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-band]');
    if (b) { specBand = b.dataset.band; specFilter = 'all'; renderChannels(); return; }
    const f = e.target.closest('button[data-sfilter]');
    if (f) { specFilter = f.dataset.sfilter; renderChannels(); }
  });
  $('#chBtn').addEventListener('click', loadChannels);

  /* ---------------- device icons ---------------- */
  const ICONS = {
    phone: '<rect x="7" y="2" width="10" height="20" rx="2.5"/><path d="M11 18.5h2"/>',
    iphone: '<rect x="6.5" y="2" width="11" height="20" rx="3"/><path d="M10 5h4M10.5 19h3"/>',
    android: '<rect x="7" y="2" width="10" height="20" rx="2"/><circle cx="12" cy="5" r=".7"/><path d="M9.5 19h.01M12 19h.01M14.5 19h.01"/>',
    tablet: '<rect x="4" y="3" width="16" height="18" rx="2.5"/><path d="M11 18h2"/>',
    tv: '<rect x="2.5" y="4" width="19" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
    streamer: '<path d="M3 8V6a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-6"/><path d="M3 12a9 9 0 0 1 9 9M3 16a5 5 0 0 1 5 5M3 20h.01"/>',
    laptop: '<rect x="5" y="5" width="14" height="10" rx="1.5"/><path d="M2.5 19h19l-1.6-4H4.1z"/>',
    desktop: '<rect x="3" y="3" width="18" height="12" rx="2"/><path d="M8 21h8M12 15v6"/>',
    mac: '<rect x="3" y="3" width="18" height="13" rx="2"/><path d="M3 12.5h18M9 21h6M12 16v5"/>',
    pi: '<rect x="3" y="6" width="18" height="12" rx="2"/><path d="M7 10h4v4H7zM14 9h4M14 12h4M14 15h4"/>',
    console: '<path d="M6 8h12a4 4 0 0 1 3.9 4.9l-.8 3.6a2 2 0 0 1-3.4 1l-2-2.2a2 2 0 0 0-1.5-.7h-4.4a2 2 0 0 0-1.5.7l-2 2.2a2 2 0 0 1-3.4-1l-.8-3.6A4 4 0 0 1 6 8z"/><path d="M8 11v3M6.5 12.5h3M15.5 11.5h.01M17.5 13.5h.01"/>',
    nas: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/>',
    router: '<rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 17h.01M12 14V9M8.5 7a5 5 0 0 1 7 0"/>',
    printer: '<path d="M7 9V3h10v6"/><rect x="4" y="9" width="16" height="8" rx="2"/><path d="M7 14h10v7H7z"/>',
    camera: '<path d="M3 8h4l2-3h6l2 3h4v11H3z"/><circle cx="12" cy="13" r="3.5"/>',
    speaker: '<rect x="6" y="2" width="12" height="20" rx="3"/><circle cx="12" cy="15" r="3"/><circle cx="12" cy="7" r="1"/>',
    bulb: '<path d="M9 18h6M10 21h4M12 3a6 6 0 0 0-3.5 10.9c.6.5 1 1.2 1 2.1h5c0-.9.4-1.6 1-2.1A6 6 0 0 0 12 3z"/>',
    plug: '<path d="M9 2v5M15 2v5M6 7h12v4a6 6 0 0 1-12 0zM12 17v5"/>',
    iot: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    unknown: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.2a2.6 2.6 0 1 1 3.6 2.4c-.7.4-1.1.9-1.1 1.8M12 17h.01"/>',
  };
  const icon = (d) => ICONS[d.sub] || ICONS[d.kind] || ICONS.unknown;

  /* ---------------- devices ---------------- */
  const markOf = (d) => (d.role !== 'device' ? null : marks[d.mac] || null);

  function renderDevices() {
    const body = $('#devBody');
    const chip = $('#devChip');
    if (!devData) {
      $('#devSummary').textContent = '—';
      chip.hidden = true;
      body.innerHTML = `<tr><td class="empty" colspan="5">${t('dev.empty')}</td></tr>`;
      return;
    }
    if (devData.error) {
      body.innerHTML = `<tr><td class="empty" colspan="5">${t('dev.noip')}</td></tr>`;
      return;
    }
    let review = 0;
    let sus = 0;
    body.innerHTML = devData.devices.map((d) => {
      const mark = markOf(d);
      if (d.role === 'device') { if (mark === 'sus') sus++; else if (!mark) review++; }
      const subLabel = I18N[lang]['sub.' + d.sub] ? t('sub.' + d.sub) : t('kind.' + d.kind);
      const title = d.role === 'self' ? t('dev.you') : d.role === 'router' ? t('dev.router') : (d.name || d.vendor || subLabel);
      const sub = [d.vendor && d.vendor !== d.name ? d.vendor : '', d.hostname && d.hostname !== d.name ? d.hostname : '']
        .filter(Boolean).join(' · ');
      const why = d.evidence.map((e) => '• ' + t('ev.' + e)).join('\n');
      const likely = d.confidence === 'high' ? '' : `<span class="likely">${t('dev.likely')}</span>`;
      const mac = esc(d.mac);
      let status;
      if (d.role !== 'device') {
        status = `<span class="chip">${esc(d.role === 'self' ? t('dev.you') : t('dev.router'))}</span>`;
      } else if (mark === 'mine') {
        status = `<button class="chip good as-btn" data-mark="clear" data-mac="${mac}" title="${esc(t('dev.reset'))}">${t('dev.mine')}</button>`;
      } else if (mark === 'sus') {
        status = `<button class="chip bad as-btn" data-mark="clear" data-mac="${mac}" title="${esc(t('dev.reset'))}">${t('dev.sus')}</button>`;
      } else {
        status = `<span class="mark-btns"><button class="btn-mini good" data-mark="mine" data-mac="${mac}" title="${esc(t('dev.markMine'))}">${t('dev.mine')}</button><button class="btn-mini bad" data-mark="sus" data-mac="${mac}" title="${esc(t('dev.markSus'))}">${t('dev.sus')}</button></span>`;
      }
      const wake = d.role === 'device' && d.mac
        ? `<button class="btn-mini" data-wake="${mac}" title="${esc(t('dev.wakeTitle'))}">${t('dev.wake')}</button>` : '';
      return `<tr class="${mark === 'sus' ? 'sus' : ''}">
        <td><div class="dev"><span class="dev-icon" data-kind="${esc(d.kind)}"><svg viewBox="0 0 24 24">${icon(d)}</svg></span>
          <div><div class="dev-name">${esc(title)}</div><div class="dev-sub">${esc(sub)}</div></div></div></td>
        <td data-label="${t('dev.col.ip')}" class="mono">${esc(d.ip)}</td>
        <td data-label="${t('dev.col.mac')}" class="mono">${esc(d.mac || '—')}${d.private ? `<span class="tag">${t('dev.private')}</span>` : ''}</td>
        <td data-label="${t('dev.col.type')}" class="type-cell" title="${esc(why)}">${likely}${esc(subLabel)}</td>
        <td data-label="${t('dev.col.status')}" class="right"><span class="status-actions">${wake}${status}</span></td></tr>`;
    }).join('');

    $('#devSummary').textContent = t('dev.summary', devData.devices.length, devData.seconds, devData.subnet);
    chip.hidden = false;
    chip.className = 'chip ' + (sus ? 'bad' : review ? 'warn' : 'good');
    chip.textContent = sus ? t('dev.susCount', sus) : review ? t('dev.reviewCount', review) : t('dev.allReviewed');
    const ouiText = devData.oui && devData.oui.source === 'IEEE'
      ? t('dev.oui', devData.oui.count) : t('dev.ouiBuiltin');
    $('#ouiNote').textContent = devData.lanBlocked ? `${t('dev.blocked', devData.vpn)} ${ouiText}` : ouiText;
  }

  $('#devBody').addEventListener('click', async (e) => {
    const wake = e.target.closest('button[data-wake]');
    if (wake) {
      try {
        const res = await fetch('/api/wol', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'wifi-monitor' },
          body: JSON.stringify({ mac: wake.dataset.wake }),
        });
        toast(t(res.ok ? 'dev.wakeSent' : 'dev.wakeFail'), res.ok ? 'good' : 'bad');
      } catch { toast(t('dev.wakeFail'), 'bad'); }
      return;
    }
    const btn = e.target.closest('button[data-mark]');
    if (!btn) return;
    if (btn.dataset.mark === 'clear') delete marks[btn.dataset.mac];
    else marks[btn.dataset.mac] = btn.dataset.mark;
    store.set('marks', marks);
    renderDevices();
    renderSecurity();
  });
  /* ---------------- security panel ---------------- */
  async function loadSecurity() {
    const btn = $('#secBtn');
    if (btn) { btn.disabled = true; btn.textContent = t('sec.running'); }
    try { secAudit = await (await fetch('/api/security')).json(); } catch { secAudit = null; }
    if (btn) { btn.disabled = false; btn.textContent = t('sec.run'); }
    renderSecurity();
  }
  $('#secBtn').addEventListener('click', loadSecurity);

  function renderSecurity() {
    const list = $('#secList');
    const chip = $('#secChip');
    const rows = [];

    if (secAudit && secAudit.checks) {
      secAudit.checks.forEach((c) => {
        rows.push({
          status: c.status,
          title: t('sec.c.' + c.id),
          detail: c.detail,
        });
      });
    }

    if (devData && !devData.error) {
      const others = devData.devices.filter((d) => d.role === 'device');
      const sus = others.filter((d) => marks[d.mac] === 'sus').length;
      if (sus) rows.unshift({ status: 'bad', title: t('sec.suspicious', sus), detail: '' });
      (devData.security || []).forEach((f) => {
        if (f.severity === 'low') {
          rows.push({ status: 'warn', title: t('sec.' + f.code), detail: `${f.name} · ${f.ip}:${f.port}` });
        }
      });
    }

    if (!rows.length) {
      chip.hidden = true;
      list.innerHTML = `<li><span class="muted">${t('sec.needscan')}</span></li>`;
      return;
    }

    const badCount = rows.filter((r) => r.status === 'bad').length;
    const warnCount = rows.filter((r) => r.status === 'warn').length;
    chip.hidden = false;
    if (badCount) { chip.className = 'chip bad'; chip.textContent = `${badCount} ${t('sec.st.bad')}`; }
    else if (warnCount) { chip.className = 'chip warn'; chip.textContent = `${warnCount} ${t('sec.st.warn')}`; }
    else { chip.className = 'chip good'; chip.textContent = t('sec.allGood'); }

    const tone = { ok: 'good', warn: 'warn', bad: 'bad' };
    list.innerHTML = rows.map((r) => `<li class="sec-row">
      <span class="chip ${tone[r.status]}">${t('sec.st.' + r.status)}</span>
      <div class="what"><strong>${esc(r.title)}</strong>${r.detail ? `<div class="who mono">${esc(r.detail)}</div>` : ''}</div>
    </li>`).join('');
  }

  /* ---------------- scanning + alerts ---------------- */
  async function scan(auto = false) {
    if (scanning) return;
    scanning = true;
    const btn = $('#scanBtn');
    if (!auto) {
      btn.disabled = true;
      btn.innerHTML = `<span class="spin"></span>${t('dev.scanning')}`;
    }
    try {
      devData = await (await fetch('/api/devices')).json();
    } catch {
      if (!auto) devData = { devices: [], error: 'offline' };
    }
    scanning = false;
    btn.disabled = false;
    btn.textContent = t('dev.scan');
    renderDevices();
    loadSecurity();
    detectNewDevices();
  }
  $('#scanBtn').addEventListener('click', () => scan(false));

  function detectNewDevices() {
    if (!devData || !devData.devices) return;
    const fresh = devData.devices.filter((d) => d.role === 'device' && d.mac && !known.includes(d.mac));
    const firstRun = known.length === 0;
    if (fresh.length) {
      known = [...known, ...fresh.map((d) => d.mac)];
      store.set('known', known);
    }
    if (firstRun || !alertsOn) return;
    fresh.forEach((d) => {
      const name = d.name || d.vendor || d.mac;
      const msg = t('alerts.new', name, d.ip);
      toast(msg, 'bad');
      beep();
      if ('Notification' in window && Notification.permission === 'granted') {
        new Notification(t('app.title'), { body: msg });
      }
    });
  }

  function renderAlertBtn() {
    const b = $('#alertBtn');
    b.classList.toggle('on', alertsOn);
    b.setAttribute('aria-pressed', alertsOn);
    b.title = t(alertsOn ? 'alerts.hintOn' : 'alerts.hintOff');
    $('#alertText').textContent = t(alertsOn ? 'alerts.on' : 'alerts.off');
  }

  $('#alertBtn').addEventListener('click', async () => {
    alertsOn = !alertsOn;
    store.set('alerts', alertsOn);
    renderAlertBtn();
    if (alertsOn && 'Notification' in window) {
      if (Notification.permission === 'default') await Notification.requestPermission();
      if (Notification.permission === 'denied') toast(t('alerts.denied'));
    }
  });
  /* ---------------- speed test ---------------- */
  function diagMessage(d) {
    if (!d.adapter) return t('diag.adapter');
    if (!d.gateway && d.vpn) return t('diag.vpn', d.vpn);
    if (!d.gateway) return t('diag.gateway');
    if (!d.dns) return t('diag.dns');
    if (!d.tcp) return t('diag.tcp');
    return t('diag.servers');
  }

  function renderSpeed() {
    const out = $('#speedOut');
    if (!speed) { out.innerHTML = `<span class="muted">${t('speed.idle')}</span>`; return; }
    const rows = (speed.sources || []).map((s) =>
      `<li class="${s.ok ? '' : 'fail'}"><span>${esc(s.name)}</span><b>${s.ok ? s.mbps + ' Mbps' : esc(s.error || '')}</b></li>`).join('');
    const list = rows ? `<div class="src"><p class="muted">${t('speed.servers')}</p><ul>${rows}</ul></div>` : '';
    if (!speed.ok) {
      out.innerHTML = `<div class="diag"><strong>${t('speed.fail')}</strong><p>${esc(speed.diag ? diagMessage(speed.diag) : '')}</p></div>${list}`;
      return;
    }
    const lat = speed.latency == null ? '—' : speed.latency;
    const isp = speed.isp || {};
    const ispLine = [isp.isp, isp.ip, isp.loc].filter(Boolean).join(' · ');
    const ispHtml = ispLine ? `<p class="muted note"><strong>${esc(ispLine)}</strong></p>` : '';
    out.innerHTML = `
      <div class="cell"><small>${t('kpi.down')}</small><strong>${speed.down}</strong> Mbps</div>
      <div class="cell"><small>${t('kpi.up')}</small><strong>${speed.up == null ? '—' : speed.up}</strong>${speed.up == null ? '' : ' Mbps'}</div>
      <div class="cell"><small>${t('speed.latency')}</small><strong>${lat}</strong>${speed.latency == null ? '' : ' ms'}</div>
      ${ispHtml}${list}`;
  }
  $('#speedBtn').addEventListener('click', async () => {
    const btn = $('#speedBtn');
    btn.disabled = true;
    btn.innerHTML = `<span class="spin"></span>${t('speed.running')}`;
    try { speed = await (await fetch('/api/speedtest')).json(); } catch { speed = { ok: false }; }
    btn.disabled = false;
    btn.textContent = t('speed.run');
    renderSpeed();
  });

  /* ---------------- rooms ---------------- */
  function renderRooms() {
    $('#roomBody').innerHTML = rooms.length
      ? rooms.map((r, i) => `<tr><td data-label="${t('rooms.col.room')}"><strong>${esc(r.name)}</strong></td><td data-label="${t('rooms.col.signal')}">${r.signalPct}% <span class="muted">(${r.rssi} dBm)</span></td><td data-label="${t('rooms.col.dist')}">≈ ${r.distance} m</td><td data-label="${t('rooms.col.ping')}">${r.ping == null ? '—' : r.ping + ' ms'}</td><td class="right"><button class="btn-mini" data-i="${i}" title="${esc(t('rooms.remove'))}">✕</button></td></tr>`).join('')
      : `<tr><td class="empty" colspan="5">${t('rooms.empty')}</td></tr>`;
  }
  $('#roomForm').addEventListener('submit', (e) => {
    e.preventDefault();
    if (!metrics || metrics.booting) return;
    const input = $('#roomInput');
    rooms.unshift({ name: input.value.trim() || `#${rooms.length + 1}`, signalPct: metrics.signalPct,
      rssi: metrics.rssi, distance: calcDistance(metrics.rssi, metrics.is5Ghz), ping: metrics.ping });
    store.set('rooms', rooms);
    input.value = '';
    renderRooms();
  });
  $('#roomBody').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-i]');
    if (!btn) return;
    rooms.splice(Number(btn.dataset.i), 1);
    store.set('rooms', rooms);
    renderRooms();
  });

  $('#envSelect').value = envN.toFixed(1);
  $('#envSelect').addEventListener('change', (e) => {
    envN = Number(e.target.value) || 3.0;
    store.set('envN', envN);
    renderMetrics();
  });
  $('#calBtn').addEventListener('click', () => {
    if (!metrics || metrics.booting) return;
    calRef = metrics.rssi;
    store.set('calRef', calRef);
    toast(t('prox.calDone', calRef), 'good');
    renderMetrics();
  });
  $('#calResetBtn').addEventListener('click', () => {
    calRef = null;
    store.set('calRef', null);
    toast(t('prox.calCleared'));
    renderMetrics();
  });
  $('#locBtn').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/open-location', { method: 'POST', headers: { 'X-Requested-With': 'wifi-monitor' } });
      if (res.ok) toast(t('loc.opened'), 'good');
    } catch {}
  });

  window.addEventListener('resize', () => { drawChart(); renderHistory(); drawProxChart(); });

  /* ---------------- start ---------------- */
  ready = true;
  applyI18n();
  drawChart();
  poll();
  setInterval(poll, 1000);
  scan(false);
  loadSecurity();
  loadChannels();
  loadHistory();
  loadEvents();
  setInterval(loadHistory, 30000);
  setInterval(loadEvents, 15000);
  setInterval(() => { if (alertsOn) scan(true); }, 60000);
})();
