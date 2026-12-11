(() => {
  const { $, esc, t, apiGet, toast, onLangChange, onThemeChange } = window.WM;
  const rttSeries = [];
  const jitSeries = [];
  let liveRunning = true;
  let bloatRunning = false;
  let lastLive = null;
  let lastBloat = null;
  let lastRegions = null;

  function tierClass(status) {
    if (status === 'optimal' || status === 'good') return 'good';
    if (status === 'playable') return 'warn';
    return 'bad';
  }

  function renderLive() {
    if (!lastLive) return;
    const ext = lastLive.internet || {};
    const avg = ext.avgMs != null ? `${ext.avgMs} ms` : '—';
    const jit = ext.jitterMs != null ? `${ext.jitterMs} ms` : '—';
    const loss = `${ext.lossPct ?? 0}%`;
    const rtr = lastLive.routerMs != null ? `${lastLive.routerMs} ms` : '—';
    $('#gmLiveStatsLine').textContent = `${t('gm.avg')}: ${avg} · ${t('gm.jitter')}: ${jit} · ${t('isp.loss')}: ${loss} · ${t('kpi.ping')}: ${rtr}`;

    const rd = lastLive.readiness || {};
    const map = [
      ['fps', '#gmBadgeFps'],
      ['moba', '#gmBadgeMoba'],
      ['cloud', '#gmBadgeCloud'],
      ['calls', '#gmBadgeCalls'],
    ];
    for (const [key, sel] of map) {
      const st = (rd[key] && rd[key].status) || 'poor';
      const el = $(sel);
      el.className = `chip ${tierClass(st)}`;
      el.textContent = t(`gm.tier.${st}`);
    }
    drawJitterChart();
  }

  function drawJitterChart() {
    const cv = $('#jitterCanvas');
    if (!cv) return;
    const dpr = window.devicePixelRatio || 1;
    const w = cv.clientWidth || 520;
    const h = cv.clientHeight || 200;
    cv.width = Math.round(w * dpr);
    cv.height = Math.round(h * dpr);
    const c = cv.getContext('2d');
    c.scale(dpr, dpr);
    c.clearRect(0, 0, w, h);

    const style = getComputedStyle(document.documentElement);
    const gridCol = style.getPropertyValue('--grid').trim() || 'rgba(255,255,255,0.07)';
    const mutedCol = style.getPropertyValue('--muted').trim() || '#8a94a4';
    const rxCol = style.getPropertyValue('--rx').trim() || '#5b9dff';
    const txCol = style.getPropertyValue('--tx').trim() || '#3ccf91';

    const maxVal = Math.max(60, ...rttSeries, ...jitSeries.map((v) => v * 2)) * 1.15;
    const padL = 38, padR = 10, padT = 10, padB = 20;
    const pw = w - padL - padR;
    const ph = h - padT - padB;

    c.strokeStyle = gridCol;
    c.fillStyle = mutedCol;
    c.font = '11px Inter, sans-serif';
    for (let i = 0; i <= 3; i++) {
      const y = padT + (ph * i) / 3;
      c.beginPath(); c.moveTo(padL, y); c.lineTo(w - padR, y); c.stroke();
      const label = `${Math.round(maxVal * (1 - i / 3))}ms`;
      c.fillText(label, 2, y + 4);
    }

    const plotLine = (arr, color) => {
      if (arr.length < 2) return;
      c.strokeStyle = color;
      c.lineWidth = 2.2;
      c.beginPath();
      arr.forEach((v, idx) => {
        const x = padL + (idx / Math.max(1, 39)) * pw;
        const y = padT + ph - (Math.min(maxVal, v) / maxVal) * ph;
        if (idx === 0) c.moveTo(x, y); else c.lineTo(x, y);
      });
      c.stroke();
    };

    plotLine(rttSeries, rxCol);
    plotLine(jitSeries, txCol);
  }

  function renderBloat() {
    if (!lastBloat) return;
    if (!lastBloat.ok) {
      $('#gmBloatBox').innerHTML = `<p class="muted">${esc(t('speed.fail'))}</p>`;
      return;
    }
    const b = lastBloat;
    const gCls = (b.grade === 'A+' || b.grade === 'A') ? '' : (b.grade === 'B' || b.grade === 'C' ? 'warn' : 'bad');
    $('#gmBloatBox').innerHTML = `
      <div class="bloat-result">
        <div class="grade-badge ${gCls}">${esc(b.grade)}</div>
        <div>
          <strong style="font-size:15px">${esc(t(`gm.bloatGrade.${b.grade}`))}</strong>
          <p class="muted" style="font-size:12.5px;margin:4px 0 10px">${esc(t('gm.bloatExplain', b.maxDeltaMs))}</p>
          <div class="bloat-bars">
            <div class="cell" style="background:var(--panel);padding:8px 10px;border-radius:8px;border:1px solid var(--line)">
              <small class="muted">${esc(t('gm.idlePing'))}</small>
              <div style="font-size:16px;font-weight:700">${b.idleMs} ms</div>
            </div>
            <div class="cell" style="background:var(--panel);padding:8px 10px;border-radius:8px;border:1px solid var(--line)">
              <small class="muted">${esc(t('gm.dlLoaded'))}</small>
              <div style="font-size:16px;font-weight:700">${b.downLoadedMs} ms <span class="muted" style="font-size:11.5px">(+${b.deltaDownMs})</span></div>
            </div>
            <div class="cell" style="background:var(--panel);padding:8px 10px;border-radius:8px;border:1px solid var(--line)">
              <small class="muted">${esc(t('gm.ulLoaded'))}</small>
              <div style="font-size:16px;font-weight:700">${b.upLoadedMs} ms <span class="muted" style="font-size:11.5px">(+${b.deltaUpMs})</span></div>
            </div>
          </div>
        </div>
      </div>
    `;
  }

  function renderRegions() {
    if (!lastRegions) return;
    const rows = lastRegions.regions || [];
    if (lastRegions.best) {
      $('#gmBestRegSub').textContent = t('gm.bestRegion', lastRegions.best.name, lastRegions.best.avgMs);
    }
    $('#gmRegBody').innerHTML = rows.map((r, idx) => {
      const cls = tierClass(r.tier);
      const star = idx === 0 && r.avgMs != null ? ' ★' : '';
      return `
        <tr>
          <td data-label="${esc(t('gm.col.region'))}"><strong>${esc(r.name)}${star}</strong></td>
          <td class="muted" data-label="${esc(t('gm.col.services'))}">${esc(r.games)}</td>
          <td class="mono" data-label="${esc(t('gm.col.avg'))}">${r.avgMs != null ? `<strong>${r.avgMs} ms</strong>` : '—'}</td>
          <td class="mono" data-label="${esc(t('gm.col.jitter'))}">${r.jitterMs != null ? `${r.jitterMs} ms` : '—'}</td>
          <td class="mono" data-label="${esc(t('gm.col.loss'))}">${r.lossPct}%</td>
          <td class="right" data-label="${esc(t('dev.col.status'))}"><span class="chip ${cls}">${esc(t(`gm.tier.${r.tier}`))}</span></td>
        </tr>
      `;
    }).join('');
  }

  async function pollLive() {
    if (!liveRunning || bloatRunning) return;
    try {
      const res = await apiGet('/api/gaming/live');
      lastLive = res;
      const ext = res.internet || {};
      if (ext.avgMs != null) {
        rttSeries.push(ext.avgMs);
        jitSeries.push(ext.jitterMs || 0);
        if (rttSeries.length > 40) rttSeries.shift();
        if (jitSeries.length > 40) jitSeries.shift();
      }
      renderLive();
    } catch { /* ignore transient error */ }
  }

  async function loadRegions() {
    const btn = $('#gmRegBtn');
    btn.disabled = true;
    btn.innerHTML = `<span class="spin"></span><span>${esc(t('speed.running'))}</span>`;
    try {
      lastRegions = await apiGet('/api/gaming/regions');
      renderRegions();
    } catch (err) {
      toast(err.message, 'bad');
    } finally {
      btn.disabled = false;
      btn.textContent = t('gm.refreshReg');
    }
  }

  $('#gmToggleLiveBtn').addEventListener('click', () => {
    liveRunning = !liveRunning;
    $('#gmToggleLiveBtn').textContent = liveRunning ? t('gm.pauseLive') : t('gm.resumeLive');
    if (liveRunning) pollLive();
  });

  $('#gmBloatBtn').addEventListener('click', async () => {
    if (bloatRunning) return;
    bloatRunning = true;
    const btn = $('#gmBloatBtn');
    btn.disabled = true;
    btn.innerHTML = `<span class="spin"></span><span>${esc(t('gm.runningBloat'))}</span>`;
    try {
      lastBloat = await apiGet('/api/gaming/bufferbloat');
      renderBloat();
    } catch (err) {
      toast(err.message, 'bad');
    } finally {
      bloatRunning = false;
      btn.disabled = false;
      btn.textContent = t('gm.runBloat');
    }
  });

  $('#gmRegBtn').addEventListener('click', loadRegions);

  onLangChange(() => {
    $('#gmToggleLiveBtn').textContent = liveRunning ? t('gm.pauseLive') : t('gm.resumeLive');
    if (!bloatRunning) $('#gmBloatBtn').textContent = t('gm.runBloat');
    renderLive();
    renderBloat();
    renderRegions();
  });
  onThemeChange(drawJitterChart);
  window.addEventListener('resize', drawJitterChart);

  pollLive();
  setInterval(pollLive, 2600);
  loadRegions();
})();
