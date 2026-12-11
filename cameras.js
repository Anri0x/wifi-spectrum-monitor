(() => {
  const { $, esc, t, apiGet, toast, copyText, fmtTime, onLangChange } = window.WM;
  let scanData = null;
  let scanning = false;
  let trackingBssid = '';
  let trackTimer = null;

  function playGeigerBeep(pct) {
    if (!$('#camBeepChk').checked) return;
    try {
      const ctx = new (window.AudioContext || window.webkitAudioContext)();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = 'sine';
      osc.frequency.value = 380 + Math.max(0, Math.min(100, pct)) * 7;
      gain.gain.setValueAtTime(0.12, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.12);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.13);
    } catch { /* audio unavailable */ }
  }

  function populateTrackSelect(d) {
    const sel = $('#camTrackSelect');
    const prev = sel.value;
    const aps = d.trackableAps || [];
    const rc = d.radioCandidates || [];
    const seen = new Set();
    const list = [];
    for (const item of [...rc, ...aps]) {
      if (!item.bssid || seen.has(item.bssid)) continue;
      seen.add(item.bssid);
      list.push(item);
    }
    if (!list.length) {
      sel.innerHTML = `<option value="">${esc(t('cam.trackNone'))}</option>`;
      $('#camTrackBtn').disabled = true;
      return;
    }
    sel.innerHTML = list.map((ap) => {
      const name = ap.ssid || t('ch.hidden');
      const vend = ap.vendor ? ` · ${ap.vendor}` : '';
      return `<option value="${esc(ap.bssid)}">${esc(name)} (${esc(ap.bssid)} · ${ap.signal}%${esc(vend)})</option>`;
    }).join('');
    if (prev && seen.has(prev)) sel.value = prev;
    $('#camTrackBtn').disabled = false;
  }

  function renderScan() {
    if (!scanData) return;
    const d = scanData;
    if (!d.ok) {
      toast(t('dev.noip'), 'warn');
      return;
    }

    const cands = d.candidates || [];
    const rcands = d.radioCandidates || [];
    const ble = d.ble || { devices: [], suspiciousCount: 0, totalCount: 0 };
    const flaggedTotal = cands.length + rcands.length + (ble.suspiciousCount || 0);

    $('#camVerdictWrap').classList.remove('hidden');
    const vCard = $('#camVerdictCard');
    const cls = d.riskLevel === 'clear' ? 'good' : (d.riskLevel === 'caution' ? 'warn' : 'bad');
    vCard.className = `verdict-banner ${cls}`;
    $('#camCountBig').textContent = `${flaggedTotal}`;
    $('#camVerdictTitle').textContent = t(`cam.v.${d.riskLevel}.title`, flaggedTotal);
    $('#camVerdictDesc').textContent = t(`cam.v.${d.riskLevel}.desc`, {
      high: d.highCount || 0,
      med: d.mediumCount || 0,
      low: d.lowCount || 0,
      total: d.totalScanned || 0,
    });

    const chip = $('#camTimeChip');
    chip.hidden = false;
    chip.textContent = `${fmtTime(d.ts)} · ${d.seconds}s`;
    $('#camScanMeta').textContent = t('cam.scannedMeta', d.totalScanned, d.subnet || 'LAN', d.seconds);

    // 1. On-Network Cameras
    const listBox = $('#camListBox');
    if (!cands.length) {
      listBox.innerHTML = `
        <div class="layer-card ok" style="grid-column:1/-1">
          <div class="layer-top">
            <strong>${esc(t('cam.noneTitle'))}</strong>
            <span class="chip good">${esc(t('cam.risk.clear'))}</span>
          </div>
          <div class="layer-desc">${esc(t('cam.noneDesc'))}</div>
        </div>
      `;
    } else {
      listBox.innerHTML = cands.map((c) => {
        const st = c.risk === 'high' ? 'bad' : (c.risk === 'medium' ? 'warn' : 'ok');
        const chipCls = c.risk === 'high' ? 'bad' : (c.risk === 'medium' ? 'warn' : '');
        const evList = (c.evidence || []).map((ev) => t(`cam.ev.${ev}`)).join(' · ');
        const portsStr = (c.cameraPorts && c.cameraPorts.length)
          ? c.cameraPorts.join(', ')
          : (c.ports && c.ports.length ? c.ports.join(', ') : '—');
        const extraInfo = [c.rtspStatus, c.httpTitle].filter(Boolean).join(' · ');
        return `
          <div class="layer-card ${st}">
            <div class="layer-top">
              <strong>${esc(c.name)}</strong>
              <span class="chip ${chipCls}">${esc(t(`cam.risk.${c.risk}`))}</span>
            </div>
            <div class="layer-metric mono" style="font-size:14px">${esc(c.ip)} ${c.mac ? `· ${esc(c.mac)}` : ''}</div>
            <div class="layer-desc">${esc(c.vendor || t('kind.unknown'))}</div>
            <div class="layer-desc"><strong>${esc(t('cam.evidence'))}:</strong> ${esc(evList)}</div>
            <div class="layer-desc"><strong>${esc(t('cam.ports'))}:</strong> <span class="mono">${esc(portsStr)}</span></div>
            ${extraInfo ? `<div class="layer-desc mono">${esc(extraInfo)}</div>` : ''}
            <div style="display:flex;gap:8px;margin-top:4px;flex-wrap:wrap">
              <button type="button" class="btn-mini" data-copy-ip="${esc(c.ip)}">${esc(t('cam.copyIp'))}</button>
              ${c.adminUrl ? `<a class="btn-mini" style="display:inline-flex;align-items:center;text-decoration:none" href="${esc(c.adminUrl)}" target="_blank" rel="noopener">${esc(t('cam.openUi'))} ↗</a>` : ''}
            </div>
          </div>
        `;
      }).join('');
    }

    // 2. Off-Network Wi-Fi Radio Candidates
    $('#camRadioChip').textContent = `${rcands.length}`;
    $('#camRadioSub').textContent = t('cam.radioMeta', d.radioScannedCount || 0);
    const radioBox = $('#camRadioBox');
    if (!rcands.length) {
      radioBox.innerHTML = `
        <div class="layer-card ok">
          <div class="layer-top">
            <strong>${esc(t('cam.radioCleanTitle'))}</strong>
            <span class="chip good">${esc(t('cam.risk.clear'))}</span>
          </div>
          <div class="layer-desc">${esc(t('cam.radioCleanDesc'))}</div>
        </div>
      `;
    } else {
      radioBox.innerHTML = rcands.map((rc) => {
        const st = rc.risk === 'high' ? 'bad' : (rc.risk === 'medium' ? 'warn' : 'ok');
        const chipCls = rc.risk === 'high' ? 'bad' : (rc.risk === 'medium' ? 'warn' : '');
        const evList = (rc.evidence || []).map((ev) => t(`cam.ev.${ev}`)).join(' · ');
        return `
          <div class="layer-card ${st}">
            <div class="layer-top">
              <strong>${esc(rc.ssid || t('ch.hidden'))}</strong>
              <span class="chip ${chipCls}">${esc(t(`cam.risk.${rc.risk}`))}</span>
            </div>
            <div class="layer-metric mono" style="font-size:13.5px">${rc.signal}% (${rc.rssi} dBm) · Ch ${rc.channel} · ${esc(t(`cam.prox.${rc.proximity}`))}</div>
            <div class="layer-desc mono" style="font-size:12px">${esc(rc.bssid)} ${rc.vendor ? `· ${esc(rc.vendor)}` : ''}</div>
            <div class="layer-desc">${esc(evList)}</div>
            <div style="margin-top:4px">
              <button type="button" class="btn-mini good" data-track-bssid="${esc(rc.bssid)}">${esc(t('cam.trackThis'))}</button>
            </div>
          </div>
        `;
      }).join('');
    }

    populateTrackSelect(d);

    // 3. Bluetooth / BLE Beacons
    const bleList = ble.devices || [];
    $('#camBleChip').textContent = `${bleList.length}`;
    if (!bleList.length) {
      $('#camBleBody').innerHTML = `<tr><td colspan="4" class="empty">${esc(t('cam.bleEmpty'))}</td></tr>`;
    } else {
      $('#camBleBody').innerHTML = bleList.map((b) => {
        const chipCls = b.risk === 'high' ? 'bad' : (b.risk === 'medium' ? 'warn' : (b.risk === 'low' ? 'warn' : 'good'));
        const stText = b.risk === 'safe' ? t('cam.risk.clear') : t(`cam.bleRisk.${b.risk}`);
        const sig = b.rssi != null ? `${b.rssi} dBm` : '—';
        return `
          <tr>
            <td data-label="${esc(t('dev.col.device'))}">
              <strong>${esc(b.name || t('cam.bleUnnamed'))}</strong>
              <div class="muted" style="font-size:11.5px">${esc(b.vendor || '')}</div>
            </td>
            <td class="mono" data-label="${esc(t('dev.col.mac'))}">${esc(b.mac)}</td>
            <td class="mono" data-label="${esc(t('kpi.signal'))}">${esc(sig)}</td>
            <td class="right" data-label="${esc(t('dev.col.status'))}"><span class="chip ${chipCls}">${esc(stText)}</span></td>
          </tr>
        `;
      }).join('');
    }

    // 4. Safe LAN Devices
    const safe = d.safeDevices || [];
    $('#camSafeCount').textContent = `${safe.length}`;
    if (!safe.length) {
      $('#camSafeBody').innerHTML = `<tr><td colspan="3" class="empty">${esc(t('cam.noSafe'))}</td></tr>`;
    } else {
      $('#camSafeBody').innerHTML = safe.map((s) => `
        <tr>
          <td data-label="${esc(t('dev.col.device'))}"><strong>${esc(s.name)}</strong><div class="muted" style="font-size:11.5px">${esc(s.vendor || '')}</div></td>
          <td class="mono" data-label="${esc(t('dev.col.ip'))}">${esc(s.ip)}</td>
          <td class="right" data-label="${esc(t('dev.col.type'))}">${esc(t(`kind.${s.kind}`))}</td>
        </tr>
      `).join('');
    }
  }

  async function pollTracker() {
    if (!trackingBssid) return;
    try {
      const res = await apiGet(`/api/cameras/track?bssid=${encodeURIComponent(trackingBssid)}`);
      if (!res.found) {
        $('#camTrackZone').textContent = t('cam.trackLost');
        $('#camTrackDist').textContent = '—';
        $('#camTrackBar').className = 'meter-bar';
        $('#camTrackBar').innerHTML = '<i style="width:0%"></i>';
        return;
      }
      const pct = res.signalPct || 0;
      const barCls = res.zone === 'hot' ? 'bad' : (res.zone === 'warm' ? 'warn' : '');
      $('#camTrackZone').textContent = t(`cam.zone.${res.zone}`);
      $('#camTrackDist').textContent = `~${res.distanceM} m`;
      const bar = $('#camTrackBar');
      bar.className = `meter-bar ${barCls}`;
      bar.innerHTML = `<i style="width:${pct}%"></i>`;
      $('#camTrackDetail').textContent = `${res.ssid || t('ch.hidden')} · ${res.bssid} · ${pct}% (${res.rssi} dBm)`;
      playGeigerBeep(pct);
    } catch { /* ignore transient */ }
  }

  function stopTracking() {
    trackingBssid = '';
    if (trackTimer) { clearInterval(trackTimer); trackTimer = null; }
    $('#camTrackBtn').textContent = t('cam.trackStart');
  }

  function startTracking(bssid) {
    if (!bssid) return;
    stopTracking();
    trackingBssid = bssid;
    $('#camTrackSelect').value = bssid;
    $('#camTrackBtn').textContent = t('cam.trackStop');
    pollTracker();
    trackTimer = setInterval(pollTracker, 1800);
  }

  $('#camListBox').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-copy-ip]');
    if (btn) copyText(btn.dataset.copyIp);
  });

  $('#camRadioBox').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-track-bssid]');
    if (btn) {
      startTracking(btn.dataset.trackBssid);
      $('#camTrackBox').scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  });

  $('#camTrackBtn').addEventListener('click', () => {
    if (trackingBssid) {
      stopTracking();
    } else {
      startTracking($('#camTrackSelect').value);
    }
  });

  async function runScan() {
    if (scanning) return;
    scanning = true;
    const btn = $('#camScanBtn');
    btn.disabled = true;
    btn.innerHTML = `<span class="spin"></span><span>${esc(t('cam.scanning'))}</span>`;
    try {
      scanData = await apiGet('/api/cameras/scan');
      renderScan();
    } catch (err) {
      toast(err.message || 'Error', 'bad');
    } finally {
      scanning = false;
      btn.disabled = false;
      btn.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg><span>${esc(t('cam.scanBtn'))}</span>`;
    }
  }

  $('#camScanBtn').addEventListener('click', runScan);
  onLangChange(() => {
    $('#camTrackBtn').textContent = trackingBssid ? t('cam.trackStop') : t('cam.trackStart');
    renderScan();
  });
  runScan();
})();
