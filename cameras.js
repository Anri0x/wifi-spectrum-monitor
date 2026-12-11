(() => {
  const { $, esc, t, apiGet, toast, copyText, fmtTime, onLangChange } = window.WM;
  let scanData = null;
  let scanning = false;

  function renderScan() {
    if (!scanData) return;
    const d = scanData;
    if (!d.ok) {
      toast(t('dev.noip'), 'warn');
      return;
    }

    const cands = d.candidates || [];
    const verdictWrap = $('#camVerdictWrap');
    verdictWrap.classList.remove('hidden');

    const vCard = $('#camVerdictCard');
    const cls = d.riskLevel === 'clear' ? 'good' : (d.riskLevel === 'caution' ? 'warn' : 'bad');
    vCard.className = `verdict-banner ${cls}`;
    $('#camCountBig').textContent = `${cands.length}`;
    $('#camVerdictTitle').textContent = t(`cam.v.${d.riskLevel}.title`, cands.length);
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

  $('#camListBox').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-copy-ip]');
    if (btn) copyText(btn.dataset.copyIp);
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
  onLangChange(renderScan);
  runScan();
})();
