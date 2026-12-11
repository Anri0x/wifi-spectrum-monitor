(() => {
  const { $, esc, t, apiGet, apiPost, toast, copyText, fmtTime, fmtDur, onLangChange } = window.WM;
  let report = null;
  let verifying = false;

  function populateForm(prof) {
    if (!prof) return;
    $('#ispNameIn').value = prof.ispName || '';
    $('#ispDownIn').value = prof.planDown || 100;
    $('#ispUpIn').value = prof.planUp || 50;
    $('#ispAccIn').value = prof.customerId || '';
  }

  function buildComplaintMessage(r) {
    const prof = r.profile || {};
    const loc = r.localNetwork || {};
    const av = r.availability24h || {};
    const sp = r.speedAudit || {};
    const ispName = prof.ispName || r.detectedIsp || 'ISP';
    const accLine = prof.customerId ? ` (${t('isp.f.acc')}: ${prof.customerId})` : '';
    const gwPing = loc.avgRouterPingMs != null ? `${loc.avgRouterPingMs} ms` : 'OK';
    const dlStr = sp.medianDown != null
      ? `${sp.medianDown} Mbps / ${sp.planDown} Mbps (${sp.downDeliveryPct}%)`
      : t('isp.noSpeedYet');
    const ulStr = sp.medianUp != null
      ? `${sp.medianUp} Mbps / ${sp.planUp} Mbps (${sp.upDeliveryPct}%)`
      : '—';

    if (window.WM.lang === 'ka') {
      return [
        `მოგესალმებით, ${ispName}${accLine}.`,
        `გიგზავნით 24-საათიანი ტექნიკური მონიტორინგის რეპორტს (${r.reportId}, ${fmtTime(r.ts)}):`,
        ``,
        `1. ჩემი ლოკალური ქსელი და როუტერი გამართულია:`,
        `   • როუტერის (${loc.gatewayIp || 'Gateway'}) საშუალო Ping: ${gwPing} (ლოკალური გათიშვები: ${av.gatewayOutageCount || 0})`,
        `   • Wi-Fi კავშირი: ${loc.ssid || 'LAN'} (${loc.linkRxMbps || '—'} Mbps)`,
        ``,
        `2. პროვაიდერის გარე ხაზზე ფიქსირდება:`,
        `   • 24 სთ ხელმისაწვდომობა: ${av.uptimePct}%`,
        `   • გარე ინტერნეტის წყვეტა (მაშინ როცა როუტერი მუშაობდა): ${av.ispOutageCount} შემთხვევა (ჯამში ${fmtDur(av.ispDowntimeSec || 0)})`,
        `   • ჩამოტვირთვის სიჩქარე (მედიანა vs ტარიფი): ${dlStr}`,
        `   • ატვირთვის სიჩქარე (მედიანა vs ტარიფი): ${ulStr}`,
        r.publicIp ? `   • გარე IP: ${r.publicIp}` : '',
        ``,
        `გთხოვთ შეამოწმოთ ხაზის სტაბილურობა და პორტის პროფილი თქვენს მხარეს.`,
      ].filter(Boolean).join('\n');
    }

    return [
      `Hello ${ispName} Support${accLine},`,
      `Please find below my 24-hour automated line audit (${r.reportId}, generated ${fmtTime(r.ts)}):`,
      ``,
      `1. Local Home Router & LAN Verified Healthy:`,
      `   • Local Gateway (${loc.gatewayIp || 'Router'}) Avg Ping: ${gwPing} (Local drops: ${av.gatewayOutageCount || 0})`,
      `   • Local Link: ${loc.ssid || 'LAN'} (${loc.linkRxMbps || '—'} Mbps PHY)`,
      ``,
      `2. Upstream ISP Line Measurements:`,
      `   • 24h Internet Uptime: ${av.uptimePct}%`,
      `   • Upstream ISP Drops (while local router remained reachable): ${av.ispOutageCount} event(s) (${fmtDur(av.ispDowntimeSec || 0)} total)`,
      `   • Download Delivery (Median vs Contract): ${dlStr}`,
      `   • Upload Delivery (Median vs Contract): ${ulStr}`,
      r.publicIp ? `   • Public IP: ${r.publicIp}` : '',
      ``,
      `Please inspect upstream routing, packet loss, and line provisioning on my account.`,
    ].filter(Boolean).join('\n');
  }

  function renderReport() {
    if (!report) return;
    const r = report;
    const prof = r.profile || {};
    const loc = r.localNetwork || {};
    const av = r.availability24h || {};
    const sp = r.speedAudit || {};

    $('#ispReportHeading').textContent = `${t('isp.docHeading')} · ${r.reportId}`;
    const metaParts = [
      prof.ispName || r.detectedIsp || t('isp.unknownIsp'),
      r.publicIp ? `IP ${r.publicIp}` : '',
      fmtTime(r.ts),
    ].filter(Boolean);
    $('#ispReportMeta').textContent = metaParts.join(' · ');

    const slaCls = r.slaStatus === 'compliant' ? 'good' : (r.slaStatus === 'degraded' ? 'warn' : 'bad');
    const slaEl = $('#ispSlaBadge');
    slaEl.className = `chip ${slaCls}`;
    slaEl.textContent = t(`isp.sla.${r.slaStatus}`);

    const locBadge = $('#ispLocalBadge');
    locBadge.className = `chip ${loc.localHealthy ? 'good' : 'warn'}`;
    locBadge.textContent = loc.localHealthy ? t('isp.localOk') : t('isp.localCheck');

    $('#ispLocalFacts').innerHTML = [
      [t('link.network'), esc(loc.ssid || 'Ethernet / LAN')],
      [t('link.gateway'), `<span class="mono">${esc(loc.gatewayIp || '—')}</span>`],
      [t('isp.avgRouterPing'), loc.avgRouterPingMs != null ? `${loc.avgRouterPingMs} ms` : '—'],
      [t('isp.p95RouterPing'), loc.p95RouterPingMs != null ? `${loc.p95RouterPingMs} ms` : '—'],
      [t('kpi.signal'), loc.signalPct != null && loc.signalPct >= 0 ? `${loc.signalPct}% (${loc.rssi} dBm)` : '—'],
      [t('isp.localDrops'), `${av.gatewayOutageCount || 0}`],
    ].map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('');

    const upBadge = $('#ispUpstreamBadge');
    upBadge.className = `chip ${slaCls}`;
    upBadge.textContent = `${av.uptimePct}% ${t('isp.uptime')}`;

    const dlPct = sp.downDeliveryPct != null ? Math.min(100, Math.round(sp.downDeliveryPct)) : 0;
    const ulPct = sp.upDeliveryPct != null ? Math.min(100, Math.round(sp.upDeliveryPct)) : 0;
    const dlBarCls = sp.downDeliveryPct == null ? '' : (sp.downDeliveryPct >= 80 ? '' : (sp.downDeliveryPct >= 55 ? 'warn' : 'bad'));
    const ulBarCls = sp.upDeliveryPct == null ? '' : (sp.upDeliveryPct >= 80 ? '' : (sp.upDeliveryPct >= 55 ? 'warn' : 'bad'));

    $('#ispSpeedMeters').innerHTML = `
      <div style="margin-bottom:10px">
        <div style="display:flex;justify-content:space-between;font-size:12.5px">
          <span>${esc(t('kpi.down'))} (${sp.medianDown != null ? `${sp.medianDown} / ${sp.planDown} Mbps` : esc(t('isp.noSpeedYet'))})</span>
          <strong>${sp.downDeliveryPct != null ? `${sp.downDeliveryPct}%` : '—'}</strong>
        </div>
        <div class="meter-bar ${dlBarCls}"><i style="width:${dlPct}%"></i></div>
      </div>
      <div>
        <div style="display:flex;justify-content:space-between;font-size:12.5px">
          <span>${esc(t('kpi.up'))} (${sp.medianUp != null ? `${sp.medianUp} / ${sp.planUp} Mbps` : '—'})</span>
          <strong>${sp.upDeliveryPct != null ? `${sp.upDeliveryPct}%` : '—'}</strong>
        </div>
        <div class="meter-bar ${ulBarCls}"><i style="width:${ulPct}%"></i></div>
      </div>
    `;

    const liveExt = r.liveProbe && r.liveProbe.internet;
    $('#ispUpstreamFacts').innerHTML = [
      [t('isp.ispOutages'), `${av.ispOutageCount || 0} (${fmtDur(av.ispDowntimeSec || 0)})`],
      [t('isp.speedRunsCount'), `${sp.runCount || 0}`],
      ...(liveExt ? [[t('isp.liveExtPing'), `${liveExt.avgMs ?? '—'} ms (${t('isp.loss')} ${liveExt.lossPct}%)`]] : []),
    ].map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');

    // Outage table
    const evs = av.allEvents || [];
    if (!evs.length) {
      $('#ispOutageBody').innerHTML = `<tr><td colspan="3" class="empty">${esc(t('out.none'))}</td></tr>`;
    } else {
      $('#ispOutageBody').innerHTML = evs.map((e) => {
        const isIsp = e.kind === 'internet';
        const dur = e.end ? fmtDur((e.end - e.start) / 1000) : t('out.ongoing');
        const badge = isIsp
          ? `<span class="chip bad">${esc(t('isp.faultIsp'))}</span>`
          : `<span class="chip warn">${esc(t('isp.faultLocal'))}</span>`;
        return `
          <tr>
            <td data-label="${esc(t('isp.col.start'))}">${esc(fmtTime(e.start))}</td>
            <td class="mono" data-label="${esc(t('isp.col.dur'))}">${esc(dur)}</td>
            <td data-label="${esc(t('isp.col.fault'))}">${badge}</td>
          </tr>
        `;
      }).join('');
    }

    // Speed runs table
    const runs = sp.runs || [];
    if (!runs.length) {
      $('#ispSpeedBody').innerHTML = `<tr><td colspan="4" class="empty">${esc(t('isp.noSpeedYet'))}</td></tr>`;
    } else {
      $('#ispSpeedBody').innerHTML = runs.map((sr) => `
        <tr>
          <td data-label="${esc(t('doc.col.time'))}">${esc(fmtTime(sr.ts))}</td>
          <td class="mono" data-label="${esc(t('kpi.down'))}"><strong>${sr.down ?? '—'}</strong> Mbps</td>
          <td class="mono" data-label="${esc(t('kpi.up'))}">${sr.up ?? '—'} Mbps</td>
          <td class="right mono" data-label="${esc(t('speed.latency'))}">${sr.latency != null ? `${sr.latency} ms` : '—'}</td>
        </tr>
      `).join('');
    }

    $('#ispComplaintText').textContent = buildComplaintMessage(r);
  }

  async function loadReport() {
    try {
      report = await apiGet('/api/isp-report');
      populateForm(report.profile);
      renderReport();
    } catch (err) {
      toast(err.message, 'bad');
    }
  }

  $('#ispProfileForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      report = await apiPost('/api/isp-report/profile', {
        ispName: $('#ispNameIn').value,
        planDown: Number($('#ispDownIn').value) || 100,
        planUp: Number($('#ispUpIn').value) || 50,
        customerId: $('#ispAccIn').value,
      });
      renderReport();
      toast(t('isp.savedToast'), 'good');
    } catch (err) {
      toast(err.message, 'bad');
    }
  });

  $('#ispVerifyBtn').addEventListener('click', async () => {
    if (verifying) return;
    verifying = true;
    const btn = $('#ispVerifyBtn');
    btn.disabled = true;
    btn.innerHTML = `<span class="spin"></span><span>${esc(t('isp.verifying'))}</span>`;
    try {
      report = await apiPost('/api/isp-report/verify', {});
      populateForm(report.profile);
      renderReport();
      toast(t('isp.verifyDone'), 'good');
    } catch (err) {
      toast(err.message, 'bad');
    } finally {
      verifying = false;
      btn.disabled = false;
      btn.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg><span>${esc(t('isp.verifyBtn'))}</span>`;
    }
  });

  $('#ispPrintBtn').addEventListener('click', () => window.print());
  $('#ispCopyBtn').addEventListener('click', () => copyText($('#ispComplaintText').textContent));

  onLangChange(renderReport);
  loadReport();
})();
