(() => {
  const { $, esc, t, apiGet, toast, copyText, onLangChange } = window.WM;
  let benchData = null;
  let running = false;

  function renderDns() {
    if (!benchData) return;
    const d = benchData;
    const w = d.winner;
    const rows = d.results || [];

    if (w) {
      $('#dnsWinnerWrap').classList.remove('hidden');
      $('#dnsWinMs').textContent = `${Math.round(w.avgMs)}`;
      $('#dnsWinTitle').textContent = t('dns.winHeadline', w.name, w.ip);
      if (d.speedupMs > 1.5 && d.current) {
        $('#dnsWinDesc').textContent = t('dns.winFaster', d.speedupMs, d.speedupPct, d.current.ip);
      } else if (w.isCurrent) {
        $('#dnsWinDesc').textContent = t('dns.alreadyFastest', w.ip);
      } else {
        $('#dnsWinDesc').textContent = t('dns.winReady', w.ip, w.secondary || '');
      }
    }

    const okRows = rows.filter((r) => r.ok);
    const maxMs = Math.max(40, ...okRows.map((r) => r.avgMs || 0));

    $('#dnsBarsBox').innerHTML = rows.map((r) => {
      const isWin = w && r.ip === w.ip && r.ok;
      const pct = r.ok ? Math.max(6, Math.round((r.avgMs / maxMs) * 100)) : 0;
      const curTag = r.isCurrent ? ` <span class="chip">${esc(t('dns.tag.current'))}</span>` : '';
      const featTag = r.tag && r.tag !== 'current' ? ` <span class="tag">${esc(t(`dns.tag.${r.tag}`))}</span>` : '';
      return `
        <div class="dns-row ${isWin ? 'winner' : ''}">
          <div>
            <strong>${esc(r.name)}</strong>${curTag}${featTag}
            <div class="muted mono" style="font-size:12px">${esc(r.ip)}</div>
          </div>
          <div class="dns-track">
            <div class="dns-fill" style="width:${pct}%"></div>
          </div>
          <div class="right mono">
            <strong>${r.ok ? `${r.avgMs} ms` : esc(t('dns.timeout'))}</strong>
          </div>
        </div>
      `;
    }).join('');

    $('#dnsTableBody').innerHTML = rows.map((r) => `
      <tr>
        <td data-label="#">${r.rank ?? '—'}</td>
        <td data-label="${esc(t('dns.col.provider'))}"><strong>${esc(r.name)}</strong></td>
        <td class="mono" data-label="${esc(t('dns.col.ip'))}">${esc(r.ip)}${r.secondary ? ` · ${esc(r.secondary)}` : ''}</td>
        <td class="mono" data-label="${esc(t('dns.col.avg'))}">${r.ok ? `${r.avgMs} / ${r.medianMs} ms` : '—'}</td>
        <td class="right mono" data-label="${esc(t('dns.col.rel'))}">${r.successPct}%</td>
      </tr>
    `).join('');

    const cmds = d.commands || {};
    if (cmds.windows) {
      $('#dnsCommandsBox').innerHTML = `
        <div>
          <div class="muted" style="font-size:12px;margin-bottom:4px">Windows PowerShell (Admin)</div>
          <div class="cmd-box">
            <span>${esc(cmds.windows)}</span>
            <button type="button" class="btn-mini" data-cmd="${esc(cmds.windows)}">${esc(t('qr.copyPass'))}</button>
          </div>
        </div>
        <div>
          <div class="muted" style="font-size:12px;margin-bottom:4px">Windows Reset (DHCP Auto)</div>
          <div class="cmd-box">
            <span>${esc(cmds.windowsReset)}</span>
            <button type="button" class="btn-mini" data-cmd="${esc(cmds.windowsReset)}">${esc(t('qr.copyPass'))}</button>
          </div>
        </div>
        <div>
          <div class="muted" style="font-size:12px;margin-bottom:4px">Linux (NetworkManager)</div>
          <div class="cmd-box">
            <span>${esc(cmds.linux)}</span>
            <button type="button" class="btn-mini" data-cmd="${esc(cmds.linux)}">${esc(t('qr.copyPass'))}</button>
          </div>
        </div>
      `;
    }
  }

  $('#dnsCommandsBox').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-cmd]');
    if (btn) copyText(btn.dataset.cmd);
  });

  async function runBench() {
    if (running) return;
    running = true;
    const btn = $('#dnsRunBtn');
    btn.disabled = true;
    btn.innerHTML = `<span class="spin"></span><span>${esc(t('speed.running'))}</span>`;
    try {
      const custom = encodeURIComponent($('#dnsCustomIn').value.trim());
      benchData = await apiGet(`/api/dns/benchmark${custom ? `?custom=${custom}` : ''}`);
      renderDns();
    } catch (err) {
      toast(err.message, 'bad');
    } finally {
      running = false;
      btn.disabled = false;
      btn.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg><span>${esc(t('dns.runBtn'))}</span>`;
    }
  }

  $('#dnsRunBtn').addEventListener('click', runBench);
  onLangChange(renderDns);
  runBench();
})();
