(() => {
  const { $, esc, t, apiGet, toast, fmtTime, onLangChange } = window.WM;
  let currentResult = null;
  let historyList = [];
  let running = false;

  function renderDoctor() {
    renderHistory();
    if (!currentResult) return;

    const d = currentResult;
    $('#docVerdictWrap').classList.remove('hidden');
    const card = $('#docVerdictCard');
    card.className = `verdict-banner ${d.severity || 'good'}`;
    $('#docScore').textContent = `${d.healthScore}`;
    $('#docVerdictTitle').textContent = t(`doc.v.${d.verdictCode}.title`, d.verdictParams || {});
    $('#docVerdictDesc').textContent = t(`doc.v.${d.verdictCode}.desc`, d.verdictParams || {});

    const chip = $('#docTimeChip');
    chip.hidden = false;
    chip.textContent = fmtTime(d.ts);

    const statusBadge = (st) => {
      const cls = st === 'ok' ? 'good' : (st === 'warn' ? 'warn' : 'bad');
      return `<span class="chip ${cls}">${esc(t(`doc.st.${st}`))}</span>`;
    };

    $('#docLayersGrid').innerHTML = (d.layers || []).map((l) => `
      <div class="layer-card ${esc(l.status)}">
        <div class="layer-top">
          <strong>${esc(t(`doc.layer.${l.id}`))}</strong>
          ${statusBadge(l.status)}
        </div>
        <div class="layer-metric">${esc(l.metric || '—')}</div>
        <div class="layer-desc">${esc(t(`doc.code.${l.code}`))}</div>
      </div>
    `).join('');

    const actions = d.actions || [];
    if (!actions.length) {
      $('#docActionsList').innerHTML = `
        <li class="action-item">
          <span class="action-badge low">${esc(t('doc.prio.ok'))}</span>
          <div><strong>${esc(t('doc.allOptimalTitle'))}</strong><div class="muted">${esc(t('doc.allOptimalDesc'))}</div></div>
        </li>`;
    } else {
      $('#docActionsList').innerHTML = actions.map((a) => {
        let linkHtml = '';
        if (a.code === 'switch_to_fast_dns') {
          linkHtml = `<div style="margin-top:6px"><a class="btn-mini" style="display:inline-flex;align-items:center;text-decoration:none" href="/dns">${esc(t('nav.dns'))} →</a></div>`;
        } else if (a.code.startsWith('contact_isp') || a.code === 'isp_latency_report') {
          linkHtml = `<div style="margin-top:6px"><a class="btn-mini" style="display:inline-flex;align-items:center;text-decoration:none" href="/isp-report">${esc(t('nav.isp'))} →</a></div>`;
        } else if (a.code === 'move_closer_router' || a.code === 'check_walls_5ghz') {
          linkHtml = `<div style="margin-top:6px"><a class="btn-mini" style="display:inline-flex;align-items:center;text-decoration:none" href="/heatmap">${esc(t('nav.heatmap'))} →</a></div>`;
        }
        return `
          <li class="action-item">
            <span class="action-badge ${esc(a.priority)}">${esc(t(`doc.prio.${a.priority}`))}</span>
            <div>
              <strong>${esc(t(`doc.act.${a.code}.title`, a.params || {}))}</strong>
              <div class="muted">${esc(t(`doc.act.${a.code}.desc`, a.params || {}))}</div>
              ${linkHtml}
            </div>
          </li>
        `;
      }).join('');
    }
  }

  function renderHistory() {
    const body = $('#docHistBody');
    if (!historyList.length) {
      body.innerHTML = `<tr><td colspan="4" class="empty">${esc(t('doc.histEmpty'))}</td></tr>`;
      return;
    }
    body.innerHTML = historyList.map((h) => {
      const cls = h.severity === 'good' ? 'good' : (h.severity === 'warn' ? 'warn' : 'bad');
      const gw = h.gwMs != null ? `${h.gwMs} ms` : '—';
      const isp = h.ispMs != null ? `${h.ispMs} ms` : '—';
      return `
        <tr>
          <td data-label="${esc(t('doc.col.time'))}">${esc(fmtTime(h.ts))}</td>
          <td data-label="${esc(t('doc.col.score'))}"><span class="chip ${cls}">${h.healthScore}/100</span></td>
          <td data-label="${esc(t('doc.col.verdict'))}">${esc(t(`doc.v.${h.verdictCode}.title`, h.verdictParams || {}))}</td>
          <td class="right mono" data-label="${esc(t('doc.col.pings'))}">${esc(gw)} / ${esc(isp)}</td>
        </tr>
      `;
    }).join('');
  }

  async function runDiagnosis() {
    if (running) return;
    running = true;
    const btn = $('#runDocBtn');
    btn.disabled = true;
    btn.innerHTML = `<span class="spin"></span><span>${esc(t('doc.running'))}</span>`;
    try {
      const res = await apiGet('/api/doctor');
      currentResult = res;
      historyList = res.history || historyList;
      renderDoctor();
    } catch (err) {
      toast(err.message || 'Error', 'bad');
    } finally {
      running = false;
      btn.disabled = false;
      btn.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><polygon points="5 3 19 12 5 21 5 3"/></svg><span>${esc(t('doc.run'))}</span>`;
    }
  }

  async function loadInitial() {
    try {
      const h = await apiGet('/api/doctor/history');
      historyList = h.history || [];
      renderHistory();
    } catch { /* ignore */ }
    runDiagnosis();
  }

  $('#runDocBtn').addEventListener('click', runDiagnosis);
  onLangChange(renderDoctor);
  loadInitial();
})();
