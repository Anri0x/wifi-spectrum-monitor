(() => {
  const { $, $$, esc, t, apiGet, apiPost, toast, onLangChange, onMetrics } = window.WM;
  const canvas = $('#heatmapCanvas');
  const ctx = canvas.getContext('2d');

  const WALL_LOSS = { glass: 2.0, drywall: 3.5, brick: 8.0, concrete: 13.0 };
  const WALL_COLOR = { glass: '#38bdf8', drywall: '#a3a3a3', brick: '#f97316', concrete: '#ef4444' };

  let state = {
    width: 900, height: 520,
    rooms: [], walls: [], router: { x: 220, y: 170 }, points: [], bgImage: '',
  };
  let analysis = null;
  let tool = 'measure';
  let dragStart = null;
  let dragCur = null;
  let bgImgObj = null;

  function ccw(ax, ay, bx, by, cx, cy) {
    return (cy - ay) * (bx - ax) > (by - ay) * (cx - ax);
  }
  function segIntersect(ax, ay, bx, by, cx, cy, dx, dy) {
    if (Math.max(ax, bx) < Math.min(cx, dx) || Math.max(cx, dx) < Math.min(ax, bx)) return false;
    if (Math.max(ay, by) < Math.min(cy, dy) || Math.max(cy, dy) < Math.min(ay, by)) return false;
    return (ccw(ax, ay, cx, cy, dx, dy) !== ccw(bx, by, cx, cy, dx, dy)) &&
           (ccw(ax, ay, bx, by, cx, cy) !== ccw(ax, ay, bx, by, dx, dy));
  }

  function wallLossBetween(ax, ay, bx, by) {
    let loss = 0;
    for (const w of state.walls || []) {
      if (segIntersect(ax, ay, bx, by, w.x1, w.y1, w.x2, w.y2)) {
        loss += WALL_LOSS[w.material] || 4.0;
      }
    }
    return loss;
  }

  function predictRssi(sx, sy, tx, ty) {
    const distM = Math.max(0.6, Math.hypot(tx - sx, ty - sy) / 48.0);
    const free = 20.0 * Math.log10(distM) * 1.35;
    return Math.max(-95, Math.min(-30, -36.0 - free - wallLossBetween(sx, sy, tx, ty)));
  }

  function fieldRssi(x, y) {
    const pts = state.points || [];
    const rt = state.router;
    if (!pts.length && !rt) return -65;
    if (!pts.length && rt) return predictRssi(rt.x, rt.y, x, y);

    let num = 0;
    let den = 0;
    for (const p of pts) {
      const d = Math.hypot(x - p.x, y - p.y);
      if (d < 6) return p.rssi;
      const cl = wallLossBetween(p.x, p.y, x, y);
      const effD = d + cl * 18.0;
      const w = 1.0 / Math.pow(effD / 55.0, 2.1);
      num += w * (p.rssi - cl * 0.45);
      den += w;
    }
    if (rt) {
      num += 0.18 * predictRssi(rt.x, rt.y, x, y);
      den += 0.18;
    }
    return Math.max(-95, Math.min(-30, num / den));
  }

  function rssiToRgb(rssi) {
    // Map -88 dBm (0.0 red) -> -72 dBm (0.35 orange) -> -62 dBm (0.65 yellow-green) -> -42 dBm (1.0 rich green)
    const norm = Math.max(0, Math.min(1, (rssi + 88) / 46));
    let r, g, b;
    if (norm < 0.38) {
      const k = norm / 0.38;
      r = 239; g = Math.round(68 + k * 105); b = Math.round(68 - k * 45);
    } else if (norm < 0.68) {
      const k = (norm - 0.38) / 0.30;
      r = Math.round(239 - k * 110); g = Math.round(173 + k * 32); b = Math.round(23 + k * 35);
    } else {
      const k = (norm - 0.68) / 0.32;
      r = Math.round(129 - k * 95); g = Math.round(205 - k * 8); b = Math.round(58 + k * 36);
    }
    return [r, g, b];
  }

  const offCanvas = document.createElement('canvas');
  offCanvas.width = 75;
  offCanvas.height = 44;
  const offCtx = offCanvas.getContext('2d');

  function drawHeatmap() {
    const W = canvas.width;
    const H = canvas.height;
    ctx.clearRect(0, 0, W, H);

    // Background grid or uploaded floorplan
    ctx.fillStyle = '#0c1118';
    ctx.fillRect(0, 0, W, H);
    if (bgImgObj) {
      ctx.globalAlpha = 0.65;
      ctx.drawImage(bgImgObj, 0, 0, W, H);
      ctx.globalAlpha = 1.0;
    } else {
      ctx.strokeStyle = 'rgba(255,255,255,0.04)';
      ctx.lineWidth = 1;
      for (let x = 0; x < W; x += 30) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke(); }
      for (let y = 0; y < H; y += 30) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke(); }
    }

    // Thermal field
    const gw = offCanvas.width;
    const gh = offCanvas.height;
    const imgData = offCtx.createImageData(gw, gh);
    const rooms = state.rooms || [];
    for (let gy = 0; gy < gh; gy++) {
      const wy = ((gy + 0.5) / gh) * H;
      for (let gx = 0; gx < gw; gx++) {
        const wx = ((gx + 0.5) / gw) * W;
        const idx = (gy * gw + gx) * 4;
        let inside = true;
        if (rooms.length && !bgImgObj) {
          inside = rooms.some((rm) => wx >= rm.x && wx <= rm.x + rm.w && wy >= rm.y && wy <= rm.y + rm.h);
        }
        if (!inside) {
          imgData.data[idx + 3] = 0;
          continue;
        }
        const rssi = fieldRssi(wx, wy);
        const [r, g, b] = rssiToRgb(rssi);
        imgData.data[idx] = r;
        imgData.data[idx + 1] = g;
        imgData.data[idx + 2] = b;
        imgData.data[idx + 3] = bgImgObj ? 135 : 165;
      }
    }
    offCtx.putImageData(imgData, 0, 0);
    ctx.save();
    ctx.imageSmoothingEnabled = true;
    ctx.drawImage(offCanvas, 0, 0, W, H);
    ctx.restore();

    // Draw rooms
    ctx.font = '600 13px Inter, "Noto Sans Georgian", sans-serif';
    for (const rm of rooms) {
      ctx.strokeStyle = 'rgba(255,255,255,0.45)';
      ctx.lineWidth = 1.8;
      ctx.strokeRect(rm.x, rm.y, rm.w, rm.h);
      ctx.fillStyle = 'rgba(15,23,42,0.72)';
      const tw = ctx.measureText(rm.name).width + 14;
      ctx.fillRect(rm.x + 8, rm.y + 8, tw, 22);
      ctx.fillStyle = '#e2e8f0';
      ctx.fillText(rm.name, rm.x + 15, rm.y + 23);
    }

    // Draw walls
    for (const w of state.walls || []) {
      ctx.strokeStyle = WALL_COLOR[w.material] || '#e2e8f0';
      ctx.lineWidth = w.material === 'concrete' ? 6 : (w.material === 'brick' ? 5 : 3.5);
      ctx.lineCap = 'round';
      ctx.beginPath();
      ctx.moveTo(w.x1, w.y1);
      ctx.lineTo(w.x2, w.y2);
      ctx.stroke();
    }

    // Active drag preview
    if (dragStart && dragCur) {
      ctx.save();
      ctx.setLineDash([6, 5]);
      ctx.strokeStyle = '#5b9dff';
      ctx.lineWidth = 2.5;
      if (tool === 'wall') {
        ctx.beginPath();
        ctx.moveTo(dragStart.x, dragStart.y);
        ctx.lineTo(dragCur.x, dragCur.y);
        ctx.stroke();
      } else if (tool === 'room') {
        ctx.strokeRect(
          Math.min(dragStart.x, dragCur.x),
          Math.min(dragStart.y, dragCur.y),
          Math.abs(dragCur.x - dragStart.x),
          Math.abs(dragCur.y - dragStart.y)
        );
      }
      ctx.restore();
    }

    // Advisor markers (Optimal Router ★ & Optimal Repeater ◆)
    if ($('#hmShowAdvisor').checked && analysis) {
      if (analysis.optimalRouter) {
        const or = analysis.optimalRouter;
        ctx.save();
        ctx.fillStyle = '#fbbf24';
        ctx.strokeStyle = '#0f172a';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(or.x, or.y, 12, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = '#0f172a';
        ctx.font = 'bold 13px sans-serif';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText('★', or.x, or.y + 0.5);
        ctx.restore();
      }
      if (analysis.optimalRepeater) {
        const rep = analysis.optimalRepeater;
        ctx.save();
        ctx.fillStyle = '#a855f7';
        ctx.strokeStyle = '#ffffff';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(rep.x, rep.y, 11, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = '#ffffff';
        ctx.font = 'bold 12px sans-serif';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText('◆', rep.x, rep.y + 0.5);
        ctx.restore();
      }
    }

    // Router marker
    if (state.router) {
      const rt = state.router;
      ctx.save();
      ctx.fillStyle = '#2563eb';
      ctx.strokeStyle = '#ffffff';
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      ctx.arc(rt.x, rt.y, 14, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = '#ffffff';
      ctx.font = 'bold 11px sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText('AP', rt.x, rt.y + 0.5);
      ctx.restore();
    }

    // Measured signal pins
    for (const p of state.points || []) {
      const [r, g, b] = rssiToRgb(p.rssi);
      ctx.save();
      ctx.fillStyle = '#0f172a';
      ctx.strokeStyle = `rgb(${r},${g},${b})`;
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      ctx.arc(p.x, p.y, 8, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      const txt = `${p.rssi} dBm`;
      ctx.font = '600 11.5px ui-monospace, monospace';
      const tw = ctx.measureText(txt).width + 10;
      ctx.fillStyle = 'rgba(15,23,42,0.86)';
      ctx.fillRect(p.x - tw / 2, p.y - 26, tw, 16);
      ctx.fillStyle = '#f8fafc';
      ctx.textAlign = 'center';
      ctx.fillText(txt, p.x, p.y - 14);
      ctx.restore();
    }
  }

  function renderSidebar() {
    $('#hmClearBgBtn').classList.toggle('hidden', !state.bgImage);
    const pts = state.points || [];
    $('#hmPtsCount').textContent = `${pts.length}`;

    if (!pts.length) {
      $('#hmPtsBody').innerHTML = `<tr><td class="empty">${esc(t('hm.noPts'))}</td></tr>`;
    } else {
      $('#hmPtsBody').innerHTML = pts.slice().reverse().map((p) => `
        <tr>
          <td><strong>${esc(p.label || t('hm.spotDefault'))}</strong></td>
          <td class="mono">${p.rssi} dBm (${p.signalPct}%)</td>
          <td class="right"><button type="button" class="btn-mini" data-del="${esc(p.id)}">×</button></td>
        </tr>
      `).join('');
    }

    if (analysis && analysis.stats) {
      const s = analysis.stats;
      $('#hmStatsFacts').innerHTML = [
        [t('hm.avgRssi'), `${s.avgRssi} dBm`],
        [t('hm.goodZone'), `${s.goodCoveragePct}%`],
        [t('hm.deadZone'), `${s.deadZonePct}%`],
        [t('hm.minMax'), `${s.minRssi} .. ${s.maxRssi} dBm`],
      ].map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');

      const or = analysis.optimalRouter;
      const rep = analysis.optimalRepeater;
      let msg = or ? t('hm.advRouter', or.expectedAvgRssi, or.expectedDeadZonePct) : '';
      if (rep) msg += ' ' + t('hm.advRepeater', rep.backhaulRssi, rep.newDeadZonePct);
      $('#hmAdvisorText').textContent = msg || '—';
    }
  }

  function syncBgImage() {
    if (!state.bgImage) {
      bgImgObj = null;
      drawHeatmap();
      return;
    }
    const img = new Image();
    img.onload = () => { bgImgObj = img; drawHeatmap(); };
    img.src = state.bgImage;
  }

  async function persistState() {
    try {
      const res = await apiPost('/api/heatmap', state);
      state = res.heatmap;
      analysis = res.analysis;
      renderSidebar();
      drawHeatmap();
    } catch (err) {
      toast(err.message, 'bad');
    }
  }

  function canvasCoords(e) {
    const rect = canvas.getBoundingClientRect();
    return {
      x: Math.round(((e.clientX - rect.left) / rect.width) * canvas.width),
      y: Math.round(((e.clientY - rect.top) / rect.height) * canvas.height),
    };
  }

  canvas.addEventListener('pointerdown', (e) => {
    const pt = canvasCoords(e);
    if (tool === 'measure') {
      const m = window.WM.metrics || {};
      const rssi = m.rssi != null ? m.rssi : -58;
      const pct = m.signalPct != null && m.signalPct >= 0 ? m.signalPct : 82;
      const label = $('#hmSpotLabel').value.trim() || `${t('hm.spotDefault')} ${(state.points?.length || 0) + 1}`;
      state.points = state.points || [];
      state.points.push({
        id: `p${Date.now()}`,
        x: pt.x, y: pt.y, label,
        rssi, signalPct: pct, ping: m.ping, linkMbps: m.linkRx || 0, ts: Date.now(),
      });
      $('#hmSpotLabel').value = '';
      persistState();
    } else if (tool === 'router') {
      state.router = { x: pt.x, y: pt.y };
      persistState();
    } else if (tool === 'wall' || tool === 'room') {
      dragStart = pt;
      dragCur = pt;
    }
  });

  canvas.addEventListener('pointermove', (e) => {
    if (!dragStart) return;
    dragCur = canvasCoords(e);
    drawHeatmap();
  });

  window.addEventListener('pointerup', () => {
    if (!dragStart || !dragCur) return;
    const dx = dragCur.x - dragStart.x;
    const dy = dragCur.y - dragStart.y;
    if (tool === 'wall' && Math.hypot(dx, dy) >= 16) {
      state.walls = state.walls || [];
      state.walls.push({
        id: `w${Date.now()}`,
        x1: dragStart.x, y1: dragStart.y, x2: dragCur.x, y2: dragCur.y,
        material: $('#hmWallMat').value || 'brick',
      });
      persistState();
    } else if (tool === 'room' && Math.abs(dx) >= 35 && Math.abs(dy) >= 35) {
      state.rooms = state.rooms || [];
      const name = $('#hmSpotLabel').value.trim() || `${t('hm.roomDefault')} ${state.rooms.length + 1}`;
      state.rooms.push({
        id: `r${Date.now()}`,
        name,
        x: Math.min(dragStart.x, dragCur.x),
        y: Math.min(dragStart.y, dragCur.y),
        w: Math.abs(dx),
        h: Math.abs(dy),
      });
      $('#hmSpotLabel').value = '';
      persistState();
    }
    dragStart = null;
    dragCur = null;
    drawHeatmap();
  });

  $$('[data-tool]').forEach((btn) => {
    btn.addEventListener('click', () => {
      tool = btn.dataset.tool;
      $$('[data-tool]').forEach((b) => b.classList.toggle('active', b === btn));
    });
  });

  $('#hmShowAdvisor').addEventListener('change', drawHeatmap);
  $('#hmUndoPtBtn').addEventListener('click', () => {
    if (state.points && state.points.length) { state.points.pop(); persistState(); }
  });
  $('#hmUndoWallBtn').addEventListener('click', () => {
    if (state.walls && state.walls.length) { state.walls.pop(); persistState(); }
  });
  $('#hmPtsBody').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-del]');
    if (!btn) return;
    state.points = (state.points || []).filter((p) => p.id !== btn.dataset.del);
    persistState();
  });

  $('#hmApplyOptBtn').addEventListener('click', () => {
    if (analysis && analysis.optimalRouter) {
      state.router = { x: analysis.optimalRouter.x, y: analysis.optimalRouter.y };
      persistState();
      toast(t('hm.optApplied'), 'good');
    }
  });

  $('#hmBgInput').addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      state.bgImage = String(reader.result || '');
      syncBgImage();
      persistState();
    };
    reader.readAsDataURL(file);
  });

  $('#hmClearBgBtn').addEventListener('click', () => {
    state.bgImage = '';
    syncBgImage();
    persistState();
  });

  $('#hmResetBtn').addEventListener('click', () => {
    state = {
      width: 900, height: 520,
      rooms: [
        { id: 'r1', name: 'Living Room', x: 60, y: 60, w: 380, h: 240 },
        { id: 'r2', name: 'Bedroom', x: 440, y: 60, w: 360, h: 240 },
        { id: 'r3', name: 'Kitchen / Study', x: 60, y: 300, w: 380, h: 170 },
        { id: 'r4', name: 'Balcony / Bath', x: 440, y: 300, w: 360, h: 170 },
      ],
      walls: [
        { id: 'w1', x1: 440, y1: 60, x2: 440, y2: 470, material: 'brick' },
        { id: 'w2', x1: 60, y1: 300, x2: 800, y2: 300, material: 'drywall' },
      ],
      router: { x: 220, y: 170 },
      points: [],
      bgImage: '',
    };
    syncBgImage();
    persistState();
  });

  $('#hmExportBtn').addEventListener('click', () => {
    const a = document.createElement('a');
    a.download = `wifi-heatmap-${Date.now()}.png`;
    a.href = canvas.toDataURL('image/png');
    a.click();
  });

  onMetrics((m) => {
    if (!m) return;
    $('#hmLivePct').textContent = m.signalPct >= 0 ? `${m.signalPct}%` : '—';
    $('#hmLiveDbm').textContent = m.rssi != null ? `${m.rssi} dBm` : '— dBm';
    $('#hmLiveMeta').textContent = [m.ssid || 'LAN', m.band, m.ping != null ? `${m.ping} ms` : ''].filter(Boolean).join(' · ');
  });

  onLangChange(() => { renderSidebar(); drawHeatmap(); });

  (async () => {
    try {
      const res = await apiGet('/api/heatmap');
      state = res.heatmap;
      analysis = res.analysis;
      syncBgImage();
      renderSidebar();
      drawHeatmap();
    } catch (err) {
      toast(err.message, 'bad');
    }
  })();
})();
