(() => {
  const { $, esc, t, apiGet, apiPost, toast, copyText, onLangChange } = window.WM;
  let currentQr = null;
  let debounceTimer = null;

  function applyCardView() {
    const style = $('#qrStyleIn').value;
    const card = $('#qrCardPreview');
    card.className = `qr-card-preview ${style === 'modern' ? '' : style}`.trim();

    const ssid = $('#qrSsidIn').value.trim() || 'Guest-WiFi';
    $('#qrDispSsid').textContent = ssid;
  }

  async function refreshQr() {
    const ssid = $('#qrSsidIn').value.trim();
    if (!ssid) return;
    try {
      const res = await apiPost('/api/wifi-qr', {
        ssid,
        password: $('#qrPassIn').value,
        auth: $('#qrAuthIn').value,
        hidden: $('#qrHiddenIn').checked,
      });
      currentQr = res;
      $('#qrSvgBox').innerHTML = res.svg;
      applyCardView();
    } catch (err) {
      toast(err.message, 'bad');
    }
  }

  function scheduleRefresh() {
    applyCardView();
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(refreshQr, 180);
  }

  async function autoLoadCurrentWifi(silent = false) {
    try {
      const cred = await apiGet('/api/wifi-credentials');
      if (cred.ok && cred.ssid) {
        $('#qrSsidIn').value = cred.ssid;
        $('#qrAuthIn').value = cred.auth || 'WPA';
        if (cred.password) {
          $('#qrPassIn').value = cred.password;
        }
        await refreshQr();
        if (!silent) {
          toast(cred.hasPassword ? t('qr.loadedWithPass', cred.ssid) : t('qr.loadedEnterPass', cred.ssid), 'good');
        }
      } else {
        if (!silent) toast(t('qr.noActiveWifi'), 'warn');
        if (!$('#qrSsidIn').value) {
          $('#qrSsidIn').value = 'MyHome-WiFi';
          await refreshQr();
        }
      }
    } catch (err) {
      if (!silent) toast(err.message, 'bad');
    }
  }

  $('#qrAutoBtn').addEventListener('click', () => autoLoadCurrentWifi(false));
  $('#qrForm').addEventListener('submit', (e) => { e.preventDefault(); refreshQr(); });
  ['#qrSsidIn', '#qrPassIn', '#qrAuthIn', '#qrStyleIn', '#qrHiddenIn'].forEach((sel) => {
    $(sel).addEventListener('input', scheduleRefresh);
    $(sel).addEventListener('change', scheduleRefresh);
  });

  $('#qrRevealBtn').addEventListener('click', () => {
    const inp = $('#qrPassIn');
    const hidden = inp.type === 'password';
    inp.type = hidden ? 'text' : 'password';
    $('#qrRevealBtn').textContent = hidden ? t('qr.hide') : t('qr.show');
  });

  $('#qrCopyPassBtn').addEventListener('click', () => {
    const val = $('#qrPassIn').value;
    if (val) copyText(val);
  });

  $('#qrSvgBtn').addEventListener('click', () => {
    if (!currentQr || !currentQr.svg) return;
    const blob = new Blob([currentQr.svg], { type: 'image/svg+xml;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `wifi-${currentQr.ssid}.svg`;
    a.click();
  });

  $('#qrPngBtn').addEventListener('click', () => {
    if (!currentQr || !currentQr.matrix) return;
    const mat = currentQr.matrix;
    const border = 4;
    const scale = 14;
    const dim = (mat.length + border * 2) * scale;
    const cv = document.createElement('canvas');
    cv.width = dim;
    cv.height = dim;
    const c = cv.getContext('2d');
    c.fillStyle = '#ffffff';
    c.fillRect(0, 0, dim, dim);
    c.fillStyle = '#111827';
    for (let r = 0; r < mat.length; r++) {
      for (let col = 0; col < mat.length; col++) {
        if (mat[r][col]) {
          c.fillRect((col + border) * scale, (r + border) * scale, scale, scale);
        }
      }
    }
    const a = document.createElement('a');
    a.href = cv.toDataURL('image/png');
    a.download = `wifi-${currentQr.ssid}.png`;
    a.click();
  });

  $('#qrPrintBtn').addEventListener('click', () => window.print());

  onLangChange(() => {
    $('#qrRevealBtn').textContent = $('#qrPassIn').type === 'password' ? t('qr.show') : t('qr.hide');
    applyCardView();
  });

  autoLoadCurrentWifi(true);
})();
