const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" class="logo-svg"><path fill="#0B0D10" d="M 420,109 C 625,109 815,146 892,210 C 934,245 944,282 944,322 C 944,412 882,484 768,532 C 655,580 480,620 348,668 C 438,698 545,710 645,706 C 718,703 754,688 770,664 C 788,636 814,624 844,624 C 898,624 928,672 928,735 C 928,832 862,884 745,900 C 652,912 558,914 465,914 C 265,914 138,886 98,818 C 82,791 79,758 79,722 C 79,618 148,540 278,488 C 418,432 630,398 750,336 C 648,314 532,308 438,318 C 342,328 295,352 280,382 C 265,412 240,439 214,439 C 150,439 102,346 102,252 C 102,158 178,109 420,109 Z"/><path fill="#14171B" d="M 620,90 L 960,90 L 960,570 L 660,570 C 770,480 822,420 822,342 C 822,225 745,145 620,90 Z"/><path fill="#0B0D10" d="M 750,336 L 822,342 C 822,420 770,478 672,518 C 555,565 415,604 332,650 C 290,676 280,714 282,756 C 288,834 365,882 510,890 L 620,895 L 620,940 L 50,940 L 50,336 Z"/><path fill="#090B0E" d="M 332,650 C 290,676 280,714 282,756 C 288,834 365,882 510,890 C 665,898 815,885 880,835 C 910,810 912,774 910,735 C 908,680 882,636 844,636 L 765,664 L 700,640 L 332,640 Z"/><path fill="#10DC42" d="M 282,378 C 268,416 242,443 214,443 C 146,443 98,348 98,252 C 98,154 176,105 420,105 C 590,105 718,136 785,198 C 830,240 848,286 848,342 C 848,432 790,498 690,545 C 595,592 455,630 348,668 C 322,682 305,712 307,752 C 312,818 380,858 510,865 C 655,873 792,860 852,816 C 884,792 890,762 888,728 C 885,682 864,650 832,650 C 806,650 784,660 770,676 L 766,664 C 786,634 812,620 844,620 C 902,620 932,670 932,735 C 932,836 864,888 745,904 C 665,915 585,918 505,914 C 365,906 270,862 258,765 C 252,714 268,666 318,630 C 392,576 535,535 655,488 C 752,450 798,402 798,342 C 798,292 782,250 742,216 C 680,164 565,155 420,155 C 215,155 142,188 142,255 C 142,332 180,410 218,412 C 242,413 262,398 274,378 Z"/></svg>`;

let state = null;
let listsDirty = false;
let dirtyListFields = new Set();
let toastTimer = null;
let pollTimer = null;
let statusInFlight = false;
let activeModalConf = null;
let speedHistory = { rx: [], tx: [] };

function initInsecureBanner(){
  try{
    const h = location.hostname;
    const trusted = h === '10.66.66.1' || h === '127.0.0.1' || h === 'localhost' || h === '::1' || h === '[::1]';
    if(location.protocol === 'http:' && !trusted){
      const b = document.getElementById('insecureBanner');
      if(b) b.classList.remove('hidden');
    }
  }catch{}
}

function initLogos(){
  document.querySelectorAll('.logo-slot').forEach(el => {
    el.innerHTML = LOGO_SVG;
  });
}

function startPolling(){
  if(pollTimer) return;
  pollTimer = setInterval(() => {
    if(document.hidden || statusInFlight) return;
    refreshStatus().catch(()=>{});
  }, 4000);
}
function stopPolling(){
  if(pollTimer){ clearInterval(pollTimer); pollTimer = null; }
}

function toast(msg){
  const el = document.getElementById('toast');
  el.textContent = msg; el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 3500);
}

async function api(url, opts={}){
  const res = await fetch(url, { headers: {'Content-Type':'application/json'}, ...opts });
  const data = await res.json().catch(() => ({}));
  if(res.status === 401){ showLogin(); throw new Error(data.error || 'unauthorized'); }
  if(!res.ok){ throw new Error(data.error || ('HTTP ' + res.status)); }
  return data;
}

function showLogin(){
  stopPolling();
  closeModal();
  state = null;
  listsDirty = false;
  dirtyListFields.clear();
  speedHistory = { rx: [], tx: [] };
  document.getElementById('loginView').classList.remove('hidden');
  document.getElementById('appView').classList.add('hidden');
}
function showApp(){
  document.getElementById('loginView').classList.add('hidden');
  document.getElementById('appView').classList.remove('hidden');
}

async function logout(){
  try{
    await fetch('/api/logout', {method:'POST'});
  }catch{}
  showLogin();
}

function fmtBytes(b){
  if(!b) return '0 Б';
  if(b < 1024) return b + ' Б';
  if(b < 1048576) return (b/1024).toFixed(1) + ' КБ';
  if(b < 1073741824) return (b/1048576).toFixed(1) + ' МБ';
  return (b/1073741824).toFixed(2) + ' ГБ';
}
function fmtSpeed(bps){
  if(!bps) return '0 Kbps';
  if(bps < 1000) return Math.round(bps) + ' bps';
  if(bps < 1000000) return (bps/1000).toFixed(1) + ' Kbps';
  if(bps < 1000000000) return (bps/1000000).toFixed(2) + ' Mbps';
  return (bps/1000000000).toFixed(2) + ' Gbps';
}
function fmtLocalDateTimeInput(unixSec){
  if(!unixSec || unixSec <= 0) return '';
  const d = new Date(unixSec * 1000);
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function fmtUptime(s){
  const d = Math.floor(s/86400), h = Math.floor((s%86400)/3600), m = Math.floor((s%3600)/60);
  return (d ? d+'д ' : '') + h + 'ч ' + m + 'м';
}
function fmtHandshake(ts){
  if(!ts) return 'не было';
  const diff = Math.max(0, Math.floor(Date.now()/1000) - ts);
  if(diff < 60) return diff + 'с назад';
  if(diff < 3600) return Math.floor(diff/60) + 'м назад';
  return Math.floor(diff/3600) + 'ч назад';
}

function trLabel(t){
  if(t === 'hybrid') return 'Гибрид (ICMP + UDP)';
  if(t === 'udp_wgobfs') return 'UDP + wgobfs';
  return 'ICMP + wgobfs';
}

async function refreshStatus(){
  if(statusInFlight) return;
  statusInFlight = true;
  try{
  state = await api('/api/status');
  document.getElementById('srvVer').textContent = 'v' + (state.version || '2.7.1') + ' · Z-Guardian';
  document.getElementById('kOnline').textContent = state.online_count;
  document.getElementById('kTotal').textContent = 'из ' + state.clients.length;
  document.getElementById('kSpeed').textContent = fmtSpeed(state.total_rx_bps) + ' / ' + fmtSpeed(state.total_tx_bps);
  document.getElementById('kTotalTraffic').textContent = fmtBytes(state.total_rx + state.total_tx);
  const ports = [];
  ports.push('UDP ' + state.server.port);
  if(state.server.alt_port && state.server.alt_port !== state.server.port) ports.push('Alt ' + state.server.alt_port);
  if(state.server.transport !== 'udp_wgobfs') ports.push('ICMP');
  document.getElementById('kPorts').textContent = ports.join(', ');
  document.getElementById('kObfs').textContent = 'obfs_data: ' + (state.server.obfs_data ? 'вкл' : 'выкл');

  document.querySelectorAll('#trSeg button').forEach(b => {
    b.classList.toggle('active', b.dataset.tr === state.server.transport);
  });

  const dcBtn = document.getElementById('btnDiscordVoice');
  dcBtn.textContent = state.discord_voice_vpn ? 'Голос Discord: через VPN ✓' : 'Голос Discord: через DPI';
  dcBtn.classList.toggle('primary', !!state.discord_voice_vpn);

  if(state.total_rx_bps !== undefined){
    speedHistory.rx.push(state.total_rx_bps);
    speedHistory.tx.push(state.total_tx_bps);
    if(speedHistory.rx.length > 30) speedHistory.rx.shift();
    if(speedHistory.tx.length > 30) speedHistory.tx.shift();
  }

  renderClients();
  }finally{
    statusInFlight = false;
  }
}

function renderClients(){
  const root = document.getElementById('devList');
  root.innerHTML = '';
  for(const c of state.clients){
    const st = c.stat || {};
    const on = !!st.online;
    const trBadge = st.transport_active ? (st.transport_active === 'udp_wgobfs' ? 'UDP' : 'ICMP') : (c.transport === 'udp_wgobfs' ? 'UDP' : 'ICMP');
    const quotaUsed = (c.total_rx || 0) + (c.total_tx || 0);
    const quotaLimit = (c.traffic_limit_gb || 0) * 1073741824;
    const quotaPct = quotaLimit > 0 ? Math.min(100, Math.round(quotaUsed * 100 / quotaLimit)) : 0;
    const quotaClass = quotaLimit > 0 ? (quotaPct >= 100 ? 'err' : quotaPct >= 80 ? 'warn' : '') : '';
    const expired = typeof c.expired === 'boolean' ? c.expired : (c.expires_at > 0 && Date.now()/1000 > c.expires_at);
    const expiryText = c.expires_at > 0 ? new Date(c.expires_at * 1000).toLocaleDateString('ru-RU') : '—';

    const card = document.createElement('div');
    card.className = 'dev-card' + (on ? ' online' : '');
    card.innerHTML = `
      <div class="dev-main">
        <div class="dev-name">
          <span class="pill ${on ? 'ok' : (c.enabled ? '' : 'err')}"><span class="dot"></span><span>${on ? 'Онлайн' : (c.enabled ? 'Ожидание' : 'Отключён')}</span></span>
          <span>${esc(c.name)}</span>
          <span class="pill mono">${esc(c.ip)}</span>
          <span class="pill mono">${trBadge}</span>
        </div>
        <div class="dev-meta mono">
          <span>↓ ${fmtSpeed(st.rx_bps || 0)} · ↑ ${fmtSpeed(st.tx_bps || 0)}</span>
          <span>Всего: ↓ ${fmtBytes(c.total_rx || 0)} · ↑ ${fmtBytes(c.total_tx || 0)}</span>
          <span>Handshake: ${fmtHandshake(st.handshake)}</span>
          <span>${esc(st.endpoint || '—')}</span>
        </div>
        <div class="dev-meta mt-4">
          ${c.traffic_limit_gb > 0 ? `
            <div class="quota-bar ${quotaClass} w-180"><div class="quota-fill"></div></div>
            <span class="mono meta-note">${fmtBytes(quotaUsed)} / ${fmtBytes(quotaLimit)} (${quotaPct}%)</span>
          ` : '<span class="mono meta-note">Без лимита</span>'}
          ${c.expires_at > 0 ? `<span class="pill ${expired ? 'err' : 'ok'} mono">${expired ? 'Истёк' : 'До ' + esc(expiryText)}</span>` : ''}
          ${c.note ? `<span class="pill mono" title="${escAttr(c.note)}">${esc(c.note.length > 24 ? c.note.slice(0,24) + '…' : c.note)}</span>` : ''}
        </div>
      </div>
      <div class="dev-actions"></div>
    `;
    const qFill = card.querySelector('.quota-fill');
    if(qFill) qFill.style.width = quotaPct + '%';

    const actions = card.querySelector('.dev-actions');
    const mkBtn = (cls, label, fn) => {
      const b = document.createElement('button');
      b.className = 'btn sm' + (cls ? ' ' + cls : '');
      b.textContent = label;
      b.addEventListener('click', fn);
      actions.appendChild(b);
    };
    mkBtn('primary', 'Копировать zguard://', () => copyClientLink(c.id));
    mkBtn('', 'QR / Ссылки', () => openQrModal(c.id));
    mkBtn('', 'Лимит/Заметка', () => openMetaModal(c.id));
    mkBtn('', 'Сбросить трафик', () => resetTraffic(c.id));
    mkBtn('quiet', c.enabled ? 'Пауза' : 'Включить', () => toggleClient(c.id));
    mkBtn('danger', 'Удалить', () => deleteClient(c.id, c.name));
    root.appendChild(card);
  }
}

async function refreshLists(){
  if(listsDirty) return;
  const l = await api('/api/lists');
  document.getElementById('edVpn').value = (l.vpn || []).join('\n');
  document.getElementById('edDirect').value = (l.direct || []).join('\n');
  document.getElementById('edSmart').value = (l.smart || []).join('\n');
  document.getElementById('edAuto').value = (l.auto || []).join('\n');
  document.getElementById('edSubnets').value = (l.subnets || []).join('\n');
  document.getElementById('edApps').value = (l.apps || []).join('\n');
  document.getElementById('edDpi').value = l.dpi_config || '';
  if(l.dpi_summary) document.getElementById('dpiSummary').textContent = l.dpi_summary;
  dirtyListFields.clear();
}

async function refreshAll(){
  await refreshStatus();
  await refreshLists();
}

async function loadSettingsForm(){
  if(!state) return;
  document.getElementById('setPort').value = state.server.port;
  document.getElementById('setAltPort').value = state.server.alt_port || 0;
  document.getElementById('setMtu').value = state.server.mtu;
  document.getElementById('setKeepalive').value = state.server.keepalive;
  document.getElementById('setObfsData').checked = state.server.obfs_data;
  document.getElementById('setDnsUpstreams').value = (state.server.dns_upstreams || []).join(',');
  document.getElementById('setAllowSubPush').checked = !!state.server.allow_sub_push;
  document.getElementById('setShareAiKey').checked = !!state.server.share_ai_key_in_sub;
}

async function setServerTransport(tr){
  try{
    await api('/api/transport', {method:'POST', body:JSON.stringify({transport:tr})});
    toast('Транспорт переключён на ' + trLabel(tr));
    await refreshStatus();
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function copyClientLink(id){
  try{
    const res = await api(`/api/clients/${encodeURIComponent(id)}/conf?mode=split`);
    copyText(res.link, 'Ссылка zguard:// скопирована');
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function createClient(){
  const name = document.getElementById('newDevName').value.trim();
  const transport = document.getElementById('newDevTr').value;
  try{
    const res = await api('/api/clients', {method:'POST', body:JSON.stringify({name, transport})});
    document.getElementById('newDevName').value = '';
    toast('Устройство добавлено: ' + res.client.name);
    await refreshStatus();
    openQrModal(res.client.id);
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function toggleClient(id){
  try{
    await api(`/api/clients/${encodeURIComponent(id)}/toggle`, {method:'POST'});
    await refreshStatus();
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function deleteClient(id, name){
  if(!confirm(`Удалить устройство «${name}»?`)) return;
  try{
    await api(`/api/clients/${encodeURIComponent(id)}`, {method:'DELETE'});
    toast('Устройство удалено');
    await refreshStatus();
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function saveLists(){
  const lines = id => document.getElementById(id).value.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
  try{
    const res = await api('/api/lists', {method:'POST', body:JSON.stringify({
      vpn: lines('edVpn'),
      direct: lines('edDirect'),
      smart: lines('edSmart'),
      auto: lines('edAuto'),
      subnets: lines('edSubnets'),
      apps: lines('edApps'),
      dpi_config: document.getElementById('edDpi').value
    })});
    listsDirty = false;
    dirtyListFields.clear();
    if(res.dpi_summary) document.getElementById('dpiSummary').textContent = res.dpi_summary;
    toast('Списки и DPI-конфиг сохранены');
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function toggleDiscordVoice(){
  if(!state) return;
  if(listsDirty){
    if(!confirm('Есть несохранённые правки в списках/DPI. Перезагрузить с сервера?')) return;
  }
  const via_vpn = !state.discord_voice_vpn;
  try{
    await api('/api/discord-voice', {method:'POST', body:JSON.stringify({via_vpn})});
    listsDirty = false;
    dirtyListFields.clear();
    toast(via_vpn ? 'discord.media переведён в VPN' : 'discord.media переведён в Direct');
    await refreshAll();
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function copySubUrl(){
  try{
    const res = await api('/api/sub/url');
    if(res?.sub_url) copyText(res.sub_url, 'URL подписки CloudSync скопирован');
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function rotateSubToken(){
  if(!confirm('Перевыпустить токен подписки /sub? Старый CloudSync URL перестанет работать на всех устройствах.')) return;
  try{
    const res = await api('/api/sub/rotate', {method:'POST'});
    if(res?.sub_url){
      copyText(res.sub_url, 'Токен /sub перевыпущен, новый URL скопирован');
    }else{
      toast('Токен /sub перевыпущен');
    }
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function loadLogs(){
  try{
    const data = await api('/api/logs');
    const box = document.getElementById('logBox');
    box.textContent = (data.lines || []).join('\n') || 'Логи пока пусты';
    box.scrollTop = box.scrollHeight;
  }catch(e){
    toast('Ошибка загрузки логов: ' + e.message);
  }
}

async function checkUpdate(){
  const el = document.getElementById('updStatus');
  el.textContent = 'Проверяем GitHub...';
  try{
    const info = await api('/api/update/check');
    el.textContent = `Текущая: v${info.current_version} | Релиз: ${info.latest_tag || 'нет'} | main: ${info.latest_commit || '—'}`;
  }catch(e){
    el.textContent = 'Ошибка проверки: ' + e.message;
  }
}

async function applyUpdate(){
  if(!confirm('Обновить zguard-server с GitHub и перезапустить сервис? Настройки panel.json сохранятся.')) return;
  try{
    const res = await api('/api/update/apply', {method:'POST'});
    toast(res.message || 'Обновление запущено');
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function changePass(){
  const password = document.getElementById('newPass').value;
  try{
    await api('/api/password', {method:'POST', body:JSON.stringify({password})});
    document.getElementById('newPass').value = '';
    toast('Пароль панели обновлён');
  }catch(e){ toast(e.message); }
}

async function openQrModal(id){
  const c = state?.clients?.find(x => x.id === id);
  if(!c) return;
  try{
    const conf = await api(`/api/clients/${encodeURIComponent(id)}/conf?mode=split`);
    activeModalConf = { id: c.id, link_icmp: conf.link_icmp, link_udp: conf.link_udp };
    document.getElementById('modalTitle').textContent = `${c.name} (${c.ip})`;
    const body = document.getElementById('modalBody');
    body.innerHTML = `
      <div class="text-center">
        <div class="seg mb-8">
          <button id="qrTabIcmp" class="active">ICMP + wgobfs</button>
          <button id="qrTabUdp">UDP + wgobfs</button>
        </div>
        <div><div class="qr-wrap"><canvas id="qrCanvas"></canvas></div></div>
        <div class="card-sub mb-10">Отсканируйте QR в приложении Z-Guard на телефоне или скопируйте ссылку ниже</div>
        <input id="qrLinkInput" class="inp mono qr-link-input" readonly>
        <div class="row justify-center">
          <button id="btnCopyQrLink" class="btn primary">Копировать zguard://</button>
          <button id="btnDownloadConf" class="btn">Скачать .conf</button>
        </div>
      </div>
    `;
    document.getElementById('qrTabIcmp').addEventListener('click', () => renderClientQr('icmp'));
    document.getElementById('qrTabUdp').addEventListener('click', () => renderClientQr('udp'));
    document.getElementById('btnCopyQrLink').addEventListener('click', () => {
      copyText(document.getElementById('qrLinkInput').value, 'Ссылка скопирована');
    });
    document.getElementById('btnDownloadConf').addEventListener('click', () => downloadConf(c.id, 'split'));
    document.getElementById('modalBg').classList.remove('hidden');
    renderClientQr(c.transport === 'udp_wgobfs' ? 'udp' : 'icmp');
  }catch(e){
    toast('Ошибка загрузки профиля: ' + e.message);
  }
}

function renderClientQr(kind){
  if(!activeModalConf) return;
  const link = kind === 'udp' ? activeModalConf.link_udp : activeModalConf.link_icmp;
  document.getElementById('qrTabIcmp').classList.toggle('active', kind === 'icmp');
  document.getElementById('qrTabUdp').classList.toggle('active', kind === 'udp');
  document.getElementById('qrLinkInput').value = link;
  drawQR(document.getElementById('qrCanvas'), link);
}

async function downloadConf(id, mode){
  try{
    const res = await api(`/api/clients/${encodeURIComponent(id)}/conf?mode=${encodeURIComponent(mode)}`);
    const blob = new Blob([res.conf], {type:'text/plain'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zguard-${id}.conf`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function openMetaModal(id){
  const c = state?.clients?.find(x => x.id === id);
  if(!c) return;
  document.getElementById('modalTitle').textContent = `${c.name} — Лимит и заметка`;
  const body = document.getElementById('modalBody');
  const expiresDate = fmtLocalDateTimeInput(c.expires_at);
  body.innerHTML = `
    <div class="field"><label>Имя</label><input id="metaName" class="inp"></div>
    <div class="field"><label>Заметка</label><input id="metaNote" class="inp" placeholder="Опционально"></div>
    <div class="field"><label>Лимит трафика (ГБ, 0 = без лимита)</label><input id="metaLimit" class="inp" type="number" min="0"></div>
    <div class="field"><label>Срок действия (локальное время, пусто = бессрочно)</label><input id="metaExpires" class="inp" type="datetime-local"></div>
    <div class="field"><label>Транспорт</label>
      <select id="metaTransport" class="inp">
        <option value="icmp_cgnat">ICMP + wgobfs</option>
        <option value="udp_wgobfs">UDP + wgobfs</option>
      </select>
    </div>
    <div class="row justify-center mt-8">
      <button id="btnSaveMeta" class="btn primary">Сохранить</button>
      <button id="btnCancelMeta" class="btn quiet">Отмена</button>
    </div>
  `;
  document.getElementById('metaName').value = c.name || '';
  document.getElementById('metaNote').value = c.note || '';
  document.getElementById('metaLimit').value = String(c.traffic_limit_gb || 0);
  document.getElementById('metaExpires').value = expiresDate;
  document.getElementById('metaTransport').value = c.transport === 'udp_wgobfs' ? 'udp_wgobfs' : 'icmp_cgnat';
  document.getElementById('btnSaveMeta').addEventListener('click', () => saveMeta(c.id));
  document.getElementById('btnCancelMeta').addEventListener('click', closeModal);
  document.getElementById('modalBg').classList.remove('hidden');
}

async function saveMeta(id){
  const name = document.getElementById('metaName').value.trim();
  const note = document.getElementById('metaNote').value.trim();
  const rawLimit = parseInt(document.getElementById('metaLimit').value, 10);
  const traffic_limit_gb = Number.isNaN(rawLimit) ? 0 : Math.max(0, rawLimit);
  const expiresInput = document.getElementById('metaExpires').value;
  let expires_at = 0;
  if(expiresInput){
    const ts = new Date(expiresInput).getTime();
    if(!Number.isFinite(ts)){ toast('Некорректная дата'); return; }
    expires_at = Math.floor(ts / 1000);
  }
  const transport = document.getElementById('metaTransport').value;
  try{
    await api(`/api/clients/${encodeURIComponent(id)}/meta`, {method:'POST', body:JSON.stringify({name, note, traffic_limit_gb, expires_at, transport})});
    toast('Метаданные обновлены');
    closeModal();
    await refreshStatus();
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function resetTraffic(id){
  if(!confirm('Обнулить счётчики трафика для этого устройства?')) return;
  try{
    await api(`/api/clients/${encodeURIComponent(id)}/reset-traffic`, {method:'POST'});
    toast('Трафик сброшен');
    await refreshStatus();
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

async function applyServerSettings(){
  const transport = document.querySelector('#trSeg button.active')?.dataset.tr || 'hybrid';
  const rawPort = parseInt(document.getElementById('setPort').value, 10);
  const port = Number.isNaN(rawPort) ? 51820 : rawPort;
  const rawAlt = parseInt(document.getElementById('setAltPort').value, 10);
  const alt_port = Number.isNaN(rawAlt) ? 0 : rawAlt;
  const obfs_data = document.getElementById('setObfsData').checked;
  const rawMtu = parseInt(document.getElementById('setMtu').value, 10);
  const mtu = Number.isNaN(rawMtu) ? 1360 : rawMtu;
  const rawKeepalive = parseInt(document.getElementById('setKeepalive').value, 10);
  const keepalive = Number.isNaN(rawKeepalive) ? 15 : rawKeepalive;
  const dns_upstreams = document.getElementById('setDnsUpstreams').value.split(',').map(s=>s.trim()).filter(Boolean);
  const allow_sub_push = document.getElementById('setAllowSubPush').checked;
  const share_ai_key_in_sub = document.getElementById('setShareAiKey').checked;
  try{
    const res = await api('/api/server/settings', {method:'POST', body:JSON.stringify({transport, port, alt_port, obfs_data, mtu, keepalive, dns_upstreams, allow_sub_push, share_ai_key_in_sub})});
    toast(res.message || 'Настройки применены');
    await refreshStatus();
    await loadSettingsForm();
  }catch(e){
    toast('Ошибка: ' + e.message);
  }
}

function setAltPortPreset(p){
  document.getElementById('setAltPort').value = p;
}

async function runDiag(){
  const container = document.getElementById('diagChecks');
  container.innerHTML = '<div class="dev-meta">Запуск проверок…</div>';
  try{
    const data = await api('/api/diag');
    container.innerHTML = '';
    for(const chk of data.checks){
      const el = document.createElement('div');
      el.className = 'dev-card';
      const statusCls = chk.status === 'ok' ? 'ok' : chk.status === 'warn' ? 'warn' : chk.status === 'fail' ? 'err' : '';
      el.innerHTML = `
        <div class="dev-main">
          <div class="dev-name">
            <span class="pill ${statusCls}"><span class="dot"></span><span>${chk.status === 'ok' ? 'OK' : chk.status === 'warn' ? 'Внимание' : chk.status === 'fail' ? 'Ошибка' : 'Инфо'}</span></span>
            <span>${esc(chk.name)}</span>
          </div>
          <div class="dev-meta mono">${esc(chk.detail)}</div>
        </div>
      `;
      container.appendChild(el);
    }
  }catch(e){
    container.innerHTML = '<div class="err-box">Ошибка: ' + esc(e.message) + '</div>';
  }
}

function closeModal(){
  activeModalConf = null;
  document.getElementById('modalBg').classList.add('hidden');
}

function fallbackCopyText(txt, msg){
  const ta = document.createElement('textarea');
  ta.value = txt;
  ta.setAttribute('readonly', '');
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try{ ok = document.execCommand('copy'); }catch{}
  ta.remove();
  toast(ok ? (msg || 'Скопировано') : 'Не удалось скопировать в буфер обмена');
}

function copyText(txt, msg){
  if(navigator.clipboard?.writeText){
    navigator.clipboard.writeText(txt).then(
      () => toast(msg || 'Скопировано'),
      () => fallbackCopyText(txt, msg)
    );
  }else{
    fallbackCopyText(txt, msg);
  }
}

function esc(s){ return String(s||'').replace(/[&<>"']/g, m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])); }
function escAttr(s){ return esc(s); }

function bindAppEvents(){
  document.getElementById('loginForm').addEventListener('submit', async e => {
    e.preventDefault();
    const errEl = document.getElementById('loginErr');
    errEl.classList.add('hidden');
    try{
      await api('/api/login', {method:'POST', body:JSON.stringify({
        user: document.getElementById('inUser').value,
        pass: document.getElementById('inPass').value
      })});
      showApp();
      await refreshAll();
      startPolling();
    }catch(err){
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });

  document.querySelectorAll('.nav-item').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      const tab = btn.dataset.tab;
      ['overview','routing','settings','diag','ai'].forEach(t => {
        document.getElementById('tab-'+t).classList.toggle('hidden', t !== tab);
      });
      const titles = {overview:'Обзор и устройства', routing:'Списки и DPI', settings:'Настройки сервера', diag:'Диагностика и логи', ai:'ИИ-агент'};
      document.getElementById('pageTitle').textContent = titles[tab] || 'Z-Guard';
      if(tab === 'diag') loadLogs();
      if(tab === 'settings') loadSettingsForm();
      if(tab === 'ai') loadAiConfig();
    });
  });

  ['edVpn','edDirect','edSmart','edAuto','edSubnets','edApps','edDpi'].forEach(id => {
    document.getElementById(id).addEventListener('input', () => {
      listsDirty = true;
      dirtyListFields.add(id);
    });
  });

  document.getElementById('btnLogout').addEventListener('click', logout);
  document.getElementById('btnRefreshAll').addEventListener('click', async () => {
    try { await refreshAll(); } catch(e) { toast('Ошибка: ' + e.message); }
  });

  document.querySelectorAll('#trSeg button').forEach(btn => {
    btn.addEventListener('click', () => setServerTransport(btn.dataset.tr));
  });

  document.getElementById('btnCreateClient').addEventListener('click', createClient);
  document.getElementById('btnDiscordVoice').addEventListener('click', toggleDiscordVoice);
  document.getElementById('btnCopySubUrl').addEventListener('click', copySubUrl);
  document.getElementById('btnSaveLists').addEventListener('click', saveLists);
  document.getElementById('btnSaveListsDpi').addEventListener('click', saveLists);
  document.getElementById('btnCopySubUrlSettings').addEventListener('click', copySubUrl);
  document.getElementById('btnRotateSubToken').addEventListener('click', rotateSubToken);
  document.getElementById('btnApplySettings').addEventListener('click', applyServerSettings);
  document.getElementById('btnResetSettings').addEventListener('click', async () => {
    try{
      await refreshStatus();
      await loadSettingsForm();
      toast('Форма настроек сброшена');
    }catch(e){
      toast('Ошибка: ' + e.message);
    }
  });

  document.querySelectorAll('[data-alt-port]').forEach(btn => {
    btn.addEventListener('click', () => setAltPortPreset(Number(btn.dataset.altPort)));
  });

  document.getElementById('btnChangePass').addEventListener('click', changePass);
  document.getElementById('btnCheckUpdate').addEventListener('click', checkUpdate);
  document.getElementById('btnApplyUpdate').addEventListener('click', applyUpdate);
  document.getElementById('btnRunDiag').addEventListener('click', runDiag);
  document.getElementById('btnLoadLogs').addEventListener('click', loadLogs);

  document.getElementById('modalBg').addEventListener('click', e => {
    if(e.target === e.currentTarget) closeModal();
  });
  document.getElementById('btnCloseModal').addEventListener('click', closeModal);
  document.addEventListener('keydown', e => {
    if(e.key === 'Escape' && !document.getElementById('modalBg').classList.contains('hidden')){
      closeModal();
    }
  });
  document.addEventListener('visibilitychange', () => {
    if(!document.hidden && pollTimer && !statusInFlight){
      refreshStatus().catch(()=>{});
    }
  });
}

async function bootApp(){
  try{
    await api('/api/me');
    showApp();
    await refreshAll();
    startPolling();
  }catch{
    showLogin();
  }
}

initInsecureBanner();
initLogos();
bindAppEvents();
document.addEventListener('DOMContentLoaded', bootApp);
