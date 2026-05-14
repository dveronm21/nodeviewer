const state = {
  hosts: [],
  events: [],
  lastSnapshot: null,
  defaultPorts: []
};

const els = {
  networks: document.querySelector('#networks'),
  ports: document.querySelector('#ports'),
  timeout: document.querySelector('#timeout'),
  concurrency: document.querySelector('#concurrency'),
  scanBtn: document.querySelector('#scanBtn'),
  stopBtn: document.querySelector('#stopBtn'),
  exportBtn: document.querySelector('#exportBtn'),
  status: document.querySelector('#status'),
  progressText: document.querySelector('#progressText'),
  hosts: document.querySelector('#hosts'),
  events: document.querySelector('#events'),
  localNode: document.querySelector('#localNode'),
  filter: document.querySelector('#filter'),
  count: document.querySelector('#count'),
  metricHosts: document.querySelector('#metricHosts'),
  metricPorts: document.querySelector('#metricPorts'),
  metricNode: document.querySelector('#metricNode'),
  metricIot: document.querySelector('#metricIot')
};

init();

async function init() {
  const networks = await fetchJson('/api/networks');
  state.defaultPorts = networks.defaultPorts || [];
  const physicalNetworks = (networks.networks || []).filter(item => !item.virtual);
  const defaults = physicalNetworks.length ? physicalNetworks : (networks.networks || []);
  els.networks.value = defaults.map(item => item.cidr).join('\n');
  els.ports.value = state.defaultPorts.join(', ');
  bindEvents();
  connectEvents();
  const snapshot = await fetchJson('/api/status');
  applySnapshot(snapshot);
}

function bindEvents() {
  els.scanBtn.addEventListener('click', startScan);
  els.stopBtn.addEventListener('click', () => fetch('/api/scan/stop', { method: 'POST' }));
  els.exportBtn.addEventListener('click', exportJson);
  els.filter.addEventListener('input', renderHosts);
}

function connectEvents() {
  const source = new EventSource('/api/events');
  source.addEventListener('snapshot', event => applySnapshot(JSON.parse(event.data)));
  source.addEventListener('scan-started', event => applySnapshot(JSON.parse(event.data)));
  source.addEventListener('scan-host', event => {
    const host = JSON.parse(event.data);
    const index = state.hosts.findIndex(item => item.ip === host.ip);
    if (index >= 0) state.hosts[index] = host;
    else state.hosts.push(host);
    state.hosts.sort((a, b) => a.sortKey.localeCompare(b.sortKey, undefined, { numeric: true }));
    renderHosts();
  });
  source.addEventListener('scan-summary', event => renderSummary(JSON.parse(event.data)));
  source.addEventListener('scan-progress', event => {
    const progress = JSON.parse(event.data);
    els.progressText.textContent = `${progress.scanned}/${progress.total} direcciones (${progress.percent}%)`;
  });
  source.addEventListener('scan-event', event => {
    state.events.unshift(JSON.parse(event.data));
    state.events = state.events.slice(0, 80);
    renderEvents();
  });
  source.addEventListener('scan-finished', event => applySnapshot(JSON.parse(event.data)));
  source.addEventListener('scan-error', event => {
    const payload = JSON.parse(event.data);
    els.status.textContent = `Error: ${payload.message}`;
  });
}

async function startScan() {
  const networks = els.networks.value.split(/\s+/).map(item => item.trim()).filter(Boolean);
  const ports = els.ports.value.split(/[,\s]+/).map(Number).filter(Boolean);
  const payload = {
    networks,
    ports,
    timeout: Number(els.timeout.value || 650),
    concurrency: Number(els.concurrency.value || 96)
  };
  const response = await fetch('/api/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  const body = await response.json();
  if (!response.ok) {
    els.status.textContent = body.reason === 'scan-running' ? 'Ya hay un escaneo activo' : (body.error || 'No se pudo iniciar');
  }
}

function applySnapshot(snapshot) {
  state.lastSnapshot = snapshot;
  state.hosts = snapshot.hosts || [];
  state.events = snapshot.events || [];
  els.status.textContent = labelStatus(snapshot.status, snapshot);
  els.progressText.textContent = snapshot.progress
    ? `${snapshot.progress.scanned}/${snapshot.progress.total} direcciones (${snapshot.progress.percent}%)`
    : snapshot.finishedAt ? `Finalizado ${formatDate(snapshot.finishedAt)}` : 'Sin actividad';
  renderSummary(snapshot.summary || {});
  renderHosts();
  renderEvents();
  renderLocalNode(snapshot.localNodeServers || []);
}

function labelStatus(status, snapshot) {
  if (status === 'running') return `Escaneando ${snapshot.networks.map(item => item.cidr || item).join(', ')}`;
  if (status === 'done') return 'Escaneo finalizado';
  if (status === 'error') return `Error: ${snapshot.error || 'fallo desconocido'}`;
  return 'Esperando escaneo';
}

function renderSummary(summary) {
  els.metricHosts.textContent = summary.hosts || 0;
  els.metricPorts.textContent = summary.openPorts || 0;
  els.metricNode.textContent = summary.nodeCandidates || 0;
  els.metricIot.textContent = summary.iotCandidates || 0;
}

function renderHosts() {
  const query = els.filter.value.trim().toLowerCase();
  const hosts = state.hosts.filter(host => hostMatches(host, query));
  els.count.textContent = `${hosts.length} resultados`;
  els.hosts.innerHTML = '';
  if (!hosts.length) {
    els.hosts.innerHTML = '<div class="empty">No hay dispositivos para mostrar.</div>';
    return;
  }
  for (const host of hosts) {
    const highestRisk = host.openPorts.some(port => port.risk === 'alto') ? 'high' : host.openPorts.some(port => port.risk === 'medio') ? 'medium' : '';
    const article = document.createElement('article');
    article.className = `host ${highestRisk}`;
    article.innerHTML = `
      <div class="host-head">
        <div>
          <div class="ip">${escapeHtml(host.ip)}</div>
          <div class="hostname">${escapeHtml(host.hostname || 'sin hostname')}</div>
        </div>
        <div class="muted">${formatDate(host.lastSeen)}</div>
      </div>
      <div class="tags">${renderTags(host.tags)}</div>
      <div class="ports">${host.openPorts.map(port => `<span class="port ${port.risk}">${port.port}/${escapeHtml(port.service)}</span>`).join('')}</div>
      <div class="details">
        ${host.banners.map(renderBanner).join('')}
        ${host.discoveries.slice(0, 4).map(renderDiscovery).join('')}
      </div>
    `;
    els.hosts.appendChild(article);
  }
}

function renderTags(tags) {
  if (!tags || !tags.length) return '<span class="tag">sin clasificar</span>';
  return tags.map(tag => `<span class="tag ${cssToken(tag)}">${escapeHtml(tag)}</span>`).join('');
}

function renderBanner(banner) {
  const bits = [
    `:${banner.port}`,
    banner.status,
    banner.server && `server=${banner.server}`,
    banner.poweredBy && `x-powered-by=${banner.poweredBy}`,
    banner.title && `title=${banner.title}`
  ].filter(Boolean).join(' | ');
  return `<div class="banner">${escapeHtml(bits)}</div>`;
}

function renderDiscovery(discovery) {
  const bits = [
    discovery.type,
    discovery.name,
    discovery.server,
    discovery.location
  ].filter(Boolean).join(' | ');
  return `<div class="discovery">${escapeHtml(bits)}</div>`;
}

function renderEvents() {
  els.events.innerHTML = '';
  if (!state.events.length) {
    els.events.innerHTML = '<div class="empty">Sin eventos.</div>';
    return;
  }
  for (const event of state.events.slice(0, 80)) {
    const div = document.createElement('div');
    div.className = 'event';
    div.innerHTML = `<time>${formatDate(event.at)}</time>${escapeHtml(event.message || event.type || '')}`;
    els.events.appendChild(div);
  }
}

function renderLocalNode(items) {
  els.localNode.innerHTML = '';
  if (!items.length) {
    els.localNode.innerHTML = '<div class="empty">No hay listeners de node.exe.</div>';
    return;
  }
  for (const item of items) {
    const div = document.createElement('div');
    div.className = 'local-node';
    div.innerHTML = `<strong>${escapeHtml(item.address)}:${item.port}</strong><br><span class="muted">PID ${escapeHtml(item.pid)} ${escapeHtml(item.command || '')}</span>`;
    els.localNode.appendChild(div);
  }
}

function hostMatches(host, query) {
  if (!query) return true;
  return JSON.stringify(host).toLowerCase().includes(query);
}

function exportJson() {
  const blob = new Blob([JSON.stringify(state.lastSnapshot || {}, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `nodeviewer-${new Date().toISOString().replace(/[:.]/g, '-')}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

async function fetchJson(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}

function escapeHtml(value) {
  return String(value || '').replace(/[&<>"']/g, char => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  }[char]));
}

function cssToken(value) {
  return String(value || '').replace(/[^a-z0-9_-]/gi, '-').toLowerCase();
}

function formatDate(value) {
  if (!value) return '';
  return new Date(value).toLocaleString();
}
