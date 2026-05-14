const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');
const { NetworkScanner, detectNetworks, DEFAULT_PORTS } = require('./scanner');
const { getLocalNodeServers } = require('./localNode');
const { readJson, writeJson } = require('./storage');

const ROOT = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = path.join(ROOT, 'data');
const HISTORY_FILE = path.join(DATA_DIR, 'history.json');
const PORT = Number(process.env.PORT || 8844);

fs.mkdirSync(DATA_DIR, { recursive: true });

let currentScan = null;
let currentResults = {
  startedAt: null,
  finishedAt: null,
  status: 'idle',
  summary: { hosts: 0, openPorts: 0, nodeCandidates: 0, iotCandidates: 0 },
  networks: [],
  hosts: [],
  localNodeServers: [],
  events: []
};

const clients = new Set();

function sendEvent(client, event, data) {
  client.write(`event: ${event}\n`);
  client.write(`data: ${JSON.stringify(data)}\n\n`);
}

function broadcast(event, data) {
  for (const client of clients) {
    sendEvent(client, event, data);
  }
}

function json(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function collectBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', chunk => {
      raw += chunk;
      if (raw.length > 1024 * 1024) {
        reject(new Error('Payload demasiado grande'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (error) {
        reject(new Error('JSON invalido'));
      }
    });
    req.on('error', reject);
  });
}

function serveStatic(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const requested = url.pathname === '/' ? '/index.html' : decodeURIComponent(url.pathname);
  const filePath = path.normalize(path.join(PUBLIC_DIR, requested));

  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  fs.readFile(filePath, (error, content) => {
    if (error) {
      res.writeHead(404);
      res.end('Not found');
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    const types = {
      '.html': 'text/html; charset=utf-8',
      '.css': 'text/css; charset=utf-8',
      '.js': 'application/javascript; charset=utf-8',
      '.json': 'application/json; charset=utf-8',
      '.svg': 'image/svg+xml'
    };
    res.writeHead(200, {
      'Content-Type': types[ext] || 'application/octet-stream',
      'Cache-Control': 'no-store'
    });
    res.end(content);
  });
}

function summarize(hosts) {
  let openPorts = 0;
  let nodeCandidates = 0;
  let iotCandidates = 0;
  for (const host of hosts) {
    openPorts += host.openPorts.length;
    if (host.tags.includes('nodejs')) nodeCandidates += 1;
    if (host.tags.includes('iot')) iotCandidates += 1;
  }
  return { hosts: hosts.length, openPorts, nodeCandidates, iotCandidates };
}

async function startScan(options = {}) {
  if (currentScan) {
    return { started: false, reason: 'scan-running', results: currentResults };
  }

  const networks = options.networks && options.networks.length ? options.networks : detectNetworks();
  const ports = options.ports && options.ports.length ? options.ports : DEFAULT_PORTS;
  const concurrency = Number(options.concurrency || 96);
  const timeout = Number(options.timeout || 650);

  currentResults = {
    startedAt: new Date().toISOString(),
    finishedAt: null,
    status: 'running',
    summary: { hosts: 0, openPorts: 0, nodeCandidates: 0, iotCandidates: 0 },
    networks,
    hosts: [],
    localNodeServers: await getLocalNodeServers(),
    events: []
  };

  const scanner = new NetworkScanner({ networks, ports, concurrency, timeout });
  currentScan = scanner;
  broadcast('scan-started', currentResults);

  scanner.on('event', event => {
    currentResults.events.unshift(event);
    currentResults.events = currentResults.events.slice(0, 300);
    broadcast('scan-event', event);
  });

  scanner.on('host', host => {
    const index = currentResults.hosts.findIndex(item => item.ip === host.ip);
    if (index >= 0) currentResults.hosts[index] = host;
    else currentResults.hosts.push(host);
    currentResults.hosts.sort((a, b) => a.sortKey.localeCompare(b.sortKey, undefined, { numeric: true }));
    currentResults.summary = summarize(currentResults.hosts);
    broadcast('scan-host', host);
    broadcast('scan-summary', currentResults.summary);
  });

  scanner.on('progress', progress => {
    currentResults.progress = progress;
    broadcast('scan-progress', progress);
  });

  scanner.run()
    .then(hosts => {
      currentResults.hosts = hosts.sort((a, b) => a.sortKey.localeCompare(b.sortKey, undefined, { numeric: true }));
      currentResults.summary = summarize(currentResults.hosts);
      currentResults.finishedAt = new Date().toISOString();
      currentResults.status = 'done';
      const history = readJson(HISTORY_FILE, []);
      history.unshift({
        startedAt: currentResults.startedAt,
        finishedAt: currentResults.finishedAt,
        networks: currentResults.networks,
        summary: currentResults.summary
      });
      writeJson(HISTORY_FILE, history.slice(0, 30));
      broadcast('scan-finished', currentResults);
    })
    .catch(error => {
      currentResults.status = 'error';
      currentResults.error = error.message;
      currentResults.finishedAt = new Date().toISOString();
      broadcast('scan-error', { message: error.message });
    })
    .finally(() => {
      currentScan = null;
    });

  return { started: true, results: currentResults };
}

async function handleApi(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);

  if (req.method === 'GET' && url.pathname === '/api/status') {
    currentResults.localNodeServers = await getLocalNodeServers();
    return json(res, 200, currentResults);
  }

  if (req.method === 'GET' && url.pathname === '/api/networks') {
    return json(res, 200, { networks: detectNetworks(), defaultPorts: DEFAULT_PORTS });
  }

  if (req.method === 'GET' && url.pathname === '/api/history') {
    return json(res, 200, { history: readJson(HISTORY_FILE, []) });
  }

  if (req.method === 'GET' && url.pathname === '/api/events') {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no'
    });
    res.write('\n');
    clients.add(res);
    sendEvent(res, 'snapshot', currentResults);
    req.on('close', () => clients.delete(res));
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/scan') {
    try {
      const body = await collectBody(req);
      const result = await startScan(body);
      return json(res, result.started ? 202 : 409, result);
    } catch (error) {
      return json(res, 400, { error: error.message });
    }
  }

  if (req.method === 'POST' && url.pathname === '/api/scan/stop') {
    if (currentScan) currentScan.stop();
    return json(res, 200, { stopped: Boolean(currentScan) });
  }

  return json(res, 404, { error: 'API no encontrada' });
}

const server = http.createServer((req, res) => {
  if (req.url.startsWith('/api/')) {
    handleApi(req, res).catch(error => json(res, 500, { error: error.message }));
    return;
  }
  serveStatic(req, res);
});

server.listen(PORT, () => {
  const networks = detectNetworks().map(item => item.cidr).join(', ') || 'sin interfaces IPv4 privadas';
  console.log(`NODEVIEWER listo en http://localhost:${PORT}`);
  console.log(`Redes detectadas: ${networks}`);
});
