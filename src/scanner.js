const os = require('os');
const net = require('net');
const dgram = require('dgram');
const dns = require('dns').promises;
const EventEmitter = require('events');

const DEFAULT_PORTS = [
  21, 22, 23, 25, 53, 80, 81, 88, 110, 123, 135, 139, 143, 161, 389, 443, 445, 465, 500, 515, 548,
  554, 587, 631, 993, 995, 1080, 1433, 1883, 1900, 2049, 3000, 3001, 3306, 3389, 4000, 5000, 5001,
  5432, 5555, 5601, 5672, 5900, 6379, 7000, 7070, 8000, 8008, 8080, 8081, 8086, 8123, 8443, 8554,
  8883, 9000, 9090, 9100, 9200, 9443, 10000, 11211, 18888, 27017
];

const IOT_PORTS = new Set([23, 80, 81, 443, 515, 554, 631, 1883, 1900, 5000, 5001, 8008, 8080, 8123, 8554, 8883, 9100]);
const NODE_STRONG_PORTS = new Set([3000, 3001, 4000, 7000, 7070, 9000, 9090]);
const NODE_WEAK_PORTS = new Set([5000, 5001, 8000, 8080, 8081]);

function ipToInt(ip) {
  return ip.split('.').reduce((acc, octet) => ((acc << 8) + Number(octet)) >>> 0, 0);
}

function intToIp(int) {
  return [24, 16, 8, 0].map(shift => (int >>> shift) & 255).join('.');
}

function maskToPrefix(mask) {
  return mask.split('.')
    .map(Number)
    .map(part => part.toString(2).padStart(8, '0'))
    .join('')
    .split('1').length - 1;
}

function isPrivateIPv4(ip) {
  return /^10\./.test(ip) || /^192\.168\./.test(ip) || /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip);
}

function networkFromAddress(address, netmask) {
  const prefix = maskToPrefix(netmask);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const base = (ipToInt(address) & mask) >>> 0;
  const broadcast = (base | (~mask >>> 0)) >>> 0;
  return {
    name: '',
    address,
    netmask,
    prefix,
    cidr: `${intToIp(base)}/${prefix}`,
    base,
    broadcast,
    usable: Math.max(0, broadcast - base - 1)
  };
}

function detectNetworks() {
  const found = [];
  const interfaces = os.networkInterfaces();
  for (const [name, entries] of Object.entries(interfaces)) {
    for (const entry of entries || []) {
      if (entry.family !== 'IPv4' || entry.internal || !isPrivateIPv4(entry.address)) continue;
      const network = networkFromAddress(entry.address, entry.netmask);
      if (network.prefix < 16) continue;
      network.name = name;
      network.virtual = /vethernet|virtual|vmware|virtualbox|hyper-v|wsl|loopback/i.test(name);
      found.push(network);
    }
  }
  return found.sort((a, b) => Number(a.virtual) - Number(b.virtual) || a.cidr.localeCompare(b.cidr));
}

function expandNetwork(network) {
  const parsed = typeof network === 'string' ? parseCidr(network) : network;
  const maxHosts = Number(process.env.MAX_HOSTS || 1024);
  const start = parsed.base + 1;
  const end = parsed.broadcast - 1;
  const ips = [];
  for (let value = start; value <= end && ips.length < maxHosts; value += 1) {
    ips.push(intToIp(value));
  }
  return ips;
}

function parseCidr(cidr) {
  const [ip, prefixRaw] = cidr.split('/');
  const prefix = Number(prefixRaw);
  if (!ip || !Number.isInteger(prefix) || prefix < 1 || prefix > 32) {
    throw new Error(`CIDR invalido: ${cidr}`);
  }
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const base = (ipToInt(ip) & mask) >>> 0;
  const broadcast = (base | (~mask >>> 0)) >>> 0;
  return { cidr, address: ip, prefix, base, broadcast, usable: Math.max(0, broadcast - base - 1) };
}

function tcpProbe(ip, port, timeout) {
  return new Promise(resolve => {
    const socket = new net.Socket();
    let settled = false;
    const finish = open => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(timeout);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, ip);
  });
}

function grabHttp(ip, port, timeout) {
  return new Promise(resolve => {
    const socket = new net.Socket();
    let raw = '';
    let settled = false;
    const path = '/';
    const request = `GET ${path} HTTP/1.1\r\nHost: ${ip}\r\nUser-Agent: NODEVIEWER/1.0\r\nConnection: close\r\n\r\n`;
    const done = data => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(data);
    };
    socket.setTimeout(timeout);
    socket.once('connect', () => socket.write(request));
    socket.on('data', chunk => {
      raw += chunk.toString('utf8');
      if (raw.length > 4096) done(raw);
    });
    socket.once('timeout', () => done(raw));
    socket.once('error', () => done(raw));
    socket.once('close', () => done(raw));
    socket.connect(port, ip);
  });
}

function parseHeaders(raw) {
  const headers = {};
  const lines = raw.split(/\r?\n/);
  for (const line of lines.slice(1)) {
    const index = line.indexOf(':');
    if (index <= 0) continue;
    headers[line.slice(0, index).trim().toLowerCase()] = line.slice(index + 1).trim();
  }
  return { status: lines[0] || '', headers };
}

function classifyHost(openPorts, discoveries, banners) {
  const ports = new Set(openPorts.map(item => item.port));
  const tags = [];
  const text = [
    discoveries.map(item => `${item.type} ${item.name || ''} ${item.server || ''}`).join(' '),
    banners.map(item => `${item.server || ''} ${item.title || ''} ${item.poweredBy || ''}`).join(' ')
  ].join(' ').toLowerCase();

  const hasStrongNodeSignal = [...ports].some(port => NODE_STRONG_PORTS.has(port));
  const hasWeakNodeSignal = [...ports].some(port => NODE_WEAK_PORTS.has(port)) && /node\.js|express|next\.js|nestjs|vite|webpack|socket\.io|x-powered-by/.test(text);
  if (hasStrongNodeSignal || hasWeakNodeSignal || /node\.js|express|next\.js|nestjs|vite|webpack|socket\.io/.test(text)) {
    tags.push('nodejs');
  }
  if ([...ports].some(port => IOT_PORTS.has(port)) || /iot|esp32|esp8266|sonoff|shelly|tasmota|camera|router|printer|chromecast|home assistant|tuya|mqtt|rtsp|upnp/.test(text)) {
    tags.push('iot');
  }
  if (ports.has(1883) || ports.has(8883)) tags.push('mqtt');
  if (ports.has(554) || ports.has(8554)) tags.push('camera-rtsp');
  if (ports.has(9100) || ports.has(631) || ports.has(515)) tags.push('printer');
  if (ports.has(22)) tags.push('ssh');
  if (ports.has(3389)) tags.push('rdp');
  if (ports.has(80) || ports.has(443) || ports.has(8080) || ports.has(3000)) tags.push('web');
  return [...new Set(tags)];
}

function extractTitle(body) {
  const match = body.match(/<title[^>]*>([^<]{1,160})<\/title>/i);
  return match ? match[1].replace(/\s+/g, ' ').trim() : '';
}

async function discoverMdns(timeout = 1600) {
  return new Promise(resolve => {
    const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    const discoveries = [];
    const query = Buffer.from([
      0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x09, 0x5f, 0x73, 0x65,
      0x72, 0x76, 0x69, 0x63, 0x65, 0x73, 0x07, 0x5f,
      0x64, 0x6e, 0x73, 0x2d, 0x73, 0x64, 0x04, 0x5f,
      0x75, 0x64, 0x70, 0x05, 0x6c, 0x6f, 0x63, 0x61,
      0x6c, 0x00, 0x00, 0x0c, 0x00, 0x01
    ]);
    const timer = setTimeout(() => {
      socket.close();
      resolve(discoveries);
    }, timeout);
    socket.on('message', (message, rinfo) => {
      discoveries.push({
        type: 'mdns',
        ip: rinfo.address,
        name: message.toString('latin1').replace(/[^\x20-\x7e]+/g, ' ').slice(0, 180)
      });
    });
    socket.on('error', () => {
      clearTimeout(timer);
      try { socket.close(); } catch (_) {}
      resolve(discoveries);
    });
    socket.bind(0, () => {
      socket.setMulticastTTL(2);
      socket.send(query, 5353, '224.0.0.251');
    });
  });
}

async function discoverSsdp(timeout = 1800) {
  return new Promise(resolve => {
    const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    const discoveries = [];
    const request = [
      'M-SEARCH * HTTP/1.1',
      'HOST: 239.255.255.250:1900',
      'MAN: "ssdp:discover"',
      'MX: 1',
      'ST: ssdp:all',
      '',
      ''
    ].join('\r\n');
    const timer = setTimeout(() => {
      socket.close();
      resolve(discoveries);
    }, timeout);
    socket.on('message', (message, rinfo) => {
      const raw = message.toString('utf8');
      const headers = parseHeaders(raw).headers;
      discoveries.push({
        type: 'ssdp',
        ip: rinfo.address,
        name: headers.usn || headers.st || '',
        server: headers.server || '',
        location: headers.location || ''
      });
    });
    socket.on('error', () => {
      clearTimeout(timer);
      try { socket.close(); } catch (_) {}
      resolve(discoveries);
    });
    socket.bind(0, () => {
      socket.setMulticastTTL(2);
      socket.send(Buffer.from(request), 1900, '239.255.255.250');
    });
  });
}

class NetworkScanner extends EventEmitter {
  constructor(options) {
    super();
    this.networks = options.networks || detectNetworks();
    this.ports = [...new Set((options.ports || DEFAULT_PORTS).map(Number).filter(Boolean))];
    this.concurrency = Math.max(8, Number(options.concurrency || 96));
    this.timeout = Math.max(200, Number(options.timeout || 650));
    this.stopped = false;
    this.hosts = new Map();
  }

  stop() {
    this.stopped = true;
    this.emit('event', { at: new Date().toISOString(), type: 'stop', message: 'Escaneo detenido por el usuario' });
  }

  async run() {
    const discoveryGroups = await Promise.allSettled([discoverSsdp(), discoverMdns()]);
    for (const group of discoveryGroups) {
      if (group.status !== 'fulfilled') continue;
      for (const discovery of group.value) {
        this.mergeDiscovery(discovery);
      }
    }

    const ips = [...new Set(this.networks.flatMap(expandNetwork))];
    let index = 0;
    let scanned = 0;
    const total = ips.length;
    this.emit('event', { at: new Date().toISOString(), type: 'scan', message: `Escaneando ${total} direcciones y ${this.ports.length} puertos` });

    const worker = async () => {
      while (!this.stopped) {
        const ip = ips[index];
        index += 1;
        if (!ip) return;
        await this.scanIp(ip);
        scanned += 1;
        if (scanned % 5 === 0 || scanned === total) {
          this.emit('progress', { scanned, total, percent: total ? Math.round((scanned / total) * 100) : 100 });
        }
      }
    };

    const workers = Array.from({ length: Math.min(this.concurrency, ips.length || 1) }, worker);
    await Promise.all(workers);
    return [...this.hosts.values()];
  }

  baseHost(ip) {
    if (!this.hosts.has(ip)) {
      this.hosts.set(ip, {
        ip,
        sortKey: ip.split('.').map(part => part.padStart(3, '0')).join('.'),
        hostname: '',
        openPorts: [],
        banners: [],
        discoveries: [],
        tags: [],
        lastSeen: new Date().toISOString()
      });
    }
    return this.hosts.get(ip);
  }

  mergeDiscovery(discovery) {
    const host = this.baseHost(discovery.ip);
    host.discoveries.push(discovery);
    host.tags = classifyHost(host.openPorts, host.discoveries, host.banners);
    this.emit('host', host);
  }

  async scanIp(ip) {
    const checks = this.ports.map(port => () => tcpProbe(ip, port, this.timeout).then(open => ({ port, open })));
    const results = await runLimited(checks, 32);
    const open = results.filter(result => result.open).map(result => result.port);
    if (open.length === 0 && !this.hosts.has(ip)) return;

    const host = this.baseHost(ip);
    host.lastSeen = new Date().toISOString();
    host.openPorts = open.map(port => ({ port, service: serviceName(port), risk: riskForPort(port) }));

    if (!host.hostname) {
      dns.reverse(ip).then(names => {
        if (names && names[0]) {
          host.hostname = names[0];
          this.emit('host', host);
        }
      }).catch(() => {});
    }

    const httpPorts = open.filter(port => [80, 81, 443, 3000, 3001, 4000, 5000, 5001, 7000, 7070, 8000, 8008, 8080, 8081, 8123, 8443, 9000, 9090, 9443, 10000].includes(port));
    const banners = await Promise.all(httpPorts.slice(0, 6).map(async port => {
      const raw = await grabHttp(ip, port, this.timeout);
      const parsed = parseHeaders(raw);
      return {
        port,
        status: parsed.status,
        server: parsed.headers.server || '',
        poweredBy: parsed.headers['x-powered-by'] || '',
        title: extractTitle(raw)
      };
    }));
    host.banners = banners.filter(item => item.status || item.server || item.title);
    host.tags = classifyHost(host.openPorts, host.discoveries, host.banners);
    this.emit('host', host);
  }
}

async function runLimited(tasks, limit) {
  const results = [];
  let index = 0;
  const worker = async () => {
    while (index < tasks.length) {
      const taskIndex = index;
      index += 1;
      results[taskIndex] = await tasks[taskIndex]();
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, worker));
  return results;
}

function serviceName(port) {
  const names = {
    21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 80: 'http', 123: 'ntp', 135: 'rpc',
    139: 'netbios', 161: 'snmp', 389: 'ldap', 443: 'https', 445: 'smb', 515: 'printer-lpd',
    554: 'rtsp', 631: 'ipp', 1883: 'mqtt', 1900: 'ssdp', 3000: 'node-dev', 3306: 'mysql',
    3389: 'rdp', 5432: 'postgres', 5900: 'vnc', 6379: 'redis', 8008: 'http-alt', 8080: 'http-alt',
    8123: 'home-assistant', 8443: 'https-alt', 8554: 'rtsp-alt', 8883: 'mqtt-tls', 9100: 'printer',
    9200: 'elasticsearch', 27017: 'mongodb'
  };
  return names[port] || 'tcp';
}

function riskForPort(port) {
  if ([23, 135, 139, 445, 3389, 5900, 6379, 9200, 27017].includes(port)) return 'alto';
  if ([21, 22, 80, 443, 554, 1883, 3306, 5432, 8080, 8443].includes(port)) return 'medio';
  return 'bajo';
}

module.exports = { NetworkScanner, detectNetworks, DEFAULT_PORTS, parseCidr };
