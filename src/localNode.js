const { execFile } = require('child_process');
const os = require('os');

function exec(command, args) {
  return new Promise(resolve => {
    execFile(command, args, { windowsHide: true, timeout: 6000 }, (error, stdout) => {
      resolve(error ? '' : stdout);
    });
  });
}

async function getLocalNodeServers() {
  if (os.platform() !== 'win32') return [];
  const [netstat, processes] = await Promise.all([
    exec('netstat.exe', ['-ano', '-p', 'TCP']),
    exec('wmic.exe', ['process', 'where', "name='node.exe'", 'get', 'ProcessId,CommandLine', '/FORMAT:CSV'])
  ]);

  const nodePids = parseNodeProcesses(processes);
  const listeners = parseNetstat(netstat);
  return listeners
    .filter(item => nodePids.has(item.pid))
    .map(item => ({
      ...item,
      command: nodePids.get(item.pid) || ''
    }))
    .sort((a, b) => a.port - b.port);
}

function parseNodeProcesses(output) {
  const map = new Map();
  for (const line of output.split(/\r?\n/)) {
    if (!line.trim() || /^Node,CommandLine/.test(line)) continue;
    const lastComma = line.lastIndexOf(',');
    if (lastComma < 0) continue;
    const pid = line.slice(lastComma + 1).trim();
    const command = line.split(',').slice(1, -1).join(',').trim();
    if (/^\d+$/.test(pid)) map.set(pid, command);
  }
  return map;
}

function parseNetstat(output) {
  const listeners = [];
  for (const line of output.split(/\r?\n/)) {
    const parts = line.trim().split(/\s+/);
    if (parts[0] !== 'TCP' || parts[3] !== 'LISTENING') continue;
    const local = parts[1];
    const pid = parts[4];
    const portMatch = local.match(/:(\d+)$/);
    if (!portMatch) continue;
    listeners.push({
      protocol: 'tcp',
      address: local.replace(/:\d+$/, ''),
      port: Number(portMatch[1]),
      pid
    });
  }
  return listeners;
}

module.exports = { getLocalNodeServers };
