const { NetworkScanner, detectNetworks, DEFAULT_PORTS } = require('./scanner');

const scanner = new NetworkScanner({
  networks: detectNetworks(),
  ports: DEFAULT_PORTS,
  concurrency: Number(process.env.CONCURRENCY || 96),
  timeout: Number(process.env.TIMEOUT || 650)
});

scanner.on('progress', progress => {
  process.stderr.write(`\r${progress.scanned}/${progress.total} ${progress.percent}%`);
});

scanner.on('host', host => {
  if (host.openPorts.length) {
    console.log(JSON.stringify(host));
  }
});

scanner.run()
  .then(hosts => {
    process.stderr.write('\n');
    console.log(JSON.stringify({ summary: { hosts: hosts.length }, hosts }, null, 2));
  })
  .catch(error => {
    console.error(error);
    process.exitCode = 1;
  });
