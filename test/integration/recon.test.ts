import http from 'node:http';
import net from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runRecon } from '../../src/recon/index.js';

function listenTcp(server: net.Server): Promise<number> {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as net.AddressInfo;
      resolve(addr.port);
    });
  });
}

function getClosedPort(): Promise<number> {
  return new Promise((resolve) => {
    const tmp = net.createServer();
    tmp.listen(0, '127.0.0.1', () => {
      const port = (tmp.address() as net.AddressInfo).port;
      tmp.close(() => resolve(port));
    });
  });
}

describe('recon integration against local dummy services', () => {
  const servers: Array<net.Server | http.Server> = [];
  let ftpPort = 0;
  let redisPort = 0;
  let httpPort = 0;
  let echoPort = 0;
  let closedPort = 0;

  beforeAll(async () => {
    // 1. Dummy FTP service allowing anonymous login (read-only check)
    const ftpServer = net.createServer((socket) => {
      socket.on('error', () => {});
      socket.write('220 (vsFTPd 3.0.3)\r\n');
      socket.on('data', (chunk) => {
        const line = chunk.toString('utf8');
        if (/^USER\s+anonymous/i.test(line)) {
          socket.write('331 Please specify the password.\r\n');
        } else if (/^PASS\s+/i.test(line)) {
          socket.write('230 Login successful.\r\n');
        } else if (/^QUIT/i.test(line)) {
          socket.write('221 Goodbye.\r\n');
          socket.end();
        }
      });
    });
    ftpPort = await listenTcp(ftpServer);
    servers.push(ftpServer);

    // 2. Dummy unauthenticated Redis service
    const redisServer = net.createServer((socket) => {
      socket.on('error', () => {});
      socket.on('data', (chunk) => {
        const line = chunk.toString('utf8');
        if (/^PING/i.test(line)) {
          socket.write('+PONG\r\n');
        }
      });
    });
    redisPort = await listenTcp(redisServer);
    servers.push(redisServer);

    // 3. Dummy HTTP service with exposed /admin endpoint
    const httpServer = http.createServer((req, res) => {
      res.setHeader('Server', 'DemoApp/1.4.2');
      if (req.url === '/admin') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<html><head><title>Admin Console</title></head><body>OK</body></html>');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><head><title>Local Lab</title></head><body>Hello</body></html>');
    });
    httpPort = await listenTcp(httpServer);
    servers.push(httpServer);

    // 4. Plain TCP echo service
    const echoServer = net.createServer((socket) => {
      socket.on('error', () => {});
      socket.on('data', (chunk) => socket.write(chunk));
    });
    echoPort = await listenTcp(echoServer);
    servers.push(echoServer);

    // 5. Guaranteed closed ephemeral port
    closedPort = await getClosedPort();
  });

  afterAll(async () => {
    await Promise.all(
      servers.map(
        (srv) =>
          new Promise<void>((resolve) => {
            srv.close(() => resolve());
          }),
      ),
    );
  });

  it('discovers and fingerprints open services, flags read-only exposures, and marks closed ports closed', async () => {
    const portList = [ftpPort, redisPort, httpPort, echoPort, closedPort].join(',');
    const report = await runRecon({
      target: '127.0.0.1',
      ports: portList,
      concurrency: 10,
      timeoutMs: 1200,
      serviceChecks: true,
    });

    expect(report.host).toBe('127.0.0.1');
    expect(report.authorizedBy).toBe('loopback-default');
    expect(report.portsScanned).toBe(5);
    expect(report.openPorts.map((p) => p.port).sort((a, b) => a - b)).toEqual(
      [ftpPort, redisPort, httpPort, echoPort].sort((a, b) => a - b),
    );
    expect(report.closedCount).toBe(1);
    expect(report.filteredCount).toBe(0);

    const byPort = new Map(report.services.map((s) => [s.port, s]));
    expect(byPort.get(ftpPort)?.service).toBe('ftp');
    expect(byPort.get(ftpPort)?.version).toBe('3.0.3');
    expect(byPort.get(redisPort)?.service).toBe('redis');
    expect(byPort.get(httpPort)?.service).toBe('http');
    expect(byPort.get(httpPort)?.product).toBe('DemoApp');
    expect(byPort.get(httpPort)?.version).toBe('1.4.2');
    expect(byPort.get(httpPort)?.http?.title).toBe('Local Lab');
    expect(byPort.get(echoPort)).toBeDefined();

    expect(report.httpUrls).toContain(`http://127.0.0.1:${httpPort}`);

    const checks = report.exposures.map((e) => e.check);
    expect(checks).toContain('anonymous-ftp');
    expect(checks).toContain('redis-unauth');
    expect(checks).toContain('http-admin-panel');
    expect(checks).toContain('cleartext-protocol');

    expect(report.excludedChecks).toContain('default-credentials');
    expect(report.excludedChecks).toContain('smb-share-enumeration');
  });
});
