import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { LabSessionManager } from '../../src/lab/manager.js';
import { SafetyRefusalError } from '../../src/runner/safety.js';

interface MockService {
  port: number;
  close: () => Promise<void>;
}

async function startMockLabService(): Promise<MockService> {
  const server = net.createServer((socket) => {
    socket.write('LAB-MOCK-READY\n');
    let buf = '';
    socket.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() ?? '';
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) continue;
        if (line === 'ping') {
          socket.write('PONG\n');
        } else if (line === 'whoami') {
          socket.write('lab-service\n');
        } else if (line === 'quit') {
          socket.write('BYE\n');
          socket.end();
        } else {
          socket.write(`ECHO:${line}\n`);
        }
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = addr && typeof addr === 'object' ? addr.port : 0;

  return {
    port,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
}

async function waitFor<T>(fn: () => T | undefined | false, timeoutMs = 4000): Promise<T> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error('Timed out waiting for condition.');
}

describe('LabSessionManager integration', () => {
  let stateDir = '';
  let prevStateDir: string | undefined;
  let manager: LabSessionManager;
  const mocks: MockService[] = [];

  beforeEach(() => {
    prevStateDir = process.env.PATHFINDER_STATE_DIR;
    stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pathfinder-lab-test-'));
    process.env.PATHFINDER_STATE_DIR = stateDir;
    manager = new LabSessionManager();
  });

  afterEach(async () => {
    manager.shutdownAll();
    while (mocks.length > 0) {
      await mocks.pop()!.close();
    }
    if (prevStateDir === undefined) {
      delete process.env.PATHFINDER_STATE_DIR;
    } else {
      process.env.PATHFINDER_STATE_DIR = prevStateDir;
    }
    fs.rmSync(stateDir, { recursive: true, force: true });
  });

  it('refuses non-lab modes and unconfirmed authorizations', async () => {
    await expect(
      manager.startSession({
        mode: 'connect',
        targetMode: 'local',
        targetUrl: 'http://127.0.0.1:9999',
        authorizationConfirmed: true,
        port: 9999,
      }),
    ).rejects.toThrow(SafetyRefusalError);

    await expect(
      manager.startSession({
        mode: 'connect',
        targetMode: 'owned',
        targetUrl: 'http://127.0.0.1:9999',
        authorizationConfirmed: true,
        port: 9999,
      }),
    ).rejects.toThrow(SafetyRefusalError);

    await expect(
      manager.startSession({
        mode: 'connect',
        targetMode: 'lab',
        targetUrl: 'http://127.0.0.1:9999',
        authorizationConfirmed: false,
        port: 9999,
      }),
    ).rejects.toThrow(SafetyRefusalError);
  });

  it('connects to local mock lab service, sends commands, logs full transcript, and terminates via kill switch', async () => {
    const mock = await startMockLabService();
    mocks.push(mock);

    const session = await manager.startSession({
      mode: 'connect',
      targetMode: 'lab',
      targetUrl: `http://127.0.0.1:${mock.port}`,
      authorizationConfirmed: true,
      authorizationTicket: 'LAB-101',
      port: mock.port,
      timeoutSeconds: 60,
    });

    expect(session.status).toBe('connected');
    expect(session.scopedHost).toBe('127.0.0.1');

    // Wait for banner from mock service
    await waitFor(() => {
      const snap = manager.getSession(session.id);
      return snap?.entries.some((e) => e.direction === 'rx' && e.text.includes('LAB-MOCK-READY'))
        ? true
        : false;
    });

    manager.sendCommand(session.id, 'ping');
    manager.sendCommand(session.id, 'hello world');

    await waitFor(() => {
      const snap = manager.getSession(session.id);
      return snap &&
        snap.entries.some((e) => e.direction === 'rx' && e.text.includes('PONG')) &&
        snap.entries.some((e) => e.direction === 'rx' && e.text.includes('ECHO:hello world'))
        ? true
        : false;
    });

    const killed = manager.killSession(session.id, 'kill-switch');
    expect(killed.status).toBe('ended');
    expect(killed.terminationReason).toBe('kill-switch');
    expect(killed.commandsSent).toBe(2);
    expect(killed.bytesSent).toBeGreaterThan(0);
    expect(killed.bytesReceived).toBeGreaterThan(0);
    expect(killed.entries.some((e) => e.direction === 'tx' && e.text === 'ping')).toBe(true);
    expect(killed.entries.some((e) => e.direction === 'rx' && e.text.includes('PONG'))).toBe(true);
    expect(() => manager.sendCommand(session.id, 'after-kill')).toThrow();
  });

  it('opens a single-connection listener, accepts scoped host, allows command exchange, and stops accepting extra connections', async () => {
    const session = await manager.startSession({
      mode: 'listener',
      targetMode: 'lab',
      targetUrl: '127.0.0.1',
      authorizationConfirmed: true,
      port: 0,
      timeoutSeconds: 60,
    });

    expect(session.status).toBe('listening');
    const boundPort = session.boundPort!;
    expect(boundPort).toBeGreaterThan(0);

    // First incoming connection from scoped loopback host succeeds
    const client = net.createConnection({ host: '127.0.0.1', port: boundPort });
    let clientReceived = '';
    client.on('data', (chunk) => {
      clientReceived += chunk.toString('utf8');
    });

    await new Promise<void>((resolve) => client.once('connect', resolve));
    client.write('HELLO-FROM-LAB\n');

    await waitFor(() => {
      const snap = manager.getSession(session.id);
      return snap?.status === 'connected' &&
        snap.entries.some((e) => e.direction === 'rx' && e.text.includes('HELLO-FROM-LAB'))
        ? true
        : false;
    });

    manager.sendCommand(session.id, 'ACK-FROM-PATHFINDER');
    await waitFor(() => (clientReceived.includes('ACK-FROM-PATHFINDER') ? true : false));

    // A second connection must be refused since the listener closed after the first peer
    const secondFailed = await new Promise<boolean>((resolve) => {
      const second = net.createConnection({ host: '127.0.0.1', port: boundPort });
      second.once('error', () => resolve(true));
      second.once('connect', () => {
        second.destroy();
        resolve(false);
      });
    });
    expect(secondFailed).toBe(true);

    client.end();
    await waitFor(() => {
      const snap = manager.getSession(session.id);
      return snap?.status === 'ended' ? true : false;
    });

    const ended = manager.getSession(session.id)!;
    expect(ended.terminationReason).toBe('remote-close');
  });

  it('rejects incoming listener connection from a non-matching peer host', async () => {
    const session = await manager.startSession({
      mode: 'listener',
      targetMode: 'lab',
      targetUrl: '10.10.10.42',
      authorizationConfirmed: true,
      port: 0,
      timeoutSeconds: 30,
      bindHost: '127.0.0.1',
    });

    const boundPort = session.boundPort!;
    const unauthorizedClient = net.createConnection({ host: '127.0.0.1', port: boundPort });
    await new Promise<void>((resolve) => {
      unauthorizedClient.once('close', () => resolve());
      unauthorizedClient.once('error', () => resolve());
    });

    const snap = await waitFor(() => {
      const s = manager.getSession(session.id);
      return s && s.rejectedConnections >= 1 ? s : false;
    });

    expect(snap.status).toBe('listening');
    expect(snap.rejectedConnections).toBe(1);
    expect(snap.entries.some((e) => e.direction === 'error' && e.text.includes('unauthorized host'))).toBe(true);

    manager.killSession(session.id, 'kill-switch');
  });

  it('auto-terminates session when timeout expires', async () => {
    const session = await manager.startSession({
      mode: 'listener',
      targetMode: 'lab',
      targetUrl: '127.0.0.1',
      authorizationConfirmed: true,
      port: 0,
      timeoutSeconds: 5,
    });

    const ended = await waitFor(
      () => {
        const snap = manager.getSession(session.id);
        return snap?.status === 'ended' ? snap : false;
      },
      7000,
    );

    expect(ended.terminationReason).toBe('timeout');
    expect(ended.entries.some((e) => e.text.includes('Session timeout reached'))).toBe(true);
  }, 10_000);
});
