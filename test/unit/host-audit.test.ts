import net from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildHostAuditRecord,
  extractMarkerOutput,
  formatHostAuditMarkdown,
  HOST_AUDIT_CHECK_IDS,
  HOST_AUDIT_CHECKLIST,
  LabSessionManager,
  parseHostAuditItem,
  wrapAuditCommand,
} from '../../src/lab/index.js';
import { renderMarkdownReport } from '../../src/report/markdown.js';
import type { PathfinderReport } from '../../src/report/types.js';

function createEmptyReport(target: string): PathfinderReport {
  return {
    schemaVersion: '1.2.0',
    schemaVersionNote: 'test',
    tool: 'pathfinder',
    generatedAt: '2027-01-01T12:01:00.000Z',
    target,
    authorizedBy: 'scope+allowlist',
    dryRun: false,
    durationMs: 100,
    summary: {
      totalCases: 0,
      totalAttacks: 0,
      attacksBlocked: 0,
      attacksMissed: 0,
      blockRate: null,
      totalClean: 0,
      cleanAllowed: 0,
      falsePositives: 0,
      falsePositiveRate: null,
      rateLimited: 0,
      errors: 0,
      unexpectedStatus: 0,
      latencyMs: { p50: 0, p95: 0, max: 0 },
      severityCounts: { critical: 0, high: 0, medium: 0, low: 0 },
    },
    byCategory: [],
    byVariation: [],
    misses: [],
    falsePositives: [],
    rateLimited: [],
    errors: [],
    unexpectedStatuses: [],
    results: [],
  };
}

describe('host-audit checklist definition', () => {
  it('contains strictly the 6 approved read-only system info commands', () => {
    expect(HOST_AUDIT_CHECKLIST.map((c) => c.id)).toEqual([...HOST_AUDIT_CHECK_IDS]);
    expect(HOST_AUDIT_CHECKLIST).toHaveLength(6);

    const combined = HOST_AUDIT_CHECKLIST.map((c) => c.command).join('\n').toLowerCase();
    expect(combined).not.toContain('sudo');
    expect(combined).not.toContain('-perm');
    expect(combined).not.toContain('suid');
    expect(combined).not.toContain('flag.txt');
    expect(combined).not.toContain('user.txt');
    expect(combined).not.toContain('/etc/shadow');
  });
});

describe('host-audit marker wrapping and extraction', () => {
  it('ignores echoed command lines and extracts standalone marker output across CRLF', () => {
    const { wrapped, startMarker, endMarker } = wrapAuditCommand('user', 'whoami', 'abc-123!');
    expect(wrapped).toContain('whoami');

    const stream = [
      `$ ${wrapped}\r\n`,
      `${startMarker}\r\n`,
      'labuser\r\n',
      `${endMarker}\r\n`,
      '$ ',
    ].join('');

    const extracted = extractMarkerOutput(stream, startMarker, endMarker);
    expect(extracted).toEqual({ complete: true, output: 'labuser' });
  });

  it('returns incomplete when end marker has not arrived yet', () => {
    const { startMarker, endMarker } = wrapAuditCommand('hostname', 'hostname', 'xyz');
    const partial = `${startMarker}\nweb-lab-01\n`;
    expect(extractMarkerOutput(partial, startMarker, endMarker)).toEqual({
      complete: false,
      output: 'web-lab-01',
    });
  });

  it('returns empty incomplete when start marker is absent', () => {
    const { startMarker, endMarker } = wrapAuditCommand('os', 'uname -sr', 'nop');
    expect(extractMarkerOutput('some banner line\n', startMarker, endMarker)).toEqual({
      complete: false,
      output: '',
    });
  });
});

describe('host-audit parsing and markdown rendering', () => {
  const byId = (id: (typeof HOST_AUDIT_CHECK_IDS)[number]) =>
    HOST_AUDIT_CHECKLIST.find((c) => c.id === id)!;

  it('parses all 6 checks from typical Linux output', () => {
    const userItem = parseHostAuditItem(byId('user'), 'www-data\n');
    expect(userItem.status).toBe('ok');
    expect(userItem.parsed?.user).toBe('www-data');

    const hostItem = parseHostAuditItem(byId('hostname'), 'target-box-01\n');
    expect(hostItem.status).toBe('ok');
    expect(hostItem.parsed?.hostname).toBe('target-box-01');

    const osItem = parseHostAuditItem(
      byId('os'),
      'NAME="Ubuntu"\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04.4 LTS"\n',
    );
    expect(osItem.status).toBe('ok');
    expect(osItem.parsed?.osPrettyName).toBe('Ubuntu 22.04.4 LTS');

    const ifaceItem = parseHostAuditItem(
      byId('interfaces'),
      'lo               UNKNOWN        127.0.0.1/8 ::1/128\neth0             UP             10.10.10.5/24 fe80::1/64\n',
    );
    expect(ifaceItem.status).toBe('ok');
    expect(ifaceItem.parsed?.interfaces).toHaveLength(2);
    expect(ifaceItem.parsed?.interfaces?.[1]).toEqual({
      name: 'eth0',
      state: 'UP',
      addresses: ['10.10.10.5/24', 'fe80::1/64'],
    });

    const portItem = parseHostAuditItem(
      byId('ports'),
      [
        'Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process',
        'tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*',
        'tcp   LISTEN 0      511    127.0.0.1:8080     0.0.0.0:*',
      ].join('\n'),
    );
    expect(portItem.status).toBe('ok');
    expect(portItem.parsed?.ports).toHaveLength(2);
    expect(portItem.parsed?.ports?.[0]?.port).toBe(22);
    expect(portItem.parsed?.ports?.[1]?.port).toBe(8080);

    const taskItem = parseHostAuditItem(
      byId('scheduled_tasks'),
      '# comment\n0 * * * * /usr/local/bin/rotate-logs\nbackup-job\n',
    );
    expect(taskItem.status).toBe('ok');
    expect(taskItem.parsed?.tasks).toEqual([
      '0 * * * * /usr/local/bin/rotate-logs',
      'backup-job',
    ]);
  });

  it('supports uname, ifconfig, netstat fallbacks, and empty/timeout/aborted states', () => {
    const osFallback = parseHostAuditItem(byId('os'), 'Linux 6.1.0-18-amd64');
    expect(osFallback.status).toBe('ok');
    expect(osFallback.parsed?.osPrettyName).toBe('Linux 6.1.0-18-amd64');

    const ifconfigFallback = parseHostAuditItem(
      byId('interfaces'),
      'eth0: flags=4163<UP,BROADCAST,RUNNING>  mtu 1500\n        inet 10.10.14.2  netmask 255.255.255.0\n',
    );
    expect(ifconfigFallback.status).toBe('ok');
    expect(ifconfigFallback.parsed?.interfaces?.[0]).toEqual({
      name: 'eth0',
      state: 'UP',
      addresses: ['10.10.14.2'],
    });

    const netstatFallback = parseHostAuditItem(
      byId('ports'),
      'Active Internet connections (only servers)\ntcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN\n',
    );
    expect(netstatFallback.status).toBe('ok');
    expect(netstatFallback.parsed?.ports?.[0]?.port).toBe(80);

    const noCrontab = parseHostAuditItem(byId('scheduled_tasks'), 'no crontab for labuser');
    expect(noCrontab.status).toBe('empty');
    expect(noCrontab.parsed?.tasks).toEqual([]);

    const timedOut = parseHostAuditItem(byId('ports'), '', { status: 'timeout', durationMs: 500 });
    expect(timedOut.status).toBe('timeout');

    const aborted = parseHostAuditItem(byId('user'), '', { status: 'aborted' });
    expect(aborted.status).toBe('aborted');
  });

  it('builds summary record and renders Host-Audit Checklist inside Markdown report', () => {
    const items = [
      parseHostAuditItem(byId('user'), 'labuser'),
      parseHostAuditItem(byId('hostname'), 'lab-web'),
      parseHostAuditItem(byId('os'), 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"'),
      parseHostAuditItem(byId('interfaces'), 'eth0 UP 127.0.0.1/8'),
      parseHostAuditItem(byId('ports'), 'tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*'),
      parseHostAuditItem(byId('scheduled_tasks'), 'no crontab for labuser'),
    ];
    const audit = buildHostAuditRecord({
      id: 'audit-1234',
      sessionId: 'lab-1234',
      scopedHost: '127.0.0.1',
      startedAt: '2027-01-01T12:00:00.000Z',
      completedAt: '2027-01-01T12:00:01.000Z',
      durationMs: 1000,
      status: 'completed',
      items,
    });

    expect(audit.summary).toEqual({
      user: 'labuser',
      hostname: 'lab-web',
      os: 'Debian GNU/Linux 12 (bookworm)',
      interfaceCount: 1,
      listeningPortCount: 1,
      scheduledTaskCount: 0,
      completedChecks: 6,
      totalChecks: 6,
    });

    const mdLines = formatHostAuditMarkdown(audit).join('\n');
    expect(mdLines).toContain('#### Host-Audit Checklist');
    expect(mdLines).toContain('Current User');
    expect(mdLines).toContain('labuser');

    const report = createEmptyReport('http://127.0.0.1:8080');
    report.labSessions = [
      {
        id: 'lab-1234',
        mode: 'connect',
        status: 'ended',
        scopedHost: '127.0.0.1',
        target: 'http://127.0.0.1:8080',
        port: 8080,
        timeoutSeconds: 60,
        startedAt: '2027-01-01T12:00:00.000Z',
        endedAt: '2027-01-01T12:00:02.000Z',
        durationMs: 2000,
        bytesSent: 100,
        bytesReceived: 200,
        commandsSent: 6,
        rejectedConnections: 0,
        entries: [],
        hostAudit: audit,
      },
    ];
    const rendered = renderMarkdownReport(report);
    expect(rendered).toContain('## Lab Sessions');
    expect(rendered).toContain('Host-Audit Checklist');
    expect(rendered).toContain('Debian GNU/Linux 12 (bookworm)');
  });
});

describe('LabSessionManager.runHostAudit end-to-end', () => {
  const servers: net.Server[] = [];
  const managers: LabSessionManager[] = [];

  afterEach(async () => {
    for (const m of managers.splice(0)) {
      await m.shutdownAll();
    }
    await Promise.all(
      servers.splice(0).map(
        (s) =>
          new Promise<void>((resolve) => {
            s.close(() => resolve());
          }),
      ),
    );
  });

  it('runs all 6 read-only checks over a loopback mock shell, logs every command, and refuses non-lab sessions', async () => {
    const mockResponses: Record<string, string> = {
      user: 'alice',
      hostname: 'sandbox-01',
      os: 'NAME="Alpine Linux"\nPRETTY_NAME="Alpine Linux v3.20"',
      interfaces: 'lo UNKNOWN 127.0.0.1/8\neth0 UP 127.0.0.2/24',
      ports: 'Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\ntcp LISTEN 0 128 127.0.0.1:3000 0.0.0.0:*',
      scheduled_tasks: 'nightly-report',
    };

    const server = net.createServer((socket) => {
      let buf = '';
      socket.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        let idx = buf.indexOf('\n');
        while (idx !== -1) {
          const line = buf.slice(0, idx).replace(/\r$/, '');
          buf = buf.slice(idx + 1);

          const match = /^echo (__PF_AUDIT_START_([a-z_]+)_[a-zA-Z0-9]+__); .+; echo (__PF_AUDIT_END_[a-z_]+_[a-zA-Z0-9]+__)$/.exec(
            line,
          );
          if (match) {
            const [, startMarker, checkId, endMarker] = match;
            const body = mockResponses[checkId!] ?? '';
            // Echo command line first to ensure marker extraction ignores it,
            // then split response across chunks.
            socket.write(`$ ${line}\n${startMarker}\n`);
            setTimeout(() => {
              socket.write(`${body}\n${endMarker}\n`);
            }, 5);
          }
          idx = buf.indexOf('\n');
        }
      });
    });
    servers.push(server);

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const port = (server.address() as net.AddressInfo).port;

    const manager = new LabSessionManager();
    managers.push(manager);

    await expect(
      manager.startSession({
        mode: 'connect',
        targetMode: 'local',
        targetUrl: `http://127.0.0.1:${port}`,
        authorizationConfirmed: true,
        port,
      }),
    ).rejects.toThrow(/lab/i);

    const session = await manager.startSession({
      mode: 'connect',
      targetMode: 'lab',
      targetUrl: `http://127.0.0.1:${port}`,
      authorizationConfirmed: true,
      port,
      timeoutSeconds: 30,
    });

    const updated = await manager.runHostAudit(session.id, { perCheckTimeoutMs: 2000 });
    expect(updated.hostAudit).toBeDefined();
    expect(updated.hostAudit?.status).toBe('completed');
    expect(updated.hostAudit?.summary).toEqual({
      user: 'alice',
      hostname: 'sandbox-01',
      os: 'Alpine Linux v3.20',
      interfaceCount: 2,
      listeningPortCount: 1,
      scheduledTaskCount: 1,
      completedChecks: 6,
      totalChecks: 6,
    });
    expect(updated.hostAudit?.items).toHaveLength(6);

    const txEntries = updated.entries.filter((e) => e.direction === 'tx');
    const rxEntries = updated.entries.filter((e) => e.direction === 'rx');
    expect(txEntries).toHaveLength(6);
    expect(rxEntries.length).toBeGreaterThanOrEqual(6);
    expect(txEntries.every((e) => e.text.includes('__PF_AUDIT_START_'))).toBe(true);
  });
});
