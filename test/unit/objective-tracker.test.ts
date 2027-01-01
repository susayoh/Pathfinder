import net from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildObjectiveCheckRecord,
  formatObjectiveCheckMarkdown,
  LabSessionManager,
  normalizeObjectiveFileList,
  OBJECTIVE_COMMON_LAB_DIRS,
  OBJECTIVE_CONTENT_END,
  OBJECTIVE_CONTENT_START,
  OBJECTIVE_MAX_FILES,
  OBJECTIVE_PATH_MARKER,
  OBJECTIVE_STATUS_MARKER,
  parseObjectiveCheckOutput,
  validateObjectiveFileName,
  wrapObjectiveCheckCommand,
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
    } as PathfinderReport['summary'],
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

describe('objective tracker filename validation', () => {
  it('accepts standard lab objective basenames and deduplicates lists', () => {
    expect(validateObjectiveFileName('flag.txt')).toEqual({ valid: true, fileName: 'flag.txt' });
    expect(validateObjectiveFileName('user.txt')).toEqual({ valid: true, fileName: 'user.txt' });
    expect(validateObjectiveFileName('proof_01.txt')).toEqual({ valid: true, fileName: 'proof_01.txt' });

    const normalized = normalizeObjectiveFileList([' flag.txt ', 'user.txt', 'flag.txt', '']);
    expect(normalized).toEqual({ valid: true, files: ['flag.txt', 'user.txt'] });
  });

  it('rejects paths, traversal, shell metacharacters, wildcards, and sensitive files', () => {
    expect(validateObjectiveFileName('../flag.txt').valid).toBe(false);
    expect(validateObjectiveFileName('/etc/passwd').valid).toBe(false);
    expect(validateObjectiveFileName('sub/flag.txt').valid).toBe(false);
    expect(validateObjectiveFileName('sub\\flag.txt').valid).toBe(false);
    expect(validateObjectiveFileName('flag.txt;id').valid).toBe(false);
    expect(validateObjectiveFileName('$(whoami)').valid).toBe(false);
    expect(validateObjectiveFileName('flag*.txt').valid).toBe(false);
    expect(validateObjectiveFileName('-flag.txt').valid).toBe(false);
    expect(validateObjectiveFileName('shadow').valid).toBe(false);
    expect(validateObjectiveFileName('passwd').valid).toBe(false);
    expect(validateObjectiveFileName('id_rsa').valid).toBe(false);
    expect(validateObjectiveFileName('.env').valid).toBe(false);
    expect(validateObjectiveFileName('server.key').valid).toBe(false);
    expect(validateObjectiveFileName('credentials.json').valid).toBe(false);

    const tooMany = Array.from({ length: OBJECTIVE_MAX_FILES + 1 }, (_, i) => `flag${i}.txt`);
    expect(normalizeObjectiveFileList(tooMany).valid).toBe(false);
    expect(normalizeObjectiveFileList([]).valid).toBe(false);
  });
});

describe('objective tracker command wrapping and parsing', () => {
  it('wraps a read-only non-recursive check across common lab directories only', () => {
    const { wrapped, startMarker, endMarker } = wrapObjectiveCheckCommand('flag.txt', 'ab12cd34');
    expect(wrapped).toContain(startMarker);
    expect(wrapped).toContain(endMarker);
    expect(wrapped.toLowerCase()).not.toContain('sudo');
    expect(wrapped.toLowerCase()).not.toContain('find /');
    for (const dir of OBJECTIVE_COMMON_LAB_DIRS) {
      expect(wrapped).toContain(dir === '$HOME' ? '"$HOME"' : dir);
    }
  });

  it('parses found, unreadable, not-found, timeout, and aborted results with redacted report items', () => {
    const secret = 'LAB{demo-objective-value-1234}';
    const foundRaw = [
      `${OBJECTIVE_STATUS_MARKER}found`,
      `${OBJECTIVE_PATH_MARKER}/opt/flag.txt`,
      OBJECTIVE_CONTENT_START,
      secret,
      '',
      OBJECTIVE_CONTENT_END,
    ].join('\n');
    const found = parseObjectiveCheckOutput('flag.txt', foundRaw, { durationMs: 18 });
    expect(found.item.status).toBe('found');
    expect(found.item.foundPath).toBe('/opt/flag.txt');
    expect(found.item.byteSize).toBe(Buffer.byteLength(secret, 'utf8'));
    expect(found.item.contentRedacted).toBe(true);
    expect(JSON.stringify(found.item)).not.toContain(secret);
    expect(found.content).toBe(secret);

    const unreadable = parseObjectiveCheckOutput(
      'user.txt',
      `${OBJECTIVE_STATUS_MARKER}unreadable\n${OBJECTIVE_PATH_MARKER}/srv/user.txt`,
    );
    expect(unreadable.item.status).toBe('unreadable');
    expect(unreadable.item.foundPath).toBe('/srv/user.txt');
    expect(unreadable.content).toBeUndefined();

    const missing = parseObjectiveCheckOutput(
      'missing.txt',
      `${OBJECTIVE_STATUS_MARKER}not-found`,
    );
    expect(missing.item.status).toBe('not-found');
    expect(missing.content).toBeUndefined();

    expect(parseObjectiveCheckOutput('a.txt', '', { status: 'timeout' }).item.status).toBe('timeout');
    expect(parseObjectiveCheckOutput('a.txt', '', { status: 'aborted' }).item.status).toBe('aborted');
  });

  it('renders redacted Objective Tracker section in Markdown report', () => {
    const secret = 'LAB{never-write-to-markdown}';
    const parsed = parseObjectiveCheckOutput(
      'flag.txt',
      `${OBJECTIVE_STATUS_MARKER}found\n${OBJECTIVE_PATH_MARKER}/tmp/flag.txt\n${OBJECTIVE_CONTENT_START}\n${secret}\n${OBJECTIVE_CONTENT_END}`,
    );
    const record = buildObjectiveCheckRecord({
      id: 'obj-1234',
      sessionId: 'lab-1234',
      scopedHost: '127.0.0.1',
      startedAt: '2027-01-01T12:00:00.000Z',
      completedAt: '2027-01-01T12:00:01.000Z',
      durationMs: 1000,
      status: 'completed',
      items: [parsed.item],
    });

    const section = formatObjectiveCheckMarkdown(record).join('\n');
    expect(section).toContain('#### Objective Tracker');
    expect(section).toContain('flag.txt');
    expect(section).toContain('/tmp/flag.txt');
    expect(section).toContain('redacted from reports');
    expect(section).not.toContain(secret);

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
        bytesSent: 50,
        bytesReceived: 100,
        commandsSent: 1,
        rejectedConnections: 0,
        objectiveChecks: record,
        entries: [],
      },
    ];
    const md = renderMarkdownReport(report);
    expect(md).toContain('#### Objective Tracker');
    expect(md).not.toContain(secret);
  });
});

describe('LabSessionManager.runObjectiveCheck end-to-end', () => {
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

  it('checks objectives over a mock loopback shell, keeps contents user-only, and redacts transcript/report', async () => {
    const secretFlag = 'LAB{mock-flag-only-for-user}';

    const server = net.createServer((socket) => {
      let buf = '';
      socket.on('data', (chunk) => {
        buf += chunk.toString('utf8');
        let idx = buf.indexOf('\n');
        while (idx !== -1) {
          const line = buf.slice(0, idx).replace(/\r$/, '');
          buf = buf.slice(idx + 1);

          const startMatch = /^echo (__PF_OBJ_START_[^;]+__);/.exec(line);
          const endMatch = /echo (__PF_OBJ_END_[^\s;]+__)$/.exec(line);
          const fileMatch = /p="\$d\/([^"]+)"/.exec(line);

          if (startMatch && endMatch && fileMatch) {
            const startMarker = startMatch[1]!;
            const endMarker = endMatch[1]!;
            const fileName = fileMatch[1]!;

            let body = `${OBJECTIVE_STATUS_MARKER}not-found\n`;
            if (fileName === 'flag.txt') {
              body = [
                `${OBJECTIVE_STATUS_MARKER}found`,
                `${OBJECTIVE_PATH_MARKER}/opt/flag.txt`,
                OBJECTIVE_CONTENT_START,
                secretFlag,
                '',
                OBJECTIVE_CONTENT_END,
                '',
              ].join('\n');
            } else if (fileName === 'user.txt') {
              body = `${OBJECTIVE_STATUS_MARKER}unreadable\n${OBJECTIVE_PATH_MARKER}/srv/user.txt\n`;
            }

            // Echo command first and split content across chunks.
            socket.write(`$ ${line}\n${startMarker}\n`);
            setTimeout(() => {
              socket.write(`${body}${endMarker}\n`);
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

    const session = await manager.startSession({
      mode: 'connect',
      targetMode: 'lab',
      targetUrl: `http://127.0.0.1:${port}`,
      authorizationConfirmed: true,
      port,
      timeoutSeconds: 30,
    });

    await expect(
      manager.runObjectiveCheck(session.id, ['../etc/passwd']),
    ).rejects.toThrow(/path separators|blocked/i);

    await expect(
      manager.runObjectiveCheck(session.id, ['id_rsa']),
    ).rejects.toThrow(/blocked/i);

    const { session: updated, contents } = await manager.runObjectiveCheck(
      session.id,
      ['flag.txt', 'user.txt', 'missing.txt'],
      { perCheckTimeoutMs: 2000 },
    );

    expect(updated.objectiveChecks?.status).toBe('completed');
    expect(updated.objectiveChecks?.summary).toEqual({
      total: 3,
      found: 1,
      notFound: 1,
      unreadable: 1,
      timeout: 0,
      aborted: 0,
    });

    // Contents returned strictly in the separate user-facing map.
    expect(contents).toEqual({ 'flag.txt': secretFlag });

    // Contents must NOT appear in persisted session record or transcript entries.
    expect(JSON.stringify(updated.objectiveChecks)).not.toContain(secretFlag);
    expect(JSON.stringify(updated.entries)).not.toContain(secretFlag);

    // Every command was still logged as tx and outcome logged as redacted rx.
    const txEntries = updated.entries.filter((e) => e.direction === 'tx');
    const rxEntries = updated.entries.filter((e) => e.direction === 'rx');
    expect(txEntries).toHaveLength(3);
    expect(rxEntries.some((e) => e.text.includes('[objective:flag.txt] found'))).toBe(true);
    expect(rxEntries.some((e) => e.text.includes('redacted'))).toBe(true);
  });
});
