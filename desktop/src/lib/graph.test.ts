import test from 'node:test';
import assert from 'node:assert/strict';
import {
  applyPathfinderEvent,
  buildGraphFromEvents,
  computeGraphLayout,
  createEmptyGraphState,
  reportToEvents,
  routeNodeId,
} from './graph';
import { createDemoGraphEvents } from './demo-graph';
import { createDemoHistory } from './demo-data';

test('demo graph builds all six node types and four edge types cleanly', () => {
  const events = createDemoGraphEvents();
  const state = buildGraphFromEvents(events, 'http://127.0.0.1:8080');
  const layout = computeGraphLayout(state, {
    category: 'all',
    status: 'all',
    search: '',
    clusteringEnabled: false,
    expandedRouteIds: new Set(),
  });

  const kinds = new Set(layout.nodes.map((n) => n.kind));
  assert.ok(kinds.has('root'));
  assert.ok(kinds.has('route'));
  assert.ok(kinds.has('case'));
  assert.ok(kinds.has('finding'));
  assert.ok(kinds.has('followup'));
  assert.ok(kinds.has('brain'));

  const edgeKinds = new Set(layout.edges.map((e) => e.kind));
  assert.ok(edgeKinds.has('discovered-from'));
  assert.ok(edgeKinds.has('tested-on'));
  assert.ok(edgeKinds.has('follow-up-of'));
  assert.ok(edgeKinds.has('proposed-by-brain'));
});

test('clustering collapses dense route cases and expands on click', () => {
  const state = buildGraphFromEvents(createDemoGraphEvents());
  const clustered = computeGraphLayout(state, {
    category: 'all',
    status: 'all',
    search: '',
    clusteringEnabled: true,
    expandedRouteIds: new Set(),
    clusterThreshold: 4,
  });
  assert.ok(clustered.clusteredRouteCount >= 1);
  assert.ok(clustered.nodes.some((n) => n.kind === 'cluster'));

  const expandedIds = new Set([routeNodeId('/api/items'), routeNodeId('/search')]);
  const expanded = computeGraphLayout(state, {
    category: 'all',
    status: 'all',
    search: '',
    clusteringEnabled: true,
    expandedRouteIds: expandedIds,
    clusterThreshold: 4,
  });
  assert.ok(expanded.renderedNodes > clustered.renderedNodes);
});

test('in-flight case pulses and settles to dead-end on 404 or budget exhaustion', () => {
  let state = createEmptyGraphState('http://127.0.0.1:8080');
  state = applyPathfinderEvent(state, {
    type: 'case:start',
    ts: '2027-01-01T00:00:00Z',
    id: 'c1',
    baseCaseId: 'c1',
    name: 'Probe missing route',
    category: 'sensitive-file-probes',
    variationId: 'baseline',
    variationLabel: 'Baseline',
    expectedVerdict: 'blocked',
    route: '/missing',
    request: { method: 'GET', rawPath: '/missing' },
  });
  assert.equal(state.inFlightCount, 1);

  state = applyPathfinderEvent(state, {
    type: 'case:result',
    ts: '2027-01-01T00:00:01Z',
    completed: 1,
    total: 1,
    id: 'c1',
    baseCaseId: 'c1',
    name: 'Probe missing route',
    category: 'sensitive-file-probes',
    variationId: 'baseline',
    variationLabel: 'Baseline',
    expectedVerdict: 'blocked',
    actualOutcome: 'allowed',
    passed: true,
    failureKind: null,
    reason: 'HTTP 404',
    statusCode: 404,
    latencyMs: 5,
    route: '/missing',
    request: { method: 'GET', rawPath: '/missing' },
  });
  assert.equal(state.inFlightCount, 0);
  assert.equal(state.nodes.get('case:c1')?.data.status, 'dead-end');
});

test('reportToEvents converts saved report into replayable stream', () => {
  const report = createDemoHistory()[0]!.report;
  const events = reportToEvents(report);
  assert.equal(events[0]?.type, 'run:start');
  assert.equal(events[events.length - 1]?.type, 'run:complete');
  assert.ok(events.some((e) => e.type === 'finding'));
  assert.ok(events.some((e) => e.type === 'followup:result'));
});

test('filter and search dim non-matching nodes accurately', () => {
  const state = buildGraphFromEvents(createDemoGraphEvents());
  const filtered = computeGraphLayout(state, {
    category: 'sqli',
    status: 'all',
    search: 'UNION',
    clusteringEnabled: false,
    expandedRouteIds: new Set(),
  });
  assert.ok(filtered.matchingCount >= 1);
  assert.ok(filtered.nodes.some((n) => n.data.highlighted));
  assert.ok(filtered.nodes.some((n) => n.data.dimmed));
});

test('reportToEvents emits lab:audit node attached to scoped host node', () => {
  const base = createDemoHistory()[0]!.report;
  const report = {
    ...base,
    labSessions: [
      {
        id: 'lab-audit-1',
        mode: 'connect' as const,
        status: 'ended' as const,
        scopedHost: '127.0.0.1',
        target: 'http://127.0.0.1:9000',
        port: 9000,
        timeoutSeconds: 60,
        startedAt: '2027-01-01T12:00:00.000Z',
        endedAt: '2027-01-01T12:00:05.000Z',
        durationMs: 5000,
        bytesSent: 120,
        bytesReceived: 240,
        commandsSent: 6,
        rejectedConnections: 0,
        entries: [],
        hostAudit: {
          id: 'audit-1',
          sessionId: 'lab-audit-1',
          scopedHost: '127.0.0.1',
          status: 'completed' as const,
          startedAt: '2027-01-01T12:00:01.000Z',
          completedAt: '2027-01-01T12:00:03.000Z',
          durationMs: 2000,
          items: [
            {
              id: 'user' as const,
              label: 'Current User',
              command: 'whoami',
              status: 'ok' as const,
              rawOutput: 'labuser',
              summary: 'labuser',
              durationMs: 12,
              collectedAt: '2027-01-01T12:00:01.100Z',
            },
          ],
          summary: {
            user: 'labuser',
            hostname: 'box-1',
            os: 'Ubuntu 22.04',
            interfaceCount: 2,
            listeningPortCount: 3,
            scheduledTaskCount: 1,
            completedChecks: 6,
            totalChecks: 6,
          },
        },
      },
    ],
  };

  const events = reportToEvents(report);
  assert.ok(events.some((e) => e.type === 'lab:audit'));

  const state = buildGraphFromEvents(events, report.target);
  const layout = computeGraphLayout(state, {
    category: 'all',
    status: 'all',
    search: 'labuser',
    clusteringEnabled: false,
    expandedRouteIds: new Set(),
  });

  const auditNode = layout.nodes.find((n) => n.kind === 'audit');
  assert.ok(auditNode);
  assert.equal(auditNode.data.label, 'Host-Audit (6/6)');
  assert.equal(auditNode.data.highlighted, true);
  assert.ok(layout.edges.some((e) => e.source === 'host:127.0.0.1' && e.target === 'audit:audit-1'));
});

test('reportToEvents emits lab:chain-step nodes with proposed-by-brain edges and status colors', () => {
  const base = createDemoHistory()[0]!.report;
  const report = {
    ...base,
    labSessions: [
      {
        id: 'lab-chain-1',
        mode: 'connect' as const,
        status: 'connected' as const,
        scopedHost: '10.10.10.5',
        target: 'http://10.10.10.5:8080',
        port: 9001,
        timeoutSeconds: 60,
        startedAt: '2027-01-01T12:00:00.000Z',
        durationMs: 1000,
        bytesSent: 0,
        bytesReceived: 0,
        commandsSent: 0,
        rejectedConnections: 0,
        entries: [],
      },
    ],
    chainPlans: [
      {
        id: 'plan-1',
        sessionId: 'lab-chain-1',
        objective: 'read user flag',
        createdAt: '2027-01-01T12:00:00.000Z',
        budget: 10,
        executedCount: 1,
        steps: [
          {
            id: 's-proposed',
            title: 'Proposed Step',
            command: 'id',
            rationale: 'r1',
            expectedSignal: 'uid=',
            risk: 'read-only' as const,
            status: 'proposed' as const,
            proposedAt: '2027-01-01T12:00:01.000Z',
          },
          {
            id: 's-approved',
            title: 'Approved Step',
            command: 'hostname',
            rationale: 'r2',
            expectedSignal: 'host',
            risk: 'read-only' as const,
            status: 'approved' as const,
            proposedAt: '2027-01-01T12:00:01.000Z',
          },
          {
            id: 's-executed',
            title: 'Executed Step',
            command: 'whoami',
            rationale: 'r3',
            expectedSignal: 'user',
            risk: 'read-only' as const,
            status: 'executed' as const,
            proposedAt: '2027-01-01T12:00:01.000Z',
            output: 'ctfuser',
          },
          {
            id: 's-failed',
            title: 'Failed Step',
            command: 'ls /root',
            rationale: 'r4',
            expectedSignal: 'listing',
            risk: 'read-only' as const,
            status: 'failed' as const,
            proposedAt: '2027-01-01T12:00:01.000Z',
            error: 'permission denied',
          },
          {
            id: 's-rejected',
            title: 'Rejected Step',
            command: 'touch /tmp/x',
            rationale: 'r5',
            expectedSignal: 'created',
            risk: 'state-changing' as const,
            status: 'rejected' as const,
            proposedAt: '2027-01-01T12:00:01.000Z',
            error: 'denied by operator',
          },
          {
            id: 's-skipped',
            title: 'Skipped Step',
            command: 'uname -a',
            rationale: 'r6',
            expectedSignal: 'kernel',
            risk: 'read-only' as const,
            status: 'skipped' as const,
            proposedAt: '2027-01-01T12:00:01.000Z',
            error: 'budget reached',
          },
        ],
      },
    ],
  };

  const events = reportToEvents(report);
  const chainEvents = events.filter((e) => e.type === 'lab:chain-step');
  assert.equal(chainEvents.length, 6);

  const state = buildGraphFromEvents(events, report.target);
  const layout = computeGraphLayout(state, {
    category: 'all',
    status: 'all',
    search: 'ctfuser',
    clusteringEnabled: false,
    expandedRouteIds: new Set(),
  });

  const statusByStep: Record<string, string | undefined> = {};
  for (const id of ['s-proposed', 's-approved', 's-executed', 's-failed', 's-rejected', 's-skipped']) {
    const node = layout.nodes.find((n) => n.id === `chain:plan-1:${id}`);
    assert.ok(node, `missing node for ${id}`);
    assert.equal(node.kind, 'brain');
    statusByStep[id] = node.data.status;
    assert.ok(
      layout.edges.some(
        (e) =>
          e.source === 'host:10.10.10.5' &&
          e.target === `chain:plan-1:${id}` &&
          e.kind === 'proposed-by-brain',
      ),
    );
  }
  assert.equal(statusByStep['s-proposed'], 'in-flight');
  assert.equal(statusByStep['s-approved'], 'active');
  assert.equal(statusByStep['s-executed'], 'blocked');
  assert.equal(statusByStep['s-failed'], 'miss');
  assert.equal(statusByStep['s-rejected'], 'dead-end');
  assert.equal(statusByStep['s-skipped'], 'false-positive');

  const execNode = layout.nodes.find((n) => n.id === 'chain:plan-1:s-executed');
  assert.equal(execNode?.data.highlighted, true);
  assert.equal(execNode?.data.command, 'whoami');
  assert.equal(execNode?.data.stepOutput, 'ctfuser');
});
