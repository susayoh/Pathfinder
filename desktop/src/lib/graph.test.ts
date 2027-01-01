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
