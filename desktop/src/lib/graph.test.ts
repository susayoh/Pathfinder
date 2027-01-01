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
