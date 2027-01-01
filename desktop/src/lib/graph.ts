import type {
  GraphEventRequest,
  PathfinderEvent,
  PathfinderReport,
  SeverityLevel,
  TestCategory,
} from '../../electron/types';

export type GraphNodeKind =
  | 'root'
  | 'host'
  | 'port'
  | 'service'
  | 'audit'
  | 'route'
  | 'case'
  | 'cluster'
  | 'finding'
  | 'followup'
  | 'brain';

export type GraphEdgeKind =
  | 'discovered-from'
  | 'tested-on'
  | 'follow-up-of'
  | 'proposed-by-brain';

export type GraphNodeStatus =
  | 'in-flight'
  | 'blocked'
  | 'miss'
  | 'false-positive'
  | 'dead-end'
  | 'active';

export interface GraphNodeData extends Record<string, unknown> {
  id: string;
  kind: GraphNodeKind;
  label: string;
  subtitle?: string;
  status: GraphNodeStatus;
  category?: TestCategory;
  route?: string;
  method?: string;
  statusCode?: number;
  latencyMs?: number;
  severity?: SeverityLevel;
  severityScore?: number;
  severityReasons?: string[];
  rationale?: string;
  responseExcerpt?: string;
  request?: GraphEventRequest;
  deadEndReason?: string;
  variationLabel?: string;
  variationChain?: string;
  confirmed?: boolean;
  dimmed?: boolean;
  highlighted?: boolean;
  /** Cluster metadata when multiple cases under a route are collapsed. */
  clusterCount?: number;
  clusterBlocked?: number;
  clusterAllowed?: number;
  clusterMissed?: number;
  clusterFp?: number;
  clusterDeadEnd?: number;
  clusterInFlight?: number;
  expanded?: boolean;
  parentRouteId?: string;
  parentClusterId?: string;
  auditItems?: Array<{
    id: string;
    label: string;
    command: string;
    status: string;
    summary: string;
  }>;
  command?: string;
  expectedSignal?: string;
  chainRisk?: 'read-only' | 'state-changing';
  chainStatus?: 'proposed' | 'approved' | 'rejected' | 'executed' | 'failed' | 'skipped';
  stepOutput?: string;
}

export interface GraphNodeSpec {
  id: string;
  kind: GraphNodeKind;
  parentId?: string;
  edgeKind?: GraphEdgeKind;
  edgeLabel?: string;
  data: GraphNodeData;
}

export interface GraphEdgeSpec {
  id: string;
  source: string;
  target: string;
  kind: GraphEdgeKind;
  label?: string;
  animated?: boolean;
}

export interface ExplorationGraphState {
  target: string;
  nodes: Map<string, GraphNodeSpec>;
  edges: Map<string, GraphEdgeSpec>;
  eventCount: number;
  completedCases: number;
  totalPlanned: number;
  inFlightCount: number;
}

export type GraphFilterPreset = 'all' | 'findings' | 'dead-ends' | 'brain';

export interface GraphFilterOptions {
  category: string;
  status: string;
  search: string;
  clusteringEnabled: boolean;
  expandedRouteIds: ReadonlySet<string>;
  expandedClusterIds?: ReadonlySet<string>;
  preset?: GraphFilterPreset;
  clusterThreshold?: number;
  maxExpandedCasesPerRoute?: number;
  maxRenderedNodes?: number;
}

export interface LayoutNode {
  id: string;
  x: number;
  y: number;
  kind: GraphNodeKind;
  data: GraphNodeData;
}

export interface ExpandedClusterBreadcrumb {
  id: string;
  label: string;
  route: string;
  category?: TestCategory;
  count: number;
}

export interface LayoutResult {
  nodes: LayoutNode[];
  edges: GraphEdgeSpec[];
  totalCaseNodes: number;
  renderedNodes: number;
  clusteredRouteCount: number;
  cappedCount: number;
  maxRenderedNodes: number;
  expandedClusters: ExpandedClusterBreadcrumb[];
  matchingCount: number;
}

const DEFAULT_CLUSTER_THRESHOLD = 1;
const DEFAULT_MAX_EXPANDED_CASES_PER_ROUTE = 64;
const AUTO_CLUSTER_TOTAL_CASES = 24;
export const DEFAULT_MAX_RENDERED_NODES = 200;

export function rootNodeId(): string {
  return 'root:target';
}

export function hostNodeId(host: string): string {
  return `host:${host}`;
}

export function portNodeId(host: string, port: number): string {
  return `port:${host}:${port}`;
}

export function serviceNodeId(host: string, port: number): string {
  return `svc:${host}:${port}`;
}

export function routeNodeId(routePath: string): string {
  return `route:${routePath || '/'}`;
}

export function clusterNodeId(routePath: string, category?: string): string {
  const base = `cluster:${routePath || '/'}`;
  return category ? `${base}::${category}` : base;
}

export function caseNodeId(id: string): string {
  return `case:${id}`;
}

export function findingNodeId(id: string): string {
  return `finding:${id}`;
}

export function followUpNodeId(id: string): string {
  return `followup:${id}`;
}

export function brainNodeId(id: string): string {
  return `brain:${id}`;
}

export function auditNodeId(id: string): string {
  return `audit:${id}`;
}

export function createEmptyGraphState(target = 'http://127.0.0.1:8080'): ExplorationGraphState {
  const state: ExplorationGraphState = {
    target,
    nodes: new Map(),
    edges: new Map(),
    eventCount: 0,
    completedCases: 0,
    totalPlanned: 0,
    inFlightCount: 0,
  };
  state.nodes.set(rootNodeId(), {
    id: rootNodeId(),
    kind: 'root',
    data: {
      id: rootNodeId(),
      kind: 'root',
      label: target,
      subtitle: 'Target origin',
      status: 'active',
      rationale: 'Root target endpoint for crawler discovery and WAF regression probes.',
    },
  });
  return state;
}

function ensureRoute(
  state: ExplorationGraphState,
  routePath: string,
  method = 'GET',
  source: 'seed' | 'crawl' | 'corpus' = 'corpus',
  parentRoute?: string,
  params?: string[],
  skipped?: boolean,
  skipReason?: string,
): string {
  const rId = routeNodeId(routePath);
  const existing = state.nodes.get(rId);
  if (!existing) {
    const parentId = parentRoute ? routeNodeId(parentRoute) : rootNodeId();
    if (parentRoute && !state.nodes.has(parentId)) {
      ensureRoute(state, parentRoute, 'GET', 'seed');
    }
    state.nodes.set(rId, {
      id: rId,
      kind: 'route',
      parentId,
      edgeKind: 'discovered-from',
      data: {
        id: rId,
        kind: 'route',
        label: routePath,
        subtitle: params && params.length > 0 ? `${method} · params: ${params.join(', ')}` : `${method} · ${source}`,
        status: skipped ? 'dead-end' : 'active',
        route: routePath,
        method,
        deadEndReason: skipped ? (skipReason ?? 'Skipped by crawler guard') : undefined,
        rationale: skipped
          ? `Excluded during discovery: ${skipReason ?? 'safety/skip pattern'}.`
          : `Discovered via ${source}${params && params.length > 0 ? ` with parameters (${params.join(', ')})` : ''}.`,
      },
    });
    const edgeId = `e:disc:${parentId}->${rId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: parentId,
      target: rId,
      kind: 'discovered-from',
      label: skipped ? 'skipped' : source === 'crawl' ? 'crawl' : 'seed',
    });
  } else if (skipped) {
    existing.data.status = 'dead-end';
    existing.data.deadEndReason = skipReason ?? existing.data.deadEndReason;
  }
  return rId;
}

function recountInFlight(state: ExplorationGraphState): number {
  let count = 0;
  for (const node of state.nodes.values()) {
    if (node.data.status === 'in-flight') count += 1;
  }
  return count;
}

export function applyPathfinderEvent(
  prev: ExplorationGraphState,
  event: PathfinderEvent,
): ExplorationGraphState {
  const state: ExplorationGraphState = {
    ...prev,
    nodes: new Map(prev.nodes),
    edges: new Map(prev.edges),
    eventCount: prev.eventCount + 1,
  };

  if (event.type === 'run:start') {
    state.target = event.target;
    state.totalPlanned = event.totalPlanned;
    const root = state.nodes.get(rootNodeId());
    if (root) {
      state.nodes.set(rootNodeId(), {
        ...root,
        data: {
          ...root.data,
          label: event.target,
          subtitle: event.dryRun ? 'dry-run target' : `target · ${event.totalPlanned} planned`,
          status: 'in-flight',
        },
      });
    }
  } else if (event.type === 'route:discovered') {
    ensureRoute(
      state,
      event.path,
      event.method,
      event.source,
      event.parentRoute,
      event.params,
      event.skipped,
      event.skipReason,
    );
  } else if (event.type === 'case:start') {
    const rId = ensureRoute(state, event.route, event.request.method, 'corpus');
    const cId = caseNodeId(event.id);
    state.nodes.set(cId, {
      id: cId,
      kind: 'case',
      parentId: rId,
      edgeKind: 'tested-on',
      data: {
        id: cId,
        kind: 'case',
        label: event.name,
        subtitle: `${event.category} · ${event.variationLabel}`,
        status: 'in-flight',
        category: event.category,
        route: event.route,
        method: event.request.method,
        variationLabel: event.variationLabel,
        request: event.request,
        parentRouteId: rId,
        rationale: `Probing ${event.route} (expect ${event.expectedVerdict}).`,
      },
    });
    const edgeId = `e:test:${cId}->${rId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: rId,
      target: cId,
      kind: 'tested-on',
      animated: true,
    });
  } else if (event.type === 'case:result') {
    const rId = ensureRoute(state, event.route, event.request.method, 'corpus');
    const cId = caseNodeId(event.id);
    let status: GraphNodeStatus = 'blocked';
    let deadEndReason: string | undefined;

    if (event.statusCode === 404 && event.expectedVerdict === 'blocked') {
      status = 'dead-end';
      deadEndReason = 'HTTP 404 (not found)';
    } else if (event.actualOutcome === 'rate-limited' || event.actualOutcome === 'error' || event.actualOutcome === 'skipped') {
      status = 'dead-end';
      deadEndReason =
        event.actualOutcome === 'rate-limited'
          ? 'HTTP 429 rate-limited'
          : event.actualOutcome === 'skipped'
            ? 'Dry-run / skipped'
            : 'Network error / timeout';
    } else if (event.failureKind === 'miss') {
      status = 'miss';
    } else if (event.failureKind === 'false-positive') {
      status = 'false-positive';
    } else if (event.actualOutcome === 'allowed') {
      status = 'blocked'; // Passed clean case (allowed as expected) — green
    } else {
      status = 'blocked';
    }

    state.nodes.set(cId, {
      id: cId,
      kind: 'case',
      parentId: rId,
      edgeKind: 'tested-on',
      data: {
        id: cId,
        kind: 'case',
        label: event.name,
        subtitle:
          event.actualOutcome === 'allowed' && event.passed
            ? `${event.category} · allowed OK · HTTP ${event.statusCode ?? '—'}`
            : `${event.category} · HTTP ${event.statusCode ?? '—'} · ${event.latencyMs}ms`,
        status,
        category: event.category,
        route: event.route,
        method: event.request.method,
        statusCode: event.statusCode,
        latencyMs: event.latencyMs,
        variationLabel: event.variationLabel,
        request: event.request,
        responseExcerpt: event.bodyPreview,
        deadEndReason,
        parentRouteId: rId,
        rationale: event.reason,
      },
    });
    const edgeId = `e:test:${cId}->${rId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: rId,
      target: cId,
      kind: 'tested-on',
      animated: false,
    });
    state.completedCases = Math.max(state.completedCases + 1, event.completed);
    if (event.total > 0) state.totalPlanned = event.total;
  } else if (event.type === 'finding') {
    const parentCaseId = caseNodeId(event.caseId);
    const parentId = state.nodes.has(parentCaseId)
      ? parentCaseId
      : ensureRoute(state, event.route, event.request.method, 'corpus');
    const fId = findingNodeId(event.id);
    const isFp = event.failureKind === 'false-positive';
    state.nodes.set(fId, {
      id: fId,
      kind: 'finding',
      parentId,
      edgeKind: 'tested-on',
      data: {
        id: fId,
        kind: 'finding',
        label: event.name,
        subtitle: `${(event.severityLevel ?? (isFp ? 'medium' : 'high')).toUpperCase()} · ${isFp ? 'false positive' : 'missed attack'}`,
        status: isFp ? 'false-positive' : 'miss',
        category: event.category,
        route: event.route,
        method: event.request.method,
        statusCode: event.statusCode,
        severity: event.severityLevel ?? (isFp ? 'medium' : 'high'),
        severityScore: event.severityScore,
        severityReasons: event.severityReasons,
        rationale: event.notes ? `${event.reason} — ${event.notes}` : event.reason,
        request: event.request,
        responseExcerpt: event.bodyPreview,
        parentRouteId: routeNodeId(event.route),
      },
    });
    const edgeId = `e:find:${parentId}->${fId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: parentId,
      target: fId,
      kind: 'tested-on',
      label: isFp ? 'FP' : 'miss',
    });
  } else if (event.type === 'followup:start') {
    const fId = findingNodeId(`finding:${event.parentCaseId}`);
    const parentId = state.nodes.has(fId)
      ? fId
      : state.nodes.has(caseNodeId(event.parentCaseId))
        ? caseNodeId(event.parentCaseId)
        : ensureRoute(state, event.route, event.request.method, 'corpus');
    const fuId = followUpNodeId(event.id);
    state.nodes.set(fuId, {
      id: fuId,
      kind: 'followup',
      parentId,
      edgeKind: 'follow-up-of',
      data: {
        id: fuId,
        kind: 'followup',
        label: event.ruleLabel,
        subtitle: `${event.kind} · probing`,
        status: 'in-flight',
        route: event.route,
        method: event.request.method,
        request: event.request,
        rationale: event.reason,
        parentRouteId: routeNodeId(event.route),
      },
    });
    const edgeId = `e:fu:${parentId}->${fuId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: parentId,
      target: fuId,
      kind: 'follow-up-of',
      label: event.kind,
      animated: true,
    });
  } else if (event.type === 'followup:result') {
    const fId = findingNodeId(`finding:${event.parentCaseId}`);
    const parentId = state.nodes.has(fId)
      ? fId
      : state.nodes.has(caseNodeId(event.parentCaseId))
        ? caseNodeId(event.parentCaseId)
        : ensureRoute(state, event.route, event.request.method, 'corpus');
    const fuId = followUpNodeId(event.id);
    state.nodes.set(fuId, {
      id: fuId,
      kind: 'followup',
      parentId,
      edgeKind: 'follow-up-of',
      data: {
        id: fuId,
        kind: 'followup',
        label: event.ruleLabel,
        subtitle: `${event.confirmed ? 'confirmed' : 'not confirmed'} · HTTP ${event.statusCode ?? '—'}`,
        status: event.confirmed ? 'miss' : 'blocked',
        route: event.route,
        method: event.request.method,
        statusCode: event.statusCode,
        latencyMs: event.latencyMs,
        confirmed: event.confirmed,
        request: event.request,
        rationale: event.summary,
        parentRouteId: routeNodeId(event.route),
      },
    });
    const edgeId = `e:fu:${parentId}->${fuId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: parentId,
      target: fuId,
      kind: 'follow-up-of',
      label: event.confirmed ? 'confirmed' : 'clean',
      animated: false,
    });
  } else if (event.type === 'brain:proposal') {
    const parentCandidate = event.parentId
      ? state.nodes.has(findingNodeId(`finding:${event.parentId}`))
        ? findingNodeId(`finding:${event.parentId}`)
        : state.nodes.has(caseNodeId(event.parentId))
          ? caseNodeId(event.parentId)
          : undefined
      : undefined;
    const parentId = parentCandidate ?? (event.route ? ensureRoute(state, event.route, 'GET', 'corpus') : rootNodeId());
    const bId = brainNodeId(event.id);
    const status: GraphNodeStatus =
      event.status === 'budget-exhausted'
        ? 'dead-end'
        : event.status === 'accepted'
          ? 'miss'
          : event.status === 'rejected'
            ? 'blocked'
            : 'in-flight';
    state.nodes.set(bId, {
      id: bId,
      kind: 'brain',
      parentId,
      edgeKind: 'proposed-by-brain',
      data: {
        id: bId,
        kind: 'brain',
        label: event.title,
        subtitle: `${event.category} · ${event.status}`,
        status,
        category: event.category,
        route: event.route,
        variationChain: event.variationChain,
        rationale: event.rationale,
        deadEndReason: event.status === 'budget-exhausted' ? 'Budget exhausted' : undefined,
        request: event.request,
        parentRouteId: event.route ? routeNodeId(event.route) : undefined,
      },
    });
    const edgeId = `e:brain:${parentId}->${bId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: parentId,
      target: bId,
      kind: 'proposed-by-brain',
      label: event.variationChain ?? 'proposal',
      animated: event.status === 'proposed',
    });
  } else if (event.type === 'budget:exhausted') {
    const parentId = event.parentId
      ? state.nodes.has(findingNodeId(`finding:${event.parentId}`))
        ? findingNodeId(`finding:${event.parentId}`)
        : state.nodes.has(caseNodeId(event.parentId))
          ? caseNodeId(event.parentId)
          : event.route
            ? ensureRoute(state, event.route, 'GET', 'corpus')
            : rootNodeId()
      : rootNodeId();
    const dId = `dead:${event.id}`;
    state.nodes.set(dId, {
      id: dId,
      kind: event.scope === 'followup' ? 'followup' : 'brain',
      parentId,
      edgeKind: event.scope === 'followup' ? 'follow-up-of' : 'proposed-by-brain',
      data: {
        id: dId,
        kind: event.scope === 'followup' ? 'followup' : 'brain',
        label: `${event.scope === 'followup' ? 'Follow-up' : 'Retry'} budget exhausted`,
        subtitle: 'dead end',
        status: 'dead-end',
        deadEndReason: 'budget-exhausted',
        rationale: event.reason,
        route: event.route,
      },
    });
    const edgeId = `e:dead:${parentId}->${dId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: parentId,
      target: dId,
      kind: event.scope === 'followup' ? 'follow-up-of' : 'proposed-by-brain',
      label: 'budget cap',
    });
  } else if (event.type === 'recon:start') {
    const hId = hostNodeId(event.host);
    state.nodes.set(hId, {
      id: hId,
      kind: 'host',
      parentId: rootNodeId(),
      edgeKind: 'discovered-from',
      data: {
        id: hId,
        kind: 'host',
        label: event.host,
        subtitle: `recon · ${event.preset} (${event.totalPorts} ports)`,
        status: 'in-flight',
        rationale: `TCP connect scan started on ${event.host} (${event.totalPorts} ports).`,
      },
    });
    const edgeId = `e:recon:root->${hId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: rootNodeId(),
      target: hId,
      kind: 'discovered-from',
      label: 'recon',
      animated: true,
    });
  } else if (event.type === 'recon:port') {
    const hId = hostNodeId(event.host);
    if (!state.nodes.has(hId)) {
      state.nodes.set(hId, {
        id: hId,
        kind: 'host',
        parentId: rootNodeId(),
        edgeKind: 'discovered-from',
        data: { id: hId, kind: 'host', label: event.host, subtitle: 'recon host', status: 'active' },
      });
    }
    const pId = portNodeId(event.host, event.port);
    const status: GraphNodeStatus =
      event.state === 'open' ? 'active' : 'dead-end';
    state.nodes.set(pId, {
      id: pId,
      kind: 'port',
      parentId: hId,
      edgeKind: 'discovered-from',
      data: {
        id: pId,
        kind: 'port',
        label: `${event.port}/tcp`,
        subtitle: `${event.state} · ${event.latencyMs}ms`,
        status,
        latencyMs: event.latencyMs,
      },
    });
    const edgeId = `e:recon:${hId}->${pId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: hId,
      target: pId,
      kind: 'discovered-from',
    });
  } else if (event.type === 'recon:service') {
    const pId = portNodeId(event.host, event.port);
    const hId = hostNodeId(event.host);
    const sId = serviceNodeId(event.host, event.port);
    const parentId = state.nodes.has(pId) ? pId : state.nodes.has(hId) ? hId : rootNodeId();
    const pv = [event.product, event.version].filter(Boolean).join(' ');
    state.nodes.set(sId, {
      id: sId,
      kind: 'service',
      parentId,
      edgeKind: 'discovered-from',
      data: {
        id: sId,
        kind: 'service',
        label: `${event.service}${pv ? ` (${pv})` : ''}`,
        subtitle: `port ${event.port} · ${event.confidence}`,
        status: 'active',
        route: event.url,
        rationale: event.banner,
      },
    });
    const edgeId = `e:recon:${parentId}->${sId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: parentId,
      target: sId,
      kind: 'discovered-from',
    });
  } else if (event.type === 'recon:exposure') {
    const sId = serviceNodeId(event.host, event.port);
    const pId = portNodeId(event.host, event.port);
    const parentId = state.nodes.has(sId) ? sId : state.nodes.has(pId) ? pId : rootNodeId();
    const fId = findingNodeId(event.id);
    state.nodes.set(fId, {
      id: fId,
      kind: 'finding',
      parentId,
      edgeKind: 'tested-on',
      data: {
        id: fId,
        kind: 'finding',
        label: event.title,
        subtitle: `${event.severity.toUpperCase()} · ${event.check}`,
        status: event.severity === 'low' ? 'false-positive' : 'miss',
        severity: event.severity,
        route: event.url,
        rationale: `${event.evidence}\n\nRemediation: ${event.remediation}`,
      },
    });
    const edgeId = `e:recon:exp:${parentId}->${fId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: parentId,
      target: fId,
      kind: 'tested-on',
      label: event.check,
    });
  } else if (event.type === 'recon:complete') {
    const hId = hostNodeId(event.host);
    const hostNode = state.nodes.get(hId);
    if (hostNode) {
      state.nodes.set(hId, {
        ...hostNode,
        data: {
          ...hostNode.data,
          subtitle: `${event.openCount} open · ${event.exposuresCount} exp · ${event.durationMs}ms`,
          status: 'active',
        },
      });
    }
  } else if (event.type === 'lab:audit') {
    const hId = hostNodeId(event.host);
    if (!state.nodes.has(hId)) {
      state.nodes.set(hId, {
        id: hId,
        kind: 'host',
        parentId: rootNodeId(),
        edgeKind: 'discovered-from',
        data: {
          id: hId,
          kind: 'host',
          label: event.host,
          subtitle: 'lab host',
          status: 'active',
        },
      });
    }
    const aId = auditNodeId(event.id);
    const status: GraphNodeStatus =
      event.status === 'running'
        ? 'in-flight'
        : event.status === 'completed'
          ? 'active'
          : event.status === 'partial'
            ? 'false-positive'
            : 'dead-end';
    const userHost = [event.user, event.hostname].filter(Boolean).join('@') || event.host;
    state.nodes.set(aId, {
      id: aId,
      kind: 'audit',
      parentId: hId,
      edgeKind: 'discovered-from',
      edgeLabel: 'host-audit',
      data: {
        id: aId,
        kind: 'audit',
        label: `Host-Audit (${event.completedChecks}/${event.totalChecks})`,
        subtitle: `${userHost} · ${event.listeningPortCount} ports · ${event.interfaceCount} ifaces`,
        status,
        latencyMs: event.durationMs,
        rationale: [
          `Status: ${event.status}`,
          event.os ? `OS: ${event.os}` : undefined,
          `Interfaces: ${event.interfaceCount}`,
          `Listening ports: ${event.listeningPortCount}`,
          `Scheduled tasks: ${event.scheduledTaskCount}`,
          `Session: ${event.sessionId}`,
        ]
          .filter(Boolean)
          .join(' · '),
        auditItems: event.items,
      },
    });
    const edgeId = `e:audit:${hId}->${aId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: hId,
      target: aId,
      kind: 'discovered-from',
      label: 'host-audit',
      animated: event.status === 'running',
    });
  } else if (event.type === 'lab:chain-step') {
    let parentId = rootNodeId();
    if (event.host) {
      const hId = hostNodeId(event.host);
      if (!state.nodes.has(hId)) {
        state.nodes.set(hId, {
          id: hId,
          kind: 'host',
          parentId: rootNodeId(),
          edgeKind: 'discovered-from',
          data: {
            id: hId,
            kind: 'host',
            label: event.host,
            subtitle: 'lab host',
            status: 'active',
          },
        });
      }
      parentId = hId;
    }
    const nodeId = `chain:${event.planId}:${event.stepId}`;
    const mappedStatus: GraphNodeStatus =
      event.status === 'executed'
        ? 'blocked'
        : event.status === 'failed'
          ? 'miss'
          : event.status === 'rejected'
            ? 'dead-end'
            : event.status === 'skipped'
              ? 'false-positive'
              : event.status === 'approved'
                ? 'active'
                : 'in-flight';
    const edgeLabel = `${event.risk} · ${event.status}`;
    const isDeadOrErr =
      event.status === 'rejected' || event.status === 'failed' || event.status === 'skipped';
    state.nodes.set(nodeId, {
      id: nodeId,
      kind: 'brain',
      parentId,
      edgeKind: 'proposed-by-brain',
      edgeLabel,
      data: {
        id: nodeId,
        kind: 'brain',
        label: event.title,
        subtitle: `#${event.stepIndex} · ${event.risk} · ${event.status}`,
        status: mappedStatus,
        rationale: event.rationale,
        command: event.command,
        expectedSignal: event.expectedSignal,
        chainRisk: event.risk,
        chainStatus: event.status,
        stepOutput: event.output,
        deadEndReason: isDeadOrErr ? (event.error ?? `Step ${event.status}.`) : undefined,
      },
    });
    const edgeId = `e:chain:${parentId}->${nodeId}`;
    state.edges.set(edgeId, {
      id: edgeId,
      source: parentId,
      target: nodeId,
      kind: 'proposed-by-brain',
      label: edgeLabel,
      animated: event.status === 'proposed',
    });
  } else if (event.type === 'run:complete') {
    const root = state.nodes.get(rootNodeId());
    if (root) {
      state.nodes.set(rootNodeId(), {
        ...root,
        data: {
          ...root.data,
          subtitle: `${event.attacksBlocked}/${event.attacksBlocked + event.attacksMissed} blocked · ${event.falsePositives} FP`,
          status: 'active',
        },
      });
    }
  }

  state.inFlightCount = recountInFlight(state);
  return state;
}

export function buildGraphFromEvents(events: readonly PathfinderEvent[], target?: string): ExplorationGraphState {
  let state = createEmptyGraphState(target);
  for (const ev of events) {
    state = applyPathfinderEvent(state, ev);
  }
  return state;
}

function matchesSearch(data: GraphNodeData, query: string): boolean {
  if (!query) return true;
  const hay = [
    data.label,
    data.subtitle,
    data.category,
    data.route,
    data.rationale,
    data.deadEndReason,
    data.variationLabel,
    data.variationChain,
    data.severity,
    data.request?.rawPath,
    data.command,
    data.expectedSignal,
    data.stepOutput,
    ...(data.auditItems?.flatMap((i) => [i.label, i.command, i.summary]) ?? []),
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
  return hay.includes(query);
}

/**
 * Computes a stable, hierarchical top-down layout with category + route clustering,
 * always-individual findings, filter presets, and a hard rendered-node cap (~200)
 * so massive runs (1,300+ cases) stay fast, scannable, and clutter-free.
 */
export function computeGraphLayout(
  state: ExplorationGraphState,
  filters: GraphFilterOptions,
): LayoutResult {
  const preset: GraphFilterPreset = filters.preset ?? 'all';
  const clusterThreshold = filters.clusterThreshold ?? DEFAULT_CLUSTER_THRESHOLD;
  const maxExpanded = filters.maxExpandedCasesPerRoute ?? DEFAULT_MAX_EXPANDED_CASES_PER_ROUTE;
  const maxRenderedNodes = Math.max(20, Math.floor(filters.maxRenderedNodes ?? DEFAULT_MAX_RENDERED_NODES));
  const expandedClusterIds = filters.expandedClusterIds ?? new Set<string>();
  const query = filters.search.trim().toLowerCase();

  const allNodes = Array.from(state.nodes.values());
  const hostNodes = allNodes.filter((n) => n.kind === 'host');
  const portNodes = allNodes.filter((n) => n.kind === 'port');
  const serviceNodes = allNodes.filter((n) => n.kind === 'service');
  const auditNodes = allNodes.filter((n) => n.kind === 'audit');
  const routeNodes = allNodes
    .filter((n) => n.kind === 'route')
    .sort((a, b) => a.data.label.localeCompare(b.data.label));
  const caseNodes = allNodes.filter((n) => n.kind === 'case');
  const findingNodes = allNodes.filter((n) => n.kind === 'finding');
  const followUpNodes = allNodes.filter((n) => n.kind === 'followup');
  const brainNodes = allNodes.filter((n) => n.kind === 'brain');

  const routeById = new Map<string, GraphNodeSpec>();
  for (const rn of routeNodes) routeById.set(rn.id, rn);

  const visibleNodes = new Map<string, GraphNodeData>();
  const visibleEdges: GraphEdgeSpec[] = [];
  const collapsedRedirect = new Map<string, string>();
  const expandedClusters: ExpandedClusterBreadcrumb[] = [];
  let clusteredRouteCount = 0;

  const ensureRootAndHosts = () => {
    const root = state.nodes.get(rootNodeId());
    if (root) visibleNodes.set(root.id, { ...root.data });
    for (const hn of hostNodes) {
      visibleNodes.set(hn.id, { ...hn.data });
      visibleEdges.push({
        id: `ve:host:${rootNodeId()}->${hn.id}`,
        source: rootNodeId(),
        target: hn.id,
        kind: 'discovered-from',
        label: 'recon',
        animated: hn.data.status === 'in-flight',
      });
    }
  };

  ensureRootAndHosts();

  if (preset === 'findings') {
    const neededRouteIds = new Set<string>();
    for (const fn of findingNodes) {
      if (fn.data.parentRouteId && routeById.has(fn.data.parentRouteId)) {
        neededRouteIds.add(fn.data.parentRouteId);
      }
    }
    for (const rId of neededRouteIds) {
      const rn = routeById.get(rId)!;
      visibleNodes.set(rn.id, { ...rn.data });
      visibleEdges.push({
        id: `ve:disc:${rootNodeId()}->${rn.id}`,
        source: rootNodeId(),
        target: rn.id,
        kind: 'discovered-from',
      });
    }
    for (const fn of findingNodes) {
      visibleNodes.set(fn.id, { ...fn.data });
      const src =
        fn.data.parentRouteId && visibleNodes.has(fn.data.parentRouteId)
          ? fn.data.parentRouteId
          : fn.parentId && visibleNodes.has(fn.parentId)
            ? fn.parentId
            : rootNodeId();
      visibleEdges.push({
        id: `ve:find:${src}->${fn.id}`,
        source: src,
        target: fn.id,
        kind: 'tested-on',
        label: fn.data.status === 'false-positive' ? 'FP' : 'miss',
      });
    }
    for (const fu of followUpNodes) {
      if (fu.parentId && visibleNodes.has(fu.parentId)) {
        visibleNodes.set(fu.id, { ...fu.data });
        visibleEdges.push({
          id: `ve:fu:${fu.parentId}->${fu.id}`,
          source: fu.parentId,
          target: fu.id,
          kind: 'follow-up-of',
        });
      }
    }
  } else if (preset === 'dead-ends') {
    const deadNodes = allNodes.filter((n) => n.kind !== 'root' && n.kind !== 'host' && n.data.status === 'dead-end');
    for (const dn of deadNodes) {
      visibleNodes.set(dn.id, { ...dn.data });
      const src =
        dn.parentId && visibleNodes.has(dn.parentId)
          ? dn.parentId
          : dn.data.parentRouteId && visibleNodes.has(dn.data.parentRouteId)
            ? dn.data.parentRouteId
            : rootNodeId();
      visibleEdges.push({
        id: `ve:dead:${src}->${dn.id}`,
        source: src,
        target: dn.id,
        kind: dn.edgeKind ?? 'discovered-from',
        label: 'dead end',
      });
    }
  } else if (preset === 'brain') {
    for (const br of brainNodes) {
      visibleNodes.set(br.id, { ...br.data });
      const parentId = br.parentId ?? rootNodeId();
      if (parentId !== rootNodeId() && !visibleNodes.has(parentId)) {
        const parentSpec = state.nodes.get(parentId);
        if (parentSpec && (parentSpec.kind === 'finding' || parentSpec.kind === 'route' || parentSpec.kind === 'host')) {
          visibleNodes.set(parentSpec.id, { ...parentSpec.data });
          visibleEdges.push({
            id: `ve:bp:${rootNodeId()}->${parentSpec.id}`,
            source: rootNodeId(),
            target: parentSpec.id,
            kind: 'discovered-from',
          });
        }
      }
      const src = visibleNodes.has(parentId)
        ? parentId
        : br.data.parentRouteId && visibleNodes.has(br.data.parentRouteId)
          ? br.data.parentRouteId
          : rootNodeId();
      visibleEdges.push({
        id: `ve:br:${src}->${br.id}`,
        source: src,
        target: br.id,
        kind: 'proposed-by-brain',
        label: br.edgeLabel ?? br.data.variationChain,
        animated: br.data.status === 'in-flight',
      });
    }
  } else {
    // Default 'all' view: recon hierarchy + category/route clusters + always-individual findings
    for (const pn of portNodes) {
      visibleNodes.set(pn.id, { ...pn.data });
      const src = pn.parentId && visibleNodes.has(pn.parentId) ? pn.parentId : rootNodeId();
      visibleEdges.push({
        id: `ve:port:${src}->${pn.id}`,
        source: src,
        target: pn.id,
        kind: 'discovered-from',
      });
    }
    for (const sn of serviceNodes) {
      visibleNodes.set(sn.id, { ...sn.data });
      const src = sn.parentId && visibleNodes.has(sn.parentId) ? sn.parentId : rootNodeId();
      visibleEdges.push({
        id: `ve:svc:${src}->${sn.id}`,
        source: src,
        target: sn.id,
        kind: 'discovered-from',
      });
    }
    for (const an of auditNodes) {
      visibleNodes.set(an.id, { ...an.data });
      const src = an.parentId && visibleNodes.has(an.parentId) ? an.parentId : rootNodeId();
      visibleEdges.push({
        id: `ve:audit:${src}->${an.id}`,
        source: src,
        target: an.id,
        kind: 'discovered-from',
        label: 'host-audit',
        animated: an.data.status === 'in-flight',
      });
    }

    // Group cases by (route, category) for crisp default clustering
    const groupsByRoute = new Map<string, Map<string, GraphNodeSpec[]>>();
    for (const c of caseNodes) {
      const rId = c.data.parentRouteId ?? c.parentId ?? rootNodeId();
      const cat = c.data.category ?? 'clean';
      const byCat = groupsByRoute.get(rId) ?? new Map<string, GraphNodeSpec[]>();
      const list = byCat.get(cat) ?? [];
      list.push(c);
      byCat.set(cat, list);
      groupsByRoute.set(rId, byCat);
    }

    const autoCluster = filters.clusteringEnabled || caseNodes.length >= AUTO_CLUSTER_TOTAL_CASES;

    // Tier 1: routes
    for (const rn of routeNodes) {
      visibleNodes.set(rn.id, { ...rn.data });
      const src = rn.parentId && visibleNodes.has(rn.parentId) ? rn.parentId : rootNodeId();
      visibleEdges.push({
        id: `ve:disc:${src}->${rn.id}`,
        source: src,
        target: rn.id,
        kind: 'discovered-from',
        label: rn.data.status === 'dead-end' ? 'skipped' : undefined,
      });
    }

    // Tier 2: (route, category) clusters (or expanded cases)
    for (const rn of routeNodes) {
      const byCat = groupsByRoute.get(rn.id);
      if (!byCat || byCat.size === 0) continue;
      const routePath = rn.data.route ?? rn.data.label;
      const sortedCats = Array.from(byCat.keys()).sort((a, b) => a.localeCompare(b));

      for (const cat of sortedCats) {
        const groupCases = (byCat.get(cat) ?? []).sort((a, b) => a.id.localeCompare(b.id));
        if (groupCases.length === 0) continue;

        const clId = clusterNodeId(routePath, cat);
        const isExpanded = expandedClusterIds.has(clId) || filters.expandedRouteIds.has(rn.id);
        const shouldCluster = autoCluster && groupCases.length >= clusterThreshold;

        let blocked = 0;
        let missed = 0;
        let fp = 0;
        let deadEnd = 0;
        let inFlight = 0;
        for (const c of groupCases) {
          if (c.data.status === 'blocked') blocked += 1;
          else if (c.data.status === 'miss') missed += 1;
          else if (c.data.status === 'false-positive') fp += 1;
          else if (c.data.status === 'dead-end') deadEnd += 1;
          else if (c.data.status === 'in-flight') inFlight += 1;
        }
        const clusterStatus: GraphNodeStatus =
          inFlight > 0
            ? 'in-flight'
            : missed > 0
              ? 'miss'
              : fp > 0
                ? 'false-positive'
                : deadEnd === groupCases.length
                  ? 'dead-end'
                  : 'blocked';

        if (shouldCluster && !isExpanded) {
          clusteredRouteCount += 1;
          for (const c of groupCases) {
            collapsedRedirect.set(c.id, clId);
          }
          visibleNodes.set(clId, {
            id: clId,
            kind: 'cluster',
            label: `${cat} · ${groupCases.length} ${groupCases.length === 1 ? 'case' : 'cases'}`,
            subtitle: routePath,
            status: clusterStatus,
            category: cat as TestCategory,
            route: routePath,
            parentRouteId: rn.id,
            parentClusterId: clId,
            clusterCount: groupCases.length,
            clusterBlocked: blocked,
            clusterMissed: missed,
            clusterFp: fp,
            clusterDeadEnd: deadEnd,
            clusterInFlight: inFlight,
            expanded: false,
            rationale: `${cat} on ${routePath}: ${groupCases.length} total, ${blocked} blocked/ok, ${missed} missed, ${fp} FP, ${deadEnd} dead end. Click to expand.`,
          });
          visibleEdges.push({
            id: `ve:cl:${rn.id}->${clId}`,
            source: rn.id,
            target: clId,
            kind: 'tested-on',
            animated: inFlight > 0,
          });
        } else {
          // Expanded cluster keeps a clickable header node so clicking again collapses it cleanly
          if (shouldCluster && isExpanded) {
            expandedClusters.push({
              id: clId,
              label: `${cat} · ${routePath}`,
              route: routePath,
              category: cat as TestCategory,
              count: groupCases.length,
            });
            visibleNodes.set(clId, {
              id: clId,
              kind: 'cluster',
              label: `${cat} · ${groupCases.length} ${groupCases.length === 1 ? 'case' : 'cases'}`,
              subtitle: routePath,
              status: clusterStatus,
              category: cat as TestCategory,
              route: routePath,
              parentRouteId: rn.id,
              parentClusterId: clId,
              clusterCount: groupCases.length,
              clusterBlocked: blocked,
              clusterMissed: missed,
              clusterFp: fp,
              clusterDeadEnd: deadEnd,
              clusterInFlight: inFlight,
              expanded: true,
              rationale: `Expanded ${cat} cluster on ${routePath}. Click to collapse back.`,
            });
            visibleEdges.push({
              id: `ve:cl:${rn.id}->${clId}`,
              source: rn.id,
              target: clId,
              kind: 'tested-on',
            });
          }

          const parentForCases = shouldCluster && isExpanded ? clId : rn.id;
          const sliced = groupCases.slice(0, maxExpanded);
          for (const c of sliced) {
            visibleNodes.set(c.id, { ...c.data, parentClusterId: shouldCluster ? clId : undefined });
            visibleEdges.push({
              id: `ve:test:${parentForCases}->${c.id}`,
              source: parentForCases,
              target: c.id,
              kind: 'tested-on',
              animated: c.data.status === 'in-flight',
            });
          }
          if (groupCases.length > maxExpanded) {
            const overflowCount = groupCases.length - maxExpanded;
            const ovId = clusterNodeId(`${routePath}::${cat}`, 'overflow');
            for (const c of groupCases.slice(maxExpanded)) {
              collapsedRedirect.set(c.id, ovId);
            }
            visibleNodes.set(ovId, {
              id: ovId,
              kind: 'cluster',
              label: `+${overflowCount} more cases`,
              subtitle: `${cat} · ${routePath}`,
              status: 'active',
              category: cat as TestCategory,
              route: routePath,
              parentRouteId: rn.id,
              parentClusterId: clId,
              clusterCount: overflowCount,
              expanded: true,
              rationale: `Additional ${overflowCount} cases omitted to keep rendering smooth.`,
            });
            visibleEdges.push({
              id: `ve:ov:${parentForCases}->${ovId}`,
              source: parentForCases,
              target: ovId,
              kind: 'tested-on',
            });
          }
        }
      }
    }

    // Tier 3: findings (ALWAYS shown individually, never clustered away!)
    for (const fn of findingNodes) {
      visibleNodes.set(fn.id, { ...fn.data });
      const rawParent = fn.parentId ?? rootNodeId();
      const mappedParent =
        collapsedRedirect.get(rawParent) ??
        (visibleNodes.has(rawParent) ? rawParent : fn.data.parentRouteId && visibleNodes.has(fn.data.parentRouteId) ? fn.data.parentRouteId : rootNodeId());
      visibleEdges.push({
        id: `ve:find:${mappedParent}->${fn.id}`,
        source: mappedParent,
        target: fn.id,
        kind: 'tested-on',
        label: fn.data.status === 'false-positive' ? 'FP' : 'miss',
      });
    }

    // Tier 4: follow-ups & brain proposals
    for (const fu of followUpNodes) {
      visibleNodes.set(fu.id, { ...fu.data });
      const rawParent = fu.parentId ?? rootNodeId();
      const mappedParent =
        collapsedRedirect.get(rawParent) ??
        (visibleNodes.has(rawParent) ? rawParent : fu.data.parentRouteId && visibleNodes.has(fu.data.parentRouteId) ? fu.data.parentRouteId : rootNodeId());
      visibleEdges.push({
        id: `ve:fu:${mappedParent}->${fu.id}`,
        source: mappedParent,
        target: fu.id,
        kind: 'follow-up-of',
        animated: fu.data.status === 'in-flight',
      });
    }

    for (const br of brainNodes) {
      visibleNodes.set(br.id, { ...br.data });
      const rawParent = br.parentId ?? rootNodeId();
      const mappedParent =
        collapsedRedirect.get(rawParent) ??
        (visibleNodes.has(rawParent) ? rawParent : br.data.parentRouteId && visibleNodes.has(br.data.parentRouteId) ? br.data.parentRouteId : rootNodeId());
      visibleEdges.push({
        id: `ve:br:${mappedParent}->${br.id}`,
        source: mappedParent,
        target: br.id,
        kind: 'proposed-by-brain',
        label: br.edgeLabel ?? br.data.variationChain,
        animated: br.data.status === 'in-flight',
      });
    }
  }

  // Hard rendered-node cap (~200) prioritizing target/host, findings, brain, clusters, routes, then cases
  let cappedCount = 0;
  if (visibleNodes.size > maxRenderedNodes) {
    const priorityOf = (d: GraphNodeData): number => {
      if (d.kind === 'root' || d.kind === 'host') return 0;
      if (d.kind === 'audit') return 1;
      if (d.kind === 'finding') return 2;
      if (d.kind === 'brain' || d.kind === 'followup') return 3;
      if (d.kind === 'cluster') return 4;
      if (d.kind === 'route') return 5;
      if (d.kind === 'port' || d.kind === 'service') return 6;
      return 7;
    };

    const sortedEntries = Array.from(visibleNodes.entries()).sort((a, b) => {
      const pDiff = priorityOf(a[1]) - priorityOf(b[1]);
      if (pDiff !== 0) return pDiff;
      return a[0].localeCompare(b[0]);
    });

    const reserveOverflowSlot = 1;
    const keepLimit = Math.max(2, maxRenderedNodes - reserveOverflowSlot);
    const keepIds = new Set<string>(sortedEntries.slice(0, keepLimit).map(([id]) => id));
    for (const [id] of sortedEntries.slice(keepLimit)) {
      visibleNodes.delete(id);
      cappedCount += 1;
    }

    const capNodeId = 'cluster:__cap_overflow__';
    visibleNodes.set(capNodeId, {
      id: capNodeId,
      kind: 'cluster',
      label: `+${cappedCount} nodes capped`,
      subtitle: `limit ${maxRenderedNodes} rendered`,
      status: 'active',
      clusterCount: cappedCount,
      expanded: true,
      rationale: `${cappedCount} lower-priority nodes were omitted to keep the canvas responsive (cap: ${maxRenderedNodes}). Use filters or expand a single cluster to inspect them.`,
    });
    visibleEdges.push({
      id: `ve:cap:${rootNodeId()}->${capNodeId}`,
      source: rootNodeId(),
      target: capNodeId,
      kind: 'discovered-from',
      label: 'capped',
    });

    // Drop edges referencing capped-out endpoints so React Flow stays clean
    for (let i = visibleEdges.length - 1; i >= 0; i--) {
      const e = visibleEdges[i]!;
      if (!keepIds.has(e.source) && e.source !== capNodeId) {
        visibleEdges.splice(i, 1);
      } else if (!keepIds.has(e.target) && e.target !== capNodeId) {
        visibleEdges.splice(i, 1);
      }
    }
  }

  // Apply category/status/search dimming (keeping root & host crisp)
  const hasFilter = filters.category !== 'all' || filters.status !== 'all' || query.length > 0;
  let matchingCount = 0;
  for (const [id, data] of visibleNodes.entries()) {
    if (!hasFilter) {
      data.dimmed = false;
      data.highlighted = false;
      continue;
    }
    const catOk =
      filters.category === 'all' ||
      data.kind === 'root' ||
      data.kind === 'host' ||
      data.kind === 'route' ||
      data.category === filters.category;
    const statusOk =
      filters.status === 'all' ||
      data.kind === 'root' ||
      data.kind === 'host' ||
      data.status === filters.status;
    const searchOk = matchesSearch(data, query);
    const matched = catOk && statusOk && searchOk;
    if (matched && data.kind !== 'root' && data.kind !== 'host') matchingCount += 1;
    data.dimmed = !matched;
    data.highlighted = query.length > 0 && matched && data.kind !== 'root' && data.kind !== 'host';
    visibleNodes.set(id, data);
  }

  // Deterministic hierarchical coordinates by tier (wrapping wide tiers cleanly)
  const xStep = 236;
  const maxPerRow = 10;
  const baseTierY: Record<number, number> = {
    0: 0,
    1: 155,
    2: 330,
    3: 505,
    4: 680,
  };

  const tierBuckets: GraphNodeData[][] = [[], [], [], [], []];

  for (const data of visibleNodes.values()) {
    if (data.kind === 'root' || data.kind === 'host') tierBuckets[0]!.push(data);
    else if (data.kind === 'route' || data.kind === 'port' || data.kind === 'audit') tierBuckets[1]!.push(data);
    else if (data.kind === 'cluster' || data.kind === 'service') tierBuckets[2]!.push(data);
    else if (data.kind === 'case' || data.kind === 'finding') tierBuckets[3]!.push(data);
    else tierBuckets[4]!.push(data);
  }

  const routeOrder = new Map<string, number>();
  tierBuckets[1]!.sort((a, b) => a.label.localeCompare(b.label));
  tierBuckets[1]!.forEach((r, idx) => routeOrder.set(r.id, idx));

  const sortByRoute = (a: GraphNodeData, b: GraphNodeData) => {
    const oa = routeOrder.get(a.parentRouteId ?? '') ?? 999;
    const ob = routeOrder.get(b.parentRouteId ?? '') ?? 999;
    if (oa !== ob) return oa - ob;
    return a.id.localeCompare(b.id);
  };
  tierBuckets[2]!.sort(sortByRoute);
  tierBuckets[3]!.sort(sortByRoute);
  tierBuckets[4]!.sort(sortByRoute);

  const placed: LayoutNode[] = [];
  let extraYOffset = 0;
  for (let tier = 0; tier < tierBuckets.length; tier++) {
    const bucket = tierBuckets[tier]!;
    if (bucket.length === 0) continue;
    const rows = Math.ceil(bucket.length / maxPerRow);
    const tierTop = baseTierY[tier]! + extraYOffset;
    for (let row = 0; row < rows; row++) {
      const slice = bucket.slice(row * maxPerRow, (row + 1) * maxPerRow);
      const totalW = Math.max(0, (slice.length - 1) * xStep);
      const startX = -totalW / 2;
      slice.forEach((data, idx) => {
        placed.push({
          id: data.id,
          x: Math.round(startX + idx * xStep),
          y: Math.round(tierTop + row * 124),
          kind: data.kind,
          data,
        });
      });
    }
    if (rows > 1) {
      extraYOffset += (rows - 1) * 124;
    }
  }

  return {
    nodes: placed,
    edges: visibleEdges,
    totalCaseNodes: caseNodes.length,
    renderedNodes: placed.length,
    clusteredRouteCount,
    cappedCount,
    maxRenderedNodes,
    expandedClusters,
    matchingCount,
  };
}

/**
 * Converts a saved Pathfinder JSON report into a deterministic event stream for Replay Mode.
 */
export function reportToEvents(report: PathfinderReport): PathfinderEvent[] {
  const events: PathfinderEvent[] = [];
  const baseTs = Date.parse(report.generatedAt) || Date.now();
  let step = 0;
  const ts = () => new Date(baseTs + step++ * 150).toISOString();

  events.push({
    type: 'run:start',
    ts: ts(),
    target: report.target,
    dryRun: report.dryRun,
    totalPlanned: report.summary.totalCases,
  });

  // 0. Recon discovery subgraph (host -> port -> service -> exposure)
  if (report.recon) {
    events.push({
      type: 'recon:start',
      ts: ts(),
      host: report.recon.host,
      preset: report.recon.preset,
      totalPorts: report.recon.portsScanned,
    });
    for (const op of report.recon.openPorts) {
      events.push({
        type: 'recon:port',
        ts: ts(),
        host: report.recon.host,
        port: op.port,
        state: op.state,
        latencyMs: op.latencyMs,
      });
    }
    for (const svc of report.recon.services) {
      events.push({
        type: 'recon:service',
        ts: ts(),
        host: report.recon.host,
        port: svc.port,
        service: svc.service,
        product: svc.product,
        version: svc.version,
        banner: svc.banner,
        confidence: svc.confidence,
        url: svc.http?.url,
      });
    }
    for (const ex of report.recon.exposures) {
      events.push({
        type: 'recon:exposure',
        ts: ts(),
        id: ex.id,
        host: report.recon.host,
        port: ex.port,
        service: ex.service,
        check: ex.check,
        severity: ex.severity,
        title: ex.title,
        evidence: ex.evidence,
        remediation: ex.remediation,
        url: ex.url,
      });
    }
    events.push({
      type: 'recon:complete',
      ts: ts(),
      host: report.recon.host,
      durationMs: report.recon.durationMs,
      openCount: report.recon.summary.openCount,
      closedCount: report.recon.summary.closedCount,
      filteredCount: report.recon.summary.filteredCount,
      exposuresCount: report.recon.summary.exposuresCount,
    });
  }

  // 1. Routes from coverageMatrix or derived from results
  const seenRoutes = new Set<string>();
  if (report.coverageMatrix) {
    for (const r of report.coverageMatrix.routes) {
      seenRoutes.add(r.path);
      events.push({
        type: 'route:discovered',
        ts: ts(),
        method: r.method,
        path: r.path,
        source: 'crawl',
        params: r.paramsDiscovered.length > 0 ? r.paramsDiscovered : undefined,
        skipped: r.status === 'untested',
        skipReason: r.status === 'untested' ? 'Discovered but untested (coverage gap)' : undefined,
      });
    }
  }
  for (const skipPath of report.coverage?.skippedPaths ?? []) {
    if (seenRoutes.has(skipPath)) continue;
    seenRoutes.add(skipPath);
    events.push({
      type: 'route:discovered',
      ts: ts(),
      method: 'GET',
      path: skipPath,
      source: 'crawl',
      skipped: true,
      skipReason: 'Skipped by crawler safety pattern',
    });
  }

  // 2. Results (capped gently if massive report has duplicates; clustering handles display!)
  const sourceResults =
    report.results.length > 0 ? report.results : [...report.misses, ...report.falsePositives];

  for (let i = 0; i < sourceResults.length; i++) {
    const r = sourceResults[i]!;
    const qIdx = r.request.rawPath.indexOf('?');
    const route = (qIdx === -1 ? r.request.rawPath : r.request.rawPath.slice(0, qIdx)) || '/';
    if (!seenRoutes.has(route)) {
      seenRoutes.add(route);
      events.push({
        type: 'route:discovered',
        ts: ts(),
        method: r.request.method,
        path: route,
        source: 'corpus',
      });
    }

    events.push({
      type: 'case:start',
      ts: ts(),
      id: r.id,
      baseCaseId: r.baseCaseId,
      name: r.name,
      category: r.category,
      variationId: r.variationId,
      variationLabel: r.variationLabel,
      expectedVerdict: r.expectedVerdict,
      route,
      request: r.request,
    });

    events.push({
      type: 'case:result',
      ts: ts(),
      completed: i + 1,
      total: sourceResults.length,
      id: r.id,
      baseCaseId: r.baseCaseId,
      name: r.name,
      category: r.category,
      variationId: r.variationId,
      variationLabel: r.variationLabel,
      expectedVerdict: r.expectedVerdict,
      actualOutcome: r.actualOutcome,
      passed: r.passed,
      failureKind: r.failureKind,
      reason: r.reason,
      statusCode: r.statusCode,
      latencyMs: r.latencyMs,
      route,
      request: r.request,
      bodyPreview: r.bodyPreview,
    });

    if (r.failureKind === 'miss' || r.failureKind === 'false-positive') {
      events.push({
        type: 'finding',
        ts: ts(),
        id: `finding:${r.id}`,
        caseId: r.id,
        baseCaseId: r.baseCaseId,
        name: r.name,
        category: r.category,
        failureKind: r.failureKind,
        severityLevel: r.severity?.level,
        severityScore: r.severity?.score,
        severityReasons: r.severity?.reasons,
        statusCode: r.statusCode,
        reason: r.reason,
        notes: r.notes,
        route,
        request: r.request,
        bodyPreview: r.bodyPreview,
      });

      if (r.variationId && r.variationId !== 'baseline' && r.failureKind === 'miss') {
        events.push({
          type: 'brain:proposal',
          ts: ts(),
          id: `brain:${r.id}`,
          parentId: r.id,
          category: r.category,
          title: `Transform bypass: ${r.variationLabel}`,
          rationale: `Variant ${r.variationLabel} bypassed rule check on ${route}.`,
          route,
          variationChain: r.variationId,
          status: 'accepted',
          request: r.request,
        });
      }
    }

    for (const fu of r.followUps ?? []) {
      const fqIdx = fu.request.rawPath.indexOf('?');
      const fRoute = (fqIdx === -1 ? fu.request.rawPath : fu.request.rawPath.slice(0, fqIdx)) || '/';
      events.push({
        type: 'followup:start',
        ts: ts(),
        id: fu.id,
        parentCaseId: r.id,
        ruleId: fu.ruleId,
        ruleLabel: fu.ruleLabel,
        kind: fu.kind,
        route: fRoute,
        reason: fu.reason,
        request: fu.request,
      });
      events.push({
        type: 'followup:result',
        ts: ts(),
        id: fu.id,
        parentCaseId: r.id,
        ruleId: fu.ruleId,
        ruleLabel: fu.ruleLabel,
        kind: fu.kind,
        statusCode: fu.statusCode,
        latencyMs: fu.latencyMs,
        confirmed: fu.confirmed,
        summary: fu.summary,
        route: fRoute,
        request: fu.request,
      });
    }
  }

  // 3. Lab session host-audit records
  for (const session of report.labSessions ?? []) {
    if (!session.hostAudit) continue;
    const audit = session.hostAudit;
    events.push({
      type: 'lab:audit',
      ts: ts(),
      id: audit.id,
      sessionId: audit.sessionId,
      host: audit.scopedHost,
      status: audit.status,
      user: audit.summary.user,
      hostname: audit.summary.hostname,
      os: audit.summary.os,
      interfaceCount: audit.summary.interfaceCount,
      listeningPortCount: audit.summary.listeningPortCount,
      scheduledTaskCount: audit.summary.scheduledTaskCount,
      completedChecks: audit.summary.completedChecks,
      totalChecks: audit.summary.totalChecks,
      durationMs: audit.durationMs,
      items: audit.items.map((item) => ({
        id: item.id,
        label: item.label,
        command: item.command,
        status: item.status,
        summary: item.summary,
      })),
    });
  }

  // 4. Lab chain plans
  const sessionHostMap = new Map<string, string>();
  for (const session of report.labSessions ?? []) {
    if (session.scopedHost) sessionHostMap.set(session.id, session.scopedHost);
  }
  for (const plan of report.chainPlans ?? []) {
    const host = sessionHostMap.get(plan.sessionId);
    plan.steps.forEach((step, idx) => {
      events.push({
        type: 'lab:chain-step',
        ts: step.executedAt ?? step.decidedAt ?? step.proposedAt ?? ts(),
        planId: plan.id,
        sessionId: plan.sessionId,
        host,
        objective: plan.objective,
        stepId: step.id,
        stepIndex: idx + 1,
        title: step.title,
        command: step.command,
        rationale: step.rationale,
        expectedSignal: step.expectedSignal,
        risk: step.risk,
        status: step.status,
        output: step.output,
        error: step.error,
        executedCount: plan.executedCount,
        budget: plan.budget,
      });
    });
  }

  events.push({
    type: 'run:complete',
    ts: ts(),
    durationMs: report.durationMs,
    totalCases: report.summary.totalCases,
    attacksBlocked: report.summary.attacksBlocked,
    attacksMissed: report.summary.attacksMissed,
    falsePositives: report.summary.falsePositives,
    rateLimited: report.summary.rateLimited,
    errors: report.summary.errors,
  });

  return events;
}
