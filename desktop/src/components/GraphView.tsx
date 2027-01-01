import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
  type Edge,
  type NodeMouseHandler,
} from '@xyflow/react';
import {
  ArrowLeft,
  Layers,
  Maximize2,
  Pause,
  Play,
  RotateCcw,
  Search,
  SkipForward,
  X,
} from 'lucide-react';
import {
  ALL_CATEGORIES,
  type PathfinderEvent,
  type RunHistoryEntry,
} from '../../electron/types';
import { createDemoGraphEvents } from '../lib/demo-graph';
import {
  DEFAULT_MAX_RENDERED_NODES,
  buildGraphFromEvents,
  computeGraphLayout,
  reportToEvents,
  type GraphEdgeKind,
  type GraphFilterPreset,
  type GraphNodeData,
} from '../lib/graph';
import { computeThroughputAndEta, formatEta } from '../lib/helpers';
import { GraphDetailPanel } from './GraphDetailPanel';
import { ExplorationNode, type ExplorationFlowNode } from './GraphNodes';

interface GraphViewProps {
  liveEvents: PathfinderEvent[];
  running: boolean;
  runStartedAtMs?: number | null;
  runCompleted?: number;
  runTotal?: number;
  history: RunHistoryEntry[];
  selectedHistoryId: string;
}

const NODE_TYPES = {
  exploration: ExplorationNode,
};

const EDGE_STYLE: Record<GraphEdgeKind, { stroke: string; strokeDasharray?: string; strokeWidth: number }> = {
  'discovered-from': { stroke: '#a3a3a3', strokeWidth: 1.5 },
  'tested-on': { stroke: '#404040', strokeWidth: 1.3 },
  'follow-up-of': { stroke: '#d4d4d4', strokeWidth: 1.5 },
  'proposed-by-brain': { stroke: '#e5e5e5', strokeDasharray: '5 4', strokeWidth: 1.5 },
};

const SPEED_OPTIONS = [0.5, 1, 2, 4] as const;

const FILTER_PRESETS: ReadonlyArray<{ id: GraphFilterPreset; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'findings', label: 'Findings only' },
  { id: 'dead-ends', label: 'Dead ends' },
  { id: 'brain', label: 'Brain proposals' },
];

function GraphCanvasInner({
  liveEvents,
  running,
  runStartedAtMs = null,
  runCompleted = 0,
  runTotal = 0,
  history,
  selectedHistoryId,
}: GraphViewProps) {
  const { fitView } = useReactFlow();

  // Source: 'live' when active events exist, 'demo' for explorable animation, or history entry ID for Replay Mode
  const [sourceMode, setSourceMode] = useState<string>(() =>
    liveEvents.length > 0 ? 'live' : 'demo',
  );
  const [playing, setPlaying] = useState<boolean>(true);
  const [speed, setSpeed] = useState<number>(1);
  const [cursor, setCursor] = useState<number>(0);

  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [filterPreset, setFilterPreset] = useState<GraphFilterPreset>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [clusteringEnabled, setClusteringEnabled] = useState<boolean>(true);
  const [expandedRouteIds, setExpandedRouteIds] = useState<Set<string>>(() => new Set());
  const [expandedClusterIds, setExpandedClusterIds] = useState<Set<string>>(() => new Set());
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const demoEvents = useMemo(() => createDemoGraphEvents(), []);
  const prevRunningRef = useRef(running);
  const pendingZoomRef = useRef<{ kind: 'cluster'; clusterId: string } | { kind: 'all' } | null>(null);

  // Auto-switch to live stream when a new run begins
  useEffect(() => {
    if (running && !prevRunningRef.current) {
      setSourceMode('live');
      setExpandedRouteIds(new Set());
      setExpandedClusterIds(new Set());
      setFilterPreset('all');
      setSelectedNodeId(null);
      pendingZoomRef.current = { kind: 'all' };
    }
    prevRunningRef.current = running;
  }, [running]);

  const activeEvents = useMemo<PathfinderEvent[]>(() => {
    if (sourceMode === 'live') return liveEvents;
    if (sourceMode === 'demo') return demoEvents;
    const entry = history.find((h) => h.id === sourceMode);
    if (!entry) return demoEvents;
    return reportToEvents(entry.report);
  }, [sourceMode, liveEvents, demoEvents, history]);

  // Reset replay cursor cleanly when source changes
  useEffect(() => {
    if (sourceMode === 'live') {
      setCursor(liveEvents.length);
      setPlaying(false);
    } else {
      setCursor(Math.min(10, activeEvents.length));
      setPlaying(true);
    }
    setExpandedClusterIds(new Set());
    setExpandedRouteIds(new Set());
    setSelectedNodeId(null);
  }, [sourceMode]); // eslint-disable-line react-hooks/exhaustive-deps

  // Keep live mode pinned to latest incoming event
  useEffect(() => {
    if (sourceMode === 'live') {
      setCursor(liveEvents.length);
    }
  }, [sourceMode, liveEvents.length]);

  // Animated replay ticker
  useEffect(() => {
    if (sourceMode === 'live' || !playing) return;
    if (cursor >= activeEvents.length) {
      setPlaying(false);
      return;
    }
    const intervalMs = Math.max(85, Math.round(420 / speed));
    const timer = window.setTimeout(() => {
      setCursor((c) => Math.min(activeEvents.length, c + 1));
    }, intervalMs);
    return () => window.clearTimeout(timer);
  }, [sourceMode, playing, cursor, activeEvents.length, speed]);

  const slicedEvents = useMemo(
    () => (sourceMode === 'live' ? activeEvents : activeEvents.slice(0, cursor)),
    [sourceMode, activeEvents, cursor],
  );

  const targetOrigin = useMemo(() => {
    const startEv = activeEvents.find((e) => e.type === 'run:start');
    if (startEv && startEv.type === 'run:start') return startEv.target;
    const entry = history.find((h) => h.id === sourceMode || h.id === selectedHistoryId);
    return entry?.report.target ?? 'http://127.0.0.1:8080';
  }, [activeEvents, history, sourceMode, selectedHistoryId]);

  const graphState = useMemo(
    () => buildGraphFromEvents(slicedEvents, targetOrigin),
    [slicedEvents, targetOrigin],
  );

  const liveProgressMeta = useMemo(() => {
    if (sourceMode === 'live' && runCompleted > 0 && runTotal > 0 && runStartedAtMs) {
      return computeThroughputAndEta(runCompleted, runTotal, runStartedAtMs);
    }
    for (let i = slicedEvents.length - 1; i >= 0; i--) {
      const ev = slicedEvents[i];
      if (ev && ev.type === 'case:result' && typeof ev.throughputRps === 'number') {
        return { elapsedMs: 0, rps: ev.throughputRps, etaMs: ev.etaMs ?? null };
      }
    }
    const startEv = slicedEvents.find((e) => e.type === 'run:start');
    const lastCase = [...slicedEvents].reverse().find((e) => e.type === 'case:result');
    if (startEv && startEv.type === 'run:start' && lastCase && lastCase.type === 'case:result') {
      const sMs = Date.parse(startEv.ts);
      const lMs = Date.parse(lastCase.ts);
      if (Number.isFinite(sMs) && Number.isFinite(lMs)) {
        return computeThroughputAndEta(lastCase.completed, lastCase.total, sMs, lMs);
      }
    }
    return { elapsedMs: 0, rps: 0, etaMs: null };
  }, [sourceMode, runCompleted, runTotal, runStartedAtMs, slicedEvents]);

  const layout = useMemo(
    () =>
      computeGraphLayout(graphState, {
        category: categoryFilter,
        status: statusFilter,
        preset: filterPreset,
        search: searchQuery,
        clusteringEnabled,
        expandedRouteIds,
        expandedClusterIds,
        maxRenderedNodes: DEFAULT_MAX_RENDERED_NODES,
      }),
    [
      graphState,
      categoryFilter,
      statusFilter,
      filterPreset,
      searchQuery,
      clusteringEnabled,
      expandedRouteIds,
      expandedClusterIds,
    ],
  );

  const flowNodes = useMemo<ExplorationFlowNode[]>(
    () =>
      layout.nodes.map((n) => {
        const estimatedHeight = n.kind === 'cluster' ? 106 : 86;
        return {
          id: n.id,
          type: 'exploration',
          position: { x: n.x, y: n.y },
          width: 208,
          height: estimatedHeight,
          initialWidth: 208,
          initialHeight: estimatedHeight,
          measured: { width: 208, height: estimatedHeight },
          data: n.data,
          selected: n.id === selectedNodeId,
        };
      }),
    [layout.nodes, selectedNodeId],
  );

  const flowEdges = useMemo<Edge[]>(
    () =>
      layout.edges.map((e) => {
        const st = EDGE_STYLE[e.kind];
        return {
          id: e.id,
          source: e.source,
          target: e.target,
          type: 'smoothstep',
          animated: Boolean(e.animated),
          label: e.label,
          labelStyle: { fill: '#a3a3a3', fontSize: 10, fontFamily: 'JetBrains Mono' },
          labelBgStyle: { fill: '#0a0a0a', fillOpacity: 0.92 },
          style: {
            stroke: st.stroke,
            strokeWidth: st.strokeWidth,
            strokeDasharray: st.strokeDasharray,
          },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 14,
            height: 14,
            color: st.stroke,
          },
        };
      }),
    [layout.edges],
  );

  const lastFitCountRef = useRef(0);
  useEffect(() => {
    if (flowNodes.length === 0) return;
    if (pendingZoomRef.current) return;
    if (lastFitCountRef.current === 0 || flowNodes.length <= 10 || Math.abs(flowNodes.length - lastFitCountRef.current) >= 8) {
      lastFitCountRef.current = flowNodes.length;
      const t = window.setTimeout(() => {
        void fitView({ padding: 0.16, duration: 280 });
      }, 60);
      return () => window.clearTimeout(t);
    }
  }, [flowNodes.length, fitView, sourceMode]);

  // Smooth zoom-to-cluster (or zoom back to all) after layout commits
  useEffect(() => {
    const req = pendingZoomRef.current;
    if (!req || layout.nodes.length === 0) return;
    pendingZoomRef.current = null;

    if (req.kind === 'all') {
      const t = window.setTimeout(() => {
        void fitView({ padding: 0.16, duration: 420 });
      }, 60);
      return () => window.clearTimeout(t);
    }

    const targetIds = new Set<string>([req.clusterId]);
    for (const n of layout.nodes) {
      if (n.data.parentClusterId === req.clusterId) {
        targetIds.add(n.id);
      }
    }
    for (const e of layout.edges) {
      if (targetIds.has(e.source) && layout.nodes.some((n) => n.id === e.target && (n.kind === 'finding' || n.kind === 'followup' || n.kind === 'brain'))) {
        targetIds.add(e.target);
      }
    }
    const existingTargets = Array.from(targetIds).filter((id) => layout.nodes.some((n) => n.id === id));
    if (existingTargets.length === 0) return;

    const t = window.setTimeout(() => {
      void fitView({
        nodes: existingTargets.map((id) => ({ id })),
        padding: 0.24,
        duration: 420,
      });
    }, 80);
    return () => window.clearTimeout(t);
  }, [layout.nodes, layout.edges, expandedClusterIds, expandedRouteIds, fitView]);

  const toggleCluster = useCallback((clusterOrRouteId: string) => {
    if (
      clusterOrRouteId === 'cluster:__cap_overflow__' ||
      clusterOrRouteId.endsWith('::overflow')
    ) {
      return;
    }
    if (clusterOrRouteId.startsWith('cluster:')) {
      setExpandedClusterIds((prev) => {
        const next = new Set(prev);
        if (next.has(clusterOrRouteId)) {
          next.delete(clusterOrRouteId);
          pendingZoomRef.current = { kind: 'all' };
        } else {
          next.add(clusterOrRouteId);
          pendingZoomRef.current = { kind: 'cluster', clusterId: clusterOrRouteId };
        }
        return next;
      });
      return;
    }
    setExpandedRouteIds((prev) => {
      const next = new Set(prev);
      if (next.has(clusterOrRouteId)) {
        next.delete(clusterOrRouteId);
        pendingZoomRef.current = { kind: 'all' };
      } else {
        next.add(clusterOrRouteId);
      }
      return next;
    });
  }, []);

  const collapseAllClusters = useCallback(() => {
    setExpandedClusterIds(new Set());
    setExpandedRouteIds(new Set());
    setSelectedNodeId(null);
    pendingZoomRef.current = { kind: 'all' };
  }, []);

  const handleNodeClick: NodeMouseHandler<ExplorationFlowNode> = useCallback(
    (_event, node) => {
      setSelectedNodeId(node.id);
      if (
        node.data.kind === 'cluster' &&
        node.id !== 'cluster:__cap_overflow__' &&
        !node.id.endsWith('::overflow')
      ) {
        const targetId = node.data.parentClusterId ?? node.id;
        toggleCluster(targetId);
      }
    },
    [toggleCluster],
  );

  const selectedNodeData: GraphNodeData | null = useMemo(() => {
    if (!selectedNodeId) return null;
    return layout.nodes.find((n) => n.id === selectedNodeId)?.data ?? null;
  }, [layout.nodes, selectedNodeId]);

  const handlePlayToggle = () => {
    if (cursor >= activeEvents.length) {
      setCursor(1);
      setPlaying(true);
    } else {
      setPlaying((p) => !p);
    }
  };

  const handleReset = () => {
    setPlaying(false);
    setCursor(Math.min(1, activeEvents.length));
    setSelectedNodeId(null);
    lastFitCountRef.current = 0;
  };

  const handleStep = () => {
    setPlaying(false);
    setCursor((c) => Math.min(activeEvents.length, c + 1));
  };

  const hasFilter = categoryFilter !== 'all' || statusFilter !== 'all' || searchQuery.trim().length > 0;

  return (
    <div className="flex h-[calc(100vh-48px)] flex-col gap-3">
      {/* Header & Playback Controls */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] pb-3">
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-[22px] font-semibold tracking-tight text-neutral-100">
              Exploration Graph
            </h1>
            <span className="font-mono text-[11px] tabular-nums text-neutral-500">
              {layout.renderedNodes} nodes · {layout.totalCaseNodes} cases
              {layout.clusteredRouteCount > 0 ? ` · ${layout.clusteredRouteCount} clusters` : ''}
              {layout.cappedCount > 0 ? ` · +${layout.cappedCount} capped (max ${layout.maxRenderedNodes})` : ''}
              {graphState.inFlightCount > 0 ? ` · ${graphState.inFlightCount} in-flight` : ''}
              {liveProgressMeta.rps > 0 ? ` · ${liveProgressMeta.rps.toFixed(1)} req/s` : ''}
              {sourceMode === 'live' && running && liveProgressMeta.etaMs !== null
                ? ` · ETA ${formatEta(liveProgressMeta.etaMs)}`
                : ''}
            </span>
          </div>
          <p className="mt-0.5 text-[12px] text-neutral-400">
            Animated discovery, probe verdicts, follow-ups, brain proposals, and dead-end branches.
          </p>
        </div>

        {/* Source + Replay Controls */}
        <div className="flex flex-wrap items-center gap-2">
          <label className="sr-only" htmlFor="graph-source-select">
            Graph source
          </label>
          <select
            id="graph-source-select"
            aria-label="Graph source"
            value={sourceMode}
            onChange={(e) => setSourceMode(e.target.value)}
            className="rounded-md border border-[#2a2a2a] bg-[#121212] px-2.5 py-1.5 font-mono text-[11px] text-neutral-200 focus:border-neutral-400 focus:outline-none"
          >
            <option value="demo">Demo Exploration (Animated)</option>
            <option value="live">
              Live Stream ({liveEvents.length} events{running ? ' · active' : ''})
            </option>
            {history.map((h) => (
              <option key={h.id} value={h.id}>
                Replay: {h.label}
              </option>
            ))}
          </select>

          {sourceMode !== 'live' && (
            <div className="flex items-center gap-1 rounded-md border border-[#2a2a2a] bg-[#121212] p-1">
              <button
                type="button"
                onClick={handlePlayToggle}
                aria-label={playing ? 'Pause replay' : 'Play replay'}
                className="inline-flex items-center gap-1 rounded px-2 py-1 text-[11px] font-medium text-neutral-100 hover:bg-[#1e1e1e]"
              >
                {playing ? (
                  <>
                    <Pause className="h-3.5 w-3.5 text-neutral-200" aria-hidden="true" />
                    Pause
                  </>
                ) : (
                  <>
                    <Play className="h-3.5 w-3.5 text-neutral-200" aria-hidden="true" />
                    Play
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={handleStep}
                aria-label="Step one event"
                className="rounded p-1 text-neutral-400 hover:bg-[#1e1e1e] hover:text-neutral-100"
              >
                <SkipForward className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={handleReset}
                aria-label="Reset replay"
                className="rounded p-1 text-neutral-400 hover:bg-[#1e1e1e] hover:text-neutral-100"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
              <select
                aria-label="Replay speed"
                value={speed}
                onChange={(e) => setSpeed(Number(e.target.value))}
                className="ml-1 rounded bg-[#0a0a0a] px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-neutral-300 focus:outline-none"
              >
                {SPEED_OPTIONS.map((s) => (
                  <option key={s} value={s}>
                    {s}x
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>
      </header>

      {/* Filters, Search, Scrubber & Legend */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search
              className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-neutral-500"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Search graph nodes"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search route, payload, rule..."
              className="w-[210px] rounded-md border border-[#2a2a2a] bg-[#121212] py-1.5 pl-8 pr-2.5 text-[12px] text-neutral-100 placeholder:text-neutral-500 focus:border-neutral-400 focus:outline-none"
            />
          </div>

          <select
            aria-label="Filter by category"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="rounded-md border border-[#2a2a2a] bg-[#121212] px-2.5 py-1.5 font-mono text-[11px] text-neutral-200 focus:border-neutral-400 focus:outline-none"
          >
            <option value="all">All categories</option>
            {ALL_CATEGORIES.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-md border border-[#2a2a2a] bg-[#121212] px-2.5 py-1.5 font-mono text-[11px] text-neutral-200 focus:border-neutral-400 focus:outline-none"
          >
            <option value="all">All statuses</option>
            <option value="in-flight">In-flight</option>
            <option value="blocked">Blocked / OK</option>
            <option value="miss">Miss / Finding</option>
            <option value="false-positive">False Positive</option>
            <option value="dead-end">Dead End</option>
          </select>

          <div
            role="group"
            aria-label="Filter presets"
            className="inline-flex items-center rounded-md border border-[#2a2a2a] bg-[#121212] p-0.5"
          >
            {FILTER_PRESETS.map((p) => {
              const active = filterPreset === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => {
                    setFilterPreset(p.id);
                    pendingZoomRef.current = { kind: 'all' };
                  }}
                  aria-pressed={active}
                  className={`whitespace-nowrap rounded px-2 py-1 text-[11px] font-medium transition-colors ${
                    active
                      ? 'bg-[#262626] text-neutral-100'
                      : 'text-neutral-400 hover:text-neutral-200'
                  }`}
                >
                  {p.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => {
              setClusteringEnabled((v) => !v);
              setExpandedRouteIds(new Set());
              setExpandedClusterIds(new Set());
              pendingZoomRef.current = { kind: 'all' };
            }}
            aria-pressed={clusteringEnabled}
            className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-2.5 py-1.5 text-[11px] font-medium transition-colors ${
              clusteringEnabled
                ? 'border-neutral-400/50 bg-[#1e1e1e] text-neutral-100'
                : 'border-[#2a2a2a] bg-[#121212] text-neutral-400 hover:text-neutral-200'
            }`}
          >
            <Layers className="h-3.5 w-3.5" aria-hidden="true" />
            Clusters
          </button>

          <button
            type="button"
            onClick={() => void fitView({ padding: 0.16, duration: 360 })}
            aria-label="Fit graph to view"
            className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-[#2a2a2a] bg-[#121212] px-2.5 py-1.5 text-[11px] text-neutral-300 hover:border-neutral-500"
          >
            <Maximize2 className="h-3.5 w-3.5" aria-hidden="true" />
            Fit
          </button>

          {hasFilter && (
            <span className="font-mono text-[11px] tabular-nums text-neutral-400">
              {layout.matchingCount} matched
            </span>
          )}
        </div>

        {/* Edge legend (unboxed inline typography) */}
        <div className="flex flex-wrap items-center gap-3 font-mono text-[10px] text-neutral-500">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-3.5 bg-neutral-400" aria-hidden="true" />
            discovered-from
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-3.5 bg-neutral-700" aria-hidden="true" />
            tested-on
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-3.5 bg-neutral-200" aria-hidden="true" />
            follow-up-of
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block w-3.5 border-t border-dashed border-neutral-200" aria-hidden="true" />
            proposed-by-brain
          </span>
        </div>
      </div>

      {/* Breadcrumb / Back bar when viewing expanded cluster(s) */}
      {(layout.expandedClusters.length > 0 || expandedClusterIds.size > 0 || expandedRouteIds.size > 0) && (
        <div
          aria-label="Expanded cluster navigation"
          className="flex flex-wrap items-center gap-2 rounded-md border border-[#242424] bg-[#121212] px-2.5 py-1.5"
        >
          <button
            type="button"
            onClick={collapseAllClusters}
            className="inline-flex items-center gap-1.5 rounded border border-[#2e2e2e] bg-[#0a0a0a] px-2 py-1 font-mono text-[11px] text-neutral-200 hover:border-neutral-400 hover:text-white"
          >
            <ArrowLeft className="h-3 w-3" aria-hidden="true" />
            Back to all clusters
          </button>
          {layout.expandedClusters.length > 0 && (
            <span className="font-mono text-[11px] text-neutral-600" aria-hidden="true">
              /
            </span>
          )}
          {layout.expandedClusters.map((item) => (
            <span
              key={item.id}
              className="inline-flex items-center gap-1 rounded border border-[#2a2a2a] bg-[#1a1a1a] pl-2 pr-1 py-0.5 font-mono text-[11px] text-neutral-200"
            >
              <button
                type="button"
                onClick={() => {
                  pendingZoomRef.current = { kind: 'cluster', clusterId: item.id };
                  setSelectedNodeId(item.id);
                  const targetIds = new Set<string>([item.id]);
                  for (const n of layout.nodes) {
                    if (n.data.parentClusterId === item.id) targetIds.add(n.id);
                  }
                  void fitView({
                    nodes: Array.from(targetIds).map((id) => ({ id })),
                    padding: 0.24,
                    duration: 420,
                  });
                  pendingZoomRef.current = null;
                }}
                className="hover:text-white"
              >
                {item.label} ({item.count})
              </button>
              <button
                type="button"
                aria-label={`Collapse ${item.label}`}
                onClick={() => toggleCluster(item.id)}
                className="rounded p-0.5 text-neutral-400 hover:bg-[#2a2a2a] hover:text-neutral-100"
              >
                <X className="h-3 w-3" aria-hidden="true" />
              </button>
            </span>
          ))}
        </div>
      )}

      {/* Replay Timeline Scrubber */}
      {sourceMode !== 'live' && activeEvents.length > 0 && (
        <div className="flex items-center gap-3">
          <input
            type="range"
            aria-label="Replay progress"
            min={0}
            max={activeEvents.length}
            value={cursor}
            onChange={(e) => {
              setPlaying(false);
              setCursor(Number(e.target.value));
            }}
            className="h-1.5 flex-1 cursor-pointer accent-neutral-200"
          />
          <span className="w-[78px] shrink-0 text-right font-mono text-[11px] tabular-nums text-neutral-400">
            {cursor}/{activeEvents.length}
          </span>
        </div>
      )}

      {/* Main Graph Canvas + Optional Slide-in Detail Panel */}
      <div className="pf-graph-canvas relative flex min-h-0 flex-1 overflow-hidden rounded-lg border border-[#242424] bg-[#0a0a0a]">
        <div className="min-w-0 flex-1">
          {sourceMode === 'live' && liveEvents.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center gap-2 p-8 text-center">
              <div className="text-[14px] font-medium text-neutral-300">
                Waiting for live run events
              </div>
              <p className="max-w-md text-[12px] text-neutral-500">
                Start a run in Run Setup to watch routes, probes, findings, and follow-ups stream live — or switch to Demo Exploration above.
              </p>
              <button
                type="button"
                onClick={() => setSourceMode('demo')}
                className="mt-2 rounded-md border border-[#3a3a3a] bg-[#1a1a1a] px-3.5 py-1.5 text-[12px] font-medium text-neutral-100 hover:bg-[#222222]"
              >
                Open Demo Exploration
              </button>
            </div>
          ) : (
            <ReactFlow
              nodes={flowNodes}
              edges={flowEdges}
              nodeTypes={NODE_TYPES}
              onNodeClick={handleNodeClick}
              onPaneClick={() => setSelectedNodeId(null)}
              onlyRenderVisibleElements
              fitView
              fitViewOptions={{ padding: 0.18 }}
              minZoom={0.15}
              maxZoom={2}
              nodesDraggable={false}
              nodesConnectable={false}
            >
              <Background
                variant={BackgroundVariant.Dots}
                gap={24}
                size={1}
                color="#262626"
              />
              <Controls showInteractive={false} />
              {!selectedNodeData && (
                <MiniMap
                  pannable
                  zoomable
                  style={{ width: 164, height: 98, background: '#0e0e0e', border: '1px solid #2e2e2e' }}
                  maskColor="rgba(10, 10, 10, 0.56)"
                  nodeStrokeWidth={2}
                  nodeStrokeColor={(node) => {
                    const data = node.data as GraphNodeData | undefined;
                    if (data?.kind === 'cluster') return '#f5f5f5';
                    if (data?.kind === 'root' || data?.kind === 'host') return '#e5e5e5';
                    if (data?.kind === 'finding') return '#fca5a5';
                    return '#2a2a2a';
                  }}
                  nodeColor={(node) => {
                    const data = node.data as GraphNodeData | undefined;
                    const st = data?.status;
                    if (data?.kind === 'cluster') {
                      if ((data.clusterMissed ?? 0) > 0 || st === 'miss') return '#EF4444';
                      if ((data.clusterFp ?? 0) > 0 || st === 'false-positive') return '#F59E0B';
                      if (st === 'in-flight') return '#E5E5E5';
                      if (st === 'dead-end') return '#525252';
                      return '#10B981';
                    }
                    if (st === 'miss') return '#EF4444';
                    if (st === 'false-positive') return '#F59E0B';
                    if (st === 'blocked') return '#10B981';
                    if (st === 'in-flight') return '#E5E5E5';
                    if (st === 'dead-end') return '#525252';
                    return '#737373';
                  }}
                />
              )}
            </ReactFlow>
          )}
        </div>

        <GraphDetailPanel
          node={selectedNodeData}
          targetUrl={targetOrigin}
          onClose={() => setSelectedNodeId(null)}
          onToggleCluster={toggleCluster}
        />
      </div>
    </div>
  );
}

export function GraphView(props: GraphViewProps) {
  return (
    <ReactFlowProvider>
      <GraphCanvasInner {...props} />
    </ReactFlowProvider>
  );
}
