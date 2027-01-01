import { Handle, Position, type Node, type NodeProps } from '@xyflow/react';
import {
  AlertOctagon,
  Ban,
  ClipboardCheck,
  Compass,
  Cpu,
  FlaskConical,
  GitBranch,
  Globe,
  Layers,
  Radio,
  Server,
  Sparkles,
} from 'lucide-react';
import type { GraphNodeData, GraphNodeKind, GraphNodeStatus } from '../lib/graph';

export type ExplorationFlowNode = Node<GraphNodeData, 'exploration'>;

const KIND_META: Record<GraphNodeKind, { label: string; icon: typeof Globe; accent: string }> = {
  root: { label: 'Target', icon: Globe, accent: 'text-neutral-100' },
  host: { label: 'Host', icon: Server, accent: 'text-neutral-100' },
  port: { label: 'Port', icon: Radio, accent: 'text-neutral-300' },
  service: { label: 'Service', icon: Cpu, accent: 'text-neutral-200' },
  audit: { label: 'Host Audit', icon: ClipboardCheck, accent: 'text-sky-300' },
  route: { label: 'Route', icon: Compass, accent: 'text-neutral-300' },
  case: { label: 'Test Case', icon: FlaskConical, accent: 'text-neutral-300' },
  cluster: { label: 'Cluster', icon: Layers, accent: 'text-neutral-200' },
  finding: { label: 'Finding', icon: AlertOctagon, accent: 'text-red-400' },
  followup: { label: 'Follow-Up', icon: GitBranch, accent: 'text-neutral-300' },
  brain: { label: 'Brain Proposal', icon: Sparkles, accent: 'text-neutral-100' },
};

const STATUS_STYLE: Record<GraphNodeStatus, { border: string; bg: string; text: string; label: string }> = {
  'in-flight': {
    border: 'border-neutral-200',
    bg: 'bg-[#1a1a1a]',
    text: 'text-neutral-100',
    label: 'in-flight',
  },
  blocked: {
    border: 'border-emerald-500/50',
    bg: 'bg-[#0f1612]',
    text: 'text-emerald-400',
    label: 'blocked',
  },
  miss: {
    border: 'border-red-500/70',
    bg: 'bg-[#1a1010]',
    text: 'text-red-400',
    label: 'miss',
  },
  'false-positive': {
    border: 'border-amber-500/70',
    bg: 'bg-[#1a160e]',
    text: 'text-amber-400',
    label: 'false pos',
  },
  'dead-end': {
    border: 'border-[#333333]',
    bg: 'bg-[#111111]',
    text: 'text-neutral-500',
    label: 'dead end',
  },
  active: {
    border: 'border-[#303030]',
    bg: 'bg-[#121212]',
    text: 'text-neutral-300',
    label: 'mapped',
  },
};

export function ExplorationNode({ data, selected }: NodeProps<ExplorationFlowNode>) {
  const kindMeta = KIND_META[data.kind] ?? KIND_META.case;
  const statusStyle = STATUS_STYLE[data.status] ?? STATUS_STYLE.active;
  const isDeadEnd = data.status === 'dead-end';
  const isInFlight = data.status === 'in-flight';
  const Icon = isDeadEnd ? Ban : kindMeta.icon;

  return (
    <div
      data-testid={`graph-node-${data.kind}`}
      data-status={data.status}
      className={[
        'group relative w-[208px] rounded-lg border px-3 py-2.5 text-left transition-all duration-200',
        statusStyle.border,
        statusStyle.bg,
        selected ? 'ring-2 ring-neutral-200 ring-offset-2 ring-offset-[#0a0a0a]' : '',
        data.highlighted ? 'ring-2 ring-amber-400/80' : '',
        data.dimmed ? 'opacity-25' : 'opacity-100',
        isInFlight ? 'pf-node-inflight' : '',
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {data.kind !== 'root' && (
        <Handle
          type="target"
          position={Position.Top}
          className="!h-2 !w-2 !border-[#0a0a0a] !bg-neutral-500"
        />
      )}

      <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
        <span className={`inline-flex min-w-0 items-center gap-1.5 ${isDeadEnd ? 'text-neutral-500' : kindMeta.accent}`}>
          <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span className="truncate">{kindMeta.label}</span>
        </span>
        <span className={`shrink-0 ${statusStyle.text}`}>
          {data.kind === 'cluster'
            ? data.expanded
              ? 'click to collapse'
              : 'click to expand'
            : data.status === 'blocked' && data.category === 'clean'
              ? 'allowed ok'
              : statusStyle.label}
        </span>
      </div>

      <div
        className={`mt-1.5 truncate text-[12px] font-semibold leading-snug ${
          isDeadEnd ? 'text-neutral-500 line-through decoration-neutral-600' : 'text-neutral-100'
        }`}
        title={data.label}
      >
        {data.label}
      </div>

      {data.subtitle && (
        <div
          className="mt-0.5 truncate font-mono text-[10px] text-neutral-400"
          title={data.subtitle}
        >
          {data.subtitle}
        </div>
      )}

      {data.kind === 'cluster' && typeof data.clusterCount === 'number' && (
        <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 border-t border-[#242424] pt-1.5 font-mono text-[10px] tabular-nums">
          <span className="text-neutral-300">{data.clusterCount} total</span>
          <span className="text-emerald-400">{data.clusterBlocked ?? 0} blk</span>
          <span className={(data.clusterMissed ?? 0) > 0 ? 'text-red-400' : 'text-neutral-500'}>
            {data.clusterMissed ?? 0} miss
          </span>
          {(data.clusterFp ?? 0) > 0 && (
            <span className="text-amber-400">{data.clusterFp} fp</span>
          )}
          {(data.clusterDeadEnd ?? 0) > 0 && (
            <span className="text-neutral-500">{data.clusterDeadEnd} dead</span>
          )}
        </div>
      )}

      <Handle
        type="source"
        position={Position.Bottom}
        className="!h-2 !w-2 !border-[#0a0a0a] !bg-neutral-500"
      />
    </div>
  );
}
