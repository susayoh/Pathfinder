import { useState } from 'react';
import { Check, Copy, Layers, X } from 'lucide-react';
import type { GraphNodeData } from '../lib/graph';

interface GraphDetailPanelProps {
  node: GraphNodeData | null;
  targetUrl: string;
  onClose: () => void;
  onToggleCluster?: (routeId: string) => void;
}

function formatNodeRequest(node: GraphNodeData, targetUrl: string): string | null {
  if (!node.request) return null;
  let host = '127.0.0.1:8080';
  try {
    host = new URL(targetUrl).host || host;
  } catch {
    // Keep fallback host
  }
  const lines = [`${node.request.method} ${node.request.rawPath} HTTP/1.1`, `Host: ${host}`];
  for (const h of node.request.headers ?? []) {
    if (h.name.toLowerCase() === 'host') continue;
    lines.push(`${h.name}: ${h.value}`);
  }
  if (node.request.body && node.request.body.length > 0) {
    lines.push('');
    lines.push(node.request.body);
  }
  return lines.join('\n');
}

const STATUS_TEXT_COLOR: Record<GraphNodeData['status'], string> = {
  'in-flight': 'text-neutral-100',
  blocked: 'text-emerald-400',
  miss: 'text-red-400',
  'false-positive': 'text-amber-400',
  'dead-end': 'text-neutral-500',
  active: 'text-neutral-300',
};

const SEV_COLOR: Record<string, string> = {
  critical: 'text-red-400',
  high: 'text-orange-400',
  medium: 'text-amber-400',
  low: 'text-neutral-400',
};

export function GraphDetailPanel({
  node,
  targetUrl,
  onClose,
  onToggleCluster,
}: GraphDetailPanelProps) {
  const [copied, setCopied] = useState(false);

  if (!node) return null;

  const formattedReq = formatNodeRequest(node, targetUrl);

  async function handleCopy() {
    if (!formattedReq) return;
    try {
      await navigator.clipboard.writeText(formattedReq);
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    } catch {
      // Ignore clipboard failures
    }
  }

  return (
    <aside
      aria-label="Node detail panel"
      className="flex w-[340px] shrink-0 flex-col overflow-y-auto border-l border-[#242424] bg-[#0e0e0e] p-5"
    >
      <div className="flex items-start justify-between gap-3 border-b border-[#242424] pb-3.5">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
            <span className="capitalize text-neutral-400">{node.kind}</span>
            <span className="text-neutral-600">·</span>
            <span className={STATUS_TEXT_COLOR[node.status]}>
              {node.status === 'blocked' && node.category === 'clean' ? 'allowed ok' : node.status}
            </span>
            {node.statusCode !== undefined && (
              <>
                <span className="text-neutral-600">·</span>
                <span className="tabular-nums text-neutral-400">HTTP {node.statusCode}</span>
              </>
            )}
          </div>
          <h2 className="mt-1.5 break-words text-[15px] font-semibold leading-snug text-neutral-100">
            {node.label}
          </h2>
          {node.subtitle && (
            <div className="mt-1 font-mono text-[11px] text-neutral-500">{node.subtitle}</div>
          )}
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close detail panel"
          className="rounded p-1 text-neutral-400 hover:bg-[#1e1e1e] hover:text-neutral-100"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="mt-4 space-y-4 text-[12px]">
        {node.kind === 'cluster' && (node.parentClusterId || node.parentRouteId) && onToggleCluster && (
          <button
            type="button"
            onClick={() => onToggleCluster(node.parentClusterId ?? node.parentRouteId!)}
            className="inline-flex w-full items-center justify-center gap-2 rounded-md border border-[#3a3a3a] bg-[#1a1a1a] px-3 py-2 text-[12px] font-medium text-neutral-100 hover:bg-[#222222]"
          >
            <Layers className="h-3.5 w-3.5" aria-hidden="true" />
            {node.expanded ? 'Collapse cluster' : `Expand ${node.clusterCount ?? 0} cases`}
          </button>
        )}

        {(node.category || node.route || node.latencyMs !== undefined || node.variationLabel || node.variationChain) && (
          <dl className="grid grid-cols-2 gap-x-3 gap-y-2 border-b border-[#242424] pb-3.5 font-mono text-[11px]">
            {node.category && (
              <div>
                <dt className="text-neutral-500">Category</dt>
                <dd className="text-neutral-200">{node.category}</dd>
              </div>
            )}
            {node.route && (
              <div>
                <dt className="text-neutral-500">Route</dt>
                <dd className="truncate text-neutral-200" title={node.route}>{node.route}</dd>
              </div>
            )}
            {node.latencyMs !== undefined && (
              <div>
                <dt className="text-neutral-500">Latency</dt>
                <dd className="tabular-nums text-neutral-200">{node.latencyMs}ms</dd>
              </div>
            )}
            {(node.variationLabel || node.variationChain) && (
              <div>
                <dt className="text-neutral-500">Variation</dt>
                <dd className="truncate text-neutral-200" title={node.variationChain ?? node.variationLabel}>
                  {node.variationChain ?? node.variationLabel}
                </dd>
              </div>
            )}
          </dl>
        )}

        {node.severity && (
          <div className="space-y-1.5 border-b border-[#242424] pb-3.5">
            <div className="text-[11px] font-semibold text-neutral-300">Severity</div>
            <div className="flex items-center gap-2 font-mono text-[12px]">
              <span className={`font-semibold uppercase ${SEV_COLOR[node.severity] ?? 'text-neutral-300'}`}>
                {node.severity}
              </span>
              {typeof node.severityScore === 'number' && (
                <span className="tabular-nums text-neutral-500">score {node.severityScore}</span>
              )}
            </div>
            {node.severityReasons && node.severityReasons.length > 0 && (
              <ul className="list-disc space-y-1 pl-4 text-neutral-400">
                {node.severityReasons.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        {node.deadEndReason && (
          <div className="rounded-md border border-[#303030] bg-[#141414] px-3 py-2 text-neutral-300">
            <div className="text-[11px] font-semibold text-neutral-200">Dead-End Reason</div>
            <div className="mt-0.5 text-[12px] text-neutral-400">{node.deadEndReason}</div>
          </div>
        )}

        {node.rationale && (
          <div className="space-y-1">
            <div className="text-[11px] font-semibold text-neutral-300">Rationale &amp; Verdict</div>
            <p className="leading-relaxed text-neutral-400">{node.rationale}</p>
          </div>
        )}

        {(node.command || node.expectedSignal || node.chainRisk || node.stepOutput) && (
          <div className="space-y-2.5 border-t border-[#242424] pt-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] font-semibold text-neutral-300">Chain Step</span>
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                {node.chainRisk && (
                  <span
                    className={`rounded border px-1.5 py-0.5 ${
                      node.chainRisk === 'state-changing'
                        ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                        : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                    }`}
                  >
                    {node.chainRisk}
                  </span>
                )}
                {node.chainStatus && (
                  <span className="rounded border border-[#2e2e2e] bg-[#161616] px-1.5 py-0.5 text-neutral-200">
                    {node.chainStatus}
                  </span>
                )}
              </div>
            </div>
            {node.command && (
              <div className="space-y-1">
                <div className="text-[10px] font-medium uppercase tracking-wider text-neutral-500">Command</div>
                <pre className="whitespace-pre-wrap break-all rounded border border-[#242424] bg-[#060606] p-2 font-mono text-[11px] text-neutral-100">
                  {node.command}
                </pre>
              </div>
            )}
            {node.expectedSignal && (
              <div className="space-y-1">
                <div className="text-[10px] font-medium uppercase tracking-wider text-neutral-500">Expected Signal</div>
                <div className="text-[12px] text-neutral-300">{node.expectedSignal}</div>
              </div>
            )}
            {node.stepOutput && (
              <div className="space-y-1">
                <div className="text-[10px] font-medium uppercase tracking-wider text-neutral-500">Captured Output</div>
                <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded border border-[#242424] bg-[#060606] p-2 font-mono text-[11px] text-neutral-200">
                  {node.stepOutput}
                </pre>
              </div>
            )}
          </div>
        )}

        {node.auditItems && node.auditItems.length > 0 && (
          <div className="space-y-2 border-t border-[#242424] pt-3.5">
            <div className="text-[11px] font-semibold text-neutral-300">
              Host-Audit Checklist ({node.auditItems.length})
            </div>
            <div className="space-y-2">
              {node.auditItems.map((item) => (
                <div
                  key={item.id}
                  className="rounded-md border border-[#242424] bg-[#0a0a0a] p-2.5 font-mono text-[11px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-neutral-200">{item.label}</span>
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[10px] ${
                        item.status === 'ok'
                          ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                          : item.status === 'empty'
                            ? 'border-[#2e2e2e] bg-[#161616] text-neutral-400'
                            : item.status === 'timeout'
                              ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                              : 'border-red-500/40 bg-red-500/10 text-red-300'
                      }`}
                    >
                      {item.status}
                    </span>
                  </div>
                  <div className="mt-1 break-all text-[10px] text-neutral-500">{item.command}</div>
                  <div className="mt-1 text-neutral-300">{item.summary}</div>
                </div>
              ))}
            </div>
          </div>
        )}

        {formattedReq && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold text-neutral-300">Request</span>
              <button
                type="button"
                onClick={() => void handleCopy()}
                className="inline-flex items-center gap-1 rounded border border-[#2a2a2a] bg-[#121212] px-2 py-0.5 text-[11px] text-neutral-300 hover:border-neutral-500"
              >
                {copied ? (
                  <>
                    <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" aria-hidden="true" />
                    Copy
                  </>
                )}
              </button>
            </div>
            <pre className="whitespace-pre-wrap break-all rounded border border-[#242424] bg-[#060606] p-2.5 font-mono text-[11px] leading-relaxed text-neutral-200">
              {formattedReq}
            </pre>
          </div>
        )}

        {node.responseExcerpt && (
          <div className="space-y-1.5">
            <div className="text-[11px] font-semibold text-neutral-300">Response Excerpt</div>
            <pre className="whitespace-pre-wrap break-all rounded border border-[#242424] bg-[#060606] p-2.5 font-mono text-[11px] leading-relaxed text-neutral-300">
              {node.responseExcerpt}
            </pre>
          </div>
        )}
      </div>
    </aside>
  );
}
