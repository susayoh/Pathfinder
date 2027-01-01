import { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, Check, ChevronDown, ChevronRight, Copy, Download, PlusCircle } from 'lucide-react';
import type { ExecutedCaseResult, RunHistoryEntry, SeverityLevel } from '../../electron/types';
import { formatReportMarkdownClient, triggerFileDownload } from '../lib/chain-helpers';
import { promoteFindingToCorpus } from '../lib/client';
import {
  formatDelta,
  formatDurationMs,
  formatHttpRequest,
  formatPct,
  sortFindingsBySeverity,
} from '../lib/helpers';

interface ResultsViewProps {
  entry: RunHistoryEntry | null;
  onOpenBrainTab?: () => void;
  onCorpusPromoted?: () => void;
}

const SEV_COLOR: Record<SeverityLevel, string> = {
  critical: 'text-red-400',
  high: 'text-orange-400',
  medium: 'text-amber-400',
  low: 'text-neutral-400',
};

function barColor(rate: number): string {
  if (rate >= 95) return '#10B981';
  if (rate >= 85) return '#D4D4D4';
  if (rate >= 70) return '#F59E0B';
  return '#EF4444';
}

export function ResultsView({ entry, onOpenBrainTab, onCorpusPromoted }: ResultsViewProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [promotedIds, setPromotedIds] = useState<Record<string, string>>({});
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');
  const [detailTab, setDetailTab] = useState<'findings' | 'coverage' | 'recon' | 'brain' | 'lab'>('findings');

  const report = entry?.report ?? null;

  const sortedFindings = useMemo(() => {
    if (!report) return [];
    const list = sortFindingsBySeverity([...report.misses, ...report.falsePositives]);
    return severityFilter === 'all' ? list : list.filter((f) => f.severity?.level === severityFilter);
  }, [report, severityFilter]);

  const chartData = useMemo(() => {
    if (!report) return [];
    return report.byCategory
      .filter((c) => c.category !== 'clean' && c.blockRate !== null)
      .map((c) => ({
        category: c.category,
        blockRate: c.blockRate ?? 0,
        blocked: c.blocked,
        missed: c.missed,
      }))
      .sort((a, b) => a.blockRate - b.blockRate);
  }, [report]);

  async function copyRequest(finding: ExecutedCaseResult) {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(formatHttpRequest(finding, report.target));
      setCopiedId(finding.id);
      setTimeout(() => setCopiedId((prev) => (prev === finding.id ? null : prev)), 1500);
    } catch {
      // Ignore clipboard failures in restricted environments
    }
  }

  async function handlePromoteFinding(finding: ExecutedCaseResult) {
    setPromotedIds((prev) => ({ ...prev, [finding.id]: 'saving' }));
    try {
      const res = await promoteFindingToCorpus({
        id: finding.baseCaseId || finding.id,
        name: finding.name,
        category: finding.category,
        expectedVerdict: finding.expectedVerdict,
        method: finding.request.method,
        rawPath: finding.request.rawPath,
        headers: finding.request.headers,
        body: finding.request.body,
        notes: finding.notes || finding.reason,
        source: 'finding',
        sourceRef: finding.id,
      });
      setPromotedIds((prev) => ({
        ...prev,
        [finding.id]: res.promotedCount > 0 ? 'promoted' : 'duplicate',
      }));
      onCorpusPromoted?.();
    } catch {
      setPromotedIds((prev) => ({ ...prev, [finding.id]: 'error' }));
    }
  }

  if (!report || !entry) {
    return (
      <div className="rounded-lg border border-[#242424] bg-[#121212] p-14 text-center text-[13px] text-neutral-500">
        No run report selected yet. Start a scan in Run Setup.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4 border-b border-[#242424] pb-5">
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-[24px] font-semibold tracking-tight text-neutral-100">Results</h1>
            <span className="font-mono text-[12px] text-neutral-500">
              {entry.label} · schema v{report.schemaVersion} · {formatDurationMs(report.durationMs)}
            </span>
          </div>
          <p className="mt-1 text-[13px] text-neutral-400">
            Executive summary, per-category block rates, severity-sorted findings with reproduction requests and follow-ups, and coverage matrix.
          </p>
          {report.authorization && (
            <div className="mt-1.5 font-mono text-[11px] text-neutral-500">
              mode={report.authorization.mode}
              {report.authorization.scopeSource ? ` · scope=${report.authorization.scopeSource}` : ''}
              {report.authorization.ticket ? ` · ticket=${report.authorization.ticket}` : ''}
              {' · confirmed '}
              {report.authorization.confirmedAt.replace('T', ' ').slice(0, 19)}Z
              {report.authorization.expiresAt ? ` · expires ${report.authorization.expiresAt.slice(0, 10)}` : ''}
            </div>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <div className="font-mono text-[11px] tabular-nums text-neutral-500">
            p50 {report.summary.latencyMs.p50}ms · p95 {report.summary.latencyMs.p95}ms · max {report.summary.latencyMs.max}ms
          </div>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() =>
                triggerFileDownload(
                  `pathfinder-report-${entry.id.slice(0, 8)}.json`,
                  JSON.stringify(report, null, 2),
                  'application/json',
                )
              }
              className="inline-flex items-center gap-1.5 rounded-md border border-[#2e2e2e] bg-[#121212] px-2.5 py-1.5 text-[11px] text-neutral-200 hover:border-neutral-500"
            >
              <Download className="h-3 w-3" aria-hidden="true" />
              Export JSON
            </button>
            <button
              type="button"
              onClick={() =>
                triggerFileDownload(
                  `pathfinder-report-${entry.id.slice(0, 8)}.md`,
                  formatReportMarkdownClient(report),
                  'text/markdown',
                )
              }
              className="inline-flex items-center gap-1.5 rounded-md border border-[#2e2e2e] bg-[#121212] px-2.5 py-1.5 text-[11px] text-neutral-200 hover:border-neutral-500"
            >
              <Download className="h-3 w-3" aria-hidden="true" />
              Export Markdown
            </button>
          </div>
        </div>
      </header>

      {/* Executive Summary Cards */}
      <section className="grid grid-cols-2 gap-4 xl:grid-cols-4" aria-label="Executive summary">
        <div className="rounded-lg border border-[#242424] bg-[#121212] px-5 py-4">
          <div className="flex items-center justify-between text-[12px] font-medium text-neutral-400">
            <span>Block Rate</span>
            {report.diff?.overallBlockRateDelta !== undefined && report.diff.overallBlockRateDelta !== null && (
              <span
                className={`font-mono text-[11px] tabular-nums ${
                  report.diff.overallBlockRateDelta > 0
                    ? 'text-emerald-400'
                    : report.diff.overallBlockRateDelta < 0
                      ? 'text-red-400'
                      : 'text-neutral-500'
                }`}
              >
                {formatDelta(report.diff.overallBlockRateDelta)}
              </span>
            )}
          </div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-emerald-400">
            {formatPct(report.summary.blockRate)}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-neutral-500">
            {report.summary.attacksBlocked}/{report.summary.totalAttacks} attacks blocked
          </div>
        </div>

        <div className="rounded-lg border border-[#242424] bg-[#121212] px-5 py-4">
          <div className="text-[12px] font-medium text-neutral-400">False Positives</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-amber-400">
            {report.summary.falsePositives}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-neutral-500">
            {formatPct(report.summary.falsePositiveRate)} of {report.summary.totalClean} clean
          </div>
        </div>

        <div className="rounded-lg border border-[#242424] bg-[#121212] px-5 py-4">
          <div className="text-[12px] font-medium text-neutral-400">Severity Counts</div>
          <div className="mt-2 flex items-baseline gap-3 font-mono text-[22px] font-semibold leading-none tabular-nums">
            <span className="text-red-400" title="Critical">
              {report.summary.severityCounts.critical}
              <span className="ml-0.5 text-[11px] font-normal text-neutral-500">C</span>
            </span>
            <span className="text-orange-400" title="High">
              {report.summary.severityCounts.high}
              <span className="ml-0.5 text-[11px] font-normal text-neutral-500">H</span>
            </span>
            <span className="text-amber-400" title="Medium">
              {report.summary.severityCounts.medium}
              <span className="ml-0.5 text-[11px] font-normal text-neutral-500">M</span>
            </span>
            <span className="text-neutral-400" title="Low">
              {report.summary.severityCounts.low}
              <span className="ml-0.5 text-[11px] font-normal text-neutral-500">L</span>
            </span>
          </div>
          <div className="mt-2.5 font-mono text-[11px] tabular-nums text-neutral-500">
            {report.misses.length} missed · {report.falsePositives.length} FP
          </div>
        </div>

        <div className="rounded-lg border border-[#242424] bg-[#121212] px-5 py-4">
          <div className="text-[12px] font-medium text-neutral-400">Route Coverage</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-neutral-100">
            {report.coverageMatrix ? formatPct(report.coverageMatrix.coveragePercent) : '—'}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-neutral-500">
            {report.coverageMatrix
              ? `${report.coverageMatrix.surfacesTested}/${report.coverageMatrix.surfacesDiscovered} surfaces`
              : 'Enable crawl for matrix'}
          </div>
        </div>
      </section>

      {/* Per-Category Block-Rate Bars */}
      <section className="rounded-lg border border-[#242424] bg-[#121212] p-5">
        <div className="mb-4">
          <h2 className="text-[15px] font-semibold text-neutral-100">Block Rate by Category</h2>
          <p className="text-[12px] text-neutral-500">Sorted lowest first to spotlight rule gaps immediately</p>
        </div>

        <div className="h-[348px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} layout="vertical" margin={{ top: 4, right: 28, left: 10, bottom: 4 }}>
              <CartesianGrid stroke="#222222" strokeDasharray="3 3" horizontal={false} />
              <XAxis
                type="number"
                domain={[0, 100]}
                stroke="#737373"
                tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }}
                tickFormatter={(v) => `${v}%`}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                type="category"
                dataKey="category"
                width={165}
                interval={0}
                stroke="#a3a3a3"
                tick={{ fontSize: 11, fontFamily: 'JetBrains Mono' }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip
                formatter={(val: number, _name, item) => [
                  `${val.toFixed(1)}% (${item.payload.blocked}/${item.payload.blocked + item.payload.missed})`,
                  'Block Rate',
                ]}
                contentStyle={{
                  backgroundColor: '#0e0e0e',
                  border: '1px solid #333333',
                  borderRadius: '6px',
                  fontSize: '12px',
                  fontFamily: 'JetBrains Mono',
                  color: '#f5f5f5',
                }}
              />
              <Bar dataKey="blockRate" radius={[0, 3, 3, 0]} isAnimationActive={false}>
                {chartData.map((row) => (
                  <Cell key={row.category} fill={barColor(row.blockRate)} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      {/* Findings + Coverage Matrix + Brain Tabs */}
      <section className="rounded-lg border border-[#242424] bg-[#121212]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] px-5">
          <div className="flex" role="tablist" aria-label="Results detail sections">
            {[
              { id: 'findings' as const, label: 'Findings & Follow-Ups', count: report.misses.length + report.falsePositives.length },
              { id: 'coverage' as const, label: 'Coverage Matrix', count: report.coverageMatrix?.routes.length ?? 0 },
              { id: 'recon' as const, label: 'Network Recon', count: report.recon?.summary.openCount ?? 0 },
              { id: 'brain' as const, label: 'Brain Summary', count: report.brainSummary?.proposalsExecuted ?? 0 },
              {
                id: 'lab' as const,
                label: 'Lab Sessions',
                count: (report.labSessions?.length ?? 0) + (report.chainPlans?.length ?? 0),
              },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={detailTab === tab.id}
                onClick={() => setDetailTab(tab.id)}
                className={`whitespace-nowrap border-b-2 px-4 py-3 text-[13px] font-medium transition-colors ${
                  detailTab === tab.id
                    ? 'border-neutral-100 text-neutral-100'
                    : 'border-transparent text-neutral-400 hover:text-neutral-200'
                }`}
              >
                {tab.label}
                <span className="ml-1.5 font-mono text-[11px] tabular-nums text-neutral-500">{tab.count}</span>
              </button>
            ))}
          </div>

          {detailTab === 'findings' && (
            <div className="flex items-center gap-1 py-2">
              {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`rounded px-2 py-1 font-mono text-[11px] capitalize ${
                    severityFilter === sev ? 'bg-[#222222] text-neutral-100' : 'text-neutral-500 hover:text-neutral-300'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="p-5">
          {detailTab === 'findings' ? (
            <div className="space-y-2.5">
              {sortedFindings.length === 0 ? (
                <div className="py-10 text-center text-[13px] text-neutral-500">
                  No findings match the selected severity filter.
                </div>
              ) : (
                sortedFindings.map((finding) => {
                  const expanded = expandedId === finding.id;
                  const sev = finding.severity?.level ?? 'low';
                  const isFp = finding.failureKind === 'false-positive';
                  const linkedFollowUps =
                    finding.followUps ??
                    (report.followUps ?? []).filter((fu) => fu.parentCaseId === finding.id);

                  return (
                    <div key={finding.id} className="rounded-md border border-[#242424] bg-[#0a0a0a]">
                      <button
                        type="button"
                        aria-expanded={expanded}
                        onClick={() => setExpandedId(expanded ? null : finding.id)}
                        className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left hover:bg-[#151515]"
                      >
                        <div className="flex min-w-0 items-center gap-3">
                          {expanded ? (
                            <ChevronDown className="h-4 w-4 shrink-0 text-neutral-500" aria-hidden="true" />
                          ) : (
                            <ChevronRight className="h-4 w-4 shrink-0 text-neutral-500" aria-hidden="true" />
                          )}
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                              <span className={`font-semibold uppercase ${SEV_COLOR[sev]}`}>{sev}</span>
                              <span className="text-neutral-600">·</span>
                              <span className="text-neutral-400">{finding.category}</span>
                              <span className="text-neutral-600">·</span>
                              <span className={isFp ? 'text-amber-300' : 'text-red-300'}>
                                {isFp ? 'false positive' : 'missed attack'}
                              </span>
                              <span className="text-neutral-600">·</span>
                              <span className="tabular-nums text-neutral-500">HTTP {finding.statusCode ?? '—'}</span>
                              {linkedFollowUps.length > 0 && (
                                <>
                                  <span className="text-neutral-600">·</span>
                                  <span className="text-neutral-300">
                                    {linkedFollowUps.length} follow-up{linkedFollowUps.length === 1 ? '' : 's'}
                                  </span>
                                </>
                              )}
                            </div>
                            <div className="mt-1 truncate text-[13px] font-medium text-neutral-100">
                              {finding.name}
                            </div>
                          </div>
                        </div>
                        <span className="shrink-0 font-mono text-[11px] tabular-nums text-neutral-500">
                          {finding.variationLabel} · {finding.latencyMs}ms
                        </span>
                      </button>

                      {expanded && (
                        <div className="space-y-4 border-t border-[#242424] p-4">
                          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                            <div className="space-y-2.5 text-[12px]">
                              <div className="font-semibold text-neutral-200">Evidence &amp; Severity</div>
                              <div className="text-neutral-400">{finding.reason}</div>
                              <div className="text-neutral-500">{finding.notes}</div>
                              {finding.severity && finding.severity.reasons.length > 0 && (
                                <ul className="list-disc space-y-1 pl-4 text-neutral-400">
                                  {finding.severity.reasons.map((r) => (
                                    <li key={r}>{r}</li>
                                  ))}
                                </ul>
                              )}
                              {finding.analysis?.errorMatches && finding.analysis.errorMatches.length > 0 && (
                                <div className="rounded border border-red-500/30 bg-red-500/10 p-2.5 font-mono text-[11px] text-red-200">
                                  {finding.analysis.errorMatches[0]!.label}: {finding.analysis.errorMatches[0]!.excerpt}
                                </div>
                              )}
                              {finding.analysis?.reflection?.reflected && (
                                <div className="rounded border border-amber-500/30 bg-amber-500/10 p-2.5 font-mono text-[11px] text-amber-200">
                                  Reflected {finding.analysis.reflection.count}× in {finding.analysis.reflection.contexts.join(', ')}
                                </div>
                              )}
                            </div>

                            <div className="space-y-2">
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-[12px] font-semibold text-neutral-200">Reproduction Request</span>
                                <div className="flex items-center gap-2">
                                  <button
                                    type="button"
                                    disabled={promotedIds[finding.id] === 'saving'}
                                    onClick={() => void handlePromoteFinding(finding)}
                                    className="inline-flex items-center gap-1 rounded border border-[#2a2a2a] bg-[#121212] px-2.5 py-1 text-[11px] text-neutral-300 hover:border-neutral-500 disabled:opacity-60"
                                  >
                                    <PlusCircle className="h-3 w-3" aria-hidden="true" />
                                    {promotedIds[finding.id] === 'saving'
                                      ? 'Promoting...'
                                      : promotedIds[finding.id] === 'promoted'
                                        ? 'Promoted'
                                        : promotedIds[finding.id] === 'duplicate'
                                          ? 'Already in Corpus'
                                          : promotedIds[finding.id] === 'error'
                                            ? 'Retry Promote'
                                            : 'Promote to Corpus'}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => void copyRequest(finding)}
                                    className="inline-flex items-center gap-1 rounded border border-[#2a2a2a] bg-[#121212] px-2.5 py-1 text-[11px] text-neutral-300 hover:border-neutral-500"
                                  >
                                    {copiedId === finding.id ? (
                                      <>
                                        <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                                        Copied
                                      </>
                                    ) : (
                                      <>
                                        <Copy className="h-3 w-3" aria-hidden="true" />
                                        Copy HTTP
                                      </>
                                    )}
                                  </button>
                                </div>
                              </div>
                              <pre className="whitespace-pre-wrap break-all rounded border border-[#242424] bg-[#060606] p-3 font-mono text-[11px] leading-relaxed text-neutral-200">
                                {formatHttpRequest(finding, report.target)}
                              </pre>
                            </div>
                          </div>

                          {linkedFollowUps.length > 0 && (
                            <div className="border-t border-[#242424] pt-3">
                              <div className="mb-2 text-[12px] font-semibold text-neutral-200">
                                Follow-Up Verification Checks
                              </div>
                              <div className="space-y-2">
                                {linkedFollowUps.map((fu) => (
                                  <div key={fu.id} className="rounded border border-[#242424] bg-[#121212] px-3 py-2.5 text-[12px]">
                                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                                      <span className="flex items-center gap-2">
                                        <span className={fu.confirmed ? 'font-semibold text-red-400' : 'text-emerald-400'}>
                                          {fu.confirmed ? 'CONFIRMED' : 'NOT CONFIRMED'}
                                        </span>
                                        <span className="text-neutral-600">·</span>
                                        <span className="text-neutral-300">{fu.ruleLabel}</span>
                                        <span className="text-neutral-600">·</span>
                                        <span className="text-neutral-500">{fu.kind}</span>
                                      </span>
                                      <span className="tabular-nums text-neutral-500">
                                        HTTP {fu.statusCode ?? '—'} · {fu.latencyMs}ms
                                      </span>
                                    </div>
                                    <div className="mt-1 text-neutral-200">{fu.summary}</div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          ) : detailTab === 'coverage' ? (
            <div className="space-y-5">
              {!report.coverageMatrix || report.coverageMatrix.routes.length === 0 ? (
                <div className="py-10 text-center text-[13px] text-neutral-500">
                  No route coverage matrix recorded for this run. Enable Coverage Crawl in Run Setup.
                </div>
              ) : (
                <>
                  <div className="overflow-x-auto">
                    <table className="w-full border-collapse text-left font-mono text-[12px]">
                      <thead className="border-b border-[#242424] text-[10px] uppercase tracking-wider text-neutral-500">
                        <tr>
                          <th className="py-2 pr-4 font-medium">Route</th>
                          <th className="py-2 pr-4 font-medium">Status</th>
                          <th className="py-2 pr-4 font-medium">Tested Params</th>
                          <th className="py-2 pr-4 font-medium">Untested Params</th>
                          <th className="py-2 text-right font-medium">Cases</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1e1e1e]">
                        {report.coverageMatrix.routes.map((row) => (
                          <tr key={`${row.method}:${row.path}`}>
                            <td className="py-2.5 pr-4 text-neutral-100">
                              <span className="mr-2 text-neutral-500">{row.method}</span>
                              {row.path}
                            </td>
                            <td
                              className={`py-2.5 pr-4 capitalize ${
                                row.status === 'tested'
                                  ? 'text-emerald-400'
                                  : row.status === 'partial'
                                    ? 'text-amber-400'
                                    : 'text-red-400'
                              }`}
                            >
                              {row.status}
                            </td>
                            <td className="py-2.5 pr-4 text-neutral-300">
                              {row.paramsTested.length > 0 ? row.paramsTested.join(', ') : '—'}
                            </td>
                            <td className="py-2.5 pr-4 text-neutral-500">
                              {row.paramsUntested.length > 0 ? row.paramsUntested.join(', ') : 'none'}
                            </td>
                            <td className="py-2.5 text-right tabular-nums text-neutral-400">
                              {row.casesExecuted}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {report.coverageMatrix.untestedSurfaces.length > 0 && (
                    <div className="border-t border-[#242424] pt-4">
                      <h3 className="text-[12px] font-semibold text-neutral-300">
                        Untested Surfaces ({report.coverageMatrix.untestedSurfaces.length})
                      </h3>
                      <div className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2">
                        {report.coverageMatrix.untestedSurfaces.map((s) => (
                          <div
                            key={`${s.method}:${s.path}:${s.param}`}
                            className="rounded border border-[#242424] bg-[#0a0a0a] px-3 py-2 font-mono text-[11px] text-neutral-400"
                          >
                            <span className="text-red-400">{s.method}</span> {s.path} · param{' '}
                            <span className="text-neutral-100">{s.param}</span> ({s.kind})
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          ) : detailTab === 'brain' ? (
            <div className="space-y-5">
              {!report.brainSummary ? (
                <div className="space-y-3 py-10 text-center text-[13px] text-neutral-500">
                  <div>Brain Mode was disabled for this run.</div>
                  {onOpenBrainTab && (
                    <button
                      type="button"
                      onClick={onOpenBrainTab}
                      className="inline-flex items-center gap-1.5 rounded-md border border-[#2e2e2e] bg-[#0a0a0a] px-3.5 py-1.5 text-[12px] text-neutral-200 hover:border-neutral-400"
                    >
                      Open Brain tab
                      <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  )}
                </div>
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] pb-3 text-[12px]">
                    <div className="space-y-0.5">
                      <div className="font-semibold text-neutral-100">
                        Model-Generated Follow-Up Checks
                      </div>
                      <div className="font-mono text-[11px] text-neutral-400">
                        {report.brainSummary.preset ?? report.brainSummary.provider} / {report.brainSummary.model} · {report.brainSummary.endpoint}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-4 font-mono text-[11px] tabular-nums text-neutral-400">
                      <span>status: <strong className={report.brainSummary.status === 'completed' ? 'text-emerald-400' : 'text-amber-400'}>{report.brainSummary.status}</strong></span>
                      <span>rounds: {report.brainSummary.roundsCompleted}/{report.brainSummary.roundsConfigured}</span>
                      <span>executed: {report.brainSummary.proposalsExecuted}/{report.brainSummary.budget}</span>
                      <span>dropped: {report.brainSummary.proposalsDropped}</span>
                      <span>retries: {report.brainSummary.malformedRetries}</span>
                      {onOpenBrainTab && (
                        <button
                          type="button"
                          onClick={onOpenBrainTab}
                          className="inline-flex items-center gap-1 font-sans text-[12px] text-neutral-200 hover:text-white"
                        >
                          Full log
                          <ArrowRight className="h-3 w-3" aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  </div>

                  {report.brainSummary.error && (
                    <div className="rounded border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[12px] text-amber-200">
                      {report.brainSummary.error}
                    </div>
                  )}

                  {report.brainSummary.records.length > 0 && (
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left font-mono text-[11px]">
                        <thead className="border-b border-[#242424] text-[10px] uppercase tracking-wider text-neutral-500">
                          <tr>
                            <th className="py-2 pr-3 font-medium">ID</th>
                            <th className="py-2 pr-3 font-medium">Request</th>
                            <th className="py-2 pr-3 font-medium">Outcome</th>
                            <th className="py-2 pr-3 font-medium">Rationale</th>
                            <th className="py-2 font-medium">Expected Signal</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#1e1e1e]">
                          {report.brainSummary.records.map((rec) => (
                            <tr key={rec.id} className="align-top">
                              <td className="py-2.5 pr-3 text-neutral-200">
                                <div>{rec.id}</div>
                                <div className="text-[10px] text-neutral-500">R{rec.round} · {rec.category}</div>
                              </td>
                              <td className="max-w-[260px] break-all py-2.5 pr-3 text-neutral-300">
                                <span className="mr-1.5 text-neutral-500">{rec.method}</span>
                                {rec.path}
                              </td>
                              <td className="py-2.5 pr-3">
                                <span className={rec.passed ? 'text-emerald-400' : 'text-red-400'}>
                                  {rec.actualOutcome}
                                </span>
                                <div className="text-[10px] tabular-nums text-neutral-500">
                                  HTTP {rec.statusCode ?? '—'}{rec.severityLevel ? ` · ${rec.severityLevel}` : ''}
                                </div>
                              </td>
                              <td className="max-w-[280px] py-2.5 pr-3 font-sans text-[12px] text-neutral-300">
                                {rec.rationale}
                              </td>
                              <td className="max-w-[220px] py-2.5 font-sans text-[12px] text-neutral-400">
                                {rec.expectedSignal}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {report.brainSummary.dropped.length > 0 && (
                    <div className="border-t border-[#242424] pt-4">
                      <h3 className="text-[12px] font-semibold text-neutral-300">
                        Dropped / Blocked by Safety Rails ({report.brainSummary.dropped.length})
                      </h3>
                      <div className="mt-2 space-y-1.5">
                        {report.brainSummary.dropped.map((d, idx) => (
                          <div
                            key={`${d.round}-${d.method}-${d.path}-${idx}`}
                            className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#242424] bg-[#0a0a0a] px-3 py-2 font-mono text-[11px]"
                          >
                            <span className="text-neutral-400 line-through">
                              {d.method} {d.path}
                            </span>
                            <span className="text-amber-400">{d.reasonCode}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          ) : detailTab === 'recon' ? (
            <div className="space-y-4">
              {!report.recon ? (
                <div className="py-10 text-center text-[13px] text-neutral-500">
                  Network recon was not enabled for this run. Enable Network Recon in Run Setup or run{' '}
                  <span className="font-mono text-neutral-300">pathfinder recon &lt;target&gt;</span>.
                </div>
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] pb-3 text-[12px]">
                    <div className="space-y-0.5">
                      <div className="font-semibold text-neutral-100">
                        Host {report.recon.host}
                      </div>
                      <div className="font-mono text-[11px] text-neutral-400">
                        preset: {report.recon.preset} · {report.recon.portsScanned} ports · {report.recon.durationMs}ms · {report.recon.authorizedBy}
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-4 font-mono text-[11px] tabular-nums text-neutral-400">
                      <span>open: <strong className="text-neutral-100">{report.recon.summary.openCount}</strong></span>
                      <span>closed: {report.recon.summary.closedCount}</span>
                      <span>filtered: {report.recon.summary.filteredCount}</span>
                      <span>exposures: <strong className={report.recon.summary.exposuresCount > 0 ? 'text-red-400' : 'text-emerald-400'}>{report.recon.summary.exposuresCount}</strong></span>
                    </div>
                  </div>

                  {report.recon.services.length > 0 && (
                    <div className="overflow-x-auto">
                      <table className="w-full border-collapse text-left font-mono text-[11px]">
                        <thead className="border-b border-[#242424] text-[10px] uppercase tracking-wider text-neutral-500">
                          <tr>
                            <th className="py-2 pr-3 font-medium">Port</th>
                            <th className="py-2 pr-3 font-medium">Service</th>
                            <th className="py-2 pr-3 font-medium">Product / Version</th>
                            <th className="py-2 pr-3 font-medium">Confidence</th>
                            <th className="py-2 font-medium">Banner</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-[#1e1e1e]">
                          {report.recon.services.map((svc) => (
                            <tr key={svc.port} className="align-top">
                              <td className="py-2 pr-3 tabular-nums text-neutral-100">{svc.port}/tcp</td>
                              <td className="py-2 pr-3 text-neutral-300">{svc.service}</td>
                              <td className="py-2 pr-3 text-neutral-300">
                                {[svc.product, svc.version].filter(Boolean).join(' ') || '—'}
                              </td>
                              <td className="py-2 pr-3 text-neutral-500">{svc.confidence}</td>
                              <td className="max-w-[360px] break-all py-2 text-neutral-400">{svc.banner}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {report.recon.exposures.length > 0 ? (
                    <div className="space-y-2 border-t border-[#242424] pt-4">
                      <h3 className="text-[12px] font-semibold text-neutral-200">
                        Read-Only Service Exposures ({report.recon.exposures.length})
                      </h3>
                      {report.recon.exposures.map((ex) => (
                        <div key={ex.id} className="rounded-md border border-[#242424] bg-[#0a0a0a] px-3.5 py-2.5 text-[12px]">
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                            <span className={`font-semibold uppercase ${SEV_COLOR[ex.severity]}`}>{ex.severity}</span>
                            <span className="text-neutral-600">·</span>
                            <span className="text-neutral-400">{ex.service}:{ex.port}</span>
                            <span className="text-neutral-600">·</span>
                            <span className="text-neutral-500">{ex.check}</span>
                          </div>
                          <div className="mt-1 font-medium text-neutral-100">{ex.title}</div>
                          <div className="mt-1 font-mono text-[11px] text-neutral-400">Evidence: {ex.evidence}</div>
                          <div className="mt-1 text-[11px] text-neutral-500">{ex.remediation}</div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-[12px] text-neutral-500">No read-only service exposures flagged.</div>
                  )}

                  {report.recon.excludedChecks.length > 0 && (
                    <div className="border-t border-[#242424] pt-3 font-mono text-[11px] text-neutral-500">
                      Excluded checks (non-destructive policy): {report.recon.excludedChecks.join(', ')}
                    </div>
                  )}
                </>
              )}
            </div>
          ) : detailTab === 'lab' ? (
            <div className="space-y-4">
              {(!report.labSessions || report.labSessions.length === 0) &&
              (!report.chainPlans || report.chainPlans.length === 0) ? (
                <div className="py-10 text-center text-[13px] text-neutral-500">
                  No lab sessions or chain plans logged to this report yet. Open Lab Session or Chain Planner in Lab / CTF mode and attach them to the active report.
                </div>
              ) : (
                <>
                  {report.chainPlans && report.chainPlans.length > 0 && (
                    <div data-testid="results-chain-plans" className="space-y-3">
                      <h3 className="text-[12px] font-semibold text-neutral-200">
                        Lab Chain Plans ({report.chainPlans.length})
                      </h3>
                      {report.chainPlans.map((plan) => (
                        <div
                          key={plan.id}
                          className="overflow-hidden rounded-md border border-[#242424] bg-[#0a0a0a]"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#242424] bg-[#101010] px-4 py-2.5 text-[12px]">
                            <div className="flex flex-wrap items-center gap-2 font-mono">
                              <span className="font-semibold text-neutral-100">{plan.objective}</span>
                              <span className="text-neutral-600">·</span>
                              <span className="text-neutral-400">plan {plan.id.slice(0, 8)}</span>
                              <span className="text-neutral-600">·</span>
                              <span className="text-neutral-500">session {plan.sessionId}</span>
                            </div>
                            <span className="font-mono text-[11px] tabular-nums text-neutral-300">
                              {plan.executedCount}/{plan.budget} executed
                            </span>
                          </div>
                          <div className="overflow-x-auto">
                            <table className="w-full text-left font-mono text-[11px]">
                              <thead className="border-b border-[#242424] bg-[#121212] text-[10px] uppercase tracking-wider text-neutral-500">
                                <tr>
                                  <th className="px-3 py-2 font-medium">#</th>
                                  <th className="px-3 py-2 font-medium">Step</th>
                                  <th className="px-3 py-2 font-medium">Risk</th>
                                  <th className="px-3 py-2 font-medium">Status</th>
                                  <th className="px-3 py-2 font-medium">Command</th>
                                  <th className="px-3 py-2 font-medium">Outcome</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-[#1d1d1d]">
                                {plan.steps.map((step, idx) => (
                                  <tr key={step.id} className="align-top">
                                    <td className="px-3 py-2 tabular-nums text-neutral-500">{idx + 1}</td>
                                    <td className="px-3 py-2 text-neutral-200">{step.title}</td>
                                    <td className="whitespace-nowrap px-3 py-2">
                                      <span
                                        className={`rounded border px-1.5 py-0.5 text-[10px] ${
                                          step.risk === 'state-changing'
                                            ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                                            : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                                        }`}
                                      >
                                        {step.risk}
                                      </span>
                                    </td>
                                    <td className="whitespace-nowrap px-3 py-2">
                                      <span
                                        className={`rounded border px-1.5 py-0.5 text-[10px] ${
                                          step.status === 'executed'
                                            ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                                            : step.status === 'failed'
                                              ? 'border-red-500/40 bg-red-500/10 text-red-300'
                                              : step.status === 'skipped'
                                                ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                                                : step.status === 'approved'
                                                  ? 'border-sky-500/40 bg-sky-500/10 text-sky-300'
                                                  : 'border-[#2e2e2e] bg-[#161616] text-neutral-400'
                                        }`}
                                      >
                                        {step.status}
                                      </span>
                                    </td>
                                    <td className="break-all px-3 py-2 text-neutral-300">
                                      <code>{step.command}</code>
                                    </td>
                                    <td className="px-3 py-2 text-neutral-300">
                                      {step.output ? (
                                        <details>
                                          <summary className="cursor-pointer text-[10px] text-emerald-400 hover:text-emerald-300">
                                            Captured output
                                          </summary>
                                          <pre className="mt-1 max-h-36 overflow-auto whitespace-pre-wrap break-all rounded border border-[#242424] bg-[#060606] p-2 text-[10px] text-neutral-200">
                                            {step.output}
                                          </pre>
                                        </details>
                                      ) : step.error ? (
                                        <span className="text-[10px] text-neutral-400">{step.error}</span>
                                      ) : (
                                        <span className="text-[10px] text-neutral-600">—</span>
                                      )}
                                    </td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                  {(report.labSessions ?? []).map((session) => (
                  <div key={session.id} className="overflow-hidden rounded-md border border-[#242424] bg-[#0a0a0a]">
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#242424] bg-[#101010] px-4 py-2.5 text-[12px]">
                      <div className="flex flex-wrap items-center gap-2 font-mono">
                        <span className="font-semibold text-neutral-100">{session.id}</span>
                        <span className="text-neutral-600">·</span>
                        <span className="text-neutral-300">{session.mode}</span>
                        <span className="text-neutral-600">·</span>
                        <span className="text-neutral-400">
                          {session.scopedHost}:{session.boundPort ?? session.port}
                        </span>
                        {session.peerAddress && (
                          <>
                            <span className="text-neutral-600">·</span>
                            <span className="text-neutral-500">peer {session.peerAddress}</span>
                          </>
                        )}
                        <span className="rounded border border-[#2e2e2e] bg-[#161616] px-1.5 py-0.5 text-[10px] text-neutral-300">
                          {session.terminationReason ?? session.status}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] tabular-nums text-neutral-500">
                        {formatDurationMs(session.durationMs)} · {session.commandsSent} cmd · TX {session.bytesSent}B / RX {session.bytesReceived}B
                      </div>
                    </div>
                    {session.hostAudit && (
                      <div
                        data-testid="results-host-audit"
                        className="space-y-4 border-b border-[#242424] bg-[#0c0c0c] px-4 py-4"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[12px]">
                            <span className="font-semibold text-neutral-100">Host-Audit Checklist</span>
                            <span
                              className={`rounded border px-1.5 py-0.5 text-[10px] capitalize ${
                                session.hostAudit.status === 'completed'
                                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                                  : session.hostAudit.status === 'partial'
                                    ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                                    : session.hostAudit.status === 'running'
                                      ? 'border-sky-500/40 bg-sky-500/10 text-sky-300'
                                      : 'border-[#2e2e2e] bg-[#161616] text-neutral-400'
                              }`}
                            >
                              {session.hostAudit.status}
                            </span>
                            <span className="tabular-nums text-[11px] text-neutral-400">
                              {session.hostAudit.summary.completedChecks}/{session.hostAudit.summary.totalChecks} checks
                            </span>
                          </div>
                          <span className="font-mono text-[11px] tabular-nums text-neutral-500">
                            {formatDurationMs(session.hostAudit.durationMs)}
                          </span>
                        </div>

                        <div className="grid grid-cols-2 gap-3 rounded-md border border-[#242424] bg-[#0a0a0a] p-3 font-mono text-[11px] sm:grid-cols-3 lg:grid-cols-6">
                          <div>
                            <div className="text-[10px] text-neutral-500">User</div>
                            <div className="mt-0.5 truncate text-neutral-100">{session.hostAudit.summary.user ?? '—'}</div>
                          </div>
                          <div>
                            <div className="text-[10px] text-neutral-500">Hostname</div>
                            <div className="mt-0.5 truncate text-neutral-100">{session.hostAudit.summary.hostname ?? '—'}</div>
                          </div>
                          <div>
                            <div className="text-[10px] text-neutral-500">OS</div>
                            <div className="mt-0.5 truncate text-neutral-100" title={session.hostAudit.summary.os}>
                              {session.hostAudit.summary.os ?? '—'}
                            </div>
                          </div>
                          <div>
                            <div className="text-[10px] text-neutral-500">Interfaces</div>
                            <div className="mt-0.5 tabular-nums text-neutral-100">{session.hostAudit.summary.interfaceCount}</div>
                          </div>
                          <div>
                            <div className="text-[10px] text-neutral-500">Listening Ports</div>
                            <div className="mt-0.5 tabular-nums text-neutral-100">{session.hostAudit.summary.listeningPortCount}</div>
                          </div>
                          <div>
                            <div className="text-[10px] text-neutral-500">Scheduled Tasks</div>
                            <div className="mt-0.5 tabular-nums text-neutral-100">{session.hostAudit.summary.scheduledTaskCount}</div>
                          </div>
                        </div>

                        <div className="overflow-x-auto rounded-md border border-[#242424]">
                          <table className="w-full text-left font-mono text-[11px]">
                            <thead className="border-b border-[#242424] bg-[#121212] text-[10px] uppercase tracking-wider text-neutral-500">
                              <tr>
                                <th className="px-3 py-2 font-medium">Check</th>
                                <th className="px-3 py-2 font-medium">Command</th>
                                <th className="px-3 py-2 font-medium">Status</th>
                                <th className="px-3 py-2 font-medium">Summary</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-[#1d1d1d]">
                              {session.hostAudit.items.map((item) => (
                                <tr key={item.id} className="align-top">
                                  <td className="whitespace-nowrap px-3 py-2 font-medium text-neutral-200">
                                    {item.label}
                                  </td>
                                  <td className="px-3 py-2 text-neutral-400">
                                    <code>{item.command}</code>
                                  </td>
                                  <td className="whitespace-nowrap px-3 py-2">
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
                                  </td>
                                  <td className="px-3 py-2 text-neutral-300">
                                    <div>{item.summary}</div>
                                    {item.rawOutput && (
                                      <details className="mt-1.5">
                                        <summary className="cursor-pointer text-[10px] text-neutral-500 hover:text-neutral-300">
                                          Raw output
                                        </summary>
                                        <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all rounded border border-[#242424] bg-[#060606] p-2 text-[10px] text-neutral-300">
                                          {item.rawOutput}
                                        </pre>
                                      </details>
                                    )}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>

                        {(() => {
                          const ifaceItem = session.hostAudit.items.find((i) => i.id === 'interfaces');
                          const portItem = session.hostAudit.items.find((i) => i.id === 'ports');
                          const taskItem = session.hostAudit.items.find((i) => i.id === 'scheduled_tasks');
                          const interfaces = ifaceItem?.parsed?.interfaces ?? [];
                          const ports = portItem?.parsed?.ports ?? [];
                          const tasks = taskItem?.parsed?.tasks ?? [];
                          if (interfaces.length === 0 && ports.length === 0 && tasks.length === 0) return null;
                          return (
                            <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
                              {interfaces.length > 0 && (
                                <div className="rounded-md border border-[#242424] bg-[#0a0a0a] p-3">
                                  <div className="mb-2 text-[11px] font-semibold text-neutral-200">
                                    Network Interfaces ({interfaces.length})
                                  </div>
                                  <div className="space-y-1.5 font-mono text-[11px]">
                                    {interfaces.map((iface, idx) => (
                                      <div key={`${iface.name}-${idx}`} className="flex flex-wrap items-baseline justify-between gap-2 border-b border-[#191919] pb-1 last:border-b-0 last:pb-0">
                                        <span className="text-neutral-200">{iface.name}</span>
                                        <span className="text-[10px] text-neutral-400">
                                          {iface.state} · {iface.addresses.join(', ') || 'no addr'}
                                        </span>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}
                              {ports.length > 0 && (
                                <div className="rounded-md border border-[#242424] bg-[#0a0a0a] p-3">
                                  <div className="mb-2 text-[11px] font-semibold text-neutral-200">
                                    Listening Ports ({ports.length})
                                  </div>
                                  <div className="space-y-1.5 font-mono text-[11px]">
                                    {ports.map((p, idx) => (
                                      <div key={`${p.proto}-${p.localAddress}-${idx}`} className="flex flex-wrap items-baseline justify-between gap-2 border-b border-[#191919] pb-1 last:border-b-0 last:pb-0">
                                        <span className="text-neutral-200">
                                          {p.proto.toUpperCase()} {p.localAddress}
                                        </span>
                                        <span className="text-[10px] text-neutral-400">{p.state}</span>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}
                              {tasks.length > 0 && (
                                <div className="rounded-md border border-[#242424] bg-[#0a0a0a] p-3">
                                  <div className="mb-2 text-[11px] font-semibold text-neutral-200">
                                    Scheduled Tasks ({tasks.length})
                                  </div>
                                  <ul className="space-y-1 font-mono text-[11px] text-neutral-300">
                                    {tasks.map((task, idx) => (
                                      <li key={`${idx}-${task}`} className="break-all border-b border-[#191919] pb-1 last:border-b-0 last:pb-0">
                                        {task}
                                      </li>
                                    ))}
                                  </ul>
                                </div>
                              )}
                            </div>
                          );
                        })()}
                      </div>
                    )}
                    {session.objectiveChecks && (
                      <div
                        data-testid="results-objective-tracker"
                        className="space-y-3 border-b border-[#242424] bg-[#0c0c0c] px-4 py-4"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2 font-mono text-[12px]">
                            <span className="font-semibold text-neutral-100">Objective Tracker</span>
                            <span
                              className={`rounded border px-1.5 py-0.5 text-[10px] capitalize ${
                                session.objectiveChecks.status === 'completed'
                                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                                  : session.objectiveChecks.status === 'partial'
                                    ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                                    : session.objectiveChecks.status === 'running'
                                      ? 'border-sky-500/40 bg-sky-500/10 text-sky-300'
                                      : 'border-[#2e2e2e] bg-[#161616] text-neutral-400'
                              }`}
                            >
                              {session.objectiveChecks.status}
                            </span>
                            <span className="tabular-nums text-[11px] text-neutral-400">
                              {session.objectiveChecks.summary.found}/{session.objectiveChecks.summary.total} found
                            </span>
                          </div>
                          <span className="font-mono text-[11px] tabular-nums text-neutral-500">
                            {formatDurationMs(session.objectiveChecks.durationMs)}
                          </span>
                        </div>
                        <p className="text-[11px] text-neutral-500">
                          Objective file contents are shown only in the live lab session and are redacted from reports.
                        </p>
                        <div className="overflow-x-auto rounded-md border border-[#242424]">
                          <table className="w-full text-left font-mono text-[11px]">
                            <thead className="border-b border-[#242424] bg-[#121212] text-[10px] uppercase tracking-wider text-neutral-500">
                              <tr>
                                <th className="px-3 py-2 font-medium">File</th>
                                <th className="px-3 py-2 font-medium">Status</th>
                                <th className="px-3 py-2 font-medium">Path</th>
                                <th className="px-3 py-2 text-right font-medium">Size</th>
                                <th className="px-3 py-2 font-medium">Summary</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-[#1d1d1d]">
                              {session.objectiveChecks.items.map((item) => (
                                <tr key={item.fileName} className="align-top">
                                  <td className="whitespace-nowrap px-3 py-2 font-medium text-neutral-200">
                                    {item.fileName}
                                  </td>
                                  <td className="whitespace-nowrap px-3 py-2">
                                    <span
                                      className={`rounded border px-1.5 py-0.5 text-[10px] ${
                                        item.status === 'found'
                                          ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                                          : item.status === 'not-found'
                                            ? 'border-[#2e2e2e] bg-[#161616] text-neutral-400'
                                            : item.status === 'unreadable'
                                              ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                                              : 'border-red-500/40 bg-red-500/10 text-red-300'
                                      }`}
                                    >
                                      {item.status}
                                    </span>
                                  </td>
                                  <td className="px-3 py-2 text-neutral-400">
                                    {item.foundPath ?? '—'}
                                  </td>
                                  <td className="whitespace-nowrap px-3 py-2 text-right tabular-nums text-neutral-400">
                                    {item.byteSize !== undefined ? `${item.byteSize}B` : '—'}
                                  </td>
                                  <td className="px-3 py-2 text-neutral-300">{item.summary}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}
                    <div className="max-h-[260px] overflow-y-auto px-4 py-3 font-mono text-[11px] leading-relaxed">
                      {session.entries.map((entry) => {
                        const cls =
                          entry.direction === 'tx'
                            ? 'text-neutral-100'
                            : entry.direction === 'rx'
                              ? 'text-emerald-300'
                              : entry.direction === 'error'
                                ? 'text-red-300'
                                : 'text-neutral-500';
                        const marker =
                          entry.direction === 'tx' ? '>' : entry.direction === 'rx' ? '<' : entry.direction === 'error' ? '!' : '*';
                        return (
                          <div key={entry.seq} className={`flex items-start gap-2 whitespace-pre-wrap break-all ${cls}`}>
                            <span className="shrink-0 text-neutral-600">{entry.ts.slice(11, 23)}</span>
                            <span className="w-3 shrink-0 text-neutral-500">{marker}</span>
                            <span className="min-w-0 flex-1">{entry.text}</span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ))}
                </>
              )}
            </div>
          ) : null}
        </div>
      </section>
    </div>
  );
}
