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
import { Check, ChevronDown, ChevronRight, Copy } from 'lucide-react';
import type { ExecutedCaseResult, RunHistoryEntry, SeverityLevel } from '../../electron/types';
import {
  formatDelta,
  formatDurationMs,
  formatHttpRequest,
  formatPct,
  sortFindingsBySeverity,
} from '../lib/helpers';

interface ResultsViewProps {
  entry: RunHistoryEntry | null;
}

const SEV_COLOR: Record<SeverityLevel, string> = {
  critical: 'text-rose-400',
  high: 'text-orange-400',
  medium: 'text-amber-400',
  low: 'text-slate-400',
};

function barColor(rate: number): string {
  if (rate >= 95) return '#10B981';
  if (rate >= 85) return '#22D3EE';
  if (rate >= 70) return '#F59E0B';
  return '#F43F5E';
}

export function ResultsView({ entry }: ResultsViewProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');
  const [detailTab, setDetailTab] = useState<'findings' | 'coverage'>('findings');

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

  if (!report || !entry) {
    return (
      <div className="rounded-lg border border-[#1E2636] bg-[#101622] p-14 text-center text-[13px] text-slate-500">
        No run report selected yet. Start a scan in Run Setup.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4 border-b border-[#1E2636] pb-5">
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-[24px] font-semibold tracking-tight text-slate-50">Results</h1>
            <span className="font-mono text-[12px] text-slate-500">
              {entry.label} · schema v{report.schemaVersion} · {formatDurationMs(report.durationMs)}
            </span>
          </div>
          <p className="mt-1 text-[13px] text-slate-400">
            Executive summary, per-category block rates, severity-sorted findings with reproduction requests and follow-ups, and coverage matrix.
          </p>
        </div>
        <div className="font-mono text-[11px] text-slate-500 tabular-nums">
          p50 {report.summary.latencyMs.p50}ms · p95 {report.summary.latencyMs.p95}ms · max {report.summary.latencyMs.max}ms
        </div>
      </header>

      {/* Executive Summary Cards */}
      <section className="grid grid-cols-2 gap-4 xl:grid-cols-4" aria-label="Executive summary">
        <div className="rounded-lg border border-[#1E2636] bg-[#101622] px-5 py-4">
          <div className="flex items-center justify-between text-[12px] font-medium text-slate-400">
            <span>Block Rate</span>
            {report.diff?.overallBlockRateDelta !== undefined && report.diff.overallBlockRateDelta !== null && (
              <span
                className={`font-mono text-[11px] tabular-nums ${
                  report.diff.overallBlockRateDelta > 0
                    ? 'text-emerald-400'
                    : report.diff.overallBlockRateDelta < 0
                      ? 'text-rose-400'
                      : 'text-slate-500'
                }`}
              >
                {formatDelta(report.diff.overallBlockRateDelta)}
              </span>
            )}
          </div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-emerald-400">
            {formatPct(report.summary.blockRate)}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-slate-500">
            {report.summary.attacksBlocked}/{report.summary.totalAttacks} attacks blocked
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2636] bg-[#101622] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">False Positives</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-amber-400">
            {report.summary.falsePositives}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-slate-500">
            {formatPct(report.summary.falsePositiveRate)} of {report.summary.totalClean} clean
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2636] bg-[#101622] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">Severity Counts</div>
          <div className="mt-2 flex items-baseline gap-3 font-mono text-[22px] font-semibold leading-none tabular-nums">
            <span className="text-rose-400" title="Critical">
              {report.summary.severityCounts.critical}
              <span className="ml-0.5 text-[11px] font-normal text-slate-500">C</span>
            </span>
            <span className="text-orange-400" title="High">
              {report.summary.severityCounts.high}
              <span className="ml-0.5 text-[11px] font-normal text-slate-500">H</span>
            </span>
            <span className="text-amber-400" title="Medium">
              {report.summary.severityCounts.medium}
              <span className="ml-0.5 text-[11px] font-normal text-slate-500">M</span>
            </span>
            <span className="text-slate-400" title="Low">
              {report.summary.severityCounts.low}
              <span className="ml-0.5 text-[11px] font-normal text-slate-500">L</span>
            </span>
          </div>
          <div className="mt-2.5 font-mono text-[11px] tabular-nums text-slate-500">
            {report.misses.length} missed · {report.falsePositives.length} FP
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2636] bg-[#101622] px-5 py-4">
          <div className="text-[12px] font-medium text-slate-400">Route Coverage</div>
          <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-[#22D3EE]">
            {report.coverageMatrix ? formatPct(report.coverageMatrix.coveragePercent) : '—'}
          </div>
          <div className="mt-2 font-mono text-[11px] tabular-nums text-slate-500">
            {report.coverageMatrix
              ? `${report.coverageMatrix.surfacesTested}/${report.coverageMatrix.surfacesDiscovered} surfaces`
              : 'Enable crawl for matrix'}
          </div>
        </div>
      </section>

      {/* Per-Category Block-Rate Bars */}
      <section className="rounded-lg border border-[#1E2636] bg-[#101622] p-5">
        <div className="mb-4">
          <h2 className="text-[15px] font-semibold text-slate-100">Block Rate by Category</h2>
          <p className="text-[12px] text-slate-500">Sorted lowest first to spotlight rule gaps immediately</p>
        </div>

        <div className="h-[348px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData} layout="vertical" margin={{ top: 4, right: 28, left: 10, bottom: 4 }}>
              <CartesianGrid stroke="#1E2636" strokeDasharray="3 3" horizontal={false} />
              <XAxis
                type="number"
                domain={[0, 100]}
                stroke="#64748B"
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
                stroke="#94A3B8"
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
                  backgroundColor: '#0C1018',
                  border: '1px solid #334155',
                  borderRadius: '6px',
                  fontSize: '12px',
                  fontFamily: 'JetBrains Mono',
                  color: '#E2E8F0',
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

      {/* Findings + Coverage Matrix Tabs */}
      <section className="rounded-lg border border-[#1E2636] bg-[#101622]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E2636] px-5">
          <div className="flex" role="tablist" aria-label="Results detail sections">
            {[
              { id: 'findings' as const, label: 'Findings & Follow-Ups', count: report.misses.length + report.falsePositives.length },
              { id: 'coverage' as const, label: 'Coverage Matrix', count: report.coverageMatrix?.routes.length ?? 0 },
            ].map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={detailTab === tab.id}
                onClick={() => setDetailTab(tab.id)}
                className={`whitespace-nowrap border-b-2 px-4 py-3 text-[13px] font-medium transition-colors ${
                  detailTab === tab.id
                    ? 'border-[#22D3EE] text-slate-100'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
                <span className="ml-1.5 font-mono text-[11px] tabular-nums text-slate-500">{tab.count}</span>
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
                    severityFilter === sev ? 'bg-[#1E2636] text-slate-100' : 'text-slate-500 hover:text-slate-300'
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
                <div className="py-10 text-center text-[13px] text-slate-500">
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
                    <div key={finding.id} className="rounded-md border border-[#1E2636] bg-[#0A0D12]">
                      <button
                        type="button"
                        aria-expanded={expanded}
                        onClick={() => setExpandedId(expanded ? null : finding.id)}
                        className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left hover:bg-[#111826]"
                      >
                        <div className="flex min-w-0 items-center gap-3">
                          {expanded ? (
                            <ChevronDown className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                          ) : (
                            <ChevronRight className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                          )}
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                              <span className={`font-semibold uppercase ${SEV_COLOR[sev]}`}>{sev}</span>
                              <span className="text-slate-600">·</span>
                              <span className="text-slate-400">{finding.category}</span>
                              <span className="text-slate-600">·</span>
                              <span className={isFp ? 'text-amber-300' : 'text-rose-300'}>
                                {isFp ? 'false positive' : 'missed attack'}
                              </span>
                              <span className="text-slate-600">·</span>
                              <span className="tabular-nums text-slate-500">HTTP {finding.statusCode ?? '—'}</span>
                              {linkedFollowUps.length > 0 && (
                                <>
                                  <span className="text-slate-600">·</span>
                                  <span className="text-[#22D3EE]">
                                    {linkedFollowUps.length} follow-up{linkedFollowUps.length === 1 ? '' : 's'}
                                  </span>
                                </>
                              )}
                            </div>
                            <div className="mt-1 truncate text-[13px] font-medium text-slate-100">
                              {finding.name}
                            </div>
                          </div>
                        </div>
                        <span className="shrink-0 font-mono text-[11px] tabular-nums text-slate-500">
                          {finding.variationLabel} · {finding.latencyMs}ms
                        </span>
                      </button>

                      {expanded && (
                        <div className="space-y-4 border-t border-[#1E2636] p-4">
                          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                            <div className="space-y-2.5 text-[12px]">
                              <div className="font-semibold text-slate-200">Evidence &amp; Severity</div>
                              <div className="text-slate-400">{finding.reason}</div>
                              <div className="text-slate-500">{finding.notes}</div>
                              {finding.severity && finding.severity.reasons.length > 0 && (
                                <ul className="list-disc space-y-1 pl-4 text-slate-400">
                                  {finding.severity.reasons.map((r) => (
                                    <li key={r}>{r}</li>
                                  ))}
                                </ul>
                              )}
                              {finding.analysis?.errorMatches && finding.analysis.errorMatches.length > 0 && (
                                <div className="rounded border border-rose-500/30 bg-rose-500/10 p-2.5 font-mono text-[11px] text-rose-200">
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
                              <div className="flex items-center justify-between">
                                <span className="text-[12px] font-semibold text-slate-200">Reproduction Request</span>
                                <button
                                  type="button"
                                  onClick={() => void copyRequest(finding)}
                                  className="inline-flex items-center gap-1 rounded border border-[#1E2636] bg-[#101622] px-2.5 py-1 text-[11px] text-slate-300 hover:border-slate-600"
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
                              <pre className="whitespace-pre-wrap break-all rounded border border-[#1E2636] bg-[#06080C] p-3 font-mono text-[11px] leading-relaxed text-cyan-200">
                                {formatHttpRequest(finding, report.target)}
                              </pre>
                            </div>
                          </div>

                          {linkedFollowUps.length > 0 && (
                            <div className="border-t border-[#1E2636] pt-3">
                              <div className="mb-2 text-[12px] font-semibold text-slate-200">
                                Follow-Up Verification Checks
                              </div>
                              <div className="space-y-2">
                                {linkedFollowUps.map((fu) => (
                                  <div key={fu.id} className="rounded border border-[#1E2636] bg-[#101622] px-3 py-2.5 text-[12px]">
                                    <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                                      <span className="flex items-center gap-2">
                                        <span className={fu.confirmed ? 'font-semibold text-rose-400' : 'text-emerald-400'}>
                                          {fu.confirmed ? 'CONFIRMED' : 'NOT CONFIRMED'}
                                        </span>
                                        <span className="text-slate-600">·</span>
                                        <span className="text-slate-300">{fu.ruleLabel}</span>
                                        <span className="text-slate-600">·</span>
                                        <span className="text-slate-500">{fu.kind}</span>
                                      </span>
                                      <span className="tabular-nums text-slate-500">
                                        HTTP {fu.statusCode ?? '—'} · {fu.latencyMs}ms
                                      </span>
                                    </div>
                                    <div className="mt-1 text-slate-200">{fu.summary}</div>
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
          ) : (
            <div className="space-y-5">
              {!report.coverageMatrix || report.coverageMatrix.routes.length === 0 ? (
                <div className="py-10 text-center text-[13px] text-slate-500">
                  No route coverage matrix recorded for this run. Enable Coverage Crawl in Run Setup.
                </div>
              ) : (
                <>
                  <div className="overflow-x-auto">
                    <table className="w-full border-collapse text-left font-mono text-[12px]">
                      <thead className="border-b border-[#1E2636] text-[10px] uppercase tracking-wider text-slate-500">
                        <tr>
                          <th className="py-2 pr-4 font-medium">Route</th>
                          <th className="py-2 pr-4 font-medium">Status</th>
                          <th className="py-2 pr-4 font-medium">Tested Params</th>
                          <th className="py-2 pr-4 font-medium">Untested Params</th>
                          <th className="py-2 text-right font-medium">Cases</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1E2636]/60">
                        {report.coverageMatrix.routes.map((row) => (
                          <tr key={`${row.method}:${row.path}`}>
                            <td className="py-2.5 pr-4 text-slate-100">
                              <span className="mr-2 text-slate-500">{row.method}</span>
                              {row.path}
                            </td>
                            <td
                              className={`py-2.5 pr-4 capitalize ${
                                row.status === 'tested'
                                  ? 'text-emerald-400'
                                  : row.status === 'partial'
                                    ? 'text-amber-400'
                                    : 'text-rose-400'
                              }`}
                            >
                              {row.status}
                            </td>
                            <td className="py-2.5 pr-4 text-slate-300">
                              {row.paramsTested.length > 0 ? row.paramsTested.join(', ') : '—'}
                            </td>
                            <td className="py-2.5 pr-4 text-slate-500">
                              {row.paramsUntested.length > 0 ? row.paramsUntested.join(', ') : 'none'}
                            </td>
                            <td className="py-2.5 text-right tabular-nums text-slate-400">
                              {row.casesExecuted}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {report.coverageMatrix.untestedSurfaces.length > 0 && (
                    <div className="border-t border-[#1E2636] pt-4">
                      <h3 className="text-[12px] font-semibold text-slate-300">
                        Untested Surfaces ({report.coverageMatrix.untestedSurfaces.length})
                      </h3>
                      <div className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2">
                        {report.coverageMatrix.untestedSurfaces.map((s) => (
                          <div
                            key={`${s.method}:${s.path}:${s.param}`}
                            className="rounded border border-[#1E2636] bg-[#0A0D12] px-3 py-2 font-mono text-[11px] text-slate-400"
                          >
                            <span className="text-rose-400">{s.method}</span> {s.path} · param{' '}
                            <span className="text-slate-100">{s.param}</span> ({s.kind})
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
