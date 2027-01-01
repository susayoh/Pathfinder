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
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Copy,
  Check,
  GitCompareArrows,
  Play,
  Trash2,
} from 'lucide-react';
import {
  ALL_PATHFINDER_CATEGORIES,
  type ExecutedCaseResult,
  type PathfinderProgressEvent,
  type PathfinderRunConfig,
  type ReportHistoryEntry,
  type SeverityLevel,
  type TestCategory,
} from '../../electron/types';
import {
  formatDateTime,
  formatDelta,
  formatHttpRequest,
  formatPct,
  sortFindingsBySeverity,
} from '../lib/helpers';

interface PathfinderViewProps {
  config: PathfinderRunConfig;
  onConfigChange: (next: PathfinderRunConfig) => void;
  running: boolean;
  progress: PathfinderProgressEvent | null;
  error: string | null;
  history: ReportHistoryEntry[];
  selectedHistoryId: string;
  onSelectHistory: (id: string) => void;
  onRunScan: () => void;
  onDeleteHistory: (id: string) => void;
}

const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  critical: 'text-rose-400',
  high: 'text-orange-400',
  medium: 'text-amber-400',
  low: 'text-slate-400',
};

function barColorForRate(rate: number): string {
  if (rate >= 95) return '#10B981';
  if (rate >= 85) return '#38BDF8';
  if (rate >= 70) return '#F59E0B';
  return '#EF4444';
}

export function PathfinderView({
  config,
  onConfigChange,
  running,
  progress,
  error,
  history,
  selectedHistoryId,
  onSelectHistory,
  onRunScan,
  onDeleteHistory,
}: PathfinderViewProps) {
  const [activeTab, setActiveTab] = useState<'findings' | 'coverage' | 'followups' | 'history'>('findings');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');

  const activeEntry = history.find((h) => h.id === selectedHistoryId) ?? history[0] ?? null;
  const report = activeEntry?.report ?? null;

  const sortedFindings = useMemo(() => {
    if (!report) return [];
    const combined: ExecutedCaseResult[] = [...report.misses, ...report.falsePositives];
    const sorted = sortFindingsBySeverity(combined);
    if (severityFilter === 'all') return sorted;
    return sorted.filter((f) => f.severity?.level === severityFilter);
  }, [report, severityFilter]);

  const categoryChartData = useMemo(() => {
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

  function toggleCategory(cat: TestCategory) {
    const exists = config.categories.includes(cat);
    const next = exists
      ? config.categories.filter((c) => c !== cat)
      : [...config.categories, cat];
    onConfigChange({ ...config, categories: next });
  }

  async function copyRepro(finding: ExecutedCaseResult) {
    if (!report) return;
    const text = formatHttpRequest(finding, report.target);
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(finding.id);
      setTimeout(() => setCopiedId((prev) => (prev === finding.id ? null : prev)), 1500);
    } catch {
      // Clipboard API may be unavailable in restricted contexts
    }
  }

  const progressPct =
    progress && progress.total > 0 ? Math.min(100, Math.round((progress.completed / progress.total) * 100)) : 0;

  return (
    <div className="space-y-6">
      {/* Header */}
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1E293B] pb-5">
        <div className="min-w-0">
          <div className="flex items-center gap-3">
            <h1 className="text-[22px] font-semibold tracking-tight text-slate-50">
              Pathfinder
            </h1>
            {report && (
              <span className="font-mono text-[12px] text-slate-500">
                schema v{report.schemaVersion} · {report.summary.totalCases} cases
              </span>
            )}
          </div>
          <p className="mt-1 text-[13px] text-slate-400">
            Adaptive WAF regression testing, evasion retries, response analysis, coverage matrix, and report diffs.
          </p>
        </div>

        <button
          type="button"
          onClick={onRunScan}
          disabled={running || config.categories.length === 0}
          className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-[#38BDF8] px-4 py-2 text-[13px] font-medium text-slate-950 transition-colors hover:bg-[#7DD3FC] disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Play className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
          {running ? 'Running Scan...' : 'Run Scan'}
        </button>
      </header>

      {/* Run Configurator */}
      <section className="rounded-lg border border-[#1E293B] bg-[#111827] p-5" aria-label="Scan configuration">
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <div className="space-y-4 lg:col-span-5">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="block space-y-1">
                <span className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  Run Mode
                </span>
                <select
                  value={config.targetMode}
                  onChange={(e) =>
                    onConfigChange({
                      ...config,
                      targetMode: e.target.value as PathfinderRunConfig['targetMode'],
                    })
                  }
                  className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-3 py-2 text-[13px] text-slate-100 focus:border-[#38BDF8] focus:outline-none"
                >
                  <option value="mock-waf">Mock WAF (Real Engine)</option>
                  <option value="local-target">Local Target URL</option>
                  <option value="demo">Demo Sample Data</option>
                </select>
              </label>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                  Target URL
                </span>
                <input
                  type="text"
                  value={config.targetUrl}
                  onChange={(e) => onConfigChange({ ...config, targetUrl: e.target.value })}
                  disabled={config.targetMode !== 'local-target'}
                  className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-3 py-2 font-mono text-[12px] text-slate-100 disabled:opacity-45 focus:border-[#38BDF8] focus:outline-none"
                  placeholder="http://127.0.0.1:8080"
                />
              </label>
            </div>

            <div>
              <div className="mb-2 text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Pipeline Flags
              </div>
              <div className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-3">
                {[
                  { key: 'variations' as const, label: 'Variations' },
                  { key: 'retryWithTransforms' as const, label: 'Retry transforms' },
                  { key: 'analysis' as const, label: 'Response analysis' },
                  { key: 'followUp' as const, label: 'Follow-up checks' },
                  { key: 'crawl' as const, label: 'Coverage crawl' },
                  { key: 'useXff' as const, label: 'Use XFF headers' },
                ].map((opt) => (
                  <label key={opt.key} className="inline-flex cursor-pointer items-center gap-2 text-[12px] text-slate-300">
                    <input
                      type="checkbox"
                      checked={config[opt.key]}
                      onChange={(e) => onConfigChange({ ...config, [opt.key]: e.target.checked })}
                      className="h-3.5 w-3.5 accent-[#38BDF8]"
                    />
                    <span className="whitespace-nowrap">{opt.label}</span>
                  </label>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-500">Retry Budget</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={config.retryBudget}
                  onChange={(e) => onConfigChange({ ...config, retryBudget: Number(e.target.value) || 0 })}
                  className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-2.5 py-1.5 font-mono text-[12px] tabular-nums text-slate-100 focus:border-[#38BDF8] focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-500">Follow-up Cap</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={config.followUpBudget}
                  onChange={(e) => onConfigChange({ ...config, followUpBudget: Number(e.target.value) || 0 })}
                  className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-2.5 py-1.5 font-mono text-[12px] tabular-nums text-slate-100 focus:border-[#38BDF8] focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-500">Concurrency</span>
                <input
                  type="number"
                  min={1}
                  max={24}
                  value={config.concurrency}
                  onChange={(e) => onConfigChange({ ...config, concurrency: Math.max(1, Number(e.target.value) || 1) })}
                  className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-2.5 py-1.5 font-mono text-[12px] tabular-nums text-slate-100 focus:border-[#38BDF8] focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-500">Fail Severity</span>
                <select
                  value={config.failOnSeverity}
                  onChange={(e) =>
                    onConfigChange({
                      ...config,
                      failOnSeverity: e.target.value as PathfinderRunConfig['failOnSeverity'],
                    })
                  }
                  className="w-full rounded-md border border-[#1E293B] bg-[#0B0F17] px-2 py-1.5 text-[12px] text-slate-100 focus:border-[#38BDF8] focus:outline-none"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="none">None</option>
                </select>
              </label>
            </div>
          </div>

          <div className="border-t border-[#1E293B] pt-4 lg:col-span-7 lg:border-l lg:border-t-0 lg:pl-5 lg:pt-0">
            <div className="mb-2.5 flex items-center justify-between gap-2">
              <span className="text-[11px] font-medium uppercase tracking-wider text-slate-500">
                Corpus Categories ({config.categories.length}/{ALL_PATHFINDER_CATEGORIES.length})
              </span>
              <div className="flex items-center gap-3 text-[11px]">
                <button
                  type="button"
                  onClick={() => onConfigChange({ ...config, categories: [...ALL_PATHFINDER_CATEGORIES] })}
                  className="text-[#38BDF8] hover:text-[#7DD3FC]"
                >
                  Select all
                </button>
                <button
                  type="button"
                  onClick={() => onConfigChange({ ...config, categories: [] })}
                  className="text-slate-400 hover:text-slate-200"
                >
                  Clear
                </button>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-x-3 gap-y-2 sm:grid-cols-3">
              {ALL_PATHFINDER_CATEGORIES.map((cat) => {
                const checked = config.categories.includes(cat);
                return (
                  <label
                    key={cat}
                    className={`flex cursor-pointer items-center gap-2 rounded border px-2.5 py-1.5 font-mono text-[11px] transition-colors ${
                      checked
                        ? 'border-[#38BDF8]/35 bg-[#38BDF8]/[0.07] text-slate-100'
                        : 'border-[#1E293B] bg-[#0B0F17] text-slate-500 hover:text-slate-300'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleCategory(cat)}
                      className="h-3.5 w-3.5 shrink-0 accent-[#38BDF8]"
                    />
                    <span className="truncate">{cat}</span>
                  </label>
                );
              })}
            </div>
          </div>
        </div>

        {(running || progress) && (
          <div className="mt-4 border-t border-[#1E293B] pt-4">
            <div className="flex items-center justify-between gap-3 text-[12px]">
              <span className={progress?.phase === 'failed' ? 'text-rose-400' : 'text-slate-300'}>
                {progress?.message ?? 'Preparing run...'}
              </span>
              <span className="font-mono text-[11px] tabular-nums text-slate-500">
                {progress ? `${progress.completed}/${progress.total} (${progressPct}%)` : '0%'}
              </span>
            </div>
            <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#0B0F17]">
              <div
                className={`h-full transition-all duration-300 ${
                  progress?.phase === 'failed'
                    ? 'bg-rose-500'
                    : progress?.phase === 'completed'
                      ? 'bg-emerald-400'
                      : 'bg-[#38BDF8]'
                }`}
                style={{ width: `${Math.max(progressPct, running ? 8 : 0)}%` }}
              />
            </div>
          </div>
        )}

        {error && (
          <div role="alert" className="mt-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-[12px] text-rose-200">
            {error}
          </div>
        )}
      </section>

      {report ? (
        <>
          {/* Executive Summary KPI Strip */}
          <section className="grid grid-cols-2 gap-4 xl:grid-cols-4" aria-label="Executive summary">
            <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-5 py-4">
              <div className="flex items-center justify-between text-[12px] font-medium text-slate-400">
                <span>Block Rate</span>
                {report.diff?.overallBlockRateDelta !== null && report.diff?.overallBlockRateDelta !== undefined && (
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
              <div className="mt-2 font-mono text-[11px] text-slate-500 tabular-nums">
                {report.summary.attacksBlocked}/{report.summary.totalAttacks} attacks blocked
              </div>
            </div>

            <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-5 py-4">
              <div className="text-[12px] font-medium text-slate-400">False Positives</div>
              <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-amber-400">
                {report.summary.falsePositives}
              </div>
              <div className="mt-2 font-mono text-[11px] text-slate-500 tabular-nums">
                {formatPct(report.summary.falsePositiveRate)} of {report.summary.totalClean} clean
              </div>
            </div>

            <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-5 py-4">
              <div className="text-[12px] font-medium text-slate-400">Findings by Severity</div>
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
              <div className="mt-2.5 font-mono text-[11px] text-slate-500 tabular-nums">
                {report.misses.length} missed · {report.falsePositives.length} FP
              </div>
            </div>

            <div className="rounded-lg border border-[#1E293B] bg-[#111827] px-5 py-4">
              <div className="text-[12px] font-medium text-slate-400">Route Coverage</div>
              <div className="mt-2 font-mono text-[28px] font-semibold leading-none tabular-nums text-[#38BDF8]">
                {report.coverageMatrix ? formatPct(report.coverageMatrix.coveragePercent) : '—'}
              </div>
              <div className="mt-2 font-mono text-[11px] text-slate-500 tabular-nums">
                {report.coverageMatrix
                  ? `${report.coverageMatrix.surfacesTested}/${report.coverageMatrix.surfacesDiscovered} surfaces tested`
                  : 'Enable crawl for matrix'}
              </div>
            </div>
          </section>

          {/* Per-Category Block-Rate Bars */}
          <section className="rounded-lg border border-[#1E293B] bg-[#111827] p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-[14px] font-semibold text-slate-100">
                  Block Rate by Category
                </h2>
                <p className="text-[12px] text-slate-500">
                  Sorted lowest first to surface protection gaps immediately
                </p>
              </div>
              <div className="font-mono text-[11px] text-slate-500">
                p50 {report.summary.latencyMs.p50}ms · p95 {report.summary.latencyMs.p95}ms · max {report.summary.latencyMs.max}ms
              </div>
            </div>

            <div className="h-[348px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={categoryChartData}
                  layout="vertical"
                  margin={{ top: 4, right: 32, left: 10, bottom: 4 }}
                >
                  <CartesianGrid stroke="#1E293B" strokeDasharray="3 3" horizontal={false} />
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
                    width={162}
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
                      backgroundColor: '#0F172A',
                      border: '1px solid #334155',
                      borderRadius: '6px',
                      fontSize: '12px',
                      fontFamily: 'JetBrains Mono',
                      color: '#E2E8F0',
                    }}
                  />
                  <Bar dataKey="blockRate" radius={[0, 3, 3, 0]} isAnimationActive={false}>
                    {categoryChartData.map((entry) => (
                      <Cell key={entry.category} fill={barColorForRate(entry.blockRate)} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </section>

          {/* Detail Tabs */}
          <section className="rounded-lg border border-[#1E293B] bg-[#111827]">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E293B] px-5">
              <div className="flex overflow-x-auto" role="tablist" aria-label="Report detail views">
                {[
                  { id: 'findings' as const, label: 'Findings', count: report.misses.length + report.falsePositives.length },
                  { id: 'coverage' as const, label: 'Coverage Matrix', count: report.coverageMatrix?.routes.length ?? 0 },
                  { id: 'followups' as const, label: 'Follow-Ups', count: report.followUps?.length ?? 0 },
                  { id: 'history' as const, label: 'Report History & Diff', count: history.length },
                ].map((tab) => {
                  const active = activeTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setActiveTab(tab.id)}
                      className={`whitespace-nowrap border-b-2 px-4 py-3 text-[13px] font-medium transition-colors ${
                        active
                          ? 'border-[#38BDF8] text-slate-100'
                          : 'border-transparent text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {tab.label}
                      <span className="ml-1.5 font-mono text-[11px] tabular-nums text-slate-500">
                        {tab.count}
                      </span>
                    </button>
                  );
                })}
              </div>

              {activeTab === 'findings' && (
                <div className="flex items-center gap-1.5 py-2">
                  {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setSeverityFilter(sev)}
                      className={`rounded px-2 py-1 font-mono text-[11px] capitalize transition-colors ${
                        severityFilter === sev
                          ? 'bg-[#1E293B] text-slate-100'
                          : 'text-slate-500 hover:text-slate-300'
                      }`}
                    >
                      {sev}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <div className="p-5">
              {activeTab === 'findings' && (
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
                      return (
                        <div key={finding.id} className="rounded-md border border-[#1E293B] bg-[#0B0F17]">
                          <button
                            type="button"
                            aria-expanded={expanded}
                            onClick={() => setExpandedId(expanded ? null : finding.id)}
                            className="flex w-full items-center justify-between gap-4 px-4 py-3 text-left transition-colors hover:bg-[#131C2E]"
                          >
                            <div className="flex min-w-0 items-center gap-3">
                              {expanded ? (
                                <ChevronDown className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                              ) : (
                                <ChevronRight className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                              )}
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                                  <span className={`font-semibold uppercase ${SEVERITY_COLORS[sev]}`}>
                                    {sev}
                                  </span>
                                  <span className="text-slate-600">·</span>
                                  <span className="text-slate-400">{finding.category}</span>
                                  <span className="text-slate-600">·</span>
                                  <span className={isFp ? 'text-amber-300' : 'text-rose-300'}>
                                    {isFp ? 'false positive' : 'missed attack'}
                                  </span>
                                  <span className="text-slate-600">·</span>
                                  <span className="tabular-nums text-slate-500">
                                    HTTP {finding.statusCode ?? '—'}
                                  </span>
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
                            <div className="space-y-4 border-t border-[#1E293B] px-4 py-4">
                              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                                <div className="space-y-2 text-[12px]">
                                  <div className="font-medium text-slate-300">Evidence &amp; Rationale</div>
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
                                    <div className="rounded border border-rose-500/25 bg-rose-500/10 p-2.5 font-mono text-[11px] text-rose-200">
                                      Error signature: {finding.analysis.errorMatches[0]!.label} — {finding.analysis.errorMatches[0]!.excerpt}
                                    </div>
                                  )}
                                  {finding.analysis?.reflection?.reflected && (
                                    <div className="rounded border border-amber-500/25 bg-amber-500/10 p-2.5 font-mono text-[11px] text-amber-200">
                                      Reflected {finding.analysis.reflection.count}× in context:{' '}
                                      {finding.analysis.reflection.contexts.join(', ')}
                                    </div>
                                  )}
                                </div>

                                <div className="space-y-2">
                                  <div className="flex items-center justify-between">
                                    <span className="text-[12px] font-medium text-slate-300">
                                      Reproduction Request
                                    </span>
                                    <button
                                      type="button"
                                      onClick={() => void copyRepro(finding)}
                                      className="inline-flex items-center gap-1 rounded border border-[#1E293B] bg-[#111827] px-2 py-1 text-[11px] text-slate-300 hover:border-slate-600"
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
                                  <pre className="overflow-x-auto rounded border border-[#1E293B] bg-[#070A10] p-3 font-mono text-[11px] leading-relaxed text-sky-200">
                                    {formatHttpRequest(finding, report.target)}
                                  </pre>
                                </div>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })
                  )}
                </div>
              )}

              {activeTab === 'coverage' && (
                <div className="space-y-5">
                  {!report.coverageMatrix || report.coverageMatrix.routes.length === 0 ? (
                    <div className="py-10 text-center text-[13px] text-slate-500">
                      No route coverage matrix attached to this report. Enable Coverage Crawl and re-run.
                    </div>
                  ) : (
                    <>
                      <div className="overflow-x-auto">
                        <table className="w-full border-collapse text-left font-mono text-[12px]">
                          <thead className="border-b border-[#1E293B] text-[11px] uppercase tracking-wider text-slate-500">
                            <tr>
                              <th className="py-2 pr-4 font-medium">Route</th>
                              <th className="py-2 pr-4 font-medium">Status</th>
                              <th className="py-2 pr-4 font-medium">Params Tested</th>
                              <th className="py-2 pr-4 font-medium">Params Untested</th>
                              <th className="py-2 text-right font-medium">Cases</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#1E293B]/60">
                            {report.coverageMatrix.routes.map((row) => (
                              <tr key={`${row.method}:${row.path}`}>
                                <td className="py-2.5 pr-4 text-slate-200">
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
                        <div className="border-t border-[#1E293B] pt-4">
                          <h3 className="text-[12px] font-semibold text-slate-300">
                            Untested Surfaces ({report.coverageMatrix.untestedSurfaces.length})
                          </h3>
                          <div className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2">
                            {report.coverageMatrix.untestedSurfaces.map((s) => (
                              <div
                                key={`${s.method}:${s.path}:${s.param}`}
                                className="rounded border border-[#1E293B] bg-[#0B0F17] px-3 py-2 font-mono text-[11px] text-slate-400"
                              >
                                <span className="text-rose-400">{s.method}</span> {s.path}{' '}
                                <span className="text-slate-600">·</span> param{' '}
                                <span className="text-slate-200">{s.param}</span>{' '}
                                <span className="text-slate-600">({s.kind})</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}

              {activeTab === 'followups' && (
                <div className="space-y-3">
                  {!report.followUps || report.followUps.length === 0 ? (
                    <div className="py-10 text-center text-[13px] text-slate-500">
                      No follow-up verification checks recorded for this run.
                    </div>
                  ) : (
                    report.followUps.map((fu) => (
                      <div key={fu.id} className="rounded-md border border-[#1E293B] bg-[#0B0F17] p-4">
                        <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                          <div className="flex items-center gap-2">
                            <span className={fu.confirmed ? 'text-rose-400 font-semibold' : 'text-emerald-400'}>
                              {fu.confirmed ? 'CONFIRMED' : 'NOT CONFIRMED'}
                            </span>
                            <span className="text-slate-600">·</span>
                            <span className="text-slate-300">{fu.ruleLabel}</span>
                            <span className="text-slate-600">·</span>
                            <span className="text-slate-500">{fu.kind}</span>
                          </div>
                          <span className="tabular-nums text-slate-500">
                            HTTP {fu.statusCode ?? '—'} · {fu.latencyMs}ms
                          </span>
                        </div>
                        <div className="mt-1.5 text-[13px] text-slate-100">{fu.summary}</div>
                        <div className="mt-1 font-mono text-[11px] text-slate-500">
                          parent: {fu.parentCaseId} · {fu.request.method} {fu.request.rawPath}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              )}

              {activeTab === 'history' && (
                <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                  <div className="space-y-2 lg:col-span-5">
                    {history.map((entry) => {
                      const active = entry.id === activeEntry?.id;
                      return (
                        <div
                          key={entry.id}
                          className={`flex items-center justify-between gap-2 rounded-md border px-3.5 py-2.5 transition-colors ${
                            active
                              ? 'border-[#38BDF8]/40 bg-[#38BDF8]/[0.07]'
                              : 'border-[#1E293B] bg-[#0B0F17] hover:border-slate-700'
                          }`}
                        >
                          <button
                            type="button"
                            onClick={() => onSelectHistory(entry.id)}
                            className="min-w-0 flex-1 text-left"
                          >
                            <div className="truncate text-[13px] font-medium text-slate-100">
                              {entry.label}
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] tabular-nums text-slate-500">
                              {formatDateTime(entry.savedAt)} · {entry.source} · {formatPct(entry.report.summary.blockRate)}
                            </div>
                          </button>

                          {history.length > 1 && (
                            <button
                              type="button"
                              aria-label={`Delete report ${entry.label}`}
                              onClick={() => onDeleteHistory(entry.id)}
                              className="rounded p-1.5 text-slate-500 hover:bg-[#1E293B] hover:text-rose-400"
                            >
                              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>

                  <div className="rounded-md border border-[#1E293B] bg-[#0B0F17] p-4 lg:col-span-7">
                    <div className="flex items-center gap-2 text-[13px] font-semibold text-slate-100">
                      <GitCompareArrows className="h-4 w-4 text-[#38BDF8]" aria-hidden="true" />
                      <span>Diff vs Previous Run</span>
                    </div>

                    {!report.diff ? (
                      <div className="mt-4 text-[12px] text-slate-500">
                        No baseline diff attached to this report. Run another scan to compare deltas.
                      </div>
                    ) : (
                      <div className="mt-4 space-y-4">
                        <div className="grid grid-cols-3 gap-3 font-mono text-[12px]">
                          <div className="rounded border border-[#1E293B] bg-[#111827] p-3">
                            <div className="text-[11px] text-slate-500">Block Rate Δ</div>
                            <div
                              className={`mt-1 text-[18px] font-semibold tabular-nums ${
                                (report.diff.overallBlockRateDelta ?? 0) > 0
                                  ? 'text-emerald-400'
                                  : (report.diff.overallBlockRateDelta ?? 0) < 0
                                    ? 'text-rose-400'
                                    : 'text-slate-300'
                              }`}
                            >
                              {formatDelta(report.diff.overallBlockRateDelta)}
                            </div>
                          </div>
                          <div className="rounded border border-[#1E293B] bg-[#111827] p-3">
                            <div className="text-[11px] text-slate-500">Fixed Misses</div>
                            <div className="mt-1 text-[18px] font-semibold tabular-nums text-emerald-400">
                              +{report.diff.fixedMisses.length}
                            </div>
                          </div>
                          <div className="rounded border border-[#1E293B] bg-[#111827] p-3">
                            <div className="text-[11px] text-slate-500">New Regressions</div>
                            <div
                              className={`mt-1 text-[18px] font-semibold tabular-nums ${
                                report.diff.newMisses.length + report.diff.newFalsePositives.length > 0
                                  ? 'text-rose-400'
                                  : 'text-emerald-400'
                              }`}
                            >
                              {report.diff.newMisses.length + report.diff.newFalsePositives.length}
                            </div>
                          </div>
                        </div>

                        <div className="overflow-x-auto">
                          <table className="w-full border-collapse font-mono text-[11px]">
                            <thead className="border-b border-[#1E293B] text-slate-500">
                              <tr>
                                <th className="py-1.5 text-left font-medium">Category</th>
                                <th className="py-1.5 text-right font-medium">Previous</th>
                                <th className="py-1.5 text-right font-medium">Current</th>
                                <th className="py-1.5 text-right font-medium">Delta</th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-[#1E293B]/60">
                              {report.diff.categoryDeltas
                                .filter((d) => d.delta !== null && d.delta !== 0)
                                .map((d) => (
                                  <tr key={d.category}>
                                    <td className="py-1.5 text-slate-200">{d.category}</td>
                                    <td className="py-1.5 text-right tabular-nums text-slate-500">
                                      {formatPct(d.previousBlockRate)}
                                    </td>
                                    <td className="py-1.5 text-right tabular-nums text-slate-200">
                                      {formatPct(d.currentBlockRate)}
                                    </td>
                                    <td
                                      className={`py-1.5 text-right tabular-nums ${
                                        (d.delta ?? 0) > 0 ? 'text-emerald-400' : 'text-rose-400'
                                      }`}
                                    >
                                      {formatDelta(d.delta)}
                                    </td>
                                  </tr>
                                ))}
                            </tbody>
                          </table>
                          {report.diff.categoryDeltas.filter((d) => d.delta !== null && d.delta !== 0).length === 0 && (
                            <div className="py-4 text-center text-[12px] text-slate-500">
                              No category rate changes vs baseline.
                            </div>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>
          </section>
        </>
      ) : (
        <section className="rounded-lg border border-[#1E293B] bg-[#111827] p-12 text-center">
          <AlertTriangle className="mx-auto h-7 w-7 text-slate-500" aria-hidden="true" />
          <div className="mt-3 text-[14px] font-medium text-slate-200">No reports loaded yet</div>
          <div className="mt-1 text-[13px] text-slate-500">
            Click Run Scan above to execute Pathfinder against the built-in Mock WAF or sample data.
          </div>
        </section>
      )}
    </div>
  );
}
