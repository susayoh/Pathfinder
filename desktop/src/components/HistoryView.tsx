import { useEffect, useState } from 'react';
import { Clock, Download, GitCompareArrows, Trash2 } from 'lucide-react';
import type { RegressionDiff, RunHistoryEntry, TargetMemoryTimeline } from '../../electron/types';
import { deleteMemoryTimeline, loadMemoryTimelines } from '../lib/client';
import { formatDateTime, formatDelta, formatPct } from '../lib/helpers';

interface HistoryViewProps {
  history: RunHistoryEntry[];
  selectedId: string;
  onSelect: (id: string) => void;
  onOpenResults: (id: string) => void;
  onDelete: (id: string) => void;
  onClearAll: () => void;
  onComputeDiff: (current: RunHistoryEntry, previous: RunHistoryEntry) => Promise<RegressionDiff>;
}

export function HistoryView({
  history,
  selectedId,
  onSelect,
  onOpenResults,
  onDelete,
  onClearAll,
  onComputeDiff,
}: HistoryViewProps) {
  const currentIdx = Math.max(0, history.findIndex((h) => h.id === selectedId));
  const current = history[currentIdx] ?? null;
  const defaultBaseline = history[currentIdx + 1] ?? null;

  const [baselineId, setBaselineId] = useState<string>(defaultBaseline?.id ?? '');
  const [diff, setDiff] = useState<RegressionDiff | null>(current?.report.diff ?? null);
  const [timelines, setTimelines] = useState<TargetMemoryTimeline[]>([]);

  useEffect(() => {
    void loadMemoryTimelines().then(setTimelines);
  }, [history.length]);

  useEffect(() => {
    setBaselineId(defaultBaseline?.id ?? '');
  }, [current?.id, defaultBaseline?.id]);

  useEffect(() => {
    if (!current) {
      setDiff(null);
      return;
    }
    const base = history.find((h) => h.id === baselineId);
    if (!base || base.id === current.id) {
      setDiff(current.report.diff ?? null);
      return;
    }
    void onComputeDiff(current, base).then(setDiff);
  }, [current, baselineId, history, onComputeDiff]);

  async function handleClearTimeline(targetKey: string) {
    try {
      const next = await deleteMemoryTimeline(targetKey);
      setTimelines(next);
    } catch {
      // Ignore error
    }
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#242424] pb-5">
        <div>
          <h1 className="text-[24px] font-semibold tracking-tight text-neutral-100">History</h1>
          <p className="mt-1 text-[13px] text-neutral-400">
            Past runs persisted locally, baseline comparison selector, and regression highlights.
          </p>
        </div>

        {history.length > 0 && (
          <button
            type="button"
            onClick={onClearAll}
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-[#2a2a2a] bg-[#121212] px-3.5 py-2 text-[12px] font-medium text-neutral-300 hover:border-red-500/40 hover:text-red-300"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            Clear History
          </button>
        )}
      </header>

      {history.length === 0 ? (
        <div className="rounded-lg border border-[#242424] bg-[#121212] p-14 text-center text-[13px] text-neutral-500">
          No run history saved yet. Execute a run in Run Setup to start tracking regressions.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          {/* Past runs list */}
          <section className="space-y-2.5 lg:col-span-5" aria-label="Past runs">
            {history.map((entry) => {
              const active = entry.id === current?.id;
              return (
                <div
                  key={entry.id}
                  className={`rounded-lg border p-4 transition-colors ${
                    active
                      ? 'border-neutral-400/50 bg-[#1a1a1a]'
                      : 'border-[#242424] bg-[#121212] hover:border-[#363636]'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => onSelect(entry.id)}
                      className="min-w-0 flex-1 text-left"
                    >
                      <div className="truncate text-[14px] font-semibold text-neutral-100">
                        {entry.label}
                      </div>
                      <div className="mt-1 font-mono text-[11px] tabular-nums text-neutral-500">
                        {formatDateTime(entry.savedAt)} · {entry.source}
                      </div>
                      <div className="mt-2 flex flex-wrap items-center gap-3 font-mono text-[12px] tabular-nums">
                        <span className="text-emerald-400">
                          {formatPct(entry.report.summary.blockRate)} blocked
                        </span>
                        <span className="text-red-400">
                          {entry.report.misses.length} missed
                        </span>
                        <span className="text-amber-400">
                          {entry.report.falsePositives.length} FP
                        </span>
                      </div>
                    </button>

                    <div className="flex shrink-0 flex-col items-end gap-1.5">
                      <button
                        type="button"
                        onClick={() => onOpenResults(entry.id)}
                        className="rounded border border-[#2e2e2e] bg-[#0a0a0a] px-2.5 py-1 text-[11px] text-neutral-300 hover:border-neutral-400 hover:text-neutral-100"
                      >
                        Open
                      </button>
                      {history.length > 1 && (
                        <button
                          type="button"
                          aria-label={`Delete run ${entry.label}`}
                          onClick={() => onDelete(entry.id)}
                          className="rounded p-1 text-neutral-500 hover:text-red-400"
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </section>

          {/* Diff vs previous run */}
          <section className="rounded-lg border border-[#242424] bg-[#121212] p-5 lg:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] pb-4">
              <div className="flex items-center gap-2">
                <GitCompareArrows className="h-4 w-4 text-neutral-300" aria-hidden="true" />
                <h2 className="text-[15px] font-semibold text-neutral-100">Diff vs Previous Run</h2>
              </div>

              {history.length > 1 && (
                <label className="flex items-center gap-2 text-[12px] text-neutral-400">
                  <span>Baseline:</span>
                  <select
                    value={baselineId}
                    onChange={(e) => setBaselineId(e.target.value)}
                    className="rounded border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-1 font-mono text-[11px] text-neutral-200 focus:border-neutral-400 focus:outline-none"
                  >
                    {history
                      .filter((h) => h.id !== current?.id)
                      .map((h) => (
                        <option key={h.id} value={h.id}>
                          {h.label} ({formatPct(h.report.summary.blockRate)})
                        </option>
                      ))}
                  </select>
                </label>
              )}
            </div>

            {!diff ? (
              <div className="py-14 text-center text-[13px] text-neutral-500">
                Select another run as baseline to compute deltas and regression highlights.
              </div>
            ) : (
              <div className="mt-4 space-y-5">
                <div className="grid grid-cols-2 gap-3 font-mono sm:grid-cols-4">
                  <div className="rounded border border-[#242424] bg-[#0a0a0a] p-3">
                    <div className="text-[11px] text-neutral-500">Block Rate Δ</div>
                    <div
                      className={`mt-1 text-[20px] font-semibold tabular-nums ${
                        (diff.overallBlockRateDelta ?? 0) > 0
                          ? 'text-emerald-400'
                          : (diff.overallBlockRateDelta ?? 0) < 0
                            ? 'text-red-400'
                            : 'text-neutral-300'
                      }`}
                    >
                      {formatDelta(diff.overallBlockRateDelta)}
                    </div>
                  </div>
                  <div className="rounded border border-[#242424] bg-[#0a0a0a] p-3">
                    <div className="text-[11px] text-neutral-500">New Misses</div>
                    <div className={`mt-1 text-[20px] font-semibold tabular-nums ${diff.newMisses.length > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                      {diff.newMisses.length}
                    </div>
                  </div>
                  <div className="rounded border border-[#242424] bg-[#0a0a0a] p-3">
                    <div className="text-[11px] text-neutral-500">Fixed Misses</div>
                    <div className="mt-1 text-[20px] font-semibold tabular-nums text-emerald-400">
                      {diff.fixedMisses.length}
                    </div>
                  </div>
                  <div className="rounded border border-[#242424] bg-[#0a0a0a] p-3">
                    <div className="text-[11px] text-neutral-500">FP Delta</div>
                    <div className="mt-1 text-[20px] font-semibold tabular-nums text-amber-400">
                      +{diff.newFalsePositives.length} / -{diff.fixedFalsePositives.length}
                    </div>
                  </div>
                </div>

                {/* Regression Highlights */}
                {(diff.newMisses.length > 0 || diff.newFalsePositives.length > 0 || diff.fixedMisses.length > 0 || diff.fixedFalsePositives.length > 0) && (
                  <div className="space-y-2">
                    <h3 className="text-[12px] font-semibold text-neutral-300">Regression Highlights</h3>
                    <div className="space-y-1.5 font-mono text-[11px]">
                      {diff.newMisses.map((m) => (
                        <div key={`nm-${m.id}`} className="rounded border border-red-500/30 bg-red-500/[0.07] px-3 py-2 text-red-200">
                          NEW MISS · {m.category} · {m.name}
                        </div>
                      ))}
                      {diff.newFalsePositives.map((fp) => (
                        <div key={`nfp-${fp.id}`} className="rounded border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-amber-200">
                          NEW FP · {fp.category} · {fp.name}
                        </div>
                      ))}
                      {diff.fixedMisses.map((m) => (
                        <div key={`fm-${m.id}`} className="rounded border border-emerald-500/25 bg-emerald-500/[0.06] px-3 py-2 text-emerald-200">
                          FIXED MISS · {m.category} · {m.name}
                        </div>
                      ))}
                      {diff.fixedFalsePositives.map((fp) => (
                        <div key={`ffp-${fp.id}`} className="rounded border border-emerald-500/25 bg-emerald-500/[0.06] px-3 py-2 text-emerald-200">
                          FIXED FP · {fp.category} · {fp.name}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Category Delta Table */}
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse font-mono text-[12px]">
                    <thead className="border-b border-[#242424] text-[10px] uppercase tracking-wider text-neutral-500">
                      <tr>
                        <th className="py-2 text-left font-medium">Category</th>
                        <th className="py-2 text-right font-medium">Previous</th>
                        <th className="py-2 text-right font-medium">Current</th>
                        <th className="py-2 text-right font-medium">Delta</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1e1e1e]">
                      {diff.categoryDeltas
                        .filter((d) => d.previousBlockRate !== null || d.currentBlockRate !== null)
                        .map((d) => (
                          <tr key={d.category}>
                            <td className="py-2 text-neutral-200">{d.category}</td>
                            <td className="py-2 text-right tabular-nums text-neutral-500">
                              {formatPct(d.previousBlockRate)}
                            </td>
                            <td className="py-2 text-right tabular-nums text-neutral-200">
                              {formatPct(d.currentBlockRate)}
                            </td>
                            <td
                              className={`py-2 text-right tabular-nums ${
                                (d.delta ?? 0) > 0
                                  ? 'text-emerald-400'
                                  : (d.delta ?? 0) < 0
                                    ? 'text-red-400'
                                    : 'text-neutral-500'
                              }`}
                            >
                              {formatDelta(d.delta)}
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>
        </div>
      )}

      {/* Persistent Target Memory Timeline */}
      <section className="rounded-lg border border-[#242424] bg-[#121212] p-5" aria-label="Target memory timeline">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#242424] pb-4">
          <div className="flex items-center gap-2">
            <Clock className="h-4 w-4 text-neutral-300" aria-hidden="true" />
            <div>
              <h2 className="text-[15px] font-semibold text-neutral-100">Target Memory Timeline</h2>
              <p className="text-[12px] text-neutral-500">
                Local-only cross-run state (recon history, recurring/resolved findings, and brain proposal outcomes)
              </p>
            </div>
          </div>
          <a
            href="/api/memory/export"
            download="pathfinder-memory.json"
            className="inline-flex items-center gap-1.5 rounded-md border border-[#2e2e2e] bg-[#0a0a0a] px-3 py-1.5 text-[12px] text-neutral-300 hover:border-neutral-400 hover:text-neutral-100"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            Export Memory JSON
          </a>
        </div>

        {timelines.length === 0 ? (
          <div className="py-8 text-center text-[13px] text-neutral-500">
            No persistent target memory recorded yet. Run a Mock-WAF self-test or live scan to begin building history.
          </div>
        ) : (
          <div className="mt-4 space-y-4">
            {timelines.map((tl) => {
              const findings = Object.values(tl.knownFindings);
              const activeCount = findings.filter((f) => f.status === 'active').length;
              const resolvedCount = findings.filter((f) => f.status === 'resolved').length;
              return (
                <div key={tl.targetKey} className="rounded-md border border-[#242424] bg-[#0a0a0a] p-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="font-mono text-[13px] font-semibold text-neutral-100">
                        {tl.targetKey}
                      </div>
                      <div className="mt-1 font-mono text-[11px] tabular-nums text-neutral-500">
                        {tl.runCount} run{tl.runCount === 1 ? '' : 's'} · first {formatDateTime(tl.firstSeenAt)} · last {formatDateTime(tl.lastRunAt)}
                      </div>
                    </div>
                    <div className="flex items-center gap-3 font-mono text-[11px] tabular-nums">
                      <span className="text-red-400">{activeCount} active</span>
                      <span className="text-emerald-400">{resolvedCount} resolved</span>
                      <span className="text-neutral-400">{tl.brainProposals.length} brain checks</span>
                      <button
                        type="button"
                        aria-label={`Clear memory for ${tl.targetKey}`}
                        onClick={() => void handleClearTimeline(tl.targetKey)}
                        className="rounded p-1 text-neutral-500 hover:text-red-400"
                      >
                        <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </div>

                  {tl.runs.length > 0 && (
                    <div className="mt-3 flex flex-wrap gap-2">
                      {tl.runs.slice(0, 6).map((r) => (
                        <div
                          key={r.id}
                          className="rounded border border-[#242424] bg-[#121212] px-2.5 py-1.5 font-mono text-[11px] tabular-nums"
                        >
                          <span className="text-neutral-400">{formatDateTime(r.timestamp)}</span>
                          <span className="mx-1.5 text-neutral-600">·</span>
                          <span className="text-emerald-400">{formatPct(r.blockRate)}</span>
                          <span className="mx-1.5 text-neutral-600">·</span>
                          <span className="text-red-400">{r.findingsCount} findings</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
