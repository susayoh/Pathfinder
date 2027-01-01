import { useEffect, useState } from 'react';
import { GitCompareArrows, Trash2 } from 'lucide-react';
import type { RegressionDiff, RunHistoryEntry } from '../../electron/types';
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

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1E2636] pb-5">
        <div>
          <h1 className="text-[24px] font-semibold tracking-tight text-slate-50">History</h1>
          <p className="mt-1 text-[13px] text-slate-400">
            Past runs persisted locally, baseline comparison selector, and regression highlights.
          </p>
        </div>

        {history.length > 0 && (
          <button
            type="button"
            onClick={onClearAll}
            className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md border border-[#1E2636] bg-[#101622] px-3.5 py-2 text-[12px] font-medium text-slate-300 hover:border-rose-500/40 hover:text-rose-300"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            Clear History
          </button>
        )}
      </header>

      {history.length === 0 ? (
        <div className="rounded-lg border border-[#1E2636] bg-[#101622] p-14 text-center text-[13px] text-slate-500">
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
                      ? 'border-[#22D3EE]/45 bg-[#22D3EE]/[0.06]'
                      : 'border-[#1E2636] bg-[#101622] hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => onSelect(entry.id)}
                      className="min-w-0 flex-1 text-left"
                    >
                      <div className="truncate text-[14px] font-semibold text-slate-100">
                        {entry.label}
                      </div>
                      <div className="mt-1 font-mono text-[11px] tabular-nums text-slate-500">
                        {formatDateTime(entry.savedAt)} · {entry.source}
                      </div>
                      <div className="mt-2 flex flex-wrap items-center gap-3 font-mono text-[12px] tabular-nums">
                        <span className="text-emerald-400">
                          {formatPct(entry.report.summary.blockRate)} blocked
                        </span>
                        <span className="text-rose-400">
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
                        className="rounded border border-[#1E2636] bg-[#0A0D12] px-2.5 py-1 text-[11px] text-slate-300 hover:border-[#22D3EE]/50 hover:text-[#22D3EE]"
                      >
                        Open
                      </button>
                      {history.length > 1 && (
                        <button
                          type="button"
                          aria-label={`Delete run ${entry.label}`}
                          onClick={() => onDelete(entry.id)}
                          className="rounded p-1 text-slate-500 hover:text-rose-400"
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
          <section className="rounded-lg border border-[#1E2636] bg-[#101622] p-5 lg:col-span-7">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E2636] pb-4">
              <div className="flex items-center gap-2">
                <GitCompareArrows className="h-4 w-4 text-[#22D3EE]" aria-hidden="true" />
                <h2 className="text-[15px] font-semibold text-slate-100">Diff vs Previous Run</h2>
              </div>

              {history.length > 1 && (
                <label className="flex items-center gap-2 text-[12px] text-slate-400">
                  <span>Baseline:</span>
                  <select
                    value={baselineId}
                    onChange={(e) => setBaselineId(e.target.value)}
                    className="rounded border border-[#1E2636] bg-[#0A0D12] px-2.5 py-1 font-mono text-[11px] text-slate-200 focus:border-[#22D3EE] focus:outline-none"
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
              <div className="py-14 text-center text-[13px] text-slate-500">
                Select another run as baseline to compute deltas and regression highlights.
              </div>
            ) : (
              <div className="mt-4 space-y-5">
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 font-mono">
                  <div className="rounded border border-[#1E2636] bg-[#0A0D12] p-3">
                    <div className="text-[11px] text-slate-500">Block Rate Δ</div>
                    <div
                      className={`mt-1 text-[20px] font-semibold tabular-nums ${
                        (diff.overallBlockRateDelta ?? 0) > 0
                          ? 'text-emerald-400'
                          : (diff.overallBlockRateDelta ?? 0) < 0
                            ? 'text-rose-400'
                            : 'text-slate-300'
                      }`}
                    >
                      {formatDelta(diff.overallBlockRateDelta)}
                    </div>
                  </div>
                  <div className="rounded border border-[#1E2636] bg-[#0A0D12] p-3">
                    <div className="text-[11px] text-slate-500">New Misses</div>
                    <div className={`mt-1 text-[20px] font-semibold tabular-nums ${diff.newMisses.length > 0 ? 'text-rose-400' : 'text-emerald-400'}`}>
                      {diff.newMisses.length}
                    </div>
                  </div>
                  <div className="rounded border border-[#1E2636] bg-[#0A0D12] p-3">
                    <div className="text-[11px] text-slate-500">Fixed Misses</div>
                    <div className="mt-1 text-[20px] font-semibold tabular-nums text-emerald-400">
                      {diff.fixedMisses.length}
                    </div>
                  </div>
                  <div className="rounded border border-[#1E2636] bg-[#0A0D12] p-3">
                    <div className="text-[11px] text-slate-500">FP Delta</div>
                    <div className="mt-1 text-[20px] font-semibold tabular-nums text-amber-400">
                      +{diff.newFalsePositives.length} / -{diff.fixedFalsePositives.length}
                    </div>
                  </div>
                </div>

                {/* Regression Highlights */}
                {(diff.newMisses.length > 0 || diff.newFalsePositives.length > 0 || diff.fixedMisses.length > 0 || diff.fixedFalsePositives.length > 0) && (
                  <div className="space-y-2">
                    <h3 className="text-[12px] font-semibold text-slate-300">Regression Highlights</h3>
                    <div className="space-y-1.5 font-mono text-[11px]">
                      {diff.newMisses.map((m) => (
                        <div key={`nm-${m.id}`} className="rounded border border-rose-500/30 bg-rose-500/[0.08] px-3 py-2 text-rose-200">
                          NEW MISS · {m.category} · {m.name}
                        </div>
                      ))}
                      {diff.newFalsePositives.map((fp) => (
                        <div key={`nfp-${fp.id}`} className="rounded border border-amber-500/30 bg-amber-500/[0.08] px-3 py-2 text-amber-200">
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
                    <thead className="border-b border-[#1E2636] text-[10px] uppercase tracking-wider text-slate-500">
                      <tr>
                        <th className="py-2 text-left font-medium">Category</th>
                        <th className="py-2 text-right font-medium">Previous</th>
                        <th className="py-2 text-right font-medium">Current</th>
                        <th className="py-2 text-right font-medium">Delta</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E2636]/60">
                      {diff.categoryDeltas
                        .filter((d) => d.previousBlockRate !== null || d.currentBlockRate !== null)
                        .map((d) => (
                          <tr key={d.category}>
                            <td className="py-2 text-slate-200">{d.category}</td>
                            <td className="py-2 text-right tabular-nums text-slate-500">
                              {formatPct(d.previousBlockRate)}
                            </td>
                            <td className="py-2 text-right tabular-nums text-slate-200">
                              {formatPct(d.currentBlockRate)}
                            </td>
                            <td
                              className={`py-2 text-right tabular-nums ${
                                (d.delta ?? 0) > 0
                                  ? 'text-emerald-400'
                                  : (d.delta ?? 0) < 0
                                    ? 'text-rose-400'
                                    : 'text-slate-500'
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
    </div>
  );
}
