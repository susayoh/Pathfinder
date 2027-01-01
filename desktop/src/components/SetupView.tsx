import { AlertTriangle, FolderOpen, Play } from 'lucide-react';
import {
  ALL_CATEGORIES,
  type CorpusPayload,
  type RunConfig,
  type RunMode,
  type TestCategory,
} from '../../electron/types';
import { isLoopbackTarget } from '../lib/helpers';

interface SetupViewProps {
  config: RunConfig;
  corpus: CorpusPayload;
  repoPath: string;
  onRepoPathChange: (path: string) => void;
  onConfigChange: (next: RunConfig) => void;
  onPickSessionConfig: () => void;
  onPickScopeFile: () => void;
  onStartRun: () => void;
  running: boolean;
  error: string | null;
}

export function SetupView({
  config,
  corpus,
  repoPath,
  onRepoPathChange,
  onConfigChange,
  onPickSessionConfig,
  onPickScopeFile,
  onStartRun,
  running,
  error,
}: SetupViewProps) {
  const urlCheck = isLoopbackTarget(config.targetUrl);
  const showNonLocalhostWarning =
    (config.mode === 'live' || config.mode === 'dry-run') && urlCheck.valid && !urlCheck.isLoopback;

  const selectedCaseCount = config.categories.reduce(
    (sum, cat) => sum + (corpus.byCategory[cat] ?? 0),
    0,
  );

  function toggleCategory(cat: TestCategory) {
    const exists = config.categories.includes(cat);
    const next = exists
      ? config.categories.filter((c) => c !== cat)
      : [...config.categories, cat];
    onConfigChange({ ...config, categories: next });
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1E2636] pb-5">
        <div>
          <h1 className="text-[24px] font-semibold tracking-tight text-slate-50">Run Setup</h1>
          <p className="mt-1 text-[13px] text-slate-400">
            Configure target URL, corpus categories, evasion retries, analysis, sessions, and safety limits.
          </p>
        </div>

        <button
          type="button"
          onClick={onStartRun}
          disabled={running || config.categories.length === 0 || (showNonLocalhostWarning && !config.scopeFilePath.trim())}
          className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-[#22D3EE] px-4 py-2 text-[13px] font-semibold text-slate-950 transition-colors hover:bg-[#67E8F9] disabled:cursor-not-allowed disabled:opacity-45"
        >
          <Play className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
          {running ? 'Running...' : 'Start Run'}
        </button>
      </header>

      {error && (
        <div role="alert" className="rounded-md border border-rose-500/35 bg-rose-500/10 px-4 py-3 text-[13px] text-rose-200">
          {error}
        </div>
      )}

      {/* Target & Safety */}
      <section className="rounded-lg border border-[#1E2636] bg-[#101622] p-5">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-12">
          <label className="block space-y-1.5 md:col-span-4">
            <span className="text-[12px] font-medium text-slate-300">Run Mode</span>
            <select
              value={config.mode}
              onChange={(e) => onConfigChange({ ...config, mode: e.target.value as RunMode })}
              className="w-full rounded-md border border-[#1E2636] bg-[#0A0D12] px-3 py-2 text-[13px] text-slate-100 focus:border-[#22D3EE] focus:outline-none"
            >
              <option value="demo">Demo Mode (Sample Data)</option>
              <option value="mock-waf">Mock WAF Self-Test (Real Engine)</option>
              <option value="live">Live Target URL</option>
              <option value="dry-run">Dry Run (No Sockets)</option>
            </select>
          </label>

          <label className="block space-y-1.5 md:col-span-5">
            <span className="text-[12px] font-medium text-slate-300">Target URL</span>
            <input
              type="text"
              value={config.targetUrl}
              onChange={(e) => onConfigChange({ ...config, targetUrl: e.target.value })}
              placeholder="http://127.0.0.1:8080"
              className="w-full rounded-md border border-[#1E2636] bg-[#0A0D12] px-3 py-2 font-mono text-[13px] text-slate-100 focus:border-[#22D3EE] focus:outline-none"
            />
          </label>

          <label className="block space-y-1.5 md:col-span-3">
            <span className="text-[12px] font-medium text-slate-300">Fail Severity</span>
            <select
              value={config.failOnSeverity}
              onChange={(e) =>
                onConfigChange({ ...config, failOnSeverity: e.target.value as RunConfig['failOnSeverity'] })
              }
              className="w-full rounded-md border border-[#1E2636] bg-[#0A0D12] px-3 py-2 text-[13px] text-slate-100 focus:border-[#22D3EE] focus:outline-none"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="none">Disabled</option>
            </select>
          </label>
        </div>

        {/* Non-localhost scope warning */}
        {showNonLocalhostWarning && (
          <div
            role="alert"
            className="mt-4 space-y-3 rounded-md border border-amber-500/40 bg-amber-500/[0.08] p-4"
          >
            <div className="flex items-start gap-2.5 text-[13px] text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              <div>
                <div className="font-semibold">
                  Non-localhost target detected ({urlCheck.host})
                </div>
                <div className="mt-0.5 text-[12px] text-amber-200/80">
                  Pathfinder refuses non-loopback targets unless both an unexpired ownership scope file and matching allowlist host are provided.
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="scope-file-input" className="text-[11px] font-medium text-amber-200">
                  Scope File Path (--scope)
                </label>
                <div className="flex gap-2">
                  <input
                    id="scope-file-input"
                    type="text"
                    value={config.scopeFilePath}
                    onChange={(e) => onConfigChange({ ...config, scopeFilePath: e.target.value })}
                    placeholder="scope.local.yaml"
                    className="flex-1 rounded-md border border-amber-500/35 bg-[#0A0D12] px-3 py-1.5 font-mono text-[12px] text-slate-100 focus:border-amber-400 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={onPickScopeFile}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-amber-500/35 bg-[#0A0D12] px-3 py-1.5 text-[12px] text-amber-200 hover:bg-amber-500/10"
                  >
                    <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                    Browse
                  </button>
                </div>
              </div>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-amber-200">
                  Allowed Host (--allow-host)
                </span>
                <input
                  type="text"
                  value={config.allowHost}
                  onChange={(e) => onConfigChange({ ...config, allowHost: e.target.value })}
                  placeholder={urlCheck.host}
                  className="w-full rounded-md border border-amber-500/35 bg-[#0A0D12] px-3 py-1.5 font-mono text-[12px] text-slate-100 focus:border-amber-400 focus:outline-none"
                />
              </label>
            </div>
          </div>
        )}
      </section>

      {/* Split: Categories & Session (7 cols) | Pipeline & Budgets (5 cols) */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="space-y-5 lg:col-span-7">
        <section className="rounded-lg border border-[#1E2636] bg-[#101622] p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-[15px] font-semibold text-slate-100">Corpus Categories</h2>
              <p className="mt-0.5 font-mono text-[12px] tabular-nums text-slate-500">
                {config.categories.length}/{ALL_CATEGORIES.length} categories · {selectedCaseCount} base cases selected
              </p>
            </div>
            <div className="flex items-center gap-3 text-[12px]">
              <button
                type="button"
                onClick={() => onConfigChange({ ...config, categories: [...ALL_CATEGORIES] })}
                className="font-medium text-[#22D3EE] hover:text-[#67E8F9]"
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

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {ALL_CATEGORIES.map((cat) => {
              const checked = config.categories.includes(cat);
              const count = corpus.byCategory[cat] ?? 0;
              const isClean = cat === 'clean';
              return (
                <label
                  key={cat}
                  className={`flex cursor-pointer items-center justify-between gap-2 rounded-md border px-3 py-2 font-mono text-[12px] transition-colors ${
                    checked
                      ? isClean
                        ? 'border-emerald-500/40 bg-emerald-500/[0.07] text-slate-100'
                        : 'border-[#22D3EE]/35 bg-[#22D3EE]/[0.06] text-slate-100'
                      : 'border-[#1E2636] bg-[#0A0D12] text-slate-500 hover:text-slate-300'
                  }`}
                >
                  <span className="flex min-w-0 items-center gap-2.5">
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleCategory(cat)}
                      className="h-3.5 w-3.5 shrink-0 accent-[#22D3EE]"
                    />
                    <span className="truncate">{cat}</span>
                  </span>
                  <span className={`shrink-0 tabular-nums ${isClean ? 'text-emerald-400' : 'text-slate-400'}`}>
                    {count}
                  </span>
                </label>
              );
            })}
          </div>
        </section>

        <section className="rounded-lg border border-[#1E2636] bg-[#101622] p-5 space-y-3">
          <h2 className="text-[15px] font-semibold text-slate-100">Session &amp; Repo Path</h2>
          <div className="space-y-1">
            <label htmlFor="session-config-input" className="text-[11px] text-slate-400">
              Session Config (--session-config, optional)
            </label>
            <div className="flex gap-2">
              <input
                id="session-config-input"
                type="text"
                value={config.sessionConfigPath}
                onChange={(e) => onConfigChange({ ...config, sessionConfigPath: e.target.value })}
                placeholder="session.local.yaml"
                className="flex-1 rounded-md border border-[#1E2636] bg-[#0A0D12] px-3 py-1.5 font-mono text-[12px] text-slate-100 focus:border-[#22D3EE] focus:outline-none"
              />
              <button
                type="button"
                onClick={onPickSessionConfig}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-[#1E2636] bg-[#0A0D12] px-3 py-1.5 text-[12px] text-slate-300 hover:border-slate-600"
              >
                <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                Browse
              </button>
            </div>
          </div>

          <label className="block space-y-1">
            <span className="text-[11px] text-slate-400">Pathfinder Repo Path (for Electron CLI)</span>
            <input
              type="text"
              value={repoPath}
              onChange={(e) => onRepoPathChange(e.target.value)}
              className="w-full rounded-md border border-[#1E2636] bg-[#0A0D12] px-3 py-1.5 font-mono text-[12px] text-slate-100 focus:border-[#22D3EE] focus:outline-none"
            />
          </label>
        </section>
        </div>

        <div className="space-y-5 lg:col-span-5">
          <section className="rounded-lg border border-[#1E2636] bg-[#101622] p-5">
            <h2 className="mb-3 text-[15px] font-semibold text-slate-100">Pipeline Options</h2>
            <div className="space-y-2.5">
              {[
                { key: 'variations' as const, label: 'Input Variations', desc: 'URL-encoding, case toggle, SQL comments' },
                { key: 'retryWithTransforms' as const, label: 'Retry with Transforms', desc: 'Auto-retry misses with transform chains' },
                { key: 'analysis' as const, label: 'Response Analysis', desc: 'Diff, timing sigma, error signatures, reflection' },
                { key: 'followUp' as const, label: 'Follow-Up Checks', desc: 'Stored reflection, sibling path, benign control' },
                { key: 'crawl' as const, label: 'Coverage Crawl', desc: 'Same-origin link & form discovery' },
                { key: 'useXff' as const, label: 'Use XFF Headers', desc: 'RFC 5737 IP isolation for local trustProxy' },
              ].map((opt) => (
                <div key={opt.key} className="flex items-start justify-between gap-3">
                  <div>
                    <div className="text-[13px] font-medium text-slate-200">{opt.label}</div>
                    <div className="text-[11px] text-slate-500">{opt.desc}</div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={config[opt.key]}
                    aria-label={`Toggle ${opt.label}`}
                    onClick={() => onConfigChange({ ...config, [opt.key]: !config[opt.key] })}
                    className={`relative mt-0.5 h-5 w-9 shrink-0 rounded-full border transition-colors ${
                      config[opt.key]
                        ? 'border-[#22D3EE]/60 bg-[#22D3EE]/25'
                        : 'border-slate-700 bg-slate-800'
                    }`}
                  >
                    <span
                      className={`block h-3.5 w-3.5 rounded-full transition-transform ${
                        config[opt.key] ? 'translate-x-4 bg-[#22D3EE]' : 'translate-x-0.5 bg-slate-400'
                      }`}
                    />
                  </button>
                </div>
              ))}
            </div>
          </section>

          <section className="rounded-lg border border-[#1E2636] bg-[#101622] p-5">
            <h2 className="mb-3 text-[15px] font-semibold text-slate-100">Budgets &amp; Rate Limits</h2>
            <div className="grid grid-cols-2 gap-3">
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">Rate Limit (RPS)</span>
                <input
                  type="number"
                  min={0}
                  max={500}
                  value={config.rateLimitRps}
                  onChange={(e) => onConfigChange({ ...config, rateLimitRps: Math.max(0, Number(e.target.value) || 0) })}
                  className="w-full rounded-md border border-[#1E2636] bg-[#0A0D12] px-3 py-1.5 font-mono text-[12px] tabular-nums text-slate-100 focus:border-[#22D3EE] focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">Concurrency</span>
                <input
                  type="number"
                  min={1}
                  max={32}
                  value={config.concurrency}
                  onChange={(e) => onConfigChange({ ...config, concurrency: Math.max(1, Number(e.target.value) || 1) })}
                  className="w-full rounded-md border border-[#1E2636] bg-[#0A0D12] px-3 py-1.5 font-mono text-[12px] tabular-nums text-slate-100 focus:border-[#22D3EE] focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">Retry Budget / Case</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={config.retryBudget}
                  onChange={(e) => onConfigChange({ ...config, retryBudget: Math.max(0, Number(e.target.value) || 0) })}
                  className="w-full rounded-md border border-[#1E2636] bg-[#0A0D12] px-3 py-1.5 font-mono text-[12px] tabular-nums text-slate-100 focus:border-[#22D3EE] focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] text-slate-400">Follow-Up Budget</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={config.followUpBudget}
                  onChange={(e) => onConfigChange({ ...config, followUpBudget: Math.max(0, Number(e.target.value) || 0) })}
                  className="w-full rounded-md border border-[#1E2636] bg-[#0A0D12] px-3 py-1.5 font-mono text-[12px] tabular-nums text-slate-100 focus:border-[#22D3EE] focus:outline-none"
                />
              </label>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
