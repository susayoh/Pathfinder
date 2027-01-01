import { useState } from 'react';
import { ArrowRight, Brain, ChevronDown, ChevronRight, FolderOpen, Play, Radar, ShieldCheck } from 'lucide-react';
import {
  ALL_CATEGORIES,
  type CorpusPayload,
  type RunConfig,
  type RunMode,
  type TargetMode,
  type TestCategory,
} from '../../electron/types';
import { findBrainPreset } from '../lib/brain-presets';
import { parseTargetInput } from '../lib/helpers';

interface SetupViewProps {
  config: RunConfig;
  corpus: CorpusPayload;
  repoPath: string;
  onRepoPathChange: (path: string) => void;
  onConfigChange: (next: RunConfig) => void;
  onPickSessionConfig: () => void;
  onPickScopeFile: () => void;
  onOpenBrainTab: () => void;
  onStartRun: () => void;
  running: boolean;
  error: string | null;
}

const TARGET_MODE_OPTIONS: Array<{
  id: TargetMode;
  label: string;
  detail: string;
}> = [
  { id: 'local', label: 'Local', detail: 'localhost · no scope file' },
  { id: 'lab', label: 'Lab / CTF', detail: 'exact host · 7-day auto-scope' },
  { id: 'owned', label: 'Owned / Staging', detail: 'exact host · 90-day + ticket' },
];

export function SetupView({
  config,
  corpus,
  repoPath,
  onRepoPathChange,
  onConfigChange,
  onPickSessionConfig,
  onPickScopeFile,
  onOpenBrainTab,
  onStartRun,
  running,
  error,
}: SetupViewProps) {
  const [showManualScope, setShowManualScope] = useState(Boolean(config.scopeFilePath.trim()));

  const targetMode: TargetMode = config.targetMode || 'local';
  const targetCheck = parseTargetInput(config.targetUrl);
  const enforcesTargetAuth = config.mode === 'live' || config.mode === 'dry-run';
  const hasManualScope = Boolean(config.scopeFilePath.trim());
  const localNeedsModeSwitch =
    enforcesTargetAuth && targetMode === 'local' && targetCheck.valid && !targetCheck.isLoopback && !hasManualScope;
  const authModeNeedsConfirm =
    enforcesTargetAuth &&
    (targetMode === 'lab' || targetMode === 'owned') &&
    !hasManualScope &&
    (!targetCheck.valid || !config.authorizationConfirmed);
  const startBlocked =
    running ||
    config.categories.length === 0 ||
    localNeedsModeSwitch ||
    authModeNeedsConfirm ||
    (enforcesTargetAuth && !targetCheck.valid);

  const selectedCaseCount = config.categories.reduce(
    (sum, cat) => sum + (corpus.byCategory[cat] ?? 0),
    0,
  );
  const brainPreset = findBrainPreset(config.brainProvider);

  function selectTargetMode(nextMode: TargetMode) {
    if (nextMode === targetMode) return;
    let nextConcurrency = config.concurrency;
    let nextRps = config.rateLimitRps;
    if (nextMode === 'lab') {
      nextConcurrency = 32;
      nextRps = 150;
    } else if (targetMode === 'lab') {
      if (config.concurrency === 32) nextConcurrency = 4;
      if (config.rateLimitRps === 150) nextRps = 25;
    }
    onConfigChange({
      ...config,
      targetMode: nextMode,
      concurrency: nextConcurrency,
      rateLimitRps: nextRps,
      authorizationConfirmed: false,
    });
  }

  function updateTargetUrl(nextUrl: string) {
    onConfigChange({
      ...config,
      targetUrl: nextUrl,
      // Require fresh explicit confirmation whenever target host/URL changes in lab/owned mode
      authorizationConfirmed:
        targetMode === 'lab' || targetMode === 'owned' ? false : config.authorizationConfirmed,
    });
  }

  function toggleCategory(cat: TestCategory) {
    const exists = config.categories.includes(cat);
    const next = exists
      ? config.categories.filter((c) => c !== cat)
      : [...config.categories, cat];
    onConfigChange({ ...config, categories: next });
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4 border-b border-[#242424] pb-5">
        <div>
          <h1 className="text-[24px] font-semibold tracking-tight text-neutral-100">Run Setup</h1>
          <p className="mt-1 text-[13px] text-neutral-400">
            Configure target mode, corpus categories, evasion retries, analysis, sessions, and safety limits.
          </p>
        </div>

        <button
          type="button"
          onClick={onStartRun}
          disabled={startBlocked}
          className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-neutral-100 px-4 py-2 text-[13px] font-semibold text-[#0a0a0a] transition-colors hover:bg-white disabled:cursor-not-allowed disabled:opacity-45"
        >
          <Play className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
          {running ? 'Running...' : 'Start Run'}
        </button>
      </header>

      {error && (
        <div role="alert" className="rounded-md border border-red-500/40 bg-red-500/[0.08] px-4 py-3 text-[13px] text-red-200">
          {error}
        </div>
      )}

      {/* Target Mode & Safety */}
      <section className="space-y-4 rounded-lg border border-[#242424] bg-[#121212] p-5">
        <div className="space-y-2">
          <span className="text-[12px] font-medium text-neutral-300">Target Mode</span>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3" role="radiogroup" aria-label="Target mode">
            {TARGET_MODE_OPTIONS.map((opt) => {
              const active = targetMode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  onClick={() => selectTargetMode(opt.id)}
                  className={`rounded-md border px-3.5 py-2.5 text-left transition-colors ${
                    active
                      ? 'border-neutral-300 bg-[#1c1c1c] text-neutral-100'
                      : 'border-[#262626] bg-[#0a0a0a] text-neutral-400 hover:border-[#383838] hover:text-neutral-200'
                  }`}
                >
                  <div className="text-[13px] font-semibold">{opt.label}</div>
                  <div className="mt-0.5 font-mono text-[11px] text-neutral-500">{opt.detail}</div>
                </button>
              );
            })}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-12">
          <label className="block space-y-1.5 md:col-span-3">
            <span className="text-[12px] font-medium text-neutral-300">Run Mode</span>
            <select
              value={config.mode}
              onChange={(e) => onConfigChange({ ...config, mode: e.target.value as RunMode })}
              className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 text-[13px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
            >
              <option value="demo">Demo Mode (Sample Data)</option>
              <option value="mock-waf">Mock WAF Self-Test (Real Engine)</option>
              <option value="live">Live Target URL</option>
              <option value="dry-run">Dry Run (No Sockets)</option>
            </select>
          </label>

          <label className={`block space-y-1.5 ${targetMode === 'owned' ? 'md:col-span-4' : 'md:col-span-6'}`}>
            <span className="text-[12px] font-medium text-neutral-300">
              {targetMode === 'local' ? 'Target URL' : 'Target Host / IP or URL'}
            </span>
            <input
              type="text"
              value={config.targetUrl}
              onChange={(e) => updateTargetUrl(e.target.value)}
              placeholder={
                targetMode === 'lab'
                  ? '10.10.10.10 or http://10.10.10.10:8080'
                  : targetMode === 'owned'
                    ? 'https://staging.example.com'
                    : 'http://127.0.0.1:8080'
              }
              className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
            />
          </label>

          {targetMode === 'owned' && (
            <label className="block space-y-1.5 md:col-span-2">
              <span className="text-[12px] font-medium text-neutral-300">Ticket / Ref</span>
              <input
                type="text"
                value={config.authorizationTicket}
                onChange={(e) => onConfigChange({ ...config, authorizationTicket: e.target.value })}
                placeholder="QA-WAF-104"
                className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 font-mono text-[13px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
              />
            </label>
          )}

          <label className="block space-y-1.5 md:col-span-3">
            <span className="text-[12px] font-medium text-neutral-300">Fail Severity</span>
            <select
              value={config.failOnSeverity}
              onChange={(e) =>
                onConfigChange({ ...config, failOnSeverity: e.target.value as RunConfig['failOnSeverity'] })
              }
              className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-2 text-[13px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="none">Disabled</option>
            </select>
          </label>
        </div>

        {/* Local mode prompt when user enters a non-loopback host */}
        {localNeedsModeSwitch && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-500/35 bg-amber-500/[0.06] px-4 py-3 text-[12px] text-amber-200">
            <span>
              <strong className="font-semibold">{targetCheck.host}</strong> is not localhost. Switch target mode to auto-generate a scoped authorization, or load a manual scope file below.
            </span>
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={() => selectTargetMode('lab')}
                className="rounded-md border border-amber-500/40 bg-[#0a0a0a] px-2.5 py-1 text-[12px] font-medium text-amber-200 hover:bg-amber-500/10"
              >
                Use Lab / CTF
              </button>
              <button
                type="button"
                onClick={() => selectTargetMode('owned')}
                className="rounded-md border border-amber-500/40 bg-[#0a0a0a] px-2.5 py-1 text-[12px] font-medium text-amber-200 hover:bg-amber-500/10"
              >
                Use Owned / Staging
              </button>
            </div>
          </div>
        )}

        {/* Lab / Owned explicit authorization confirmation */}
        {(targetMode === 'lab' || targetMode === 'owned') && !hasManualScope && (
          <div className="space-y-2.5 rounded-md border border-[#2c2c2c] bg-[#0e0e0e] px-4 py-3.5">
            {!targetCheck.valid && (
              <div className="text-[12px] text-red-400">{targetCheck.error}</div>
            )}
            <label className="flex cursor-pointer items-start gap-2.5 text-[13px] text-neutral-100">
              <input
                type="checkbox"
                checked={config.authorizationConfirmed}
                onChange={(e) =>
                  onConfigChange({ ...config, authorizationConfirmed: e.target.checked })
                }
                disabled={!targetCheck.valid}
                className="mt-0.5 h-4 w-4 shrink-0 accent-neutral-100 disabled:opacity-40"
              />
              <span>
                {targetMode === 'lab'
                  ? 'I confirm this is an authorized lab/CTF target'
                  : 'I confirm this is authorized owned/staging infrastructure'}
                {targetCheck.valid && (
                  <span className="ml-1.5 font-mono text-[12px] text-neutral-400">
                    ({targetCheck.host})
                  </span>
                )}
              </span>
            </label>
            <div className="flex flex-wrap items-center gap-2 pl-6 text-[11px] text-neutral-500">
              <ShieldCheck
                className={`h-3.5 w-3.5 shrink-0 ${config.authorizationConfirmed && targetCheck.valid ? 'text-emerald-400' : 'text-neutral-600'}`}
                aria-hidden="true"
              />
              {config.authorizationConfirmed && targetCheck.valid ? (
                <span className="text-emerald-400">
                  Auto-scope ready for <span className="font-mono">{targetCheck.host}</span> ·{' '}
                  {targetMode === 'lab' ? '7-day expiry' : '90-day expiry'}
                  {targetMode === 'owned' && config.authorizationTicket.trim()
                    ? ` · ticket ${config.authorizationTicket.trim()}`
                    : ''}
                  {' · exact host allowlist applied automatically'}
                </span>
              ) : (
                <span>
                  Pathfinder will auto-generate a gitignored exact-host scope file ({targetMode === 'lab' ? '7-day' : '90-day'} expiry) and pass <span className="font-mono">--allow-host</span> automatically once confirmed.
                </span>
              )}
            </div>
          </div>
        )}

        {/* Collapsible manual scope file flow */}
        <div className="border-t border-[#1e1e1e] pt-3">
          <button
            type="button"
            onClick={() => setShowManualScope((prev) => !prev)}
            className="inline-flex items-center gap-1.5 text-[12px] text-neutral-500 hover:text-neutral-300"
          >
            {showManualScope ? (
              <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            Manual scope file (advanced)
            {hasManualScope && (
              <span className="font-mono text-[11px] text-emerald-400">· active</span>
            )}
          </button>

          {showManualScope && (
            <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="scope-file-input" className="text-[11px] font-medium text-neutral-400">
                  Scope File Path (--scope)
                </label>
                <div className="flex gap-2">
                  <input
                    id="scope-file-input"
                    type="text"
                    value={config.scopeFilePath}
                    onChange={(e) => onConfigChange({ ...config, scopeFilePath: e.target.value })}
                    placeholder="scope.local.yaml"
                    className="flex-1 rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-1.5 font-mono text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={onPickScopeFile}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-1.5 text-[12px] text-neutral-300 hover:border-neutral-500"
                  >
                    <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                    Browse
                  </button>
                </div>
              </div>

              <label className="block space-y-1">
                <span className="text-[11px] font-medium text-neutral-400">
                  Allowed Host (--allow-host)
                </span>
                <input
                  type="text"
                  value={config.allowHost}
                  onChange={(e) => onConfigChange({ ...config, allowHost: e.target.value })}
                  placeholder={targetCheck.host || 'staging.example.invalid'}
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-1.5 font-mono text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                />
              </label>
            </div>
          )}
        </div>
      </section>

      {/* Split: Categories & Session (7 cols) | Pipeline, Brain & Budgets (5 cols) */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="space-y-5 lg:col-span-7">
          <section className="rounded-lg border border-[#242424] bg-[#121212] p-5">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-[15px] font-semibold text-neutral-100">Corpus Categories</h2>
                <p className="mt-0.5 font-mono text-[12px] tabular-nums text-neutral-500">
                  {config.categories.length}/{ALL_CATEGORIES.length} categories · {selectedCaseCount} base cases selected
                </p>
              </div>
              <div className="flex items-center gap-3 text-[12px]">
                <button
                  type="button"
                  onClick={() => onConfigChange({ ...config, categories: [...ALL_CATEGORIES] })}
                  className="font-medium text-neutral-200 hover:text-white"
                >
                  Select all
                </button>
                <button
                  type="button"
                  onClick={() => onConfigChange({ ...config, categories: [] })}
                  className="text-neutral-500 hover:text-neutral-300"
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
                          ? 'border-emerald-500/40 bg-emerald-500/[0.06] text-neutral-100'
                          : 'border-[#3a3a3a] bg-[#1b1b1b] text-neutral-100'
                        : 'border-[#202020] bg-[#0a0a0a] text-neutral-500 hover:text-neutral-300'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2.5">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleCategory(cat)}
                        className="h-3.5 w-3.5 shrink-0 accent-neutral-200"
                      />
                      <span className="truncate">{cat}</span>
                    </span>
                    <span className={`shrink-0 tabular-nums ${isClean ? 'text-emerald-400' : 'text-neutral-400'}`}>
                      {count}
                    </span>
                  </label>
                );
              })}
            </div>
          </section>

          <section className="rounded-lg border border-[#242424] bg-[#121212] p-5 space-y-3">
            <h2 className="text-[15px] font-semibold text-neutral-100">Session &amp; Repo Path</h2>
            <div className="space-y-1">
              <label htmlFor="session-config-input" className="text-[11px] text-neutral-400">
                Session Config (--session-config, optional)
              </label>
              <div className="flex gap-2">
                <input
                  id="session-config-input"
                  type="text"
                  value={config.sessionConfigPath}
                  onChange={(e) => onConfigChange({ ...config, sessionConfigPath: e.target.value })}
                  placeholder="session.local.yaml"
                  className="flex-1 rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-1.5 font-mono text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={onPickSessionConfig}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-1.5 text-[12px] text-neutral-300 hover:border-neutral-500"
                >
                  <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
                  Browse
                </button>
              </div>
            </div>

            <label className="block space-y-1">
              <span className="text-[11px] text-neutral-400">Pathfinder Repo Path (for Electron CLI)</span>
              <input
                type="text"
                value={repoPath}
                onChange={(e) => onRepoPathChange(e.target.value)}
                className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-1.5 font-mono text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
              />
            </label>
          </section>
        </div>

        <div className="space-y-5 lg:col-span-5">
          <section className="rounded-lg border border-[#242424] bg-[#121212] p-5">
            <h2 className="mb-3 text-[15px] font-semibold text-neutral-100">Pipeline Options</h2>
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
                    <div className="text-[13px] font-medium text-neutral-200">{opt.label}</div>
                    <div className="text-[11px] text-neutral-500">{opt.desc}</div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={config[opt.key]}
                    aria-label={`Toggle ${opt.label}`}
                    onClick={() => onConfigChange({ ...config, [opt.key]: !config[opt.key] })}
                    className={`relative mt-0.5 h-5 w-9 shrink-0 rounded-full border transition-colors ${
                      config[opt.key]
                        ? 'border-neutral-300 bg-neutral-200/25'
                        : 'border-[#333333] bg-[#1a1a1a]'
                    }`}
                  >
                    <span
                      className={`block h-3.5 w-3.5 rounded-full transition-transform ${
                        config[opt.key] ? 'translate-x-4 bg-neutral-100' : 'translate-x-0.5 bg-neutral-500'
                      }`}
                    />
                  </button>
                </div>
              ))}
            </div>
          </section>

          {/* Network Recon controls */}
          <section className="rounded-lg border border-[#242424] bg-[#121212] p-5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <Radar className="mt-0.5 h-4 w-4 shrink-0 text-neutral-300" aria-hidden="true" />
                <div>
                  <h2 className="text-[14px] font-semibold text-neutral-100">Network Recon</h2>
                  <p className="mt-0.5 text-[11px] text-neutral-500">
                    TCP connect discovery &amp; service fingerprinting
                  </p>
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={config.reconEnabled}
                aria-label="Toggle Network Recon"
                onClick={() => onConfigChange({ ...config, reconEnabled: !config.reconEnabled })}
                className={`relative mt-0.5 h-5 w-9 shrink-0 rounded-full border transition-colors ${
                  config.reconEnabled
                    ? 'border-neutral-300 bg-neutral-200/25'
                    : 'border-[#333333] bg-[#1a1a1a]'
                }`}
              >
                <span
                  className={`block h-3.5 w-3.5 rounded-full transition-transform ${
                    config.reconEnabled ? 'translate-x-4 bg-neutral-100' : 'translate-x-0.5 bg-neutral-500'
                  }`}
                />
              </button>
            </div>
            {config.reconEnabled && (
              <div className="mt-3 space-y-3 border-t border-[#202020] pt-3">
                <label className="block space-y-1">
                  <span className="text-[11px] text-neutral-400">Port Preset</span>
                  <select
                    aria-label="Recon port preset"
                    value={config.reconPorts}
                    onChange={(e) =>
                      onConfigChange({
                        ...config,
                        reconPorts: e.target.value as RunConfig['reconPorts'],
                      })
                    }
                    className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-2.5 py-1.5 font-mono text-[12px] text-neutral-100 focus:border-neutral-400 focus:outline-none"
                  >
                    <option value="top-100">top-100 (fast)</option>
                    <option value="top-1000">top-1000 (default)</option>
                    <option value="full">full (1-65535)</option>
                  </select>
                </label>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="text-[12px] font-medium text-neutral-200">Read-Only Service Checks</div>
                    <div className="text-[11px] text-neutral-500">
                      Anon FTP, unauth Redis/Mongo/ES, HTTP admin paths
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={config.reconServiceChecks}
                    aria-label="Toggle Read-Only Service Checks"
                    onClick={() =>
                      onConfigChange({ ...config, reconServiceChecks: !config.reconServiceChecks })
                    }
                    className={`relative mt-0.5 h-5 w-9 shrink-0 rounded-full border transition-colors ${
                      config.reconServiceChecks
                        ? 'border-neutral-300 bg-neutral-200/25'
                        : 'border-[#333333] bg-[#1a1a1a]'
                    }`}
                  >
                    <span
                      className={`block h-3.5 w-3.5 rounded-full transition-transform ${
                        config.reconServiceChecks ? 'translate-x-4 bg-neutral-100' : 'translate-x-0.5 bg-neutral-500'
                      }`}
                    />
                  </button>
                </div>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="text-[12px] font-medium text-neutral-200">TLS / Certificate Analysis</div>
                    <div className="text-[11px] text-neutral-500">
                      Read-only protocol, cipher, expiry, and SAN checks
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={Boolean(config.reconTls)}
                    aria-label="Toggle TLS Certificate Analysis"
                    onClick={() => onConfigChange({ ...config, reconTls: !config.reconTls })}
                    className={`relative mt-0.5 h-5 w-9 shrink-0 rounded-full border transition-colors ${
                      config.reconTls
                        ? 'border-neutral-300 bg-neutral-200/25'
                        : 'border-[#333333] bg-[#1a1a1a]'
                    }`}
                  >
                    <span
                      className={`block h-3.5 w-3.5 rounded-full transition-transform ${
                        config.reconTls ? 'translate-x-4 bg-neutral-100' : 'translate-x-0.5 bg-neutral-500'
                      }`}
                    />
                  </button>
                </div>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="text-[12px] font-medium text-neutral-200">DNS Record Checks</div>
                    <div className="text-[11px] text-neutral-500">
                      A/AAAA/MX/NS/TXT and SPF/DMARC hygiene advisories
                    </div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={Boolean(config.reconDns)}
                    aria-label="Toggle DNS Record Checks"
                    onClick={() => onConfigChange({ ...config, reconDns: !config.reconDns })}
                    className={`relative mt-0.5 h-5 w-9 shrink-0 rounded-full border transition-colors ${
                      config.reconDns
                        ? 'border-neutral-300 bg-neutral-200/25'
                        : 'border-[#333333] bg-[#1a1a1a]'
                    }`}
                  >
                    <span
                      className={`block h-3.5 w-3.5 rounded-full transition-transform ${
                        config.reconDns ? 'translate-x-4 bg-neutral-100' : 'translate-x-0.5 bg-neutral-500'
                      }`}
                    />
                  </button>
                </div>
              </div>
            )}
          </section>

          {/* Compact Brain toggle linking to Brain tab */}
          <section className="rounded-lg border border-[#242424] bg-[#121212] p-5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <Brain className="mt-0.5 h-4 w-4 shrink-0 text-neutral-300" aria-hidden="true" />
                <div>
                  <h2 className="text-[14px] font-semibold text-neutral-100">Brain Mode</h2>
                  <p className="mt-0.5 font-mono text-[11px] text-neutral-500">
                    {brainPreset.id} / {config.brainModel || brainPreset.defaultModel || 'unconfigured'}
                  </p>
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={config.brainEnabled}
                aria-label="Toggle Brain Mode for runs"
                onClick={() => onConfigChange({ ...config, brainEnabled: !config.brainEnabled })}
                className={`relative mt-0.5 h-5 w-9 shrink-0 rounded-full border transition-colors ${
                  config.brainEnabled
                    ? 'border-neutral-300 bg-neutral-200/25'
                    : 'border-[#333333] bg-[#1a1a1a]'
                }`}
              >
                <span
                  className={`block h-3.5 w-3.5 rounded-full transition-transform ${
                    config.brainEnabled ? 'translate-x-4 bg-neutral-100' : 'translate-x-0.5 bg-neutral-500'
                  }`}
                />
              </button>
            </div>
            <div className="mt-3 flex items-center justify-between border-t border-[#202020] pt-3">
              <span className="text-[11px] text-neutral-500">
                Optional post-run proposals
              </span>
              <button
                type="button"
                onClick={onOpenBrainTab}
                className="inline-flex items-center gap-1 text-[12px] font-medium text-neutral-200 hover:text-white"
              >
                Configure in Brain
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </div>
          </section>

          <section className="rounded-lg border border-[#242424] bg-[#121212] p-5">
            <h2 className="mb-3 text-[15px] font-semibold text-neutral-100">Budgets &amp; Rate Limits</h2>
            <div className="grid grid-cols-2 gap-3">
              <label className="block space-y-1">
                <span className="text-[11px] text-neutral-400">Rate Limit (RPS)</span>
                <input
                  type="number"
                  min={0}
                  max={500}
                  value={config.rateLimitRps}
                  onChange={(e) => onConfigChange({ ...config, rateLimitRps: Math.max(0, Number(e.target.value) || 0) })}
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-1.5 font-mono text-[12px] tabular-nums text-neutral-100 focus:border-neutral-400 focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] text-neutral-400">Concurrency</span>
                <input
                  type="number"
                  min={1}
                  max={32}
                  value={config.workers ?? config.concurrency}
                  onChange={(e) => {
                    const n = Math.max(1, Math.min(64, Number(e.target.value) || 1));
                    onConfigChange({ ...config, concurrency: n, workers: n });
                  }}
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-1.5 font-mono text-[12px] tabular-nums text-neutral-100 focus:border-neutral-400 focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] text-neutral-400">Retry Budget / Case</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={config.retryBudget}
                  onChange={(e) => onConfigChange({ ...config, retryBudget: Math.max(0, Number(e.target.value) || 0) })}
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-1.5 font-mono text-[12px] tabular-nums text-neutral-100 focus:border-neutral-400 focus:outline-none"
                />
              </label>
              <label className="block space-y-1">
                <span className="text-[11px] text-neutral-400">Follow-Up Budget</span>
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={config.followUpBudget}
                  onChange={(e) => onConfigChange({ ...config, followUpBudget: Math.max(0, Number(e.target.value) || 0) })}
                  className="w-full rounded-md border border-[#2a2a2a] bg-[#0a0a0a] px-3 py-1.5 font-mono text-[12px] tabular-nums text-neutral-100 focus:border-neutral-400 focus:outline-none"
                />
              </label>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
