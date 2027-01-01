import {
  analyzeReflection,
  compareTimingSamples,
  diffResponses,
  extractCaseInput,
  loadErrorSignatures,
  matchErrorSignatures,
  type CompiledErrorSignature,
  type ErrorSignatureMatch,
  type HttpResponseSnapshot,
  type ReflectionAnalysisResult,
  type ResponseDiffResult,
  type TimingComparisonResult,
} from '../analysis/index.js';
import type { RawHeader, TestCategory, Verdict } from '../corpus/schema.js';
import {
  buildFollowUpRequests,
  loadFollowUpRules,
  matchFollowUpRules,
  type FollowUpResult,
  type FollowUpRulesConfig,
} from '../followup/rules.js';
import type { SeverityRating } from '../report/severity.js';
import type { ReportFollowUpSummary } from '../report/types.js';
import {
  DEFAULT_RETRY_BUDGET,
  DEFAULT_RETRY_MAX_CHAIN_LENGTH,
  generateRetryCandidates,
  requestFingerprint,
  type ExpandedTestCase,
  type ResolvedRequest,
} from '../variations/index.js';
import {
  redactRequestHeaders,
  redactResponseHeaders,
  type SessionManager,
  type SessionManagerStats,
} from '../session/manager.js';
import { nowEventTs, normalizeRouteFromPath, type PathfinderEventSink } from './events.js';
import { sendRequest, type HttpSendResult } from './http-client.js';
import { HostRateLimiter } from './rate-limiter.js';
import { enforceTargetSafety, type TargetSafetyOptions, type VerifiedTarget } from './safety.js';
import { evaluateVerdict, type ActualOutcome, type FailureKind, type VerdictOptions } from './verdict.js';

export interface CaseSessionInfo {
  authenticated: boolean;
  expiredDetected?: boolean;
  reloginAttempted?: boolean;
  reloginSucceeded?: boolean;
}

export interface CaseAnalysis {
  baselineRoute: string;
  responseDiff?: ResponseDiffResult;
  timing?: TimingComparisonResult;
  errorMatches: ErrorSignatureMatch[];
  reflection?: ReflectionAnalysisResult;
}

export interface TransformRetryAttempt {
  chainId: string;
  chainLabel: string;
  chainLength: number;
  actualOutcome: ActualOutcome;
  passed: boolean;
  failureKind: FailureKind;
  statusCode?: number;
  latencyMs: number;
  reason: string;
  verdictFlipped: boolean;
  request: {
    method: ResolvedRequest['method'];
    rawPath: string;
    headers: RawHeader[];
    body?: string;
    transport: ResolvedRequest['transport'];
  };
}

export type RetryStopReason =
  | 'verdict-flipped'
  | 'budget-exhausted'
  | 'candidates-exhausted'
  | 'rate-limited'
  | 'error';

export interface RetrySummary {
  enabled: boolean;
  budget: number;
  attemptsSent: number;
  dedupedCandidates: number;
  stoppedReason: RetryStopReason;
  flippedByChain: string | null;
  flippedStatusCode?: number;
  flippedOutcome?: ActualOutcome;
  backoffMs?: number;
  attempts: TransformRetryAttempt[];
}

export interface ExecutedCaseResult {
  id: string;
  baseCaseId: string;
  name: string;
  category: TestCategory;
  variationId: string;
  variationLabel: string;
  expectedVerdict: Verdict;
  actualOutcome: ActualOutcome;
  passed: boolean;
  failureKind: FailureKind;
  reason: string;
  statusCode?: number;
  latencyMs: number;
  notes: string;
  tags: string[];
  request: {
    method: ResolvedRequest['method'];
    rawPath: string;
    headers: RawHeader[];
    body?: string;
    transport: ResolvedRequest['transport'];
  };
  responseHeaders?: Record<string, string>;
  bodyPreview?: string;
  retry?: RetrySummary;
  analysis?: CaseAnalysis;
  session?: CaseSessionInfo;
  severity?: SeverityRating;
  followUps?: FollowUpResult[];
}

export interface RunnerOptions {
  targetUrl: string;
  safety?: TargetSafetyOptions;
  concurrency?: number;
  /** Alias/override for parallel worker pool size (defaults to `concurrency`, capped 1..64). */
  workers?: number;
  rateLimitRps?: number;
  timeoutMs?: number;
  dryRun?: boolean;
  /**
   * When true, assigns a unique RFC 5737 TEST-NET-2/3 X-Forwarded-For header per request.
   * Useful only when testing a local WAF configured with trustProxy=true so escalating bans
   * and per-IP rate limits do not interfere across regression cases.
   */
  useXff?: boolean;
  /**
   * When true, retries any test case with an unexpected verdict (miss or false positive)
   * using composable transform chains up to `retryBudget`. Off by default.
   */
  retryWithTransforms?: boolean;
  /** Maximum transform retry requests sent per failing test case (default: 20). */
  retryBudget?: number;
  /** Maximum number of transforms composed in a retry chain (default: 3). */
  retryMaxChainLength?: number;
  /** Base backoff delay in ms when HTTP 429 or WAF ban is detected during retries (default: 500). */
  retryBackoffMs?: number;
  /**
   * When true, collects a clean baseline per unique route and attaches response diff,
   * timing analysis, error-signature matches, and reflection analysis to each result.
   * Off by default.
   */
  analyzeResponses?: boolean;
  /** Optional custom compiled error signatures (defaults to bundled data/error-signatures.yaml). */
  errorSignatures?: readonly CompiledErrorSignature[];
  /** Number of clean baseline requests per unique route when `analyzeResponses` is true (default: 5). */
  baselineSamplesPerRoute?: number;
  /** Standard-deviation multiplier threshold for timing anomaly verdicts (default: 3). */
  timingSigmaThreshold?: number;
  /** Minimum baseline sample count required for timing anomaly verdicts (default: 5). */
  timingMinSamples?: number;
  /** Optional markers passed to the response differ. */
  diffMarkers?: readonly string[];
  /**
   * Optional authenticated session manager providing Cookie/Authorization headers,
   * cookie capture, expiry detection, single-flight re-login, and secret redaction.
   */
  sessionManager?: SessionManager;
  /**
   * When true, runs data-driven follow-up confirmation checks for interesting findings
   * (missed attacks, error signatures, reflections, timing anomalies). Off by default.
   */
  followUp?: boolean;
  /** Optional custom follow-up rules (defaults to bundled data/follow-up-rules.yaml). */
  followUpRules?: FollowUpRulesConfig;
  /** Maximum total follow-up HTTP requests sent during the run (default: 15). */
  followUpBudget?: number;
  /** Optional expected total count when passing a streaming Iterable/AsyncIterable of cases. */
  totalPlanned?: number;
  verdictOptions?: VerdictOptions;
  onProgress?: (completed: number, total: number, latest: ExecutedCaseResult) => void;
  /** Optional structured JSON-lines event sink for live exploration graphs (--events). */
  onEvent?: PathfinderEventSink;
}

export type TestCaseStream =
  | readonly ExpandedTestCase[]
  | Iterable<ExpandedTestCase>
  | AsyncIterable<ExpandedTestCase>;

function isCaseArray(input: TestCaseStream): input is readonly ExpandedTestCase[] {
  return Array.isArray(input);
}

function computeProgressMetrics(
  completed: number,
  total: number,
  startedAtMs: number,
): { throughputRps: number; etaMs: number | null } {
  const elapsedMs = Math.max(1, Date.now() - startedAtMs);
  const throughputRps = Math.round((completed / (elapsedMs / 1000)) * 10) / 10;
  if (total <= 0 || completed <= 0 || completed >= total) {
    return { throughputRps, etaMs: completed >= total && total > 0 ? 0 : null };
  }
  const ratePerMs = completed / elapsedMs;
  const remaining = total - completed;
  return { throughputRps, etaMs: Math.round(remaining / ratePerMs) };
}

async function materializeCases(input: TestCaseStream): Promise<ExpandedTestCase[]> {
  if (isCaseArray(input)) return [...input];
  const out: ExpandedTestCase[] = [];
  if (Symbol.asyncIterator in input) {
    for await (const item of input as AsyncIterable<ExpandedTestCase>) {
      out.push(item);
    }
  } else {
    for (const item of input as Iterable<ExpandedTestCase>) {
      out.push(item);
    }
  }
  return out;
}

export interface RunExecutionOutput {
  target: VerifiedTarget;
  dryRun: boolean;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  results: ExecutedCaseResult[];
  workerCount?: number;
  session?: SessionManagerStats;
  followUps?: FollowUpResult[];
  followUpSummary?: ReportFollowUpSummary;
}

const BAN_BODY_RE = /rate[- ]?limit|too many requests|temporarily banned|ip banned|blocked due to repeated/i;

/**
 * Detects HTTP 429 or explicit WAF temporary-ban signals so retries halt and back off.
 */
export function isRateLimitOrBanResponse(
  response: Pick<HttpSendResult, 'statusCode' | 'headers' | 'bodyPreview'>,
): boolean {
  if (response.statusCode === 429) return true;
  if (response.statusCode === 403) {
    if (response.headers['retry-after']) return true;
    if (BAN_BODY_RE.test(response.bodyPreview)) return true;
  }
  return false;
}

function computeBackoffMs(
  response: Pick<HttpSendResult, 'headers'>,
  baseBackoffMs: number,
  rateLimitHits: number,
): number {
  const maxBackoffMs = Math.max(baseBackoffMs, 5000);
  const retryAfterRaw = response.headers['retry-after'];
  if (retryAfterRaw) {
    const parsedSeconds = Number(retryAfterRaw.trim());
    if (Number.isFinite(parsedSeconds) && parsedSeconds >= 0) {
      return Math.min(maxBackoffMs, Math.max(baseBackoffMs, Math.round(parsedSeconds * 1000)));
    }
  }
  const exp = Math.min(rateLimitHits - 1, 4);
  return Math.min(maxBackoffMs, Math.round(baseBackoffMs * 2 ** Math.max(0, exp)));
}

function docIpForIndex(index: number): string {
  // Rotate across RFC 5737 documentation blocks 198.51.100.0/24 and 203.0.113.0/24
  // (plus 192.0.2.0/24) to avoid ever emitting routable public IPs.
  const block = Math.floor(index / 250) % 3;
  const octet = (index % 250) + 1;
  if (block === 0) return `198.51.100.${octet}`;
  if (block === 1) return `203.0.113.${octet}`;
  return `192.0.2.${octet}`;
}

export async function runTestCases(
  caseInput: TestCaseStream,
  options: RunnerOptions,
): Promise<RunExecutionOutput> {
  // Always enforce safety BEFORE opening any socket (even during dry-run so invalid targets fail fast).
  const target = enforceTargetSafety(options.targetUrl, options.safety);
  const hostKey = target.url.host.toLowerCase();

  const startedAtMs = Date.now();
  const startedAt = new Date(startedAtMs).toISOString();
  const dryRun = options.dryRun ?? false;
  const requestedWorkers = options.workers ?? options.concurrency ?? 4;
  const concurrency = Math.max(1, Math.min(64, Math.floor(requestedWorkers)));
  const rateLimitRps = options.rateLimitRps ?? 25;
  const timeoutMs = options.timeoutMs ?? 5000;
  const retryEnabled = options.retryWithTransforms === true;
  const retryBudget = Math.max(0, Math.floor(options.retryBudget ?? DEFAULT_RETRY_BUDGET));
  const retryMaxChainLength = Math.max(1, Math.floor(options.retryMaxChainLength ?? DEFAULT_RETRY_MAX_CHAIN_LENGTH));
  const retryBackoffMs = Math.max(0, Math.floor(options.retryBackoffMs ?? 500));
  const analyzeEnabled = options.analyzeResponses === true;
  const baselineSamplesPerRoute = Math.max(1, Math.floor(options.baselineSamplesPerRoute ?? 5));
  const errorSignatures = analyzeEnabled
    ? (options.errorSignatures ?? loadErrorSignatures())
    : undefined;

  const isArrayInput = isCaseArray(caseInput);
  const plannedTotal = isArrayInput
    ? caseInput.length
    : Math.max(0, Math.floor(options.totalPlanned ?? 0));

  const workerCountPlanned = isArrayInput
    ? Math.min(concurrency, Math.max(1, caseInput.length))
    : concurrency;
  const emit = options.onEvent;
  emit?.({
    type: 'run:start',
    ts: startedAt,
    target: target.url.origin,
    dryRun,
    totalPlanned: plannedTotal,
    workerCount: workerCountPlanned,
  });

  if (dryRun) {
    const cases = await materializeCases(caseInput);
    const results: ExecutedCaseResult[] = cases.map((tc, idx) => {
      const headers = options.useXff
        ? [...tc.request.headers, { name: 'X-Forwarded-For', value: docIpForIndex(idx) }]
        : [...tc.request.headers];
      const item: ExecutedCaseResult = {
        id: tc.id,
        baseCaseId: tc.baseCase.id,
        name: tc.baseCase.name,
        category: tc.baseCase.category,
        variationId: tc.variationId,
        variationLabel: tc.variationLabel,
        expectedVerdict: tc.baseCase.expectedVerdict,
        actualOutcome: 'skipped',
        passed: true,
        failureKind: null,
        reason: 'Dry-run mode: request was validated and planned but not sent.',
        latencyMs: 0,
        notes: tc.baseCase.notes,
        tags: tc.baseCase.tags,
        request: {
          method: tc.request.method,
          rawPath: tc.request.rawPath,
          headers,
          body: tc.request.body,
          transport: tc.request.transport,
        },
      };
      options.onProgress?.(idx + 1, cases.length, item);
      return item;
    });

    const finishedAtMs = Date.now();
    emit?.({
      type: 'run:complete',
      ts: new Date(finishedAtMs).toISOString(),
      durationMs: finishedAtMs - startedAtMs,
      totalCases: results.length,
      attacksBlocked: 0,
      attacksMissed: 0,
      falsePositives: 0,
      rateLimited: 0,
      errors: 0,
    });
    return {
      target,
      dryRun: true,
      startedAt,
      finishedAt: new Date(finishedAtMs).toISOString(),
      durationMs: finishedAtMs - startedAtMs,
      results,
    };
  }

  // Pre-materialize only when response analysis needs baseline routes before workers run.
  const materializedCases = analyzeEnabled ? await materializeCases(caseInput) : isArrayInput ? caseInput : null;

  // Track already-planned wire fingerprints per base case so retries never re-send identical requests.
  const sentFingerprintsByBaseCase = new Map<string, Set<string>>();
  if (retryEnabled && materializedCases) {
    for (const tc of materializedCases) {
      const set = sentFingerprintsByBaseCase.get(tc.baseCase.id) ?? new Set<string>();
      set.add(requestFingerprint(tc.request));
      sentFingerprintsByBaseCase.set(tc.baseCase.id, set);
    }
  }

  const hostLimiter = new HostRateLimiter(rateLimitRps);
  const results: ExecutedCaseResult[] = materializedCases ? new Array<ExecutedCaseResult>(materializedCases.length) : [];
  let nextIndex = 0;
  let completed = 0;
  let discoveredCount = materializedCases ? materializedCases.length : plannedTotal;
  let rateLimitHits = 0;
  let xffCursor = materializedCases ? materializedCases.length : Math.max(plannedTotal, 10000);

  // Streaming pull cursor: workers pull cases from arrays OR sync/async iterables as soon as yielded.
  let iteratorDone = false;
  let asyncPullChain: Promise<void> = Promise.resolve();
  const asyncIter: AsyncIterator<ExpandedTestCase> | null =
    !materializedCases && Symbol.asyncIterator in caseInput
      ? (caseInput as AsyncIterable<ExpandedTestCase>)[Symbol.asyncIterator]()
      : null;
  const syncIter: Iterator<ExpandedTestCase> | null =
    !materializedCases && !asyncIter
      ? (caseInput as Iterable<ExpandedTestCase>)[Symbol.iterator]()
      : null;

  async function pullNextCase(): Promise<{ idx: number; tc: ExpandedTestCase } | null> {
    if (materializedCases) {
      const idx = nextIndex;
      if (idx >= materializedCases.length) return null;
      nextIndex += 1;
      return { idx, tc: materializedCases[idx]! };
    }
    if (syncIter) {
      if (iteratorDone) return null;
      const step = syncIter.next();
      if (step.done) {
        iteratorDone = true;
        return null;
      }
      const idx = nextIndex;
      nextIndex += 1;
      if (idx + 1 > discoveredCount) discoveredCount = idx + 1;
      if (retryEnabled) {
        const set = sentFingerprintsByBaseCase.get(step.value.baseCase.id) ?? new Set<string>();
        set.add(requestFingerprint(step.value.request));
        sentFingerprintsByBaseCase.set(step.value.baseCase.id, set);
      }
      return { idx, tc: step.value };
    }
    if (asyncIter) {
      let pulled: { idx: number; tc: ExpandedTestCase } | null = null;
      const prev = asyncPullChain;
      let release!: () => void;
      asyncPullChain = new Promise<void>((res) => {
        release = res;
      });
      await prev;
      try {
        if (iteratorDone) return null;
        const step = await asyncIter.next();
        if (step.done) {
          iteratorDone = true;
          return null;
        }
        const idx = nextIndex;
        nextIndex += 1;
        if (idx + 1 > discoveredCount) discoveredCount = idx + 1;
        if (retryEnabled) {
          const set = sentFingerprintsByBaseCase.get(step.value.baseCase.id) ?? new Set<string>();
          set.add(requestFingerprint(step.value.request));
          sentFingerprintsByBaseCase.set(step.value.baseCase.id, set);
        }
        pulled = { idx, tc: step.value };
      } finally {
        release();
      }
      return pulled;
    }
    return null;
  }

  interface RouteBaseline {
    routeKey: string;
    snapshot: HttpResponseSnapshot;
    latencies: number[];
  }

  function routeKeyForCase(tc: ExpandedTestCase): string {
    return `${tc.request.method} ${tc.baseCase.request.path}`;
  }

  const routeBaselines = new Map<string, RouteBaseline>();
  if (analyzeEnabled && materializedCases) {
    // Collect clean baseline responses & timing samples once per unique (method, path) route.
    const uniqueRoutes = new Map<string, ResolvedRequest>();
    for (const tc of materializedCases) {
      const key = routeKeyForCase(tc);
      if (uniqueRoutes.has(key)) continue;
      const cleanReq: ResolvedRequest = {
        method: tc.request.method,
        path: tc.baseCase.request.path,
        rawQuery: '',
        rawPath: tc.baseCase.request.path,
        headers: [],
        transport: 'http',
      };
      uniqueRoutes.set(key, cleanReq);
    }

    for (const [routeKey, cleanReq] of uniqueRoutes.entries()) {
      const latencies: number[] = [];
      let snapshot: HttpResponseSnapshot | undefined;
      for (let s = 0; s < baselineSamplesPerRoute; s++) {
        await hostLimiter.acquire(hostKey);
        const extraHeaders: RawHeader[] = options.useXff
          ? [{ name: 'X-Forwarded-For', value: docIpForIndex(xffCursor++) }]
          : [];
        const baselineUrl = new URL(cleanReq.rawPath, target.url);
        if (options.sessionManager) {
          extraHeaders.push(...options.sessionManager.getRequestHeaders(baselineUrl));
        }
        const baseResp = await sendRequest(target, cleanReq, {
          timeoutMs,
          extraHeaders: extraHeaders.length > 0 ? extraHeaders : undefined,
        });
        options.sessionManager?.captureResponse(baseResp, baselineUrl);
        if (!snapshot && baseResp.statusCode !== undefined) {
          snapshot = {
            statusCode: baseResp.statusCode,
            headers: baseResp.headers,
            body: baseResp.bodyPreview,
          };
        }
        if (baseResp.statusCode !== undefined && Number.isFinite(baseResp.latencyMs) && baseResp.latencyMs >= 0) {
          latencies.push(baseResp.latencyMs);
        }
      }
      if (snapshot) {
        routeBaselines.set(routeKey, { routeKey, snapshot, latencies });
      }
    }
  }

  async function runRetriesForCase(
    tc: ExpandedTestCase,
    initialOutcome: ActualOutcome,
    extraHeadersBase: RawHeader[],
  ): Promise<RetrySummary> {
    const knownFingerprints = new Set<string>(sentFingerprintsByBaseCase.get(tc.baseCase.id));
    knownFingerprints.add(requestFingerprint(tc.request));

    const plan = generateRetryCandidates(tc.baseCase, {
      budget: retryBudget,
      maxChainLength: retryMaxChainLength,
      seenFingerprints: knownFingerprints,
    });

    const attempts: TransformRetryAttempt[] = [];
    let stoppedReason: RetryStopReason =
      plan.candidates.length >= retryBudget ? 'budget-exhausted' : 'candidates-exhausted';
    let flippedByChain: string | null = null;
    let flippedStatusCode: number | undefined;
    let flippedOutcome: ActualOutcome | undefined;
    let appliedBackoffMs: number | undefined;

    for (const candidate of plan.candidates) {
      await hostLimiter.acquire(hostKey);

      const retryExtraHeaders: RawHeader[] = options.useXff
        ? [{ name: 'X-Forwarded-For', value: docIpForIndex(xffCursor++) }]
        : [...extraHeadersBase];
      const retryUrl = new URL(candidate.request.rawPath, target.url);
      if (options.sessionManager) {
        retryExtraHeaders.push(...options.sessionManager.getRequestHeaders(retryUrl));
      }

      const response = await sendRequest(target, candidate.request, {
        timeoutMs,
        extraHeaders: retryExtraHeaders.length > 0 ? retryExtraHeaders : undefined,
      });
      options.sessionManager?.captureResponse(response, retryUrl);

      const finalHeaders =
        options.useXff && !candidate.request.headers.some((h) => h.name.toLowerCase() === 'x-forwarded-for')
          ? [...candidate.request.headers, ...retryExtraHeaders.filter((h) => h.name.toLowerCase() === 'x-forwarded-for')]
          : [...candidate.request.headers];
      const storedRetryHeaders = options.sessionManager
        ? redactRequestHeaders(finalHeaders)
        : finalHeaders;

      const isBan = isRateLimitOrBanResponse(response);
      const retryVerdict = evaluateVerdict(
        tc.baseCase,
        {
          statusCode: response.statusCode,
          error: response.error,
          timedOut: response.timedOut,
        },
        options.verdictOptions,
      );

      const flipped =
        !isBan &&
        retryVerdict.passed &&
        ((initialOutcome === 'allowed' && retryVerdict.actualOutcome === 'blocked') ||
          (initialOutcome === 'blocked' && retryVerdict.actualOutcome === 'allowed'));

      attempts.push({
        chainId: candidate.chainId,
        chainLabel: candidate.chainLabel,
        chainLength: candidate.chainLength,
        actualOutcome: isBan ? 'rate-limited' : retryVerdict.actualOutcome,
        passed: isBan ? false : retryVerdict.passed,
        failureKind: isBan ? 'rate-limited' : retryVerdict.failureKind,
        statusCode: response.statusCode,
        latencyMs: response.latencyMs,
        reason: isBan
          ? `Rate-limited or temporarily banned (HTTP ${response.statusCode ?? 'ERR'}); stopped retries and backed off.`
          : retryVerdict.reason,
        verdictFlipped: flipped,
        request: {
          method: candidate.request.method,
          rawPath: candidate.request.rawPath,
          headers: storedRetryHeaders,
          body: candidate.request.body,
          transport: candidate.request.transport,
        },
      });

      if (isBan) {
        rateLimitHits += 1;
        appliedBackoffMs = computeBackoffMs(response, retryBackoffMs, rateLimitHits);
        hostLimiter.backoff(hostKey, appliedBackoffMs);
        stoppedReason = 'rate-limited';
        emit?.({
          type: 'brain:proposal',
          ts: nowEventTs(),
          id: `retry:${tc.id}:${candidate.chainId}`,
          parentId: tc.id,
          category: tc.baseCase.category,
          title: `Retry transform: ${candidate.chainLabel}`,
          rationale: `Halted due to rate-limit/ban (HTTP ${response.statusCode ?? 'ERR'}).`,
          route: normalizeRouteFromPath(candidate.request.rawPath),
          variationChain: candidate.chainId,
          status: 'rejected',
        });
        break;
      }

      if (retryVerdict.failureKind === 'network-error' || retryVerdict.failureKind === 'timeout') {
        stoppedReason = 'error';
        break;
      }

      emit?.({
        type: 'brain:proposal',
        ts: nowEventTs(),
        id: `retry:${tc.id}:${candidate.chainId}`,
        parentId: tc.id,
        category: tc.baseCase.category,
        title: `Retry transform: ${candidate.chainLabel}`,
        rationale: flipped
          ? `Transform chain flipped verdict from ${initialOutcome} to ${retryVerdict.actualOutcome}.`
          : `Attempted transform chain (${candidate.chainLabel}) -> HTTP ${response.statusCode ?? 'ERR'}.`,
        route: normalizeRouteFromPath(candidate.request.rawPath),
        variationChain: candidate.chainId,
        status: flipped ? 'accepted' : 'rejected',
        request: {
          method: candidate.request.method,
          rawPath: candidate.request.rawPath,
          headers: storedRetryHeaders,
          body: candidate.request.body,
          transport: candidate.request.transport,
        },
      });

      if (flipped) {
        flippedByChain = candidate.chainId;
        flippedStatusCode = response.statusCode;
        flippedOutcome = retryVerdict.actualOutcome;
        stoppedReason = 'verdict-flipped';
        break;
      }
    }

    if (stoppedReason === 'budget-exhausted') {
      emit?.({
        type: 'budget:exhausted',
        ts: nowEventTs(),
        id: `budget:retry:${tc.id}`,
        scope: 'retry',
        parentId: tc.id,
        route: normalizeRouteFromPath(tc.request.rawPath),
        reason: `Retry budget (${retryBudget}) exhausted for ${tc.id}.`,
      });
    }

    return {
      enabled: true,
      budget: retryBudget,
      attemptsSent: attempts.length,
      dedupedCandidates: plan.dedupedCount,
      stoppedReason,
      flippedByChain,
      flippedStatusCode,
      flippedOutcome,
      backoffMs: appliedBackoffMs,
      attempts,
    };
  }

  async function worker(workerId: number): Promise<void> {
    let workerCompleted = 0;
    while (true) {
      const next = await pullNextCase();
      if (!next) {
        emit?.({
          type: 'worker:status',
          ts: nowEventTs(),
          workerId,
          state: 'idle',
          completed: workerCompleted,
        });
        return;
      }

      const { idx, tc } = next;
      const caseRoute = normalizeRouteFromPath(tc.request.rawPath);
      emit?.({
        type: 'worker:status',
        ts: nowEventTs(),
        workerId,
        state: 'busy',
        completed: workerCompleted,
        currentCaseId: tc.id,
        currentRoute: caseRoute,
      });

      await hostLimiter.acquire(hostKey);

      const extraHeaders: RawHeader[] = [];
      if (options.useXff) {
        extraHeaders.push({ name: 'X-Forwarded-For', value: docIpForIndex(idx) });
      }

      const session = options.sessionManager;
      const reqUrl = new URL(tc.request.rawPath, target.url);
      const sendExtraHeaders: RawHeader[] = [
        ...extraHeaders,
        ...(session ? session.getRequestHeaders(reqUrl) : []),
      ];
      const observedGen = session?.getGeneration() ?? 0;

      emit?.({
        type: 'case:start',
        ts: nowEventTs(),
        id: tc.id,
        baseCaseId: tc.baseCase.id,
        name: tc.baseCase.name,
        category: tc.baseCase.category,
        variationId: tc.variationId,
        variationLabel: tc.variationLabel,
        expectedVerdict: tc.baseCase.expectedVerdict,
        route: caseRoute,
        workerId,
        request: {
          method: tc.request.method,
          rawPath: tc.request.rawPath,
          headers: options.sessionManager ? redactRequestHeaders(tc.request.headers) : tc.request.headers,
          body: tc.request.body,
          transport: tc.request.transport,
        },
      });

      let response = await sendRequest(target, tc.request, {
        timeoutMs,
        extraHeaders: sendExtraHeaders.length > 0 ? sendExtraHeaders : undefined,
      });
      session?.captureResponse(response, reqUrl);

      let caseSession: CaseSessionInfo | undefined;
      if (session) {
        caseSession = { authenticated: true };
        if (session.isSessionExpired(response)) {
          caseSession.expiredDetected = true;
          if (session.mode === 'login') {
            caseSession.reloginAttempted = true;
            const refreshed = await session.reloginIfExpired(observedGen);
            caseSession.reloginSucceeded = refreshed;
            if (refreshed) {
              await hostLimiter.acquire(hostKey);
              const retryHeaders: RawHeader[] = [
                ...extraHeaders,
                ...session.getRequestHeaders(reqUrl),
              ];
              response = await sendRequest(target, tc.request, {
                timeoutMs,
                extraHeaders: retryHeaders.length > 0 ? retryHeaders : undefined,
              });
              session.captureResponse(response, reqUrl);
            }
          }
        }
      }

      const verdict = evaluateVerdict(
        tc.baseCase,
        {
          statusCode: response.statusCode,
          error: response.error,
          timedOut: response.timedOut,
        },
        options.verdictOptions,
      );

      if (isRateLimitOrBanResponse(response)) {
        rateLimitHits += 1;
        hostLimiter.backoff(hostKey, computeBackoffMs(response, retryBackoffMs, rateLimitHits));
      }

      const rawFinalHeaders =
        options.useXff && !tc.request.headers.some((h) => h.name.toLowerCase() === 'x-forwarded-for')
          ? [...tc.request.headers, ...extraHeaders]
          : [...tc.request.headers];
      const finalHeaders = session ? redactRequestHeaders(rawFinalHeaders) : rawFinalHeaders;
      const storedResponseHeaders = session
        ? redactResponseHeaders(response.headers)
        : response.headers;
      const storedReason = session ? session.redactSecrets(verdict.reason) : verdict.reason;

      const shouldRetry =
        retryEnabled &&
        retryBudget > 0 &&
        !isRateLimitOrBanResponse(response) &&
        (verdict.failureKind === 'miss' || verdict.failureKind === 'false-positive');

      let retrySummary: RetrySummary | undefined;
      if (shouldRetry) {
        retrySummary = await runRetriesForCase(tc, verdict.actualOutcome, extraHeaders);
      }

      let analysis: CaseAnalysis | undefined;
      if (analyzeEnabled) {
        const routeKey = routeKeyForCase(tc);
        const baseline = routeBaselines.get(routeKey);
        const actualSnapshot: HttpResponseSnapshot = {
          statusCode: response.statusCode,
          headers: response.headers,
          body: response.bodyPreview,
        };
        const responseDiff = baseline
          ? diffResponses(baseline.snapshot, actualSnapshot, { markers: options.diffMarkers })
          : undefined;
        const timing = baseline
          ? compareTimingSamples(baseline.latencies, [response.latencyMs], {
              sigmaThreshold: options.timingSigmaThreshold,
              minBaselineSamples: options.timingMinSamples ?? baselineSamplesPerRoute,
            })
          : undefined;
        const errorMatches = matchErrorSignatures(response.bodyPreview, errorSignatures);
        const inputStr = extractCaseInput(tc.baseCase, tc.request);
        const reflection = inputStr
          ? analyzeReflection(inputStr, response.bodyPreview, {
              contentType: response.headers['content-type'],
            })
          : undefined;
        analysis = {
          baselineRoute: routeKey,
          responseDiff,
          timing,
          errorMatches,
          reflection,
        };
      }

      const item: ExecutedCaseResult = {
        id: tc.id,
        baseCaseId: tc.baseCase.id,
        name: tc.baseCase.name,
        category: tc.baseCase.category,
        variationId: tc.variationId,
        variationLabel: tc.variationLabel,
        expectedVerdict: verdict.expectedVerdict,
        actualOutcome: verdict.actualOutcome,
        passed: verdict.passed,
        failureKind: verdict.failureKind,
        reason: storedReason,
        statusCode: response.statusCode,
        latencyMs: response.latencyMs,
        notes: tc.baseCase.notes,
        tags: tc.baseCase.tags,
        request: {
          method: tc.request.method,
          rawPath: tc.request.rawPath,
          headers: finalHeaders,
          body: tc.request.body,
          transport: tc.request.transport,
        },
        responseHeaders: storedResponseHeaders,
        bodyPreview: session
          ? session.redactSecrets(response.bodyPreview.slice(0, 256))
          : response.bodyPreview.slice(0, 256),
        retry: retrySummary,
        analysis,
        session: caseSession,
      };

      results[idx] = item;
      completed += 1;
      workerCompleted += 1;
      const reportTotal = materializedCases ? materializedCases.length : Math.max(discoveredCount, completed);
      const { throughputRps, etaMs } = computeProgressMetrics(completed, reportTotal, startedAtMs);
      emit?.({
        type: 'case:result',
        ts: nowEventTs(),
        completed,
        total: reportTotal,
        id: item.id,
        baseCaseId: item.baseCaseId,
        name: item.name,
        category: item.category,
        variationId: item.variationId,
        variationLabel: item.variationLabel,
        expectedVerdict: item.expectedVerdict,
        actualOutcome: item.actualOutcome,
        passed: item.passed,
        failureKind: item.failureKind,
        reason: item.reason,
        statusCode: item.statusCode,
        latencyMs: item.latencyMs,
        throughputRps,
        etaMs,
        route: caseRoute,
        workerId,
        request: item.request,
        bodyPreview: item.bodyPreview,
      });
      if (item.failureKind === 'miss' || item.failureKind === 'false-positive') {
        emit?.({
          type: 'finding',
          ts: nowEventTs(),
          id: `finding:${item.id}`,
          caseId: item.id,
          baseCaseId: item.baseCaseId,
          name: item.name,
          category: item.category,
          failureKind: item.failureKind,
          statusCode: item.statusCode,
          reason: item.reason,
          notes: item.notes,
          route: caseRoute,
          request: item.request,
          bodyPreview: item.bodyPreview,
        });
      }
      options.onProgress?.(completed, reportTotal, item);
    }
  }

  const workerCount = workerCountPlanned;
  await Promise.all(Array.from({ length: workerCount }, (_, idx) => worker(idx + 1)));

  const followUpEnabled = options.followUp === true;
  let followUps: FollowUpResult[] | undefined;
  let followUpSummary: ReportFollowUpSummary | undefined;

  if (followUpEnabled) {
    const budget = Math.max(0, Math.floor(options.followUpBudget ?? 15));
    const rulesConfig = options.followUpRules ?? loadFollowUpRules();
    const collected: FollowUpResult[] = [];
    const seenFollowUps = new Set<string>();
    const byKind: Record<string, number> = {};
    let dedupedChecks = 0;
    let budgetExhausted = false;
    let seq = 0;

    // Order follow-ups deterministically by result order.
    outer: for (const parent of results) {
      const matchedRules = matchFollowUpRules(parent, rulesConfig);
      if (matchedRules.length === 0) continue;

      const parentFollowUps: FollowUpResult[] = [];
      for (const rule of matchedRules) {
        const plannedList = buildFollowUpRequests(parent, rule);
        for (const planned of plannedList) {
          const dedupKey = `${planned.kind}|${planned.request.method}|${planned.request.rawPath}`;
          if (seenFollowUps.has(dedupKey)) {
            dedupedChecks += 1;
            continue;
          }
          if (collected.length >= budget) {
            budgetExhausted = true;
            emit?.({
              type: 'budget:exhausted',
              ts: nowEventTs(),
              id: `budget:followup:${parent.id}`,
              scope: 'followup',
              parentId: parent.id,
              route: normalizeRouteFromPath(planned.request.rawPath),
              reason: `Follow-up budget (${budget}) exhausted before ${planned.ruleLabel}.`,
            });
            parent.followUps = parentFollowUps.length > 0 ? parentFollowUps : undefined;
            break outer;
          }
          seenFollowUps.add(dedupKey);

          const fuId = `fu-${seq + 1}`;
          emit?.({
            type: 'followup:start',
            ts: nowEventTs(),
            id: fuId,
            parentCaseId: parent.id,
            ruleId: planned.ruleId,
            ruleLabel: planned.ruleLabel,
            kind: planned.kind,
            route: normalizeRouteFromPath(planned.request.rawPath),
            reason: planned.reason,
            request: {
              method: planned.request.method,
              rawPath: planned.request.rawPath,
              headers: planned.request.headers,
              body: planned.request.body,
              transport: planned.request.transport,
            },
          });

          await hostLimiter.acquire(hostKey);
          const extraHeaders: RawHeader[] = options.useXff
            ? [{ name: 'X-Forwarded-For', value: docIpForIndex(xffCursor++) }]
            : [];
          const followUrl = new URL(planned.request.rawPath, target.url);
          if (options.sessionManager) {
            extraHeaders.push(...options.sessionManager.getRequestHeaders(followUrl));
          }
          const resp = await sendRequest(target, planned.request, {
            timeoutMs,
            extraHeaders: extraHeaders.length > 0 ? extraHeaders : undefined,
          });
          options.sessionManager?.captureResponse(resp, followUrl);

          const finalHeaders = options.sessionManager
            ? redactRequestHeaders([...planned.request.headers, ...extraHeaders.filter((h) => h.name.toLowerCase() === 'x-forwarded-for')])
            : [...planned.request.headers, ...extraHeaders.filter((h) => h.name.toLowerCase() === 'x-forwarded-for')];

          let confirmed = false;
          let summary = '';
          if (planned.kind === 'benign-control') {
            if (rule.triggers.includes('error-signature')) {
              const controlErrors = errorSignatures
                ? matchErrorSignatures(resp.bodyPreview, errorSignatures)
                : [];
              confirmed = resp.statusCode !== undefined && resp.statusCode < 500 && controlErrors.length === 0;
              summary = confirmed
                ? `Benign control returned HTTP ${resp.statusCode} with no error signatures (confirms error is input-dependent).`
                : `Benign control returned HTTP ${resp.statusCode ?? 'ERR'} with ${controlErrors.length} error match(es) (error may be route-wide).`;
            } else {
              confirmed = resp.statusCode !== undefined && resp.statusCode >= 200 && resp.statusCode < 400;
              summary = confirmed
                ? `Benign control reached route (HTTP ${resp.statusCode}), confirming missed attack hit a live endpoint.`
                : `Benign control returned HTTP ${resp.statusCode ?? 'ERR'}.`;
            }
          } else if (planned.kind === 'sibling-path') {
            confirmed = resp.statusCode === 200;
            summary = confirmed
              ? `Sibling path ${planned.request.path} returned HTTP 200 (exposed!).`
              : `Sibling path ${planned.request.path} returned HTTP ${resp.statusCode ?? 'ERR'} (not exposed).`;
          } else if (planned.kind === 'stored-reflection') {
            const marker = planned.probeMarker ?? '';
            confirmed = marker.length > 0 && resp.bodyPreview.includes(marker);
            summary = confirmed
              ? `Related route ${planned.request.path} echoed marker "${marker}" (HTTP ${resp.statusCode ?? 'ERR'}).`
              : `Related route ${planned.request.path} did not echo marker (HTTP ${resp.statusCode ?? 'ERR'}).`;
          }

          seq += 1;
          const fu: FollowUpResult = {
            id: `fu-${seq}`,
            parentCaseId: parent.id,
            ruleId: planned.ruleId,
            ruleLabel: planned.ruleLabel,
            kind: planned.kind,
            reason: planned.reason,
            description: planned.description,
            statusCode: resp.statusCode,
            latencyMs: resp.latencyMs,
            confirmed,
            summary,
            request: {
              method: planned.request.method,
              rawPath: planned.request.rawPath,
              headers: finalHeaders,
              body: planned.request.body,
              transport: planned.request.transport,
            },
          };
          collected.push(fu);
          parentFollowUps.push(fu);
          byKind[fu.kind] = (byKind[fu.kind] ?? 0) + 1;
          emit?.({
            type: 'followup:result',
            ts: nowEventTs(),
            id: fu.id,
            parentCaseId: fu.parentCaseId,
            ruleId: fu.ruleId,
            ruleLabel: fu.ruleLabel,
            kind: fu.kind,
            statusCode: fu.statusCode,
            latencyMs: fu.latencyMs,
            confirmed: fu.confirmed,
            summary: fu.summary,
            route: normalizeRouteFromPath(fu.request.rawPath),
            request: fu.request,
          });
        }
      }
      if (parentFollowUps.length > 0) {
        parent.followUps = parentFollowUps;
      }
    }

    followUps = collected;
    followUpSummary = {
      enabled: true,
      budget,
      checksRun: collected.length,
      confirmedFindings: collected.filter((f) => f.confirmed).length,
      dedupedChecks,
      budgetExhausted,
      byKind,
    };
  }

  const finishedAtMs = Date.now();
  emit?.({
    type: 'run:complete',
    ts: new Date(finishedAtMs).toISOString(),
    durationMs: finishedAtMs - startedAtMs,
    totalCases: results.length,
    attacksBlocked: results.filter((r) => r.expectedVerdict === 'blocked' && r.actualOutcome === 'blocked').length,
    attacksMissed: results.filter((r) => r.failureKind === 'miss').length,
    falsePositives: results.filter((r) => r.failureKind === 'false-positive').length,
    rateLimited: results.filter((r) => r.actualOutcome === 'rate-limited').length,
    errors: results.filter((r) => r.actualOutcome === 'error').length,
  });
  return {
    target,
    dryRun: false,
    startedAt,
    finishedAt: new Date(finishedAtMs).toISOString(),
    durationMs: finishedAtMs - startedAtMs,
    results,
    workerCount,
    session: options.sessionManager?.getStats(),
    followUps,
    followUpSummary,
  };
}
