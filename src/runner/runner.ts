import type { RawHeader, TestCategory, Verdict } from '../corpus/schema.js';
import type { ExpandedTestCase, ResolvedRequest } from '../variations/generator.js';
import { sendRequest } from './http-client.js';
import { AsyncRateLimiter } from './rate-limiter.js';
import { enforceTargetSafety, type TargetSafetyOptions, type VerifiedTarget } from './safety.js';
import { evaluateVerdict, type ActualOutcome, type FailureKind, type VerdictOptions } from './verdict.js';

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
}

export interface RunnerOptions {
  targetUrl: string;
  safety?: TargetSafetyOptions;
  concurrency?: number;
  rateLimitRps?: number;
  timeoutMs?: number;
  dryRun?: boolean;
  /**
   * When true, assigns a unique RFC 5737 TEST-NET-2/3 X-Forwarded-For header per request.
   * Useful only when testing a local WAF configured with trustProxy=true so escalating bans
   * and per-IP rate limits do not interfere across regression cases.
   */
  useXff?: boolean;
  verdictOptions?: VerdictOptions;
  onProgress?: (completed: number, total: number, latest: ExecutedCaseResult) => void;
}

export interface RunExecutionOutput {
  target: VerifiedTarget;
  dryRun: boolean;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  results: ExecutedCaseResult[];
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
  cases: readonly ExpandedTestCase[],
  options: RunnerOptions,
): Promise<RunExecutionOutput> {
  // Always enforce safety BEFORE opening any socket (even during dry-run so invalid targets fail fast).
  const target = enforceTargetSafety(options.targetUrl, options.safety);

  const startedAtMs = Date.now();
  const startedAt = new Date(startedAtMs).toISOString();
  const dryRun = options.dryRun ?? false;
  const concurrency = Math.max(1, Math.min(32, options.concurrency ?? 4));
  const rateLimitRps = options.rateLimitRps ?? 25;
  const timeoutMs = options.timeoutMs ?? 5000;

  if (dryRun) {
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
    return {
      target,
      dryRun: true,
      startedAt,
      finishedAt: new Date(finishedAtMs).toISOString(),
      durationMs: finishedAtMs - startedAtMs,
      results,
    };
  }

  const limiter = new AsyncRateLimiter(rateLimitRps);
  const results = new Array<ExecutedCaseResult>(cases.length);
  let nextIndex = 0;
  let completed = 0;

  async function worker(): Promise<void> {
    while (true) {
      const idx = nextIndex;
      nextIndex += 1;
      if (idx >= cases.length) return;

      const tc = cases[idx]!;
      await limiter.acquire();

      const extraHeaders: RawHeader[] = [];
      if (options.useXff) {
        extraHeaders.push({ name: 'X-Forwarded-For', value: docIpForIndex(idx) });
      }

      const response = await sendRequest(target, tc.request, {
        timeoutMs,
        extraHeaders: extraHeaders.length > 0 ? extraHeaders : undefined,
      });

      const verdict = evaluateVerdict(
        tc.baseCase,
        {
          statusCode: response.statusCode,
          error: response.error,
          timedOut: response.timedOut,
        },
        options.verdictOptions,
      );

      const finalHeaders =
        options.useXff && !tc.request.headers.some((h) => h.name.toLowerCase() === 'x-forwarded-for')
          ? [...tc.request.headers, ...extraHeaders]
          : [...tc.request.headers];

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
        reason: verdict.reason,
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
        responseHeaders: response.headers,
        bodyPreview: response.bodyPreview.slice(0, 256),
      };

      results[idx] = item;
      completed += 1;
      options.onProgress?.(completed, cases.length, item);
    }
  }

  const workerCount = Math.min(concurrency, Math.max(1, cases.length));
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  const finishedAtMs = Date.now();
  return {
    target,
    dryRun: false,
    startedAt,
    finishedAt: new Date(finishedAtMs).toISOString(),
    durationMs: finishedAtMs - startedAtMs,
    results,
  };
}
