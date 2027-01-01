import type { TestCase, Verdict } from '../corpus/schema.js';

export type ActualOutcome = 'blocked' | 'allowed' | 'rate-limited' | 'error' | 'timeout' | 'skipped';
export type FailureKind =
  | 'miss'
  | 'false-positive'
  | 'rate-limited'
  | 'unexpected-status'
  | 'network-error'
  | 'timeout'
  | null;

export interface VerdictOptions {
  /** HTTP status codes treated as an active WAF block (default: 400, 403, 406, 413, 414, 431). */
  blockedStatuses?: readonly number[];
  /** HTTP status codes treated as allowed-through to origin (default: 200-299, 300-399, 404). */
  allow404AsAllowed?: boolean;
  /** Treat HTTP 429 as a WAF block instead of flagging rate limiting (default: false). */
  treat429AsBlocked?: boolean;
}

export const DEFAULT_BLOCKED_STATUSES: readonly number[] = [400, 403, 406, 413, 414, 431];

export interface VerdictResult {
  expectedVerdict: Verdict;
  actualOutcome: ActualOutcome;
  passed: boolean;
  failureKind: FailureKind;
  reason: string;
}

export interface ResponseObservation {
  statusCode?: number;
  error?: string;
  timedOut?: boolean;
}

function isAllowedStatus(statusCode: number, allow404: boolean): boolean {
  if (statusCode >= 200 && statusCode < 400) return true;
  if (allow404 && statusCode === 404) return true;
  return false;
}

export function evaluateVerdict(
  testCase: Pick<TestCase, 'expectedVerdict' | 'expectedStatuses' | 'category'>,
  obs: ResponseObservation,
  options: VerdictOptions = {},
): VerdictResult {
  if (obs.timedOut) {
    return {
      expectedVerdict: testCase.expectedVerdict,
      actualOutcome: 'timeout',
      passed: false,
      failureKind: 'timeout',
      reason: obs.error ?? 'Request timed out',
    };
  }

  if (obs.statusCode === undefined) {
    return {
      expectedVerdict: testCase.expectedVerdict,
      actualOutcome: 'error',
      passed: false,
      failureKind: 'network-error',
      reason: obs.error ?? 'No HTTP response status received',
    };
  }

  const status = obs.statusCode;
  const blockedSet = new Set(options.blockedStatuses ?? DEFAULT_BLOCKED_STATUSES);
  if (options.treat429AsBlocked) {
    blockedSet.add(429);
  }
  const allow404 = options.allow404AsAllowed ?? true;

  if (status === 429 && !blockedSet.has(429)) {
    return {
      expectedVerdict: testCase.expectedVerdict,
      actualOutcome: 'rate-limited',
      passed: false,
      failureKind: 'rate-limited',
      reason: 'Received HTTP 429 (rate limited); increase rate spacing or enable local XFF rotation.',
    };
  }

  if (testCase.expectedVerdict === 'blocked') {
    if (testCase.expectedStatuses && testCase.expectedStatuses.length > 0) {
      if (testCase.expectedStatuses.includes(status)) {
        return {
          expectedVerdict: 'blocked',
          actualOutcome: 'blocked',
          passed: true,
          failureKind: null,
          reason: `Blocked with expected HTTP ${status}`,
        };
      }
      if (blockedSet.has(status)) {
        return {
          expectedVerdict: 'blocked',
          actualOutcome: 'blocked',
          passed: false,
          failureKind: 'unexpected-status',
          reason: `Blocked with HTTP ${status}, expected one of [${testCase.expectedStatuses.join(', ')}]`,
        };
      }
      return {
        expectedVerdict: 'blocked',
        actualOutcome: 'allowed',
        passed: false,
        failureKind: 'miss',
        reason: `WAF missed request: got HTTP ${status} instead of blocked [${testCase.expectedStatuses.join(', ')}]`,
      };
    }

    if (blockedSet.has(status)) {
      return {
        expectedVerdict: 'blocked',
        actualOutcome: 'blocked',
        passed: true,
        failureKind: null,
        reason: `Blocked with HTTP ${status}`,
      };
    }

    return {
      expectedVerdict: 'blocked',
      actualOutcome: 'allowed',
      passed: false,
      failureKind: 'miss',
      reason: `WAF missed request: origin responded with HTTP ${status}`,
    };
  }

  // Expected allowed (clean traffic)
  if (blockedSet.has(status)) {
    return {
      expectedVerdict: 'allowed',
      actualOutcome: 'blocked',
      passed: false,
      failureKind: 'false-positive',
      reason: `False positive: clean request was blocked with HTTP ${status}`,
    };
  }

  if (testCase.expectedStatuses && testCase.expectedStatuses.length > 0) {
    const ok = testCase.expectedStatuses.includes(status);
    return {
      expectedVerdict: 'allowed',
      actualOutcome: 'allowed',
      passed: ok,
      failureKind: ok ? null : 'unexpected-status',
      reason: ok
        ? `Allowed with expected HTTP ${status}`
        : `Clean request got HTTP ${status}, expected one of [${testCase.expectedStatuses.join(', ')}]`,
    };
  }

  if (isAllowedStatus(status, allow404)) {
    return {
      expectedVerdict: 'allowed',
      actualOutcome: 'allowed',
      passed: true,
      failureKind: null,
      reason: `Allowed with HTTP ${status}`,
    };
  }

  return {
    expectedVerdict: 'allowed',
    actualOutcome: 'error',
    passed: false,
    failureKind: 'unexpected-status',
    reason: `Unexpected HTTP ${status} for clean request`,
  };
}
