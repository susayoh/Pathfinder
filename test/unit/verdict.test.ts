import { describe, expect, it } from 'vitest';
import { evaluateVerdict } from '../../src/runner/verdict.js';

describe('verdict evaluation logic', () => {
  it('marks blocked attacks as pass and allowed attacks as miss', () => {
    const attack = { expectedVerdict: 'blocked' as const, category: 'sqli' as const };
    expect(evaluateVerdict(attack, { statusCode: 403 })).toMatchObject({
      actualOutcome: 'blocked',
      passed: true,
      failureKind: null,
    });
    expect(evaluateVerdict(attack, { statusCode: 200 })).toMatchObject({
      actualOutcome: 'allowed',
      passed: false,
      failureKind: 'miss',
    });
  });

  it('respects per-case expectedStatuses strictly', () => {
    const attack = {
      expectedVerdict: 'blocked' as const,
      expectedStatuses: [400],
      category: 'header-injection' as const,
    };
    expect(evaluateVerdict(attack, { statusCode: 400 }).passed).toBe(true);
    expect(evaluateVerdict(attack, { statusCode: 403 })).toMatchObject({
      actualOutcome: 'blocked',
      passed: false,
      failureKind: 'unexpected-status',
    });
    expect(evaluateVerdict(attack, { statusCode: 200 })).toMatchObject({
      actualOutcome: 'allowed',
      passed: false,
      failureKind: 'miss',
    });
  });

  it('treats blocked clean traffic as false-positive failures', () => {
    const clean = { expectedVerdict: 'allowed' as const, category: 'clean' as const };
    expect(evaluateVerdict(clean, { statusCode: 200 })).toMatchObject({
      actualOutcome: 'allowed',
      passed: true,
      failureKind: null,
    });
    expect(evaluateVerdict(clean, { statusCode: 403 })).toMatchObject({
      actualOutcome: 'blocked',
      passed: false,
      failureKind: 'false-positive',
    });
    expect(evaluateVerdict(clean, { statusCode: 404 }).passed).toBe(true);
    expect(evaluateVerdict(clean, { statusCode: 404 }, { allow404AsAllowed: false }).passed).toBe(false);
  });

  it('distinguishes HTTP 429 rate-limiting unless treat429AsBlocked is set', () => {
    const attack = { expectedVerdict: 'blocked' as const, category: 'sqli' as const };
    expect(evaluateVerdict(attack, { statusCode: 429 })).toMatchObject({
      actualOutcome: 'rate-limited',
      passed: false,
      failureKind: 'rate-limited',
    });
    expect(evaluateVerdict(attack, { statusCode: 429 }, { treat429AsBlocked: true })).toMatchObject({
      actualOutcome: 'blocked',
      passed: true,
      failureKind: null,
    });
  });

  it('classifies timeouts and network errors accurately', () => {
    const attack = { expectedVerdict: 'blocked' as const, category: 'xss' as const };
    expect(evaluateVerdict(attack, { timedOut: true, error: 'boom' })).toMatchObject({
      actualOutcome: 'timeout',
      passed: false,
      failureKind: 'timeout',
    });
    expect(evaluateVerdict(attack, { error: 'ECONNREFUSED' })).toMatchObject({
      actualOutcome: 'error',
      passed: false,
      failureKind: 'network-error',
    });
  });
});
