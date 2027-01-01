import { describe, expect, it } from 'vitest';
import {
  MOCK_WAF_EXPECTED_FALSE_POSITIVES,
  MOCK_WAF_EXPECTED_MISSES,
  runSelfTest,
} from '../../src/selftest/mock-waf.js';

describe('mock WAF self-test', () => {
  it('detects exactly the planted misses and false positive with zero phantom gaps', async () => {
    const result = await runSelfTest();
    expect(result.unexpectedDifferences).toEqual([]);
    expect(result.passed).toBe(true);
    expect(result.actualMisses).toEqual([...MOCK_WAF_EXPECTED_MISSES].sort());
    expect(result.actualFalsePositives).toEqual([...MOCK_WAF_EXPECTED_FALSE_POSITIVES].sort());
    expect(result.ciGate.passed).toBe(false);
    expect(result.coverage.formsDiscovered).toBe(1);
    expect(result.coverage.inputSurfacesCovered).toBe(result.coverage.inputSurfacesDiscovered);
  });
});
