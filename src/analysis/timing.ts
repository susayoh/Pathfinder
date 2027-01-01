export interface TimingStats {
  count: number;
  min: number;
  max: number;
  mean: number;
  median: number;
  /** Nearest-rank 95th percentile. */
  p95: number;
  /** Sample standard deviation (0 when count <= 1). */
  stdDev: number;
}

export interface TimingComparisonOptions {
  /** Number of standard deviations above baseline median required to flag as slower (default: 3). */
  sigmaThreshold?: number;
  /** Minimum number of valid baseline samples required for a verdict (default: 5). */
  minBaselineSamples?: number;
  /** Minimum number of valid actual samples required for a verdict (default: 1). */
  minActualSamples?: number;
  /** Minimum absolute median shift in ms required to flag as slower (default: 10). */
  minDeltaMs?: number;
}

export interface TimingComparisonResult {
  baseline: TimingStats;
  actual: TimingStats;
  medianDeltaMs: number;
  zScore: number | null;
  thresholdMs: number | null;
  sufficientSamples: boolean;
  significantlySlower: boolean;
  reason: string;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function filterValidSamples(samples: readonly number[]): number[] {
  return samples.filter((v) => Number.isFinite(v) && v >= 0);
}

function computeMedian(sorted: readonly number[]): number {
  const n = sorted.length;
  if (n === 0) return 0;
  const mid = Math.floor(n / 2);
  if (n % 2 === 1) return sorted[mid]!;
  return (sorted[mid - 1]! + sorted[mid]!) / 2;
}

function computePercentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx]!;
}

/**
 * Computes summary timing statistics (min, max, mean, median, p95, sample stdDev)
 * over non-negative finite millisecond samples.
 */
export function computeTimingStats(samples: readonly number[]): TimingStats {
  const valid = filterValidSamples(samples);
  const n = valid.length;
  if (n === 0) {
    return { count: 0, min: 0, max: 0, mean: 0, median: 0, p95: 0, stdDev: 0 };
  }

  const sorted = [...valid].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const mean = sum / n;
  const median = computeMedian(sorted);
  const p95 = computePercentile(sorted, 95);

  let stdDev = 0;
  if (n > 1) {
    const variance = sorted.reduce((acc, v) => acc + (v - mean) ** 2, 0) / (n - 1);
    stdDev = Math.sqrt(variance);
  }

  return {
    count: n,
    min: round2(sorted[0]!),
    max: round2(sorted[n - 1]!),
    mean: round2(mean),
    median: round2(median),
    p95: round2(p95),
    stdDev: round2(stdDev),
  };
}

/**
 * Compares actual response-time samples against baseline samples and returns
 * a statistically grounded "significantly slower" verdict.
 */
export function compareTimingSamples(
  baselineSamples: readonly number[],
  actualSamples: readonly number[],
  options: TimingComparisonOptions = {},
): TimingComparisonResult {
  const sigmaThreshold = options.sigmaThreshold ?? 3;
  const minBaselineSamples = Math.max(1, Math.floor(options.minBaselineSamples ?? 5));
  const minActualSamples = Math.max(1, Math.floor(options.minActualSamples ?? 1));
  const minDeltaMs = Math.max(0, options.minDeltaMs ?? 10);

  const baseline = computeTimingStats(baselineSamples);
  const actual = computeTimingStats(actualSamples);
  const medianDeltaMs = round2(actual.median - baseline.median);

  const sufficientSamples =
    baseline.count >= minBaselineSamples && actual.count >= minActualSamples;

  if (!sufficientSamples) {
    return {
      baseline,
      actual,
      medianDeltaMs,
      zScore: null,
      thresholdMs: null,
      sufficientSamples: false,
      significantlySlower: false,
      reason: `Insufficient samples (baseline: ${baseline.count}/${minBaselineSamples}, actual: ${actual.count}/${minActualSamples}).`,
    };
  }

  const requiredShift = Math.max(sigmaThreshold * baseline.stdDev, minDeltaMs);
  const thresholdMs = round2(baseline.median + requiredShift);
  const zScore = baseline.stdDev > 0 ? round2(medianDeltaMs / baseline.stdDev) : null;
  const significantlySlower = actual.median > thresholdMs;

  let reason: string;
  if (significantlySlower) {
    const zPart = zScore !== null ? `, z=${zScore}σ` : ', baseline σ=0';
    reason = `Actual median (${actual.median}ms) exceeds threshold (${thresholdMs}ms; +${medianDeltaMs}ms vs baseline ${baseline.median}ms${zPart}).`;
  } else {
    reason = `Actual median (${actual.median}ms) is within threshold (${thresholdMs}ms; Δ=${medianDeltaMs}ms vs baseline ${baseline.median}ms).`;
  }

  return {
    baseline,
    actual,
    medianDeltaMs,
    zScore,
    thresholdMs,
    sufficientSamples: true,
    significantlySlower,
    reason,
  };
}
