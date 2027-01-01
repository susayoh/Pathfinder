import type { TestCategory } from '../corpus/schema.js';
import type { ExecutedCaseResult } from '../runner/runner.js';
import type { CategoryDelta, PathfinderReport, RegressionDiff } from './types.js';

function roundDelta(curr: number | null, prev: number | null): number | null {
  if (curr === null || prev === null) return null;
  return Math.round((curr - prev) * 100) / 100;
}

export function diffReports(current: PathfinderReport, baseline: PathfinderReport): RegressionDiff {
  const baselineById = new Map<string, ExecutedCaseResult>();
  for (const r of baseline.results) {
    baselineById.set(r.id, r);
  }
  const currentById = new Map<string, ExecutedCaseResult>();
  for (const r of current.results) {
    currentById.set(r.id, r);
  }

  const newMisses: ExecutedCaseResult[] = [];
  const fixedMisses: ExecutedCaseResult[] = [];
  const newFalsePositives: ExecutedCaseResult[] = [];
  const fixedFalsePositives: ExecutedCaseResult[] = [];

  for (const r of current.results) {
    const prev = baselineById.get(r.id);
    if (r.expectedVerdict === 'blocked' && r.failureKind === 'miss') {
      if (!prev || prev.failureKind !== 'miss') {
        newMisses.push(r);
      }
    }
    if (r.expectedVerdict === 'allowed' && r.failureKind === 'false-positive') {
      if (!prev || prev.failureKind !== 'false-positive') {
        newFalsePositives.push(r);
      }
    }
  }

  for (const prev of baseline.results) {
    const curr = currentById.get(prev.id);
    if (prev.expectedVerdict === 'blocked' && prev.failureKind === 'miss') {
      if (curr && curr.actualOutcome === 'blocked' && curr.failureKind !== 'miss') {
        fixedMisses.push(curr);
      }
    }
    if (prev.expectedVerdict === 'allowed' && prev.failureKind === 'false-positive') {
      if (curr && curr.actualOutcome === 'allowed' && curr.failureKind !== 'false-positive') {
        fixedFalsePositives.push(curr);
      }
    }
  }

  const allCategories = new Set<TestCategory>();
  for (const c of baseline.byCategory) allCategories.add(c.category);
  for (const c of current.byCategory) allCategories.add(c.category);

  const prevCatMap = new Map(baseline.byCategory.map((c) => [c.category, c]));
  const currCatMap = new Map(current.byCategory.map((c) => [c.category, c]));

  const categoryDeltas: CategoryDelta[] = Array.from(allCategories)
    .sort((a, b) => a.localeCompare(b))
    .map((category) => {
      const prev = prevCatMap.get(category);
      const curr = currCatMap.get(category);
      const previousBlockRate = prev?.blockRate ?? null;
      const currentBlockRate = curr?.blockRate ?? null;
      return {
        category,
        previousBlockRate,
        currentBlockRate,
        delta: roundDelta(currentBlockRate, previousBlockRate),
        previousMissed: prev?.missed ?? 0,
        currentMissed: curr?.missed ?? 0,
        previousFalsePositives: prev?.falsePositives ?? 0,
        currentFalsePositives: curr?.falsePositives ?? 0,
      };
    });

  const overallBlockRateDelta = roundDelta(current.summary.blockRate, baseline.summary.blockRate);
  const hasRegression =
    newMisses.length > 0 ||
    newFalsePositives.length > 0 ||
    (overallBlockRateDelta !== null && overallBlockRateDelta < 0);

  return {
    baselineGeneratedAt: baseline.generatedAt,
    baselineTarget: baseline.target,
    overallBlockRateDelta,
    previousBlockRate: baseline.summary.blockRate,
    currentBlockRate: current.summary.blockRate,
    newMisses,
    fixedMisses,
    newFalsePositives,
    fixedFalsePositives,
    categoryDeltas,
    hasRegression,
  };
}
