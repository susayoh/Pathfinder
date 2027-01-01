import { meetsSeverityThreshold, type SeverityLevel } from './severity.js';
import type { PathfinderReport } from './types.js';

export interface CiGateOptions {
  /** Minimum acceptable overall block rate percentage (0..100). */
  minBlockRate?: number;
  /** Maximum permitted false positives on clean traffic (default: 0). */
  maxFalsePositives?: number;
  /** Fail if baseline diff shows overall or category block rate dropped beyond tolerance (default: true). */
  failOnRegression?: boolean;
  /** Percentage-point tolerance when comparing against baseline block rates (default: 0). */
  regressionTolerance?: number;
  /** Fail if any new missed attack appears compared to baseline (default: true). */
  failOnNewMiss?: boolean;
  /** Fail if network/timeout errors or unexpected status codes occur (default: true). */
  failOnErrors?: boolean;
  /** Fail if any finding (missed attack or false positive) meets or exceeds this severity. */
  failOnSeverity?: SeverityLevel;
}

export interface CiGateResult {
  passed: boolean;
  failures: string[];
}

export function evaluateCiGate(
  report: PathfinderReport,
  options: CiGateOptions = {},
): CiGateResult {
  const failures: string[] = [];
  const maxFalsePositives = options.maxFalsePositives ?? 0;
  const failOnRegression = options.failOnRegression ?? true;
  const tolerance = options.regressionTolerance ?? 0;
  const failOnNewMiss = options.failOnNewMiss ?? true;
  const failOnErrors = options.failOnErrors ?? true;

  if (report.summary.falsePositives > maxFalsePositives) {
    failures.push(
      `False positives detected: ${report.summary.falsePositives} clean request(s) blocked (max allowed: ${maxFalsePositives}).`,
    );
  }

  if (options.minBlockRate !== undefined && report.summary.blockRate !== null) {
    if (report.summary.blockRate < options.minBlockRate) {
      failures.push(
        `Overall block rate ${report.summary.blockRate.toFixed(2)}% is below minimum threshold ${options.minBlockRate.toFixed(2)}%.`,
      );
    }
  }

  if (report.diff) {
    const d = report.diff;
    if (failOnRegression && d.overallBlockRateDelta !== null && d.overallBlockRateDelta < -tolerance) {
      failures.push(
        `Overall block rate regressed from ${d.previousBlockRate?.toFixed(2)}% to ${d.currentBlockRate?.toFixed(2)}% (${d.overallBlockRateDelta.toFixed(2)} pp).`,
      );
    }
    if (failOnRegression) {
      for (const cat of d.categoryDeltas) {
        if (cat.delta !== null && cat.delta < -tolerance) {
          failures.push(
            `Category "${cat.category}" block rate regressed from ${cat.previousBlockRate?.toFixed(2)}% to ${cat.currentBlockRate?.toFixed(2)}% (${cat.delta.toFixed(2)} pp).`,
          );
        }
      }
    }
    if (failOnNewMiss && d.newMisses.length > 0) {
      failures.push(
        `Regression diff found ${d.newMisses.length} new missed attack case(s): ${d.newMisses.map((m) => m.id).slice(0, 10).join(', ')}${d.newMisses.length > 10 ? ', ...' : ''}.`,
      );
    }
    if (d.newFalsePositives.length > 0) {
      failures.push(
        `Regression diff found ${d.newFalsePositives.length} new false positive(s): ${d.newFalsePositives.map((f) => f.id).slice(0, 10).join(', ')}${d.newFalsePositives.length > 10 ? ', ...' : ''}.`,
      );
    }
  }

  if (options.failOnSeverity) {
    const threshold = options.failOnSeverity;
    const offending = [...report.misses, ...report.falsePositives].filter(
      (item) => item.severity && meetsSeverityThreshold(item.severity.level, threshold),
    );
    if (offending.length > 0) {
      const sample = offending
        .map((i) => `${i.id} (${i.severity!.level})`)
        .slice(0, 10)
        .join(', ');
      failures.push(
        `Found ${offending.length} finding(s) at or above severity "${threshold}": ${sample}${offending.length > 10 ? ', ...' : ''}.`,
      );
    }
  }

  if (failOnErrors && report.summary.errors > 0) {
    failures.push(`Execution encountered ${report.summary.errors} network/timeout error(s).`);
  }

  if (failOnErrors && report.summary.rateLimited > 0) {
    failures.push(
      `Execution hit HTTP 429 rate limiting ${report.summary.rateLimited} time(s); lower --rps or enable --use-xff for local trustProxy testing.`,
    );
  }

  return {
    passed: failures.length === 0,
    failures,
  };
}
