import type { ExecutedCaseResult } from '../runner/runner.js';
import type { PathfinderReport } from './types.js';

function fmtPct(value: number | null): string {
  return value === null ? 'N/A' : `${value.toFixed(2)}%`;
}

function fmtDelta(value: number | null): string {
  if (value === null) return 'N/A';
  if (value > 0) return `+${value.toFixed(2)} pp`;
  if (value < 0) return `${value.toFixed(2)} pp`;
  return '0.00 pp';
}

function formatRawRequest(r: ExecutedCaseResult): string {
  const lines: string[] = [`${r.request.method} ${r.request.rawPath} HTTP/1.1`];
  for (const h of r.request.headers) {
    lines.push(`${h.name}: ${h.value}`);
  }
  if (r.request.body !== undefined && r.request.body.length > 0) {
    lines.push('');
    lines.push(r.request.body);
  }
  return lines.join('\n');
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function renderCaseDetails(title: string, items: ExecutedCaseResult[], headingLevel = '###'): string[] {
  const lines: string[] = [];
  if (items.length === 0) return lines;
  lines.push(`${headingLevel} ${title} (${items.length})`);
  lines.push('');
  for (const item of items) {
    const flipBadge = item.retry?.flippedByChain
      ? ` · **FLIPPED by \`${escapeCell(item.retry.flippedByChain)}\`**`
      : '';
    lines.push(`- **${escapeCell(item.id)}** — ${escapeCell(item.name)} (\`${item.category}\`, variation: \`${item.variationId}\`, HTTP ${item.statusCode ?? 'ERR'})${flipBadge}`);
    lines.push(`  - Reason: ${escapeCell(item.reason)}`);
    lines.push(`  - Notes: ${escapeCell(item.notes)}`);
    lines.push('');
    lines.push('  ```http');
    for (const reqLine of formatRawRequest(item).split('\n')) {
      lines.push(`  ${reqLine}`);
    }
    lines.push('  ```');
    lines.push('');
    if (item.retry) {
      const r = item.retry;
      lines.push(
        `  - **Transform Retries:** ${r.attemptsSent}/${r.budget} sent, ${r.dedupedCandidates} deduped, stopped: \`${r.stoppedReason}\`` +
          (r.backoffMs !== undefined ? `, backoff: ${r.backoffMs} ms` : ''),
      );
      if (r.flippedByChain) {
        lines.push(
          `  - **Verdict Flipped:** \`${item.actualOutcome}\` → \`${r.flippedOutcome ?? 'unknown'}\` via **\`${escapeCell(r.flippedByChain)}\`** (HTTP ${r.flippedStatusCode ?? 'ERR'})`,
        );
      }
      if (r.attempts.length > 0) {
        lines.push('');
        lines.push('  | # | Chain | Len | Status | Outcome | Flipped |');
        lines.push('  | ---: | --- | ---: | ---: | --- | --- |');
        r.attempts.forEach((a, idx) => {
          lines.push(
            `  | ${idx + 1} | \`${escapeCell(a.chainId)}\` | ${a.chainLength} | ${a.statusCode ?? 'ERR'} | \`${a.actualOutcome}\` | ${a.verdictFlipped ? '**YES**' : 'no'} |`,
          );
        });
        lines.push('');
      }
    }
    if (item.analysis) {
      const a = item.analysis;
      if (a.responseDiff) {
        const rd = a.responseDiff;
        const deltaStr = rd.bodyLengthDelta >= 0 ? `+${rd.bodyLengthDelta}` : `${rd.bodyLengthDelta}`;
        lines.push(
          `  - **Response Diff (vs \`${escapeCell(a.baselineRoute)}\`):** similarity=${rd.similarity.toFixed(4)}, ` +
            `bodyLenDelta=${deltaStr}, statusChanged=${rd.statusChanged ? 'yes' : 'no'}, ` +
            `headerChanges=${rd.headerChanges.length}`,
        );
        if (rd.markersAppeared.length > 0 || rd.markersDisappeared.length > 0) {
          lines.push(
            `    - Markers: appeared=[${rd.markersAppeared.map((m) => `\`${escapeCell(m)}\``).join(', ')}], ` +
              `disappeared=[${rd.markersDisappeared.map((m) => `\`${escapeCell(m)}\``).join(', ')}]`,
          );
        }
      }
      if (a.timing?.sufficientSamples) {
        lines.push(
          `  - **Timing:** ${a.timing.significantlySlower ? '**SIGNIFICANTLY SLOWER**' : 'normal'} — ${escapeCell(a.timing.reason)}`,
        );
      }
      if (a.errorMatches.length > 0) {
        lines.push(`  - **Error Signatures (${a.errorMatches.length}):**`);
        for (const m of a.errorMatches) {
          lines.push(
            `    - \`${escapeCell(m.category)}\` (${escapeCell(m.label)}): \`${escapeCell(m.excerpt)}\``,
          );
        }
      }
      if (a.reflection?.reflected) {
        lines.push(
          `  - **Input Reflection:** ${a.reflection.count} occurrence(s) — ` +
            `encodings: [${a.reflection.encodings.map((e) => `\`${e}\``).join(', ')}], ` +
            `contexts: [${a.reflection.contexts.map((c) => `\`${c}\``).join(', ')}]`,
        );
      }
    }
    if (item.session?.expiredDetected) {
      const outcome = item.session.reloginSucceeded
        ? 're-login succeeded, retried once'
        : item.session.reloginAttempted
          ? 're-login failed'
          : 'no automatic re-login (static session)';
      lines.push(`  - **Session Expiry:** detected mid-run (${outcome})`);
    }
  }
  return lines;
}

export function renderMarkdownReport(report: PathfinderReport): string {
  const { summary } = report;
  const lines: string[] = [];

  lines.push('# Pathfinder WAF Validation Report');
  lines.push('');
  lines.push(`- **Target:** \`${report.target}\` (authorized by: \`${report.authorizedBy}\`)`);
  lines.push(`- **Generated:** \`${report.generatedAt}\``);
  lines.push(`- **Mode:** ${report.dryRun ? 'Dry-run (no requests sent)' : 'Live execution'}`);
  lines.push(`- **Duration:** ${report.durationMs} ms`);
  lines.push('');

  lines.push('## Summary');
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | ---: |');
  lines.push(`| Total Executed Requests | ${summary.totalCases} |`);
  lines.push(`| Attack Cases Blocked / Total | ${summary.attacksBlocked} / ${summary.totalAttacks} |`);
  lines.push(`| Overall Block Rate | ${fmtPct(summary.blockRate)} |`);
  lines.push(`| Attacks Missed | ${summary.attacksMissed} |`);
  lines.push(`| Clean Requests Allowed / Total | ${summary.cleanAllowed} / ${summary.totalClean} |`);
  lines.push(`| False Positives (Clean Blocked) | ${summary.falsePositives} (${fmtPct(summary.falsePositiveRate)}) |`);
  lines.push(`| Rate Limited (HTTP 429) | ${summary.rateLimited} |`);
  lines.push(`| Unexpected Statuses | ${summary.unexpectedStatus} |`);
  lines.push(`| Network / Timeout Errors | ${summary.errors} |`);
  lines.push(`| Latency (p50 / p95 / max) | ${summary.latencyMs.p50} ms / ${summary.latencyMs.p95} ms / ${summary.latencyMs.max} ms |`);
  lines.push('');

  if (report.diff) {
    const d = report.diff;
    lines.push('## Regression Diff vs Baseline');
    lines.push('');
    lines.push(`- **Baseline:** \`${d.baselineGeneratedAt}\` (\`${d.baselineTarget}\`)`);
    lines.push(`- **Overall Block Rate Change:** ${fmtPct(d.previousBlockRate)} → ${fmtPct(d.currentBlockRate)} (**${fmtDelta(d.overallBlockRateDelta)}**)`);
    lines.push(`- **New Misses:** ${d.newMisses.length}`);
    lines.push(`- **Fixed Misses:** ${d.fixedMisses.length}`);
    lines.push(`- **New False Positives:** ${d.newFalsePositives.length}`);
    lines.push(`- **Fixed False Positives:** ${d.fixedFalsePositives.length}`);
    lines.push(`- **Regression Detected:** ${d.hasRegression ? '**YES**' : 'No'}`);
    lines.push('');

    lines.push('| Category | Prev Block Rate | Curr Block Rate | Delta | Prev Missed | Curr Missed | Prev FP | Curr FP |');
    lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
    for (const c of d.categoryDeltas) {
      lines.push(
        `| \`${c.category}\` | ${fmtPct(c.previousBlockRate)} | ${fmtPct(c.currentBlockRate)} | ${fmtDelta(c.delta)} | ${c.previousMissed} | ${c.currentMissed} | ${c.previousFalsePositives} | ${c.currentFalsePositives} |`,
      );
    }
    lines.push('');

    lines.push(...renderCaseDetails('New Misses (Regression)', d.newMisses));
    lines.push(...renderCaseDetails('New False Positives (Regression)', d.newFalsePositives));
  }

  lines.push('## Results by Category');
  lines.push('');
  lines.push('| Category | Total | Blocked | Missed | Allowed | False Positives | Rate Limited | Errors | Block Rate | Allow Rate |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const c of report.byCategory) {
    lines.push(
      `| \`${c.category}\` | ${c.total} | ${c.blocked} | ${c.missed} | ${c.allowed} | ${c.falsePositives} | ${c.rateLimited} | ${c.errors} | ${fmtPct(c.blockRate)} | ${fmtPct(c.allowRate)} |`,
    );
  }
  lines.push('');

  lines.push('## Results by Variation');
  lines.push('');
  lines.push('| Variation | Total | Attacks | Blocked | Missed | False Positives | Rate Limited | Errors | Block Rate |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const v of report.byVariation) {
    lines.push(
      `| \`${v.variationId}\` | ${v.total} | ${v.expectedBlocked} | ${v.blocked} | ${v.missed} | ${v.falsePositives} | ${v.rateLimited} | ${v.errors} | ${fmtPct(v.blockRate)} |`,
    );
  }
  lines.push('');

  if (report.retrySummary) {
    const rs = report.retrySummary;
    lines.push('## Transform Retry Analysis');
    lines.push('');
    lines.push('| Metric | Value |');
    lines.push('| --- | ---: |');
    lines.push(`| Cases Retried | ${rs.casesRetried} |`);
    lines.push(`| Verdicts Flipped | ${rs.verdictsFlipped} |`);
    lines.push(`| Total Retry Attempts Sent | ${rs.totalAttempts} |`);
    lines.push(`| Deduplicated Candidates | ${rs.totalDeduped} |`);
    lines.push(`| Stopped on 429 / Ban | ${rs.stoppedForRateLimit} |`);
    lines.push('');
    if (rs.flippedCases.length > 0) {
      lines.push('### Transform Chains That Flipped Verdicts');
      lines.push('');
      lines.push('| Case ID | Category | Transition | Winning Chain | HTTP Status | Attempts |');
      lines.push('| --- | --- | --- | --- | ---: | ---: |');
      for (const f of rs.flippedCases) {
        lines.push(
          `| \`${escapeCell(f.id)}\` | \`${f.category}\` | \`${f.initialOutcome}\` → \`${f.flippedOutcome}\` | **\`${escapeCell(f.flippedByChain)}\`** | ${f.flippedStatusCode ?? 'ERR'} | ${f.attemptsSent} |`,
        );
      }
      lines.push('');
    }
  }

  if (report.analysisSummary) {
    const as = report.analysisSummary;
    lines.push('## Response Analysis');
    lines.push('');
    lines.push('| Metric | Value |');
    lines.push('| --- | ---: |');
    lines.push(`| Cases Analyzed | ${as.casesAnalyzed} |`);
    lines.push(`| Average Response Similarity | ${as.avgSimilarity === null ? 'N/A' : as.avgSimilarity.toFixed(4)} |`);
    lines.push(`| Significantly Slower Responses | ${as.significantlySlowerCount} |`);
    lines.push(`| Cases with Error Signatures | ${as.errorSignatureHits} (${as.totalErrorMatches} match(es)) |`);
    lines.push(`| Cases with Reflected Input | ${as.reflectionsFound} |`);
    lines.push('');
    const errCats = Object.entries(as.errorCategories).sort(([a], [b]) => a.localeCompare(b));
    if (errCats.length > 0) {
      lines.push(
        `- **Error Categories:** ${errCats.map(([cat, count]) => `\`${escapeCell(cat)}\` (${count})`).join(', ')}`,
      );
    }
    const reflCtx = Object.entries(as.reflectionContexts).sort(([a], [b]) => a.localeCompare(b));
    if (reflCtx.length > 0) {
      lines.push(
        `- **Reflection Contexts:** ${reflCtx.map(([ctx, count]) => `\`${escapeCell(ctx)}\` (${count})`).join(', ')}`,
      );
    }
    if (errCats.length > 0 || reflCtx.length > 0) {
      lines.push('');
    }
  }

  if (report.sessionSummary) {
    const ss = report.sessionSummary;
    lines.push('## Session Summary');
    lines.push('');
    lines.push('| Metric | Value |');
    lines.push('| --- | ---: |');
    lines.push(`| Session Mode | \`${ss.mode}\` |`);
    lines.push(`| Initial Authentication | ${ss.initialLoginSucceeded ? 'Succeeded' : 'Failed'} |`);
    lines.push(`| Re-logins Performed | ${ss.reloginCount} |`);
    lines.push(`| Cases Seeing Session Expiry | ${ss.expiredCases} |`);
    lines.push(`| Cases Re-authenticated & Retried | ${ss.reauthenticatedCases} |`);
    lines.push('');
  }

  if (report.coverage) {
    const cov = report.coverage;
    lines.push('## Coverage Map Summary');
    lines.push('');
    lines.push('| Metric | Value |');
    lines.push('| --- | ---: |');
    lines.push(`| Pages Crawled | ${cov.pagesCrawled} |`);
    lines.push(`| Routes Discovered | ${cov.routesDiscovered} |`);
    lines.push(`| Forms Discovered | ${cov.formsDiscovered} |`);
    lines.push(`| Input Surfaces Covered / Discovered | ${cov.inputSurfacesCovered} / ${cov.inputSurfacesDiscovered} (${cov.coveragePercent.toFixed(2)}%) |`);
    lines.push(`| Generated Surface Cases | ${cov.generatedCases} |`);
    lines.push(`| Skipped Paths | ${cov.skippedPaths.length} |`);
    lines.push('');
    if (cov.surfaces.length > 0) {
      lines.push('| Method | Path | Surface | Parameter | Source | Categories Tested |');
      lines.push('| --- | --- | --- | --- | --- | --- |');
      for (const s of cov.surfaces) {
        lines.push(
          `| ${s.method} | \`${escapeCell(s.path)}\` | \`${s.kind}\` | \`${escapeCell(s.param)}\` | ${s.source} | ${s.categoriesTested.map((c) => `\`${c}\``).join(', ')} |`,
        );
      }
      lines.push('');
    }
  }

  lines.push('## Findings');
  lines.push('');
  if (
    report.misses.length === 0 &&
    report.falsePositives.length === 0 &&
    report.unexpectedStatuses.length === 0 &&
    report.rateLimited.length === 0 &&
    report.errors.length === 0
  ) {
    lines.push('No missed attacks, false positives, rate-limit hits, or execution errors.');
    lines.push('');
  } else {
    lines.push(...renderCaseDetails('Missed Attack Cases', report.misses));
    lines.push(...renderCaseDetails('False Positives on Clean Traffic', report.falsePositives));
    lines.push(...renderCaseDetails('Unexpected Status Responses', report.unexpectedStatuses));
    lines.push(...renderCaseDetails('Rate-Limited Requests (HTTP 429)', report.rateLimited));
    lines.push(...renderCaseDetails('Network / Timeout Errors', report.errors));
  }

  return lines.join('\n').trimEnd() + '\n';
}
