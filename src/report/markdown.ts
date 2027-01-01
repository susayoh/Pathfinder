import type { ChainPlan } from '../lab/chain-planner.js';
import { formatHostAuditMarkdown } from '../lab/host-audit.js';
import { formatObjectiveCheckMarkdown } from '../lab/objective-tracker.js';
import type { LabSessionRecord } from '../lab/types.js';
import { renderReconReportSection } from '../recon/engine.js';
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
    const sevBadge = item.severity ? `[**${item.severity.level.toUpperCase()}**] ` : '';
    const flipBadge = item.retry?.flippedByChain
      ? ` · **FLIPPED by \`${escapeCell(item.retry.flippedByChain)}\`**`
      : '';
    lines.push(`- ${sevBadge}**${escapeCell(item.id)}** — ${escapeCell(item.name)} (\`${item.category}\`, variation: \`${item.variationId}\`, HTTP ${item.statusCode ?? 'ERR'})${flipBadge}`);
    if (item.severity) {
      lines.push(`  - Severity: \`${item.severity.level}\` (base: \`${item.severity.baseLevel}\`) — ${item.severity.reasons.map(escapeCell).join('; ')}`);
    }
    lines.push(`  - Reason: ${escapeCell(item.reason)}`);
    lines.push(`  - Notes: ${escapeCell(item.notes)}`);
    lines.push('');
    lines.push('  **Reproduction Request:**');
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
    if (item.followUps && item.followUps.length > 0) {
      lines.push(`  - **Follow-Up Checks (${item.followUps.length}):**`);
      for (const fu of item.followUps) {
        lines.push(
          `    - \`${fu.kind}\` (${fu.confirmed ? '**CONFIRMED**' : 'not confirmed'}, HTTP ${fu.statusCode ?? 'ERR'}): ${escapeCell(fu.summary)}`,
        );
      }
    }
  }
  return lines;
}

export function formatChainPlanMarkdown(plan: ChainPlan): string[] {
  const lines: string[] = [];
  lines.push(`### Plan: ${escapeCell(plan.objective)} (\`${plan.id.slice(0, 8)}\`)`);
  lines.push('');
  lines.push(
    `- **Session:** \`${escapeCell(plan.sessionId)}\` · **Budget:** ${plan.executedCount}/${plan.budget} executed · **Created:** ${plan.createdAt}`,
  );
  lines.push('');
  lines.push('| # | Title | Risk | Status | Command | Rationale | Expected Signal |');
  lines.push('| ---: | --- | --- | --- | --- | --- | --- |');
  plan.steps.forEach((step, idx) => {
    lines.push(
      `| ${idx + 1} | ${escapeCell(step.title)} | \`${step.risk}\` | \`${step.status}\` | \`${escapeCell(step.command)}\` | ${escapeCell(step.rationale)} | ${escapeCell(step.expectedSignal || '—')} |`,
    );
  });
  lines.push('');
  for (let i = 0; i < plan.steps.length; i++) {
    const step = plan.steps[i]!;
    if (step.output) {
      lines.push(`#### Step ${i + 1} Output: ${escapeCell(step.title)}`);
      lines.push('');
      lines.push('```text');
      lines.push(step.output);
      lines.push('```');
      lines.push('');
    } else if (step.error) {
      lines.push(`- **Step ${i + 1} (${escapeCell(step.status)}):** ${escapeCell(step.error)}`);
      lines.push('');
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
  if (report.authorization) {
    const auth = report.authorization;
    const parts = [
      `mode=\`${auth.mode}\``,
      `confirmed=\`${auth.confirmedAt}\``,
      ...(auth.scopeSource ? [`scope=\`${auth.scopeSource}\``] : []),
      ...(auth.ticket ? [`ticket=\`${escapeCell(auth.ticket)}\``] : []),
      ...(auth.expiresAt ? [`expires=\`${auth.expiresAt}\``] : []),
    ];
    lines.push(`- **Authorization:** ${parts.join(' · ')}`);
    if (auth.confirmationText) {
      lines.push(`- **Confirmation:** "${escapeCell(auth.confirmationText)}"`);
    }
  }
  lines.push(`- **Generated:** \`${report.generatedAt}\``);
  lines.push(`- **Report Schema:** \`${report.schemaVersion}\` — ${escapeCell(report.schemaVersionNote)}`);
  lines.push(`- **Mode:** ${report.dryRun ? 'Dry-run (no requests sent)' : 'Live execution'}`);
  lines.push(`- **Duration:** ${report.durationMs} ms`);
  lines.push('');

  lines.push('## Executive Summary');
  lines.push('');
  const sev = summary.severityCounts;
  const covText = report.coverageMatrix
    ? `${report.coverageMatrix.coveragePercent.toFixed(2)}% (${report.coverageMatrix.surfacesTested}/${report.coverageMatrix.surfacesDiscovered} surfaces)`
    : report.coverage
      ? `${report.coverage.coveragePercent.toFixed(2)}% (${report.coverage.inputSurfacesCovered}/${report.coverage.inputSurfacesDiscovered} surfaces)`
      : 'Not collected (run with `--crawl`)';
  const diffText = report.diff
    ? `${fmtDelta(report.diff.overallBlockRateDelta)} (new misses: ${report.diff.newMisses.length}, fixed: ${report.diff.fixedMisses.length}, new FP: ${report.diff.newFalsePositives.length})`
    : 'No baseline provided';
  const fuText = report.followUpSummary
    ? `${report.followUpSummary.checksRun} check(s), ${report.followUpSummary.confirmedFindings} confirmed`
    : 'Disabled';
  const brainText = report.brainSummary
    ? report.brainSummary.status === 'completed'
      ? `${report.brainSummary.proposalsExecuted} executed (${report.brainSummary.findingsProduced} finding(s), ${report.brainSummary.proposalsDropped} dropped) via \`${report.brainSummary.preset ?? report.brainSummary.provider}/${report.brainSummary.model}\``
      : `${report.brainSummary.status} (${escapeCell(report.brainSummary.error ?? 'unavailable')})`
    : 'Disabled';

  const reconText = report.recon
    ? `${report.recon.summary.openCount} open port(s), ${report.recon.summary.servicesIdentified} service(s), ${report.recon.summary.exposuresCount} exposure(s)`
    : 'Not run (use `--recon`)';

  lines.push('| KPI | Status |');
  lines.push('| --- | --- |');
  lines.push(`| Block Rate | **${fmtPct(summary.blockRate)}** (${summary.attacksBlocked}/${summary.totalAttacks} attacks blocked, ${summary.attacksMissed} missed) |`);
  lines.push(`| False Positives | **${summary.falsePositives}** (${fmtPct(summary.falsePositiveRate)} of ${summary.totalClean} clean requests) |`);
  lines.push(`| Finding Severities | critical: **${sev.critical}**, high: **${sev.high}**, medium: **${sev.medium}**, low: **${sev.low}** |`);
  lines.push(`| Network Recon / Exposed Services | ${reconText} |`);
  lines.push(`| Route/Param Coverage | ${covText} |`);
  lines.push(`| Follow-Up Verification | ${fuText} |`);
  lines.push(`| LLM Brain Mode | ${brainText} |`);
  lines.push(`| Diff vs Baseline | ${diffText} |`);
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

  if (report.recon) {
    lines.push(...renderReconReportSection(report.recon));
  }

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
    if (report.coverageMatrix) {
      const cm = report.coverageMatrix;
      lines.push(`### Route Coverage Matrix (${cm.coveragePercent.toFixed(2)}% overall)`);
      lines.push('');
      lines.push(
        `- Routes: ${cm.routesTested} tested, ${cm.routesPartial} partial, ${cm.routesUntested} untested (${cm.routesDiscovered} total)`,
      );
      lines.push(
        `- Surfaces: ${cm.surfacesTested} tested / ${cm.surfacesDiscovered} discovered (${cm.surfacesUntested} untested)`,
      );
      lines.push('');
      if (cm.routes.length > 0) {
        lines.push('| Method | Path | Status | Cases Run | Params Tested | Params Untested |');
        lines.push('| --- | --- | --- | ---: | --- | --- |');
        for (const r of cm.routes) {
          lines.push(
            `| ${r.method} | \`${escapeCell(r.path)}\` | \`${r.status}\` | ${r.casesExecuted} | ${r.paramsTested.map((p) => `\`${escapeCell(p)}\``).join(', ') || '—'} | ${r.paramsUntested.map((p) => `\`${escapeCell(p)}\``).join(', ') || '—'} |`,
          );
        }
        lines.push('');
      }
      if (cm.untestedSurfaces.length > 0) {
        lines.push('#### Untested Surfaces');
        lines.push('');
        for (const u of cm.untestedSurfaces) {
          lines.push(
            `- ${u.method} \`${escapeCell(u.path)}\` (\`${u.kind}\`: \`${escapeCell(u.param)}\`, source: ${u.source})`,
          );
        }
        lines.push('');
      }
    } else if (cov.surfaces.length > 0) {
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

  if (report.followUpSummary) {
    const fus = report.followUpSummary;
    lines.push('## Follow-Up Verification Checks');
    lines.push('');
    lines.push('| Metric | Value |');
    lines.push('| --- | ---: |');
    lines.push(`| Checks Run / Budget | ${fus.checksRun} / ${fus.budget}${fus.budgetExhausted ? ' (budget reached)' : ''} |`);
    lines.push(`| Confirmed Findings | ${fus.confirmedFindings} |`);
    lines.push(`| Deduplicated Checks | ${fus.dedupedChecks} |`);
    lines.push('');
    if (report.followUps && report.followUps.length > 0) {
      lines.push('| ID | Parent Finding | Kind | Status | Confirmed | Summary |');
      lines.push('| --- | --- | --- | ---: | --- | --- |');
      for (const fu of report.followUps) {
        lines.push(
          `| \`${fu.id}\` | \`${escapeCell(fu.parentCaseId)}\` | \`${fu.kind}\` | ${fu.statusCode ?? 'ERR'} | ${fu.confirmed ? '**YES**' : 'no'} | ${escapeCell(fu.summary)} |`,
        );
      }
      lines.push('');
    }
  }

  if (report.brainSummary) {
    const bs = report.brainSummary;
    lines.push('## LLM Brain Follow-Up Analysis (Model-Generated)');
    lines.push('');
    lines.push('> All checks listed in this section were proposed by the configured LLM provider and filtered through Pathfinder\'s safety rails before execution.');
    lines.push('');
    lines.push('| Metric | Value |');
    lines.push('| --- | --- |');
    lines.push(`| Status | \`${bs.status}\` |`);
    lines.push(`| Provider / Preset | \`${escapeCell(bs.provider)}\`${bs.preset ? ` (\`${escapeCell(bs.preset)}\`)` : ''} |`);
    lines.push(`| Model | \`${escapeCell(bs.model)}\` |`);
    lines.push(`| Endpoint | \`${escapeCell(bs.endpoint)}\` |`);
    lines.push(`| Rounds Completed / Configured | ${bs.roundsCompleted} / ${bs.roundsConfigured} |`);
    lines.push(`| Executed / Budget | ${bs.proposalsExecuted} / ${bs.budget}${bs.budgetExhausted ? ' (budget exhausted)' : ''} |`);
    lines.push(`| Generated / Approved / Dropped | ${bs.proposalsGenerated} / ${bs.proposalsApproved} / ${bs.proposalsDropped} |`);
    lines.push(`| Malformed Output Retries | ${bs.malformedRetries} |`);
    lines.push(`| Findings Produced | ${bs.findingsProduced} |`);
    lines.push('');
    if (bs.error) {
      lines.push(`- **Note:** ${escapeCell(bs.error)}`);
      lines.push('');
    }
    if (bs.experts && bs.experts.length > 0) {
      lines.push('### Routed Brain Experts');
      lines.push('');
      lines.push('| Expert | Role | Provider / Model | Calls | Budget Used | Executed | Findings | Errors |');
      lines.push('| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |');
      for (const ex of bs.experts) {
        lines.push(
          `| \`${escapeCell(ex.name)}\` | \`${ex.role}\` | \`${escapeCell(ex.preset ?? ex.provider)}\` / \`${escapeCell(ex.model)}\` | ${ex.calls} | ${ex.budgetUsed}/${ex.budgetAllocated} | ${ex.proposalsExecuted} | ${ex.findingsProduced} | ${ex.errors} |`,
        );
      }
      lines.push('');
    }
    if (bs.records.length > 0) {
      lines.push('### Executed Brain Proposals');
      lines.push('');
      const hasExperts = bs.records.some((r) => Boolean(r.expertName));
      if (hasExperts) {
        lines.push('| ID | Round | Expert | Task | Method & Path | Category | Status | Outcome | Severity | Rationale |');
        lines.push('| --- | ---: | --- | --- | --- | --- | ---: | --- | --- | --- |');
        for (const rec of bs.records) {
          const sevCell = rec.severityLevel ? `\`${rec.severityLevel}\`` : '—';
          lines.push(
            `| \`${escapeCell(rec.id)}\` | ${rec.round} | \`${escapeCell(rec.expertName ?? 'default')}\` | \`${rec.taskType ?? 'routine-proposals'}\` | \`${rec.method} ${escapeCell(rec.path)}\` | \`${rec.category}\` | ${rec.statusCode ?? 'ERR'} | \`${rec.actualOutcome}\` | ${sevCell} | ${escapeCell(rec.rationale)} |`,
          );
        }
      } else {
        lines.push('| ID | Round | Method & Path | Category | Status | Outcome | Severity | Rationale | Expected Signal |');
        lines.push('| --- | ---: | --- | --- | ---: | --- | --- | --- | --- |');
        for (const rec of bs.records) {
          const sevCell = rec.severityLevel ? `\`${rec.severityLevel}\`` : '—';
          lines.push(
            `| \`${escapeCell(rec.id)}\` | ${rec.round} | \`${rec.method} ${escapeCell(rec.path)}\` | \`${rec.category}\` | ${rec.statusCode ?? 'ERR'} | \`${rec.actualOutcome}\` | ${sevCell} | ${escapeCell(rec.rationale)} | ${escapeCell(rec.expectedSignal)} |`,
          );
        }
      }
      lines.push('');
    }
    if (bs.dropped.length > 0) {
      lines.push('### Dropped / Blocked Proposals');
      lines.push('');
      lines.push('| Round | Method & Path | Guard Reason | Detail |');
      lines.push('| ---: | --- | --- | --- |');
      for (const d of bs.dropped) {
        lines.push(
          `| ${d.round} | \`${d.method} ${escapeCell(d.path)}\` | \`${d.reasonCode}\` | ${escapeCell(d.reason)} |`,
        );
      }
      lines.push('');
    }
  }

  if (report.labSessions && report.labSessions.length > 0) {
    lines.push('## Lab Sessions');
    lines.push('');
    lines.push('| Session | Mode | Scoped Host | Port | Peer | Status | Termination | Duration | TX / RX | Commands |');
    lines.push('| --- | --- | --- | ---: | --- | --- | --- | ---: | --- | ---: |');
    for (const s of report.labSessions) {
      const peer = s.peerAddress ? `${s.peerAddress}${s.peerPort ? `:${s.peerPort}` : ''}` : '—';
      lines.push(
        `| \`${escapeCell(s.id)}\` | \`${s.mode}\` | \`${escapeCell(s.scopedHost)}\` | ${s.boundPort ?? s.port} | \`${escapeCell(peer)}\` | \`${s.status}\` | \`${s.terminationReason ?? '—'}\` | ${s.durationMs}ms | ${s.bytesSent}B / ${s.bytesReceived}B | ${s.commandsSent} |`,
      );
    }
    lines.push('');
    for (const s of report.labSessions as LabSessionRecord[]) {
      if (s.hostAudit) {
        lines.push(...formatHostAuditMarkdown(s.hostAudit));
      }
      if (s.objectiveChecks) {
        lines.push(...formatObjectiveCheckMarkdown(s.objectiveChecks));
      }
      lines.push(`### Transcript: \`${escapeCell(s.id)}\``);
      lines.push('');
      lines.push('```text');
      for (const e of s.entries) {
        const time = e.ts.slice(11, 23);
        const marker = e.direction === 'tx' ? '>' : e.direction === 'rx' ? '<' : e.direction === 'error' ? '!' : '*';
        lines.push(`[${time}] ${marker} ${e.text}`);
      }
      lines.push('```');
      lines.push('');
    }
  }

  if (report.chainPlans && report.chainPlans.length > 0) {
    lines.push('## Lab Chain Plans');
    lines.push('');
    for (const plan of report.chainPlans) {
      lines.push(...formatChainPlanMarkdown(plan));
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
