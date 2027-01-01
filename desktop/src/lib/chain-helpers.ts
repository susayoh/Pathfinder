import type {
  ChainContext,
  ChainPlan,
  LabSessionRecord,
  PathfinderEvent,
  PathfinderReport,
} from '../../electron/types';

/**
 * Auto-fills Chain Planner context fields from the latest report findings,
 * recon summary, and active session host audit (if present).
 */
export function buildChainContextFromReport(
  report: PathfinderReport | null,
  session: LabSessionRecord | null,
  objective = '',
  priorPlan?: ChainPlan | null,
): ChainContext {
  const findingsLines: string[] = [];
  if (report) {
    const misses = report.misses ?? [];
    for (const f of misses.slice(0, 12)) {
      const sev = f.severity?.level ? `[${f.severity.level.toUpperCase()}] ` : '';
      findingsLines.push(
        `- ${sev}${f.category}: ${f.request.method} ${f.request.rawPath} (HTTP ${f.statusCode ?? 'ERR'}) — ${f.reason}`,
      );
    }
    const fps = report.falsePositives ?? [];
    if (fps.length > 0 && findingsLines.length < 12) {
      findingsLines.push(`- (${fps.length} false positive(s) on clean traffic omitted)`);
    }
  }

  const reconLines: string[] = [];
  if (report?.recon) {
    const r = report.recon;
    reconLines.push(`Host: ${r.host} (${r.summary.openCount} open port(s), ${r.summary.exposuresCount} exposure(s))`);
    for (const svc of r.services.slice(0, 15)) {
      const pv = [svc.product, svc.version].filter(Boolean).join(' ');
      reconLines.push(`- ${svc.port}/tcp ${svc.service}${pv ? ` (${pv})` : ''}${svc.http?.url ? ` ${svc.http.url}` : ''}`);
    }
    for (const ex of r.exposures.slice(0, 10)) {
      reconLines.push(`- Exposure [${ex.severity}] ${ex.title} on port ${ex.port}`);
    }
  }

  const auditLines: string[] = [];
  if (session?.hostAudit) {
    const s = session.hostAudit.summary;
    auditLines.push(
      `Host-Audit (${session.hostAudit.status}, ${s.completedChecks}/${s.totalChecks} checks):`,
    );
    if (s.user) auditLines.push(`- User: ${s.user}`);
    if (s.hostname) auditLines.push(`- Hostname: ${s.hostname}`);
    if (s.os) auditLines.push(`- OS: ${s.os}`);
    auditLines.push(
      `- Interfaces: ${s.interfaceCount}, Listening ports: ${s.listeningPortCount}, Scheduled tasks: ${s.scheduledTaskCount}`,
    );
    for (const item of session.hostAudit.items) {
      if (item.status === 'ok' && item.summary) {
        auditLines.push(`- ${item.label}: ${item.summary}`);
      }
    }
  }

  const priorLines: string[] = [];
  if (priorPlan) {
    for (const step of priorPlan.steps) {
      if (step.status === 'executed' && step.output) {
        priorLines.push(`[${step.title}] $ ${step.command}\n${step.output.slice(0, 600)}`);
      }
    }
  }

  return {
    objective,
    findingsSummary: findingsLines.length > 0 ? findingsLines.join('\n') : undefined,
    reconSummary: reconLines.length > 0 ? reconLines.join('\n') : undefined,
    hostAuditSummary: auditLines.length > 0 ? auditLines.join('\n') : undefined,
    priorStepOutputs: priorLines.length > 0 ? priorLines.join('\n\n') : undefined,
  };
}

/**
 * Converts a ChainPlan into Exploration Graph `lab:chain-step` events so
 * proposed/approved/executed/rejected/failed/skipped steps render live.
 */
export function chainPlanToGraphEvents(
  plan: ChainPlan,
  host?: string,
): PathfinderEvent[] {
  return plan.steps.map((step, idx) => ({
    type: 'lab:chain-step',
    ts: step.executedAt ?? step.decidedAt ?? step.proposedAt,
    planId: plan.id,
    sessionId: plan.sessionId,
    host,
    objective: plan.objective,
    stepId: step.id,
    stepIndex: idx + 1,
    title: step.title,
    command: step.command,
    rationale: step.rationale,
    expectedSignal: step.expectedSignal,
    risk: step.risk,
    status: step.status,
    output: step.output,
    error: step.error,
    executedCount: plan.executedCount,
    budget: plan.budget,
  }));
}

function escapeMdCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

/**
 * Browser-safe Markdown exporter for a PathfinderReport including Chain Plans
 * and Lab Session summaries (host audit + redacted objective checks).
 */
export function formatReportMarkdownClient(report: PathfinderReport): string {
  const lines: string[] = [];
  lines.push(`# Pathfinder Report — ${report.target}`);
  lines.push('');
  lines.push(`- **Generated:** ${report.generatedAt}`);
  lines.push(`- **Schema:** v${report.schemaVersion}`);
  lines.push(`- **Duration:** ${report.durationMs}ms`);
  lines.push(
    `- **Summary:** ${report.summary.attacksBlocked}/${report.summary.totalAttacks} attacks blocked (${report.summary.blockRate !== null ? `${report.summary.blockRate.toFixed(1)}%` : 'N/A'}), ${report.summary.falsePositives} false positives`,
  );
  lines.push('');

  if (report.misses.length > 0 || report.falsePositives.length > 0) {
    lines.push('## Findings');
    lines.push('');
    lines.push('| Severity | Kind | Category | Request | Status | Reason |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const f of [...report.misses, ...report.falsePositives]) {
      lines.push(
        `| ${f.severity?.level ?? '—'} | ${f.failureKind ?? '—'} | ${f.category} | \`${escapeMdCell(`${f.request.method} ${f.request.rawPath}`)}\` | ${f.statusCode ?? 'ERR'} | ${escapeMdCell(f.reason)} |`,
      );
    }
    lines.push('');
  }

  if (report.recon) {
    lines.push('## Recon');
    lines.push('');
    lines.push(
      `Host \`${report.recon.host}\` · ${report.recon.summary.openCount} open port(s) · ${report.recon.summary.exposuresCount} exposure(s)`,
    );
    lines.push('');
  }

  if (report.labSessions && report.labSessions.length > 0) {
    lines.push('## Lab Sessions');
    lines.push('');
    for (const s of report.labSessions) {
      lines.push(
        `- \`${s.id}\` (${s.mode}, \`${s.scopedHost}:${s.boundPort ?? s.port}\`, status: \`${s.status}\`, ${s.commandsSent} cmds)`,
      );
      if (s.hostAudit) {
        lines.push(
          `  - Host-Audit: \`${s.hostAudit.status}\` (${s.hostAudit.summary.completedChecks}/${s.hostAudit.summary.totalChecks} checks, user=${s.hostAudit.summary.user ?? '—'}, host=${s.hostAudit.summary.hostname ?? '—'})`,
        );
      }
      if (s.objectiveChecks) {
        lines.push(
          `  - Objective Tracker: \`${s.objectiveChecks.status}\` (${s.objectiveChecks.summary.found}/${s.objectiveChecks.summary.total} found; contents redacted)`,
        );
      }
    }
    lines.push('');
  }

  if (report.chainPlans && report.chainPlans.length > 0) {
    lines.push('## Lab Chain Plans');
    lines.push('');
    for (const plan of report.chainPlans) {
      lines.push(`### Plan: ${escapeMdCell(plan.objective)} (\`${plan.id.slice(0, 8)}\`)`);
      lines.push('');
      lines.push(
        `- **Session:** \`${escapeMdCell(plan.sessionId)}\` · **Budget:** ${plan.executedCount}/${plan.budget} executed · **Created:** ${plan.createdAt}`,
      );
      lines.push('');
      lines.push('| # | Title | Risk | Status | Command | Rationale | Expected Signal |');
      lines.push('| ---: | --- | --- | --- | --- | --- | --- |');
      plan.steps.forEach((step, idx) => {
        lines.push(
          `| ${idx + 1} | ${escapeMdCell(step.title)} | \`${step.risk}\` | \`${step.status}\` | \`${escapeMdCell(step.command)}\` | ${escapeMdCell(step.rationale)} | ${escapeMdCell(step.expectedSignal || '—')} |`,
        );
      });
      lines.push('');
      plan.steps.forEach((step, idx) => {
        if (step.output) {
          lines.push(`#### Step ${idx + 1} Output: ${escapeMdCell(step.title)}`);
          lines.push('');
          lines.push('```text');
          lines.push(step.output);
          lines.push('```');
          lines.push('');
        } else if (step.error) {
          lines.push(`- **Step ${idx + 1} (${step.status}):** ${escapeMdCell(step.error)}`);
          lines.push('');
        }
      });
    }
  }

  return lines.join('\n').trimEnd() + '\n';
}

export function triggerFileDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
