import { ALL_CATEGORIES } from '../corpus/schema.js';
import type { PathfinderReport } from '../report/types.js';
import { redactSecretValue } from './providers.js';

export const BRAIN_SYSTEM_PROMPT = [
  'You are a defensive security analyst auditing the owner\'s own web application and Web Application Firewall (WAF) using Pathfinder, an authorized regression-testing harness.',
  'Your job is to review the redacted test summary (discovered routes, category metrics, findings with severity/evidence excerpts, and coverage gaps) and propose targeted, non-destructive follow-up verification checks to confirm whether protections hold, verify false-positive fixes, or cover untested parameters.',
  '',
  'Safety and scope rules (strictly enforced by the harness):',
  '- Propose ONLY non-destructive HTTP requests (GET, HEAD, OPTIONS, POST). Never propose DELETE, PUT, or PATCH.',
  '- Never target external hosts or absolute URLs outside the application origin. Use relative paths starting with "/".',
  '- Never target destructive or state-changing endpoints such as /logout, /signout, /delete, /reset, or /purge.',
  '- Keep checks signature-style, inert, and strictly defensive (verification and regression checks, no denial-of-service or destructive commands).',
  '- Do not include Authorization, Cookie, or Host headers.',
  '',
  'Output format (STRICT JSON ONLY — no markdown prose, no explanations outside JSON):',
  '{',
  '  "proposals": [',
  '    {',
  '      "method": "GET" | "POST" | "HEAD" | "OPTIONS",',
  '      "path": "/relative/path",',
  '      "params": { "key": "value" },',
  '      "body": "optional string or JSON object",',
  '      "contentType": "optional MIME type",',
  `      "category": one of [${ALL_CATEGORIES.map((c) => `"${c}"`).join(', ')}],`,
  '      "expectedVerdict": "blocked" | "allowed",',
  '      "rationale": "concise defensive reason for this verification check",',
  '      "expectedSignal": "what status, header, or response behavior confirms the finding or fix"',
  '    }',
  '  ]',
  '}',
  'If no additional checks are warranted, return { "proposals": [] }.',
].join('\n');

const SENSITIVE_KV_REGEX =
  /\b(password|passwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id|sid|csrf[_-]?token|jwt|auth)\b(\s*[=:]\s*)([^\s&;,"'}\]]+)/gi;

const COOKIE_HEADER_REGEX =
  /\b(cookie|set-cookie|authorization|proxy-authorization|x-auth-token|x-api-key|x-goog-api-key)(\s*:\s*)([^\r\n]+)/gi;

const BASIC_AUTH_URL_REGEX = /(https?:\/\/)[^/@\s]+@/gi;

/**
 * Redacts credentials, tokens, cookies, auth headers, and caller-supplied secrets
 * from any text before it is sent to an LLM provider or persisted in reports.
 */
export function redactPromptText(text: string, extraSecrets: readonly string[] = []): string {
  let out = text;
  for (const secret of extraSecrets) {
    if (secret && secret.length >= 4) {
      out = out.replaceAll(secret, '[REDACTED]');
    }
  }
  out = redactSecretValue(out);
  out = out.replace(BASIC_AUTH_URL_REGEX, '$1[REDACTED]@');
  out = out.replace(COOKIE_HEADER_REGEX, '$1$2[REDACTED]');
  out = out.replace(SENSITIVE_KV_REGEX, '$1$2[REDACTED]');
  // JWT-shaped tokens (three base64url segments starting with eyJ)
  out = out.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g, '[REDACTED_JWT]');
  return out;
}

export interface BrainSummaryRoute {
  method: string;
  path: string;
  params: string[];
  status?: string;
}

export interface BrainSummaryFinding {
  id: string;
  category: string;
  failureKind: string;
  severity?: string;
  statusCode?: number;
  method: string;
  path: string;
  reason: string;
  errorSignatures: string[];
  reflectionContexts: string[];
  timingSlower: boolean;
  bodyExcerpt?: string;
}

export interface BrainPriorRoundEntry {
  id: string;
  round: number;
  method: string;
  path: string;
  category: string;
  statusCode?: number;
  outcome: string;
  passed: boolean;
  rationale: string;
  expectedSignal: string;
  errorSignatures?: string[];
  reflectionContexts?: string[];
}

export interface BrainSummaryRecon {
  host: string;
  preset: string;
  portsScanned: number;
  openCount: number;
  services: Array<{
    port: number;
    service: string;
    product?: string;
    version?: string;
    banner: string;
  }>;
  exposures: Array<{
    port: number;
    service: string;
    check: string;
    severity: string;
    title: string;
    evidence: string;
  }>;
}

export interface BrainRunSummary {
  target: string;
  blockRate: number | null;
  attacksBlocked: number;
  attacksMissed: number;
  falsePositives: number;
  severityCounts: Record<string, number>;
  routes: BrainSummaryRoute[];
  byCategory: Array<{
    category: string;
    total: number;
    blocked: number;
    missed: number;
    falsePositives: number;
    blockRate: number | null;
  }>;
  findings: BrainSummaryFinding[];
  coverageGaps: Array<{
    method: string;
    path: string;
    kind: string;
    param: string;
  }>;
  recon?: BrainSummaryRecon;
  memoryContext?: BrainSummaryMemoryContext;
  priorRoundResults?: BrainPriorRoundEntry[];
}

export interface BrainSummaryMemoryContext {
  previousRuns: number;
  lastRunAt: string;
  knownActiveFindings: string[];
  resolvedFindings: string[];
  changedRoutes: string[];
  priorBrainOutcomes: Array<{
    path: string;
    category: string;
    outcome: string;
    passed: boolean;
    expertName?: string;
  }>;
}

function stripQuery(rawPath: string): string {
  const qIdx = rawPath.indexOf('?');
  return qIdx === -1 ? rawPath : rawPath.slice(0, qIdx);
}

/**
 * Builds a compact, strictly redacted structured summary of a Pathfinder run
 * suitable for sending to an external or local LLM provider.
 */
export function buildBrainSummary(
  report: PathfinderReport,
  options: {
    extraSecrets?: readonly string[];
    maxFindings?: number;
    maxRoutes?: number;
    maxGaps?: number;
    priorRoundResults?: readonly BrainPriorRoundEntry[];
    memoryContext?: BrainSummaryMemoryContext;
  } = {},
): BrainRunSummary {
  const secrets = options.extraSecrets ?? [];
  const maxFindings = options.maxFindings ?? 25;
  const maxRoutes = options.maxRoutes ?? 40;
  const maxGaps = options.maxGaps ?? 25;
  const r = (s: string) => redactPromptText(s, secrets);

  const routes: BrainSummaryRoute[] = [];
  if (report.coverageMatrix && report.coverageMatrix.routes.length > 0) {
    for (const row of report.coverageMatrix.routes.slice(0, maxRoutes)) {
      routes.push({
        method: row.method,
        path: r(row.path),
        params: row.paramsDiscovered.map(r),
        status: row.status,
      });
    }
  } else {
    const seen = new Set<string>();
    for (const item of report.results) {
      const cleanPath = stripQuery(item.request.rawPath);
      const key = `${item.request.method} ${cleanPath}`;
      if (seen.has(key)) continue;
      seen.add(key);
      routes.push({
        method: item.request.method,
        path: r(cleanPath),
        params: [],
      });
      if (routes.length >= maxRoutes) break;
    }
  }

  const combinedFindings = [...report.misses, ...report.falsePositives].slice(0, maxFindings);
  const findings: BrainSummaryFinding[] = combinedFindings.map((f) => ({
    id: f.id,
    category: f.category,
    failureKind: f.failureKind ?? 'unknown',
    severity: f.severity?.level,
    statusCode: f.statusCode,
    method: f.request.method,
    path: r(stripQuery(f.request.rawPath)),
    reason: r(f.reason.slice(0, 200)),
    errorSignatures: (f.analysis?.errorMatches ?? []).map((m) => r(`${m.category}: ${m.excerpt.slice(0, 80)}`)),
    reflectionContexts: f.analysis?.reflection?.reflected ? f.analysis.reflection.contexts : [],
    timingSlower: f.analysis?.timing?.significantlySlower === true,
    bodyExcerpt: f.bodyPreview ? r(f.bodyPreview.slice(0, 180)) : undefined,
  }));

  const coverageGaps = (report.coverageMatrix?.untestedSurfaces ?? [])
    .slice(0, maxGaps)
    .map((u) => ({
      method: u.method,
      path: r(u.path),
      kind: u.kind,
      param: r(u.param),
    }));

  const priorRoundResults = options.priorRoundResults?.map((entry) => ({
    ...entry,
    path: r(entry.path),
    rationale: r(entry.rationale),
    expectedSignal: r(entry.expectedSignal),
    errorSignatures: entry.errorSignatures?.map(r),
  }));

  const recon: BrainSummaryRecon | undefined = report.recon
    ? {
        host: r(report.recon.host),
        preset: report.recon.preset,
        portsScanned: report.recon.portsScanned,
        openCount: report.recon.summary.openCount,
        services: report.recon.services.slice(0, 30).map((s) => ({
          port: s.port,
          service: s.service,
          ...(s.product ? { product: r(s.product) } : {}),
          ...(s.version ? { version: r(s.version) } : {}),
          banner: r(s.banner.slice(0, 140)),
        })),
        exposures: report.recon.exposures.slice(0, 20).map((e) => ({
          port: e.port,
          service: e.service,
          check: e.check,
          severity: e.severity,
          title: r(e.title),
          evidence: r(e.evidence.slice(0, 140)),
        })),
      }
    : undefined;

  return {
    target: r(report.target),
    blockRate: report.summary.blockRate,
    attacksBlocked: report.summary.attacksBlocked,
    attacksMissed: report.summary.attacksMissed,
    falsePositives: report.summary.falsePositives,
    severityCounts: { ...report.summary.severityCounts },
    routes,
    byCategory: report.byCategory.map((c) => ({
      category: c.category,
      total: c.total,
      blocked: c.blocked,
      missed: c.missed,
      falsePositives: c.falsePositives,
      blockRate: c.blockRate,
    })),
    findings,
    coverageGaps,
    ...(recon ? { recon } : {}),
    ...(options.memoryContext ? { memoryContext: options.memoryContext } : {}),
    priorRoundResults: priorRoundResults && priorRoundResults.length > 0 ? priorRoundResults : undefined,
  };
}

export function buildBrainUserPrompt(
  summary: BrainRunSummary,
  options: { remainingBudget: number; round: number; maxRounds: number; taskNote?: string },
): string {
  const maxSuggest = Math.max(1, Math.min(options.remainingBudget, 10));
  const roundNote =
    options.round > 1
      ? `This is refinement round ${options.round} of ${options.maxRounds}. Review priorRoundResults and propose refined, non-duplicate checks that address remaining gaps.`
      : `This is analysis round 1 of ${options.maxRounds}.`;

  return [
    roundNote,
    ...(options.taskNote ? [options.taskNote] : []),
    `Remaining proposal budget: ${options.remainingBudget}. Propose up to ${maxSuggest} high-signal, non-destructive verification checks.`,
    'Return strict JSON only: { "proposals": [ ... ] }.',
    '',
    'Redacted run summary:',
    JSON.stringify(summary, null, 2),
  ].join('\n');
}

export function buildBrainRetryPrompt(validationError: string): string {
  return [
    'Your previous response did not match the required strict JSON schema.',
    `Validation error: ${validationError}`,
    'Respond again with ONLY a valid JSON object matching { "proposals": [{ "method", "path", "params", "body", "category", "expectedVerdict", "rationale", "expectedSignal" }] }. No prose or markdown.',
  ].join('\n');
}
