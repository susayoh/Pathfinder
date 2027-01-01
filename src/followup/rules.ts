import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import type { RawHeader, TestCategory } from '../corpus/schema.js';
import type { ResolvedRequest } from '../variations/index.js';
import type { CaseAnalysis } from '../runner/runner.js';

export const FOLLOW_UP_TRIGGERS = ['missed-attack', 'error-signature', 'reflected', 'timing-slower'] as const;
export type FollowUpTrigger = (typeof FOLLOW_UP_TRIGGERS)[number];

export const FOLLOW_UP_KINDS = ['stored-reflection', 'sibling-path', 'benign-control'] as const;
export type FollowUpKind = (typeof FOLLOW_UP_KINDS)[number];

export const FollowUpRuleSchema = z.object({
  id: z.string().min(1),
  label: z.string().min(1),
  kind: z.enum(FOLLOW_UP_KINDS),
  enabled: z.boolean().default(true),
  triggers: z.array(z.enum(FOLLOW_UP_TRIGGERS)).min(1),
  categories: z.array(z.string().min(1)).optional(),
  maxChecks: z.number().int().min(1).max(10).default(3),
  relatedRoutes: z.array(z.string().startsWith('/')).optional(),
  siblingPaths: z.array(z.string().startsWith('/')).optional(),
  probeValue: z.string().min(1).optional(),
  controlValue: z.string().min(1).optional(),
  reason: z.string().min(1),
});

export const FollowUpRulesConfigSchema = z.object({
  schemaVersion: z.string().default('1.0.0'),
  description: z.string().optional(),
  rules: z.array(FollowUpRuleSchema).default([]),
});

export type FollowUpRule = z.infer<typeof FollowUpRuleSchema>;
export type FollowUpRulesConfig = z.infer<typeof FollowUpRulesConfigSchema>;

export interface PlannedFollowUp {
  ruleId: string;
  ruleLabel: string;
  kind: FollowUpKind;
  reason: string;
  description: string;
  request: ResolvedRequest;
  probeMarker?: string;
}

export interface FollowUpResult {
  id: string;
  parentCaseId: string;
  ruleId: string;
  ruleLabel: string;
  kind: FollowUpKind;
  reason: string;
  description: string;
  statusCode?: number;
  latencyMs: number;
  confirmed: boolean;
  summary: string;
  request: {
    method: ResolvedRequest['method'];
    rawPath: string;
    headers: RawHeader[];
    body?: string;
    transport: ResolvedRequest['transport'];
  };
}

export interface FollowUpMatchInput {
  id: string;
  category: TestCategory;
  expectedVerdict: 'blocked' | 'allowed';
  failureKind: string | null;
  request: {
    method: ResolvedRequest['method'];
    rawPath: string;
    headers: RawHeader[];
    body?: string;
  };
  analysis?: CaseAnalysis;
}

export function defaultFollowUpRulesPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '../../data/follow-up-rules.yaml');
}

export function loadFollowUpRules(filePath: string = defaultFollowUpRulesPath()): FollowUpRulesConfig {
  const raw = fs.readFileSync(filePath, 'utf8');
  const parsed: unknown = filePath.endsWith('.json') ? JSON.parse(raw) : parseYaml(raw);
  const res = FollowUpRulesConfigSchema.safeParse(parsed);
  if (!res.success) {
    const details = res.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Invalid follow-up rules file "${filePath}": ${details}`);
  }
  return res.data;
}

let cachedDefaultFollowUpRules: FollowUpRulesConfig | undefined;

export function getDefaultFollowUpRules(): FollowUpRulesConfig {
  if (!cachedDefaultFollowUpRules) {
    cachedDefaultFollowUpRules = loadFollowUpRules();
  }
  return cachedDefaultFollowUpRules;
}

export function detectTriggers(item: Pick<FollowUpMatchInput, 'expectedVerdict' | 'failureKind' | 'analysis'>): Set<FollowUpTrigger> {
  const triggers = new Set<FollowUpTrigger>();
  if (item.expectedVerdict === 'blocked' && item.failureKind === 'miss') {
    triggers.add('missed-attack');
  }
  if (item.analysis) {
    if (item.analysis.errorMatches.length > 0) {
      triggers.add('error-signature');
    }
    if (item.analysis.reflection?.reflected) {
      triggers.add('reflected');
    }
    if (item.analysis.timing?.significantlySlower) {
      triggers.add('timing-slower');
    }
  }
  return triggers;
}

/**
 * Pure matcher returning enabled follow-up rules triggered by a case result.
 */
export function matchFollowUpRules(
  item: FollowUpMatchInput,
  config: FollowUpRulesConfig = getDefaultFollowUpRules(),
): FollowUpRule[] {
  const activeTriggers = detectTriggers(item);
  if (activeTriggers.size === 0) return [];

  const matched: FollowUpRule[] = [];
  for (const rule of config.rules) {
    if (!rule.enabled) continue;
    if (rule.categories && rule.categories.length > 0 && !rule.categories.includes(item.category)) {
      continue;
    }
    if (rule.triggers.some((t) => activeTriggers.has(t))) {
      matched.push(rule);
    }
  }
  return matched;
}

function splitPathAndQuery(rawPath: string): { pathOnly: string; query: string } {
  const qIdx = rawPath.indexOf('?');
  if (qIdx === -1) return { pathOnly: rawPath || '/', query: '' };
  return { pathOnly: rawPath.slice(0, qIdx) || '/', query: rawPath.slice(qIdx + 1) };
}

/**
 * Builds non-destructive confirmation follow-up requests for a matched rule.
 */
export function buildFollowUpRequests(
  item: FollowUpMatchInput,
  rule: FollowUpRule,
): PlannedFollowUp[] {
  const planned: PlannedFollowUp[] = [];
  const { pathOnly, query } = splitPathAndQuery(item.request.rawPath);

  if (rule.kind === 'stored-reflection') {
    const marker = rule.probeValue ?? 'pf-confirm-check';
    const routes = rule.relatedRoutes ?? [];
    for (const route of routes) {
      if (planned.length >= rule.maxChecks) break;
      const rawPath = `${route}?q=${encodeURIComponent(marker)}`;
      planned.push({
        ruleId: rule.id,
        ruleLabel: rule.label,
        kind: rule.kind,
        reason: rule.reason,
        description: `Check related route ${route} for echo/persistence of marker "${marker}"`,
        probeMarker: marker,
        request: {
          method: 'GET',
          path: route,
          rawQuery: `q=${encodeURIComponent(marker)}`,
          rawPath,
          headers: [],
          transport: 'http',
        },
      });
    }
  } else if (rule.kind === 'sibling-path') {
    const siblings = rule.siblingPaths ?? [];
    for (const sib of siblings) {
      if (sib === pathOnly) continue;
      if (planned.length >= rule.maxChecks) break;
      planned.push({
        ruleId: rule.id,
        ruleLabel: rule.label,
        kind: rule.kind,
        reason: rule.reason,
        description: `Check sibling sensitive path ${sib}`,
        request: {
          method: 'GET',
          path: sib,
          rawQuery: '',
          rawPath: sib,
          headers: [],
          transport: 'http',
        },
      });
    }
  } else if (rule.kind === 'benign-control') {
    const controlValue = rule.controlValue ?? 'hello-pathfinder';
    let controlRawQuery = '';
    if (query.length > 0) {
      const sp = new URLSearchParams(query);
      const benign = new URLSearchParams();
      for (const k of sp.keys()) {
        benign.set(k, controlValue);
      }
      controlRawQuery = benign.toString();
    }
    const controlRawPath = controlRawQuery ? `${pathOnly}?${controlRawQuery}` : pathOnly;
    planned.push({
      ruleId: rule.id,
      ruleLabel: rule.label,
      kind: rule.kind,
      reason: rule.reason,
      description: `Replay GET ${controlRawPath} with benign input`,
      request: {
        method: 'GET',
        path: pathOnly,
        rawQuery: controlRawQuery,
        rawPath: controlRawPath,
        headers: [],
        transport: 'http',
      },
    });
  }

  return planned.slice(0, rule.maxChecks);
}
