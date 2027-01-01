import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import type { ExecutedCaseResult } from '../runner/runner.js';

export const SEVERITY_LEVELS = ['low', 'medium', 'high', 'critical'] as const;
export type SeverityLevel = (typeof SEVERITY_LEVELS)[number];

export const SEVERITY_RANK: Readonly<Record<SeverityLevel, number>> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

const SeverityLevelSchema = z.enum(SEVERITY_LEVELS);

const SeverityModifierSchema = z.object({
  id: z.string().min(1),
  when: z.enum(['error-category', 'reflection-context', 'timing-slower']),
  value: z.string().min(1).optional(),
  minSeverity: SeverityLevelSchema.optional(),
  boost: z.number().int().min(0).max(3).default(0),
  reason: z.string().min(1),
});

export const SeverityRulesConfigSchema = z.object({
  schemaVersion: z.string().default('1.0.0'),
  description: z.string().optional(),
  categoryBaseSeverity: z.record(z.string(), SeverityLevelSchema),
  falsePositiveSeverity: SeverityLevelSchema.default('medium'),
  modifiers: z.array(SeverityModifierSchema).default([]),
});

export type SeverityRulesConfig = z.infer<typeof SeverityRulesConfigSchema>;
export type SeverityModifier = z.infer<typeof SeverityModifierSchema>;

export interface SeverityRating {
  level: SeverityLevel;
  baseLevel: SeverityLevel;
  reasons: string[];
}

export function defaultSeverityRulesPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '../../data/severity-rules.yaml');
}

export function loadSeverityRules(filePath: string = defaultSeverityRulesPath()): SeverityRulesConfig {
  const raw = fs.readFileSync(filePath, 'utf8');
  const parsed: unknown = filePath.endsWith('.json') ? JSON.parse(raw) : parseYaml(raw);
  const res = SeverityRulesConfigSchema.safeParse(parsed);
  if (!res.success) {
    const details = res.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Invalid severity rules file "${filePath}": ${details}`);
  }
  return res.data;
}

let cachedDefaultRules: SeverityRulesConfig | undefined;

export function getDefaultSeverityRules(): SeverityRulesConfig {
  if (!cachedDefaultRules) {
    cachedDefaultRules = loadSeverityRules();
  }
  return cachedDefaultRules;
}

function bumpSeverity(level: SeverityLevel, boost: number): SeverityLevel {
  const idx = Math.min(SEVERITY_LEVELS.length - 1, SEVERITY_RANK[level] + boost);
  return SEVERITY_LEVELS[idx]!;
}

function maxSeverity(a: SeverityLevel, b: SeverityLevel): SeverityLevel {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

export function meetsSeverityThreshold(level: SeverityLevel, threshold: SeverityLevel): boolean {
  return SEVERITY_RANK[level] >= SEVERITY_RANK[threshold];
}

export function compareSeverityDesc(
  a: { id: string; severity?: SeverityRating },
  b: { id: string; severity?: SeverityRating },
): number {
  const ra = a.severity ? SEVERITY_RANK[a.severity.level] : -1;
  const rb = b.severity ? SEVERITY_RANK[b.severity.level] : -1;
  if (ra !== rb) return rb - ra;
  return a.id.localeCompare(b.id);
}

/**
 * Pure severity derivation from a finding's category, failure kind, and opt-in analysis evidence.
 */
export function deriveSeverity(
  result: Pick<ExecutedCaseResult, 'category' | 'failureKind' | 'analysis'>,
  rules: SeverityRulesConfig = getDefaultSeverityRules(),
): SeverityRating {
  const isFp = result.failureKind === 'false-positive';
  const baseLevel: SeverityLevel = isFp
    ? rules.falsePositiveSeverity
    : (rules.categoryBaseSeverity[result.category] ?? 'medium');

  let level: SeverityLevel = baseLevel;
  const reasons: string[] = [
    isFp
      ? `Base severity "${baseLevel}" for false positive on legitimate traffic.`
      : `Base severity "${baseLevel}" for category "${result.category}".`,
  ];

  // False positives only apply base severity unless an error signature leaked too.
  const analysis = result.analysis;
  if (analysis) {
    for (const mod of rules.modifiers) {
      let matched = false;
      if (mod.when === 'error-category' && mod.value) {
        matched = analysis.errorMatches.some((m) => m.category === mod.value);
      } else if (mod.when === 'reflection-context' && mod.value && !isFp) {
        matched = analysis.reflection?.reflected === true && analysis.reflection.contexts.includes(mod.value as never);
      } else if (mod.when === 'timing-slower' && !isFp) {
        matched = analysis.timing?.significantlySlower === true;
      }

      if (!matched) continue;
      let next = level;
      if (mod.boost > 0) {
        next = maxSeverity(next, bumpSeverity(baseLevel, mod.boost));
      }
      if (mod.minSeverity) {
        next = maxSeverity(next, mod.minSeverity);
      }
      if (SEVERITY_RANK[next] > SEVERITY_RANK[level]) {
        level = next;
      }
      reasons.push(mod.reason);
    }
  }

  return { level, baseLevel, reasons };
}

export function countSeverities(items: ReadonlyArray<{ severity?: SeverityRating }>): Record<SeverityLevel, number> {
  const counts: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const item of items) {
    if (item.severity) {
      counts[item.severity.level] += 1;
    }
  }
  return counts;
}
