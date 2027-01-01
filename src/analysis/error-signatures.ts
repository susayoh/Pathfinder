import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

export const ERROR_SIGNATURE_CATEGORIES = [
  'database',
  'stack-trace',
  'template',
  'framework-debug',
] as const;

export const ErrorSignatureDefinitionSchema = z.object({
  id: z.string().min(1),
  category: z.string().min(1),
  label: z.string().min(1),
  pattern: z.string().min(1),
  flags: z.string().default('i'),
});

export const ErrorSignaturesFileSchema = z.object({
  schemaVersion: z.string().default('1.0.0'),
  name: z.string().min(1),
  description: z.string().optional(),
  signatures: z.array(ErrorSignatureDefinitionSchema).min(1),
});

export type ErrorSignatureDefinition = z.infer<typeof ErrorSignatureDefinitionSchema>;
export type ErrorSignaturesFile = z.infer<typeof ErrorSignaturesFileSchema>;

export interface CompiledErrorSignature {
  id: string;
  category: string;
  label: string;
  regex: RegExp;
}

export interface ErrorSignatureMatch {
  id: string;
  category: string;
  label: string;
  matchedText: string;
  excerpt: string;
  index: number;
}

export interface MatchErrorSignaturesOptions {
  /** Maximum characters included in each match excerpt (default: 140). */
  maxExcerptLength?: number;
}

function defaultSignaturesPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(here, '../../data/error-signatures.yaml');
}

function buildExcerpt(body: string, matchIndex: number, matchLength: number, maxLen: number): string {
  const halfPad = Math.max(10, Math.floor((maxLen - matchLength) / 2));
  const start = Math.max(0, matchIndex - halfPad);
  const end = Math.min(body.length, matchIndex + matchLength + halfPad);
  const prefix = start > 0 ? '...' : '';
  const suffix = end < body.length ? '...' : '';
  const slice = body.slice(start, end).replace(/\s+/g, ' ').trim();
  const combined = `${prefix}${slice}${suffix}`;
  return combined.length > maxLen + 6 ? `${combined.slice(0, maxLen + 3)}...` : combined;
}

/**
 * Pure helper compiling validated error signature definitions into RegExp matchers.
 * Strips the global flag so repeated exec() calls stay stateless.
 */
export function compileErrorSignatures(
  definitions: readonly ErrorSignatureDefinition[],
): CompiledErrorSignature[] {
  return definitions.map((def) => {
    const safeFlags = (def.flags ?? '').replace(/g/g, '');
    return {
      id: def.id,
      category: def.category,
      label: def.label,
      regex: new RegExp(def.pattern, safeFlags),
    };
  });
}

/**
 * Pure parser validating raw JSON/YAML error signature definitions.
 */
export function parseErrorSignatures(raw: unknown): CompiledErrorSignature[] {
  const parsed = ErrorSignaturesFileSchema.safeParse(raw);
  if (!parsed.success) {
    const details = parsed.error.issues
      .map((issue) => `  - ${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('\n');
    throw new Error(`Invalid error signatures definition:\n${details}`);
  }
  return compileErrorSignatures(parsed.data.signatures);
}

let cachedDefaultSignatures: CompiledErrorSignature[] | null = null;

/**
 * Loads and compiles error signatures from a YAML or JSON file.
 * Defaults to the bundled `data/error-signatures.yaml`.
 */
export function loadErrorSignatures(filePath?: string): CompiledErrorSignature[] {
  if (!filePath && cachedDefaultSignatures) {
    return cachedDefaultSignatures;
  }
  const resolved = path.resolve(filePath ?? defaultSignaturesPath());
  const content = fs.readFileSync(resolved, 'utf8');
  const ext = path.extname(resolved).toLowerCase();
  const raw = ext === '.json' ? (JSON.parse(content) as unknown) : (parseYaml(content) as unknown);
  const compiled = parseErrorSignatures(raw);
  if (!filePath) {
    cachedDefaultSignatures = compiled;
  }
  return compiled;
}

/**
 * Pure matcher scanning a response body against compiled error signatures.
 */
export function matchErrorSignatures(
  body: string,
  signatures?: readonly CompiledErrorSignature[],
  options: MatchErrorSignaturesOptions = {},
): ErrorSignatureMatch[] {
  if (!body) return [];
  const active = signatures ?? loadErrorSignatures();
  const maxExcerptLength = options.maxExcerptLength ?? 140;
  const matches: ErrorSignatureMatch[] = [];

  for (const sig of active) {
    const m = sig.regex.exec(body);
    if (!m) continue;
    const matchedText = m[0];
    matches.push({
      id: sig.id,
      category: sig.category,
      label: sig.label,
      matchedText,
      excerpt: buildExcerpt(body, m.index, matchedText.length, maxExcerptLength),
      index: m.index,
    });
  }

  return matches;
}
