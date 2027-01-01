import { z } from 'zod';
import { ALL_CATEGORIES, type HttpMethod, type TestCategory } from '../corpus/schema.js';

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as const;

const ParamValueSchema = z.union([z.string(), z.number(), z.boolean()]).transform((v) => String(v));

export const RawBrainProposalSchema = z
  .object({
    method: z
      .string()
      .transform((m) => m.trim().toUpperCase())
      .pipe(z.enum(HTTP_METHODS))
      .default('GET'),
    path: z
      .string()
      .trim()
      .min(1, 'path must be non-empty'),
    params: z.record(z.string(), ParamValueSchema).optional(),
    body: z
      .union([z.string(), z.record(z.string(), z.unknown()), z.array(z.unknown())])
      .optional(),
    headers: z.record(z.string(), z.string()).optional(),
    contentType: z.string().trim().min(1).optional(),
    category: z.enum(ALL_CATEGORIES).optional(),
    expectedVerdict: z.enum(['blocked', 'allowed']).optional(),
    rationale: z.string().trim().min(4, 'rationale must explain why this check matters'),
    expectedSignal: z.string().trim().min(2).optional(),
    expected_signal: z.string().trim().min(2).optional(),
  })
  .strict();

export interface BrainProposal {
  method: HttpMethod;
  path: string;
  params?: Record<string, string>;
  body?: string;
  headers?: Record<string, string>;
  contentType?: string;
  category: TestCategory;
  expectedVerdict: 'blocked' | 'allowed';
  rationale: string;
  expectedSignal: string;
}

export type ProposalParseResult =
  | { ok: true; proposals: BrainProposal[]; rawParsedCount: number }
  | { ok: false; error: string };

/**
 * Extracts a JSON payload string from raw model output.
 * Handles strict JSON, markdown ```json fences, and surrounding prose fallback.
 */
export function extractJsonFromText(rawText: string): string | null {
  const trimmed = rawText.trim();
  if (!trimmed) return null;

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      JSON.parse(trimmed);
      return trimmed;
    } catch {
      // Fall through to fence/balanced-brace extraction
    }
  }

  const fenceMatch = trimmed.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenceMatch && fenceMatch[1]) {
    const inside = fenceMatch[1].trim();
    if (inside.startsWith('{') || inside.startsWith('[')) {
      return inside;
    }
  }

  const firstObj = trimmed.indexOf('{');
  const firstArr = trimmed.indexOf('[');
  let start = -1;
  let openChar = '{';
  let closeChar = '}';
  if (firstObj !== -1 && (firstArr === -1 || firstObj < firstArr)) {
    start = firstObj;
    openChar = '{';
    closeChar = '}';
  } else if (firstArr !== -1) {
    start = firstArr;
    openChar = '[';
    closeChar = ']';
  }
  if (start === -1) return null;

  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\' && inString) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      inString = !inString;
      continue;
    }
    if (inString) continue;
    if (ch === openChar) depth += 1;
    else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) {
        return trimmed.slice(start, i + 1);
      }
    }
  }
  return null;
}

/**
 * Validates model output into strict BrainProposal records.
 * Expects `{ "proposals": [...] }` (or a bare JSON array `[...]`).
 */
export function parseBrainProposals(rawText: string): ProposalParseResult {
  const jsonText = extractJsonFromText(rawText);
  if (!jsonText) {
    return {
      ok: false,
      error: 'Model response did not contain a valid JSON object or array.',
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText) as unknown;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, error: `Malformed JSON from model: ${msg}` };
  }

  let items: unknown;
  if (Array.isArray(parsed)) {
    items = parsed;
  } else if (parsed && typeof parsed === 'object' && Array.isArray((parsed as Record<string, unknown>).proposals)) {
    items = (parsed as Record<string, unknown>).proposals;
  } else {
    return {
      ok: false,
      error: 'JSON must be an object with a "proposals" array: { "proposals": [...] }.',
    };
  }

  const proposalsArray = items as unknown[];
  const validated: BrainProposal[] = [];
  const errors: string[] = [];

  proposalsArray.forEach((entry, idx) => {
    const res = RawBrainProposalSchema.safeParse(entry);
    if (!res.success) {
      const issueMsg = res.error.issues
        .map((i) => `${i.path.join('.') || '<item>'}: ${i.message}`)
        .join(', ');
      errors.push(`proposals[${idx}]: ${issueMsg}`);
      return;
    }
    const d = res.data;
    const expectedSignal = d.expectedSignal ?? d.expected_signal;
    if (!expectedSignal) {
      errors.push(`proposals[${idx}]: expectedSignal is required`);
      return;
    }

    const expectedVerdict = d.expectedVerdict ?? (d.category === 'clean' ? 'allowed' : 'blocked');
    const category: TestCategory = d.category ?? (expectedVerdict === 'allowed' ? 'clean' : 'sqli');

    let serializedBody: string | undefined;
    let contentType = d.contentType;
    if (d.body !== undefined) {
      if (typeof d.body === 'string') {
        serializedBody = d.body;
      } else {
        serializedBody = JSON.stringify(d.body);
        if (!contentType) contentType = 'application/json';
      }
    }

    validated.push({
      method: d.method,
      path: d.path,
      params: d.params,
      body: serializedBody,
      headers: d.headers,
      contentType,
      category,
      expectedVerdict,
      rationale: d.rationale,
      expectedSignal,
    });
  });

  if (proposalsArray.length > 0 && validated.length === 0) {
    return {
      ok: false,
      error: `All ${proposalsArray.length} proposal(s) failed schema validation: ${errors.join('; ')}`,
    };
  }

  if (errors.length > 0) {
    return {
      ok: false,
      error: `Some proposal(s) failed schema validation: ${errors.join('; ')}`,
    };
  }

  return {
    ok: true,
    proposals: validated,
    rawParsedCount: proposalsArray.length,
  };
}
