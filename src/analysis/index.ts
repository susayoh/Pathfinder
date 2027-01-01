import type { TestCase } from '../corpus/schema.js';
import type { ResolvedRequest } from '../variations/generator.js';

export * from './response-diff.js';
export * from './timing.js';
export * from './error-signatures.js';
export * from './reflection.js';

function getNestedJsonString(obj: unknown, pathKey: string): string | undefined {
  if (!obj || typeof obj !== 'object') return undefined;
  const parts = pathKey.split('.');
  let cursor: unknown = obj;
  for (const part of parts) {
    if (!cursor || typeof cursor !== 'object') return undefined;
    cursor = (cursor as Record<string, unknown>)[part];
  }
  return typeof cursor === 'string' ? cursor : undefined;
}

function decodeFormValue(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/\+/g, ' '));
  } catch {
    return raw;
  }
}

/**
 * Extracts the primary payload input string sent for a test case so reflection
 * analysis can search the response body for raw and encoded occurrences.
 */
export function extractCaseInput(tc: TestCase, req: ResolvedRequest): string | undefined {
  const target = tc.variationTarget;
  if (!target || target.location === 'none') {
    if (tc.request.query) {
      const first = Object.values(tc.request.query)[0];
      if (first) return first;
    }
    return undefined;
  }

  switch (target.location) {
    case 'query': {
      if (!target.key) return undefined;
      if (req.rawQuery) {
        for (const pair of req.rawQuery.split('&')) {
          const eq = pair.indexOf('=');
          if (eq === -1) continue;
          const k = decodeFormValue(pair.slice(0, eq));
          if (k === target.key) {
            return decodeFormValue(pair.slice(eq + 1));
          }
        }
      }
      return tc.request.query?.[target.key];
    }

    case 'form-field': {
      if (!target.key) return undefined;
      const body = req.body ?? tc.request.body;
      if (!body) return undefined;
      for (const pair of body.split('&')) {
        const eq = pair.indexOf('=');
        if (eq === -1) continue;
        const k = decodeFormValue(pair.slice(0, eq));
        if (k === target.key) {
          return decodeFormValue(pair.slice(eq + 1));
        }
      }
      return undefined;
    }

    case 'json-field': {
      if (!target.key) return undefined;
      const body = req.body ?? tc.request.body;
      if (!body) return undefined;
      try {
        return getNestedJsonString(JSON.parse(body), target.key);
      } catch {
        return undefined;
      }
    }

    case 'header': {
      if (!target.key) return undefined;
      const found = req.headers.find((h) => h.name.toLowerCase() === target.key!.toLowerCase());
      return found?.value;
    }

    case 'path': {
      return target.segment ?? (req.path.length > 1 ? req.path.slice(1) : undefined);
    }

    case 'body': {
      return target.segment ?? req.body ?? tc.request.body;
    }
  }
}
