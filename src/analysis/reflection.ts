export type ReflectionContext =
  | 'script'
  | 'html-tag'
  | 'html-attribute'
  | 'plain-text'
  | 'json-string';

export type ReflectionEncoding =
  | 'raw'
  | 'html-entity'
  | 'html-entity-hex'
  | 'url-encoded'
  | 'double-url-encoded'
  | 'json-escaped'
  | 'unicode-escaped';

export interface ReflectionOccurrence {
  encoding: ReflectionEncoding;
  matchedValue: string;
  index: number;
  length: number;
  context: ReflectionContext;
  excerpt: string;
}

export interface ReflectionAnalysisOptions {
  /** Optional Content-Type header to assist JSON vs HTML classification. */
  contentType?: string;
  /** Maximum number of occurrences returned (default: 20). */
  maxOccurrences?: number;
  /** Maximum excerpt length around each match (default: 120). */
  maxExcerptLength?: number;
}

export interface ReflectionAnalysisResult {
  input: string;
  reflected: boolean;
  count: number;
  encodings: ReflectionEncoding[];
  contexts: ReflectionContext[];
  occurrences: ReflectionOccurrence[];
}

function escapeHtmlNamed(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeHtmlHex(input: string): string {
  return input
    .replace(/&/g, '&#x26;')
    .replace(/</g, '&#x3c;')
    .replace(/>/g, '&#x3e;')
    .replace(/"/g, '&#x22;')
    .replace(/'/g, '&#x27;');
}

function escapeUnicode(input: string): string {
  return input.replace(/[&<>"'/\\]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

/**
 * Generates deduplicated encoded candidate forms of an input string, keeping
 * `raw` first so unencoded matches are always preferred over identical encoded forms.
 */
export function encodeCandidateForms(
  input: string,
): Array<{ encoding: ReflectionEncoding; value: string }> {
  const candidates: Array<{ encoding: ReflectionEncoding; value: string }> = [
    { encoding: 'raw', value: input },
    { encoding: 'html-entity', value: escapeHtmlNamed(input) },
    { encoding: 'html-entity-hex', value: escapeHtmlHex(input) },
    { encoding: 'url-encoded', value: encodeURIComponent(input) },
    { encoding: 'double-url-encoded', value: encodeURIComponent(encodeURIComponent(input)) },
    { encoding: 'json-escaped', value: JSON.stringify(input).slice(1, -1) },
    { encoding: 'unicode-escaped', value: escapeUnicode(input) },
  ];

  const seen = new Set<string>();
  const out: Array<{ encoding: ReflectionEncoding; value: string }> = [];
  for (const c of candidates) {
    if (!c.value || seen.has(c.value)) continue;
    seen.add(c.value);
    out.push(c);
  }
  return out;
}

function looksLikeJsonBody(body: string, contentType?: string): boolean {
  if (contentType && /\bjson\b/i.test(contentType)) return true;
  const trimmed = body.trimStart();
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return false;
  try {
    JSON.parse(body);
    return true;
  } catch {
    return false;
  }
}

function isInsideJsonString(body: string, index: number): boolean {
  let inString = false;
  let escaped = false;
  for (let i = 0; i < index; i++) {
    const ch = body[i]!;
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
    }
  }
  return inString;
}

function isInsideScriptBlock(prefix: string): boolean {
  const lower = prefix.toLowerCase();
  const openIdx = lower.lastIndexOf('<script');
  if (openIdx === -1) return false;
  // Ensure we actually passed the opening <script ...> tag close bracket.
  const openEnd = lower.indexOf('>', openIdx);
  if (openEnd === -1) return false;
  const closeIdx = lower.lastIndexOf('</script');
  return closeIdx < openIdx;
}

function classifyHtmlTagOrAttribute(prefix: string): 'html-tag' | 'html-attribute' | null {
  const lastOpen = prefix.lastIndexOf('<');
  if (lastOpen === -1) return null;
  const lastClose = prefix.lastIndexOf('>');
  if (lastClose > lastOpen) return null;

  const insideTag = prefix.slice(lastOpen + 1);
  // Skip HTML comments <!-- ... -->
  if (insideTag.startsWith('!--')) {
    return null;
  }

  // Must start with a valid tag name (or closing tag slash).
  if (!/^\/?[A-Za-z]/.test(insideTag)) {
    return null;
  }

  // Track quotes and attribute assignment `=` inside the tag prefix.
  let inQuote: '"' | "'" | null = null;
  let afterEquals = false;
  for (let i = 0; i < insideTag.length; i++) {
    const ch = insideTag[i]!;
    if (inQuote) {
      if (ch === inQuote) {
        inQuote = null;
        afterEquals = false;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch;
      continue;
    }
    if (ch === '=') {
      afterEquals = true;
      continue;
    }
    if (/\s/.test(ch)) {
      // Unquoted value ends at whitespace unless '=' was just seen.
      afterEquals = false;
    }
  }

  if (inQuote !== null || afterEquals) {
    return 'html-attribute';
  }
  return 'html-tag';
}

/**
 * Classifies the syntactic context surrounding a reflection index in a response body.
 */
export function classifyReflectionContext(
  body: string,
  index: number,
  _matchLength: number,
  contentType?: string,
): ReflectionContext {
  if (looksLikeJsonBody(body, contentType) && isInsideJsonString(body, index)) {
    return 'json-string';
  }

  const prefix = body.slice(0, index);

  if (isInsideScriptBlock(prefix)) {
    return 'script';
  }

  const tagOrAttr = classifyHtmlTagOrAttribute(prefix);
  if (tagOrAttr !== null) {
    return tagOrAttr;
  }

  return 'plain-text';
}

function buildExcerpt(body: string, index: number, length: number, maxLen: number): string {
  const pad = Math.max(10, Math.floor((maxLen - length) / 2));
  const start = Math.max(0, index - pad);
  const end = Math.min(body.length, index + length + pad);
  const prefix = start > 0 ? '...' : '';
  const suffix = end < body.length ? '...' : '';
  return `${prefix}${body.slice(start, end).replace(/\s+/g, ' ')}${suffix}`;
}

/**
 * Pure analyzer detecting whether and where a request input (raw or encoded)
 * is reflected inside a response body, along with its surrounding context.
 */
export function analyzeReflection(
  input: string,
  body: string,
  options: ReflectionAnalysisOptions = {},
): ReflectionAnalysisResult {
  if (!input || !body) {
    return {
      input,
      reflected: false,
      count: 0,
      encodings: [],
      contexts: [],
      occurrences: [],
    };
  }

  const maxOccurrences = options.maxOccurrences ?? 20;
  const maxExcerptLength = options.maxExcerptLength ?? 120;
  const forms = encodeCandidateForms(input);

  const rawHits: ReflectionOccurrence[] = [];
  for (const form of forms) {
    let cursor = 0;
    while (cursor < body.length) {
      const idx = body.indexOf(form.value, cursor);
      if (idx === -1) break;
      rawHits.push({
        encoding: form.encoding,
        matchedValue: form.value,
        index: idx,
        length: form.value.length,
        context: classifyReflectionContext(body, idx, form.value.length, options.contentType),
        excerpt: buildExcerpt(body, idx, form.value.length, maxExcerptLength),
      });
      cursor = idx + form.value.length;
      if (rawHits.length >= maxOccurrences * 4) break;
    }
  }

  // Sort by index ascending, preferring longer match / earlier encoding order (raw first).
  rawHits.sort((a, b) => a.index - b.index || b.length - a.length);

  // Deduplicate overlapping matches.
  const occurrences: ReflectionOccurrence[] = [];
  let coveredEnd = -1;
  for (const hit of rawHits) {
    if (hit.index < coveredEnd) continue;
    occurrences.push(hit);
    coveredEnd = hit.index + hit.length;
    if (occurrences.length >= maxOccurrences) break;
  }

  const encodings = Array.from(new Set(occurrences.map((o) => o.encoding)));
  const contexts = Array.from(new Set(occurrences.map((o) => o.context)));

  return {
    input,
    reflected: occurrences.length > 0,
    count: occurrences.length,
    encodings,
    contexts,
    occurrences,
  };
}
