import type { TestCategory } from '../corpus/schema.js';

export type VariationLocation = 'query' | 'body' | 'json-field' | 'form-field' | 'path' | 'header' | 'none';

export interface VariationContext {
  category: TestCategory;
  location: VariationLocation;
}

export interface VariationTransform {
  id: string;
  name: string;
  description: string;
  /** True when output already contains intentional percent-encoding and must not be re-encoded on the wire. */
  preEncoded?: boolean;
  /** Optional category restriction when auto-selected by the generator. */
  defaultCategories?: readonly TestCategory[];
  /** Optional location exclusions when auto-selected by the generator. */
  excludedLocations?: readonly VariationLocation[];
  apply: (value: string, ctx: VariationContext) => string;
}

const UNRESERVED_SAFE = /^[A-Za-z0-9\-_]$/;
const PERCENT_TRIPLET_RE = /^%[0-9A-Fa-f]{2}$/;
const HTML_ENCODE_TARGETS = new Set(['<', '>', "'", '"', '/', '=', ';', ':', '(', ')', '&']);

/**
 * Percent-encodes every character outside [A-Za-z0-9-_] using lowercase hex UTF-8 bytes.
 * Unlike encodeURIComponent, this also encodes '.', '~', '!', '*', "'", '(', ')'.
 */
export function percentEncodeSpecial(input: string): string {
  const bytes = Buffer.from(input, 'utf8');
  let out = '';
  for (const byte of bytes) {
    const ch = String.fromCharCode(byte);
    if (UNRESERVED_SAFE.test(ch)) {
      out += ch;
    } else {
      out += `%${byte.toString(16).padStart(2, '0')}`;
    }
  }
  return out;
}

/**
 * Encodes one layer of percent-encoding: if input already contains %XX triplets,
 * replaces every '%' with '%25' (avoiding double-encoding non-percent chars twice).
 */
export function doublePercentEncode(input: string): string {
  const once = /%[0-9A-Fa-f]{2}/.test(input) ? input : percentEncodeSpecial(input);
  return once.replace(/%/g, '%25');
}

function mapSkippingPercentTriplets(input: string, mapper: (ch: string, index: number) => string): string {
  let out = '';
  let i = 0;
  let visibleIndex = 0;
  while (i < input.length) {
    const slice = input.slice(i, i + 3);
    if (PERCENT_TRIPLET_RE.test(slice)) {
      out += slice;
      i += 3;
      continue;
    }
    const codePoint = input.codePointAt(i)!;
    const ch = String.fromCodePoint(codePoint);
    out += mapper(ch, visibleIndex);
    i += ch.length;
    visibleIndex += 1;
  }
  return out;
}

export const identityTransform: VariationTransform = {
  id: 'identity',
  name: 'Identity (baseline)',
  description: 'Sends the exact baseline request with no mutation.',
  apply: (value) => value,
};

export const urlEncodeTransform: VariationTransform = {
  id: 'url-encode',
  name: 'URL Encoding',
  description: 'Single-pass percent-encoding of special and punctuation characters (including dots and quotes).',
  preEncoded: true,
  apply: (value) => percentEncodeSpecial(value),
};

export const doubleUrlEncodeTransform: VariationTransform = {
  id: 'double-url-encode',
  name: 'Double URL Encoding',
  description: 'Two-pass percent-encoding (%XX -> %25XX) to verify iterative decoding.',
  preEncoded: true,
  apply: (value) => doublePercentEncode(value),
};

export const caseToggleTransform: VariationTransform = {
  id: 'case-toggle',
  name: 'Alternating Case',
  description: 'Alternates ASCII letter casing while leaving percent-escape hex triplets intact.',
  apply: (value) =>
    mapSkippingPercentTriplets(value, (ch, idx) => {
      if (ch >= 'a' && ch <= 'z') return idx % 2 === 1 ? ch.toUpperCase() : ch;
      if (ch >= 'A' && ch <= 'Z') return idx % 2 === 0 ? ch.toLowerCase() : ch;
      return ch;
    }),
};

export const whitespaceTabTransform: VariationTransform = {
  id: 'whitespace-alt',
  name: 'Whitespace Alternative (Tab)',
  description: 'Replaces ASCII spaces with horizontal tab characters.',
  excludedLocations: ['path', 'header'],
  apply: (value) => value.replace(/ /g, '\t'),
};

export const whitespaceCommentTransform: VariationTransform = {
  id: 'whitespace-comment',
  name: 'SQL Inline Comment Whitespace',
  description: 'Replaces ASCII spaces with inline SQL block comments (/**/) for SQLi normalization checks.',
  defaultCategories: ['sqli'],
  excludedLocations: ['path', 'header'],
  apply: (value) => value.replace(/ /g, '/**/'),
};

export const unicodeFullwidthTransform: VariationTransform = {
  id: 'unicode-fullwidth',
  name: 'Unicode Fullwidth (NFKC)',
  description: 'Converts printable ASCII characters to Unicode fullwidth NFKC-equivalent code points.',
  excludedLocations: ['header'],
  apply: (value) =>
    mapSkippingPercentTriplets(value, (ch) => {
      const code = ch.codePointAt(0)!;
      if (code >= 0x21 && code <= 0x7e) {
        return String.fromCodePoint(code + 0xfee0);
      }
      if (code === 0x20) {
        return '\u3000';
      }
      return ch;
    }),
};

export const unicodeZeroWidthTransform: VariationTransform = {
  id: 'unicode-zero-width',
  name: 'Unicode Zero-Width Insertion',
  description: 'Inserts zero-width space (U+200B) inside ASCII words to verify invisible-character stripping.',
  excludedLocations: ['header'],
  apply: (value) => {
    const out: string[] = [];
    let i = 0;
    while (i < value.length) {
      const slice = value.slice(i, i + 3);
      if (PERCENT_TRIPLET_RE.test(slice)) {
        out.push(slice);
        i += 3;
        continue;
      }
      const ch = value[i]!;
      if (/[A-Za-z]/.test(ch)) {
        let j = i;
        while (j < value.length && /[A-Za-z]/.test(value[j]!)) {
          j += 1;
        }
        const word = value.slice(i, j);
        if (word.length >= 3) {
          out.push(`${word[0]}\u200B${word.slice(1)}`);
        } else {
          out.push(word);
        }
        i = j;
        continue;
      }
      out.push(ch);
      i += 1;
    }
    return out.join('');
  },
};

export const htmlEntityHexTransform: VariationTransform = {
  id: 'html-entity-hex',
  name: 'HTML Hex Entities',
  description: 'Encodes structural punctuation into hexadecimal HTML numeric character references (&#xXX;).',
  defaultCategories: ['xss', 'sqli', 'command-injection'],
  excludedLocations: ['header'],
  apply: (value) =>
    mapSkippingPercentTriplets(value, (ch) => {
      if (HTML_ENCODE_TARGETS.has(ch)) {
        return `&#x${ch.charCodeAt(0).toString(16)};`;
      }
      return ch;
    }),
};

export const BUILTIN_TRANSFORMS: readonly VariationTransform[] = [
  identityTransform,
  urlEncodeTransform,
  doubleUrlEncodeTransform,
  caseToggleTransform,
  whitespaceTabTransform,
  whitespaceCommentTransform,
  unicodeFullwidthTransform,
  unicodeZeroWidthTransform,
  htmlEntityHexTransform,
];

const TRANSFORM_BY_ID = new Map<string, VariationTransform>(
  BUILTIN_TRANSFORMS.map((t) => [t.id, t]),
);

/**
 * Composes multiple variation transforms sequentially left-to-right.
 */
export function composeTransforms(...transforms: VariationTransform[]): VariationTransform {
  if (transforms.length === 0) {
    throw new Error('composeTransforms requires at least one transform');
  }
  if (transforms.length === 1) {
    return transforms[0]!;
  }
  const excludedLocations = Array.from(
    new Set(transforms.flatMap((t) => t.excludedLocations ?? [])),
  );
  return {
    id: transforms.map((t) => t.id).join('+'),
    name: transforms.map((t) => t.name).join(' -> '),
    description: `Composed transform pipeline: ${transforms.map((t) => t.id).join(' -> ')}`,
    preEncoded: transforms.some((t) => t.preEncoded === true),
    excludedLocations: excludedLocations.length > 0 ? excludedLocations : undefined,
    apply: (value, ctx) => {
      let current = value;
      for (const transform of transforms) {
        current = transform.apply(current, ctx);
      }
      return current;
    },
  };
}

export function getTransform(id: string): VariationTransform | undefined {
  return TRANSFORM_BY_ID.get(id);
}

/**
 * Resolves a transform ID or composed pipeline expression (e.g. "case-toggle+url-encode").
 */
export function resolveTransform(spec: string): VariationTransform {
  const direct = TRANSFORM_BY_ID.get(spec);
  if (direct) return direct;
  const parts = spec
    .split('+')
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) {
    throw new Error(`Invalid empty transform specification "${spec}"`);
  }
  const resolved = parts.map((part) => {
    const t = TRANSFORM_BY_ID.get(part);
    if (!t) {
      throw new Error(`Unknown variation transform "${part}" in "${spec}"`);
    }
    return t;
  });
  return composeTransforms(...resolved);
}

export const DEFAULT_COMPOSED_SPECS: readonly string[] = [
  'case-toggle+url-encode',
  'whitespace-alt+double-url-encode',
  'unicode-fullwidth+case-toggle',
];
