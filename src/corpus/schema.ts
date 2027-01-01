import { z } from 'zod';

export const ATTACK_CATEGORIES = [
  'sqli',
  'xss',
  'path-traversal',
  'command-injection',
  'ssrf',
  'header-injection',
  'sensitive-file-probes',
  'open-redirect',
  'crlf-injection',
  'xxe',
  'ldap-injection',
  'nosql-injection',
  'ssti',
] as const;

export const ALL_CATEGORIES = [...ATTACK_CATEGORIES, 'clean'] as const;

export type AttackCategory = (typeof ATTACK_CATEGORIES)[number];
export type TestCategory = (typeof ALL_CATEGORIES)[number];
export type Verdict = 'blocked' | 'allowed';
export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS';

export const RawHeaderSchema = z.object({
  name: z.string().min(1),
  value: z.string(),
});

export const VariationTargetSchema = z.object({
  location: z.enum(['query', 'body', 'json-field', 'form-field', 'path', 'header', 'none']),
  key: z.string().min(1).optional(),
  /** Substring inside the path or body to mutate when location is 'path' or 'body'. */
  segment: z.string().min(1).optional(),
});

export const VariationPolicySchema = z.object({
  enabled: z.boolean().default(true),
  include: z.array(z.string().min(1)).optional(),
  exclude: z.array(z.string().min(1)).optional(),
});

export const TestRequestSchema = z.object({
  method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']).default('GET'),
  path: z.string().min(1).refine((p) => p.startsWith('/'), {
    message: 'request.path must start with "/"',
  }),
  query: z.record(z.string(), z.string()).optional(),
  /** Verbatim query string without leading '?'. Overrides `query` serialization when set. */
  rawQuery: z.string().optional(),
  headers: z.record(z.string(), z.string()).optional(),
  /** Ordered header pairs (allows duplicate headers such as conflicting Content-Length). */
  rawHeaders: z.array(RawHeaderSchema).optional(),
  body: z.string().optional(),
  contentType: z.string().optional(),
  /**
   * 'http' uses node:http/node:https (with raw path preserved).
   * 'raw' uses a direct node:net/node:tls socket for RFC framing/header-injection tests.
   */
  transport: z.enum(['http', 'raw']).default('http'),
});

export const TestCaseSchema = z
  .object({
    id: z
      .string()
      .min(2)
      .regex(/^[a-z0-9][a-z0-9._-]*$/i, {
        message: 'id must start with alphanumeric and contain only letters, digits, ., _, -',
      }),
    name: z.string().min(2),
    category: z.enum(ALL_CATEGORIES),
    expectedVerdict: z.enum(['blocked', 'allowed']),
    expectedStatuses: z.array(z.number().int().min(100).max(599)).min(1).optional(),
    request: TestRequestSchema,
    variationTarget: VariationTargetSchema.optional(),
    variations: VariationPolicySchema.optional(),
    tags: z.array(z.string().min(1)).default([]),
    notes: z.string().min(4),
  })
  .superRefine((tc, ctx) => {
    if (tc.category === 'clean' && tc.expectedVerdict !== 'allowed') {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['expectedVerdict'],
        message: 'clean category test cases must expect verdict "allowed"',
      });
    }
    if (tc.category !== 'clean' && tc.expectedVerdict !== 'blocked') {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['expectedVerdict'],
        message: `attack category "${tc.category}" test cases must expect verdict "blocked"`,
      });
    }
    if (tc.variationTarget) {
      const { location, key } = tc.variationTarget;
      if ((location === 'query' || location === 'json-field' || location === 'form-field' || location === 'header') && !key) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['variationTarget', 'key'],
          message: `variationTarget.key is required when location is "${location}"`,
        });
      }
      if (location === 'query' && key && !tc.request.query?.[key]) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['variationTarget', 'key'],
          message: `variationTarget.key "${key}" not found in request.query`,
        });
      }
      if (location === 'header' && key) {
        const hasHeader = Object.keys(tc.request.headers ?? {}).some(
          (h) => h.toLowerCase() === key.toLowerCase(),
        );
        if (!hasHeader) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['variationTarget', 'key'],
            message: `variationTarget.key "${key}" not found in request.headers`,
          });
        }
      }
    }
  });

export const CorpusFileSchema = z.object({
  schemaVersion: z.string().default('1.0.0'),
  name: z.string().min(1),
  description: z.string().optional(),
  category: z.enum(ALL_CATEGORIES).optional(),
  cases: z.array(TestCaseSchema).min(1),
});

export type RawHeader = z.infer<typeof RawHeaderSchema>;
export type VariationTarget = z.infer<typeof VariationTargetSchema>;
export type VariationPolicy = z.infer<typeof VariationPolicySchema>;
export type TestRequest = z.infer<typeof TestRequestSchema>;
export type TestCase = z.infer<typeof TestCaseSchema>;
export type CorpusFile = z.infer<typeof CorpusFileSchema>;
