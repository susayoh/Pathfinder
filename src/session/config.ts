import fs from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

const EnvVarNameSchema = z
  .string()
  .min(1)
  .regex(/^[A-Z_][A-Z0-9_]*$/i, {
    message: 'must be an environment variable name (letters, digits, underscore)',
  });

export const LoginSuccessSchema = z
  .object({
    statusCodes: z.array(z.number().int().min(100).max(599)).min(1).optional(),
    redirectTargetIncludes: z.string().min(1).optional(),
    bodyContains: z.string().min(1).optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (!val.statusCodes && !val.redirectTargetIncludes && !val.bodyContains) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'login.success must specify at least one of statusCodes, redirectTargetIncludes, or bodyContains',
      });
    }
  });

export const SessionExpirySchema = z
  .object({
    statusCodes: z.array(z.number().int().min(100).max(599)).min(1).default([401]),
    redirectTargetIncludes: z.string().min(1).optional(),
    bodyContains: z.string().min(1).optional(),
  })
  .strict();

export const LoginConfigSchema = z
  .object({
    url: z.string().min(1),
    method: z.enum(['POST', 'GET', 'PUT']).default('POST'),
    contentType: z.enum(['form', 'json']).default('form'),
    usernameField: z.string().min(1).default('username'),
    passwordField: z.string().min(1).default('password'),
    extraFields: z.record(z.string(), z.string()).optional(),
    /** Optional JSON body template using {{username}} and {{password}} placeholders. */
    jsonTemplate: z.string().min(2).optional(),
    headers: z.record(z.string(), z.string()).optional(),
    credentialsEnv: z
      .object({
        usernameVar: EnvVarNameSchema.default('PATHFINDER_USERNAME'),
        passwordVar: EnvVarNameSchema.default('PATHFINDER_PASSWORD'),
      })
      .strict()
      .default({}),
    success: LoginSuccessSchema,
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.jsonTemplate) {
      try {
        JSON.parse(val.jsonTemplate);
      } catch {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['jsonTemplate'],
          message: 'jsonTemplate must be valid JSON containing "{{username}}" and/or "{{password}}" string values',
        });
      }
    }
  });

export const StaticSessionConfigSchema = z
  .object({
    cookieEnv: EnvVarNameSchema.optional(),
    authorizationEnv: EnvVarNameSchema.optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (!val.cookieEnv && !val.authorizationEnv) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'static session config must specify cookieEnv and/or authorizationEnv',
      });
    }
  });

export const SessionConfigSchema = z
  .object({
    schemaVersion: z.string().default('1.0.0'),
    mode: z.enum(['login', 'static']),
    login: LoginConfigSchema.optional(),
    static: StaticSessionConfigSchema.optional(),
    expiryDetection: SessionExpirySchema.optional(),
  })
  .strict()
  .superRefine((cfg, ctx) => {
    if (cfg.mode === 'login' && !cfg.login) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['login'],
        message: 'login block is required when mode is "login"',
      });
    }
    if (cfg.mode === 'static' && !cfg.static) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['static'],
        message: 'static block is required when mode is "static"',
      });
    }
  });

export type SessionConfig = z.infer<typeof SessionConfigSchema>;
export type LoginConfig = z.infer<typeof LoginConfigSchema>;
export type StaticSessionConfig = z.infer<typeof StaticSessionConfigSchema>;
export type SessionExpiryConfig = z.infer<typeof SessionExpirySchema>;

export interface ResolvedSessionSecrets {
  username?: string;
  password?: string;
  cookieHeader?: string;
  authorizationHeader?: string;
}

/**
 * Pure parser and strict validator for session configuration objects.
 * Rejects embedded literal credentials via `.strict()` schemas.
 */
export function parseSessionConfig(raw: unknown): SessionConfig {
  const result = SessionConfigSchema.safeParse(raw);
  if (!result.success) {
    const details = result.error.issues
      .map((issue) => `  - ${issue.path.join('.') || '<root>'}: ${issue.message}`)
      .join('\n');
    throw new Error(`Invalid session configuration:\n${details}`);
  }
  return result.data;
}

/**
 * Loads and validates a JSON or YAML session configuration file.
 */
export function loadSessionConfig(filePath: string): SessionConfig {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Session config file does not exist: ${resolved}`);
  }
  const content = fs.readFileSync(resolved, 'utf8');
  const ext = path.extname(resolved).toLowerCase();
  const raw = ext === '.json' ? (JSON.parse(content) as unknown) : (parseYaml(content) as unknown);
  return parseSessionConfig(raw);
}

/**
 * Reads session credentials exclusively from environment variables.
 * Never logs or returns secret values inside error messages.
 */
export function resolveSessionSecrets(
  config: SessionConfig,
  env: NodeJS.ProcessEnv = process.env,
): ResolvedSessionSecrets {
  if (config.mode === 'login') {
    const { usernameVar, passwordVar } = config.login!.credentialsEnv;
    const username = env[usernameVar];
    const password = env[passwordVar];
    const missing: string[] = [];
    if (!username) missing.push(usernameVar);
    if (!password) missing.push(passwordVar);
    if (missing.length > 0) {
      throw new Error(
        `Missing required session credential environment variable(s): ${missing.join(', ')}`,
      );
    }
    return { username, password };
  }

  const staticCfg = config.static!;
  const cookieHeader = staticCfg.cookieEnv ? env[staticCfg.cookieEnv] : undefined;
  const authorizationHeader = staticCfg.authorizationEnv ? env[staticCfg.authorizationEnv] : undefined;
  if (!cookieHeader && !authorizationHeader) {
    const checked = [staticCfg.cookieEnv, staticCfg.authorizationEnv].filter(Boolean).join(', ');
    throw new Error(
      `Static session requires at least one populated environment variable (${checked})`,
    );
  }
  return { cookieHeader, authorizationHeader };
}
