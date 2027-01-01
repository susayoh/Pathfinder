export const OBJECTIVE_MAX_FILES = 10;
export const OBJECTIVE_MAX_CONTENT_BYTES = 4096;
export const OBJECTIVE_DEFAULT_CHECK_TIMEOUT_MS = 5000;

/**
 * Fixed, non-recursive set of common lab directories checked for user-specified
 * objective files. Deliberately excludes recursive scans and privileged paths.
 */
export const OBJECTIVE_COMMON_LAB_DIRS = [
  '.',
  '$HOME',
  '/tmp',
  '/opt',
  '/var/www/html',
  '/srv',
] as const;

export const OBJECTIVE_STATUS_MARKER = '__PF_OBJ_STATUS__:';
export const OBJECTIVE_PATH_MARKER = '__PF_OBJ_PATH__:';
export const OBJECTIVE_CONTENT_START = '__PF_OBJ_CONTENT_START__';
export const OBJECTIVE_CONTENT_END = '__PF_OBJ_CONTENT_END__';

const SAFE_BASENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

const SENSITIVE_BASENAMES = new Set([
  'shadow',
  'passwd',
  'gshadow',
  'master.passwd',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  'authorized_keys',
  'known_hosts',
  'credentials',
  'credentials.json',
  'secrets',
  'secrets.json',
  'secrets.yaml',
  'secrets.yml',
  'htpasswd',
  'wp-config.php',
  'config.php',
  'settings.py',
  'kubeconfig',
  'web.config',
  'sam',
  'system',
  'security',
  'ntds.dit',
  'keystore.jks',
  'wallet.dat',
]);

const SENSITIVE_EXTENSIONS = ['.key', '.pem', '.pfx', '.p12', '.kdbx'];

export type ObjectiveCheckStatus =
  | 'found'
  | 'not-found'
  | 'unreadable'
  | 'timeout'
  | 'aborted';

export type ObjectiveRunStatus = 'running' | 'completed' | 'partial' | 'aborted';

/**
 * Report-safe metadata for a single objective file check.
 * Raw file contents are intentionally excluded so they are never written to
 * session transcripts, JSON/Markdown reports, or LLM prompts.
 */
export interface ObjectiveCheckItem {
  fileName: string;
  status: ObjectiveCheckStatus;
  foundPath?: string;
  byteSize?: number;
  checkedLocations: string[];
  summary: string;
  durationMs: number;
  checkedAt: string;
  contentRedacted: true;
}

export interface ObjectiveCheckSummary {
  total: number;
  found: number;
  notFound: number;
  unreadable: number;
  timeout: number;
  aborted: number;
}

export interface ObjectiveCheckRecord {
  id: string;
  sessionId: string;
  scopedHost: string;
  status: ObjectiveRunStatus;
  startedAt: string;
  completedAt?: string;
  durationMs: number;
  items: ObjectiveCheckItem[];
  summary: ObjectiveCheckSummary;
}

export function validateObjectiveFileName(
  raw: string,
): { valid: true; fileName: string } | { valid: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, error: 'Objective file name cannot be empty.' };
  }
  if (trimmed.includes('/') || trimmed.includes('\\')) {
    return {
      valid: false,
      error: `Enter a file name only (no path separators): "${trimmed}".`,
    };
  }
  if (trimmed.includes('..')) {
    return {
      valid: false,
      error: `Invalid objective file name "${trimmed}".`,
    };
  }
  const lower = trimmed.toLowerCase();
  if (
    SENSITIVE_BASENAMES.has(lower) ||
    SENSITIVE_EXTENSIONS.some((ext) => lower.endsWith(ext))
  ) {
    return {
      valid: false,
      error: `"${trimmed}" is blocked because system and credential files are not allowed in the objective tracker.`,
    };
  }
  if (!SAFE_BASENAME_RE.test(trimmed)) {
    return {
      valid: false,
      error: `Invalid objective file name "${trimmed}". Use letters, numbers, dots, underscores, or hyphens only (start with a letter or number, max 64 chars).`,
    };
  }
  return { valid: true, fileName: trimmed };
}

export function normalizeObjectiveFileList(
  rawFiles: readonly string[],
): { valid: true; files: string[] } | { valid: false; error: string } {
  const seen = new Set<string>();
  const files: string[] = [];

  for (const entry of rawFiles) {
    const trimmed = String(entry ?? '').trim();
    if (!trimmed) continue;
    const check = validateObjectiveFileName(trimmed);
    if (!check.valid) return check;
    if (!seen.has(check.fileName)) {
      seen.add(check.fileName);
      files.push(check.fileName);
    }
  }

  if (files.length === 0) {
    return { valid: false, error: 'Enter at least one objective file name (e.g. flag.txt).' };
  }
  if (files.length > OBJECTIVE_MAX_FILES) {
    return {
      valid: false,
      error: `You can check up to ${OBJECTIVE_MAX_FILES} objective files at a time.`,
    };
  }
  return { valid: true, files };
}

/**
 * Builds a deterministic, strictly read-only, non-recursive shell check for a
 * single validated objective basename across common lab directories.
 */
export function wrapObjectiveCheckCommand(
  fileName: string,
  nonce: string,
): { wrapped: string; startMarker: string; endMarker: string } {
  const check = validateObjectiveFileName(fileName);
  if (!check.valid) {
    throw new Error(check.error);
  }
  const safeNonce = nonce.replace(/[^a-zA-Z0-9]/g, '').slice(0, 16) || 'run';
  const safeId = check.fileName.replace(/[^a-zA-Z0-9]/g, '_').slice(0, 24) || 'obj';
  const startMarker = `__PF_OBJ_START_${safeId}_${safeNonce}__`;
  const endMarker = `__PF_OBJ_END_${safeId}_${safeNonce}__`;
  const dirList = OBJECTIVE_COMMON_LAB_DIRS.map((d) => (d === '$HOME' ? '"$HOME"' : d)).join(' ');
  const script = [
    `echo ${startMarker}`,
    `found=0`,
    `for d in ${dirList}; do p="$d/${check.fileName}"; if [ -e "$p" ]; then if [ -f "$p" ] && [ -r "$p" ]; then echo "${OBJECTIVE_STATUS_MARKER}found"; echo "${OBJECTIVE_PATH_MARKER}$p"; echo "${OBJECTIVE_CONTENT_START}"; head -c ${OBJECTIVE_MAX_CONTENT_BYTES} "$p"; echo ""; echo "${OBJECTIVE_CONTENT_END}"; found=1; break; else echo "${OBJECTIVE_STATUS_MARKER}unreadable"; echo "${OBJECTIVE_PATH_MARKER}$p"; found=1; break; fi; fi; done`,
    `if [ "$found" = "0" ]; then echo "${OBJECTIVE_STATUS_MARKER}not-found"; fi`,
    `echo ${endMarker}`,
  ].join('; ');
  return { wrapped: script, startMarker, endMarker };
}

/**
 * Parses marker-delimited objective check output into report-safe metadata plus
 * optional raw content returned exclusively to the user's live session view.
 */
export function parseObjectiveCheckOutput(
  fileName: string,
  rawOutput: string,
  meta: {
    status?: 'timeout' | 'aborted';
    durationMs?: number;
    checkedAt?: string;
  } = {},
): { item: ObjectiveCheckItem; content?: string } {
  const durationMs = Math.max(0, Math.round(meta.durationMs ?? 0));
  const checkedAt = meta.checkedAt ?? new Date().toISOString();
  const checkedLocations = [...OBJECTIVE_COMMON_LAB_DIRS];

  if (meta.status === 'timeout') {
    return {
      item: {
        fileName,
        status: 'timeout',
        checkedLocations,
        summary: 'Timed out waiting for shell response.',
        durationMs,
        checkedAt,
        contentRedacted: true,
      },
    };
  }

  if (meta.status === 'aborted') {
    return {
      item: {
        fileName,
        status: 'aborted',
        checkedLocations,
        summary: 'Check interrupted before completion.',
        durationMs,
        checkedAt,
        contentRedacted: true,
      },
    };
  }

  const lines = rawOutput.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  let status: ObjectiveCheckStatus = 'not-found';
  let foundPath: string | undefined;
  let inContent = false;
  const contentLines: string[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed === OBJECTIVE_CONTENT_START) {
      inContent = true;
      continue;
    }
    if (trimmed === OBJECTIVE_CONTENT_END) {
      inContent = false;
      continue;
    }
    if (inContent) {
      contentLines.push(line);
      continue;
    }
    if (trimmed.startsWith(OBJECTIVE_STATUS_MARKER)) {
      const val = trimmed.slice(OBJECTIVE_STATUS_MARKER.length).trim();
      if (val === 'found' || val === 'not-found' || val === 'unreadable') {
        status = val;
      }
      continue;
    }
    if (trimmed.startsWith(OBJECTIVE_PATH_MARKER)) {
      const pathVal = trimmed.slice(OBJECTIVE_PATH_MARKER.length).trim();
      if (pathVal) foundPath = pathVal;
    }
  }

  if (status === 'found') {
    const content = contentLines.join('\n').replace(/\n$/, '');
    const byteSize = Buffer.byteLength(content, 'utf8');
    return {
      item: {
        fileName,
        status: 'found',
        ...(foundPath ? { foundPath } : {}),
        byteSize,
        checkedLocations,
        summary: foundPath
          ? `Found at ${foundPath} (${byteSize} bytes; contents shown only to user).`
          : `Found (${byteSize} bytes; contents shown only to user).`,
        durationMs,
        checkedAt,
        contentRedacted: true,
      },
      content,
    };
  }

  if (status === 'unreadable') {
    return {
      item: {
        fileName,
        status: 'unreadable',
        ...(foundPath ? { foundPath } : {}),
        checkedLocations,
        summary: foundPath
          ? `Exists at ${foundPath}, but is not readable by the current session user.`
          : 'Exists, but is not readable by the current session user.',
        durationMs,
        checkedAt,
        contentRedacted: true,
      },
    };
  }

  return {
    item: {
      fileName,
      status: 'not-found',
      checkedLocations,
      summary: `Not found in common lab locations (${checkedLocations.join(', ')}).`,
      durationMs,
      checkedAt,
      contentRedacted: true,
    },
  };
}

export function buildObjectiveCheckSummary(
  items: readonly ObjectiveCheckItem[],
): ObjectiveCheckSummary {
  let found = 0;
  let notFound = 0;
  let unreadable = 0;
  let timeout = 0;
  let aborted = 0;
  for (const item of items) {
    if (item.status === 'found') found += 1;
    else if (item.status === 'not-found') notFound += 1;
    else if (item.status === 'unreadable') unreadable += 1;
    else if (item.status === 'timeout') timeout += 1;
    else if (item.status === 'aborted') aborted += 1;
  }
  return {
    total: items.length,
    found,
    notFound,
    unreadable,
    timeout,
    aborted,
  };
}

export function buildObjectiveCheckRecord(input: {
  id: string;
  sessionId: string;
  scopedHost: string;
  startedAt: string;
  completedAt?: string;
  durationMs: number;
  status: ObjectiveRunStatus;
  items: ObjectiveCheckItem[];
}): ObjectiveCheckRecord {
  return {
    id: input.id,
    sessionId: input.sessionId,
    scopedHost: input.scopedHost,
    status: input.status,
    startedAt: input.startedAt,
    ...(input.completedAt ? { completedAt: input.completedAt } : {}),
    durationMs: Math.max(0, Math.round(input.durationMs)),
    items: input.items,
    summary: buildObjectiveCheckSummary(input.items),
  };
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function formatObjectiveCheckMarkdown(record: ObjectiveCheckRecord): string[] {
  const lines: string[] = [];
  lines.push(
    `#### Objective Tracker (\`${record.id}\` · \`${record.status}\` · ${record.summary.found}/${record.summary.total} found)`,
  );
  lines.push('');
  lines.push('_Objective file contents are shown only in the live lab session and are redacted from reports._');
  lines.push('');
  lines.push('| File | Status | Path | Size | Summary |');
  lines.push('| --- | --- | --- | ---: | --- |');
  for (const item of record.items) {
    const pathCell = item.foundPath ? `\`${escapeCell(item.foundPath)}\`` : '—';
    const sizeCell = item.byteSize !== undefined ? `${item.byteSize}B` : '—';
    lines.push(
      `| \`${escapeCell(item.fileName)}\` | \`${item.status}\` | ${pathCell} | ${sizeCell} | ${escapeCell(item.summary)} |`,
    );
  }
  lines.push('');
  return lines;
}
