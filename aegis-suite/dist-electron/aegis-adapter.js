"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.AegisProcessAdapter = void 0;
const node_child_process_1 = require("node:child_process");
const node_fs_1 = __importDefault(require("node:fs"));
const node_path_1 = __importDefault(require("node:path"));
const MAX_LOGS = 400;
const MAX_TIMELINE = 24;
function formatClock(date) {
    return date.toTimeString().slice(0, 8);
}
function parseLineToLog(rawLine, isStderr) {
    const line = rawLine.trim();
    if (!line)
        return null;
    try {
        const parsed = JSON.parse(line);
        const statusCode = Number(parsed.status ?? parsed.statusCode ?? (parsed.blocked ? 403 : 200));
        const decisionRaw = String(parsed.decision ?? parsed.action ?? (parsed.blocked || statusCode === 403 ? 'blocked' : 'allowed')).toLowerCase();
        const decision = decisionRaw === 'blocked' || decisionRaw === 'block' || decisionRaw === 'deny' || statusCode === 403
            ? 'blocked'
            : 'allowed';
        return {
            id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
            timestamp: typeof parsed.timestamp === 'string' ? parsed.timestamp : new Date().toISOString(),
            method: String(parsed.method ?? 'GET'),
            path: String(parsed.path ?? parsed.url ?? '/'),
            clientIp: String(parsed.clientIp ?? parsed.ip ?? '127.0.0.1'),
            statusCode: Number.isFinite(statusCode) ? statusCode : decision === 'blocked' ? 403 : 200,
            decision,
            category: String(parsed.category ?? parsed.ruleCategory ?? (decision === 'blocked' ? 'unknown' : 'clean')),
            ruleId: typeof parsed.ruleId === 'string' ? parsed.ruleId : undefined,
            latencyMs: Number(parsed.latencyMs ?? parsed.durationMs ?? 0) || 0,
            reason: typeof parsed.reason === 'string' ? parsed.reason : undefined,
        };
    }
    catch {
        // Non-JSON log output from proxy stdout/stderr
        const blockedHint = /block|deny|ban|403|alert/i.test(line);
        return {
            id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
            timestamp: new Date().toISOString(),
            method: isStderr ? 'ERR' : 'SYS',
            path: line.slice(0, 140),
            clientIp: 'local',
            statusCode: isStderr ? 500 : blockedHint ? 403 : 200,
            decision: blockedHint || isStderr ? 'blocked' : 'allowed',
            category: isStderr ? 'runtime' : 'proxy',
            latencyMs: 0,
            reason: isStderr ? 'stderr' : undefined,
        };
    }
}
class AegisProcessAdapter {
    child = null;
    config;
    repoPath;
    startCommand;
    startedAt = null;
    lastError = null;
    logs = [];
    bannedIps = [];
    timeline = [];
    stats = {
        requestsPerMin: 0,
        totalRequests: 0,
        allowedCount: 0,
        blockedCount: 0,
        blockRate: 0,
        bannedIpCount: 0,
        uptimeSeconds: 0,
    };
    recentTimestamps = [];
    bucketAllowed = 0;
    bucketBlocked = 0;
    tickTimer = null;
    onUpdate;
    constructor(options) {
        this.repoPath = options.repoPath;
        this.startCommand = options.startCommand;
        this.config = structuredClone(options.initialConfig);
        this.onUpdate = options.onUpdate;
    }
    setPaths(repoPath, startCommand) {
        this.repoPath = repoPath;
        this.startCommand = startCommand;
    }
    getSnapshot() {
        const running = this.child !== null && !this.child.killed;
        const uptimeSeconds = running && this.startedAt ? Math.max(0, Math.floor((Date.now() - Date.parse(this.startedAt)) / 1000)) : 0;
        return {
            running,
            mode: running ? 'live' : 'stopped',
            pid: running ? (this.child?.pid ?? null) : null,
            startedAt: this.startedAt,
            lastError: this.lastError,
            config: structuredClone(this.config),
            stats: {
                ...this.stats,
                bannedIpCount: this.bannedIps.length,
                uptimeSeconds,
            },
            timeline: [...this.timeline],
            logs: [...this.logs],
            bannedIps: [...this.bannedIps],
        };
    }
    emit() {
        this.onUpdate?.(this.getSnapshot());
    }
    pushLog(entry) {
        this.logs.unshift(entry);
        if (this.logs.length > MAX_LOGS) {
            this.logs.length = MAX_LOGS;
        }
        if (entry.method !== 'SYS' && entry.method !== 'ERR') {
            const now = Date.now();
            this.recentTimestamps.push({ ts: now, decision: entry.decision });
            this.stats.totalRequests += 1;
            if (entry.decision === 'blocked') {
                this.stats.blockedCount += 1;
                this.bucketBlocked += 1;
            }
            else {
                this.stats.allowedCount += 1;
                this.bucketAllowed += 1;
            }
            this.stats.blockRate =
                this.stats.totalRequests > 0
                    ? Math.round((this.stats.blockedCount / this.stats.totalRequests) * 10000) / 100
                    : 0;
        }
        if (entry.decision === 'blocked' && entry.reason && /ban/i.test(entry.reason)) {
            const existing = this.bannedIps.find((b) => b.ip === entry.clientIp);
            const nowIso = new Date().toISOString();
            const expIso = new Date(Date.now() + this.config.rateLimit.banDurationMinutes * 60_000).toISOString();
            if (existing) {
                existing.hits += 1;
                existing.expiresAt = expIso;
            }
            else if (entry.clientIp !== 'local') {
                this.bannedIps.unshift({
                    ip: entry.clientIp,
                    reason: entry.reason,
                    hits: 1,
                    bannedAt: nowIso,
                    expiresAt: expIso,
                });
            }
        }
    }
    startMetricsTicker() {
        this.stopMetricsTicker();
        this.tickTimer = setInterval(() => {
            const cutoff = Date.now() - 60_000;
            this.recentTimestamps = this.recentTimestamps.filter((item) => item.ts >= cutoff);
            this.stats.requestsPerMin = this.recentTimestamps.length;
            this.timeline.push({
                time: formatClock(new Date()),
                allowed: this.bucketAllowed,
                blocked: this.bucketBlocked,
                rpm: this.stats.requestsPerMin,
            });
            if (this.timeline.length > MAX_TIMELINE) {
                this.timeline.shift();
            }
            this.bucketAllowed = 0;
            this.bucketBlocked = 0;
            void this.pollAdminApi();
            this.emit();
        }, 3000);
    }
    stopMetricsTicker() {
        if (this.tickTimer) {
            clearInterval(this.tickTimer);
            this.tickTimer = null;
        }
    }
    async pollAdminApi() {
        const baseUrl = this.config.adminApiUrl?.trim();
        if (!baseUrl)
            return;
        try {
            const res = await fetch(`${baseUrl.replace(/\/$/, '')}/api/bans`, {
                signal: AbortSignal.timeout(1500),
            });
            if (res.ok) {
                const data = (await res.json());
                if (Array.isArray(data.bans)) {
                    this.bannedIps = data.bans;
                }
            }
        }
        catch {
            // Admin API is optional; keep streaming from stdout/stderr
        }
    }
    async start(partial) {
        if (partial) {
            this.config = { ...this.config, ...partial };
        }
        if (this.child && !this.child.killed) {
            return this.getSnapshot();
        }
        this.lastError = null;
        const resolvedRepo = this.repoPath ? node_path_1.default.resolve(this.repoPath) : '';
        if (!resolvedRepo || !node_fs_1.default.existsSync(resolvedRepo)) {
            this.lastError = `Aegis repository path not found: "${this.repoPath || '(unset)'}". Configure it in Settings or stay in Demo Mode.`;
            this.emit();
            return this.getSnapshot();
        }
        const commandParts = this.startCommand.trim().split(/\s+/).filter(Boolean);
        const executable = commandParts[0] || 'node';
        const args = commandParts.slice(1);
        try {
            const child = (0, node_child_process_1.spawn)(executable, args, {
                cwd: resolvedRepo,
                env: {
                    ...process.env,
                    UPSTREAM_URL: this.config.upstreamUrl,
                    PORT: String(this.config.listenPort),
                    HOST: this.config.listenHost || '127.0.0.1',
                    AEGIS_RATE_LIMIT_RPM: String(this.config.rateLimit.requestsPerMinute),
                    AEGIS_BAN_THRESHOLD: String(this.config.rateLimit.banThreshold),
                    AEGIS_TRUST_PROXY: String(this.config.rateLimit.trustProxy),
                },
                stdio: ['ignore', 'pipe', 'pipe'],
            });
            this.child = child;
            this.startedAt = new Date().toISOString();
            this.startMetricsTicker();
            let stdoutBuffer = '';
            let stderrBuffer = '';
            child.stdout?.on('data', (chunk) => {
                stdoutBuffer += chunk.toString('utf8');
                const lines = stdoutBuffer.split('\n');
                stdoutBuffer = lines.pop() ?? '';
                for (const line of lines) {
                    const entry = parseLineToLog(line, false);
                    if (entry)
                        this.pushLog(entry);
                }
                this.emit();
            });
            child.stderr?.on('data', (chunk) => {
                stderrBuffer += chunk.toString('utf8');
                const lines = stderrBuffer.split('\n');
                stderrBuffer = lines.pop() ?? '';
                for (const line of lines) {
                    const entry = parseLineToLog(line, true);
                    if (entry)
                        this.pushLog(entry);
                }
                this.emit();
            });
            child.on('error', (err) => {
                this.lastError = `Failed to spawn Aegis: ${err.message}`;
                this.child = null;
                this.stopMetricsTicker();
                this.emit();
            });
            child.on('exit', (code, signal) => {
                this.pushLog({
                    id: `log-exit-${Date.now()}`,
                    timestamp: new Date().toISOString(),
                    method: 'SYS',
                    path: `Proxy exited (code=${code ?? 'null'}, signal=${signal ?? 'none'})`,
                    clientIp: 'local',
                    statusCode: code === 0 ? 200 : 500,
                    decision: code === 0 ? 'allowed' : 'blocked',
                    category: 'lifecycle',
                    latencyMs: 0,
                });
                this.child = null;
                this.stopMetricsTicker();
                this.emit();
            });
            this.emit();
        }
        catch (err) {
            this.lastError = err instanceof Error ? err.message : String(err);
            this.child = null;
            this.emit();
        }
        return this.getSnapshot();
    }
    async stop() {
        this.stopMetricsTicker();
        if (this.child && !this.child.killed) {
            const target = this.child;
            this.child = null;
            await new Promise((resolve) => {
                const timer = setTimeout(() => {
                    target.kill('SIGKILL');
                    resolve();
                }, 2500);
                target.once('exit', () => {
                    clearTimeout(timer);
                    resolve();
                });
                target.kill('SIGTERM');
            });
        }
        this.emit();
        return this.getSnapshot();
    }
    async updateConfig(partial) {
        this.config = {
            ...this.config,
            ...partial,
            rateLimit: partial.rateLimit ? { ...this.config.rateLimit, ...partial.rateLimit } : this.config.rateLimit,
            rules: partial.rules ?? this.config.rules,
        };
        const baseUrl = this.config.adminApiUrl?.trim();
        if (baseUrl && this.child) {
            try {
                await fetch(`${baseUrl.replace(/\/$/, '')}/api/config`, {
                    method: 'POST',
                    headers: { 'content-type': 'application/json' },
                    body: JSON.stringify(this.config),
                    signal: AbortSignal.timeout(2000),
                });
            }
            catch {
                // Optional live push
            }
        }
        this.emit();
        return this.getSnapshot();
    }
    async unbanIp(ip) {
        this.bannedIps = this.bannedIps.filter((entry) => entry.ip !== ip);
        const baseUrl = this.config.adminApiUrl?.trim();
        if (baseUrl && this.child) {
            try {
                await fetch(`${baseUrl.replace(/\/$/, '')}/api/unban`, {
                    method: 'POST',
                    headers: { 'content-type': 'application/json' },
                    body: JSON.stringify({ ip }),
                    signal: AbortSignal.timeout(2000),
                });
            }
            catch {
                // Optional admin API
            }
        }
        this.emit();
        return this.getSnapshot();
    }
}
exports.AegisProcessAdapter = AegisProcessAdapter;
