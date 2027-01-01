/**
 * Async rate limiter ensuring requests across concurrent workers never exceed
 * the configured requests-per-second limit.
 */
export class AsyncRateLimiter {
  private readonly minIntervalMs: number;
  private nextSlotMs = 0;

  constructor(requestsPerSecond: number) {
    if (!Number.isFinite(requestsPerSecond) || requestsPerSecond < 0) {
      throw new Error(`Invalid rateLimitRps: ${requestsPerSecond}`);
    }
    this.minIntervalMs = requestsPerSecond === 0 ? 0 : 1000 / requestsPerSecond;
  }

  public async acquire(): Promise<void> {
    const now = Date.now();
    if (this.minIntervalMs === 0 && now >= this.nextSlotMs) return;
    const scheduledAt = Math.max(now, this.nextSlotMs);
    this.nextSlotMs = scheduledAt + this.minIntervalMs;
    const waitMs = scheduledAt - now;
    if (waitMs > 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, waitMs));
    }
  }

  /**
   * Delays subsequent acquisitions across all workers (e.g. after HTTP 429 or ban detection).
   */
  public backoff(delayMs: number): void {
    if (!Number.isFinite(delayMs) || delayMs <= 0) return;
    const target = Date.now() + delayMs;
    if (target > this.nextSlotMs) {
      this.nextSlotMs = target;
    }
  }
}

/**
 * Per-host async rate limiter so concurrent workers targeting different hosts
 * do not block each other, while requests to the same host respect the configured RPS cap
 * and share 429/ban backoff signals.
 */
export class HostRateLimiter {
  private readonly requestsPerSecond: number;
  private readonly limiters = new Map<string, AsyncRateLimiter>();

  constructor(requestsPerSecond: number) {
    if (!Number.isFinite(requestsPerSecond) || requestsPerSecond < 0) {
      throw new Error(`Invalid rateLimitRps: ${requestsPerSecond}`);
    }
    this.requestsPerSecond = requestsPerSecond;
  }

  private normalizeHost(host: string): string {
    return host.trim().toLowerCase() || 'default';
  }

  private getLimiter(host: string): AsyncRateLimiter {
    const key = this.normalizeHost(host);
    let limiter = this.limiters.get(key);
    if (!limiter) {
      limiter = new AsyncRateLimiter(this.requestsPerSecond);
      this.limiters.set(key, limiter);
    }
    return limiter;
  }

  public async acquire(host: string): Promise<void> {
    await this.getLimiter(host).acquire();
  }

  public backoff(host: string, delayMs: number): void {
    this.getLimiter(host).backoff(delayMs);
  }

  public get trackedHostCount(): number {
    return this.limiters.size;
  }
}

