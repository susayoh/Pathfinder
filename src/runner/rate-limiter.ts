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
    if (this.minIntervalMs === 0) return;
    const now = Date.now();
    const scheduledAt = Math.max(now, this.nextSlotMs);
    this.nextSlotMs = scheduledAt + this.minIntervalMs;
    const waitMs = scheduledAt - now;
    if (waitMs > 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, waitMs));
    }
  }
}
