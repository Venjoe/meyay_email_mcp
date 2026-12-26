interface Bucket {
  windowStartMs: number;
  count: number;
}

/**
 * Lightweight fixed-window in-memory rate limiter for per-API-key throttling.
 */
export class RateLimiter {
  private readonly buckets = new Map<string, Bucket>();
  private readonly windowMs: number;

  constructor(windowMs = 60_000) {
    this.windowMs = windowMs;
  }

  check(key: string, limitPerWindow: number | undefined | null): { allowed: boolean; retryAfterSec: number } {
    if (!limitPerWindow || limitPerWindow <= 0) {
      return { allowed: true, retryAfterSec: 0 };
    }

    const now = Date.now();
    const existing = this.buckets.get(key);
    if (!existing || now - existing.windowStartMs >= this.windowMs) {
      this.buckets.set(key, { windowStartMs: now, count: 1 });
      return { allowed: true, retryAfterSec: 0 };
    }

    if (existing.count >= limitPerWindow) {
      const retryAfterSec = Math.max(1, Math.ceil((existing.windowStartMs + this.windowMs - now) / 1000));
      return { allowed: false, retryAfterSec };
    }

    existing.count += 1;
    return { allowed: true, retryAfterSec: 0 };
  }

  cleanup(): void {
    const now = Date.now();
    for (const [k, b] of this.buckets.entries()) {
      if (now - b.windowStartMs >= this.windowMs * 2) {
        this.buckets.delete(k);
      }
    }
  }
}
