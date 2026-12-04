export interface AuthRateLimitConfig {
  readonly maxRequests: number
  readonly windowMs: number
  readonly maxBuckets?: number
}

const DEFAULT_MAX_BUCKETS = 1024

export class BoundedSlidingWindowLimiter {
  private readonly buckets = new Map<string, number[]>()
  private readonly maxRequests: number
  private readonly windowMs: number
  private readonly maxBuckets: number

  constructor(config: AuthRateLimitConfig) {
    this.maxRequests = Math.max(1, Math.floor(config.maxRequests))
    this.windowMs = Math.max(1, Math.floor(config.windowMs))
    this.maxBuckets = Math.max(16, Math.floor(config.maxBuckets ?? DEFAULT_MAX_BUCKETS))
  }

  allow(key: string, nowMs: number): boolean {
    const cutoff = nowMs - this.windowMs
    const existing = this.buckets.get(key)
    const recent = existing ? existing.filter((ts) => ts > cutoff) : []
    this.buckets.delete(key)
    if (recent.length >= this.maxRequests) {
      this.buckets.set(key, recent)
      return false
    }
    recent.push(nowMs)
    this.buckets.set(key, recent)
    if (this.buckets.size > this.maxBuckets) {
      const oldest = this.buckets.keys().next().value
      if (oldest !== undefined) this.buckets.delete(oldest)
    }
    return true
  }

  recordFailure(key: string, nowMs: number): void {
    this.allow(key, nowMs)
  }

  isBlocked(key: string, nowMs: number): boolean {
    const cutoff = nowMs - this.windowMs
    const existing = this.buckets.get(key)
    if (!existing) return false
    const recent = existing.filter((ts) => ts > cutoff)
    if (recent.length === 0) {
      this.buckets.delete(key)
      return false
    }
    this.buckets.set(key, recent)
    return recent.length >= this.maxRequests
  }
}
