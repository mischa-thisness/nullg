//! Per-UID integer-precision token-bucket rate limiter with injectable deterministic clock.

use std::collections::HashMap;
use std::time::Instant;

/// Milliseconds per minute used as fixed-point denominator for exact token-bucket arithmetic.
const MILLIS_PER_MINUTE: u64 = 60_000;

/// Maximum number of distinct UIDs tracked simultaneously before stale-bucket eviction.
const MAX_TRACKED_UIDS: usize = 1024;

/// Monotonic millisecond clock abstraction so unit tests can drive time deterministically.
pub trait Clock: Send + Sync {
    /// Returns a monotonic timestamp in milliseconds.
    fn now_millis(&self) -> u64;
}

/// Real monotonic clock backed by `std::time::Instant`.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    /// Creates a new monotonic clock anchored at the current instant.
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_millis(&self) -> u64 {
        let elapsed = self.origin.elapsed().as_millis();
        u64::try_from(elapsed).unwrap_or(u64::MAX)
    }
}

/// Rate limiter configuration parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Steady-state permitted requests per minute per UID (default: 10).
    pub requests_per_minute: u32,
    /// Burst token capacity per UID (default: 3).
    pub burst: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            requests_per_minute: 10,
            burst: 3,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Scaled token balance where `MILLIS_PER_MINUTE` units = 1 full request token.
    scaled_tokens: u64,
    last_refill_ms: u64,
}

/// Per-UID token-bucket rate limiter.
///
/// Uses exact fixed-point integer arithmetic (`1 token = 60_000 units`; each elapsed
/// millisecond adds `requests_per_minute` units) so refill rates have zero floating-point
/// rounding drift.
#[derive(Debug)]
pub struct PerUidRateLimiter<C: Clock> {
    config: RateLimitConfig,
    clock: C,
    buckets: HashMap<u32, Bucket>,
}

impl<C: Clock> PerUidRateLimiter<C> {
    /// Creates a new rate limiter. Returns an error if `requests_per_minute == 0` or `burst == 0`.
    pub fn new(config: RateLimitConfig, clock: C) -> Result<Self, &'static str> {
        if config.requests_per_minute == 0 {
            return Err("requests_per_minute must be >= 1");
        }
        if config.burst == 0 {
            return Err("burst must be >= 1");
        }
        Ok(Self {
            config,
            clock,
            buckets: HashMap::new(),
        })
    }

    /// Returns the configured parameters.
    pub fn config(&self) -> RateLimitConfig {
        self.config
    }

    /// Returns a reference to the clock (useful for test inspection).
    pub fn clock(&self) -> &C {
        &self.clock
    }

    fn capacity_scaled(&self) -> u64 {
        (self.config.burst as u64).saturating_mul(MILLIS_PER_MINUTE)
    }

    /// Attempts to consume one request token for `uid`.
    /// Returns `true` if allowed, or `false` if the UID's bucket is exhausted.
    pub fn check_and_consume(&mut self, uid: u32) -> bool {
        let now = self.clock.now_millis();
        let cap = self.capacity_scaled();
        let rpm = self.config.requests_per_minute as u64;

        if !self.buckets.contains_key(&uid) && self.buckets.len() >= MAX_TRACKED_UIDS {
            self.evict_full_buckets(now, cap, rpm);
        }

        let bucket = self.buckets.entry(uid).or_insert(Bucket {
            scaled_tokens: cap,
            last_refill_ms: now,
        });

        let elapsed = now.saturating_sub(bucket.last_refill_ms);
        if elapsed > 0 {
            let added = elapsed.saturating_mul(rpm);
            bucket.scaled_tokens = bucket.scaled_tokens.saturating_add(added).min(cap);
            bucket.last_refill_ms = now;
        }

        if bucket.scaled_tokens >= MILLIS_PER_MINUTE {
            bucket.scaled_tokens -= MILLIS_PER_MINUTE;
            true
        } else {
            false
        }
    }

    fn evict_full_buckets(&mut self, now: u64, cap: u64, rpm: u64) {
        self.buckets.retain(|_, b| {
            let elapsed = now.saturating_sub(b.last_refill_ms);
            let refilled = b
                .scaled_tokens
                .saturating_add(elapsed.saturating_mul(rpm))
                .min(cap);
            refilled < cap
        });
    }
}
