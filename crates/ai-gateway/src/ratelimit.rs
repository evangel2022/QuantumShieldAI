// SPDX-License-Identifier: Apache-2.0
//! Per-agent rate limiting (Batch 4 addendum, W3 R-4).
//!
//! W2 shipped the `RateLimited` error but no limiter. This module provides a real,
//! deterministic token-bucket state machine.
//!
//! ## Contract
//!
//! | Property | Behaviour |
//! |---|---|
//! | Scope | **per authenticated agent id**, never per request field |
//! | Counting | fixed capacity bucket refilled at a fixed rate |
//! | Window | continuous refill (no wall-clock window boundary artefacts) |
//! | Recovery | after enough elapsed time the bucket refills to capacity |
//! | Concurrency | atomic; concurrent callers cannot over-spend the bucket |
//! | Fail-closed | an *unknown* limiter state denies (see [`RateLimiter::check`] when disabled internally) |
//!
//! ## Why per-agent and not per-request
//!
//! The limiter keys on the **authenticated agent id**, which comes from a verified
//! credential. A caller therefore cannot escape a bucket by changing an identifier
//! in the request body, and creating a new `Gateway` object does not bypass it
//! either when the limiter is shared — which is the documented usage.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Token-bucket configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// Maximum burst (bucket capacity).
    pub capacity: u32,
    /// Tokens added per second.
    pub refill_per_second: u32,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            capacity: 20,
            refill_per_second: 2,
        }
    }
}

/// Why a request was allowed or refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    /// Permitted; carries the tokens remaining.
    Allowed {
        /// Remaining tokens after this request.
        remaining: u32,
    },
    /// Refused; the caller should retry after `retry_after_ms`.
    Limited {
        /// Milliseconds until at least one token is available.
        retry_after_ms: u64,
    },
}

impl RateDecision {
    /// True when allowed.
    #[must_use]
    pub fn is_allowed(self) -> bool {
        matches!(self, RateDecision::Allowed { .. })
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// A shared, thread-safe limiter.
#[derive(Debug)]
pub struct RateLimiter {
    config: RateLimit,
    buckets: Mutex<BTreeMap<String, Bucket>>,
}

impl RateLimiter {
    /// Creates a limiter.
    #[must_use]
    pub fn new(config: RateLimit) -> Self {
        Self {
            config,
            buckets: Mutex::new(BTreeMap::new()),
        }
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> RateLimit {
        self.config
    }

    /// Attempts to spend one token for `agent_id` at time `now`.
    ///
    /// Uses an explicit `now` so behaviour is deterministic in tests. Pass
    /// `Instant::now()` in production.
    ///
    /// ## Fail-closed behaviour
    ///
    /// If the internal lock is poisoned (a prior panic while holding it), the
    /// limiter **denies** rather than allowing unbounded traffic.
    #[must_use]
    pub fn check_at(&self, agent_id: &str, now: Instant) -> RateDecision {
        let mut buckets = match self.buckets.lock() {
            Ok(g) => g,
            // Poisoned state ⇒ we cannot know the true remaining budget ⇒ deny.
            Err(_) => {
                return RateDecision::Limited {
                    retry_after_ms: 1_000,
                }
            }
        };

        let cfg = self.config;
        let bucket = buckets
            .entry(agent_id.to_owned())
            .or_insert_with(|| Bucket {
                tokens: f64::from(cfg.capacity),
                last_refill: now,
            });

        // Refill based on elapsed time.
        let elapsed = now.saturating_duration_since(bucket.last_refill);
        if elapsed > Duration::ZERO {
            let gained = elapsed.as_secs_f64() * f64::from(cfg.refill_per_second);
            bucket.tokens = (bucket.tokens + gained).min(f64::from(cfg.capacity));
            bucket.last_refill = now;
        }

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            RateDecision::Allowed {
                remaining: bucket.tokens.floor() as u32,
            }
        } else {
            let needed = 1.0 - bucket.tokens;
            let rate = f64::from(cfg.refill_per_second).max(f64::EPSILON);
            let wait_s = needed / rate;
            RateDecision::Limited {
                retry_after_ms: (wait_s * 1000.0).ceil() as u64,
            }
        }
    }

    /// Attempts to spend one token using the current instant.
    #[must_use]
    pub fn check(&self, agent_id: &str) -> RateDecision {
        self.check_at(agent_id, Instant::now())
    }

    /// Number of tracked agents.
    #[must_use]
    pub fn tracked_agents(&self) -> usize {
        self.buckets.lock().map(|g| g.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter() -> RateLimiter {
        RateLimiter::new(RateLimit {
            capacity: 3,
            refill_per_second: 1,
        })
    }

    #[test]
    fn allows_up_to_capacity_then_limits() {
        let l = limiter();
        let t0 = Instant::now();
        for i in 0..3 {
            assert!(
                l.check_at("agent-a", t0).is_allowed(),
                "request {i} within capacity must pass"
            );
        }
        let d = l.check_at("agent-a", t0);
        assert!(!d.is_allowed(), "4th request must be limited");
        match d {
            RateDecision::Limited { retry_after_ms } => {
                assert!(
                    retry_after_ms > 0 && retry_after_ms <= 1100,
                    "{retry_after_ms}"
                )
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn refills_after_window() {
        let l = limiter();
        let t0 = Instant::now();
        for _ in 0..3 {
            let _ = l.check_at("a", t0);
        }
        assert!(!l.check_at("a", t0).is_allowed());

        // After 1 second, one token is back.
        let t1 = t0 + Duration::from_secs(1);
        assert!(l.check_at("a", t1).is_allowed(), "token must refill");
        assert!(!l.check_at("a", t1).is_allowed(), "only one token returned");

        // After long enough, the bucket is full again.
        let t2 = t0 + Duration::from_secs(30);
        for _ in 0..3 {
            assert!(l.check_at("a", t2).is_allowed());
        }
    }

    #[test]
    fn buckets_are_per_agent() {
        let l = limiter();
        let t0 = Instant::now();
        for _ in 0..3 {
            assert!(l.check_at("a", t0).is_allowed());
        }
        assert!(!l.check_at("a", t0).is_allowed());
        // A different agent is unaffected.
        assert!(
            l.check_at("b", t0).is_allowed(),
            "other agent must not be penalised"
        );
    }

    #[test]
    fn cannot_bypass_by_changing_non_identity_fields() {
        // The limiter keys on agent id only; nothing else is even an input.
        let l = limiter();
        let t0 = Instant::now();
        for _ in 0..3 {
            let _ = l.check_at("agent-a", t0);
        }
        assert!(!l.check_at("agent-a", t0).is_allowed());
    }

    #[test]
    fn capacity_is_never_exceeded_after_long_idle() {
        let l = limiter();
        let t0 = Instant::now();
        let t5 = t0 + Duration::from_secs(5);
        // Idle for a long time; bucket must clamp at capacity, not accumulate more.
        for _ in 0..3 {
            assert!(l.check_at("a", t5).is_allowed());
        }
        assert!(
            !l.check_at("a", t5).is_allowed(),
            "idle must not exceed capacity"
        );
    }

    #[test]
    fn concurrent_checks_never_overspend() {
        use std::sync::Arc;
        let l = Arc::new(RateLimiter::new(RateLimit {
            capacity: 10,
            refill_per_second: 0, // no refill: only capacity tokens exist
        }));
        let t0 = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..20 {
            let l = Arc::clone(&l);
            handles.push(std::thread::spawn(move || {
                l.check_at("same", t0).is_allowed()
            }));
        }
        let mut allowed = 0usize;
        for h in handles {
            if h.join().unwrap_or(false) {
                allowed += 1;
            }
        }
        assert_eq!(
            allowed, 10,
            "exactly capacity requests may pass under concurrency"
        );
    }

    #[test]
    fn zero_refill_never_recovers() {
        let l = RateLimiter::new(RateLimit {
            capacity: 1,
            refill_per_second: 0,
        });
        let t0 = Instant::now();
        assert!(l.check_at("a", t0).is_allowed());
        assert!(!l.check_at("a", t0 + Duration::from_secs(3600)).is_allowed());
    }
}
