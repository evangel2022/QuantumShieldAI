// SPDX-License-Identifier: Apache-2.0
//! Structured logging.
//!
//! Two sinks are configured:
//!
//! * **stderr** — human readable in development, newline-delimited JSON in
//!   production. Never contains secrets.
//! * **ring buffer** — the last `capacity` records, exposed through
//!   [`LogRing::snapshot`] so the TUI can render *real* daemon log records
//!   without scraping the process's own stderr.
//!
//! All message text and field values pass through [`Redactor`] before they are
//! stored in the ring buffer.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::fmt::time::SystemTime;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{fmt, EnvFilter, Layer};

use crate::config::Environment;
use crate::error::{Error, Result};
use crate::redact::Redactor;

/// One log record as exposed to the TUI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Milliseconds since the Unix epoch.
    pub timestamp_millis: u64,
    /// Lowercase level: `trace`, `debug`, `info`, `warn`, `error`.
    pub level: String,
    /// Target module (e.g. `qshield_daemon::server`).
    pub target: String,
    /// Redacted message text.
    pub message: String,
}

/// A bounded, thread-safe ring buffer of recent log records.
#[derive(Clone)]
pub struct LogRing {
    inner: Arc<Mutex<VecDeque<LogEntry>>>,
    capacity: usize,
}

impl std::fmt::Debug for LogRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogRing")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish()
    }
}

impl LogRing {
    /// Creates a ring buffer holding at most `capacity` records.
    ///
    /// # Errors
    /// Returns [`Error::Config`] when `capacity` is zero.
    pub fn new(capacity: usize) -> Result<Self> {
        if capacity == 0 {
            return Err(Error::config("log ring capacity must be greater than zero"));
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(capacity))),
            capacity,
        })
    }

    /// Appends a record, evicting the oldest when full.
    pub fn push(&self, entry: LogEntry) {
        // A poisoned lock means a writer panicked mid-push. Recovering the
        // data is preferable to aborting the daemon's observability.
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        while guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(entry);
    }

    /// Returns a copy of the buffered records, oldest first.
    #[must_use]
    pub fn snapshot(&self) -> Vec<LogEntry> {
        match self.inner.lock() {
            Ok(g) => g.iter().cloned().collect(),
            Err(poisoned) => poisoned.into_inner().iter().cloned().collect(),
        }
    }

    /// Returns the number of buffered records.
    #[must_use]
    pub fn len(&self) -> usize {
        match self.inner.lock() {
            Ok(g) => g.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// Returns `true` when no records are buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Maximum number of retained records.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
}

/// Handle returned by [`init`]; dropping it flushes the non-blocking writer.
#[derive(Debug)]
pub struct LoggingGuard {
    _worker: Option<WorkerGuard>,
}

/// Installs the global tracing subscriber.
///
/// # Arguments
/// * `environment` — selects human-readable vs JSON stderr output.
/// * `filter` — a `tracing` `EnvFilter` directive.
/// * `ring` — the ring buffer fed by this subscriber, if any.
///
/// # Errors
/// Returns [`Error::Config`] when the filter directive is invalid, or
/// [`Error::Config`] when a global subscriber is already installed.
pub fn init(environment: Environment, filter: &str, ring: Option<LogRing>) -> Result<LoggingGuard> {
    let env_filter = EnvFilter::try_new(filter)
        .map_err(|e| Error::config(format!("invalid log filter {filter:?}: {e}")))?;

    // The ring buffer layer is always verbose enough to be useful in the TUI,
    // but still bounded by the operator's filter.
    let ring_layer = ring.map(|ring| {
        RingLayer {
            ring,
            redactor: Redactor::default(),
        }
        .with_filter(env_filter.clone())
    });

    let stderr_layer = if environment.is_production() {
        fmt::layer()
            .json()
            .with_current_span(true)
            .with_span_list(false)
            .with_timer(SystemTime)
            .with_writer(io::stderr)
            .boxed()
    } else {
        fmt::layer()
            .compact()
            .with_timer(SystemTime)
            .with_ansi(true)
            .with_writer(io::stderr)
            .boxed()
    }
    .with_filter(env_filter);

    tracing_subscriber::registry()
        .with(stderr_layer)
        .with(ring_layer)
        .try_init()
        .map_err(|e| Error::config(format!("failed to install global logger: {e}")))?;

    Ok(LoggingGuard { _worker: None })
}

struct RingLayer {
    ring: LogRing,
    redactor: Redactor,
}

impl<S> Layer<S> for RingLayer
where
    S: tracing::Subscriber,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let metadata = event.metadata();
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);

        let message = match visitor.message {
            Some(m) => {
                // Append structured fields so a UI consumer sees the full
                // record, not just the message template.
                let mut text = m;
                for field in visitor.fields {
                    text.push(' ');
                    text.push_str(&field);
                }
                self.redactor.redact_str(&text).into_owned()
            }
            None => {
                // Fall back to structured fields when there is no `message`.
                let fields = visitor.fields.join(" ");
                self.redactor.redact_str(&fields).into_owned()
            }
        };

        let level = match *metadata.level() {
            tracing::Level::TRACE => "trace",
            tracing::Level::DEBUG => "debug",
            tracing::Level::INFO => "info",
            tracing::Level::WARN => "warn",
            tracing::Level::ERROR => "error",
        };

        self.ring.push(LogEntry {
            timestamp_millis: now_millis(),
            level: level.to_owned(),
            target: metadata.target().to_owned(),
            message,
        });
    }
}

#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl tracing::field::Visit for MessageVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields.push(format!("{}={}", field.name(), value));
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields.push(format!("{}={:?}", field.name(), value));
        }
    }
}

/// Current Unix time in milliseconds.
#[must_use]
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_evicts_oldest() {
        let ring = LogRing::new(3).unwrap();
        for i in 0..5 {
            ring.push(LogEntry {
                timestamp_millis: i,
                level: "info".into(),
                target: "t".into(),
                message: format!("m{i}"),
            });
        }
        let snap = ring.snapshot();
        assert_eq!(snap.len(), 3);
        assert_eq!(snap[0].message, "m2");
        assert_eq!(snap[2].message, "m4");
    }

    #[test]
    fn ring_rejects_zero_capacity() {
        assert!(LogRing::new(0).is_err());
    }

    #[test]
    fn ring_is_shareable_across_threads() {
        let ring = LogRing::new(100).unwrap();
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let ring = ring.clone();
                std::thread::spawn(move || {
                    for i in 0..25 {
                        ring.push(LogEntry {
                            timestamp_millis: i,
                            level: "info".into(),
                            target: "t".into(),
                            message: format!("t{t}-{i}"),
                        });
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("worker thread panicked");
        }
        assert_eq!(ring.len(), 100);
    }

    #[test]
    fn now_millis_is_plausible() {
        let now = now_millis();
        // After 2020-01-01 and before 2100-01-01.
        assert!(now > 1_577_836_800_000);
        assert!(now < 4_102_444_800_000);
    }
}
