//! Zero-allocation hot-path telemetry hook trait for the REALITY server.
//!
//! Implementations (such as `leshiy`'s privacy-safe `ServerMetrics`) are expected to perform
//! only lock-free atomic updates with zero heap allocations and zero PII/per-user labels.

use std::sync::Arc;

/// Zero-allocation hot-path metrics sink invoked by the REALITY server on connection,
/// stream, byte-transfer, reconnect, and session-resume events.
pub trait MetricsSink: Send + Sync + 'static {
    /// Called once for every accepted connection attempt entering the REALITY server.
    fn on_connection_attempt(&self) {}
    /// Called once when a connection completes authentication/handshake (or resume).
    fn on_connection_success(&self) {}
    /// Called once when a connection fails handshake, is rejected, timed out, or falls back to dest.
    fn on_connection_failure(&self) {}
    /// Called once when a multiplexed stream (TCP/UDP/ICMP) is accepted.
    fn on_stream_open(&self) {}
    /// Called once when a multiplexed stream closes (always balances [`Self::on_stream_open`]).
    fn on_stream_close(&self) {}
    /// Called for relayed payload chunks with `(uploaded, downloaded)` byte counts.
    fn on_bytes_transferred(&self, _uploaded: u64, _downloaded: u64) {}
    /// Called when an existing continuity session migrates/reconnects onto a new carrier.
    fn on_reconnect(&self) {}
    /// Called for every session resume attempt (`epoch >= 1`) with its final outcome.
    fn on_resume_attempt(&self, _succeeded: bool) {}
}

/// Zero-cost no-op [`MetricsSink`] used when metrics collection is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopMetricsSink;

impl MetricsSink for NoopMetricsSink {}

/// Convenience constructor returning a boxed/shared [`NoopMetricsSink`].
pub fn noop_metrics_sink() -> Arc<dyn MetricsSink> {
    Arc::new(NoopMetricsSink)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Default)]
    struct CountingSink {
        attempts: AtomicU64,
        successes: AtomicU64,
        failures: AtomicU64,
        opens: AtomicU64,
        closes: AtomicU64,
        uploaded: AtomicU64,
        downloaded: AtomicU64,
        reconnects: AtomicU64,
        resume_ok: AtomicU64,
        resume_err: AtomicU64,
    }

    impl MetricsSink for CountingSink {
        fn on_connection_attempt(&self) {
            self.attempts.fetch_add(1, Ordering::Relaxed);
        }
        fn on_connection_success(&self) {
            self.successes.fetch_add(1, Ordering::Relaxed);
        }
        fn on_connection_failure(&self) {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        fn on_stream_open(&self) {
            self.opens.fetch_add(1, Ordering::Relaxed);
        }
        fn on_stream_close(&self) {
            self.closes.fetch_add(1, Ordering::Relaxed);
        }
        fn on_bytes_transferred(&self, uploaded: u64, downloaded: u64) {
            self.uploaded.fetch_add(uploaded, Ordering::Relaxed);
            self.downloaded.fetch_add(downloaded, Ordering::Relaxed);
        }
        fn on_reconnect(&self) {
            self.reconnects.fetch_add(1, Ordering::Relaxed);
        }
        fn on_resume_attempt(&self, succeeded: bool) {
            if succeeded {
                self.resume_ok.fetch_add(1, Ordering::Relaxed);
            } else {
                self.resume_err.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[test]
    fn noop_sink_implements_all_hooks_safely() {
        let sink = noop_metrics_sink();
        sink.on_connection_attempt();
        sink.on_connection_success();
        sink.on_connection_failure();
        sink.on_stream_open();
        sink.on_stream_close();
        sink.on_bytes_transferred(128, 256);
        sink.on_reconnect();
        sink.on_resume_attempt(true);
        sink.on_resume_attempt(false);
    }

    #[test]
    fn counting_sink_tracks_all_events_via_trait_object() {
        let sink = Arc::new(CountingSink::default());
        let dyn_sink: Arc<dyn MetricsSink> = sink.clone();
        dyn_sink.on_connection_attempt();
        dyn_sink.on_connection_success();
        dyn_sink.on_connection_failure();
        dyn_sink.on_stream_open();
        dyn_sink.on_bytes_transferred(42, 99);
        dyn_sink.on_stream_close();
        dyn_sink.on_reconnect();
        dyn_sink.on_resume_attempt(true);
        dyn_sink.on_resume_attempt(false);

        assert_eq!(sink.attempts.load(Ordering::Relaxed), 1);
        assert_eq!(sink.successes.load(Ordering::Relaxed), 1);
        assert_eq!(sink.failures.load(Ordering::Relaxed), 1);
        assert_eq!(sink.opens.load(Ordering::Relaxed), 1);
        assert_eq!(sink.closes.load(Ordering::Relaxed), 1);
        assert_eq!(sink.uploaded.load(Ordering::Relaxed), 42);
        assert_eq!(sink.downloaded.load(Ordering::Relaxed), 99);
        assert_eq!(sink.reconnects.load(Ordering::Relaxed), 1);
        assert_eq!(sink.resume_ok.load(Ordering::Relaxed), 1);
        assert_eq!(sink.resume_err.load(Ordering::Relaxed), 1);
    }
}
