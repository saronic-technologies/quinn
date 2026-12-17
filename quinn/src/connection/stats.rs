use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use rustc_hash::FxHashMap;

use super::{ConnectionDriver, ConnectionInner, ConnectionRef, State};
use crate::{ConnectionStats, Dir, Duration};

/// Transport statistics across all endpoints in this instance of Quinn.
///
/// Fields ending in `_total` include closed connections. Other fields are
/// snapshots of established connections.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct ProcessStats {
    /// Established connections.
    pub connections: u64,
    /// Registered send stream completion notifications.
    pub stopped_registrations: u64,
    /// Waiters sharing the registered notifications.
    pub stopped_waiters: u64,
    /// Registered notifications with no remaining waiter.
    pub stopped_without_waiters: u64,
    /// Notifications removed by cancellation of the last waiter.
    pub stopped_cancelled_total: u64,
    /// Streams with a writer registered to resume after blocking.
    pub blocked_writers: u64,
    /// Payload bytes charged to send windows across all streams.
    pub buffered_send_bytes: u64,
    /// Portion of those bytes on streams with a blocked writer.
    pub blocked_send_bytes: u64,
    /// Additional unidirectional streams peers allow us to open.
    pub available_uni_streams: u64,
    /// Connections unable to open another unidirectional stream.
    pub connections_without_uni_credit: u64,
    /// Largest measured smoothed RTT on an active path, or zero without samples.
    pub max_rtt: Duration,
    /// UDP payload bytes sent.
    pub sent_bytes_total: u64,
    /// QUIC packets sent.
    pub sent_packets_total: u64,
    /// QUIC packets declared lost.
    pub lost_packets_total: u64,
}

impl ProcessStats {
    fn add_counters(&mut self, stats: &ConnectionStats) {
        self.sent_bytes_total += stats.udp_tx.bytes;
        self.sent_packets_total += stats.path.sent_packets;
        self.lost_packets_total += stats.path.lost_packets;
    }

    fn add_gauges(&mut self, state: &mut State, shared: &super::Shared) {
        if !state.connected || state.inner.is_closed() {
            return;
        }
        self.connections += 1;
        if let (_, Some((_, rtt))) = state.inner.measured_rtt() {
            self.max_rtt = self.max_rtt.max(rtt);
        }
        let stopped = shared.stopped.lock().unwrap();
        self.stopped_registrations += stopped.len() as u64;
        for notify in stopped.values() {
            // Each registration owns one Arc and each waiter owns another.
            let waiters = Arc::strong_count(notify) - 1;
            self.stopped_waiters += waiters as u64;
            self.stopped_without_waiters += u64::from(waiters == 0);
        }
        drop(stopped);
        let streams = state.inner.streams();
        let credit = streams.available(Dir::Uni);
        self.available_uni_streams += credit;
        self.connections_without_uni_credit += u64::from(credit == 0);
        self.buffered_send_bytes += streams.buffered_send_bytes();
        self.blocked_writers += state.blocked_writers.len() as u64;
        for &id in state.blocked_writers.keys() {
            self.blocked_send_bytes += streams.stream_send_bytes(id);
        }
    }
}

#[derive(Default)]
struct Registry {
    active: FxHashMap<usize, Weak<ConnectionInner>>,
    retired: ProcessStats,
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(Mutex::default);

// A waiter can outlive the driver that retires its connection.
static CANCELLED: AtomicU64 = AtomicU64::new(0);

pub(crate) fn record_cancellation() {
    CANCELLED.fetch_add(1, Ordering::Relaxed);
}

pub(super) fn register(conn: &ConnectionRef) {
    REGISTRY
        .lock()
        .unwrap()
        .active
        .insert(conn.stable_id(), Arc::downgrade(&conn.0));
}

impl Drop for ConnectionDriver {
    fn drop(&mut self) {
        retire(&self.conn);
    }
}

pub(crate) fn retire(conn: &ConnectionRef) {
    let counters = conn
        .state
        .lock_for_drop("process_stats")
        .map(|state| state.inner.stats());
    let mut registry = REGISTRY.lock().unwrap();
    if registry.active.remove(&conn.stable_id()).is_some() {
        if let Some(stats) = counters {
            registry.retired.add_counters(&stats);
        }
    }
}

/// Sample all endpoints, briefly locking one connection at a time.
///
/// Call from a monitoring task outside Quinn callbacks. Each connection
/// is sampled independently, so the snapshot is not atomic across endpoints.
pub fn process_stats() -> ProcessStats {
    // Capture membership and retired counters together, then release the
    // registry before taking any connection locks.
    let (mut stats, active) = {
        let registry = REGISTRY.lock().unwrap();
        let active: Vec<_> = registry.active.values().filter_map(Weak::upgrade).collect();
        (registry.retired, active)
    };
    for conn in active {
        if let Some(mut state) = conn.state.lock_for_drop("process_stats") {
            stats.add_counters(&state.inner.stats());
            stats.add_gauges(&mut state, &conn.shared);
        }
    }
    stats.stopped_cancelled_total = CANCELLED.load(Ordering::Relaxed);
    stats
}
