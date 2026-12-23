//! HTTP/3 datagram plumbing for CONNECT-UDP (RFC 9298 over RFC 9297).
//!
//! HTTP datagrams ride QUIC DATAGRAM frames framed as `[Quarter Stream ID varint][payload]`
//! (RFC 9297 §2.1), where the quarter-stream-id ties the datagram to its CONNECT-UDP request
//! stream. We use [`h3_datagram::datagram::Datagram`] purely for that framing and quinn's
//! connection-level datagram API for I/O — this avoids borrowing the `h3::Connection` (which the
//! driver task owns) just to send/receive datagrams.
//!
//! # Intentional bilateral wire agreement (omitted RFC 9298 Context ID `0`)
//!
//! RFC 9298 §5 specifies a leading `Context ID` varint (`0x00` for raw UDP payload) inside the
//! HTTP Datagram payload. Because both endpoints are controlled by Leshiy, omitting that leading
//! `0x00` Context ID byte is an **intentional bilateral protocol agreement**: `payload` is the
//! raw UDP datagram verbatim immediately following the RFC 9297 Quarter Stream ID varint.
//! Do **NOT** prepend an extra `0x00` byte, as doing so would break wire compatibility with
//! deployed Leshiy peers.
use crate::stats::DatagramDiagnostics;
use bytes::{Buf, Bytes};
use h3::quic::StreamId;
use h3_datagram::datagram::Datagram;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

/// Bounded per-association inbound datagram queue capacity.
pub(crate) const INBOUND_QUEUE_CAPACITY: usize = 256;

/// Per-connection demux table: request `StreamId` (as `u64`) → bounded inbound channel feeding
/// that association, paired with lock-free [`DatagramDiagnostics`].
///
/// Uses a synchronous [`std::sync::Mutex`] so the lock is **never** held across `.await` points
/// and RAII [`DeregisterGuard`] drops clean up entries deterministically on error or cancellation.
#[derive(Clone)]
pub(crate) struct DatagramRegistry {
    entries: Arc<Mutex<HashMap<u64, mpsc::Sender<Bytes>>>>,
    diagnostics: Arc<DatagramDiagnostics>,
}

impl DatagramRegistry {
    pub(crate) fn diagnostics(&self) -> &Arc<DatagramDiagnostics> {
        &self.diagnostics
    }

    pub(crate) fn register_sync(&self, stream_id: StreamId) -> mpsc::Receiver<Bytes> {
        let (tx, rx) = mpsc::channel(INBOUND_QUEUE_CAPACITY);
        let key = stream_id.into_inner();
        let inserted_new = {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(key, tx).is_none()
        };
        if inserted_new {
            self.diagnostics.add_active_associations(1);
        }
        rx
    }

    pub(crate) fn deregister_sync(&self, stream_id: StreamId) {
        let key = stream_id.into_inner();
        let removed = {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&key).is_some()
        };
        if removed {
            self.diagnostics.sub_active_associations(1);
        }
    }

    pub(crate) fn clear_all(&self) {
        let cleared = {
            let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let n = map.len();
            map.clear();
            n
        };
        if cleared > 0 {
            self.diagnostics.sub_active_associations(cleared);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// RAII guard that removes `stream_id` from [`DatagramRegistry`] synchronously on drop,
/// guaranteeing cleanup on HTTP response send failure, cancellation, EOF, or revocation.
pub(crate) struct DeregisterGuard {
    registry: DatagramRegistry,
    stream_id: StreamId,
}

impl Drop for DeregisterGuard {
    fn drop(&mut self) {
        self.registry.deregister_sync(self.stream_id);
    }
}

struct DemuxTaskGuard {
    diagnostics: Arc<DatagramDiagnostics>,
}

impl DemuxTaskGuard {
    fn enter(diagnostics: Arc<DatagramDiagnostics>) -> Self {
        diagnostics.inc_demux_tasks();
        Self { diagnostics }
    }
}

impl Drop for DemuxTaskGuard {
    fn drop(&mut self) {
        self.diagnostics.dec_demux_tasks();
    }
}

/// A fresh, empty demux table for one QUIC connection with standalone diagnostics.
pub(crate) fn new_registry() -> DatagramRegistry {
    new_registry_with_diagnostics(Arc::new(DatagramDiagnostics::new()))
}

/// A fresh, empty demux table sharing a caller-owned [`DatagramDiagnostics`] collector.
pub(crate) fn new_registry_with_diagnostics(
    diagnostics: Arc<DatagramDiagnostics>,
) -> DatagramRegistry {
    DatagramRegistry {
        entries: Arc::new(Mutex::new(HashMap::new())),
        diagnostics,
    }
}

/// Frame `payload` as an HTTP datagram for `stream_id` and return the wire bytes for
/// `quinn::Connection::send_datagram`.
pub(crate) fn encode(stream_id: StreamId, payload: Bytes) -> Bytes {
    let mut enc = Datagram::new(stream_id, payload).encode();
    enc.copy_to_bytes(enc.remaining())
}

/// Decode one raw QUIC datagram and dispatch its payload through `registry`, incrementing
/// explicit diagnostic counters on decode error, unknown stream, full queue, or closed queue.
pub(crate) fn dispatch_raw_datagram(raw: Bytes, registry: &DatagramRegistry) {
    let Ok(dg) = Datagram::decode(raw) else {
        registry.diagnostics.record_decode_error();
        return;
    };
    let key = dg.stream_id().into_inner();
    let payload = dg.into_payload();
    // Look up the association without holding the lock during `try_send`.
    let tx = {
        let map = registry.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&key).cloned()
    };
    match tx {
        Some(tx) => match tx.try_send(payload) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Bounded channel full means consumer is slow — UDP-style drop, explicitly counted.
                registry.diagnostics.record_queue_full(key);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                registry.diagnostics.record_queue_closed(key);
            }
        },
        None => {
            registry.diagnostics.record_unknown_stream(key);
        }
    }
}

/// Read connection-level QUIC datagrams forever, decode the HTTP-datagram framing, and dispatch
/// each payload to the registered association by stream id. Drops are explicitly categorized in
/// [`DatagramDiagnostics`]. Exits when the connection closes.
pub(crate) async fn demux_loop(conn: quinn::Connection, registry: DatagramRegistry) {
    let _task_guard = DemuxTaskGuard::enter(registry.diagnostics.clone());
    loop {
        let raw = match conn.read_datagram().await {
            Ok(b) => b,
            Err(_) => break, // connection closed
        };
        dispatch_raw_datagram(raw, &registry);
    }
    registry.clear_all();
}

/// Register an association's inbound channel synchronously and return both the receiver and an
/// RAII [`DeregisterGuard`] so teardown/error/cancellation always cleans up the registry.
pub(crate) fn register_guarded(
    registry: &DatagramRegistry,
    stream_id: StreamId,
) -> (mpsc::Receiver<Bytes>, DeregisterGuard) {
    let rx = registry.register_sync(stream_id);
    let guard = DeregisterGuard {
        registry: registry.clone(),
        stream_id,
    };
    (rx, guard)
}

/// Register an association's inbound channel; returns the receiver the relay reads from. Bounded so
/// a stalled association can't grow unboundedly (excess inbound datagrams are dropped, UDP-style).
pub(crate) async fn register(
    registry: &DatagramRegistry,
    stream_id: StreamId,
) -> mpsc::Receiver<Bytes> {
    registry.register_sync(stream_id)
}

/// Remove an association from the demux table (on teardown).
pub(crate) async fn deregister(registry: &DatagramRegistry, stream_id: StreamId) {
    registry.deregister_sync(stream_id);
}

#[cfg(test)]
mod datagram_id_regression {
    use super::*;
    use crate::stats::{DatagramDiagEvent, DatagramDirection, DatagramDropKind};

    #[test]
    fn datagram_id_wire_and_payload() {
        let cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (4, &[0x01]),
            (8, &[0x02]),
            (12, &[0x03]),
            (252, &[0x3f]),
            (256, &[0x40, 0x40]),
            (65_532, &[0x7f, 0xff]),
            (65_536, &[0x80, 0x00, 0x40, 0x00]),
            (4_294_967_292, &[0xbf, 0xff, 0xff, 0xff]),
            (
                4_294_967_296,
                &[0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00],
            ),
        ];
        for &(raw, prefix) in cases {
            let id = StreamId::try_from(raw).unwrap();
            let data = Bytes::from_static(&[0xa5, 0x00, 0x5a]);
            let wire = encode(id, data.clone());
            assert_eq!(
                wire.as_ref(),
                [prefix, data.as_ref()].concat().as_slice(),
                "id={raw}"
            );
            let packet = Datagram::decode(wire).unwrap();
            assert_eq!(packet.stream_id().into_inner(), raw);
            assert_eq!(packet.into_payload(), data);
        }
    }

    #[test]
    fn dispatch_separates_decode_error_unknown_stream_queue_full_and_queue_closed() {
        let diag = Arc::new(DatagramDiagnostics::new());
        let events: Arc<Mutex<Vec<DatagramDiagEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let ev_sink = events.clone();
        diag.set_hook(Some(Arc::new(move |ev| {
            ev_sink.lock().unwrap().push(ev);
        })));
        let reg = new_registry_with_diagnostics(diag.clone());

        // 1. decode_error: empty buffer and truncated 2-byte varint (0x40 with no 2nd byte).
        dispatch_raw_datagram(Bytes::new(), &reg);
        dispatch_raw_datagram(Bytes::from_static(&[0x40]), &reg);

        // 2. unknown_stream: valid datagram for unregistered stream 256.
        let id_unknown = StreamId::try_from(256).unwrap();
        dispatch_raw_datagram(encode(id_unknown, Bytes::from_static(b"orphan")), &reg);

        // 3. queue_full: register stream 4, fill all 256 slots, send 1 more.
        let id_full = StreamId::try_from(4).unwrap();
        let (mut rx_full, guard_full) = register_guarded(&reg, id_full);
        assert_eq!(reg.len(), 1);
        assert_eq!(diag.snapshot().active_associations, 1);
        for i in 0..INBOUND_QUEUE_CAPACITY {
            dispatch_raw_datagram(encode(id_full, Bytes::from(vec![i as u8])), &reg);
        }
        // 257th datagram overflows the bounded queue.
        dispatch_raw_datagram(encode(id_full, Bytes::from_static(b"overflow")), &reg);
        // Drain one item to verify earlier datagrams were delivered intact.
        assert_eq!(rx_full.try_recv().unwrap().as_ref(), &[0u8]);

        // 4. queue_closed: register stream 8, drop receiver while still registered, dispatch.
        let id_closed = StreamId::try_from(8).unwrap();
        let (rx_closed, guard_closed) = register_guarded(&reg, id_closed);
        drop(rx_closed);
        dispatch_raw_datagram(encode(id_closed, Bytes::from_static(b"late")), &reg);

        let snap = diag.snapshot();
        assert_eq!(snap.decode_error, 2);
        assert_eq!(snap.unknown_stream, 1);
        assert_eq!(snap.queue_full, 1);
        assert_eq!(snap.queue_closed, 1);
        assert_eq!(snap.too_large, 0);
        assert_eq!(snap.active_associations, 2);

        // Dropping guards deterministically empties registry and zeroes active_associations.
        drop(guard_full);
        drop(guard_closed);
        assert_eq!(reg.len(), 0);
        assert_eq!(diag.snapshot().active_associations, 0);

        let recorded = events.lock().unwrap().clone();
        assert_eq!(recorded.len(), 5);
        assert_eq!(recorded[0].kind, DatagramDropKind::DecodeError);
        assert_eq!(recorded[0].direction, DatagramDirection::Inbound);
        assert_eq!(recorded[0].stream_id, None);
        assert_eq!(recorded[0].count, 1);
        assert_eq!(recorded[1].kind, DatagramDropKind::DecodeError);
        assert_eq!(recorded[1].count, 2);
        assert_eq!(recorded[2].kind, DatagramDropKind::UnknownStream);
        assert_eq!(recorded[2].stream_id, Some(256));
        assert_eq!(recorded[3].kind, DatagramDropKind::QueueFull);
        assert_eq!(recorded[3].stream_id, Some(4));
        assert_eq!(recorded[4].kind, DatagramDropKind::QueueClosed);
        assert_eq!(recorded[4].stream_id, Some(8));
    }

    #[test]
    fn clear_all_and_guard_drop_interleaving_never_underflows() {
        let diag = Arc::new(DatagramDiagnostics::new());
        let reg = new_registry_with_diagnostics(diag.clone());
        let (_rx1, g1) = register_guarded(&reg, StreamId::try_from(0).unwrap());
        let (_rx2, g2) = register_guarded(&reg, StreamId::try_from(4).unwrap());
        assert_eq!(diag.snapshot().active_associations, 2);

        // Simulate demux_loop clearing on connection close BEFORE guards drop.
        reg.clear_all();
        assert_eq!(reg.len(), 0);
        assert_eq!(diag.snapshot().active_associations, 0);

        // Dropping guards afterward must be a clean no-op without underflow.
        drop(g1);
        drop(g2);
        assert_eq!(diag.snapshot().active_associations, 0);
    }
}
