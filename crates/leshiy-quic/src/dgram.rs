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
    conn_id: u64,
}

impl DatagramRegistry {
    pub(crate) fn diagnostics(&self) -> &Arc<DatagramDiagnostics> {
        &self.diagnostics
    }

    pub(crate) fn conn_id(&self) -> u64 {
        self.conn_id
    }

    pub(crate) fn register_sync(&self, stream_id: StreamId) -> mpsc::Receiver<Bytes> {
        let (tx, rx) = mpsc::channel(INBOUND_QUEUE_CAPACITY);
        let key = stream_id.into_inner();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if map.insert(key, tx).is_none() {
            // Update the shared active_associations gauge while still holding `entries` so a
            // concurrent `clear_all` or `deregister_sync` can never observe the inserted entry and
            // decrement before this increment completes (Low #16).
            self.diagnostics.add_active_associations(1);
        }
        rx
    }

    pub(crate) fn deregister_sync(&self, stream_id: StreamId) {
        let key = stream_id.into_inner();
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if map.remove(&key).is_some() {
            self.diagnostics.sub_active_associations(1);
        }
    }

    pub(crate) fn clear_all(&self) {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let cleared = map.len();
        map.clear();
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

/// A fresh, empty demux table for one QUIC connection with standalone diagnostics and a unique
/// process-wide monotonic opaque `conn_id` (Low-2).
pub(crate) fn new_registry() -> DatagramRegistry {
    new_registry_with_diagnostics_and_conn(
        Arc::new(DatagramDiagnostics::new()),
        crate::stats::next_quic_session_id(),
    )
}

/// A fresh, empty demux table sharing a caller-owned [`DatagramDiagnostics`] collector
/// (`conn_id = 0` for standalone tests).
#[cfg(test)]
pub(crate) fn new_registry_with_diagnostics(
    diagnostics: Arc<DatagramDiagnostics>,
) -> DatagramRegistry {
    new_registry_with_diagnostics_and_conn(diagnostics, 0)
}

/// A fresh, empty demux table sharing a caller-owned [`DatagramDiagnostics`] collector and
/// tagged with a monotonic opaque session identifier ([`crate::stats::next_quic_session_id`],
/// Low-2).
pub(crate) fn new_registry_with_diagnostics_and_conn(
    diagnostics: Arc<DatagramDiagnostics>,
    conn_id: u64,
) -> DatagramRegistry {
    DatagramRegistry {
        entries: Arc::new(Mutex::new(HashMap::new())),
        diagnostics,
        conn_id,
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
#[cfg(test)]
pub(crate) fn dispatch_raw_datagram(raw: Bytes, registry: &DatagramRegistry) {
    dispatch_raw_datagram_for_conn(raw, registry, registry.conn_id);
}

/// Decode one raw QUIC datagram for `conn_id` and dispatch its payload through `registry`.
pub(crate) fn dispatch_raw_datagram_for_conn(
    raw: Bytes,
    registry: &DatagramRegistry,
    conn_id: u64,
) {
    let Ok(dg) = Datagram::decode(raw) else {
        registry.diagnostics.record_decode_error(conn_id);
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
                registry.diagnostics.record_queue_full(conn_id, key);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                registry.diagnostics.record_queue_closed(conn_id, key);
            }
        },
        None => {
            registry.diagnostics.record_unknown_stream(conn_id, key);
        }
    }
}

/// Read connection-level QUIC datagrams forever, decode the HTTP-datagram framing, and dispatch
/// each payload to the registered association by stream id. Drops are explicitly categorized in
/// [`DatagramDiagnostics`]. Exits when the connection closes.
pub(crate) async fn demux_loop(conn: quinn::Connection, registry: DatagramRegistry) {
    let _task_guard = DemuxTaskGuard::enter(registry.diagnostics.clone());
    let conn_id = registry.conn_id();
    loop {
        let raw = match conn.read_datagram().await {
            Ok(b) => b,
            Err(_) => break, // connection closed
        };
        dispatch_raw_datagram_for_conn(raw, &registry, conn_id);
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
        assert_eq!(recorded[0].conn_id, 0);
        assert_eq!(recorded[0].stream_id, None);
        assert_eq!(recorded[0].count, 1);
        assert_eq!(recorded[1].kind, DatagramDropKind::DecodeError);
        assert_eq!(recorded[1].conn_id, 0);
        assert_eq!(recorded[1].count, 2);
        assert_eq!(recorded[2].kind, DatagramDropKind::UnknownStream);
        assert_eq!(recorded[2].conn_id, 0);
        assert_eq!(recorded[2].stream_id, Some(256));
        assert_eq!(recorded[3].kind, DatagramDropKind::QueueFull);
        assert_eq!(recorded[3].conn_id, 0);
        assert_eq!(recorded[3].stream_id, Some(4));
        assert_eq!(recorded[4].kind, DatagramDropKind::QueueClosed);
        assert_eq!(recorded[4].conn_id, 0);
        assert_eq!(recorded[4].stream_id, Some(8));

        // Registry tagged with an explicit ephemeral conn_id forwards it on emitted events.
        let reg_tagged = new_registry_with_diagnostics_and_conn(diag.clone(), 42);
        dispatch_raw_datagram(
            encode(id_unknown, Bytes::from_static(b"tagged")),
            &reg_tagged,
        );
        let latest = *events.lock().unwrap().last().unwrap();
        assert_eq!(latest.kind, DatagramDropKind::UnknownStream);
        assert_eq!(latest.conn_id, 42);
        assert_eq!(latest.stream_id, Some(256));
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

    #[test]
    fn concurrent_register_deregister_and_clear_all_never_underflows() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        const NUM_KEYS: usize = 16;
        const ITERS: usize = 15_000;

        let diag = Arc::new(DatagramDiagnostics::new());
        let reg = new_registry_with_diagnostics(diag.clone());
        let done = Arc::new(AtomicBool::new(false));
        let max_observed = Arc::new(AtomicUsize::new(0));

        let obs_diag = diag.clone();
        let obs_done = done.clone();
        let obs_max = max_observed.clone();
        let observer = std::thread::spawn(move || {
            while !obs_done.load(Ordering::Relaxed) {
                let v = obs_diag.snapshot().active_associations;
                obs_max.fetch_max(v, Ordering::Relaxed);
                assert!(
                    v <= NUM_KEYS,
                    "active_associations underflowed or exceeded key bound: observed {v} (max keys={NUM_KEYS})"
                );
            }
        });

        let mut workers = Vec::new();
        for t in 0..2 {
            let r = reg.clone();
            workers.push(std::thread::spawn(move || {
                for i in 0..ITERS {
                    let raw = (((i + t * 7) % NUM_KEYS) * 4) as u64;
                    let id = StreamId::try_from(raw).unwrap();
                    let _rx = r.register_sync(id);
                    if i % 3 == 0 {
                        r.deregister_sync(id);
                    }
                }
            }));
        }
        for _ in 0..2 {
            let r = reg.clone();
            workers.push(std::thread::spawn(move || {
                for _ in 0..ITERS {
                    r.clear_all();
                }
            }));
        }

        for w in workers {
            w.join().unwrap();
        }
        done.store(true, Ordering::Relaxed);
        observer.join().unwrap();

        reg.clear_all();
        assert_eq!(reg.len(), 0);
        assert_eq!(diag.snapshot().active_associations, 0);
        assert!(max_observed.load(Ordering::Relaxed) <= NUM_KEYS);
    }

    #[test]
    fn multi_registry_shared_diagnostics_never_underflows_or_clobbers() {
        use std::sync::atomic::{AtomicBool, Ordering};

        const NUM_KEYS: usize = 8;
        const ITERS: usize = 8_000;

        let diag = Arc::new(DatagramDiagnostics::new());
        let reg_a = new_registry_with_diagnostics_and_conn(diag.clone(), 1);
        let reg_b = new_registry_with_diagnostics_and_conn(diag.clone(), 2);
        let done = Arc::new(AtomicBool::new(false));

        let obs_diag = diag.clone();
        let obs_done = done.clone();
        let observer = std::thread::spawn(move || {
            while !obs_done.load(Ordering::Relaxed) {
                let v = obs_diag.snapshot().active_associations;
                assert!(
                    v <= NUM_KEYS * 2,
                    "shared active_associations out of range: {v}"
                );
            }
        });

        let mut workers = Vec::new();
        for reg in [reg_a.clone(), reg_b.clone()] {
            let r1 = reg.clone();
            workers.push(std::thread::spawn(move || {
                for i in 0..ITERS {
                    let id = StreamId::try_from(((i % NUM_KEYS) * 4) as u64).unwrap();
                    let _rx = r1.register_sync(id);
                    if i % 2 == 0 {
                        r1.deregister_sync(id);
                    }
                }
            }));
            let r2 = reg;
            workers.push(std::thread::spawn(move || {
                for _ in 0..ITERS {
                    r2.clear_all();
                }
            }));
        }

        for w in workers {
            w.join().unwrap();
        }
        done.store(true, Ordering::Relaxed);
        observer.join().unwrap();

        reg_a.clear_all();
        reg_b.clear_all();
        assert_eq!(reg_a.len(), 0);
        assert_eq!(reg_b.len(), 0);
        assert_eq!(diag.snapshot().active_associations, 0);
    }

    #[tokio::test]
    async fn demux_loop_emits_registry_monotonic_conn_id_not_quinn_stable_id() {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["dgram-conn-id.test".into()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let pin = crate::endpoint::cert_sha256(cert_der.as_ref());
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).unwrap();

        let srv_ep = crate::endpoint::server_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            vec![cert_der],
            key_der,
        )
        .unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let diag = Arc::new(DatagramDiagnostics::new());
        let events: Arc<Mutex<Vec<DatagramDiagEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let ev_sink = events.clone();
        diag.set_hook(Some(Arc::new(move |ev| {
            ev_sink.lock().unwrap().push(ev);
        })));

        let expected_conn_id = crate::stats::next_quic_session_id();
        let srv_diag = diag.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.expect("incoming");
            let conn = incoming.await.expect("handshake");
            assert_ne!(
                conn.stable_id() as u64,
                expected_conn_id,
                "test assumes opaque monotonic conn_id differs from pointer-derived stable_id"
            );
            let reg = new_registry_with_diagnostics_and_conn(srv_diag, expected_conn_id);
            demux_loop(conn, reg).await;
        });

        let cli_ep = crate::endpoint::client_endpoint(
            crate::endpoint::CertVerification::Pinned(pin),
            srv_addr,
        )
        .unwrap();
        let cli_conn = cli_ep
            .connect(srv_addr, "dgram-conn-id.test")
            .unwrap()
            .await
            .expect("client connect");

        // Send a malformed QUIC datagram (truncated 2-byte varint) + an unregistered stream datagram.
        cli_conn.send_datagram(Bytes::from_static(&[0x40])).unwrap();
        let orphan = encode(StreamId::try_from(40).unwrap(), Bytes::from_static(b"x"));
        cli_conn.send_datagram(orphan).unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while events.lock().unwrap().len() < 2 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("demux_loop must record inbound decode_error and unknown_stream events");

        let recorded = events.lock().unwrap().clone();
        assert_eq!(recorded[0].conn_id, expected_conn_id);
        assert_eq!(recorded[1].conn_id, expected_conn_id);
        assert!(
            recorded
                .iter()
                .any(|e| e.kind == DatagramDropKind::DecodeError)
        );
        assert!(
            recorded
                .iter()
                .any(|e| e.kind == DatagramDropKind::UnknownStream && e.stream_id == Some(40))
        );

        cli_conn.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), srv_task).await;
    }
}
