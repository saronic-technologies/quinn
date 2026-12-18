#![cfg(all(
    feature = "process-stats",
    feature = "runtime-tokio",
    any(feature = "rustls-aws-lc-rs", feature = "rustls-ring")
))]

use std::{
    future::Future,
    sync::Arc,
    task::{Context, Waker},
};

use quinn::{ClientConfig, Endpoint, ServerConfig, process_stats};
use rustls::{RootCertStore, pki_types::PrivatePkcs8KeyDer};

// Keep this in its own test binary so no other connections affect the totals.
#[tokio::test]
async fn gauges_follow_waiters_and_writes_and_counters_survive_close() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut server =
        ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key.into()).unwrap();
    Arc::get_mut(&mut server.transport)
        .unwrap()
        .max_concurrent_uni_streams(1u32.into())
        .stream_receive_window(4u32.into());
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.into()).unwrap();
    let mut endpoint = Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint
        .set_default_client_config(ClientConfig::with_root_certificates(Arc::new(roots)).unwrap());
    let (conn, peer) = tokio::join!(
        endpoint
            .connect(endpoint.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { endpoint.accept().await.unwrap().await }
    );
    let (conn, _peer) = (conn.unwrap(), peer.unwrap());
    let start = process_stats();
    assert_eq!(start.connections, 2);
    assert_eq!(start.connections_without_uni_credit, 0);
    assert!(start.sent_bytes_total > 0);
    assert!(start.sent_packets_total > 0);

    let mut send = conn.open_uni().await.unwrap();
    let mut first = Box::pin(send.stopped());
    let mut second = Box::pin(send.stopped());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    let mut write = Box::pin(send.write_all(b"longer than four bytes"));
    assert!(write.as_mut().poll(&mut cx).is_pending());
    let waiting = process_stats();
    assert_eq!(
        waiting.available_uni_streams,
        start.available_uni_streams - 1
    );
    assert_eq!(waiting.connections_without_uni_credit, 1);
    assert_eq!(waiting.blocked_writers, 1);
    assert_eq!(waiting.buffered_send_bytes, 4);
    assert_eq!(waiting.blocked_send_bytes, 4);
    assert_eq!(waiting.stopped_registrations, 1);
    assert_eq!(waiting.stopped_waiters, 2);
    assert_eq!(waiting.stopped_without_waiters, 0);

    drop(first);
    let one = process_stats();
    assert_eq!(one.stopped_waiters, 1);
    assert_eq!(one.stopped_cancelled_total, 0);
    drop(second);
    drop(write);
    send.reset(0u32.into()).unwrap();
    drop(send);
    let cancelled = process_stats();
    assert_eq!(cancelled.stopped_registrations, 0);
    assert_eq!(cancelled.stopped_waiters, 0);
    assert_eq!(cancelled.stopped_cancelled_total, 1);
    assert_eq!(cancelled.blocked_writers, 0);
    assert_eq!(cancelled.buffered_send_bytes, 0);
    assert_eq!(cancelled.blocked_send_bytes, 0);

    endpoint.close(0u32.into(), b"");
    endpoint.wait_idle().await;
    let end = process_stats();
    assert_eq!(end.connections, 0);
    assert_eq!(end.stopped_cancelled_total, 1);
    assert!(end.sent_bytes_total >= start.sent_bytes_total);
    assert!(end.sent_packets_total >= start.sent_packets_total);
    assert!(end.lost_packets_total >= start.lost_packets_total);
}
