//! Stage 0 is not authenticated. Replaying an earlier stage-0 handshake
//! packet, or the current one with a single byte changed, must not replace
//! the responder's live tunnel; Go refuses a handshake that is not newer
//! than the tunnel it has (CheckAndComplete's ErrExistingHostInfo).
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nebula_protocol::handshake::Cipher;
use nebula_protocol::header::{Header, message_type};
use nebula_protocol::session::{Session, SessionConfig};
use tokio::net::UdpSocket;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn config(host: &str, statics: Vec<(IpAddr, SocketAddr)>) -> SessionConfig {
    SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: fixture(&format!("{host}.crt")),
        host_key_pem: fixture(&format!("{host}.key")),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: statics,
    }
}

/// A and B with A dialing B `tunnels` times through a relay that records
/// every stage-0 A sends. Returns the sessions and the stage-0s.
async fn setup(tunnels: usize) -> (Session, Session, SocketAddr, Vec<Vec<u8>>) {
    let a_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    setup_with(tunnels, a_sock).await
}

async fn setup_with(
    tunnels: usize,
    a_sock: std::net::UdpSocket,
) -> (Session, Session, SocketAddr, Vec<Vec<u8>>) {
    let b_vpn: IpAddr = "10.100.0.2".parse().unwrap();
    let b = Session::new(config("host-b", vec![])).await.unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay_addr = relay.local_addr().unwrap();
    let stage0s: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let (r, s) = (relay.clone(), stage0s.clone());
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut a_addr = None;
        loop {
            let (n, from) = r.recv_from(&mut buf).await.unwrap();
            let packet = buf[..n].to_vec();
            if from == b_addr {
                if let Some(a) = a_addr {
                    let _ = r.send_to(&packet, a).await;
                }
                continue;
            }
            a_addr = Some(from);
            let h = Header::parse(&packet).unwrap();
            if h.type_ == message_type::HANDSHAKE && h.remote_index == 0 {
                let mut s = s.lock().unwrap();
                if !s.contains(&packet) {
                    s.push(packet.clone());
                }
            }
            let _ = r.send_to(&packet, b_addr).await;
        }
    });
    let a = Session::from_socket(config("host-a", vec![(b_vpn, relay_addr)]), a_sock)
        .await
        .unwrap();
    for _ in 0..tunnels {
        a.connect(b_vpn).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let packets = stage0s.lock().unwrap().clone();
    (a, b, b_addr, packets)
}

async fn a_reaches_b(a: &Session, b: &Session, body: &[u8]) -> bool {
    a.send("10.100.0.2".parse().unwrap(), body).await.unwrap();
    matches!(tokio::time::timeout(Duration::from_secs(1), b.recv()).await, Ok(Ok((_, got))) if got == body)
}

#[tokio::test]
async fn replaying_an_older_stage0_keeps_the_current_tunnel() {
    let (a, b, b_addr, stage0s) = setup(2).await;
    assert!(a_reaches_b(&a, &b, b"before").await);
    // Anyone who saw the first handshake can send it again, from anywhere.
    UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .send_to(&stage0s[0], b_addr)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        a_reaches_b(&a, &b, b"after").await,
        "B dropped A's current tunnel"
    );
}

#[tokio::test]
async fn a_modified_copy_of_the_current_stage0_keeps_the_tunnel() {
    let (a, b, b_addr, stage0s) = setup(1).await;
    assert!(a_reaches_b(&a, &b, b"before").await);
    let mut forged = stage0s[0].clone();
    forged[16] ^= 1; // first byte of the initiator's ephemeral key
    UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .send_to(&forged, b_addr)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        a_reaches_b(&a, &b, b"after").await,
        "B dropped A's current tunnel"
    );
}

/// If the peer really lost the tunnel (here it restarted, and its next
/// handshake could carry an older time if its clock went back), refusing
/// the stage 0 must not leave the peer cut off. As Go probes the tunnel,
/// B checks it and, with no answer, dials the peer itself.
#[tokio::test]
async fn a_refused_stage0_for_a_lost_tunnel_makes_b_dial_again() {
    let a_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let a_addr = a_sock.local_addr().unwrap();
    let (a, b, b_addr, stage0s) = setup_with(2, a_sock).await;
    assert!(a_reaches_b(&a, &b, b"before").await);

    // A restarts at the same address with no tunnels.
    drop(a);
    let a_sock = loop {
        match std::net::UdpSocket::bind(a_addr) {
            Ok(sock) => break sock,
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    };
    let b_vpn: IpAddr = "10.100.0.2".parse().unwrap();
    let a = Session::from_socket(config("host-a", vec![]), a_sock)
        .await
        .unwrap();
    assert!(a.peer_info(b_vpn).await.is_none());

    UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .send_to(&stage0s[0], b_addr)
        .await
        .unwrap();
    for _ in 0..40 {
        if a.peer_info(b_vpn).await.is_some() {
            break;
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;
        tokio::time::resume();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(a.peer_info(b_vpn).await.is_some(), "B never dialed A again");
    assert!(a_reaches_b(&a, &b, b"after").await);
}

/// Replaying a peer's earlier stage-0 must also leave a tunnel we initiated
/// intact: stage 2 carries the peer's own clock, so any stage 0 older than
/// that handshake is stale regardless of which side initiated the current
/// tunnel.
#[tokio::test]
async fn replaying_an_older_stage0_keeps_an_initiator_tunnel() {
    let a_vpn: IpAddr = "10.100.0.1".parse().unwrap();
    let b_vpn: IpAddr = "10.100.0.2".parse().unwrap();

    let a_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let a_addr = a_sock.local_addr().unwrap();
    let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay_addr = relay.local_addr().unwrap();
    let stage0s: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();

    let b = Session::new(config("host-b", vec![(a_vpn, relay_addr)]))
        .await
        .unwrap();
    let b_addr = b.local_addr().unwrap();
    let a = Session::from_socket(config("host-a", vec![(b_vpn, b_addr)]), a_sock)
        .await
        .unwrap();

    let (r, s) = (relay.clone(), stage0s.clone());
    let relay_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = r.recv_from(&mut buf).await.unwrap();
            let packet = buf[..n].to_vec();
            if from == a_addr {
                let _ = r.send_to(&packet, b_addr).await;
                continue;
            }
            let h = Header::parse(&packet).unwrap();
            if h.type_ == message_type::HANDSHAKE && h.remote_index == 0 {
                let mut s = s.lock().unwrap();
                if !s.contains(&packet) {
                    s.push(packet.clone());
                }
            }
            let _ = r.send_to(&packet, a_addr).await;
        }
    });

    // B dials A first; the relay captures B's stage-0.
    b.connect(a_vpn).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    // Later, A initiates a fresh tunnel to B.
    a.connect(b_vpn).await.unwrap();
    assert!(a_reaches_b(&a, &b, b"before").await);

    // Replay B's older stage-0 to A from an unrelated socket.
    let old_b_stage0 = stage0s.lock().unwrap()[0].clone();
    UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .send_to(&old_b_stage0, a_addr)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        a_reaches_b(&a, &b, b"after").await,
        "A dropped its initiator tunnel on an older stage-0 replay"
    );
    relay_task.abort();
}
