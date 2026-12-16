//! Proves `Session::from_socket` (the injected-socket constructor used by
//! nebula-listener for netns placement) is behaviorally identical to
//! `Session::new`: two sessions built from pre-bound std sockets complete a
//! handshake and exchange bytes over loopback.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use nebula_protocol::handshake::Cipher;
use nebula_protocol::session::{Session, SessionConfig};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn bound_std_socket() -> std::net::UdpSocket {
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap()
}

#[tokio::test]
async fn from_socket_sessions_handshake_and_exchange_bytes() {
    let ca = fixture("ca.crt");
    let a_vpn = IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1));
    let b_vpn = IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2));

    let a_sock = bound_std_socket();
    let a_local: SocketAddr = a_sock.local_addr().unwrap();

    let a = Session::from_socket(
        SessionConfig {
            ca_cert_pem: ca.clone(),
            host_cert_pem: fixture("host-a.crt"),
            host_key_pem: fixture("host-a.key"),
            cipher: Cipher::AesGcm,
            bind_addr: "0.0.0.0:0".parse().unwrap(), // unused on the injected path
            lighthouses: vec![],
            static_hosts: vec![],
        },
        a_sock,
    )
    .await
    .unwrap();

    let b = Session::from_socket(
        SessionConfig {
            ca_cert_pem: ca,
            host_cert_pem: fixture("host-b.crt"),
            host_key_pem: fixture("host-b.key"),
            cipher: Cipher::AesGcm,
            bind_addr: "0.0.0.0:0".parse().unwrap(),
            lighthouses: vec![],
            static_hosts: vec![(a_vpn, a_local)],
        },
        bound_std_socket(),
    )
    .await
    .unwrap();

    b.connect(a_vpn).await.expect("handshake should complete");
    b.send(a_vpn, b"hello from b").await.unwrap();

    let (from, bytes) = tokio::time::timeout(Duration::from_secs(5), a.recv())
        .await
        .expect("a should receive within 5s")
        .unwrap();
    assert_eq!(from, b_vpn);
    assert_eq!(bytes, b"hello from b");
}

fn config() -> SessionConfig {
    SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: fixture("host-a.crt"),
        host_key_pem: fixture("host-a.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![],
    }
}

async fn rebind(addr: SocketAddr) -> std::net::UdpSocket {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match std::net::UdpSocket::bind(addr) {
                Ok(socket) => return socket,
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::task::yield_now().await
                }
                Err(e) => panic!("rebind: {e}"),
            }
        }
    })
    .await
    .expect("session still owns the UDP socket")
}

#[tokio::test]
async fn dropping_sessions_releases_injected_socket() {
    let mut socket = bound_std_socket();
    let addr = socket.local_addr().unwrap();
    for _ in 0..10 {
        let session = Session::from_socket(config(), socket).await.unwrap();
        tokio::task::yield_now().await;
        drop(session);
        socket = rebind(addr).await;
    }
}

#[tokio::test(start_paused = true)]
async fn failed_registration_releases_socket() {
    let socket = bound_std_socket();
    let addr = socket.local_addr().unwrap();
    let silent = bound_std_socket();
    let mut config = config();
    let lh = "10.100.0.2".parse().unwrap();
    config.lighthouses.push(lh);
    config.static_hosts.push((lh, silent.local_addr().unwrap()));
    assert!(Session::from_socket(config, socket).await.is_err());
    tokio::task::yield_now().await;
    std::net::UdpSocket::bind(addr).expect("failed startup leaked the socket");
}

fn peer_config(a: SocketAddr) -> SessionConfig {
    SessionConfig {
        host_cert_pem: fixture("host-b.crt"),
        host_key_pem: fixture("host-b.key"),
        static_hosts: vec![("10.100.0.1".parse().unwrap(), a)],
        ..config()
    }
}

async fn assert_exchange(a: &Session, b: &Session) {
    let a_ip = "10.100.0.1".parse().unwrap();
    let b_ip = "10.100.0.2".parse().unwrap();
    a.send(b_ip, b"ping").await.unwrap();
    b.send(a_ip, b"pong").await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        assert_eq!(b.recv().await.unwrap(), (a_ip, b"ping".to_vec()));
        assert_eq!(a.recv().await.unwrap(), (b_ip, b"pong".to_vec()));
    })
    .await
    .expect("both directions should work");
}

#[tokio::test]
async fn simultaneous_handshakes_remain_usable() {
    let socket = bound_std_socket();
    let b = Session::new(peer_config(socket.local_addr().unwrap()))
        .await
        .unwrap();
    let mut cfg = config();
    cfg.static_hosts
        .push(("10.100.0.2".parse().unwrap(), b.local_addr().unwrap()));
    let a = Session::from_socket(cfg, socket).await.unwrap();
    tokio::try_join!(
        a.connect("10.100.0.2".parse().unwrap()),
        b.connect("10.100.0.1".parse().unwrap())
    )
    .unwrap();
    assert_exchange(&a, &b).await;
    recover_with_lost_retry(a, b).await;
}

#[tokio::test]
async fn idle_tunnel_recovers_even_when_first_retry_is_lost() {
    let a = Session::new(config()).await.unwrap();
    let addr = a.local_addr().unwrap();
    let b = Session::new(peer_config(addr)).await.unwrap();
    b.connect("10.100.0.1".parse().unwrap()).await.unwrap();
    assert_exchange(&a, &b).await;
    recover_with_lost_retry(a, b).await;
}

async fn recover_with_lost_retry(a: Session, b: Session) {
    let addr = a.local_addr().unwrap();
    drop(a);
    let silent = rebind(addr).await;
    silent.set_nonblocking(true).unwrap();
    let silent = tokio::net::UdpSocket::from_std(silent).unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(16)).await;
    tokio::task::yield_now().await;
    tokio::time::resume();
    let mut packet = [0; 2048];
    let (len, _) = tokio::time::timeout(Duration::from_secs(1), silent.recv_from(&mut packet))
        .await
        .expect("first retry")
        .unwrap();
    use nebula_protocol::header::{Header, message_type};
    assert_eq!(
        Header::parse(&packet[..len]).unwrap().type_,
        message_type::HANDSHAKE
    );
    let a = Session::from_socket(config(), silent.into_std().unwrap())
        .await
        .unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(10)).await;
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(1), async {
        while a.peer_info("10.100.0.2".parse().unwrap()).await.is_none() {
            tokio::task::yield_now().await;
        }
        a.send("10.100.0.2".parse().unwrap(), b"ready")
            .await
            .unwrap();
        assert_eq!(b.recv().await.unwrap().1, b"ready");
    })
    .await
    .expect("dialer should reconnect without application traffic");
    assert_exchange(&a, &b).await;
}

#[tokio::test]
async fn delayed_crossed_stage0_does_not_split_the_tunnel() {
    use nebula_protocol::header::{Header, message_type};
    use tokio::net::UdpSocket;

    let a_vpn: IpAddr = "10.100.0.1".parse().unwrap();
    let b_vpn: IpAddr = "10.100.0.2".parse().unwrap();

    let proxy_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let mut a_cfg = config();
    a_cfg
        .static_hosts
        .push((b_vpn, proxy_a.local_addr().unwrap()));
    let a = Session::new(a_cfg).await.unwrap();
    let b = Session::new(peer_config(proxy_b.local_addr().unwrap()))
        .await
        .unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();

    let mut a_connect = Box::pin(a.connect(b_vpn));
    let mut b_connect = Box::pin(b.connect(a_vpn));
    // Start both dials so both emit stage 0 before either receives the other.
    tokio::select! { biased; _ = &mut a_connect => panic!("a finished early"), () = std::future::ready(()) => {} }
    tokio::select! { biased; _ = &mut b_connect => panic!("b finished early"), () = std::future::ready(()) => {} }

    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), proxy_a.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let stage0_a = buf[..n].to_vec();
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), proxy_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let stage0_b = buf[..n].to_vec();
    assert_eq!(
        Header::parse(&stage0_a).unwrap().type_,
        message_type::HANDSHAKE
    );
    assert_eq!(
        Header::parse(&stage0_b).unwrap().type_,
        message_type::HANDSHAKE
    );

    // Deliver A's stage 0 to B, then B's stage 2 to A, completing A's tunnel
    // BEFORE B's delayed stage 0 reaches A.
    proxy_b.send_to(&stage0_a, b_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), proxy_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let stage2_b = buf[..n].to_vec();
    proxy_a.send_to(&stage2_b, a_addr).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), a_connect)
        .await
        .expect("a.connect should complete")
        .unwrap();

    // Now deliver B's delayed stage 0 to A and transparently relay subsequent packets.
    proxy_a.send_to(&stage0_b, a_addr).await.unwrap();
    let relay = tokio::spawn(async move {
        let mut ba = [0u8; 4096];
        let mut bb = [0u8; 4096];
        loop {
            tokio::select! {
                Ok((n, _)) = proxy_a.recv_from(&mut ba) => {
                    let _ = proxy_b.send_to(&ba[..n], b_addr).await;
                }
                Ok((n, _)) = proxy_b.recv_from(&mut bb) => {
                    let _ = proxy_a.send_to(&bb[..n], a_addr).await;
                }
            }
        }
    });

    tokio::time::timeout(Duration::from_secs(2), b_connect)
        .await
        .expect("b.connect should complete")
        .unwrap();
    assert_exchange(&a, &b).await;
    relay.abort();
}

#[tokio::test]
async fn stale_stage2_does_not_overwrite_newer_incoming_tunnel() {
    use tokio::net::UdpSocket;

    let a_vpn: IpAddr = "10.100.0.1".parse().unwrap();
    let b_vpn: IpAddr = "10.100.0.2".parse().unwrap();

    let proxy_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let mut a_cfg = config();
    a_cfg
        .static_hosts
        .push((b_vpn, proxy_a.local_addr().unwrap()));
    let a = Session::new(a_cfg).await.unwrap();
    let b = Session::new(peer_config(proxy_b.local_addr().unwrap()))
        .await
        .unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();

    let mut buf = [0u8; 4096];

    // 1. A initiates handshake 1; B answers with stage2_b1 (held in flight).
    let mut a_connect = Box::pin(a.connect(b_vpn));
    tokio::select! { biased; _ = &mut a_connect => panic!("a finished early"), () = std::future::ready(()) => {} }
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), proxy_a.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let stage0_a = buf[..n].to_vec();
    proxy_b.send_to(&stage0_a, b_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), proxy_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let stage2_b1 = buf[..n].to_vec();

    // 2. Before stage2_b1 reaches A, B initiates a newer handshake 2 (stage0_b).
    let mut b_connect = Box::pin(b.connect(a_vpn));
    tokio::select! { biased; _ = &mut b_connect => panic!("b finished early"), () = std::future::ready(()) => {} }
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), proxy_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let stage0_b = buf[..n].to_vec();

    // 3. A receives stage0_b (establishing handshake 2) and replies with stage2_a.
    proxy_a.send_to(&stage0_b, a_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), proxy_a.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let stage2_a = buf[..n].to_vec();

    // 4. Stale stage2_b1 arrives at A, then stage2_a arrives at B.
    proxy_a.send_to(&stage2_b1, a_addr).await.unwrap();
    proxy_b.send_to(&stage2_a, b_addr).await.unwrap();

    let relay = tokio::spawn(async move {
        let mut ba = [0u8; 4096];
        let mut bb = [0u8; 4096];
        loop {
            tokio::select! {
                Ok((n, _)) = proxy_a.recv_from(&mut ba) => {
                    let _ = proxy_b.send_to(&ba[..n], b_addr).await;
                }
                Ok((n, _)) = proxy_b.recv_from(&mut bb) => {
                    let _ = proxy_a.send_to(&bb[..n], a_addr).await;
                }
            }
        }
    });

    tokio::time::timeout(Duration::from_secs(2), a_connect)
        .await
        .expect("a.connect should complete")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), b_connect)
        .await
        .expect("b.connect should complete")
        .unwrap();
    assert_exchange(&a, &b).await;
    relay.abort();
}
