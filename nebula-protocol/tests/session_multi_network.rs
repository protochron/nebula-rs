//! A peer whose certificate assigns two VPN networks is only reachable at
//! the first one.
use std::net::IpAddr;
use std::time::Duration;

use nebula_protocol::cert::der::{Certificate, Details, Network};
use nebula_protocol::cert::pem;
use nebula_protocol::cert::sign::CaKey;
use nebula_protocol::handshake::Cipher;
use nebula_protocol::session::{Session, SessionConfig};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn load(name: &str) -> Certificate {
    Certificate::decode(&pem::decode(&fixture(name), pem::CERTIFICATE_V2_BANNER).unwrap()).unwrap()
}

/// host-a's key, with networks 10.100.0.1/16 and 10.100.1.1/16, signed by
/// the fixture CA through CaKey::sign (a certificate Go accepts).
fn two_network_cert() -> Vec<u8> {
    let ca = load("ca.crt");
    let net = |a: &str| Network {
        addr: a.parse().unwrap(),
        prefix_len: 16,
    };
    let details = Details {
        name: "host-a".into(),
        networks: vec![net("10.100.0.1"), net("10.100.1.1")],
        unsafe_networks: vec![],
        groups: vec![],
        is_ca: false,
        not_before: ca.details.not_before + 1,
        not_after: ca.details.not_after - 1,
        issuer: vec![],
    };
    let key = CaKey::from_pem(&fixture("ca.key")).unwrap();
    let cert = key
        .sign(&ca, details, &load("host-a.crt").public_key)
        .unwrap();
    pem::encode(pem::CERTIFICATE_V2_BANNER, &cert.encode()).into_bytes()
}

fn config(cert: Vec<u8>, key: &str, statics: Vec<(IpAddr, std::net::SocketAddr)>) -> SessionConfig {
    SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: cert,
        host_key_pem: fixture(key),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: statics,
    }
}

#[tokio::test]
async fn dialing_the_second_network_reaches_the_peer() {
    let second: IpAddr = "10.100.1.1".parse().unwrap();
    let a = Session::new(config(two_network_cert(), "host-a.key", vec![]))
        .await
        .unwrap();
    let b = Session::new(config(
        fixture("host-b.crt"),
        "host-b.key",
        vec![(second, a.local_addr().unwrap())],
    ))
    .await
    .unwrap();

    b.connect(second)
        .await
        .expect("B reaches A at 10.100.1.1, an address in A's certificate");
}

#[tokio::test]
async fn an_inbound_peer_is_reachable_at_its_second_network() {
    let b_vpn: IpAddr = "10.100.0.2".parse().unwrap();
    let second: IpAddr = "10.100.1.1".parse().unwrap();
    let b = Session::new(config(fixture("host-b.crt"), "host-b.key", vec![]))
        .await
        .unwrap();
    let a = Session::new(config(
        two_network_cert(),
        "host-a.key",
        vec![(b_vpn, b.local_addr().unwrap())],
    ))
    .await
    .unwrap();
    a.connect(b_vpn).await.unwrap();
    a.send(b_vpn, b"hi").await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), b.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        b.peer_info(second).await.is_some(),
        "B has a tunnel to A but not under 10.100.1.1"
    );
}

#[tokio::test]
async fn an_address_the_peers_new_certificate_lacks_stops_leading_to_it() {
    let b_vpn: IpAddr = "10.100.0.2".parse().unwrap();
    let first: IpAddr = "10.100.0.1".parse().unwrap();
    let second: IpAddr = "10.100.1.1".parse().unwrap();
    let b = Session::new(config(fixture("host-b.crt"), "host-b.key", vec![]))
        .await
        .unwrap();
    let statics = vec![(b_vpn, b.local_addr().unwrap())];
    let a = Session::new(config(two_network_cert(), "host-a.key", statics.clone()))
        .await
        .unwrap();
    a.connect(b_vpn).await.unwrap();
    a.send(b_vpn, b"two").await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), b.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(b.peer_info(second).await.is_some());

    // The same host comes back with only its first network.
    let a = Session::new(config(fixture("host-a.crt"), "host-a.key", statics))
        .await
        .unwrap();
    a.connect(b_vpn).await.unwrap();
    a.send(b_vpn, b"one").await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b.peer_info(first).await.unwrap().networks.len(), 1);
    assert!(
        b.peer_info(second).await.is_none(),
        "B still routes 10.100.1.1 to A"
    );
}

#[tokio::test]
async fn simultaneous_handshakes_via_second_network_remain_usable() {
    use tokio::net::UdpSocket;

    let a_first: IpAddr = "10.100.0.1".parse().unwrap();
    let a_second: IpAddr = "10.100.1.1".parse().unwrap();
    let b_vpn: IpAddr = "10.100.0.2".parse().unwrap();

    let proxy_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let a = Session::new(config(
        two_network_cert(),
        "host-a.key",
        vec![(b_vpn, proxy_a.local_addr().unwrap())],
    ))
    .await
    .unwrap();
    let b = Session::new(config(
        fixture("host-b.crt"),
        "host-b.key",
        vec![(a_second, proxy_b.local_addr().unwrap())],
    ))
    .await
    .unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();

    // A (primary 10.100.0.1) dials B (10.100.0.2) while B dials A at A's
    // second network (10.100.1.1). Because 10.100.0.1 < 10.100.0.2 < 10.100.1.1,
    // comparing against the dialed target instead of the peer's canonical
    // vpn_addr causes both sides to overwrite the other's responder tunnel.
    let mut a_connect = Box::pin(a.connect(b_vpn));
    let mut b_connect = Box::pin(b.connect(a_second));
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

    // Deliver both stage-0 requests first so both sides install responder tunnels.
    proxy_b.send_to(&stage0_a, b_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), proxy_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let stage2_b = buf[..n].to_vec();

    proxy_a.send_to(&stage0_b, a_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), proxy_a.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let stage2_a = buf[..n].to_vec();

    // Deliver both stage-2 replies and relay subsequent data traffic.
    proxy_a.send_to(&stage2_b, a_addr).await.unwrap();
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

    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::try_join!(a_connect, b_connect)
    })
    .await
    .expect("both handshakes should complete")
    .unwrap();

    a.send(b_vpn, b"ping").await.unwrap();
    b.send(a_second, b"pong").await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        assert_eq!(b.recv().await.unwrap(), (a_first, b"ping".to_vec()));
        assert_eq!(a.recv().await.unwrap(), (b_vpn, b"pong".to_vec()));
    })
    .await
    .expect("both directions should work after crossed multi-network handshake");
    relay.abort();
}
