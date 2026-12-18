use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use nebula_protocol::handshake::Cipher;
use nebula_protocol::session::{Session, SessionConfig};
use tokio::net::UdpSocket;
use tokio::time::timeout;

fn fixture(name: &str) -> Vec<u8> {
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    std::fs::read(format!("{base}/{name}")).expect("fixture")
}

/// A minimal UDP NAT forwarder: `inside` talks to B, `outside` talks to A.
/// Dropping and re-spawning with a fresh `outside` socket on the same `inside`
/// address simulates a NAT port rebinding without restarting B.
struct NatProxy {
    inside_addr: SocketAddr,
    outside_addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for NatProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_nat(a_addr: SocketAddr, b_addr: SocketAddr, bind_inside: SocketAddr) -> NatProxy {
    let inside = loop {
        match UdpSocket::bind(bind_inside).await {
            Ok(s) => break s,
            Err(_) => tokio::task::yield_now().await,
        }
    };
    let outside = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let inside_addr = inside.local_addr().unwrap();
    let outside_addr = outside.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut bi = [0u8; 65535];
        let mut bo = [0u8; 65535];
        loop {
            tokio::select! {
                Ok((n, _)) = inside.recv_from(&mut bi) => {
                    let _ = outside.send_to(&bi[..n], a_addr).await;
                }
                Ok((n, _)) = outside.recv_from(&mut bo) => {
                    let _ = inside.send_to(&bo[..n], b_addr).await;
                }
            }
        }
    });
    NatProxy {
        inside_addr,
        outside_addr,
        task,
    }
}

/// When a peer's NAT rebinds to a new external UDP port mid-tunnel, an
/// authenticated encrypted packet from the new port must update the stored
/// remote address so return traffic is not permanently blackholed, while an
/// unauthenticated packet from a spoofed address must not redirect it.
#[tokio::test]
async fn authenticated_packet_roams_remote_endpoint_and_ignores_spoofed_traffic() {
    let a_vpn: IpAddr = "10.100.0.1".parse().unwrap();
    let b_vpn: IpAddr = "10.100.0.2".parse().unwrap();

    let b = Session::new(SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: fixture("host-b.crt"),
        host_key_pem: fixture("host-b.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![],
    })
    .await
    .unwrap();

    let a_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let a_addr = a_sock.local_addr().unwrap();

    let nat1 = spawn_nat(a_addr, b.local_addr().unwrap(), "127.0.0.1:0".parse().unwrap()).await;
    let inside_addr = nat1.inside_addr;

    let a = Session::from_socket(
        SessionConfig {
            ca_cert_pem: fixture("ca.crt"),
            host_cert_pem: fixture("host-a.crt"),
            host_key_pem: fixture("host-a.key"),
            cipher: Cipher::AesGcm,
            bind_addr: a_addr,
            lighthouses: vec![],
            static_hosts: vec![(b_vpn, nat1.outside_addr)],
        },
        a_sock,
    )
    .await
    .unwrap();

    a.connect(b_vpn).await.expect("initial handshake via nat1");
    a.send(b_vpn, b"hello-1").await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), b.recv()).await.unwrap().unwrap(),
        (a_vpn, b"hello-1".to_vec())
    );

    // NAT rebinds to a brand-new external UDP port while B stays up.
    drop(nat1);
    let _nat2 = spawn_nat(a_addr, b.local_addr().unwrap(), inside_addr).await;

    // B sends an authenticated packet from the new NAT port.
    b.send(a_vpn, b"from-new-nat").await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), a.recv()).await.unwrap().unwrap(),
        (b_vpn, b"from-new-nat".to_vec())
    );

    // A spoofed/unauthenticated packet from a third socket must NOT hijack remote.
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    attacker.send_to(&[0x10; 48], a_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // A's reply must reach B through the new NAT port (not the dead old port
    // and not the attacker).
    a.send(b_vpn, b"reply-after-roam").await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), b.recv())
            .await
            .expect("A should roam to B's new authenticated NAT endpoint")
            .unwrap(),
        (a_vpn, b"reply-after-roam".to_vec())
    );
}
