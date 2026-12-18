use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nebula_protocol::cert::der::{Certificate, Details, Network};
use nebula_protocol::cert::pem;
use nebula_protocol::cert::sign::CaKey;
use nebula_protocol::handshake::{self, Cipher};
use nebula_protocol::header::{self, Header, message_type};
use nebula_protocol::session::{Session, SessionConfig};
use nebula_protocol::transport::Transport;
use nebula_protocol::wire::nebula_meta::MessageType;
use nebula_protocol::wire::{NebulaMeta, NebulaMetaDetails, V4AddrPort};
use prost::Message;
use tokio::net::UdpSocket;
use tokio::time::{advance, pause, resume, timeout};

fn fixture(name: &str) -> Vec<u8> {
    let base = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
    std::fs::read(format!("{base}/{name}")).expect("fixture")
}

fn load_cert(name: &str) -> Certificate {
    Certificate::decode(&pem::decode(&fixture(name), pem::CERTIFICATE_V2_BANNER).unwrap()).unwrap()
}

fn signed_cert(name: &str, ip: &str, key_fixture: &str) -> Vec<u8> {
    let ca = load_cert("ca.crt");
    let pub_key = load_cert(key_fixture).public_key;
    let details = Details {
        name: name.into(),
        networks: vec![Network {
            addr: ip.parse().unwrap(),
            prefix_len: 16,
        }],
        unsafe_networks: vec![],
        groups: vec![],
        is_ca: false,
        not_before: ca.details.not_before + 1,
        not_after: ca.details.not_after - 1,
        issuer: vec![],
    };
    let ca_key = CaKey::from_pem(&fixture("ca.key")).unwrap();
    let cert = ca_key.sign(&ca, details, &pub_key).unwrap();
    pem::encode(pem::CERTIFICATE_V2_BANNER, &cert.encode()).into_bytes()
}

async fn run_mock_lighthouse(
    sock: UdpSocket,
    lh_cert_pem: Vec<u8>,
    lh_key_pem: Vec<u8>,
    advertised_b: Arc<Mutex<SocketAddr>>,
) {
    let cert = Certificate::decode(&pem::decode(&lh_cert_pem, pem::CERTIFICATE_V2_BANNER).unwrap())
        .unwrap();
    let key: [u8; 32] = pem::decode(&lh_key_pem, pem::X25519_PRIVATE_KEY_BANNER)
        .unwrap()
        .try_into()
        .unwrap();
    let mut buf = vec![0u8; 65535];
    let mut transport: Option<(Transport, u32, SocketAddr)> = None;
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let Ok(hdr) = Header::parse(&buf[..n]) else {
            continue;
        };
        if hdr.type_ == message_type::HANDSHAKE && hdr.remote_index == 0 {
            let Ok((details, reply, keys)) = handshake::respond(
                Cipher::AesGcm,
                &key,
                cert.encode_for_handshake(),
                77,
                &buf[header::LEN..n],
            ) else {
                continue;
            };
            let mut out = [0u8; header::LEN];
            Header {
                version: header::VERSION,
                type_: message_type::HANDSHAKE,
                subtype: 0,
                remote_index: details.initiator_index,
                message_counter: 2,
            }
            .encode(&mut out);
            let mut packet = out.to_vec();
            packet.extend_from_slice(&reply);
            let _ = sock.send_to(&packet, from).await;
            transport = Some((
                Transport::new(Cipher::AesGcm, keys.send_key, keys.recv_key),
                details.initiator_index,
                from,
            ));
        } else if hdr.type_ == message_type::LIGHTHOUSE
            && let Some((ref mut tr, remote_idx, peer_addr)) = transport
        {
            let mut plain = vec![0u8; n];
            let Ok(len) = tr.decrypt(
                hdr.message_counter,
                &buf[..header::LEN],
                &buf[header::LEN..n],
                &mut plain,
            ) else {
                continue;
            };
            let Ok(meta) = NebulaMeta::decode(&plain[..len]) else {
                continue;
            };
            if meta.r#type == MessageType::HostQuery as i32 {
                let target = meta.details.as_ref().and_then(|d| d.vpn_addr);
                let SocketAddr::V4(v4) = *advertised_b.lock().unwrap() else {
                    continue;
                };
                let reply_meta = NebulaMeta {
                    r#type: MessageType::HostQueryReply as i32,
                    details: Some(NebulaMetaDetails {
                        vpn_addr: target,
                        v4_addr_ports: vec![V4AddrPort {
                            addr: u32::from(*v4.ip()),
                            port: u32::from(v4.port()),
                        }],
                        ..Default::default()
                    }),
                };
                let reply_bytes = reply_meta.encode_to_vec();
                let counter = tr.next_counter();
                let mut out_hdr = [0u8; header::LEN];
                Header {
                    version: header::VERSION,
                    type_: message_type::LIGHTHOUSE,
                    subtype: 0,
                    remote_index: remote_idx,
                    message_counter: counter,
                }
                .encode(&mut out_hdr);
                let mut ct = vec![0u8; reply_bytes.len() + 32];
                let clen = tr
                    .encrypt(counter, &out_hdr, &reply_bytes, &mut ct)
                    .unwrap();
                let mut pkt = out_hdr.to_vec();
                pkt.extend_from_slice(&ct[..clen]);
                let _ = sock.send_to(&pkt, peer_addr).await;
            }
        }
    }
}

/// When a lighthouse-discovered peer restarts on a new UDP endpoint and
/// updates the lighthouse, the dialer idle-tunnel liveness recovery must
/// re-query the lighthouse after its cached address expires instead of
/// retrying the dead endpoint forever.
#[tokio::test(flavor = "current_thread")]
async fn liveness_recovery_rediscovers_peer_after_restart_on_new_port() {
    let a_vpn: IpAddr = "10.100.0.1".parse().unwrap();
    let b_vpn: IpAddr = "10.100.0.2".parse().unwrap();
    let lh_vpn: IpAddr = "10.100.0.20".parse().unwrap();

    let b1 = Session::new(SessionConfig {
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

    let lh_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let lh_addr = lh_sock.local_addr().unwrap();
    let advertised_b = Arc::new(Mutex::new(b1.local_addr().unwrap()));
    let lh_task = tokio::spawn(run_mock_lighthouse(
        lh_sock,
        signed_cert("lh", "10.100.0.20", "host-b.crt"),
        fixture("host-b.key"),
        Arc::clone(&advertised_b),
    ));

    let a = Session::new(SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: fixture("host-a.crt"),
        host_key_pem: fixture("host-a.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![lh_vpn],
        static_hosts: vec![(lh_vpn, lh_addr)],
    })
    .await
    .unwrap();

    a.connect(b_vpn).await.expect("initial lighthouse connect");
    a.send(b_vpn, b"before-restart").await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(1), b1.recv())
            .await
            .unwrap()
            .unwrap(),
        (a_vpn, b"before-restart".to_vec())
    );

    // B restarts on a new UDP port and updates the lighthouse.
    drop(b1);
    let b2 = Session::new(SessionConfig {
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
    *advertised_b.lock().unwrap() = b2.local_addr().unwrap();

    // Advance virtual time in 1s steps (below the 5s handshake timeout) so
    // idle-tunnel liveness probes, retry timeout, lighthouse re-query, and
    // re-handshake can complete cleanly.
    for _ in 0..45 {
        if b2.peer_info(a_vpn).await.is_some() {
            tokio::time::sleep(Duration::from_millis(30)).await;
            break;
        }
        pause();
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        resume();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    a.send(b_vpn, b"after-restart").await.unwrap();
    let received = timeout(Duration::from_millis(500), b2.recv()).await;
    lh_task.abort();
    assert_eq!(
        received
            .expect("liveness recovery should rediscover B at its new UDP port")
            .unwrap(),
        (a_vpn, b"after-restart".to_vec())
    );
}
