//! End-to-end forwarding proof with no root/Docker: two in-process nodes,
//! each a `Listener` wrapping a loopback `Session` and a `UnixDatagram`
//! socketpair standing in for a tun. Injecting an IP packet into node A's
//! "tun" must surface it on node B's "tun" — exercising parse → firewall →
//! Session.send on A and Session.recv → firewall → tun-write on B.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

use nebula_firewall::{
    FirewallOptions, LocalCidrSpec, PortSpec, Protocol, RuleSet, RuleSetBuilder,
};
use nebula_protocol::handshake::Cipher;
use nebula_protocol::session::{Session, SessionConfig};

use ipnet::IpNet;
use nebula_listener::{
    Listener, ListenerConfig, MAX_PENDING_DESTINATIONS, MAX_PENDING_PACKETS_PER_DESTINATION,
};

fn fixture(name: &str) -> Vec<u8> {
    // Reuse nebula-protocol's committed test certs.
    let base = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../nebula-protocol/tests/fixtures"
    );
    std::fs::read(format!("{base}/{name}")).unwrap()
}

fn allow_any(assigned: Vec<IpNet>) -> RuleSet {
    let mut b = RuleSetBuilder::new(assigned, false, true);
    for incoming in [true, false] {
        b.add_rule(
            incoming,
            Protocol::Any,
            PortSpec::Any,
            vec![],
            None,
            None,
            LocalCidrSpec::Any,
            None,
            None,
        )
        .unwrap();
    }
    b.build()
}

fn fw_options() -> FirewallOptions {
    FirewallOptions {
        tcp_timeout: Duration::from_secs(120),
        udp_timeout: Duration::from_secs(60),
        default_timeout: Duration::from_secs(60),
        in_send_reject: false,
        out_send_reject: false,
        default_local_cidr_any: true,
    }
}

/// One half of a socketpair as an `OwnedFd` for the Listener; the returned
/// `UnixDatagram` is the test's handle to the other end.
fn fake_tun() -> (OwnedFd, UnixDatagram) {
    let (listener_end, test_end) = UnixDatagram::pair().unwrap();
    (OwnedFd::from(listener_end), test_end)
}

/// Minimal IPv4 UDP packet (src→dst, ports 1111→2222, 4-byte payload).
fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut udp = 1111u16.to_be_bytes().to_vec();
    udp.extend_from_slice(&2222u16.to_be_bytes());
    udp.extend_from_slice(&12u16.to_be_bytes()); // udp length
    udp.extend_from_slice(&[0, 0]); // checksum (unchecked)
    udp.extend_from_slice(b"ping"); // payload

    let total = 20 + udp.len();
    let mut ip = vec![0x45, 0x00];
    ip.extend_from_slice(&(total as u16).to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0x40, 0x00, 64, 17, 0, 0]);
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    ip.extend_from_slice(&udp);
    ip
}

#[tokio::test]
async fn packet_injected_into_node_a_tun_arrives_on_node_b_tun() {
    let ca = fixture("ca.crt");
    let a_vpn = IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1));
    let a_assigned: Vec<IpNet> = vec!["10.100.0.1/16".parse().unwrap()];
    let b_assigned: Vec<IpNet> = vec!["10.100.0.2/16".parse().unwrap()];

    // Node A session.
    let a_session = Session::new(SessionConfig {
        ca_cert_pem: ca.clone(),
        host_cert_pem: fixture("host-a.crt"),
        host_key_pem: fixture("host-a.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![],
    })
    .await
    .unwrap();
    let a_local: SocketAddr = a_session.local_addr().unwrap();

    // Node B session knows A's address statically.
    let b_session = Session::new(SessionConfig {
        ca_cert_pem: ca,
        host_cert_pem: fixture("host-b.crt"),
        host_key_pem: fixture("host-b.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![(a_vpn, a_local)],
    })
    .await
    .unwrap();
    let b_local: SocketAddr = b_session.local_addr().unwrap();

    // Teach A where B is so its outbound-first path can connect.
    // (A learns B's socket addr via a manual static host — connect() resolves it.)
    // We do this by rebuilding A's static host knowledge through connect from B first:
    // B initiates so both directions establish; simplest is to connect B→A, then A→B.
    b_session.connect(a_vpn).await.expect("B→A handshake");

    // For A→B we need A to know B's addr; establish it by having A connect once B is known.
    // Register B as a static host for A via a fresh connect using known b_local:
    // (Sessions expose connect(vpn) which resolves via static_hosts/lighthouse; since A
    // had none, we instead drive the outbound packet after A learns B through B's handshake.)
    let _ = b_local; // A already learned B during B→A handshake (peer stored by vpn addr).

    // Build the two listeners with socketpair "tuns".
    let (a_tun_fd, a_tun_test) = fake_tun();
    let (b_tun_fd, b_tun_test) = fake_tun();

    let a_listener = Listener::new(
        ListenerConfig {
            firewall_rules: allow_any(a_assigned.clone()),
            firewall_options: fw_options(),
            assigned_networks: a_assigned,
            unsafe_networks: vec![],
            ca_name: "nebula-protocol interop CA".into(),
            ca_sha: String::new(),
        },
        a_session,
        a_tun_fd,
    )
    .unwrap();

    let b_listener = Listener::new(
        ListenerConfig {
            firewall_rules: allow_any(b_assigned.clone()),
            firewall_options: fw_options(),
            assigned_networks: b_assigned,
            unsafe_networks: vec![],
            ca_name: "nebula-protocol interop CA".into(),
            ca_sha: String::new(),
        },
        b_session,
        b_tun_fd,
    )
    .unwrap();

    tokio::spawn(async move { a_listener.run().await });
    tokio::spawn(async move { b_listener.run().await });

    // Inject an IP packet on A's tun destined for B. A forwards it over the
    // (already-established) tunnel; B's mesh→tun path writes it to B's tun.
    a_tun_test
        .send(&udp_packet(
            Ipv4Addr::new(10, 100, 0, 1),
            Ipv4Addr::new(10, 100, 0, 2),
        ))
        .unwrap();

    b_tun_test
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0u8; 2048];
    let n = tokio::task::spawn_blocking(move || b_tun_test.recv(&mut buf).map(|n| (n, buf)))
        .await
        .unwrap()
        .expect("packet should arrive on node B's tun within 5s");
    let (len, buf) = n;
    // It is the same IP packet (src=A, dst=B, UDP).
    assert!(len >= 28);
    assert_eq!(buf[9], 17, "protocol should still be UDP");
    assert_eq!(&buf[12..16], &[10, 100, 0, 1]);
    assert_eq!(&buf[16..20], &[10, 100, 0, 2]);
}

/// A real tun interface emits autonomous kernel traffic (IPv6 router
/// solicitation, mDNS, ...) that has no mesh peer. `tun_to_mesh` must not
/// pay `connect`'s multi-second handshake timeout for it — doing so would
/// stall the loop's single sequential queue and head-of-line-block real
/// traffic sitting right behind it.
#[tokio::test]
async fn unreachable_and_multicast_packets_do_not_block_established_peers() {
    let unreachable = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let unreachable_addr = unreachable.local_addr().unwrap();
    let unreachable_vpn = |index| Ipv4Addr::new(10, 100, 0, 3 + index as u8);
    let ca = fixture("ca.crt");
    let a_vpn = IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1));
    let a_assigned: Vec<IpNet> = vec!["10.100.0.1/16".parse().unwrap()];
    let b_assigned: Vec<IpNet> = vec!["10.100.0.2/16".parse().unwrap()];

    let a_session = Session::new(SessionConfig {
        ca_cert_pem: ca.clone(),
        host_cert_pem: fixture("host-a.crt"),
        host_key_pem: fixture("host-a.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: (0..=MAX_PENDING_DESTINATIONS)
            .map(|index| (unreachable_vpn(index).into(), unreachable_addr))
            .collect(),
    })
    .await
    .unwrap();
    let a_local: SocketAddr = a_session.local_addr().unwrap();

    let b_session = Session::new(SessionConfig {
        ca_cert_pem: ca,
        host_cert_pem: fixture("host-b.crt"),
        host_key_pem: fixture("host-b.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![(a_vpn, a_local)],
    })
    .await
    .unwrap();
    b_session.connect(a_vpn).await.expect("B→A handshake");

    let (a_tun_fd, a_tun_test) = fake_tun();
    let (b_tun_fd, b_tun_test) = fake_tun();

    let a_listener = Listener::new(
        ListenerConfig {
            firewall_rules: allow_any(a_assigned.clone()),
            firewall_options: fw_options(),
            assigned_networks: a_assigned,
            unsafe_networks: vec![],
            ca_name: "nebula-protocol interop CA".into(),
            ca_sha: String::new(),
        },
        a_session,
        a_tun_fd,
    )
    .unwrap();

    let b_listener = Listener::new(
        ListenerConfig {
            firewall_rules: allow_any(b_assigned.clone()),
            firewall_options: fw_options(),
            assigned_networks: b_assigned,
            unsafe_networks: vec![],
            ca_name: "nebula-protocol interop CA".into(),
            ca_sha: String::new(),
        },
        b_session,
        b_tun_fd,
    )
    .unwrap();

    let stats = a_listener.stats();
    tokio::spawn(async move { a_listener.run().await });
    tokio::spawn(async move { b_listener.run().await });

    // Multicast and a silent unicast peer precede the established destination.
    a_tun_test
        .send(&udp_packet(
            Ipv4Addr::new(10, 100, 0, 1),
            Ipv4Addr::new(224, 0, 0, 251),
        ))
        .unwrap();
    let a_ip = Ipv4Addr::new(10, 100, 0, 1);
    for _ in 0..=MAX_PENDING_PACKETS_PER_DESTINATION {
        a_tun_test
            .send(&udp_packet(a_ip, unreachable_vpn(0)))
            .unwrap();
    }
    for index in 1..=MAX_PENDING_DESTINATIONS {
        a_tun_test
            .send(&udp_packet(a_ip, unreachable_vpn(index)))
            .unwrap();
    }
    a_tun_test
        .send(&udp_packet(
            Ipv4Addr::new(10, 100, 0, 1),
            Ipv4Addr::new(10, 100, 0, 2),
        ))
        .unwrap();

    // Well under connect()'s 5s handshake timeout: this only passes if the
    // multicast packet didn't block the loop.
    b_tun_test
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buf = [0u8; 2048];
    let n = tokio::task::spawn_blocking(move || b_tun_test.recv(&mut buf).map(|n| (n, buf)))
        .await
        .unwrap()
        .expect("real packet must arrive promptly, not after connect()'s 5s timeout");
    let (len, buf) = n;
    assert!(len >= 28);
    assert_eq!(&buf[16..20], &[10, 100, 0, 2]);
    assert_eq!(stats.outbound_queue_drops(), 2);
    assert_eq!(stats.outbound_connect_drops(), 0);
}

#[tokio::test]
async fn aborting_run_releases_the_tun_fd() {
    let ca = fixture("ca.crt");
    let assigned: Vec<IpNet> = vec!["10.100.0.1/16".parse().unwrap()];

    let session = Session::new(SessionConfig {
        ca_cert_pem: ca,
        host_cert_pem: fixture("host-a.crt"),
        host_key_pem: fixture("host-a.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![],
    })
    .await
    .unwrap();

    let (tun_fd, tun_test) = fake_tun();
    let listener = Listener::new(
        ListenerConfig {
            firewall_rules: allow_any(assigned.clone()),
            firewall_options: fw_options(),
            assigned_networks: assigned,
            unsafe_networks: vec![],
            ca_name: "nebula-protocol interop CA".into(),
            ca_sha: String::new(),
        },
        session,
        tun_fd,
    )
    .unwrap();

    let handle = tokio::spawn(listener.run());
    // Let the forwarding loops start.
    tokio::time::sleep(Duration::from_millis(100)).await;
    handle.abort();

    // Once the loops are aborted the listener half of the socketpair drops;
    // sends from the test half must start failing (ECONNREFUSED/EPIPE).
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if tun_test.send(b"x").is_err() {
            break; // released
        }
        assert!(
            std::time::Instant::now() < deadline,
            "listener kept the tun fd alive after run() was aborted"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn device_write_failure_terminates_the_listener() {
    let a_ip = Ipv4Addr::new(10, 100, 0, 1);
    let b_ip = Ipv4Addr::new(10, 100, 0, 2);
    let cfg = |host: &str, static_hosts| SessionConfig {
        ca_cert_pem: fixture("ca.crt"),
        host_cert_pem: fixture(&format!("{host}.crt")),
        host_key_pem: fixture(&format!("{host}.key")),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts,
    };
    let a = Session::new(cfg("host-a", vec![])).await.unwrap();
    let b = Session::new(cfg("host-b", vec![(a_ip.into(), a.local_addr().unwrap())]))
        .await
        .unwrap();
    b.connect(a_ip.into()).await.unwrap();

    let (fd, device_peer) = fake_tun();
    let assigned = vec!["10.100.0.1/16".parse().unwrap()];
    let listener = Listener::new(
        ListenerConfig {
            firewall_rules: allow_any(assigned.clone()),
            firewall_options: fw_options(),
            assigned_networks: assigned,
            unsafe_networks: vec![],
            ca_name: String::new(),
            ca_sha: String::new(),
        },
        a,
        fd,
    )
    .unwrap();
    drop(device_peer);
    b.send(a_ip.into(), &udp_packet(b_ip, a_ip)).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), listener.run())
        .await
        .expect("terminal device error should stop forwarding")
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
}

/// When node A queues outbound packets behind an unreachable `connect(B)`
/// (for instance, B is behind NAT) and B connects inbound to A in the
/// meantime, A must flush its queued packets and forward replies over the
/// live inbound tunnel instead of stalling until timeout and dropping them.
#[tokio::test]
async fn inbound_tunnel_flushes_pending_outbound_packets_without_dropping() {
    let ca = fixture("ca.crt");
    let a_ip = Ipv4Addr::new(10, 100, 0, 1);
    let b_ip = Ipv4Addr::new(10, 100, 0, 2);
    let a_vpn = IpAddr::V4(a_ip);
    let b_vpn = IpAddr::V4(b_ip);
    let a_assigned: Vec<IpNet> = vec!["10.100.0.1/16".parse().unwrap()];
    let b_assigned: Vec<IpNet> = vec!["10.100.0.2/16".parse().unwrap()];

    // Silent UDP socket stands in for B's unreachable NAT endpoint.
    let silent_b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();

    let a_session = Session::new(SessionConfig {
        ca_cert_pem: ca.clone(),
        host_cert_pem: fixture("host-a.crt"),
        host_key_pem: fixture("host-a.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![(b_vpn, silent_b.local_addr().unwrap())],
    })
    .await
    .unwrap();
    let a_local = a_session.local_addr().unwrap();

    let b_session = Session::new(SessionConfig {
        ca_cert_pem: ca,
        host_cert_pem: fixture("host-b.crt"),
        host_key_pem: fixture("host-b.key"),
        cipher: Cipher::AesGcm,
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        lighthouses: vec![],
        static_hosts: vec![(a_vpn, a_local)],
    })
    .await
    .unwrap();

    let (a_tun_fd, a_tun_test) = fake_tun();
    let (b_tun_fd, b_tun_test) = fake_tun();

    let a_listener = Listener::new(
        ListenerConfig {
            firewall_rules: allow_any(a_assigned.clone()),
            firewall_options: fw_options(),
            assigned_networks: a_assigned,
            unsafe_networks: vec![],
            ca_name: "nebula-protocol interop CA".into(),
            ca_sha: String::new(),
        },
        a_session,
        a_tun_fd,
    )
    .unwrap();
    let stats_a = a_listener.stats();

    let b_listener = Listener::new(
        ListenerConfig {
            firewall_rules: allow_any(b_assigned.clone()),
            firewall_options: fw_options(),
            assigned_networks: b_assigned,
            unsafe_networks: vec![],
            ca_name: "nebula-protocol interop CA".into(),
            ca_sha: String::new(),
        },
        b_session,
        b_tun_fd,
    )
    .unwrap();

    let task_a = tokio::spawn(async move { a_listener.run().await });
    let task_b = tokio::spawn(async move { b_listener.run().await });

    let make_pkt = |src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]| {
        let mut udp = 1111u16.to_be_bytes().to_vec();
        udp.extend_from_slice(&2222u16.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        let total = 20 + udp.len();
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&(total as u16).to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0x40, 0x00, 64, 17, 0, 0]);
        ip.extend_from_slice(&src.octets());
        ip.extend_from_slice(&dst.octets());
        ip.extend_from_slice(&udp);
        ip
    };

    // 1. A tries to send to B first; connect(B) cannot reach silent_b.
    a_tun_test.send(&make_pkt(a_ip, b_ip, b"first")).unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 2. B connects inbound to A and sends a packet through the mesh.
    b_tun_test.send(&make_pkt(b_ip, a_ip, b"from-b")).unwrap();
    a_tun_test
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let a_tun_recv = a_tun_test.try_clone().unwrap();
    let inbound = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 2048];
        let n = a_tun_recv.recv(&mut buf)?;
        Ok::<_, std::io::Error>(buf[..n].to_vec())
    })
    .await
    .unwrap()
    .expect("A should receive B's inbound packet");
    assert!(inbound.ends_with(b"from-b"));

    // 3. A sends a reply over the now-live tunnel. Both the queued "first"
    //    packet and the "reply" packet must arrive on B promptly (well before
    //    connect()'s 5s handshake timeout) in FIFO order.
    a_tun_test.send(&make_pkt(a_ip, b_ip, b"reply")).unwrap();
    b_tun_test
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let got = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..2 {
            let n = b_tun_test.recv(&mut buf)?;
            out.push(buf[28..n].to_vec());
        }
        Ok::<_, std::io::Error>(out)
    })
    .await
    .unwrap()
    .expect("queued and reply packets should arrive over the live inbound tunnel");
    task_a.abort();
    task_b.abort();
    assert_eq!(got, vec![b"first".to_vec(), b"reply".to_vec()]);
    assert_eq!(stats_a.outbound_connect_drops(), 0);
}
