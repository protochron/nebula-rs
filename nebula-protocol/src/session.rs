//! Ties `cert`, `handshake`, `transport`, and `lighthouse` together
//! behind an async `Session` API. A test harness, a tun device, or
//! (eventually) a smoltcp stack can all drive `send`/`recv` without
//! knowing protocol internals.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use prost::Message;
use snow::HandshakeState;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::{Instant, timeout_at};

use crate::cert::der::{Certificate, Curve, Network};
use crate::cert::verify::CaPool;
use crate::error::Error;
use crate::handshake::{self, Cipher};
use crate::header::{self, Header};
use crate::lighthouse;
use crate::local_addrs;
use crate::transport::Transport;
use crate::wire::NebulaMeta;
use crate::wire::nebula_meta::MessageType as LighthouseMessageType;

pub struct SessionConfig {
    /// One or more CA certificates (Nebula's `pki.ca`). A peer is trusted
    /// when any of them issued its certificate.
    pub ca_cert_pem: Vec<u8>,
    pub host_cert_pem: Vec<u8>,
    pub host_key_pem: Vec<u8>,
    pub cipher: Cipher,
    pub bind_addr: SocketAddr,
    /// VPN addresses of this session's lighthouses (real nebula's
    /// `lighthouse.hosts`) — their reachable UDP addresses must come from
    /// `static_hosts` below, exactly like any other peer, since lighthouse
    /// traffic is only ever sent over an authenticated, handshaked tunnel
    /// (see `register_with_lighthouses`).
    pub lighthouses: Vec<IpAddr>,
    pub static_hosts: Vec<(IpAddr, SocketAddr)>,
}

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const LOOKUP_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_RETRY_INTERVAL: Duration = Duration::from_millis(250);
const LIGHTHOUSE_UPDATE_INTERVAL: Duration = Duration::from_secs(10);
/// Maximum number of decrypted data packets waiting for a Session reader.
pub const INBOX_CAPACITY: usize = 128;
const PROBE_INTERVAL: Duration = Duration::from_secs(3);
const TEST_REQUEST: u8 = 0;
const TEST_REPLY: u8 = 1;

struct Pending {
    hs: HandshakeState,
    target: IpAddr,
    previous: Option<u32>,
    deadline: Instant,
    ready: Option<watch::Sender<bool>>,
    packet: Vec<u8>,
    candidates: Arc<[SocketAddr]>,
    next_candidate: usize,
    retry_at: Instant,
}

impl Pending {
    fn send_next(&mut self, socket: &UdpSocket) -> std::io::Result<usize> {
        let remote = self.candidates[self.next_candidate];
        self.next_candidate = (self.next_candidate + 1) % self.candidates.len();
        socket.try_send_to(&self.packet, remote)
    }
}

struct HandshakeReply {
    request: Vec<u8>,
    packet: Vec<u8>,
}

struct Lookup {
    result: watch::Sender<Option<Arc<[SocketAddr]>>>,
    deadline: Instant,
    next_query: Instant,
}

impl Lookup {
    fn active(&self, now: Instant) -> bool {
        self.deadline > now && self.result.receiver_count() > 0
    }
}

// Only the dialer probes idle tunnels. Keep the current tunnel usable
// while negotiating its replacement, even if all probes were lost.
struct Liveness {
    last_rx: Instant,
    retry_at: Instant,
    backoff: Duration,
}

impl Liveness {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            last_rx: now,
            retry_at: now + 4 * PROBE_INTERVAL,
            backoff: 2 * PROBE_INTERVAL,
        }
    }
}

enum PeerState {
    Handshaking(Box<Pending>),
    Established(Box<Established>),
}

struct Established {
    transport: Transport,
    liveness: Option<Liveness>,
    remote: SocketAddr,
    vpn_addr: IpAddr,
    /// The peer's verified certificate, kept so the listener can build
    /// a firewall `PeerIdentity` for it (name/groups/networks).
    cert: Certificate,
    handshake_reply: Option<HandshakeReply>,
    /// For a tunnel the peer initiated, the time its stage 0 carried (Go's
    /// `lastHandshakeTime`). A stage 0 that is not newer cannot replace the
    /// tunnel. `None` for a tunnel we initiated, which any stage 0 replaces.
    handshake_time: Option<u64>,
    /// The *peer's* local index, stamped on the `remote_index` header
    /// field of every data packet we send them (nebula's
    /// `hostinfo.remoteIndexId`). Distinct from the key this session is
    /// stored under in `peers_by_index`, which is *our* local index.
    remote_index: u32,
}

struct Inner {
    socket: Arc<UdpSocket>,
    ca_pool: CaPool,
    host_cert: Certificate,
    host_private_key: [u8; 32],
    cipher: Cipher,
    vpn_addr: IpAddr,
    lighthouses: Vec<IpAddr>,
    static_addrs: HashMap<IpAddr, Arc<[SocketAddr]>>,
    discovered_addrs: HashMap<IpAddr, Arc<[SocketAddr]>>,
    next_probe: Instant,
    next_lighthouse_update: Instant,
    local_addr: SocketAddr,
    peers_by_index: HashMap<u32, PeerState>,
    index_by_vpn_addr: HashMap<IpAddr, u32>,
    lighthouse_waiters: HashMap<IpAddr, Lookup>,
    inbox_tx: mpsc::Sender<(IpAddr, Vec<u8>)>,
    inbox_dropped: Arc<AtomicU64>,
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is before 1970")
        .as_secs() as i64
}

fn rand_index() -> u32 {
    // Not key material, but it is the only thing an off-path sender has to
    // guess to aim forged packets at a tunnel, so draw it from the OS RNG
    // like nebula's `generateIndex` (`rand.Read`) rather than the clock.
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("OS RNG is unavailable");
    u32::from_ne_bytes(b)
}

fn allocate_index(inner: &mut Inner) -> u32 {
    loop {
        let candidate = rand_index();
        if candidate != 0 && !inner.peers_by_index.contains_key(&candidate) {
            return candidate;
        }
    }
}

/// Makes `index` the tunnel for every address in the peer's certificate,
/// as Go indexes a host under each of its `vpnAddrs`.
fn set_current(inner: &mut Inner, index: u32) {
    let Some(PeerState::Established(peer)) = inner.peers_by_index.get(&index) else {
        return;
    };
    let vpn_addrs: Vec<IpAddr> = peer.cert.details.networks.iter().map(|n| n.addr).collect();
    let mut monitored = false;
    for vpn_addr in vpn_addrs {
        if let Some(old) = inner.index_by_vpn_addr.insert(vpn_addr, index)
            && old != index
            && let Some(PeerState::Established(previous)) = inner.peers_by_index.remove(&old)
        {
            monitored |= previous.liveness.is_some();
        }
    }
    // A peer we dialed may later initiate a new tunnel itself. Continue
    // monitoring it across that change of direction.
    if monitored
        && let Some(PeerState::Established(current)) = inner.peers_by_index.get_mut(&index)
        && current.liveness.is_none()
    {
        current.liveness = Some(Liveness::new());
    }
    // A retired tunnel may have held addresses the new certificate does
    // not; they no longer lead anywhere.
    inner
        .index_by_vpn_addr
        .retain(|_, i| inner.peers_by_index.contains_key(i));
}

fn handle_handshake(inner: &mut Inner, hdr: &Header, body: &[u8], from: SocketAddr) {
    // IX is the only handshake we speak. Anything else is a stray packet or
    // a protocol violation; drop it without touching a pending handshake so
    // the genuine reply can still land (handshake/machine.go's
    // ErrSubtypeMismatch, v1.11.0, #1656).
    if hdr.subtype != header::handshake_subtype::IX_PSK0 {
        return;
    }
    if hdr.remote_index == 0 {
        // Fresh stage-0 from an initiator (matches nebula's convention:
        // stage-0 is always sent with remote_index unset). Allocate our own
        // local index up front so it can be embedded as `responder_index` in
        // the stage-2 reply — the initiator stamps it on every data packet it
        // sends us, and we key this session by it below.
        let index = allocate_index(inner);
        let cert_bytes = inner.host_cert.encode_for_handshake();
        let Ok((their_details, reply, keys)) = handshake::respond(
            inner.cipher,
            &inner.host_private_key,
            cert_bytes,
            index,
            body,
        ) else {
            return;
        };
        let Ok(their_cert) =
            Certificate::recombine(&their_details.cert, &keys.remote_static, Curve::Curve25519)
        else {
            return;
        };
        if inner.ca_pool.verify(&their_cert, now_unix()).is_err() {
            return;
        }
        let Some(vpn_addr) = their_cert.details.networks.first().map(|n| n.addr) else {
            return;
        };

        if let Some(PeerState::Established(current)) = inner
            .index_by_vpn_addr
            .get(&vpn_addr)
            .and_then(|index| inner.peers_by_index.get_mut(index))
        {
            // A retry of the same Noise request must get the original reply.
            // Re-running Noise would replace the responder's transport keys.
            if let Some(previous) = &current.handshake_reply
                && previous.request == body
            {
                let _ = inner.socket.try_send_to(&previous.packet, from);
                return;
            }
            // Stage 0 is not authenticated, so anyone can replay an earlier
            // one or alter the current one. Only a newer handshake replaces
            // a tunnel the peer initiated (CheckAndComplete's
            // ErrExistingHostInfo). In case the peer really did lose the
            // tunnel and its clock went back, check the tunnel instead, as Go
            // does with a test packet: if the peer does not answer, liveness
            // dials it again.
            if current
                .handshake_time
                .is_some_and(|time| time >= their_details.time)
            {
                if current.liveness.is_none() {
                    current.liveness = Some(Liveness::new());
                }
                send_test(inner, vpn_addr, TEST_REQUEST, &[]);
                return;
            }
        }

        let mut header_bytes = [0u8; header::LEN];
        Header {
            version: header::VERSION,
            type_: header::message_type::HANDSHAKE,
            subtype: header::handshake_subtype::IX_PSK0,
            remote_index: their_details.initiator_index,
            message_counter: 2,
        }
        .encode(&mut header_bytes);
        let mut packet = header_bytes.to_vec();
        packet.extend_from_slice(&reply);
        // A socket write failure leaves the original reply available for
        // retransmission. No socket readiness wait is needed under Inner.
        let _ = inner.socket.try_send_to(&packet, from);

        inner.peers_by_index.insert(
            index,
            PeerState::Established(Box::new(Established {
                transport: Transport::new(inner.cipher, keys.send_key, keys.recv_key),
                liveness: None,
                remote: from,
                vpn_addr,
                cert: their_cert,
                handshake_reply: Some(HandshakeReply {
                    request: body.to_vec(),
                    packet,
                }),
                handshake_time: Some(their_details.time),
                // The initiator's index — where our outbound data packets go.
                remote_index: their_details.initiator_index,
            })),
        );
        set_current(inner, index);
    } else {
        // We are the initiator; hdr.remote_index is our own local index
        // for this in-progress handshake.
        let Some(PeerState::Handshaking(pending)) = inner.peers_by_index.get_mut(&hdr.remote_index)
        else {
            return;
        };
        if pending.deadline <= Instant::now() {
            let (peer, candidates) = (pending.target, Arc::clone(&pending.candidates));
            inner.peers_by_index.remove(&hdr.remote_index);
            forget_discovered(inner, peer, &candidates);
            return;
        }
        if pending
            .ready
            .as_ref()
            .is_some_and(|ready| ready.receiver_count() == 0)
        {
            inner.peers_by_index.remove(&hdr.remote_index);
            return;
        }
        let result = handshake::finish_initiator(&mut pending.hs, body);
        // A failed noise read leaves `hs` rolled back: the packet was junk or
        // forged, so keep waiting for the real reply. Past that point noise
        // has advanced and the handshake is spent either way.
        if matches!(result, Err(Error::Noise(_))) {
            return;
        }
        let previous = pending.previous;
        let target = pending.target;
        let candidates = Arc::clone(&pending.candidates);
        let ready = pending.ready.take();
        inner.peers_by_index.remove(&hdr.remote_index);
        let Ok((their_details, keys)) = result else {
            forget_discovered(inner, target, &candidates);
            return;
        };
        let Ok(their_cert) =
            Certificate::recombine(&their_details.cert, &keys.remote_static, Curve::Curve25519)
        else {
            forget_discovered(inner, target, &candidates);
            return;
        };
        if inner.ca_pool.verify(&their_cert, now_unix()).is_err() {
            forget_discovered(inner, target, &candidates);
            return;
        }
        // The right host answered if any of its networks is the address we
        // dialed (Go's correctHostResponded). Its first network, in
        // canonical order, is the address the tunnel is known by.
        let Some(vpn_addr) = their_cert.details.networks.first().map(|n| n.addr) else {
            forget_discovered(inner, target, &candidates);
            return;
        };
        if !their_cert.details.networks.iter().any(|n| n.addr == target) {
            forget_discovered(inner, target, &candidates);
            return;
        }
        // Crossed handshakes can otherwise leave each side using the
        // tunnel the other just retired. Prefer the lower IP's initiation
        // only when a new incoming tunnel appeared during this attempt.
        let current = inner.index_by_vpn_addr.get(&target).copied();
        if current != previous
            && inner.vpn_addr > vpn_addr
            && let Some(PeerState::Established(current)) =
                current.and_then(|index| inner.peers_by_index.get_mut(&index))
        {
            current.liveness = Some(Liveness::new());
            if let Some(tx) = ready {
                let _ = tx.send(true);
            }
            return;
        }
        inner.peers_by_index.insert(
            hdr.remote_index,
            PeerState::Established(Box::new(Established {
                transport: Transport::new(inner.cipher, keys.send_key, keys.recv_key),
                liveness: Some(Liveness::new()),
                remote: from,
                vpn_addr,
                cert: their_cert,
                handshake_reply: None,
                handshake_time: None,
                // The responder's index, learned from the stage-2 reply — where
                // our outbound data packets go.
                remote_index: their_details.responder_index,
            })),
        );
        set_current(inner, hdr.remote_index);
        if let Some(tx) = ready {
            let _ = tx.send(true);
        }
    }
}

// Only authenticated traffic counts as proof of liveness. In particular,
// an unauthenticated RecvError must never tear down a working tunnel.
fn handle_encrypted(inner: &mut Inner, hdr: &Header, aad: &[u8], body: &[u8], from: SocketAddr) {
    let Some(PeerState::Established(peer)) = inner.peers_by_index.get_mut(&hdr.remote_index) else {
        return;
    };
    let mut out = vec![0u8; body.len()];
    let Ok(len) = peer
        .transport
        .decrypt(hdr.message_counter, aad, body, &mut out)
    else {
        return;
    };
    peer.remote = from;
    if let Some(watch) = &mut peer.liveness {
        *watch = Liveness::new();
    }
    out.truncate(len);
    let vpn_addr = peer.vpn_addr;
    let from_lighthouse = peer
        .cert
        .details
        .networks
        .iter()
        .any(|n| inner.lighthouses.contains(&n.addr));
    match hdr.type_ {
        header::message_type::MESSAGE => {
            if let Err(mpsc::error::TrySendError::Full(_)) =
                inner.inbox_tx.try_send((vpn_addr, out))
            {
                inner.inbox_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        header::message_type::LIGHTHOUSE if from_lighthouse => {
            handle_lighthouse(inner, &out);
        }
        header::message_type::TEST if hdr.subtype == TEST_REQUEST => {
            send_test(inner, vpn_addr, TEST_REPLY, &out);
        }
        _ => {}
    }
}

fn handle_lighthouse(inner: &mut Inner, body: &[u8]) {
    let Ok(meta) = NebulaMeta::decode(body) else {
        return;
    };
    if meta.r#type == LighthouseMessageType::HostQueryReply as i32
        || meta.r#type == LighthouseMessageType::HostUpdateNotification as i32
    {
        let addrs = lighthouse::candidate_addrs(&meta);
        if addrs.is_empty() {
            return;
        }
        if let Some(vpn_addr) = meta
            .details
            .as_ref()
            .and_then(|d| d.vpn_addr.as_ref())
            .map(lighthouse::addr_to_ip)
        {
            let cached = inner.discovered_addrs.entry(vpn_addr).or_default();
            if cached.as_ref() != addrs.as_slice() {
                *cached = Arc::from(addrs);
            }
            if let Some(lookup) = inner.lighthouse_waiters.remove(&vpn_addr)
                && lookup.active(Instant::now())
            {
                let _ = lookup.result.send(Some(Arc::clone(cached)));
            }
        }
    }
}

fn begin_handshake(
    inner: &mut Inner,
    target: IpAddr,
    candidates: Arc<[SocketAddr]>,
    ready: Option<watch::Sender<bool>>,
) -> Result<Instant, Error> {
    let index = allocate_index(inner);
    let cert_bytes = inner.host_cert.encode_for_handshake();
    let (hs, msg) = handshake::stage0(inner.cipher, &inner.host_private_key, cert_bytes, index)?;
    let mut header_bytes = [0u8; header::LEN];
    Header {
        version: header::VERSION,
        type_: header::message_type::HANDSHAKE,
        subtype: header::handshake_subtype::IX_PSK0,
        remote_index: 0,
        message_counter: 1,
    }
    .encode(&mut header_bytes);
    let mut packet = header_bytes.to_vec();
    packet.extend_from_slice(&msg);
    let now = Instant::now();
    let deadline = now + HANDSHAKE_TIMEOUT;
    let mut pending = Pending {
        hs,
        target,
        previous: inner.index_by_vpn_addr.get(&target).copied(),
        ready,
        deadline,
        packet,
        candidates,
        next_candidate: 0,
        retry_at: now + HANDSHAKE_RETRY_INTERVAL,
    };
    // Skip an incompatible address family or another synchronous I/O
    // failure without delaying the next candidate.
    for attempt in 1..=pending.candidates.len() {
        match pending.send_next(&inner.socket) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                pending.next_candidate = 0;
                break;
            }
            Err(error) if attempt == pending.candidates.len() => return Err(error.into()),
            Err(_) => {}
        }
    }
    inner
        .peers_by_index
        .insert(index, PeerState::Handshaking(Box::new(pending)));
    Ok(deadline)
}

fn encrypted_packet(
    inner: &mut Inner,
    vpn_addr: IpAddr,
    type_: u8,
    subtype: u8,
    payload: &[u8],
) -> Result<(Vec<u8>, SocketAddr), Error> {
    // Our own local index — how we find the session.
    let index = *inner
        .index_by_vpn_addr
        .get(&vpn_addr)
        .ok_or(Error::PeerUnreachable(vpn_addr))?;
    let Some(PeerState::Established(peer)) = inner.peers_by_index.get_mut(&index) else {
        return Err(Error::PeerUnreachable(vpn_addr));
    };
    // Data packets carry the *peer's* index in the header so the peer
    // can look the tunnel up by its own local index (inside.go:359).
    let peer_index = peer.remote_index;
    // The header must be built *before* encryption: it's the AEAD
    // associated data (nebula authenticates the header alongside
    // the payload — see the module-level comment in `transport`),
    // so the counter it embeds has to already be chosen.
    let counter = peer.transport.next_counter();
    let mut header_bytes = [0u8; header::LEN];
    Header {
        version: header::VERSION,
        type_,
        subtype,
        remote_index: peer_index,
        message_counter: counter,
    }
    .encode(&mut header_bytes);

    let mut ciphertext = vec![0u8; payload.len() + 32];
    let len = peer
        .transport
        .encrypt(counter, &header_bytes, payload, &mut ciphertext)?;
    ciphertext.truncate(len);

    let mut packet = header_bytes.to_vec();
    packet.extend_from_slice(&ciphertext);
    Ok((packet, peer.remote))
}

// The receive loop must not block on a full socket while holding Inner.
// Probes and background handshakes are best effort and retried on ticks.
fn send_test(inner: &mut Inner, vpn_addr: IpAddr, subtype: u8, payload: &[u8]) {
    if let Ok((packet, remote)) = encrypted_packet(
        inner,
        vpn_addr,
        header::message_type::TEST,
        subtype,
        payload,
    ) {
        let _ = inner.socket.try_send_to(&packet, remote);
    }
}

fn maintain(inner: &mut Inner) {
    let now = Instant::now();
    let mut queries = Vec::new();
    inner.lighthouse_waiters.retain(|peer, lookup| {
        if !lookup.active(now) {
            return false;
        }
        if now >= lookup.next_query {
            queries.push(*peer);
            lookup.next_query = now + LOOKUP_RETRY_INTERVAL;
        }
        true
    });
    for peer in queries {
        send_lighthouse_query(inner, peer);
    }
    let probe = now >= inner.next_probe;
    if probe {
        inner.next_probe = now + PROBE_INTERVAL;
    }
    let mut probes = Vec::new();
    let mut retries = Vec::new();
    let mut pending_targets = std::collections::HashSet::new();
    let mut expired = Vec::new();
    inner.peers_by_index.retain(|_, peer| {
        match peer {
            PeerState::Handshaking(pending) => {
                if pending.deadline <= now {
                    expired.push((pending.target, Arc::clone(&pending.candidates)));
                    return false;
                }
                if pending
                    .ready
                    .as_ref()
                    .is_some_and(|ready| ready.receiver_count() == 0)
                {
                    return false;
                }
                pending_targets.insert(pending.target);
                if now >= pending.retry_at {
                    pending.retry_at = now + HANDSHAKE_RETRY_INTERVAL;
                    let _ = pending.send_next(&inner.socket);
                }
            }
            PeerState::Established(peer) if probe => {
                if let Some(watch) = &mut peer.liveness {
                    if now >= watch.retry_at {
                        retries.push((peer.vpn_addr, peer.remote));
                        watch.retry_at = now + watch.backoff;
                        watch.backoff = (watch.backoff * 2).min(Duration::from_secs(30));
                    } else if now.duration_since(watch.last_rx) >= PROBE_INTERVAL {
                        probes.push(peer.vpn_addr);
                    }
                }
            }
            _ => {}
        }
        true
    });
    for (peer, candidates) in expired {
        forget_discovered(inner, peer, &candidates);
    }
    for addr in probes {
        send_test(inner, addr, TEST_REQUEST, &[]);
    }
    for (addr, remote) in retries {
        if !pending_targets.contains(&addr) {
            let candidates = if let Some(addrs) = inner
                .static_addrs
                .get(&addr)
                .or_else(|| inner.discovered_addrs.get(&addr))
            {
                Arc::clone(addrs)
            } else {
                if !inner.lighthouses.is_empty() {
                    send_lighthouse_query(inner, addr);
                }
                Arc::from([remote])
            };
            let _ = begin_handshake(inner, addr, candidates, None);
        }
    }

    if now >= inner.next_lighthouse_update {
        inner.next_lighthouse_update = now + LIGHTHOUSE_UPDATE_INTERVAL;
        if !inner.lighthouses.is_empty() {
            let reachable_at =
                local_addrs::advertised(inner.local_addr, &inner.host_cert.details.networks);
            let payload =
                lighthouse::host_update_notification(inner.vpn_addr, &reachable_at).encode_to_vec();
            for lighthouse in inner.lighthouses.clone() {
                send_lighthouse(inner, lighthouse, &payload);
            }
        }
    }
}

fn forget_discovered(inner: &mut Inner, peer: IpAddr, candidates: &Arc<[SocketAddr]>) {
    if inner
        .discovered_addrs
        .get(&peer)
        .is_some_and(|cached| Arc::ptr_eq(cached, candidates))
    {
        inner.discovered_addrs.remove(&peer);
    }
}

fn send_lighthouse_query(inner: &mut Inner, peer: IpAddr) {
    let payload = lighthouse::host_query(peer).encode_to_vec();
    for lighthouse in inner.lighthouses.clone() {
        send_lighthouse(inner, lighthouse, &payload);
    }
}

fn send_lighthouse(inner: &mut Inner, lighthouse: IpAddr, payload: &[u8]) {
    if let Ok((packet, remote)) = encrypted_packet(
        inner,
        lighthouse,
        header::message_type::LIGHTHOUSE,
        0,
        payload,
    ) {
        let _ = inner.socket.try_send_to(&packet, remote);
    }
}

fn spawn_recv_loop(
    socket: Arc<UdpSocket>,
    inner: Arc<Mutex<Inner>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut ticks = tokio::time::interval(HANDSHAKE_RETRY_INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let (n, from) = tokio::select! {
                result = socket.recv_from(&mut buf) => match result {
                    Ok(packet) => packet,
                    Err(_) => continue,
                },
                _ = ticks.tick() => {
                    maintain(&mut *inner.lock().await);
                    continue;
                }
            };
            let Ok(hdr) = Header::parse(&buf[..n]) else {
                continue;
            };
            let header_bytes = &buf[..header::LEN];
            let body = &buf[header::LEN..n];
            let mut inner_guard = inner.lock().await;
            match hdr.type_ {
                t if t == header::message_type::HANDSHAKE => {
                    handle_handshake(&mut inner_guard, &hdr, body, from);
                }
                header::message_type::MESSAGE
                | header::message_type::LIGHTHOUSE
                | header::message_type::TEST => {
                    handle_encrypted(&mut inner_guard, &hdr, header_bytes, body, from);
                }
                _ => {}
            }
        }
    })
}

impl Drop for Session {
    fn drop(&mut self) {
        // The receiver holds both the socket and Inner while waiting for
        // packets, including during fallible lighthouse registration.
        self.receiver.abort();
    }
}

pub struct Session {
    receiver: tokio::task::JoinHandle<()>,
    inner: Arc<Mutex<Inner>>,
    inbox_rx: Mutex<mpsc::Receiver<(IpAddr, Vec<u8>)>>,
    inbox_dropped: Arc<AtomicU64>,
    local_addr: SocketAddr,
}

/// The verified certificate identity of an established peer, in the plain
/// shape nebula-listener converts into a `nebula_firewall::PeerIdentity`.
/// Uses the cert crate's own `Network` type so `ipnet` stays out of
/// nebula-protocol's dependency list — the listener does the conversion.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub name: String,
    pub groups: Vec<String>,
    pub networks: Vec<Network>,
    pub unsafe_networks: Vec<Network>,
}

impl Session {
    pub async fn new(config: SessionConfig) -> Result<Self, Error> {
        let socket = UdpSocket::bind(config.bind_addr).await?;
        Self::build(config, socket).await
    }

    /// Builds a `Session` around an already-bound `std::net::UdpSocket`.
    ///
    /// The socket's network namespace is fixed at the point its fd was
    /// created; this constructor registers that fd with the *Session's*
    /// tokio runtime via `from_std`, so the runtime never has to be in the
    /// socket's netns. `config.bind_addr` is unused on this path.
    pub async fn from_socket(
        config: SessionConfig,
        sock: std::net::UdpSocket,
    ) -> Result<Self, Error> {
        sock.set_nonblocking(true)?;
        let socket = UdpSocket::from_std(sock)?;
        Self::build(config, socket).await
    }

    async fn build(config: SessionConfig, socket: UdpSocket) -> Result<Self, Error> {
        let ca_pool = CaPool::from_pem(&config.ca_cert_pem)?;
        let host_der = crate::cert::pem::decode(
            &config.host_cert_pem,
            crate::cert::pem::CERTIFICATE_V2_BANNER,
        )?;
        let host_cert = Certificate::decode(&host_der)?;
        let key_bytes = crate::cert::pem::decode(
            &config.host_key_pem,
            crate::cert::pem::X25519_PRIVATE_KEY_BANNER,
        )?;
        let host_private_key: [u8; 32] = key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::Pem("host private key is not 32 bytes".into()))?;
        let vpn_addr = host_cert
            .details
            .networks
            .first()
            .ok_or(Error::CertNoNetworks)?
            .addr;

        socket.writable().await?;
        let socket = Arc::new(socket);
        let local_addr = socket.local_addr()?;
        let (inbox_tx, inbox_rx) = mpsc::channel(INBOX_CAPACITY);
        let inbox_dropped = Arc::new(AtomicU64::new(0));
        let mut static_addrs = HashMap::<_, Vec<_>>::new();
        for (peer, candidate) in config.static_hosts {
            static_addrs.entry(peer).or_default().push(candidate);
        }
        let now = Instant::now();

        let inner = Arc::new(Mutex::new(Inner {
            socket: socket.clone(),
            ca_pool,
            host_cert,
            host_private_key,
            cipher: config.cipher,
            vpn_addr,
            lighthouses: config.lighthouses.clone(),
            static_addrs: static_addrs
                .into_iter()
                .map(|(peer, candidates)| (peer, Arc::from(candidates)))
                .collect(),
            discovered_addrs: HashMap::new(),
            local_addr,
            next_probe: now + PROBE_INTERVAL,
            next_lighthouse_update: now + LIGHTHOUSE_UPDATE_INTERVAL,
            peers_by_index: HashMap::new(),
            index_by_vpn_addr: HashMap::new(),
            lighthouse_waiters: HashMap::new(),
            inbox_tx,
            inbox_dropped: Arc::clone(&inbox_dropped),
        }));

        let session = Session {
            receiver: spawn_recv_loop(socket, inner.clone()),
            inner,
            inbox_rx: Mutex::new(inbox_rx),
            inbox_dropped,
            local_addr,
        };
        session.register_with_lighthouses().await?;
        Ok(session)
    }

    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.local_addr)
    }

    /// Returns the verified certificate identity of the established peer
    /// reachable at `vpn_addr`, or `None` if no handshake has completed for
    /// it yet.
    pub async fn peer_info(&self, vpn_addr: IpAddr) -> Option<PeerInfo> {
        let inner = self.inner.lock().await;
        let index = *inner.index_by_vpn_addr.get(&vpn_addr)?;
        let PeerState::Established(peer) = inner.peers_by_index.get(&index)? else {
            return None;
        };
        let cert = &peer.cert;
        Some(PeerInfo {
            name: cert.details.name.clone(),
            groups: cert.details.groups.clone(),
            networks: cert.details.networks.clone(),
            unsafe_networks: cert.details.unsafe_networks.clone(),
        })
    }

    /// Handshakes with each configured lighthouse (their reachable UDP
    /// address must come from `static_hosts`, resolved via the ordinary
    /// `resolve` path) and sends this host's `HostUpdateNotification` as an
    /// encrypted `LIGHTHOUSE`-type packet over that tunnel — matching real
    /// nebula, which never accepts an unauthenticated lighthouse packet.
    async fn register_with_lighthouses(&self) -> Result<(), Error> {
        let (lighthouses, vpn_addr, reachable_at) = {
            let inner = self.inner.lock().await;
            (
                inner.lighthouses.clone(),
                inner.vpn_addr,
                local_addrs::advertised(self.local_addr, &inner.host_cert.details.networks),
            )
        };
        if lighthouses.is_empty() {
            return Ok(());
        }
        let meta = lighthouse::host_update_notification(vpn_addr, &reachable_at);
        let payload = meta.encode_to_vec();
        for lh in lighthouses {
            self.connect(lh).await?;
            self.send_typed(lh, header::message_type::LIGHTHOUSE, &payload)
                .await?;
        }
        Ok(())
    }

    async fn resolve(&self, vpn_addr: IpAddr) -> Result<Arc<[SocketAddr]>, Error> {
        let (mut rx, deadline) = {
            let mut inner = self.inner.lock().await;
            if let Some(addrs) = inner
                .static_addrs
                .get(&vpn_addr)
                .or_else(|| inner.discovered_addrs.get(&vpn_addr))
            {
                return Ok(Arc::clone(addrs));
            }
            if inner.lighthouses.is_empty() {
                return Err(Error::PeerUnreachable(vpn_addr));
            }
            let now = Instant::now();
            if let Some(lookup) = inner.lighthouse_waiters.get(&vpn_addr)
                && lookup.active(now)
            {
                (lookup.result.subscribe(), lookup.deadline)
            } else {
                let (result, rx) = watch::channel(None);
                let deadline = now + LOOKUP_TIMEOUT;
                inner.lighthouse_waiters.insert(
                    vpn_addr,
                    Lookup {
                        result,
                        deadline,
                        next_query: now + LOOKUP_RETRY_INTERVAL,
                    },
                );
                send_lighthouse_query(&mut inner, vpn_addr);
                (rx, deadline)
            }
        };
        let result = timeout_at(deadline, rx.wait_for(Option::is_some)).await;
        match result {
            Ok(Ok(addrs)) => Ok(Arc::clone(addrs.as_ref().unwrap())),
            _ => Err(Error::PeerUnreachable(vpn_addr)),
        }
    }

    pub async fn connect(&self, vpn_addr: IpAddr) -> Result<(), Error> {
        let candidates = self.resolve(vpn_addr).await?;
        let (mut rx, deadline, candidates) = {
            let mut inner = self.inner.lock().await;
            let pending = inner.peers_by_index.values().find_map(|peer| {
                let PeerState::Handshaking(pending) = peer else {
                    return None;
                };
                let ready = pending.ready.as_ref()?;
                (pending.target == vpn_addr
                    && pending.deadline > Instant::now()
                    && ready.receiver_count() > 0)
                    .then(|| {
                        (
                            ready.subscribe(),
                            pending.deadline,
                            Arc::clone(&pending.candidates),
                        )
                    })
            });
            if let Some(pending) = pending {
                pending
            } else {
                let (tx, rx) = watch::channel(false);
                let deadline = match begin_handshake(
                    &mut inner,
                    vpn_addr,
                    Arc::clone(&candidates),
                    Some(tx),
                ) {
                    Ok(deadline) => deadline,
                    Err(error) => {
                        forget_discovered(&mut inner, vpn_addr, &candidates);
                        return Err(error);
                    }
                };
                (rx, deadline, candidates)
            }
        };
        let result = timeout_at(deadline, async {
            rx.wait_for(|ready| *ready).await.map(|_| ())
        })
        .await;
        match result {
            Ok(Ok(())) => Ok(()),
            Err(_) | Ok(Err(_)) if Instant::now() >= deadline => {
                forget_discovered(&mut *self.inner.lock().await, vpn_addr, &candidates);
                Err(Error::Timeout("handshake"))
            }
            Err(_) => Err(Error::Timeout("handshake")),
            Ok(Err(_)) => Err(Error::HandshakeFailed("cancelled".into())),
        }
    }

    /// Number of decrypted data packets dropped because the receive queue was full.
    pub fn inbox_dropped(&self) -> u64 {
        self.inbox_dropped.load(Ordering::Relaxed)
    }

    pub async fn send(&self, vpn_addr: IpAddr, payload: &[u8]) -> Result<(), Error> {
        self.send_typed(vpn_addr, header::message_type::MESSAGE, payload)
            .await
    }

    /// Sends through an established tunnel without waiting for UDP writability.
    /// If the socket is busy, returns an I/O error with kind `WouldBlock`.
    pub async fn try_send(&self, vpn_addr: IpAddr, payload: &[u8]) -> Result<(), Error> {
        let (packet, remote, socket) = {
            let mut inner = self.inner.lock().await;
            let (packet, remote) = encrypted_packet(
                &mut inner,
                vpn_addr,
                header::message_type::MESSAGE,
                0,
                payload,
            )?;
            (packet, remote, Arc::clone(&inner.socket))
        };
        socket.try_send_to(&packet, remote)?;
        Ok(())
    }

    /// Encrypts `payload` for the established peer at `vpn_addr` and sends
    /// it tagged with wire header type `type_`. `send` (data) and
    /// `register_with_lighthouses`/`resolve` (lighthouse control traffic)
    /// share this: real nebula uses one `ConnectionState` — and one
    /// monotonic counter — per peer regardless of packet type, so the
    /// `Message` and `LightHouse` types sent to the same peer must reuse
    /// the same `Transport`.
    async fn send_typed(&self, vpn_addr: IpAddr, type_: u8, payload: &[u8]) -> Result<(), Error> {
        let (packet, remote, socket) = {
            let mut inner = self.inner.lock().await;
            let (packet, remote) = encrypted_packet(&mut inner, vpn_addr, type_, 0, payload)?;
            (packet, remote, inner.socket.clone())
        };
        socket.send_to(&packet, remote).await?;
        Ok(())
    }

    pub async fn recv(&self) -> Result<(IpAddr, Vec<u8>), Error> {
        self.inbox_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(Error::Timeout("session closed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rand_index_draws_from_the_whole_u32_range() {
        // The index is the only thing an off-path sender has to guess to
        // aim packets at a tunnel, so it must not be derived from the
        // clock. Across 64 draws a uniform u32 sees both values of the top
        // bit with overwhelming probability; a time-derived one never does.
        let draws: Vec<u32> = (0..64).map(|_| rand_index()).collect();
        assert!(draws.iter().any(|i| i & 0x8000_0000 != 0));
        assert!(draws.iter().any(|i| i & 0x8000_0000 == 0));
    }

    async fn test_session() -> Session {
        Session::new(SessionConfig {
            ca_cert_pem: include_bytes!("../tests/fixtures/ca.crt").to_vec(),
            host_cert_pem: include_bytes!("../tests/fixtures/host-a.crt").to_vec(),
            host_key_pem: include_bytes!("../tests/fixtures/host-a.key").to_vec(),
            cipher: Cipher::AesGcm,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            lighthouses: vec![],
            static_hosts: vec![],
        })
        .await
        .unwrap()
    }

    async fn assert_waiting<F: std::future::Future>(future: std::pin::Pin<&mut F>) {
        tokio::select! {
            biased;
            _ = future => panic!("expected a lookup to be pending"),
            _ = std::future::ready(()) => {}
        }
    }

    #[tokio::test(start_paused = true)]
    async fn lookups_share_results_and_retire_cancelled_and_expired_entries() {
        let session = test_session().await;
        let peer = "10.100.0.9".parse().unwrap();
        let unknown = "10.100.0.10".parse().unwrap();
        let lighthouse = "10.100.0.20".parse().unwrap();
        let candidate = "127.0.0.1:12345".parse().unwrap();
        let request_time = Instant::now();
        assert!(matches!(
            session.resolve(peer).await,
            Err(Error::PeerUnreachable(_))
        ));
        assert_eq!(Instant::now(), request_time);
        session.inner.lock().await.lighthouses.push(lighthouse);

        let mut first = Box::pin(session.resolve(peer));
        let mut second = Box::pin(session.resolve(peer));
        let mut third = Box::pin(session.resolve(peer));
        assert_waiting(first.as_mut()).await;
        assert_waiting(second.as_mut()).await;
        assert_waiting(third.as_mut()).await;
        {
            let inner = session.inner.lock().await;
            assert_eq!(inner.lighthouse_waiters[&peer].result.receiver_count(), 3);
        }
        drop(first);
        let reply = lighthouse::host_update_notification(peer, &[candidate]).encode_to_vec();
        handle_lighthouse(&mut *session.inner.lock().await, &reply);
        assert_eq!(second.await.unwrap().as_ref(), &[candidate]);
        assert_eq!(third.await.unwrap().as_ref(), &[candidate]);

        let mut cancelled = Box::pin(session.resolve(unknown));
        assert_waiting(cancelled.as_mut()).await;
        drop(cancelled);
        maintain(&mut *session.inner.lock().await);
        assert!(
            !session
                .inner
                .lock()
                .await
                .lighthouse_waiters
                .contains_key(&unknown)
        );

        let mut expired = Box::pin(session.resolve(unknown));
        assert_waiting(expired.as_mut()).await;
        tokio::time::advance(LOOKUP_TIMEOUT).await;
        assert!(matches!(expired.await, Err(Error::PeerUnreachable(_))));
        maintain(&mut *session.inner.lock().await);
        assert!(
            !session
                .inner
                .lock()
                .await
                .lighthouse_waiters
                .contains_key(&unknown)
        );

        let mut retry = Box::pin(session.resolve(unknown));
        assert_waiting(retry.as_mut()).await;
        let late_reply =
            lighthouse::host_update_notification(unknown, &[candidate]).encode_to_vec();
        handle_lighthouse(&mut *session.inner.lock().await, &late_reply);
        assert_eq!(retry.await.unwrap().as_ref(), &[candidate]);
    }

    #[tokio::test(start_paused = true)]
    async fn timing_out_with_discovered_candidates_allows_a_fresh_lookup() {
        let session = test_session().await;
        let peer = "10.100.0.9".parse().unwrap();
        let lighthouse = "10.100.0.20".parse().unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let candidate = silent.local_addr().unwrap();
        {
            let mut inner = session.inner.lock().await;
            inner.lighthouses.push(lighthouse);
            inner.discovered_addrs.insert(peer, Arc::from([candidate]));
        }
        assert!(matches!(
            session.connect(peer).await,
            Err(Error::Timeout("handshake"))
        ));
        let mut retry = Box::pin(session.resolve(peer));
        assert_waiting(retry.as_mut()).await;
        assert!(
            session
                .inner
                .lock()
                .await
                .lighthouse_waiters
                .contains_key(&peer)
        );
    }

    #[tokio::test]
    async fn wrong_peer_at_discovered_address_allows_a_fresh_lookup() {
        let session = test_session().await;
        let peer: IpAddr = "10.100.0.9".parse().unwrap();
        let lighthouse: IpAddr = "10.100.0.20".parse().unwrap();
        // A different valid Nebula host (10.100.0.2) now occupies the UDP
        // address previously cached for 10.100.0.9.
        let wrong_peer = Session::new(SessionConfig {
            ca_cert_pem: include_bytes!("../tests/fixtures/ca.crt").to_vec(),
            host_cert_pem: include_bytes!("../tests/fixtures/host-b.crt").to_vec(),
            host_key_pem: include_bytes!("../tests/fixtures/host-b.key").to_vec(),
            cipher: Cipher::AesGcm,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            lighthouses: vec![],
            static_hosts: vec![],
        })
        .await
        .unwrap();
        let candidate = wrong_peer.local_addr().unwrap();
        {
            let mut inner = session.inner.lock().await;
            inner.lighthouses.push(lighthouse);
            inner.discovered_addrs.insert(peer, Arc::from([candidate]));
        }
        assert!(session.connect(peer).await.is_err());
        let mut retry = Box::pin(session.resolve(peer));
        assert_waiting(retry.as_mut()).await;
        assert!(
            session
                .inner
                .lock()
                .await
                .lighthouse_waiters
                .contains_key(&peer)
        );
    }

    #[tokio::test]
    async fn full_data_inbox_drops_packets_and_recovers_after_drain() {
        let session = test_session().await;
        let peer = "10.100.0.2".parse().unwrap();
        let mut inner = session.inner.lock().await;
        let key = [1; 32];
        let cert = inner.host_cert.clone();
        inner.peers_by_index.insert(
            1,
            PeerState::Established(Box::new(Established {
                transport: Transport::new(Cipher::AesGcm, key, key),
                remote: "127.0.0.1:12345".parse().unwrap(),
                liveness: None,
                vpn_addr: peer,
                cert,
                handshake_reply: None,
                handshake_time: None,
                remote_index: 1,
            })),
        );
        let mut sender = Transport::new(Cipher::AesGcm, key, key);
        let mut deliver = |inner: &mut Inner, payload: &[u8]| {
            let header = Header {
                version: header::VERSION,
                type_: header::message_type::MESSAGE,
                subtype: 0,
                remote_index: 1,
                message_counter: sender.next_counter(),
            };
            let mut aad = [0; header::LEN];
            header.encode(&mut aad);
            let mut out = [0; 64];
            let length = sender
                .encrypt(header.message_counter, &aad, payload, &mut out)
                .unwrap();
            handle_encrypted(inner, &header, &aad, &out[..length], "127.0.0.1:12345".parse().unwrap());
        };
        for _ in 0..INBOX_CAPACITY + 5 {
            deliver(&mut inner, b"accepted");
        }
        assert_eq!(session.inbox_dropped(), 5);
        drop(inner);

        for _ in 0..INBOX_CAPACITY {
            assert_eq!(session.recv().await.unwrap(), (peer, b"accepted".to_vec()));
        }
        deliver(&mut *session.inner.lock().await, b"recovered");
        assert_eq!(session.recv().await.unwrap(), (peer, b"recovered".to_vec()));
    }
}
