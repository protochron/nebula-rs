//! The `Listener` core: owns a tun fd and an encrypted `Session`, and runs
//! the two firewall-gated forwarding tasks (tun→mesh, mesh→tun).

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use ipnet::IpNet;
use nebula_firewall::{Firewall, FirewallOptions, RuleSet};
use nebula_protocol::session::Session;
use tokio::io::unix::AsyncFd;
use tokio::task::JoinSet;

use crate::{identity, packet};

/// Everything a `Listener` needs beyond its already-built `Session` and tun.
pub struct ListenerConfig {
    pub firewall_rules: RuleSet,
    pub firewall_options: FirewallOptions,
    /// This node's own assigned VPN addresses (full prefixes, as in the cert).
    pub assigned_networks: Vec<IpNet>,
    pub unsafe_networks: Vec<IpNet>,
    /// Fills `PeerIdentity.ca_name` for every peer (rules may scope on it).
    pub ca_name: String,
    /// Fills `PeerIdentity.ca_sha` for every peer.
    pub ca_sha: String,
}

struct Shared {
    session: Session,
    firewall: Firewall,
    ca_name: String,
    ca_sha: String,
    tun: AsyncFd<OwnedFd>,
    stats: Arc<ListenerStats>,
}

/// Maximum number of destinations that can queue packets while connecting.
pub const MAX_PENDING_DESTINATIONS: usize = 32;
/// Maximum number of packets queued behind one connection attempt.
pub const MAX_PENDING_PACKETS_PER_DESTINATION: usize = 16;

#[derive(Default)]
pub struct ListenerStats {
    outbound_queue_drops: AtomicU64,
    outbound_connect_drops: AtomicU64,
    outbound_send_drops: AtomicU64,
}

impl ListenerStats {
    /// Packets dropped because a destination or packet limit was reached.
    pub fn outbound_queue_drops(&self) -> u64 {
        self.outbound_queue_drops.load(Ordering::Relaxed)
    }

    /// Queued packets dropped because their tunnel could not be established.
    pub fn outbound_connect_drops(&self) -> u64 {
        self.outbound_connect_drops.load(Ordering::Relaxed)
    }

    /// Allowed packets dropped after an unsuccessful UDP send.
    pub fn outbound_send_drops(&self) -> u64 {
        self.outbound_send_drops.load(Ordering::Relaxed)
    }
}

pub struct Listener {
    shared: Arc<Shared>,
}

impl Listener {
    pub fn new(config: ListenerConfig, session: Session, tun: OwnedFd) -> io::Result<Self> {
        let firewall = Firewall::new(
            config.firewall_rules,
            config.firewall_options,
            config.assigned_networks,
            config.unsafe_networks,
        );
        // `AsyncFd` requires the wrapped fd to already be in non-blocking
        // mode (a raw blocking `read`/`write` on it would otherwise stall
        // this crate's single reactor thread forever once no data is
        // ready). The injected fd's *netns* is fixed at creation, but its
        // blocking mode isn't load-bearing for that, so the Listener sets
        // it here rather than pushing the requirement onto every caller.
        set_nonblocking(&tun)?;
        let tun = AsyncFd::new(tun)?;
        Ok(Self {
            shared: Arc::new(Shared {
                session,
                firewall,
                ca_name: config.ca_name,
                ca_sha: config.ca_sha,
                tun,
                stats: Arc::default(),
            }),
        })
    }

    /// Returns counters that can be read while the listener is running.
    pub fn stats(&self) -> Arc<ListenerStats> {
        Arc::clone(&self.shared.stats)
    }

    /// Runs both forwarding directions until one of them errors. The tasks
    /// share the same `Arc<Shared>`; the tun fd is read by one and written
    /// by the other.
    pub async fn run(self) -> io::Result<()> {
        let up = tokio::spawn(tun_to_mesh(self.shared.clone()));
        let down = tokio::spawn(mesh_to_tun(self.shared.clone()));

        // If this future is dropped/aborted (e.g. its task is cancelled),
        // the spawned loops must not outlive it — they hold the tun fd and
        // Session via `Shared`, and callers rely on drop-based teardown.
        struct AbortOnDrop(tokio::task::AbortHandle);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _up_guard = AbortOnDrop(up.abort_handle());
        let _down_guard = AbortOnDrop(down.abort_handle());

        tokio::select! {
            r = up => r.map_err(io::Error::other)?,
            r = down => r.map_err(io::Error::other)?,
        }
    }
}

fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

async fn read_fd(afd: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut guard = afd.readable().await?;
        match guard.try_io(|inner| {
            let fd = inner.get_ref().as_raw_fd();
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
            Ok(result) => return result,
            Err(_would_block) => continue,
        }
    }
}

async fn write_fd(afd: &AsyncFd<OwnedFd>, buf: &[u8]) -> io::Result<usize> {
    loop {
        let mut guard = afd.writable().await?;
        match guard.try_io(|inner| {
            let fd = inner.get_ref().as_raw_fd();
            let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
            Ok(result) => return result,
            Err(_would_block) => continue,
        }
    }
}

/// tun → mesh: read an IP packet from the tun, firewall it outbound, and
/// send it to the destination peer over the encrypted tunnel.
async fn flush_pending(shared: &Shared, dst: IpAddr, packets: Vec<Vec<u8>>) {
    for bytes in packets {
        if let Some(packet) = packet::parse(&bytes, false) {
            forward_outbound(shared, dst, packet, &bytes).await;
        }
    }
}

async fn tun_to_mesh(shared: Arc<Shared>) -> io::Result<()> {
    let mut buf = vec![0u8; 65535];
    let mut pending = HashMap::<IpAddr, (u64, Vec<Vec<u8>>)>::new();
    let mut attempts = JoinSet::new();
    let mut next_attempt = 0u64;
    loop {
        let n = tokio::select! {
            // Collect finished attempts even while the device is busy.
            biased;
            Some(result) = attempts.join_next(), if !attempts.is_empty() => {
                let (dst, attempt_id, connected) = result.map_err(io::Error::other)?;
                if pending.get(&dst).is_some_and(|(id, _)| *id == attempt_id)
                    && let Some((_, packets)) = pending.remove(&dst)
                {
                    if connected || shared.session.peer_info(dst).await.is_some() {
                        flush_pending(&shared, dst, packets).await;
                    } else {
                        shared
                            .stats
                            .outbound_connect_drops
                            .fetch_add(packets.len() as u64, Ordering::Relaxed);
                    }
                }
                continue;
            }
            result = read_fd(&shared.tun, &mut buf) => result?,
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "device closed",
            ));
        }
        let raw = &buf[..n];
        let Some(fw_pkt) = packet::parse(raw, false) else {
            continue;
        };
        let dst = fw_pkt.remote_addr;
        if dst.is_multicast() {
            continue;
        }
        if pending.contains_key(&dst) {
            if shared.session.peer_info(dst).await.is_some() {
                if let Some((_, packets)) = pending.remove(&dst) {
                    flush_pending(&shared, dst, packets).await;
                }
                forward_outbound(&shared, dst, fw_pkt, raw).await;
            } else if let Some((_, packets)) = pending.get_mut(&dst) {
                if packets.len() < MAX_PENDING_PACKETS_PER_DESTINATION {
                    packets.push(raw.to_vec());
                } else {
                    shared
                        .stats
                        .outbound_queue_drops
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        } else if !forward_outbound(&shared, dst, fw_pkt, raw).await {
            if pending.len() == MAX_PENDING_DESTINATIONS {
                shared
                    .stats
                    .outbound_queue_drops
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let attempt_id = next_attempt;
            next_attempt += 1;
            pending.insert(dst, (attempt_id, vec![raw.to_vec()]));
            let shared = Arc::clone(&shared);
            attempts.spawn(async move {
                (dst, attempt_id, shared.session.connect(dst).await.is_ok())
            });
        }
    }
}

/// Returns false when the destination still needs a tunnel.
async fn forward_outbound(
    shared: &Shared,
    dst: IpAddr,
    packet: nebula_firewall::Packet,
    bytes: &[u8],
) -> bool {
    let Some(info) = shared.session.peer_info(dst).await else {
        return false;
    };
    let peer = identity::peer_identity(&info, &shared.ca_name, &shared.ca_sha);
    if shared.firewall.evaluate(packet, false, &peer).is_ok()
        && shared.session.try_send(dst, bytes).await.is_err()
    {
        shared
            .stats
            .outbound_send_drops
            .fetch_add(1, Ordering::Relaxed);
    }
    true
}

/// mesh → tun: decrypt an IP packet from a peer, firewall it inbound, and
/// write it to the tun so the local kernel handles it.
async fn mesh_to_tun(shared: Arc<Shared>) -> io::Result<()> {
    loop {
        let (src, bytes) = shared.session.recv().await.map_err(io::Error::other)?;
        let Some(fw_pkt) = packet::parse(&bytes, true) else {
            continue;
        };
        let Some(info) = shared.session.peer_info(src).await else {
            continue;
        };
        let peer = identity::peer_identity(&info, &shared.ca_name, &shared.ca_sha);
        if shared.firewall.evaluate(fw_pkt, true, &peer).is_ok()
            && write_fd(&shared.tun, &bytes).await? != bytes.len()
        {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial device write",
            ));
        }
    }
}
