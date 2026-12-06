// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! WireGuard encapsulation and peer endpoint maintenance over host UDP sockets.

use std::future::pending;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use boringtun::noise::{Packet, Tunn, TunnResult};
use futures_util::{FutureExt, StreamExt, future::BoxFuture, stream::FuturesUnordered};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{UdpSocket, lookup_host};
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;

#[cfg(target_os = "linux")]
use crate::common::Logger;
use crate::common::{AddressFamily, DialPolicy, filter_addrs_for_family};

use super::config::{DEFAULT_MTU, MAX_MTU, Profile};
use super::stack::{PACKET_BURST, PacketQueue, Stack};
use super::udp::{BATCH_SIZE, ReceiveBatch, Receiver, SendBatch};

const ENCRYPTED_OVERHEAD: usize = 64;
const MAX_ENCRYPTED: usize = MAX_MTU + ENCRYPTED_OVERHEAD;
const HANDSHAKE_INIT_SIZE: usize = 148;
const RECV_BUFFER_SIZE: usize = 4 * 1024 * 1024;
const SEND_BUFFER_SIZE: usize = 1024 * 1024;
const TIMER_INTERVAL: Duration = Duration::from_millis(250);
const ENDPOINT_RETRY: Duration = Duration::from_secs(1);
const DNS_RETRY: Duration = Duration::from_secs(5);
const DNS_REFRESH: Duration = Duration::from_secs(60);
const SESSION_MAX_AGE: Duration = Duration::from_secs(175);
#[cfg(target_os = "linux")]
const MTU_RESOLUTION_BUDGET: Duration = Duration::from_millis(500);
#[cfg(target_os = "linux")]
const MTU_ROUTE_OVERHEAD: usize = 80;

struct Transport {
    v4: Option<Receiver>,
    v6: Option<Receiver>,
    gro_buffers: bool,
}

impl Transport {
    fn bind(port: u16, policy: &DialPolicy) -> Result<Self> {
        let gro = Receiver::gro_mode()?;
        let bind = |ip, port| -> Result<Option<Receiver>> {
            if !policy.accepts(ip) {
                return Ok(None);
            }
            let address = SocketAddr::new(policy.local_ip(ip)?.unwrap_or(ip), port);
            let bind_socket = || {
                let socket = Socket::new(
                    Domain::for_address(address),
                    Type::DGRAM,
                    Some(Protocol::UDP),
                )?;
                if address.is_ipv6() {
                    socket.set_only_v6(true)?;
                }
                let _ = socket.set_recv_buffer_size(RECV_BUFFER_SIZE);
                let _ = socket.set_send_buffer_size(SEND_BUFFER_SIZE);
                socket.set_nonblocking(true)?;
                socket.bind(&address.into())?;
                UdpSocket::from_std(socket.into())
            };
            Receiver::bind(bind_socket, gro)
                .map(Some)
                .context("configure WireGuard UDP receive socket")
        };
        let v4 = bind(Ipv4Addr::UNSPECIFIED.into(), port);
        let paired_port = v4
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .and_then(|receiver| receiver.socket.local_addr().ok())
            .map_or(port, |address| address.port());
        let mut v6 = bind(Ipv6Addr::UNSPECIFIED.into(), paired_port);
        if v6.is_err() && port == 0 && paired_port != 0 {
            v6 = bind(Ipv6Addr::UNSPECIFIED.into(), 0);
        }
        if !matches!(v4, Ok(Some(_))) && !matches!(v6, Ok(Some(_))) {
            v4.context("bind WireGuard IPv4 socket")?;
            v6.context("bind WireGuard IPv6 socket")?;
            anyhow::bail!("no WireGuard transport socket available");
        }
        let v4 = v4.ok().flatten();
        let v6 = v6.ok().flatten();
        let gro_buffers = v4.iter().chain(v6.iter()).any(Receiver::uses_gro_buffers);
        Ok(Self {
            v4,
            v6,
            gro_buffers,
        })
    }

    fn socket(&self, addr: SocketAddr) -> Option<&UdpSocket> {
        let receiver = if addr.is_ipv4() {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        };
        receiver.map(|receiver| &receiver.socket)
    }

    async fn send(&self, bytes: &[u8], address: SocketAddr) {
        if let Some(socket) = self.socket(address) {
            // Datagram loss is handled by WireGuard and the protocols inside it.
            let _ = socket.send_to(bytes, address).await;
        }
    }

    async fn flush(&self, batch: &mut SendBatch) {
        let socket = batch.first_destination().and_then(|addr| self.socket(addr));
        batch.flush(socket).await;
    }
}

async fn readable(receiver: Option<&Receiver>) -> io::Result<&Receiver> {
    let Some(receiver) = receiver else {
        return pending().await;
    };
    receiver.socket.readable().await?;
    Ok(receiver)
}

struct PeerSession {
    tunnel: Tunn,
    candidates: Vec<SocketAddr>,
    remote: Option<SocketAddr>,
    candidate: usize,
    next_resolution: Option<Instant>,
    retry_at: Instant,
    started: bool,
    probe_requested: bool,
    ready: bool,
}

impl PeerSession {
    fn replace_addresses(&mut self, addresses: Vec<SocketAddr>) {
        self.candidate = 0;
        self.candidates = addresses;
        if self.remote.is_none() {
            self.remote = self.candidates.first().copied();
        }
    }

    fn rotate_endpoint(&mut self) {
        if self.candidates.len() > 1 {
            self.candidate = (self.candidate + 1) % self.candidates.len();
        }
        if let Some(&candidate) = self.candidates.get(self.candidate) {
            self.remote = Some(candidate);
        }
    }
}

type Resolutions = FuturesUnordered<BoxFuture<'static, (usize, Vec<SocketAddr>)>>;

pub(super) struct Peers {
    transport: Transport,
    sessions: Vec<PeerSession>,
    pub(super) mtu: usize,
}

impl Peers {
    pub(super) async fn prepare(profile: &Profile, policy: &DialPolicy) -> Result<Self> {
        ensure!(
            profile.peers.len() <= 0x00ff_ffff,
            "too many WireGuard peers"
        );
        let transport = Transport::bind(profile.listen_port, policy)?;
        let sessions = profile
            .peers
            .iter()
            .enumerate()
            .map(|(index, peer)| {
                let literal: Option<IpAddr> = peer.host.parse().ok();
                let mut session = PeerSession {
                    tunnel: Tunn::new(
                        profile.private_key.clone(),
                        peer.public_key,
                        peer.preshared_key,
                        peer.keepalive,
                        (index + 1) as u32,
                        None,
                    ),
                    candidates: Vec::new(),
                    candidate: 0,
                    remote: None,
                    next_resolution: literal.is_none().then(Instant::now),
                    retry_at: Instant::now(),
                    started: peer.keepalive.is_some(),
                    probe_requested: false,
                    ready: false,
                };
                if let Some(ip) = literal {
                    let address = SocketAddr::new(ip, peer.port);
                    if transport.socket(address).is_some() {
                        session.replace_addresses(vec![address]);
                    }
                }
                session
            })
            .collect();
        let peers = Self {
            transport,
            sessions,
            mtu: profile.mtu.unwrap_or(DEFAULT_MTU),
        };
        #[cfg(target_os = "linux")]
        let peers = if profile.mtu.is_none() {
            peers.with_route_mtu(profile, policy).await
        } else {
            peers
        };
        Ok(peers)
    }

    #[cfg(target_os = "linux")]
    async fn with_route_mtu(mut self, profile: &Profile, policy: &DialPolicy) -> Self {
        let deadline = Instant::now() + MTU_RESOLUTION_BUDGET;
        let hostnames: Vec<_> = profile
            .peers
            .iter()
            .enumerate()
            .filter(|(_, peer)| peer.host.parse::<IpAddr>().is_err())
            .map(|(index, peer)| (index, peer.host.clone(), peer.port))
            .collect();
        let policy = policy.clone();
        let resolutions = futures_util::stream::iter(hostnames)
            .map(move |(index, host, port)| {
                let policy = policy.clone();
                async move { (index, resolve_addresses(&host, port, &policy).await) }
            })
            .buffer_unordered(16);
        tokio::pin!(resolutions);
        while let Ok(Some((index, mut addresses))) =
            tokio::time::timeout_at(deadline, resolutions.next()).await
        {
            addresses.retain(|address| self.transport.socket(*address).is_some());
            if !addresses.is_empty() {
                let session = &mut self.sessions[index];
                session.replace_addresses(addresses);
                session.next_resolution = Some(Instant::now() + DNS_REFRESH);
            }
        }

        let lowest_route = self
            .sessions
            .iter()
            .flat_map(|session| session.candidates.iter().copied())
            .filter_map(|endpoint| {
                let source = self.transport.socket(endpoint)?.local_addr().ok()?;
                let mtu = super::udp::route_mtu(source, endpoint).ok()?;
                Some((mtu, endpoint))
            })
            .min_by_key(|(mtu, _)| *mtu);
        if let Some((outer, endpoint)) = lowest_route {
            let limit = outer.saturating_sub(MTU_ROUTE_OVERHEAD);
            let minimum = profile.minimum_mtu();
            self.mtu = limit.clamp(minimum, DEFAULT_MTU);
            if limit < minimum {
                Logger.error(format_args!(
                    "WireGuard route MTU {outer} to {endpoint} leaves {limit} bytes for the tunnel; using minimum MTU {minimum}, outer fragmentation may occur"
                ));
            } else {
                Logger.info(format_args!(
                    "WireGuard MTU {} selected from route MTU {outer} to {endpoint}",
                    self.mtu
                ));
            }
        } else {
            Logger.info(format_args!(
                "WireGuard MTU {DEFAULT_MTU} selected because route MTU is unavailable"
            ));
        }
        self
    }

    pub(super) fn start(
        self,
        profile: Arc<Profile>,
        stack: Arc<Stack>,
        policy: DialPolicy,
        stop: CancellationToken,
    ) {
        tokio::spawn(async move {
            tokio::select! {
                _ = stop.cancelled() => {},
                _ = run(&profile, &stack, &self.transport, &policy, self.sessions) => {},
            }
        });
    }
}

async fn resolve_addresses(host: &str, port: u16, policy: &DialPolicy) -> Vec<SocketAddr> {
    match timeout(DNS_RETRY, lookup_host((host, port))).await {
        Ok(Ok(addresses)) => {
            filter_addrs_for_family(addresses.take(16), policy, AddressFamily::Any)
        }
        _ => Vec::new(),
    }
}

async fn run(
    profile: &Profile,
    stack: &Stack,
    transport: &Transport,
    policy: &DialPolicy,
    mut sessions: Vec<PeerSession>,
) {
    let mut receive = ReceiveBatch::new(MAX_ENCRYPTED + 1, transport.gro_buffers);
    let mut scratch = vec![0; MAX_ENCRYPTED];
    let mut incoming = PacketQueue::default();
    let mut outgoing = PacketQueue::default();
    let mut send_batch = SendBatch::default();
    let mut resolutions = Resolutions::new();
    let mut next_poll = Instant::now();
    let mut next_timer = Instant::now();
    loop {
        let maintain_peers = tokio::select! {
            _ = stack.wake.notified() => false,
            _ = stack.peer_wake.notified() => true,
            _ = tokio::time::sleep_until(next_poll.min(next_timer)) => false,
            _ = std::future::ready(()), if receive.pending() => false,
            receiver = readable(transport.v4.as_ref()), if !receive.pending() && incoming.len() < BATCH_SIZE => {
                if let Ok(receiver) = receiver {
                    receive.fill(receiver, BATCH_SIZE - incoming.len());
                }
                false
            }
            receiver = readable(transport.v6.as_ref()), if !receive.pending() && incoming.len() < BATCH_SIZE => {
                if let Ok(receiver) = receiver {
                    receive.fill(receiver, BATCH_SIZE - incoming.len());
                }
                false
            }
            Some((index, addresses)) = resolutions.next(), if !resolutions.is_empty() => {
                let addresses: Vec<_> = addresses.into_iter().filter(|addr| transport.socket(*addr).is_some()).collect();
                let session = &mut sessions[index];
                session.next_resolution = Some(Instant::now() + if addresses.is_empty() { DNS_RETRY } else { DNS_REFRESH });
                if !addresses.is_empty() {
                    session.replace_addresses(addresses);
                }
                true
            }
        };

        for _ in 0..BATCH_SIZE - incoming.len() {
            let Some((source, packet)) = receive.next() else {
                break;
            };
            decrypt(
                stack,
                transport,
                &mut sessions,
                source,
                packet,
                &mut scratch,
                &mut incoming,
            )
            .await;
        }

        let now = Instant::now();
        let timers_due = next_timer <= now;
        if timers_due {
            next_timer = now + TIMER_INTERVAL;
        }
        let maintained = sessions
            .iter_mut()
            .enumerate()
            .filter(|_| timers_due || maintain_peers);
        for (index, session) in maintained {
            session.probe_requested |= stack.requests[index].handshake.swap(false, Relaxed);
            session.started |= stack.requests[index].start.load(Relaxed) || session.probe_requested;
            if session.started && session.next_resolution.is_some_and(|at| now >= at) {
                session.next_resolution = None;
                let peer = &profile.peers[index];
                let (host, port, policy) = (peer.host.clone(), peer.port, policy.clone());
                resolutions.push(
                    async move { (index, resolve_addresses(&host, port, &policy).await) }.boxed(),
                );
            }
            let Some(mut remote) = session.remote else {
                continue;
            };
            let ready = session
                .tunnel
                .time_since_last_handshake()
                .is_some_and(|age| age < SESSION_MAX_AGE);
            if timers_due && !ready && session.ready {
                session.ready = false;
                stack
                    .peers
                    .send_modify(|states| states[index].ready = false);
            }
            if session.started && now >= session.retry_at && (!ready || session.probe_requested) {
                if !ready && session.tunnel.is_expired() {
                    // Allow BoringTun timers to discard expired sessions before sending a new initiation.
                    let _ = session.tunnel.update_timers(&mut scratch);
                }
                if let TunnResult::WriteToNetwork(packet) = session
                    .tunnel
                    .format_handshake_initiation(&mut scratch, true)
                {
                    transport.send(packet, remote).await;
                    session.retry_at = now + ENDPOINT_RETRY;
                    session.probe_requested = false;
                    // Rotate only after transmitting. Replies may arrive from any configured candidate.
                    if !ready {
                        session.rotate_endpoint();
                        remote = session.remote.unwrap_or(remote);
                    }
                }
            }
            if timers_due
                && let TunnResult::WriteToNetwork(packet) =
                    session.tunnel.update_timers(&mut scratch)
            {
                transport.send(packet, remote).await;
            }
        }

        let delay = stack.poll(&mut incoming, &mut outgoing);
        next_poll = now + delay.max(Duration::from_millis(1));
        let sent = outgoing.len();
        while let Some(packet) = outgoing.pop() {
            if let Some(peer) =
                Tunn::dst_address(&packet).and_then(|address| stack.peer_for(address))
                && let Some(remote) = sessions[peer].remote
            {
                if !send_batch.can_push(remote) {
                    transport.flush(&mut send_batch).await;
                }
                let capacity = (packet.len() + ENCRYPTED_OVERHEAD).max(HANDSHAKE_INIT_SIZE);
                send_batch.push(remote, capacity, |buffer| {
                    match sessions[peer].tunnel.encapsulate(&packet, buffer) {
                        TunnResult::WriteToNetwork(bytes) => Some(bytes.len()),
                        _ => None,
                    }
                });
            }
            outgoing.recycle(packet);
        }
        transport.flush(&mut send_batch).await;
        // Continue polling if the device stopped at its output limit or retained incoming packets.
        if sent == PACKET_BURST || !incoming.is_empty() {
            stack.wake.notify_one();
        }
    }
}

async fn decrypt(
    stack: &Stack,
    transport: &Transport,
    sessions: &mut [PeerSession],
    source: SocketAddr,
    packet: &[u8],
    scratch: &mut [u8],
    incoming: &mut PacketQueue,
) {
    if packet.len() > MAX_ENCRYPTED {
        return;
    }
    let Ok(parsed) = Tunn::parse_incoming_packet(packet) else {
        return;
    };
    let (receiver, handshake_response, data) = match parsed {
        Packet::HandshakeInit(_) => (None, false, false),
        Packet::HandshakeResponse(message) => (Some(message.receiver_idx), true, false),
        Packet::PacketCookieReply(message) => (Some(message.receiver_idx), false, false),
        Packet::PacketData(message) => (Some(message.receiver_idx), false, true),
    };
    let (start, end) = match receiver {
        Some(index) => {
            let Some(index) = ((index >> 8) as usize).checked_sub(1) else {
                return;
            };
            if index >= sessions.len() {
                return;
            }
            (index, index + 1)
        }
        None => (0, sessions.len()),
    };
    for (index, session) in sessions.iter_mut().enumerate().take(end).skip(start) {
        // An initiation has no receiver index. Only configured endpoints can initiate.
        if receiver.is_none()
            && session.remote != Some(source)
            && !session.candidates.contains(&source)
        {
            continue;
        }
        let result = session
            .tunnel
            .decapsulate(Some(source.ip()), packet, scratch);
        match result {
            TunnResult::Err(_) => continue,
            TunnResult::WriteToNetwork(reply) => transport.send(reply, source).await,
            TunnResult::WriteToTunnelV4(bytes, address) => {
                if stack.peer_for(address.into()) == Some(index) {
                    incoming.push(bytes);
                }
            }
            TunnResult::WriteToTunnelV6(bytes, address) => {
                if stack.peer_for(address.into()) == Some(index) {
                    incoming.push(bytes);
                }
            }
            TunnResult::Done => {}
        }
        if (handshake_response
            || data
                && (!session.ready || session.probe_requested || session.remote != Some(source)))
            && session
                .tunnel
                .time_since_last_handshake()
                .is_some_and(|age| age < SESSION_MAX_AGE)
        {
            session.remote = Some(source);
            session.probe_requested = false;
            if !session.ready || handshake_response {
                session.ready = true;
                stack.peers.send_modify(|states| {
                    let state = &mut states[index];
                    state.ready = true;
                    if handshake_response {
                        state.generation = state.generation.wrapping_add(1);
                    }
                });
            }
        }
        if handshake_response {
            while let TunnResult::WriteToNetwork(bytes) =
                session.tunnel.decapsulate(Some(source.ip()), &[], scratch)
            {
                transport.send(bytes, source).await;
            }
        }
        return;
    }
}
