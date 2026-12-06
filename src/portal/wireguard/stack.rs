// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! A bounded IP device and async socket adapters for one WireGuard interface.

use std::collections::{HashSet, VecDeque};
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Result, anyhow, ensure};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{Socket, tcp, udp};
use smoltcp::time::Instant as IpInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use super::config::Profile;

pub(super) const PACKET_BURST: usize = 128;
const TCP_BUFFER: usize = 16 * 1024;
const LARGE_TCP_BUFFER: usize = 256 * 1024;
const MAX_LARGE_TCP_SOCKETS: usize = 32;
const WIDE_TCP_BUFFER: usize = 1024 * 1024;
const MAX_WIDE_TCP_SOCKETS: usize = 4;
const TCP_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CLOSING_TCP: usize = 64;
const MAX_SOCKETS: usize = 2048;
const EPHEMERAL_START: u16 = 49152;
const EPHEMERAL_COUNT: u16 = u16::MAX - EPHEMERAL_START + 1;
pub(super) const MAX_IPV4_UDP_PAYLOAD: usize = 65507;

#[derive(Default)]
pub(super) struct PacketQueue {
    packets: VecDeque<Vec<u8>>,
    buffers: Vec<Vec<u8>>,
}

impl PacketQueue {
    pub(super) fn len(&self) -> usize {
        self.packets.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    fn buffer(&mut self) -> Vec<u8> {
        self.buffers.pop().unwrap_or_default()
    }

    pub(super) fn push(&mut self, bytes: &[u8]) {
        let mut packet = self.buffer();
        packet.extend_from_slice(bytes);
        self.packets.push_back(packet);
    }

    pub(super) fn pop(&mut self) -> Option<Vec<u8>> {
        self.packets.pop_front()
    }

    pub(super) fn recycle(&mut self, mut packet: Vec<u8>) {
        packet.clear();
        self.buffers.push(packet);
    }
}

struct IpDevice<'a> {
    mtu: usize,
    rx: &'a mut PacketQueue,
    tx: &'a mut PacketQueue,
}

struct RxPacket<'a>(Vec<u8>, &'a mut PacketQueue);
struct TxQueue<'a>(&'a mut PacketQueue);

impl RxToken for RxPacket<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        let result = f(&self.0);
        self.1.recycle(self.0);
        result
    }
}

impl TxToken for TxQueue<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = self.0.buffer();
        packet.resize(len, 0);
        let result = f(&mut packet);
        self.0.packets.push_back(packet);
        result
    }
}

impl Device for IpDevice<'_> {
    type RxToken<'a>
        = RxPacket<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = TxQueue<'a>
    where
        Self: 'a;

    fn receive(&mut self, _: IpInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx.len() >= PACKET_BURST {
            return None;
        }
        Some((RxPacket(self.rx.pop()?, self.rx), TxQueue(self.tx)))
    }

    fn transmit(&mut self, _: IpInstant) -> Option<Self::TxToken<'_>> {
        (self.tx.len() < PACKET_BURST).then_some(TxQueue(self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct State {
    iface: Interface,
    sockets: SocketSet<'static>,
    ports: HashSet<u16>,
    closing: VecDeque<(Instant, SocketHandle, u16)>,
    large_tcp_sockets: usize,
    wide_tcp_sockets: usize,
}

impl State {
    fn new(profile: &Profile, mtu: usize) -> Result<Self> {
        let mut device = IpDevice {
            mtu,
            rx: &mut PacketQueue::default(),
            tx: &mut PacketQueue::default(),
        };
        let mut settings = Config::new(HardwareAddress::Ip);
        settings.random_seed =
            getrandom::u64().map_err(|error| anyhow!("WireGuard IP stack entropy: {error}"))?;
        let mut iface = Interface::new(settings, &mut device, IpInstant::ZERO);
        iface.update_ip_addrs(|addresses| {
            addresses.extend(profile.addresses.iter().copied());
        });
        Ok(Self {
            iface,
            sockets: SocketSet::new(Vec::new()),
            ports: HashSet::new(),
            closing: VecDeque::new(),
            large_tcp_sockets: 0,
            wide_tcp_sockets: 0,
        })
    }

    fn allocate_port(&mut self) -> Result<u16> {
        ensure!(
            self.ports.len() < MAX_SOCKETS,
            "WireGuard tunnel socket limit reached"
        );
        for _ in 0..64 {
            // Independent random source ports also protect DNS transactions.
            let random = getrandom::u32()
                .map_err(|error| anyhow!("WireGuard source port entropy: {error}"))?;
            let port = EPHEMERAL_START + (random % u32::from(EPHEMERAL_COUNT)) as u16;
            if self.ports.insert(port) {
                return Ok(port);
            }
        }
        Err(anyhow!("no available WireGuard source port"))
    }

    fn remove(&mut self, handle: SocketHandle, port: u16) {
        if let Socket::Tcp(socket) = self.sockets.remove(handle)
            && socket.recv_capacity() >= LARGE_TCP_BUFFER
        {
            self.large_tcp_sockets -= 1;
            self.wide_tcp_sockets -= usize::from(socket.recv_capacity() == WIDE_TCP_BUFFER);
        }
        self.ports.remove(&port);
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct PeerStatus {
    pub(super) ready: bool,
    pub(super) generation: u64,
}

pub(super) struct PeerRequest {
    pub(super) start: std::sync::atomic::AtomicBool,
    pub(super) handshake: std::sync::atomic::AtomicBool,
}

pub(super) struct Stack {
    state: Mutex<State>,
    created: Instant,
    pub(super) wake: Notify,
    pub(super) peer_wake: Notify,
    pub(super) requests: Vec<PeerRequest>,
    pub(super) peers: watch::Sender<Vec<PeerStatus>>,
    routes: Vec<(smoltcp::wire::IpCidr, usize)>,
    addresses: Vec<smoltcp::wire::IpCidr>,
    mtu: usize,
}

impl Stack {
    pub(super) fn new(profile: &Profile, mtu: usize) -> Result<Arc<Self>> {
        let mut routes: Vec<_> = profile
            .peers
            .iter()
            .enumerate()
            .flat_map(|(index, peer)| {
                peer.allowed
                    .iter()
                    .copied()
                    .map(move |prefix| (prefix, index))
            })
            .collect();
        routes.sort_by_key(|(prefix, index)| {
            (
                std::cmp::Reverse(prefix.prefix_len()),
                std::cmp::Reverse(*index),
            )
        });
        Ok(Arc::new(Self {
            state: Mutex::new(State::new(profile, mtu)?),
            created: Instant::now(),
            wake: Notify::new(),
            peer_wake: Notify::new(),
            requests: (0..profile.peers.len())
                .map(|_| PeerRequest {
                    start: false.into(),
                    handshake: false.into(),
                })
                .collect(),
            peers: watch::channel(vec![PeerStatus::default(); profile.peers.len()]).0,
            routes,
            addresses: profile.addresses.clone(),
            mtu,
        }))
    }

    pub(super) fn peer_for(&self, address: IpAddr) -> Option<usize> {
        let address = address.into();
        self.routes
            .iter()
            .find_map(|(prefix, peer)| prefix.contains_addr(&address).then_some(*peer))
    }

    fn source(&self, address: IpAddr) -> Option<IpAddress> {
        let address = IpAddress::from(address);
        self.addresses
            .iter()
            .filter(|prefix| prefix.address().version() == address.version())
            .min_by_key(|prefix| {
                std::cmp::Reverse(
                    prefix
                        .contains_addr(&address)
                        .then_some(prefix.prefix_len()),
                )
            })
            .map(|prefix| prefix.address())
    }

    pub(super) fn routes_to(&self, address: IpAddr) -> bool {
        self.source(address).is_some() && self.peer_for(address).is_some()
    }

    pub(super) fn udp_payload_limit(&self, address: IpAddr) -> usize {
        if address.is_ipv4() {
            MAX_IPV4_UDP_PAYLOAD
        } else {
            self.mtu - 48
        }
    }

    pub(super) async fn wait_peer(&self, peer: usize) -> Result<()> {
        self.ready(&[peer]).await
    }

    pub(super) async fn ready(&self, peers: &[usize]) -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let mut states = self.peers.subscribe();
        let any_ready = |states: &[PeerStatus]| peers.iter().any(|&index| states[index].ready);
        if any_ready(&states.borrow()) {
            return Ok(());
        }
        for &index in peers {
            self.requests[index].start.store(true, Relaxed);
        }
        self.peer_wake.notify_one();
        states.wait_for(|states| any_ready(states)).await?;
        Ok(())
    }

    pub(super) async fn probe_handshake(&self) -> Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        let mut states = self.peers.subscribe();
        let previous: Vec<_> = states
            .borrow_and_update()
            .iter()
            .map(|state| state.generation)
            .collect();
        for request in &self.requests {
            request.handshake.store(true, Relaxed);
        }
        self.peer_wake.notify_one();
        states
            .wait_for(|states| {
                states
                    .iter()
                    .zip(&previous)
                    .any(|(state, prior)| state.generation != *prior)
            })
            .await?;
        Ok(())
    }

    pub(super) fn poll(&self, incoming: &mut PacketQueue, outgoing: &mut PacketQueue) -> Duration {
        let mut state = self.state.lock().unwrap();
        let State { iface, sockets, .. } = &mut *state;
        let mut device = IpDevice {
            mtu: self.mtu,
            rx: incoming,
            tx: outgoing,
        };
        let now = Instant::now();
        let ip_now = IpInstant::from_millis(now.duration_since(self.created).as_millis() as i64);
        iface.poll(ip_now, &mut device, sockets);
        let delay = iface
            .poll_delay(ip_now, sockets)
            .map_or(Duration::from_secs(1), |delay| {
                Duration::from_micros(delay.total_micros())
            });
        let mut i = 0;
        while i < state.closing.len() {
            let (expires, handle, port) = state.closing[i];
            let socket = state.sockets.get::<tcp::Socket>(handle);
            if now >= expires
                || (socket.state() == tcp::State::Closed && socket.local_endpoint().is_none())
            {
                state.closing.remove(i);
                state.remove(handle, port);
            } else {
                i += 1;
            }
        }
        delay
    }

    pub(super) async fn connect(self: &Arc<Self>, address: SocketAddr) -> Result<TcpStream> {
        let source = self
            .source(address.ip())
            .ok_or_else(|| anyhow!("WireGuard has no address for target family"))?;
        let peer = self
            .peer_for(address.ip())
            .ok_or_else(|| anyhow!("WireGuard AllowedIPs excludes target"))?;
        self.wait_peer(peer).await?;
        let stream = {
            let mut state = self.state.lock().unwrap();
            let port = state.allocate_port()?;
            // Cap the extra memory for larger TCP windows per tunnel, including closing sockets.
            let capacity = if state.large_tcp_sockets == MAX_LARGE_TCP_SOCKETS {
                TCP_BUFFER
            } else if state.wide_tcp_sockets == MAX_WIDE_TCP_SOCKETS {
                LARGE_TCP_BUFFER
            } else {
                WIDE_TCP_BUFFER
            };
            let buffer = || tcp::SocketBuffer::new(vec![0; capacity]);
            let mut socket = tcp::Socket::new(buffer(), buffer());
            socket.set_nagle_enabled(false);
            let local = IpEndpoint::new(source, port);
            if let Err(error) = socket.connect(state.iface.context(), address, local) {
                state.ports.remove(&port);
                return Err(error.into());
            }
            state.large_tcp_sockets += usize::from(capacity >= LARGE_TCP_BUFFER);
            state.wide_tcp_sockets += usize::from(capacity == WIDE_TCP_BUFFER);
            TcpStream {
                stack: self.clone(),
                port,
                handle: state.sockets.add(socket),
                shutdown: false,
            }
        };
        self.wake.notify_one();
        poll_fn(|cx| {
            let mut state = self.state.lock().unwrap();
            let socket = state.sockets.get_mut::<tcp::Socket>(stream.handle);
            match socket.state() {
                tcp::State::SynSent | tcp::State::SynReceived => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
                tcp::State::Established | tcp::State::CloseWait => Poll::Ready(Ok(())),
                _ => Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
            }
        })
        .await?;
        Ok(stream)
    }

    pub(super) fn open_udp(self: &Arc<Self>, capacity: usize) -> Result<UdpSocket> {
        let mut state = self.state.lock().unwrap();
        let port = state.allocate_port()?;
        let buffer =
            || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; capacity]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket.bind(port).expect("new UDP socket with nonzero port");
        Ok(UdpSocket {
            stack: self.clone(),
            handle: state.sockets.add(socket),
            port,
            capacity,
        })
    }
}

pub(super) struct TcpStream {
    stack: Arc<Stack>,
    handle: SocketHandle,
    port: u16,
    shutdown: bool,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = self.stack.state.lock().unwrap();
        let socket = state.sockets.get_mut::<tcp::Socket>(self.handle);
        match socket.recv(|data| {
            let size = data.len().min(output.remaining());
            output.put_slice(&data[..size]);
            (size, size)
        }) {
            Ok(0) => {
                socket.register_recv_waker(cx.waker());
                Poll::Pending
            }
            Ok(_) => {
                self.stack.wake.notify_one();
                Poll::Ready(Ok(()))
            }
            Err(tcp::RecvError::Finished) => Poll::Ready(Ok(())),
            Err(tcp::RecvError::InvalidState) => {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = self.stack.state.lock().unwrap();
        let socket = state.sockets.get_mut::<tcp::Socket>(self.handle);
        match socket.send_slice(input) {
            Ok(0) => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
            Ok(size) => {
                self.stack.wake.notify_one();
                Poll::Ready(Ok(size))
            }
            Err(_) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Writes are already queued for the IP stack, which runs independently of the flow.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdown = true;
        self.stack
            .state
            .lock()
            .unwrap()
            .sockets
            .get_mut::<tcp::Socket>(self.handle)
            .close();
        self.stack.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for TcpStream {
    fn drop(&mut self) {
        let mut state = self.stack.state.lock().unwrap();
        let socket = state.sockets.get_mut::<tcp::Socket>(self.handle);
        if !self.shutdown {
            socket.abort();
        }
        if state.closing.len() == MAX_CLOSING_TCP
            && let Some((_, handle, port)) = state.closing.pop_front()
        {
            state.remove(handle, port);
        }
        state
            .closing
            .push_back((Instant::now() + TCP_CLOSE_TIMEOUT, self.handle, self.port));
        self.stack.wake.notify_one();
    }
}

pub(super) struct UdpSocket {
    stack: Arc<Stack>,
    handle: SocketHandle,
    port: u16,
    capacity: usize,
}

impl UdpSocket {
    pub(super) async fn send(&self, payload: &[u8], address: SocketAddr) -> Result<()> {
        let limit = self.stack.udp_payload_limit(address.ip());
        ensure!(
            payload.len() <= limit.min(self.capacity),
            "UDP datagram exceeds WireGuard payload limit"
        );
        let source = self
            .stack
            .source(address.ip())
            .ok_or_else(|| anyhow!("WireGuard has no address for target family"))?;
        let peer = self
            .stack
            .peer_for(address.ip())
            .ok_or_else(|| anyhow!("WireGuard AllowedIPs excludes target"))?;
        self.stack.wait_peer(peer).await?;
        let metadata = udp::UdpMetadata {
            local_address: Some(source),
            ..address.into()
        };
        poll_fn(|cx| {
            let mut state = self.stack.state.lock().unwrap();
            let socket = state.sockets.get_mut::<udp::Socket>(self.handle);
            match socket.send_slice(payload, metadata) {
                Ok(()) => {
                    self.stack.wake.notify_one();
                    Poll::Ready(Ok(()))
                }
                Err(udp::SendError::BufferFull) => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
                Err(error) => Poll::Ready(Err(error)),
            }
        })
        .await?;
        Ok(())
    }

    pub(super) async fn recv<R>(&self, mut receive: impl FnMut(&[u8], SocketAddr) -> R) -> R {
        poll_fn(|cx| {
            let mut state = self.stack.state.lock().unwrap();
            let socket = state.sockets.get_mut::<udp::Socket>(self.handle);
            match socket.recv() {
                Ok((packet, meta)) => Poll::Ready(receive(packet, meta.endpoint.into())),
                Err(_) => {
                    socket.register_recv_waker(cx.waker());
                    Poll::Pending
                }
            }
        })
        .await
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        self.stack
            .state
            .lock()
            .unwrap()
            .remove(self.handle, self.port);
    }
}
