// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Bounded batches of encrypted WireGuard datagrams.

use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

use tokio::net::UdpSocket;

pub(super) const BATCH_SIZE: usize = 32;

#[cfg(target_os = "linux")]
const GRO_BUFFER_SIZE: usize = 64 * 1024;

pub(super) struct Receiver {
    pub(super) socket: UdpSocket,
    #[cfg(target_os = "linux")]
    state: Option<quinn_udp::UdpSocketState>,
}

impl Receiver {
    pub(super) fn bind(
        bind_socket: impl Fn() -> io::Result<UdpSocket>,
        gro: Option<bool>,
    ) -> io::Result<Self> {
        let socket = bind_socket()?;
        #[cfg(target_os = "linux")]
        let (socket, state) = match gro
            .map(|enabled| configure_gro(&socket, enabled))
            .transpose()
        {
            Ok(state) => (socket, state),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(
                        libc::ENOPROTOOPT
                            | libc::EOPNOTSUPP
                            | libc::ENOSYS
                            | libc::EPERM
                            | libc::EACCES
                    )
                ) =>
            {
                // Quinn may have changed options before setup failed.
                drop(socket);
                (bind_socket()?, None)
            }
            Err(error) => return Err(error),
        };
        #[cfg(not(target_os = "linux"))]
        let _ = gro;
        Ok(Self {
            socket,
            #[cfg(target_os = "linux")]
            state,
        })
    }

    pub(super) fn gro_mode() -> anyhow::Result<Option<bool>> {
        #[cfg(target_os = "linux")]
        {
            match std::env::var_os("NOW_WIREGUARD_UDP_GRO").as_deref() {
                None => Ok(Some(true)),
                Some(value) if value == "0" => Ok(Some(false)),
                Some(value) if value == "1" => Ok(Some(true)),
                Some(_) => anyhow::bail!("NOW_WIREGUARD_UDP_GRO must be 0 or 1"),
            }
        }
        #[cfg(not(target_os = "linux"))]
        Ok(None)
    }

    pub(super) fn uses_gro_buffers(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.state.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        false
    }
}

#[cfg(target_os = "linux")]
fn configure_gro(socket: &UdpSocket, enabled: bool) -> io::Result<quinn_udp::UdpSocketState> {
    // Keep the standard receiver on hosts that block recvmmsg.
    recvmmsg(socket, &mut [])?;
    // Quinn also sets QUIC-specific path MTU options on the shared socket.
    // Restore the existing WireGuard send policy before the socket is used.
    let mut preserve = vec![(libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)];
    if socket.local_addr()?.is_ipv6() {
        preserve.extend([
            (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
            (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG),
        ]);
    }
    let original = preserve
        .into_iter()
        .map(|(level, option)| {
            get_socket_option(socket, level, option).map(|value| (level, option, value))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let state = quinn_udp::UdpSocketState::new(socket.into())?;
    for (level, option, value) in original {
        set_socket_option(socket, level, option, value)?;
    }
    set_socket_option(socket, libc::SOL_UDP, libc::UDP_GRO, enabled.into())?;
    Ok(state)
}

#[cfg(target_os = "linux")]
fn get_socket_option(
    socket: &impl AsRawFd,
    level: libc::c_int,
    option: libc::c_int,
) -> io::Result<libc::c_int> {
    let mut value = 0;
    let mut size = std::mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: value and size are writable for the duration of the call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            level,
            option,
            std::ptr::from_mut(&mut value).cast(),
            &mut size,
        )
    };
    if result == 0 {
        Ok(value)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
pub(super) fn route_mtu(mut source: SocketAddr, endpoint: SocketAddr) -> io::Result<usize> {
    source.set_port(0);
    let socket = std::net::UdpSocket::bind(source)?;
    socket.connect(endpoint)?;
    let (level, option) = if endpoint.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_MTU)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU)
    };
    let mtu = get_socket_option(&socket, level, option)?;
    usize::try_from(mtu).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

#[cfg(target_os = "linux")]
fn set_socket_option(
    socket: &UdpSocket,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    // SAFETY: value is readable for the duration of the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

struct Received {
    source: Option<SocketAddr>,
    buffer: Vec<u8>,
    len: usize,
    stride: usize,
}

pub(super) struct ReceiveBatch {
    packets: Vec<Received>,
    ready: usize,
    next: usize,
    offset: usize,
}

impl ReceiveBatch {
    pub(super) fn new(buffer_size: usize, gro: bool) -> Self {
        #[cfg(target_os = "linux")]
        let (count, buffer_size) = if gro {
            // Reuse the existing per-tunnel receive memory budget for larger
            // buffers. Both positions of the GRO switch use the same layout.
            (BATCH_SIZE * buffer_size / GRO_BUFFER_SIZE, GRO_BUFFER_SIZE)
        } else {
            (BATCH_SIZE, buffer_size)
        };
        #[cfg(not(target_os = "linux"))]
        let count = {
            let _ = gro;
            BATCH_SIZE
        };
        Self {
            packets: (0..count)
                .map(|_| Received {
                    source: None,
                    buffer: vec![0; buffer_size],
                    len: 0,
                    stride: 0,
                })
                .collect(),
            ready: 0,
            next: 0,
            offset: 0,
        }
    }

    pub(super) fn pending(&self) -> bool {
        self.next < self.ready
    }

    pub(super) fn fill(&mut self, receiver: &Receiver, limit: usize) {
        debug_assert!(!self.pending());
        let limit = limit.min(self.packets.len());
        let packets = &mut self.packets[..limit];
        self.ready = receive(receiver, packets);
        self.next = 0;
        self.offset = 0;
    }

    pub(super) fn next(&mut self) -> Option<(SocketAddr, &[u8])> {
        while self.next < self.ready {
            let packet = &self.packets[self.next];
            if let Some(source) = packet.source
                && packet.stride != 0
            {
                let start = self.offset;
                let end = (start + packet.stride).min(packet.len);
                self.offset = end;
                if end == packet.len {
                    self.next += 1;
                    self.offset = 0;
                }
                return Some((source, &packet.buffer[start..end]));
            }
            self.next += 1;
        }
        None
    }
}

fn receive(receiver: &Receiver, packets: &mut [Received]) -> usize {
    let socket = &receiver.socket;
    #[cfg(target_os = "linux")]
    if let Some(state) = &receiver.state {
        return receive_gro(socket, state, packets);
    }
    #[cfg(target_os = "linux")]
    match socket.try_io(tokio::io::Interest::READABLE, || recvmmsg(socket, packets)) {
        Ok(count) => return count,
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {}
        Err(_) => return 0,
    }

    let mut count = 0;
    for packet in packets {
        let Ok((len, source)) = socket.try_recv_from(&mut packet.buffer) else {
            break;
        };
        packet.source = Some(source);
        packet.len = len;
        packet.stride = len;
        count += 1;
    }
    count
}

#[cfg(target_os = "linux")]
fn receive_gro(
    socket: &UdpSocket,
    state: &quinn_udp::UdpSocketState,
    packets: &mut [Received],
) -> usize {
    use std::io::IoSliceMut;

    let mut meta = [quinn_udp::RecvMeta::default(); BATCH_SIZE];
    let limit = packets.len();
    let count = {
        let mut buffers: [IoSliceMut<'_>; BATCH_SIZE] =
            std::array::from_fn(|_| IoSliceMut::new(&mut []));
        for (buffer, packet) in buffers.iter_mut().zip(packets.iter_mut()) {
            *buffer = IoSliceMut::new(&mut packet.buffer);
        }
        socket.try_io(tokio::io::Interest::READABLE, || {
            state.recv(socket.into(), &mut buffers[..limit], &mut meta)
        })
    };
    let Ok(count) = count else {
        return 0;
    };
    for (packet, info) in packets.iter_mut().zip(meta).take(count) {
        // Quinn reports the copied length. A full buffer can be a truncated
        // record and is not a valid complete UDP payload for this path.
        packet.source = (info.len < packet.buffer.len()).then_some(info.addr);
        packet.len = info.len;
        packet.stride = info.stride.min(info.len);
    }
    count
}

#[cfg(target_os = "linux")]
fn recvmmsg(socket: &UdpSocket, packets: &mut [Received]) -> io::Result<usize> {
    use std::mem::zeroed;
    use std::os::fd::AsRawFd;

    let mut addresses: [socket2::SockAddrStorage; BATCH_SIZE] =
        std::array::from_fn(|_| socket2::SockAddrStorage::zeroed());
    // Zero initializes the optional C header fields. The payload and address
    // buffers below are distinct and live for the duration of the syscall.
    let mut messages = [unsafe { zeroed::<libc::mmsghdr>() }; BATCH_SIZE];
    let mut vectors = [unsafe { zeroed::<libc::iovec>() }; BATCH_SIZE];
    for (index, packet) in packets.iter_mut().enumerate() {
        vectors[index] = libc::iovec {
            iov_base: packet.buffer.as_mut_ptr().cast(),
            iov_len: packet.buffer.len(),
        };
        let address = &mut addresses[index];
        let header = &mut messages[index].msg_hdr;
        header.msg_name = std::ptr::from_mut(address).cast();
        header.msg_namelen = address.size_of();
        header.msg_iov = &mut vectors[index];
        header.msg_iovlen = 1;
    }
    let count = loop {
        // SAFETY: the headers point to the initialized iovecs and writable
        // buffers above. The socket is nonblocking and no pointers escape.
        let result = unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                messages.as_mut_ptr(),
                packets.len() as libc::c_uint,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if result >= 0 {
            break result as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    for ((packet, header), address) in packets.iter_mut().zip(messages).zip(addresses).take(count) {
        packet.len = header.msg_len as usize;
        packet.stride = packet.len;
        let len = header.msg_hdr.msg_namelen;
        packet.source = None;
        if header.msg_hdr.msg_flags & libc::MSG_TRUNC == 0 && len > 0 && len <= address.size_of() {
            // SAFETY: recvmmsg returned this source in the address storage
            // of a socket bound as AF_INET or AF_INET6.
            packet.source = unsafe { socket2::SockAddr::new(address, len) }.as_socket();
        }
    }
    Ok(count)
}

struct Datagram {
    destination: SocketAddr,
    buffer: Vec<u8>,
    len: usize,
}

#[derive(Default)]
pub(super) struct SendBatch {
    packets: Vec<Datagram>,
    ready: usize,
}

impl SendBatch {
    pub(super) fn first_destination(&self) -> Option<SocketAddr> {
        (self.ready != 0).then(|| self.packets[0].destination)
    }

    pub(super) fn can_push(&self, destination: SocketAddr) -> bool {
        self.ready < BATCH_SIZE
            && self
                .first_destination()
                .is_none_or(|first| first.is_ipv4() == destination.is_ipv4())
    }

    pub(super) fn push(
        &mut self,
        destination: SocketAddr,
        capacity: usize,
        encrypt: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) {
        debug_assert!(self.can_push(destination));
        if self.ready == self.packets.len() {
            self.packets.push(Datagram {
                destination,
                buffer: Vec::new(),
                len: 0,
            });
        }
        let packet = &mut self.packets[self.ready];
        if packet.buffer.len() < capacity {
            packet.buffer.resize(capacity, 0);
        }
        if let Some(len) = encrypt(&mut packet.buffer) {
            packet.destination = destination;
            packet.len = len;
            self.ready += 1;
        }
    }

    pub(super) async fn flush(&mut self, socket: Option<&UdpSocket>) {
        if let Some(socket) = socket {
            send(socket, &self.packets[..self.ready]).await;
        }
        self.ready = 0;
    }
}

async fn send(socket: &UdpSocket, packets: &[Datagram]) {
    #[cfg(target_os = "linux")]
    let packets = {
        let mut pending = packets;
        let mut use_gso = true;
        while pending.len() > 1 {
            match socket
                .async_io(tokio::io::Interest::WRITABLE, || {
                    sendmmsg(socket, pending, use_gso)
                })
                .await
            {
                Ok(count) => pending = &pending[count..],
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => {
                    if !use_gso {
                        break;
                    }
                    use_gso = false;
                }
                // A failed sendmmsg stopped at its first message. Retry a failed
                // GSO group as individual datagrams without resending its predecessors.
                Err(_) if use_gso && gso_group_len(pending) > 1 => use_gso = false,
                // Match the individual-send behavior on datagram errors, including mixed MTUs.
                Err(_) => pending = &pending[1..],
            }
        }
        pending
    };

    for packet in packets {
        let _ = socket
            .send_to(&packet.buffer[..packet.len], packet.destination)
            .await;
    }
}

#[cfg(target_os = "linux")]
fn gso_group_len(packets: &[Datagram]) -> usize {
    const MIN_SEGMENTS: usize = 4;
    // Stay below the maximum UDP payload even when the configured MTU is large.
    const MAX_PAYLOAD: usize = 65507;
    let first = &packets[0];
    if packets.len() < MIN_SEGMENTS || first.len == 0 {
        return 1;
    }
    let mut len = 1;
    let mut total = first.len;
    for packet in &packets[1..] {
        if packet.len == 0
            || packet.len > first.len
            || packet.destination != first.destination
            || total + packet.len > MAX_PAYLOAD
        {
            break;
        }
        len += 1;
        total += packet.len;
        if packet.len < first.len {
            // The kernel permits a shorter last segment only.
            break;
        }
    }
    if len >= MIN_SEGMENTS { len } else { 1 }
}

#[cfg(target_os = "linux")]
fn sendmmsg(socket: &UdpSocket, packets: &[Datagram], use_gso: bool) -> io::Result<usize> {
    use std::mem::{size_of, zeroed};

    const SEGMENT_BYTES: libc::c_uint = size_of::<u16>() as libc::c_uint;
    // SAFETY: CMSG_SPACE computes the buffer size for a u16 ancillary value.
    const CONTROL_BYTES: usize = unsafe { libc::CMSG_SPACE(SEGMENT_BYTES) } as usize;
    #[repr(C)]
    struct Control {
        align: [libc::cmsghdr; 0],
        bytes: [u8; CONTROL_BYTES],
    }

    let mut addresses: [Option<socket2::SockAddr>; BATCH_SIZE] = std::array::from_fn(|_| None);
    // Zero is a valid initial value for the C headers. All pointers passed to the
    // kernel below refer to the live addresses, control data, iovecs and packets.
    let mut messages = [unsafe { zeroed::<libc::mmsghdr>() }; BATCH_SIZE];
    let mut vectors = [unsafe { zeroed::<libc::iovec>() }; BATCH_SIZE];
    let vectors = &mut vectors[..packets.len()];
    for (vector, packet) in vectors.iter_mut().zip(packets) {
        *vector = libc::iovec {
            iov_base: packet.buffer.as_ptr().cast_mut().cast(),
            iov_len: packet.len,
        };
    }
    // Every message must derive its iovec pointer from this one borrow.
    let vectors_base = vectors.as_mut_ptr();
    let mut controls: [Control; BATCH_SIZE] = std::array::from_fn(|_| Control {
        align: [],
        bytes: [0; CONTROL_BYTES],
    });
    let mut ends = [0; BATCH_SIZE];
    let mut count = 0;
    let mut start = 0;
    while start < packets.len() {
        let first = &packets[start];
        let segments = if use_gso {
            gso_group_len(&packets[start..])
        } else {
            1
        };
        let end = start + segments;

        let address = addresses[count].insert(first.destination.into());
        let header = &mut messages[count].msg_hdr;
        header.msg_name = address.as_ptr().cast_mut().cast();
        header.msg_namelen = address.len();
        // SAFETY: start..end is within the initialized vectors slice.
        header.msg_iov = unsafe { vectors_base.add(start) };
        header.msg_iovlen = segments as _;
        if segments > 1 {
            header.msg_control = controls[count].bytes.as_mut_ptr().cast();
            header.msg_controllen = CONTROL_BYTES as _;
            // SAFETY: The aligned control buffer has space for the header and u16.
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(header);
                (*cmsg).cmsg_len = libc::CMSG_LEN(SEGMENT_BYTES) as _;
                (*cmsg).cmsg_level = libc::IPPROTO_UDP;
                (*cmsg).cmsg_type = libc::UDP_SEGMENT;
                libc::CMSG_DATA(cmsg)
                    .cast::<u16>()
                    .write_unaligned(first.len as u16);
            }
        }
        ends[count] = end;
        count += 1;
        start = end;
    }
    // SAFETY: the initialized headers and their backing storage remain valid
    // for the synchronous syscall. sendmmsg reads the packet data.
    let result = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT,
        )
    };
    if result <= 0 {
        return Err(std::io::Error::last_os_error());
    }
    // sendmmsg counts message descriptors. A GSO descriptor represents multiple datagrams.
    Ok(ends[result as usize - 1])
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn gso_groups_keep_short_tails_and_destinations_separate() {
        let destination = "127.0.0.1:51820".parse().unwrap();
        let mut packets: Vec<_> = [80, 1400, 1400, 1400, 80, 1400, 1400, 1400, 1400]
            .into_iter()
            .map(|len| Datagram {
                destination,
                buffer: Vec::new(),
                len,
            })
            .collect();
        assert_eq!(gso_group_len(&packets), 1);
        assert_eq!(gso_group_len(&packets[1..]), 4);
        assert_eq!(gso_group_len(&packets[5..]), 4);
        packets[3].destination.set_port(51821);
        assert_eq!(gso_group_len(&packets[1..]), 1);
        for packet in &mut packets[1..] {
            packet.destination = destination;
            packet.len = 9000;
        }
        assert_eq!(gso_group_len(&packets[1..]), 7);
    }

    #[tokio::test]
    async fn mixed_batch_continues_after_a_datagram_error() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = receiver.local_addr().unwrap();
        let packets: Vec<_> = [80, 1400, 1400, 1400, 80, 65508, 1400, 1400, 1400, 1400]
            .into_iter()
            .enumerate()
            .map(|(id, len)| Datagram {
                destination,
                buffer: vec![id as u8; len],
                len,
            })
            .collect();
        send(&sender, &packets).await;

        let mut bytes = [0; 1600];
        for packet in packets.iter().filter(|packet| packet.len <= 65507) {
            let (received, source) = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                receiver.recv_from(&mut bytes),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&bytes[..received], packet.buffer);
            assert_eq!(source, sender.local_addr().unwrap());
        }
        assert_eq!(
            receiver.try_recv_from(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn gro_record_can_span_poll_iterations_and_end_with_a_short_datagram() {
        let mut batch = ReceiveBatch::new(9065, true);
        let source = "127.0.0.1:51820".parse().unwrap();
        let packet = &mut batch.packets[0];
        packet.source = Some(source);
        packet.stride = 3;
        packet.len = BATCH_SIZE * packet.stride + 2;
        for (value, segment) in packet.buffer[..packet.len]
            .chunks_mut(packet.stride)
            .enumerate()
        {
            segment.fill(value as u8);
        }
        batch.ready = 1;

        for expected in 0..BATCH_SIZE as u8 {
            assert_eq!(batch.next(), Some((source, &[expected; 3][..])));
        }
        assert!(batch.pending());
        assert_eq!(batch.next(), Some((source, &[BATCH_SIZE as u8; 2][..])));
        assert!(!batch.pending());
        assert_eq!(batch.next(), None);
    }
}
