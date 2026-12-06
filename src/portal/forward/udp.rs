// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! UDP socket setup and whole-datagram relay across stream and QUIC transports.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use tokio::sync::{Notify, oneshot};
use tokio_util::sync::CancellationToken;

use crate::common::dns::{DnsResolver, DnsSocket};
use crate::common::{OutboundUdpSocket, UdpSendState};
use crate::portal::egress;
use crate::portal::wireguard::WireGuardUdp;
use crate::protocol::{SetupResult, Target, UDP_PACKET_MAX, decode_target};
use crate::vector::{ReceivedUdpPacket, UdpTunnel, UdpTunnelReceiver};

use super::{ActiveFlow, Forwarder, Incoming, Outlet};

impl Forwarder {
    async fn open_udp_target(&self, first: Option<(Target, usize)>) -> Result<UdpTarget> {
        match &self.outbound {
            Outlet::Network(dialer) => dialer
                .open_udp(self.runtime.udp_dial_timeout)
                .await
                .map(UdpTarget::Network),
            Outlet::Egress(registry) => tokio::time::timeout(
                crate::common::flow_setup_timeout(),
                egress::open_udp(registry, self.stats.clone(), self.runtime.handshake_timeout),
            )
            .await
            .context("Egress UDP setup timeout")?
            .map(UdpTarget::Tunnel),
            Outlet::WireGuard(outlet) => {
                let (target, size) = first.context("WireGuard UDP requires its first datagram")?;
                outlet
                    .open_udp(target, size, self.runtime.udp_dial_timeout)
                    .await
                    .map(UdpTarget::WireGuard)
            }
        }
    }

    pub(super) async fn udp(
        &self,
        mut incoming: Incoming,
        cancel: CancellationToken,
    ) -> Result<()> {
        let mut target = None;
        if !matches!(self.outbound, Outlet::WireGuard(_))
            && !self.dns.as_ref().is_some_and(|dns| dns.hijack_enabled())
        {
            let dialed = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                _ = self.shutdown.cancelled() => return Ok(()),
                closed = incoming.closed() => { closed?; return Ok(()); },
                result = self.open_udp_target(None) => result,
            };
            match dialed {
                Ok(dialed) => target = Some(dialed),
                Err(error) => {
                    let _ = incoming
                        .result(
                            error
                                .downcast_ref::<crate::vector::OpenFlowError>()
                                .and_then(|e| e.setup_result())
                                .unwrap_or(SetupResult::DialFailed),
                        )
                        .await;
                    return Err(error);
                }
            }
        }
        if let Incoming::Quic { connection, .. } = &incoming
            && connection.connection.max_datagram_size().is_none()
        {
            incoming.result(SetupResult::InternalError).await?;
            return Err(crate::vector::OpenFlowError::Setup(SetupResult::InternalError).into());
        }
        let pending = match &incoming {
            Incoming::Quic {
                connection, send, ..
            } => {
                let id = connection.flow_id(u64::from(send.id()))?;
                Some(connection.register(id)?)
            }
            _ => None,
        };
        incoming.result(SetupResult::Ready).await?;
        let mut input =
            incoming.into_udp(self.stats.clone(), self.runtime.handshake_timeout, pending)?;
        input.activate();
        let _active = ActiveFlow::new(self.stats.clone(), true);
        let input_cancel = input.cancellation();
        let mut target_buffer = Vec::new();
        let result = relay_udp(
            self,
            &mut input,
            &mut target,
            cancel,
            input_cancel,
            &mut target_buffer,
        )
        .await;
        input.close().await;
        if let Some(UdpTarget::Tunnel(tunnel)) = &mut target {
            tunnel.close().await;
        }
        result
    }
}

enum UdpTarget {
    Network(OutboundUdpSocket),
    Tunnel(UdpTunnel),
    WireGuard(WireGuardUdp),
}

enum TargetSender<'a> {
    Network(&'a OutboundUdpSocket),
    Tunnel(&'a mut crate::vector::UdpTunnelSender),
    WireGuard(&'a WireGuardUdp),
}

enum TargetReceiver<'a> {
    Network(&'a OutboundUdpSocket),
    Tunnel(&'a mut crate::vector::UdpTunnelReceiver),
    WireGuard(&'a WireGuardUdp),
}

impl UdpTarget {
    fn split_mut(&mut self) -> (TargetSender<'_>, TargetReceiver<'_>) {
        match self {
            Self::Network(socket) => (
                TargetSender::Network(socket),
                TargetReceiver::Network(socket),
            ),
            Self::Tunnel(tunnel) => {
                let (s, r) = tunnel.split_mut();
                (TargetSender::Tunnel(s), TargetReceiver::Tunnel(r))
            }
            Self::WireGuard(socket) => (
                TargetSender::WireGuard(socket),
                TargetReceiver::WireGuard(socket),
            ),
        }
    }
}

impl TargetSender<'_> {
    async fn send(&mut self, payload: &[u8], state: &mut UdpSendState) -> Result<bool> {
        match self {
            Self::Network(socket) => Ok(socket.send(payload, state).await),
            Self::Tunnel(sender) => sender.send(payload).await,
            Self::WireGuard(socket) => Ok(socket.send(payload).await),
        }
    }
}

impl TargetReceiver<'_> {
    async fn recv(&mut self, buffer: &mut Vec<u8>) -> Result<Option<ReceivedUdpPacket>> {
        match self {
            Self::Network(socket) => {
                *buffer = Vec::new();
                socket.recv_into(buffer).await?;
                Ok(Some(ReceivedUdpPacket::Buffered(0..buffer.len())))
            }
            Self::Tunnel(receiver) => receiver.recv_into(buffer).await,
            Self::WireGuard(socket) => {
                socket.recv_into(buffer).await?;
                Ok(Some(ReceivedUdpPacket::Buffered(0..buffer.len())))
            }
        }
    }
}

async fn relay_udp(
    forward: &Forwarder,
    input: &mut UdpTunnel,
    target: &mut Option<UdpTarget>,
    cancel: CancellationToken,
    input_cancel: CancellationToken,
    target_buffer: &mut Vec<u8>,
) -> Result<()> {
    let (send, recv) = input.split_mut();
    let resolver = forward.dns.as_ref().filter(|dns| dns.hijack_enabled());
    let dns = resolver.map(|dns| dns.open_udp());
    let dns = resolver.map(|resolver| resolver.as_ref()).zip(dns.as_ref());
    let activity = Notify::new();
    // The upload side opens the outlet while the download side can already send DNS replies.
    let (receiver_tx, mut receiver_rx) = oneshot::channel();
    let (cancel_tx, cancel_rx) = oneshot::channel::<CancellationToken>();
    let mut input_buffer = Vec::new();
    let upload = async {
        let wireguard = matches!(forward.outbound, Outlet::WireGuard(_));
        let mut state = UdpSendState::default();
        let mut first = None;
        let mut queued: VecDeque<(ReceivedUdpPacket, Vec<u8>)> = VecDeque::new();
        let mut queued_bytes = 0;
        while target.is_none() {
            let (packet, buffer) = if let Some((packet, buffer)) = queued.pop_front() {
                queued_bytes -= packet.len();
                (packet, buffer)
            } else {
                let Some(packet) =
                    next_outbound(forward, recv, &mut input_buffer, dns, &activity).await?
                else {
                    return Ok(());
                };
                (packet, std::mem::take(&mut input_buffer))
            };
            let payload = packet.payload(&buffer);
            let destination = if wireguard {
                let Ok((target, offset)) = decode_target(payload) else {
                    continue;
                };
                Some((target, payload.len() - offset))
            } else {
                None
            };
            let dial = forward.open_udp_target(destination);
            tokio::pin!(dial);
            // Leave traffic in the carrier during WireGuard setup unless we need to serve
            // host-side DNS. In that case queue ordinary packets and stop at the limits.
            let result = loop {
                tokio::select! {
                    biased;
                    result = &mut dial => break result,
                    packet = recv.recv_into(&mut input_buffer),
                    if !wireguard || (dns.is_some() && queued.len() < 16 && queued_bytes < UDP_PACKET_MAX) => {
                        let Some(packet) = packet? else { return Ok(()) };
                        if !intercept_udp(forward, dns, &activity, packet.payload(&input_buffer)).await
                            && wireguard
                        {
                            queued_bytes += packet.len();
                            queued.push_back((packet, std::mem::take(&mut input_buffer)));
                        }
                    }
                }
            };
            match result {
                Ok(dialed) => {
                    *target = Some(dialed);
                    first = Some((packet, buffer));
                }
                Err(error) if wireguard => {
                    forward
                        .logger
                        .error(format_args!("WireGuard UDP setup failed: {error:#}"));
                }
                Err(_) => break,
            }
        }
        let Some(target) = target.as_mut() else {
            while next_outbound(forward, recv, &mut input_buffer, dns, &activity)
                .await?
                .is_some()
            {}
            return Ok(());
        };
        if let UdpTarget::Tunnel(tunnel) = target {
            let _ = cancel_tx.send(tunnel.cancellation());
        }
        let (mut target_send, target_recv) = target.split_mut();
        let _ = receiver_tx.send(target_recv);
        for (packet, buffer) in first.into_iter().chain(queued) {
            let payload = packet.payload(&buffer);
            if target_send.send(payload, &mut state).await? {
                record_udp_upload(forward, &activity, payload.len());
            }
        }
        while let Some(packet) =
            next_outbound(forward, recv, &mut input_buffer, dns, &activity).await?
        {
            let payload = packet.payload(&input_buffer);
            if target_send.send(payload, &mut state).await? {
                record_udp_upload(forward, &activity, payload.len());
            }
        }
        Ok(())
    };
    let download = async {
        let mut receiver: Option<TargetReceiver<'_>> = None;
        loop {
            tokio::select! {
                ready = &mut receiver_rx, if receiver.is_none() => {
                    let Ok(ready) = ready else { return Ok(()) };
                    receiver = Some(ready);
                },
                result = async { receiver.as_mut().unwrap().recv(target_buffer).await },
                if receiver.is_some() => {
                    let Some(packet) = result? else {
                        return Ok::<_, anyhow::Error>(());
                    };
                    send_udp_reply(forward, send, &activity, packet.payload(target_buffer)).await?;
                },
                result = async {
                    match &dns {
                        Some((_, dns)) => dns.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    send_udp_reply(forward, send, &activity, &result?).await?;
                }
            }
        }
    };
    let target_cancel = async {
        match cancel_rx.await {
            Ok(cancel) => cancel.cancelled().await,
            Err(_) => std::future::pending().await,
        }
    };
    tokio::pin!(upload);
    tokio::pin!(download);
    tokio::pin!(target_cancel);
    let idle = tokio::time::sleep(forward.runtime.udp_idle_timeout);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = forward.shutdown.cancelled() => return Ok(()),
            _ = input_cancel.cancelled() => return Ok(()),
            _ = &mut target_cancel => return Ok(()),
            result = &mut upload => return result,
            result = &mut download => return result,
            _ = activity.notified() => idle.as_mut().reset(
                tokio::time::Instant::now() + forward.runtime.udp_idle_timeout,
            ),
            _ = &mut idle => return Ok(()),
        }
    }
}

async fn next_outbound(
    forward: &Forwarder,
    receiver: &mut UdpTunnelReceiver,
    buffer: &mut Vec<u8>,
    dns: Option<(&DnsResolver, &DnsSocket)>,
    activity: &Notify,
) -> Result<Option<ReceivedUdpPacket>> {
    while let Some(packet) = receiver.recv_into(buffer).await? {
        if !intercept_udp(forward, dns, activity, packet.payload(buffer)).await {
            return Ok(Some(packet));
        }
    }
    Ok(None)
}

async fn intercept_udp(
    forward: &Forwarder,
    dns: Option<(&DnsResolver, &DnsSocket)>,
    activity: &Notify,
    payload: &[u8],
) -> bool {
    if let Some(rate) = &forward.rate {
        rate.wait_read(payload.len() as i64).await;
    }
    if let Some((resolver, dns)) = dns
        && let Ok((address, offset)) = decode_target(payload)
        && resolver.hijacks(&address)
    {
        if dns.send(&payload[..offset], &payload[offset..]) {
            record_udp_upload(forward, activity, payload.len());
        }
        return true;
    }
    false
}

fn record_udp_upload(forward: &Forwarder, activity: &Notify, size: usize) {
    forward
        .stats
        .udp_upload_bytes
        .fetch_add(size as u64, Ordering::Relaxed);
    activity.notify_one();
}

async fn send_udp_reply(
    forward: &Forwarder,
    sender: &mut crate::vector::UdpTunnelSender,
    activity: &Notify,
    payload: &[u8],
) -> Result<()> {
    if let Some(rate) = &forward.rate {
        rate.wait_write(payload.len() as i64).await;
    }
    if sender.send(payload).await? {
        forward
            .stats
            .udp_download_bytes
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        activity.notify_one();
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/portal/forward/udp.rs"]
mod tests;
