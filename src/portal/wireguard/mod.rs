// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Portal WireGuard outlet. Each profile owns its routes, sockets and DNS cache.

mod config;
mod dns;
mod peer;
mod stack;
mod udp;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::{collections::VecDeque, future::Future};

use anyhow::{Context, Result, anyhow, bail, ensure};
use futures_util::FutureExt;
use hickory_net::proto::rr::Name;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::OnceCell;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::common::dns::{DnsConfig, DnsResolver, DnsSocket};
use crate::common::{AddressPreference, DialPolicy, dial_tcp_candidates};
use crate::protocol::{
    TARGET_MAX_ENCODED_LEN, Target, UDP_PACKET_MAX, decode_target, encode_target_into,
};
use crate::telemetry::DnsSnapshot;
use crate::vector::{BoxReader, BoxWriter};

use config::{Config, Profile, Strategy};
use stack::{MAX_IPV4_UDP_PAYLOAD, Stack, UdpSocket};

const PROBE_INTERVAL: Duration = Duration::from_secs(15);
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_SAMPLES: usize = 8;

pub(crate) struct WireGuard {
    tunnels: Vec<Arc<Tunnel>>,
    strategy: Strategy,
    probe: Option<SocketAddr>,
}

struct Tunnel {
    profile: Arc<Profile>,
    policy: DialPolicy,
    manual_dns: Option<Arc<DnsResolver>>,
    profile_dns: Option<DnsConfig>,
    stop: CancellationToken,
    live: OnceCell<LiveTunnel>,
    observation: Mutex<Observation>,
}

struct LiveTunnel {
    stack: Arc<Stack>,
    dns: Option<Arc<DnsResolver>>,
    dns_peers: Vec<usize>,
}

impl WireGuard {
    pub(crate) fn from_url(
        url: &Url,
        enabled: bool,
        policy: DialPolicy,
        manual_dns: Option<Arc<DnsResolver>>,
    ) -> Result<Option<Arc<Self>>> {
        let Some(config) = Config::from_url(url, enabled)? else {
            return Ok(None);
        };
        Ok(Some(Arc::new(Self {
            tunnels: config
                .profiles
                .into_iter()
                .map(|mut profile| {
                    let profile_dns = if manual_dns.is_none() {
                        profile.dns.retain(|ip| {
                            let address = smoltcp::wire::IpAddress::from(*ip);
                            profile
                                .addresses
                                .iter()
                                .any(|local| local.address().version() == address.version())
                                && profile
                                    .peers
                                    .iter()
                                    .flat_map(|peer| &peer.allowed)
                                    .any(|cidr| cidr.contains_addr(&address))
                        });
                        // Validate options once at startup, including profiles with no DNS routes.
                        let dns = DnsConfig::for_tunnel(url, &profile.dns)?;
                        (!profile.dns.is_empty()).then_some(dns)
                    } else {
                        None
                    };
                    Ok(Arc::new(Tunnel {
                        profile: Arc::new(profile),
                        policy: policy.clone(),
                        manual_dns: manual_dns.clone(),
                        profile_dns,
                        stop: CancellationToken::new(),
                        live: OnceCell::new(),
                        observation: Mutex::new(Observation::default()),
                    }))
                })
                .collect::<Result<_>>()?,
            strategy: config.strategy,
            probe: config.probe,
        })))
    }

    pub(crate) fn effective(&self) -> String {
        format!(
            "&wg-profiles={}&wg-strategy={}",
            self.tunnels.len(),
            self.strategy.name()
        )
    }

    pub(crate) fn dns_snapshot(&self) -> Option<DnsSnapshot> {
        let resolvers = self
            .tunnels
            .iter()
            .filter_map(|tunnel| tunnel.live.get().and_then(|live| live.dns.as_ref()));
        let latest = resolvers.clone().max_by_key(|dns| dns.last_reply_order())?;
        let mut snapshot = latest.snapshot();
        for dns in resolvers.filter(|dns| !Arc::ptr_eq(dns, latest)) {
            snapshot.add_resolver_counts(&dns.snapshot());
        }
        Some(snapshot)
    }

    pub(crate) fn start(&self, shutdown: &CancellationToken) {
        for tunnel in &self.tunnels {
            let tunnel = Arc::downgrade(tunnel);
            let stop = shutdown.clone();
            let probe = self.probe;
            let observe = self.tunnels.len() > 1 || probe.is_some();
            tokio::spawn(async move {
                loop {
                    let Some(tunnel) = tunnel.upgrade() else {
                        break;
                    };
                    let started = Instant::now();
                    let work = async {
                        let live = tunnel.live().await?;
                        if observe {
                            live.probe(probe).await?;
                        }
                        anyhow::Ok(())
                    };
                    let result = tokio::select! {
                        _ = stop.cancelled() => break,
                        result = timeout(PROBE_TIMEOUT, work) => result,
                    };
                    if observe {
                        tunnel
                            .observation
                            .lock()
                            .unwrap()
                            .record(matches!(result, Ok(Ok(()))).then(|| started.elapsed()));
                    } else if matches!(result, Ok(Ok(()))) {
                        break;
                    }
                    drop(tunnel);
                    tokio::select! {
                        _ = stop.cancelled() => break,
                        _ = tokio::time::sleep(PROBE_INTERVAL) => {}
                    }
                }
            });
        }
    }

    fn ordered(&self) -> Vec<usize> {
        let mut scores: Vec<_> = self
            .tunnels
            .iter()
            .enumerate()
            .map(|(index, tunnel)| (index, tunnel.observation.lock().unwrap().score()))
            .collect();
        if self.strategy == Strategy::Random {
            fastrand::shuffle(&mut scores);
        }
        scores.sort_by_key(|(_, score)| score.rank(self.strategy));
        scores.into_iter().map(|(index, _)| index).collect()
    }

    async fn try_tunnels<T, F: Future<Output = Result<T>> + Send>(
        &self,
        budget: Duration,
        mut attempt: impl FnMut(Arc<Tunnel>, Instant) -> F,
    ) -> Result<T> {
        let deadline = Instant::now()
            .checked_add(budget)
            .context("WireGuard dial timeout exceeds timer limit")?;
        let order = self.ordered();
        let mut last_error = anyhow!("no WireGuard tunnel");
        for (position, &index) in order.iter().enumerate() {
            let now = Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            let attempt_deadline = now + remaining / (order.len() - position) as u32;
            match timeout_at(
                attempt_deadline,
                attempt(self.tunnels[index].clone(), attempt_deadline),
            )
            .await
            {
                Ok(Ok(output)) => return Ok(output),
                Ok(Err(error)) => last_error = error,
                Err(_) => last_error = anyhow!("WireGuard profile {} dial timed out", index + 1),
            }
        }
        Err(last_error)
    }

    pub(crate) async fn dial_tcp(
        &self,
        target: &Target,
        budget: Duration,
    ) -> Result<(BoxReader, BoxWriter)> {
        self.try_tunnels(budget, |tunnel, deadline| async move {
            let live = tunnel.live().await?;
            if let Some(dns) = live.dns.as_ref().filter(|dns| dns.hijacks(target)) {
                live.stack.ready(&live.dns_peers).await?;
                return Ok(split(dns.open_tcp()?));
            }
            let addresses = tunnel.resolve(live, target).await?;
            let connect = |address| live.stack.connect(address);
            let stream = dial_tcp_candidates(&tunnel.policy, addresses, deadline, connect).await?;
            Ok(split(stream))
        })
        .await
    }

    pub(crate) async fn open_udp(
        &self,
        target: Target,
        payload_size: usize,
        budget: Duration,
    ) -> Result<WireGuardUdp> {
        let target = &target;
        self.try_tunnels(budget, |tunnel, deadline| async move {
            let live = tunnel.live().await?;
            let hijack = live.dns.as_ref().filter(|dns| dns.hijacks(target));
            let first = if hijack.is_some() {
                live.stack.ready(&live.dns_peers).await?;
                None
            } else {
                let mut addresses = tunnel.resolve(live, target).await?;
                addresses
                    .retain(|address| payload_size <= live.stack.udp_payload_limit(address.ip()));
                ensure!(
                    !addresses.is_empty(),
                    "UDP datagram exceeds WireGuard payload limit"
                );
                let ready = |address: SocketAddr| async move {
                    let peer = live
                        .stack
                        .peer_for(address.ip())
                        .context("WireGuard AllowedIPs excludes target")?;
                    live.stack.wait_peer(peer).await?;
                    Ok(address)
                };
                Some((
                    target.clone(),
                    dial_tcp_candidates(&tunnel.policy, addresses, deadline, ready).await?,
                ))
            };
            Ok(WireGuardUdp {
                tunnel: tunnel.clone(),
                socket: live.stack.open_udp(MAX_IPV4_UDP_PAYLOAD)?,
                dns: live.dns.as_ref().map(|dns| dns.open_udp()),
                first: Mutex::new(first),
                budget,
            })
        })
        .await
    }
}

impl Tunnel {
    async fn live(&self) -> Result<&LiveTunnel> {
        self.live
            .get_or_try_init(|| async {
                let peers = peer::Peers::prepare(&self.profile, &self.policy).await?;
                let stack = Stack::new(&self.profile, peers.mtu)?;
                let dns = if let Some(config) = &self.profile_dns {
                    let route = stack.clone();
                    Some(DnsResolver::for_tunnel(
                        config.clone(),
                        Arc::new(move |address, request| {
                            let route = route.clone();
                            async move { dns::exchange(&route, address, request).await }.boxed()
                        }),
                    )?)
                } else {
                    None
                };
                peers.start(
                    self.profile.clone(),
                    stack.clone(),
                    self.policy.clone(),
                    self.stop.clone(),
                );
                let mut dns_peers = Vec::new();
                if dns.is_some() {
                    for peer in self
                        .profile
                        .dns
                        .iter()
                        .filter_map(|address| stack.peer_for(*address))
                    {
                        if !dns_peers.contains(&peer) {
                            dns_peers.push(peer);
                        }
                    }
                }
                Ok(LiveTunnel {
                    stack,
                    dns,
                    dns_peers,
                })
            })
            .await
    }

    async fn resolve(&self, live: &LiveTunnel, target: &Target) -> Result<Vec<SocketAddr>> {
        if matches!(target, Target::Domain { .. }) && live.dns.is_some() {
            // The DNS transaction timeout starts after the initial tunnel handshake.
            live.stack.ready(&live.dns_peers).await?;
        }
        resolve(
            &self.policy,
            &self.profile.search,
            self.manual_dns.as_ref(),
            live,
            target,
        )
        .await
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl LiveTunnel {
    async fn probe(&self, target: Option<SocketAddr>) -> Result<()> {
        if let Some(address) = target {
            self.stack.connect(address).await?;
            return Ok(());
        }
        if let Some(dns) = &self.dns {
            self.stack.ready(&self.dns_peers).await?;
            return dns.probe_route().await;
        }
        let addresses: Vec<_> = [
            SocketAddr::from(([1, 1, 1, 1], 443)),
            "[2606:4700:4700::1111]:443".parse().unwrap(),
        ]
        .into_iter()
        .filter(|address| self.stack.routes_to(address.ip()))
        .collect();
        if !addresses.is_empty() {
            dial_tcp_candidates(
                &DialPolicy::default(),
                addresses,
                Instant::now() + PROBE_TIMEOUT,
                |address| self.stack.connect(address),
            )
            .await?;
            return Ok(());
        }
        self.stack.probe_handshake().await
    }
}

async fn resolve(
    policy: &DialPolicy,
    search: &[Name],
    manual: Option<&Arc<DnsResolver>>,
    live: &LiveTunnel,
    target: &Target,
) -> Result<Vec<SocketAddr>> {
    let addresses = match target {
        Target::Ip(address) => vec![*address],
        Target::Domain { host, port } => match manual.or(live.dns.as_ref()) {
            Some(dns) => {
                let mut addresses = Vec::new();
                if manual.is_none() && !host.contains('.') {
                    let hostname = Name::from_ascii(host)?;
                    for domain in search {
                        let Ok(name) = hostname.clone().append_domain(domain) else {
                            continue;
                        };
                        if let Ok(addrs) = dns.lookup_ip(&name.to_ascii(), *port).await {
                            addresses = addrs;
                            break;
                        }
                    }
                }
                if addresses.is_empty() {
                    dns.lookup_ip(host, *port).await?
                } else {
                    addresses
                }
            }
            None => bail!(
                "WireGuard domain target requires manual DNS or a routed DNS server in the profile"
            ),
        },
    };
    let mut addresses: Vec<_> = addresses
        .into_iter()
        .filter(|address| live.stack.routes_to(address.ip()))
        .collect();
    match policy.preference() {
        AddressPreference::Default => {}
        AddressPreference::Ipv4 => addresses.sort_by_key(|address| !address.is_ipv4()),
        AddressPreference::Ipv6 => addresses.sort_by_key(|address| !address.is_ipv6()),
    }
    ensure!(!addresses.is_empty(), "no WireGuard route to target");
    Ok(addresses)
}

fn split(stream: impl AsyncRead + AsyncWrite + Send + 'static) -> (BoxReader, BoxWriter) {
    let (reader, writer) = tokio::io::split(stream);
    (Box::pin(reader), Box::pin(writer))
}

pub(crate) struct WireGuardUdp {
    tunnel: Arc<Tunnel>,
    socket: UdpSocket,
    dns: Option<DnsSocket>,
    first: Mutex<Option<(Target, SocketAddr)>>,
    budget: Duration,
}

impl WireGuardUdp {
    pub(crate) async fn send(&self, datagram: &[u8]) -> bool {
        if datagram.len() > UDP_PACKET_MAX {
            return false;
        }
        let Ok((target, offset)) = decode_target(datagram) else {
            return false;
        };
        let live = self
            .tunnel
            .live
            .get()
            .expect("initialized WireGuard outlet");
        if let Some(dns) = &self.dns
            && live
                .dns
                .as_ref()
                .is_some_and(|resolver| resolver.hijacks(&target))
        {
            return dns.send(&datagram[..offset], &datagram[offset..]);
        }

        let first = self.first.lock().unwrap().take();
        timeout(self.budget, async {
            let addresses = match first {
                Some((initial, address)) if initial == target => vec![address],
                _ => self.tunnel.resolve(live, &target).await?,
            };
            for address in addresses {
                if self.socket.send(&datagram[offset..], address).await.is_ok() {
                    return Ok(());
                }
            }
            Err(anyhow!("WireGuard UDP send failed"))
        })
        .await
        .is_ok_and(|result| result.is_ok())
    }

    pub(crate) async fn recv_into(&self, output: &mut Vec<u8>) -> Result<()> {
        let recv = async {
            loop {
                let received = self
                    .socket
                    .recv(|body, source| {
                        let mut header = [0; TARGET_MAX_ENCODED_LEN];
                        let Ok(size) = Target::ip(source)
                            .and_then(|target| encode_target_into(&target, &mut header))
                        else {
                            return false;
                        };
                        if size + body.len() > UDP_PACKET_MAX {
                            return false;
                        }
                        output.clear();
                        output.reserve(size + body.len());
                        output.extend_from_slice(&header[..size]);
                        output.extend_from_slice(body);
                        true
                    })
                    .await;
                if received {
                    return Ok(());
                }
            }
        };
        tokio::select! {
            result = recv => result,
            result = async {
                match &self.dns {
                    Some(dns) => dns.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                *output = result?;
                Ok(())
            },
        }
    }
}

#[derive(Default)]
struct Observation(VecDeque<Option<Duration>>);

impl Observation {
    fn record(&mut self, sample: Option<Duration>) {
        if self.0.len() == PROBE_SAMPLES {
            self.0.pop_front();
        }
        self.0.push_back(sample);
    }

    fn score(&self) -> Score {
        let latest = self.0.back().copied();
        let (latency, jitter) = if latest.flatten().is_some() {
            let samples: Vec<_> = self
                .0
                .iter()
                .flatten()
                .map(|value| value.as_micros() as f64)
                .collect();
            let mean = samples.iter().sum::<f64>() / samples.len() as f64;
            let deviation = (samples
                .iter()
                .map(|value| (value - mean).powi(2))
                .sum::<f64>()
                / samples.len() as f64)
                .sqrt();
            (mean as u64, deviation as u64)
        } else {
            (0, 0)
        };
        Score {
            latest,
            latency,
            jitter,
            failures: self.0.iter().filter(|sample| sample.is_none()).count(),
            samples: self.0.len(),
        }
    }
}

struct Score {
    latest: Option<Option<Duration>>,
    latency: u64,
    jitter: u64,
    failures: usize,
    samples: usize,
}

impl Score {
    fn rank(&self, strategy: Strategy) -> (u8, u64, u64, usize, std::cmp::Reverse<usize>) {
        let state = match self.latest {
            Some(Some(_)) => 0,
            None if matches!(strategy, Strategy::Fallback | Strategy::Random) => 0,
            None => 1,
            Some(None) => 2,
        };
        let (first, second, failures, samples) = match strategy {
            Strategy::Fallback | Strategy::Random => (0, 0, 0, 0),
            Strategy::LeastPing => (
                self.latest
                    .flatten()
                    .map_or(0, |rtt| rtt.as_micros() as u64),
                0,
                0,
                0,
            ),
            Strategy::LeastLoad => (self.jitter, self.latency, self.failures, self.samples),
        };
        (state, first, second, failures, std::cmp::Reverse(samples))
    }
}

#[cfg(test)]
#[path = "../../tests/portal/wireguard.rs"]
mod tests;
