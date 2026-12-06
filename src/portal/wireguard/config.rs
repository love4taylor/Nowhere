// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use boringtun::x25519::{PublicKey, StaticSecret};
use hickory_net::proto::rr::Name;
use smoltcp::wire::IpCidr;
use url::Url;

use crate::common::{decode_query_component, parse_host_port};

pub(super) const DEFAULT_MTU: usize = 1420;
pub(super) const MAX_MTU: usize = 9000;
const MAX_INTERFACE_ADDRESSES: usize = 8; // Matches the smoltcp build configuration.

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Strategy {
    #[default]
    Fallback,
    Random,
    LeastPing,
    LeastLoad,
}

impl Strategy {
    fn parse(raw: &str) -> Result<Self> {
        Ok(match raw {
            "fallback" => Self::Fallback,
            "random" => Self::Random,
            "leastPing" => Self::LeastPing,
            "leastLoad" => Self::LeastLoad,
            _ => bail!("wg-strategy must be fallback, random, leastPing or leastLoad"),
        })
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Fallback => "fallback",
            Self::Random => "random",
            Self::LeastPing => "leastPing",
            Self::LeastLoad => "leastLoad",
        }
    }
}

pub(super) struct Config {
    pub(super) profiles: Vec<Profile>,
    pub(super) strategy: Strategy,
    pub(super) probe: Option<SocketAddr>,
}

impl Config {
    pub(super) fn from_url(url: &Url, enabled: bool) -> Result<Option<Self>> {
        let mut paths = Vec::new();
        let mut strategy = None;
        let mut probe = None;
        for (name, raw) in url
            .query()
            .unwrap_or_default()
            .split('&')
            .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
            .filter(|(name, _)| matches!(*name, "wg" | "wg-strategy" | "wg-probe"))
        {
            ensure!(enabled, "{name} requires out=wireguard");
            let value = decode_query_component(raw, name)?;
            match name {
                "wg" => {
                    ensure!(!value.is_empty(), "wg requires a .conf file or directory");
                    add_paths(Path::new(&value), &mut paths)?;
                }
                "wg-strategy" => {
                    ensure!(strategy.is_none(), "duplicate wg-strategy");
                    strategy = Some(Strategy::parse(&value)?);
                }
                "wg-probe" => {
                    ensure!(probe.is_none(), "duplicate wg-probe");
                    let addr: SocketAddr = value.parse().context("wg-probe requires IP:port")?;
                    ensure!(
                        addr.port() != 0 && !addr.ip().is_unspecified(),
                        "invalid wg-probe address"
                    );
                    probe = Some(addr);
                }
                _ => unreachable!(),
            }
        }
        if !enabled {
            return Ok(None);
        }

        let mut seen = HashSet::new();
        paths.retain(|path| seen.insert(path.clone()));
        ensure!(
            !paths.is_empty(),
            "out=wireguard requires at least one wg configuration file"
        );
        let profiles = paths
            .iter()
            .map(|path| {
                let contents = fs::read_to_string(path)
                    .with_context(|| format!("read WireGuard configuration {}", path.display()))?;
                Profile::parse(&contents)
                    .with_context(|| format!("WireGuard configuration {}", path.display()))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(Self {
            profiles,
            strategy: strategy.unwrap_or_default(),
            probe,
        }))
    }
}

fn add_paths(path: &Path, paths: &mut Vec<PathBuf>) -> Result<()> {
    let mut files = Vec::new();
    let metadata =
        fs::metadata(path).with_context(|| format!("open wg path {}", path.display()))?;
    if metadata.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?.path();
            if entry
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
                && entry.is_file()
            {
                files.push(entry);
            }
        }
        files.sort_unstable();
        ensure!(
            !files.is_empty(),
            "wg directory {} contains no .conf files",
            path.display()
        );
    } else {
        ensure!(
            metadata.is_file(),
            "wg path {} must be a regular file or directory",
            path.display()
        );
        files.push(path.to_path_buf());
    }
    for file in files {
        paths.push(
            file.canonicalize()
                .with_context(|| format!("canonicalize {}", file.display()))?,
        );
    }
    Ok(())
}

pub(super) struct Profile {
    pub(super) private_key: StaticSecret,
    pub(super) addresses: Vec<IpCidr>,
    pub(super) dns: Vec<IpAddr>,
    pub(super) search: Vec<Name>,
    pub(super) mtu: Option<usize>,
    pub(super) listen_port: u16,
    pub(super) peers: Vec<Peer>,
}

pub(super) struct Peer {
    pub(super) public_key: PublicKey,
    pub(super) preshared_key: Option<[u8; 32]>,
    pub(super) keepalive: Option<u16>,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) allowed: Vec<IpCidr>,
}

#[derive(Default)]
struct PeerFields {
    public_key: Option<[u8; 32]>,
    preshared_key: Option<[u8; 32]>,
    keepalive: Option<u16>,
    endpoint: Option<(String, u16)>,
    allowed: Vec<IpCidr>,
}

impl PeerFields {
    fn set(&mut self, name: &str, value: &str) -> Result<()> {
        match name {
            "publickey" => set(&mut self.public_key, key(value)?)?,
            "presharedkey" => set(&mut self.preshared_key, key(value)?)?,
            "allowedips" => {
                self.allowed
                    .extend(list(value).map(cidr).collect::<Result<Vec<_>>>()?);
            }
            "endpoint" => {
                let endpoint = parse_host_port(value, "WireGuard Endpoint", false)
                    .map_err(|_| anyhow::anyhow!("invalid Endpoint; expected host:port"))?;
                set(&mut self.endpoint, endpoint)?;
            }
            "persistentkeepalive" => {
                let seconds = if value.eq_ignore_ascii_case("off") {
                    0
                } else {
                    value.parse().context("invalid PersistentKeepalive")?
                };
                set(&mut self.keepalive, seconds)?;
            }
            _ => bail!("unsupported [Peer] setting"),
        }
        Ok(())
    }

    fn finish(self, index: usize) -> Result<Peer> {
        let (host, port) = self
            .endpoint
            .with_context(|| format!("missing Endpoint in peer {index}"))?;
        let public_key = self
            .public_key
            .with_context(|| format!("missing PublicKey in peer {index}"))?;
        ensure!(
            !self.allowed.is_empty(),
            "missing AllowedIPs in peer {index}"
        );
        Ok(Peer {
            public_key: PublicKey::from(public_key),
            preshared_key: self.preshared_key.filter(|key| *key != [0; 32]),
            keepalive: self.keepalive.filter(|seconds| *seconds != 0),
            host,
            port,
            allowed: self.allowed,
        })
    }
}

impl Profile {
    #[cfg(target_os = "linux")]
    pub(super) fn minimum_mtu(&self) -> usize {
        minimum_mtu(&self.addresses)
    }

    pub(super) fn parse(input: &str) -> Result<Self> {
        let mut private_key = None;
        let mut addresses = Vec::new();
        let mut dns = Vec::new();
        let mut search = Vec::new();
        let mut mtu = None;
        let mut listen_port = None;
        let mut peers = Vec::new();
        let mut interface = false;
        for (line, text) in input.trim_start_matches('\u{feff}').lines().enumerate() {
            let text = text.split('#').next().unwrap_or_default().trim();
            let parse = || format!("invalid WireGuard configuration at line {}", line + 1);
            if text.is_empty() {
                continue;
            }
            if text.eq_ignore_ascii_case("[Interface]") {
                ensure!(!interface, "duplicate [Interface] at line {}", line + 1);
                interface = true;
                continue;
            }
            ensure!(interface, "expected [Interface] at line {}", line + 1);
            if text.eq_ignore_ascii_case("[Peer]") {
                peers.push(PeerFields::default());
                continue;
            }
            let (name, value) = text.split_once('=').with_context(parse)?;
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if let Some(peer) = peers.last_mut() {
                peer.set(&name, value).with_context(parse)?;
                continue;
            }
            match name.as_str() {
                "privatekey" => {
                    set(&mut private_key, key(value).with_context(parse)?).with_context(parse)?
                }
                "address" => addresses.extend(
                    list(value)
                        .map(cidr)
                        .collect::<Result<Vec<_>>>()
                        .with_context(parse)?,
                ),
                "dns" => {
                    for value in list(value) {
                        match value.parse::<IpAddr>() {
                            Ok(ip) if !ip.is_unspecified() && !ip.is_multicast() => {
                                if !dns.contains(&ip) {
                                    dns.push(ip);
                                }
                            }
                            Ok(_) => bail!("invalid DNS server at line {}", line + 1),
                            Err(_) => {
                                let mut domain = Name::from_ascii(value)
                                    .map_err(|_| anyhow::anyhow!("invalid DNS search domain"))
                                    .with_context(parse)?;
                                domain.set_fqdn(true);
                                if !search.contains(&domain) {
                                    search.push(domain);
                                }
                            }
                        }
                    }
                }
                "mtu" => set(
                    &mut mtu,
                    value
                        .parse::<usize>()
                        .context("invalid MTU")
                        .with_context(parse)?,
                )
                .with_context(parse)?,
                "listenport" => set(
                    &mut listen_port,
                    value
                        .parse::<u16>()
                        .context("invalid ListenPort")
                        .with_context(parse)?,
                )
                .with_context(parse)?,
                // These wg/wg-quick settings are specific to OS-managed interfaces.
                "table" | "fwmark" | "preup" | "postup" | "predown" | "postdown" | "saveconfig" => {
                }
                _ => bail!("unsupported [Interface] setting at line {}", line + 1),
            }
        }
        let private_key = private_key.context("missing PrivateKey")?;
        ensure!(private_key != [0; 32], "PrivateKey must not be all zero");
        let mut seen = HashSet::new();
        addresses.retain(|addr| seen.insert(addr.address()));
        ensure!(
            (1..=MAX_INTERFACE_ADDRESSES).contains(&addresses.len()),
            "expected 1–{MAX_INTERFACE_ADDRESSES} interface addresses"
        );
        ensure!(
            addresses.iter().all(|addr| addr.address().is_unicast()),
            "interface Address must be unicast"
        );
        let minimum = minimum_mtu(&addresses);
        ensure!(
            mtu.is_none_or(|mtu| (minimum..=MAX_MTU).contains(&mtu)),
            "MTU must be in {minimum}..={MAX_MTU}"
        );
        ensure!(!peers.is_empty(), "missing [Peer]");
        let peers: Vec<_> = peers
            .into_iter()
            .enumerate()
            .map(|(index, peer)| peer.finish(index + 1))
            .collect::<Result<_>>()?;
        let mut keys = HashSet::new();
        ensure!(
            peers
                .iter()
                .all(|peer| keys.insert(*peer.public_key.as_bytes())),
            "duplicate peer PublicKey"
        );
        Ok(Self {
            private_key: StaticSecret::from(private_key),
            addresses,
            dns,
            search,
            mtu,
            listen_port: listen_port.unwrap_or_default(),
            peers,
        })
    }
}

fn minimum_mtu(addresses: &[IpCidr]) -> usize {
    if addresses
        .iter()
        .any(|address| matches!(address, IpCidr::Ipv6(_)))
    {
        1280
    } else {
        576
    }
}

fn list(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim)
}

fn set<T>(slot: &mut Option<T>, value: T) -> Result<()> {
    ensure!(slot.is_none(), "duplicate WireGuard setting");
    *slot = Some(value);
    Ok(())
}

fn key(value: &str) -> Result<[u8; 32]> {
    let decoded = STANDARD
        .decode(value)
        .map_err(|_| anyhow::anyhow!("invalid base64 WireGuard key"))?;
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("WireGuard keys must contain 32 bytes"))
}

fn cidr(value: &str) -> Result<IpCidr> {
    let (host, prefix) = value
        .split_once('/')
        .map_or((value, None), |(host, prefix)| (host, Some(prefix)));
    let address: IpAddr = host.parse().context("invalid WireGuard IP address")?;
    let max = if address.is_ipv4() { 32 } else { 128 };
    let prefix = prefix
        .map(str::parse::<u8>)
        .transpose()
        .context("invalid WireGuard CIDR prefix")?
        .unwrap_or(max);
    ensure!(prefix <= max, "invalid WireGuard CIDR prefix");
    Ok(IpCidr::new(address.into(), prefix))
}
