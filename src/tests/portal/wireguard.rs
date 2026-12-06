// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use base64::{Engine, engine::general_purpose::STANDARD};
use hickory_net::proto::op::{Message, MessageType};
use hickory_net::proto::rr::{RData, Record, RecordType, rdata::A};

use super::*;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "nowhere-wireguard-{}-{:016x}",
            std::process::id(),
            fastrand::u64(..)
        ));
        fs::create_dir(&directory).unwrap();
        Self(directory)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn profile(address: &str, endpoint: &str, allowed: &str) -> String {
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = {address}\nDNS = 10.0.0.53, test\nPostUp = false\n\
         [Peer]\nPublicKey = {}\nEndpoint = {endpoint}\nAllowedIPs = {allowed}\n",
        STANDARD.encode([17; 32]),
        STANDARD.encode([23; 32])
    )
}

#[test]
fn repeated_paths_and_directory_keep_order_and_omit_secrets() {
    let directory = TestDir::new();
    let first = directory.0.join("10 first.conf");
    let second = directory.0.join("20&second.conf");
    fs::write(
        &first,
        profile("10.0.0.2/24", "127.0.0.1:51820", "10.0.0.0/24"),
    )
    .unwrap();
    fs::write(
        &second,
        profile("10.0.0.3/24", "[::1]:51820", "10.0.0.0/24"),
    )
    .unwrap();
    fs::write(directory.0.join("ignore.txt"), "ignored").unwrap();
    let mut url =
        Url::parse("portal://0123456789abcdef0123456789abcdef@127.0.0.1:2000?out=wireguard")
            .unwrap();
    url.query_pairs_mut()
        .append_pair("wg", second.to_str().unwrap())
        .append_pair("wg", directory.0.to_str().unwrap())
        .append_pair("wg-strategy", "leastLoad")
        .append_pair("dns-hijack", "0");

    let parsed = Config::from_url(&url, true).unwrap().unwrap();
    assert_eq!(parsed.profiles.len(), 2);
    assert_eq!(parsed.profiles[0].peers[0].host, "::1");
    assert_eq!(parsed.profiles[1].peers[0].host, "127.0.0.1");
    let portal = crate::Portal::new(url.clone(), crate::common::Logger).unwrap();
    assert!(
        portal
            .inner
            .effective
            .contains("out=wireguard&wg-profiles=2&wg-strategy=leastLoad")
    );
    assert!(
        !portal
            .inner
            .effective
            .contains(directory.0.to_str().unwrap())
    );
    assert!(!portal.inner.effective.contains("0123456789abcdef"));

    url.query_pairs_mut().append_pair("wg-strategy", "random");
    assert!(crate::Portal::new(url, crate::common::Logger).is_err());
    let url = Url::parse("portal://127.0.0.1:2000?wg=missing").unwrap();
    assert!(Config::from_url(&url, false).is_err());
}

#[test]
fn malformed_keys_do_not_appear_in_errors() {
    let key = "SENSITIVE_INVALID_PRIVATE_KEY";
    let valid = profile("10.0.0.2/24", "127.0.0.1:51820", "0.0.0.0/0");
    let config = valid.replacen(&STANDARD.encode([17; 32]), key, 1);
    let error = Profile::parse(&config).err().unwrap();
    assert!(format!("{error:#}").contains("invalid base64 WireGuard key"));
    assert!(!format!("{error:#}").contains(key));
}

#[test]
fn xray_style_least_load_favors_stability_and_least_ping_favors_latest_rtt() {
    let sample = |values: &[Option<u64>]| {
        let mut observation = Observation::default();
        for duration in values {
            observation.record(duration.map(Duration::from_millis));
        }
        observation.score()
    };
    let variable = sample(&[Some(90), Some(10)]);
    let stable = sample(&[Some(30), Some(31)]);
    let failed = sample(&[Some(3), None]);
    assert!(stable.rank(Strategy::LeastLoad) < variable.rank(Strategy::LeastLoad));
    assert!(variable.rank(Strategy::LeastPing) < stable.rank(Strategy::LeastPing));
    for strategy in [
        Strategy::Fallback,
        Strategy::Random,
        Strategy::LeastPing,
        Strategy::LeastLoad,
    ] {
        assert!(stable.rank(strategy) < failed.rank(strategy));
    }
}

#[tokio::test]
async fn udp_first_datagram_selects_a_profile_that_can_send_it() {
    let directory = TestDir::new();
    let mut url = Url::parse("portal://localhost?out=wireguard").unwrap();
    for mtu in [1280, 1420] {
        let path = directory.0.join(format!("{mtu}.conf"));
        let config = profile("fd00::2/128", "127.0.0.1:51820", "fd00::/64");
        let config = config.replace("[Interface]", &format!("[Interface]\nMTU = {mtu}"));
        fs::write(&path, config).unwrap();
        url.query_pairs_mut()
            .append_pair("wg", path.to_str().unwrap());
    }
    let outlet = WireGuard::from_url(&url, true, DialPolicy::default(), None)
        .unwrap()
        .unwrap();
    for tunnel in &outlet.tunnels {
        let stack = Stack::new(&tunnel.profile, tunnel.profile.mtu.unwrap()).unwrap();
        stack.peers.send_modify(|peers| peers[0].ready = true);
        assert!(
            tunnel
                .live
                .set(LiveTunnel {
                    stack,
                    dns: None,
                    dns_peers: Vec::new(),
                })
                .is_ok()
        );
    }

    let target: Target = "[fd00::1]:443".parse().unwrap();
    let budget = Duration::from_secs(1);
    for (size, index) in [(1232, 0), (1233, 1), (1372, 1)] {
        let flow = outlet.open_udp(target.clone(), size, budget).await.unwrap();
        assert!(Arc::ptr_eq(&flow.tunnel, &outlet.tunnels[index]));
    }
    assert!(outlet.open_udp(target, 1373, budget).await.is_err());
}

#[tokio::test]
async fn uses_the_selected_tunnels_cache_and_manual_dns_takes_priority() {
    let url = Url::parse("portal://localhost?dns-hijack=0").unwrap();
    let profile =
        Profile::parse(&profile("10.0.0.2/24", "127.0.0.1:51820", "10.0.0.0/24")).unwrap();
    let make_resolver = |answer| {
        let config = DnsConfig::for_tunnel(&url, &profile.dns).unwrap();
        DnsResolver::for_tunnel(
            config,
            Arc::new(move |server, request| {
                async move {
                    assert_eq!(server, "10.0.0.53:53".parse().unwrap());
                    let mut response = request.clone();
                    response.metadata.message_type = MessageType::Response;
                    if request.queries[0].query_type() == RecordType::A {
                        response.answers.push(Record::from_rdata(
                            request.queries[0].name().clone(),
                            60,
                            RData::A(A(answer)),
                        ));
                    }
                    Ok::<Message, anyhow::Error>(response)
                }
                .boxed()
            }),
        )
        .unwrap()
    };
    let first = LiveTunnel {
        stack: Stack::new(&profile, config::DEFAULT_MTU).unwrap(),
        dns_peers: vec![0],
        dns: Some(make_resolver(Ipv4Addr::new(10, 0, 0, 10))),
    };
    let second = LiveTunnel {
        stack: Stack::new(&profile, config::DEFAULT_MTU).unwrap(),
        dns_peers: vec![0],
        dns: Some(make_resolver(Ipv4Addr::new(10, 0, 0, 20))),
    };
    let manual = make_resolver(Ipv4Addr::new(10, 0, 0, 30));
    let target = "same.test:443".parse().unwrap();
    let policy = DialPolicy::default();
    // Identical upstream address and DNS question must stay isolated across profiles.
    for (tunnel, manual, expected) in [
        (&first, None, "10.0.0.10:443"),
        (&second, None, "10.0.0.20:443"),
        (&first, None, "10.0.0.10:443"),
        (&first, Some(&manual), "10.0.0.30:443"),
        (&second, Some(&manual), "10.0.0.30:443"),
    ] {
        assert_eq!(
            resolve(&policy, &[], manual, tunnel, &target)
                .await
                .unwrap(),
            [expected.parse().unwrap()]
        );
    }

    second
        .dns
        .as_ref()
        .unwrap()
        .lookup_ip("other.test", 443)
        .await
        .unwrap();
    let first_stats = first.dns.as_ref().unwrap().snapshot();
    let second_stats = second.dns.as_ref().unwrap().snapshot();
    let profile = Arc::new(profile);
    let tunnels = [first, second]
        .into_iter()
        .map(|live| {
            let cell = OnceCell::new();
            assert!(cell.set(live).is_ok());
            Arc::new(Tunnel {
                profile: profile.clone(),
                policy: policy.clone(),
                manual_dns: None,
                profile_dns: None,
                stop: CancellationToken::new(),
                live: cell,
                observation: Mutex::new(Observation::default()),
            })
        })
        .collect();
    let outlet = WireGuard {
        tunnels,
        strategy: Strategy::Fallback,
        probe: None,
    };
    let stats = outlet.dns_snapshot().unwrap();
    assert_eq!(stats.queries, first_stats.queries + second_stats.queries);
    assert_eq!(
        stats.cache_hits,
        first_stats.cache_hits + second_stats.cache_hits
    );
    assert_eq!(stats.upstreams, second_stats.upstreams);
    assert_eq!(stats.last_upstream, second_stats.last_upstream);
    assert_eq!(outlet.dns_snapshot().unwrap(), stats);
}
