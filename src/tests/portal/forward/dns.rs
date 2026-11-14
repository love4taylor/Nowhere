// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Authenticated TLS/QUIC port-53 interception across every fixed outlet.

use hickory_net::proto::op::{Message, Query};
use hickory_net::proto::rr::{Name, RecordType};
use tokio::time::Instant;

use crate::protocol::{decode_target, test_support::addressed_datagram};

use super::*;

#[tokio::test]
async fn hijacks_tcp_udp_ipv4_ipv6_domain_53_over_tls_quic_even_with_socks_or_offline_egress() {
    let server = crate::common::dns::tests::TestServer::new("https").await;
    let (echo_address, echo) = udp_echo().await;
    let ordinary = addressed_datagram(&echo_address, b"ordinary UDP");
    for out in ["direct", "127.0.0.1:1", "egress"] {
        for morph in [false, true] {
            let resolver = server.resolver(&[]);
            let h = Harness::configured_inner(out, morph, "127.0.0.1", |inner| {
                Arc::get_mut(&mut inner.forward).unwrap().dns = Some(resolver);
            })
            .await;
            for net in ["tcp", "udp"] {
                let client = h.client(net, morph);
                let mut udp = crate::vector::udp_flow::open_udp(client.clone())
                    .await
                    .unwrap();
                if out != "direct" {
                    // A failed or pending outlet must leave DNS available on this flow.
                    assert!(udp.send(&ordinary).await.unwrap());
                }
                for target in [
                    "192.0.2.53:53",
                    "[2001:db8::53]:53",
                    "must-not-resolve.invalid:53",
                ] {
                    let target: Target = target.parse().unwrap();
                    let mut query = Message::query();
                    query.metadata.id = 0xabcd;
                    query.metadata.recursion_desired = true;
                    query.queries.push(Query::query(
                        Name::from_ascii("hijack.test.").unwrap(),
                        RecordType::A,
                    ));
                    let wire = query.to_vec().unwrap();
                    let mut tcp = client.open_tcp(&target).await.unwrap();
                    tcp.write_u16(wire.len() as u16).await.unwrap();
                    tcp.write_all(&wire).await.unwrap();
                    let size = tokio::time::timeout(Duration::from_secs(2), tcp.read_u16())
                        .await
                        .unwrap()
                        .unwrap();
                    let mut response = vec![0; size as usize];
                    tcp.read_exact(&mut response).await.unwrap();
                    let response = Message::from_vec(&response).unwrap();
                    assert_eq!(response.metadata.id, 0xabcd);
                    assert_eq!(
                        response.answers.len(),
                        1,
                        "out={out} net={net} target={target}"
                    );
                    drop(tcp);
                    assert!(udp.send(&addressed_datagram(&target, &wire)).await.unwrap());
                    let mut buffer = Vec::new();
                    let response =
                        tokio::time::timeout(Duration::from_secs(2), udp.recv_into(&mut buffer))
                            .await
                            .unwrap()
                            .unwrap()
                            .unwrap();
                    let datagram = response.payload(&buffer);
                    let (address, offset) = decode_target(datagram).unwrap();
                    assert_eq!(address, target);
                    let response = Message::from_vec(&datagram[offset..]).unwrap();
                    assert_eq!(response.metadata.id, 0xabcd);
                    assert_eq!(response.answers.len(), 1);
                }
                let egress_task = if out == "egress" {
                    let egress = crate::Egress::new(h.url("egress", net, morph), Logger).unwrap();
                    Some(tokio::spawn(egress.run()))
                } else {
                    None
                };
                if out == "direct" || egress_task.is_some() {
                    if out == "direct" {
                        assert!(udp.send(&ordinary).await.unwrap());
                    }
                    let mut buffer = Vec::new();
                    let reply =
                        tokio::time::timeout(Duration::from_secs(2), udp.recv_into(&mut buffer))
                            .await
                            .unwrap()
                            .unwrap()
                            .unwrap();
                    assert_eq!(reply.payload(&buffer), ordinary);
                }
                udp.close().await;
                client.close(Instant::now() + Duration::from_secs(2)).await;
                if let Some(task) = egress_task {
                    task.abort();
                    let _ = task.await;
                    tokio::time::timeout(Duration::from_secs(2), async {
                        while h.inner.egress_registry.as_ref().unwrap().online() {
                            tokio::task::yield_now().await;
                        }
                    })
                    .await
                    .unwrap();
                }
            }
            h.close().await;
        }
    }
    echo.abort();
}
