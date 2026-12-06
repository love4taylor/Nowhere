// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

use std::{net::SocketAddr, sync::Arc};

use anyhow::{Result, anyhow, ensure};
use hickory_net::proto::op::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::common::dns::validate_response;

use super::stack::Stack;

pub(super) async fn exchange(
    stack: &Arc<Stack>,
    address: SocketAddr,
    request: &Message,
) -> Result<Message> {
    let mut request = request.clone();
    request.metadata.id = getrandom::u32()
        .map_err(|error| anyhow!("WireGuard DNS transaction entropy: {error}"))?
        as u16;
    let packet = request.to_vec()?;
    let socket = stack.open_udp(4096)?;
    socket.send(&packet, address).await?;
    let response = loop {
        let response = socket
            .recv(|data, source| {
                if source != address {
                    return None;
                }
                let response = Message::from_vec(data).ok()?;
                (response.metadata.id == request.metadata.id
                    && validate_response(&request, &response).is_ok())
                .then_some(response)
            })
            .await;
        if let Some(response) = response {
            break response;
        }
    };
    if !response.metadata.truncation {
        return Ok(response);
    }

    drop(socket);
    let mut stream = stack.connect(address).await?;
    stream.write_u16(u16::try_from(packet.len())?).await?;
    stream.write_all(&packet).await?;
    let size = stream.read_u16().await? as usize;
    let mut buf = vec![0; size];
    stream.read_exact(&mut buf).await?;
    let response = Message::from_vec(&buf)?;
    ensure!(
        response.metadata.id == request.metadata.id,
        "unrelated WireGuard TCP DNS transaction"
    );
    validate_response(&request, &response)?;
    Ok(response)
}
