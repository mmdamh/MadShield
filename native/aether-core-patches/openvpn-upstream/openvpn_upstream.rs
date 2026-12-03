//! OpenVPN-backed userspace upstream for MadShield.
//!
//! OpenVPN 3 delivers complete IP packets to a local UDP packet bridge. This
//! process feeds them into Aether's existing smoltcp netstack and exposes that
//! stack through an authenticated, loopback-only SOCKS5 listener.

use std::{
    env,
    net::SocketAddr,
    sync::Arc,
};

use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{mpsc, watch},
};

use crate::{
    error::{AetherError, Result},
    netstack,
    socks,
};

const HELLO: &[u8] = &[0x00, b'M', b'S', b'O', b'V', b'P', b'N', b'1'];
const HELLO_ACK: &[u8] = &[0x00, b'M', b'S', b'A', b'C', b'K'];
const TOKEN_LENGTH: usize = 32;
const MAX_PACKET: usize = 65_535 + TOKEN_LENGTH;

fn setting<T: std::str::FromStr>(name: &str, fallback: &str) -> Result<T> {
    let value = env::var(name).unwrap_or_else(|_| fallback.to_string());
    value.parse().map_err(|_| AetherError::Other(format!("invalid {name}")))
}

fn frame_packet(token: &[u8], packet: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(token.len() + packet.len());
    framed.extend_from_slice(token);
    framed.extend_from_slice(packet);
    framed
}

/// Runs only when the process is invoked with --openvpn-upstream.
pub async fn run() -> Result<()> {
    let ipv4 = env::var("AETHER_OPENVPN_IPV4").unwrap_or_default();
    let ipv6 = env::var("AETHER_OPENVPN_IPV6").unwrap_or_default();
    if ipv4.trim().is_empty() && ipv6.trim().is_empty() {
        return Err(AetherError::Other("OpenVPN supplied no tunnel address".into()));
    }
    let default4 = env::var("AETHER_OPENVPN_DEFAULT4").unwrap_or_default() == "1";
    let default6 = env::var("AETHER_OPENVPN_DEFAULT6").unwrap_or_default() == "1";
    if !default4 && !default6 {
        return Err(AetherError::Other("OpenVPN profile has no default route for the userspace upstream".into()));
    }
    if (default4 && ipv4.trim().is_empty()) || (default6 && ipv6.trim().is_empty()) {
        return Err(AetherError::Other("OpenVPN default route has no matching tunnel address".into()));
    }

    let token = env::var("AETHER_OPENVPN_PACKET_TOKEN")
        .map_err(|_| AetherError::Other("OpenVPN packet token is missing".into()))?;
    if token.len() != TOKEN_LENGTH || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AetherError::Other("OpenVPN packet token is invalid".into()));
    }
    let token = Arc::new(token.into_bytes());

    let socks_user = env::var("AETHER_OPENVPN_SOCKS_USER")
        .map_err(|_| AetherError::Other("OpenVPN upstream SOCKS username is missing".into()))?;
    let socks_password = env::var("AETHER_OPENVPN_SOCKS_PASS")
        .map_err(|_| AetherError::Other("OpenVPN upstream SOCKS password is missing".into()))?;
    if socks_user.is_empty() || socks_password.is_empty()
        || socks_user.as_bytes().len() > 255 || socks_password.as_bytes().len() > 255
    {
        return Err(AetherError::Other("OpenVPN upstream SOCKS credentials are invalid".into()));
    }

    let mtu: usize = setting("AETHER_OPENVPN_MTU", "1400")?;
    if !(576..=9000).contains(&mtu) {
        return Err(AetherError::Other("OpenVPN MTU is outside the accepted range".into()));
    }

    let packet_addr: SocketAddr = setting("AETHER_OPENVPN_PACKET_ADDR", "127.0.0.1:19000")?;
    let socks_addr: SocketAddr = setting("AETHER_OPENVPN_SOCKS", "127.0.0.1:1820")?;
    if !packet_addr.ip().is_loopback() || !socks_addr.ip().is_loopback() {
        return Err(AetherError::Other("OpenVPN packet and SOCKS endpoints must bind to loopback".into()));
    }

    let packet_socket = Arc::new(UdpSocket::bind(packet_addr).await?);
    let (packet_in_tx, packet_in_rx) = mpsc::channel(4096);
    let (packet_out_tx, mut packet_out_rx) = mpsc::channel(4096);
    let stack = netstack::spawn(&ipv4, &ipv6, mtu, packet_in_rx, packet_out_tx)?;
    let (peer_tx, mut peer_rx) = watch::channel::<Option<SocketAddr>>(None);

    // Every datagram is token-prefixed. The random per-session token prevents
    // other apps on Android's shared loopback interface from injecting packets.
    let receive_socket = Arc::clone(&packet_socket);
    let receive_token = Arc::clone(&token);
    tokio::spawn(async move {
        let mut buffer = vec![0u8; MAX_PACKET];
        loop {
            let (length, peer) = match receive_socket.recv_from(&mut buffer).await {
                Ok(value) => value,
                Err(error) => {
                    log::error!("[openvpn-upstream] packet IPC receive failed: {error}");
                    return;
                }
            };
            if !peer.ip().is_loopback() || length <= receive_token.len() {
                continue;
            }
            let datagram = &buffer[..length];
            if !datagram.starts_with(receive_token.as_slice()) {
                continue;
            }
            let packet = &datagram[receive_token.len()..];
            if packet == HELLO {
                peer_tx.send_replace(Some(peer));
                let _ = receive_socket.send_to(&frame_packet(receive_token.as_slice(), HELLO_ACK), peer).await;
                continue;
            }
            if !matches!(packet.first().copied().map(|byte| byte >> 4), Some(4 | 6)) {
                continue;
            }
            peer_tx.send_replace(Some(peer));
            if packet_in_tx.send(packet.to_vec()).await.is_err() {
                return;
            }
        }
    });

    let send_socket = Arc::clone(&packet_socket);
    let send_token = Arc::clone(&token);
    tokio::spawn(async move {
        while let Some(packet) = packet_out_rx.recv().await {
            let peer = loop {
                if let Some(address) = *peer_rx.borrow() {
                    break address;
                }
                if peer_rx.changed().await.is_err() {
                    return;
                }
            };
            if let Err(error) = send_socket.send_to(&frame_packet(send_token.as_slice(), &packet), peer).await {
                log::warn!("[openvpn-upstream] packet IPC send failed: {error}");
            }
        }
    });

    let listener = TcpListener::bind(socks_addr).await?;
    log::info!(
        "[openvpn-upstream] authenticated smoltcp ready mtu={mtu} ipv4={} ipv6={} socks={socks_addr}",
        if ipv4.is_empty() { "-" } else { &ipv4 },
        if ipv6.is_empty() { "-" } else { &ipv6 }
    );
    socks::serve_authenticated(listener, stack, socks_user, socks_password).await
}
