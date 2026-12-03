//! OpenVPN-backed userspace upstream for MadShield.
//!
//! OpenVPN 3 delivers complete IP packets to a local UDP packet bridge. This
//! process feeds them into the existing smoltcp netstack and exposes that
//! stack through a loopback-only SOCKS5 listener. The packet bridge is local
//! IPC, not a network route and not an Android VpnService/TUN descriptor.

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
const MAX_PACKET: usize = 65_535;

fn setting<T: std::str::FromStr>(name: &str, fallback: &str) -> Result<T> {
    let value = env::var(name).unwrap_or_else(|_| fallback.to_string());
    value.parse().map_err(|_| AetherError::Other(format!("invalid {name}")))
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
    if default4 && ipv4.trim().is_empty() || default6 && ipv6.trim().is_empty() {
        return Err(AetherError::Other("OpenVPN default route has no matching tunnel address".into()));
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

    // Receive packet datagrams from the JNI relay. A one-time magic handshake
    // establishes the return address before the first smoltcp SYN is emitted.
    let receive_socket = Arc::clone(&packet_socket);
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
            if !peer.ip().is_loopback() {
                continue;
            }
            let packet = &buffer[..length];
            if packet == HELLO {
                peer_tx.send_replace(Some(peer));
                let _ = receive_socket.send_to(HELLO_ACK, peer).await;
                continue;
            }
            // Ignore non-IP control/noise datagrams. OpenVPN's private TUN
            // socket carries raw IPv4/IPv6 packets without a length prefix.
            if !matches!(packet.first().map(|byte| byte >> 4), Some(4 | 6)) {
                continue;
            }
            peer_tx.send_replace(Some(peer));
            if packet_in_tx.send(packet.to_vec()).await.is_err() {
                return;
            }
        }
    });

    // Return smoltcp-generated packets to the JNI relay which feeds OpenVPN 3.
    let send_socket = Arc::clone(&packet_socket);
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
            if let Err(error) = send_socket.send_to(&packet, peer).await {
                log::warn!("[openvpn-upstream] packet IPC send failed: {error}");
            }
        }
    });

    let listener = TcpListener::bind(socks_addr).await?;
    log::info!(
        "[openvpn-upstream] smoltcp ready mtu={mtu} ipv4={} ipv6={} socks={socks_addr}",
        if ipv4.is_empty() { "-" } else { &ipv4 },
        if ipv6.is_empty() { "-" } else { &ipv6 }
    );
    socks::serve(listener, stack).await
}
