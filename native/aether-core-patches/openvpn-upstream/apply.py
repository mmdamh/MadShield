#!/usr/bin/env python3
"""Apply a deterministic OpenVPN userspace-stack patch to the pinned Aether source."""
from pathlib import Path
import shutil
import sys

root = Path(sys.argv[1]).resolve()
repo_root = Path(__file__).resolve().parents[3]
patch_root = repo_root / "native" / "aether-core-patches" / "openvpn-upstream"

def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"refusing patch: expected one match in {path}, found {count}")
    path.write_text(text.replace(old, new))

lib = root / "aether" / "src" / "lib.rs"
main = root / "aether" / "src" / "main.rs"
netstack = root / "aether" / "src" / "netstack.rs"
socks = root / "aether" / "src" / "socks.rs"
module = root / "aether" / "src" / "openvpn_upstream.rs"

if not all(path.is_file() for path in (lib, main, netstack, socks)):
    raise SystemExit("unexpected Aether source layout; refusing to patch")

shutil.copyfile(patch_root / "openvpn_upstream.rs", module)

lib_text = lib.read_text()
if "pub mod openvpn_upstream;" not in lib_text:
    replace_once(lib, "pub mod netstack;\n", "pub mod netstack;\npub mod openvpn_upstream;\n")

replace_once(
    main,
    "    let result = runtime.block_on(aether::run());",
    """    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = if args.first().is_some_and(|arg| arg == "--openvpn-upstream") {
        runtime.block_on(aether::openvpn_upstream::run())
    } else {
        runtime.block_on(aether::run_with(args))
    };""",
)

# Honor the negotiated route families exactly in OpenVPN mode. With an IP
# medium smoltcp does not perform ARP/ND; an unspecified next-hop is valid for
# point-to-point TUNs when OpenVPN did not provide an explicit gateway. Outside
# this mode, preserve Aether's original WARP route heuristic.
replace_once(
    netstack,
    """        let o = ip.octets();
        let host = if o[3] == 1 { 2 } else { 1 };
        let gw = Ipv4Address::new(o[0], o[1], o[2], host);
        let _ = iface.routes_mut().add_default_ipv4_route(gw);""",
    """        if let Ok(enabled) = std::env::var("AETHER_OPENVPN_DEFAULT4") {
            if enabled == "1" {
                let gw = std::env::var("AETHER_OPENVPN_GATEWAY4")
                    .ok()
                    .and_then(|value| value.parse::<Ipv4Addr>().ok())
                    .map(Ipv4Address::from)
                    .unwrap_or_else(|| Ipv4Address::new(0, 0, 0, 0));
                let _ = iface.routes_mut().add_default_ipv4_route(gw);
            }
        } else {
            let o = ip.octets();
            let host = if o[3] == 1 { 2 } else { 1 };
            let gw = Ipv4Address::new(o[0], o[1], o[2], host);
            let _ = iface.routes_mut().add_default_ipv4_route(gw);
        }""",
)

replace_once(
    netstack,
    """        let mut o = ip.octets();
        o[15] = if o[15] == 1 { 2 } else { 1 };
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::from(o));""",
    """        if let Ok(enabled) = std::env::var("AETHER_OPENVPN_DEFAULT6") {
            if enabled == "1" {
                let gw = std::env::var("AETHER_OPENVPN_GATEWAY6")
                    .ok()
                    .and_then(|value| value.parse::<Ipv6Addr>().ok())
                    .map(Ipv6Address::from)
                    .unwrap_or_else(|| Ipv6Address::from([0; 16]));
                let _ = iface.routes_mut().add_default_ipv6_route(gw);
            }
        } else {
            let mut o = ip.octets();
            o[15] = if o[15] == 1 { 2 } else { 1 };
            let _ = iface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Address::from(o));
        }""",
)

replace_once(
    socks,
    "use std::time::Duration;\n\nuse tokio::io::",
    "use std::time::Duration;\n\nuse ring::constant_time;\nuse tokio::io::",
)

replace_once(
    socks,
    """const REP_NOT_SUPPORTED: u8 = 0x07;""",
    """const REP_NOT_SUPPORTED: u8 = 0x07;

#[derive(Clone)]
struct SocksAuth {
    username: Vec<u8>,
    password: Vec<u8>,
}""",
)

replace_once(
    socks,
    """pub async fn serve<L: Borrow<TcpListener>>(listener: L, stack: StackHandle) -> Result<()> {
    let listen = listener.borrow().local_addr()?;
    log::info!("[+] socks5 server listening on {listen}");
    warn_if_world_reachable("socks5", listen);
    let bind_ip = listen.ip();

    accept_clients(listener, "socks5", client_limit(), move |sock, peer| {
        let stack = stack.clone();
        async move {
            if let Err(e) = handle_client(sock, stack, bind_ip).await {
                log::debug!("socks client {peer} ended: {e}");
            }
        }
    })
    .await
}""",
    """pub async fn serve<L: Borrow<TcpListener>>(listener: L, stack: StackHandle) -> Result<()> {
    serve_with_auth(listener, stack, None).await
}

/// Serves a loopback SOCKS5 listener requiring RFC 1929 username/password auth.
pub async fn serve_authenticated(
    listener: TcpListener,
    stack: StackHandle,
    username: String,
    password: String,
) -> Result<()> {
    if username.is_empty()
        || password.is_empty()
        || username.as_bytes().len() > 255
        || password.as_bytes().len() > 255
    {
        return Err(AetherError::Other("invalid OpenVPN upstream SOCKS credentials".into()));
    }
    serve_with_auth(
        listener,
        stack,
        Some(Arc::new(SocksAuth {
            username: username.into_bytes(),
            password: password.into_bytes(),
        })),
    )
    .await
}

async fn serve_with_auth<L: Borrow<TcpListener>>(
    listener: L,
    stack: StackHandle,
    auth: Option<Arc<SocksAuth>>,
) -> Result<()> {
    let listen = listener.borrow().local_addr()?;
    log::info!("[+] socks5 server listening on {listen}");
    warn_if_world_reachable("socks5", listen);
    let bind_ip = listen.ip();

    accept_clients(listener, "socks5", client_limit(), move |sock, peer| {
        let stack = stack.clone();
        let auth = auth.clone();
        async move {
            if let Err(e) = handle_client(sock, stack, bind_ip, auth).await {
                log::debug!("socks client {peer} ended: {e}");
            }
        }
    })
    .await
}""",
)

replace_once(
    socks,
    """async fn handle_client(mut sock: TcpStream, stack: StackHandle, bind_ip: IpAddr) -> Result<()> {
    let (cmd, target, port) = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_request(&mut sock))""",
    """async fn handle_client(
    mut sock: TcpStream,
    stack: StackHandle,
    bind_ip: IpAddr,
    auth: Option<Arc<SocksAuth>>,
) -> Result<()> {
    let (cmd, target, port) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        read_request(&mut sock, auth.as_deref()),
    )""",
)

replace_once(
    socks,
    """async fn read_request(sock: &mut TcpStream) -> Result<(u8, Target, u16)> {
    handshake(sock).await?;""",
    """async fn read_request(sock: &mut TcpStream, auth: Option<&SocksAuth>) -> Result<(u8, Target, u16)> {
    handshake(sock, auth).await?;""",
)

# The generic connector listener remains unauthenticated and is not the
# OpenVPN loopback listener; keep its existing protocol behavior.
replace_once(
    socks,
    "read_request(&mut sock))\\n        .await",
    "read_request(&mut sock, None))\\n        .await",
)


replace_once(
    socks,
    """async fn handshake(sock: &mut TcpStream) -> Result<()> {
    let mut prefix = [0u8; 2];
    sock.read_exact(&mut prefix).await?;
    if prefix[0] != VER {
        return Err(AetherError::Other("bad greeting version".into()));
    }
    let nmethods = prefix[1] as usize;
    let mut methods = vec![0u8; nmethods];
    sock.read_exact(&mut methods).await?;
    sock.write_all(&[VER, 0x00]).await?;
    Ok(())
}""",
    """async fn handshake(sock: &mut TcpStream, auth: Option<&SocksAuth>) -> Result<()> {
    let mut prefix = [0u8; 2];
    sock.read_exact(&mut prefix).await?;
    if prefix[0] != VER {
        return Err(AetherError::Other("bad greeting version".into()));
    }
    let nmethods = prefix[1] as usize;
    let mut methods = vec![0u8; nmethods];
    sock.read_exact(&mut methods).await?;

    let required = if auth.is_some() { 0x02 } else { 0x00 };
    let selected = if methods.contains(&required) { required } else { 0xff };
    sock.write_all(&[VER, selected]).await?;
    if selected == 0xff {
        return Err(AetherError::Other("no supported SOCKS5 authentication method".into()));
    }

    if let Some(auth) = auth {
        let mut header = [0u8; 2];
        sock.read_exact(&mut header).await?;
        if header[0] != 0x01 {
            return Err(AetherError::Other("bad SOCKS5 username/password version".into()));
        }
        let mut username = vec![0u8; header[1] as usize];
        sock.read_exact(&mut username).await?;
        let mut password_len = [0u8; 1];
        sock.read_exact(&mut password_len).await?;
        let mut password = vec![0u8; password_len[0] as usize];
        sock.read_exact(&mut password).await?;

        let valid = constant_time::verify_slices_are_equal(&username, &auth.username).is_ok()
            && constant_time::verify_slices_are_equal(&password, &auth.password).is_ok();
        sock.write_all(&[0x01, if valid { 0x00 } else { 0x01 }]).await?;
        if !valid {
            return Err(AetherError::Other("SOCKS5 authentication failed".into()));
        }
    }
    Ok(())
}""",
)

if "read_request(&mut sock))" in socks.read_text():
    raise SystemExit("unpatched SOCKS request call remains")

print("OpenVPN userspace-stack and authenticated SOCKS patch applied")
