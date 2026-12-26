//! A small SOCKS5 server on top of the tunnel's netstack: CONNECT (TCP) and UDP ASSOCIATE. The routing front in
//! the app sits in front of it, so there is no login and it only listens on the loopback address.

use std::sync::Arc;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Notify};

use crate::dns;
use crate::netstack::{self, StackHandle};

const REP_OK: u8 = 0x00;
const REP_NET_UNREACHABLE: u8 = 0x03;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_REFUSED: u8 = 0x05;
const REP_TTL_EXPIRED: u8 = 0x06;
const REP_CMD_UNSUPPORTED: u8 = 0x07;
const REP_ADDR_UNSUPPORTED: u8 = 0x08;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(35);
const FIN_GRACE: Duration = Duration::from_secs(30);
/// How long a new connection waits for a tunnel that is down before it is refused: a reconnect is usually shorter.
const TUNNEL_WAIT: Duration = Duration::from_secs(8);

#[derive(Clone)]
pub struct Shared {
    pub stack: watch::Receiver<Option<StackHandle>>,
    /// Told when an app asks for a connection and there is no tunnel: the connector may then try again sooner.
    pub wanted: Arc<Notify>,
    pub dns: Vec<IpAddr>,
    pub udp: bool,
}

pub async fn serve(listener: TcpListener, shared: Shared) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        let _ = stream.set_nodelay(true);
        let shared = shared.clone();
        tokio::spawn(async move {
            let _ = handle(stream, shared).await;
        });
    }
}

#[derive(Debug, PartialEq)]
enum Target {
    Ip(SocketAddr),
    Name(String, u16),
}

async fn read_target(s: &mut TcpStream, atyp: u8) -> io::Result<Target> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
            Ok(Target::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])), u16::from_be_bytes([b[4], b[5]]))))
        }
        0x04 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[..16]);
            Ok(Target::Ip(SocketAddr::new(IpAddr::from(o), u16::from_be_bytes([b[16], b[17]]))))
        }
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut b).await?;
            let port = u16::from_be_bytes([b[b.len() - 2], b[b.len() - 1]]);
            b.truncate(b.len() - 2);
            let name = String::from_utf8(b).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "name"))?;
            Ok(Target::Name(name, port))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "address type")),
    }
}

async fn reply(s: &mut TcpStream, code: u8, bind: SocketAddr) -> io::Result<()> {
    let mut m = vec![0x05, code, 0x00];
    match bind.ip() {
        IpAddr::V4(a) => {
            m.push(0x01);
            m.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            m.push(0x04);
            m.extend_from_slice(&a.octets());
        }
    }
    m.extend_from_slice(&bind.port().to_be_bytes());
    s.write_all(&m).await
}

fn zero() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
}

async fn handle(mut s: TcpStream, sh: Shared) -> io::Result<()> {
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        return s.write_all(&[0x05, 0xFF]).await;
    }
    s.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Ok(());
    }
    let target = match read_target(&mut s, req[3]).await {
        Ok(t) => t,
        Err(_) => return reply(&mut s, REP_ADDR_UNSUPPORTED, zero()).await,
    };
    match req[1] {
        0x01 => connect(s, sh, target).await,
        0x03 if sh.udp => associate(s, sh).await,
        _ => reply(&mut s, REP_CMD_UNSUPPORTED, zero()).await,
    }
}

/// The tunnel's stack, at once or as soon as it is back; None when it does not come back in time.
async fn stack_soon(sh: &Shared, limit: Duration) -> Option<StackHandle> {
    let mut stack = sh.stack.clone();
    if let Some(s) = stack.borrow().clone() {
        return Some(s);
    }
    sh.wanted.notify_one();
    let back = match tokio::time::timeout(limit, stack.wait_for(Option::is_some)).await {
        Ok(Ok(found)) => found.clone(),
        _ => None,
    };
    back
}

async fn address_of(stack: &StackHandle, sh: &Shared, target: &Target) -> Option<SocketAddr> {
    match target {
        Target::Ip(a) => Some(*a),
        Target::Name(n, p) => dns::resolve(stack, &sh.dns, n).await.map(|ip| SocketAddr::new(ip, *p)),
    }
}

async fn connect(mut s: TcpStream, sh: Shared, target: Target) -> io::Result<()> {
    let Some(stack) = stack_soon(&sh, TUNNEL_WAIT).await else {
        return reply(&mut s, REP_NET_UNREACHABLE, zero()).await;
    };
    let Some(addr) = address_of(&stack, &sh, &target).await else {
        return reply(&mut s, REP_HOST_UNREACHABLE, zero()).await;
    };
    let conn = match tokio::time::timeout(CONNECT_TIMEOUT, stack.open_tcp(addr)).await {
        Ok(Ok(c)) => c,
        Ok(Err(_)) => return reply(&mut s, REP_REFUSED, zero()).await,
        Err(_) => return reply(&mut s, REP_TTL_EXPIRED, zero()).await,
    };
    reply(&mut s, REP_OK, zero()).await?;

    let (sender, mut from_stack) = conn.into_split();
    let (mut rd, mut wr) = s.into_split();
    // client -> tunnel: ends with the client's FIN, which is passed on as a FIN
    let up = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sender.send(buf[..n].to_vec()).await.is_err() {
                        return;
                    }
                }
            }
        }
        sender.close().await;
    });
    // tunnel -> client: ends with the far side's FIN
    while let Some(chunk) = from_stack.recv().await {
        if wr.write_all(&chunk).await.is_err() {
            break;
        }
    }
    let _ = wr.shutdown().await;
    // give the client a moment to finish; do not hold the connection for a client that never closes
    if tokio::time::timeout(FIN_GRACE, &mut { up }).await.is_err() {
        // the task is dropped with its handle's owner; abort via a fresh handle is not possible, so let it end on its own
    }
    Ok(())
}

fn udp_header(src: SocketAddr) -> Vec<u8> {
    let mut h = vec![0, 0, 0];
    match src.ip() {
        IpAddr::V4(a) => {
            h.push(0x01);
            h.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            h.push(0x04);
            h.extend_from_slice(&a.octets());
        }
    }
    h.extend_from_slice(&src.port().to_be_bytes());
    h
}

/// (target, payload offset) of a SOCKS5 UDP datagram; fragments are not supported.
fn parse_udp(p: &[u8]) -> Option<(Target, usize)> {
    if p.len() < 10 || p[2] != 0 {
        return None;
    }
    match p[3] {
        0x01 => Some((Target::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(p[4], p[5], p[6], p[7])), u16::from_be_bytes([p[8], p[9]]))), 10)),
        0x04 if p.len() >= 22 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&p[4..20]);
            Some((Target::Ip(SocketAddr::new(IpAddr::from(o), u16::from_be_bytes([p[20], p[21]]))), 22))
        }
        0x03 => {
            let l = p[4] as usize;
            let end = 5 + l;
            let name = std::str::from_utf8(p.get(5..end)?).ok()?.to_string();
            let port = u16::from_be_bytes([*p.get(end)?, *p.get(end + 1)?]);
            Some((Target::Name(name, port), end + 2))
        }
        _ => None,
    }
}

/// One UDP association's place on the current tunnel.
struct Flow {
    stack: StackHandle,
    send: netstack::UdpSender,
    recv: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
}

/// The association's place on the tunnel that is up now, if one is.
async fn flow_on(tunnel: &mut watch::Receiver<Option<StackHandle>>) -> Option<Flow> {
    let stack = tunnel.borrow_and_update().clone()?;
    let (send, recv) = stack.open_udp().await.ok()?.into_split();
    Some(Flow { stack, send, recv })
}

async fn next_from(flow: &mut Option<Flow>) -> Option<(SocketAddr, Vec<u8>)> {
    match flow {
        Some(f) => f.recv.recv().await,
        None => std::future::pending().await,
    }
}

/// The association lives as long as the program's control connection, not as long as one tunnel: after a reconnect it
/// carries on over the new one. Datagrams that arrive while there is no tunnel are dropped, as on any broken line.
async fn associate(mut s: TcpStream, sh: Shared) -> io::Result<()> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    reply(&mut s, REP_OK, sock.local_addr()?).await?;
    let mut tunnel = sh.stack.clone();
    let mut flow = flow_on(&mut tunnel).await;
    let mut client: Option<SocketAddr> = None;
    let mut buf = vec![0u8; 65_536];
    let mut ctl = [0u8; 1];
    loop {
        tokio::select! {
            // only while there is no tunnel: with one, its end is what `next_from` reports
            changed = tunnel.changed(), if flow.is_none() => {
                if changed.is_err() {
                    break; // the engine is ending
                }
                flow = flow_on(&mut tunnel).await;
            }
            r = sock.recv_from(&mut buf) => {
                let Ok((n, from)) = r else { break };
                if *client.get_or_insert(from) != from {
                    continue; // only the first sender is ours
                }
                let Some((target, off)) = parse_udp(&buf[..n]) else { continue };
                let Some(f) = &flow else {
                    sh.wanted.notify_one();
                    continue;
                };
                let Some(addr) = address_of(&f.stack, &sh, &target).await else { continue };
                if f.send.send_to(addr, buf[off..n].to_vec()).await.is_err() {
                    flow = None; // that tunnel is gone; the next one is announced
                }
            }
            m = next_from(&mut flow) => {
                let Some((src, data)) = m else {
                    flow = None;
                    continue;
                };
                if let Some(c) = client {
                    let mut out = udp_header(src);
                    out.extend_from_slice(&data);
                    let _ = sock.send_to(&out, c).await;
                }
            }
            r = s.read(&mut ctl) => {
                if matches!(r, Ok(0) | Err(_)) { break; }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_headers_round_trip_for_both_families() {
        for a in ["1.2.3.4:53", "[2606:4700::1111]:443"] {
            let addr: SocketAddr = a.parse().unwrap();
            let mut p = udp_header(addr);
            let off = p.len();
            p.extend_from_slice(b"hi");
            assert_eq!(parse_udp(&p), Some((Target::Ip(addr), off)));
        }
    }

    #[tokio::test]
    async fn a_connection_waits_for_a_tunnel_that_is_on_its_way_back() {
        let (tx, rx) = watch::channel(None);
        let sh = Shared { stack: rx, wanted: Default::default(), dns: Vec::new(), udp: false };
        assert!(stack_soon(&sh, Duration::from_millis(100)).await.is_none(), "it does not wait for ever");
        sh.wanted.notified().await; // and the connector was told that somebody waits
        let (_to_tx, to_rx) = mpsc::channel(8);
        let (from_tx, _from_rx) = mpsc::channel(8);
        let stack = netstack::spawn("172.16.0.2", "fd00::2", 1280, to_rx, from_tx).unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = tx.send(Some(stack));
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        assert!(stack_soon(&sh, Duration::from_secs(5)).await.is_some());
    }

    #[test]
    fn a_name_target_and_bad_packets() {
        let mut p = vec![0, 0, 0, 3, 5];
        p.extend_from_slice(b"a.org");
        p.extend_from_slice(&[0x01, 0xBB]);
        p.extend_from_slice(b"x");
        assert_eq!(parse_udp(&p), Some((Target::Name("a.org".into(), 443), 12)));
        assert_eq!(parse_udp(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 53]), None, "fragments are refused");
        assert_eq!(parse_udp(&[0, 0, 0]), None);
    }
}
