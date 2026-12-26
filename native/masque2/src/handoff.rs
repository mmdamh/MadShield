//! "Handshake from abroad": the QUIC handshake and the CONNECT-IP request leave through another route, and the
//! connection then moves to the phone's own line. The edge picks the exit country from where the handshake came from;
//! afterwards the traffic runs directly, at full speed, and the other route is closed. After the move it costs nothing.
//!
//! The route (the "door") only has to carry TCP:
//!
//!   socks5:// or http:// proxy   an HTTP/2 tunnel to the edge, opened through the proxy
//!   NAT64 gateway abroad         an HTTP/2 tunnel to the edge's IPv4 address, through the gateway; a line without
//!                                IPv6 reaches the gateway through a first, direct tunnel
//!
//! The QUIC packets then travel as ordinary UDP inside that HTTP/2 tunnel, sent by the userspace stack on it, so the
//! edge sees them arrive from the tunnel's exit on the far side. `relay` offers the same route to another program that
//! runs the QUIC connection itself.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use quinn::udp::{RecvMeta, Transmit};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::netstack::{self, StackHandle};
use crate::pick::{self, Candidate};
use crate::tunnel::{self, Opened, Params, Running, Won};
use crate::{h2, h3};

/// One attempt, from the first byte through the door to the accepted CONNECT-IP request.
const ATTEMPT_LIMIT: Duration = Duration::from_secs(16);
/// The direct tunnel a line without IPv6 builds to reach a NAT64 gateway.
const FIRST_HOP_LIMIT: Duration = Duration::from_secs(8);
/// Attempts in one round start this far apart.
const STAGGER: Duration = Duration::from_millis(700);
const GATE_ATTEMPTS: usize = 3;
const PROXY_ATTEMPTS: usize = 2;
const CARRIER_MTU: usize = 1280;
const CHANNEL: usize = 512;
const EDGE_PORT: u16 = 443;

/// Where the handshake leaves from.
#[derive(Clone, PartialEq, Eq)]
pub enum Door {
    Socks5(Proxy),
    Http(Proxy),
    Nat64(Vec<Gate>),
}

#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
    pub login: Option<(String, String)>,
}

/// A public NAT64: an IPv4 address appended to its /96 prefix is reached through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gate {
    pub country: &'static str,
    pub prefix: Ipv6Addr,
}

const fn gate(country: &'static str, p: [u16; 6]) -> Gate {
    Gate { country, prefix: Ipv6Addr::new(p[0], p[1], p[2], p[3], p[4], p[5], 0, 0) }
}

/// Public gateways, the ones closest to the lines this is for first.
const GATES: [Gate; 10] = [
    gate("NL", [0x2a00, 0x1098, 0x2b, 0, 0, 1]),
    gate("FI", [0x2a01, 0x4f9, 0xc010, 0x3f02, 0x64, 0]),
    gate("GB", [0x2a00, 0x1098, 0x2c, 0, 0, 5]),
    gate("DE", [0x2a01, 0x4f8, 0xc2c, 0x123f, 0x64, 0]),
    gate("FI", [0x2001, 0x67c, 0x2b0, 0xdb32, 0, 1]),
    gate("DE", [0x2001, 0x67c, 0x2960, 0x6464, 0, 0]),
    gate("US", [0x2602, 0xfc59, 0x11, 0x64, 0, 0]),
    gate("US", [0x2602, 0xfc59, 0xb0, 0x64, 0, 0]),
    gate("SI", [0x2001, 0x67c, 0x27e4, 0x1064, 0, 0]),
    gate("SI", [0x2001, 0x67c, 0x27e4, 0x642, 0, 0]),
];
/// Far away, or a test lab: used only when asked for by name.
const ONLY_BY_NAME: [&str; 2] = ["US", "SI"];

fn gates_for(list: &str) -> Result<Vec<Gate>, String> {
    let list = list.trim();
    if list.is_empty() || list.eq_ignore_ascii_case("auto") {
        return Ok(GATES.iter().copied().filter(|g| !ONLY_BY_NAME.contains(&g.country)).collect());
    }
    let mut out = Vec::new();
    for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(prefix) = item.strip_suffix("/96") {
            let prefix: Ipv6Addr = prefix.parse().map_err(|_| format!("handshake: {item:?} is not a /96 prefix"))?;
            out.push(Gate { country: "??", prefix: Ipv6Addr::from(u128::from(prefix) & !0xffff_ffff) });
            continue;
        }
        let there: Vec<Gate> = GATES.iter().copied().filter(|g| g.country.eq_ignore_ascii_case(item)).collect();
        if there.is_empty() {
            return Err(format!("handshake: there is no NAT64 for {item:?}"));
        }
        out.extend(there);
    }
    if out.is_empty() {
        return Err("handshake: no NAT64 named".to_string());
    }
    Ok(out)
}

/// A user name or password as written in an address: "%40" is "@". Anything that is not such an escape stays as it is.
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let hex = |b: u8| char::from(b).to_digit(16);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((high * 16 + low) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

impl Proxy {
    fn parse(rest: &str) -> Result<Proxy, String> {
        const WRONG: &str = "handshake: the proxy must be [user:password@]host:port";
        let rest = rest.trim_end_matches('/');
        let (login, endpoint) = match rest.rsplit_once('@') {
            Some((login, endpoint)) => {
                let (user, password) = login.split_once(':').unwrap_or((login, ""));
                if user.len() > 255 || password.len() > 255 {
                    return Err("handshake: the proxy's user name or password is too long".to_string());
                }
                (Some((unescape(user), unescape(password))), endpoint)
            }
            None => (None, rest),
        };
        let (host, port) = endpoint.rsplit_once(':').ok_or(WRONG)?;
        let port: u16 = port.parse().map_err(|_| WRONG)?;
        let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        if host.is_empty() || port == 0 {
            return Err(WRONG.to_string());
        }
        Ok(Proxy { host: host.to_string(), port, login })
    }
}

impl Door {
    pub fn parse(spec: &str) -> Result<Door, String> {
        let spec = spec.trim();
        let lower = spec.to_ascii_lowercase();
        if lower == "nat64" || lower.starts_with("nat64:") {
            return gates_for(spec.get(6..).unwrap_or("")).map(Door::Nat64);
        }
        let (scheme, rest) = spec.split_once("://").ok_or_else(|| "handshake: not a route this engine knows".to_string())?;
        match scheme.to_ascii_lowercase().as_str() {
            "socks5" | "socks5h" | "socks" => Ok(Door::Socks5(Proxy::parse(rest)?)),
            "http" => Ok(Door::Http(Proxy::parse(rest)?)),
            _ => Err("handshake: the proxy must be socks5:// or http://".to_string()),
        }
    }
}

/// For the log: never the address or the login of a proxy.
impl std::fmt::Display for Door {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Door::Socks5(_) => f.write_str("socks5-proxy"),
            Door::Http(_) => f.write_str("http-proxy"),
            Door::Nat64(gates) => {
                let mut seen: Vec<&str> = Vec::new();
                for g in gates {
                    if !seen.contains(&g.country) {
                        seen.push(g.country);
                    }
                }
                write!(f, "nat64:{}", seen.join(","))
            }
        }
    }
}

/// The IPv4 address as the gateway with this prefix reaches it.
pub fn embed(prefix: Ipv6Addr, v4: Ipv4Addr) -> Ipv6Addr {
    Ipv6Addr::from((u128::from(prefix) & !0xffff_ffff) | u128::from(u32::from(v4)))
}

// ---------------------------------------------------------------- through a proxy

async fn socks5(mut s: TcpStream, login: Option<&(String, String)>, target: SocketAddr) -> Result<TcpStream, String> {
    let io = |e: io::Error| format!("the proxy: {e}");
    let greeting: &[u8] = if login.is_some() { &[5, 2, 0, 2] } else { &[5, 1, 0] };
    s.write_all(greeting).await.map_err(io)?;
    let mut answer = [0u8; 2];
    s.read_exact(&mut answer).await.map_err(io)?;
    match (answer, login) {
        ([5, 0], _) => {}
        ([5, 2], Some((user, password))) => {
            let mut m = vec![1, user.len() as u8];
            m.extend_from_slice(user.as_bytes());
            m.push(password.len() as u8);
            m.extend_from_slice(password.as_bytes());
            s.write_all(&m).await.map_err(io)?;
            s.read_exact(&mut answer).await.map_err(io)?;
            if answer[1] != 0 {
                return Err("the proxy did not accept the user name and password".to_string());
            }
        }
        _ => return Err("the proxy is not a SOCKS5 proxy this engine can sign in to".to_string()),
    }
    let mut request = vec![5, 1, 0];
    match target.ip() {
        IpAddr::V4(ip) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        }
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    s.write_all(&request).await.map_err(io)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.map_err(io)?;
    if head[1] != 0 {
        return Err(format!("the proxy could not reach the edge (SOCKS code {})", head[1]));
    }
    // the address the proxy bound, which nothing here needs
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => usize::from(s.read_u8().await.map_err(io)?) + 2,
        _ => return Err("the proxy's answer is damaged".to_string()),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await.map_err(io)?;
    Ok(s)
}

async fn http_connect(mut s: TcpStream, login: Option<&(String, String)>, target: SocketAddr) -> Result<TcpStream, String> {
    let io = |e: io::Error| format!("the proxy: {e}");
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((user, password)) = login {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    s.write_all(request.as_bytes()).await.map_err(io)?;
    // one byte at a time: what follows the blank line already belongs to the tunnel
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        if answer.len() > 8192 {
            return Err("the proxy's answer is too long".to_string());
        }
        answer.push(s.read_u8().await.map_err(io)?);
    }
    let text = String::from_utf8_lossy(&answer);
    let status = text.split_whitespace().nth(1).unwrap_or("");
    if !status.starts_with('2') {
        return Err(format!("the proxy refused the connection (HTTP {})", status.chars().take(3).collect::<String>()));
    }
    Ok(s)
}

/// A TCP connection to `target` that goes through the proxy of `door`.
pub async fn through_proxy(door: &Door, target: SocketAddr) -> Result<TcpStream, String> {
    let (Door::Socks5(proxy) | Door::Http(proxy)) = door else { return Err("not a proxy".to_string()) };
    let s = TcpStream::connect((proxy.host.as_str(), proxy.port)).await.map_err(|e| format!("the proxy: {e}"))?;
    let _ = s.set_nodelay(true);
    match door {
        Door::Http(_) => http_connect(s, proxy.login.as_ref(), target).await,
        _ => socks5(s, proxy.login.as_ref(), target).await,
    }
}

// ---------------------------------------------------------------- tunnels the handshake rides on

/// A userspace stack over one HTTP/2 tunnel. Dropping it closes both.
struct Carrier {
    running: Option<Running>,
    stack: StackHandle,
}

impl Drop for Carrier {
    fn drop(&mut self) {
        if let Some(r) = self.running.take() {
            r.stop();
        }
    }
}

fn carrier(p: &Params, link: h2::H2Link) -> Result<Carrier, String> {
    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(CHANNEL);
    let (from_stack_tx, from_stack_rx) = mpsc::channel::<Vec<u8>>(CHANNEL);
    let stack = netstack::spawn(&p.cfg.addr4, &p.cfg.addr6, CARRIER_MTU, to_stack_rx, from_stack_tx).map_err(|e| format!("netstack: {e}"))?;
    let keepalive = Duration::from_secs(p.cfg.keepalive_secs());
    let running = tunnel::start(Opened::H2(link), from_stack_rx, to_stack_tx, keepalive, tunnel::Quiet::new(keepalive));
    Ok(Carrier { running: Some(running), stack })
}

/// What keeps the route of the handshake alive until the connection has moved. Dropping it closes the route.
pub struct Bootstrap {
    _carrier: Carrier,
    _first_hop: Option<Arc<Carrier>>,
}

/// A TCP connection of the stack, seen as an ordinary byte stream.
async fn bridged(stack: &StackHandle, target: SocketAddr) -> Result<tokio::io::DuplexStream, String> {
    let conn = stack.open_tcp(target).await.map_err(|e| format!("tcp through the first tunnel: {e}"))?;
    let (sender, mut from_stack) = conn.into_split();
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (mut read, mut write) = tokio::io::split(far);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n) = read.read(&mut buf).await {
            if n == 0 || sender.send(buf[..n].to_vec()).await.is_err() {
                break;
            }
        }
        sender.close().await;
    });
    tokio::spawn(async move {
        while let Some(data) = from_stack.recv().await {
            if write.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = write.shutdown().await;
    });
    Ok(near)
}

/// The direct tunnel from which a NAT64 gateway is reached on a line without IPv6: the first of a few edges that opens.
async fn first_hop(p: &Arc<Params>, edges: &[SocketAddr], sni: &str) -> Result<Carrier, String> {
    if p.cfg.addr6.is_empty() {
        return Err("this account has no IPv6 address, so a NAT64 cannot be reached from a line without IPv6".to_string());
    }
    let mut set = JoinSet::new();
    for (i, edge) in edges.iter().copied().enumerate() {
        let (tls, sni) = (p.tls_h2(), sni.to_string());
        set.spawn(async move {
            tokio::time::sleep(Duration::from_millis(250) * i as u32).await;
            h2::open(h2::dial(edge, &sni, tls).await?).await
        });
    }
    let mut why = "no address".to_string();
    let found = tokio::time::timeout(FIRST_HOP_LIMIT, async {
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Ok(link)) => return Some(link),
                Ok(Err(e)) => why = e,
                Err(_) => {}
            }
        }
        None
    })
    .await;
    match found {
        Ok(Some(link)) => carrier(p, link),
        Ok(None) => Err(format!("the first tunnel to reach the gateway from did not open: {why}")),
        Err(_) => Err("the first tunnel to reach the gateway from did not open in time".to_string()),
    }
}

// ---------------------------------------------------------------- the QUIC socket that lives inside a tunnel

/// UDP from inside the carrier, for quinn.
struct TunnelSocket {
    send: netstack::UdpSender,
    recv: Mutex<mpsc::Receiver<(SocketAddr, Vec<u8>)>>,
    /// How many datagrams one read may bring on the socket the connection moves to; see [`receive_segments_of_this_line`].
    receive_segments: usize,
}

/// quinn sizes its receive buffers once, from the socket an endpoint is born with. A socket of this line may hand over
/// many datagrams in one piece (the kernel joins them under load), so the buffers have to be that large from the start:
/// with room for one datagram, all but the first of every piece is lost as soon as a download gets going.
fn receive_segments_of_this_line(edge: SocketAddr) -> Result<usize, String> {
    let socket = tunnel::udp_socket(edge).map_err(|e| format!("udp socket: {e}"))?;
    let wrapped = quinn::Runtime::wrap_udp_socket(&quinn::TokioRuntime, socket).map_err(|e| format!("udp socket: {e}"))?;
    Ok(wrapped.max_receive_segments())
}

impl std::fmt::Debug for TunnelSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TunnelSocket")
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl quinn::UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl quinn::AsyncUdpSocket for TunnelSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, t: &Transmit) -> io::Result<()> {
        // one datagram per call (`max_transmit_segments` is 1)
        self.send.try_send_to(t.destination, t.contents.to_vec());
        Ok(())
    }

    fn poll_recv(&self, cx: &mut Context<'_>, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let Ok(mut recv) = self.recv.lock() else { return Poll::Pending };
        match recv.poll_recv(cx) {
            Poll::Ready(Some((from, data))) => {
                let n = data.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&data[..n]);
                let mut m = RecvMeta::default();
                (m.addr, m.len, m.stride) = (from, n, n);
                meta[0] = m;
                Poll::Ready(Ok(1))
            }
            // The carrier is gone. An error here would end quinn's whole endpoint; silence lets the connection time out.
            Poll::Ready(None) | Poll::Pending => Poll::Pending,
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.receive_segments
    }

    // Nothing here is cut into fragments, and saying so keeps path-MTU discovery available after the move.
    fn may_fragment(&self) -> bool {
        false
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }
}

// ---------------------------------------------------------------- one round

enum Hop {
    Proxy,
    Gate(Gate),
    GateVia(Gate, Arc<Carrier>),
}

impl Hop {
    fn name(&self) -> String {
        match self {
            Hop::Proxy => "proxy".to_string(),
            Hop::Gate(g) => format!("nat64 {}", g.country),
            Hop::GateVia(g, _) => format!("nat64 {} after a first tunnel", g.country),
        }
    }
}

struct Plan {
    hop: Hop,
    /// The edge's HTTP/2 side, reached through the door.
    edge: SocketAddr,
    /// The edge's HTTP/3 side: where the connection is made to, and stays after the move.
    gateway: SocketAddr,
    sni: String,
}

/// The route of one plan, up and with a UDP socket in it.
struct Route {
    send: netstack::UdpSender,
    recv: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    keep: Bootstrap,
}

/// Opens the plan's way to the edge: an HTTP/2 tunnel through the door, and a userspace stack on it.
async fn open(p: &Arc<Params>, door: &Door, hop: Hop, edge: SocketAddr, sni: &str) -> Result<Route, String> {
    let tls = p.tls_h2();
    let link = match &hop {
        Hop::Proxy => h2::open(h2::secure(through_proxy(door, edge).await?, sni, tls).await?).await?,
        Hop::Gate(g) => {
            let SocketAddr::V4(v4) = edge else { return Err("a NAT64 needs an IPv4 edge".to_string()) };
            let target = SocketAddr::new(IpAddr::V6(embed(g.prefix, *v4.ip())), v4.port());
            h2::open(h2::dial(target, sni, tls).await?).await?
        }
        Hop::GateVia(g, first) => {
            let SocketAddr::V4(v4) = edge else { return Err("a NAT64 needs an IPv4 edge".to_string()) };
            let target = SocketAddr::new(IpAddr::V6(embed(g.prefix, *v4.ip())), v4.port());
            h2::open(h2::secure(bridged(&first.stack, target).await?, sni, tls).await?).await?
        }
    };
    let carried = carrier(p, link)?;
    let udp = carried.stack.open_udp().await.map_err(|e| format!("udp in the tunnel: {e}"))?;
    let (send, recv) = udp.into_split();
    let first = match hop {
        Hop::GateVia(_, first) => Some(first),
        _ => None,
    };
    Ok(Route { send, recv, keep: Bootstrap { _carrier: carried, _first_hop: first } })
}

async fn attempt(p: &Arc<Params>, door: &Door, plan: Plan) -> Result<Won, String> {
    let Plan { hop, edge, gateway, sni } = plan;
    let Route { send, recv, keep } = open(p, door, hop, edge, &sni).await?;
    let receive_segments = receive_segments_of_this_line(gateway)?;
    let socket = Arc::new(TunnelSocket { send, recv: Mutex::new(recv), receive_segments });
    let endpoint = quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), None, socket, Arc::new(quinn::TokioRuntime))
        .map_err(|e| format!("quic socket: {e}"))?;
    let connecting = endpoint.connect_with(p.quic_for(&gateway), gateway, &sni).map_err(|e| format!("connect: {e}"))?;
    let conn = connecting.await.map_err(|e| format!("handshake: {e}"))?;
    let req = h3::open_connect_ip(&conn, p.cfg.authority(), p.cfg.path()).await.map_err(|e| format!("connect-ip: {e}"))?;
    if conn.max_datagram_size().is_none() {
        return Err("the edge does not accept datagrams".to_string());
    }
    Ok(Won { cand: Candidate { addr: gateway, sni }, opened: Opened::H3 { endpoint, conn, req }, boot: Some(keep) })
}

fn rotated<T: Clone>(list: &[T], by: usize) -> Vec<T> {
    let mut out = list.to_vec();
    if !out.is_empty() {
        out.rotate_left(by % list.len());
    }
    out
}

/// The edge's HTTP/3 addresses a connection can be made to, the account's own first. NAT64 needs IPv4.
fn gateways(p: &Params) -> Vec<SocketAddr> {
    let mut all: Vec<SocketAddr> = p.cfg.listed().into_iter().filter(SocketAddr::is_ipv4).collect();
    if p.cfg.auto_endpoints() {
        for ip in pick::h3_known(false) {
            let a = SocketAddr::new(ip, EDGE_PORT);
            if !all.contains(&a) {
                all.push(a);
            }
        }
    }
    all
}

/// What one round tries: a few ways through the door, towards `gateways` (already in the order to use them in).
async fn plans(p: &Arc<Params>, door: &Door, round: usize, have_v6: bool, gateways: &[SocketAddr]) -> Result<Vec<Plan>, String> {
    if gateways.is_empty() {
        return Err("handshake from abroad needs an IPv4 address of the edge".to_string());
    }
    let listed: Vec<SocketAddr> = p.cfg.listed().into_iter().filter(SocketAddr::is_ipv4).collect();
    let edges: Vec<SocketAddr> = if p.cfg.auto_endpoints() || listed.is_empty() {
        pick::h2_sample(false, 6, &mut rand::rng()).into_iter().map(|ip| SocketAddr::new(ip, EDGE_PORT)).collect()
    } else {
        rotated(&listed, round)
    };
    let snis = p.cfg.snis();

    let gates = match door {
        Door::Nat64(gates) => Some(gates),
        _ => None,
    };
    // Straight to the gateway when the line has IPv6; every other round through a first tunnel, in case the line's
    // IPv6 does not reach it. A line without IPv6 always goes through the first tunnel.
    let first = match gates {
        Some(_) if !have_v6 || round % 2 == 1 => Some(Arc::new(first_hop(p, &edges, &snis[round % snis.len()]).await?)),
        _ => None,
    };
    let count = if gates.is_some() { GATE_ATTEMPTS } else { PROXY_ATTEMPTS };

    Ok((0..count)
        .map(|i| {
            let hop = match (gates, &first) {
                (Some(gates), first) => {
                    let g = gates[(round * count + i) % gates.len()];
                    match first {
                        Some(first) => Hop::GateVia(g, first.clone()),
                        None => Hop::Gate(g),
                    }
                }
                (None, _) => Hop::Proxy,
            };
            Plan { hop, edge: edges[i % edges.len()], gateway: gateways[i % gateways.len()], sni: snis[(round + i) % snis.len()].clone() }
        })
        .collect())
}

/// Runs the plans a little apart and takes the first that succeeds; the others are dropped.
async fn race<T, F, Fut>(plans: Vec<Plan>, job: F) -> Result<T, String>
where
    T: Send + 'static,
    F: Fn(Plan) -> Fut,
    Fut: std::future::Future<Output = Result<T, String>> + Send + 'static,
{
    let mut set: JoinSet<Result<T, String>> = JoinSet::new();
    for (i, plan) in plans.into_iter().enumerate() {
        let name = plan.hop.name();
        let work = job(plan);
        set.spawn(async move {
            tokio::time::sleep(STAGGER * i as u32).await;
            match tokio::time::timeout(ATTEMPT_LIMIT, work).await {
                Ok(Ok(done)) => Ok(done),
                Ok(Err(e)) => Err(format!("{name}: {e}")),
                Err(_) => Err(format!("{name}: timed out")),
            }
        });
    }
    let mut why: Vec<String> = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(done)) => return Ok(done),
            Ok(Err(e)) => {
                println!("detail: handshake through {e}");
                why.push(e);
            }
            Err(_) => {}
        }
    }
    Err(format!("the handshake did not get through: {}", why.last().map(String::as_str).unwrap_or("no route")))
}

/// One round of the handshake through `door`: a few routes and addresses, the first accepted request wins. `round`
/// counts the failed rounds before it, so every round asks somewhere else. `have_v6`: the line has an IPv6 route.
pub async fn round(p: &Arc<Params>, door: &Door, round: usize, have_v6: bool) -> Result<Won, String> {
    let plans = plans(p, door, round, have_v6, &rotated(&gateways(p), round)).await?;
    race(plans, |plan| {
        let (p, door) = (p.clone(), door.clone());
        async move { attempt(&p, &door, plan).await }
    })
    .await
}

pub mod relay;

#[cfg(test)]
mod tests;
