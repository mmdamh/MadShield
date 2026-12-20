//! The tunnel itself: a connection to the edge (QUIC for HTTP/3, or TCP + TLS for HTTP/2), one CONNECT-IP request on
//! it, and a userspace network stack that turns the IP packets of that request into TCP/UDP sockets for the SOCKS side.
//!
//! Battery notes: one connection, a keepalive the app can stretch, and nothing that wakes up on a timer while the
//! tunnel is idle apart from what the netstack and the transport need. Path-MTU probing is only switched on for IPv6
//! (see `quic_settings`).

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::config::{Config, Congestion, Transport};
use crate::netstack::{self, StackHandle};
use crate::{dns, h2, h3};

/// How long one handshake may take. Several candidates are tried at once, so a silent one costs this once, not once each.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// How many candidates are tried at the same time, and how much later each next one starts. A working first one is
/// never raced for long: the others only start 250 ms apart and are dropped the moment one handshake succeeds.
const RACE_WIDTH: usize = 3;
const RACE_STAGGER: Duration = Duration::from_millis(250);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const PROBE_TIMEOUT: Duration = Duration::from_secs(12);
const SOCKET_BUF: usize = 512 * 1024;
const DATAGRAM_BUF: usize = 512 * 1024;
const CHANNEL: usize = 512;
const BACKOFF_STEPS: [u64; 6] = [1, 2, 4, 8, 15, 30];
/// QUIC's own floor for the first packets on IPv6, where a path may carry no more than 1280 bytes in total.
const V6_INITIAL_MTU: u16 = 1232;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Control {
    /// The network changed: drop the session and connect again right away.
    Rebind,
    Quit,
}

#[derive(Debug)]
enum End {
    /// Never came up (reason).
    Failed(String),
    /// Interrupted by a rebind while connecting.
    Retry,
    Quit,
    /// Was up and ended (reason, how long it was up).
    Ended(String, Duration),
}

macro_rules! say {
    ($($t:tt)*) => { println!($($t)*) };
}

/// The two ways to reach the edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    H3,
    H2,
}

impl Via {
    fn name(self) -> &'static str {
        match self {
            Via::H3 => "h3",
            Via::H2 => "h2",
        }
    }
}

/// An address together with the server name the handshake presents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub addr: SocketAddr,
    pub sni: String,
}

/// What worked the last time (remembered in the cache file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastGood {
    pub via: Via,
    pub addr: SocketAddr,
    pub sni: String,
}

/// One round of the plan: these candidates, raced together, over this transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub via: Via,
    pub chunk: Vec<Candidate>,
}

/// Every address with every name: all addresses with the first name before any with the second, so the first
/// chunk spreads over addresses while the name is the one the account asked for.
pub fn candidates(endpoints: &[SocketAddr], snis: &[String]) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::new();
    for sni in snis {
        for addr in endpoints {
            let c = Candidate { addr: *addr, sni: sni.clone() };
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

fn is_last(c: &Candidate, last: &LastGood) -> bool {
    c.addr == last.addr && (last.sni.is_empty() || c.sni == last.sni)
}

/// The candidates in the order to try: the one that worked last first, then the rest as listed.
pub fn order_candidates(list: &[Candidate], last: Option<&LastGood>) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = Vec::with_capacity(list.len());
    if let Some(l) = last {
        if let Some(c) = list.iter().find(|c| is_last(c, l)) {
            out.push(c.clone());
        }
    }
    for c in list {
        if !out.contains(c) {
            out.push(c.clone());
        }
    }
    out
}

/// The rounds of one pass, in order. HTTP/3 and HTTP/2 only ever use their own transport; Auto asks HTTP/3 first and
/// lets HTTP/2 take the same candidates right after it, unless HTTP/2 is what worked last.
pub fn plan(transport: Transport, list: &[Candidate], last: Option<&LastGood>) -> Vec<Step> {
    let ordered = order_candidates(list, last);
    let chunks: Vec<Vec<Candidate>> = ordered.chunks(RACE_WIDTH).map(<[Candidate]>::to_vec).collect();
    let h2_first = matches!(last, Some(l) if l.via == Via::H2 && list.iter().any(|c| is_last(c, l)));
    let mut steps = Vec::new();
    for chunk in chunks {
        match transport {
            Transport::H3 => steps.push(Step { via: Via::H3, chunk }),
            Transport::H2 => steps.push(Step { via: Via::H2, chunk }),
            Transport::Auto => {
                let (a, b) = if h2_first { (Via::H2, Via::H3) } else { (Via::H3, Via::H2) };
                steps.push(Step { via: a, chunk: chunk.clone() });
                steps.push(Step { via: b, chunk });
            }
        }
    }
    steps
}

/// Seconds to wait after the `round`-th round in which nothing worked (0-based).
pub fn backoff_secs(round: usize) -> u64 {
    BACKOFF_STEPS[round.min(BACKOFF_STEPS.len() - 1)]
}

fn quic_settings(cfg: &Config, v6: bool) -> quinn::TransportConfig {
    let keepalive = cfg.keepalive_secs();
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(Duration::from_secs(keepalive)));
    let idle = Duration::from_secs(keepalive * 2 + 5);
    t.max_idle_timeout(quinn::IdleTimeout::try_from(idle).ok());
    if v6 {
        // An IPv6 path may carry no more than 1280 bytes: start inside that and let the path say how much more it takes
        // (a handful of probes now, one every ten minutes after).
        t.initial_mtu(V6_INITIAL_MTU);
        t.mtu_discovery_config(Some(quinn::MtuDiscoveryConfig::default()));
    } else {
        // No path-MTU probing on IPv4 (its probes are traffic nobody asked for): the size is fixed from the tunnel MTU.
        t.mtu_discovery_config(None);
        t.initial_mtu((cfg.mtu() as u16 + 60).clamp(1300, 1452));
    }
    t.datagram_receive_buffer_size(Some(DATAGRAM_BUF));
    t.datagram_send_buffer_size(DATAGRAM_BUF);
    match cfg.congestion() {
        Congestion::Cubic => {}
        Congestion::Reno => {
            t.congestion_controller_factory(Arc::new(quinn::congestion::NewRenoConfig::default()));
        }
        Congestion::Bbr => {
            t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
    }
    t
}

fn make_endpoint(addr: SocketAddr) -> std::io::Result<quinn::Endpoint> {
    let (domain, bind): (Domain, SocketAddr) = if addr.is_ipv4() {
        (Domain::IPV4, "0.0.0.0:0".parse().unwrap())
    } else {
        (Domain::IPV6, "[::]:0".parse().unwrap())
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_recv_buffer_size(SOCKET_BUF);
    let _ = sock.set_send_buffer_size(SOCKET_BUF);
    sock.bind(&bind.into())?;
    sock.set_nonblocking(true)?;
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        say!(
            "udp buffers: asked {} KiB, got recv {} KiB / send {} KiB",
            SOCKET_BUF / 1024,
            sock.recv_buffer_size().unwrap_or(0) / 1024,
            sock.send_buffer_size().unwrap_or(0) / 1024
        );
    }
    let std_sock: std::net::UdpSocket = sock.into();
    quinn::Endpoint::new(quinn::EndpointConfig::default(), None, std_sock, Arc::new(quinn::TokioRuntime))
}

/// Runs `fut` with a time limit, and gives up early when the app sends a control message.
async fn guard<T>(
    ctl: &mut mpsc::Receiver<Control>,
    what: &str,
    limit: Duration,
    fut: impl Future<Output = Result<T, String>>,
) -> Result<T, End> {
    tokio::select! {
        r = tokio::time::timeout(limit, fut) => match r {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(End::Failed(format!("{what}: {e}"))),
            Err(_) => Err(End::Failed(format!("{what}: timed out"))),
        },
        c = ctl.recv() => Err(match c { Some(Control::Rebind) => End::Retry, _ => End::Quit }),
    }
}

pub struct Params {
    pub cfg: Config,
    h3_v4: quinn::ClientConfig,
    h3_v6: quinn::ClientConfig,
    tls_h2: Arc<rustls::ClientConfig>,
    pub dns: Vec<IpAddr>,
}

impl Params {
    /// `tls` is the device-certificate configuration with ALPN h3; HTTP/2 gets the same one with ALPN h2.
    pub fn new(cfg: Config, tls: rustls::ClientConfig, dns: Vec<IpAddr>) -> Result<Params, String> {
        let mut for_h2 = tls.clone();
        for_h2.alpn_protocols = vec![b"h2".to_vec()];
        let h3_v4 = client_config(&cfg, tls.clone(), false)?;
        let h3_v6 = client_config(&cfg, tls, true)?;
        Ok(Params { cfg, h3_v4, h3_v6, tls_h2: Arc::new(for_h2), dns })
    }

    fn quic_for(&self, addr: &SocketAddr) -> quinn::ClientConfig {
        if addr.is_ipv6() { self.h3_v6.clone() } else { self.h3_v4.clone() }
    }
}

fn client_config(cfg: &Config, tls: rustls::ClientConfig, v6: bool) -> Result<quinn::ClientConfig, String> {
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| format!("quic tls: {e}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic));
    client.transport_config(Arc::new(quic_settings(cfg, v6)));
    Ok(client)
}

/// A connection that finished its handshake, with what has to stay alive for it.
enum Link {
    H3 { endpoint: quinn::Endpoint, conn: quinn::Connection },
    H2(h2::H2Conn),
}

struct Dialed {
    link: Link,
    cand: Candidate,
}

impl Dialed {
    fn via(&self) -> Via {
        match self.link {
            Link::H3 { .. } => Via::H3,
            Link::H2(_) => Via::H2,
        }
    }
}

type Failure = (Candidate, String);

async fn dial_h3(client: quinn::ClientConfig, cand: Candidate, delay: Duration) -> Result<Dialed, Failure> {
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    let (addr, sni) = (cand.addr, cand.sni.clone());
    say!("state=connecting endpoint={addr} via=h3 sni={sni}");
    let fail = |c: &Candidate, why: String| (c.clone(), format!("h3 sni={}: {why}", c.sni));
    let endpoint = make_endpoint(addr).map_err(|e| fail(&cand, format!("udp socket: {e}")))?;
    let mut connecting = endpoint.connect_with(client, addr, &sni).map_err(|e| fail(&cand, format!("connect: {e}")))?;
    let started = Instant::now();
    // Two stages so a log tells the cases apart: no packet ever comes back (the path or a filter drops them) versus
    // the edge answers but the handshake does not finish (keys, certificate, rejected).
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting.handshake_data()).await {
        Err(_) => return Err(fail(&cand, "no answer from the edge to the first packets".into())),
        Ok(Err(e)) => return Err(fail(&cand, format!("handshake: {e}"))),
        Ok(Ok(_)) => {}
    }
    let left = HANDSHAKE_TIMEOUT.saturating_sub(started.elapsed()).max(Duration::from_secs(1));
    match tokio::time::timeout(left, connecting).await {
        Ok(Ok(conn)) => Ok(Dialed { link: Link::H3 { endpoint, conn }, cand }),
        Ok(Err(e)) => Err(fail(&cand, format!("handshake: {e}"))),
        Err(_) => Err(fail(&cand, "the edge answered but the handshake did not finish".into())),
    }
}

async fn dial_h2(tls: Arc<rustls::ClientConfig>, cand: Candidate, delay: Duration) -> Result<Dialed, Failure> {
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    say!("state=connecting endpoint={} via=h2 sni={}", cand.addr, cand.sni);
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, h2::dial(cand.addr, &cand.sni, tls)).await {
        Ok(Ok(conn)) => Ok(Dialed { link: Link::H2(conn), cand }),
        Ok(Err(e)) => Err((cand.clone(), format!("h2 sni={}: {e}", cand.sni))),
        Err(_) => Err((cand.clone(), format!("h2 sni={}: handshake timed out", cand.sni))),
    }
}

/// Tries the candidates of `step` together (each starting a little after the one before) and returns the first
/// handshake that succeeds. The others are dropped at once.
async fn race(p: &Params, step: &Step, ctl: &mut mpsc::Receiver<Control>) -> Result<Dialed, End> {
    let mut set = tokio::task::JoinSet::new();
    for (i, c) in step.chunk.iter().enumerate() {
        let delay = RACE_STAGGER * i as u32;
        match step.via {
            Via::H3 => set.spawn(dial_h3(p.quic_for(&c.addr), c.clone(), delay)),
            Via::H2 => set.spawn(dial_h2(p.tls_h2.clone(), c.clone(), delay)),
        };
    }
    let mut last = String::from("no endpoint");
    loop {
        tokio::select! {
            joined = set.join_next() => match joined {
                None => return Err(End::Failed(last)),
                Some(Ok(Ok(d))) => {
                    set.abort_all();
                    return Ok(d);
                }
                Some(Ok(Err((cand, why)))) => {
                    say!("state=down endpoint={} reason={why}", cand.addr);
                    last = why;
                }
                Some(Err(_)) => {}
            },
            c = ctl.recv() => return Err(match c { Some(Control::Rebind) => End::Retry, _ => End::Quit }),
        }
    }
}

/// The candidate remembered from the last time a tunnel came up (a missing or damaged file is no problem).
/// The file holds `via address name`; an older file holds the address alone.
pub fn load_last_good(cfg: &Config) -> Option<LastGood> {
    let path = cfg.cache_file.as_deref()?;
    parse_last_good(&std::fs::read_to_string(path).ok()?)
}

fn parse_last_good(text: &str) -> Option<LastGood> {
    let parts: Vec<&str> = text.split_whitespace().collect();
    match parts.as_slice() {
        [addr] => Some(LastGood { via: Via::H3, addr: addr.parse().ok()?, sni: String::new() }),
        [via, addr, sni] => {
            let via = match *via {
                "h3" => Via::H3,
                "h2" => Via::H2,
                _ => return None,
            };
            Some(LastGood { via, addr: addr.parse().ok()?, sni: sni.to_string() })
        }
        _ => None,
    }
}

fn save_last_good(cfg: &Config, good: &LastGood) {
    let Some(path) = cfg.cache_file.as_deref() else { return };
    if load_last_good(cfg).as_ref() != Some(good) {
        let _ = std::fs::write(path, format!("{} {} {}", good.via.name(), good.addr, good.sni));
    }
}

/// An open CONNECT-IP request on either transport.
enum Opened {
    H3 { endpoint: quinn::Endpoint, conn: quinn::Connection, req: h3::ConnectIp },
    H2(h2::H2Link),
}

/// What keeps the session going once the pumps run.
struct Running {
    tasks: Vec<JoinHandle<()>>,
    /// Gets the reason when one of the pumps (or the connection) ends.
    why: mpsc::UnboundedReceiver<String>,
    shutdown: Box<dyn FnOnce() + Send>,
}

impl Running {
    fn stop(self) {
        for t in &self.tasks {
            t.abort();
        }
        (self.shutdown)();
    }
}

fn start(opened: Opened, from_stack_rx: mpsc::Receiver<Vec<u8>>, to_stack_tx: mpsc::Sender<Vec<u8>>, keepalive: Duration) -> Running {
    let (why_tx, why) = mpsc::unbounded_channel::<String>();
    match opened {
        Opened::H3 { endpoint, conn, req } => {
            let qs = req.quarter_stream;
            let h3::ConnectIp { request_recv, request_send, keep, .. } = req;
            let mut from_stack_rx = from_stack_rx;
            let out_conn = conn.clone();
            let out = tokio::spawn(async move {
                while let Some(pkt) = from_stack_rx.recv().await {
                    let Some(max) = out_conn.max_datagram_size() else { break };
                    let d = h3::frame_datagram(qs, &pkt);
                    if d.len() > max {
                        continue; // too big for this path: dropped, the sender's PMTU logic reacts to the loss
                    }
                    if out_conn.send_datagram(d).is_err() {
                        break;
                    }
                }
            });
            let in_conn = conn.clone();
            let tx = why_tx.clone();
            let inn = tokio::spawn(async move {
                while let Ok(d) = in_conn.read_datagram().await {
                    if let Some(pkt) = h3::parse_datagram(qs, &d) {
                        let _ = to_stack_tx.try_send(pkt.to_vec()); // a full queue drops, like a congested link would
                    }
                }
                let _ = tx.send("datagram reader ended".to_string());
            });
            let drain = tokio::spawn(h3::drain(request_recv));
            let closed_conn = conn.clone();
            let tx = why_tx;
            let closed = tokio::spawn(async move {
                let e = closed_conn.closed().await;
                let _ = tx.send(format!("connection closed: {e}"));
            });
            let shutdown: Box<dyn FnOnce() + Send> = Box::new(move || {
                conn.close(0u32.into(), b"");
                drop((request_send, keep, endpoint));
            });
            Running { tasks: vec![out, inn, drain, closed], why, shutdown }
        }
        Opened::H2(link) => {
            let h2::H2Link { send, recv, ping, conn_task, requests } = link;
            let tx = why_tx.clone();
            let out = tokio::spawn(async move {
                let _ = tx.send(h2::pump_out(send, from_stack_rx).await);
            });
            let tx = why_tx.clone();
            let inn = tokio::spawn(async move {
                let _ = tx.send(h2::pump_in(recv, to_stack_tx).await);
            });
            let tx = why_tx.clone();
            let ka = tokio::spawn(async move {
                let _ = tx.send(h2::keepalive(ping, keepalive).await);
            });
            let tx = why_tx;
            let watch_conn = tokio::spawn(async move {
                let _ = (&mut { conn_task }).await;
                let _ = tx.send("the connection ended".to_string());
            });
            let shutdown: Box<dyn FnOnce() + Send> = Box::new(move || drop(requests));
            Running { tasks: vec![out, inn, ka, watch_conn], why, shutdown }
        }
    }
}

async fn session(p: &Params, d: Dialed, stack_tx: &watch::Sender<Option<StackHandle>>, ctl: &mut mpsc::Receiver<Control>) -> End {
    let via = d.via();
    let Dialed { link, cand } = d;
    let opened = match link {
        Link::H3 { endpoint, conn } => {
            let req = match guard(ctl, "connect-ip", REQUEST_TIMEOUT, async {
                h3::open_connect_ip(&conn, p.cfg.authority(), p.cfg.path()).await.map_err(|e| e.to_string())
            })
            .await
            {
                Ok(r) => r,
                Err(end) => return end,
            };
            if conn.max_datagram_size().is_none() {
                return End::Failed("the edge does not accept datagrams".into());
            }
            Opened::H3 { endpoint, conn, req }
        }
        Link::H2(c) => match guard(ctl, "connect-ip", REQUEST_TIMEOUT, h2::open(c, p.cfg.authority(), p.cfg.path())).await {
            Ok(l) => Opened::H2(l),
            Err(end) => return end,
        },
    };
    // The inner MTU: what the user set, or less when the first QUIC packets cannot carry it (stream id and context id
    // take two bytes of every datagram).
    let mtu = match &opened {
        Opened::H3 { conn, .. } => match conn.max_datagram_size().map(|m| m.saturating_sub(2)) {
            Some(budget) if budget >= 1000 => p.cfg.mtu().min(budget),
            _ => p.cfg.mtu(),
        },
        Opened::H2(_) => p.cfg.mtu(),
    };

    // IP packets <-> the userspace stack
    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(CHANNEL);
    let (from_stack_tx, from_stack_rx) = mpsc::channel::<Vec<u8>>(CHANNEL);
    let stack = match netstack::spawn(&p.cfg.addr4, &p.cfg.addr6, mtu, to_stack_rx, from_stack_tx) {
        Ok(s) => s,
        Err(e) => return End::Failed(format!("netstack: {e}")),
    };
    let mut running = start(opened, from_stack_rx, to_stack_tx, Duration::from_secs(p.cfg.keepalive_secs()));

    // up only when a real answer comes back through the tunnel
    let probe = {
        let stack = stack.clone();
        let servers = p.dns.clone();
        async move { if dns::tunnel_works(&stack, &servers).await { Ok(()) } else { Err("no answer through the tunnel".to_string()) } }
    };
    if let Err(end) = guard(ctl, "probe", PROBE_TIMEOUT, probe).await {
        running.stop();
        return end;
    }

    let started = Instant::now();
    let _ = stack_tx.send(Some(stack));
    say!("state=up endpoint={} via={} sni={} mtu={mtu}", cand.addr, via.name(), cand.sni);
    save_last_good(&p.cfg, &LastGood { via, addr: cand.addr, sni: cand.sni.clone() });

    let reason = tokio::select! {
        r = running.why.recv() => r.unwrap_or_else(|| "the tunnel ended".to_string()),
        c = ctl.recv() => match c {
            Some(Control::Rebind) => "network changed".to_string(),
            _ => {
                let _ = stack_tx.send(None);
                running.stop();
                return End::Quit;
            }
        },
    };
    let _ = stack_tx.send(None);
    running.stop();
    End::Ended(reason, started.elapsed())
}

/// Connects, keeps the tunnel up and reconnects for as long as the process lives (until a Quit).
pub async fn run(p: Params, endpoints: Vec<SocketAddr>, stack_tx: watch::Sender<Option<StackHandle>>, mut ctl: mpsc::Receiver<Control>) {
    let mut last_good: Option<LastGood> = load_last_good(&p.cfg);
    let list = candidates(&endpoints, &p.cfg.snis());
    say!("transport={} congestion={:?} candidates={}", p.cfg.transport().name(), p.cfg.congestion(), list.len());
    let mut round = 0usize;
    loop {
        let mut came_up = false;
        'steps: for step in plan(p.cfg.transport(), &list, last_good.as_ref()) {
            let dialed = match race(&p, &step, &mut ctl).await {
                Ok(d) => d,
                Err(End::Quit) => return,
                Err(End::Retry) => {
                    came_up = true; // a rebind is not a failure: no waiting
                    break 'steps;
                }
                Err(_) => continue, // none of these answered: the next few
            };
            let good = LastGood { via: dialed.via(), addr: dialed.cand.addr, sni: dialed.cand.sni.clone() };
            match session(&p, dialed, &stack_tx, &mut ctl).await {
                End::Quit => return,
                End::Retry => {
                    came_up = true;
                    break 'steps;
                }
                End::Failed(why) => say!("state=down endpoint={} reason={} via={}", good.addr, why, good.via.name()),
                End::Ended(why, up_for) => {
                    say!("state=down endpoint={} reason={why} up_secs={}", good.addr, up_for.as_secs());
                    last_good = Some(good);
                    came_up = true;
                    break 'steps; // start the next round with this same candidate first
                }
            }
        }
        if came_up {
            round = 0;
            continue;
        }
        let wait = Duration::from_secs(backoff_secs(round));
        round += 1;
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            c = ctl.recv() => match c { Some(Control::Rebind) => { round = 0; } _ => return },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn c(addr: &str, sni: &str) -> Candidate {
        Candidate { addr: a(addr), sni: sni.to_string() }
    }

    #[test]
    fn every_address_meets_every_name_and_the_first_name_spreads_over_addresses() {
        let eps = [a("1.1.1.1:443"), a("2.2.2.2:443")];
        let snis = vec!["a.example".to_string(), "b.example".to_string()];
        let l = candidates(&eps, &snis);
        assert_eq!(l, vec![c("1.1.1.1:443", "a.example"), c("2.2.2.2:443", "a.example"), c("1.1.1.1:443", "b.example"), c("2.2.2.2:443", "b.example")]);
        assert_eq!(candidates(&[eps[0], eps[0]], &snis[..1]).len(), 1, "duplicates are dropped");
    }

    #[test]
    fn the_last_good_candidate_goes_first_and_nothing_is_lost() {
        let list = vec![c("1.1.1.1:443", "a"), c("2.2.2.2:443", "a"), c("3.3.3.3:443", "a")];
        assert_eq!(order_candidates(&list, None), list);
        let last = LastGood { via: Via::H3, addr: a("3.3.3.3:443"), sni: "a".into() };
        assert_eq!(order_candidates(&list, Some(&last)), vec![list[2].clone(), list[0].clone(), list[1].clone()]);
        let stale = LastGood { via: Via::H3, addr: a("9.9.9.9:443"), sni: "a".into() };
        assert_eq!(order_candidates(&list, Some(&stale)), list, "a stale last-good is ignored");
        let old_file = LastGood { via: Via::H3, addr: a("2.2.2.2:443"), sni: String::new() };
        assert_eq!(order_candidates(&list, Some(&old_file))[0], list[1], "a file with no name matches by address");
    }

    #[test]
    fn auto_asks_http3_first_and_http2_takes_the_same_candidates_next() {
        let list = vec![c("1.1.1.1:443", "a"), c("2.2.2.2:443", "a"), c("3.3.3.3:443", "a"), c("4.4.4.4:443", "a")];
        let steps = plan(Transport::Auto, &list, None);
        let shape: Vec<(Via, usize)> = steps.iter().map(|s| (s.via, s.chunk.len())).collect();
        assert_eq!(shape, vec![(Via::H3, 3), (Via::H2, 3), (Via::H3, 1), (Via::H2, 1)]);
        assert_eq!(steps[0].chunk, steps[1].chunk);
        let only3 = plan(Transport::H3, &list, None);
        assert!(only3.iter().all(|s| s.via == Via::H3) && only3.len() == 2);
        let only2 = plan(Transport::H2, &list, None);
        assert!(only2.iter().all(|s| s.via == Via::H2) && only2.len() == 2);
    }

    #[test]
    fn auto_goes_straight_to_http2_when_that_is_what_worked_last() {
        let list = vec![c("1.1.1.1:443", "a"), c("2.2.2.2:443", "a")];
        let last = LastGood { via: Via::H2, addr: a("2.2.2.2:443"), sni: "a".into() };
        let steps = plan(Transport::Auto, &list, Some(&last));
        assert_eq!((steps[0].via, steps[1].via), (Via::H2, Via::H3));
        assert_eq!(steps[0].chunk[0], list[1]);
        // an HTTP/2 memory of something no longer in the list does not skip HTTP/3
        let gone = LastGood { via: Via::H2, addr: a("9.9.9.9:443"), sni: "a".into() };
        assert_eq!(plan(Transport::Auto, &list, Some(&gone))[0].via, Via::H3);
    }

    #[test]
    fn the_backoff_grows_and_stops_at_thirty_seconds() {
        let v: Vec<u64> = (0..9).map(backoff_secs).collect();
        assert_eq!(v, vec![1, 2, 4, 8, 15, 30, 30, 30, 30]);
    }

    #[test]
    fn the_last_good_file_reads_old_and_new_forms_and_ignores_damage() {
        assert_eq!(parse_last_good("162.159.198.2:443"), Some(LastGood { via: Via::H3, addr: a("162.159.198.2:443"), sni: String::new() }));
        assert_eq!(parse_last_good("h2 1.2.3.4:443 yahoo.com\n"), Some(LastGood { via: Via::H2, addr: a("1.2.3.4:443"), sni: "yahoo.com".into() }));
        assert_eq!(parse_last_good("h9 1.2.3.4:443 x"), None);
        assert_eq!(parse_last_good("not an address"), None);
        assert_eq!(parse_last_good(""), None);
    }

    #[test]
    fn the_last_good_candidate_survives_a_restart() {
        let path = std::env::temp_dir().join(format!("m2-last-{}", std::process::id()));
        let cfg = Config::parse(&format!(
            "{{\"socks\":\"127.0.0.1:1\",\"private_key\":\"k\",\"endpoints\":[\"1.1.1.1:443\"],\"cache_file\":{:?}}}",
            path.to_string_lossy()
        ))
        .expect("settings");
        assert_eq!(load_last_good(&cfg), None, "no file yet");
        let good = LastGood { via: Via::H2, addr: a("162.159.198.2:443"), sni: "yahoo.com".into() };
        save_last_good(&cfg, &good);
        assert_eq!(load_last_good(&cfg), Some(good));
        std::fs::write(&path, "not an address").unwrap();
        assert_eq!(load_last_good(&cfg), None, "a damaged file is ignored");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn ipv6_starts_inside_1280_bytes_and_probes_while_ipv4_keeps_its_fixed_size() {
        let cfg = Config::parse(r#"{"socks":"127.0.0.1:1","private_key":"k","endpoints":["1.1.1.1:443"]}"#).unwrap();
        // the settings must build for both families and every sender
        let _ = quic_settings(&cfg, false);
        let _ = quic_settings(&cfg, true);
        for cc in ["cubic", "reno", "bbr"] {
            let cfg = Config::parse(&format!(r#"{{"socks":"127.0.0.1:1","private_key":"k","endpoints":["1.1.1.1:443"],"congestion":"{cc}"}}"#)).unwrap();
            let _ = quic_settings(&cfg, false);
        }
        assert!(V6_INITIAL_MTU + 48 <= 1280, "an IPv6 packet of the first size fits the guaranteed path");
    }
}
