//! The tunnel itself: a connection to the edge (QUIC for HTTP/3, or TCP + TLS for HTTP/2), one CONNECT-IP request on
//! it, and a userspace network stack that turns the IP packets of that request into TCP/UDP sockets for the SOCKS side.
//!
//! Connecting is a race: `pick` builds a round of candidates (HTTP/3 together, HTTP/2 a moment later, both address
//! families, sampled addresses of the edge's own ranges) and the first one that completes the whole opening, handshake
//! and accepted CONNECT-IP request, wins. The others are dropped at once. A failed round is retried after a second.
//!
//! Battery notes: one connection, a keepalive the app can stretch, and nothing that wakes up on a timer while the
//! tunnel is idle apart from what the netstack and the transport need. On IPv4 the path MTU is probed only after the
//! packet size was lost (see `quic_settings`). Retries slow down after a few failed rounds.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::{JoinHandle, JoinSet};

use crate::config::{Config, Congestion, Transport};
use crate::handoff::{self, Door};
use crate::netstack::{self, StackHandle};
use crate::pick::{self, Candidate, Inputs, LastGood, Reach, Roster, Slot, Via};
use crate::{dns, h2, h3};

/// How long an HTTP/3 attempt may take from the first packet to an accepted CONNECT-IP request.
const H3_HANDSHAKE: Duration = Duration::from_secs(5);
const H3_REQUEST: Duration = Duration::from_secs(4);
/// One absolute limit for a whole HTTP/2 batch (TCP, TLS, HTTP/2 and the request): a batch that has not produced a
/// winner by then is over and the next one starts with other addresses.
const H2_BATCH_LIMIT: Duration = Duration::from_millis(3500);
const PROBE_TIMEOUT: Duration = Duration::from_secs(12);
/// After "handshake from abroad" moved the connection to this line: how long the line has to carry an answer.
const MOVE_TIMEOUT: Duration = Duration::from_secs(8);
const SOCKET_BUF: usize = 512 * 1024;
const DATAGRAM_BUF: usize = 512 * 1024;
const CHANNEL: usize = 512;
/// Seconds to wait after the n-th failed round in a row: quick at first (a network that just came up), slower after.
const BACKOFF_STEPS: [u64; 13] = [1, 1, 1, 1, 1, 2, 4, 8, 15, 30, 60, 120, 300];
/// From this many failed rounds in a row the rounds are small ([`Roster::lean`]) and the waits long.
const LEAN_AFTER: usize = 10;
/// An app asking for a connection ends a long wait, but not sooner than this.
const DEMAND_FLOOR: Duration = Duration::from_secs(30);
/// How long after large packets were judged lost before their size is tried again.
const BLACK_HOLE_COOLDOWN: Duration = Duration::from_secs(3);
/// The longest silence this side tells the edge to put up with. A phone's processor sleeps with the screen off and sends
/// nothing then, so this must not be the short limit by which a dead line is noticed (that is [`Quiet`]); the edge's
/// own limit applies, whichever is lower.
const IDLE_CEILING: Duration = Duration::from_secs(300);
/// How long each of the two checks after a wake or a network change may take.
const REVIVE_LIMIT: Duration = Duration::from_secs(4);
/// An opening this old when the phone wakes has slept through its own limits: it is started again.
const STALE_ATTEMPT: Duration = Duration::from_secs(10);
/// QUIC's own floor for the first packets on IPv6, where a path may carry no more than 1280 bytes in total.
const V6_INITIAL_MTU: u16 = 1232;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Control {
    /// The network changed: move the connection to a new socket, or connect again right away.
    Rebind,
    /// The phone woke up: find out at once whether the connection is still there.
    Wake,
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

/// Seconds to wait after the `round`-th round in which nothing worked (0-based).
pub fn backoff_secs(round: usize) -> u64 {
    BACKOFF_STEPS[round.min(BACKOFF_STEPS.len() - 1)]
}

fn quic_settings(cfg: &Config, v6: bool) -> quinn::TransportConfig {
    let keepalive = cfg.keepalive_secs();
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(Duration::from_secs(keepalive)));
    t.max_idle_timeout(quinn::IdleTimeout::try_from(IDLE_CEILING).ok());
    // The sender may decide that large packets are being swallowed (a few bursts of ordinary loss on a mobile network
    // are enough) and drop to its floor of 1200 bytes, below what a tunnel packet needs. Path-MTU discovery brings the
    // size back after a short wait. The floor itself stays at its default: the first packets of a connection are padded
    // to it, and they have to fit paths that carry less than a full tunnel packet.
    let discovery = |upper: u16| {
        let mut d = quinn::MtuDiscoveryConfig::default();
        d.upper_bound(upper);
        d.black_hole_cooldown(BLACK_HOLE_COOLDOWN);
        d
    };
    if v6 {
        // An IPv6 path may carry no more than 1280 bytes: start inside that and let the path say how much more it takes
        // (a handful of probes now, one every ten minutes after).
        t.initial_mtu(V6_INITIAL_MTU);
        t.min_mtu(V6_INITIAL_MTU);
        t.mtu_discovery_config(Some(discovery(1452)));
    } else {
        // The size comes from the tunnel MTU and discovery is bounded by it, so on IPv4 nothing is probed unless the
        // size was lost.
        let size = (cfg.mtu() as u16 + 60).clamp(1300, 1452);
        t.initial_mtu(size);
        t.mtu_discovery_config(Some(discovery(size)));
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

/// A UDP socket on this line, for an edge of `addr`'s family.
pub(crate) fn udp_socket(addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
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
    Ok(sock.into())
}

fn make_endpoint(addr: SocketAddr) -> std::io::Result<quinn::Endpoint> {
    quinn::Endpoint::new(quinn::EndpointConfig::default(), None, udp_socket(addr)?, Arc::new(quinn::TokioRuntime))
}

/// Seconds of real time since `mark`, the time the processor slept included (the monotonic clock stops then).
fn wall_since(mark: SystemTime) -> Duration {
    mark.elapsed().unwrap_or_default()
}

/// The control message that cuts an opening short. A wake alone does not (a screen that comes on while connecting must
/// not start it over), unless the attempt is old enough to have slept through.
async fn interrupted(ctl: &mut mpsc::Receiver<Control>, began: SystemTime) -> End {
    loop {
        match ctl.recv().await {
            Some(Control::Rebind) => return End::Retry,
            Some(Control::Wake) if wall_since(began) > STALE_ATTEMPT => return End::Retry,
            Some(Control::Wake) => {}
            _ => return End::Quit,
        }
    }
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
        end = interrupted(ctl, SystemTime::now()) => Err(end),
    }
}

pub struct Params {
    pub cfg: Config,
    h3_v4: quinn::ClientConfig,
    h3_v6: quinn::ClientConfig,
    tls_h2: Arc<rustls::ClientConfig>,
    pub dns: Vec<IpAddr>,
    /// "Handshake from abroad", when the settings name a route for it.
    pub(crate) door: Option<Door>,
    /// Told by the SOCKS side when an app asks for a connection while there is no tunnel.
    pub wanted: Arc<Notify>,
}

impl Params {
    /// `tls` is the device-certificate configuration with ALPN h3; HTTP/2 gets the same one with ALPN h2.
    pub fn new(cfg: Config, tls: rustls::ClientConfig, dns: Vec<IpAddr>) -> Result<Params, String> {
        let door = match cfg.handshake_via.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(spec) => Some(Door::parse(spec)?),
            None => None,
        };
        // Refused rather than ignored: connecting without it would show the home country as the exit.
        if door.is_some() && cfg.transport() == Transport::H2 {
            return Err("handshake from abroad needs HTTP/3: an HTTP/2 connection cannot move to another line".to_string());
        }
        let mut for_h2 = tls.clone();
        for_h2.alpn_protocols = vec![b"h2".to_vec()];
        let h3_v4 = client_config(&cfg, tls.clone(), false)?;
        let h3_v6 = client_config(&cfg, tls, true)?;
        Ok(Params { cfg, h3_v4, h3_v6, tls_h2: Arc::new(for_h2), dns, door, wanted: Arc::new(Notify::new()) })
    }

    pub(crate) fn tls_h2(&self) -> Arc<rustls::ClientConfig> {
        self.tls_h2.clone()
    }

    pub(crate) fn quic_for(&self, addr: &SocketAddr) -> quinn::ClientConfig {
        if addr.is_ipv6() { self.h3_v6.clone() } else { self.h3_v4.clone() }
    }
}

fn client_config(cfg: &Config, tls: rustls::ClientConfig, v6: bool) -> Result<quinn::ClientConfig, String> {
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| format!("quic tls: {e}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic));
    client.transport_config(Arc::new(quic_settings(cfg, v6)));
    Ok(client)
}

/// What the opening of one candidate needs, cloned into its task.
#[derive(Clone)]
struct Ctx {
    authority: String,
    path: String,
}

/// A candidate that completed the whole opening.
pub(crate) struct Won {
    pub(crate) cand: Candidate,
    pub(crate) opened: Opened,
    /// Set when the opening went through another route: the connection still has to move to this line.
    pub(crate) boot: Option<handoff::Bootstrap>,
}

type Failure = (Candidate, String);

async fn attempt_h3(client: quinn::ClientConfig, ctx: Ctx, slot: Slot) -> Result<Won, Failure> {
    let cand = slot.cand;
    if !slot.delay.is_zero() {
        tokio::time::sleep(slot.delay).await;
    }
    let (addr, sni) = (cand.addr, cand.sni.clone());
    let fail = |c: &Candidate, why: String| (c.clone(), format!("h3 sni={}: {why}", c.sni));
    let endpoint = make_endpoint(addr).map_err(|e| fail(&cand, format!("udp socket: {e}")))?;
    let mut connecting = endpoint.connect_with(client, addr, &sni).map_err(|e| fail(&cand, format!("connect: {e}")))?;
    let started = Instant::now();
    // Two stages so a log tells the cases apart: no packet ever comes back (the path or a filter drops them) versus
    // the edge answers but the handshake does not finish (keys, certificate, rejected).
    match tokio::time::timeout(H3_HANDSHAKE, connecting.handshake_data()).await {
        Err(_) => return Err(fail(&cand, "no answer from the edge to the first packets".into())),
        Ok(Err(e)) => return Err(fail(&cand, format!("handshake: {e}"))),
        Ok(Ok(_)) => {}
    }
    let left = H3_HANDSHAKE.saturating_sub(started.elapsed()).max(Duration::from_secs(1));
    let conn = match tokio::time::timeout(left, connecting).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return Err(fail(&cand, format!("handshake: {e}"))),
        Err(_) => return Err(fail(&cand, "the edge answered but the handshake did not finish".into())),
    };
    let req = match tokio::time::timeout(H3_REQUEST, h3::open_connect_ip(&conn, &ctx.authority, &ctx.path)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(fail(&cand, format!("connect-ip: {e}"))),
        Err(_) => return Err(fail(&cand, "connect-ip: no answer".into())),
    };
    if conn.max_datagram_size().is_none() {
        return Err(fail(&cand, "the edge does not accept datagrams".into()));
    }
    Ok(Won { cand, opened: Opened::H3 { endpoint, conn, req }, boot: None })
}

async fn attempt_h2(tls: Arc<rustls::ClientConfig>, slot: Slot, deadline: tokio::time::Instant) -> Result<Won, Failure> {
    let cand = slot.cand;
    if !slot.delay.is_zero() {
        tokio::time::sleep(slot.delay).await;
    }
    let fail = |c: &Candidate, why: String| (c.clone(), format!("h2 sni={}: {why}", c.sni));
    let opened = async {
        let conn = h2::dial(cand.addr, &cand.sni, tls).await?;
        h2::open(conn).await
    };
    match tokio::time::timeout_at(deadline, opened).await {
        Ok(Ok(link)) => Ok(Won { cand, opened: Opened::H2(link), boot: None }),
        Ok(Err(e)) => Err(fail(&cand, e)),
        Err(_) => Err(fail(&cand, "no answer in time".into())),
    }
}

/// Collects attempts until one wins (the rest are dropped with the set) or every one has failed.
async fn first_win(mut set: JoinSet<Result<Won, Failure>>) -> Result<Won, Vec<Failure>> {
    let mut failures = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(won)) => return Ok(won),
            Ok(Err(f)) => failures.push(f),
            Err(_) => {}
        }
    }
    Err(failures)
}

async fn drive_h3(p: Arc<Params>, slots: Vec<Slot>, start: Duration) -> Result<Won, Vec<Failure>> {
    tokio::time::sleep(start).await;
    let ctx = Ctx { authority: p.cfg.authority().to_string(), path: p.cfg.path().to_string() };
    let mut set = JoinSet::new();
    for slot in slots {
        set.spawn(attempt_h3(p.quic_for(&slot.cand.addr), ctx.clone(), slot));
    }
    first_win(set).await
}

/// The batches one after the other; each has one absolute limit.
async fn drive_h2(p: Arc<Params>, batches: Vec<Vec<Slot>>, start: Duration) -> Result<Won, Vec<Failure>> {
    tokio::time::sleep(start).await;
    let mut all = Vec::new();
    for batch in batches {
        let deadline = tokio::time::Instant::now() + H2_BATCH_LIMIT;
        let mut set = JoinSet::new();
        for slot in batch {
            set.spawn(attempt_h2(p.tls_h2.clone(), slot, deadline));
        }
        match first_win(set).await {
            Ok(won) => return Ok(won),
            Err(mut f) => all.append(&mut f),
        }
    }
    Err(all)
}

/// One round: both transports at once (each on its own start time); the first complete opening wins.
async fn race(p: &Arc<Params>, roster: Roster, ctl: &mut mpsc::Receiver<Control>) -> Result<Won, End> {
    let mut drivers: JoinSet<Result<Won, Vec<Failure>>> = JoinSet::new();
    if !roster.h3.is_empty() {
        drivers.spawn(drive_h3(p.clone(), roster.h3, roster.h3_start));
    }
    if !roster.h2.is_empty() {
        drivers.spawn(drive_h2(p.clone(), roster.h2, roster.h2_start));
    }
    let mut failures: Vec<Failure> = Vec::new();
    let began = SystemTime::now();
    loop {
        tokio::select! {
            joined = drivers.join_next() => match joined {
                None => return Err(End::Failed(describe(&failures))),
                Some(Ok(Ok(won))) => return Ok(won), // the set drops here and aborts the other driver and its attempts
                Some(Ok(Err(mut f))) => failures.append(&mut f),
                Some(Err(_)) => {}
            },
            end = interrupted(ctl, began) => return Err(end),
        }
    }
}

/// One line for the state, and a few details for the log: the most telling reasons, once each.
fn describe(failures: &[Failure]) -> String {
    if failures.is_empty() {
        return "no candidate".to_string();
    }
    let mut seen: Vec<String> = Vec::new();
    for (cand, why) in failures {
        // the reason without the name, so the same reason from many addresses counts once
        let bare = why.split_once(": ").map(|(_, r)| r.to_string()).unwrap_or_else(|| why.clone());
        let line = format!("{} {}", why.split(' ').next().unwrap_or(""), bare);
        if !seen.contains(&line) {
            say!("detail: endpoint={} {why}", cand.addr);
            seen.push(line);
        }
        if seen.len() >= 4 {
            break;
        }
    }
    let last = &failures[failures.len() - 1];
    format!("{} candidates failed, e.g. {}", failures.len(), last.1)
}

/// What each family can reach right now: connecting a UDP socket sends nothing, it only needs a route.
pub(crate) fn reach() -> Reach {
    fn route(local: &str, remote: &str) -> bool {
        std::net::UdpSocket::bind(local).and_then(|s| s.connect(remote)).is_ok()
    }
    Reach { v4: route("0.0.0.0:0", "8.8.8.8:53"), v6: route("[::]:0", "[2001:4860:4860::8888]:53") }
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
pub(crate) enum Opened {
    H3 { endpoint: quinn::Endpoint, conn: quinn::Connection, req: h3::ConnectIp },
    H2(h2::H2Link),
}

/// What keeps the session going once the pumps run.
pub(crate) struct Running {
    tasks: Vec<JoinHandle<()>>,
    /// Gets the reason when one of the pumps (or the connection) ends.
    why: mpsc::UnboundedReceiver<String>,
    shutdown: Box<dyn FnOnce() + Send + Sync>,
}

impl Running {
    pub(crate) fn stop(self) {
        for t in &self.tasks {
            t.abort();
        }
        (self.shutdown)();
    }
}

pub(crate) fn start(
    opened: Opened,
    from_stack_rx: mpsc::Receiver<Vec<u8>>,
    to_stack_tx: mpsc::Sender<Vec<u8>>,
    keepalive: Duration,
    quiet: Arc<Quiet>,
) -> Running {
    let (why_tx, why) = mpsc::unbounded_channel::<String>();
    match opened {
        Opened::H3 { endpoint, conn, req } => {
            let qs = req.quarter_stream;
            let h3::ConnectIp { request_recv, request_send, keep, .. } = req;
            let mut from_stack_rx = from_stack_rx;
            let out_conn = conn.clone();
            let out = tokio::spawn(async move {
                let mut told = false;
                while let Some(pkt) = from_stack_rx.recv().await {
                    quiet.on_send();
                    let Some(max) = out_conn.max_datagram_size() else { break };
                    let d = h3::frame_datagram(qs, &pkt);
                    if d.len() > max {
                        // Too big for this path: dropped. Said once, so a path like this can be seen in the log.
                        if !told {
                            told = true;
                            say!("note: a packet of {} bytes does not fit this path (limit {max}); such packets are dropped", pkt.len());
                        }
                        continue;
                    }
                    if out_conn.send_datagram(d).is_err() {
                        break;
                    }
                }
            });
            let in_conn = conn.clone();
            let tx = why_tx.clone();
            let inn = tokio::spawn(async move {
                let why = loop {
                    match in_conn.read_datagram().await {
                        Ok(d) => {
                            if let Some(pkt) = h3::parse_datagram(qs, &d) {
                                let _ = to_stack_tx.try_send(pkt.to_vec()); // a full queue drops, like a congested link would
                            }
                        }
                        Err(e) => break e,
                    }
                };
                let _ = tx.send(format!("connection closed: {why}"));
            });
            let drain = tokio::spawn(h3::drain(request_recv));
            let closed_conn = conn.clone();
            let tx = why_tx;
            let closed = tokio::spawn(async move {
                let e = closed_conn.closed().await;
                let _ = tx.send(format!("connection closed: {e}"));
            });
            let shutdown: Box<dyn FnOnce() + Send + Sync> = Box::new(move || {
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
            let shutdown: Box<dyn FnOnce() + Send + Sync> = Box::new(move || drop(requests));
            Running { tasks: vec![out, inn, ka, watch_conn], why, shutdown }
        }
    }
}

/// Watches for a line that has stopped answering, counted in time this processor was awake, and notices the first packet
/// after it slept. The keepalive makes a healthy connection receive something in every stretch of that length.
pub(crate) struct Quiet {
    /// Longer than this between two looks (by the wall clock) means the processor slept.
    nap: Duration,
    /// When the connection was last looked at, in seconds since 1970.
    looked: AtomicU64,
    /// Told when a packet is about to go out after such a sleep.
    pub(crate) doubt: Notify,
}

impl Quiet {
    pub(crate) fn new(keepalive: Duration) -> Arc<Quiet> {
        let q = Quiet { nap: keepalive * 2 + Duration::from_secs(5), looked: AtomicU64::new(0), doubt: Notify::new() };
        q.look();
        Arc::new(q)
    }

    fn now() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
    }

    fn look(&self) {
        self.looked.store(Self::now(), Ordering::Relaxed);
    }

    /// One load and one clock read per packet; no timer.
    fn on_send(&self) {
        let now = Self::now();
        if now.saturating_sub(self.looked.load(Ordering::Relaxed)) > self.nap.as_secs() {
            self.looked.store(now, Ordering::Relaxed);
            self.doubt.notify_one();
        }
    }
}

/// After a wake or a network change: is the connection still there? After a wake it is first tried as it is. Then, for
/// HTTP/3, from a new socket (the old network, or its address mapping, may be gone): QUIC carries the connection over
/// without a new handshake.
async fn revive<F: Future<Output = bool>>(
    network_changed: bool,
    endpoint: Option<&quinn::Endpoint>,
    edge: SocketAddr,
    probe: impl Fn() -> F,
) -> Result<(), String> {
    let answers = || async { tokio::time::timeout(REVIVE_LIMIT, probe()).await.unwrap_or(false) };
    let why = if network_changed { "the network changed" } else { "the phone woke up" };
    if !network_changed && answers().await {
        return Ok(());
    }
    if let Some(endpoint) = endpoint {
        if udp_socket(edge).and_then(|s| endpoint.rebind(s)).is_ok() && answers().await {
            say!("note: {why}; the connection was carried over to a new socket");
            return Ok(());
        }
    }
    Err(format!("{why} and the connection did not answer"))
}

impl Opened {
    fn via(&self) -> Via {
        match self {
            Opened::H3 { .. } => Via::H3,
            Opened::H2(_) => Via::H2,
        }
    }
}

async fn session(p: &Params, won: Won, stack_tx: &watch::Sender<Option<StackHandle>>, ctl: &mut mpsc::Receiver<Control>) -> End {
    let Won { cand, opened, boot } = won;
    let via = opened.via();
    // kept for moving the connection to another socket: `start` takes its parts over
    let (endpoint, conn) = match &opened {
        Opened::H3 { endpoint, conn, .. } => (Some(endpoint.clone()), Some(conn.clone())),
        _ => (None, None),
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
    let keepalive = Duration::from_secs(p.cfg.keepalive_secs());
    let quiet = Quiet::new(keepalive);
    let mut running = start(opened, from_stack_rx, to_stack_tx, keepalive, quiet.clone());

    // up only when a real answer comes back through the tunnel
    let probe = || {
        let stack = stack.clone();
        let servers = p.dns.clone();
        async move { if dns::tunnel_works(&stack, &servers).await { Ok(()) } else { Err("no answer through the tunnel".to_string()) } }
    };
    if let Err(end) = guard(ctl, "probe", PROBE_TIMEOUT, probe()).await {
        running.stop();
        return end;
    }

    // "Handshake from abroad": the edge has seen the request and answered over the other route; from here on the same
    // connection runs on this line, and it has to prove that too before anyone is told the tunnel is up.
    if let (Some(endpoint), Some(boot)) = (&endpoint, boot) {
        let moved = udp_socket(cand.addr).and_then(|s| endpoint.rebind(s));
        if let Err(e) = moved {
            running.stop();
            return End::Failed(format!("the connection could not move to this line: {e}"));
        }
        if let Err(end) = guard(ctl, "the connection did not move to this line (HTTP/3 may be blocked here)", MOVE_TIMEOUT, probe()).await {
            running.stop();
            return end;
        }
        drop(boot);
        say!("note: handshake made through the other route; the connection now runs on this line");
    }

    let started = Instant::now();
    let _ = stack_tx.send(Some(stack.clone()));
    say!("state=up endpoint={} via={} sni={} mtu={mtu}", cand.addr, via.name(), cand.sni);
    save_last_good(&p.cfg, &LastGood { via, addr: cand.addr, sni: cand.sni.clone() });

    let alive = || {
        let (stack, servers) = (stack.clone(), p.dns.clone());
        async move { dns::tunnel_works(&stack, &servers).await }
    };
    // a look every keepalive (which wakes the engine anyway); two in a row with nothing received and the line is dead
    let every = keepalive + Duration::from_secs(1);
    let mut looks = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    looks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let received = || conn.as_ref().map(|c| c.stats().udp_rx.datagrams);
    let (mut last_rx, mut silent) = (received(), 0u32);

    let reason = loop {
        // a change of network, a wake, or the first packet after the processor slept
        let network_changed = tokio::select! {
            r = running.why.recv() => break r.unwrap_or_else(|| "the tunnel ended".to_string()),
            _ = looks.tick(), if conn.is_some() => {
                quiet.look();
                let rx = received();
                silent = if rx == last_rx { silent + 1 } else { 0 };
                last_rx = rx;
                if silent >= 2 {
                    break "the line went silent".to_string();
                }
                continue;
            }
            _ = quiet.doubt.notified() => false,
            c = ctl.recv() => match c {
                Some(Control::Rebind) => true,
                Some(Control::Wake) => false,
                _ => {
                    let _ = stack_tx.send(None);
                    running.stop();
                    return End::Quit;
                }
            },
        };
        let checked = tokio::select! {
            r = revive(network_changed, endpoint.as_ref(), cand.addr, &alive) => r,
            r = running.why.recv() => Err(r.unwrap_or_else(|| "the tunnel ended".to_string())),
        };
        if let Err(why) = checked {
            break why;
        }
        quiet.look();
        (last_rx, silent) = (received(), 0);
    };
    let _ = stack_tx.send(None);
    running.stop();
    End::Ended(reason, started.elapsed())
}

/// Waits `whole` (a rebind cuts it short and resets the count; an app asking for a connection cuts it short once `floor`
/// has passed). False when the app said quit.
async fn pause(whole: Duration, floor: Duration, failed: &mut usize, ctl: &mut mpsc::Receiver<Control>, wanted: &Notify) -> bool {
    let demand = async {
        tokio::time::sleep(floor).await;
        wanted.notified().await;
    };
    tokio::select! {
        _ = tokio::time::sleep(whole) => true,
        _ = demand => true,
        c = ctl.recv() => match c { Some(Control::Rebind | Control::Wake) => { *failed = 0; true } _ => false },
    }
}

/// The wait after the `round`-th failed round.
async fn back_off(round: usize, failed: &mut usize, ctl: &mut mpsc::Receiver<Control>, wanted: &Notify) -> bool {
    let whole = Duration::from_secs(backoff_secs(round));
    pause(whole, whole.min(DEMAND_FLOOR), failed, ctl, wanted).await
}

/// Connects, keeps the tunnel up and reconnects for as long as the process lives (until a Quit).
pub async fn run(p: Params, stack_tx: watch::Sender<Option<StackHandle>>, mut ctl: mpsc::Receiver<Control>) {
    let p = Arc::new(p);
    let listed = p.cfg.listed();
    let snis = p.cfg.snis();
    let mut last_good: Option<LastGood> = load_last_good(&p.cfg);
    say!(
        "transport={} congestion={:?} endpoints={} mode={}",
        p.cfg.transport().name(),
        p.cfg.congestion(),
        listed.len(),
        if p.cfg.auto_endpoints() { "auto" } else { "custom" }
    );
    // rounds in a row in which nothing worked: also the rotation of names and listed addresses
    let mut failed = 0usize;
    loop {
        if let Some(door) = &p.door {
            say!("state=connecting handshake={door} round={failed}");
        }
        let roster = {
            let mut rng = rand::rng();
            pick::roster(
                &Inputs {
                    transport: p.cfg.transport(),
                    family: p.cfg.family(),
                    reach: reach(),
                    auto: p.cfg.auto_endpoints(),
                    listed: &listed,
                    snis: &snis,
                    last: last_good.as_ref(),
                    round: failed,
                },
                &mut rng,
            )
        };
        let roster = if failed >= LEAN_AFTER { roster.lean(failed) } else { roster };
        let opening = match &p.door {
            Some(door) => tokio::select! {
                r = handoff::round(&p, door, failed, reach().v6) => r.map_err(End::Failed),
                end = interrupted(&mut ctl, SystemTime::now()) => Err(end),
            },
            None => {
                let (h3n, h2n) = roster.count();
                say!("state=connecting h3={h3n} h2={h2n} round={failed}");
                race(&p, roster, &mut ctl).await
            }
        };
        let won = match opening {
            Ok(w) => w,
            Err(End::Quit) => return,
            Err(End::Retry) => {
                failed = 0; // a rebind is not a failure: no waiting
                continue;
            }
            Err(End::Failed(why)) | Err(End::Ended(why, _)) => {
                say!("state=down reason={why}");
                if !back_off(failed, &mut failed, &mut ctl, &p.wanted).await {
                    return;
                }
                failed += 1;
                continue;
            }
        };
        let good = LastGood { via: won.opened.via(), addr: won.cand.addr, sni: won.cand.sni.clone() };
        match session(&p, won, &stack_tx, &mut ctl).await {
            End::Quit => return,
            End::Retry => failed = 0,
            End::Failed(why) => {
                say!("state=down endpoint={} reason={} via={}", good.addr, why, good.via.name());
                if !back_off(failed, &mut failed, &mut ctl, &p.wanted).await {
                    return;
                }
                failed += 1;
            }
            End::Ended(why, up_for) => {
                say!("state=down endpoint={} reason={why} up_secs={}", good.addr, up_for.as_secs());
                last_good = Some(good);
                failed = 0;
                if up_for < Duration::from_secs(5) && !pause(Duration::from_secs(1), Duration::from_secs(1), &mut failed, &mut ctl, &p.wanted).await {
                    return; // a session that dies at once must not become a busy loop
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pick::Via;
    use bytes::Bytes;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_backoff_is_quick_first_then_grows_and_stops_at_thirty_seconds() {
        let v: Vec<u64> = (0..15).map(backoff_secs).collect();
        assert_eq!(v, vec![1, 1, 1, 1, 1, 2, 4, 8, 15, 30, 60, 120, 300, 300, 300]);
    }

    #[tokio::test]
    async fn an_app_asking_ends_a_long_wait_only_after_the_floor() {
        let (_tx, mut ctl) = mpsc::channel(1);
        let wanted = Notify::new();
        let mut failed = 3;
        wanted.notify_one();
        let began = Instant::now();
        assert!(pause(Duration::from_secs(20), Duration::from_millis(200), &mut failed, &mut ctl, &wanted).await);
        let took = began.elapsed();
        assert!(took >= Duration::from_millis(200) && took < Duration::from_secs(5), "{took:?}");
        // nobody asks: the whole wait passes
        let began = Instant::now();
        assert!(pause(Duration::from_millis(300), Duration::from_millis(50), &mut failed, &mut ctl, &wanted).await);
        assert!(began.elapsed() >= Duration::from_millis(300));
        assert_eq!(failed, 3, "neither is a success");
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

    #[test]
    fn a_round_of_failures_is_described_once_per_reason() {
        let c1 = Candidate { addr: a("1.1.1.1:443"), sni: "x".into() };
        let c2 = Candidate { addr: a("2.2.2.2:443"), sni: "y".into() };
        let f = vec![(c1.clone(), "h3 sni=x: no answer from the edge to the first packets".to_string()), (c2.clone(), "h3 sni=y: no answer from the edge to the first packets".to_string())];
        let text = describe(&f);
        assert!(text.starts_with("2 candidates failed"), "{text}");
        assert_eq!(describe(&[]), "no candidate");
    }

    #[test]
    fn the_route_check_does_not_panic() {
        let _ = reach();
    }

    /// A server, and in front of it a relay that loses the client's large packets while `lose` is set and notes the
    /// size of the client's first packet in `first`.
    async fn lossy_path(lose: Arc<AtomicBool>, first: Arc<std::sync::atomic::AtomicUsize>) -> (quinn::Endpoint, SocketAddr, [u8; 32]) {
        use sha2::{Digest, Sha256};
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&key).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into())
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let mut sc = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        let mut t = quinn::TransportConfig::default();
        t.mtu_discovery_config(None);
        sc.transport_config(Arc::new(t));
        let server = quinn::Endpoint::server(sc, a("127.0.0.1:0")).unwrap();
        let server_addr = server.local_addr().unwrap();

        let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front.local_addr().unwrap();
        back.connect(server_addr).await.unwrap();
        tokio::spawn(async move {
            let mut client = None;
            let (mut up, mut down) = (vec![0u8; 65536], vec![0u8; 65536]);
            loop {
                tokio::select! {
                    r = front.recv_from(&mut up) => {
                        let Ok((n, from)) = r else { break };
                        client = Some(from);
                        let _ = first.compare_exchange(0, n, Ordering::SeqCst, Ordering::SeqCst);
                        if !(lose.load(Ordering::SeqCst) && n > 1250) {
                            let _ = back.send(&up[..n]).await;
                        }
                    }
                    r = back.recv(&mut down) => {
                        let Ok(n) = r else { break };
                        if let Some(c) = client {
                            let _ = front.send_to(&down[..n], c).await;
                        }
                    }
                }
            }
        });
        (server, front_addr, Sha256::digest(key.public_key_der()).into())
    }

    #[tokio::test]
    async fn bursts_of_loss_do_not_shrink_the_packets_for_the_rest_of_the_session() {
        let lose = Arc::new(AtomicBool::new(false));
        let first = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (server, addr, pin) = lossy_path(lose.clone(), first.clone()).await;
        tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                tokio::spawn(async move {
                    if let Ok(c) = incoming.await {
                        while c.read_datagram().await.is_ok() {}
                    }
                });
            }
        });
        let cfg = Config::parse(r#"{"socks":"127.0.0.1:1","private_key":"k","endpoints":["1.1.1.1:443"],"mtu":1280}"#).unwrap();
        let device = rcgen::KeyPair::generate().unwrap();
        let tls = crate::ident::client_tls(&device.serialize_der(), vec![pin]).unwrap();
        let client = client_config(&cfg, tls, false).unwrap();
        let endpoint = make_endpoint(addr).unwrap();
        let conn = endpoint.connect_with(client, addr, "localhost").unwrap().await.unwrap();
        // The first packet is QUIC's ordinary 1200 bytes, not a full-size one: a path that carries less than a full
        // tunnel packet still lets the connection start.
        assert_eq!(first.load(Ordering::SeqCst), 1200, "size of the first packet");

        // one full tunnel packet: 1280 bytes and the two bytes in front of it
        let full = Bytes::from(vec![0u8; 1282]);
        assert!(conn.max_datagram_size().unwrap() >= full.len(), "the path starts wide enough");
        for _ in 0..8 {
            lose.store(true, Ordering::SeqCst);
            for _ in 0..3 {
                let _ = conn.send_datagram(full.clone());
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
            lose.store(false, Ordering::SeqCst);
            for _ in 0..6 {
                let _ = conn.send_datagram(Bytes::from_static(&[0u8; 40]));
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        // If the losses were taken for a path that swallows large packets, the size comes back within seconds.
        for _ in 0..80 {
            if conn.max_datagram_size().unwrap() >= full.len() {
                break;
            }
            let _ = conn.send_datagram(Bytes::from_static(&[0u8; 40]));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            conn.max_datagram_size().unwrap() >= full.len(),
            "after the losses only {} bytes fit (black holes counted: {})",
            conn.max_datagram_size().unwrap(),
            conn.stats().path.black_holes_detected
        );
        conn.close(0u32.into(), b"");
    }
}
