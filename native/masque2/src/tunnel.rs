//! The tunnel itself: a QUIC connection to the edge, one CONNECT-IP request on it, and a userspace network stack
//! that turns the IP packets of that request into TCP/UDP sockets for the SOCKS side.
//!
//! Battery notes: one UDP socket, one QUIC connection, no path-MTU probing, a keepalive the app can stretch, and
//! nothing that wakes up on a timer while the tunnel is idle apart from what the netstack and QUIC need.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{mpsc, watch};

use crate::config::Config;
use crate::netstack::{self, StackHandle};
use crate::{dns, h3};

/// How long one handshake may take. Several endpoints are tried at once, so a silent one costs this once, not once each.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// How many endpoints are tried at the same time, and how much later each next one starts. A working first one is
/// never raced for long: the others only start 250 ms apart and are dropped the moment one handshake succeeds.
const RACE_WIDTH: usize = 3;
const RACE_STAGGER: Duration = Duration::from_millis(250);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const PROBE_TIMEOUT: Duration = Duration::from_secs(12);
const SOCKET_BUF: usize = 512 * 1024;
const DATAGRAM_BUF: usize = 512 * 1024;
const CHANNEL: usize = 512;
const BACKOFF_STEPS: [u64; 6] = [1, 2, 4, 8, 15, 30];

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

/// The endpoints in the order to try: the one that worked last first, then the rest as listed.
pub fn order_endpoints(list: &[SocketAddr], last_good: Option<SocketAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(list.len());
    if let Some(g) = last_good.filter(|g| list.contains(g)) {
        out.push(g);
    }
    for e in list {
        if !out.contains(e) {
            out.push(*e);
        }
    }
    out
}

/// Seconds to wait after the `round`-th round in which no endpoint worked (0-based).
pub fn backoff_secs(round: usize) -> u64 {
    BACKOFF_STEPS[round.min(BACKOFF_STEPS.len() - 1)]
}

fn quic_settings(cfg: &Config) -> quinn::TransportConfig {
    let keepalive = cfg.keepalive_secs();
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(Duration::from_secs(keepalive)));
    let idle = Duration::from_secs(keepalive * 2 + 5);
    t.max_idle_timeout(quinn::IdleTimeout::try_from(idle).ok());
    // No path-MTU probing (its probes are traffic nobody asked for): the size is fixed from the tunnel MTU.
    t.mtu_discovery_config(None);
    t.initial_mtu((cfg.mtu() as u16 + 60).clamp(1300, 1452));
    t.datagram_receive_buffer_size(Some(DATAGRAM_BUF));
    t.datagram_send_buffer_size(DATAGRAM_BUF);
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
    pub client: quinn::ClientConfig,
    pub dns: Vec<IpAddr>,
}

pub fn client_config(cfg: &Config, tls: rustls::ClientConfig) -> Result<quinn::ClientConfig, String> {
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| format!("quic tls: {e}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic));
    client.transport_config(Arc::new(quic_settings(cfg)));
    Ok(client)
}

/// A QUIC connection that finished its handshake, with the endpoint that must stay alive for it.
struct Dialed {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    addr: SocketAddr,
}

async fn dial_one(client: quinn::ClientConfig, sni: String, addr: SocketAddr, delay: Duration) -> Result<Dialed, (SocketAddr, String)> {
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    say!("state=connecting endpoint={addr}");
    let endpoint = make_endpoint(addr).map_err(|e| (addr, format!("udp socket: {e}")))?;
    let connecting = endpoint.connect_with(client, addr, &sni).map_err(|e| (addr, format!("connect: {e}")))?;
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting).await {
        Ok(Ok(conn)) => Ok(Dialed { _endpoint: endpoint, conn, addr }),
        Ok(Err(e)) => Err((addr, format!("handshake: {e}"))),
        Err(_) => Err((addr, "handshake: timed out".to_string())),
    }
}

/// Tries the endpoints of `chunk` together (each starting a little after the one before) and returns the first
/// handshake that succeeds. The others are dropped at once.
async fn race(p: &Params, chunk: &[SocketAddr], ctl: &mut mpsc::Receiver<Control>) -> Result<Dialed, End> {
    let mut set = tokio::task::JoinSet::new();
    for (i, a) in chunk.iter().enumerate() {
        set.spawn(dial_one(p.client.clone(), p.cfg.sni().to_string(), *a, RACE_STAGGER * i as u32));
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
                Some(Ok(Err((addr, why)))) => {
                    say!("state=down endpoint={addr} reason={why}");
                    last = why;
                }
                Some(Err(_)) => {}
            },
            c = ctl.recv() => return Err(match c { Some(Control::Rebind) => End::Retry, _ => End::Quit }),
        }
    }
}

/// The endpoint remembered from the last time a tunnel came up (a missing or damaged file is no problem).
pub fn load_last_good(cfg: &Config) -> Option<SocketAddr> {
    let path = cfg.cache_file.as_deref()?;
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn save_last_good(cfg: &Config, addr: SocketAddr) {
    let Some(path) = cfg.cache_file.as_deref() else { return };
    if load_last_good(cfg) != Some(addr) {
        let _ = std::fs::write(path, addr.to_string());
    }
}

async fn session(p: &Params, d: Dialed, stack_tx: &watch::Sender<Option<StackHandle>>, ctl: &mut mpsc::Receiver<Control>) -> End {
    let Dialed { _endpoint, conn, addr } = d;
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
    let qs = req.quarter_stream;

    // IP packets <-> the userspace stack
    let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(CHANNEL);
    let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(CHANNEL);
    let stack = match netstack::spawn(&p.cfg.addr4, &p.cfg.addr6, p.cfg.mtu(), to_stack_rx, from_stack_tx) {
        Ok(s) => s,
        Err(e) => return End::Failed(format!("netstack: {e}")),
    };
    let out_conn = conn.clone();
    let out_task = tokio::spawn(async move {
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
    let in_task = tokio::spawn(async move {
        while let Ok(d) = in_conn.read_datagram().await {
            if let Some(pkt) = h3::parse_datagram(qs, &d) {
                let _ = to_stack_tx.try_send(pkt.to_vec()); // a full queue drops, like a congested link would
            }
        }
    });
    let h3::ConnectIp { request_recv, request_send, .. } = req;
    let drain_task = tokio::spawn(h3::drain(request_recv));

    let finish = |tasks: &[&tokio::task::JoinHandle<()>]| {
        for t in tasks {
            t.abort();
        }
    };

    // up only when a real answer comes back through the tunnel
    let probe = {
        let stack = stack.clone();
        let servers = p.dns.clone();
        async move { if dns::tunnel_works(&stack, &servers).await { Ok(()) } else { Err("no answer through the tunnel".to_string()) } }
    };
    if let Err(end) = guard(ctl, "probe", PROBE_TIMEOUT, probe).await {
        finish(&[&out_task, &in_task, &drain_task]);
        conn.close(0u32.into(), b"");
        return end;
    }

    let started = Instant::now();
    let _ = stack_tx.send(Some(stack));
    say!("state=up endpoint={addr}");
    save_last_good(&p.cfg, addr);

    let reason = tokio::select! {
        e = conn.closed() => format!("connection closed: {e}"),
        _ = &mut { in_task } => "datagram reader ended".to_string(),
        c = ctl.recv() => match c { Some(Control::Rebind) => "network changed".to_string(), _ => {
            let _ = stack_tx.send(None);
            drain_task.abort();
            out_task.abort();
            conn.close(0u32.into(), b"");
            drop(request_send);
            return End::Quit;
        } },
    };
    let _ = stack_tx.send(None);
    drain_task.abort();
    out_task.abort();
    conn.close(0u32.into(), b"");
    drop(request_send);
    End::Ended(reason, started.elapsed())
}

/// Connects, keeps the tunnel up and reconnects for as long as the process lives (until a Quit).
pub async fn run(p: Params, endpoints: Vec<SocketAddr>, stack_tx: watch::Sender<Option<StackHandle>>, mut ctl: mpsc::Receiver<Control>) {
    let mut last_good: Option<SocketAddr> = load_last_good(&p.cfg);
    let mut round = 0usize;
    loop {
        let mut came_up = false;
        let order = order_endpoints(&endpoints, last_good);
        'chunks: for chunk in order.chunks(RACE_WIDTH) {
            let dialed = match race(&p, chunk, &mut ctl).await {
                Ok(d) => d,
                Err(End::Quit) => return,
                Err(End::Retry) => {
                    came_up = true; // a rebind is not a failure: no waiting
                    break 'chunks;
                }
                Err(_) => continue, // none of these answered: the next few
            };
            let addr = dialed.addr;
            match session(&p, dialed, &stack_tx, &mut ctl).await {
                End::Quit => return,
                End::Retry => {
                    came_up = true;
                    break 'chunks;
                }
                End::Failed(why) => say!("state=down endpoint={addr} reason={why}"),
                End::Ended(why, up_for) => {
                    say!("state=down endpoint={addr} reason={why} up_secs={}", up_for.as_secs());
                    last_good = Some(addr);
                    came_up = true;
                    break 'chunks; // start the next round with this same endpoint first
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

    #[test]
    fn the_last_good_endpoint_goes_first_and_nothing_is_lost() {
        let list = [a("1.1.1.1:443"), a("2.2.2.2:443"), a("3.3.3.3:443")];
        assert_eq!(order_endpoints(&list, None), list.to_vec());
        assert_eq!(order_endpoints(&list, Some(a("3.3.3.3:443"))), vec![a("3.3.3.3:443"), a("1.1.1.1:443"), a("2.2.2.2:443")]);
        assert_eq!(order_endpoints(&list, Some(a("9.9.9.9:443"))), list.to_vec(), "a stale last-good is ignored");
        let dup = [a("1.1.1.1:443"), a("1.1.1.1:443")];
        assert_eq!(order_endpoints(&dup, None), vec![a("1.1.1.1:443")]);
    }

    #[test]
    fn the_backoff_grows_and_stops_at_thirty_seconds() {
        let v: Vec<u64> = (0..9).map(backoff_secs).collect();
        assert_eq!(v, vec![1, 2, 4, 8, 15, 30, 30, 30, 30]);
    }

    #[test]
    fn the_last_good_endpoint_survives_a_restart() {
        let path = std::env::temp_dir().join(format!("m2-last-{}", std::process::id()));
        let cfg = Config::parse(&format!(
            "{{\"socks\":\"127.0.0.1:1\",\"private_key\":\"k\",\"endpoints\":[\"1.1.1.1:443\"],\"cache_file\":{:?}}}",
            path.to_string_lossy()
        ))
        .expect("settings");
        assert_eq!(load_last_good(&cfg), None, "no file yet");
        save_last_good(&cfg, a("162.159.198.2:443"));
        assert_eq!(load_last_good(&cfg), Some(a("162.159.198.2:443")));
        std::fs::write(&path, "not an address").unwrap();
        assert_eq!(load_last_good(&cfg), None, "a damaged file is ignored");
        let _ = std::fs::remove_file(&path);
    }
}
