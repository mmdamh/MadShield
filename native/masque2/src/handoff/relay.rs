//! The handshake route for another program (`--relay`): a UDP port on this machine whose datagrams reach one address of
//! the edge through the door. The program makes its handshake through this port, moves its connection to the phone's own
//! line and never comes back; the route then closes by itself. Nothing runs while nothing is sent to the port.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{open, plans, race, Door, Route};
use crate::tunnel::{self, Params};

/// How long the route stays up with nothing on it. The connection has moved away by then.
pub const IDLE: Duration = Duration::from_secs(15);
/// A route younger than this is kept when the program starts over from another port: it has not had its chance yet.
const FRESH: Duration = Duration::from_secs(8);
/// Datagrams held while the route is being built (the first ones of a handshake).
const WAITING: usize = 8;

/// Reads what it needs from the settings, opens the port and serves it until the process ends.
pub async fn run(p: Params) -> Result<(), String> {
    let p = Arc::new(p);
    let door = p.door.clone().ok_or("the relay needs a handshake route")?;
    let gateway: SocketAddr = p.cfg.relay_to.as_deref().and_then(|a| a.trim().parse().ok()).ok_or("the relay needs the edge's address")?;
    let listen: SocketAddr = p.cfg.socks.parse().map_err(|_| "relay address")?;
    if !listen.ip().is_loopback() {
        return Err("the relay only listens on this machine".to_string());
    }
    let socket = UdpSocket::bind(listen).await.map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    println!("state=listening relay={listen}");
    // somewhere else every time: the program may start this afresh for each of its tries
    serve(p, door, gateway, socket, usize::from(rand::random::<u8>()), tunnel::reach().v6, IDLE).await;
    Ok(())
}

async fn finished(building: &mut Option<JoinHandle<Result<Route, String>>>) -> Result<Route, String> {
    match building {
        Some(task) => task.await.unwrap_or_else(|e| Err(e.to_string())),
        None => std::future::pending().await,
    }
}

async fn from_route(route: &mut Option<(Route, Instant)>) -> Option<(SocketAddr, Vec<u8>)> {
    match route {
        Some((route, _)) => route.recv.recv().await,
        None => std::future::pending().await,
    }
}

pub(super) async fn serve(p: Arc<Params>, door: Door, gateway: SocketAddr, socket: UdpSocket, mut round: usize, have_v6: bool, idle: Duration) {
    let mut buf = vec![0u8; 2048];
    let mut client: Option<SocketAddr> = None;
    let mut route: Option<(Route, Instant)> = None;
    let mut building: Option<JoinHandle<Result<Route, String>>> = None;
    let mut waiting: VecDeque<Vec<u8>> = VecDeque::new();
    let mut used = Instant::now();
    loop {
        tokio::select! {
            got = socket.recv_from(&mut buf) => {
                let Ok((n, from)) = got else { return };
                if client != Some(from) {
                    if route.as_ref().is_some_and(|(_, since)| since.elapsed() > FRESH) {
                        route = None;
                    }
                    waiting.clear();
                    client = Some(from);
                }
                used = Instant::now();
                if let Some((route, _)) = &route {
                    route.send.try_send_to(gateway, buf[..n].to_vec());
                    continue;
                }
                if waiting.len() == WAITING {
                    waiting.pop_front();
                }
                waiting.push_back(buf[..n].to_vec());
                if building.is_none() {
                    let (p, door, this) = (p.clone(), door.clone(), round);
                    round = round.wrapping_add(1) % 1024;
                    building = Some(tokio::spawn(async move {
                        let plans = plans(&p, &door, this, have_v6, &[gateway]).await?;
                        race(plans, |plan| {
                            let (p, door) = (p.clone(), door.clone());
                            async move { open(&p, &door, plan.hop, plan.edge, &plan.sni).await }
                        })
                        .await
                    }));
                }
            }
            opened = finished(&mut building), if building.is_some() => {
                building = None;
                match opened {
                    Ok(opened) => {
                        for datagram in waiting.drain(..) {
                            opened.send.try_send_to(gateway, datagram);
                        }
                        println!("detail: handshake route ready ({door})");
                        used = Instant::now();
                        route = Some((opened, used));
                    }
                    Err(e) => {
                        println!("detail: {e}");
                        waiting.clear();
                    }
                }
            }
            got = from_route(&mut route), if route.is_some() => match got {
                Some((from, datagram)) if from == gateway => {
                    if let Some(client) = client {
                        let _ = socket.send_to(&datagram, client).await;
                        used = Instant::now();
                    }
                }
                Some(_) => {}
                None => route = None,
            },
            _ = tokio::time::sleep_until(used + idle), if route.is_some() => {
                route = None;
                println!("detail: handshake route closed (no longer used)");
            }
        }
    }
}
