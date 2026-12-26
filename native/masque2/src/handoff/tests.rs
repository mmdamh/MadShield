use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

use super::*;
use crate::config::Config;
use crate::{dns, ident};

mod download;
mod revive;

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[test]
fn route_specs_are_read() {
    assert!(matches!(Door::parse("socks5://127.0.0.1:1080"), Ok(Door::Socks5(p)) if p.host == "127.0.0.1" && p.port == 1080 && p.login.is_none()));
    assert!(matches!(Door::parse(" HTTP://me:p@ss@host.example:8080/ "), Ok(Door::Http(p)) if p.host == "host.example" && p.login == Some(("me".into(), "p@ss".into()))));
    assert!(matches!(Door::parse("http://a%40b:p%3Ax%zz%4@h:1"), Ok(Door::Http(p)) if p.login == Some(("a@b".into(), "p:x%zz%4".into()))));
    assert!(matches!(Door::parse("socks://[2001:db8::1]:9"), Ok(Door::Socks5(p)) if p.host == "2001:db8::1"));
    let Ok(Door::Nat64(all)) = Door::parse("nat64") else { panic!("nat64") };
    assert!(all.iter().all(|g| g.country != "US" && g.country != "SI") && all.len() >= 4, "far gateways only by name");
    let Ok(Door::Nat64(some)) = Door::parse("nat64:de,US") else { panic!("by country") };
    assert!(some.iter().all(|g| g.country == "DE" || g.country == "US") && some.iter().any(|g| g.country == "US"));
    let Ok(Door::Nat64(one)) = Door::parse("nat64:2001:db8:64::/96") else { panic!("by prefix") };
    assert_eq!(one[0].prefix, "2001:db8:64::".parse::<Ipv6Addr>().unwrap());
    for wrong in ["", "DE", "nat64:XX", "https://h:1", "socks5://nohost", "socks5://h:0", "ftp://h:21"] {
        assert!(Door::parse(wrong).is_err(), "{wrong:?}");
    }
}

#[test]
fn a_route_never_shows_its_address_or_login_in_the_log() {
    let door = Door::parse("socks5://me:secretpass@proxy.example:1080").unwrap();
    assert_eq!(door.to_string(), "socks5-proxy");
    assert_eq!(Door::parse("nat64:NL,GB").unwrap().to_string(), "nat64:NL,GB");
}

#[test]
fn a_nat64_address_carries_the_ipv4_address_in_its_last_four_bytes() {
    let prefix: Ipv6Addr = "2a00:1098:2b:0:0:1::".parse().unwrap();
    assert_eq!(embed(prefix, Ipv4Addr::new(162, 159, 198, 2)), "2a00:1098:2b::1:a29f:c602".parse::<Ipv6Addr>().unwrap());
}

// ---------------------------------------------------------------- a small world on this machine

/// What the stand-ins saw.
#[derive(Default)]
struct Seen {
    /// Source addresses the edge's QUIC side got datagrams from, each change once.
    peers: Mutex<Vec<SocketAddr>>,
    /// The sockets the HTTP/2 tunnel sends from (what "abroad" looks like to the edge).
    exits: Mutex<Vec<SocketAddr>>,
    tunnels: AtomicUsize,
    tunnels_ended: AtomicUsize,
    proxy_targets: Mutex<Vec<String>>,
    /// The HTTP/3 connections the edge holds, so a test can make it drop them.
    conns: Mutex<Vec<quinn::Connection>>,
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let all = parts.concat();
    let mut sum = 0u32;
    for c in all.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_packet(src: ([u8; 4], u16), dst: ([u8; 4], u16), payload: &[u8]) -> Vec<u8> {
    let total = (28 + payload.len()) as u16;
    let udp_len = total - 20;
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 17, 0, 0];
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&src.0);
    p.extend_from_slice(&dst.0);
    let c = checksum(&[&p[..20]]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(&src.1.to_be_bytes());
    p.extend_from_slice(&dst.1.to_be_bytes());
    p.extend_from_slice(&udp_len.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    let pseudo = [&p[12..20], &[0, 17][..], &udp_len.to_be_bytes()[..]].concat();
    let c = checksum(&[&pseudo, &p[20..]]);
    p[26..28].copy_from_slice(&c.to_be_bytes());
    p
}

const BURST_PORT: u16 = 7777;
const BURST: u32 = 400;

/// What the far end sends back to a datagram for [`BURST_PORT`]: many numbered packets of a tunnel's full size or so.
fn burst_for(pkt: &[u8]) -> Option<Vec<Vec<u8>>> {
    if pkt.len() < 28 || pkt[0] != 0x45 || pkt[9] != 17 || u16::from_be_bytes([pkt[22], pkt[23]]) != BURST_PORT {
        return None;
    }
    let src = (pkt[16..20].try_into().unwrap(), BURST_PORT);
    let dst = (pkt[12..16].try_into().unwrap(), u16::from_be_bytes([pkt[20], pkt[21]]));
    Some(
        (0..BURST)
            .map(|n| {
                let mut payload = vec![0u8; 1000];
                payload[..4].copy_from_slice(&n.to_be_bytes());
                udp_packet(src, dst, &payload)
            })
            .collect(),
    )
}

/// The answer an edge's tunnel gives to a DNS query that came in as an IP packet.
fn dns_answer(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < 40 || pkt[0] != 0x45 || pkt[9] != 17 || u16::from_be_bytes([pkt[22], pkt[23]]) != 53 {
        return None;
    }
    let mut dns = pkt[28..].to_vec();
    (dns[2], dns[3], dns[7], dns[11]) = (0x81, 0x80, 1, 0);
    dns.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
    let src = (pkt[16..20].try_into().unwrap(), 53);
    let dst = (pkt[12..16].try_into().unwrap(), u16::from_be_bytes([pkt[20], pkt[21]]));
    Some(udp_packet(src, dst, &dns))
}

fn server_tls(key: &rcgen::KeyPair, cert: &rcgen::Certificate, alpn: &[u8]) -> rustls::ServerConfig {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
        .unwrap();
    tls.alpn_protocols = vec![alpn.to_vec()];
    tls
}

/// The HTTP/3 side of the edge: takes one CONNECT-IP request per connection and answers DNS through it.
fn quic_edge(tls: rustls::ServerConfig, seen: Arc<Seen>) -> SocketAddr {
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap()));
    let mut t = quinn::TransportConfig::default();
    t.mtu_discovery_config(None);
    server.transport_config(Arc::new(t));
    let endpoint = quinn::Endpoint::server(server, a("127.0.0.1:0")).unwrap();
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                seen.conns.lock().unwrap().push(conn.clone());
                let Ok(mut control) = conn.open_uni().await else { return };
                let _ = control.write_all(&[0x00, 0x04, 0x04, 0x08, 0x01, 0x33, 0x01]).await;
                let Ok((mut send, mut recv)) = conn.accept_bi().await else { return };
                let mut head = [0u8; 2048];
                let _ = recv.read(&mut head).await;
                let _ = send.write_all(&[0x01, 0x03, 0x00, 0x00, 0xC0 | 25]).await;
                while let Ok(d) = conn.read_datagram().await {
                    let from = conn.remote_address();
                    {
                        let mut peers = seen.peers.lock().unwrap();
                        if peers.last() != Some(&from) {
                            peers.push(from);
                        }
                    }
                    // quarter stream id and context id, one byte each for the first request
                    if let Some(burst) = d.get(2..).and_then(burst_for) {
                        let (conn, head) = (conn.clone(), d[..2].to_vec());
                        tokio::spawn(async move {
                            // many packets at once, as a download arrives
                            for some in burst.chunks(20) {
                                for pkt in some {
                                    let _ = conn.send_datagram(Bytes::from([head.as_slice(), pkt].concat()));
                                }
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        });
                        continue;
                    }
                    let Some(answer) = d.get(2..).and_then(dns_answer) else { continue };
                    let mut out = d[..2].to_vec();
                    out.extend_from_slice(&answer);
                    let _ = conn.send_datagram(Bytes::from(out));
                }
                drop((send, recv, control));
            });
        }
    });
    addr
}

/// The HTTP/2 side of the edge, on the same port number (TCP): its tunnel sends the UDP in it on to the HTTP/3 side.
async fn h2_edge(tls: rustls::ServerConfig, at: SocketAddr, seen: Arc<Seen>) {
    let listener = TcpListener::bind(at).await.unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let Ok(mut conn) = ::h2::server::handshake(tls).await else { return };
                let Some(Ok((request, mut respond))) = conn.accept().await else { return };
                let Ok(mut send) = respond.send_response(http::Response::new(()), false) else { return };
                seen.tunnels.fetch_add(1, Ordering::SeqCst);
                let mut body = request.into_body();
                tokio::spawn(async move { while conn.accept().await.is_some() {} });
                let (back_tx, mut back_rx) = mpsc::channel::<Vec<u8>>(256);
                tokio::spawn(async move {
                    while let Some(pkt) = back_rx.recv().await {
                        let mut capsule = BytesMut::new();
                        crate::h2::datagram_capsule(&pkt, &mut capsule);
                        if send.send_data(capsule.freeze(), false).is_err() {
                            break;
                        }
                    }
                });
                let mut reader = crate::h2::CapsuleReader::default();
                let mut flows: HashMap<u16, Arc<UdpSocket>> = HashMap::new();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    reader.push(&chunk);
                    while let Ok(Some(pkt)) = reader.next_packet() {
                        if pkt.len() < 28 || pkt[9] != 17 {
                            continue;
                        }
                        let inner: ([u8; 4], u16) = (pkt[12..16].try_into().unwrap(), u16::from_be_bytes([pkt[20], pkt[21]]));
                        let far: ([u8; 4], u16) = (pkt[16..20].try_into().unwrap(), u16::from_be_bytes([pkt[22], pkt[23]]));
                        if !flows.contains_key(&inner.1) {
                            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                            socket.connect(at).await.unwrap();
                            seen.exits.lock().unwrap().push(socket.local_addr().unwrap());
                            let (reply, back) = (socket.clone(), back_tx.clone());
                            tokio::spawn(async move {
                                let mut buf = vec![0u8; 2048];
                                while let Ok(n) = reply.recv(&mut buf).await {
                                    if back.send(udp_packet(far, inner, &buf[..n])).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            flows.insert(inner.1, socket);
                        }
                        let _ = flows[&inner.1].send(&pkt[28..]).await;
                    }
                }
                seen.tunnels_ended.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
}

/// A SOCKS5 proxy with a login that leads every request to `to`; `code` other than 0 refuses it.
async fn socks_proxy(to: SocketAddr, code: u8, seen: Arc<Seen>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut greet = [0u8; 4];
                s.read_exact(&mut greet).await.unwrap();
                assert_eq!(greet, [5, 2, 0, 2]);
                s.write_all(&[5, 2]).await.unwrap();
                let mut login = [0u8; 7];
                s.read_exact(&mut login).await.unwrap();
                assert_eq!(&login, b"\x01\x02me\x02pw");
                s.write_all(&[1, 0]).await.unwrap();
                let mut ask = [0u8; 10];
                s.read_exact(&mut ask).await.unwrap();
                assert_eq!(&ask[..4], &[5, 1, 0, 1]);
                let target = SocketAddr::from(([ask[4], ask[5], ask[6], ask[7]], u16::from_be_bytes([ask[8], ask[9]])));
                seen.proxy_targets.lock().unwrap().push(target.to_string());
                s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                if code != 0 {
                    return;
                }
                let mut far = TcpStream::connect(to).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut s, &mut far).await;
            });
        }
    });
    port
}

struct World {
    edge: SocketAddr,
    seen: Arc<Seen>,
    device: rcgen::KeyPair,
    pin: [u8; 32],
}

async fn world() -> World {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&key).unwrap();
    let seen = Arc::new(Seen::default());
    let edge = quic_edge(server_tls(&key, &cert, b"h3"), seen.clone());
    h2_edge(server_tls(&key, &cert, b"h2"), edge, seen.clone()).await;
    World { edge, seen, device: rcgen::KeyPair::generate().unwrap(), pin: Sha256::digest(key.public_key_der()).into() }
}

impl World {
    fn params(&self, extra: &str) -> Result<Params, String> {
        let json = format!(
            r#"{{"socks":"127.0.0.1:1","private_key":"{}","endpoints":["{}"],"endpoint_mode":"custom","addr4":"172.16.0.2","addr6":"fd00::2","sni":"localhost"{extra}}}"#,
            STANDARD.encode(self.device.serialize_der()),
            self.edge
        );
        let cfg = Config::parse(&json).unwrap();
        let tls = ident::client_tls(&self.device.serialize_der(), vec![self.pin]).unwrap();
        Params::new(cfg, tls, vec![a("1.1.1.1:53").ip()])
    }
}

async fn until(what: &str, check: impl Fn() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never happened: {what}");
}

#[tokio::test]
async fn the_handshake_leaves_through_the_proxy_and_the_connection_then_runs_on_this_line() {
    let w = world().await;
    let proxy = socks_proxy(w.edge, 0, w.seen.clone()).await;
    let params = w.params(&format!(r#","handshake_via":"socks5://me:pw@127.0.0.1:{proxy}""#)).unwrap();
    let (stack_tx, mut stack_rx) = watch::channel(None);
    let (_ctl, ctl_rx) = mpsc::channel(8);
    tokio::spawn(tunnel::run(params, stack_tx, ctl_rx));

    let stack = tokio::time::timeout(Duration::from_secs(30), stack_rx.wait_for(Option::is_some)).await.expect("the tunnel came up").unwrap().clone().unwrap();
    assert_eq!(w.seen.proxy_targets.lock().unwrap().first(), Some(&w.edge.to_string()), "the proxy was asked for the edge");
    let peers = w.seen.peers.lock().unwrap().clone();
    let exits = w.seen.exits.lock().unwrap().clone();
    assert!(exits.contains(&peers[0]), "the edge first saw the far side of the tunnel: {peers:?} {exits:?}");
    assert!(!exits.contains(peers.last().unwrap()), "then this line itself: {peers:?} {exits:?}");
    // the route of the handshake is closed, and the tunnel keeps working without it
    until("the handshake's tunnel closed", || w.seen.tunnels_ended.load(Ordering::SeqCst) == w.seen.tunnels.load(Ordering::SeqCst)).await;
    assert!(dns::resolve(&stack, &[a("1.1.1.1:53").ip()], "example.com").await.is_some(), "still carrying traffic");
}

#[tokio::test]
async fn a_nat64_gateway_is_dialled_with_the_edges_ipv4_address_in_it() {
    // a machine whose kernel has no IPv6 sockets cannot dial any gateway address; CI's runners have them
    if tokio::net::TcpSocket::new_v6().is_err() {
        eprintln!("skipped: no IPv6 sockets on this machine");
        return;
    }
    let w = world().await;
    // the IPv4-mapped prefix is a "gateway" this machine really has
    let params = Arc::new(w.params(r#","handshake_via":"nat64:::ffff:0:0/96""#).unwrap());
    let door = Door::parse("nat64:::ffff:0:0/96").unwrap();
    let won = round(&params, &door, 0, true).await.map_err(|e| e.to_string()).expect("the handshake got through");
    assert!(won.boot.is_some(), "the connection still has to move");
    assert_eq!(won.cand.addr, w.edge);
    until("the edge saw the tunnel's exit", || {
        let (peers, exits) = (w.seen.peers.lock().unwrap().clone(), w.seen.exits.lock().unwrap().clone());
        !exits.is_empty() && peers.iter().all(|p| exits.contains(p))
    })
    .await;
}

#[tokio::test]
async fn a_refusing_proxy_is_reported_and_nothing_comes_up() {
    let w = world().await;
    let proxy = socks_proxy(w.edge, 5, w.seen.clone()).await;
    let spec = format!("socks5://me:pw@127.0.0.1:{proxy}");
    let params = Arc::new(w.params(&format!(r#","handshake_via":"{spec}""#)).unwrap());
    let why = match round(&params, &Door::parse(&spec).unwrap(), 0, false).await {
        Ok(_) => panic!("got through a refusing proxy"),
        Err(e) => e,
    };
    assert!(why.contains("SOCKS code 5"), "{why}");
    assert_eq!(w.seen.tunnels.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_route_is_refused_when_the_settings_cannot_move_a_connection() {
    let w = world().await;
    let why = w.params(r#","transport":"h2","handshake_via":"nat64""#).err().expect("HTTP/2 cannot move");
    assert!(why.contains("HTTP/3"), "{why}");
    assert!(w.params(r#","handshake_via":"carrier-pigeon""#).is_err());
}

#[tokio::test]
async fn an_http_proxy_is_asked_with_the_login_and_its_refusal_is_read() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut heads = Vec::new();
        for status in ["200 Connection established", "407 Proxy Authentication Required"] {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(s.read_u8().await.unwrap());
            }
            s.write_all(format!("HTTP/1.1 {status}\r\n\r\nhello").as_bytes()).await.unwrap();
            heads.push(String::from_utf8(head).unwrap());
        }
        heads
    });
    let door = Door::parse(&format!("http://me:pw@127.0.0.1:{port}")).unwrap();
    let mut s = through_proxy(&door, a("162.159.198.2:443")).await.unwrap();
    let mut after = [0u8; 5];
    s.read_exact(&mut after).await.unwrap();
    assert_eq!(&after, b"hello", "nothing past the blank line was eaten");
    let why = through_proxy(&door, a("162.159.198.2:443")).await.err().unwrap();
    assert!(why.contains("407"), "{why}");
    let heads = server.await.unwrap();
    assert!(heads[0].starts_with("CONNECT 162.159.198.2:443 HTTP/1.1\r\n"), "{}", heads[0]);
    assert!(heads[0].contains("Proxy-Authorization: Basic bWU6cHc=\r\n"), "{}", heads[0]);
}

#[tokio::test]
async fn the_relay_carries_another_programs_handshake_through_the_door_and_closes_when_left_alone() {
    let w = world().await;
    let proxy = socks_proxy(w.edge, 0, w.seen.clone()).await;
    let params = Arc::new(w.params(&format!(r#","handshake_via":"socks5://me:pw@127.0.0.1:{proxy}""#)).unwrap());
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let at = socket.local_addr().unwrap();
    let door = params.door.clone().unwrap();
    tokio::spawn(relay::serve(params.clone(), door, w.edge, socket, 0, false, Duration::from_millis(600)));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(w.seen.proxy_targets.lock().unwrap().is_empty(), "nothing is built before there is something to carry");

    // the other program: its own QUIC connection, pointed at the relay's port
    let endpoint = quinn::Endpoint::client(a("127.0.0.1:0")).unwrap();
    let conn = tokio::time::timeout(Duration::from_secs(20), endpoint.connect_with(params.quic_for(&at), at, "localhost").unwrap())
        .await
        .expect("in time")
        .expect("the handshake got through the relay");
    let _request = h3::open_connect_ip(&conn, params.cfg.authority(), params.cfg.path()).await.expect("accepted");
    conn.send_datagram(bytes::Bytes::from_static(&[0, 0, 0])).unwrap();
    until("the edge saw the tunnel's exit", || {
        let (peers, exits) = (w.seen.peers.lock().unwrap().clone(), w.seen.exits.lock().unwrap().clone());
        !peers.is_empty() && peers.iter().all(|p| exits.contains(p))
    })
    .await;
    assert_eq!(w.seen.proxy_targets.lock().unwrap().first(), Some(&w.edge.to_string()));

    // the program leaves (in real use it moves its connection away): the route closes
    conn.close(0u32.into(), b"");
    until("the route closed", || {
        let opened = w.seen.tunnels.load(Ordering::SeqCst);
        opened > 0 && w.seen.tunnels_ended.load(Ordering::SeqCst) == opened
    })
    .await;
}
