//! MASQUE over HTTP/2: the same tunnel as on HTTP/3, carried on one TCP + TLS connection.
//!
//! The edge's HTTP/2 flavour is NOT the extended CONNECT of RFC 8441: it is a plain `CONNECT` to
//! `https://cloudflareaccess.com/` that names the protocol in a header (`cf-connect-proto: cf-connect-ip`), with no
//! `:protocol`, no `:scheme` and no `:path`. Sending the RFC form makes the edge reset the stream ("unspecific protocol
//! error"), which is what an earlier build did.
//!
//! The IP packets travel as DATAGRAM capsules inside the body of the request, because TCP has no datagrams:
//! `capsule type 0, length, IP packet`. The packet is the capsule's whole payload: there is no context id in this flavour.
//! Capsules of other types (address assignment and so on) are skipped by their length. The edge does not always pick an
//! ALPN protocol, so we offer `h2` and carry on whatever it answers.
//!
//! Costs and limits: TCP gives in-order delivery, so a lost segment stalls every flow behind it (head-of-line
//! blocking) and a TCP flow inside a TCP tunnel can fight over retransmissions. This transport is for networks where
//! UDP/QUIC does not get through; HTTP/3 stays the first choice.

use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use h2::client::SendRequest;
use h2::{PingPong, RecvStream, SendStream};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::h3::{get_varint, put_varint, CONNECT_IP_PROTOCOL};

const CAPSULE_DATAGRAM: u64 = 0;
/// A capsule bigger than this is not something a tunnel sends: the stream is refused.
const MAX_CAPSULE: usize = 64 * 1024;
/// Packets waiting in the queue are sent together up to this size (fewer writes, fewer TLS records, less wake-up).
const MAX_BATCH: usize = 16 * 1024;
const PING_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_WINDOW: u32 = 1024 * 1024;
const CONNECTION_WINDOW: u32 = 2 * 1024 * 1024;

/// Where the request goes and how it names the protocol. These are facts of the edge, not choices.
const CONNECT_URI: &str = "https://cloudflareaccess.com/";
const PROTOCOL_HEADER: &str = "cf-connect-proto";

/// Appends the capsule that carries one IP packet: type, length, the packet itself.
pub fn datagram_capsule(ip_packet: &[u8], out: &mut BytesMut) {
    let mut head = Vec::with_capacity(10);
    put_varint(&mut head, CAPSULE_DATAGRAM);
    put_varint(&mut head, ip_packet.len() as u64);
    out.extend_from_slice(&head);
    out.extend_from_slice(ip_packet);
}

/// What a DATAGRAM capsule's payload holds: the edge sends the bare IP packet (first byte 0x4X or 0x6X, never 0). A
/// payload that starts with a zero byte is read as "context id 0, then the packet", so a peer that adds it still works.
fn packet_in(payload: &Bytes) -> Option<Bytes> {
    let first = *payload.first()?;
    match first >> 4 {
        4 | 6 => Some(payload.clone()),
        _ if first == 0 && payload.len() > 1 && matches!(payload[1] >> 4, 4 | 6) => Some(payload.slice(1..)),
        _ => None,
    }
}

/// Cuts the byte stream of the request body into capsules and hands out the IP packets in them.
#[derive(Default)]
pub struct CapsuleReader {
    buf: BytesMut,
}

impl CapsuleReader {
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// The next IP packet, `Ok(None)` when more bytes are needed first, `Err` when the stream cannot be followed.
    pub fn next_packet(&mut self) -> Result<Option<Bytes>, String> {
        loop {
            let Some((kind, n1)) = get_varint(&self.buf) else { return Ok(None) };
            let Some((len, n2)) = get_varint(&self.buf[n1..]) else { return Ok(None) };
            if len > MAX_CAPSULE as u64 {
                return Err(format!("a capsule of {len} bytes is too large"));
            }
            let len = len as usize;
            if self.buf.len() < n1 + n2 + len {
                return Ok(None);
            }
            self.buf.advance(n1 + n2);
            let payload = self.buf.split_to(len).freeze();
            if kind != CAPSULE_DATAGRAM {
                continue; // address assignment, route advertisement, unknown: nothing to do with it
            }
            if let Some(packet) = packet_in(&payload) {
                return Ok(Some(packet));
            }
        }
    }
}

/// An HTTP/2 connection that finished its handshake (TCP, TLS and the HTTP/2 preface), before any request.
pub struct H2Conn {
    requests: SendRequest<Bytes>,
    ping: PingPong,
    task: JoinHandle<()>,
}

/// TCP + TLS + HTTP/2 handshake with the edge.
pub async fn dial(addr: SocketAddr, sni: &str, tls: Arc<rustls::ClientConfig>) -> Result<H2Conn, String> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }.map_err(|e| format!("tcp socket: {e}"))?;
    let tcp: TcpStream = socket.connect(addr).await.map_err(|e| format!("tcp connect: {e}"))?;
    let _ = tcp.set_nodelay(true);
    secure(tcp, sni, tls).await
}

/// TLS and the HTTP/2 handshake on a stream that already reaches the edge (directly or through something else).
pub async fn secure<S>(stream: S, sni: &str, tls: Arc<rustls::ClientConfig>) -> Result<H2Conn, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).map_err(|_| format!("{sni:?} is not a valid server name"))?;
    let stream = tokio_rustls::TlsConnector::from(tls).connect(name, stream).await.map_err(|e| format!("tls: {e}"))?;
    handshake(stream).await
}

/// The HTTP/2 preface and settings on an already secured stream.
pub async fn handshake<S>(stream: S) -> Result<H2Conn, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (requests, mut connection) = h2::client::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(|e| format!("http/2: {e}"))?;
    let ping = connection.ping_pong().ok_or_else(|| "http/2: no ping handle".to_string())?;
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(H2Conn { requests, ping, task })
}

/// The open CONNECT-IP request: where packets go out and come in.
pub struct H2Link {
    pub send: SendStream<Bytes>,
    pub recv: RecvStream,
    pub ping: PingPong,
    pub conn_task: JoinHandle<()>,
    /// Kept open for as long as the request lives.
    pub requests: SendRequest<Bytes>,
}

/// Sends the CONNECT-IP request and waits for its answer.
pub async fn open(c: H2Conn) -> Result<H2Link, String> {
    let H2Conn { requests, ping, task } = c;
    let mut requests = requests.ready().await.map_err(|e| format!("http/2: {e}"))?;
    let request = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(CONNECT_URI)
        .header("user-agent", "")
        .header(PROTOCOL_HEADER, CONNECT_IP_PROTOCOL)
        .header("pq-enabled", "false")
        .body(())
        .map_err(|e| format!("request: {e}"))?;
    let (response, send) = requests.send_request(request, false).map_err(|e| format!("request: {e}"))?;
    let response = response.await.map_err(|e| format!("the answer: {e}"))?;
    let status = response.status();
    if !status.is_success() {
        task.abort();
        return Err(format!("the edge refused the tunnel request (HTTP {})", status.as_u16()));
    }
    Ok(H2Link { send, recv: response.into_body(), ping, conn_task: task, requests })
}

/// Writes `data` honouring the stream's flow control.
async fn send_all(send: &mut SendStream<Bytes>, mut data: Bytes) -> Result<(), String> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let granted = match poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(n)) => n,
            Some(Err(e)) => return Err(format!("write: {e}")),
            None => return Err("the stream closed".to_string()),
        };
        let n = granted.min(data.len());
        send.send_data(data.split_to(n), false).map_err(|e| format!("write: {e}"))?;
    }
    Ok(())
}

/// Stack -> edge. Packets that are already waiting go out in one write. Returns why it ended.
pub async fn pump_out(mut send: SendStream<Bytes>, mut from_stack: mpsc::Receiver<Vec<u8>>) -> String {
    let mut batch = BytesMut::with_capacity(MAX_BATCH + 2048);
    while let Some(first) = from_stack.recv().await {
        datagram_capsule(&first, &mut batch);
        while batch.len() < MAX_BATCH {
            match from_stack.try_recv() {
                Ok(next) => datagram_capsule(&next, &mut batch),
                Err(_) => break,
            }
        }
        if let Err(e) = send_all(&mut send, batch.split().freeze()).await {
            return e;
        }
    }
    "the stack ended".to_string()
}

/// Edge -> stack. A full queue drops, like a congested link would. Returns why it ended.
pub async fn pump_in(mut recv: RecvStream, to_stack: mpsc::Sender<Vec<u8>>) -> String {
    let mut reader = CapsuleReader::default();
    while let Some(chunk) = recv.data().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => return format!("read: {e}"),
        };
        let n = chunk.len();
        reader.push(&chunk);
        if let Err(e) = recv.flow_control().release_capacity(n) {
            return format!("read: {e}");
        }
        loop {
            match reader.next_packet() {
                Ok(Some(pkt)) => {
                    let _ = to_stack.try_send(pkt.to_vec());
                }
                Ok(None) => break,
                Err(e) => return e,
            }
        }
    }
    "the edge closed the stream".to_string()
}

/// A ping every `every`; ends when one is not answered in time (the connection is then as good as gone).
pub async fn keepalive(mut ping: PingPong, every: Duration) -> String {
    loop {
        tokio::time::sleep(every).await;
        match tokio::time::timeout(PING_TIMEOUT, ping.ping(h2::Ping::opaque())).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return format!("ping: {e}"),
            Err(_) => return "the edge stopped answering".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capsule(kind: u64, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        put_varint(&mut v, kind);
        put_varint(&mut v, body.len() as u64);
        v.extend_from_slice(body);
        v
    }

    /// A local edge: accepts one CONNECT-IP request, answers `status` and (on 2xx) echoes every byte of the body back.
    async fn local_edge(io: tokio::io::DuplexStream, status: u16) {
        // Like the real edge: it does NOT enable extended CONNECT, and it wants the plain request shape.
        let mut conn = h2::server::Builder::new().handshake::<_, Bytes>(io).await.unwrap();
        let Some(Ok((req, mut respond))) = conn.accept().await else { return };
        assert_eq!(req.method(), http::Method::CONNECT);
        assert!(req.extensions().get::<h2::ext::Protocol>().is_none(), "no :protocol");
        assert_eq!(req.headers().get(PROTOCOL_HEADER).map(|v| v.as_bytes()), Some(CONNECT_IP_PROTOCOL.as_bytes()));
        assert_eq!(req.headers().get("pq-enabled").map(|v| v.as_bytes()), Some(&b"false"[..]));
        assert_eq!(req.headers().get("user-agent").map(|v| v.as_bytes()), Some(&b""[..]));
        assert!(req.headers().get("capsule-protocol").is_none());
        assert_eq!(req.uri().authority().map(|a| a.as_str()), Some("cloudflareaccess.com"));
        assert!(req.uri().scheme().is_none() && req.uri().path_and_query().is_none(), "no :scheme, no :path");
        let mut body = req.into_body();
        let response = http::Response::builder().status(status).body(()).unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        if status / 100 == 2 {
            tokio::spawn(async move {
                while let Some(Ok(chunk)) = body.data().await {
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    if send_all(&mut send, chunk).await.is_err() {
                        break;
                    }
                }
            });
        }
        while let Some(Ok(_)) = conn.accept().await {}
    }

    #[tokio::test]
    async fn packets_round_trip_through_a_local_edge_with_flow_control() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        tokio::spawn(local_edge(server_io, 200));
        let conn = handshake(client_io).await.unwrap();
        let link = open(conn).await.unwrap();
        let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(512);
        let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(512);
        tokio::spawn(pump_out(link.send, out_rx));
        tokio::spawn(pump_in(link.recv, in_tx));
        // 300 packets of 1200 bytes are far more than the edge's first 64 KiB window
        for i in 0..300u16 {
            let mut pkt = vec![0x45u8; 1200];
            pkt[4..6].copy_from_slice(&i.to_be_bytes());
            out_tx.send(pkt).await.unwrap();
        }
        for i in 0..300u16 {
            let got = tokio::time::timeout(Duration::from_secs(10), in_rx.recv()).await.expect("in time").expect("a packet");
            assert_eq!(got.len(), 1200);
            assert_eq!(&got[4..6], &i.to_be_bytes(), "in order");
        }
    }

    #[tokio::test]
    async fn a_refused_request_says_why() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(local_edge(server_io, 403));
        let conn = handshake(client_io).await.unwrap();
        let err = open(conn).await.err().expect("refused");
        assert!(err.contains("HTTP 403"), "{err}");
    }

    #[test]
    fn a_packet_survives_encode_and_decode() {
        let mut pkt: Vec<u8> = (0..1200u32).map(|i| (i % 251) as u8).collect();
        pkt[0] = 0x45; // an IP packet always starts with its version
        let mut out = BytesMut::new();
        datagram_capsule(&pkt, &mut out);
        let mut r = CapsuleReader::default();
        r.push(&out);
        assert_eq!(r.next_packet().unwrap().as_deref(), Some(&pkt[..]));
        assert_eq!(r.next_packet().unwrap(), None);
    }

    #[test]
    fn capsules_split_at_any_byte_are_read_whole() {
        let mut out = BytesMut::new();
        datagram_capsule(&[0x45, 1, 2, 3], &mut out);
        datagram_capsule(&[0x60, 9, 9], &mut out);
        let mut r = CapsuleReader::default();
        let mut got: Vec<Vec<u8>> = Vec::new();
        for b in out.iter() {
            r.push(&[*b]);
            while let Some(p) = r.next_packet().unwrap() {
                got.push(p.to_vec());
            }
        }
        assert_eq!(got, vec![vec![0x45, 1, 2, 3], vec![0x60, 9, 9]]);
    }

    #[test]
    fn the_capsule_carries_the_bare_packet() {
        let mut out = BytesMut::new();
        datagram_capsule(&[0x45, 1, 2], &mut out);
        assert_eq!(&out[..], &[0u8, 3, 0x45, 1, 2][..], "type 0, length 3, the packet: no context id");
    }

    #[test]
    fn other_capsules_and_junk_are_skipped_and_a_context_prefix_is_tolerated() {
        let mut bytes = capsule(1, &[0xAA; 20]); // address assignment
        bytes.extend(capsule(CAPSULE_DATAGRAM, &[7, 0x45, 0x00])); // not an IP packet
        bytes.extend(capsule(CAPSULE_DATAGRAM, &[0])); // nothing inside
        bytes.extend(capsule(CAPSULE_DATAGRAM, &[0, 0x45, 0x01])); // context id 0, then a packet
        bytes.extend(capsule(CAPSULE_DATAGRAM, &[0x60, 0x02])); // a bare IPv6 packet
        let mut r = CapsuleReader::default();
        r.push(&bytes);
        assert_eq!(r.next_packet().unwrap().as_deref(), Some(&[0x45u8, 0x01][..]));
        assert_eq!(r.next_packet().unwrap().as_deref(), Some(&[0x60u8, 0x02][..]));
        assert_eq!(r.next_packet().unwrap(), None);
    }

    #[test]
    fn a_huge_capsule_is_refused_before_it_is_buffered() {
        let mut v = Vec::new();
        put_varint(&mut v, CAPSULE_DATAGRAM);
        put_varint(&mut v, 10_000_000);
        let mut r = CapsuleReader::default();
        r.push(&v);
        assert!(r.next_packet().is_err());
    }

    #[test]
    fn a_long_length_is_waited_for_not_misread() {
        let mut v = Vec::new();
        put_varint(&mut v, CAPSULE_DATAGRAM);
        put_varint(&mut v, 300); // two-byte length
        v.extend(std::iter::repeat(0x45).take(300));
        let mut r = CapsuleReader::default();
        r.push(&v[..5]);
        assert_eq!(r.next_packet().unwrap(), None);
        r.push(&v[5..]);
        assert_eq!(r.next_packet().unwrap().map(|p| p.len()), Some(300));
    }
}
