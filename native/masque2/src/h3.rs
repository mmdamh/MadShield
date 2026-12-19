//! The small part of HTTP/3 a CONNECT-IP client needs, written directly on QUIC streams:
//! control stream + SETTINGS, the two (unused, capacity 0) QPACK streams, one extended-CONNECT request, its response
//! status, and the HTTP datagram framing (quarter stream id + context id 0 + IP packet).
//!
//! QPACK is used without a dynamic table: the request is built from static references and literals, and the response
//! status is read from the static table or from a plain literal. A server cannot use a dynamic table we never offered.

use bytes::Bytes;
use quinn::{Connection, RecvStream, SendStream};

use crate::error::{AetherError, Result};

const STREAM_CONTROL: u64 = 0x00;
const STREAM_QPACK_ENCODER: u64 = 0x02;
const STREAM_QPACK_DECODER: u64 = 0x03;
const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;
const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const SETTING_H3_DATAGRAM: u64 = 0x33;

pub const CONNECT_IP_PROTOCOL: &str = "cf-connect-ip";

pub fn put_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=63 => out.push(v as u8),
        64..=16383 => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        16384..=1_073_741_823 => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes()),
    }
}

/// Reads a QUIC variable-length integer; returns the value and how many bytes it used.
pub fn get_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for byte in &b[1..len] {
        v = (v << 8) | u64::from(*byte);
    }
    Some((v, len))
}

/// QPACK / HPACK prefixed integer: `prefix_bits` of the first byte (whose upper bits are `flags`) then continuation.
fn put_prefixed(out: &mut Vec<u8>, flags: u8, prefix_bits: u8, mut v: u64) {
    let max = (1u64 << prefix_bits) - 1;
    if v < max {
        out.push(flags | v as u8);
        return;
    }
    out.push(flags | max as u8);
    v -= max;
    while v >= 128 {
        out.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn get_prefixed(b: &[u8], prefix_bits: u8) -> Option<(u64, usize)> {
    let max = (1u64 << prefix_bits) - 1;
    let mut v = u64::from(*b.first()?) & max;
    if v < max {
        return Some((v, 1));
    }
    let mut shift = 0u32;
    let mut i = 1usize;
    loop {
        let byte = *b.get(i)?;
        i += 1;
        v = v.checked_add(u64::from(byte & 0x7f).checked_shl(shift)?)?;
        if byte & 0x80 == 0 {
            return Some((v, i));
        }
        shift += 7;
        if shift > 56 {
            return None;
        }
    }
}

/// A field line "literal name, literal value", both without Huffman coding.
fn put_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    put_prefixed(out, 0x20, 3, name.len() as u64); // 001 N=0 H=0 + name length
    out.extend_from_slice(name.as_bytes());
    put_prefixed(out, 0x00, 7, value.len() as u64); // H=0 + value length
    out.extend_from_slice(value.as_bytes());
}

/// A field line "literal value, name from the static table".
fn put_static_name(out: &mut Vec<u8>, static_index: u64, value: &str) {
    put_prefixed(out, 0x50, 4, static_index); // 01 N=0 T=1 + index
    put_prefixed(out, 0x00, 7, value.len() as u64);
    out.extend_from_slice(value.as_bytes());
}

/// The header block of the CONNECT-IP request.
pub fn request_headers(authority: &str, path: &str) -> Vec<u8> {
    let mut f = vec![0x00, 0x00]; // required insert count 0, delta base 0
    f.push(0xC0 | 15); // :method CONNECT (static 15)
    f.push(0xC0 | 23); // :scheme https (static 23)
    put_static_name(&mut f, 0, authority); // :authority
    put_static_name(&mut f, 1, path); // :path
    put_literal(&mut f, ":protocol", CONNECT_IP_PROTOCOL);
    put_literal(&mut f, "capsule-protocol", "?1");
    f
}

/// The :status of a response header block, when it can be read without Huffman decoding.
pub fn response_status(block: &[u8]) -> Option<u16> {
    // section prefix: required insert count, delta base
    let (_, a) = get_prefixed(block, 8)?;
    let (_, b) = get_prefixed(block.get(a..)?, 7)?;
    let mut i = a + b;
    const STATUS: [(u64, u16); 14] = [
        (24, 103), (25, 200), (26, 304), (27, 404), (28, 503),
        (63, 100), (64, 204), (65, 206), (66, 302), (67, 400), (68, 403), (69, 421), (70, 425), (71, 500),
    ];
    let status_index = |idx: u64| STATUS.iter().find(|(k, _)| *k == idx).map(|(_, s)| *s);
    let is_status_name = |idx: u64| STATUS.iter().any(|(k, _)| *k == idx);
    let mut found = None;
    while i < block.len() {
        let first = block[i];
        if first & 0x80 != 0 {
            // indexed field line; T (0x40) = static table
            let (idx, n) = get_prefixed(&block[i..], 6)?;
            if first & 0x40 != 0 && found.is_none() {
                found = status_index(idx);
            }
            i += n;
        } else if first & 0x40 != 0 {
            // literal with name reference: 01 N T + 4-bit index, then value
            let static_table = first & 0x10 != 0;
            let (idx, n) = get_prefixed(&block[i..], 4)?;
            i += n;
            let huffman = block.get(i)? & 0x80 != 0;
            let (len, n) = get_prefixed(&block[i..], 7)?;
            i += n;
            let value = block.get(i..i + len as usize)?;
            i += len as usize;
            if static_table && is_status_name(idx) && !huffman && found.is_none() {
                found = std::str::from_utf8(value).ok().and_then(|s| s.parse().ok());
            }
        } else if first & 0x20 != 0 {
            // literal with literal name: 001 N H + 3-bit name length
            let (nlen, n) = get_prefixed(&block[i..], 3)?;
            i += n + nlen as usize;
            let (vlen, n) = get_prefixed(block.get(i..)?, 7)?;
            i += n + vlen as usize;
        } else {
            // post-base forms need a dynamic table we never offered
            return found;
        }
    }
    found
}

/// What an open CONNECT-IP request leaves the caller with.
pub struct ConnectIp {
    pub quarter_stream: u64,
    /// Kept alive: dropping a critical stream makes the server close the connection.
    _keep: Vec<SendStream>,
    pub request_recv: RecvStream,
    pub request_send: SendStream,
}

fn settings_frame() -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, value) in [
        (SETTING_QPACK_MAX_TABLE_CAPACITY, 0u64),
        (SETTING_QPACK_BLOCKED_STREAMS, 0),
        (SETTING_H3_DATAGRAM, 1),
    ] {
        put_varint(&mut payload, id);
        put_varint(&mut payload, value);
    }
    let mut out = Vec::new();
    put_varint(&mut out, FRAME_SETTINGS);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

fn stream_err(what: &str, e: impl std::fmt::Display) -> AetherError {
    AetherError::other(format!("{what}: {e}"))
}

/// Opens the HTTP/3 control streams and the CONNECT-IP request, and returns once the response head is in.
pub async fn open_connect_ip(conn: &Connection, authority: &str, path: &str) -> Result<ConnectIp> {
    let mut keep = Vec::new();
    for (kind, body) in [
        (STREAM_CONTROL, settings_frame()),
        (STREAM_QPACK_ENCODER, Vec::new()),
        (STREAM_QPACK_DECODER, Vec::new()),
    ] {
        let mut s = conn.open_uni().await.map_err(|e| stream_err("opening an HTTP/3 stream", e))?;
        let mut head = Vec::new();
        put_varint(&mut head, kind);
        head.extend_from_slice(&body);
        s.write_all(&head).await.map_err(|e| stream_err("writing an HTTP/3 stream", e))?;
        keep.push(s);
    }
    // The server's own control and QPACK streams: read them away so they never hold anything up.
    let c = conn.clone();
    tokio::spawn(async move {
        while let Ok(mut r) = c.accept_uni().await {
            tokio::spawn(async move {
                let mut sink = [0u8; 512];
                while let Ok(Some(_)) = r.read(&mut sink).await {}
            });
        }
    });

    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| stream_err("opening the request stream", e))?;
    let block = request_headers(authority, path);
    let mut frame = Vec::new();
    put_varint(&mut frame, FRAME_HEADERS);
    put_varint(&mut frame, block.len() as u64);
    frame.extend_from_slice(&block);
    send.write_all(&frame).await.map_err(|e| stream_err("sending the request", e))?;

    // The response: frames until the first HEADERS frame.
    let mut buf: Vec<u8> = Vec::new();
    let status = loop {
        if let Some((ftype, n1)) = get_varint(&buf) {
            if let Some((flen, n2)) = get_varint(&buf[n1..]) {
                let total = n1 + n2 + flen as usize;
                if buf.len() >= total {
                    let payload = buf[n1 + n2..total].to_vec();
                    buf.drain(..total);
                    if ftype == FRAME_HEADERS {
                        break response_status(&payload);
                    }
                    continue; // an unknown or early frame: skipped
                }
            }
        }
        let mut chunk = [0u8; 2048];
        match recv.read(&mut chunk).await {
            Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(None) => return Err(AetherError::other("the server closed the request without an answer")),
            Err(e) => return Err(stream_err("reading the answer", e)),
        }
        if buf.len() > 64 * 1024 {
            return Err(AetherError::other("the server's answer is too large"));
        }
    };
    if let Some(code) = status {
        if !(200..300).contains(&code) {
            return Err(AetherError::other(format!("the edge refused the tunnel request (HTTP {code})")));
        }
    }
    Ok(ConnectIp {
        quarter_stream: u64::from(send.id().index()),
        _keep: keep,
        request_recv: recv,
        request_send: send,
    })
}

/// Reads and drops what the request stream carries after the answer (capsules such as the address assignment) so its
/// flow control never closes. Ends when the stream does.
pub async fn drain(mut recv: RecvStream) {
    let mut sink = [0u8; 2048];
    while let Ok(Some(_)) = recv.read(&mut sink).await {}
}

/// The HTTP datagram for one IP packet.
pub fn frame_datagram(quarter_stream: u64, ip_packet: &[u8]) -> Bytes {
    let mut out = Vec::with_capacity(ip_packet.len() + 10);
    put_varint(&mut out, quarter_stream);
    put_varint(&mut out, 0); // context id 0 = IP packet
    out.extend_from_slice(ip_packet);
    Bytes::from(out)
}

/// The IP packet inside a datagram of this request, or None for anything else (another stream, another context).
pub fn parse_datagram(quarter_stream: u64, d: &[u8]) -> Option<&[u8]> {
    let (q, a) = get_varint(d)?;
    if q != quarter_stream {
        return None;
    }
    let (ctx, b) = get_varint(&d[a..])?;
    if ctx != 0 {
        return None;
    }
    let pkt = &d[a + b..];
    (pkt.len() >= 20).then_some(pkt)
}

#[allow(dead_code)]
pub const DATA_FRAME: u64 = FRAME_DATA;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip_at_the_edges() {
        for v in [0u64, 1, 63, 64, 16383, 16384, 1_073_741_823, 1_073_741_824, (1 << 62) - 1] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            assert_eq!(get_varint(&b), Some((v, b.len())), "value {v}");
        }
        assert_eq!(get_varint(&[0x40]), None, "a truncated two-byte value is not read");
    }

    #[test]
    fn prefixed_integers_match_the_rfc_examples() {
        let mut b = Vec::new();
        put_prefixed(&mut b, 0, 5, 10);
        assert_eq!(b, vec![10]);
        b.clear();
        put_prefixed(&mut b, 0, 5, 1337);
        assert_eq!(b, vec![31, 154, 10]);
        assert_eq!(get_prefixed(&[31, 154, 10], 5), Some((1337, 3)));
    }

    #[test]
    fn the_request_has_the_extended_connect_fields() {
        let h = request_headers("cloudflareaccess.com", "/");
        assert_eq!(&h[..4], &[0x00, 0x00, 0xCF, 0xD7]); // prefix, :method CONNECT, :scheme https
        let text = String::from_utf8_lossy(&h);
        assert!(text.contains("cloudflareaccess.com") && text.contains(":protocol") && text.contains("cf-connect-ip"));
        assert!(text.contains("capsule-protocol"));
    }

    #[test]
    fn a_200_status_is_read_from_the_static_table_and_from_a_literal() {
        assert_eq!(response_status(&[0x00, 0x00, 0xD9]), Some(200)); // indexed static 25
        assert_eq!(response_status(&[0x00, 0x00, 0xDB]), Some(404)); // indexed static 27
        // literal with static name :status (index 24), value "200" without Huffman
        let mut lit = vec![0x00, 0x00];
        put_static_name(&mut lit, 24, "200");
        assert_eq!(response_status(&lit), Some(200));
        // another field first, then the status
        let mut b = vec![0x00, 0x00];
        put_literal(&mut b, "server", "x");
        b.push(0xD9);
        assert_eq!(response_status(&b), Some(200));
        assert_eq!(response_status(&[0x00, 0x00]), None);
    }

    #[test]
    fn datagrams_carry_one_ip_packet_for_this_request_only() {
        let pkt = [0x45u8; 40];
        let d = frame_datagram(3, &pkt);
        assert_eq!(parse_datagram(3, &d), Some(&pkt[..]));
        assert_eq!(parse_datagram(4, &d), None, "another request");
        let mut other_ctx = d.to_vec();
        other_ctx[1] = 0x05;
        assert_eq!(parse_datagram(3, &other_ctx), None, "another context");
        assert_eq!(parse_datagram(3, &[0x03, 0x00, 0x45]), None, "too short to be an IP packet");
    }

    #[test]
    fn the_settings_frame_asks_for_datagrams() {
        let f = settings_frame();
        assert_eq!(f[0], 0x04);
        let (id, n) = get_varint(&f[2..]).unwrap();
        assert_eq!(id, SETTING_QPACK_MAX_TABLE_CAPACITY);
        let _ = n;
        assert!(f.windows(2).any(|w| w == [0x33, 0x01]));
    }
}
