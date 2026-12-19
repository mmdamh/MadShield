//! Just enough DNS for two jobs: the check that traffic really flows through a new tunnel, and names that a SOCKS
//! client hands over as names (resolved through the tunnel, so no lookup leaves outside it).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::netstack::StackHandle;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;

/// A standard recursive query for `name`.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, one question
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Some(q)
}

fn skip_name(p: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let l = *p.get(i)? as usize;
        if l == 0 {
            return Some(i + 1);
        }
        if l & 0xC0 == 0xC0 {
            return Some(i + 2);
        }
        i += 1 + l;
    }
}

/// The addresses in the answer section of a response to our query `id` (an empty list for an answer without any).
pub fn parse_answers(p: &[u8], id: u16) -> Option<Vec<IpAddr>> {
    if p.len() < 12 || u16::from_be_bytes([p[0], p[1]]) != id || p[2] & 0x80 == 0 {
        return None;
    }
    let qd = u16::from_be_bytes([p[4], p[5]]) as usize;
    let an = u16::from_be_bytes([p[6], p[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(p, i)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        i = skip_name(p, i)?;
        let t = u16::from_be_bytes([*p.get(i)?, *p.get(i + 1)?]);
        let rdlen = u16::from_be_bytes([*p.get(i + 8)?, *p.get(i + 9)?]) as usize;
        let rd = p.get(i + 10..i + 10 + rdlen)?;
        match (t, rdlen) {
            (TYPE_A, 4) => out.push(IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3]))),
            (TYPE_AAAA, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rd);
                out.push(IpAddr::V6(Ipv6Addr::from(o)));
            }
            _ => {}
        }
        i += 10 + rdlen;
    }
    Some(out)
}

/// One query through the tunnel: the first answer address, or None.
async fn ask(stack: &StackHandle, server: IpAddr, name: &str, qtype: u16) -> Option<Vec<IpAddr>> {
    let id: u16 = rand::random();
    let query = build_query(id, name, qtype)?;
    let udp = stack.open_udp().await.ok()?;
    let (tx, mut rx) = udp.into_split();
    let dst = SocketAddr::new(server, 53);
    for _ in 0..2 {
        tx.send_to(dst, query.clone()).await.ok()?;
        if let Ok(Some((_, data))) = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await {
            if let Some(list) = parse_answers(&data, id) {
                return Some(list);
            }
        }
    }
    None
}

/// An address for `name` through the tunnel (IPv4 first, then IPv6).
pub async fn resolve(stack: &StackHandle, servers: &[IpAddr], name: &str) -> Option<IpAddr> {
    let server = servers.first().copied().unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    if let Some(a) = ask(stack, server, name, TYPE_A).await?.into_iter().next() {
        return Some(a);
    }
    ask(stack, server, name, TYPE_AAAA).await?.into_iter().next()
}

/// True when a name resolves through this tunnel: the proof that traffic goes out and comes back.
pub async fn tunnel_works(stack: &StackHandle, servers: &[IpAddr]) -> bool {
    resolve(stack, servers, "cloudflare.com").await.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_is_well_formed() {
        let q = build_query(0x1234, "cloudflare.com", TYPE_A).unwrap();
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&q[12..], b"\x0acloudflare\x03com\x00\x00\x01\x00\x01");
        assert!(build_query(1, "a..b", TYPE_A).is_none());
        assert!(build_query(1, &"x".repeat(64), TYPE_A).is_none());
    }

    #[test]
    fn answers_with_compressed_names_are_read() {
        let mut p = build_query(7, "a.example", TYPE_A).unwrap();
        p[2] |= 0x80; // response
        p[7] = 2; // two answers
        for ip in [[1u8, 2, 3, 4], [5, 6, 7, 8]] {
            p.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            p.extend_from_slice(&ip);
        }
        let got = parse_answers(&p, 7).unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))]);
        assert!(parse_answers(&p, 8).is_none(), "another query's answer");
        assert!(parse_answers(&p[..20], 7).is_none(), "truncated");
    }
}
