// Loopback stand-in for the edge: accepts one CONNECT-IP request and reflects UDP packets (answers DNS).
use std::sync::Arc;

use base64::Engine;
use bytes::Bytes;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

fn varint(b: &[u8]) -> Option<(u64, usize)> {
    let f = *b.first()?; let n = 1usize << (f >> 6);
    if b.len() < n { return None; }
    let mut v = u64::from(f & 0x3f);
    for x in &b[1..n] { v = (v << 8) | u64::from(*x); }
    Some((v, n))
}
fn csum(parts: &[&[u8]]) -> u16 {
    let mut all = Vec::new(); for p in parts { all.extend_from_slice(p); }
    let mut s = 0u32;
    for c in all.chunks(2) { s += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32; }
    while s >> 16 != 0 { s = (s & 0xffff) + (s >> 16); }
    !(s as u16)
}
fn reflect(pkt: &mut Vec<u8>) -> bool {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 17 { return false; }
    let ihl = ((pkt[0] & 15) * 4) as usize;
    for i in 0..4 { pkt.swap(12 + i, 16 + i); }
    let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    pkt.swap(ihl, ihl + 2); pkt.swap(ihl + 1, ihl + 3);
    if dport == 53 {
        let d = ihl + 8;
        pkt[d + 2] = 0x81; pkt[d + 3] = 0x80; pkt[d + 7] = 1; pkt[d + 11] = 0;
        pkt.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let total = pkt.len() as u16; pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[10] = 0; pkt[11] = 0; let c = csum(&[&pkt[..ihl]]); pkt[10..12].copy_from_slice(&c.to_be_bytes());
        let ulen = (pkt.len() - ihl) as u16; pkt[ihl + 4..ihl + 6].copy_from_slice(&ulen.to_be_bytes());
        pkt[ihl + 6] = 0; pkt[ihl + 7] = 0;
        let pseudo = [&pkt[12..20], &[0, 17][..], &ulen.to_be_bytes()[..]].concat();
        let c = csum(&[&pseudo, &pkt[ihl..]]); pkt[ihl + 6..ihl + 8].copy_from_slice(&c.to_be_bytes());
    }
    true
}

#[tokio::main(flavor = "multi_thread", worker_threads = 1)]
async fn main() {
    let port: u16 = std::env::args().nth(1).unwrap_or("4443".into()).parse().unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap().self_signed(&key).unwrap();
    let dev = rcgen::KeyPair::generate().unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))).unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap()));
    let mut t = quinn::TransportConfig::default();
    t.datagram_receive_buffer_size(Some(4 << 20)); t.datagram_send_buffer_size(4 << 20);
    t.mtu_discovery_config(None); t.initial_mtu(1400);
    sc.transport_config(Arc::new(t));
    let ep = quinn::Endpoint::server(sc, format!("127.0.0.1:{port}").parse().unwrap()).unwrap();
    println!("PEER={}", b64.encode(key.public_key_der()));
    println!("PRIV={}", b64.encode(dev.serialize_der()));
    use std::io::Write; std::io::stdout().flush().unwrap();
    while let Some(inc) = ep.accept().await {
        tokio::spawn(async move {
            let Ok(conn) = inc.await else { return };
            let c = conn.clone();
            tokio::spawn(async move { while let Ok(mut r) = c.accept_uni().await { tokio::spawn(async move { let mut s = [0u8; 512]; while let Ok(Some(_)) = r.read(&mut s).await {} }); } });
            // HTTP/3 control stream + SETTINGS (extended CONNECT, datagrams): some clients wait for it. Held open.
            let Ok(mut control) = conn.open_uni().await else { return };
            let _ = control.write_all(&[0x00, 0x04, 0x04, 0x08, 0x01, 0x33, 0x01]).await;
            let Ok((mut send, mut recv)) = conn.accept_bi().await else { return };
            let mut buf = [0u8; 2048];
            let _ = recv.read(&mut buf).await;
            let _ = send.write_all(&[0x01, 0x03, 0x00, 0x00, 0xC0 | 25]).await;
            while let Ok(d) = conn.read_datagram().await {
                let Some((q, a)) = varint(&d) else { continue };
                let Some((ctx, b)) = varint(&d[a..]) else { continue };
                let _ = (q, ctx);
                let mut pkt = d[a + b..].to_vec();
                if !reflect(&mut pkt) { continue; }
                let mut out = d[..a + b].to_vec(); out.extend_from_slice(&pkt);
                let _ = conn.send_datagram(Bytes::from(out));
            }
            drop((send, recv, control));
        });
    }
}
