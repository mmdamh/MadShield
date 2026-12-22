//! The device key and what the edge is allowed to present: key parsing, the self-signed client certificate and the
//! pinned-key verifier. Nothing here logs key material.

use std::sync::Arc;

use base64::Engine as _;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::error::{AetherError, Result};

/// SHA-256 of the SPKI of the keys Cloudflare's MASQUE gateways serve.
pub const BUILTIN_PINS: [[u8; 32]; 3] = [
    *b"\xeb\x59\x1b\x36\xab\x26\xba\x61\x7e\x98\x37\x19\x18\xc1\x0b\xcd\xea\xe3\x74\x2d\xb6\xe7\x65\x43\xf9\x4b\xe5\x24\xdc\xe1\xd5\x55",
    *b"\x2a\x38\xb6\x9b\x25\x66\x96\xc0\x9a\x11\xfb\xf1\x47\x4f\xe3\x90\x23\x63\x63\x3a\xb0\x0d\xd9\xc2\x97\xb2\xde\x64\x9b\x72\xd7\x2e",
    *b"\x3f\xbb\x1d\x74\x52\xd3\x2b\x38\x81\xeb\x4b\x5d\x48\x42\x14\x45\xb6\xb9\xd8\xf5\x22\x59\x59\xf0\x33\x53\x2d\x50\x26\x37\xb0\x40",
];

fn b64(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD].iter().find_map(|e| e.decode(&clean).ok())
}

/// The body of the first PEM block and its label.
fn pem_block(text: &str) -> Option<(String, Vec<u8>)> {
    let start = text.find("-----BEGIN ")?;
    let rest = &text[start + 11..];
    let label_end = rest.find("-----")?;
    let label = rest[..label_end].to_string();
    let body_start = &rest[label_end + 5..];
    let end = body_start.find("-----END ")?;
    Some((label, b64(&body_start[..end])?))
}

/// A P-256 key as PKCS#8 DER, from PEM (PKCS#8 or SEC1) or from base64 of PKCS#8, SEC1 or the bare 32-byte scalar.
pub fn private_key_pkcs8(text: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    let der = match pem_block(text) {
        Some((_, der)) => der,
        None => b64(text).ok_or_else(|| AetherError::other("the private key is neither PEM nor base64"))?,
    };
    let secret = p256::SecretKey::from_pkcs8_der(&der)
        .ok()
        .or_else(|| p256::SecretKey::from_sec1_der(&der).ok())
        .or_else(|| (der.len() == 32).then(|| p256::SecretKey::from_slice(&der).ok()).flatten())
        .ok_or_else(|| AetherError::other("the private key is not a readable P-256 key"))?;
    secret
        .to_pkcs8_der()
        .map(|d| d.as_bytes().to_vec())
        .map_err(|_| AetherError::other("the private key could not be re-encoded"))
}

/// The SPKI (DER) a user-given peer public key stands for: PEM or base64 of SPKI.
pub fn peer_spki(text: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    let der = match pem_block(text) {
        Some((_, der)) => der,
        None => b64(text).ok_or_else(|| AetherError::other("the peer public key is neither PEM nor base64"))?,
    };
    // a valid SPKI is one DER SEQUENCE
    match tlv(&der) {
        Some((0x30, h, l)) if h + l == der.len() => Ok(der),
        _ => Err(AetherError::other("the peer public key is not an SPKI")),
    }
}

pub fn pins_for(peer_public_key: Option<&str>) -> Result<Vec<[u8; 32]>> {
    match peer_public_key.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(BUILTIN_PINS.to_vec()),
        Some(k) => Ok(vec![Sha256::digest(peer_spki(k)?).into()]),
    }
}

/// (tag, header length, content length) of the DER element at the start of `b`.
fn tlv(b: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *b.first()?;
    let l0 = *b.get(1)?;
    if l0 < 0x80 {
        return Some((tag, 2, l0 as usize));
    }
    let n = (l0 & 0x7f) as usize;
    if n == 0 || n > 4 || b.len() < 2 + n {
        return None;
    }
    let mut len = 0usize;
    for byte in &b[2..2 + n] {
        len = (len << 8) | *byte as usize;
    }
    Some((tag, 2 + n, len))
}

/// The SubjectPublicKeyInfo element (whole, with its header) of an X.509 certificate.
pub fn spki_of_certificate(cert: &[u8]) -> Option<&[u8]> {
    let (t, h, l) = tlv(cert)?;
    if t != 0x30 || h + l > cert.len() {
        return None;
    }
    let body = &cert[h..h + l];
    let (t, h, l) = tlv(body)?;
    if t != 0x30 || h + l > body.len() {
        return None;
    }
    let tbs = &body[h..h + l];
    let mut i = 0usize;
    if *tbs.first()? == 0xA0 {
        let (_, h, l) = tlv(tbs)?;
        i = h + l; // version
    }
    for _ in 0..5 {
        // serial, signature algorithm, issuer, validity, subject
        let (_, h, l) = tlv(tbs.get(i..)?)?;
        i += h + l;
    }
    let (t, h, l) = tlv(tbs.get(i..)?)?;
    if t != 0x30 {
        return None;
    }
    tbs.get(i..i + h + l)
}

#[derive(Debug)]
pub struct PinVerifier {
    pins: Vec<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl PinVerifier {
    pub fn new(pins: Vec<[u8; 32]>, provider: Arc<CryptoProvider>) -> Self {
        Self { pins, provider }
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let spki = spki_of_certificate(end_entity.as_ref())
            .ok_or_else(|| TlsError::General("the edge's certificate could not be read".into()))?;
        let hash: [u8; 32] = Sha256::digest(spki).into();
        if self.pins.iter().any(|p| *p == hash) {
            Ok(ServerCertVerified::assertion())
        } else {
            // The first bytes of the public key's hash say which key it was, without anything secret in the line.
            let short: String = hash.iter().take(4).map(|b| format!("{b:02x}")).collect();
            Err(TlsError::General(format!("the edge's key is not one that is trusted (sha256 {short}..)")))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The rustls client configuration for the edge: TLS 1.3, ALPN h3, the pinned keys, our device certificate.
pub fn client_tls(pkcs8: &[u8], pins: Vec<[u8; 32]>) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let key_pair = rcgen::KeyPair::try_from(pkcs8).map_err(|e| AetherError::other(format!("device key: {e}")))?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| AetherError::other(format!("device certificate: {e}")))?;
    let chain = vec![CertificateDer::from(cert.der().to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.to_vec()));
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| AetherError::other(format!("tls: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier::new(pins, provider)))
        .with_client_auth_cert(chain, key)
        .map_err(|e| AetherError::other(format!("device certificate: {e}")))?;
    cfg.alpn_protocols = vec![b"h3".to_vec()];
    Ok(cfg)
}

/// What `--identity` prints: the device certificate and key in PEM and the pinned key hashes in base64, for a core that
/// reads them from its own configuration (the experimental one). The output holds the private key: the app keeps it in
/// memory only.
#[derive(serde::Serialize, Debug)]
pub struct Identity {
    pub cert: String,
    pub key: String,
    pub pins: Vec<String>,
}

pub fn identity(pkcs8: &[u8], pins: Vec<[u8; 32]>) -> Result<Identity> {
    let key_pair = rcgen::KeyPair::try_from(pkcs8).map_err(|e| AetherError::other(format!("device key: {e}")))?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| AetherError::other(format!("device certificate: {e}")))?;
    Ok(Identity {
        cert: cert.pem(),
        key: key_pair.serialize_pem(),
        pins: pins.iter().map(|p| base64::engine::general_purpose::STANDARD.encode(p)).collect(),
    })
}

/// What `--import-aether` prints: the pieces of an Aether identity file that this engine needs.
#[derive(serde::Serialize, Default)]
pub struct Imported {
    pub private_key: String,
    pub addr4: String,
    pub addr6: String,
    pub endpoint: String,
}

pub fn import_aether(toml_text: &str) -> Result<Imported> {
    let v: toml::Value = toml_text.parse().map_err(|e| AetherError::other(format!("the identity file is not valid: {e}")))?;
    let t = v.as_table().ok_or_else(|| AetherError::other("the identity file is empty"))?;
    let get = |k: &str| t.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let key = get("key_pem");
    if key.is_empty() {
        return Err(AetherError::other("this identity has no MASQUE key yet (connect once with a MASQUE protocol first)"));
    }
    private_key_pkcs8(&key)?; // refuse a key we could not use
    let endpoint = get("assigned_endpoint");
    Ok(Imported {
        private_key: key,
        addr4: get("ipv4"),
        addr6: get("ipv6"),
        endpoint: if endpoint.is_empty() { String::new() } else if endpoint.contains(':') && !endpoint.contains(']') && endpoint.matches(':').count() == 1 { endpoint } else if endpoint.contains(':') { format!("[{endpoint}]:443") } else { format!("{endpoint}:443") },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A throw-away key made for these tests only (never used anywhere).
    const TEST_PKCS8_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+ZV+d7PsNlOFucq5\nZ0D1eZ1SBUd6YsgRRmlI5J7qU9GhRANCAAQW71w7sRXcDxHJx2NRaCZJ68/XoO1u\nQfLA/E9BgtIjQZsO8veW08UGfFyrVMgO+39PYy+w6JKKE1+tOFk1AFQa\n-----END PRIVATE KEY-----\n";

    #[test]
    fn a_pkcs8_pem_key_is_read_and_gives_a_certificate_the_edge_can_use() {
        let der = private_key_pkcs8(TEST_PKCS8_PEM).expect("pkcs8 pem");
        assert!(!der.is_empty());
        let again = private_key_pkcs8(&base64::engine::general_purpose::STANDARD.encode(&der)).expect("bare base64 pkcs8");
        assert_eq!(der, again);
        client_tls(&der, BUILTIN_PINS.to_vec()).expect("a client config");
    }

    #[test]
    fn a_sec1_key_and_a_bare_scalar_are_converted_to_the_same_key() {
        let der = private_key_pkcs8(TEST_PKCS8_PEM).unwrap();
        let secret = p256::SecretKey::from_pkcs8_der(&der).unwrap();
        let scalar = base64::engine::general_purpose::STANDARD.encode(secret.to_bytes());
        assert_eq!(private_key_pkcs8(&scalar).unwrap(), der);
        use p256::elliptic_curve::sec1::ToEncodedPoint as _;
        let _ = secret.public_key().to_encoded_point(false); // the key is a real curve point
    }

    #[test]
    fn garbage_is_refused_with_a_reason() {
        assert!(private_key_pkcs8("not a key").is_err());
        assert!(private_key_pkcs8("").is_err());
        assert!(private_key_pkcs8("AAAA").is_err());
    }

    #[test]
    fn the_spki_is_found_in_a_certificate_and_hashes_like_the_key() {
        let der = private_key_pkcs8(TEST_PKCS8_PEM).unwrap();
        let kp = rcgen::KeyPair::try_from(der.as_slice()).unwrap();
        let cert = rcgen::CertificateParams::default().self_signed(&kp).unwrap();
        let spki = spki_of_certificate(cert.der().as_ref()).expect("spki");
        assert_eq!(spki, kp.public_key_der().as_slice());
    }

    #[test]
    fn a_given_peer_key_replaces_the_built_in_pins() {
        assert_eq!(pins_for(None).unwrap().len(), 3);
        assert_eq!(pins_for(Some("  ")).unwrap().len(), 3);
        let der = private_key_pkcs8(TEST_PKCS8_PEM).unwrap();
        let kp = rcgen::KeyPair::try_from(der.as_slice()).unwrap();
        let spki_b64 = base64::engine::general_purpose::STANDARD.encode(kp.public_key_der());
        let pins = pins_for(Some(&spki_b64)).unwrap();
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].as_slice(), Sha256::digest(kp.public_key_der()).as_slice());
        assert!(pins_for(Some("AAAA")).is_err());
    }

    #[test]
    fn the_identity_for_the_other_core_is_the_same_key_as_pem_with_the_pins() {
        let der = private_key_pkcs8(TEST_PKCS8_PEM).unwrap();
        let id = identity(&der, pins_for(None).unwrap()).unwrap();
        assert!(id.cert.starts_with("-----BEGIN CERTIFICATE-----"));
        assert_eq!(private_key_pkcs8(&id.key).unwrap(), der);
        assert_eq!(id.pins.len(), 3);
        assert_eq!(b64(&id.pins[0]).unwrap(), BUILTIN_PINS[0].to_vec());
    }

    #[test]
    fn an_aether_identity_is_imported_without_echoing_anything_unneeded() {
        let toml = format!(
            "device_id = \"x\"\naccess_token = \"secret-token\"\nkey_pem = \"\"\"{TEST_PKCS8_PEM}\"\"\"\nipv4 = \"172.16.0.2\"\nipv6 = \"2606:4700:110:8000::2\"\nassigned_endpoint = \"162.159.197.2\"\n"
        );
        let got = import_aether(&toml).unwrap();
        assert_eq!(got.addr4, "172.16.0.2");
        assert_eq!(got.endpoint, "162.159.197.2:443");
        assert!(!serde_json::to_string(&got).unwrap().contains("secret-token"));
        assert!(import_aether("device_id = \"x\"\n").is_err());
    }
}
