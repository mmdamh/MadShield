//! The engine's settings: one JSON object, read from stdin by the app. The private key is in it, so it never travels
//! in the command line or in the environment.

use serde::Deserialize;

use crate::error::{AetherError, Result};

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    /// "127.0.0.1:1823": where the SOCKS5 side listens.
    pub socks: String,
    pub private_key: String,
    #[serde(default)]
    pub peer_public_key: Option<String>,
    /// IP:port candidates, tried in this order (the last one that worked is tried first on a reconnect).
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub authority: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub addr4: String,
    #[serde(default)]
    pub addr6: String,
    #[serde(default)]
    pub mtu: Option<usize>,
    #[serde(default)]
    pub keepalive_secs: Option<u64>,
    /// Resolvers for names a SOCKS client sends as names (through the tunnel).
    #[serde(default)]
    pub dns: Vec<String>,
    #[serde(default = "yes")]
    pub udp: bool,
    /// A small file where the engine remembers the endpoint that worked last, so the next start tries it first.
    #[serde(default)]
    pub cache_file: Option<String>,
}

fn yes() -> bool {
    true
}

pub const DEFAULT_SNI: &str = "www.cloudflare.com";
pub const DEFAULT_AUTHORITY: &str = "cloudflareaccess.com";
pub const DEFAULT_PATH: &str = "/";

impl Config {
    pub fn parse(line: &str) -> Result<Config> {
        let mut c: Config = serde_json::from_str(line).map_err(|e| AetherError::other(format!("settings are not valid JSON: {e}")))?;
        c.socks = c.socks.trim().to_string();
        if c.socks.parse::<std::net::SocketAddr>().is_err() {
            return Err(AetherError::other("settings: socks must be ip:port"));
        }
        if c.endpoints.is_empty() {
            return Err(AetherError::other("settings: no endpoint"));
        }
        for e in &c.endpoints {
            e.trim().parse::<std::net::SocketAddr>().map_err(|_| AetherError::other(format!("settings: endpoint {e:?} must be ip:port (an IP, not a name)")))?;
        }
        if c.private_key.trim().is_empty() {
            return Err(AetherError::other("settings: no private key"));
        }
        for a in [&c.addr4, &c.addr6] {
            if !a.is_empty() && a.parse::<std::net::IpAddr>().is_err() {
                return Err(AetherError::other(format!("settings: {a:?} is not an IP address")));
            }
        }
        Ok(c)
    }

    pub fn sni(&self) -> &str {
        self.sni.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_SNI)
    }
    pub fn authority(&self) -> &str {
        self.authority.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_AUTHORITY)
    }
    pub fn path(&self) -> &str {
        self.path.as_deref().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(DEFAULT_PATH)
    }
    /// 1280..=1400: IPv6 needs 1280, and the datagram budget of a 1350-byte QUIC packet stops near there.
    pub fn mtu(&self) -> usize {
        self.mtu.unwrap_or(1280).clamp(1280, 1400)
    }
    pub fn keepalive_secs(&self) -> u64 {
        self.keepalive_secs.unwrap_or(20).clamp(5, 120)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(extra: &str) -> String {
        format!(r#"{{"socks":"127.0.0.1:1823","private_key":"k","endpoints":["162.159.198.1:443"]{extra}}}"#)
    }

    #[test]
    fn defaults_apply_and_values_are_clamped() {
        let c = Config::parse(&ok("")).unwrap();
        assert_eq!((c.sni(), c.authority(), c.path(), c.mtu(), c.keepalive_secs()), (DEFAULT_SNI, DEFAULT_AUTHORITY, "/", 1280, 20));
        assert!(c.udp);
        let c = Config::parse(&ok(r#","mtu":9000,"keepalive_secs":1,"sni":" x.example ""#)).unwrap();
        assert_eq!((c.mtu(), c.keepalive_secs(), c.sni()), (1400, 5, "x.example"));
        assert_eq!(Config::parse(&ok(r#","mtu":100,"keepalive_secs":999"#)).unwrap().keepalive_secs(), 120);
    }

    #[test]
    fn bad_settings_are_refused() {
        assert!(Config::parse("{").is_err());
        assert!(Config::parse(&ok("").replace("127.0.0.1:1823", "localhost")).is_err());
        assert!(Config::parse(&ok("").replace("162.159.198.1:443", "example.com:443")).is_err());
        assert!(Config::parse(&ok("").replace(r#""endpoints":["162.159.198.1:443"]"#, r#""endpoints":[]"#)).is_err());
        assert!(Config::parse(&ok(r#","addr4":"nope""#)).is_err());
        assert!(Config::parse(&ok("").replace(r#""private_key":"k""#, r#""private_key":" ""#)).is_err());
    }
}
