//! The engine's settings: one JSON object, read from stdin by the app. The private key is in it, so it never travels
//! in the command line or in the environment.

use serde::Deserialize;

use crate::error::{AetherError, Result};
use crate::pick::Family;

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    /// "127.0.0.1:1823": where the SOCKS5 side listens.
    pub socks: String,
    pub private_key: String,
    #[serde(default)]
    pub peer_public_key: Option<String>,
    /// IP:port candidates the account lists (the last one that worked is tried first on a reconnect). May be empty in
    /// automatic mode, where the edge's own ranges are used.
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// "auto" (default: the listed addresses plus the edge's own ranges) or "custom" (only the listed addresses).
    #[serde(default)]
    pub endpoint_mode: Option<String>,
    /// "auto" (default), "v4" or "v6": which address families are used.
    #[serde(default)]
    pub family: Option<String>,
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
    /// "auto" (HTTP/3 first, HTTP/2 when that gets no answer), "h3" or "h2".
    #[serde(default)]
    pub transport: Option<String>,
    /// HTTP/3 sender: "cubic" (default), "reno" or "bbr".
    #[serde(default)]
    pub congestion: Option<String>,
    /// "Handshake from abroad": where the HTTP/3 handshake leaves from before the connection moves to this line.
    /// "socks5://[user:password@]host:port", "http://…", "nat64" or "nat64:NL,GB" (or /96 prefixes). See `handoff`.
    #[serde(default)]
    pub handshake_via: Option<String>,
    /// Only with `--relay`: the edge's address the relayed datagrams go to ("socks" is then the relay's own UDP port).
    #[serde(default)]
    pub relay_to: Option<String>,
}

/// How the tunnel reaches the edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Auto,
    H3,
    H2,
}

impl Transport {
    pub fn parse(s: Option<&str>) -> Transport {
        match s.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("h3") => Transport::H3,
            Some("h2") => Transport::H2,
            _ => Transport::Auto,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Transport::Auto => "auto",
            Transport::H3 => "h3",
            Transport::H2 => "h2",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Congestion {
    Cubic,
    Reno,
    Bbr,
}

/// Names the edge is addressed by when the account sets none. They are tried one after the other (the edge answers to
/// any of them), so a network that drops one of them does not stop the tunnel.
pub const AUTO_SNIS: [&str; 3] = ["www.cloudflare.com", "yahoo.com", "consumer-masque.cloudflareclient.com"];

fn yes() -> bool {
    true
}

pub const DEFAULT_AUTHORITY: &str = "cloudflareaccess.com";
pub const DEFAULT_PATH: &str = "/";

impl Config {
    pub fn parse(line: &str) -> Result<Config> {
        let mut c: Config = serde_json::from_str(line).map_err(|e| AetherError::other(format!("settings are not valid JSON: {e}")))?;
        c.socks = c.socks.trim().to_string();
        if c.socks.parse::<std::net::SocketAddr>().is_err() {
            return Err(AetherError::other("settings: socks must be ip:port"));
        }
        if c.endpoints.is_empty() && !c.auto_endpoints() {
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

    /// The names to try, in order: the one the account sets, or the built-in list.
    pub fn snis(&self) -> Vec<String> {
        match self.sni.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(one) => vec![one.to_string()],
            None => AUTO_SNIS.iter().map(|s| s.to_string()).collect(),
        }
    }
    /// Automatic unless the account says "custom".
    pub fn auto_endpoints(&self) -> bool {
        !matches!(self.endpoint_mode.as_deref().map(|v| v.trim().to_ascii_lowercase()).as_deref(), Some("custom"))
    }
    pub fn family(&self) -> Family {
        Family::parse(self.family.as_deref())
    }
    /// The listed addresses, parsed (they were checked in `parse`).
    pub fn listed(&self) -> Vec<std::net::SocketAddr> {
        self.endpoints.iter().filter_map(|e| e.trim().parse().ok()).collect()
    }
    pub fn transport(&self) -> Transport {
        Transport::parse(self.transport.as_deref())
    }
    pub fn congestion(&self) -> Congestion {
        match self.congestion.as_deref().map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("reno") => Congestion::Reno,
            Some("bbr") => Congestion::Bbr,
            _ => Congestion::Cubic,
        }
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
        assert_eq!((c.authority(), c.path(), c.mtu(), c.keepalive_secs()), (DEFAULT_AUTHORITY, "/", 1280, 20));
        assert!(c.udp);
        let c = Config::parse(&ok(r#","mtu":9000,"keepalive_secs":1,"sni":" x.example ""#)).unwrap();
        assert_eq!((c.mtu(), c.keepalive_secs(), c.snis()), (1400, 5, vec!["x.example".to_string()]));
        assert_eq!(Config::parse(&ok(r#","mtu":100,"keepalive_secs":999"#)).unwrap().keepalive_secs(), 120);
    }

    #[test]
    fn transport_congestion_and_names_have_safe_defaults() {
        let c = Config::parse(&ok("")).unwrap();
        assert_eq!((c.transport(), c.congestion()), (Transport::Auto, Congestion::Cubic));
        assert_eq!(c.snis().len(), AUTO_SNIS.len(), "no name set: the whole list");
        let c = Config::parse(&ok(r#","transport":"H2","congestion":"bbr","sni":"a.example""#)).unwrap();
        assert_eq!((c.transport(), c.congestion(), c.snis()), (Transport::H2, Congestion::Bbr, vec!["a.example".to_string()]));
        let c = Config::parse(&ok(r#","transport":"quic","congestion":"x""#)).unwrap();
        assert_eq!((c.transport(), c.congestion()), (Transport::Auto, Congestion::Cubic), "unknown values fall back");
        assert_eq!(Transport::parse(Some(" h3 ")), Transport::H3);
    }

    #[test]
    fn endpoint_mode_and_family_default_to_automatic() {
        let c = Config::parse(&ok("")).unwrap();
        assert!(c.auto_endpoints());
        assert_eq!(c.family(), Family::Auto);
        let c = Config::parse(&ok(r#","endpoint_mode":" Custom ","family":"v6""#)).unwrap();
        assert!(!c.auto_endpoints());
        assert_eq!(c.family(), Family::V6);
        assert_eq!(c.listed().len(), 1);
    }

    #[test]
    fn bad_settings_are_refused() {
        assert!(Config::parse("{").is_err());
        assert!(Config::parse(&ok("").replace("127.0.0.1:1823", "localhost")).is_err());
        assert!(Config::parse(&ok("").replace("162.159.198.1:443", "example.com:443")).is_err());
        let empty = ok("").replace(r#""endpoints":["162.159.198.1:443"]"#, r#""endpoints":[]"#);
        assert!(Config::parse(&empty).is_ok(), "automatic mode needs no list");
        assert!(Config::parse(&empty.replace("}", r#","endpoint_mode":"custom"}"#)).is_err(), "custom mode does");
        assert!(Config::parse(&ok(r#","addr4":"nope""#)).is_err());
        assert!(Config::parse(&ok("").replace(r#""private_key":"k""#, r#""private_key":" ""#)).is_err());
    }
}
