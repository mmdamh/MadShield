//! masque2: an independent WARP MASQUE engine. It speaks SOCKS5 on a loopback port (the same contract as the other
//! cores, so the app's routing front, DoH and chain sit in front of it unchanged) and carries everything over one
//! CONNECT-IP tunnel.
//!
//! Settings arrive as one JSON line on stdin; later lines are commands ("rebind", "wake", "quit"). The process ends when
//! stdin does. `--import-aether <file>` prints the pieces of an existing identity file as JSON and exits;
//! `--identity` reads one settings line from stdin and prints the device certificate, key and pinned hashes.
//! `--relay` offers only the handshake route on a local UDP port, for the experimental core (see `handoff::relay`).

mod config;
mod dns;
mod error;
mod h2;
mod handoff;
mod h3;
mod ident;
mod netstack;
mod pick;
mod settings;
mod socks;
mod sysprofile;
mod tunnel;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

fn fail(msg: &str) -> ! {
    println!("error={msg}");
    std::process::exit(2);
}

fn dns_servers(cfg: &config::Config) -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = cfg.dns.iter().filter_map(|s| s.trim().parse().ok()).collect();
    if v.is_empty() {
        v.push(if cfg.addr4.is_empty() && !cfg.addr6.is_empty() {
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111))
        } else {
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
        });
    }
    v
}

fn import(path: &str) -> ! {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => fail(&format!("cannot read the identity file: {e}")),
    };
    match ident::import_aether(&text) {
        Ok(i) => {
            println!("{}", serde_json::to_string(&i).unwrap_or_default());
            std::process::exit(0)
        }
        Err(e) => fail(&e.to_string()),
    }
}

/// `--identity`: the settings line (it holds the key) comes on stdin, never in the arguments.
fn identity() -> ! {
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() || line.trim().is_empty() {
        fail("no settings on stdin");
    }
    let out = config::Config::parse(line.trim()).and_then(|cfg| {
        let pkcs8 = ident::private_key_pkcs8(&cfg.private_key)?;
        ident::identity(&pkcs8, ident::pins_for(cfg.peer_public_key.as_deref())?)
    });
    match out {
        Ok(i) => {
            println!("{}", serde_json::to_string(&i).unwrap_or_default());
            std::process::exit(0)
        }
        Err(e) => fail(&e.to_string()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--import-aether") {
        match args.get(2) {
            Some(p) => import(p),
            None => fail("--import-aether needs a file"),
        }
    }
    if args.get(1).map(String::as_str) == Some("--identity") {
        identity();
    }
    if args.get(1).map(String::as_str) == Some("--version") {
        println!("masque2 {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // One thread for everything: the work is one stream of small packets passed from task to task, and on two threads
    // every hand-over woke a sleeping core. Measured on a loopback edge: less CPU at every packet rate, and a higher top
    // speed than with two.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap_or_else(|e| fail(&format!("runtime: {e}")));
    rt.block_on(async_main(args.get(1).map(String::as_str) == Some("--relay")));
}

async fn async_main(relay: bool) {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let first = match lines.next_line().await {
        Ok(Some(l)) => l,
        _ => fail("no settings on stdin"),
    };
    let cfg = config::Config::parse(&first).unwrap_or_else(|e| fail(&e.to_string()));
    let pkcs8 = ident::private_key_pkcs8(&cfg.private_key).unwrap_or_else(|e| fail(&e.to_string()));
    let pins = ident::pins_for(cfg.peer_public_key.as_deref()).unwrap_or_else(|e| fail(&e.to_string()));
    let tls = ident::client_tls(&pkcs8, pins).unwrap_or_else(|e| fail(&e.to_string()));
    let listen: SocketAddr = cfg.socks.parse().unwrap_or_else(|_| fail("socks address"));
    let shared_dns = dns_servers(&cfg);
    let udp = cfg.udp;

    let (stack_tx, stack_rx) = watch::channel(None);
    let (ctl_tx, ctl_rx) = mpsc::channel(8);
    let params = tunnel::Params::new(cfg, tls, shared_dns.clone()).unwrap_or_else(|e| fail(&e));
    if relay {
        // the end of stdin is the end of the relay
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                if line.trim() == "quit" {
                    break;
                }
            }
            std::process::exit(0);
        });
        if let Err(e) = handoff::relay::run(params).await {
            fail(&e);
        }
        return;
    }
    let wanted = params.wanted.clone();
    tokio::spawn(tunnel::run(params, stack_tx, ctl_rx));

    // commands from the app; the end of stdin is the end of the engine
    let quit = ctl_tx.clone();
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            match line.trim() {
                "rebind" => {
                    let _ = ctl_tx.send(tunnel::Control::Rebind).await;
                }
                "wake" => {
                    let _ = ctl_tx.send(tunnel::Control::Wake).await;
                }
                "quit" => break,
                _ => {}
            }
        }
        let _ = quit.send(tunnel::Control::Quit).await;
        std::process::exit(0);
    });

    // The SOCKS side opens its port when the tunnel first comes up, so "port answers" means "tunnel works".
    let mut wait = stack_rx.clone();
    while wait.borrow().is_none() {
        if wait.changed().await.is_err() {
            return;
        }
    }
    let listener = match TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => fail(&format!("cannot listen on {listen}: {e}")),
    };
    println!("state=listening socks={listen}");
    socks::serve(listener, socks::Shared { stack: stack_rx, wanted, dns: shared_dns, udp }).await;
}
