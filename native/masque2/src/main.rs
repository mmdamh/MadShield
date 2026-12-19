//! masque2: an independent WARP MASQUE engine. It speaks SOCKS5 on a loopback port (the same contract as the other
//! cores, so the app's routing front, DoH and chain sit in front of it unchanged) and carries everything over one
//! CONNECT-IP tunnel.
//!
//! Settings arrive as one JSON line on stdin; later lines are commands ("rebind", "quit"). The process ends when
//! stdin does. `--import-aether <file>` prints the pieces of an existing identity file as JSON and exits.

mod config;
mod dns;
mod error;
mod h3;
mod ident;
mod netstack;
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

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--import-aether") {
        match args.get(2) {
            Some(p) => import(p),
            None => fail("--import-aether needs a file"),
        }
    }
    if args.get(1).map(String::as_str) == Some("--version") {
        println!("masque2 {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap_or_else(|e| fail(&format!("runtime: {e}")));
    rt.block_on(async_main());
}

async fn async_main() {
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let first = match lines.next_line().await {
        Ok(Some(l)) => l,
        _ => fail("no settings on stdin"),
    };
    let cfg = config::Config::parse(&first).unwrap_or_else(|e| fail(&e.to_string()));
    let pkcs8 = ident::private_key_pkcs8(&cfg.private_key).unwrap_or_else(|e| fail(&e.to_string()));
    let pins = ident::pins_for(cfg.peer_public_key.as_deref()).unwrap_or_else(|e| fail(&e.to_string()));
    let tls = ident::client_tls(&pkcs8, pins).unwrap_or_else(|e| fail(&e.to_string()));
    let client = tunnel::client_config(&cfg, tls).unwrap_or_else(|e| fail(&e));
    let endpoints: Vec<SocketAddr> = cfg.endpoints.iter().filter_map(|e| e.trim().parse().ok()).collect();
    let listen: SocketAddr = cfg.socks.parse().unwrap_or_else(|_| fail("socks address"));
    let shared_dns = dns_servers(&cfg);
    let udp = cfg.udp;

    let (stack_tx, stack_rx) = watch::channel(None);
    let (ctl_tx, ctl_rx) = mpsc::channel(8);
    let params = tunnel::Params { cfg, client, dns: shared_dns.clone() };
    tokio::spawn(tunnel::run(params, endpoints, stack_tx, ctl_rx));

    // commands from the app; the end of stdin is the end of the engine
    let quit = ctl_tx.clone();
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            match line.trim() {
                "rebind" => {
                    let _ = ctl_tx.send(tunnel::Control::Rebind).await;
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
    socks::serve(listener, socks::Shared { stack: stack_rx, dns: shared_dns, udp }).await;
}
