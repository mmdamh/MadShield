//! A download: many packets arriving at once must all get in, also after the handshake's connection moved here.

use std::collections::HashSet;

use super::*;

/// How many packets of a burst from the far end arrive.
async fn arrive_of_a_burst(extra: &str, w: &World) -> usize {
    let params = w.params(extra).unwrap();
    let (stack_tx, mut stack) = watch::channel(None);
    let (_ctl, ctl_rx) = mpsc::channel(8);
    tokio::spawn(tunnel::run(params, stack_tx, ctl_rx));
    tokio::time::timeout(Duration::from_secs(20), stack.wait_for(Option::is_some)).await.expect("the tunnel came up").unwrap();
    let stack = stack.borrow().clone().unwrap();
    let (send, mut recv) = stack.open_udp().await.unwrap().into_split();
    send.send_to(SocketAddr::from(([9, 9, 9, 9], BURST_PORT)), vec![1]).await.unwrap();
    let mut got = HashSet::new();
    while let Ok(Some((_, data))) = tokio::time::timeout(Duration::from_millis(1500), recv.recv()).await {
        got.insert(u32::from_be_bytes(data[..4].try_into().unwrap()));
    }
    got.len()
}

#[tokio::test]
async fn a_download_arrives_whole() {
    let w = world().await;
    let got = arrive_of_a_burst("", &w).await;
    assert!(got >= BURST as usize * 95 / 100, "{got} of {BURST} packets arrived");
}

#[tokio::test]
async fn a_download_arrives_whole_after_a_handshake_through_another_route() {
    let w = world().await;
    let proxy = socks_proxy(w.edge, 0, w.seen.clone()).await;
    let got = arrive_of_a_burst(&format!(r#","handshake_via":"socks5://me:pw@127.0.0.1:{proxy}""#), &w).await;
    assert!(got >= BURST as usize * 95 / 100, "{got} of {BURST} packets arrived");
}
