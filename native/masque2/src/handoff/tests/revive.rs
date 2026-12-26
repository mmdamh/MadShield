//! Sleep, wake and a changed network: what happens to a running tunnel and to the programs using it.

use std::collections::HashSet;
use std::time::Instant;

use super::*;
use crate::netstack::StackHandle;
use crate::socks;
use crate::tunnel::Control;

/// A line between the engine and the edge that can lose one socket's path for good (a NAT entry that expired), while a
/// new socket still gets through.
#[derive(Default)]
struct Line {
    dead: Mutex<HashSet<SocketAddr>>,
    used: Mutex<HashSet<SocketAddr>>,
}

impl Line {
    fn cut(&self) {
        let used = self.used.lock().unwrap().clone();
        self.dead.lock().unwrap().extend(used);
    }
    fn open(&self, from: &SocketAddr) -> bool {
        !self.dead.lock().unwrap().contains(from)
    }
}

async fn line_to(edge: SocketAddr) -> (SocketAddr, Arc<Line>) {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = front.local_addr().unwrap();
    let line = Arc::new(Line::default());
    let state = line.clone();
    tokio::spawn(async move {
        let mut flows: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut buf = vec![0u8; 2048];
        while let Ok((n, from)) = front.recv_from(&mut buf).await {
            state.used.lock().unwrap().insert(from);
            if !state.open(&from) {
                continue;
            }
            if !flows.contains_key(&from) {
                let up = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                up.connect(edge).await.unwrap();
                let (up2, front2, state2) = (up.clone(), front.clone(), state.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    while let Ok(n) = up2.recv(&mut buf).await {
                        if state2.open(&from) {
                            let _ = front2.send_to(&buf[..n], from).await;
                        }
                    }
                });
                flows.insert(from, up);
            }
            let _ = flows[&from].send(&buf[..n]).await;
        }
    });
    (addr, line)
}

struct Up {
    w: World,
    line: Arc<Line>,
    stack: watch::Receiver<Option<StackHandle>>,
    ctl: mpsc::Sender<Control>,
}

async fn up(extra: &str) -> Up {
    let mut w = world().await;
    let (addr, line) = line_to(w.edge).await;
    w.edge = addr;
    let params = w.params(extra).unwrap();
    let (stack_tx, mut stack) = watch::channel(None);
    let (ctl, ctl_rx) = mpsc::channel(8);
    tokio::spawn(tunnel::run(params, stack_tx, ctl_rx));
    tokio::time::timeout(Duration::from_secs(20), stack.wait_for(Option::is_some)).await.expect("the tunnel came up").unwrap();
    Up { w, line, stack, ctl }
}

async fn resolves(stack: &watch::Receiver<Option<StackHandle>>) -> bool {
    let Some(stack) = stack.borrow().clone() else { return false };
    let servers = [a("1.1.1.1:53").ip()];
    let ask = dns::resolve(&stack, &servers, "example.com");
    matches!(tokio::time::timeout(Duration::from_secs(2), ask).await, Ok(Some(_)))
}

impl Up {
    /// The edge forgets the connection, and the phone does not hear it say so.
    fn edge_drops_it(&self) {
        self.line.cut();
        for c in self.w.seen.conns.lock().unwrap().drain(..) {
            c.close(0u32.into(), b"idle");
        }
    }

    /// Waits for the session to end and a new one to come up.
    async fn made_again(&mut self, within: Duration) {
        let again = async {
            self.stack.wait_for(Option::is_none).await.unwrap();
            self.stack.wait_for(Option::is_some).await.unwrap();
        };
        tokio::time::timeout(within, again).await.expect("a new connection in time");
    }
}

#[tokio::test]
async fn after_a_wake_a_dead_path_is_left_for_a_new_socket_without_a_new_connection() {
    let t = up("").await;
    t.line.cut();
    t.ctl.send(Control::Wake).await.unwrap();
    let began = Instant::now();
    while !resolves(&t.stack).await {
        assert!(began.elapsed() < Duration::from_secs(12), "nothing goes through after the wake");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(!t.stack.has_changed().unwrap(), "the same session carried on");
    assert!(t.w.seen.peers.lock().unwrap().len() >= 2, "from another socket");
}

#[tokio::test]
async fn after_a_wake_a_connection_the_edge_dropped_is_made_again_at_once() {
    let mut t = up("").await;
    t.edge_drops_it();
    t.ctl.send(Control::Wake).await.unwrap();
    t.made_again(Duration::from_secs(14)).await;
    assert!(resolves(&t.stack).await);
}

#[tokio::test]
async fn a_new_network_keeps_the_connection() {
    let t = up("").await;
    t.line.cut();
    t.ctl.send(Control::Rebind).await.unwrap();
    let began = Instant::now();
    while !resolves(&t.stack).await {
        assert!(began.elapsed() < Duration::from_secs(8), "nothing goes through on the new network");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(!t.stack.has_changed().unwrap(), "no new handshake was needed");
}

#[tokio::test]
async fn a_line_that_goes_silent_is_noticed_without_any_command() {
    let mut t = up(r#","keepalive_secs":5"#).await;
    t.edge_drops_it();
    t.made_again(Duration::from_secs(30)).await;
}

/// The phone's processor stops with the screen off: nothing is sent for a while. The edge must keep the connection
/// (its own limit is what counts, not a short one asked for by this side).
#[tokio::test]
async fn the_edge_keeps_the_connection_of_a_sleeping_phone() {
    let w = world().await;
    let params = w.params(r#","keepalive_secs":5"#).unwrap();
    let (stack_tx, mut stack) = watch::channel(None);
    let (handle_tx, handle_rx) = std::sync::mpsc::channel();
    let (end_tx, end_rx) = tokio::sync::oneshot::channel::<()>();
    let phone = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        handle_tx.send(rt.handle().clone()).unwrap();
        rt.block_on(async move {
            let (_ctl, ctl_rx) = mpsc::channel(8);
            tokio::spawn(tunnel::run(params, stack_tx, ctl_rx));
            let _ = end_rx.await;
        });
    });
    let handle = handle_rx.recv().unwrap();
    tokio::time::timeout(Duration::from_secs(20), stack.wait_for(Option::is_some)).await.expect("the tunnel came up").unwrap();
    // the whole engine stands still, longer than three keepalives
    handle.spawn(async { std::thread::sleep(Duration::from_secs(18)) });
    tokio::time::sleep(Duration::from_secs(17)).await;
    let closed: Vec<_> = w.seen.conns.lock().unwrap().iter().filter_map(quinn::Connection::close_reason).collect();
    assert!(closed.is_empty(), "the edge gave up on it: {closed:?}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(!stack.has_changed().unwrap(), "and it is still the same session after the phone woke");
    let _ = end_tx.send(());
    phone.join().unwrap();
}

/// A program's UDP flow through the SOCKS port (the chained WireGuard is one) outlives a reconnect.
#[tokio::test]
async fn a_udp_association_outlives_a_new_connection() {
    let mut t = up("").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shared = socks::Shared { stack: t.stack.clone(), wanted: Default::default(), dns: vec![a("1.1.1.1:53").ip()], udp: true };
    tokio::spawn(socks::serve(listener, shared));

    let mut control = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    control.read_exact(&mut [0u8; 2]).await.unwrap();
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut answer = [0u8; 10];
    control.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer[1], 0);
    let relay = SocketAddr::from(([127, 0, 0, 1], u16::from_be_bytes([answer[8], answer[9]])));

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut query = vec![0, 0, 0, 1, 1, 1, 1, 1, 0, 53];
    query.extend_from_slice(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01");
    let mut got = [0u8; 512];
    client.send_to(&query, relay).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), client.recv(&mut got)).await.expect("an answer before").unwrap();

    t.edge_drops_it();
    t.ctl.send(Control::Wake).await.unwrap();
    t.made_again(Duration::from_secs(14)).await;

    client.send_to(&query, relay).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), client.recv(&mut got)).await.expect("an answer after, on the same association").unwrap();
    let mut end = [0u8; 1];
    assert!(tokio::time::timeout(Duration::from_millis(200), control.read(&mut end)).await.is_err(), "still open");
}
