//! Which edges to try, and when. Pure: it only builds lists, the tunnel does the dialling.
//!
//! The idea is to ask many places at once and keep the first one that really works, instead of walking down a list and
//! waiting for each silent address. Every round:
//!
//! * HTTP/3 candidates (UDP) all start together; HTTP/2 candidates (TCP) start a moment later, because TCP is the slower
//!   way in and only matters when UDP is filtered. If HTTP/2 is what worked last time it goes first instead.
//! * Both address families are asked, the one the device has a route for first and the other 250 ms later. A family
//!   with no route is not asked at all.
//! * Addresses come from three places: the one that worked last, the ones the account lists, and (in automatic mode)
//!   the edge's own address ranges, sampled anew every round so a blocked address does not block every round.
//! * Names (SNI) rotate across candidates, so a network that drops one name does not drop everything.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use rand::seq::SliceRandom;
use rand::Rng;

use crate::config::Transport;

/// The other family starts this much after the preferred one, and HTTP/2 after HTTP/3 (or the reverse).
pub const HEAD_START: Duration = Duration::from_millis(250);
/// HTTP/3 candidates per round, and HTTP/2 candidates per batch and batches per round.
pub const H3_MAX: usize = 8;
pub const H2_BATCH: usize = 10;
pub const H2_BATCHES: usize = 2;
/// Sizes of a [`Roster::lean`] round.
pub const LEAN_H3_EACH: usize = 2;
pub const LEAN_H2: usize = 4;
const EDGE_PORT: u16 = 443;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    H3,
    H2,
}

impl Via {
    pub fn name(self) -> &'static str {
        match self {
            Via::H3 => "h3",
            Via::H2 => "h2",
        }
    }
}

/// Which address families to use, as the account sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Auto,
    V4,
    V6,
}

impl Family {
    pub fn parse(s: Option<&str>) -> Family {
        match s.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("v4") | Some("ipv4") => Family::V4,
            Some("v6") | Some("ipv6") => Family::V6,
            _ => Family::Auto,
        }
    }
}

/// Which families the device has a route for right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reach {
    pub v4: bool,
    pub v6: bool,
}

/// An address together with the server name the handshake presents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub addr: SocketAddr,
    pub sni: String,
}

/// What worked the last time (remembered in the cache file).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastGood {
    pub via: Via,
    pub addr: SocketAddr,
    pub sni: String,
}

/// A candidate and how long after the start of its group it is dialled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub cand: Candidate,
    pub delay: Duration,
}

/// One round: HTTP/3 slots, HTTP/2 batches (tried one after the other), and when each group starts.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Roster {
    pub h3: Vec<Slot>,
    pub h3_start: Duration,
    pub h2: Vec<Vec<Slot>>,
    pub h2_start: Duration,
}

impl Roster {
    pub fn count(&self) -> (usize, usize) {
        (self.h3.len(), self.h2.iter().map(Vec::len).sum())
    }
}

pub struct Inputs<'a> {
    pub transport: Transport,
    pub family: Family,
    pub reach: Reach,
    /// Automatic: the edge's own ranges are used besides the listed addresses. Otherwise only the listed ones.
    pub auto: bool,
    /// The addresses the account lists (already without gateway blocks).
    pub listed: &'a [SocketAddr],
    pub snis: &'a [String],
    pub last: Option<&'a LastGood>,
    /// 0 for the first round after a start or a network change; grows while nothing works.
    pub round: usize,
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v6(third: u16, lo_hi: u16, lo_lo: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, third, 0, 0, 0, lo_hi, lo_lo))
}

/// The addresses the edge answers on for HTTP/3 (UDP): a handful, tried together.
pub(crate) fn h3_known(is_v6: bool) -> Vec<IpAddr> {
    if is_v6 {
        vec![v6(0x103, 0, 2), v6(0x104, 0, 2), v6(0x103, 0, 1), v6(0x104, 0, 1)]
    } else {
        vec![v4(162, 159, 198, 2), v4(162, 159, 199, 2), v4(162, 159, 198, 1), v4(162, 159, 199, 1)]
    }
}

/// HTTP/2 (TCP) is served from whole ranges, not a few addresses: the `.2` ones first, then random ones. The `.1`
/// addresses are left out because they answer with an ordinary web certificate, not the edge's.
pub(crate) fn h2_sample(is_v6: bool, want: usize, rng: &mut impl Rng) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::with_capacity(want);
    if is_v6 {
        out.push(v6(0x103, 0, 2));
        out.push(v6(0x104, 0, 2));
        while out.len() < want {
            let third = if rng.random_bool(0.5) { 0x103 } else { 0x104 };
            let (hi, lo): (u16, u16) = (rng.random(), rng.random());
            if hi == 0 && lo <= 2 {
                continue;
            }
            let ip = v6(third, hi, lo);
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    } else {
        out.push(v4(162, 159, 198, 2));
        out.push(v4(162, 159, 199, 2));
        while out.len() < want {
            let net = if rng.random_bool(0.5) { 198 } else { 199 };
            let host: u8 = rng.random_range(3..=254);
            let ip = v4(162, 159, net, host);
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out.truncate(want);
    out
}

fn is_v6(a: &SocketAddr) -> bool {
    a.is_ipv6()
}

/// `list` cut to `cap` entries, starting further along on later rounds so a long list is walked over time. The first
/// `pinned` entries always stay.
fn window<T: Clone>(list: &[T], cap: usize, round: usize, pinned: usize) -> Vec<T> {
    if list.len() <= cap {
        return list.to_vec();
    }
    let pinned = pinned.min(cap);
    let rest = &list[pinned..];
    let room = cap - pinned;
    let start = if room == 0 { 0 } else { (round * room) % rest.len() };
    let mut out: Vec<T> = list[..pinned].to_vec();
    for i in 0..room {
        out.push(rest[(start + i) % rest.len()].clone());
    }
    out
}

fn push_unique(out: &mut Vec<SocketAddr>, addr: SocketAddr) {
    if !out.contains(&addr) {
        out.push(addr);
    }
}

/// Names rotate: each candidate gets the next one, and the rotation moves on with every round.
fn assign_names(addrs: &[SocketAddr], snis: &[String], round: usize, last: Option<&LastGood>) -> Vec<Candidate> {
    addrs
        .iter()
        .enumerate()
        .map(|(i, addr)| {
            let sni = match last {
                Some(l) if l.addr == *addr && !l.sni.is_empty() => l.sni.clone(),
                _ => snis[(i + round) % snis.len()].clone(),
            };
            Candidate { addr: *addr, sni }
        })
        .collect()
}

/// Builds the round.
pub fn roster(inp: &Inputs, rng: &mut impl Rng) -> Roster {
    let (mut use4, mut use6) = (inp.reach.v4 && inp.family != Family::V6, inp.reach.v6 && inp.family != Family::V4);
    if !use4 && !use6 {
        // the route check can be wrong (a VPN that is just coming up): then the account's own choice decides
        use4 = inp.family != Family::V6;
        use6 = inp.family != Family::V4;
    }
    let family_ok = |a: &SocketAddr| if is_v6(a) { use6 } else { use4 };
    let prefer_v6 = use6 && !use4;
    let snis: Vec<String> = if inp.snis.is_empty() { vec![String::new()] } else { inp.snis.to_vec() };

    let want_h3 = inp.transport != Transport::H2;
    let want_h2 = inp.transport != Transport::H3;
    let last_via = inp.last.filter(|l| family_ok(&l.addr)).map(|l| l.via);

    let mut roster = Roster::default();
    let (first_h3, first_h2) = match last_via {
        Some(Via::H2) => (HEAD_START, Duration::ZERO),
        _ => (Duration::ZERO, HEAD_START),
    };
    roster.h3_start = if want_h2 { first_h3 } else { Duration::ZERO };
    roster.h2_start = if want_h3 { first_h2 } else { Duration::ZERO };

    let listed: Vec<SocketAddr> = inp.listed.iter().copied().filter(|a| family_ok(a)).collect();

    // ---- HTTP/3
    if want_h3 {
        let mut addrs: Vec<SocketAddr> = Vec::new();
        let mut pinned = 0;
        if let Some(l) = inp.last.filter(|l| l.via == Via::H3 && family_ok(&l.addr)) {
            push_unique(&mut addrs, l.addr);
            pinned = 1;
        }
        for a in &listed {
            push_unique(&mut addrs, *a);
        }
        if inp.auto {
            for six in [false, true] {
                if (six && !use6) || (!six && !use4) {
                    continue;
                }
                for ip in h3_known(six) {
                    push_unique(&mut addrs, SocketAddr::new(ip, EDGE_PORT));
                }
            }
        }
        let addrs = window(&addrs, H3_MAX, inp.round, pinned);
        let cands = assign_names(&addrs, &snis, inp.round, inp.last);
        roster.h3 = family_slots(cands, prefer_v6, use4 && use6);
    }

    // ---- HTTP/2
    if want_h2 {
        let mut addrs: Vec<SocketAddr> = Vec::new();
        if let Some(l) = inp.last.filter(|l| l.via == Via::H2 && family_ok(&l.addr)) {
            push_unique(&mut addrs, SocketAddr::new(l.addr.ip(), EDGE_PORT));
        }
        for a in &listed {
            push_unique(&mut addrs, SocketAddr::new(a.ip(), EDGE_PORT));
        }
        let total = H2_BATCH * H2_BATCHES;
        if inp.auto {
            let both = use4 && use6;
            let share = if both { total / 2 } else { total };
            for six in [false, true] {
                if (six && !use6) || (!six && !use4) {
                    continue;
                }
                for ip in h2_sample(six, share, rng) {
                    push_unique(&mut addrs, SocketAddr::new(ip, EDGE_PORT));
                }
            }
        }
        let addrs = window(&addrs, total, inp.round, 0);
        let cands = assign_names(&addrs, &snis, inp.round, inp.last);
        // split into batches by family so each batch has its preferred family first
        let (pref, other): (Vec<Candidate>, Vec<Candidate>) = cands.into_iter().partition(|c| is_v6(&c.addr) == prefer_v6 || !(use4 && use6));
        let mut pref = pref.into_iter();
        let mut other = other.into_iter();
        let both = use4 && use6;
        for _ in 0..H2_BATCHES {
            let mut batch: Vec<Slot> = Vec::new();
            let take_pref = if both { H2_BATCH * 6 / 10 } else { H2_BATCH };
            for c in pref.by_ref().take(take_pref) {
                batch.push(Slot { cand: c, delay: Duration::ZERO });
            }
            for c in other.by_ref().take(H2_BATCH - batch.len().min(H2_BATCH)) {
                batch.push(Slot { cand: c, delay: HEAD_START });
            }
            if !batch.is_empty() {
                roster.h2.push(batch);
            }
        }
    }
    roster
}

impl Roster {
    /// The round after a long run of failures: a few candidates of each kind, a different group of HTTP/2 ones each time.
    /// Trying everything again and again only drains the battery when the network carries none of it.
    pub fn lean(mut self, round: usize) -> Roster {
        let (mut now, mut later) = (0, 0);
        self.h3.retain(|s| {
            let n = if s.delay == Duration::ZERO { &mut now } else { &mut later };
            *n += 1;
            *n <= LEAN_H3_EACH
        });
        if !self.h2.is_empty() {
            let batch = self.h2.swap_remove(round % self.h2.len());
            self.h2 = vec![batch.into_iter().take(LEAN_H2).collect()];
        }
        self
    }
}

/// Preferred family at once, the other one a head start later (when both are used).
fn family_slots(cands: Vec<Candidate>, prefer_v6: bool, both: bool) -> Vec<Slot> {
    let mut first: Vec<Slot> = Vec::new();
    let mut second: Vec<Slot> = Vec::new();
    for c in cands {
        if !both || is_v6(&c.addr) == prefer_v6 {
            first.push(Slot { cand: c, delay: Duration::ZERO });
        } else {
            second.push(Slot { cand: c, delay: HEAD_START });
        }
    }
    first.extend(second);
    first
}

/// Shuffles `v` in place (used by callers that want a random order inside a group).
#[allow(dead_code)]
pub fn shuffled<T>(mut v: Vec<T>, rng: &mut impl Rng) -> Vec<T> {
    v.shuffle(rng);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    fn names() -> Vec<String> {
        vec!["n1".to_string(), "n2".to_string(), "n3".to_string()]
    }
    fn base<'a>(listed: &'a [SocketAddr], snis: &'a [String]) -> Inputs<'a> {
        Inputs {
            transport: Transport::Auto,
            family: Family::Auto,
            reach: Reach { v4: true, v6: true },
            auto: true,
            listed,
            snis,
            last: None,
            round: 0,
        }
    }
    fn rng() -> StdRng {
        StdRng::seed_from_u64(7)
    }

    #[test]
    fn a_lean_round_is_small_keeps_both_families_and_rotates_its_http2_group() {
        let n = names();
        let full = roster(&base(&[], &n), &mut rng());
        let (h3, h2) = full.count();
        assert!(h3 > 4 && h2 > LEAN_H2, "{h3} {h2}");
        let lean = full.clone().lean(0);
        let (h3n, h2n) = lean.count();
        assert!(h3n <= 2 * LEAN_H3_EACH && h2n <= LEAN_H2 && h3n > 0 && h2n > 0, "{h3n} {h2n}");
        assert!(lean.h3.iter().any(|s| is_v6(&s.cand.addr)) && lean.h3.iter().any(|s| !is_v6(&s.cand.addr)));
        let other = full.lean(1);
        assert_ne!(lean.h2[0][0].cand.addr, other.h2[0][0].cand.addr, "the next round asks another group");
    }

    #[test]
    fn automatic_asks_http3_at_once_and_http2_a_moment_later_in_two_families() {
        let n = names();
        let r = roster(&base(&[], &n), &mut rng());
        assert_eq!(r.h3_start, Duration::ZERO);
        assert_eq!(r.h2_start, HEAD_START);
        assert_eq!(r.h3.len(), 8, "4 known addresses per family");
        let v4_first = r.h3.iter().take(4).all(|s| s.cand.addr.is_ipv4() && s.delay.is_zero());
        let v6_later = r.h3.iter().skip(4).all(|s| s.cand.addr.is_ipv6() && s.delay == HEAD_START);
        assert!(v4_first && v6_later, "the preferred family at once, the other after the head start: {:?}", r.h3);
        assert_eq!(r.h2.len(), 2);
        assert!(r.h2.iter().all(|b| !b.is_empty() && b.len() <= H2_BATCH));
        // never the .1 hosts over HTTP/2
        for s in r.h2.iter().flatten() {
            if let IpAddr::V4(ip) = s.cand.addr.ip() {
                assert_ne!(ip.octets()[3], 1);
            }
            assert_eq!(s.cand.addr.port(), 443);
        }
    }

    #[test]
    fn a_family_without_a_route_is_not_asked() {
        let n = names();
        let mut inp = base(&[], &n);
        inp.reach = Reach { v4: true, v6: false };
        let r = roster(&inp, &mut rng());
        assert!(r.h3.iter().all(|s| s.cand.addr.is_ipv4()));
        assert!(r.h2.iter().flatten().all(|s| s.cand.addr.is_ipv4()));
        inp.reach = Reach { v4: false, v6: true };
        let r = roster(&inp, &mut rng());
        assert!(r.h3.iter().all(|s| s.cand.addr.is_ipv6() && s.delay.is_zero()), "the only family starts at once");
    }

    #[test]
    fn the_account_choice_beats_the_route_check_and_never_leaves_nothing() {
        let n = names();
        let mut inp = base(&[], &n);
        inp.family = Family::V6;
        let r = roster(&inp, &mut rng());
        assert!(r.h3.iter().all(|s| s.cand.addr.is_ipv6()) && !r.h3.is_empty());
        // no route either way: the account's choice still produces candidates
        inp.reach = Reach { v4: false, v6: false };
        inp.family = Family::V4;
        let r = roster(&inp, &mut rng());
        assert!(!r.h3.is_empty() && r.h3.iter().all(|s| s.cand.addr.is_ipv4()));
    }

    #[test]
    fn what_worked_last_goes_first_on_its_transport_and_that_transport_starts_first() {
        let n = names();
        let last = LastGood { via: Via::H2, addr: a("162.159.198.77:443"), sni: "keep.me".into() };
        let mut inp = base(&[], &n);
        inp.last = Some(&last);
        let r = roster(&inp, &mut rng());
        assert_eq!(r.h2_start, Duration::ZERO);
        assert_eq!(r.h3_start, HEAD_START);
        assert_eq!(r.h2[0][0].cand.addr, last.addr);
        assert_eq!(r.h2[0][0].cand.sni, "keep.me");
        let last3 = LastGood { via: Via::H3, addr: a("162.159.199.2:443"), sni: String::new() };
        inp.last = Some(&last3);
        let r = roster(&inp, &mut rng());
        assert_eq!((r.h3_start, r.h2_start), (Duration::ZERO, HEAD_START));
        assert_eq!(r.h3[0].cand.addr, last3.addr);
    }

    #[test]
    fn a_last_good_of_a_family_that_is_off_is_ignored() {
        let n = names();
        let last = LastGood { via: Via::H2, addr: a("[2606:4700:103::9]:443"), sni: "x".into() };
        let mut inp = base(&[], &n);
        inp.reach = Reach { v4: true, v6: false };
        inp.last = Some(&last);
        let r = roster(&inp, &mut rng());
        assert_eq!(r.h2_start, HEAD_START, "H3 first: the H2 memory is of an unused family");
        assert!(r.h2.iter().flatten().all(|s| s.cand.addr.is_ipv4()));
    }

    #[test]
    fn custom_mode_uses_only_the_listed_addresses() {
        let n = names();
        let listed = [a("1.1.1.1:443"), a("[2606:4700:103::bc72:6349]:443")];
        let mut inp = base(&listed, &n);
        inp.auto = false;
        let r = roster(&inp, &mut rng());
        let h3: Vec<SocketAddr> = r.h3.iter().map(|s| s.cand.addr).collect();
        assert_eq!(h3, vec![listed[0], listed[1]]);
        let h2: Vec<SocketAddr> = r.h2.iter().flatten().map(|s| s.cand.addr).collect();
        assert_eq!(h2.len(), 2);
        assert!(h2.contains(&a("1.1.1.1:443")));
    }

    #[test]
    fn a_listed_port_is_kept_for_http3_and_http2_always_uses_443() {
        let n = names();
        let listed = [a("162.159.198.5:500")];
        let mut inp = base(&listed, &n);
        inp.auto = false;
        let r = roster(&inp, &mut rng());
        assert_eq!(r.h3[0].cand.addr.port(), 500);
        assert_eq!(r.h2[0][0].cand.addr.port(), 443);
    }

    #[test]
    fn transports_are_not_mixed_when_one_is_forced() {
        let n = names();
        let mut inp = base(&[], &n);
        inp.transport = Transport::H3;
        let r = roster(&inp, &mut rng());
        assert!(r.h2.is_empty() && !r.h3.is_empty());
        assert_eq!(r.h3_start, Duration::ZERO);
        inp.transport = Transport::H2;
        let r = roster(&inp, &mut rng());
        assert!(r.h3.is_empty() && !r.h2.is_empty());
        assert_eq!(r.h2_start, Duration::ZERO);
    }

    #[test]
    fn names_rotate_over_candidates_and_over_rounds() {
        let n = names();
        let r0 = roster(&base(&[], &n), &mut rng());
        let used: std::collections::HashSet<&str> = r0.h3.iter().map(|s| s.cand.sni.as_str()).collect();
        assert_eq!(used.len(), 3, "all names are in use in one round");
        let mut inp = base(&[], &n);
        inp.round = 1;
        let r1 = roster(&inp, &mut rng());
        assert_ne!(r0.h3[0].cand.sni, r1.h3[0].cand.sni, "the next round starts with another name");
        let one = vec!["only".to_string()];
        assert!(roster(&base(&[], &one), &mut rng()).h3.iter().all(|s| s.cand.sni == "only"));
    }

    #[test]
    fn a_long_list_is_walked_over_the_rounds_and_the_pinned_one_stays() {
        let list: Vec<u32> = (0..20).collect();
        assert_eq!(window(&list, 8, 0, 1), vec![0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(window(&list, 8, 1, 1), vec![0, 8, 9, 10, 11, 12, 13, 14]);
        assert_eq!(window(&list, 8, 2, 1)[0], 0);
        assert_eq!(window(&list[..5], 8, 3, 1), vec![0, 1, 2, 3, 4], "a short list is whole");
    }

    #[test]
    fn the_http2_sample_is_fresh_each_round_unique_and_inside_the_ranges() {
        let mut g = StdRng::seed_from_u64(1);
        let one = h2_sample(true, 8, &mut g);
        let two = h2_sample(true, 8, &mut g);
        assert_ne!(one, two, "resampled");
        assert_eq!(one.iter().collect::<std::collections::HashSet<_>>().len(), 8);
        for ip in &one {
            let IpAddr::V6(v) = ip else { panic!() };
            let s = v.segments();
            assert_eq!((s[0], s[1]), (0x2606, 0x4700));
            assert!(s[2] == 0x103 || s[2] == 0x104);
            assert_eq!(&s[3..6], &[0, 0, 0]);
        }
        let four = h2_sample(false, 12, &mut g);
        assert_eq!(four[0], v4(162, 159, 198, 2));
        assert_eq!(four[1], v4(162, 159, 199, 2));
        assert!(four.iter().all(|ip| matches!(ip, IpAddr::V4(v) if v.octets()[3] >= 2 && (v.octets()[2] == 198 || v.octets()[2] == 199))));
    }

    #[test]
    fn family_words_are_read_loosely() {
        assert_eq!(Family::parse(Some(" IPv6 ")), Family::V6);
        assert_eq!(Family::parse(Some("v4")), Family::V4);
        assert_eq!(Family::parse(Some("x")), Family::Auto);
        assert_eq!(Family::parse(None), Family::Auto);
    }
}
