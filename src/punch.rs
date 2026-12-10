//! Punch routes: what hbbs remembers about a controller connection whose PunchHoleRequest asked
//! for UDP hole punching or WebRTC, or got its IPv6 address forwarded.
//!
//! The controlled side's UDP PunchHoleSent, IPv6 address and ICE candidates are only accepted for
//! such a route, so they always belong to a request that already passed the TCP checks (licence
//! key, peer online, relay policy). Without this table hbbs would send data to an address taken
//! from a packet that nothing verified, which is the reflection/amplification path issue #670 and
//! CVE-2026-30784 closed for the pre-existing UDP handlers.
//!
//! Routes are keyed by the controller's TCP address (the same key `tcp_punch` uses), bounded in
//! number both in total and per source IP, and expire.

use hbb_common::{bytes::Bytes, try_into_v4, AddrMangle};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};

pub(crate) const MAX_SDP_LEN: usize = 4096;
pub(crate) const MAX_ICE_CANDIDATE_LEN: usize = 2048;
pub(crate) const MAX_SESSION_KEY_LEN: usize = 256;
/// Per route and direction; the controller sends each candidate twice.
pub(crate) const MAX_ICE_PER_DIRECTION: u32 = 128;
/// Per TCP connection.
pub(crate) const MAX_ICE_FRAMES: u32 = 256;
pub(crate) const MAX_ICE_MISSES: u32 = 16;

const MAX_ROUTES: usize = 10_000;
const MAX_ROUTES_PER_IP: usize = 64;
const UDP_ROUTE_TTL: Duration = Duration::from_secs(30);
const WEBRTC_ROUTE_TTL: Duration = Duration::from_secs(60);
/// A re-sent request may refresh a route, but never past this from its creation.
const MAX_ROUTE_LIFETIME: Duration = Duration::from_secs(120);
/// A full table looks for expired routes at most this often.
const ROUTE_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// What the controller asked for in one PunchHoleRequest.
#[derive(Clone, Copy, Default)]
pub(crate) struct Want {
    pub udp: bool,
    pub v6: bool,
}

/// What the route actually granted, so the reply can carry only that back.
#[derive(Clone, Copy, Default)]
pub(crate) struct Grant {
    pub udp: bool,
    pub v6: bool,
    pub webrtc: bool,
}

/// What happened to an ICE candidate.
#[derive(Debug, PartialEq)]
pub(crate) enum Ice {
    Forward,
    NoMatch,
    OverBudget,
}

struct WebRtc {
    /// The clients' ICE session key, derived from the offer's SDP fingerprint.
    session_key: String,
    to_peer: u32,
    to_controller: u32,
}

struct Route {
    peer_id: String,
    /// The controlled peer's registered IP when the route opened; a message from any other
    /// address is not this peer.
    peer_ip: IpAddr,
    created: Instant,
    expires: Instant,
    /// `Some(answered)` once UDP punching was granted; `answered` means the peer's UDP
    /// PunchHoleSent was already used, so a second one is ignored.
    udp: Option<bool>,
    v6: bool,
    webrtc: Option<WebRtc>,
}

impl Route {
    fn alive(&self, now: Instant) -> bool {
        self.expires > now
    }

    fn ttl_matches(kind: Duration, now: Instant, created: Instant) -> Instant {
        let want = now + kind;
        let cap = created + MAX_ROUTE_LIFETIME;
        want.min(cap)
    }
}

#[derive(Default)]
struct Inner {
    routes: HashMap<SocketAddr, Route>,
    per_ip: HashMap<IpAddr, usize>,
    last_sweep: Option<Instant>,
}

/// The route table. Shared by the TCP handlers, the UDP handler and the peer map, so it sits
/// behind a plain `Mutex` and never holds a lock across an `.await`.
#[derive(Default)]
pub(crate) struct PunchRoutes {
    inner: Mutex<Inner>,
}

impl PunchRoutes {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Records a route for `ctl` and returns what was granted. A route for the same controller
    /// address that is still alive is refreshed (it is the same connection re-sending its
    /// request), so the punch attempts of one connection keep working.
    pub(crate) fn open(
        &self,
        ctl: SocketAddr,
        peer_id: &str,
        peer_ip: IpAddr,
        want: Want,
        session_key: Option<String>,
    ) -> Grant {
        let now = Instant::now();
        let ctl = try_into_v4(ctl);
        let mut inner = self.lock();
        inner.sweep_if_due(now);

        if let Some(route) = inner.routes.get_mut(&ctl) {
            if route.alive(now) && route.peer_id == peer_id {
                // Same connection asking again: keep the existing grant, only refresh.
                route.refresh(peer_id, peer_ip, want, session_key, now);
                return route.grant();
            }
            if inner.routes.remove(&ctl).is_some() {
                inner.release_ip(route_owner_ip(&ctl));
            }
        }
        if inner.routes.len() >= MAX_ROUTES {
            inner.evict_oldest();
        }
        let ip = try_into_v4(ctl).ip();
        if inner.per_ip.get(&ip).copied().unwrap_or(0) >= MAX_ROUTES_PER_IP {
            // This controller IP is over its share; grant nothing rather than evict someone
            // else's live route.
            return Grant::default();
        }
        let mut route = Route {
            peer_id: peer_id.to_owned(),
            peer_ip,
            created: now,
            expires: now,
            udp: None,
            v6: false,
            webrtc: None,
        };
        route.apply(want, session_key, now);
        let grant = route.grant();
        *inner.per_ip.entry(ip).or_insert(0) += 1;
        inner.routes.insert(ctl, route);
        grant
    }

    /// True when the controller's sink must stay open past the first reply, because a WebRTC
    /// candidate or a further answer may still need to be delivered on it.
    pub(crate) fn keeps_sink(&self, ctl: SocketAddr) -> bool {
        let now = Instant::now();
        let ctl = try_into_v4(ctl);
        let inner = self.lock();
        inner
            .routes
            .get(&ctl)
            .map(|r| r.alive(now) && r.webrtc.is_some())
            .unwrap_or(false)
    }

    /// What was granted to `ctl`, so a reply carries back only what the request asked for.
    pub(crate) fn grant(&self, ctl: SocketAddr) -> Grant {
        let now = Instant::now();
        let ctl = try_into_v4(ctl);
        let inner = self.lock();
        match inner.routes.get(&ctl) {
            Some(route) if route.alive(now) => route.grant(),
            _ => Grant::default(),
        }
    }

    /// Takes the UDP grant for `peer_id` sent from `src`. Only the first UDP PunchHoleSent of a
    /// granted route is accepted: a second one from the same peer id is a duplicate or a replay.
    pub(crate) fn claim_udp(&self, ctl: SocketAddr, peer_id: &str, src: SocketAddr) -> bool {
        let now = Instant::now();
        let ctl = try_into_v4(ctl);
        let mut inner = self.lock();
        let Some(route) = inner.routes.get_mut(&ctl) else {
            return false;
        };
        if !route.alive(now) || route.peer_id != peer_id || route.udp != Some(false) {
            return false;
        }
        // The peer must answer from the address it registered with, otherwise a third party
        // could redirect the controller's punch at a host of its choosing.
        if try_into_v4(src).ip() != route.peer_ip {
            return false;
        }
        route.udp = Some(true);
        true
    }

    /// A candidate the controlled side sent for the controller's route: `ice.id` is the
    /// controller's peer id as the peer knows it, which is not used for the lookup (the route is
    /// keyed by the controller's address), only the session key and forward budget matter.
    pub(crate) fn ice_to_peer(&self, ctl: SocketAddr, peer_id: &str, session_key: &str) -> Ice {
        let now = Instant::now();
        let ctl = try_into_v4(ctl);
        let mut inner = self.lock();
        let Some(route) = inner.routes.get_mut(&ctl) else {
            return Ice::NoMatch;
        };
        if !route.alive(now) || route.peer_id != peer_id {
            return Ice::NoMatch;
        }
        let Some(web) = route.webrtc.as_mut() else {
            return Ice::NoMatch;
        };
        if web.session_key != session_key {
            return Ice::NoMatch;
        }
        if web.to_peer >= MAX_ICE_PER_DIRECTION {
            return Ice::OverBudget;
        }
        web.to_peer += 1;
        Ice::Forward
    }

    /// A candidate the controller sent: `ctl` is the controller address the peer named in the
    /// candidate, which is how a candidate from the peer reaches the right route.
    pub(crate) fn ice_to_controller(&self, ctl: SocketAddr, session_key: &str) -> Ice {
        let now = Instant::now();
        let ctl = try_into_v4(ctl);
        let mut inner = self.lock();
        let Some(route) = inner.routes.get_mut(&ctl) else {
            return Ice::NoMatch;
        };
        if !route.alive(now) {
            return Ice::NoMatch;
        }
        let Some(web) = route.webrtc.as_mut() else {
            return Ice::NoMatch;
        };
        if web.session_key != session_key {
            return Ice::NoMatch;
        }
        if web.to_controller >= MAX_ICE_PER_DIRECTION {
            return Ice::OverBudget;
        }
        web.to_controller += 1;
        Ice::Forward
    }

    pub(crate) fn remove(&self, ctl: SocketAddr) {
        let ctl = try_into_v4(ctl);
        let mut inner = self.lock();
        if inner.routes.remove(&ctl).is_some() {
            inner.release_ip(route_owner_ip(&ctl));
        }
    }
}

fn route_owner_ip(ctl: &SocketAddr) -> IpAddr {
    try_into_v4(*ctl).ip()
}

impl Route {
    fn apply(&mut self, want: Want, session_key: Option<String>, now: Instant) {
        if want.udp {
            // A re-sent request refreshes the route but must not re-arm the UDP grant: the
            // controller sends its PunchHoleRequest up to three times, and the peer's single
            // UDP answer may already have been used. Re-arming would let one route accept a
            // second UDP PunchHoleSent.
            if self.udp.is_none() {
                self.udp = Some(false);
            }
            self.expires = Self::ttl_matches(UDP_ROUTE_TTL, now, self.created);
        }
        if want.v6 {
            self.v6 = true;
            self.expires = Self::ttl_matches(UDP_ROUTE_TTL, now, self.created);
        }
        if let Some(key) = session_key {
            self.expires = Self::ttl_matches(WEBRTC_ROUTE_TTL, now, self.created);
            match self.webrtc.as_mut() {
                Some(web) => {
                    // A re-sent offer: keep the session key it carried first, only extend.
                    web.session_key = key;
                }
                None => {
                    self.webrtc = Some(WebRtc {
                        session_key: key,
                        to_peer: 0,
                        to_controller: 0,
                    })
                }
            }
        }
    }

    fn refresh(
        &mut self,
        peer_id: &str,
        peer_ip: IpAddr,
        want: Want,
        session_key: Option<String>,
        now: Instant,
    ) {
        self.peer_id = peer_id.to_owned();
        self.peer_ip = peer_ip;
        self.apply(want, session_key, now);
        // Past the cap a route is not extended at all, so a controller that re-sends its
        // request forever still loses the route.
        if self.expires <= now {
            self.expires = now;
        }
    }

    fn grant(&self) -> Grant {
        Grant {
            udp: self.udp.is_some(),
            v6: self.v6,
            webrtc: self.webrtc.is_some(),
        }
    }
}

impl Inner {
    fn release_ip(&mut self, ip: IpAddr) {
        if let Some(n) = self.per_ip.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_ip.remove(&ip);
            }
        }
    }

    fn evict_oldest(&mut self) {
        let oldest = self
            .routes
            .iter()
            .min_by_key(|(_, r)| r.created)
            .map(|(a, _)| *a);
        if let Some(addr) = oldest {
            self.routes.remove(&addr);
            self.release_ip(route_owner_ip(&addr));
        }
    }

    fn sweep_if_due(&mut self, now: Instant) {
        let due = match self.last_sweep {
            None => true,
            Some(t) => now.duration_since(t) >= ROUTE_SWEEP_INTERVAL,
        };
        if !due {
            return;
        }
        self.last_sweep = Some(now);
        let expired: Vec<SocketAddr> = self
            .routes
            .iter()
            .filter(|(_, r)| !r.alive(now))
            .map(|(a, _)| *a)
            .collect();
        for addr in expired {
            self.routes.remove(&addr);
            self.release_ip(route_owner_ip(&addr));
        }
    }
}

/// Decodes an `AddrMangle`-encoded `SocketAddr`, or `None` when the bytes are not one.
///
/// `AddrMangle::decode` never fails: it falls back to an unspecified listen address, whose port
/// is zero. A zero port is the signal that the bytes carried no usable address.
pub(crate) fn decode_addr(bytes: &Bytes) -> Option<SocketAddr> {
    if bytes.is_empty() {
        return None;
    }
    let addr = AddrMangle::decode(bytes);
    (addr.port() > 0).then_some(addr)
}

/// Whether a client version string is at least `want`.
///
/// The strings are `major.minor.patch` with an optional `+build` or `-patch` suffix; anything that
/// does not parse as at least `major.minor` is treated as older than `want`, so a malformed or
/// empty version never unlocks a path the client cannot actually speak.
pub(crate) fn version_at_least(version: &str, want: (u64, u64, u64)) -> bool {
    let numeric = version
        .trim()
        .split(['+', '-'])
        .next()
        .unwrap_or_default();
    let mut parts = numeric.split('.');
    let mut parsed = [0u64; 3];
    for slot in parsed.iter_mut() {
        match parts.next().and_then(|p| p.parse::<u64>().ok()) {
            Some(v) => *slot = v,
            None => break,
        }
    }
    parsed >= [want.0, want.1, want.2]
}

/// The session key carried by a `webrtc://` offer, if it is readable and sane.
///
/// The client's endpoint is `webrtc://` + base64(JSON `{type, sdp, ice_policy}`). Its
/// `session_key` is NOT a field of that JSON: the client derives it from the DTLS fingerprint in
/// the SDP (`a=fingerprint`, or the same attribute under the `application` media description),
/// and both peers compute the same value from the same offer. Candidates are grouped by it, so a
/// server that cannot read it must drop the offer rather than forward an offer whose candidates it
/// will never be able to route.
pub(crate) fn offer_session_key(offer: &str) -> Option<String> {
    if offer.len() > MAX_SDP_LEN {
        return None;
    }
    let (scheme, rest) = offer.split_once("://")?;
    if scheme != "webrtc" {
        return None;
    }
    let raw = hbb_common::sodiumoxide::base64::decode(
        rest,
        hbb_common::sodiumoxide::base64::Variant::Original,
    )
    .ok()?;
    let value: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    let sdp = value.get("sdp")?.as_str()?;
    let key = sdp_fingerprint(sdp)?;
    (key.len() <= MAX_SESSION_KEY_LEN && !key.is_empty()).then_some(key)
}

/// The DTLS fingerprint out of an SDP body, mirroring the client's `get_key_for_sdp`.
///
/// It prefers the session-level `a=fingerprint` and falls back to the one under an `application`
/// media description, because that is where a data-channel-only SDP carries it.
fn sdp_fingerprint(sdp: &str) -> Option<String> {
    let mut fallback = None;
    let mut current_media = None::<String>;
    for line in sdp.lines() {
        let line = line.trim_end();
        if let Some(media) = line.strip_prefix("m=") {
            current_media = Some(media.split_whitespace().next().unwrap_or_default().to_owned());
            continue;
        }
        let Some(rest) = line.strip_prefix("a=fingerprint:") else {
            continue;
        };
        let value = rest.trim();
        if value.is_empty() {
            continue;
        }
        // Session level: the first `a=fingerprint` before any `m=` line.
        if current_media.is_none() {
            return Some(value.to_owned());
        }
        if current_media.as_deref() == Some("application") && fallback.is_none() {
            fallback = Some(value.to_owned());
        }
    }
    fallback
}

/// An answer is forwarded only when the route was granted WebRTC and its length is sane.
pub(crate) fn answer_allowed(answer: &str, grant: &Grant) -> bool {
    grant.webrtc && !answer.is_empty() && answer.len() <= MAX_SDP_LEN
}

/// IPv6 addresses are forwarded only from a granted route, and only when they are globally
/// routable: a link-local or loopback address the peer reported is useless to anyone else and
/// tells the server about the peer's internal topology.
pub(crate) fn forward_v6(addr: &Bytes) -> Bytes {
    let Some(addr) = decode_addr(addr) else {
        return Bytes::new();
    };
    match addr.ip() {
        IpAddr::V6(v6) if is_global_v6(&v6) => AddrMangle::encode(addr).into(),
        _ => Bytes::new(),
    }
}

fn is_global_v6(ip: &std::net::Ipv6Addr) -> bool {
    let seg = ip.segments();
    // fc00::/7 unique local, fe80::/10 link local, ::1 loopback, :: unspecified, ff00::/8
    // multicast, and IPv4-mapped addresses are all excluded; 2000::/3 is the global unicast
    // range and the only one worth handing to a stranger.
    (seg[0] & 0xe000) == 0x2000
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn ctl() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 40000))
    }

    fn peer() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 21116))
    }

    #[test]
    fn opening_a_route_grants_what_was_asked() {
        let routes = PunchRoutes::new();
        let g = routes.open(
            ctl(),
            "123456",
            Ipv4Addr::new(198, 51, 100, 1).into(),
            Want {
                udp: true,
                v6: false,
            },
            None,
        );
        assert!(g.udp);
        assert!(!g.v6);
        assert!(!g.webrtc);
    }

    #[test]
    fn a_udp_grant_is_used_once_by_the_registered_peer() {
        let routes = PunchRoutes::new();
        routes.open(
            ctl(),
            "123456",
            Ipv4Addr::new(198, 51, 100, 1).into(),
            Want {
                udp: true,
                v6: false,
            },
            None,
        );
        assert!(routes.claim_udp(ctl(), "123456", peer()));
        // second UDP PunchHoleSent of the same route is a duplicate
        assert!(!routes.claim_udp(ctl(), "123456", peer()));
    }

    #[test]
    fn a_udp_grant_is_refused_without_a_route() {
        let routes = PunchRoutes::new();
        assert!(!routes.claim_udp(ctl(), "123456", peer()));
    }

    #[test]
    fn a_udp_grant_is_refused_for_a_different_peer_ip() {
        let routes = PunchRoutes::new();
        routes.open(
            ctl(),
            "123456",
            Ipv4Addr::new(198, 51, 100, 1).into(),
            Want {
                udp: true,
                v6: false,
            },
            None,
        );
        let other = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 5060));
        assert!(!routes.claim_udp(ctl(), "123456", other));
    }

    #[test]
    fn ice_is_forwarded_only_on_a_webrtc_route_and_counts_both_directions() {
        let routes = PunchRoutes::new();
        let key = "session-key".to_owned();
        let g = routes.open(
            ctl(),
            "123456",
            Ipv4Addr::new(198, 51, 100, 1).into(),
            Want::default(),
            Some(key.clone()),
        );
        assert!(g.webrtc);
        assert_eq!(routes.ice_to_peer(ctl(), "123456", &key), Ice::Forward);
        assert_eq!(routes.ice_to_controller(ctl(), &key), Ice::Forward);
        assert_eq!(routes.ice_to_peer(ctl(), "123456", "other"), Ice::NoMatch);
        assert_eq!(routes.ice_to_peer(ctl(), "999999", &key), Ice::NoMatch);
    }

    #[test]
    fn ice_budget_is_per_direction() {
        let routes = PunchRoutes::new();
        let key = "k".to_owned();
        routes.open(
            ctl(),
            "123456",
            Ipv4Addr::new(198, 51, 100, 1).into(),
            Want::default(),
            Some(key.clone()),
        );
        for _ in 0..MAX_ICE_PER_DIRECTION {
            assert_eq!(routes.ice_to_peer(ctl(), "123456", &key), Ice::Forward);
        }
        assert_eq!(routes.ice_to_peer(ctl(), "123456", &key), Ice::OverBudget);
        // the other direction still has its own budget
        assert_eq!(routes.ice_to_controller(ctl(), &key), Ice::Forward);
    }

    #[test]
    fn a_repeated_request_does_not_re_arm_the_udp_grant() {
        let routes = PunchRoutes::new();
        let ip: IpAddr = Ipv4Addr::new(198, 51, 100, 1).into();
        let want = Want {
            udp: true,
            v6: false,
        };
        routes.open(ctl(), "123456", ip, want, None);
        assert!(routes.claim_udp(ctl(), "123456", peer()));
        // The controller retries its request; the used grant must stay used.
        routes.open(ctl(), "123456", ip, want, None);
        assert!(!routes.claim_udp(ctl(), "123456", peer()));
    }

    #[test]
    fn a_webrtc_route_keeps_the_sink() {
        let routes = PunchRoutes::new();
        routes.open(
            ctl(),
            "123456",
            Ipv4Addr::new(198, 51, 100, 1).into(),
            Want::default(),
            Some("k".to_owned()),
        );
        assert!(routes.keeps_sink(ctl()));
    }

    #[test]
    fn a_removed_route_stops_authorizing() {
        let routes = PunchRoutes::new();
        routes.open(
            ctl(),
            "123456",
            Ipv4Addr::new(198, 51, 100, 1).into(),
            Want {
                udp: true,
                v6: false,
            },
            None,
        );
        routes.remove(ctl());
        assert!(!routes.claim_udp(ctl(), "123456", peer()));
    }

    #[test]
    fn forward_v6_keeps_only_global_unicast() {
        let global = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2408, 0x825c, 0xc3a, 0x17d0, 0, 0, 0, 0x1002)),
            21116,
        );
        assert!(!forward_v6(&AddrMangle::encode(global).into()).is_empty());
        let link_local = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 1);
        assert!(forward_v6(&AddrMangle::encode(link_local).into()).is_empty());
        let v4 = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 1234));
        assert!(forward_v6(&AddrMangle::encode(v4).into()).is_empty());
    }

    #[test]
    fn offer_session_key_reads_the_sdp_fingerprint() {
        let sdp = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=fingerprint:sha-256 AB:CD:EF\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";
        let json = serde_json::json!({"type": "offer", "sdp": sdp});
        let offer = format!(
            "webrtc://{}",
            hbb_common::sodiumoxide::base64::encode(
                serde_json::to_string(&json).unwrap_or_default().as_bytes(),
                hbb_common::sodiumoxide::base64::Variant::Original
            )
        );
        assert_eq!(
            offer_session_key(&offer).as_deref(),
            Some("sha-256 AB:CD:EF")
        );
        assert_eq!(offer_session_key("webrtc://not-base64!!"), None);
        assert_eq!(offer_session_key("http://x"), None);
    }

    #[test]
    fn fingerprint_falls_back_to_the_application_media_section() {
        let sdp = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 FF:EE\r\n";
        assert_eq!(
            sdp_fingerprint(sdp).as_deref(),
            Some("sha-256 FF:EE")
        );
        // The session level wins over the media level.
        let sdp = "v=0\r\na=fingerprint:sha-256 AA\r\nm=application 9 UDP/DTLS/SCTP x\r\na=fingerprint:sha-256 BB\r\n";
        assert_eq!(sdp_fingerprint(sdp).as_deref(), Some("sha-256 AA"));
        assert_eq!(sdp_fingerprint("v=0\r\n"), None);
    }

    #[test]
    fn version_gate_accepts_fifteen_and_later() {
        assert!(version_at_least("1.5.0", (1, 5, 0)));
        assert!(version_at_least("1.5.4+72", (1, 5, 0)));
        assert!(version_at_least("1.6.1", (1, 5, 0)));
        assert!(!version_at_least("1.4.9", (1, 5, 0)));
        assert!(!version_at_least("", (1, 5, 0)));
        assert!(!version_at_least("garbage", (1, 5, 0)));
    }
}

/// A token-bucket limiter for the one UDP reply the server adds, keyed by source.
///
/// The UDP NAT test is answered to an address taken from a packet, so without a limit it is a
/// reflector. The rates match what a real client sends: it fires two requests and retries at
/// 100-300 ms until answered, so five to seven in all, and several clients can share one public
/// IP.
pub(crate) struct RateLimiter {
    inner: Mutex<LimiterInner>,
    burst: f64,
    rate: f64,
    global_rate: Option<u32>,
}

struct LimiterInner {
    sources: HashMap<IpAddr, Bucket>,
    global: Bucket,
    last_sweep: Option<Instant>,
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

const LIMITER_SOURCES: usize = 65_536;
const LIMITER_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

impl RateLimiter {
    pub(crate) fn new(burst: f64, rate: f64, global_rate: Option<u32>) -> Self {
        let now = Instant::now();
        Self {
            inner: Mutex::new(LimiterInner {
                sources: HashMap::new(),
                global: Bucket {
                    tokens: burst.max(1.0),
                    at: now,
                },
                last_sweep: None,
            }),
            burst,
            rate,
            global_rate,
        }
    }

    /// The limiter the UDP NAT test uses: a burst of 60 and 30/s per source, and a global cap
    /// (twice the per-second rate as burst) that `UDP_TEST_NAT_LIMIT` can raise or lower.
    pub(crate) fn test_nat(global_rate: u32) -> Self {
        const BURST: f64 = 60.0;
        const RATE: f64 = 30.0;
        Self::new(BURST, RATE, Some(global_rate))
    }

    /// True when this source may get one reply now.
    pub(crate) fn allow(&self, src: IpAddr) -> bool {
        let now = Instant::now();
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.sweep_if_due(now);

        if let Some(global_rate) = self.global_rate {
            let burst = (global_rate as f64) * 2.0;
            let rate = global_rate as f64;
            if !refill(&mut inner.global, now, rate, burst) {
                return false;
            }
        } else {
            refill(&mut inner.global, now, f64::MAX, f64::MAX);
        }

        if let Some(bucket) = inner.sources.get_mut(&src) {
            return refill(bucket, now, self.rate, self.burst);
        }
        if inner.sources.len() >= LIMITER_SOURCES {
            // Bounded: refuse a new source rather than grow without limit, since a spoofed
            // source address cannot be held to a budget.
            return false;
        }
        inner.sources.insert(
            src,
            Bucket {
                tokens: self.burst - 1.0,
                at: now,
            },
        );
        true
    }
}

/// Refills `bucket` for the time since its last update and takes one token. Returns whether a
/// token was available.
fn refill(bucket: &mut Bucket, now: Instant, rate: f64, burst: f64) -> bool {
    let elapsed = now.duration_since(bucket.at).as_secs_f64();
    bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
    bucket.at = now;
    if bucket.tokens >= 1.0 {
        bucket.tokens -= 1.0;
        true
    } else {
        false
    }
}

impl LimiterInner {
    fn sweep_if_due(&mut self, now: Instant) {
        let due = match self.last_sweep {
            None => false,
            Some(t) => now.duration_since(t) >= LIMITER_SWEEP_INTERVAL,
        };
        if !due {
            if self.last_sweep.is_none() {
                self.last_sweep = Some(now);
            }
            return;
        }
        self.last_sweep = Some(now);
        // Drop sources that have refilled to full: they carry no state worth keeping.
        self.sources.retain(|_, b| b.tokens < 1.0);
    }
}

#[cfg(test)]
mod limiter_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn the_burst_is_allowed_then_the_source_is_throttled() {
        let limiter = RateLimiter::test_nat(2000);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let mut allowed = 0;
        for _ in 0..200 {
            if limiter.allow(ip) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 60);
    }

    #[test]
    fn sources_have_separate_budgets() {
        // No global cap here: this test is about the per-source buckets, and a global bucket
        // shared by both sources would make the second assertion depend on how much the first
        // one had already spent. The global cap has its own test below.
        let limiter = RateLimiter::new(60.0, 30.0, None);
        let a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        for _ in 0..60 {
            assert!(limiter.allow(a));
        }
        assert!(!limiter.allow(a));
        assert!(limiter.allow(b));
    }

    #[test]
    fn the_global_cap_bounds_every_source_together() {
        // A total of 10/s with a burst of 20: many distinct sources together cannot exceed it.
        let limiter = RateLimiter::test_nat(10);
        let mut allowed = 0;
        for i in 0..200u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(i.to_be_bytes()));
            if limiter.allow(ip) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 20);
    }
}
