//! Minimal RFC 5389 STUN Binding responder for hbbs.
//!
//! It answers Binding requests so a client can learn the address its NAT assigns to a given UDP
//! socket (used by the multi-socket punch) and, with CHANGE-REQUEST, probe its filtering policy.
//! It is stateless: one request in, one response out, no session, and it is only started when
//! `STUN_PORT` is set on the command line environment.

use hbb_common::{
    log, tokio,
    tokio::net::UdpSocket,
    ResultType,
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Instant,
};

const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_CHANGE_REQUEST: u16 = 0x0003;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_RESPONSE_ORIGIN: u16 = 0x802b;
const ATTR_OTHER_ADDRESS: u16 = 0x802c;
const HEADER_LEN: usize = 20;
const CHANGE_IP: u32 = 0x04;
const CHANGE_PORT: u32 = 0x02;
/// Answers per source and per second, with a burst for a client that probes several times: a
/// port-restricted-cone test sends a handful of requests in a row.
const STUN_BURST: f64 = 60.0;
const STUN_RATE: f64 = 30.0;
/// Answers per second across every source.
const STUN_GLOBAL_RATE: u32 = 4_000;
/// How many sources the limiter tracks before it refuses new ones.
const STUN_SOURCES: usize = 65_536;

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

/// Returns `(want_change_ip, want_change_port)` from the CHANGE-REQUEST attribute, if any.
fn parse_change_request(body: &[u8]) -> (bool, bool) {
    let mut ip = false;
    let mut port = false;
    let mut i = 0;
    while i + 4 <= body.len() {
        let typ = be16(body, i);
        let len = be16(body, i + 2) as usize;
        if typ == ATTR_CHANGE_REQUEST && i + 8 <= body.len() {
            let flags = u32::from_be_bytes([body[i + 4], body[i + 5], body[i + 6], body[i + 7]]);
            ip = flags & CHANGE_IP != 0;
            port = flags & CHANGE_PORT != 0;
        }
        i += 4 + ((len + 3) & !3);
    }
    (ip, port)
}

fn push_attr(out: &mut Vec<u8>, typ: u16, value: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
}

/// Encodes a socket address as a STUN address attribute value, XOR-folded with the magic cookie
/// (and the transaction id for IPv6) when `xor` is set.
fn addr_value(addr: SocketAddr, xor: bool, tid: &[u8; 12]) -> Vec<u8> {
    match addr {
        SocketAddr::V4(a) => {
            let (port, ip) = if xor {
                (
                    a.port() ^ ((MAGIC_COOKIE >> 16) as u16),
                    u32::from(*a.ip()) ^ MAGIC_COOKIE,
                )
            } else {
                (a.port(), u32::from(*a.ip()))
            };
            let mut v = vec![0u8, 0x01];
            v.extend_from_slice(&port.to_be_bytes());
            v.extend_from_slice(&ip.to_be_bytes());
            v
        }
        SocketAddr::V6(a) => {
            let (port, ip) = if xor {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                mask[4..].copy_from_slice(tid);
                (
                    a.port() ^ ((MAGIC_COOKIE >> 16) as u16),
                    u128::from(*a.ip()) ^ u128::from_be_bytes(mask),
                )
            } else {
                (a.port(), u128::from(*a.ip()))
            };
            let mut v = vec![0u8, 0x02];
            v.extend_from_slice(&port.to_be_bytes());
            v.extend_from_slice(&ip.to_be_bytes());
            v
        }
    }
}

/// Builds a Binding success response for `req`, or `None` if it is not a valid Binding request or
/// asks for a change this responder cannot honour (a change of IP with no alternate address).
/// The bool is whether the reply must leave from the alternate socket (change of port).
fn binding_response(
    req: &[u8],
    src: SocketAddr,
    origin: SocketAddr,
    other: Option<SocketAddr>,
) -> Option<(Vec<u8>, bool)> {
    if req.len() < HEADER_LEN || be16(req, 0) != BINDING_REQUEST {
        return None;
    }
    let len = be16(req, 2) as usize;
    if req.len() < HEADER_LEN + len {
        return None;
    }
    if u32::from_be_bytes([req[4], req[5], req[6], req[7]]) != MAGIC_COOKIE {
        return None;
    }
    let mut tid = [0u8; 12];
    tid.copy_from_slice(&req[8..20]);
    let (change_ip, change_port) = parse_change_request(&req[HEADER_LEN..HEADER_LEN + len]);
    if change_ip && other.is_none() {
        return None;
    }
    let mut attrs = Vec::new();
    let v = addr_value(src, true, &tid);
    push_attr(&mut attrs, ATTR_XOR_MAPPED_ADDRESS, &v);
    let v = addr_value(src, false, &tid);
    push_attr(&mut attrs, ATTR_MAPPED_ADDRESS, &v);
    let v = addr_value(origin, false, &tid);
    push_attr(&mut attrs, ATTR_RESPONSE_ORIGIN, &v);
    if let Some(o) = other {
        let v = addr_value(o, false, &tid);
        push_attr(&mut attrs, ATTR_OTHER_ADDRESS, &v);
    }
    let mut out = Vec::with_capacity(HEADER_LEN + attrs.len());
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&tid);
    out.extend(attrs);
    Some((out, change_port))
}

/// A per-source token bucket, plus a total cap. A candidate source that is over budget is simply
/// not answered, which is what keeps a STUN responder off a reflector's list.
struct RateLimiter {
    inner: std::sync::Mutex<LimiterInner>,
    burst: f64,
    rate: f64,
    global_rate: u32,
}

struct LimiterInner {
    sources: HashMap<IpAddr, Bucket>,
    global: Bucket,
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

impl RateLimiter {
    fn new(burst: f64, rate: f64, global_rate: u32) -> Self {
        let now = Instant::now();
        Self {
            inner: std::sync::Mutex::new(LimiterInner {
                sources: HashMap::new(),
                global: Bucket {
                    tokens: (global_rate as f64) * 2.0,
                    at: now,
                },
            }),
            burst,
            rate,
            global_rate,
        }
    }

    fn allow(&self, src: IpAddr) -> bool {
        let now = Instant::now();
        let mut inner = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let global_rate = self.global_rate as f64;
        if !refill(&mut inner.global, now, global_rate, global_rate * 2.0) {
            return false;
        }
        if let Some(bucket) = inner.sources.get_mut(&src) {
            return refill(bucket, now, self.rate, self.burst);
        }
        if inner.sources.len() >= STUN_SOURCES {
            inner.sources.retain(|_, b| b.tokens < 1.0);
            if inner.sources.len() >= STUN_SOURCES {
                return false;
            }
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

/// Serves Binding requests until the task is dropped. `alt` is the second socket used to answer
/// CHANGE-REQUEST (change of port), and is advertised as OTHER-ADDRESS.
///
/// A Binding request is answered to an address taken from a packet, so it is rate-limited per
/// source: without that, a STUN responder on a public IP is a reflector for anyone who can spoof
/// a source address.
pub async fn run(bind: SocketAddr, alt: Option<SocketAddr>) -> ResultType<()> {
    let socket = Arc::new(UdpSocket::bind(bind).await?);
    let alt_socket = match alt {
        Some(a) => match UdpSocket::bind(a).await {
            Ok(s) => Some(Arc::new(s)),
            Err(err) => {
                log::warn!("STUN alternate socket bind {a} failed: {err}");
                None
            }
        },
        None => None,
    };
    let limiter = RateLimiter::new(STUN_BURST, STUN_RATE, STUN_GLOBAL_RATE);
    log::info!("STUN responder listening on {bind}");
    let mut buf = [0u8; 1500];
    loop {
        let (n, src) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(err) => {
                log::warn!("STUN recv error: {err}");
                continue;
            }
        };
        if !limiter.allow(src.ip()) {
            continue;
        }
        let origin = socket.local_addr().unwrap_or(bind);
        let other = alt_socket.as_ref().and_then(|s| s.local_addr().ok());
        if let Some((resp, use_alt)) = binding_response(&buf[..n], src, origin, other) {
            let s = if use_alt {
                alt_socket.as_ref()
            } else {
                Some(&socket)
            };
            if let Some(s) = s {
                if let Err(err) = s.send_to(&resp, src).await {
                    log::trace!("STUN reply to {src} failed: {err}");
                }
            }
        }
    }
}

/// Parses the XOR-MAPPED-ADDRESS out of a response this module produced. Test-only.
#[cfg(test)]
fn decode_xor_mapped(resp: &[u8]) -> Option<SocketAddr> {
    let len = be16(resp, 2) as usize;
    let mut i = HEADER_LEN;
    let mut tid = [0u8; 12];
    tid.copy_from_slice(&resp[8..20]);
    let end = (HEADER_LEN + len).min(resp.len());
    while i + 4 <= end {
        let typ = be16(resp, i);
        let alen = be16(resp, i + 2) as usize;
        let val = &resp[i + 4..i + 4 + alen];
        if typ == ATTR_XOR_MAPPED_ADDRESS && alen >= 8 {
            let port = be16(val, 2) ^ ((MAGIC_COOKIE >> 16) as u16);
            if val[1] == 0x01 {
                let ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ MAGIC_COOKIE;
                return Some(SocketAddr::new(IpAddr::V4(ip.into()), port));
            } else if val[1] == 0x02 && alen >= 20 {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                mask[4..].copy_from_slice(&tid);
                let mut ipb = [0u8; 16];
                ipb.copy_from_slice(&val[4..20]);
                let ip = u128::from_be_bytes(ipb) ^ u128::from_be_bytes(mask);
                return Some(SocketAddr::new(IpAddr::V6(ip.into()), port));
            }
        }
        i += 4 + ((alen + 3) & !3);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn request(tid: [u8; 12], attrs: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        v.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        v.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        v.extend_from_slice(&tid);
        v.extend(attrs);
        v
    }

    #[test]
    fn binding_request_round_trips_mapped_address_v4() {
        let tid = [7u8; 12];
        let req = request(tid, &[]);
        let src = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 54321));
        let origin = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 3478));
        let (resp, change_port) = binding_response(&req, src, origin, None).expect("response");
        assert!(!change_port);
        assert_eq!(decode_xor_mapped(&resp), Some(src));
    }

    #[test]
    fn binding_request_round_trips_mapped_address_v6() {
        let tid = [3u8; 12];
        let req = request(tid, &[]);
        let src = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4242);
        let origin = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3478);
        let (resp, _) = binding_response(&req, src, origin, None).expect("response");
        assert_eq!(decode_xor_mapped(&resp), Some(src));
    }

    #[test]
    fn change_port_asks_for_the_alternate_socket() {
        let tid = [1u8; 12];
        let mut attr = Vec::new();
        push_attr(&mut attr, ATTR_CHANGE_REQUEST, &CHANGE_PORT.to_be_bytes());
        let req = request(tid, &attr);
        let src = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 1234));
        let origin = SocketAddr::from((Ipv4Addr::LOCALHOST, 3478));
        let other = SocketAddr::from((Ipv4Addr::LOCALHOST, 3479));
        let (_resp, change_port) = binding_response(&req, src, origin, Some(other)).expect("response");
        assert!(change_port);
    }

    #[test]
    fn rejects_non_binding_and_bad_cookie() {
        let tid = [0u8; 12];
        let src = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let mut req = request(tid, &[]);
        req[1] = 0x02; // not a Binding request type
        assert!(binding_response(&req, src, src, None).is_none());
        let mut req = request(tid, &[]);
        req[4] ^= 0xff; // corrupt the magic cookie
        assert!(binding_response(&req, src, src, None).is_none());
    }

    #[test]
    fn a_source_gets_its_burst_then_is_throttled() {
        let limiter = RateLimiter::new(STUN_BURST, STUN_RATE, STUN_GLOBAL_RATE);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let mut allowed = 0;
        for _ in 0..200 {
            if limiter.allow(ip) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, STUN_BURST as usize);
    }

    #[test]
    fn separate_sources_have_separate_budgets() {
        let limiter = RateLimiter::new(STUN_BURST, STUN_RATE, STUN_GLOBAL_RATE);
        let a = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let b = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        for _ in 0..(STUN_BURST as usize) {
            assert!(limiter.allow(a));
        }
        assert!(!limiter.allow(a));
        assert!(limiter.allow(b));
    }
}
