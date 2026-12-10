//! Minimal RFC 5389 STUN Binding responder for hbbs.
//!
//! It answers Binding requests so a client can learn the address its NAT assigns to a given UDP
//! socket (used by the multi-socket punch) and, with CHANGE-REQUEST, probe its filtering policy.
//! It is stateless: one request in, one response out, no session, and it is only started when
//! `STUN_PORT` is set on the command line environment.

use hbb_common::{log, tokio::net::UdpSocket, ResultType};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};


/// Binds `addr` as an IPv6-only socket when it is a v6 address.
///
/// Linux defaults `net.ipv6.bindv6only` to 0, so a wildcard `[::]` socket also claims the v4
/// port and the `0.0.0.0` bind that follows fails - yet inside a container that has no global
/// IPv6 the dual-stack socket never receives the IPv4 datagrams the port mapping delivers, so
/// the responder ends up serving neither family. Setting the option makes the two sockets
/// independent, which is what the caller binds them for.
fn bind_udp(addr: SocketAddr) -> ResultType<UdpSocket> {
    let std_socket = if addr.is_ipv4() {
        let socket = std::net::UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        socket
    } else {
        use socket2::{Domain, Protocol, Socket, Type};
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_only_v6(true)?;
        socket.set_nonblocking(true)?;
        socket.bind(&addr.into())?;
        std::net::UdpSocket::from(socket)
    };
    Ok(UdpSocket::from_std(std_socket)?)
}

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
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
/// MESSAGE-INTEGRITY is always 20 bytes: RFC 5389 section 15.4 pins it to HMAC-SHA1.
const INTEGRITY_LEN: usize = 20;
/// Domain separator for the credentials derived from the licence key. Must match
/// `hbb_common::webrtc::STUN_CREDENTIALS_DOMAIN`; the client derives both values with it.
const STUN_CREDENTIALS_DOMAIN: &[u8] = b"rdstun-v1";
/// What this responder requires of a request before it answers.
///
/// RFC 5389 section 10.1.2 short-term credentials: the request carries a USERNAME and a
/// MESSAGE-INTEGRITY computed with a key both sides hold. Checking them is what stops the
/// responder from being a free public mapping service.
pub(crate) struct Auth {
    /// The MESSAGE-INTEGRITY key, derived from the server's licence key.
    key: Vec<u8>,
}

impl Auth {
    /// Builds the authenticator from the licence key this process resolved at start-up, or `None`
    /// when the responder should keep answering unauthenticated requests.
    ///
    /// `key` must be the *resolved* key, not the raw `-k` argument: `-` and `_` name key files,
    /// and `RendezvousServer::get_server_sk` turns them into the real public key first. Passing
    /// the argument would leave every deployment that stores its key in a file - the s6 image
    /// does, through `ENCRYPTED_ONLY=1` - silently unauthenticated.
    ///
    /// `STUN_AUTH=N` turns it off, which is the escape hatch for a deployment whose clients
    /// predate the signed request.
    pub(crate) fn from_licence_with_env(licence: &str) -> Option<Self> {
        if matches!(
            crate::common::get_arg("STUN_AUTH")
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "n" | "no" | "0" | "false" | "off"
        ) {
            return None;
        }
        Self::from_licence(licence)
    }

    /// Derives the key from `licence`, matching `WebRTCStream::stun_credentials` in `hbb_common`.
    ///
    /// Both sides hash with BLAKE2b through `sodiumoxide`, the same domain separator and the same
    /// label, so the two derivations cannot drift apart without both changing. An empty key
    /// disables validation, so it yields no credentials and the responder stays unauthenticated.
    pub(crate) fn from_licence(licence: &str) -> Option<Self> {
        let licence = licence.trim();
        if licence.is_empty() {
            return None;
        }
        let mut state =
            hbb_common::sodiumoxide::crypto::generichash::State::new(Some(32), None).ok()?;
        state.update(STUN_CREDENTIALS_DOMAIN).ok()?;
        state.update(b"integrity-key").ok()?;
        state.update(licence.as_bytes()).ok()?;
        Some(Self {
            key: state.finalize().ok()?.as_ref().to_vec(),
        })
    }

    /// True when the request carries a USERNAME and a MESSAGE-INTEGRITY that verifies.
    ///
    /// The HMAC input is the message with its header length already extended over the
    /// MESSAGE-INTEGRITY attribute, up to but excluding that attribute (RFC 5389 section 15.4).
    /// Getting that length field wrong is the usual reason a genuine request fails here.
    fn verify(&self, req: &[u8], body_len: usize) -> bool {
        let body_end = HEADER_LEN + body_len;
        let mut i = HEADER_LEN;
        let mut has_username = false;
        while i + 4 <= body_end {
            let typ = be16(req, i);
            let len = be16(req, i + 2) as usize;
            let val = i + 4;
            if val + len > body_end {
                return false;
            }
            match typ {
                ATTR_USERNAME => has_username = true,
                ATTR_MESSAGE_INTEGRITY => {
                    // Only a request that named itself can be authenticated, and anything after
                    // this attribute would be unverified, so it has to end the covered span.
                    if !has_username || len != INTEGRITY_LEN {
                        return false;
                    }
                    let mut signed = req[..i].to_vec();
                    let total = (i - HEADER_LEN) as u16 + (len + 4) as u16;
                    signed[2..4].copy_from_slice(&total.to_be_bytes());
                    let expected = hmac_sha1(&self.key, &signed);
                    return constant_time_eq(&expected, &req[val..val + len]);
                }
                _ => {}
            }
            i = val + ((len + 3) & !3);
        }
        false
    }
}

/// HMAC-SHA1, as RFC 5389 section 15.4 specifies for MESSAGE-INTEGRITY.
///
/// Written out rather than pulled in: `sha1` is only a transitive dependency here (through the
/// WebRTC crates the server does not otherwise use), and one attribute does not justify making it
/// direct. The construction is the textbook one from RFC 2104.
fn hmac_sha1(key: &[u8], message: &[u8]) -> Vec<u8> {
    const BLOCK: usize = 64;
    let mut k = if key.len() > BLOCK {
        sha1(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(BLOCK, 0);
    let mut inner = Vec::with_capacity(BLOCK + message.len());
    inner.extend(k.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(message);
    let inner = sha1(&inner);
    let mut outer = Vec::with_capacity(BLOCK + inner.len());
    outer.extend(k.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner);
    sha1(&outer).to_vec()
}

/// SHA-1 of `data`, per FIPS 180-4.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compares two tags without leaking where they first differ.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// port-restricted-cone test sends a handful of requests in a row.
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
    auth: Option<&Auth>,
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
    // An authenticated responder answers nothing it cannot verify, so an unauthenticated probe
    // learns nothing at all - not even that a STUN server is here.
    if let Some(auth) = auth {
        if !auth.verify(req, len) {
            return None;
        }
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
pub async fn run(
    bind: SocketAddr,
    alt: Option<SocketAddr>,
    licence: String,
) -> ResultType<()> {
    let socket = Arc::new(bind_udp(bind)?);
    let alt_socket = match alt {
        Some(a) => match bind_udp(a) {
            Ok(s) => Some(Arc::new(s)),
            Err(err) => {
                log::warn!("STUN alternate socket bind {a} failed: {err}");
                None
            }
        },
        None => None,
    };
    let auth = Auth::from_licence_with_env(&licence);
    if auth.is_some() {
        log::info!("STUN requests must carry a valid MESSAGE-INTEGRITY");
    } else {
        log::warn!("STUN requests are answered without authentication");
    }
    let limiter = RateLimiter::new(STUN_BURST, STUN_RATE, STUN_GLOBAL_RATE);
    log::info!("STUN responder listening on {bind}");
    let mut buf = [0u8; 1500];
    // A request the responder refuses leaves no other trace, so an operator cannot tell "nobody
    // asked" from "callers are being turned away" - and a deployment that upgrades the server
    // before its clients would look completely idle. Count the refusals instead, reported at most
    // once a minute: the rate is what matters, and an unauthenticated prober can drive it high.
    let mut refused: u64 = 0;
    let mut last_report = Instant::now();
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
        match binding_response(&buf[..n], src, origin, other, auth.as_ref()) {
            Some((resp, use_alt)) => {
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
            None => refused += 1,
        }
        if refused > 0 && last_report.elapsed() >= Duration::from_secs(60) {
            log::warn!("STUN refused {refused} request(s) in the last minute, last from {src}");
            refused = 0;
            last_report = Instant::now();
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
        let (resp, change_port) = binding_response(&req, src, origin, None, None).expect("response");
        assert!(!change_port);
        assert_eq!(decode_xor_mapped(&resp), Some(src));
    }

    #[test]
    fn binding_request_round_trips_mapped_address_v6() {
        let tid = [3u8; 12];
        let req = request(tid, &[]);
        let src = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4242);
        let origin = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3478);
        let (resp, _) = binding_response(&req, src, origin, None, None).expect("response");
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
        let (_resp, change_port) = binding_response(&req, src, origin, Some(other), None).expect("response");
        assert!(change_port);
    }

    #[test]
    fn rejects_non_binding_and_bad_cookie() {
        let tid = [0u8; 12];
        let src = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let mut req = request(tid, &[]);
        req[1] = 0x02; // not a Binding request type
        assert!(binding_response(&req, src, src, None, None).is_none());
        let mut req = request(tid, &[]);
        req[4] ^= 0xff; // corrupt the magic cookie
        assert!(binding_response(&req, src, src, None, None).is_none());
    }

    #[test]
    fn hmac_sha1_matches_the_rfc_2202_vectors() {
        // RFC 2202 test case 1 and 2, which pin the construction independently of our own code.
        assert_eq!(
            hmac_sha1(&[0x0b; 20], b"Hi There").to_vec(),
            vec![
                0xb6, 0x17, 0x31, 0x86, 0x55, 0x05, 0x72, 0x64, 0xe2, 0x8b, 0xc0, 0xb6, 0xfb,
                0x37, 0x8c, 0x8e, 0xf1, 0x46, 0xbe, 0x00
            ]
        );
        assert_eq!(
            hmac_sha1(b"Jefe", b"what do ya want for nothing?").to_vec(),
            vec![
                0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74, 0x16, 0xd5, 0xf1,
                0x84, 0xdf, 0x9c, 0x25, 0x9a, 0x7c, 0x79
            ]
        );
    }

    /// Builds the signed request the client sends, the way `stun_request_with` does.
    fn signed_request(tid: [u8; 12], username: &str, key: &[u8]) -> Vec<u8> {
        let mut attrs = Vec::new();
        push_attr(&mut attrs, ATTR_USERNAME, username.as_bytes());
        // The HMAC covers the header with the length extended over the integrity TLV.
        let mut header = Vec::new();
        header.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        header.extend_from_slice(&((attrs.len() + INTEGRITY_LEN + 4) as u16).to_be_bytes());
        header.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        header.extend_from_slice(&tid);
        header.extend_from_slice(&attrs);
        let mac = hmac_sha1(key, &header);

        let mut out = Vec::new();
        out.extend_from_slice(&BINDING_REQUEST.to_be_bytes());
        out.extend_from_slice(&((attrs.len() + INTEGRITY_LEN + 4) as u16).to_be_bytes());
        out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        out.extend_from_slice(&tid);
        out.extend_from_slice(&attrs);
        push_attr(&mut out, ATTR_MESSAGE_INTEGRITY, &mac);
        out
    }

    #[test]
    fn an_authenticated_responder_answers_only_a_signed_request() {
        let auth = Auth::from_licence("kzB2nZZh0wiHZ1bLIIu6E6ieACdynYO58+JQiCkzlOQ=")
            .expect("credentials from a real licence key");
        let src = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 54321));
        let origin = SocketAddr::from((Ipv4Addr::LOCALHOST, 3478));

        let signed = signed_request([7u8; 12], "abc", &auth.key);
        assert!(binding_response(&signed, src, origin, None, Some(&auth)).is_some());

        // The plain request a public client sends carries no integrity at all.
        let plain = request([7u8; 12], &[]);
        assert!(binding_response(&plain, src, origin, None, Some(&auth)).is_none());

        // A request signed with a different key must not pass.
        let wrong = signed_request([7u8; 12], "abc", b"another-key");
        assert!(binding_response(&wrong, src, origin, None, Some(&auth)).is_none());
    }

    #[test]
    fn a_tampered_request_fails_verification() {
        let auth = Auth::from_licence("some-licence-key").expect("credentials");
        let src = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 54321));
        let mut signed = signed_request([9u8; 12], "abc", &auth.key);
        // Flip a byte inside the covered span: the tag no longer matches.
        signed[22] ^= 0x01;
        assert!(binding_response(&signed, src, src, None, Some(&auth)).is_none());
    }

    #[test]
    fn a_responder_without_credentials_still_answers_plain_requests() {
        let src = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 9), 54321));
        let plain = request([1u8; 12], &[]);
        assert!(binding_response(&plain, src, src, None, None).is_some());
    }

    #[test]
    fn only_an_empty_key_yields_no_credentials() {
        // `from_licence` is handed the *resolved* key: `get_server_sk` already turned a `-` or
        // `_` argument into the real public key, so those markers cannot reach here and are not
        // what disables authentication. An empty key - validation switched off - is.
        assert!(Auth::from_licence("").is_none());
        assert!(Auth::from_licence("   ").is_none());
        assert!(Auth::from_licence("a-real-key").is_some());
        // The resolved key is a base64 public key; its shape is irrelevant, only its presence is.
        assert!(Auth::from_licence("kzB2nZZh0wiHZ1bLIIu6E6ieACdynYO58+JQiCkzlOQ=").is_some());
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
