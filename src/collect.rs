//! Faces attackers. Reads one bounded request, sends one fixed reply, passes on one record.
//! It has no database, no configuration secrets, and in production no network.
use crate::net::{self, Addr, Listener, Stream};
use crate::record::*;
use base64::Engine;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};

pub const DEFAULT_LISTEN: &str = "unix:/run/hp-in/in.sock";
pub const DEFAULT_EVENTS: &str = "unix:/run/hp-events/events.sock";

/// nginx's own 404 page. The reply never contains anything from the request.
const REPLY_HEAD: &[u8] = b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: 146\r\nConnection: close\r\n\r\n";
const REPLY_BODY: &[u8] = b"<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";

const MAX_HEAD: usize = 64 * 1024;
const MAX_DRAIN: u64 = 2 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 512;
const QUEUE: usize = 10_000;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const PER_IP_PER_MINUTE: u64 = 300;
const MAX_TRACKED_IPS: usize = 50_000;
/// How long to spend passing on what is queued when stopping. Docker allows 10 seconds in all.
const DRAIN: Duration = Duration::from_secs(4);

#[derive(Default)]
struct Counters {
    received: AtomicU64,
    dropped: AtomicU64,
    malformed: AtomicU64,
    per_ip: Mutex<HashMap<String, u64>>,
    /// Over the limit, but not yet reported.
    held: Mutex<HashMap<String, u64>>,
}

struct Shared {
    tx: mpsc::Sender<Frame>,
    count: Counters,
    /// Whether X-HP-* headers come from our own nginx, rather than from the client.
    trust_proxy: bool,
    limit: u64,
}

pub fn run() -> io::Result<()> {
    let listen = Addr::from_env("COLLECT_LISTEN", DEFAULT_LISTEN)?;
    let events = Addr::from_env("EVENTS_SOCKET", DEFAULT_EVENTS)?;
    let trust_proxy = matches!(listen, Addr::Unix(_)) || net::env_or("TRUST_PROXY", "") == "1";
    let limit = net::env_or("MAX_PER_IP_PER_MINUTE", "").parse().unwrap_or(PER_IP_PER_MINUTE);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async move {
        // Only nginx shares this directory, and it runs as a different user, hence 0666.
        let listener = Listener::bind(&listen, 0o666).await?;
        let (tx, rx) = mpsc::channel(QUEUE);
        let shared = Arc::new(Shared { tx, count: Counters::default(), trust_proxy, limit });
        let forwarding = tokio::spawn(forward(rx, events));
        let reporting = tokio::spawn(report(shared.clone()));
        println!("collect: ready");
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        loop {
            let slot = slots.clone().acquire_owned().await.map_err(io::Error::other)?;
            let accepted = tokio::select! {
                a = listener.accept() => a,
                _ = term.recv() => break,
                _ = tokio::signal::ctrl_c() => break,
            };
            let Ok((stream, peer)) = accepted else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let shared = shared.clone();
            tokio::spawn(async move {
                let _slot = slot;
                handle(stream, peer, &shared).await;
            });
        }
        // Finish what has arrived, then let the queue empty.
        drop(listener);
        reporting.abort();
        let _ = tokio::time::timeout(DRAIN, slots.acquire_many(MAX_CONNECTIONS as u32)).await;
        send_report(&shared);
        drop(shared);
        let _ = tokio::time::timeout(DRAIN, forwarding).await;
        Ok(())
    })
}

/// Sends queued frames to `serve`, reconnecting for as long as it takes.
async fn forward(mut rx: mpsc::Receiver<Frame>, addr: Addr) {
    let mut pending: Option<Vec<u8>> = None;
    loop {
        let Ok(mut out) = net::connect(&addr).await else {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        loop {
            if pending.is_none() {
                let Some(f) = rx.recv().await else { return };
                pending = encode(&f);
            }
            if let Some(b) = &pending
                && out.write_all(b).await.is_err()
            {
                break; // Keep it, and retry on the next connection.
            }
            pending = None;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Once a minute: resets the per-address limit and reports what it held back.
async fn report(s: Arc<Shared>) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.tick().await;
    loop {
        tick.tick().await;
        send_report(&s);
    }
}

/// Whatever the queue has no room for stays counted, for the next report.
fn send_report(s: &Shared) {
    let mut held = s.count.held.lock().unwrap_or_else(|e| e.into_inner());
    let ts = now_ms();
    let seen = std::mem::take(&mut *s.count.per_ip.lock().unwrap_or_else(|e| e.into_inner()));
    for (ip, n) in seen {
        if n > s.limit && (held.len() < MAX_TRACKED_IPS || held.contains_key(&ip)) {
            *held.entry(ip).or_default() += n - s.limit;
        }
    }
    held.retain(|ip, n| s.tx.try_send(Frame::Suppressed { ts, ip: ip.clone(), n: *n }).is_err());
    let c = [&s.count.received, &s.count.dropped, &s.count.malformed];
    let [received, dropped, malformed] = c.map(|x| x.swap(0, Relaxed));
    if s.tx.try_send(Frame::Stats { ts, received, dropped, malformed }).is_err() {
        for (x, n) in c.iter().zip([received, dropped, malformed]) {
            x.fetch_add(n, Relaxed);
        }
    }
}

/// What the limit counts by. One IPv6 customer usually has a whole /64, so that counts as one.
fn limit_key(ip: &str) -> String {
    match ip.parse() {
        Ok(std::net::IpAddr::V6(a)) => std::net::Ipv6Addr::from_bits(a.to_bits() >> 64 << 64).to_string(),
        _ => ip.to_string(),
    }
}

async fn handle(mut stream: Stream, peer: Option<String>, s: &Shared) {
    let got = tokio::time::timeout(REQUEST_TIMEOUT, read_request(&mut stream)).await;
    let raw = match got {
        Ok(Some(r)) => r,
        Ok(None) => return, // Connected and said nothing, such as a health check.
        Err(_) => {
            // Too slow. nginx buffers whole requests, so this only happens without it.
            s.count.received.fetch_add(1, Relaxed);
            s.count.dropped.fetch_add(1, Relaxed);
            return;
        }
    };
    let head_only = raw.head.starts_with(b"HEAD ");
    let event = build(raw, peer, s.trust_proxy);
    s.count.received.fetch_add(1, Relaxed);
    if event.flags & F_MALFORMED != 0 {
        s.count.malformed.fetch_add(1, Relaxed);
    }
    if under_limit(s, &event.ip) && s.tx.try_send(Frame::Event(Box::new(event))).is_err() {
        s.count.dropped.fetch_add(1, Relaxed);
    }
    let reply = async {
        stream.write_all(REPLY_HEAD).await?;
        if !head_only {
            stream.write_all(REPLY_BODY).await?;
        }
        stream.shutdown().await
    };
    let _ = tokio::time::timeout(REQUEST_TIMEOUT, reply).await;
}

fn under_limit(s: &Shared, ip: &str) -> bool {
    let mut m = s.count.per_ip.lock().unwrap_or_else(|e| e.into_inner());
    let mut key = limit_key(ip);
    if m.len() >= MAX_TRACKED_IPS && !m.contains_key(&key) {
        key = "0.0.0.0".into(); // Too many to tell apart, so the rest share one allowance.
    }
    let n = m.entry(key).or_default();
    *n += 1;
    *n <= s.limit
}

#[derive(Default)]
struct Raw {
    head: Vec<u8>,
    body: Vec<u8>,
    body_len: u64,
    flags: u8,
}

/// Finds the end of the headers, returning (header length, body start).
fn head_end(b: &[u8], from: usize) -> Option<(usize, usize)> {
    let from = from.saturating_sub(3);
    (from..b.len()).find_map(|i| {
        if b[i..].starts_with(b"\r\n\r\n") {
            Some((i + 4, i + 4))
        } else if b[i..].starts_with(b"\n\n") {
            Some((i + 2, i + 2))
        } else {
            None
        }
    })
}

async fn read_request(stream: &mut Stream) -> Option<Raw> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let (head_len, body_at) = loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            if buf.is_empty() {
                return None;
            }
            return Some(Raw { head: buf, flags: F_MALFORMED, ..Raw::default() });
        }
        let from = buf.len();
        buf.extend_from_slice(&chunk[..n]);
        if let Some(x) = head_end(&buf, from) {
            break x;
        }
        if buf.len() > MAX_HEAD {
            return Some(Raw { head: buf, flags: F_MALFORMED, ..Raw::default() });
        }
    };
    let mut body = buf.split_off(body_at);
    buf.truncate(head_len);

    // nginx always sends Content-Length. Anything else is kept exactly as it arrived.
    let want = content_length(&buf);
    let mut seen = body.len() as u64;
    let target = want.unwrap_or(0).min(MAX_DRAIN);
    while seen < target {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        seen += n as u64;
        let room = MAX_BODY.saturating_sub(body.len());
        body.extend_from_slice(&chunk[..n.min(room)]);
    }
    let mut flags = 0;
    let body_len = want.unwrap_or(seen);
    if seen < body_len {
        flags |= F_BODY_SHORT;
    }
    body.truncate(MAX_BODY);
    if (body.len() as u64) < body_len {
        flags |= F_BODY_CUT;
    }
    Some(Raw { head: buf, body, body_len, flags })
}

fn content_length(head: &[u8]) -> Option<u64> {
    head.split(|b| *b == b'\n').skip(1).find_map(|l| {
        let i = l.iter().position(|b| *b == b':')?;
        if !l[..i].eq_ignore_ascii_case(b"content-length") {
            return None;
        }
        std::str::from_utf8(&l[i + 1..]).ok()?.trim().parse().ok()
    })
}

fn build(raw: Raw, peer: Option<String>, trust_proxy: bool) -> Event {
    let mut e = Event {
        ts: now_ms(),
        body: base64::engine::general_purpose::STANDARD.encode(&raw.body),
        body_len: raw.body_len,
        flags: raw.flags,
        ..Event::default()
    };
    let mut lines = raw.head.split(|b| *b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let first = lines.next().unwrap_or(&[]);
    // Our proxy's headers are read whatever state the rest is in, or an odd byte in the path
    // would be enough to hide who sent it.
    let mut proxy: HashMap<&str, String> = HashMap::new();
    let mut size = 0;
    for l in lines {
        let Some(i) = l.iter().position(|b| *b == b':') else { continue };
        let (name, value) = (text(&l[..i]), text(l[i + 1..].trim_ascii()));
        if trust_proxy {
            if let Some(k) = PROXY_HEADERS.iter().find(|k| name.eq_ignore_ascii_case(k)) {
                proxy.entry(k).or_insert(value); // nginx writes its own first.
                continue;
            }
            if name.eq_ignore_ascii_case("connection") {
                continue; // Set by nginx, not by the client.
            }
        }
        size += name.len() + value.len();
        if e.headers.len() >= MAX_HEADERS || size > MAX_HEADER_BYTES {
            e.flags |= F_HEADERS_CUT;
        } else {
            e.headers.push((name, value));
        }
    }
    if let Some((method, path, proto)) = request_line(first) {
        (e.method, e.path, e.proto) = (method, path, proto);
    } else {
        // Not HTTP. Keep the opening bytes, which usually identify the protocol.
        e.flags |= F_MALFORMED;
        e.method = "(raw)".into();
        let keep = &raw.head[..raw.head.len().min(MAX_BODY)];
        e.body = base64::engine::general_purpose::STANDARD.encode(keep);
        e.body_len = raw.head.len() as u64;
    }
    if let Some(line) = proxy.remove("x-hp-request") {
        e.flags |= F_REFUSED;
        match request_line(line.as_bytes()) {
            Some((method, path, _)) => (e.method, e.path) = (method, path),
            None => (e.method, e.path) = ("(raw)".into(), line),
        }
    }
    cut(&mut e.method, 64);
    if cut(&mut e.path, MAX_PATH) {
        e.flags |= F_PATH_CUT;
    }
    let mut take = |k: &str, n: usize| {
        let mut v = proxy.remove(k).unwrap_or_default();
        cut(&mut v, n);
        v
    };
    let ip = take("x-hp-client-ip", 64);
    // Only a real address is accepted, so nothing else can pose as one.
    e.ip = ip
        .parse::<std::net::IpAddr>()
        .map(|a| a.to_canonical().to_string())
        .ok()
        .or(peer)
        .unwrap_or_else(|| "0.0.0.0".into());
    e.xff = take("x-hp-orig-xff", 512);
    e.scheme = take("x-hp-scheme", 8);
    e.port = take("x-hp-port", 8).parse().unwrap_or(0);
    e.sni = take("x-hp-sni", 255);
    e.tls = take("x-hp-tls", 2048);
    e.private = take("x-hp-private", 4) == "1";
    let proto = take("x-hp-proto", 16);
    if !proto.is_empty() {
        e.proto = proto;
    }
    e
}

/// Splits "GET /path HTTP/1.1". Anything goes in the path, including spaces and raw bytes.
fn request_line(l: &[u8]) -> Option<(String, String, String)> {
    let sp = l.iter().position(|b| *b == b' ')?;
    let (method, rest) = (&l[..sp], &l[sp + 1..]);
    if method.is_empty() || method.len() > 32 || !method.iter().all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(b)) {
        return None;
    }
    let (path, proto) = match rest.iter().rposition(|b| *b == b' ') {
        Some(i) if rest[i + 1..].starts_with(b"HTTP/") => (&rest[..i], &rest[i + 1..]),
        _ => (rest, &b""[..]),
    };
    Some((text(method), text(path), text(proto)))
}

const PROXY_HEADERS: &[&str] = &[
    "x-hp-client-ip",
    "x-hp-orig-xff",
    "x-hp-scheme",
    "x-hp-port",
    "x-hp-proto",
    "x-hp-sni",
    "x-hp-tls",
    "x-hp-private",
    "x-hp-request",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(head: &[u8]) -> Raw {
        Raw { head: head.to_vec(), ..Raw::default() }
    }

    #[test]
    fn reply_length_is_right() {
        assert_eq!(REPLY_BODY.len(), 146);
    }

    #[test]
    fn proxy_headers_are_ignored_unless_trusted() {
        let r = b"GET / HTTP/1.1\r\nX-HP-Client-IP: 9.9.9.9\r\n\r\n";
        assert_eq!(build(raw(r), Some("1.2.3.4".into()), false).ip, "1.2.3.4");
        let e = build(raw(r), Some("1.2.3.4".into()), true);
        assert_eq!(e.ip, "9.9.9.9");
        assert!(e.headers.is_empty());
    }

    #[test]
    fn a_bogus_client_ip_is_rejected() {
        let e = build(raw(b"GET / HTTP/1.1\r\nX-HP-Client-IP: <script>\r\n\r\n"), None, true);
        assert_eq!(e.ip, "0.0.0.0");
    }

    #[test]
    fn nothing_in_a_request_hides_the_sender() {
        for bad in [&b"GET /\xff HTTP/1.1"[..], b"\x16\x03\x01", b"", b"GET", b"G\x00T / HTTP/9", b"GET / HTTP/1.1\r\nbad\xff header\x00: \x01"] {
            let mut r = bad.to_vec();
            r.extend(b"\r\nX-HP-Client-IP: 9.9.9.9\r\nX-HP-Client-IP: 6.6.6.6\r\n\r\n");
            assert_eq!(build(raw(&r), None, true).ip, "9.9.9.9", "{bad:?}");
        }
    }

    #[test]
    fn odd_paths_survive() {
        let e = build(raw(b"GET /a<b>|\\\"{}^`\xff?x=${jndi:ldap://x} HTTP/1.1\r\nX-HP-Client-IP: 9.9.9.9\r\n\r\n"), None, true);
        assert_eq!((e.ip.as_str(), e.flags), ("9.9.9.9", 0));
        assert!(e.path.starts_with("/a<b>|\\\"{}^`"), "{e:?}");
        assert!(e.path.ends_with("?x=${jndi:ldap://x}"));
    }

    #[test]
    fn refused_requests_keep_their_original_line() {
        let r = b"GET /hp-refused HTTP/1.1\r\nX-HP-Request: GET /../../etc/passwd HTTP/1.1\r\n\r\n";
        let e = build(raw(r), None, true);
        assert_eq!((e.method.as_str(), e.path.as_str(), e.flags), ("GET", "/../../etc/passwd", F_REFUSED));
        let e = build(raw(b"GET /hp-refused HTTP/1.1\r\nX-HP-Request: \x16\x03\x01\r\n\r\n"), None, true);
        assert_eq!(e.method, "(raw)");
        assert_eq!(build(raw(r), None, false).flags, 0);
    }

    #[test]
    fn limits_cannot_be_dodged_or_lose_counts() {
        let (tx, mut rx) = mpsc::channel(1);
        let s = Shared { tx, count: Counters::default(), trust_proxy: true, limit: 2 };
        let hits = |ips: &[&str]| ips.iter().filter(|ip| under_limit(&s, ip)).count();
        assert_eq!(hits(&["1.1.1.1"; 5]), 2);
        assert_eq!(hits(&["2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8:0:1::1"]), 3);
        s.count.received.store(9, Relaxed);
        s.tx.try_send(Frame::Suppressed { ts: 0, ip: String::new(), n: 0 }).unwrap();
        let held = || s.count.held.lock().unwrap().len();
        send_report(&s); // The queue is full.
        assert_eq!((held(), s.count.received.load(Relaxed)), (2, 9));
        assert!(rx.try_recv().is_ok());
        send_report(&s);
        assert_eq!(held(), 1, "one fitted");
        for i in 0..MAX_TRACKED_IPS {
            under_limit(&s, &format!("10.{}.{}.{}", i >> 16, i >> 8 & 255, i & 255));
        }
        assert_eq!(hits(&["3.3.3.1", "3.3.3.2", "3.3.3.3", "3.3.3.4"]), 2);
    }

    #[test]
    fn non_http_is_kept() {
        let e = build(raw(b"\x16\x03\x01\x02\x00\x01"), None, true);
        assert_eq!(e.method, "(raw)");
        assert_eq!(e.flags & F_MALFORMED, F_MALFORMED);
        assert_eq!(e.body_len, 6);
    }

    #[test]
    fn limits_hold() {
        let mut r = b"GET /".to_vec();
        r.extend(vec![b'a'; 20_000]);
        r.extend(b" HTTP/1.1\r\n");
        for i in 0..200 {
            r.extend(format!("h{i}: {}\r\n", "v".repeat(100)).bytes());
        }
        r.extend(b"\r\n");
        let e = build(raw(&r), None, true);
        assert_eq!(e.path.len(), MAX_PATH);
        assert!(e.headers.len() <= MAX_HEADERS);
        assert_eq!(e.flags, F_PATH_CUT | F_HEADERS_CUT);
    }

    /// Cheap deterministic fuzzing: mutated requests must never panic or exceed a limit.
    #[test]
    fn mutated_requests_never_panic() {
        let seed = b"POST /x?a=1 HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nX-HP-Client-IP: 1.1.1.1\r\n\r\nhello";
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        for _ in 0..50_000 {
            let mut b = seed.to_vec();
            for _ in 0..=rnd(6) {
                let i = rnd(b.len());
                match rnd(3) {
                    0 => b[i] = rnd(256) as u8,
                    1 => b.truncate(i.max(1)),
                    _ => b.insert(i, rnd(256) as u8),
                }
            }
            let _ = (head_end(&b, 0), content_length(&b));
            let e = build(raw(&b), None, true);
            assert!(e.path.len() <= MAX_PATH && e.ip.parse::<std::net::IpAddr>().is_ok());
            assert!(encode(&Frame::Event(Box::new(e))).is_some());
        }
    }
}
