//! What `collect` hands to `serve`: length-prefixed JSON frames, with every size capped.
use serde::{Deserialize, Serialize};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const MAX_PATH: usize = 8 * 1024;
pub const MAX_HEADERS: usize = 100;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_BODY: usize = 64 * 1024;
/// Generous for the caps above, including base64 and JSON escaping of hostile bytes.
pub const MAX_FRAME: usize = 512 * 1024;

pub const F_PATH_CUT: u8 = 1;
pub const F_HEADERS_CUT: u8 = 2;
pub const F_BODY_CUT: u8 = 4;
pub const F_MALFORMED: u8 = 8;
pub const F_BODY_SHORT: u8 = 16;
/// nginx turned the request down, so only its first line is certain.
pub const F_REFUSED: u8 = 32;
/// Copied from an older honeypot, which recorded less.
pub const F_IMPORTED: u8 = 64;
/// Imported from a time when visitors could choose the address that was recorded.
pub const F_DOUBTFUL: u8 = 128;

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
#[serde(default)]
pub struct Event {
    /// Milliseconds since 1970.
    pub ts: i64,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    /// Base64, so arbitrary bytes survive.
    pub body: String,
    pub body_len: u64,
    pub scheme: String,
    pub port: u16,
    pub proto: String,
    pub sni: String,
    pub tls: String,
    /// What the client claimed in X-Forwarded-For. Never used as the source.
    pub xff: String,
    /// The request was for one of your own LAN-only sites, so it may carry real secrets.
    pub private: bool,
    pub flags: u8,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "snake_case")]
pub enum Frame {
    Event(Box<Event>),
    /// Requests over the per-address limit: counted, not stored in full.
    Suppressed { ts: i64, ip: String, n: u64 },
    /// Counters since the last report.
    Stats { ts: i64, received: u64, dropped: u64, malformed: u64 },
}

pub fn encode(f: &Frame) -> Option<Vec<u8>> {
    let mut out = vec![0; 4];
    serde_json::to_writer(&mut out, f).ok()?;
    let n = out.len() - 4;
    if n > MAX_FRAME {
        return None;
    }
    out[..4].copy_from_slice(&(n as u32).to_be_bytes());
    Some(out)
}

/// Reads one frame. `Ok(None)` is a clean end of stream.
pub async fn read<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Frame>> {
    let mut len = [0; 4];
    if let Err(e) = r.read_exact(&mut len).await {
        return if e.kind() == io::ErrorKind::UnexpectedEof { Ok(None) } else { Err(e) };
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(io::Error::other("frame too large"));
    }
    let mut buf = vec![0; n];
    r.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map(Some).map_err(|_| io::Error::other("bad frame"))
}

/// Text from arbitrary bytes, without losing any: invalid UTF-8 becomes `\xNN`.
pub fn text(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    for c in b.utf8_chunks() {
        out.push_str(c.valid());
        for x in c.invalid() {
            out.push_str(&format!("\\x{x:02x}"));
        }
    }
    out
}

/// Shortens to at most `n` bytes on a character boundary. Returns whether anything was cut.
pub fn cut(s: &mut String, n: usize) -> bool {
    if s.len() <= n {
        return false;
    }
    let mut i = n;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    s.truncate(i);
    true
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}
