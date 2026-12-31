//! Listening on, and connecting to, `unix:/path` or `tcp:host:port` addresses.
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

#[derive(Clone, Debug, PartialEq)]
pub enum Addr {
    Unix(PathBuf),
    Tcp(String),
}

impl Addr {
    pub fn parse(s: &str) -> io::Result<Addr> {
        match s.split_once(':') {
            Some(("unix", p)) if p.starts_with('/') => Ok(Addr::Unix(p.into())),
            Some(("tcp", a)) => Ok(Addr::Tcp(a.to_string())),
            _ => Err(io::Error::other(format!(
                "bad address {s:?}, expected unix:/path or tcp:host:port"
            ))),
        }
    }

    pub fn from_env(key: &str, default: &str) -> io::Result<Addr> {
        Addr::parse(&env_or(key, default))
    }
}

pub fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_string())
}

pub enum Listener {
    Unix(UnixListener),
    Tcp(TcpListener),
}

pub enum Stream {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Listener {
    /// Binds, replacing a stale socket file. Refuses to replace anything that isn't a socket.
    pub async fn bind(addr: &Addr, mode: u32) -> io::Result<Listener> {
        match addr {
            Addr::Tcp(a) => Ok(Listener::Tcp(TcpListener::bind(a).await?)),
            Addr::Unix(p) => {
                match std::fs::symlink_metadata(p) {
                    Ok(m) if m.file_type().is_socket() => std::fs::remove_file(p)?,
                    Ok(_) => {
                        return Err(io::Error::other(format!(
                            "{} exists and is not a socket",
                            p.display()
                        )));
                    }
                    Err(_) => {}
                }
                let l = UnixListener::bind(p)
                    .map_err(|e| io::Error::other(format!("cannot bind {}: {e}", p.display())))?;
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))?;
                Ok(Listener::Unix(l))
            }
        }
    }

    /// The second value is the peer IP, which only TCP connections have.
    pub async fn accept(&self) -> io::Result<(Stream, Option<String>)> {
        match self {
            Listener::Unix(l) => Ok((Stream::Unix(l.accept().await?.0), None)),
            Listener::Tcp(l) => {
                let (s, a) = l.accept().await?;
                Ok((Stream::Tcp(s), Some(a.ip().to_canonical().to_string())))
            }
        }
    }
}

impl axum::serve::Listener for Listener {
    type Io = Stream;
    type Addr = ();
    async fn accept(&mut self) -> (Stream, ()) {
        loop {
            match Listener::accept(self).await {
                Ok((s, _)) => return (s, ()),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }
    fn local_addr(&self) -> io::Result<()> {
        Ok(())
    }
}

pub async fn connect(addr: &Addr) -> io::Result<Stream> {
    match addr {
        Addr::Unix(p) => Ok(Stream::Unix(UnixStream::connect(p).await?)),
        Addr::Tcp(a) => Ok(Stream::Tcp(TcpStream::connect(a).await?)),
    }
}

macro_rules! delegate {
    ($self:ident, $s:ident => $e:expr) => {
        match $self.get_mut() {
            Stream::Unix($s) => $e,
            Stream::Tcp($s) => $e,
        }
    };
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        delegate!(self, s => Pin::new(s).poll_read(cx, b))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        delegate!(self, s => Pin::new(s).poll_write(cx, b))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        delegate!(self, s => Pin::new(s).poll_flush(cx))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        delegate!(self, s => Pin::new(s).poll_shutdown(cx))
    }
}

/// Checks that the role's socket accepts connections. It sends nothing, so nothing is recorded.
pub fn healthcheck() -> io::Result<()> {
    let role = std::env::args().nth(2).unwrap_or_default();
    let addr = match role.as_str() {
        "collect" => Addr::from_env("COLLECT_LISTEN", crate::collect::DEFAULT_LISTEN)?,
        "serve" => Addr::from_env("UI_LISTEN", crate::serve::DEFAULT_UI)?,
        _ => return Err(io::Error::other("usage: knock-knox healthcheck <collect|serve>")),
    };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(3), connect(&addr))
            .await
            .map_err(|_| io::Error::other("timed out"))?
            .map(|_| ())
    })
}
