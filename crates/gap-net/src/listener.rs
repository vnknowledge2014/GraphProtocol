//! Encapsulated `socket2` TCP listener binding, `SO_REUSEPORT` sharding, and `TCP_NODELAY`
//! configuration (`OPS-060`, `ADR-033`, `SEC-075`).
//!
//! Higher-layer crates (`gap-transport`, `gap-server`) bind listeners strictly through this
//! allowlisted `gap-net` module so `tools/check_egress.py` keeps raw socket construction
//! confined to `L2`.

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};

/// Socket binding and accepted-stream tuning options for GAP listeners (`OPS-060`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpListenerOptions {
    /// Enable `SO_REUSEPORT` on Unix platforms so multiple shard listeners can share an address.
    pub reuse_port: bool,
    /// Enable `TCP_NODELAY` on accepted client sockets (`true` default).
    pub tcp_nodelay: bool,
    /// Kernel listen backlog passed to `listen(2)` (clamped to at least `1`, default `1024`).
    pub backlog: i32,
}

impl Default for TcpListenerOptions {
    fn default() -> Self {
        Self {
            reuse_port: false,
            tcp_nodelay: true,
            backlog: 1024,
        }
    }
}

/// Binds a non-blocking standard library [`std::net::TcpListener`] on `addr` using [`socket2`]
/// (`OPS-060`) without requiring an active Tokio reactor on the calling thread.
///
/// # Errors
///
/// Returns [`io::Error`] if socket creation, socket option configuration, binding, or listening fails.
pub fn bind_std_tcp_listener(
    addr: SocketAddr,
    opts: TcpListenerOptions,
) -> io::Result<std::net::TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;

    #[cfg(unix)]
    if opts.reuse_port {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = opts.reuse_port;

    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(opts.backlog.max(1))?;

    Ok(socket.into())
}

/// Binds a non-blocking [`tokio::net::TcpListener`] on `addr` using [`socket2`] (`OPS-060`).
///
/// Sets `SO_REUSEADDR`, enables `SO_REUSEPORT` on Unix when `opts.reuse_port` is `true`
/// (ignored on non-Unix platforms), marks the socket non-blocking, binds `addr`, and calls
/// `listen(opts.backlog.max(1))`.
///
/// # Errors
///
/// Returns [`io::Error`] if socket creation, socket option configuration, binding, listening, or
/// Tokio listener conversion fails.
pub fn bind_tcp_listener(addr: SocketAddr, opts: TcpListenerOptions) -> io::Result<TcpListener> {
    TcpListener::from_std(bind_std_tcp_listener(addr, opts)?)
}

/// Binds `shards` independent `SO_REUSEPORT` standard-library [`std::net::TcpListener`] instances
/// sharing the same resolved [`SocketAddr`] (`OPS-060`), safe to distribute across dedicated OS threads.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if `shards == 0`, or any underlying [`io::Error`] from
/// [`bind_std_tcp_listener`] or `local_addr`.
pub fn bind_reuseport_std_shards(
    addr: SocketAddr,
    shards: usize,
    opts: TcpListenerOptions,
) -> io::Result<(SocketAddr, Vec<std::net::TcpListener>)> {
    if shards == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SO_REUSEPORT shard count must be >= 1",
        ));
    }

    let mut shard_opts = opts;
    shard_opts.reuse_port = true;

    let shard0 = bind_std_tcp_listener(addr, shard_opts)?;
    let resolved = shard0.local_addr()?;

    let mut listeners = Vec::with_capacity(shards);
    listeners.push(shard0);
    for _ in 1..shards {
        listeners.push(bind_std_tcp_listener(resolved, shard_opts)?);
    }
    Ok((resolved, listeners))
}

/// Binds `shards` independent `SO_REUSEPORT` [`tokio::net::TcpListener`] instances sharing the
/// same resolved [`SocketAddr`] (`OPS-060`).
///
/// Validates `shards >= 1`, binds shard `0` with `reuse_port = true` (forcing `reuse_port = true`
/// across all shards so multi-shard ephemeral port `0` bindings resolve cleanly), reads
/// `resolved = shard0.local_addr()?`, and binds shards `1..shards` on `resolved`.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if `shards == 0`, or any underlying [`io::Error`] from
/// [`bind_tcp_listener`] or `local_addr`.
pub fn bind_reuseport_shards(
    addr: SocketAddr,
    shards: usize,
    opts: TcpListenerOptions,
) -> io::Result<(SocketAddr, Vec<TcpListener>)> {
    let (resolved, std_listeners) = bind_reuseport_std_shards(addr, shards, opts)?;
    let listeners = std_listeners
        .into_iter()
        .map(TcpListener::from_std)
        .collect::<io::Result<Vec<_>>>()?;
    Ok((resolved, listeners))
}

/// Applies `TCP_NODELAY` configuration onto an accepted [`tokio::net::TcpStream`] (`OPS-060`).
///
/// # Errors
///
/// Returns [`io::Error`] if `setsockopt(TCP_NODELAY)` fails on the stream.
pub fn configure_accepted_tcp_stream(stream: &TcpStream, tcp_nodelay: bool) -> io::Result<()> {
    stream.set_nodelay(tcp_nodelay)
}
