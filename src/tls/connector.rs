//! Extension point for TLS implementations that live outside this crate.

use std::{
    error::Error,
    fmt,
    future::Future,
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tower::BoxError;

use super::{AlpnProtocol, TlsInfo};
use crate::conn::{AsyncConnWithInfo, Connected, Connection, TlsInfoFactory};

/// Performs the TLS handshakes of a [`Client`](crate::Client) in place of the built-in BoringSSL
/// backend, once installed with
/// [`ClientBuilder::tls_connector`](crate::ClientBuilder::tls_connector) or
/// [`EmulationBuilder::tls_connector`](crate::EmulationBuilder::tls_connector).
///
/// The connector owns the whole TLS configuration: trust roots, verification, SNI, protocol
/// versions and the ALPN list it sends. `connect` runs once for every TLS handshake of the
/// client, including the one with an HTTPS proxy and the one with the target inside a proxy
/// tunnel.
///
/// Implement it for every `Io` the TLS library accepts, so that `Connection` can be the
/// library's own stream type.
pub trait TlsConnector<Io = TlsIo>: Send + Sync + 'static {
    /// The established TLS stream.
    type Connection: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static;

    /// The error of a failed handshake.
    type Error: Into<Box<dyn Error + Send + Sync>>;

    /// Runs a client handshake with `peer` over `io`.
    fn connect(
        &self,
        io: Io,
        peer: TlsPeer<'_>,
    ) -> impl Future<Output = Result<Self::Connection, Self::Error>> + Send;

    /// Returns the ALPN protocol the server selected, if any.
    ///
    /// The handshake fails if it is not one of [`TlsPeer::alpn_protocols`]. `h2` makes the
    /// client speak HTTP/2 on the connection.
    fn negotiated_alpn(connection: &Self::Connection) -> Option<&[u8]>;

    /// Returns the DER encoded certificate chain of the peer, leaf first.
    ///
    /// Only called when [`ClientBuilder::tls_info`](crate::ClientBuilder::tls_info) is enabled.
    fn peer_certificate_chain(_connection: &Self::Connection) -> Option<Vec<Vec<u8>>> {
        None
    }
}

/// The peer of one TLS handshake.
#[derive(Debug, Clone, Copy)]
pub struct TlsPeer<'a> {
    pub(super) host: &'a str,
    pub(super) alpn: &'a [AlpnProtocol],
    pub(super) is_proxy: bool,
}

/// The transport a TLS handshake runs over: a TCP stream, a Unix socket, a proxy tunnel or
/// another TLS stream.
///
/// It implements tokio's [`AsyncRead`] and [`AsyncWrite`] under every runtime feature. With
/// `compio-rt` it must stay on the thread that created it.
pub struct TlsIo(Box<dyn Io>);

trait Io: AsyncRead + AsyncWrite + Connection + Send + Sync + Unpin {}

impl<T: AsyncRead + AsyncWrite + Connection + Send + Sync + Unpin> Io for T {}

/// A [`TlsConnector`] with its types erased.
pub(crate) trait DynTlsConnector: Send + Sync {
    /// Runs the handshake and checks the negotiated protocol against `peer`.
    fn connect<'a>(
        &'a self,
        io: TlsIo,
        peer: TlsPeer<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn AsyncConnWithInfo>, BoxError>>;
}

impl fmt::Debug for dyn DynTlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad("TlsConnector")
    }
}

/// The stream of a [`TlsConnector`] with what the client keeps about its transport.
struct ExternalConn<C: TlsConnector> {
    stream: C::Connection,
    connected: Connected,
}

// ===== impl TlsPeer =====

impl<'a> TlsPeer<'a> {
    /// Returns the DNS name or IP address to verify the certificate against. It is never empty,
    /// and IPv6 addresses come without brackets.
    pub fn host(&self) -> &'a str {
        self.host
    }

    /// Returns the ALPN protocols the client can use on this connection, in the order the
    /// built-in backend offers them.
    ///
    /// The list is empty for an HTTPS proxy, holds one protocol when the client or the request
    /// is pinned to an HTTP version, and is `h2`, `http/1.1` otherwise. A connector may offer
    /// them in another order, offer fewer, or offer none.
    pub fn alpn_protocols(&self) -> &'a [AlpnProtocol] {
        self.alpn
    }

    /// Returns whether the peer is an HTTPS proxy rather than the target of a request.
    pub fn is_proxy(&self) -> bool {
        self.is_proxy
    }
}

// ===== impl TlsIo =====

impl TlsIo {
    pub(super) fn new<T>(io: T) -> TlsIo
    where
        T: AsyncRead + AsyncWrite + Connection + Send + Sync + Unpin + 'static,
    {
        TlsIo(Box::new(io))
    }
}

impl fmt::Debug for TlsIo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad("TlsIo")
    }
}

impl AsyncRead for TlsIo {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsIo {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

// ===== impl DynTlsConnector =====

impl<C: TlsConnector> DynTlsConnector for C {
    fn connect<'a>(
        &'a self,
        io: TlsIo,
        peer: TlsPeer<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn AsyncConnWithInfo>, BoxError>> {
        Box::pin(async move {
            let mut connected = io.0.connected();
            let stream = TlsConnector::connect(self, io, peer)
                .await
                .map_err(Into::into)?;

            if let Some(alpn) = C::negotiated_alpn(&stream) {
                if !peer.alpn.iter().any(|protocol| protocol == alpn) {
                    return Err(
                        "TLS connector negotiated an ALPN protocol the client cannot \
                                use on this connection"
                            .into(),
                    );
                }
                if AlpnProtocol::HTTP2 == *alpn {
                    connected = connected.negotiated_h2();
                }
            }

            Ok(Box::new(ExternalConn::<C> { stream, connected }) as Box<dyn AsyncConnWithInfo>)
        })
    }
}

// ===== impl ExternalConn =====

impl<C: TlsConnector> Connection for ExternalConn<C> {
    #[inline]
    fn connected(&self) -> Connected {
        self.connected.clone()
    }
}

impl<C: TlsConnector> TlsInfoFactory for ExternalConn<C> {
    fn tls_info(&self) -> Option<TlsInfo> {
        let chain: Vec<Bytes> = C::peer_certificate_chain(&self.stream)?
            .into_iter()
            .map(Bytes::from)
            .collect();
        Some(TlsInfo {
            peer_certificate: chain.first().cloned(),
            peer_certificate_chain: Some(chain),
        })
    }
}

impl<C: TlsConnector> AsyncRead for ExternalConn<C> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<C: TlsConnector> AsyncWrite for ExternalConn<C> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
