//! HTTP upgrade and Extended CONNECT support ([RFC 9110 §7.8], [RFC 8441], [RFC 9220]).
//!
//! [RFC 9110 §7.8]: https://www.rfc-editor.org/rfc/rfc9110#section-7.8
//! [RFC 8441]: https://www.rfc-editor.org/rfc/rfc8441
//! [RFC 9220]: https://www.rfc-editor.org/rfc/rfc9220

use std::{
    borrow::Cow,
    fmt, io, mem,
    pin::Pin,
    task::{self, Poll},
};

use http::{
    HeaderMap, HeaderName, Method,
    header::{CONNECTION, SEC_WEBSOCKET_KEY, UPGRADE},
};
use http_body::Body as HttpBody;
use netty::upgrade;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::error::{self, ErrorKind};
use crate::{
    Error, Version,
    config::{RequestConfig, impl_request_config_value},
    reuse,
};

/// A bidirectional stream from an HTTP upgrade or CONNECT tunnel.
/// An HTTP/2 or HTTP/3 tunnel owns one stream on a shared connection and shares its flow
/// control; an HTTP/3 tunnel also holds one `Http3Options::max_concurrent_requests` slot
/// until it closes.
#[derive(Debug)]
pub struct Upgraded(upgrade::Upgraded);

/// Optional request-level HTTP upgrade and Extended CONNECT configuration.
///
/// Ordinary HTTP/1 `Upgrade` and plain `CONNECT` requests work without this setting. Use it
/// only when requiring a dedicated HTTP/1 connection, Extended CONNECT `:protocol`, or
/// adaptive reuse of an established HTTP/2 or HTTP/3 connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Upgrade(Kind);

/// Protocol token for HTTP Upgrade and Extended CONNECT (`:protocol`, [RFC 8441], [RFC 9220]).
///
/// [RFC 8441]: https://www.rfc-editor.org/rfc/rfc8441#section-4
/// [RFC 9220]: https://www.rfc-editor.org/rfc/rfc9220#section-3
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Protocol(Cow<'static, str>);

#[derive(Clone, Debug, Eq, PartialEq)]
enum Kind {
    Http1,
    ExtendedConnect(Protocol),
    Adaptive(Protocol),
}

/// Prepared upgrade plan consumed by `svc` across connection checkouts and retries.
pub(super) enum Plan {
    None,
    ExtendedConnect(Protocol),
    Adaptive { key: reuse::Key, protocol: Protocol },
}

/// Per-attempt upgrade state carried while a request is in flight.
pub(super) enum State {
    None,
    /// Caller supplied a raw H2/H3 `:protocol` extension directly on the request.
    External,
    /// `Plan` inserted the wire `:protocol` extension for this attempt.
    ExtendedConnect,
    /// `Plan` adapted an HTTP/1 upgrade into Extended CONNECT, saving the original HTTP/1
    /// request fields for rollback if unsent.
    Adaptive(Box<Http1Request>),
}

/// Marks a redirect response to an HTTP/1 upgrade sent as Extended CONNECT.
#[derive(Clone, Copy)]
pub(super) struct AdaptedConnect;

/// Original HTTP/1 upgrade fields saved for rollback if an adaptive Extended CONNECT is unsent.
pub(super) struct Http1Request {
    method: Method,
    version: http::Version,
    headers: HeaderMap,
}

// ===== impl Upgraded =====

impl AsyncRead for Upgraded {
    #[inline(always)]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Upgraded {
    #[inline(always)]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    #[inline(always)]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    #[inline(always)]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    #[inline(always)]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }

    #[inline(always)]
    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}

impl From<upgrade::Upgraded> for Upgraded {
    fn from(inner: upgrade::Upgraded) -> Self {
        Upgraded(inner)
    }
}

// ===== impl Response =====

impl super::response::Response {
    /// Consumes the response and returns a future for a possible HTTP upgrade.
    pub async fn upgrade(self) -> crate::Result<Upgraded> {
        upgrade::on(http::Response::from(self))
            .await
            .map(Upgraded::from)
            .map_err(Error::upgrade)
    }
}

// ===== impl Protocol =====

impl Protocol {
    /// WebSocket protocol ([RFC 8441], [RFC 9220]).
    ///
    /// [RFC 8441]: https://www.rfc-editor.org/rfc/rfc8441
    /// [RFC 9220]: https://www.rfc-editor.org/rfc/rfc9220
    pub const WEBSOCKET: Self = Self::from_static("websocket");

    /// WebTransport protocol.
    pub const WEB_TRANSPORT: Self = Self::from_static("webtransport");

    /// UDP proxying over HTTP ([RFC 9298](https://www.rfc-editor.org/rfc/rfc9298)).
    pub const CONNECT_UDP: Self = Self::from_static("connect-udp");

    /// IP proxying over HTTP ([RFC 9484](https://www.rfc-editor.org/rfc/rfc9484)).
    pub const CONNECT_IP: Self = Self::from_static("connect-ip");

    /// Creates a protocol token from a static string without allocating.
    #[inline]
    #[must_use]
    pub const fn from_static(value: &'static str) -> Self {
        Self(Cow::Borrowed(value))
    }

    /// Returns the wire `:protocol` token string.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }

    #[cfg(feature = "http3")]
    fn to_http3(&self) -> Result<netty::http3::Protocol, error::Error> {
        self.as_str().parse().map_err(|_| {
            unsupported_version("extended CONNECT protocol is not supported on HTTP/3")
        })
    }

    /// Inserts the wire `:protocol` extension for `version`, or returns a version error.
    fn insert_into<B>(
        &self,
        request: &mut http::Request<B>,
        version: http::Version,
    ) -> Result<(), error::Error> {
        let _extensions = request.extensions_mut();
        match version {
            #[cfg(feature = "http2")]
            http::Version::HTTP_2 => {
                let protocol = match &self.0 {
                    Cow::Borrowed(value) => http2::ext::Protocol::from_static(value),
                    Cow::Owned(value) => http2::ext::Protocol::from(value.as_str()),
                };
                _extensions.insert(protocol);
                Ok(())
            }
            #[cfg(feature = "http3")]
            http::Version::HTTP_3 => {
                _extensions.insert(self.to_http3()?);
                Ok(())
            }
            _ => Err(unsupported_version(
                "extended CONNECT requires HTTP/2 or HTTP/3",
            )),
        }
    }

    /// Removes any wire `:protocol` extensions inserted for HTTP/2 or HTTP/3.
    fn clear_from<B>(request: &mut http::Request<B>) {
        let _extensions = request.extensions_mut();
        #[cfg(feature = "http2")]
        _extensions.remove::<http2::ext::Protocol>();
        #[cfg(feature = "http3")]
        _extensions.remove::<netty::http3::Protocol>();
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for Protocol {
    #[inline]
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<&'static str> for Protocol {
    #[inline]
    fn from(value: &'static str) -> Self {
        Self::from_static(value)
    }
}

impl From<String> for Protocol {
    #[inline]
    fn from(value: String) -> Self {
        Self(Cow::Owned(value))
    }
}

impl From<Cow<'static, str>> for Protocol {
    #[inline]
    fn from(value: Cow<'static, str>) -> Self {
        Self(value)
    }
}

// ===== impl Upgrade =====

impl_request_config_value!(Upgrade);

impl Upgrade {
    /// Uses a dedicated HTTP/1 connection that bypasses the pool.
    #[inline]
    #[must_use]
    pub const fn http1() -> Self {
        Self(Kind::Http1)
    }

    /// Uses Extended CONNECT (`:protocol`) over HTTP/2 or HTTP/3.
    ///
    /// Requires `Method::CONNECT` with an empty body and fails before sending if the connection
    /// uses HTTP/1, cannot encode `protocol`, or the peer did not enable Extended CONNECT.
    /// Following a 303 redirect sends an ordinary GET to the new location.
    #[inline]
    #[must_use]
    pub fn extended_connect<P: Into<Protocol>>(protocol: P) -> Self {
        Self(Kind::ExtendedConnect(protocol.into()))
    }

    /// Reuses an established HTTP/2 or HTTP/3 connection for Extended CONNECT when possible.
    ///
    /// Prepare the HTTP/1.1 handshake with `Connection: upgrade`, an `Upgrade` header naming
    /// `protocol`, and any other headers the protocol requires. If no suitable connection is
    /// available or the body is not known to be empty, the client sends that request on a
    /// dedicated HTTP/1.1 connection. Requests that specify HTTP/1.0 fail before connecting.
    ///
    /// If the connection supports `protocol` and the peer enabled Extended CONNECT, the client
    /// rewrites the request to `CONNECT` with `:protocol`. It strips `Connection`, the headers
    /// named by `Connection`, and `Upgrade`. For [`Protocol::WEBSOCKET`], it also strips
    /// `Sec-WebSocket-Key`. It restores the original request before retrying an unsent attempt.
    ///
    /// A 301 or 302 changes POST to GET only if the client sent POST on that hop. An adapted
    /// CONNECT keeps the upgrade for the next hop, as it does on 307 and 308.
    /// Switching to GET or following a 303 cancels the upgrade and strips the same headers.
    /// For [`Protocol::WEBSOCKET`], a 303 preserves the handshake on GET and HEAD.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use wreq::{
    ///     Client, Upgraded,
    ///     header::{CONNECTION, UPGRADE},
    ///     upgrade::Upgrade,
    /// };
    ///
    /// async fn open_chat(client: &Client) -> wreq::Result<Upgraded> {
    ///     let protocol = "chat";
    ///     client
    ///         .get("https://example.com/chat")
    ///         .header(CONNECTION, "upgrade")
    ///         .header(UPGRADE, protocol)
    ///         .upgrade(Upgrade::adaptive(protocol))
    ///         .send()
    ///         .await?
    ///         .upgrade()
    ///         .await
    /// }
    /// ```
    #[inline]
    #[must_use]
    pub fn adaptive<P: Into<Protocol>>(protocol: P) -> Self {
        Self(Kind::Adaptive(protocol.into()))
    }

    /// Returns the Extended CONNECT protocol token, if configured.
    #[inline]
    #[must_use]
    pub fn protocol(&self) -> Option<&Protocol> {
        match &self.0 {
            Kind::Http1 => None,
            Kind::ExtendedConnect(protocol) | Kind::Adaptive(protocol) => Some(protocol),
        }
    }

    /// Cancels the handshake when a redirect discards the request body.
    pub(super) fn clear_for_redirect<B>(request: &mut http::Request<B>) {
        if request.method() == Method::CONNECT {
            Protocol::clear_from(request);
        }
        match RequestConfig::<Self>::get(request.extensions()) {
            Some(Self(Kind::Adaptive(protocol))) => {
                if *protocol == Protocol::WEBSOCKET
                    && matches!(*request.method(), Method::GET | Method::HEAD)
                {
                    return;
                }
                *request.headers_mut() = without_upgrade_headers(request.headers(), protocol);
            }
            Some(Self(Kind::ExtendedConnect(_))) => {}
            Some(Self(Kind::Http1)) | None => return,
        }
        request.extensions_mut().remove::<RequestConfig<Self>>();
    }

    /// Validates method and version, returning `true` for a dedicated HTTP/1 path.
    pub(super) fn validate_request(
        &self,
        method: &Method,
        wire_version: http::Version,
        request_version: Option<Version>,
    ) -> Result<bool, error::Error> {
        match &self.0 {
            Kind::Http1 => {
                let http1 = request_version.map_or(
                    matches!(
                        wire_version,
                        http::Version::HTTP_10 | http::Version::HTTP_11
                    ),
                    Version::is_http1,
                );
                if !http1 {
                    warn!("HTTP/1 upgrade cannot be combined with a non-HTTP/1 request version");
                    return Err(error::Error::from_kind(ErrorKind::UserUnsupportedVersion));
                }
                Ok(true)
            }
            Kind::Adaptive(_) => match request_version.unwrap_or(wire_version.into()) {
                Version::AUTO | Version::HTTP_11 => Ok(true),
                Version::HTTP_10 if *method == Method::CONNECT => Err(error::Error::from_kind(
                    ErrorKind::UserUnsupportedRequestMethod,
                )),
                _ => {
                    warn!("adaptive upgrade requires automatic version selection or HTTP/1.1");
                    Err(error::Error::from_kind(ErrorKind::UserUnsupportedVersion))
                }
            },
            Kind::ExtendedConnect(_) => {
                if *method != Method::CONNECT {
                    warn!("extended CONNECT requires the CONNECT method");
                    return Err(error::Error::from_kind(
                        ErrorKind::UserUnsupportedRequestMethod,
                    ));
                }
                Ok(false)
            }
        }
    }
}

// ===== impl Plan =====

impl Plan {
    /// Validates version compatibility and constructs the dispatch plan for `upgrade`.
    #[inline]
    pub(super) fn new(
        upgrade: Option<Upgrade>,
        version: Version,
        probe: Version,
        is_https: bool,
        empty_body: bool,
        reuse_key: impl FnOnce(Version) -> reuse::Key,
    ) -> Result<Self, error::Error> {
        let plan = match upgrade.map(|upgrade| upgrade.0) {
            None | Some(Kind::Http1) => Self::None,
            Some(Kind::ExtendedConnect(proto)) => {
                empty_body.ok_or_else(extended_connect_body_unsupported)?;
                let supported = match version {
                    #[cfg(feature = "http2")]
                    Version::AUTO | Version::HTTP_2 => true,
                    #[cfg(feature = "http3")]
                    Version::HTTP_3 => {
                        let _ = proto.to_http3()?;
                        true
                    }
                    _ => false,
                };
                if !supported {
                    return Err(unsupported_version(
                        "extended CONNECT requires HTTP/2 or HTTP/3",
                    ));
                }
                Self::ExtendedConnect(proto)
            }
            Some(Kind::Adaptive(proto)) => {
                let can_probe = empty_body
                    && match probe {
                        #[cfg(feature = "http2")]
                        Version::AUTO | Version::HTTP_2 => true,
                        #[cfg(feature = "http3")]
                        Version::HTTP_3 => is_https && proto.to_http3().is_ok(),
                        _ => false,
                    };
                #[cfg(not(feature = "http3"))]
                let _ = is_https;
                if can_probe {
                    Self::Adaptive {
                        key: reuse_key(probe),
                        protocol: proto,
                    }
                } else {
                    Self::None
                }
            }
        };
        Ok(plan)
    }

    /// Probes an established H2/H3 connection for an adaptive upgrade and rewrites `request`.
    ///
    /// Returns `None` untouched on a miss or if the checked-out version cannot encode `:protocol`.
    #[inline]
    pub(super) fn try_adaptive<B, C>(
        &self,
        request: &mut http::Request<B>,
        checkout: impl FnOnce(&reuse::Key) -> Option<C>,
        version: impl FnOnce(&C) -> http::Version,
    ) -> Option<(C, State)> {
        let Self::Adaptive { key, protocol } = self else {
            return None;
        };
        let conn = checkout(key)?;
        let state = State::adapt(request, version(&conn), protocol)?;
        Some((conn, state))
    }

    /// Attaches or validates Extended CONNECT `:protocol` extensions for `version` and records
    /// the attempt state, rejecting peers known to have disabled Extended CONNECT.
    #[inline]
    pub(super) fn reconcile<B: HttpBody>(
        &self,
        request: &mut http::Request<B>,
        state: &mut State,
        version: http::Version,
        extended_connect: Option<bool>,
    ) -> Result<(), error::Error> {
        if matches!(state, State::Adaptive(_)) {
            return Ok(());
        }
        let next = if let Self::ExtendedConnect(protocol) = self {
            protocol.insert_into(request, version)?;
            State::ExtendedConnect
        } else if matched_extended_connect(request, version)? {
            State::External
        } else {
            return Ok(());
        };
        if extended_connect == Some(false) {
            return Err(unsupported_version("peer did not enable extended CONNECT"));
        }
        *state = next;
        Ok(())
    }

    #[cfg(test)]
    #[must_use]
    pub(super) fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    #[must_use]
    #[cfg(all(test, feature = "http2"))]
    pub(super) fn adaptive_key(&self) -> Option<&reuse::Key> {
        match self {
            Self::Adaptive { key, .. } => Some(key),
            _ => None,
        }
    }
}

// ===== impl State =====

impl State {
    /// Creates an empty upgrade state for a normal connection checkout.
    #[inline]
    #[must_use]
    pub(super) const fn none() -> Self {
        Self::None
    }

    /// Adapts an HTTP/1 upgrade request into Extended CONNECT for `version` ([RFC 8441 §5],
    /// [RFC 9220 §3]), returning `None` untouched if `version` cannot encode `protocol`.
    ///
    /// [RFC 8441 §5]: https://www.rfc-editor.org/rfc/rfc8441#section-5
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220#section-3
    #[must_use]
    fn adapt<B>(
        request: &mut http::Request<B>,
        version: http::Version,
        protocol: &Protocol,
    ) -> Option<Self> {
        protocol.insert_into(request, version).ok()?;
        let method = mem::replace(request.method_mut(), Method::CONNECT);
        let orig_version = mem::replace(request.version_mut(), version);
        let extended = without_upgrade_headers(request.headers(), protocol);
        let headers = mem::replace(request.headers_mut(), extended);
        Some(Self::Adaptive(Box::new(Http1Request {
            method,
            version: orig_version,
            headers,
        })))
    }

    /// Returns whether this attempt uses HTTP/2 or HTTP/3 Extended CONNECT.
    #[inline]
    #[must_use]
    pub(super) const fn is_extended_connect(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Returns whether an adaptive rewrite stripped `Cookie` via a `Connection` option.
    #[cfg(feature = "cookies")]
    #[inline]
    #[must_use]
    pub(super) fn strips_cookie(&self) -> bool {
        matches!(self, Self::Adaptive(orig) if is_connection_option(&orig.headers, &http::header::COOKIE))
    }

    /// Restores or clears upgrade mutations before retrying an unsent request.
    #[inline]
    pub(super) fn restore_unsent<B>(self, request: &mut http::Request<B>) {
        match self {
            Self::None | Self::External => {}
            Self::ExtendedConnect => Protocol::clear_from(request),
            Self::Adaptive(orig) => {
                *request.method_mut() = orig.method;
                *request.version_mut() = orig.version;
                Protocol::clear_from(request);
                *request.headers_mut() = orig.headers;
            }
        }
    }

    /// Returns a clearer error if the peer disabled Extended CONNECT while sending.
    #[inline]
    #[must_use]
    pub(super) fn send_error(&self, extended_connect: Option<bool>) -> Option<error::Error> {
        (self.is_extended_connect() && extended_connect == Some(false))
            .then(|| unsupported_version("peer did not enable extended CONNECT"))
    }
}

/// Keeps header order while omitting HTTP/1 connection-specific fields and the
/// WebSocket handshake key ([RFC 9113 §8.2.2], [RFC 9114 §4.2], [RFC 8441 §5]).
///
/// [RFC 9113 §8.2.2]: https://www.rfc-editor.org/rfc/rfc9113#section-8.2.2
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114#section-4.2
/// [RFC 8441 §5]: https://www.rfc-editor.org/rfc/rfc8441#section-5
fn without_upgrade_headers(headers: &HeaderMap, protocol: &Protocol) -> HeaderMap {
    let strip_ws_key = *protocol == Protocol::WEBSOCKET;
    let mut filtered = HeaderMap::with_capacity(headers.keys_len());
    for (name, value) in headers {
        if name != UPGRADE
            && name != CONNECTION
            && !(strip_ws_key && name == SEC_WEBSOCKET_KEY)
            && !is_connection_option(headers, name)
        {
            filtered.append(name, value.clone());
        }
    }
    filtered
}

/// Returns whether `name` is nominated as a hop-by-hop field in any `Connection` header
/// ([RFC 9110 §7.6.1](https://www.rfc-editor.org/rfc/rfc9110#section-7.6.1)).
fn is_connection_option(headers: &HeaderMap, name: &HeaderName) -> bool {
    headers.get_all(CONNECTION).iter().any(|value| {
        value.to_str().is_ok_and(|tokens| {
            tokens
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case(name.as_str()))
        })
    })
}

/// Validates protocol markers provided directly through request extensions.
fn matched_extended_connect<B: HttpBody>(
    request: &http::Request<B>,
    version: http::Version,
) -> Result<bool, error::Error> {
    let _extensions = request.extensions();
    let http2 = cfg_select! {
        feature = "http2" => _extensions.get::<http2::ext::Protocol>().is_some(),
        _ => false,
    };
    let http3 = cfg_select! {
        feature = "http3" => _extensions.get::<netty::http3::Protocol>().is_some(),
        _ => false,
    };
    if !(http2 || http3) {
        return Ok(false);
    }
    let matched = match version {
        http::Version::HTTP_2 => http2,
        http::Version::HTTP_3 => http3,
        _ => false,
    };
    if !matched {
        return Err(unsupported_version(
            "extended CONNECT protocol does not match the connection's HTTP version",
        ));
    }
    if *request.method() != Method::CONNECT {
        warn!("extended CONNECT requires the CONNECT method");
        return Err(error::Error::from_kind(
            ErrorKind::UserUnsupportedRequestMethod,
        ));
    }
    request
        .body()
        .is_end_stream()
        .ok_or_else(extended_connect_body_unsupported)?;
    Ok(true)
}

#[must_use]
fn extended_connect_body_unsupported() -> error::Error {
    warn!("extended CONNECT does not support a request body");
    error::Error::from_kind(ErrorKind::SendRequest)
        .with_context("extended CONNECT does not support a request body")
}

#[must_use]
fn unsupported_version(context: &'static str) -> error::Error {
    warn!("{context}");
    error::Error::from_kind(ErrorKind::UserUnsupportedVersion).with_context(context)
}
