//! SSL support via BoringSSL.

#[macro_use]
mod macros;
mod ext;
mod service;

use std::{
    borrow::Cow,
    fmt::{self, Debug},
    io,
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
};

use btls::{
    error::ErrorStack,
    ex_data::Index,
    ssl::{
        EchGreaseParameters, EchGreaseRounding, EchGreaseSizeInfo, Ssl, SslConnector, SslMethod,
        SslOptions, SslRef, SslSessionCacheMode,
    },
};
use ext::SslConnectorBuilderExt;
use http::{Uri, Version};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_btls::SslStream;
use tower::{BoxError, Service};

use crate::{
    Error,
    conn::{AsyncConnWithInfo, Connected, Connection, descriptor::ConnectionDescriptor},
    tls::{
        AlpnProtocol, AlpsProtocol, DynTlsConnector, EchGrease, KeyShare, TlsIo, TlsOptions,
        TlsPeer, TlsVersion,
        keylog::KeyLog,
        session::{Key, LruTlsSessionCache, TlsSession, TlsSessionCache},
        trust::{CertStore, Identity},
    },
};

fn key_index() -> Result<Index<Ssl, Key>, ErrorStack> {
    static IDX: LazyLock<Result<Index<Ssl, Key>, ErrorStack>> = LazyLock::new(Ssl::new_ex_index);
    IDX.clone()
}

fn host_length_index() -> Result<Index<Ssl, usize>, ErrorStack> {
    static IDX: LazyLock<Result<Index<Ssl, usize>, ErrorStack>> = LazyLock::new(Ssl::new_ex_index);
    IDX.clone()
}

/// Context-level ECH GREASE policy; NSS sizing reads the URL host length that
/// `setup_ssl2` stores on every connection with GREASE enabled.
fn ech_grease_parameters(
    policy: EchGrease,
    ssl: &SslRef,
    info: EchGreaseSizeInfo<'_>,
) -> Result<EchGreaseParameters, ErrorStack> {
    let nss = |rounding| -> Result<EchGreaseParameters, ErrorStack> {
        let host_length = ssl.ex_data(host_length_index()?).copied().unwrap_or(0);
        info.nss_parameters(100, host_length, rounding)
    };
    match policy {
        EchGrease::Default => info.boringssl_parameters(info.default_aead()),
        EchGrease::Aead(aead) => info.boringssl_parameters(aead),
        EchGrease::NssPre3127 => nss(EchGreaseRounding::NssPre3127),
        EchGrease::Nss3127 => nss(EchGreaseRounding::Nss3127),
    }
}

/// Settings for [`BoringConnector`]
#[derive(Clone)]
pub struct HandshakeSettings {
    no_ticket: bool,
    ech_grease: Option<EchGrease>,
    verify: bool,
    verify_hostname: bool,
    tls_sni: bool,
    alpn_protocols: Option<Cow<'static, [AlpnProtocol]>>,
    alps_protocols: Option<Cow<'static, [AlpsProtocol]>>,
    alps_use_new_codepoint: bool,
    key_shares: Option<Cow<'static, [KeyShare]>>,
    server_padding: Option<u16>,
}

/// A Connector using BoringSSL to support `http` and `https` schemes.
#[derive(Clone)]
pub struct HttpsConnector<T> {
    http: T,
    tls: TlsBackend,
}

/// A builder for creating a [`TlsBackend`].
pub struct TlsConnectorBuilder {
    alpn_protocol: Option<AlpnProtocol>,
    max_version: Option<TlsVersion>,
    min_version: Option<TlsVersion>,
    tls_sni: bool,
    verify: bool,
    verify_hostname: bool,
    identity: Option<Identity>,
    cert_store: Option<CertStore>,
    keylog: Option<KeyLog>,
    session_cache: Arc<dyn TlsSessionCache>,
}

/// The implementation that performs the TLS handshakes of a client.
#[derive(Clone)]
pub enum TlsBackend {
    /// The built-in BoringSSL backend.
    Boring(BoringConnector),
    /// A connector set with `ClientBuilder::tls_connector`.
    External {
        connector: Arc<dyn DynTlsConnector>,
        /// The protocol the client is pinned to, if any.
        alpn_protocol: Option<AlpnProtocol>,
        /// Set once every handshake is one with an HTTPS proxy.
        proxy: bool,
    },
}

/// A layer which wraps services in an `SslConnector`.
#[derive(Clone)]
pub struct BoringConnector {
    ssl: SslConnector,
    cache: Option<Arc<dyn TlsSessionCache>>,
    settings: HandshakeSettings,
}

// ===== impl HttpsConnector =====

impl<S, T> HttpsConnector<S>
where
    S: Service<Uri, Response = T> + Send,
    S::Error: Into<BoxError>,
    S::Future: Unpin + Send + 'static,
    T: AsyncRead + AsyncWrite + Connection + Unpin + Debug + Sync + Send + 'static,
{
    /// Creates a new [`HttpsConnector`] with a given [`TlsBackend`].
    #[inline]
    pub fn new(http: S, tls: TlsBackend) -> HttpsConnector<S> {
        HttpsConnector { http, tls }
    }

    /// Disables ALPN negotiation, for connections to an HTTPS proxy.
    #[inline]
    pub fn no_alpn(&mut self) -> &mut Self {
        match &mut self.tls {
            TlsBackend::Boring(tls) => tls.settings.alpn_protocols = None,
            TlsBackend::External { proxy, .. } => *proxy = true,
        }
        self
    }
}

// ===== impl TlsBackend =====

impl TlsBackend {
    /// Creates a new [`TlsConnectorBuilder`] with the given configuration.
    pub fn builder() -> TlsConnectorBuilder {
        TlsConnectorBuilder {
            alpn_protocol: None,
            min_version: None,
            max_version: None,
            identity: None,
            tls_sni: true,
            verify: true,
            verify_hostname: true,
            cert_store: None,
            keylog: None,
            session_cache: Arc::new(LruTlsSessionCache::new(8)),
        }
    }

    /// Performs the handshake with the HTTPS proxy at `uri`, which offers no ALPN.
    pub(super) async fn connect_proxy<T>(
        &self,
        io: T,
        uri: Uri,
    ) -> Result<MaybeHttpsStream<T>, BoxError>
    where
        T: AsyncRead + AsyncWrite + Connection + Send + Sync + Unpin + 'static,
    {
        match self {
            TlsBackend::Boring(tls) => perform_handshake(tls.setup_ssl(uri)?, io).await,
            TlsBackend::External { connector, .. } => {
                external_handshake(&**connector, io, &uri, &[], true).await
            }
        }
    }

    /// Performs the handshake with the host of `descriptor`.
    pub(super) async fn connect<T>(
        &self,
        io: T,
        descriptor: ConnectionDescriptor,
    ) -> Result<MaybeHttpsStream<T>, BoxError>
    where
        T: AsyncRead + AsyncWrite + Connection + Send + Sync + Unpin + 'static,
    {
        match self {
            TlsBackend::Boring(tls) => perform_handshake(tls.setup_ssl2(descriptor)?, io).await,
            TlsBackend::External {
                connector,
                alpn_protocol,
                proxy,
            } => {
                let configured = match alpn_protocol.as_slice() {
                    [] => &[AlpnProtocol::HTTP2, AlpnProtocol::HTTP1],
                    pinned => pinned,
                };
                let alpn = alpn_protocols_for(descriptor.version(), Some(configured))
                    .filter(|_| !proxy)
                    .unwrap_or_default();
                external_handshake(&**connector, io, descriptor.uri(), alpn, *proxy).await
            }
        }
    }
}

async fn perform_handshake<T>(ssl: Ssl, conn: T) -> Result<MaybeHttpsStream<T>, BoxError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = SslStream::new(ssl, conn)?;
    Pin::new(&mut stream).connect().await?;
    Ok(MaybeHttpsStream::Https(stream))
}

/// Returns the ALPN protocols to offer: the one of a pinned HTTP version, otherwise `configured`.
fn alpn_protocols_for(
    version: Option<Version>,
    configured: Option<&[AlpnProtocol]>,
) -> Option<&[AlpnProtocol]> {
    match version {
        Some(Version::HTTP_11 | Version::HTTP_10 | Version::HTTP_09) => {
            Some(&[AlpnProtocol::HTTP1])
        }
        Some(Version::HTTP_2) => Some(&[AlpnProtocol::HTTP2]),
        Some(Version::HTTP_3) => Some(&[AlpnProtocol::HTTP3]),
        // For unknown versions, we don't set any ALPN protocols.
        Some(_) => None,
        // Default use the connector configuration.
        None => configured,
    }
}

async fn external_handshake<T>(
    connector: &dyn DynTlsConnector,
    io: T,
    uri: &Uri,
    alpn: &[AlpnProtocol],
    is_proxy: bool,
) -> Result<MaybeHttpsStream<T>, BoxError>
where
    T: AsyncRead + AsyncWrite + Connection + Send + Sync + Unpin + 'static,
{
    let host = uri.host().filter(|host| !host.is_empty());
    let peer = TlsPeer {
        host: BoringConnector::normalize_host(host.ok_or("URI missing host")?),
        alpn,
        is_proxy,
    };
    let stream = connector.connect(TlsIo::new(io), peer).await?;
    Ok(MaybeHttpsStream::External(stream))
}

// ===== impl BoringConnector =====

impl BoringConnector {
    fn setup_ssl(&self, uri: Uri) -> Result<Ssl, BoxError> {
        let mut cfg = self.ssl.configure()?;
        // Proxy hops keep hostname verification whenever peer verification is enabled.
        cfg.set_verify_hostname(self.settings.verify);
        let host = uri.host().ok_or("URI missing host")?;
        let host = Self::normalize_host(host);
        let ssl = cfg.into_ssl(host)?;
        Ok(ssl)
    }

    fn setup_ssl2(&self, descriptor: ConnectionDescriptor) -> Result<Ssl, BoxError> {
        let mut cfg = self.ssl.configure()?;

        // Use server name indication
        cfg.set_use_server_name_indication(self.settings.tls_sni);

        // Verify hostname
        cfg.set_verify_hostname(self.settings.verify_hostname);

        // Set ALPN protocols
        let configured = self.settings.alpn_protocols.as_deref();
        if let Some(alpn_values) = alpn_protocols_for(descriptor.version(), configured) {
            let encoded = AlpnProtocol::encode_sequence(alpn_values);
            cfg.set_alpn_protos(&encoded)?;
        }

        // Set ALPS protos
        if let Some(ref alps_values) = self.settings.alps_protocols {
            for alps in alps_values.iter() {
                cfg.add_application_settings(alps.0, None)?;
            }

            // By default, the new endpoint is used.
            if !alps_values.is_empty() {
                cfg.set_alps_use_new_codepoint(self.settings.alps_use_new_codepoint);
            }
        }

        // Set TLS key shares
        if let Some(ref key_shares) = self.settings.key_shares {
            cfg.set_client_key_shares(key_shares.as_ref())?;
        }

        let uri = descriptor.uri().clone();
        let host = uri.host().ok_or("URI missing host")?;
        let host = Self::normalize_host(host);

        if self.settings.ech_grease.is_some() {
            cfg.set_enable_ech_grease(true);
            // NSS sizes name padding from the URL host, even for IPs or when SNI is disabled.
            cfg.set_ex_data(host_length_index()?, host.len());
        }

        if let Some(ref cache) = self.cache {
            let key = Key(descriptor.id());

            // If the session cache is enabled, we try to retrieve the session
            // associated with the key. If it exists, we set it in the SSL configuration.
            if let Some(session) = cache.pop(&key) {
                #[allow(unsafe_code)]
                unsafe { cfg.set_session(&session.0) }?;

                if self.settings.no_ticket {
                    cfg.set_options(SslOptions::NO_TICKET);
                }
            }

            let idx = key_index()?;
            cfg.set_ex_data(idx, key);
        }

        let mut ssl = cfg.into_ssl(host)?;
        if let Some(num_bytes) = self.settings.server_padding {
            ssl.set_server_padding_request(num_bytes);
        }
        Ok(ssl)
    }

    /// If `host` is an IPv6 address, we must strip away the square brackets that surround
    /// it (otherwise, boring will fail to parse the host as an IP address, eventually
    /// causing the handshake to fail due a hostname verification error).
    fn normalize_host(host: &str) -> &str {
        let normalized = crate::util::strip_ipv6_brackets(host);
        if normalized.len() != host.len() && normalized.parse::<std::net::Ipv6Addr>().is_ok() {
            return normalized;
        }

        host
    }
}

// ====== impl TlsConnectorBuilder =====

impl TlsConnectorBuilder {
    /// Sets the alpn protocol to be used.
    #[inline]
    pub fn alpn_protocol(mut self, protocol: Option<AlpnProtocol>) -> Self {
        self.alpn_protocol = protocol;
        self
    }

    /// Sets the TLS keylog policy.
    #[inline]
    pub fn keylog(mut self, keylog: Option<KeyLog>) -> Self {
        self.keylog = keylog;
        self
    }

    /// Sets the identity to be used for client certificate authentication.
    #[inline]
    pub fn identity(mut self, identity: Option<Identity>) -> Self {
        self.identity = identity;
        self
    }

    /// Sets the certificate store used for TLS verification.
    #[inline]
    pub fn cert_store<T>(mut self, cert_store: T) -> Self
    where
        T: Into<Option<CertStore>>,
    {
        self.cert_store = cert_store.into();
        self
    }

    /// Sets the minimum TLS version to use.
    #[inline]
    pub fn min_version<T>(mut self, version: T) -> Self
    where
        T: Into<Option<TlsVersion>>,
    {
        self.min_version = version.into();
        self
    }

    /// Sets the maximum TLS version to use.
    #[inline]
    pub fn max_version<T>(mut self, version: T) -> Self
    where
        T: Into<Option<TlsVersion>>,
    {
        self.max_version = version.into();
        self
    }

    /// Sets the Server Name Indication (SNI) flag.
    #[inline]
    pub fn tls_sni(mut self, enabled: bool) -> Self {
        self.tls_sni = enabled;
        self
    }

    /// Sets the certificate verification flag.
    #[inline]
    pub fn verify(mut self, enabled: bool) -> Self {
        self.verify = enabled;
        self
    }

    /// Sets the hostname verification flag.
    #[inline]
    pub fn verify_hostname(mut self, enabled: bool) -> Self {
        self.verify_hostname = enabled;
        self
    }

    /// Sets a custom TLS session store.
    #[inline]
    pub fn session_store(mut self, store: Option<Arc<dyn TlsSessionCache>>) -> Self {
        if let Some(store) = store {
            self.session_cache = store;
        }
        self
    }

    /// Returns a [`TlsBackend`] that performs its handshakes with `connector`.
    #[inline]
    pub(crate) fn external(&self, connector: Arc<dyn DynTlsConnector>) -> TlsBackend {
        TlsBackend::External {
            connector,
            alpn_protocol: self.alpn_protocol,
            proxy: false,
        }
    }

    /// Build the BoringSSL [`TlsBackend`] with the provided configuration.
    pub fn build<'a, T>(&self, opts: T) -> crate::Result<TlsBackend>
    where
        T: Into<Cow<'a, TlsOptions>>,
    {
        let opts = opts.into();

        // Replace the default configuration with the provided one
        let max_tls_version = opts.max_tls_version.or(self.max_version);
        let min_tls_version = opts.min_tls_version.or(self.min_version);
        let alpn_protocols = self
            .alpn_protocol
            .map(|proto| Cow::Owned(vec![proto]))
            .or_else(|| opts.alpn_protocols.clone());

        // Create the SslConnector with the provided options
        let mut connector = SslConnector::bare_builder(SslMethod::tls())
            .map_err(Error::tls)?
            .set_identity(self.identity.as_ref())?
            .set_verify_peer(self.verify, self.cert_store.as_ref())?
            .set_cert_compressors(opts.certificate_compressors.as_deref())?;

        // The specification distinguishes an empty requested list from omitting the extension.
        // https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-04#section-4.1
        if let Some(ids) = opts.trust_anchors.as_deref() {
            connector
                .set_requested_trust_anchors(ids)
                .map_err(Error::tls)?;
        }

        // Set minimum TLS version
        set_option_inner_try!(min_tls_version, connector, set_min_proto_version);

        // Set maximum TLS version
        set_option_inner_try!(max_tls_version, connector, set_max_proto_version);

        // Set OCSP stapling
        set_bool!(opts, enable_ocsp_stapling, connector, enable_ocsp_stapling);

        // Set Signed Certificate Timestamps (SCT)
        set_bool!(
            opts,
            enable_signed_cert_timestamps,
            connector,
            enable_signed_cert_timestamps
        );

        // Set TLS Session ticket options
        set_bool!(
            opts,
            !session_ticket,
            connector,
            set_options,
            SslOptions::NO_TICKET
        );

        // Set TLS PSK DHE key exchange options
        set_bool!(
            opts,
            !psk_dhe_ke,
            connector,
            set_options,
            SslOptions::NO_PSK_DHE_KE
        );

        // Set TLS No Renegotiation options
        set_bool!(
            opts,
            !renegotiation,
            connector,
            set_options,
            SslOptions::NO_RENEGOTIATION
        );

        // Set TLS grease options
        set_option!(opts, grease_enabled, connector, set_grease_enabled);

        // Set TLS signature algorithms grease options
        set_option!(
            opts,
            grease_sigalgs_enabled,
            connector,
            set_grease_sigalgs_enabled
        );

        // Set TLS permute extensions options
        set_option!(opts, permute_extensions, connector, set_permute_extensions);

        // Set TLS curves list
        set_option_ref_try!(opts, curves_list, connector, set_curves_list);

        // Set TLS signature algorithms list
        set_option_ref_try!(opts, sigalgs_list, connector, set_sigalgs_list);

        // Set TLS cipher list
        set_option_ref_try!(opts, cipher_list, connector, set_cipher_list);
        set_option_ref_try!(opts, tls13_cipher_list, connector, set_tls13_ciphers);

        // Set TLS delegated credentials
        set_option_ref_try!(
            opts,
            delegated_credentials,
            connector,
            set_delegated_credentials
        );

        // Set TLS record size limit
        set_option!(opts, record_size_limit, connector, set_record_size_limit);

        // Set TLS extension permutation
        if let Some(ref extension_permutation) = opts.extension_permutation {
            connector
                .set_extension_permutation(extension_permutation)
                .map_err(Error::tls)?;
        }

        // Set TLS ECH GREASE policy; BoringSSL's default needs no callback.
        if let Some(policy) = opts.ech_grease
            && policy != EchGrease::Default
        {
            connector
                .set_ech_grease_callback(move |ssl, info| ech_grease_parameters(policy, ssl, info));
        }

        // Set TLS keylog handler.
        if let Some(ref policy) = self.keylog {
            let handle = policy.clone().handle().map_err(Error::tls)?;
            connector.set_keylog_callback(move |_, line| {
                handle.write(line);
            });
        }

        // Create the handshake settings with the default session cache capacity.
        let settings = HandshakeSettings {
            tls_sni: self.tls_sni,
            verify: self.verify,
            verify_hostname: self.verify && self.verify_hostname,
            no_ticket: opts.psk_skip_session_ticket,
            alpn_protocols,
            alps_protocols: opts.alps_protocols.clone(),
            alps_use_new_codepoint: opts.alps_use_new_codepoint,
            ech_grease: opts.ech_grease,
            key_shares: opts.key_shares.clone(),
            server_padding: opts.server_padding,
        };

        // If the session cache is disabled, we don't need to set up any callbacks.
        let cache = opts.pre_shared_key.then(|| {
            let session_cache = self.session_cache.clone();

            connector.set_session_cache_mode(SslSessionCacheMode::CLIENT);
            connector.set_new_session_callback({
                let cache = session_cache.clone();
                move |ssl, session| {
                    if let Ok(Some(key)) = key_index().map(|idx| ssl.ex_data(idx)) {
                        cache.put(key.clone(), TlsSession(session));
                    }
                }
            });

            session_cache
        });

        Ok(TlsBackend::Boring(BoringConnector {
            ssl: connector.build(),
            cache,
            settings,
        }))
    }
}

/// A stream which may be wrapped with TLS.
pub enum MaybeHttpsStream<T> {
    /// A raw HTTP stream.
    Http(T),
    /// An SSL-wrapped HTTP stream.
    Https(SslStream<T>),
    /// A stream wrapped by an external TLS connector.
    External(Box<dyn AsyncConnWithInfo>),
}

/// A connection that has been established with a TLS handshake.
pub struct EstablishedConn<IO> {
    io: IO,
    descriptor: ConnectionDescriptor,
}

// ===== impl MaybeHttpsStream =====

if_tokio_rt! {
    impl<T> MaybeHttpsStream<T> {
        /// Returns the underlying stream, which an external TLS connector does not expose.
        #[inline]
        pub fn get_ref(&self) -> Option<&T> {
            match self {
                MaybeHttpsStream::Http(s) => Some(s),
                MaybeHttpsStream::Https(s) => Some(s.get_ref()),
                MaybeHttpsStream::External(_) => None,
            }
        }
    }
}

impl<T> Connection for MaybeHttpsStream<T>
where
    T: Connection,
{
    #[inline]
    fn connected(&self) -> Connected {
        match self {
            MaybeHttpsStream::Http(s) => s.connected(),
            MaybeHttpsStream::Https(s) => s.get_ref().connected(),
            MaybeHttpsStream::External(s) => s.connected(),
        }
    }
}

impl<T> fmt::Debug for MaybeHttpsStream<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            MaybeHttpsStream::Http(..) => f.pad("Http(..)"),
            MaybeHttpsStream::Https(..) => f.pad("Https(..)"),
            MaybeHttpsStream::External(..) => f.pad("External(..)"),
        }
    }
}

impl<T> AsyncRead for MaybeHttpsStream<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            MaybeHttpsStream::Http(inner) => Pin::new(inner).poll_read(cx, buf),
            MaybeHttpsStream::Https(inner) => Pin::new(inner).poll_read(cx, buf),
            MaybeHttpsStream::External(inner) => Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl<T> AsyncWrite for MaybeHttpsStream<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.as_mut().get_mut() {
            MaybeHttpsStream::Http(inner) => Pin::new(inner).poll_write(ctx, buf),
            MaybeHttpsStream::Https(inner) => Pin::new(inner).poll_write(ctx, buf),
            MaybeHttpsStream::External(inner) => Pin::new(inner).poll_write(ctx, buf),
        }
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            MaybeHttpsStream::Http(inner) => Pin::new(inner).poll_flush(ctx),
            MaybeHttpsStream::Https(inner) => Pin::new(inner).poll_flush(ctx),
            MaybeHttpsStream::External(inner) => Pin::new(inner).poll_flush(ctx),
        }
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            MaybeHttpsStream::Http(inner) => Pin::new(inner).poll_shutdown(ctx),
            MaybeHttpsStream::Https(inner) => Pin::new(inner).poll_shutdown(ctx),
            MaybeHttpsStream::External(inner) => Pin::new(inner).poll_shutdown(ctx),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        match self {
            MaybeHttpsStream::Http(inner) => inner.is_write_vectored(),
            MaybeHttpsStream::Https(inner) => inner.is_write_vectored(),
            MaybeHttpsStream::External(inner) => inner.is_write_vectored(),
        }
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            MaybeHttpsStream::Http(inner) => Pin::new(inner).poll_write_vectored(cx, bufs),
            MaybeHttpsStream::Https(inner) => Pin::new(inner).poll_write_vectored(cx, bufs),
            MaybeHttpsStream::External(inner) => Pin::new(inner).poll_write_vectored(cx, bufs),
        }
    }
}

// ===== impl EstablishedConn =====

impl<IO> EstablishedConn<IO> {
    /// Creates a new [`EstablishedConn`].
    #[inline]
    pub fn new(io: IO, descriptor: ConnectionDescriptor) -> EstablishedConn<IO> {
        EstablishedConn { io, descriptor }
    }
}
