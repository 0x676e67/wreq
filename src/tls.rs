//!  TLS options configuration
//!
//! - Various parts of TLS can also be configured or even disabled on the `ClientBuilder`.

pub(super) mod conn;

pub mod compress;
pub mod keylog;
pub mod session;
pub mod trust;

use std::{borrow::Cow, sync::Arc};

/// Re-exports of TLS-related types for public use.
pub use btls::ssl::{EchGreaseAead, ExtensionType, KeyShare, Tls13Cipher};
use bytes::{BufMut, Bytes, BytesMut};
use compress::CertificateCompressor;
pub use trust::Certificate;

/// A view of the certificate verification currently in progress.
///
/// A verification callback may be invoked more than once during a single
/// handshake, for example for each certificate in the chain that fails
/// verification.
pub struct CertificateVerifyContext<'a> {
    preverify_ok: bool,
    inner: &'a btls::x509::X509StoreContextRef,
}

impl<'a> CertificateVerifyContext<'a> {
    #[inline]
    pub(crate) fn new(preverify_ok: bool, inner: &'a btls::x509::X509StoreContextRef) -> Self {
        Self {
            preverify_ok,
            inner,
        }
    }

    /// Whether BoringSSL's default verification succeeded for the check that
    /// triggered this callback.
    #[inline]
    pub fn preverify_ok(&self) -> bool {
        self.preverify_ok
    }

    /// Returns the end-entity certificate being verified, if available.
    #[inline]
    pub fn peer_certificate(&self) -> Option<Certificate> {
        self.inner.cert().map(Certificate::from_x509_ref)
    }

    /// Returns the certificate that caused the verification error, if any.
    #[inline]
    pub fn current_certificate(&self) -> Option<Certificate> {
        self.inner.current_cert().map(Certificate::from_x509_ref)
    }

    /// Returns the certificates presented by the peer, without duplicates.
    ///
    /// The end-entity certificate comes first when available, followed by the
    /// peer-supplied intermediates and the certificate that caused the current
    /// error. Local trust anchors are not included; use
    /// [`verified_chain`](Self::verified_chain) to inspect the chain BoringSSL
    /// built, including trust anchors.
    pub fn presented_chain(&self) -> impl Iterator<Item = Certificate> + '_ {
        let mut certs = Vec::new();
        let mut seen = Vec::new();
        if let Some(cert) = self.inner.cert() {
            push_certificate(&mut certs, &mut seen, cert);
        }
        if let Some(stack) = self.inner.untrusted() {
            for cert in stack.iter() {
                push_certificate(&mut certs, &mut seen, cert);
            }
        }
        if let Some(cert) = self.inner.current_cert() {
            push_certificate(&mut certs, &mut seen, cert);
        }
        certs.into_iter()
    }

    /// Returns the certificate chain BoringSSL built for verification, without
    /// duplicates.
    ///
    /// The chain may include local trust anchors from the configured
    /// certificate store.
    pub fn verified_chain(&self) -> impl Iterator<Item = Certificate> + '_ {
        let mut certs = Vec::new();
        let mut seen = Vec::new();
        if let Some(stack) = self.inner.chain() {
            for cert in stack.iter() {
                push_certificate(&mut certs, &mut seen, cert);
            }
        }
        certs.into_iter()
    }
}

fn push_certificate(
    certs: &mut Vec<Certificate>,
    seen: &mut Vec<Vec<u8>>,
    cert: &btls::x509::X509Ref,
) {
    if let Ok(der) = cert.to_der() {
        if seen.contains(&der) {
            return;
        }
        seen.push(der);
    }
    certs.push(Certificate::from_x509_ref(cert));
}

/// Callback invoked during BoringSSL's certificate verification.
///
/// Returning `true` overrides a failed verification for the connection;
/// returning `false` fails verification. Return
/// [`CertificateVerifyContext::preverify_ok`] to preserve BoringSSL's default
/// decision.
pub(crate) type VerifyCallback = Arc<dyn Fn(&CertificateVerifyContext<'_>) -> bool + Send + Sync>;

/// Http extension carrying extra TLS layer information.
/// Made available to clients on responses when `tls_info` is set.
#[derive(Debug, Clone)]
pub struct TlsInfo {
    pub(crate) peer_certificate: Option<Bytes>,
    pub(crate) peer_certificate_chain: Option<Vec<Bytes>>,
}

impl TlsInfo {
    /// Get the DER encoded leaf certificate of the peer.
    pub fn peer_certificate(&self) -> Option<&[u8]> {
        self.peer_certificate.as_deref()
    }

    /// Get the DER encoded certificate chain of the peer.
    ///
    /// This includes the leaf certificate on the client side.
    pub fn peer_certificate_chain(&self) -> Option<impl Iterator<Item = &[u8]>> {
        self.peer_certificate_chain
            .as_ref()
            .map(|v| v.iter().map(|b| b.as_ref()))
    }
}

/// A TLS protocol version.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub struct TlsVersion(btls::ssl::SslVersion);

impl TlsVersion {
    /// Version 1.0 of the TLS protocol.
    pub const TLS_1_0: TlsVersion = TlsVersion(btls::ssl::SslVersion::TLS1);

    /// Version 1.1 of the TLS protocol.
    pub const TLS_1_1: TlsVersion = TlsVersion(btls::ssl::SslVersion::TLS1_1);

    /// Version 1.2 of the TLS protocol.
    pub const TLS_1_2: TlsVersion = TlsVersion(btls::ssl::SslVersion::TLS1_2);

    /// Version 1.3 of the TLS protocol.
    pub const TLS_1_3: TlsVersion = TlsVersion(btls::ssl::SslVersion::TLS1_3);
}

/// A TLS ALPN protocol.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub struct AlpnProtocol(&'static [u8]);

impl AlpnProtocol {
    /// Prefer HTTP/1.1
    pub const HTTP1: AlpnProtocol = AlpnProtocol(b"http/1.1");

    /// Prefer HTTP/2
    pub const HTTP2: AlpnProtocol = AlpnProtocol(b"h2");

    /// Prefer HTTP/3
    pub const HTTP3: AlpnProtocol = AlpnProtocol(b"h3");

    #[inline]
    fn encode(self) -> Bytes {
        Self::encode_sequence(std::iter::once(&self))
    }

    fn encode_sequence<'a, I>(items: I) -> Bytes
    where
        I: IntoIterator<Item = &'a AlpnProtocol>,
    {
        let mut buf = BytesMut::new();
        for item in items {
            buf.put_u8(item.0.len() as u8);
            buf.extend_from_slice(item.0);
        }
        buf.freeze()
    }
}

impl PartialEq<[u8]> for AlpnProtocol {
    #[inline]
    fn eq(&self, other: &[u8]) -> bool {
        self.0 == other
    }
}

/// A TLS ALPS protocol.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub struct AlpsProtocol(&'static [u8]);

impl AlpsProtocol {
    /// Prefer HTTP/1.1
    pub const HTTP1: AlpsProtocol = AlpsProtocol(b"http/1.1");

    /// Prefer HTTP/2
    pub const HTTP2: AlpsProtocol = AlpsProtocol(b"h2");

    /// Prefer HTTP/3
    pub const HTTP3: AlpsProtocol = AlpsProtocol(b"h3");
}

impl PartialEq<[u8]> for AlpsProtocol {
    #[inline]
    fn eq(&self, other: &[u8]) -> bool {
        self.0 == other
    }
}

/// Policy used to generate an ECH GREASE extension.
///
/// AEAD selection here is independent of TLS cipher suite preferences.
/// For NSS policies, put ECH last in [`TlsOptions::extension_permutation`]
/// to match NSS's extension order. Other TLS settings are unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EchGrease {
    /// BoringSSL's default policy: the AEAD follows the local AES hardware.
    Default,
    /// BoringSSL's default sizing with a fixed AEAD, so the extension does not
    /// vary with the local AES hardware.
    Aead(EchGreaseAead),
    /// NSS before 3.127, as used by Firefox 119-154: pad the inner length to
    /// 32k + 31.
    NssPre3127,
    /// NSS 3.127 and later, as used by Firefox 155 onward: round the inner
    /// length up to a multiple of 32.
    Nss3127,
}

/// Builder for [`TlsOptions`].
#[must_use]
#[derive(Debug, Clone)]
pub struct TlsOptionsBuilder {
    config: TlsOptions,
}

/// TLS connection configuration options.
///
/// This struct provides fine-grained control over the behavior of TLS
/// connections, including:
/// - **Protocol negotiation** (ALPN, ALPS, TLS versions)
/// - **Session management** (tickets, PSK, key shares)
/// - **Security & privacy** (OCSP, GREASE, ECH, delegated credentials)
/// - **Performance tuning** (record size, cipher preferences)
///
/// All fields are optional or have defaults. See each field for details.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct TlsOptions {
    /// Application-Layer Protocol Negotiation ([RFC 7301](https://datatracker.ietf.org/doc/html/rfc7301)).
    ///
    /// Specifies which application protocols (e.g., HTTP/2, HTTP/1.1) may be negotiated
    /// over a single TLS connection.
    ///
    /// **Default:** `Some([HTTP/2, HTTP/1.1])`
    pub alpn_protocols: Option<Cow<'static, [AlpnProtocol]>>,

    /// Application-Layer Protocol Settings (ALPS).
    ///
    /// Enables exchanging application-layer settings during the handshake
    /// for protocols negotiated via ALPN.
    ///
    /// **Default:** `None`
    pub alps_protocols: Option<Cow<'static, [AlpsProtocol]>>,

    /// Whether to use an alternative ALPS codepoint for compatibility.
    ///
    /// Useful when larger ALPS payloads are required.
    ///
    /// **Default:** `false`
    pub alps_use_new_codepoint: bool,

    /// Enables TLS Session Tickets ([RFC 5077](https://tools.ietf.org/html/rfc5077)).
    ///
    /// Allows session resumption without requiring server-side state.
    ///
    /// **Default:** `true`
    pub session_ticket: bool,

    /// Minimum TLS version allowed for the connection.
    ///
    /// **Default:** `None` (library default applied)
    pub min_tls_version: Option<TlsVersion>,

    /// Maximum TLS version allowed for the connection.
    ///
    /// **Default:** `None` (library default applied)
    pub max_tls_version: Option<TlsVersion>,

    /// Enables PSK with (EC)DHE key establishment (`psk_dhe_ke`).
    ///
    /// **Default:** `true`
    pub psk_dhe_ke: bool,

    /// Whether to skip session tickets when using PSK.
    ///
    /// **Default:** `false`
    pub psk_skip_session_ticket: bool,

    /// Enables Pre-Shared Key (PSK) cipher suites ([RFC 4279](https://datatracker.ietf.org/doc/html/rfc4279)).
    ///
    /// Authentication relies on out-of-band pre-shared keys instead of certificates.
    ///
    /// **Default:** `false`
    pub pre_shared_key: bool,

    /// ECH GREASE policy when no supported ECH configuration is available.
    ///
    /// `None` omits GREASE. Policies do not affect TLS cipher preferences.
    ///
    /// **Default:** `None`
    pub ech_grease: Option<EchGrease>,

    /// Controls whether ClientHello extensions should be permuted.
    ///
    /// **Default:** `None` (implementation default)
    pub permute_extensions: Option<bool>,

    /// Controls whether GREASE extensions ([RFC 8701](https://datatracker.ietf.org/doc/html/rfc8701))
    /// are enabled in general.
    ///
    /// **Default:** `None` (implementation default)
    pub grease_enabled: Option<bool>,

    /// Controls whether the ClientHello `signature_algorithms` extension includes a
    /// GREASE value ([RFC 8701](https://www.rfc-editor.org/rfc/rfc8701.html)).
    ///
    /// **Default:** `None` (implementation default)
    pub grease_sigalgs_enabled: Option<bool>,

    /// Enables OCSP stapling for the connection.
    ///
    /// **Default:** `false`
    pub enable_ocsp_stapling: bool,

    /// Enables Signed Certificate Timestamps (SCT).
    ///
    /// **Default:** `false`
    pub enable_signed_cert_timestamps: bool,

    /// Sets the maximum TLS record size.
    ///
    /// **Default:** `None`
    pub record_size_limit: Option<u16>,

    /// Whether to set specific key shares for TLS 1.3 handshakes.
    ///
    /// **Default:** `None`
    pub key_shares: Option<Cow<'static, [KeyShare]>>,

    /// Encoded Trust Anchor IDs sent in a TLS 1.3 [`ClientHello`].
    ///
    /// Each ID must be non-empty and have a one-byte length prefix; omit the list's outer two-byte
    /// length. IDs only guide server certificate selection and must identify roots accepted by the
    /// configured certificate store, or certificate verification may fail.
    ///
    /// `Some(&[])` sends an empty [`trust_anchors` extension]; `None` omits it. Invalid encoding
    /// fails TLS setup, and wreq does not implement the specification's retry mechanism.
    ///
    /// **Default:** `None`
    ///
    /// [`ClientHello`]: https://www.rfc-editor.org/rfc/rfc9846.html#section-4.2.2
    /// [`trust_anchors` extension]: https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-04#section-4.1
    pub trust_anchors: Option<Cow<'static, [u8]>>,

    /// Requests TLS 1.3 EncryptedExtensions padding from the server.
    ///
    /// `Some(0)` sends the experimental `server_padding` extension (4832) with
    /// a zero-byte padding request; `None` omits the extension. Servers may ignore
    /// the request and only honor padding requests of at most 16 KiB.
    ///
    /// **Default:** `None`
    pub server_padding: Option<u16>,

    /// Enables TLS renegotiation by sending the `renegotiation_info` extension.
    ///
    /// **Default:** `true`
    pub renegotiation: bool,

    /// Delegated Credentials ([RFC 9345](https://datatracker.ietf.org/doc/html/rfc9345)).
    ///
    /// Allows TLS 1.3 endpoints to use temporary delegated credentials
    /// for authentication with reduced long-term key exposure.
    ///
    /// **Default:** `None`
    pub delegated_credentials: Option<Cow<'static, str>>,

    /// List of supported elliptic curves.
    ///
    /// **Default:** `None`
    pub curves_list: Option<Cow<'static, str>>,

    /// List of supported signature algorithms.
    ///
    /// **Default:** `None`
    pub sigalgs_list: Option<Cow<'static, str>>,

    /// Cipher suite configuration string.
    ///
    /// Uses BoringSSL's mini-language to configure ciphers before TLS 1.3.
    ///
    /// Configure TLS 1.3 separately with [`Self::tls13_cipher_list`].
    ///
    /// **Default:** `None`
    pub cipher_list: Option<Cow<'static, str>>,

    /// TLS 1.3 cipher suites in wire preference order.
    ///
    /// An empty list restores BoringSSL's hardware-dependent defaults.
    ///
    /// **Default:** `None`
    pub tls13_cipher_list: Option<Cow<'static, [Tls13Cipher]>>,

    /// Supported certificate compression algorithms ([RFC 8879](https://datatracker.ietf.org/doc/html/rfc8879)).
    ///
    /// **Default:** `None`
    pub certificate_compressors: Option<Cow<'static, [&'static dyn CertificateCompressor]>>,

    /// Supported TLS extensions, used for extension ordering/permutation.
    ///
    /// **Default:** `None`
    pub extension_permutation: Option<Cow<'static, [ExtensionType]>>,
}

impl TlsOptionsBuilder {
    /// Sets the ALPN protocols to use.
    #[inline]
    pub fn alpn_protocols<I>(mut self, alpn: I) -> Self
    where
        I: IntoIterator<Item = AlpnProtocol>,
    {
        self.config.alpn_protocols = Some(Cow::Owned(alpn.into_iter().collect()));
        self
    }

    /// Sets the ALPS protocols to use.
    #[inline]
    pub fn alps_protocols<I>(mut self, alps: I) -> Self
    where
        I: IntoIterator<Item = AlpsProtocol>,
    {
        self.config.alps_protocols = Some(Cow::Owned(alps.into_iter().collect()));
        self
    }

    /// Sets whether to use a new codepoint for ALPS.
    #[inline]
    pub fn alps_use_new_codepoint(mut self, enabled: bool) -> Self {
        self.config.alps_use_new_codepoint = enabled;
        self
    }
    /// Sets the session ticket flag.
    #[inline]
    pub fn session_ticket(mut self, enabled: bool) -> Self {
        self.config.session_ticket = enabled;
        self
    }

    /// Sets the minimum TLS version to use.
    #[inline]
    pub fn min_tls_version<T>(mut self, version: T) -> Self
    where
        T: Into<Option<TlsVersion>>,
    {
        self.config.min_tls_version = version.into();
        self
    }

    /// Sets the maximum TLS version to use.
    #[inline]
    pub fn max_tls_version<T>(mut self, version: T) -> Self
    where
        T: Into<Option<TlsVersion>>,
    {
        self.config.max_tls_version = version.into();
        self
    }

    /// Sets the ECH GREASE policy, or disables GREASE with `None`.
    #[inline]
    pub fn ech_grease<T>(mut self, policy: T) -> Self
    where
        T: Into<Option<EchGrease>>,
    {
        self.config.ech_grease = policy.into();
        self
    }

    /// Sets whether to permute ClientHello extensions.
    #[inline]
    pub fn permute_extensions<T>(mut self, permute: T) -> Self
    where
        T: Into<Option<bool>>,
    {
        self.config.permute_extensions = permute.into();
        self
    }

    /// Sets the GREASE enabled flag.
    #[inline]
    pub fn grease_enabled<T>(mut self, enabled: T) -> Self
    where
        T: Into<Option<bool>>,
    {
        self.config.grease_enabled = enabled.into();
        self
    }

    /// Sets whether the ClientHello `signature_algorithms` extension includes a
    /// GREASE value.
    #[inline]
    pub fn grease_sigalgs_enabled<T>(mut self, enabled: T) -> Self
    where
        T: Into<Option<bool>>,
    {
        self.config.grease_sigalgs_enabled = enabled.into();
        self
    }

    /// Sets the OCSP stapling flag.
    #[inline]
    pub fn enable_ocsp_stapling(mut self, enabled: bool) -> Self {
        self.config.enable_ocsp_stapling = enabled;
        self
    }

    /// Sets the signed certificate timestamps flag.
    #[inline]
    pub fn enable_signed_cert_timestamps(mut self, enabled: bool) -> Self {
        self.config.enable_signed_cert_timestamps = enabled;
        self
    }

    /// Sets the record size limit.
    #[inline]
    pub fn record_size_limit<U: Into<Option<u16>>>(mut self, limit: U) -> Self {
        self.config.record_size_limit = limit.into();
        self
    }

    /// Sets the PSK DHE key establishment flag.
    #[inline]
    pub fn psk_dhe_ke(mut self, enabled: bool) -> Self {
        self.config.psk_dhe_ke = enabled;
        self
    }

    /// Sets the pre-shared key flag.
    #[inline]
    pub fn pre_shared_key(mut self, enabled: bool) -> Self {
        self.config.pre_shared_key = enabled;
        self
    }

    /// Sets the PSK skip session ticket flag.
    #[inline]
    pub fn psk_skip_session_ticket(mut self, skip: bool) -> Self {
        self.config.psk_skip_session_ticket = skip;
        self
    }

    /// Sets the renegotiation flag.
    #[inline]
    pub fn renegotiation(mut self, enabled: bool) -> Self {
        self.config.renegotiation = enabled;
        self
    }

    /// Sets the delegated credentials.
    #[inline]
    pub fn delegated_credentials<T>(mut self, creds: T) -> Self
    where
        T: Into<Cow<'static, str>>,
    {
        self.config.delegated_credentials = Some(creds.into());
        self
    }

    /// Sets the client key shares to be used in the TLS 1.3 handshake.
    #[inline]
    pub fn key_shares<T>(mut self, key_shares: T) -> Self
    where
        T: Into<Cow<'static, [KeyShare]>>,
    {
        self.config.key_shares = Some(key_shares.into());
        self
    }

    /// Sets the encoded Trust Anchor IDs sent in ClientHello.
    ///
    /// See [`TlsOptions::trust_anchors`] for encoding and verification requirements.
    #[inline]
    pub fn trust_anchors<T>(mut self, ids: T) -> Self
    where
        T: Into<Cow<'static, [u8]>>,
    {
        self.config.trust_anchors = Some(ids.into());
        self
    }

    /// Sets the requested TLS 1.3 server padding, or disables the extension.
    ///
    /// See [`TlsOptions::server_padding`] for the experimental extension's behavior.
    #[inline]
    pub fn server_padding<T>(mut self, num_bytes: T) -> Self
    where
        T: Into<Option<u16>>,
    {
        self.config.server_padding = num_bytes.into();
        self
    }

    /// Sets the supported curves list.
    #[inline]
    pub fn curves_list<T>(mut self, curves: T) -> Self
    where
        T: Into<Cow<'static, str>>,
    {
        self.config.curves_list = Some(curves.into());
        self
    }

    /// Sets the supported signature algorithms.
    #[inline]
    pub fn sigalgs_list<T>(mut self, sigalgs: T) -> Self
    where
        T: Into<Cow<'static, str>>,
    {
        self.config.sigalgs_list = Some(sigalgs.into());
        self
    }

    /// Sets the cipher list for TLS 1.2 and earlier.
    ///
    /// Configure TLS 1.3 separately with [`Self::tls13_cipher_list`].
    #[inline]
    pub fn cipher_list<T>(mut self, ciphers: T) -> Self
    where
        T: Into<Cow<'static, str>>,
    {
        self.config.cipher_list = Some(ciphers.into());
        self
    }

    /// Sets TLS 1.3 cipher suites in wire preference order.
    ///
    /// See [`TlsOptions::tls13_cipher_list`] for empty-list behavior.
    #[inline]
    pub fn tls13_cipher_list<T>(mut self, ciphers: T) -> Self
    where
        T: Into<Cow<'static, [Tls13Cipher]>>,
    {
        self.config.tls13_cipher_list = Some(ciphers.into());
        self
    }

    /// Sets the certificate compression algorithms.
    #[inline]
    pub fn certificate_compressors<T>(mut self, algs: T) -> Self
    where
        T: Into<Cow<'static, [&'static dyn CertificateCompressor]>>,
    {
        self.config.certificate_compressors = Some(algs.into());
        self
    }

    /// Sets the extension permutation.
    #[inline]
    pub fn extension_permutation<T>(mut self, permutation: T) -> Self
    where
        T: Into<Cow<'static, [ExtensionType]>>,
    {
        self.config.extension_permutation = Some(permutation.into());
        self
    }

    /// Builds the `TlsOptions` from the builder.
    #[inline]
    pub fn build(self) -> TlsOptions {
        self.config
    }
}

impl TlsOptions {
    /// Creates a new `TlsOptionsBuilder` instance.
    pub fn builder() -> TlsOptionsBuilder {
        TlsOptionsBuilder {
            config: TlsOptions::default(),
        }
    }
}

impl Default for TlsOptions {
    fn default() -> Self {
        TlsOptions {
            alpn_protocols: Some(Cow::Borrowed(&[AlpnProtocol::HTTP2, AlpnProtocol::HTTP1])),
            alps_protocols: None,
            alps_use_new_codepoint: false,
            session_ticket: true,
            min_tls_version: None,
            max_tls_version: None,
            ech_grease: None,
            permute_extensions: None,
            grease_enabled: None,
            grease_sigalgs_enabled: None,
            enable_ocsp_stapling: false,
            enable_signed_cert_timestamps: false,
            record_size_limit: None,
            key_shares: None,
            trust_anchors: None,
            server_padding: None,
            psk_dhe_ke: true,
            pre_shared_key: false,
            psk_skip_session_ticket: false,
            renegotiation: true,
            delegated_credentials: None,
            curves_list: None,
            sigalgs_list: None,
            cipher_list: None,
            tls13_cipher_list: None,
            certificate_compressors: None,
            extension_permutation: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_protocol_encode() {
        let alpn = AlpnProtocol::encode_sequence(&[AlpnProtocol::HTTP1, AlpnProtocol::HTTP2]);
        assert_eq!(alpn, Bytes::from_static(b"\x08http/1.1\x02h2"));

        let alpn = AlpnProtocol::encode_sequence(&[AlpnProtocol::HTTP3]);
        assert_eq!(alpn, Bytes::from_static(b"\x02h3"));

        let alpn = AlpnProtocol::encode_sequence(&[AlpnProtocol::HTTP1, AlpnProtocol::HTTP3]);
        assert_eq!(alpn, Bytes::from_static(b"\x08http/1.1\x02h3"));

        let alpn = AlpnProtocol::encode_sequence(&[AlpnProtocol::HTTP2, AlpnProtocol::HTTP3]);
        assert_eq!(alpn, Bytes::from_static(b"\x02h2\x02h3"));

        let alpn = AlpnProtocol::encode_sequence(&[
            AlpnProtocol::HTTP1,
            AlpnProtocol::HTTP2,
            AlpnProtocol::HTTP3,
        ]);
        assert_eq!(alpn, Bytes::from_static(b"\x08http/1.1\x02h2\x02h3"));
    }

    #[test]
    fn alpn_protocol_encode_single() {
        let alpn = AlpnProtocol::HTTP1.encode();
        assert_eq!(alpn, b"\x08http/1.1".as_ref());

        let alpn = AlpnProtocol::HTTP2.encode();
        assert_eq!(alpn, b"\x02h2".as_ref());

        let alpn = AlpnProtocol::HTTP3.encode();
        assert_eq!(alpn, b"\x02h3".as_ref());
    }
}
