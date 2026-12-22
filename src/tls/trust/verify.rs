use std::{fmt, sync::Arc};

use btls::{
    stack::StackRef,
    x509::{X509, X509Ref, X509VerifyError, X509VerifyResult},
};

use super::Certificate;

pub(crate) type TlsVerifyCallback =
    Arc<dyn Fn(TlsVerifyContext<'_>) -> TlsVerifyDecision + Send + Sync>;

/// The certificates the origin server sent and the result of the client's checks.
///
/// This context is valid only during the [verification
/// callback](crate::ClientBuilder::tls_verify_callback). You can keep the [`Certificate`] values it
/// returns after the callback finishes.
pub struct TlsVerifyContext<'a> {
    host: &'a str,
    result: Result<(), TlsVerifyError>,
    leaf: &'a X509Ref,
    chain: &'a StackRef<X509>,
}

/// How to handle the result of the client's certificate checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
#[must_use]
pub enum TlsVerifyDecision {
    /// Keep the original result, including the reason for any failure.
    #[default]
    UseDefault,

    /// Accept the certificate even if it failed verification.
    ///
    /// Verification can stop at the first error. Accepting the certificate
    /// skips any remaining checks, which can include the host name check.
    /// The server must still prove it holds the private key.
    Accept,

    /// Reject the certificate. If verification succeeded, the connection
    /// [error](crate::Error::is_connect) lists the callback's rejection in its
    /// source chain. Otherwise the client keeps the original verification error.
    Reject,
}

/// The certificate error reported by [`TlsVerifyContext::verify_result`].
///
/// Verification can stop at the first error. For example, if the issuer is
/// untrusted, the verifier might never check the host name.
#[derive(Debug)]
pub struct TlsVerifyError(X509VerifyError);

// ===== impl TlsVerifyContext =====

impl<'a> TlsVerifyContext<'a> {
    #[inline]
    pub(in crate::tls) fn new(
        host: &'a str,
        result: X509VerifyResult,
        chain: &'a StackRef<X509>,
    ) -> Option<Self> {
        Some(Self {
            host,
            result: result.map_err(TlsVerifyError),
            leaf: chain.get(0)?,
            chain,
        })
    }

    /// Returns the host from the origin URI, without the port or IPv6 brackets.
    /// This stays the same if you disable SNI or set a different name with
    /// [`CertStoreBuilder::verify_host`](super::CertStoreBuilder::verify_host).
    #[inline]
    pub fn host(&self) -> &str {
        self.host
    }

    /// Returns the result of the client's certificate checks, including any
    /// name check configured on the client or its certificate store.
    #[inline]
    pub fn verify_result(&self) -> Result<(), &TlsVerifyError> {
        self.result.as_ref().copied()
    }

    /// Returns the server's leaf certificate, the first in [`Self::peer_certificate_chain`].
    #[inline]
    pub fn peer_certificate(&self) -> Certificate {
        Certificate(self.leaf.to_owned())
    }

    /// Iterates over the certificates in the order the server sent them, leaf first.
    ///
    /// The [server's list](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.2)
    /// can include certificates the verifier didn't use. It excludes roots
    /// that came only from the client's trust store.
    #[inline]
    pub fn peer_certificate_chain(&self) -> impl Iterator<Item = Certificate> + '_ {
        self.chain.iter().map(|cert| Certificate(cert.to_owned()))
    }
}

impl fmt::Debug for TlsVerifyContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsVerifyContext")
            .field("host", &self.host)
            .field("result", &self.result)
            .field("chain_len", &self.chain.len())
            .finish()
    }
}

// ===== impl TlsVerifyError =====

impl TlsVerifyError {
    /// Returns whether a certificate in the chain has expired.
    #[inline]
    pub fn is_expired(&self) -> bool {
        self.0 == X509VerifyError::CERT_HAS_EXPIRED
    }

    /// Returns whether a certificate in the chain is not yet valid.
    #[inline]
    pub fn is_not_yet_valid(&self) -> bool {
        self.0 == X509VerifyError::CERT_NOT_YET_VALID
    }

    /// Returns whether the leaf certificate failed the DNS name or IP address check.
    #[inline]
    pub fn is_name_mismatch(&self) -> bool {
        matches!(
            self.0,
            X509VerifyError::HOSTNAME_MISMATCH | X509VerifyError::IP_ADDRESS_MISMATCH
        )
    }

    /// Returns whether the verifier could not trace the certificate to a trusted issuer.
    /// This includes untrusted self-signed certificates.
    #[inline]
    pub fn is_untrusted_issuer(&self) -> bool {
        matches!(
            self.0,
            X509VerifyError::UNABLE_TO_GET_ISSUER_CERT
                | X509VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY
                | X509VerifyError::UNABLE_TO_VERIFY_LEAF_SIGNATURE
                | X509VerifyError::DEPTH_ZERO_SELF_SIGNED_CERT
                | X509VerifyError::SELF_SIGNED_CERT_IN_CHAIN
                | X509VerifyError::CERT_UNTRUSTED
        )
    }
}

impl fmt::Display for TlsVerifyError {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for TlsVerifyError {}
