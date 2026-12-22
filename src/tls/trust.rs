//! Server trust and client authentication.
//!
//! Use a [`CertStore`] to choose which issuers to trust. To inspect the server's
//! certificates during the handshake, set a [verification
//! callback](crate::ClientBuilder::tls_verify_callback). For mutual TLS, provide an [`Identity`] to
//! authenticate the client.

mod identity;
mod parse;
mod store;
mod verify;

use btls::x509::X509;
pub(crate) use verify::TlsVerifyCallback;

pub use self::{
    identity::Identity,
    store::{CertStore, CertStoreBuilder},
    verify::{TlsVerifyContext, TlsVerifyDecision, TlsVerifyError},
};
use crate::Error;

/// A certificate input.
pub enum CertificateInput<'c> {
    /// Raw DER or PEM data.
    Raw(&'c [u8]),
    /// An already parsed certificate.
    Parsed(Certificate),
}

impl<'a> CertificateInput<'a> {
    pub(crate) fn with_parser<F>(self, parser: F) -> crate::Result<Certificate>
    where
        F: Fn(&'a [u8]) -> crate::Result<Certificate>,
    {
        match self {
            CertificateInput::Raw(data) => parser(data),
            CertificateInput::Parsed(cert) => Ok(cert),
        }
    }
}

impl From<Certificate> for CertificateInput<'_> {
    fn from(cert: Certificate) -> Self {
        CertificateInput::Parsed(cert)
    }
}

impl<'c, T: AsRef<[u8]> + ?Sized + 'c> From<&'c T> for CertificateInput<'c> {
    fn from(value: &'c T) -> CertificateInput<'c> {
        CertificateInput::Raw(value.as_ref())
    }
}

/// An X.509 certificate. Cloning it shares the underlying certificate.
#[derive(Clone)]
pub struct Certificate(X509);

impl Certificate {
    /// Parses a DER-encoded certificate.
    #[inline]
    pub fn from_der<C: AsRef<[u8]>>(cert: C) -> crate::Result<Self> {
        X509::from_der(cert.as_ref()).map(Self).map_err(Error::tls)
    }

    /// Parses a PEM-encoded certificate.
    #[inline]
    pub fn from_pem<C: AsRef<[u8]>>(cert: C) -> crate::Result<Self> {
        X509::from_pem(cert.as_ref()).map(Self).map_err(Error::tls)
    }

    /// Parses a bundle of PEM-encoded certificates.
    #[inline]
    pub fn stack_from_pem<C: AsRef<[u8]>>(cert: C) -> crate::Result<Vec<Self>> {
        let certs = X509::stack_from_pem(cert.as_ref()).map_err(Error::tls)?;
        Ok(certs.into_iter().map(Self).collect())
    }

    /// Encodes the entire certificate, including its signature, as DER.
    ///
    /// # Errors
    ///
    /// Returns an error if the certificate can't be encoded.
    #[inline]
    pub fn to_der(&self) -> crate::Result<Vec<u8>> {
        self.0.to_der().map_err(Error::tls)
    }
}
