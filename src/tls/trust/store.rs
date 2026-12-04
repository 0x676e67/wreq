use std::{net::IpAddr, sync::Arc};

use btls::{
    ssl::{SslContextBuilder, SslVerifyMode},
    x509::{
        X509,
        store::{X509Store, X509StoreBuilder},
        verify::X509CheckFlags,
    },
};
use rustls_pki_types::{CertificateDer, DnsName};

use super::{
    Certificate, CertificateInput,
    parse::{
        collect_certs, parse_anchors, parse_anchors_from_pem_stack, parse_der_anchor,
        parse_der_cert, parse_pem_anchor, parse_pem_cert,
    },
    verifier::WebPkiStore,
};
use crate::{Error, Result};

/// A builder for constructing a [`CertStore`].
pub struct CertStoreBuilder {
    certs: Vec<CertificateDer<'static>>,
    default_paths: bool,
    verify_dns: Option<DnsName<'static>>,
    verify_ip: Option<IpAddr>,
    error: Option<Error>,
}

#[derive(Clone)]
enum Store {
    WebPki(Arc<WebPkiStore>),
    Boring(Arc<X509Store>),
}

/// A thread-safe certificate store for TLS connections.
///
/// [`CertStore`] manages a collection of trusted certificates used for verifying peer identities.
/// It is designed to be shared and reused across requests and connections, similar to `Client`.
///
/// Internally, [`CertStore`] uses an [`Arc`] for reference counting, so you do **not** need to wrap
/// it in an additional [`Rc`] or [`Arc`] for sharing between threads or tasks.
///
/// To configure a [`CertStore`], use [`CertStore::builder()`]. You can also construct it from DER
/// or PEM certificates, or load system defaults.
///
/// [`Rc`]: std::rc::Rc
/// [`Arc`]: std::sync::Arc
#[derive(Clone)]
pub struct CertStore(Store);

// ===== impl CertStoreBuilder =====

impl CertStoreBuilder {
    fn parse_cert<'c, C>(
        mut self,
        cert: C,
        parser: fn(CertificateInput<'c>) -> Result<CertificateDer<'static>>,
    ) -> Self
    where
        C: Into<CertificateInput<'c>>,
    {
        if self.error.is_none() {
            match parser(cert.into()) {
                Ok(der) => self.certs.push(der),
                Err(err) => self.error = Some(err),
            }
        }
        self
    }

    fn parse_certs<'c, I>(
        mut self,
        certs: I,
        parser: fn(CertificateInput<'c>) -> Result<CertificateDer<'static>>,
    ) -> Self
    where
        I: IntoIterator,
        I::Item: Into<CertificateInput<'c>>,
    {
        if self.error.is_none()
            && let Err(err) = collect_certs(certs, parser, &mut self.certs)
        {
            self.error = Some(err);
        }
        self
    }

    /// Adds a DER-encoded certificate to the certificate store.
    #[inline]
    pub fn add_der_cert<'c, C>(self, cert: C) -> Self
    where
        C: Into<CertificateInput<'c>>,
    {
        self.parse_cert(cert, parse_der_cert)
    }

    /// Adds a PEM-encoded certificate to the certificate store.
    #[inline]
    pub fn add_pem_cert<'c, C>(self, cert: C) -> Self
    where
        C: Into<CertificateInput<'c>>,
    {
        self.parse_cert(cert, parse_pem_cert)
    }

    /// Adds multiple DER-encoded certificates to the certificate store.
    #[inline]
    pub fn add_der_certs<'c, I>(self, certs: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<CertificateInput<'c>>,
    {
        self.parse_certs(certs, parse_der_cert)
    }

    /// Adds multiple PEM-encoded certificates to the certificate store.
    #[inline]
    pub fn add_pem_certs<'c, I>(self, certs: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<CertificateInput<'c>>,
    {
        self.parse_certs(certs, parse_pem_cert)
    }

    /// Adds a PEM-encoded certificate stack to the certificate store.
    pub fn add_stack_pem_certs<C>(mut self, certs: C) -> Self
    where
        C: AsRef<[u8]>,
    {
        if self.error.is_none() {
            let result = Certificate::stack_from_pem(certs.as_ref())
                .and_then(|certs| collect_certs(certs, parse_der_cert, &mut self.certs));
            if let Err(err) = result {
                self.error = Some(err);
            }
        }
        self
    }

    /// Load certificates from their default locations.
    ///
    /// These locations are read from the `SSL_CERT_FILE` and `SSL_CERT_DIR`
    /// environment variables if present, or defaults specified at OpenSSL
    /// build time otherwise.
    pub fn set_default_paths(mut self) -> Self {
        self.default_paths = true;
        self
    }

    /// Requires peer certificates to be issued for `host`, a DNS name or IP address.
    ///
    /// The check runs during chain verification and does not depend on the request URI, so a
    /// server dialed by IP address can be verified against the DNS name in its certificate.
    /// The subject common name is never used as a fallback.
    ///
    /// Use it with [`ClientBuilder::tls_verify_hostname(false)`]. Otherwise the URI host is checked
    /// as well: a host of the same kind replaces this requirement, and one of the other kind must
    /// match too. A mismatch can reject a connection only when
    /// [`ClientBuilder::tls_verify`](crate::ClientBuilder::tls_verify) is enabled.
    ///
    /// [`ClientBuilder::tls_verify_hostname(false)`]: crate::ClientBuilder::tls_verify_hostname
    pub fn verify_host<H>(mut self, host: H) -> Self
    where
        H: AsRef<str>,
    {
        if self.error.is_none() {
            let host = host.as_ref();
            match host.parse::<IpAddr>() {
                Ok(ip) => self.verify_ip = Some(ip),
                Err(_) => match DnsName::try_from(host.to_owned()) {
                    Ok(dns) => self.verify_dns = Some(dns),
                    Err(err) => self.error = Some(Error::builder(err)),
                },
            }
        }
        self
    }

    /// Constructs the [`CertStore`].
    ///
    /// This method finalizes the builder and constructs the [`CertStore`]
    /// containing all the added certificates.
    pub fn build(self) -> Result<CertStore> {
        if let Some(err) = self.error {
            return Err(err);
        }

        if self.default_paths {
            let mut builder = X509StoreBuilder::new().map_err(Error::builder)?;
            builder.set_default_paths().map_err(Error::tls)?;
            for der in &self.certs {
                let cert = X509::from_der(der.as_ref()).map_err(Error::tls)?;
                builder.add_cert(cert).map_err(Error::tls)?;
            }
            if self.verify_dns.is_some() || self.verify_ip.is_some() {
                let param = builder.verify_param_mut();
                param.set_hostflags(X509CheckFlags::NEVER_CHECK_SUBJECT);
                if let Some(ip) = self.verify_ip {
                    param.set_ip(ip).map_err(Error::tls)?;
                }
                if let Some(ref dns) = self.verify_dns {
                    param.set_host(dns.as_ref()).map_err(Error::tls)?;
                }
            }
            return Ok(CertStore(Store::Boring(Arc::new(builder.build()))));
        }

        let mut anchors = Vec::with_capacity(self.certs.len());
        for der in &self.certs {
            let anchor = webpki::anchor_from_trusted_cert(der)
                .map_err(Error::tls)?
                .to_owned();
            anchors.push(anchor);
        }

        Ok(CertStore(Store::WebPki(Arc::new(WebPkiStore::new(
            anchors,
            self.verify_dns,
            self.verify_ip,
        )))))
    }
}

// ===== impl CertStore =====

impl CertStore {
    pub(in crate::tls) fn configure(&self, builder: &mut SslContextBuilder) {
        match &self.0 {
            Store::WebPki(verifier) => {
                let verifier = verifier.clone();
                builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
                    verifier.verify(ssl)
                });
            }
            Store::Boring(store) => {
                builder.set_cert_store_ref(store);
                builder.set_verify(SslVerifyMode::PEER);
            }
        }
    }

    /// Creates a new [`CertStoreBuilder`].
    #[inline]
    pub fn builder() -> CertStoreBuilder {
        CertStoreBuilder {
            certs: Vec::new(),
            default_paths: false,
            verify_dns: None,
            verify_ip: None,
            error: None,
        }
    }

    /// Creates a new [`CertStore`] from a collection of DER-encoded certificates.
    #[inline]
    pub fn from_der_certs<'c, C>(certs: C) -> Result<CertStore>
    where
        C: IntoIterator,
        C::Item: Into<CertificateInput<'c>>,
    {
        parse_anchors(certs, parse_der_anchor).map(|anchors| {
            CertStore(Store::WebPki(Arc::new(WebPkiStore::new(
                anchors, None, None,
            ))))
        })
    }

    /// Creates a new [`CertStore`] from a collection of PEM-encoded certificates.
    #[inline]
    pub fn from_pem_certs<'c, C>(certs: C) -> Result<CertStore>
    where
        C: IntoIterator,
        C::Item: Into<CertificateInput<'c>>,
    {
        parse_anchors(certs, parse_pem_anchor).map(|anchors| {
            CertStore(Store::WebPki(Arc::new(WebPkiStore::new(
                anchors, None, None,
            ))))
        })
    }

    /// Creates a new [`CertStore`] from a PEM-encoded certificate stack.
    #[inline]
    pub fn from_pem_stack<C>(certs: C) -> Result<CertStore>
    where
        C: AsRef<[u8]>,
    {
        parse_anchors_from_pem_stack(certs).map(|anchors| {
            CertStore(Store::WebPki(Arc::new(WebPkiStore::new(
                anchors, None, None,
            ))))
        })
    }
}
