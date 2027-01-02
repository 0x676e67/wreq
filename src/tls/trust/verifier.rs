use std::{net::IpAddr, sync::LazyLock};

use btls::{
    error::ErrorStack,
    ex_data::Index,
    ssl::{Ssl, SslAlert, SslRef, SslVerifyError},
};
use rustls_pki_types::{CertificateDer, DnsName, ServerName, TrustAnchor, UnixTime};
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage};

/// Per-connection hostname verification target stored in `Ssl` ex-data.
pub(in crate::tls) enum VerifyTarget {
    SkipHostname,
    Host(Box<str>),
}

/// Returns the `Ssl` ex-data index holding [`VerifyTarget`].
pub(in crate::tls) fn verify_target_index() -> Result<Index<Ssl, VerifyTarget>, ErrorStack> {
    static IDX: LazyLock<Result<Index<Ssl, VerifyTarget>, ErrorStack>> =
        LazyLock::new(Ssl::new_ex_index);
    IDX.clone()
}

/// Stateless lock-free Web PKI trust store backed by `rustls-webpki` (`aws-lc-rs`).
pub(super) struct WebPkiStore {
    anchors: Vec<TrustAnchor<'static>>,
    verify_dns: Option<DnsName<'static>>,
    verify_ip: Option<IpAddr>,
}

impl WebPkiStore {
    pub(super) fn new(
        anchors: Vec<TrustAnchor<'static>>,
        verify_dns: Option<DnsName<'static>>,
        verify_ip: Option<IpAddr>,
    ) -> Self {
        Self {
            anchors,
            verify_dns,
            verify_ip,
        }
    }

    pub(super) fn verify(&self, ssl: &SslRef) -> Result<(), SslVerifyError> {
        if ssl.is_server() {
            return Err(SslVerifyError::Invalid(SslAlert::INTERNAL_ERROR));
        }

        let target = verify_target_index()
            .ok()
            .and_then(|idx| ssl.ex_data(idx))
            .ok_or(SslVerifyError::Invalid(SslAlert::INTERNAL_ERROR))?;

        let chain = ssl
            .peer_cert_chain()
            .filter(|chain| !chain.is_empty())
            .ok_or(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))?;

        let mut ders = Vec::with_capacity(chain.len());
        for cert in chain {
            let der = cert
                .to_der()
                .map_err(|_| SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))?;
            ders.push(CertificateDer::from(der));
        }

        let Some((leaf_der, intermediates)) = ders.split_first() else {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        };

        let end_entity = EndEntityCert::try_from(leaf_der).map_err(|err| map_verify_error(&err))?;

        end_entity
            .verify_for_usage(
                ALL_VERIFICATION_ALGS,
                &self.anchors,
                intermediates,
                UnixTime::now(),
                KeyUsage::server_auth(),
                None,
                None,
            )
            .map_err(|err| map_verify_error(&err))?;

        let mut dns: Option<DnsName<'_>> = self.verify_dns.as_ref().map(DnsName::borrow);
        let mut ip: Option<IpAddr> = self.verify_ip;

        match target {
            VerifyTarget::SkipHostname => {}
            VerifyTarget::Host(host) => match ServerName::try_from(host.as_ref()) {
                Ok(ServerName::DnsName(name)) => dns = Some(name),
                Ok(ServerName::IpAddress(addr)) => ip = Some(addr.into()),
                _ => return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE)),
            },
        }

        if let Some(ech_name) = ssl.get_ech_name_override().filter(|name| !name.is_empty()) {
            let ech_str = std::str::from_utf8(ech_name)
                .map_err(|_| SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))?;
            let ech_dns = DnsName::try_from(ech_str)
                .map_err(|_| SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))?;
            dns = Some(ech_dns);
        }

        if let Some(name) = dns {
            end_entity
                .verify_is_valid_for_subject_name(&ServerName::DnsName(name))
                .map_err(|err| map_verify_error(&err))?;
        }
        if let Some(addr) = ip {
            end_entity
                .verify_is_valid_for_subject_name(&ServerName::IpAddress(addr.into()))
                .map_err(|err| map_verify_error(&err))?;
        }

        Ok(())
    }
}

fn map_verify_error(err: &webpki::Error) -> SslVerifyError {
    let alert = match err {
        webpki::Error::CertExpired { .. } | webpki::Error::CertNotValidYet { .. } => {
            SslAlert::CERTIFICATE_EXPIRED
        }
        webpki::Error::CertRevoked => SslAlert::CERTIFICATE_REVOKED,
        webpki::Error::UnknownIssuer => SslAlert::UNKNOWN_CA,
        webpki::Error::UnsupportedCertVersion
        | webpki::Error::UnsupportedCriticalExtension
        | webpki::Error::UnsupportedSignatureAlgorithmContext(_)
        | webpki::Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => {
            SslAlert::UNSUPPORTED_CERTIFICATE
        }
        _ => SslAlert::BAD_CERTIFICATE,
    };
    SslVerifyError::Invalid(alert)
}

#[cfg(test)]
mod tests {
    use std::{
        cell::RefCell,
        collections::VecDeque,
        io::{self, Read, Write},
        rc::Rc,
    };

    use btls::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::{PKey, Private},
        ssl::{
            HandshakeError, MidHandshakeSslStream, SslAcceptor, SslConnector, SslMethod, SslStream,
        },
        x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
    };

    use super::*;
    use crate::tls::trust::CertStore;

    #[derive(Clone, Debug)]
    struct PipeEnd {
        rx: Rc<RefCell<VecDeque<u8>>>,
        tx: Rc<RefCell<VecDeque<u8>>>,
    }

    impl PipeEnd {
        fn pair() -> (Self, Self) {
            let a_to_b = Rc::new(RefCell::new(VecDeque::new()));
            let b_to_a = Rc::new(RefCell::new(VecDeque::new()));
            (
                Self {
                    rx: b_to_a.clone(),
                    tx: a_to_b.clone(),
                },
                Self {
                    rx: a_to_b,
                    tx: b_to_a,
                },
            )
        }
    }

    impl Read for PipeEnd {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut rx = self.rx.borrow_mut();
            if rx.is_empty() {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let n = buf.len().min(rx.len());
            for slot in &mut buf[..n] {
                *slot = rx.pop_front().unwrap();
            }
            Ok(n)
        }
    }

    impl Write for PipeEnd {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx.borrow_mut().extend(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn self_signed(
        curve: Nid,
        digest: MessageDigest,
        dns_name: &str,
        not_before: &Asn1Time,
        not_after: &Asn1Time,
    ) -> (X509, PKey<Private>) {
        let group = EcGroup::from_curve_name(curve).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "aws-lc webpki test")
            .unwrap();
        let name = name.build();

        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.set_not_before(not_before).unwrap();
        builder.set_not_after(not_after).unwrap();
        let san = SubjectAlternativeName::new()
            .dns(dns_name)
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(&san).unwrap();
        builder.sign(&key, digest).unwrap();

        (builder.build(), key)
    }

    fn acceptor(cert: &X509, key: &PKey<Private>) -> SslAcceptor {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(cert).unwrap();
        acceptor.set_private_key(key).unwrap();
        acceptor.build()
    }

    fn connector(store: &CertStore) -> SslConnector {
        let mut builder = SslConnector::bare_builder(SslMethod::tls()).unwrap();
        store.configure(&mut builder);
        builder.build()
    }

    fn handshake(
        client: &SslConnector,
        server: &SslAcceptor,
        host: &str,
        verify_hostname: bool,
        target: Option<VerifyTarget>,
    ) -> Result<SslStream<PipeEnd>, String> {
        let (client_io, server_io) = PipeEnd::pair();
        let mut cfg = client.configure().unwrap();
        cfg.set_verify_hostname(verify_hostname);
        if let Some(target) = target {
            cfg.set_ex_data(verify_target_index().unwrap(), target);
        }

        let mut client_hs: Result<SslStream<PipeEnd>, MidHandshakeSslStream<PipeEnd>> =
            Err(cfg.setup_connect(host, client_io).unwrap());
        let mut server_hs: Result<SslStream<PipeEnd>, MidHandshakeSslStream<PipeEnd>> =
            Err(server.setup_accept(server_io).unwrap());

        for _ in 0..32 {
            if let Err(mid) = client_hs {
                client_hs = match mid.handshake() {
                    Ok(stream) => Ok(stream),
                    Err(HandshakeError::WouldBlock(mid)) => Err(mid),
                    Err(err) => return Err(format!("{err:?}")),
                };
            }
            if let Err(mid) = server_hs {
                server_hs = match mid.handshake() {
                    Ok(stream) => Ok(stream),
                    Err(HandshakeError::WouldBlock(mid)) => Err(mid),
                    Err(err) => return Err(format!("server: {err:?}")),
                };
            }
            if client_hs.is_ok() && server_hs.is_ok() {
                return Ok(client_hs.ok().unwrap());
            }
        }
        Err("handshake did not finish".to_owned())
    }

    #[test]
    fn webpki_aws_lc_handshake_and_fallback() {
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(1).unwrap();
        let (cert, key) = self_signed(
            Nid::SECP384R1,
            MessageDigest::sha384(),
            "awslc.test",
            &not_before,
            &not_after,
        );
        let server = acceptor(&cert, &key);
        let der = cert.to_der().unwrap();
        let store = CertStore::from_der_certs([der.as_slice()]).unwrap();
        let conn = connector(&store);

        let stream = handshake(
            &conn,
            &server,
            "awslc.test",
            true,
            Some(VerifyTarget::Host("awslc.test".into())),
        )
        .unwrap();
        assert!(stream.ssl().verify_result().is_ok());

        let err = handshake(
            &conn,
            &server,
            "other.test",
            true,
            Some(VerifyTarget::Host("other.test".into())),
        )
        .unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");

        handshake(
            &conn,
            &server,
            "other.test",
            false,
            Some(VerifyTarget::SkipHostname),
        )
        .unwrap();

        let err = handshake(&conn, &server, "awslc.test", true, None).unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");

        let past_start = Asn1Time::from_unix(1_000_000_000).unwrap();
        let past_end = Asn1Time::from_unix(1_000_003_600).unwrap();
        let (expired_cert, expired_key) = self_signed(
            Nid::X9_62_PRIME256V1,
            MessageDigest::sha256(),
            "expired.test",
            &past_start,
            &past_end,
        );
        let expired_store =
            CertStore::from_der_certs([expired_cert.to_der().unwrap().as_slice()]).unwrap();
        let err = handshake(
            &connector(&expired_store),
            &acceptor(&expired_cert, &expired_key),
            "expired.test",
            true,
            Some(VerifyTarget::Host("expired.test".into())),
        )
        .unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");

        let default_paths_store = CertStore::builder()
            .add_der_cert(der.as_slice())
            .set_default_paths()
            .build()
            .unwrap();
        handshake(
            &connector(&default_paths_store),
            &server,
            "awslc.test",
            true,
            None,
        )
        .unwrap();
    }
}
