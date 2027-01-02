use rustls_pki_types::{CertificateDer, TrustAnchor};

use super::{Certificate, CertificateInput};
use crate::{Error, Result};

pub fn parse_der_cert(input: CertificateInput<'_>) -> Result<CertificateDer<'static>> {
    match input {
        CertificateInput::Raw(raw) => {
            let der = CertificateDer::from(raw);
            webpki::anchor_from_trusted_cert(&der).map_err(Error::tls)?;
            Ok(der.into_owned())
        }
        CertificateInput::Parsed(cert) => cert.to_der().map(CertificateDer::from),
    }
}

pub fn parse_pem_cert(input: CertificateInput<'_>) -> Result<CertificateDer<'static>> {
    match input {
        CertificateInput::Raw(raw) => Certificate::from_pem(raw)?
            .to_der()
            .map(CertificateDer::from),
        CertificateInput::Parsed(cert) => cert.to_der().map(CertificateDer::from),
    }
}

pub fn parse_der_anchor(input: CertificateInput<'_>) -> Result<TrustAnchor<'static>> {
    match input {
        CertificateInput::Raw(raw) => webpki::anchor_from_trusted_cert(&CertificateDer::from(raw))
            .map(|anchor| anchor.to_owned())
            .map_err(Error::tls),
        CertificateInput::Parsed(cert) => {
            let der = CertificateDer::from(cert.to_der()?);
            webpki::anchor_from_trusted_cert(&der)
                .map(|anchor| anchor.to_owned())
                .map_err(Error::tls)
        }
    }
}

pub fn parse_pem_anchor(input: CertificateInput<'_>) -> Result<TrustAnchor<'static>> {
    let der = parse_pem_cert(input)?;
    webpki::anchor_from_trusted_cert(&der)
        .map(|anchor| anchor.to_owned())
        .map_err(Error::tls)
}

pub fn collect_certs<'c, I>(
    certs: I,
    parser: fn(CertificateInput<'c>) -> Result<CertificateDer<'static>>,
    out: &mut Vec<CertificateDer<'static>>,
) -> Result<()>
where
    I: IntoIterator,
    I::Item: Into<CertificateInput<'c>>,
{
    let mut valid_count = 0;
    let mut invalid_count = 0;
    for input in certs {
        match parser(input.into()) {
            Ok(der) => {
                out.push(der);
                valid_count += 1;
            }
            Err(_err) => {
                invalid_count += 1;
                warn!("tls failed to parse certificate: {:?}", _err);
            }
        }
    }

    if valid_count == 0 && invalid_count > 0 {
        return Err(Error::builder("invalid certificate"));
    }

    Ok(())
}

pub fn parse_anchors<'c, I>(
    certs: I,
    parser: fn(CertificateInput<'c>) -> Result<TrustAnchor<'static>>,
) -> Result<Vec<TrustAnchor<'static>>>
where
    I: IntoIterator,
    I::Item: Into<CertificateInput<'c>>,
{
    let mut anchors = Vec::new();
    let mut invalid_count = 0;
    for input in certs {
        match parser(input.into()) {
            Ok(anchor) => anchors.push(anchor),
            Err(_err) => {
                invalid_count += 1;
                warn!("tls failed to parse certificate: {:?}", _err);
            }
        }
    }

    if anchors.is_empty() && invalid_count > 0 {
        return Err(Error::builder("invalid certificate"));
    }

    Ok(anchors)
}

pub fn parse_anchors_from_pem_stack<C>(certs: C) -> Result<Vec<TrustAnchor<'static>>>
where
    C: AsRef<[u8]>,
{
    let certs = Certificate::stack_from_pem(certs.as_ref())?;
    parse_anchors(certs, parse_der_anchor)
}
