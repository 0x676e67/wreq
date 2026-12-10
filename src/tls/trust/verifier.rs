use std::{
    collections::{HashSet, VecDeque},
    net::IpAddr,
    sync::LazyLock,
};

use btls::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, EcPoint},
    error::ErrorStack,
    ex_data::Index,
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    rsa::{Padding, Rsa},
    sha::Sha256,
    sign::{RsaPssSaltlen, Verifier},
    ssl::{Ssl, SslAlert, SslRef, SslVerifyError},
};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, DnsName, InvalidSignature, ServerName,
    SignatureVerificationAlgorithm, TrustAnchor, UnixTime, alg_id,
};
use webpki::{EndEntityCert, KeyUsage};

use crate::sync::RwLock;

const SIG_CACHE_SHARDS: usize = 16;
const SIG_CACHE_SHARD_CAPACITY: usize = 128;
const MIN_RSA_BITS: u32 = 2048;
const MAX_RSA_BITS: u32 = 8192;

// RFC 4055 §5: implementations must accept RSA PKCS#1 AlgorithmIdentifiers with absent NULL params.
const RSA_PKCS1_SHA256_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
]);
const RSA_PKCS1_SHA384_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
]);
const RSA_PKCS1_SHA512_ABSENT_PARAMS_ID: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
]);

// RFC 8410 §4: SubjectPublicKeyInfo DER prefix for a 32-byte Ed25519 public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

static SIG_CACHE: LazyLock<SignatureCache> = LazyLock::new(SignatureCache::new);

static SUPPORTED_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[
    &BoringAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P256,
        signature_alg_id: alg_id::ECDSA_SHA256,
        kind: VerifyKind::Ecdsa {
            curve: Nid::X9_62_PRIME256V1,
            digest: MessageDigest::sha256,
        },
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P384,
        signature_alg_id: alg_id::ECDSA_SHA384,
        kind: VerifyKind::Ecdsa {
            curve: Nid::SECP384R1,
            digest: MessageDigest::sha384,
        },
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PKCS1_SHA256,
        kind: VerifyKind::RsaPkcs1(MessageDigest::sha256),
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PKCS1_SHA384,
        kind: VerifyKind::RsaPkcs1(MessageDigest::sha384),
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PKCS1_SHA512,
        kind: VerifyKind::RsaPkcs1(MessageDigest::sha512),
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PSS_SHA256,
        kind: VerifyKind::RsaPss(MessageDigest::sha256),
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PSS_SHA384,
        kind: VerifyKind::RsaPss(MessageDigest::sha384),
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: alg_id::RSA_PSS_SHA512,
        kind: VerifyKind::RsaPss(MessageDigest::sha512),
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::ED25519,
        signature_alg_id: alg_id::ED25519,
        kind: VerifyKind::Ed25519,
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P521,
        signature_alg_id: alg_id::ECDSA_SHA512,
        kind: VerifyKind::Ecdsa {
            curve: Nid::SECP521R1,
            digest: MessageDigest::sha512,
        },
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P256,
        signature_alg_id: alg_id::ECDSA_SHA384,
        kind: VerifyKind::Ecdsa {
            curve: Nid::X9_62_PRIME256V1,
            digest: MessageDigest::sha384,
        },
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P256,
        signature_alg_id: alg_id::ECDSA_SHA512,
        kind: VerifyKind::Ecdsa {
            curve: Nid::X9_62_PRIME256V1,
            digest: MessageDigest::sha512,
        },
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P384,
        signature_alg_id: alg_id::ECDSA_SHA256,
        kind: VerifyKind::Ecdsa {
            curve: Nid::SECP384R1,
            digest: MessageDigest::sha256,
        },
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P384,
        signature_alg_id: alg_id::ECDSA_SHA512,
        kind: VerifyKind::Ecdsa {
            curve: Nid::SECP384R1,
            digest: MessageDigest::sha512,
        },
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P521,
        signature_alg_id: alg_id::ECDSA_SHA256,
        kind: VerifyKind::Ecdsa {
            curve: Nid::SECP521R1,
            digest: MessageDigest::sha256,
        },
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::ECDSA_P521,
        signature_alg_id: alg_id::ECDSA_SHA384,
        kind: VerifyKind::Ecdsa {
            curve: Nid::SECP521R1,
            digest: MessageDigest::sha384,
        },
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: RSA_PKCS1_SHA256_ABSENT_PARAMS_ID,
        kind: VerifyKind::RsaPkcs1(MessageDigest::sha256),
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: RSA_PKCS1_SHA384_ABSENT_PARAMS_ID,
        kind: VerifyKind::RsaPkcs1(MessageDigest::sha384),
    },
    &BoringAlgorithm {
        public_key_alg_id: alg_id::RSA_ENCRYPTION,
        signature_alg_id: RSA_PKCS1_SHA512_ABSENT_PARAMS_ID,
        kind: VerifyKind::RsaPkcs1(MessageDigest::sha512),
    },
];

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

/// Lock-free Web PKI trust store backed by `rustls-webpki` and BoringSSL signature verification.
pub(super) struct WebPkiStore {
    anchors: Vec<TrustAnchor<'static>>,
    verify_dns: Option<DnsName<'static>>,
    verify_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Copy)]
enum VerifyKind {
    Ecdsa {
        curve: Nid,
        digest: fn() -> MessageDigest,
    },
    RsaPkcs1(fn() -> MessageDigest),
    RsaPss(fn() -> MessageDigest),
    Ed25519,
}

#[derive(Debug)]
struct BoringAlgorithm {
    public_key_alg_id: AlgorithmIdentifier,
    signature_alg_id: AlgorithmIdentifier,
    kind: VerifyKind,
}

/// Bounded sharded cache of mathematically valid certificate signatures.
///
/// Entries depend only on `(alg, public_key, message, signature)` and never on
/// clock, hostname, ECH, or trust store membership; path building, expiry, and
/// subject name checks still run fresh via `rustls-webpki` on every handshake.
struct SignatureCache {
    shards: [RwLock<Shard>; SIG_CACHE_SHARDS],
    #[cfg(test)]
    hits: std::sync::atomic::AtomicUsize,
}

#[derive(Default)]
struct Shard {
    entries: HashSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

// ===== impl WebPkiStore =====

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
                SUPPORTED_ALGS,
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

// ===== impl BoringAlgorithm =====

impl BoringAlgorithm {
    fn verify_uncached(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let ok = match self.kind {
            VerifyKind::Ecdsa { curve, digest } => {
                // RFC 5480 §2.2: only compressed (0x02/0x03) or uncompressed (0x04) SEC1 points.
                if !matches!(public_key.first(), Some(0x02..=0x04)) {
                    return Err(InvalidSignature);
                }
                let group = EcGroup::from_curve_name(curve).map_err(|_| InvalidSignature)?;
                let mut ctx = BigNumContext::new().map_err(|_| InvalidSignature)?;
                let point = EcPoint::from_bytes(&group, public_key, &mut ctx)
                    .map_err(|_| InvalidSignature)?;
                let ec_key =
                    EcKey::from_public_key(&group, &point).map_err(|_| InvalidSignature)?;
                ec_key.check_key().map_err(|_| InvalidSignature)?;
                let pkey = PKey::from_ec_key(ec_key).map_err(|_| InvalidSignature)?;
                let mut verifier = Verifier::new(digest(), &pkey).map_err(|_| InvalidSignature)?;
                verifier
                    .verify_oneshot(signature, message)
                    .map_err(|_| InvalidSignature)?
            }
            VerifyKind::RsaPkcs1(digest) => {
                let pkey = parse_rsa_public_key(public_key)?;
                let mut verifier = Verifier::new(digest(), &pkey).map_err(|_| InvalidSignature)?;
                verifier
                    .set_rsa_padding(Padding::PKCS1)
                    .map_err(|_| InvalidSignature)?;
                verifier
                    .verify_oneshot(signature, message)
                    .map_err(|_| InvalidSignature)?
            }
            VerifyKind::RsaPss(digest) => {
                let pkey = parse_rsa_public_key(public_key)?;
                let md = digest();
                let mut verifier = Verifier::new(md, &pkey).map_err(|_| InvalidSignature)?;
                verifier
                    .set_rsa_padding(Padding::PKCS1_PSS)
                    .map_err(|_| InvalidSignature)?;
                verifier.set_rsa_mgf1_md(md).map_err(|_| InvalidSignature)?;
                verifier
                    .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                    .map_err(|_| InvalidSignature)?;
                verifier
                    .verify_oneshot(signature, message)
                    .map_err(|_| InvalidSignature)?
            }
            VerifyKind::Ed25519 => {
                if public_key.len() != 32 {
                    return Err(InvalidSignature);
                }
                let mut spki = [0u8; 44];
                spki[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
                spki[12..].copy_from_slice(public_key);
                let pkey = PKey::public_key_from_der(&spki).map_err(|_| InvalidSignature)?;
                let mut verifier =
                    Verifier::new_without_digest(&pkey).map_err(|_| InvalidSignature)?;
                verifier
                    .verify_oneshot(signature, message)
                    .map_err(|_| InvalidSignature)?
            }
        };

        ok.then_some(()).ok_or(InvalidSignature)
    }
}

impl SignatureVerificationAlgorithm for BoringAlgorithm {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key_alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_alg_id
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = sig_cache_key(self, public_key, message, signature);
        if SIG_CACHE.contains(&key) {
            return Ok(());
        }

        self.verify_uncached(public_key, message, signature)?;
        SIG_CACHE.insert(key);
        Ok(())
    }
}

// ===== impl SignatureCache =====

impl SignatureCache {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::default()),
            #[cfg(test)]
            hits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[inline]
    fn shard(&self, key: &[u8; 32]) -> &RwLock<Shard> {
        const { assert!(SIG_CACHE_SHARDS.is_power_of_two()) };
        &self.shards[(key[0] as usize) & (SIG_CACHE_SHARDS - 1)]
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        let hit = self.shard(key).read().entries.contains(key);
        #[cfg(test)]
        if hit {
            self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        hit
    }

    fn insert(&self, key: [u8; 32]) {
        let mut shard = self.shard(&key).write();
        if shard.entries.insert(key) {
            if shard.order.len() >= SIG_CACHE_SHARD_CAPACITY
                && let Some(oldest) = shard.order.pop_front()
            {
                shard.entries.remove(&oldest);
            }
            shard.order.push_back(key);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.read().entries.len())
            .sum()
    }

    #[cfg(test)]
    fn hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }
}

fn parse_rsa_public_key(public_key: &[u8]) -> Result<PKey<btls::pkey::Public>, InvalidSignature> {
    let rsa = Rsa::public_key_from_der_pkcs1(public_key).map_err(|_| InvalidSignature)?;
    let bits = u32::try_from(rsa.n().num_bits()).map_err(|_| InvalidSignature)?;
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(InvalidSignature);
    }
    PKey::from_rsa(rsa).map_err(|_| InvalidSignature)
}

fn sig_cache_key(
    alg: &BoringAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for field in [
        alg.public_key_alg_id.as_ref(),
        alg.signature_alg_id.as_ref(),
        public_key,
        message,
        signature,
    ] {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher.finish()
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
        pkey::{Id, Private},
        sign::Signer,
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
        name.append_entry_by_nid(Nid::COMMONNAME, "webpki test")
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
    fn signature_cache_bounded_fifo_eviction() {
        let cache = SignatureCache::new();
        let make_key = |id: u16| {
            let mut key = [0u8; 32];
            key[1..3].copy_from_slice(&id.to_le_bytes());
            key
        };

        for i in 0..SIG_CACHE_SHARD_CAPACITY as u16 {
            cache.insert(make_key(i));
        }
        assert_eq!(cache.len(), SIG_CACHE_SHARD_CAPACITY);
        assert!(cache.contains(&make_key(0)));

        // Re-inserting an existing key must not evict another entry.
        cache.insert(make_key(0));
        assert_eq!(cache.len(), SIG_CACHE_SHARD_CAPACITY);
        assert!(cache.contains(&make_key(1)));

        // Inserting a new key into a full shard evicts the oldest entry (key 0).
        let extra = make_key(SIG_CACHE_SHARD_CAPACITY as u16);
        cache.insert(extra);
        assert_eq!(cache.len(), SIG_CACHE_SHARD_CAPACITY);
        assert!(!cache.contains(&make_key(0)));
        assert!(cache.contains(&extra));
    }

    #[test]
    fn boring_algorithms_verify_and_cache() {
        let msg = b"webpki boring signature verification test payload";

        // RSA PKCS#1 + RSA-PSS (2048-bit).
        let rsa = Rsa::generate(2048).unwrap();
        let rsa_pub = rsa.public_key_to_der_pkcs1().unwrap();
        let rsa_pkey = PKey::from_rsa(rsa).unwrap();

        let mut pkcs1_signer = Signer::new(MessageDigest::sha256(), &rsa_pkey).unwrap();
        pkcs1_signer.set_rsa_padding(Padding::PKCS1).unwrap();
        let pkcs1_sig = pkcs1_signer.sign_oneshot_to_vec(msg).unwrap();

        let pkcs1_alg = SUPPORTED_ALGS
            .iter()
            .find(|a| {
                a.public_key_alg_id() == alg_id::RSA_ENCRYPTION
                    && a.signature_alg_id() == alg_id::RSA_PKCS1_SHA256
            })
            .unwrap();
        let hits_before = SIG_CACHE.hits();
        pkcs1_alg
            .verify_signature(&rsa_pub, msg, &pkcs1_sig)
            .unwrap();
        pkcs1_alg
            .verify_signature(&rsa_pub, msg, &pkcs1_sig)
            .unwrap();
        assert!(SIG_CACHE.hits() > hits_before);
        assert!(
            pkcs1_alg
                .verify_signature(&rsa_pub, b"tampered", &pkcs1_sig)
                .is_err()
        );

        let mut pss_signer = Signer::new(MessageDigest::sha256(), &rsa_pkey).unwrap();
        pss_signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        pss_signer.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
        pss_signer
            .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
            .unwrap();
        let pss_sig = pss_signer.sign_oneshot_to_vec(msg).unwrap();

        let pss_alg = SUPPORTED_ALGS
            .iter()
            .find(|a| {
                a.public_key_alg_id() == alg_id::RSA_ENCRYPTION
                    && a.signature_alg_id() == alg_id::RSA_PSS_SHA256
            })
            .unwrap();
        pss_alg.verify_signature(&rsa_pub, msg, &pss_sig).unwrap();
        // Cross-algorithm confusion must fail.
        assert!(pkcs1_alg.verify_signature(&rsa_pub, msg, &pss_sig).is_err());
        assert!(pss_alg.verify_signature(&rsa_pub, msg, &pkcs1_sig).is_err());

        // Weak 1024-bit RSA key must be rejected.
        let weak_rsa = Rsa::generate(1024).unwrap();
        let weak_pub = weak_rsa.public_key_to_der_pkcs1().unwrap();
        let weak_pkey = PKey::from_rsa(weak_rsa).unwrap();
        let mut weak_signer = Signer::new(MessageDigest::sha256(), &weak_pkey).unwrap();
        let weak_sig = weak_signer.sign_oneshot_to_vec(msg).unwrap();
        assert!(
            pkcs1_alg
                .verify_signature(&weak_pub, msg, &weak_sig)
                .is_err()
        );

        // Ed25519.
        let ed_key = PKey::generate(Id::ED25519).unwrap();
        let mut ed_pub = [0u8; 32];
        ed_key.raw_public_key(&mut ed_pub).unwrap();
        let mut ed_signer = Signer::new_without_digest(&ed_key).unwrap();
        let ed_sig = ed_signer.sign_oneshot_to_vec(msg).unwrap();

        let ed_alg = SUPPORTED_ALGS
            .iter()
            .find(|a| a.signature_alg_id() == alg_id::ED25519)
            .unwrap();
        ed_alg.verify_signature(&ed_pub, msg, &ed_sig).unwrap();
        assert!(
            ed_alg
                .verify_signature(&ed_pub, b"tampered", &ed_sig)
                .is_err()
        );
    }

    #[test]
    fn webpki_handshake_verifies_caches_signatures_and_enforces_fresh_checks() {
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(1).unwrap();
        let (cert, key) = self_signed(
            Nid::SECP384R1,
            MessageDigest::sha384(),
            "webpki.test",
            &not_before,
            &not_after,
        );
        let server = acceptor(&cert, &key);
        let der = cert.to_der().unwrap();
        let store = CertStore::from_der_certs([der.as_slice()]).unwrap();

        let conn_a = connector(&store);
        let conn_b = connector(&store);

        let hits_before = SIG_CACHE.hits();
        let s1 = handshake(
            &conn_a,
            &server,
            "webpki.test",
            true,
            Some(VerifyTarget::Host("webpki.test".into())),
        )
        .unwrap();
        assert!(s1.ssl().verify_result().is_ok());
        assert!(s1.ssl().peer_certificate().is_some());

        // Second handshake on a separate connector hits the pure signature cache.
        let s2 = handshake(
            &conn_b,
            &server,
            "webpki.test",
            true,
            Some(VerifyTarget::Host("webpki.test".into())),
        )
        .unwrap();
        assert!(s2.ssl().verify_result().is_ok());
        assert!(SIG_CACHE.hits() > hits_before);

        // Wrong hostname still fails even though the certificate's signature is cached.
        let err = handshake(
            &conn_b,
            &server,
            "other.test",
            true,
            Some(VerifyTarget::Host("other.test".into())),
        )
        .unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");

        // SkipHostname succeeds while keeping chain verification active.
        handshake(
            &conn_b,
            &server,
            "other.test",
            false,
            Some(VerifyTarget::SkipHostname),
        )
        .unwrap();

        // Missing VerifyTarget fails closed.
        let err = handshake(&conn_a, &server, "webpki.test", true, None).unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");

        // Different CertStore without this root rejects even though the signature is cached.
        let empty_store = CertStore::builder().build().unwrap();
        let conn_empty = connector(&empty_store);
        let err = handshake(
            &conn_empty,
            &server,
            "webpki.test",
            true,
            Some(VerifyTarget::Host("webpki.test".into())),
        )
        .unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");

        // Expired certificate is rejected even when trusted as an anchor.
        let past_start = Asn1Time::from_unix(1_000_000_000).unwrap();
        let past_end = Asn1Time::from_unix(1_000_003_600).unwrap();
        let (expired_cert, expired_key) = self_signed(
            Nid::X9_62_PRIME256V1,
            MessageDigest::sha256(),
            "expired.test",
            &past_start,
            &past_end,
        );
        let expired_server = acceptor(&expired_cert, &expired_key);
        let expired_store =
            CertStore::from_der_certs([expired_cert.to_der().unwrap().as_slice()]).unwrap();
        let err = handshake(
            &connector(&expired_store),
            &expired_server,
            "expired.test",
            true,
            Some(VerifyTarget::Host("expired.test".into())),
        )
        .unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");

        // Bundled root bundles parse cleanly into WebPki anchors without dropping roots.
        #[cfg(feature = "webpki-roots")]
        {
            let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS;
            let anchors = crate::tls::trust::parse::parse_anchors(
                roots.iter().map(AsRef::as_ref),
                crate::tls::trust::parse::parse_der_anchor,
            )
            .unwrap();
            assert_eq!(anchors.len(), roots.len());
        }
        #[cfg(feature = "chromium-roots")]
        {
            let roots = chromium_roots::TLS_SERVER_ROOT_CERTS;
            let anchors = crate::tls::trust::parse::parse_anchors(
                roots.iter().map(AsRef::as_ref),
                crate::tls::trust::parse::parse_der_anchor,
            )
            .unwrap();
            assert_eq!(anchors.len(), roots.len());
        }

        // `set_default_paths()` falls back to BoringSSL X509Store while preserving added certs.
        let default_paths_store = CertStore::builder()
            .add_der_cert(der.as_slice())
            .set_default_paths()
            .build()
            .unwrap();
        handshake(
            &connector(&default_paths_store),
            &server,
            "webpki.test",
            true,
            None,
        )
        .unwrap();
    }
}
