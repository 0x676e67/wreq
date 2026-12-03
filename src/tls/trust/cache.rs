use std::{
    collections::HashMap,
    sync::LazyLock,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use btls::{
    asn1::{Asn1Time, Asn1TimeRef},
    error::ErrorStack,
    ex_data::Index,
    hash::MessageDigest,
    sha::Sha256,
    ssl::{Ssl, SslRef, SslVerifyError},
    stack::StackRef,
    x509::X509,
};

use crate::sync::RwLock;

const SHARDS: usize = 16;
const SHARD_CAPACITY: usize = 64;
const CACHE_TTL_SECS: i64 = 300;
const CACHE_TTL: Duration = Duration::from_secs(CACHE_TTL_SECS as u64);

/// Per-connection hostname verification target attached to `Ssl` ex-data.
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

/// Sharded, bounded cache of verified peer certificate chains scoped to one [`super::CertStore`].
pub(in crate::tls) struct VerifyCache {
    shards: [RwLock<HashMap<[u8; 32], CacheEntry>>; SHARDS],
    #[cfg(test)]
    hits: std::sync::atomic::AtomicUsize,
}

#[derive(Clone, Copy)]
struct CacheEntry {
    valid_from: i64,
    expires_at: i64,
    inserted_at: Instant,
}

// ===== impl VerifyCache =====

impl VerifyCache {
    pub(in crate::tls) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::default()),
            #[cfg(test)]
            hits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(in crate::tls) fn verify(&self, ssl: &SslRef) -> Result<(), SslVerifyError> {
        let Some((key, chain, now_wall, now_mono)) = Self::prepare(ssl) else {
            return ssl.verify_peer_cert_chain().map_err(Into::into);
        };

        if self.lookup(&key, now_wall, now_mono) {
            #[cfg(test)]
            self.hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }

        ssl.verify_peer_cert_chain()?;

        if let Some(entry) = CacheEntry::from_chain(chain, now_wall, now_mono) {
            self.insert(key, entry, now_wall, now_mono);
        }

        Ok(())
    }

    fn prepare(ssl: &SslRef) -> Option<([u8; 32], &StackRef<X509>, i64, Instant)> {
        if ssl.is_server() {
            return None;
        }

        let target = verify_target_index()
            .ok()
            .and_then(|idx| ssl.ex_data(idx))?;
        let chain = ssl.peer_cert_chain().filter(|chain| !chain.is_empty())?;
        let key = cache_key(ssl, target, chain)?;
        let now_wall = unix_secs()?;
        let now_mono = Instant::now();
        Some((key, chain, now_wall, now_mono))
    }

    #[inline]
    fn shard(&self, key: &[u8; 32]) -> &RwLock<HashMap<[u8; 32], CacheEntry>> {
        const { assert!(SHARDS.is_power_of_two()) };
        &self.shards[(key[0] as usize) & (SHARDS - 1)]
    }

    fn lookup(&self, key: &[u8; 32], now_wall: i64, now_mono: Instant) -> bool {
        let shard = self.shard(key).read();
        shard
            .get(key)
            .is_some_and(|entry| entry.is_valid(now_wall, now_mono))
    }

    fn insert(&self, key: [u8; 32], entry: CacheEntry, now_wall: i64, now_mono: Instant) {
        let mut shard = self.shard(&key).write();
        if shard.len() >= SHARD_CAPACITY && !shard.contains_key(&key) {
            shard.retain(|_, existing| existing.is_valid(now_wall, now_mono));
            if shard.len() >= SHARD_CAPACITY
                && let Some(&oldest) = shard
                    .iter()
                    .min_by_key(|(_, existing)| existing.inserted_at)
                    .map(|(k, _)| k)
            {
                shard.remove(&oldest);
            }
        }
        shard.insert(key, entry);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.shards.iter().map(|shard| shard.read().len()).sum()
    }

    #[cfg(test)]
    fn hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::Relaxed)
    }
}

// ===== impl CacheEntry =====

impl CacheEntry {
    fn from_chain(chain: &StackRef<X509>, verified_at: i64, inserted_at: Instant) -> Option<Self> {
        let (not_before, not_after) = chain_validity(chain)?;
        let valid_from = verified_at.max(not_before);
        let expires_at = not_after.min(verified_at.saturating_add(CACHE_TTL_SECS));
        (valid_from < expires_at).then_some(Self {
            valid_from,
            expires_at,
            inserted_at,
        })
    }

    fn is_valid(&self, now_wall: i64, now_mono: Instant) -> bool {
        now_wall >= self.valid_from
            && now_wall < self.expires_at
            && now_mono.saturating_duration_since(self.inserted_at) < CACHE_TTL
    }
}

fn cache_key(ssl: &SslRef, target: &VerifyTarget, chain: &StackRef<X509>) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();

    match target {
        VerifyTarget::SkipHostname => hasher.update(&[0]),
        VerifyTarget::Host(host) => {
            hasher.update(&[1]);
            hasher.update(&(host.len() as u64).to_le_bytes());
            hasher.update(host.as_bytes());
        }
    }

    match ssl.get_ech_name_override().filter(|name| !name.is_empty()) {
        None => hasher.update(&[0]),
        Some(name) => {
            hasher.update(&[1]);
            hasher.update(&(name.len() as u64).to_le_bytes());
            hasher.update(name);
        }
    }

    hasher.update(&(chain.len() as u64).to_le_bytes());
    for cert in chain {
        let digest = cert.digest(MessageDigest::sha256()).ok()?;
        hasher.update(&digest);
    }

    Some(hasher.finish())
}

fn unix_secs() -> Option<i64> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(elapsed.as_secs()).ok()
}

fn asn1_time_to_unix(time: &Asn1TimeRef) -> Option<i64> {
    static EPOCH: LazyLock<Option<Asn1Time>> = LazyLock::new(|| Asn1Time::from_unix(0).ok());
    let diff = EPOCH.as_ref()?.diff(time).ok()?;
    i64::from(diff.days)
        .checked_mul(86_400)?
        .checked_add(i64::from(diff.secs))
}

fn chain_validity(chain: &StackRef<X509>) -> Option<(i64, i64)> {
    if chain.is_empty() {
        return None;
    }

    let mut latest_not_before = i64::MIN;
    let mut earliest_not_after = i64::MAX;
    for cert in chain {
        latest_not_before = latest_not_before.max(asn1_time_to_unix(cert.not_before())?);
        earliest_not_after = earliest_not_after.min(asn1_time_to_unix(cert.not_after())?);
    }
    (latest_not_before < earliest_not_after).then_some((latest_not_before, earliest_not_after))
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
        bn::BigNum,
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::{PKey, Private},
        ssl::{
            HandshakeError, MidHandshakeSslStream, SslAcceptor, SslConnector, SslMethod, SslStream,
        },
        x509::{X509NameBuilder, extension::SubjectAlternativeName},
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

    fn self_signed(dns_name: &str) -> (X509, PKey<Private>) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "cache test")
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
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns(dns_name)
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(&san).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();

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
    fn cache_entry_expiry_clock_jump_and_bounded_eviction() {
        let cache = VerifyCache::new();
        let base_mono = Instant::now();
        let base_wall = 1_700_000_000;

        let make_key = |id: u8| {
            let mut key = [0u8; 32];
            key[1] = id;
            key
        };

        // Entry validity checks wall-clock window (including backward jumps) and monotonic TTL.
        let key0 = make_key(0);
        cache.insert(
            key0,
            CacheEntry {
                valid_from: base_wall,
                expires_at: base_wall + CACHE_TTL_SECS,
                inserted_at: base_mono,
            },
            base_wall,
            base_mono,
        );
        assert!(cache.lookup(&key0, base_wall, base_mono));
        assert!(cache.lookup(
            &key0,
            base_wall + CACHE_TTL_SECS - 1,
            base_mono + CACHE_TTL - Duration::from_secs(1),
        ));
        assert!(!cache.lookup(&key0, base_wall - 1, base_mono));
        assert!(!cache.lookup(&key0, base_wall + CACHE_TTL_SECS, base_mono));
        assert!(!cache.lookup(&key0, base_wall, base_mono + CACHE_TTL));

        // Fill shard 0 to capacity: key 1 expires soon, keys 2..SHARD_CAPACITY stay valid.
        let soon_mono = base_mono + Duration::from_secs(1);
        cache.insert(
            make_key(1),
            CacheEntry {
                valid_from: base_wall,
                expires_at: base_wall + 10,
                inserted_at: soon_mono,
            },
            base_wall,
            soon_mono,
        );
        for i in 2..SHARD_CAPACITY as u8 {
            let t = base_mono + Duration::from_secs(u64::from(i));
            cache.insert(
                make_key(i),
                CacheEntry {
                    valid_from: base_wall,
                    expires_at: base_wall + CACHE_TTL_SECS,
                    inserted_at: t,
                },
                base_wall,
                t,
            );
        }
        assert_eq!(cache.len(), SHARD_CAPACITY);

        // Updating an existing key at full capacity must not evict another entry.
        cache.insert(
            key0,
            CacheEntry {
                valid_from: base_wall,
                expires_at: base_wall + CACHE_TTL_SECS,
                inserted_at: base_mono + Duration::from_secs(100),
            },
            base_wall,
            base_mono + Duration::from_secs(100),
        );
        assert_eq!(cache.len(), SHARD_CAPACITY);
        assert!(cache.lookup(
            &make_key(2),
            base_wall,
            base_mono + Duration::from_secs(100)
        ));

        // After key 1 expires, inserting a new key purges key 1 instead of evicting valid key 2.
        let after_exp_wall = base_wall + 10;
        let after_exp_mono = base_mono + Duration::from_secs(101);
        cache.insert(
            make_key(200),
            CacheEntry {
                valid_from: after_exp_wall,
                expires_at: after_exp_wall + CACHE_TTL_SECS,
                inserted_at: after_exp_mono,
            },
            after_exp_wall,
            after_exp_mono,
        );
        assert_eq!(cache.len(), SHARD_CAPACITY);
        assert!(!cache.lookup(&make_key(1), after_exp_wall, after_exp_mono));
        assert!(cache.lookup(&make_key(2), after_exp_wall, after_exp_mono));

        // When all entries in the shard are valid, the oldest entry (key 2) is evicted.
        let next_mono = base_mono + Duration::from_secs(102);
        cache.insert(
            make_key(201),
            CacheEntry {
                valid_from: after_exp_wall,
                expires_at: after_exp_wall + CACHE_TTL_SECS,
                inserted_at: next_mono,
            },
            after_exp_wall,
            next_mono,
        );
        assert_eq!(cache.len(), SHARD_CAPACITY);
        assert!(!cache.lookup(&make_key(2), after_exp_wall, next_mono));
        assert!(cache.lookup(&make_key(201), after_exp_wall, next_mono));
    }

    #[test]
    fn cert_store_cache_hits_and_isolation() {
        let (cert, key) = self_signed("cache.test");
        let server = acceptor(&cert, &key);
        let store = CertStore::builder()
            .add_der_cert(cert.to_der().unwrap().as_slice())
            .build()
            .unwrap();

        // Two separate connectors sharing one CertStore share cached verification results.
        let conn_a = connector(&store);
        let conn_b = connector(&store);
        assert_eq!(store.cache().len(), 0);
        assert_eq!(store.cache().hits(), 0);

        handshake(
            &conn_a,
            &server,
            "cache.test",
            true,
            Some(VerifyTarget::Host("cache.test".into())),
        )
        .unwrap();
        assert_eq!(store.cache().len(), 1);
        assert_eq!(store.cache().hits(), 0);

        let hit = handshake(
            &conn_b,
            &server,
            "cache.test",
            true,
            Some(VerifyTarget::Host("cache.test".into())),
        )
        .unwrap();
        assert!(hit.ssl().verify_result().is_ok());
        assert!(hit.ssl().peer_certificate().is_some());
        assert_eq!(store.cache().len(), 1);
        assert_eq!(store.cache().hits(), 1);

        // Wrong hostname fails and is neither served from cache nor cached.
        let err = handshake(
            &conn_b,
            &server,
            "other.test",
            true,
            Some(VerifyTarget::Host("other.test".into())),
        )
        .unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");
        assert_eq!(store.cache().len(), 1);
        assert_eq!(store.cache().hits(), 1);

        // SkipHostname uses a distinct key from Host(...).
        handshake(
            &conn_a,
            &server,
            "other.test",
            false,
            Some(VerifyTarget::SkipHostname),
        )
        .unwrap();
        assert_eq!(store.cache().len(), 2);
        assert_eq!(store.cache().hits(), 1);

        handshake(
            &conn_b,
            &server,
            "other.test",
            false,
            Some(VerifyTarget::SkipHostname),
        )
        .unwrap();
        assert_eq!(store.cache().len(), 2);
        assert_eq!(store.cache().hits(), 2);

        // Missing VerifyTarget fails closed by bypassing the cache.
        handshake(&conn_a, &server, "cache.test", true, None).unwrap();
        assert_eq!(store.cache().len(), 2);
        assert_eq!(store.cache().hits(), 2);

        // Untrusted server certificate with the same SAN still fails.
        let (other_cert, other_key) = self_signed("cache.test");
        let other_server = acceptor(&other_cert, &other_key);
        let err = handshake(
            &conn_a,
            &other_server,
            "cache.test",
            true,
            Some(VerifyTarget::Host("cache.test".into())),
        )
        .unwrap_err();
        assert!(err.contains("CERTIFICATE_VERIFY_FAILED"), "{err}");
        assert_eq!(store.cache().len(), 2);
        assert_eq!(store.cache().hits(), 2);

        // Separate CertStore instances keep independent caches.
        let separate_store = CertStore::builder()
            .add_der_cert(cert.to_der().unwrap().as_slice())
            .build()
            .unwrap();
        let conn_c = connector(&separate_store);
        handshake(
            &conn_c,
            &server,
            "cache.test",
            true,
            Some(VerifyTarget::Host("cache.test".into())),
        )
        .unwrap();
        assert_eq!(separate_store.cache().len(), 1);
        assert_eq!(separate_store.cache().hits(), 0);
    }
}
