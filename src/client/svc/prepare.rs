//! Request validation, upgrade planning, and pool key freezing before dispatch.

use http::Method;
use http_body::Body as _;

use super::super::{
    error::{self, ErrorKind},
    upgrade,
};
use crate::{
    Body, Version,
    config::{ConnectConfig, RequestConfig},
    conn,
    ext::UriExt,
    reuse,
};

/// Validated connection request and pool keys extracted once before dispatch.
pub(super) struct Prepared {
    pub(super) request: conn::Request<ConnectConfig>,
    pub(super) upgrade: upgrade::Plan,
    pub(super) key: Option<reuse::Key>,
}

impl Prepared {
    /// Validates `request` and freezes its pool key and connection config before dispatch.
    ///
    /// Redirect hops and user-level retries pass through here again.
    pub(super) fn prepare(
        request: &mut http::Request<Body>,
        version: &RequestConfig<Version>,
        config: &RequestConfig<ConnectConfig>,
    ) -> Result<Self, error::Error> {
        // Reject unsupported wire versions and HTTP/1.0 CONNECT (RFC 9110 §9.3.6):
        // https://www.rfc-editor.org/rfc/rfc9110#section-9.3.6
        match request.version() {
            http::Version::HTTP_10 if request.method() == Method::CONNECT => {
                warn!("CONNECT is not allowed for HTTP/1.0");
                return Err(error::Error::from_kind(
                    ErrorKind::UserUnsupportedRequestMethod,
                ));
            }
            http::Version::HTTP_10 | http::Version::HTTP_11 => {}
            #[cfg(feature = "http2")]
            http::Version::HTTP_2 => {}
            #[cfg(feature = "http3")]
            http::Version::HTTP_3 => {}
            _unsupported => {
                warn!("Request has unsupported version: {:?}", _unsupported);
                return Err(error::Error::from_kind(ErrorKind::UserUnsupportedVersion));
            }
        }

        // Strip URI userinfo before taking the origin (RFC 9110 §4.2.4):
        // https://www.rfc-editor.org/rfc/rfc9110#section-4.2.4
        if request
            .uri()
            .authority()
            .is_some_and(|authority| authority.as_str().contains('@'))
        {
            request.uri_mut().set_userinfo("", None);
        }

        // Extract per-request upgrade and version overrides before building the connection request.
        let extensions = request.extensions_mut();
        let upgrade = RequestConfig::<upgrade::Upgrade>::default().remove(extensions);
        let requested = version.remove(extensions);

        // HTTP/1 and adaptive upgrades bypass the pool with a dedicated HTTP/1 connection.
        let dedicated = match upgrade {
            Some(ref upgrade) => {
                upgrade.validate_request(request.method(), request.version(), requested)?
            }
            None => false,
        };

        // Resolve the request override or client default for adaptive probing and dispatch.
        let is_https = request.uri().is_https();
        #[cfg(feature = "http2")]
        let requested = match requested {
            // A request-level HTTPS preference negotiates unless the client requires HTTP/2.
            Some(Version::HTTP_2) if is_https && version.as_ref() != Some(&Version::HTTP_2) => {
                Some(Version::AUTO)
            }
            other => other,
        };
        let probe = requested
            .or_else(|| version.as_ref().copied())
            .unwrap_or(Version::AUTO);

        // Dedicated upgrades dial HTTP/1.1 while keeping `probe` for adaptive pool lookup.
        let version = if dedicated { Version::HTTP_11 } else { probe };

        // Reject versions disabled at compile time or unsupported on the wire (e.g. HTTP/0.9).
        if !version.is_supported() {
            warn!("Request has unsupported version: {:?}", version);
            return Err(error::Error::from_kind(ErrorKind::UserUnsupportedVersion));
        }

        // Re-check HTTP/1.0 CONNECT after applying `Version::HTTP_10` config overrides.
        if (version == Version::HTTP_10 || requested == Some(Version::HTTP_10))
            && request.method() == Method::CONNECT
        {
            warn!("CONNECT is not allowed for HTTP/1.0");
            return Err(error::Error::from_kind(
                ErrorKind::UserUnsupportedRequestMethod,
            ));
        }

        // Normalize the request target to its scheme://authority origin for dialing and pooling.
        let uri = request.uri();
        let origin = uri.origin().map_err(|source| {
            debug!("Client requires absolute-form URIs, received: {uri:?}");
            error::Error::new(ErrorKind::UserAbsoluteUriRequired, source)
        })?;

        // HTTP/3 has no cleartext form; an https-to-http redirect also ends here (RFC 9114 §3.1):
        // https://www.rfc-editor.org/rfc/rfc9114#section-3.1
        #[cfg(feature = "http3")]
        if version == Version::HTTP_3 && !is_https {
            warn!("HTTP/3 requires an https URI");
            return Err(error::Error::from_kind(ErrorKind::UserUnsupportedVersion)
                .with_context("HTTP/3 requires an https URI"));
        }

        // Snapshot body emptiness before dispatch; Extended CONNECT only accepts empty bodies.
        let empty_body = request.body().is_end_stream();

        // Sync the wire version for explicit HTTP/1 or Auto overrides before dispatch;
        // multiplexed connections overwrite it in `dispatch::reconcile`.
        match requested {
            Some(Version::AUTO | Version::HTTP_11) => {
                *request.version_mut() = http::Version::HTTP_11;
            }
            Some(Version::HTTP_10) => *request.version_mut() = http::Version::HTTP_10,
            None if version == Version::HTTP_10 => {
                *request.version_mut() = http::Version::HTTP_10;
            }
            _ => {}
        }

        // Merge per-request connection options over client defaults and freeze the pool key.
        let config = config
            .remove(request.extensions_mut())
            .unwrap_or_default()
            .with_base(config.as_ref());
        let request = conn::Request::new(origin, version, config);
        let key = (!dedicated).then(|| request.reuse_key(version));

        let upgrade =
            upgrade::Plan::new(upgrade, version, probe, is_https, empty_body, |version| {
                request.reuse_key(version)
            })?;

        Ok(Self {
            request,
            upgrade,
            key,
        })
    }
}
