//! HTTP protocol and version selection shared by clients, requests, pools, and TLS.

use std::{cmp::Ordering, fmt};

use crate::config::impl_request_config_value;

/// An HTTP protocol version.
///
/// [`Version::default()`] is [`Version::HTTP_11`]. Leave the request version unset
/// to use the client's version settings.
///
/// [`http::Version`] converts into [`Version`] via [`From`]. Unsupported versions (such as
/// [`Version::HTTP_09`] or versions whose Cargo feature is disabled) are rejected when preparing
/// a request.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Version(Option<http::Version>);

impl Version {
    /// Negotiates HTTP/2 through TLS ALPN, otherwise uses HTTP/1.
    /// Nonempty TLS ALPN options are preserved; otherwise `h2, http/1.1` is offered.
    /// Cleartext connections use HTTP/1.
    pub(crate) const AUTO: Self = Self(None);

    /// `HTTP/0.9`
    pub const HTTP_09: Self = Self(Some(http::Version::HTTP_09));

    /// `HTTP/1.0`
    pub const HTTP_10: Self = Self(Some(http::Version::HTTP_10));

    /// `HTTP/1.1`
    pub const HTTP_11: Self = Self(Some(http::Version::HTTP_11));

    /// `HTTP/2.0`
    pub const HTTP_2: Self = Self(Some(http::Version::HTTP_2));

    /// `HTTP/3.0`
    pub const HTTP_3: Self = Self(Some(http::Version::HTTP_3));

    /// Returns `true` if this version is supported under the enabled Cargo features.
    #[inline]
    #[must_use]
    pub(crate) const fn is_supported(self) -> bool {
        match self.0 {
            None | Some(http::Version::HTTP_10 | http::Version::HTTP_11) => true,
            #[cfg(feature = "http2")]
            Some(http::Version::HTTP_2) => true,
            #[cfg(feature = "http3")]
            Some(http::Version::HTTP_3) => true,
            _ => false,
        }
    }

    /// Returns `true` for fixed HTTP/1.0 or HTTP/1.1 selections.
    #[cfg(any(feature = "http2", feature = "http3"))]
    #[inline]
    #[must_use]
    pub(crate) const fn is_http1(self) -> bool {
        matches!(
            self.0,
            Some(http::Version::HTTP_10 | http::Version::HTTP_11)
        )
    }

    /// Normalizes minor HTTP/1 versions so HTTP/1.0 and HTTP/1.1 share one connection pool group.
    #[inline]
    #[must_use]
    pub(crate) const fn for_pool(self) -> Self {
        match self.0 {
            Some(http::Version::HTTP_10) => Self::HTTP_11,
            _ => self,
        }
    }

    /// Returns the inner [`http::Version`] for fixed selections, or `None` for [`Self::AUTO`].
    #[inline]
    #[must_use]
    pub(crate) const fn into_inner(self) -> Option<http::Version> {
        self.0
    }
}

impl Default for Version {
    #[inline]
    fn default() -> Self {
        Self::HTTP_11
    }
}

impl fmt::Debug for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(version) => fmt::Debug::fmt(&version, f),
            None => f.write_str("AUTO"),
        }
    }
}

impl PartialEq<http::Version> for Version {
    #[inline]
    fn eq(&self, other: &http::Version) -> bool {
        self.0 == Some(*other)
    }
}

impl PartialEq<Version> for http::Version {
    #[inline]
    fn eq(&self, other: &Version) -> bool {
        other == self
    }
}

impl PartialOrd<http::Version> for Version {
    #[inline]
    fn partial_cmp(&self, other: &http::Version) -> Option<Ordering> {
        self.0.partial_cmp(&Some(*other))
    }
}

impl PartialOrd<Version> for http::Version {
    #[inline]
    fn partial_cmp(&self, other: &Version) -> Option<Ordering> {
        Some(*self).partial_cmp(&other.0)
    }
}

impl From<http::Version> for Version {
    #[inline]
    fn from(version: http::Version) -> Self {
        Self(Some(version))
    }
}

impl_request_config_value!(Version);
