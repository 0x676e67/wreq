//! HTTP protocol versions for requests and responses.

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
pub struct Version(http::Version);

impl Version {
    /// `HTTP/0.9`
    pub const HTTP_09: Self = Self(http::Version::HTTP_09);

    /// `HTTP/1.0`
    pub const HTTP_10: Self = Self(http::Version::HTTP_10);

    /// `HTTP/1.1`
    pub const HTTP_11: Self = Self(http::Version::HTTP_11);

    /// `HTTP/2.0`
    pub const HTTP_2: Self = Self(http::Version::HTTP_2);

    /// `HTTP/3.0`
    pub const HTTP_3: Self = Self(http::Version::HTTP_3);

    /// Returns the wire version.
    #[inline]
    #[must_use]
    pub(crate) const fn into_inner(self) -> http::Version {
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
        fmt::Debug::fmt(&self.0, f)
    }
}

impl PartialEq<http::Version> for Version {
    #[inline]
    fn eq(&self, other: &http::Version) -> bool {
        self.0 == *other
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
        self.0.partial_cmp(other)
    }
}

impl PartialOrd<Version> for http::Version {
    #[inline]
    fn partial_cmp(&self, other: &Version) -> Option<Ordering> {
        self.partial_cmp(&other.0)
    }
}

impl From<http::Version> for Version {
    #[inline]
    fn from(version: http::Version) -> Self {
        Self(version)
    }
}

impl_request_config_value!(Version);
