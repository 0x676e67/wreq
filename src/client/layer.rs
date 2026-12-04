//! Middleware for the client.

pub mod client;
pub mod config;
pub mod redirect;
pub mod retry;
pub mod timeout;

use tower::retry::Retry;

use self::{redirect::FollowRedirect, retry::RetryPolicy};

cfg_select! {
    any(
        feature = "gzip",
        feature = "zstd",
        feature = "brotli",
        feature = "deflate"
    ) => {
        pub mod decoder;

        use http::Request;
        use tower::util::MapRequest;
        pub(super) use tower_http::decompression::DecompressionBody as MaybeDecompressionBody;

        use crate::Body;

        pub(super) type MaybeDecompression<S> = decoder::Decompression<
            Retry<RetryPolicy, FollowRedirect<MapRequest<S, fn(Request<Body>) -> Request<Body>>>>,
        >;
    }
    _ => {
        pub(super) type MaybeDecompression<S> = Retry<RetryPolicy, FollowRedirect<S>>;
        pub(super) type MaybeDecompressionBody<B> = B;
    }
}
