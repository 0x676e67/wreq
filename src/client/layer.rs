//! Middleware for the client.

pub mod client;
pub mod config;
pub mod redirect;
pub mod retry;
pub mod timeout;

use tower::retry::Retry;

use self::{
    client::HttpClient, config::ConfigService, redirect::FollowRedirect, retry::RetryPolicy,
    timeout::Timeout,
};
use crate::{Body, conn::connector::Connector};

cfg_select! {
    any(
        feature = "gzip",
        feature = "zstd",
        feature = "brotli",
        feature = "deflate"
    ) => {
        pub mod decoder;

        use tower_http::set_header::SetRequestHeader;

        use self::decoder::{AcceptEncoding, Decompression};

        pub(super) type MaybeDecompressionBody<T> = tower_http::decompression::DecompressionBody<T>;
        pub(super) type ClientService = Timeout<
            ConfigService<
                Decompression<
                    Retry<
                        RetryPolicy,
                        FollowRedirect<
                            SetRequestHeader<HttpClient<Connector, Body>, AcceptEncoding>,
                        >,
                    >,
                >,
            >,
        >;
    }
    _ => {
        pub(super) type MaybeDecompressionBody<T> = T;
        pub(super) type ClientService =
            Timeout<ConfigService<Retry<RetryPolicy, FollowRedirect<HttpClient<Connector, Body>>>>>;
    }
}
