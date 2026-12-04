//! Middleware for the client.

pub mod client;
pub mod config;
pub mod redirect;
pub mod retry;
pub mod timeout;

cfg_select! {
    any(
        feature = "gzip",
        feature = "zstd",
        feature = "brotli",
        feature = "deflate"
    ) => {
        pub mod decoder;

        pub(super) use tower_http::decompression::DecompressionBody as MaybeDecompressionBody;

        pub(super) use self::decoder::Decompression as MaybeDecompression;
        use self::decoder::{HopService, hop_layer};
    }
    _ => {
        pub(super) type MaybeDecompression<S> = S;
        pub(super) type MaybeDecompressionBody<B> = B;
        type HopService<S> = S;

        fn hop_layer<B>(_: &mut http::Request<B>) -> tower::layer::util::Identity {
            tower::layer::util::Identity::new()
        }
    }
}
