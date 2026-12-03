//! Middleware for decoding

use std::task::{Context, Poll};

use http::{HeaderValue, Request, Response, header::RANGE};
use http_body::Body;
use tower::{Layer, Service};
use tower_http::{
    decompression::{self, DecompressionBody, ResponseFuture},
    set_header::MakeHeaderValue,
};

use crate::config::RequestConfig;

/// Configuration for supported content-encoding algorithms.
///
/// `AcceptEncoding` controls which compression formats are enabled for decoding
/// response bodies. Each field corresponds to a specific algorithm and is only
/// available if the corresponding feature is enabled.
#[derive(Clone)]
pub(crate) struct AcceptEncoding {
    #[cfg(feature = "gzip")]
    pub(crate) gzip: bool,
    #[cfg(feature = "brotli")]
    pub(crate) brotli: bool,
    #[cfg(feature = "zstd")]
    pub(crate) zstd: bool,
    #[cfg(feature = "deflate")]
    pub(crate) deflate: bool,
}

/// Builds response decompression middleware for a client service.
///
/// `DecompressionLayer` stores the client's default [`AcceptEncoding`] configuration
/// and applies it when constructing a [`Decompression`] service.
#[derive(Clone)]
pub struct DecompressionLayer {
    accept: AcceptEncoding,
}

/// Negotiates response encodings and transparently decodes response bodies.
///
/// Before forwarding a request, `Decompression` applies request-specific
/// [`AcceptEncoding`] settings.
/// The wrapped `tower-http` service then advertises enabled encodings and decodes matching
/// responses.
#[derive(Clone)]
pub struct Decompression<S> {
    decoder: Option<decompression::Decompression<S>>,
}

// ===== AcceptEncoding =====

impl Default for AcceptEncoding {
    fn default() -> AcceptEncoding {
        AcceptEncoding {
            #[cfg(feature = "gzip")]
            gzip: true,
            #[cfg(feature = "brotli")]
            brotli: true,
            #[cfg(feature = "zstd")]
            zstd: true,
            #[cfg(feature = "deflate")]
            deflate: true,
        }
    }
}

impl AcceptEncoding {
    fn is_enabled(&self) -> bool {
        #[cfg(feature = "gzip")]
        if self.gzip {
            return true;
        }

        #[cfg(feature = "deflate")]
        if self.deflate {
            return true;
        }

        #[cfg(feature = "brotli")]
        if self.brotli {
            return true;
        }

        #[cfg(feature = "zstd")]
        if self.zstd {
            return true;
        }

        false
    }
}

impl_request_config_value!(AcceptEncoding);

impl<B> MakeHeaderValue<Request<B>> for AcceptEncoding {
    fn make_header_value(&mut self, req: &Request<B>) -> Option<HeaderValue> {
        if !req.headers().contains_key(RANGE) {
            return None;
        }

        // Byte ranges apply to the encoded representation, so request identity after the
        // hop's headers have been edited: https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.2
        let accept = RequestConfig::<Self>::get(req.extensions()).unwrap_or(self);
        accept
            .is_enabled()
            .then(|| HeaderValue::from_static("identity"))
    }
}

// ===== impl DecompressionLayer =====

impl DecompressionLayer {
    /// Creates a new [`DecompressionLayer`] with the specified [`AcceptEncoding`].
    #[inline(always)]
    pub fn new(accept: AcceptEncoding) -> Self {
        Self { accept }
    }
}

impl<S> Layer<S> for DecompressionLayer {
    type Service = Decompression<S>;

    #[inline(always)]
    fn layer(&self, service: S) -> Self::Service {
        let decoder = decompression::Decompression::new(service)
            .no_br()
            .no_deflate()
            .no_gzip()
            .no_zstd();
        Decompression {
            decoder: Some(Decompression::<S>::accept_in_place(decoder, &self.accept)),
        }
    }
}

// ===== impl Decompression =====

impl<S> Decompression<S> {
    const BUG_MSG: &str = "[BUG] Decompression service not initialized; bug in setup";

    fn accept_in_place(
        mut decoder: decompression::Decompression<S>,
        accept: &AcceptEncoding,
    ) -> decompression::Decompression<S> {
        #[cfg(feature = "gzip")]
        {
            decoder = decoder.gzip(accept.gzip);
        }

        #[cfg(feature = "deflate")]
        {
            decoder = decoder.deflate(accept.deflate);
        }

        #[cfg(feature = "brotli")]
        {
            decoder = decoder.br(accept.brotli);
        }

        #[cfg(feature = "zstd")]
        {
            decoder = decoder.zstd(accept.zstd);
        }

        decoder
    }
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for Decompression<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ReqBody: Body,
    ResBody: Body,
{
    type Response = Response<DecompressionBody<ResBody>>;
    type Error = S::Error;
    type Future = ResponseFuture<S::Future>;

    #[inline(always)]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.decoder.as_mut().expect(Self::BUG_MSG).poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        if let Some(accept_encoding) = RequestConfig::<AcceptEncoding>::get(req.extensions())
            && let Some(decoder) = self.decoder.take()
        {
            self.decoder
                .replace(Decompression::accept_in_place(decoder, accept_encoding));
        }

        self.decoder.as_mut().expect(Self::BUG_MSG).call(req)
    }
}
