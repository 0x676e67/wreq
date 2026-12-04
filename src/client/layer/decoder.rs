//! Middleware for decoding

use std::task::{Context, Poll};

use futures_util::{TryFutureExt, future::MapOk};
use http::{
    HeaderValue, Request, Response, StatusCode,
    header::{ACCEPT_ENCODING, CONTENT_ENCODING, Entry, RANGE},
};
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

/// Builds response decompression middleware with the client's default encodings.
#[derive(Clone)]
pub struct DecompressionLayer {
    accept: AcceptEncoding,
}

/// Negotiates encodings per request and decodes complete responses.
#[derive(Clone)]
pub struct Decompression<S> {
    inner: S,
    accept: AcceptEncoding,
}

/// The automatic Accept-Encoding value for each hop of a request.
#[derive(Clone, Default)]
pub struct NegotiatedEncoding(Option<HeaderValue>);

/// Encoding header values held while tower-http wraps a partial response body.
#[derive(Clone)]
struct PartialContentEncoding(Vec<HeaderValue>);

type MapResponse<F, B> = MapOk<F, fn(Response<B>) -> Response<B>>;

// ===== impl AcceptEncoding =====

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
    fn decoder<S>(&self, service: S) -> decompression::Decompression<S> {
        let mut decoder = decompression::Decompression::new(service)
            .no_br()
            .no_deflate()
            .no_gzip()
            .no_zstd();

        #[cfg(feature = "gzip")]
        {
            decoder = decoder.gzip(self.gzip);
        }

        #[cfg(feature = "deflate")]
        {
            decoder = decoder.deflate(self.deflate);
        }

        #[cfg(feature = "brotli")]
        {
            decoder = decoder.br(self.brotli);
        }

        #[cfg(feature = "zstd")]
        {
            decoder = decoder.zstd(self.zstd);
        }

        decoder
    }
}

impl_request_config_value!(AcceptEncoding);

// ===== impl NegotiatedEncoding =====

impl NegotiatedEncoding {
    pub(crate) fn for_request<B>(req: &mut Request<B>) -> Self {
        req.extensions_mut().remove::<Self>().unwrap_or_default()
    }
}

impl<B> MakeHeaderValue<Request<B>> for NegotiatedEncoding {
    fn make_header_value(&mut self, req: &Request<B>) -> Option<HeaderValue> {
        if self.0.is_some() && req.headers().contains_key(RANGE) {
            // Byte ranges apply to the encoded representation (RFC 9110 section 14.1.2).
            Some(HeaderValue::from_static("identity"))
        } else {
            self.0.clone()
        }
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
        Decompression {
            inner: service,
            accept: self.accept.clone(),
        }
    }
}

// ===== impl Decompression =====

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for Decompression<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ResBody: Body,
{
    type Response = Response<DecompressionBody<ResBody>>;
    type Error = S::Error;
    type Future =
        MapResponse<ResponseFuture<MapResponse<S::Future, ResBody>>, DecompressionBody<ResBody>>;

    #[inline(always)]
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        // tower-http generates its offer only when Accept-Encoding is absent. Keep the
        // complete header map when the caller supplied one or more values for that field.
        let mut explicit_headers = req
            .headers()
            .contains_key(ACCEPT_ENCODING)
            .then(|| std::mem::take(req.headers_mut()));
        let accept = RequestConfig::<AcceptEncoding>::get(req.extensions()).unwrap_or(&self.accept);
        let service = tower::service_fn(|mut req: Request<ReqBody>| {
            let encoding = req.headers_mut().remove(ACCEPT_ENCODING);
            if let Some(headers) = explicit_headers.take() {
                *req.headers_mut() = headers;
            }
            if let Some(value) = encoding {
                req.extensions_mut().insert(NegotiatedEncoding(Some(value)));
            } else {
                req.extensions_mut().remove::<NegotiatedEncoding>();
            }
            self.inner
                .call(req)
                .map_ok(hide_partial_content_encoding::<ResBody> as fn(_) -> _)
        });
        accept
            .decoder(service)
            .call(req)
            .map_ok(restore_partial_content_encoding::<DecompressionBody<ResBody>> as fn(_) -> _)
    }
}

fn hide_partial_content_encoding<B>(mut response: Response<B>) -> Response<B> {
    // tower-http uses Content-Encoding alone to decide whether to decode a response.
    // Byte ranges refer to encoded bytes: https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.2
    if response.status() == StatusCode::PARTIAL_CONTENT
        && let Entry::Occupied(entry) = response.headers_mut().entry(CONTENT_ENCODING)
    {
        let (_, values) = entry.remove_entry_mult();
        let encoding = PartialContentEncoding(values.collect());
        response.extensions_mut().insert(encoding);
    }
    response
}

fn restore_partial_content_encoding<B>(mut response: Response<B>) -> Response<B> {
    if response.status() == StatusCode::PARTIAL_CONTENT
        && let Some(encoding) = response.extensions_mut().remove::<PartialContentEncoding>()
    {
        for value in encoding.0 {
            response.headers_mut().append(CONTENT_ENCODING, value);
        }
    }
    response
}
