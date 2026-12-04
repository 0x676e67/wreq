//! Response decoding and per-hop encoding negotiation.

use std::{
    future::{self, Future},
    mem,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use http::{HeaderValue, Request, Response, StatusCode, header::RANGE};
use http_body::Body;
use pin_project_lite::pin_project;
use tower::{Layer, Service, service_fn};
use tower_http::{
    decompression::{self, DecompressionBody},
    set_header::MakeHeaderValue,
};

use crate::config::RequestConfig;

/// The content codings enabled for a request and its response.
#[derive(Clone, Copy)]
pub(crate) struct AcceptEncoding {
    pub(crate) gzip: bool,
    pub(crate) deflate: bool,
    pub(crate) brotli: bool,
    pub(crate) zstd: bool,
}

/// Builds the response decoder with the client's encoding settings.
#[derive(Clone)]
pub struct DecompressionLayer {
    accept: AcceptEncoding,
}

/// Decodes the final response using the request's encoding settings.
#[derive(Clone)]
pub struct Decompression<S> {
    inner: S,
    accept: AcceptEncoding,
}

pin_project! {
    /// Selects the response decoder after the final status is known.
    pub struct ResponseFuture<F> {
        #[pin]
        inner: F,
        accept: AcceptEncoding,
    }
}

// ===== impl AcceptEncoding =====

impl Default for AcceptEncoding {
    fn default() -> Self {
        Self {
            gzip: cfg!(feature = "gzip"),
            deflate: cfg!(feature = "deflate"),
            brotli: cfg!(feature = "brotli"),
            zstd: cfg!(feature = "zstd"),
        }
    }
}

impl AcceptEncoding {
    fn decoder<S>(self, service: S, partial: bool) -> decompression::Decompression<S> {
        let mut decoder = decompression::Decompression::new(service);
        // Byte ranges are offsets into the encoded representation.
        // https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.2
        if partial || !self.gzip {
            decoder = decoder.no_gzip();
        }
        if partial || !self.deflate {
            decoder = decoder.no_deflate();
        }
        if partial || !self.brotli {
            decoder = decoder.no_br();
        }
        if partial || !self.zstd {
            decoder = decoder.no_zstd();
        }
        decoder
    }

    fn as_str(self) -> Option<&'static str> {
        Some(match (self.gzip, self.deflate, self.brotli, self.zstd) {
            (false, false, false, false) => return None,
            (false, false, false, true) => "zstd",
            (false, false, true, false) => "br",
            (false, false, true, true) => "br, zstd",
            (false, true, false, false) => "deflate",
            (false, true, false, true) => "deflate, zstd",
            (false, true, true, false) => "deflate, br",
            (false, true, true, true) => "deflate, br, zstd",
            (true, false, false, false) => "gzip",
            (true, false, false, true) => "gzip, zstd",
            (true, false, true, false) => "gzip, br",
            (true, false, true, true) => "gzip, br, zstd",
            (true, true, false, false) => "gzip, deflate",
            (true, true, false, true) => "gzip, deflate, zstd",
            (true, true, true, false) => "gzip, deflate, br",
            (true, true, true, true) => "gzip, deflate, br, zstd",
        })
    }
}

impl_request_config_value!(AcceptEncoding);

impl<B> MakeHeaderValue<Request<B>> for AcceptEncoding {
    fn make_header_value(&mut self, req: &Request<B>) -> Option<HeaderValue> {
        let offer = RequestConfig::<Self>::get(req.extensions())?.as_str()?;
        let value = if req.headers().contains_key(RANGE) {
            "identity"
        } else {
            offer
        };
        Some(HeaderValue::from_static(value))
    }
}

// ===== impl DecompressionLayer =====

impl DecompressionLayer {
    pub fn new(accept: AcceptEncoding) -> Self {
        Self { accept }
    }
}

impl<S> Layer<S> for DecompressionLayer {
    type Service = Decompression<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Decompression {
            inner,
            accept: self.accept,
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
    type Future = ResponseFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let accept = *RequestConfig::<AcceptEncoding>::get_mut(req.extensions_mut())
            .get_or_insert(self.accept);
        ResponseFuture {
            inner: self.inner.call(req),
            accept,
        }
    }
}

// ===== impl ResponseFuture =====

impl<F, B, E> Future for ResponseFuture<F>
where
    F: Future<Output = Result<Response<B>, E>>,
    B: Body,
{
    type Output = Result<Response<DecompressionBody<B>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let response = ready!(this.inner.poll(cx))?;
        if response.status() != StatusCode::PARTIAL_CONTENT {
            let service =
                service_fn(|req: Request<Response<B>>| future::ready(Ok(req.into_body())));
            let mut decoder = this.accept.decoder(service, false);
            return pin!(decoder.call(Request::new(response))).poll(cx);
        }

        // With all codecs disabled, tower-http looks up Accept-Encoding without inserting it.
        let mut req = Request::new(response);
        *req.headers_mut() = mem::take(req.body_mut().headers_mut());
        let service = service_fn(|req: Request<Response<B>>| {
            let (parts, mut response) = req.into_parts();
            *response.headers_mut() = parts.headers;
            future::ready(Ok(response))
        });
        let mut decoder = this.accept.decoder(service, true);
        pin!(decoder.call(req)).poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::AcceptEncoding;

    #[test]
    fn offers_use_chromium_order() {
        for mask in 0..16 {
            let accept = AcceptEncoding {
                gzip: mask & 1 != 0,
                deflate: mask & 2 != 0,
                brotli: mask & 4 != 0,
                zstd: mask & 8 != 0,
            };
            let expected = ["gzip", "deflate", "br", "zstd"]
                .into_iter()
                .enumerate()
                .filter_map(|(bit, name)| (mask & (1 << bit) != 0).then_some(name))
                .collect::<Vec<_>>()
                .join(", ");
            assert_eq!(
                accept.as_str(),
                (!expected.is_empty()).then_some(expected.as_str())
            );
        }
    }
}
