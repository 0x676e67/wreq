//! Response decoding and per-hop encoding negotiation.

use std::{
    future::{self, Future},
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use http::{
    HeaderValue, Request, Response, StatusCode,
    header::{ACCEPT_ENCODING, RANGE},
};
use http_body::Body;
use pin_project_lite::pin_project;
use tower::{Service, service_fn};
use tower_http::decompression::{self, DecompressionBody};

use crate::{Body as RequestBody, config::RequestConfig};

/// The content codings enabled for a request and its response.
#[derive(Clone, Copy)]
pub(crate) struct AcceptEncoding {
    pub(crate) gzip: bool,
    pub(crate) deflate: bool,
    pub(crate) brotli: bool,
    pub(crate) zstd: bool,
}

/// Decodes the final response using the request's encoding settings.
#[derive(Clone)]
pub struct Decompression<S> {
    inner: S,
    accept: AcceptEncoding,
}

/// The encoding offer selected for this logical request.
#[derive(Clone, Copy)]
pub(in crate::client) struct EncodingOffer(Option<&'static str>);

impl EncodingOffer {
    pub(in crate::client) fn apply(mut req: Request<RequestBody>) -> Request<RequestBody> {
        if let Some(Self(Some(offer))) = req.extensions_mut().remove::<Self>() {
            let headers = req.headers_mut();
            let value = if headers.contains_key(RANGE) {
                "identity"
            } else {
                offer
            };
            headers
                .entry(ACCEPT_ENCODING)
                .or_insert_with(|| HeaderValue::from_static(value));
        }
        req
    }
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
    fn decoder<S>(self, service: S, status: StatusCode) -> decompression::Decompression<S> {
        let mut decoder = decompression::Decompression::new(service);
        // Byte ranges are offsets into the encoded representation.
        // https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.2
        let partial = status == StatusCode::PARTIAL_CONTENT;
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
        // Chromium advertises the enabled codings in this order.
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

// ===== impl Decompression =====

impl<S> Decompression<S> {
    pub(in crate::client) fn new(inner: S, accept: AcceptEncoding) -> Self {
        Self { inner, accept }
    }
}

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
        let accept =
            RequestConfig::<AcceptEncoding>::remove(req.extensions_mut()).unwrap_or(self.accept);
        req.extensions_mut().insert(EncodingOffer(accept.as_str()));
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
        let service = service_fn(|req: Request<Response<B>>| future::ready(Ok(req.into_body())));
        let mut decoder = this.accept.decoder(service, response.status());
        pin!(decoder.call(Request::new(response))).poll(cx)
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
