//! Response decoding and per-hop encoding negotiation.

use std::{
    future::{self, Future},
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use bytes::Bytes;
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
pub struct AcceptEncoding {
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
    pub(super) const NONE: Self = Self {
        gzip: false,
        deflate: false,
        brotli: false,
        zstd: false,
    };

    fn decoder<S>(self, service: S) -> decompression::Decompression<S> {
        let mut decoder = decompression::Decompression::new(service);
        if !self.gzip {
            decoder = decoder.no_gzip();
        }
        if !self.deflate {
            decoder = decoder.no_deflate();
        }
        if !self.brotli {
            decoder = decoder.no_br();
        }
        if !self.zstd {
            decoder = decoder.no_zstd();
        }
        decoder
    }
}

impl_request_config_value!(AcceptEncoding);

impl<B> MakeHeaderValue<Request<B>> for AcceptEncoding {
    fn make_header_value(&mut self, req: &Request<B>) -> Option<HeaderValue> {
        let mut names = [""; 4];
        let mut count = 0;
        for (enabled, name) in [
            (self.zstd, "zstd"),
            (self.gzip, "gzip"),
            (self.deflate, "deflate"),
            (self.brotli, "br"),
        ] {
            if enabled {
                names[count] = name;
                count += 1;
            }
        }
        match &names[..count] {
            [] => None,
            _ if req.headers().contains_key(RANGE) => Some(HeaderValue::from_static("identity")),
            [name] => Some(HeaderValue::from_static(name)),
            names => HeaderValue::from_maybe_shared(Bytes::from(names.join(", "))).ok(),
        }
    }
}

impl<S> Layer<S> for AcceptEncoding {
    type Service = Decompression<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Decompression {
            inner,
            accept: *self,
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
        let accept = RequestConfig::<AcceptEncoding>::get(req.extensions())
            .copied()
            .unwrap_or(self.accept);
        req.extensions_mut().insert(accept);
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
        // Byte ranges are offsets into the encoded representation.
        // https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.2
        let accept = if response.status() == StatusCode::PARTIAL_CONTENT {
            AcceptEncoding::NONE
        } else {
            *this.accept
        };
        // The inner service already has the response, so this poll only wraps its body.
        let service = service_fn(|req: Request<Response<B>>| future::ready(Ok(req.into_body())));
        pin!(accept.decoder(service).call(Request::new(response))).poll(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;

    #[tokio::test]
    async fn offers_use_comma_space_in_tower_http_order() {
        for mask in 0..16 {
            let mut accept = AcceptEncoding {
                zstd: cfg!(feature = "zstd") && mask & 1 != 0,
                gzip: cfg!(feature = "gzip") && mask & 2 != 0,
                deflate: cfg!(feature = "deflate") && mask & 4 != 0,
                brotli: cfg!(feature = "brotli") && mask & 8 != 0,
            };
            let offer = accept.make_header_value(&Request::new(()));
            let service = service_fn(|req: Request<()>| {
                let expected = req
                    .headers()
                    .get(http::header::ACCEPT_ENCODING)
                    .map(|value| {
                        value
                            .to_str()
                            .unwrap()
                            .split(',')
                            .map(str::trim)
                            .collect::<Vec<_>>()
                            .join(", ")
                    });
                assert_eq!(
                    offer.as_ref().map(|value| value.to_str().unwrap()),
                    expected.as_deref()
                );
                future::ready(Ok::<_, Infallible>(Response::new(crate::Body::default())))
            });
            accept
                .decoder(service)
                .call(Request::new(()))
                .await
                .unwrap();
        }
    }
}
