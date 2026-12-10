use std::{
    future::Future,
    marker::PhantomData,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use futures::future::BoxFuture;
use http_body::{Body as HttpBody, Frame, SizeHint};
use pin_project_lite::pin_project;
use tokio::time::Sleep;
use tower::{BoxError, Layer, Service};

/// This tower layer injects an arbitrary delay before calling downstream layers.
#[derive(Clone)]
pub struct DelayLayer {
    delay: Duration,
}

impl DelayLayer {
    #[allow(unused)]
    pub const fn new(delay: Duration) -> Self {
        DelayLayer { delay }
    }
}

impl<S> Layer<S> for DelayLayer {
    type Service = Delay<S>;
    fn layer(&self, service: S) -> Self::Service {
        Delay::new(service, self.delay)
    }
}

impl std::fmt::Debug for DelayLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("DelayLayer")
            .field("delay", &self.delay)
            .finish()
    }
}

/// This tower service injects an arbitrary delay before calling downstream layers.
#[derive(Debug, Clone)]
pub struct Delay<S> {
    inner: S,
    delay: Duration,
}

impl<S> Delay<S> {
    pub fn new(inner: S, delay: Duration) -> Self {
        Delay { inner, delay }
    }
}

impl<S, Request> Service<Request> for Delay<S>
where
    S: Service<Request>,
    S::Error: Into<BoxError>,
{
    type Response = S::Response;

    type Error = BoxError;

    type Future = ResponseFuture<S::Future>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        println!("Delay::poll_ready called");
        match self.inner.poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(r) => Poll::Ready(r.map_err(Into::into)),
        }
    }

    fn call(&mut self, req: Request) -> Self::Future {
        println!("Delay::call executed");
        let response = self.inner.call(req);
        let sleep = tokio::time::sleep(self.delay);

        ResponseFuture::new(response, sleep)
    }
}

// `Delay` response future
pin_project! {
    #[derive(Debug)]
    pub struct ResponseFuture<S> {
        #[pin]
        response: S,
        #[pin]
        sleep: Sleep,
    }
}

impl<S> ResponseFuture<S> {
    pub(crate) fn new(response: S, sleep: Sleep) -> Self {
        ResponseFuture { response, sleep }
    }
}

impl<F, S, E> Future for ResponseFuture<F>
where
    F: Future<Output = Result<S, E>>,
    E: Into<BoxError>,
{
    type Output = Result<S, BoxError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();

        // First poll the sleep until complete
        match this.sleep.poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(_) => {}
        }

        // Then poll the inner future
        match this.response.poll(cx) {
            Poll::Ready(v) => Poll::Ready(v.map_err(Into::into)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Clone)]
pub struct SharedConcurrencyLimitLayer {
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
}

impl SharedConcurrencyLimitLayer {
    #[allow(unused)]
    pub fn new(limit: usize) -> Self {
        Self {
            semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(limit)),
        }
    }
}

impl<S> tower::Layer<S> for SharedConcurrencyLimitLayer {
    type Service = SharedConcurrencyLimit<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SharedConcurrencyLimit {
            inner,
            semaphore: self.semaphore.clone(),
        }
    }
}

#[derive(Clone)]
pub struct SharedConcurrencyLimit<S> {
    inner: S,
    semaphore: std::sync::Arc<tokio::sync::Semaphore>,
}

impl<S, Req> tower::Service<Req> for SharedConcurrencyLimit<S>
where
    S: tower::Service<Req> + Clone + Send + 'static,
    S::Future: Send + 'static,
    Req: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        // always ready, we handle limits in call
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Req) -> Self::Future {
        let semaphore = self.semaphore.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let _permit = semaphore.acquire_owned().await.unwrap();
            inner.call(req).await
        })
    }
}

/// Shared byte count stored in response extensions by [`CountingLayer`].
#[allow(unused)]
pub struct ByteCount<Tag>(pub Arc<AtomicU64>, PhantomData<fn() -> Tag>);

#[allow(unused)]
impl<Tag> ByteCount<Tag> {
    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

impl<Tag> Clone for ByteCount<Tag> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), PhantomData)
    }
}

/// Tower layer that wraps response bodies to count yielded payload bytes without altering metadata.
#[allow(unused)]
pub struct CountingLayer<Tag>(PhantomData<fn() -> Tag>);

#[allow(unused)]
impl<Tag> CountingLayer<Tag> {
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<Tag> Clone for CountingLayer<Tag> {
    fn clone(&self) -> Self {
        Self(PhantomData)
    }
}

impl<S, Tag> Layer<S> for CountingLayer<Tag> {
    type Service = CountingService<S, Tag>;

    fn layer(&self, inner: S) -> Self::Service {
        CountingService {
            inner,
            _tag: PhantomData,
        }
    }
}

#[allow(dead_code)]
pub struct CountingService<S, Tag> {
    inner: S,
    _tag: PhantomData<fn() -> Tag>,
}

impl<S: Clone, Tag> Clone for CountingService<S, Tag> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            _tag: PhantomData,
        }
    }
}

impl<S, Req, B, Tag> Service<Req> for CountingService<S, Tag>
where
    S: Service<Req, Response = http::Response<B>>,
    B: HttpBody<Data = Bytes>,
    Tag: 'static,
{
    type Response = http::Response<CountingBody<B>>;
    type Error = S::Error;
    type Future = CountingResponseFuture<S::Future, Tag>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Req) -> Self::Future {
        CountingResponseFuture {
            future: self.inner.call(req),
            _tag: PhantomData,
        }
    }
}

pin_project! {
    pub struct CountingResponseFuture<F, Tag> {
        #[pin]
        future: F,
        _tag: PhantomData<fn() -> Tag>,
    }
}

impl<F, B, E, Tag> Future for CountingResponseFuture<F, Tag>
where
    F: Future<Output = Result<http::Response<B>, E>>,
    B: HttpBody<Data = Bytes>,
    Tag: 'static,
{
    type Output = Result<http::Response<CountingBody<B>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut res = ready!(self.project().future.poll(cx))?;
        let count = Arc::new(AtomicU64::new(0));
        res.extensions_mut()
            .insert(ByteCount::<Tag>(count.clone(), PhantomData));
        Poll::Ready(Ok(res.map(|body| CountingBody { body, count })))
    }
}

pin_project! {
    pub struct CountingBody<B> {
        #[pin]
        body: B,
        count: Arc<AtomicU64>,
    }
}

impl<B> HttpBody for CountingBody<B>
where
    B: HttpBody<Data = Bytes>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let frame = ready!(this.body.poll_frame(cx));
        if let Some(Ok(ref frame)) = frame
            && let Some(data) = frame.data_ref()
        {
            this.count.fetch_add(data.len() as u64, Ordering::Release);
        }
        Poll::Ready(frame)
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

/// Tower layer that delays each frame yielded by the response body.
#[allow(unused)]
#[derive(Clone)]
pub struct DelayBodyLayer {
    delay: Duration,
}

#[allow(unused)]
impl DelayBodyLayer {
    pub const fn new(delay: Duration) -> Self {
        Self { delay }
    }
}

impl<S> Layer<S> for DelayBodyLayer {
    type Service = DelayBodyService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        DelayBodyService {
            inner,
            delay: self.delay,
        }
    }
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct DelayBodyService<S> {
    inner: S,
    delay: Duration,
}

impl<S, Req, B> Service<Req> for DelayBodyService<S>
where
    S: Service<Req, Response = http::Response<B>>,
    B: HttpBody<Data = Bytes>,
{
    type Response = http::Response<DelayBody<B>>;
    type Error = S::Error;
    type Future = DelayBodyResponseFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Req) -> Self::Future {
        DelayBodyResponseFuture {
            future: self.inner.call(req),
            delay: self.delay,
        }
    }
}

pin_project! {
    pub struct DelayBodyResponseFuture<F> {
        #[pin]
        future: F,
        delay: Duration,
    }
}

impl<F, B, E> Future for DelayBodyResponseFuture<F>
where
    F: Future<Output = Result<http::Response<B>, E>>,
    B: HttpBody<Data = Bytes>,
{
    type Output = Result<http::Response<DelayBody<B>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let response = ready!(this.future.poll(cx))?;
        let delay = *this.delay;
        Poll::Ready(Ok(response.map(|body| DelayBody {
            body,
            delay,
            sleep: None,
        })))
    }
}

pin_project! {
    pub struct DelayBody<B> {
        #[pin]
        body: B,
        delay: Duration,
        #[pin]
        sleep: Option<Sleep>,
    }
}

impl<B> HttpBody for DelayBody<B>
where
    B: HttpBody<Data = Bytes>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.project();
        if this.sleep.is_none() {
            this.sleep.set(Some(tokio::time::sleep(*this.delay)));
        }
        if let Some(sleep) = this.sleep.as_mut().as_pin_mut()
            && sleep.poll(cx).is_pending()
        {
            return Poll::Pending;
        }
        match this.body.poll_frame(cx) {
            Poll::Ready(Some(frame)) => {
                this.sleep.set(None);
                Poll::Ready(Some(frame))
            }
            other => other,
        }
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}
