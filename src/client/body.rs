use std::{
    any::Any,
    mem,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use http_body::{Body as HttpBody, SizeHint};
use http_body_util::{
    BodyExt, Either, Full,
    combinators::{BoxBody, MapErr},
};
use pin_project_lite::pin_project;

use crate::error::{BoxError, Error};

/// An HTTP body.
#[derive(Debug)]
pub struct Body(Either<Full<Bytes>, StreamBody>);

/// Keeps the error mapper outside the box so a response can reuse the same stream.
type StreamBody = MapErr<BoxBody<Bytes, BoxError>, fn(BoxError) -> Error>;

pin_project! {
    /// We can't use `map_frame()` because that loses the hint data (for good reason).
    /// But we aren't transforming the data.
    struct IntoBytesBody<B> {
        #[pin]
        inner: B,
    }
}

// ===== impl Body =====

impl Body {
    /// Wraps an HTTP body, reusing its storage if it is already a [`Body`].
    ///
    /// # Example
    ///
    /// ```
    /// use bytes::Bytes;
    /// use http_body_util::Full;
    /// use wreq::Body;
    ///
    /// let body = Body::wrap(Full::new(Bytes::from_static(b"hello")));
    /// ```
    pub fn wrap<B>(mut inner: B) -> Body
    where
        B: HttpBody + Send + Sync + 'static,
        B::Data: Into<Bytes>,
        B::Error: Into<BoxError>,
    {
        if let Some(body) = (&mut inner as &mut dyn Any).downcast_mut::<Body>() {
            return mem::take(body);
        }
        Body::from(IntoBytesBody { inner }.map_err(Into::into).boxed())
    }

    /// Wraps incoming frames and preserves the body's size hint.
    /// A raw read failure becomes a decode error with the original source.
    /// Wrapping an existing [`Body`] reuses its storage.
    pub(super) fn wrap_incoming<B>(inner: B) -> Body
    where
        B: HttpBody + Send + Sync + 'static,
        B::Data: Into<Bytes>,
        B::Error: Into<BoxError>,
    {
        match Body::wrap(inner).0 {
            Either::Left(bytes) => Body(Either::Left(bytes)),
            Either::Right(stream) => Body(Either::Right(
                stream.into_inner().map_err(Error::incoming_body),
            )),
        }
    }

    /// Wrap a futures `Stream` in a box inside `Body`.
    ///
    /// # Example
    ///
    /// ```
    /// use std::io::Error;
    ///
    /// # use wreq::Body;
    /// # use futures_util;
    /// # fn main() {
    /// let chunks: Vec<Result<_, Error>> = vec![Ok("hello"), Ok(" "), Ok("world")];
    ///
    /// let stream = futures_util::stream::iter(chunks);
    ///
    /// let body = Body::wrap_stream(stream);
    /// # }
    /// ```
    ///
    /// # Optional
    ///
    /// This requires the `stream` feature to be enabled.
    #[cfg(feature = "stream")]
    #[cfg_attr(docsrs, doc(cfg(feature = "stream")))]
    pub fn wrap_stream<S>(stream: S) -> Body
    where
        S: futures_util::stream::TryStream + Send + 'static,
        S::Error: Into<BoxError>,
        Bytes: From<S::Ok>,
    {
        Body::stream(stream)
    }

    #[cfg(any(feature = "stream", feature = "multipart"))]
    pub(crate) fn stream<S>(stream: S) -> Body
    where
        S: futures_util::stream::TryStream + Send + 'static,
        S::Error: Into<BoxError>,
        Bytes: From<S::Ok>,
    {
        use futures_util::TryStreamExt;
        use http_body::Frame;
        use http_body_util::StreamBody;
        use sync_wrapper::SyncStream;

        let body = StreamBody::new(SyncStream::new(
            stream
                .map_ok(Bytes::from)
                .map_ok(Frame::data)
                .map_err(Into::into),
        ));
        Body::from(body.boxed())
    }

    #[inline]
    pub(crate) fn empty() -> Body {
        Body::reusable(Bytes::new())
    }

    #[inline]
    pub(crate) fn reusable(chunk: Bytes) -> Body {
        Body(Either::Left(Full::new(chunk)))
    }

    #[inline]
    #[cfg(feature = "multipart")]
    pub(crate) fn content_length(&self) -> Option<u64> {
        self.0.size_hint().exact()
    }

    #[inline]
    pub(crate) fn try_clone(&self) -> Option<Body> {
        match self.0 {
            Either::Left(ref chunk) => Some(Body(Either::Left(chunk.clone()))),
            Either::Right { .. } => None,
        }
    }
}

impl Default for Body {
    #[inline]
    fn default() -> Body {
        Body::empty()
    }
}

impl From<BoxBody<Bytes, BoxError>> for Body {
    #[inline]
    fn from(body: BoxBody<Bytes, BoxError>) -> Self {
        Self(Either::Right(body.map_err(Error::outgoing_body)))
    }
}

impl From<Bytes> for Body {
    #[inline]
    fn from(bytes: Bytes) -> Body {
        Body::reusable(bytes)
    }
}

impl From<Vec<u8>> for Body {
    #[inline]
    fn from(vec: Vec<u8>) -> Body {
        Body::reusable(vec.into())
    }
}

impl From<&'static [u8]> for Body {
    #[inline]
    fn from(s: &'static [u8]) -> Body {
        Body::reusable(Bytes::from_static(s))
    }
}

impl From<String> for Body {
    #[inline]
    fn from(s: String) -> Body {
        Body::reusable(s.into())
    }
}

impl From<&'static str> for Body {
    #[inline]
    fn from(s: &'static str) -> Body {
        s.as_bytes().into()
    }
}

#[cfg(all(feature = "tokio-rt", feature = "stream"))]
impl From<tokio::fs::File> for Body {
    #[inline]
    fn from(file: tokio::fs::File) -> Body {
        Body::wrap_stream(tokio_util::io::ReaderStream::new(file))
    }
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = Error;

    #[inline(always)]
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match &mut self.0 {
            Either::Left(body) => Pin::new(body).poll_frame(cx).map_err(|err| match err {}),
            Either::Right(body) => Pin::new(body).poll_frame(cx),
        }
    }

    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        self.0.size_hint()
    }

    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }
}

// ===== impl IntoBytesBody =====

impl<B> HttpBody for IntoBytesBody<B>
where
    B: HttpBody,
    B::Data: Into<Bytes>,
{
    type Data = Bytes;
    type Error = B::Error;

    #[inline(always)]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match ready!(self.project().inner.poll_frame(cx)) {
            Some(Ok(f)) => Poll::Ready(Some(Ok(f.map_data(Into::into)))),
            Some(Err(e)) => Poll::Ready(Some(Err(e))),
            None => Poll::Ready(None),
        }
    }

    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

#[inline]
pub(super) fn map_response_body_error<E: Into<BoxError>>(err: E) -> BoxError {
    let err = err.into();
    if err.is::<Error>() {
        err
    } else {
        Error::decode(err).into()
    }
}

#[cfg(test)]
mod tests {
    use std::{error::Error as _, io};

    use bytes::Bytes;
    use http_body::Body as _;
    use http_body_util::{BodyExt, StreamBody};

    use super::Body;
    use crate::error::Error;

    #[test]
    fn body_exact_length() {
        let empty_body = Body::empty();
        assert!(empty_body.is_end_stream());
        assert_eq!(empty_body.size_hint().exact(), Some(0));

        let bytes_body = Body::reusable("abc".into());
        assert!(!bytes_body.is_end_stream());
        assert_eq!(bytes_body.size_hint().exact(), Some(3));

        // can delegate even when wrapped
        let stream_body = Body::wrap(empty_body);
        assert!(stream_body.is_end_stream());
        assert_eq!(stream_body.size_hint().exact(), Some(0));

        let response_body = Body::wrap_incoming(Body::wrap_incoming(bytes_body));
        assert!(!response_body.is_end_stream());
        assert_eq!(response_body.size_hint().exact(), Some(3));
        assert!(response_body.try_clone().is_some());
    }

    #[tokio::test]
    async fn body_request_errors_keep_original_source() {
        let frame: Result<http_body::Frame<Bytes>, _> =
            Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        let body = StreamBody::new(futures_util::stream::iter([frame]));
        let error = Body::wrap(body).collect().await.unwrap_err();
        assert!(error.is_request() && !error.is_decode());
        let source = error.source().unwrap().downcast_ref::<io::Error>().unwrap();
        assert_eq!(source.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn response_body_preserves_classified_errors() {
        let uri: http::Uri = "http://example.invalid/original".parse().unwrap();
        for (classify, expected) in [
            (
                Error::request::<io::Error> as fn(io::Error) -> Error,
                (true, false, false),
            ),
            (Error::body::<io::Error>, (false, true, false)),
            (Error::decode::<io::Error>, (false, false, true)),
        ] {
            for kind in [io::ErrorKind::UnexpectedEof, io::ErrorKind::TimedOut] {
                let error = classify(io::Error::from(kind)).with_uri(uri.clone());
                let frame: Result<http_body::Frame<Bytes>, _> = Err(error);
                let body = StreamBody::new(futures_util::stream::iter([frame]));
                let body = Body::wrap(body).map_frame(|frame| frame);
                let body = Body::wrap_incoming(Body::wrap_incoming(body));
                let error = body.collect().await.unwrap_err();
                assert_eq!(
                    (error.is_request(), error.is_body(), error.is_decode()),
                    expected
                );
                assert_eq!(error.is_timeout(), kind == io::ErrorKind::TimedOut);
                assert_eq!(error.uri(), Some(&uri));
                let source = error.source().unwrap().downcast_ref::<io::Error>().unwrap();
                assert_eq!(source.kind(), kind);
            }
        }
    }
}
