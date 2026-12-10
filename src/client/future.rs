use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

use http::{Request, Uri};
use pin_project_lite::pin_project;
use tower::util::Oneshot;

use super::{Body, BoxedClientService, ClientService, Error, Response};

pub(super) enum ResponseFuture {
    Direct(Pin<Box<Oneshot<ClientService, Request<Body>>>>),
    Boxed(Pin<Box<Oneshot<BoxedClientService, Request<Body>>>>),
}

pin_project! {
    /// [`Pending`] is a future representing the state of an HTTP request, which may be either
    /// an in-flight request (with its associated future and URI) or an error state.
    /// Used to drive the HTTP request to completion or report an error.
    #[project = PendingProj]
    pub enum Pending {
        Request {
            uri: Option<Uri>,
            fut: ResponseFuture,
        },
        Error {
            error: Option<Error>,
        },
    }
}

impl Future for Pending {
    type Output = Result<Response, Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (uri, res) = match self.project() {
            PendingProj::Request { uri, fut } => {
                let res =
                    match fut {
                        ResponseFuture::Direct(fut) => ready!(fut.as_mut().poll(cx))
                            .map(|res| Response::new(res, take_uri(uri))),
                        ResponseFuture::Boxed(fut) => ready!(fut.as_mut().poll(cx))
                            .map(|res| Response::new(res, take_uri(uri))),
                    };
                (uri, res)
            }
            PendingProj::Error { error } => {
                let err = error
                    .take()
                    .expect("Pending::Error polled after completion");
                return Poll::Ready(Err(err));
            }
        };

        let res = res.map_err(|err| {
            let uri = take_uri(uri);
            let mut err = err
                .downcast::<Error>()
                .map_or_else(Error::request, |err| *err);
            if err.uri().is_none() {
                err = err.with_uri(uri);
            }
            err
        });

        Poll::Ready(res)
    }
}

#[inline]
fn take_uri(uri: &mut Option<Uri>) -> Uri {
    uri.take()
        .expect("Pending::Request polled after completion")
}

#[cfg(test)]
mod test {

    #[test]
    fn test_future_size() {
        let s = std::mem::size_of::<super::Pending>();
        assert!(s <= 360, "size_of::<Pending>() == {s}, too big");
    }

    #[tokio::test]
    async fn error_has_url() {
        let u = "http://does.not.exist.local/ever";
        let err = crate::Client::new().get(u).send().await.unwrap_err();
        assert_eq!(err.uri().unwrap(), u, "{err:?}");
    }
}
