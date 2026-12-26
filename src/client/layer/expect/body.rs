use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use futures_util::task::AtomicWaker;
use http_body::{Body as HttpBody, Frame, SizeHint};
use netty::rt::{Sleep, Timer as _};
use pin_project_lite::pin_project;

use crate::{Body, Error, rt::Timer};

/// No answer yet.
const WAITING: u8 = 0;
/// The body may be sent.
const OPEN: u8 = 1;
/// A final response came first, and it is still being read.
const REFUSED: u8 = 2;
/// The refusing response is done, so the connection can go away.
const CLOSED: u8 = 3;

/// Decides whether a held request body is sent.
#[derive(Clone)]
pub(super) struct Gate(Arc<Inner>);

struct Inner {
    state: AtomicU8,
    waker: AtomicWaker,
}

impl Gate {
    pub(super) fn new() -> Self {
        Gate(Arc::new(Inner {
            state: AtomicU8::new(WAITING),
            waker: AtomicWaker::new(),
        }))
    }

    /// Lets the body through, unless a final response already refused it.
    pub(super) fn open(&self) {
        self.advance(WAITING, OPEN);
    }

    /// Refuses the body, unless it was already let through.
    pub(super) fn refuse(self) -> Option<Refused> {
        self.advance(WAITING, REFUSED).then_some(Refused(self))
    }

    fn advance(&self, from: u8, to: u8) -> bool {
        let advanced = self
            .0
            .state
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if advanced {
            self.0.waker.wake();
        }
        advanced
    }
}

/// Closes the gate on drop.
pub(super) struct Refused(Gate);

impl Drop for Refused {
    fn drop(&mut self) {
        self.0.advance(REFUSED, CLOSED);
    }
}

/// A request body held back by a [`Gate`].
pub(super) struct GatedBody {
    body: Body,
    gate: Gate,
    timer: Timer,
    timeout: Duration,
    sleep: Option<Pin<Box<dyn Sleep>>>,
}

impl GatedBody {
    pub(super) fn new(body: Body, gate: Gate, timer: Timer, timeout: Duration) -> Self {
        GatedBody {
            body,
            gate,
            timer,
            timeout,
            sleep: None,
        }
    }

    fn poll_gate(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if self.gate.0.state.load(Ordering::Acquire) == OPEN {
            return Poll::Ready(Ok(()));
        }

        self.gate.0.waker.register(cx.waker());
        loop {
            match self.gate.0.state.load(Ordering::Acquire) {
                WAITING => {
                    // The first poll follows the request head, so the wait starts here.
                    let sleep = self
                        .sleep
                        .get_or_insert_with(|| self.timer.sleep(self.timeout));
                    ready!(sleep.as_mut().poll(cx));
                    self.gate.open();
                }
                OPEN => {
                    self.sleep = None;
                    return Poll::Ready(Ok(()));
                }
                REFUSED => return Poll::Pending,
                _ => {
                    return Poll::Ready(Err(Error::body(
                        "final response received before the request body was sent",
                    )));
                }
            }
        }
    }
}

impl HttpBody for GatedBody {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        ready!(self.poll_gate(cx))?;
        Pin::new(&mut self.body).poll_frame(cx)
    }

    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

pin_project! {
    /// A response body that keeps a refused request body on hold until it is read or dropped.
    pub struct ResponseBody<B> {
        #[pin]
        body: B,
        refused: Option<Refused>,
    }
}

impl<B> ResponseBody<B> {
    pub(super) fn new(body: B, refused: Option<Refused>) -> Self {
        ResponseBody { body, refused }
    }
}

impl<B: HttpBody> HttpBody for ResponseBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    #[inline(always)]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let frame = ready!(this.body.poll_frame(cx));
        if !matches!(frame, Some(Ok(_))) {
            *this.refused = None;
        }
        Poll::Ready(frame)
    }

    #[inline(always)]
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }

    #[inline(always)]
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}
