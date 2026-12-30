use std::{
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker, ready},
};

use compio::runtime::fd::PollFd;
use quic::udp::UdpSocketState;
use send_wrapper::SendWrapper;
use tokio::sync::{Notify, futures::OwnedNotified};

use crate::rt::{AsyncUdpSocket, RecvMeta, Transmit, UdpSender};

#[derive(Debug)]
pub(super) struct Socket(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    io: SendWrapper<PollFd<UdpSocket>>,
    state: UdpSocketState,
    writable: Arc<Notify>,
    wake: Waker,
}

#[derive(Debug)]
struct Sender {
    shared: Arc<Shared>,
    waiting: Option<Pin<Box<OwnedNotified>>>,
}

struct WriteWake(Arc<Notify>);

impl Wake for WriteWake {
    fn wake(self: Arc<Self>) {
        self.0.notify_waiters();
    }
}

impl Socket {
    pub(super) fn new(socket: UdpSocket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let state = UdpSocketState::new((&socket).into())?;
        let writable = Arc::new(Notify::new());
        Ok(Self(Arc::new(Shared {
            io: SendWrapper::new(PollFd::new(socket)?),
            state,
            wake: Waker::from(Arc::new(WriteWake(writable.clone()))),
            writable,
        })))
    }
}

impl AsyncUdpSocket for Socket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(Sender {
            shared: self.0.clone(),
            waiting: None,
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.0
            .io
            .poll_read_with(cx, |socket| self.0.state.recv(socket.into(), bufs, meta))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.io.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        self.0.state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.state.may_fragment()
    }
}

impl UdpSender for Sender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let socket: &UdpSocket = &this.shared.io;
        loop {
            match this.shared.state.try_send(socket.into(), transmit) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let waiter = this.waiting.get_or_insert_with(|| {
                        Box::pin(this.shared.writable.clone().notified_owned())
                    });
                    if waiter.as_mut().poll(cx).is_pending() {
                        ready!(
                            this.shared
                                .io
                                .poll_write_ready(&mut Context::from_waker(&this.shared.wake))
                        )?;
                    }
                    this.waiting = None;
                }
                result => {
                    this.waiting = None;
                    if result.as_ref().is_err_and(quic::udp::is_msg_size_err) {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(result);
                }
            }
        }
    }

    fn max_transmit_segments(&self) -> usize {
        self.shared.state.max_gso_segments()
    }
}
