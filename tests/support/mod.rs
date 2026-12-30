pub mod delay_server;
pub mod error;
pub mod layer;
pub mod server;

use std::{sync::mpsc, thread};

#[cfg(all(feature = "compio-rt", not(feature = "tokio-rt")))]
pub use compio::test;
use tokio::sync::oneshot;
#[cfg(feature = "tokio-rt")]
pub use tokio::test;

// TODO: remove once done converting to new support server?
#[allow(unused)]
pub static DEFAULT_USER_AGENT: &str =
    concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

#[allow(unused)]
pub async fn sleep(duration: std::time::Duration) {
    #[cfg(feature = "tokio-rt")]
    tokio::time::sleep(duration).await;

    #[cfg(all(feature = "compio-rt", not(feature = "tokio-rt")))]
    send_wrapper::SendWrapper::new(compio::time::sleep(duration)).await;
}

#[allow(unused)]
pub async fn timeout<F: std::future::Future>(
    duration: std::time::Duration,
    fut: F,
) -> Result<F::Output, ()> {
    #[cfg(feature = "tokio-rt")]
    return tokio::time::timeout(duration, fut).await.map_err(|_| ());

    #[cfg(all(feature = "compio-rt", not(feature = "tokio-rt")))]
    return compio::time::timeout(duration, fut).await.map_err(|_| ());
}

#[cfg(all(feature = "compio-rt", not(feature = "tokio-rt")))]
#[allow(unused)]
pub async fn yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await
}

pub struct ServerGuard {
    shutdown_tx: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(thread) = self.thread.take() {
            let result = thread.join();
            if !thread::panicking() {
                result.expect("test server should not panic");
            }
        }
    }
}

/// Runs a server until the test drops its guard.
#[allow(unused)]
pub fn tokio_server<T, Fut>(
    serve: impl FnOnce(mpsc::Sender<T>) -> Fut + Send + 'static,
) -> (T, ServerGuard)
where
    T: Send + 'static,
    Fut: Future<Output = ()>,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (ready, thread) = spawn_tokio_thread(move |ready_tx| async move {
        tokio::select! {
            _ = serve(ready_tx) => {}
            _ = shutdown_rx => {}
        }
    });
    let guard = ServerGuard {
        shutdown_tx: Some(shutdown_tx),
        thread: Some(thread),
    };
    (ready, guard)
}

/// Runs a finite task on its own current-thread Tokio runtime.
#[allow(unused)]
pub fn tokio_thread<T, Fut>(serve: impl FnOnce(mpsc::Sender<T>) -> Fut + Send + 'static) -> T
where
    T: Send + 'static,
    Fut: Future<Output = ()>,
{
    spawn_tokio_thread(serve).0
}

fn spawn_tokio_thread<T, Fut>(
    serve: impl FnOnce(mpsc::Sender<T>) -> Fut + Send + 'static,
) -> (T, thread::JoinHandle<()>)
where
    T: Send + 'static,
    Fut: Future<Output = ()>,
{
    let current = thread::current();
    let test_name = current.name().unwrap_or("<unknown>");
    let (ready_tx, ready_rx) = mpsc::channel();
    let thread = thread::Builder::new()
        .name(format!("test({test_name})-support-server"))
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("new rt")
                .block_on(serve(ready_tx));
        })
        .expect("thread spawn");
    (ready_rx.recv().expect("support server ready"), thread)
}
