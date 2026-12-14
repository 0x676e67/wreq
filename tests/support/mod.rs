pub mod delay_server;
pub mod error;
pub mod layer;
pub mod server;

#[cfg(all(feature = "compio-rt", not(feature = "tokio-rt")))]
pub use compio::test;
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

/// Runs `serve` on a thread with its own current-thread Tokio runtime.
#[allow(unused)]
pub fn tokio_thread<T, F, Fut>(serve: F) -> T
where
    T: Send + 'static,
    F: FnOnce(std::sync::mpsc::Sender<T>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    let test_name = std::thread::current()
        .name()
        .unwrap_or("<unknown>")
        .to_string();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name(format!("test({test_name})-support-server"))
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("new rt")
                .block_on(serve(ready_tx));
        })
        .expect("thread spawn");
    ready_rx.recv().expect("support server ready")
}
