//! Process shutdown.

use tokio::signal::unix::{SignalKind, signal};

/// Resolves on SIGTERM (container stop) or SIGINT (Ctrl-C).
///
/// # Errors
/// If a signal handler cannot be installed.
pub fn signalled() -> std::io::Result<impl Future<Output = ()> + Send + 'static> {
    // Installed eagerly, so a signal arriving before the first poll is not lost.
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
        tracing::info!("shutdown requested");
    })
}
