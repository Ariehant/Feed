//! Work that takes longer than a request may.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::http::StatusCode;
use feed_web::error::ApiError;
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;

/// One of each kind runs at a time. What they found is kept until the process
/// ends, and on record in the audit log if anything changed.
#[derive(Default)]
pub struct Jobs {
    pub(crate) rewrap: Job,
    pub(crate) check: Job,
}

#[derive(Clone, Default)]
pub(crate) struct Job(Arc<Mutex<Progress>>);

#[derive(Clone, Default, Serialize)]
pub(crate) struct Progress {
    running: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    ended_at: Option<OffsetDateTime>,
    /// Missing if it failed. The log says why.
    result: Option<Value>,
}

impl Job {
    fn lock(&self) -> MutexGuard<'_, Progress> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn progress(&self) -> Progress {
        self.lock().clone()
    }

    pub(crate) fn start<E: std::fmt::Display>(
        &self,
        what: &'static str,
        work: impl Future<Output = Result<Value, E>> + Send + 'static,
    ) -> Result<StatusCode, ApiError> {
        {
            let mut progress = self.lock();
            if progress.running {
                return Err(ApiError::Other(StatusCode::CONFLICT, "running"));
            }
            progress.running = true;
        }
        let job = self.clone();
        tokio::spawn(async move {
            let result = work
                .await
                .inspect_err(|error| tracing::error!(%error, "{what} failed"));
            *job.lock() = Progress {
                running: false,
                ended_at: Some(OffsetDateTime::now_utc()),
                result: result.ok(),
            };
        });
        Ok(StatusCode::ACCEPTED)
    }
}
