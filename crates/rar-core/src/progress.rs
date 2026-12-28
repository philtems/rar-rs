//! Optional progress reporting for archive creation and extraction.

use std::fmt;
use std::sync::Arc;

/// Snapshot of the bytes processed so far and the total expected bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Progress {
    pub done: u64,
    pub total: u64,
}

impl Progress {
    /// Completion ratio in the range `0.0..=1.0`.
    pub fn fraction(&self) -> f64 {
        if self.total == 0 {
            1.0
        } else {
            (self.done as f64 / self.total as f64).clamp(0.0, 1.0)
        }
    }

    /// Completion percentage in the range `0.0..=100.0`.
    pub fn percent(&self) -> f64 {
        self.fraction() * 100.0
    }
}

/// Shared callback invoked by writers and extractors as bytes are processed.
#[derive(Clone)]
pub struct ProgressCallback(Arc<dyn Fn(Progress) + Send + Sync>);

impl fmt::Debug for ProgressCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProgressCallback(..)")
    }
}

impl ProgressCallback {
    /// Create a callback from a closure.
    pub fn new<F>(f: F) -> Self
    where
        F: Fn(Progress) + Send + Sync + 'static,
    {
        Self(Arc::new(f))
    }

    /// Report cumulative progress.
    pub fn report(&self, done: u64, total: u64) {
        (self.0)(Progress { done, total });
    }
}
