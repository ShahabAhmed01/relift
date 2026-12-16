//! Shared state management for Relift GUI.

use std::sync::{Arc, Mutex};

/// Global application state for managing scan and recovery operations.
#[derive(Default)]
pub struct AppState {
    /// Cancellation flag for scan operations.
    pub scan_cancel: Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>>,
    /// Cancellation flag for recovery operations.
    pub recover_cancel: Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>>,
    /// Cancellation flag for image acquisition. The core persists a resumable
    /// checkpoint before returning its cancellation error.
    pub image_cancel: Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>>,
    /// Cancellation flag for create-new priority-domain rescue. Cancellation
    /// does not imply that the new image can be resumed by this GUI workflow.
    pub rescue_cancel: Arc<Mutex<Option<Arc<std::sync::atomic::AtomicBool>>>>,
}
