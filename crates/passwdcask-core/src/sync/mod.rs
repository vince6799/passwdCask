//! Vault sync merge logic (E6).
//!
//! [`merge_vaults`] combines two decrypted vaults by item id with deterministic,
//! order-independent rules; conflict copies and reports are added in T6.3b.

pub mod engine;
pub mod merge;

pub use engine::{
    list_remote_history, sync_once, SyncAction, SyncError, SyncOutcome, MAX_CONFLICT_RETRIES,
};
pub use merge::{merge_vaults, MergeConflict, MergeOutcome, MergeReport, CONFLICT_WINDOW_SECS};
