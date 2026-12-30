//! Vault sync merge logic (E6).
//!
//! [`merge_vaults`] combines two decrypted vaults by item id with deterministic,
//! order-independent rules; conflict copies and reports are added in T6.3b.

pub mod merge;

pub use merge::{merge_vaults, MergeConflict, MergeOutcome, MergeReport, CONFLICT_WINDOW_SECS};

// Implemented in T6.3b–T6.6a.
