//! Emergency Kit data model (rendering implemented in E9 / `T9.1a`).
//!
//! The Emergency Kit is an explicit user-triggered export containing the
//! account id, Secret Key, vault info, recovery steps and warnings. It must
//! never contain the master password, vault plaintext or remote tokens
//! (`docs/PLAN.md` §7.4).

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Non-renderable data needed to produce an Emergency Kit.
///
/// `secret_key` holds the canonical encoded Secret Key and is zeroized on drop;
/// `Debug` never prints it.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KitData {
    /// Account identifier (32 lowercase hex chars).
    pub account_id: String,
    /// Canonical encoded Secret Key (`XXXX-XXXX-...`, 8 groups of 4).
    pub secret_key: String,
    /// Vault identifier (32 lowercase hex chars).
    pub vault_id: String,
    /// Human-readable vault name.
    pub vault_name: String,
    /// Creation time (Unix seconds, UTC).
    #[zeroize(skip)]
    pub created_at: u64,
}

impl std::fmt::Debug for KitData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KitData")
            .field("account_id", &self.account_id)
            .field("secret_key", &"[REDACTED]")
            .field("vault_id", &self.vault_id)
            .field("vault_name", &self.vault_name)
            .field("created_at", &self.created_at)
            .finish()
    }
}
