//! Shared fixed inputs for format fixtures (all fake data, never real secrets).

#![allow(dead_code)] // each test binary uses a different subset of these helpers

use passwdcask_core::crypto::{KdfParams, SymKey, DEFAULT_P, DEFAULT_T, SALT_LEN};

/// Fixture account id (32 lowercase hex).
pub const ACCOUNT_ID: &str = "00112233445566778899aabbccddeeff";
/// Fixture vault id (32 lowercase hex).
pub const VAULT_ID: &str = "ffeeddccbbaa99887766554433221100";

/// Deterministic fake account key (AK) used for fixtures.
pub fn fixture_ak() -> SymKey {
    SymKey::from_bytes([0x42; 32])
}

/// Deterministic fake vault key (VK) used by `seal_deterministic`.
pub fn fixture_vk() -> SymKey {
    SymKey::from_bytes([0x56; 32])
}

/// Deterministic KDF params used for fixtures.
pub fn fixture_kdf() -> KdfParams {
    KdfParams::new(65_536, DEFAULT_T, DEFAULT_P, [0xAB; SALT_LEN])
}
