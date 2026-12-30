//! Deterministic two-way vault merge skeleton (`T6.3a`).
//!
//! Rules (per item id):
//! - Item present on only one side is kept.
//! - Tombstones (`deleted_at.is_some()`) win over live items; among two
//!   tombstones the later `deleted_at` wins.
//! - Between live items with identical content (ignoring `updated_at`) the
//!   newer `updated_at` version is kept without conflict.
//! - Between live items with different content: if `|updated_at_l - updated_at_r|`
//!   exceeds [`CONFLICT_WINDOW_SECS`] (±5 min) the newer wins; otherwise it is
//!   recorded as a conflict and the newer version is kept (tie-broken by
//!   canonical JSON ordering so swapping local/remote gives the same result).
//! - Output items are sorted by `id` for deterministic serialization.

use crate::vault::{Item, Vault};
use serde_json::to_string;

/// Two modifications within this window (seconds) on both sides are a conflict.
pub const CONFLICT_WINDOW_SECS: u64 = 300;

/// A conflict between local and remote versions of the same item id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflict {
    /// Conflicting item id.
    pub item_id: String,
    /// Local variant.
    pub local: Item,
    /// Remote variant.
    pub remote: Item,
}

/// Outcome of [`merge_vaults`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutcome {
    /// Merged vault (items sorted by id).
    pub vault: Vault,
    /// Conflicts detected, sorted by `item_id`.
    pub conflicts: Vec<MergeConflict>,
}

/// Content equality ignoring `updated_at` (so identical edits don't conflict).
fn same_content(a: &Item, b: &Item) -> bool {
    if a.id != b.id {
        return false;
    }
    let mut a = a.clone();
    let mut b = b.clone();
    a.updated_at = 0;
    b.updated_at = 0;
    a == b
}

/// Deterministic tie-break between two items (larger canonical JSON wins).
fn tie_break(a: &Item, b: &Item) -> bool {
    // Returns true if `a` should be preferred over `b`.
    let ja = to_string(a).unwrap_or_default();
    let jb = to_string(b).unwrap_or_default();
    ja >= jb
}

fn merge_two(local: &Item, remote: &Item) -> (Item, bool) {
    // Tombstones always win over live items.
    match (local.deleted_at, remote.deleted_at) {
        (Some(_), None) => return (local.clone(), false),
        (None, Some(_)) => return (remote.clone(), false),
        (Some(ld), Some(rd)) => {
            // Two tombstones: later deleted_at wins; deterministic tie-break.
            let pick_local = match ld.cmp(&rd) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Less => false,
                std::cmp::Ordering::Equal => tie_break(local, remote),
            };
            return (
                if pick_local {
                    local.clone()
                } else {
                    remote.clone()
                },
                false,
            );
        }
        (None, None) => {}
    }

    // Identical content: take the newer metadata update, no conflict.
    if same_content(local, remote) {
        let pick_local = match local.updated_at.cmp(&remote.updated_at) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => tie_break(local, remote),
        };
        return (
            if pick_local {
                local.clone()
            } else {
                remote.clone()
            },
            false,
        );
    }

    let diff = local.updated_at.abs_diff(remote.updated_at);
    let within_window = diff <= CONFLICT_WINDOW_SECS;

    let pick_local = match local.updated_at.cmp(&remote.updated_at) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => tie_break(local, remote),
    };
    let chosen = if pick_local {
        local.clone()
    } else {
        remote.clone()
    };
    (chosen, within_window)
}

/// Merge `local` and `remote` vaults according to the documented rules.
///
/// `_now` is reserved for conflict-copy timestamps added in T6.3b.
pub fn merge_vaults(local: &Vault, remote: &Vault, _now: u64) -> MergeOutcome {
    let mut items: Vec<Item> = Vec::new();
    let mut conflicts: Vec<MergeConflict> = Vec::new();

    let mut local_items = local.items.clone();
    let mut remote_items = remote.items.clone();
    local_items.sort_by(|a, b| a.id.cmp(&b.id));
    remote_items.sort_by(|a, b| a.id.cmp(&b.id));

    let (mut i, mut j) = (0, 0);
    while i < local_items.len() || j < remote_items.len() {
        match (local_items.get(i), remote_items.get(j)) {
            (Some(l), Some(r)) if l.id == r.id => {
                let (chosen, is_conflict) = merge_two(l, r);
                if is_conflict {
                    conflicts.push(MergeConflict {
                        item_id: l.id.clone(),
                        local: l.clone(),
                        remote: r.clone(),
                    });
                }
                items.push(chosen);
                i += 1;
                j += 1;
            }
            (Some(l), Some(r)) if l.id < r.id => {
                items.push(l.clone());
                i += 1;
            }
            (Some(_), Some(r)) => {
                items.push(r.clone());
                j += 1;
            }
            (Some(l), None) => {
                items.push(l.clone());
                i += 1;
            }
            (None, Some(r)) => {
                items.push(r.clone());
                j += 1;
            }
            (None, None) => break,
        }
    }

    // Items are already sorted by id from the merge walk, but sort defensively.
    items.sort_by(|a, b| a.id.cmp(&b.id));
    conflicts.sort_by(|a, b| a.item_id.cmp(&b.item_id));

    let mut vault = local.clone();
    vault.items = items;
    vault.created_at = local.created_at.min(remote.created_at);
    vault.updated_at = local.updated_at.max(remote.updated_at).max(
        vault
            .items
            .iter()
            .map(|it| it.updated_at.max(it.deleted_at.unwrap_or(0)))
            .max()
            .unwrap_or(0),
    );
    MergeOutcome { vault, conflicts }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Category, Field, FieldKind};

    const ACCOUNT: &str = "00112233445566778899aabbccddeeff";
    const VAULT: &str = "ffeeddccbbaa99887766554433221100";

    fn base_vault() -> Vault {
        Vault::new(VAULT, ACCOUNT, "Personal", 1_000)
    }

    fn item(id: &str, title: &str, updated: u64) -> Item {
        let mut it = Item::new(id, title, Category::Login, 100);
        it.updated_at = updated;
        it.fields = vec![Field::new("f1", FieldKind::Text, "user", "alice")];
        it
    }

    fn tombstone(mut it: Item, deleted_at: u64) -> Item {
        it.deleted_at = Some(deleted_at);
        it.updated_at = deleted_at;
        it
    }

    fn vault_with(items: Vec<Item>, updated_at: u64) -> Vault {
        let mut v = base_vault();
        v.items = items;
        v.updated_at = updated_at;
        v
    }

    #[test]
    fn union_is_sorted_and_keeps_one_sided_items() {
        let local = vault_with(
            vec![item("b", "Local B", 100), item("a", "Local A", 100)],
            100,
        );
        let remote = vault_with(vec![item("c", "Remote C", 200)], 200);
        let out = merge_vaults(&local, &remote, 999);
        let ids: Vec<_> = out.vault.items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b", "c"]);
        assert!(out.conflicts.is_empty());
        assert_eq!(out.vault.created_at, 1_000);
        assert_eq!(out.vault.updated_at, 200);
    }

    #[test]
    fn newer_item_wins_beyond_five_minute_window() {
        let local = vault_with(vec![item("k", "Local", 1_000)], 1_000);
        let remote = vault_with(vec![item("k", "Remote", 2_000)], 2_000);
        let out = merge_vaults(&local, &remote, 5_000);
        assert!(out.conflicts.is_empty());
        assert_eq!(out.vault.items[0].title, "Remote");

        let swapped = merge_vaults(&remote, &local, 5_000);
        assert_eq!(swapped.vault.items[0].title, "Remote");
    }

    #[test]
    fn double_edit_within_five_minutes_is_conflict_and_symmetric() {
        let local = vault_with(vec![item("k", "Local", 1_000)], 1_000);
        let remote = vault_with(vec![item("k", "Remote", 1_250)], 1_250); // 250s < 300
        let out = merge_vaults(&local, &remote, 9_999);
        assert_eq!(out.conflicts.len(), 1);
        assert_eq!(out.conflicts[0].item_id, "k");
        assert_eq!(out.vault.items[0].title, "Remote");

        let swapped = merge_vaults(&remote, &local, 9_999);
        assert_eq!(swapped.vault, out.vault);
        assert_eq!(swapped.conflicts.len(), 1);
        assert_eq!(swapped.conflicts[0].item_id, "k");
        assert_eq!(swapped.conflicts[0].local.title, "Remote");
        assert_eq!(swapped.conflicts[0].remote.title, "Local");
    }

    #[test]
    fn boundary_at_exactly_300s_is_conflict_and_301s_is_not() {
        let local = vault_with(vec![item("k", "Local", 1_000)], 1_000);
        let edge = vault_with(vec![item("k", "Remote", 1_300)], 1_300);
        assert_eq!(merge_vaults(&local, &edge, 0).conflicts.len(), 1);
        let outside = vault_with(vec![item("k", "Remote", 1_301)], 1_301);
        assert!(merge_vaults(&local, &outside, 0).conflicts.is_empty());
    }

    #[test]
    fn identical_content_different_updated_at_is_not_a_conflict() {
        let mut l = item("k", "Same", 1_000);
        let mut r = item("k", "Same", 1_100);
        l.tags = vec!["x".into()];
        r.tags = vec!["x".into()];
        let local = vault_with(vec![l], 1_000);
        let remote = vault_with(vec![r], 1_100);
        let out = merge_vaults(&local, &remote, 0);
        assert!(out.conflicts.is_empty());
        assert_eq!(out.vault.items[0].updated_at, 1_100);
    }

    #[test]
    fn tie_break_with_equal_timestamps_is_order_independent() {
        let local = vault_with(vec![item("k", "AAA", 1_000)], 1_000);
        let remote = vault_with(vec![item("k", "ZZZ", 1_000)], 1_000);
        let a = merge_vaults(&local, &remote, 0);
        let b = merge_vaults(&remote, &local, 0);
        assert_eq!(a.vault, b.vault);
        assert_eq!(a.conflicts.len(), 1);
        assert_eq!(b.conflicts.len(), 1);
    }

    #[test]
    fn tombstone_wins_over_live_in_both_directions() {
        let live = item("k", "Live", 5_000);
        let dead = tombstone(item("k", "Dead", 1_000), 1_000);
        for (l, r) in [
            (
                vault_with(vec![live.clone()], 5_000),
                vault_with(vec![dead.clone()], 1_000),
            ),
            (
                vault_with(vec![dead.clone()], 1_000),
                vault_with(vec![live.clone()], 5_000),
            ),
        ] {
            let out = merge_vaults(&l, &r, 0);
            assert!(out.conflicts.is_empty());
            assert!(out.vault.items[0].is_deleted());
            assert_eq!(out.vault.items[0].deleted_at, Some(1_000));
        }
    }

    #[test]
    fn later_tombstone_wins_between_two_tombstones() {
        let older = tombstone(item("k", "A", 1_000), 1_000);
        let newer = tombstone(item("k", "B", 2_000), 2_000);
        let l = vault_with(vec![older.clone()], 1_000);
        let r = vault_with(vec![newer.clone()], 2_000);
        let a = merge_vaults(&l, &r, 0);
        let b = merge_vaults(&r, &l, 0);
        assert_eq!(a.vault, b.vault);
        assert_eq!(a.vault.items[0].deleted_at, Some(2_000));
    }

    #[test]
    fn multiple_conflicts_sorted_by_item_id() {
        let local = vault_with(vec![item("z", "Lz", 1_000), item("a", "La", 1_000)], 1_000);
        let remote = vault_with(vec![item("a", "Ra", 1_050), item("z", "Rz", 1_050)], 1_050);
        let out = merge_vaults(&local, &remote, 0);
        let ids: Vec<_> = out.conflicts.iter().map(|c| c.item_id.as_str()).collect();
        assert_eq!(ids, vec!["a", "z"]);
    }
}
