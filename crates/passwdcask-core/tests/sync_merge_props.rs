//! Property tests for two-way vault merge (`T6.3c`):
//! - swapping local/remote yields the same merged vault and conflict ids
//! - no item id present on either side is lost
//! - conflict copies are marked and retained alongside the primary item

use passwdcask_core::sync::{merge_vaults, MergeOutcome};
use passwdcask_core::vault::{Category, Field, FieldKind, Item, Vault};
use proptest::prelude::*;
use std::collections::BTreeSet;

const ACCOUNT: &str = "00112233445566778899aabbccddeeff";
const VAULT_ID: &str = "ffeeddccbbaa99887766554433221100";

fn deleted_at_strategy() -> impl Strategy<Value = Option<u64>> {
    prop_oneof![Just(None), (0u64..=2_000).prop_map(Some)]
}

fn item_strategy() -> impl Strategy<Value = Item> {
    (
        0usize..6,
        prop_oneof![Just("Alpha"), Just("Beta"), Just("Gamma")],
        prop_oneof![Just("x"), Just("y"), Just("z")],
        0u64..=2_000,
        deleted_at_strategy(),
        any::<bool>(),
    )
        .prop_map(|(id_idx, title, value, updated_at, deleted_at, favorite)| {
            let mut item = Item::new(format!("item-{id_idx}"), title, Category::Login, 0);
            item.fields = vec![Field::new("f-value", FieldKind::Text, "Value", value)];
            item.updated_at = updated_at;
            if favorite {
                item.tags = vec!["fav".into()];
            }
            if let Some(deleted) = deleted_at {
                item.deleted_at = Some(deleted);
            }
            item
        })
}

/// Random vault items, deduplicated by id (a vault has unique item ids).
fn items_strategy() -> impl Strategy<Value = Vec<Item>> {
    prop::collection::vec(item_strategy(), 0..=8).prop_map(|items| {
        let mut by_id = std::collections::BTreeMap::new();
        for item in items {
            by_id.insert(item.id.clone(), item);
        }
        by_id.into_values().collect()
    })
}

fn vault_strategy() -> impl Strategy<Value = Vault> {
    (
        prop_oneof![Just("Vault A"), Just("Vault B"), Just("Vault C")],
        any::<u64>(),
        any::<u64>(),
        items_strategy(),
    )
        .prop_map(|(name, created_at, updated_at, items)| {
            let mut vault = Vault::new(VAULT_ID, ACCOUNT, name, created_at);
            vault.updated_at = updated_at;
            vault.items = items;
            vault
        })
}

fn primary_exists(outcome: &MergeOutcome, id: &str) -> bool {
    outcome
        .vault
        .items
        .iter()
        .any(|it| it.id == id && !it.conflict)
}

proptest! {
    #[test]
    fn merge_is_symmetric_and_loses_no_items(
        local in vault_strategy(),
        remote in vault_strategy(),
        now in any::<u64>(),
    ) {
        let lr = merge_vaults(&local, &remote, now);
        let rl = merge_vaults(&remote, &local, now);

        // Swapping sides yields the exact same merged vault (including
        // conflict copies, whose ids are orientation-independent).
        prop_assert_eq!(&lr.vault, &rl.vault);
        prop_assert_eq!(lr.report.conflict_ids(), rl.report.conflict_ids());

        // Output ids are sorted and unique.
        let ids: Vec<&str> = lr.vault.items.iter().map(|i| i.id.as_str()).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        prop_assert_eq!(&ids, &sorted);

        // Every id on either side survives as a primary (non-copy) item.
        let union_ids: BTreeSet<String> = local
            .items
            .iter()
            .chain(remote.items.iter())
            .map(|i| i.id.clone())
            .collect();
        for id in &union_ids {
            prop_assert!(primary_exists(&lr, id), "lost item id {id}");
            prop_assert!(primary_exists(&rl, id), "lost item id {id} on swap");
        }

        // A conflict always keeps both variants: primary + marked copy.
        let copies: Vec<&Item> = lr.vault.items.iter().filter(|i| i.conflict).collect();
        prop_assert_eq!(copies.len(), lr.report.conflicts.len());
        for conflict in &lr.report.conflicts {
            prop_assert!(primary_exists(&lr, &conflict.item_id));
            let matching_copy = lr.vault.items.iter().any(|it| {
                it.conflict && it.conflict_of.as_deref() == Some(conflict.item_id.as_str())
            });
            prop_assert!(
                matching_copy,
                "conflict for {} has no preserved copy",
                conflict.item_id
            );
        }

        // Item count = unique input ids + one copy per conflict.
        prop_assert_eq!(
            lr.vault.items.len(),
            union_ids.len() + lr.report.conflicts.len()
        );
    }

    #[test]
    fn merge_with_identical_sides_is_noop(
        vault in vault_strategy(),
        now in any::<u64>(),
    ) {
        let out = merge_vaults(&vault, &vault, now);
        prop_assert_eq!(&out.vault, &vault);
        prop_assert!(out.report.added.is_empty());
        prop_assert!(out.report.updated.is_empty());
        prop_assert!(out.report.deleted.is_empty());
        prop_assert!(out.report.conflicts.is_empty());
    }

    #[test]
    fn merge_is_idempotent_when_both_sides_are_merged_result(
        local in vault_strategy(),
        remote in vault_strategy(),
        now in any::<u64>(),
    ) {
        let once = merge_vaults(&local, &remote, now);
        let again = merge_vaults(&once.vault, &once.vault, now);
        prop_assert_eq!(&again.vault, &once.vault);
        prop_assert!(again.report.added.is_empty());
        prop_assert!(again.report.updated.is_empty());
        prop_assert!(again.report.deleted.is_empty());
        prop_assert!(again.report.conflicts.is_empty());
    }
}
