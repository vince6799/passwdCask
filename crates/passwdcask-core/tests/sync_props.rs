//! Property/invariant tests for the sync engine (`T6.7a`):
//! concurrent edits, 7-day offline, delete vs edit, out-of-order delivery, and
//! idempotent repeated sync.

use passwdcask_core::crypto::{KdfParams, SymKey};
use passwdcask_core::format::{container_rev_hex, open as open_container, seal};
use passwdcask_core::remote::{MemoryStore, RemoteStore};
use passwdcask_core::store::db::{
    latest_blob, open_in_memory, recent_blobs, save_blob, set_sync_state, BlobRecord, BlobSource,
    SyncState,
};
use passwdcask_core::store::VaultStore;
use passwdcask_core::sync::{sync_once, SyncAction, SyncOutcome};
use passwdcask_core::vault::{Category, Item, Vault};
use proptest::prelude::*;
use rusqlite::Connection;
use std::collections::BTreeSet;

const ACCOUNT: &str = "00112233445566778899aabbccddeeff";
const VAULT_ID: &str = "ffeeddccbbaa99887766554433221100";

fn test_ak() -> SymKey {
    SymKey::from_bytes([0x42; 32])
}

fn test_kdf() -> KdfParams {
    KdfParams::new(32_768, 1, 1, [0x11; 16])
}

fn baseline_vault() -> Vault {
    let mut v = Vault::new(VAULT_ID, ACCOUNT, "Personal", 100);
    v.updated_at = 100;
    v.items
        .push(Item::new("base", "Base Item", Category::Login, 100));
    v
}

fn seal_bytes(vault: &Vault, seq: u64, prev: Option<&str>) -> (Vec<u8>, String) {
    let container = seal(&test_ak(), &test_kdf(), vault, seq, prev).unwrap();
    let bytes = container.to_canonical_bytes().unwrap();
    let rev = container_rev_hex(&bytes);
    (bytes, rev)
}

/// A local device database seeded with the shared baseline blob and remote rev.
fn device_with_baseline(remote_rev: &str, baseline_bytes: &[u8]) -> Connection {
    let conn = open_in_memory().unwrap();
    save_blob(
        &conn,
        &BlobRecord {
            vault_id: VAULT_ID.into(),
            rev: container_rev_hex(baseline_bytes),
            seq: 1,
            source: BlobSource::Local,
            created_at: 100,
            bytes: baseline_bytes.to_vec(),
        },
    )
    .unwrap();
    set_sync_state(
        &conn,
        &SyncState {
            vault_id: VAULT_ID.into(),
            last_rev: Some(remote_rev.to_string()),
            last_seq: 1,
            dirty: false,
            last_sync_at: Some(100),
        },
    )
    .unwrap();
    conn
}

fn open_latest(conn: &Connection) -> Vault {
    let blob = latest_blob(conn, VAULT_ID).unwrap().unwrap();
    open_container(&test_ak(), &blob.bytes).unwrap().vault
}

fn latest_seq(conn: &Connection) -> u64 {
    latest_blob(conn, VAULT_ID).unwrap().unwrap().seq
}

fn add_item(conn: &Connection, id: &str, title: &str, updated_at: u64) {
    let mut vault = open_latest(conn);
    let mut item = Item::new(id, title, Category::Login, updated_at);
    item.updated_at = updated_at;
    vault.items.push(item);
    vault.updated_at = updated_at;
    VaultStore::new(conn)
        .save_new_version(&test_ak(), &test_kdf(), &vault, updated_at)
        .unwrap();
}

fn sync_device(remote: &MemoryStore, conn: &Connection, now: u64) -> SyncOutcome {
    let vault = open_latest(conn);
    sync_once(remote, conn, &test_ak(), &test_kdf(), &vault, now).unwrap()
}

fn setup_remote_and_a() -> (MemoryStore, Connection, Vec<u8>) {
    let remote = MemoryStore::new();
    let baseline = baseline_vault();
    let (bytes, rev) = seal_bytes(&baseline, 1, None);
    let conn_a = device_with_baseline(&rev, &bytes);
    // Ensure the remote actually holds the baseline blob at the recorded rev.
    remote.put(None, &bytes, "baseline").unwrap();
    assert_eq!(remote.head().unwrap().rev, rev);
    (remote, conn_a, bytes)
}

#[test]
fn baseline_devices_are_initialized_cleanly() {
    let (remote, conn_a, bytes) = setup_remote_and_a();
    let conn_b = device_with_baseline(&remote.head().unwrap().rev, &bytes);
    let out_a = sync_device(&remote, &conn_a, 1000);
    let out_b = sync_device(&remote, &conn_b, 1000);
    assert_eq!(out_a.action, SyncAction::Noop);
    assert_eq!(out_b.action, SyncAction::Noop);
    assert_eq!(open_latest(&conn_a), baseline_vault());
    assert_eq!(open_latest(&conn_b), baseline_vault());
}

/// Sync two devices over a shared remote until both local caches equal the
/// remote head content, and return the common vault.
fn converge(
    remote: &MemoryStore,
    conn_a: &Connection,
    conn_b: &Connection,
    now_base: u64,
) -> Vault {
    let mut now = now_base;
    for _ in 0..4 {
        now += 10;
        sync_device(remote, conn_a, now);
        now += 10;
        sync_device(remote, conn_b, now);
        if open_latest(conn_a) == open_latest(conn_b) {
            break;
        }
    }
    let va = open_latest(conn_a);
    let vb = open_latest(conn_b);
    assert_eq!(va, vb, "devices must converge");
    let remote_vault = open_container(&test_ak(), &remote.get().unwrap())
        .unwrap()
        .vault;
    assert_eq!(va, remote_vault, "devices must equal remote head");
    va
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn concurrent_edits_on_two_devices_converge_without_losing_items(
        a_ids in prop::collection::vec(0usize..6, 1..4),
        b_ids in prop::collection::vec(0usize..6, 1..4),
        a_time in 500u64..2_000,
        b_time in 500u64..2_000,
    ) {
        let (remote, conn_a, bytes) = setup_remote_and_a();
        let conn_b = device_with_baseline(&remote.head().unwrap().rev, &bytes);

        // Both devices edit offline, adding distinct item ids.
        let mut expected: BTreeSet<String> = ["base".to_string()].into_iter().collect();
        for i in a_ids {
            let id = format!("a-{i}");
            if expected.insert(id.clone()) {
                add_item(&conn_a, &id, &format!("A {id}"), a_time);
            }
        }
        for i in b_ids {
            let id = format!("b-{i}");
            if expected.insert(id.clone()) {
                add_item(&conn_b, &id, &format!("B {id}"), b_time);
            }
        }

        let merged = converge(&remote, &conn_a, &conn_b, 5_000);
        let merged_ids: BTreeSet<String> = merged.items.iter().map(|i| i.id.clone()).collect();
        for id in &expected {
            prop_assert!(merged_ids.contains(id), "lost item {id}");
        }
        prop_assert_eq!(merged_ids, expected);

        // After convergence repeated syncs are idempotent no-ops.
        let history_before = remote.list_history().unwrap().len();
        let blobs_before = recent_blobs(&conn_a, VAULT_ID, 20).unwrap().len();
        let out_a = sync_device(&remote, &conn_a, 9_000);
        let out_b = sync_device(&remote, &conn_b, 9_010);
        prop_assert_eq!(out_a.action, SyncAction::Noop);
        prop_assert_eq!(out_b.action, SyncAction::Noop);
        prop_assert_eq!(remote.list_history().unwrap().len(), history_before);
        prop_assert_eq!(recent_blobs(&conn_a, VAULT_ID, 20).unwrap().len(), blobs_before);
    }

    #[test]
    fn offline_seven_days_of_local_versions_merge_when_reconnecting(
        b_days in prop::collection::vec(0usize..5, 1..7),
        a_adds in prop::collection::vec(0usize..5, 0..3),
    ) {
        let (remote, conn_a, bytes) = setup_remote_and_a();
        let conn_b = device_with_baseline(&remote.head().unwrap().rev, &bytes);

        // Device A stays online and adds items over the week.
        let mut expected: BTreeSet<String> = ["base".to_string()].into_iter().collect();
        for (n, _i) in a_adds.iter().enumerate() {
            let id = format!("a-{n}");
            if expected.insert(id.clone()) {
                add_item(&conn_a, &id, &format!("A {id}"), 1_000 + n as u64 * 100);
                sync_device(&remote, &conn_a, 1_000 + n as u64 * 100);
            }
        }
        let a_items = open_latest(&conn_a);
        let a_ids: BTreeSet<&str> = a_items.items.iter().map(|it| it.id.as_str()).collect();
        prop_assert!(expected.iter().all(|id| a_ids.contains(id.as_str())));

        // Device B is offline for 7 days, accumulating one local version per day.
        let mut day = 3_600u64;
        for (n, i) in b_days.iter().enumerate() {
            day += 86_400; // 1 day
            let id = format!("b-{n}-{i}");
            if expected.insert(id.clone()) {
                add_item(&conn_b, &id, &format!("B {id}"), day);
            }
        }
        prop_assert!(latest_seq(&conn_b) >= 1 + b_days.len() as u64);

        // Reconnect: B syncs (pull+merge+push), A pulls.
        let merged = converge(&remote, &conn_a, &conn_b, 1_000_000);
        let merged_ids: BTreeSet<String> = merged.items.iter().map(|i| i.id.clone()).collect();
        for id in &expected {
            prop_assert!(merged_ids.contains(id), "lost item {id}");
        }
        prop_assert_eq!(merged_ids, expected);
        prop_assert!(latest_seq(&conn_b) >= 1 + b_days.len() as u64);
    }

    #[test]
    fn delete_vs_edit_tombstone_wins_and_devices_converge(
        deleted_at in 1_000u64..5_000,
        edited_at in 1_000u64..5_000,
    ) {
        let (remote, conn_a, bytes) = setup_remote_and_a();
        let conn_b = device_with_baseline(&remote.head().unwrap().rev, &bytes);

        // Device A deletes "base"; device B edits its title offline.
        let mut vault_a = open_latest(&conn_a);
        for item in &mut vault_a.items {
            if item.id == "base" {
                item.deleted_at = Some(deleted_at);
                item.updated_at = deleted_at;
            }
        }
        vault_a.updated_at = deleted_at;
        VaultStore::new(&conn_a)
            .save_new_version(&test_ak(), &test_kdf(), &vault_a, deleted_at)
            .unwrap();
        sync_device(&remote, &conn_a, deleted_at);

        let mut vault_b = open_latest(&conn_b);
        for item in &mut vault_b.items {
            if item.id == "base" {
                item.title = "Edited title".into();
                item.updated_at = edited_at;
            }
        }
        vault_b.updated_at = edited_at;
        VaultStore::new(&conn_b)
            .save_new_version(&test_ak(), &test_kdf(), &vault_b, edited_at)
            .unwrap();

        let merged = converge(&remote, &conn_a, &conn_b, 9_000);
        let base_item = merged
            .items
            .iter()
            .find(|it| it.id == "base" && !it.conflict)
            .expect("base item must survive as primary");
        prop_assert!(base_item.is_deleted(), "tombstone must win over edit");
        prop_assert_eq!(base_item.deleted_at, Some(deleted_at));
    }

    #[test]
    fn out_of_order_three_device_syncs_converge_without_loss(
        order_idx in 0usize..6,
        a_n in 1usize..4,
        b_n in 1usize..4,
        c_n in 1usize..4,
    ) {
        const ORDERS: [[usize; 3]; 6] = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        let order = ORDERS[order_idx];
        let (remote, conn_a, bytes) = setup_remote_and_a();
        let rev = remote.head().unwrap().rev;
        let conn_b = device_with_baseline(&rev, &bytes);
        let conn_c = device_with_baseline(&rev, &bytes);
        let devices = [&conn_a, &conn_b, &conn_c];

        let mut expected: BTreeSet<String> = ["base".to_string()].into_iter().collect();
        for i in 0..a_n {
            let id = format!("a-{i}");
            expected.insert(id.clone());
            add_item(&conn_a, &id, &format!("A {id}"), 1_000 + i as u64);
        }
        for i in 0..b_n {
            let id = format!("b-{i}");
            expected.insert(id.clone());
            add_item(&conn_b, &id, &format!("B {id}"), 1_000 + i as u64);
        }
        for i in 0..c_n {
            let id = format!("c-{i}");
            expected.insert(id.clone());
            add_item(&conn_c, &id, &format!("C {id}"), 1_000 + i as u64);
        }

        // Deliver syncs in a random order; devices syncing early miss later
        // pushes and must catch up in the second pass.
        for (step, &idx) in order.iter().enumerate() {
            sync_device(&remote, devices[idx], 5_000 + step as u64 * 10);
        }
        for (step, &idx) in order.iter().enumerate() {
            sync_device(&remote, devices[idx], 6_000 + step as u64 * 10);
        }
        // One more pass guarantees every device has adopted the final head.
        for (step, &idx) in order.iter().enumerate() {
            sync_device(&remote, devices[idx], 7_000 + step as u64 * 10);
        }

        let final_vaults: Vec<Vault> = devices.iter().map(|c| open_latest(c)).collect();
        for v in &final_vaults {
            prop_assert_eq!(v, &final_vaults[0]);
        }
        let remote_vault = open_container(&test_ak(), &remote.get().unwrap()).unwrap().vault;
        prop_assert_eq!(&remote_vault, &final_vaults[0]);
        let ids: BTreeSet<String> = final_vaults[0].items.iter().map(|i| i.id.clone()).collect();
        prop_assert_eq!(ids, expected);

        // Idempotent repeat syncs on every device.
        let history_len = remote.list_history().unwrap().len();
        for (step, &idx) in order.iter().enumerate() {
            let out = sync_device(&remote, devices[idx], 8_000 + step as u64 * 10);
            prop_assert_eq!(out.action, SyncAction::Noop);
        }
        prop_assert_eq!(remote.list_history().unwrap().len(), history_len);
    }
}
