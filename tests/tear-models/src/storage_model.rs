//! Model 1: Concurrent SQLite access on `uncentral_storage::EncryptedStore`.
//!
//! In production, `uncentral` (tray), `spawn_background_scan`, and `uncentral-ctl` (CLI/MCP)
//! open the same SQLite database file concurrently. This model runs overlapping rounds against a
//! real on-disk `EncryptedStore` without mocking SQLite.

use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tear_host::{
    Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, parallel_round,
};
use tempfile::TempDir;
use uncentral_core::{AppConfig, SeedingStrength};
use uncentral_crypto::{ContributionProofV1, LocalIdentity, MasterKey, SignedContributionProof};
use uncentral_storage::{CachedFileHash, EncryptedStore};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum StorageAction {
    SaveConfig { sharing: bool, strength_idx: u8 },
    PutFileHash { key_idx: u8, mtime: i64 },
    SetOverride { model_idx: u8, enabled: bool },
    AppendProof { seq: u64 },
    WipeTransient,
    ReadAll,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorageReply {
    pub ok: bool,
    pub error: Option<String>,
    pub identity_matches: Option<bool>,
    pub proof_count: Option<usize>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StorageSnap {
    pub identity_matches: bool,
    pub proof_count: usize,
    pub sharing: bool,
}

const PLANTED_BUG: &str = "corrupt-identity-on-wipe";

pub struct StorageApp {
    _dir: TempDir,
    db_path: PathBuf,
    master: MasterKey,
    initial_identity: LocalIdentity,
    initial_pk_hex: String,
    plant_bug: bool,
}

impl StorageApp {
    fn open_handle(&self) -> Result<EncryptedStore, String> {
        let dek = self.master.derive_db_key().map_err(|e| e.to_string())?;
        let wrap = self
            .master
            .derive_identity_wrap_key()
            .map_err(|e| e.to_string())?;
        EncryptedStore::open(&self.db_path, dek, wrap).map_err(|e| e.to_string())
    }

    fn run_action(&self, action: &StorageAction) -> StorageReply {
        let store = match self.open_handle() {
            Ok(s) => s,
            Err(err) => {
                return StorageReply {
                    ok: false,
                    error: Some(format!("open failed: {err}")),
                    identity_matches: None,
                    proof_count: None,
                };
            }
        };

        let res: Result<(Option<bool>, Option<usize>), String> = match action {
            StorageAction::SaveConfig {
                sharing,
                strength_idx,
            } => {
                let cfg = AppConfig {
                    master_seeding_enabled: *sharing,
                    strength: match strength_idx % 3 {
                        0 => SeedingStrength::Gentle,
                        1 => SeedingStrength::Balanced,
                        _ => SeedingStrength::Helpful,
                    },
                    ..Default::default()
                };
                store
                    .save_config(&cfg)
                    .map(|()| (None, None))
                    .map_err(|e| e.to_string())
            }
            StorageAction::PutFileHash { key_idx, mtime } => store
                .upsert_file_hash(&CachedFileHash {
                    path: format!("model-{key_idx}/weights.safetensors"),
                    size_bytes: 1024 + u64::from(*key_idx),
                    mtime_ns: *mtime,
                    blake3_hex: format!("{key_idx:064x}"),
                    sha256_hex: None,
                })
                .map(|()| (None, None))
                .map_err(|e| e.to_string()),
            StorageAction::SetOverride { model_idx, enabled } => store
                .set_model_seeding_override(&format!("hf:org/m{model_idx}@main"), *enabled)
                .map(|()| (None, None))
                .map_err(|e| e.to_string()),
            StorageAction::AppendProof { seq } => {
                let proof = ContributionProofV1 {
                    schema_version: 1,
                    pubkey_ed25519: self.initial_identity.public_key_bytes().to_vec(),
                    epoch_seq: *seq,
                    period_start_unix: (*seq as i64) * 3600,
                    period_end_unix: ((*seq + 1) as i64) * 3600,
                    prev_proof_blake3: vec![0u8; 32],
                    bytes_uploaded: 1000 * seq,
                    peer_attested_bytes: 0,
                    rarity_weighted_points_milli: 1000,
                    hours_available_milli: 1000,
                    unique_models_kept_alive: 1,
                    model_merkle_root: vec![0u8; 32],
                    witness_merkle_root: None,
                    app_build_id: 3,
                };
                let signed: SignedContributionProof = self
                    .initial_identity
                    .sign_contribution_proof(&proof)
                    .expect("sign proof");
                store
                    .append_signed_proof(
                        *seq,
                        proof.period_start_unix,
                        proof.period_end_unix,
                        &signed,
                    )
                    .map(|()| (None, None))
                    .map_err(|e| e.to_string())
            }
            StorageAction::WipeTransient => {
                if self.plant_bug {
                    let rogue = LocalIdentity::generate();
                    let _ = store.save_identity(&rogue);
                }
                store
                    .wipe_transient_state()
                    .map(|()| (None, None))
                    .map_err(|e| e.to_string())
            }
            StorageAction::ReadAll => (|| -> Result<(Option<bool>, Option<usize>), String> {
                let _cfg = store.load_config().map_err(|e| e.to_string())?;
                let id = store.load_or_create_identity().map_err(|e| e.to_string())?;
                let proofs = store.load_all_signed_proofs().map_err(|e| e.to_string())?;
                Ok((
                    Some(hex::encode(id.public_key_bytes()) == self.initial_pk_hex),
                    Some(proofs.len()),
                ))
            })(),
        };

        match res {
            Ok((matched, cnt)) => StorageReply {
                ok: true,
                error: None,
                identity_matches: matched,
                proof_count: cnt,
            },
            Err(err) => StorageReply {
                ok: false,
                error: Some(err),
                identity_matches: None,
                proof_count: None,
            },
        }
    }
}

pub struct StorageHost;

impl Host for StorageHost {
    type App = Arc<StorageApp>;
    type Action = StorageAction;
    type Reply = StorageReply;
    type Snap = StorageSnap;

    fn open(&self, ctx: &HostCtx) -> Result<Self::App, Failure> {
        let dir = tempfile::tempdir().map_err(|e| Failure::assert("open-tmp", e.to_string()))?;
        let db_path = dir.path().join("uncentral.db");
        let master = MasterKey::from_bytes([0x42u8; 32]);
        let dek = master
            .derive_db_key()
            .map_err(|e| Failure::assert("open-dek", e.to_string()))?;
        let wrap = master
            .derive_identity_wrap_key()
            .map_err(|e| Failure::assert("open-wrap", e.to_string()))?;
        let store = EncryptedStore::open(&db_path, dek, wrap)
            .map_err(|e| Failure::assert("open-db", e.to_string()))?;
        let initial_identity = store
            .load_or_create_identity()
            .map_err(|e| Failure::assert("open-id", e.to_string()))?;
        let initial_pk_hex = hex::encode(initial_identity.public_key_bytes());
        drop(store);
        Ok(Arc::new(StorageApp {
            _dir: dir,
            db_path,
            master,
            initial_identity,
            initial_pk_hex,
            plant_bug: ctx.bug.as_deref() == Some(PLANTED_BUG),
        }))
    }

    fn act(
        &self,
        app: &mut Self::App,
        action: Self::Action,
        _ctx: &HostCtx,
    ) -> Result<Self::Reply, Failure> {
        Ok(app.run_action(&action))
    }

    fn round(
        &self,
        app: &mut Self::App,
        actions: Vec<Self::Action>,
        _ctx: &HostCtx,
    ) -> Result<Vec<Self::Reply>, Failure> {
        let barrier = Arc::new(Barrier::new(actions.len().max(1)));
        parallel_round(app, actions, |shared, action| {
            let b = Arc::clone(&barrier);
            b.wait();
            Ok(shared.run_action(&action))
        })
    }

    fn observe(&self, app: &Self::App, _ctx: &HostCtx) -> Option<Self::Snap> {
        let store = app.open_handle().ok()?;
        let cfg = store.load_config().ok()?;
        let id = store.load_or_create_identity().ok()?;
        let proofs = store.load_all_signed_proofs().ok()?;
        Some(StorageSnap {
            identity_matches: hex::encode(id.public_key_bytes()) == app.initial_pk_hex,
            proof_count: proofs.len(),
            sharing: cfg.master_seeding_enabled,
        })
    }
}

pub struct StorageConcurrentTest;

impl Test for StorageConcurrentTest {
    type State = ();
    type Action = StorageAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "storage-concurrent".to_owned(),
            description: Some(
                "Concurrent SQLite EncryptedStore operations (tray + CLI + Panic wipe)".to_owned(),
            ),
            max_steps: Some(12),
            bug: Some(PLANTED_BUG.to_owned()),
            services: None,
            hosts: vec!["store".to_owned()],
            concurrency: Some(4),
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("store", StorageHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<StorageAction>> {
        vec![
            Choice::exact(StorageAction::SaveConfig {
                sharing: true,
                strength_idx: 1,
            })
            .weight(2),
            Choice::exact(StorageAction::SaveConfig {
                sharing: false,
                strength_idx: 0,
            })
            .weight(2),
            Choice::exact(StorageAction::PutFileHash {
                key_idx: 0,
                mtime: 100,
            })
            .weight(2),
            Choice::exact(StorageAction::SetOverride {
                model_idx: 0,
                enabled: true,
            })
            .weight(2),
            Choice::exact(StorageAction::AppendProof { seq: 1 }),
            Choice::exact(StorageAction::AppendProof { seq: 2 }),
            Choice::exact(StorageAction::WipeTransient).weight(2),
            Choice::exact(StorageAction::ReadAll).weight(2),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: StorageAction) -> Result<(), Failure> {
        w.send("store", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, _sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: StorageReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-reply", e.to_string()))?;
        if !rep.ok {
            return Err(Failure::assert(
                "storage-op-succeeds",
                format!(
                    "EncryptedStore operation failed under concurrency: {}",
                    rep.error.unwrap_or_default()
                ),
            ));
        }
        if rep.identity_matches == Some(false) {
            return Err(Failure::assert(
                "identity-preserved",
                "identity unexpectedly changed during concurrent storage access",
            ));
        }
        Ok(())
    }

    fn check(&self, w: &World<'_, ()>) -> Result<(), Failure> {
        let app = w.app::<Arc<StorageApp>>("store");
        let store = app
            .open_handle()
            .map_err(|e| Failure::assert("reopen-db", e))?;
        let id = store
            .load_or_create_identity()
            .map_err(|e| Failure::assert("load-id", e.to_string()))?;
        let pk_hex = hex::encode(id.public_key_bytes());
        if pk_hex != app.initial_pk_hex {
            return Err(Failure::assert(
                "identity-survives-wipe",
                "local identity was lost or overwritten",
            ));
        }
        Ok(())
    }
}
