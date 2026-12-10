//! Model 4: `uncentral-cache-writer` atomicity, Unix `0o644` enforcement, and scanner coherence.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World};
use tempfile::TempDir;
use uncentral_cache_writer::{
    StagedFile, commit_to_huggingface_cache, commit_to_huggingface_dataset_cache,
};
use uncentral_scanner::scan_huggingface_hub;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum CacheAction {
    CommitDataset {
        rev_idx: u8,
        content_idx: u8,
        exec_bit: bool,
        fail_second_file: bool,
    },
    CommitModel {
        rev_idx: u8,
        content_idx: u8,
        fail_second_file: bool,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CacheReply {
    pub ok: bool,
    pub rev: String,
    pub refs_main: Option<String>,
    pub snapshot_exists: bool,
    pub any_exec_blob: bool,
    pub scanner_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct CacheSnap {
    pub refs_main: Option<String>,
    pub snapshot_dirs: usize,
    pub any_exec_blob: bool,
}

pub struct CacheApp {
    _dir: TempDir,
    hub_dir: PathBuf,
    staging_dir: PathBuf,
    counter: u64,
}

impl CacheApp {
    fn repo_dir(&self, is_dataset: bool) -> PathBuf {
        let prefix = if is_dataset { "datasets" } else { "models" };
        self.hub_dir.join(format!("{prefix}--open--demo"))
    }

    fn any_exec_blob(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for prefix in ["models", "datasets"] {
                let blobs = self
                    .hub_dir
                    .join(format!("{prefix}--open--demo"))
                    .join("blobs");
                if let Ok(entries) = fs::read_dir(&blobs) {
                    for e in entries.flatten() {
                        if let Ok(meta) = e.metadata()
                            && meta.is_file()
                            && (meta.permissions().mode() & 0o111) != 0
                        {
                            return true;
                        }
                    }
                }
            }
            false
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn apply(&mut self, action: &CacheAction) -> CacheReply {
        self.counter += 1;
        let run_stage = self.staging_dir.join(format!("run-{}", self.counter));
        let _ = fs::create_dir_all(&run_stage);

        let (is_dataset, rev_idx, content_idx, exec_bit, fail_second_file) = match *action {
            CacheAction::CommitDataset {
                rev_idx,
                content_idx,
                exec_bit,
                fail_second_file,
            } => (true, rev_idx, content_idx, exec_bit, fail_second_file),
            CacheAction::CommitModel {
                rev_idx,
                content_idx,
                fail_second_file,
            } => (false, rev_idx, content_idx, false, fail_second_file),
        };

        let rev = format!("rev{rev_idx}");
        let f1_path = run_stage.join("file1");
        let f2_path = run_stage.join("file2");
        let f1_bytes = format!("PAR1payload-{content_idx}-aPAR1");
        let f2_bytes = format!("PAR1payload-{content_idx}-bPAR1");
        fs::write(&f1_path, &f1_bytes).unwrap();
        fs::write(&f2_path, &f2_bytes).unwrap();

        #[cfg(unix)]
        if exec_bit {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&f1_path, fs::Permissions::from_mode(0o755));
        }

        let files = if is_dataset {
            vec![
                StagedFile {
                    relative_path: String::from("data/a.parquet"),
                    staged_path: f1_path,
                    expected_sha256: None,
                    is_lfs: true,
                },
                StagedFile {
                    relative_path: String::from("data/b.parquet"),
                    staged_path: f2_path,
                    expected_sha256: fail_second_file.then(|| "0".repeat(64)),
                    is_lfs: true,
                },
            ]
        } else {
            vec![
                StagedFile {
                    relative_path: String::from("config.json"),
                    staged_path: f1_path,
                    expected_sha256: None,
                    is_lfs: false,
                },
                StagedFile {
                    relative_path: String::from("model.safetensors"),
                    staged_path: f2_path,
                    expected_sha256: fail_second_file.then(|| "0".repeat(64)),
                    is_lfs: true,
                },
            ]
        };

        let ok = if is_dataset {
            commit_to_huggingface_dataset_cache(&self.hub_dir, "open/demo", &rev, &files).is_ok()
        } else {
            commit_to_huggingface_cache(&self.hub_dir, "open/demo", &rev, &files).is_ok()
        };

        let repo_dir = self.repo_dir(is_dataset);
        let refs_main = fs::read_to_string(repo_dir.join("refs/main"))
            .ok()
            .map(|s| s.trim().to_owned());
        let snapshot_exists = repo_dir.join("snapshots").join(&rev).exists();
        let scanner_count = scan_huggingface_hub(&self.hub_dir).len();

        CacheReply {
            ok,
            rev,
            refs_main,
            snapshot_exists,
            any_exec_blob: self.any_exec_blob(),
            scanner_count,
        }
    }
}

pub struct CacheHost;

impl Host for CacheHost {
    type App = CacheApp;
    type Action = CacheAction;
    type Reply = CacheReply;
    type Snap = CacheSnap;

    fn open(&self, _ctx: &HostCtx) -> Result<Self::App, Failure> {
        let dir = tempfile::tempdir().map_err(|e| Failure::assert("open-tmp", e.to_string()))?;
        let hub_dir = dir.path().join("hub");
        let staging_dir = dir.path().join("staging");
        fs::create_dir_all(&hub_dir).unwrap();
        fs::create_dir_all(&staging_dir).unwrap();
        Ok(CacheApp {
            _dir: dir,
            hub_dir,
            staging_dir,
            counter: 0,
        })
    }

    fn act(
        &self,
        app: &mut Self::App,
        action: Self::Action,
        _ctx: &HostCtx,
    ) -> Result<Self::Reply, Failure> {
        Ok(app.apply(&action))
    }

    fn observe(&self, app: &Self::App, _ctx: &HostCtx) -> Option<Self::Snap> {
        let ds_dir = app.repo_dir(true);
        let refs_main = fs::read_to_string(ds_dir.join("refs/main"))
            .ok()
            .map(|s| s.trim().to_owned());
        let snapshot_dirs = fs::read_dir(ds_dir.join("snapshots"))
            .map(|rd| rd.flatten().count())
            .unwrap_or(0);
        Some(CacheSnap {
            refs_main,
            snapshot_dirs,
            any_exec_blob: app.any_exec_blob(),
        })
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CacheState {
    pub had_rev_before: bool,
}

pub struct CacheWriterTest;

impl Test for CacheWriterTest {
    type State = CacheState;
    type Action = CacheAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "cache-writer".to_owned(),
            description: Some(
                "HF cache commit atomicity on hash mismatch, 0o644 enforcement, and scanner coherence"
                    .to_owned(),
            ),
            max_steps: Some(10),
            bug: None,
            services: None,
            hosts: vec!["cache".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("cache", CacheHost)
    }

    fn state(&self) -> CacheState {
        CacheState::default()
    }

    fn choices(&self, _w: &World<'_, CacheState>) -> Vec<Choice<CacheAction>> {
        vec![
            Choice::exact(CacheAction::CommitDataset {
                rev_idx: 1,
                content_idx: 1,
                exec_bit: true,
                fail_second_file: false,
            })
            .weight(2),
            Choice::exact(CacheAction::CommitDataset {
                rev_idx: 2,
                content_idx: 2,
                exec_bit: false,
                fail_second_file: true,
            })
            .weight(2),
            Choice::exact(CacheAction::CommitModel {
                rev_idx: 1,
                content_idx: 1,
                fail_second_file: false,
            }),
            Choice::exact(CacheAction::CommitModel {
                rev_idx: 2,
                content_idx: 2,
                fail_second_file: true,
            }),
        ]
    }

    fn act(&self, w: &mut World<'_, CacheState>, action: CacheAction) -> Result<(), Failure> {
        let app = w.app::<CacheApp>("cache");
        let (is_ds, rev_idx) = match action {
            CacheAction::CommitDataset { rev_idx, .. } => (true, rev_idx),
            CacheAction::CommitModel { rev_idx, .. } => (false, rev_idx),
        };
        w.state.had_rev_before = app
            .repo_dir(is_ds)
            .join("snapshots")
            .join(format!("rev{rev_idx}"))
            .exists();
        w.send("cache", action);
        Ok(())
    }

    fn reply(
        &self,
        w: &mut World<'_, CacheState>,
        _sent: &Sent,
        reply: Value,
    ) -> Result<(), Failure> {
        let rep: CacheReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-reply", e.to_string()))?;

        if rep.any_exec_blob {
            return Err(Failure::assert(
                "blobs-non-executable",
                "committed blob has executable permission bits set",
            ));
        }

        // If commit failed on a brand-new revision, it must NOT leave a partial snapshot directory
        // behind in ~/.cache/huggingface/hub/.../snapshots/<rev>!
        if !rep.ok && !w.state.had_rev_before && rep.snapshot_exists {
            return Err(Failure::assert(
                "failed-commit-leaves-no-partial-snapshot",
                format!(
                    "failed multi-file commit left partial snapshot directory '{}' behind (and scanner sees {} repos)",
                    rep.rev, rep.scanner_count
                ),
            ));
        }

        Ok(())
    }
}
