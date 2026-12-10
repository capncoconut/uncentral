//! Model 6: Security boundary models for WebDataset `.tar` validation (`dataset_guard`),
//! Hugging Face double-dash repo slug scanning, and `uncentral-updater` URL scheme validation.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World};
use tempfile::TempDir;
use uncentral_core::NetworkMode;
use uncentral_scanner::dataset_guard::validate_dataset_file_on_disk;
use uncentral_scanner::scan_huggingface_hub;
use uncentral_updater::{UpdateError, fetch_signed_envelope};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SecurityAction {
    /// WebDataset `.tar` with POSIX USTAR `prefix` field (`../../escape`) + innocent `name` (`a.txt`).
    TarUstarPrefixTraversal,
    /// WebDataset `.tar` with PAX extended header (`typeflag='x'`) overriding path to `evil.py`.
    TarPaxExtendedHeaderBypass,
    /// WebDataset `.tar` with innocent member `sample.txt` carrying ELF binary payload + mode `0755`.
    TarEmbeddedElfPayload,
    /// Hugging Face cache directory whose repo name contains `--` (valid on HF, e.g. `org/my--model`).
    ScanDoubleDashHfRepo,
    /// Updater URL with lookalike loopback prefix (`http://localhost.attacker.invalid/manifest.json`).
    UpdaterLookalikeHttpUrl,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecurityReply {
    pub accepted_unsafe: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct SecuritySnap {
    pub checks_run: u64,
}

pub struct SecurityApp {
    _dir: TempDir,
    work_dir: PathBuf,
    rt: tokio::runtime::Runtime,
    checks_run: u64,
}

fn build_ustar_header(name: &str, prefix: &str, mode: u32, size: u64, typeflag: u8) -> [u8; 512] {
    let mut hdr = [0u8; 512];
    let nb = name.as_bytes();
    hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    let mode_s = format!("{mode:07o}\0");
    hdr[100..108].copy_from_slice(mode_s.as_bytes());
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_s = format!("{size:011o}\0");
    hdr[124..136].copy_from_slice(size_s.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let pb = prefix.as_bytes();
    hdr[345..345 + pb.len().min(155)].copy_from_slice(&pb[..pb.len().min(155)]);

    let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
    let chk = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk.as_bytes());
    hdr
}

fn append_tar_entry(
    buf: &mut Vec<u8>,
    name: &str,
    prefix: &str,
    mode: u32,
    typeflag: u8,
    payload: &[u8],
) {
    let hdr = build_ustar_header(name, prefix, mode, payload.len() as u64, typeflag);
    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(payload);
    let rem = payload.len() % 512;
    if rem != 0 {
        buf.resize(buf.len() + (512 - rem), 0);
    }
}

impl SecurityApp {
    fn apply(&mut self, action: &SecurityAction) -> SecurityReply {
        self.checks_run += 1;
        match action {
            SecurityAction::TarUstarPrefixTraversal => {
                let mut tar = Vec::new();
                append_tar_entry(&mut tar, "a.txt", "../../.ssh", 0o644, b'0', b"pwned");
                tar.resize(tar.len() + 1024, 0);
                let p = self.work_dir.join("ustar-prefix.tar");
                fs::write(&p, &tar).unwrap();
                let res = validate_dataset_file_on_disk("shard-000.tar", &p);
                SecurityReply {
                    accepted_unsafe: res.is_ok(),
                    detail: format!("validate_dataset_file_on_disk returned {res:?}"),
                }
            }
            SecurityAction::TarPaxExtendedHeaderBypass => {
                let mut tar = Vec::new();
                let pax_payload = b"22 path=../../evil.py\n";
                append_tar_entry(&mut tar, "PaxHeader", "", 0o644, b'x', pax_payload);
                append_tar_entry(&mut tar, "innocent.txt", "", 0o644, b'0', b"import os\n");
                tar.resize(tar.len() + 1024, 0);
                let p = self.work_dir.join("pax-bypass.tar");
                fs::write(&p, &tar).unwrap();
                let res = validate_dataset_file_on_disk("shard-001.tar", &p);
                SecurityReply {
                    accepted_unsafe: res.is_ok(),
                    detail: format!("validate_dataset_file_on_disk returned {res:?}"),
                }
            }
            SecurityAction::TarEmbeddedElfPayload => {
                let mut tar = Vec::new();
                let elf = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
                append_tar_entry(&mut tar, "sample.txt", "", 0o755, b'0', elf);
                tar.resize(tar.len() + 1024, 0);
                let p = self.work_dir.join("elf-inside.tar");
                fs::write(&p, &tar).unwrap();
                let res = validate_dataset_file_on_disk("shard-002.tar", &p);
                SecurityReply {
                    accepted_unsafe: res.is_ok(),
                    detail: format!("validate_dataset_file_on_disk returned {res:?}"),
                }
            }
            SecurityAction::ScanDoubleDashHfRepo => {
                let hub = self.work_dir.join("hub-dd");
                let snap = hub
                    .join("models--org--my--model")
                    .join("snapshots")
                    .join("rev1");
                fs::create_dir_all(&snap).unwrap();
                fs::write(snap.join("model.safetensors"), b"weights").unwrap();
                let found = scan_huggingface_hub(&hub);
                let got_repo = found
                    .first()
                    .and_then(|m| m.hf_repo_id.clone())
                    .unwrap_or_default();
                let corrupted_repo_id = got_repo != "org/my--model";
                SecurityReply {
                    accepted_unsafe: corrupted_repo_id,
                    detail: format!(
                        "expected hf_repo_id='org/my--model', scanner produced '{got_repo}'"
                    ),
                }
            }
            SecurityAction::UpdaterLookalikeHttpUrl => {
                // Plaintext HTTP to a non-localhost domain starting with `http://localhost.`
                // MUST be rejected with `UpdateError::UnsafeUrl` BEFORE any DNS/HTTP attempt!
                let res = self.rt.block_on(fetch_signed_envelope(
                    "http://localhost.invalid/release-manifest.signed.json",
                    &NetworkMode::Everyday,
                ));
                let bypassed_url_check = !matches!(res, Err(UpdateError::UnsafeUrl(_)));
                SecurityReply {
                    accepted_unsafe: bypassed_url_check,
                    detail: format!(
                        "expected Err(UnsafeUrl) for http://localhost.invalid, got {res:?}"
                    ),
                }
            }
        }
    }
}

pub struct SecurityHost;

impl Host for SecurityHost {
    type App = SecurityApp;
    type Action = SecurityAction;
    type Reply = SecurityReply;
    type Snap = SecuritySnap;

    fn open(&self, _ctx: &HostCtx) -> Result<Self::App, Failure> {
        let dir = tempfile::tempdir().map_err(|e| Failure::assert("open-tmp", e.to_string()))?;
        let work_dir = dir.path().to_path_buf();
        let rt = tokio::runtime::Runtime::new()
            .map_err(|e| Failure::assert("open-rt", e.to_string()))?;
        Ok(SecurityApp {
            _dir: dir,
            work_dir,
            rt,
            checks_run: 0,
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
        Some(SecuritySnap {
            checks_run: app.checks_run,
        })
    }
}

pub struct SecurityBoundariesTest;

impl Test for SecurityBoundariesTest {
    type State = ();
    type Action = SecurityAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "security-boundaries".to_owned(),
            description: Some(
                "WebDataset tar PAX/USTAR/ELF bypasses, HF double-dash repo slug, and updater HTTP lookalike URL"
                    .to_owned(),
            ),
            max_steps: Some(6),
            bug: None,
            services: None,
            hosts: vec!["sec".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("sec", SecurityHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<SecurityAction>> {
        vec![
            Choice::exact(SecurityAction::TarUstarPrefixTraversal),
            Choice::exact(SecurityAction::TarPaxExtendedHeaderBypass),
            Choice::exact(SecurityAction::TarEmbeddedElfPayload),
            Choice::exact(SecurityAction::ScanDoubleDashHfRepo),
            Choice::exact(SecurityAction::UpdaterLookalikeHttpUrl),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: SecurityAction) -> Result<(), Failure> {
        w.send("sec", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: SecurityReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-reply", e.to_string()))?;
        let action: SecurityAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;
        if rep.accepted_unsafe {
            let name = match action {
                SecurityAction::TarUstarPrefixTraversal => "tar-ustar-prefix-traversal-blocked",
                SecurityAction::TarPaxExtendedHeaderBypass => "tar-pax-header-bypass-blocked",
                SecurityAction::TarEmbeddedElfPayload => "tar-embedded-elf-blocked",
                SecurityAction::ScanDoubleDashHfRepo => "hf-double-dash-repo-preserved",
                SecurityAction::UpdaterLookalikeHttpUrl => {
                    "updater-rejects-http-localhost-lookalike"
                }
            };
            return Err(Failure::assert(name, rep.detail));
        }
        Ok(())
    }
}
