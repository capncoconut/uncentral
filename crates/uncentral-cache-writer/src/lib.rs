//! Atomic write-back into native AI tool caches (Hugging Face Hub, Ollama, LM Studio)
//! so downloaded open-weight models appear immediately in existing tools with zero manual moving.

use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Component, Path, PathBuf};

use sha1::Sha1;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::info;

/// Cache write-back errors.
#[derive(Debug, Error)]
pub enum CacheWriteError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid repository identifier: {0}")]
    InvalidRepoId(String),
    #[error("unsafe relative path rejected: {0}")]
    UnsafeRelativePath(String),
    #[error("sha-256 verification failed for {file}: expected {expected}, got {actual}")]
    HashMismatch {
        file: String,
        expected: String,
        actual: String,
    },
}

/// Staged file ready for atomic installation into a native cache.
#[derive(Debug, Clone)]
pub struct StagedFile {
    pub relative_path: String,
    pub staged_path: PathBuf,
    pub expected_sha256: Option<String>,
    /// True for large LFS files (stored under `blobs/<sha256>` in HF cache);
    /// false for small Git files (stored under `blobs/<git_oid>`).
    pub is_lfs: bool,
}

/// Returns the default real Hugging Face Hub cache directory (`$HF_HUB_CACHE`, `$HF_HOME/hub`,
/// or `~/.cache/huggingface/hub`).
pub fn default_hf_hub_cache_dir() -> PathBuf {
    if let Ok(hub) = std::env::var("HF_HUB_CACHE") {
        return PathBuf::from(hub);
    }
    if let Ok(hf_home) = std::env::var("HF_HOME") {
        return PathBuf::from(hf_home).join("hub");
    }
    directories::BaseDirs::new().map_or_else(
        || PathBuf::from(".cache/huggingface/hub"),
        |b| b.home_dir().join(".cache").join("huggingface").join("hub"),
    )
}

/// Atomically installs verified staged files into the real Hugging Face Hub model cache layout:
/// `<hub_dir>/models--<org>--<repo>/{blobs/<digest>, snapshots/<revision>/<relpath>, refs/main}`.
///
/// Existing tools (`huggingface_hub`, `transformers`, `mlx-lm`, `vllm`) immediately see the model
/// with `local_files_only=True`.
pub fn commit_to_huggingface_cache(
    hub_dir: &Path,
    repo_id: &str,
    revision: &str,
    files: &[StagedFile],
) -> Result<PathBuf, CacheWriteError> {
    commit_to_hf_cache_kind(hub_dir, "models", repo_id, revision, files)
}

/// Atomically installs verified pure-data staged files into the real Hugging Face Hub dataset
/// cache layout: `<hub_dir>/datasets--<org>--<repo>/{blobs, snapshots/<rev>, refs/main}`,
/// enforcing non-executable `0o644` permissions on Unix.
pub fn commit_to_huggingface_dataset_cache(
    hub_dir: &Path,
    repo_id: &str,
    revision: &str,
    files: &[StagedFile],
) -> Result<PathBuf, CacheWriteError> {
    commit_to_hf_cache_kind(hub_dir, "datasets", repo_id, revision, files)
}

fn commit_to_hf_cache_kind(
    hub_dir: &Path,
    kind_prefix: &str,
    repo_id: &str,
    revision: &str,
    files: &[StagedFile],
) -> Result<PathBuf, CacheWriteError> {
    validate_repo_id(repo_id)?;
    if revision.is_empty()
        || revision == "."
        || revision == ".."
        || revision.contains("..")
        || !revision
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(CacheWriteError::InvalidRepoId(revision.to_owned()));
    }

    // Phase 1: Validate all paths and verify every staged file's SHA-256 BEFORE mutating the cache
    // so a failing multi-file commit never leaves behind a partial snapshot directory.
    let mut verified_items = Vec::with_capacity(files.len());
    for item in files {
        validate_relative_path(&item.relative_path)?;
        let (sha256_hex, git_oid_hex) = hash_staged_file(&item.staged_path)?;
        if let Some(ref expected) = item.expected_sha256
            && !sha256_hex.eq_ignore_ascii_case(expected)
        {
            return Err(CacheWriteError::HashMismatch {
                file: item.relative_path.clone(),
                expected: expected.clone(),
                actual: sha256_hex,
            });
        }
        let blob_name = if item.is_lfs { sha256_hex } else { git_oid_hex };
        verified_items.push((item, blob_name));
    }

    let encoded_repo = format!("{kind_prefix}--{}", repo_id.replace('/', "--"));
    let repo_dir = hub_dir.join(encoded_repo);
    let blobs_dir = repo_dir.join("blobs");
    let snapshots_root = repo_dir.join("snapshots");
    let snap_dir = snapshots_root.join(revision);
    let refs_dir = repo_dir.join("refs");

    fs::create_dir_all(&blobs_dir)?;
    fs::create_dir_all(&snapshots_root)?;
    fs::create_dir_all(&refs_dir)?;

    // Phase 2: Build the revision snapshot inside a hidden staging directory, then swap atomically.
    let tmp_snap = snapshots_root.join(format!(".{revision}.uncentral.tmp"));
    let _ = fs::remove_dir_all(&tmp_snap);
    fs::create_dir_all(&tmp_snap)?;

    let commit_res: Result<(), CacheWriteError> = (|| {
        for (item, blob_name) in &verified_items {
            let blob_dest = blobs_dir.join(blob_name);
            if !blob_dest.exists() {
                atomic_move_or_copy(&item.staged_path, &blob_dest)?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&blob_dest, fs::Permissions::from_mode(0o644));
            }

            let link_path = tmp_snap.join(&item.relative_path);
            if let Some(parent) = link_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if link_path.exists() || link_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&link_path);
            }

            let depth = item.relative_path.matches('/').count();
            let mut rel_target = PathBuf::new();
            for _ in 0..(2 + depth) {
                rel_target.push("..");
            }
            rel_target.push("blobs");
            rel_target.push(blob_name);

            link_snapshot_entry(&rel_target, &blob_dest, &link_path)?;
        }

        if snap_dir.exists() {
            fs::remove_dir_all(&snap_dir)?;
        }
        fs::rename(&tmp_snap, &snap_dir)?;

        // Atomically write refs/main via temporary file + rename
        let ref_tmp = refs_dir.join(".main.uncentral.tmp");
        let ref_final = refs_dir.join("main");
        fs::write(&ref_tmp, format!("{revision}\n"))?;
        fs::rename(&ref_tmp, &ref_final)?;
        Ok(())
    })();

    if let Err(err) = commit_res {
        let _ = fs::remove_dir_all(&tmp_snap);
        return Err(err);
    }

    info!(kind = kind_prefix, repo = %repo_id, revision = %revision, files = files.len(), "installed verified asset into native Hugging Face cache");
    Ok(snap_dir)
}

/// Atomically installs verified staged files into a flat model folder (LM Studio / `~/models`).
pub fn commit_to_flat_model_dir(
    target_dir: &Path,
    files: &[StagedFile],
) -> Result<PathBuf, CacheWriteError> {
    fs::create_dir_all(target_dir)?;
    for item in files {
        validate_relative_path(&item.relative_path)?;
        let (sha256_hex, _) = hash_staged_file(&item.staged_path)?;
        if let Some(ref expected) = item.expected_sha256 {
            if !sha256_hex.eq_ignore_ascii_case(expected) {
                return Err(CacheWriteError::HashMismatch {
                    file: item.relative_path.clone(),
                    expected: expected.clone(),
                    actual: sha256_hex,
                });
            }
        }
        let dest = target_dir.join(&item.relative_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        atomic_move_or_copy(&item.staged_path, &dest)?;
    }
    Ok(target_dir.to_path_buf())
}

fn link_snapshot_entry(
    rel_target: &Path,
    blob_abs: &Path,
    link_path: &Path,
) -> Result<(), CacheWriteError> {
    #[cfg(unix)]
    {
        let _ = blob_abs;
        std::os::unix::fs::symlink(rel_target, link_path)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        // Try native symlink first; fall back to hardlink/copy on Windows without Developer Mode
        if std::os::windows::fs::symlink_file(rel_target, link_path).is_ok() {
            return Ok(());
        }
        if fs::hard_link(blob_abs, link_path).is_ok() {
            return Ok(());
        }
        fs::copy(blob_abs, link_path)?;
        Ok(())
    }
}

fn atomic_move_or_copy(src: &Path, dest: &Path) -> Result<(), CacheWriteError> {
    if fs::rename(src, dest).is_ok() {
        return Ok(());
    }
    // Cross-filesystem fallback: copy to sibling tmp, then atomic rename
    let tmp = dest.with_extension("uncentral.tmp");
    fs::copy(src, &tmp)?;
    fs::rename(&tmp, dest)?;
    let _ = fs::remove_file(src);
    Ok(())
}

fn hash_staged_file(path: &Path) -> Result<(String, String), CacheWriteError> {
    let meta = fs::metadata(path)?;
    let size = meta.len();
    let f = File::open(path)?;
    let mut reader = BufReader::with_capacity(1024 * 1024, f);
    let mut sha256 = Sha256::new();
    let mut git_sha1 = Sha1::new();
    git_sha1.update(format!("blob {size}\0").as_bytes());

    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha256.update(&buf[..n]);
        git_sha1.update(&buf[..n]);
    }
    Ok((
        hex::encode(sha256.finalize()),
        hex::encode(git_sha1.finalize()),
    ))
}

fn validate_repo_id(repo_id: &str) -> Result<(), CacheWriteError> {
    let parts: Vec<&str> = repo_id.split('/').collect();
    if parts.len() != 2
        || parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err(CacheWriteError::InvalidRepoId(repo_id.to_owned()));
    }
    if !repo_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return Err(CacheWriteError::InvalidRepoId(repo_id.to_owned()));
    }
    Ok(())
}

fn validate_relative_path(rel: &str) -> Result<(), CacheWriteError> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains(':')
    {
        return Err(CacheWriteError::UnsafeRelativePath(rel.to_owned()));
    }
    if rel
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(CacheWriteError::UnsafeRelativePath(rel.to_owned()));
    }
    for comp in Path::new(rel).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(CacheWriteError::UnsafeRelativePath(rel.to_owned()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commits_atomically_into_real_hf_cache_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let hub = tmp.path().join("hub");
        let staging = tmp.path().join("staging");
        fs::create_dir_all(&staging).unwrap();

        let cfg = staging.join("config.json");
        let weights = staging.join("model.safetensors");
        fs::write(&cfg, b"{\"model_type\":\"qwen2\"}").unwrap();
        let w_data = b"verified-model-weights-12345";
        let w_sha = hex::encode(Sha256::digest(w_data));
        fs::write(&weights, w_data).unwrap();

        let snap = commit_to_huggingface_cache(
            &hub,
            "Qwen/Qwen2.5-0.5B",
            "0123456789abcdef0123456789abcdef01234567",
            &[
                StagedFile {
                    relative_path: String::from("config.json"),
                    staged_path: cfg,
                    expected_sha256: None,
                    is_lfs: false,
                },
                StagedFile {
                    relative_path: String::from("model.safetensors"),
                    staged_path: weights,
                    expected_sha256: Some(w_sha.clone()),
                    is_lfs: true,
                },
            ],
        )
        .unwrap();

        assert!(snap.join("config.json").exists());
        assert!(snap.join("model.safetensors").exists());
        assert_eq!(fs::read(snap.join("model.safetensors")).unwrap(), w_data);
        let refs_main = hub
            .join("models--Qwen--Qwen2.5-0.5B")
            .join("refs")
            .join("main");
        assert_eq!(
            fs::read_to_string(refs_main).unwrap().trim(),
            "0123456789abcdef0123456789abcdef01234567"
        );
        let blob_path = hub
            .join("models--Qwen--Qwen2.5-0.5B")
            .join("blobs")
            .join(&w_sha);
        assert!(blob_path.is_file());
    }

    #[test]
    fn rejects_path_traversal_and_hash_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let staged = tmp.path().join("bad.bin");
        fs::write(&staged, b"hello").unwrap();

        let err = commit_to_huggingface_cache(
            tmp.path(),
            "org/repo",
            "abc123",
            &[StagedFile {
                relative_path: String::from("../escape.bin"),
                staged_path: staged.clone(),
                expected_sha256: None,
                is_lfs: true,
            }],
        )
        .unwrap_err();
        assert!(matches!(err, CacheWriteError::UnsafeRelativePath(_)));

        let err2 = commit_to_huggingface_cache(
            tmp.path(),
            "org/repo",
            "abc123",
            &[StagedFile {
                relative_path: String::from("model.safetensors"),
                staged_path: staged,
                expected_sha256: Some("0".repeat(64)),
                is_lfs: true,
            }],
        )
        .unwrap_err();
        assert!(matches!(err2, CacheWriteError::HashMismatch { .. }));
    }

    #[test]
    fn fuzz_hostile_paths_revisions_and_repo_ids_are_always_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let staged = tmp.path().join("payload.bin");
        fs::write(&staged, b"safe").unwrap();

        let hostile_paths = [
            "",
            "/",
            "/etc/passwd",
            ".",
            "..",
            "../outside",
            "a/../../outside",
            "a/./b",
            "a\\b",
            "..\\outside",
            "weights\0.safetensors",
            "sub/\0bad",
        ];
        for p in hostile_paths {
            assert!(
                validate_relative_path(p).is_err(),
                "expected hostile relative path {p:?} to fail"
            );
        }

        let hostile_revs = [
            "", ".", "..", "a..b", "../main", "main/sub", "a\\b", "rev\0",
        ];
        for rev in hostile_revs {
            let err = commit_to_huggingface_cache(
                tmp.path(),
                "org/repo",
                rev,
                &[StagedFile {
                    relative_path: String::from("config.json"),
                    staged_path: staged.clone(),
                    expected_sha256: None,
                    is_lfs: false,
                }],
            )
            .unwrap_err();
            assert!(
                matches!(err, CacheWriteError::InvalidRepoId(_)),
                "expected hostile revision {rev:?} to be rejected"
            );
        }

        let hostile_repos = [
            "",
            "single",
            "a/b/c",
            "../etc",
            "org/..",
            "./repo",
            "org/repo\0",
            "org/repo with space",
            "org/repo?x=1",
        ];
        for repo in hostile_repos {
            assert!(
                validate_repo_id(repo).is_err(),
                "expected hostile repo_id {repo:?} to be rejected"
            );
        }

        // Randomized fuzzing of 300 adversarial path strings containing traversal/null/slash mixes.
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let tokens = ["..", ".", "/", "\\", "\0", "a", "model.bin", "C:"];
        for _ in 0..300 {
            let mut candidate = String::new();
            for _ in 0..4 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                candidate.push_str(tokens[(x as usize) % tokens.len()]);
            }
            if candidate.starts_with('/')
                || candidate.contains('\\')
                || candidate.contains('\0')
                || candidate.contains(':')
                || candidate
                    .split('/')
                    .any(|s| s.is_empty() || s == "." || s == "..")
            {
                assert!(
                    validate_relative_path(&candidate).is_err(),
                    "fuzz candidate {candidate:?} bypassed validation"
                );
            }
        }
    }

    #[test]
    fn commits_hf_dataset_cache_non_executable() {
        let tmp = tempfile::tempdir().unwrap();
        let hub = tmp.path().join("hub");
        let staged = tmp.path().join("train.parquet");
        fs::write(&staged, b"PAR1payloadPAR1").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let snap = commit_to_huggingface_dataset_cache(
            &hub,
            "open/tiny-ds",
            "abc123",
            &[StagedFile {
                relative_path: String::from("data/train.parquet"),
                staged_path: staged,
                expected_sha256: None,
                is_lfs: true,
            }],
        )
        .unwrap();

        assert!(snap.starts_with(hub.join("datasets--open--tiny-ds")));
        let committed = snap.join("data/train.parquet");
        assert_eq!(fs::read(&committed).unwrap(), b"PAR1payloadPAR1");
        assert_eq!(
            fs::read_to_string(hub.join("datasets--open--tiny-ds/refs/main")).unwrap(),
            "abc123\n"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&committed).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "dataset blobs must never be executable");
        }
    }
}
