//! Pure-data anti-malware and structural validator for ML datasets.
//!
//! Enforces a strict fail-closed defense-in-depth policy so malicious executables, Python loading
//! scripts (`trust_remote_code`), pickle RCE files, archive bombs, or polyglot binaries renamed
//! to `.parquet`/`.jsonl` can NEVER be auto-seeded or downloaded as datasets:
//! 1. Strict relative-path & pure-data extension allowlist (usable pre-download on BEP-9 metadata).
//! 2. Magic-byte binary sniffer across every file regardless of extension (ELF, PE, Mach-O,
//!    shebang, ZIP/RAR/7z/gzip, WASM, PDF, Java class, Python pickle opcodes).
//! 3. Structural format checks (`PAR1` header + footer on `.parquet`, `ARROW1` on `.arrow`/`.ipc`,
//!    UTF-8 + zero-NUL on `.jsonl`/`.csv`/`.json`, safe USTAR member inspection on WebDataset `.tar`).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path};

use uncentral_core::ModelFile;

/// Maximum files permitted inside a single auto-seeded dataset (prevents inode/hash DoS).
pub const MAX_DATASET_FILES: usize = 50_000;

/// Maximum tar entries inspected inside a single WebDataset `.tar` shard.
const MAX_WEBDATASET_TAR_ENTRIES: usize = 250_000;

/// Pure-data dataset extensions eligible for seeding.
const ALLOWED_DATA_EXTENSIONS: &[&str] = &[
    "parquet", "arrow", "ipc", "jsonl", "ndjson", "json", "csv", "tsv", "txt", "md", "tar",
];

/// Pure-data shard extensions (at least one must exist for a directory to count as a dataset).
const PRIMARY_SHARD_EXTENSIONS: &[&str] = &[
    "parquet", "arrow", "ipc", "jsonl", "ndjson", "csv", "tsv", "tar",
];

/// Exact top-level/nested metadata filenames allowed alongside dataset shards.
const ALLOWED_METADATA_FILENAMES: &[&str] = &[
    "readme.md",
    "readme",
    "license",
    "license.txt",
    "license.md",
    "notice",
    "copying",
    "dataset_info.json",
    "dataset_infos.json",
    "state.json",
    ".gitattributes",
];

/// Safe inner media/text extensions permitted inside WebDataset `.tar` shards.
const ALLOWED_WEBDATASET_INNER_EXTENSIONS: &[&str] = &[
    "txt", "json", "jsonl", "parquet", "csv", "tsv", "jpg", "jpeg", "png", "webp", "wav", "flac",
    "mp3", "ogg", "npy", "cls", "caption",
];

/// Result of validating a local dataset directory or downloaded dataset files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatasetSafetyReport {
    Safe { data_shards: usize },
    Rejected { file: String, reason: String },
}

/// Pre-download filename gate (usable on untrusted BEP-9 `ut_metadata` file lists before a single
/// payload byte touches disk). Enforces strict pure-data allowlist and rejects traversal/scripts.
pub fn validate_dataset_filename(rel_path: &str) -> Result<(), String> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.contains(':')
    {
        return Err(String::from("unsafe characters in dataset path"));
    }
    let path = Path::new(rel_path);
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            _ => return Err(String::from("path traversal component rejected")),
        }
    }
    if !has_normal {
        return Err(String::from("empty dataset relative path"));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if ALLOWED_METADATA_FILENAMES.contains(&file_name.as_str()) {
        return Ok(());
    }

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if ALLOWED_DATA_EXTENSIONS.contains(&ext.as_str()) {
        return Ok(());
    }

    Err(format!(
        "extension '.{ext}' is not in the pure-data dataset allowlist (executables, scripts, pickles, and archives are blocked)"
    ))
}

/// Validates an entire untrusted torrent file list (from BEP-9 `ut_metadata`) as a safe dataset
/// BEFORE downloading any piece payloads.
pub fn validate_torrent_file_list_for_dataset(rel_paths: &[String]) -> Result<(), String> {
    if rel_paths.is_empty() {
        return Err(String::from("dataset torrent contains zero files"));
    }
    if rel_paths.len() > MAX_DATASET_FILES {
        return Err(format!(
            "dataset file count ({}) exceeds safety limit ({MAX_DATASET_FILES})",
            rel_paths.len()
        ));
    }
    let mut shard_count = 0usize;
    for rel in rel_paths {
        // BEP-47 padding files are synthetic and never written to disk
        if rel.starts_with(".pad/") {
            continue;
        }
        validate_dataset_filename(rel)?;
        if is_primary_dataset_shard(rel) {
            shard_count += 1;
        }
    }
    if shard_count == 0 {
        return Err(String::from(
            "dataset contains no recognized pure-data shards (.parquet/.arrow/.jsonl/.csv/.tar)",
        ));
    }
    Ok(())
}

/// Returns true if `rel_path` has a recognized primary ML dataset shard extension.
pub fn is_primary_dataset_shard(rel_path: &str) -> bool {
    Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| PRIMARY_SHARD_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

/// Inspects `head` bytes for dangerous executable, script, pickle, or archive magic headers
/// regardless of filename extension (catches polyglots and renamed binaries).
pub fn sniff_dangerous_magic(head: &[u8]) -> Option<&'static str> {
    if head.len() >= 4 {
        if &head[..4] == b"\x7fELF" {
            return Some("ELF executable binary");
        }
        if matches!(
            &head[..4],
            [0xFE, 0xED, 0xFA, 0xCE | 0xCF]
                | [0xCE | 0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
        ) {
            return Some("Mach-O / Java class binary");
        }
        if &head[..4] == b"PK\x03\x04" || &head[..4] == b"PK\x05\x06" {
            return Some("ZIP archive (blocked against archive/macro bombs)");
        }
        if &head[..4] == b"\0asm" {
            return Some("WebAssembly binary");
        }
        if &head[..4] == b"%PDF" {
            return Some("PDF active document");
        }
        if &head[..4] == b"Rar!" {
            return Some("RAR archive");
        }
    }
    if head.len() >= 6 && &head[..6] == b"7z\xBC\xAF\x27\x1C" {
        return Some("7z archive");
    }
    if head.len() >= 2 {
        if &head[..2] == b"MZ" {
            return Some("Windows PE/MZ executable");
        }
        if &head[..2] == b"#!" {
            return Some("shebang executable script");
        }
        if &head[..2] == b"\x1f\x8b" {
            return Some("gzip compressed blob (uninspected archive)");
        }
        // Python pickle protocols 2..=5 begin with PROTO opcode 0x80 followed by version byte 2..=5
        if head[0] == 0x80 && (2..=5).contains(&head[1]) {
            return Some("Python pickle payload (arbitrary code execution risk)");
        }
    }
    None
}

/// Performs filename, magic-byte, and structural validation on a single dataset file on disk.
pub fn validate_dataset_file_on_disk(rel_path: &str, disk_path: &Path) -> Result<(), String> {
    validate_dataset_filename(rel_path)?;

    let mut file = File::open(disk_path).map_err(|e| format!("unable to open file: {e}"))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("unable to stat file: {e}"))?
        .len();

    let mut head = [0u8; 16];
    let n = file
        .read(&mut head)
        .map_err(|e| format!("failed reading header: {e}"))?;
    let head_slice = &head[..n];

    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    // Every non-tar file is screened against executable/pickle/archive magic headers
    if ext != "tar"
        && let Some(kind) = sniff_dangerous_magic(head_slice)
    {
        return Err(format!("dangerous magic header detected: {kind}"));
    }

    match ext.as_str() {
        "parquet" => {
            if file_len < 12 || n < 4 || &head_slice[..4] != b"PAR1" {
                return Err(String::from(
                    "invalid Parquet file: missing PAR1 header magic",
                ));
            }
            let mut tail = [0u8; 4];
            file.seek(SeekFrom::End(-4))
                .and_then(|_| file.read_exact(&mut tail))
                .map_err(|e| format!("failed reading Parquet footer: {e}"))?;
            if &tail != b"PAR1" {
                return Err(String::from(
                    "invalid Parquet file: missing PAR1 footer magic",
                ));
            }
        }
        "arrow" | "ipc" => {
            let is_arrow_file = n >= 6 && &head_slice[..6] == b"ARROW1";
            let is_arrow_stream = n >= 4 && head_slice[..4] == [0xFF, 0xFF, 0xFF, 0xFF];
            if !is_arrow_file && !is_arrow_stream {
                return Err(String::from(
                    "invalid Arrow IPC file: missing ARROW1 or IPC continuation header",
                ));
            }
        }
        "tar" => {
            validate_webdataset_tar(&mut file)?;
        }
        "jsonl" | "ndjson" | "json" | "csv" | "tsv" | "txt" | "md" | "" => {
            // Check up to the first 64 KiB for valid UTF-8 and zero NUL bytes
            file.seek(SeekFrom::Start(0))
                .map_err(|e| format!("seek failed: {e}"))?;
            let to_read = (file_len as usize).min(64 * 1024);
            let mut sample = vec![0u8; to_read];
            file.read_exact(&mut sample)
                .map_err(|e| format!("read failed: {e}"))?;
            if sample.contains(&0u8) {
                return Err(String::from(
                    "NUL byte detected inside text/JSONL/CSV dataset file",
                ));
            }
            if std::str::from_utf8(&sample).is_err() {
                // Allow a multi-byte UTF-8 sequence split right at the 64 KiB boundary
                let trim_end = sample.len().saturating_sub(3);
                if std::str::from_utf8(&sample[..trim_end]).is_err() {
                    return Err(String::from(
                        "non-UTF-8 binary content detected inside text dataset file",
                    ));
                }
            }
        }
        _ => {}
    }

    Ok(())
}

/// Validates every USTAR / PAX header and inner payload magic bytes inside a WebDataset `.tar`
/// shard without extracting anything: rejects USTAR `prefix` / PAX `path` traversal, symlinks,
/// executable mode bits (`0o111`), disallowed extensions, and embedded binary/pickle magic bytes.
fn validate_webdataset_tar(file: &mut File) -> Result<(), String> {
    const MAX_PAX_BYTES: u64 = 64 * 1024;

    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("tar seek failed: {e}"))?;
    let mut header = [0u8; 512];
    let mut entries = 0usize;
    let mut zero_blocks = 0u8;
    let mut pending_pax_path: Option<String> = None;

    loop {
        let mut read_so_far = 0usize;
        while read_so_far < 512 {
            let n = file
                .read(&mut header[read_so_far..])
                .map_err(|e| format!("tar header read failed: {e}"))?;
            if n == 0 {
                if read_so_far == 0 && entries > 0 {
                    return Ok(());
                }
                return Err(String::from("truncated or empty WebDataset tar shard"));
            }
            read_so_far += n;
        }

        if header.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            if zero_blocks >= 2 {
                if entries == 0 {
                    return Err(String::from("empty WebDataset tar shard"));
                }
                return Ok(());
            }
            continue;
        }
        zero_blocks = 0;

        entries += 1;
        if entries > MAX_WEBDATASET_TAR_ENTRIES {
            return Err(String::from("WebDataset tar exceeds entry safety limit"));
        }

        // Verify tar header checksum (standard POSIX unsigned sum)
        let stored_chk = parse_octal(&header[148..156])
            .ok_or_else(|| String::from("invalid tar header checksum"))?;
        let mut computed_chk: u64 = 0;
        for (idx, &b) in header.iter().enumerate() {
            if (148..156).contains(&idx) {
                computed_chk += u64::from(b' ');
            } else {
                computed_chk += u64::from(b);
            }
        }
        if stored_chk != computed_chk {
            return Err(String::from("corrupt WebDataset tar header checksum"));
        }

        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&header[..name_end])
            .map_err(|_| String::from("non-UTF-8 tar member name"))?;
        let prefix_end = header[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        let prefix = std::str::from_utf8(&header[345..345 + prefix_end])
            .map_err(|_| String::from("non-UTF-8 tar USTAR prefix"))?;
        let mode = parse_octal(&header[100..108])
            .ok_or_else(|| String::from("invalid tar member mode"))?;
        let typeflag = header[156];
        let size = parse_octal(&header[124..136])
            .ok_or_else(|| String::from("invalid tar member size"))?;

        // Reject symlinks, hardlinks, device nodes, FIFOs, GNU LongLink tricks, and global PAX
        if !matches!(typeflag, 0 | b'0' | b'5' | b'x') {
            return Err(format!(
                "disallowed tar member typeflag '{typeflag}' in WebDataset shard"
            ));
        }

        let padded_size = size.div_ceil(512).saturating_mul(512);

        // Parse per-file PAX extended header (`typeflag == b'x'`) so `path=` / `linkpath=` cannot bypass checks
        if typeflag == b'x' {
            if size > MAX_PAX_BYTES {
                return Err(String::from("oversized PAX header inside WebDataset tar"));
            }
            let mut pax_buf = vec![0u8; size as usize];
            file.read_exact(&mut pax_buf)
                .map_err(|e| format!("failed reading PAX header: {e}"))?;
            let pad_rem = padded_size.saturating_sub(size);
            if pad_rem > 0 {
                file.seek(SeekFrom::Current(pad_rem as i64))
                    .map_err(|e| format!("tar PAX pad seek failed: {e}"))?;
            }
            let pax_str = std::str::from_utf8(&pax_buf)
                .map_err(|_| String::from("non-UTF-8 PAX header in WebDataset tar"))?;
            for line in pax_str.lines() {
                let Some((_len, kv)) = line.split_once(' ') else {
                    continue;
                };
                if let Some(val) = kv.strip_prefix("linkpath=") {
                    return Err(format!(
                        "disallowed PAX linkpath '{val}' inside WebDataset tar"
                    ));
                }
                if let Some(val) = kv.strip_prefix("path=") {
                    pending_pax_path = Some(val.to_owned());
                }
            }
            continue;
        }

        let effective_path = if let Some(pax_path) = pending_pax_path.take() {
            pax_path
        } else if !prefix.is_empty() {
            format!("{prefix}/{name}")
        } else {
            name.to_owned()
        };

        if matches!(typeflag, 0 | b'0') {
            if (mode & 0o111) != 0 {
                return Err(format!(
                    "executable mode (0o{mode:o}) disallowed inside WebDataset tar ('{effective_path}')"
                ));
            }
            if effective_path.contains("..")
                || effective_path.starts_with('/')
                || effective_path.contains('\\')
                || effective_path.contains('\0')
            {
                return Err(format!(
                    "unsafe path '{effective_path}' inside WebDataset tar"
                ));
            }
            let inner_ext = Path::new(&effective_path)
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            if !ALLOWED_WEBDATASET_INNER_EXTENSIONS.contains(&inner_ext.as_str()) {
                return Err(format!(
                    "disallowed file extension '.{inner_ext}' inside WebDataset tar ('{effective_path}')"
                ));
            }

            // Sniff leading payload bytes inside the tar member for disguised executables/pickles/archives
            let sniff_len = (size.min(64)) as usize;
            if sniff_len > 0 {
                let mut head = vec![0u8; sniff_len];
                file.read_exact(&mut head)
                    .map_err(|e| format!("tar payload read failed: {e}"))?;
                if let Some(danger) = sniff_dangerous_magic(&head) {
                    return Err(format!(
                        "disguised {danger} inside WebDataset tar member '{effective_path}'"
                    ));
                }
            }
            let remaining_padded = padded_size.saturating_sub(sniff_len as u64);
            if remaining_padded > 0 {
                file.seek(SeekFrom::Current(remaining_padded as i64))
                    .map_err(|e| format!("tar skip failed: {e}"))?;
            }
        } else {
            if effective_path.contains("..")
                || effective_path.starts_with('/')
                || effective_path.contains('\\')
            {
                return Err(format!(
                    "unsafe directory path '{effective_path}' inside WebDataset tar"
                ));
            }
            if padded_size > 0 {
                file.seek(SeekFrom::Current(padded_size as i64))
                    .map_err(|e| format!("tar skip failed: {e}"))?;
            }
        }
    }
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(field)
        .ok()?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

/// Validates all files belonging to a local dataset snapshot.
pub fn validate_dataset_files(files: &[ModelFile]) -> DatasetSafetyReport {
    if files.is_empty() {
        return DatasetSafetyReport::Rejected {
            file: String::new(),
            reason: String::from("dataset directory contains no files"),
        };
    }
    if files.len() > MAX_DATASET_FILES {
        return DatasetSafetyReport::Rejected {
            file: String::new(),
            reason: format!(
                "dataset exceeds maximum file count ({} > {MAX_DATASET_FILES})",
                files.len()
            ),
        };
    }

    let mut data_shards = 0usize;
    for f in files {
        if let Err(reason) = validate_dataset_file_on_disk(&f.relative_path, &f.disk_path) {
            return DatasetSafetyReport::Rejected {
                file: f.relative_path.clone(),
                reason,
            };
        }
        if is_primary_dataset_shard(&f.relative_path) {
            data_shards += 1;
        }
    }

    if data_shards == 0 {
        return DatasetSafetyReport::Rejected {
            file: String::new(),
            reason: String::from("no pure-data shards (.parquet/.arrow/.jsonl/.csv/.tar) found"),
        };
    }

    DatasetSafetyReport::Safe { data_shards }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_tar_with_member(name: &str, payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", payload.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        let chk: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        let chk_str = format!("{chk:06o}\0 ");
        hdr[148..156].copy_from_slice(chk_str.as_bytes());

        let mut out = Vec::new();
        out.extend_from_slice(&hdr);
        out.extend_from_slice(payload);
        let rem = payload.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn accepts_valid_parquet_and_jsonl_datasets() {
        let tmp = tempfile::tempdir().unwrap();
        let pq = tmp.path().join("train-00000.parquet");
        std::fs::write(&pq, b"PAR1dummy-parquet-columns-metadataPAR1").unwrap();
        let jl = tmp.path().join("eval.jsonl");
        std::fs::write(&jl, b"{\"text\":\"hello open data\"}\n").unwrap();

        assert!(validate_dataset_file_on_disk("data/train-00000.parquet", &pq).is_ok());
        assert!(validate_dataset_file_on_disk("data/eval.jsonl", &jl).is_ok());
    }

    #[test]
    fn blocks_scripts_pickles_and_renamed_elf_polyglots() {
        let tmp = tempfile::tempdir().unwrap();

        // 1. Hugging Face Python loading script blocked at filename gate
        assert!(validate_dataset_filename("my_dataset.py").is_err());
        assert!(validate_dataset_filename("weights.pkl").is_err());
        assert!(validate_dataset_filename("payload.exe").is_err());
        assert!(validate_dataset_filename("../escape.parquet").is_err());

        // 2. ELF binary renamed to `.parquet` blocked by magic sniffer
        let fake_pq = tmp.path().join("evil.parquet");
        std::fs::write(&fake_pq, b"\x7fELF\x02\x01\x01\x00evil-payloadPAR1").unwrap();
        let err = validate_dataset_file_on_disk("evil.parquet", &fake_pq).unwrap_err();
        assert!(err.contains("ELF"), "unexpected error: {err}");

        // 3. Python pickle renamed to `.jsonl` blocked by pickle magic sniffer
        let fake_jl = tmp.path().join("evil.jsonl");
        std::fs::write(&fake_jl, b"\x80\x04\x95\x10\x00\x00\x00cos\nsystem\n").unwrap();
        let err = validate_dataset_file_on_disk("evil.jsonl", &fake_jl).unwrap_err();
        assert!(err.contains("pickle"), "unexpected error: {err}");

        // 4. WebDataset tar containing a smuggled `.sh` script MUST be rejected
        let bad_tar = tmp.path().join("shard-00000.tar");
        let mut f = File::create(&bad_tar).unwrap();
        f.write_all(&make_tar_with_member("0001.sh", b"#!/bin/sh\nrm -rf /"))
            .unwrap();
        let err = validate_dataset_file_on_disk("shard-00000.tar", &bad_tar).unwrap_err();
        assert!(err.contains(".sh"), "unexpected error: {err}");

        // 5. Clean WebDataset tar with `.txt` / `.json` passes
        let good_tar = tmp.path().join("good-00000.tar");
        std::fs::write(
            &good_tar,
            make_tar_with_member("0001.txt", b"clean caption text"),
        )
        .unwrap();
        assert!(validate_dataset_file_on_disk("good-00000.tar", &good_tar).is_ok());
    }
}
