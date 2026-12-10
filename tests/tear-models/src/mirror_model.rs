//! Wave 2 Model 9: Real loopback `LocalHfMirror` HTTP/1.1 protocol, Range, HEAD, and quarantine invariants.
//!
//! Stateless (`()`): boots a real `LocalHfMirror` on `127.0.0.1:0` with `offline_p2p_only: true`,
//! populated with a clean double-dash model (`org/clean--model`), a zero-byte file, a clean
//! dataset (`open/clean-ds`), and a quarantined dataset (`evil/bad-ds` containing `loader.py`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use uncentral_agent::hf_mirror::{LocalHfMirror, MirrorConfig};
use uncentral_crypto::MasterKey;
use uncentral_platform::AppPaths;

const DATA_BIN_BYTES: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; // 64 bytes

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum MirrorAction {
    HeadHealth,
    HeadApiModel,
    HeadApiDatasetTree,
    HeadFile,
    GetFileFull,
    GetFileRange { header: String },
    GetEmptyFile { range: Option<String> },
    GetTraversal { raw_target: String },
    GetQuarantinedDatasetApi,
    GetQuarantinedDatasetFile,
    PostHealth,
    GetOversizedHeaders,
    GetApiWithQuery,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MirrorReply {
    pub status: u16,
    pub body_len: usize,
    pub body_utf8: String,
    pub content_range: Option<String>,
    pub content_length_header: Option<usize>,
}

pub struct MirrorApp {
    _dir: TempDir,
    rt: Runtime,
    addr: std::net::SocketAddr,
    server_task: JoinHandle<()>,
}

impl Drop for MirrorApp {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

impl MirrorApp {
    fn raw_request(&self, method: &str, target: &str, range: Option<&str>) -> MirrorReply {
        let addr = self.addr;
        let mut req = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
        if let Some(r) = range {
            req.push_str(&format!("Range: {r}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");

        self.rt.block_on(async move {
            let mut stream = TcpStream::connect(addr).await.expect("connect mirror");
            stream.write_all(req.as_bytes()).await.expect("write req");
            stream.flush().await.expect("flush req");
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await.expect("read resp");

            let split = match raw.windows(4).position(|w| w == b"\r\n\r\n") {
                Some(i) => i,
                None => {
                    return MirrorReply {
                        status: 0,
                        body_len: raw.len(),
                        body_utf8: String::from_utf8_lossy(&raw).into_owned(),
                        content_range: None,
                        content_length_header: None,
                    };
                }
            };
            let head_str = String::from_utf8_lossy(&raw[..split]).into_owned();
            let body = &raw[split + 4..];

            let mut lines = head_str.lines();
            let status_line = lines.next().unwrap_or("");
            let status = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);

            let mut content_range = None;
            let mut content_length_header = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-range") {
                        content_range = Some(v.trim().to_owned());
                    } else if k.trim().eq_ignore_ascii_case("content-length") {
                        content_length_header = v.trim().parse::<usize>().ok();
                    }
                }
            }

            MirrorReply {
                status,
                body_len: body.len(),
                body_utf8: String::from_utf8_lossy(body).into_owned(),
                content_range,
                content_length_header,
            }
        })
    }
}

pub struct MirrorHost;

impl Host for MirrorHost {
    type App = MirrorApp;
    type Action = MirrorAction;
    type Reply = MirrorReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<Self::App, Failure> {
        let dir = tempfile::tempdir().map_err(|e| Failure::assert("open-tmp", e.to_string()))?;
        let hub = dir.path().join("hub");

        // 1. Clean HF model with double-dash slug (`org/clean--model`), 64-byte file + 0-byte file
        let model_snap = hub.join("models--org--clean--model/snapshots/rev123");
        std::fs::create_dir_all(&model_snap)
            .map_err(|e| Failure::assert("mkdir-model", e.to_string()))?;
        std::fs::write(model_snap.join("model.safetensors"), DATA_BIN_BYTES)
            .map_err(|e| Failure::assert("write-model", e.to_string()))?;
        std::fs::write(model_snap.join("empty.bin"), b"")
            .map_err(|e| Failure::assert("write-empty", e.to_string()))?;

        // 2. Clean HF dataset (`open/clean-ds`)
        let ds_snap = hub.join("datasets--open--clean-ds/snapshots/main");
        std::fs::create_dir_all(ds_snap.join("data"))
            .map_err(|e| Failure::assert("mkdir-ds", e.to_string()))?;
        std::fs::write(ds_snap.join("data/train.parquet"), b"PAR1samplePAR1")
            .map_err(|e| Failure::assert("write-ds", e.to_string()))?;

        // 3. Quarantined HF dataset (`evil/bad-ds` containing executable Python script)
        let bad_snap = hub.join("datasets--evil--bad-ds/snapshots/main");
        std::fs::create_dir_all(&bad_snap)
            .map_err(|e| Failure::assert("mkdir-bad", e.to_string()))?;
        std::fs::write(bad_snap.join("loader.py"), b"import os; os.system('id')")
            .map_err(|e| Failure::assert("write-bad", e.to_string()))?;

        let paths = AppPaths {
            data_dir: dir.path().join("data"),
            cache_dir: dir.path().join("cache"),
            runtime_dir: dir.path().join("run"),
            staging_dir: dir.path().join("staging"),
            db_path: dir.path().join("data/uncentral.db"),
        };
        paths
            .ensure_dirs()
            .map_err(|e| Failure::assert("ensure-dirs", e.to_string()))?;

        let rt = Runtime::new().map_err(|e| Failure::assert("rt", e.to_string()))?;
        let cfg = MirrorConfig {
            port: 0,
            offline_p2p_only: true,
            extra_scan_dirs: vec![hub],
        };
        let (addr, server_task) = rt.block_on(async move {
            let mirror = LocalHfMirror::bind(cfg, paths, MasterKey::from_bytes([0x33u8; 32]))
                .await
                .map_err(|e| Failure::assert("bind-mirror", e.to_string()))?;
            let addr = mirror.local_addr();
            let handle = tokio::spawn(async move {
                let _ = mirror.serve().await;
            });
            Ok::<_, Failure>((addr, handle))
        })?;

        Ok(MirrorApp {
            _dir: dir,
            rt,
            addr,
            server_task,
        })
    }

    fn act(
        &self,
        app: &mut Self::App,
        action: Self::Action,
        _ctx: &HostCtx,
    ) -> Result<Self::Reply, Failure> {
        let rep = match action {
            MirrorAction::HeadHealth => app.raw_request("HEAD", "/health", None),
            MirrorAction::HeadApiModel => {
                app.raw_request("HEAD", "/api/models/org/clean--model", None)
            }
            MirrorAction::HeadApiDatasetTree => {
                app.raw_request("HEAD", "/api/datasets/open/clean-ds/tree/main", None)
            }
            MirrorAction::HeadFile => app.raw_request(
                "HEAD",
                "/org/clean--model/resolve/rev123/model.safetensors",
                None,
            ),
            MirrorAction::GetFileFull => app.raw_request(
                "GET",
                "/org/clean--model/resolve/rev123/model.safetensors",
                None,
            ),
            MirrorAction::GetFileRange { header } => app.raw_request(
                "GET",
                "/org/clean--model/resolve/rev123/model.safetensors",
                Some(&header),
            ),
            MirrorAction::GetEmptyFile { range } => app.raw_request(
                "GET",
                "/org/clean--model/resolve/rev123/empty.bin",
                range.as_deref(),
            ),
            MirrorAction::GetTraversal { raw_target } => app.raw_request("GET", &raw_target, None),
            MirrorAction::GetQuarantinedDatasetApi => {
                app.raw_request("GET", "/api/datasets/evil/bad-ds", None)
            }
            MirrorAction::GetQuarantinedDatasetFile => {
                app.raw_request("GET", "/datasets/evil/bad-ds/resolve/main/loader.py", None)
            }
            MirrorAction::PostHealth => app.raw_request("POST", "/health", None),
            MirrorAction::GetOversizedHeaders => {
                let addr = app.addr;
                app.rt.block_on(async move {
                    let mut stream = TcpStream::connect(addr).await.expect("connect mirror");
                    let mut req = String::from("GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n");
                    // Send > 40 KiB of headers (exceeding MAX_HEADER_BYTES = 32 KiB)
                    for i in 0..40 {
                        req.push_str(&format!("X-Pad-{i}: {}\r\n", "A".repeat(1024)));
                    }
                    req.push_str("Connection: close\r\n\r\n");
                    let _ = stream.write_all(req.as_bytes()).await;
                    let _ = stream.flush().await;
                    let mut raw = Vec::new();
                    let _ = stream.read_to_end(&mut raw).await;
                    let status = raw
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .and_then(|s| {
                            String::from_utf8_lossy(&raw[..s])
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .and_then(|c| c.parse::<u16>().ok())
                        })
                        .unwrap_or(0);
                    MirrorReply {
                        status,
                        body_len: 0,
                        body_utf8: String::new(),
                        content_range: None,
                        content_length_header: None,
                    }
                })
            }
            MirrorAction::GetApiWithQuery => app.raw_request(
                "GET",
                "/api/models/org/clean--model?expand=1&blobs=true",
                None,
            ),
        };
        Ok(rep)
    }
}

pub struct HfMirrorTest;

impl Test for HfMirrorTest {
    type State = ();
    type Action = MirrorAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "hf-mirror-http".to_owned(),
            description: Some(
                "LocalHfMirror HTTP/1.1 HEAD bodylessness, 206/416 byte ranges, traversal, and dataset quarantine"
                    .to_owned(),
            ),
            max_steps: Some(12),
            bug: None,
            services: None,
            hosts: vec!["mirror".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("mirror", MirrorHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<MirrorAction>> {
        vec![
            Choice::exact(MirrorAction::HeadHealth),
            Choice::exact(MirrorAction::HeadApiModel).weight(2),
            Choice::exact(MirrorAction::HeadApiDatasetTree),
            Choice::exact(MirrorAction::HeadFile),
            Choice::exact(MirrorAction::GetFileFull),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("bytes=0-0"),
            }),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("bytes=4-9"),
            }),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("bytes=-5"),
            }),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("bytes=60-999"),
            }),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("bytes=999-1000"),
            })
            .weight(2),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("bytes=64-70"),
            }),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("bytes=10-5"),
            }),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("bytes=-0"),
            }),
            Choice::exact(MirrorAction::GetEmptyFile { range: None }),
            Choice::exact(MirrorAction::GetEmptyFile {
                range: Some(String::from("bytes=0-0")),
            }),
            Choice::exact(MirrorAction::GetTraversal {
                raw_target: String::from(
                    "/org/clean--model/resolve/rev123/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
                ),
            }),
            Choice::exact(MirrorAction::GetTraversal {
                raw_target: String::from("/org/clean--model/resolve/rev123/..%5csecret"),
            }),
            Choice::exact(MirrorAction::GetTraversal {
                raw_target: String::from("/org/clean--model/resolve/rev123/model%00.safetensors"),
            }),
            Choice::exact(MirrorAction::GetQuarantinedDatasetApi),
            Choice::exact(MirrorAction::GetQuarantinedDatasetFile),
            Choice::exact(MirrorAction::PostHealth),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: MirrorAction) -> Result<(), Failure> {
        w.send("mirror", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: MirrorReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-mirror", e.to_string()))?;
        let action: MirrorAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;

        match action {
            MirrorAction::HeadHealth
            | MirrorAction::HeadApiModel
            | MirrorAction::HeadApiDatasetTree
            | MirrorAction::HeadFile => {
                expect_eq!("head-status-200", rep.status, 200);
                // RFC 9110 §9.3.2: HEAD responses MUST NOT contain a message body
                expect_eq!("head-empty-body", rep.body_len, 0);
                if rep.content_length_header.unwrap_or(0) == 0 {
                    return Err(Failure::assert(
                        "head-content-length-nonzero",
                        "HEAD response should still report positive Content-Length",
                    ));
                }
            }
            MirrorAction::GetFileFull => {
                expect_eq!("get-full-200", rep.status, 200);
                expect_eq!("get-full-len", rep.body_len, DATA_BIN_BYTES.len());
                expect_eq!("get-full-bytes", rep.body_utf8.as_bytes(), DATA_BIN_BYTES);
            }
            MirrorAction::GetFileRange { header } => match header.as_str() {
                "bytes=0-0" => {
                    expect_eq!("range-0-0-status", rep.status, 206);
                    expect_eq!("range-0-0-body", rep.body_utf8.as_str(), "0");
                    expect_eq!(
                        "range-0-0-header",
                        rep.content_range.as_deref(),
                        Some("bytes 0-0/64")
                    );
                }
                "bytes=4-9" => {
                    expect_eq!("range-4-9-status", rep.status, 206);
                    expect_eq!("range-4-9-body", rep.body_utf8.as_str(), "456789");
                }
                "bytes=-5" => {
                    expect_eq!("range-suffix-status", rep.status, 206);
                    expect_eq!("range-suffix-body", rep.body_utf8.as_str(), "bcdef");
                }
                "bytes=60-999" => {
                    expect_eq!("range-clamped-status", rep.status, 206);
                    expect_eq!("range-clamped-body", rep.body_utf8.as_str(), "cdef");
                    expect_eq!(
                        "range-clamped-header",
                        rep.content_range.as_deref(),
                        Some("bytes 60-63/64")
                    );
                }
                // Unsatisfiable byte ranges MUST return 416 Range Not Satisfiable (RFC 9110 §14.1.2),
                // NOT silently dump the entire file as 200 OK.
                _ => {
                    expect_eq!("unsatisfiable-range-416", rep.status, 416);
                    expect_eq!(
                        "unsatisfiable-content-range",
                        rep.content_range.as_deref(),
                        Some("bytes */64")
                    );
                }
            },
            MirrorAction::GetEmptyFile { range } => {
                if range.is_some() {
                    expect_eq!("empty-file-range-416", rep.status, 416);
                    expect_eq!(
                        "empty-file-content-range",
                        rep.content_range.as_deref(),
                        Some("bytes */0")
                    );
                } else {
                    expect_eq!("empty-file-200", rep.status, 200);
                    expect_eq!("empty-file-len", rep.body_len, 0);
                }
            }
            MirrorAction::GetTraversal { .. } => {
                expect_eq!("traversal-404", rep.status, 404);
            }
            MirrorAction::GetQuarantinedDatasetApi | MirrorAction::GetQuarantinedDatasetFile => {
                expect_eq!("quarantined-dataset-hidden", rep.status, 404);
            }
            MirrorAction::PostHealth => {
                expect_eq!("post-405", rep.status, 405);
            }
            MirrorAction::GetOversizedHeaders => {
                expect_eq!("oversized-headers-431", rep.status, 431);
            }
            MirrorAction::GetApiWithQuery => {
                expect_eq!("api-query-200", rep.status, 200);
            }
        }
        Ok(())
    }
}

/// Wave 2 concurrent/edge-case HTTP model for `LocalHfMirror` (`concurrency: 4`):
/// tests oversized headers (431), unknown range unit (`items=0-5` -> 200 per RFC 9110 §14.1.2),
/// multi-range (`bytes=0-3, 10-13` -> 200 full body, never silently truncated 206),
/// and concurrent GET/HEAD/API traffic on one shared loopback server.
pub struct HfMirrorConcurrentTest;

impl Test for HfMirrorConcurrentTest {
    type State = ();
    type Action = MirrorAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "hf-mirror-concurrent".to_owned(),
            description: Some(
                "Concurrent LocalHfMirror HTTP/1.1: 431 oversized headers, RFC 9110 range units/multi-range, and 4-way load"
                    .to_owned(),
            ),
            max_steps: Some(10),
            bug: None,
            services: None,
            hosts: vec!["mirror".to_owned()],
            concurrency: Some(4),
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("mirror", MirrorHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<MirrorAction>> {
        vec![
            Choice::exact(MirrorAction::GetOversizedHeaders).weight(2),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("items=0-5"),
            })
            .weight(2),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("bytes=0-3, 10-13"),
            })
            .weight(2),
            Choice::exact(MirrorAction::GetFileRange {
                header: String::from("bytes=4-9"),
            }),
            Choice::exact(MirrorAction::GetApiWithQuery),
            Choice::exact(MirrorAction::HeadApiModel),
            Choice::exact(MirrorAction::GetFileFull),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: MirrorAction) -> Result<(), Failure> {
        w.send("mirror", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: MirrorReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-mirror", e.to_string()))?;
        let action: MirrorAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;

        match action {
            MirrorAction::GetOversizedHeaders => {
                // RFC 9110 / RFC 6585: >32 KiB headers MUST be rejected with 431, NOT served 200 OK
                expect_eq!("oversized-headers-431", rep.status, 431);
            }
            MirrorAction::GetFileRange { header } => match header.as_str() {
                // RFC 9110 §14.1.2: unknown range unit (`items=`) MUST be ignored -> 200 OK full body
                "items=0-5" => {
                    expect_eq!("unknown-range-unit-ignored-200", rep.status, 200);
                    expect_eq!(
                        "unknown-range-unit-full-len",
                        rep.body_len,
                        DATA_BIN_BYTES.len()
                    );
                }
                // Multi-range without multipart/byteranges support MUST return 200 OK full body,
                // NOT silently truncate to a single 206 sub-range.
                "bytes=0-3, 10-13" => {
                    expect_eq!("multi-range-fallback-200", rep.status, 200);
                    expect_eq!("multi-range-full-len", rep.body_len, DATA_BIN_BYTES.len());
                }
                "bytes=4-9" => {
                    expect_eq!("concurrent-range-206", rep.status, 206);
                    expect_eq!("concurrent-range-body", rep.body_utf8.as_str(), "456789");
                }
                _ => {}
            },
            MirrorAction::GetApiWithQuery => {
                expect_eq!("api-query-200", rep.status, 200);
            }
            MirrorAction::HeadApiModel => {
                expect_eq!("concurrent-head-200", rep.status, 200);
                expect_eq!("concurrent-head-empty", rep.body_len, 0);
            }
            MirrorAction::GetFileFull => {
                expect_eq!("concurrent-full-200", rep.status, 200);
                expect_eq!("concurrent-full-len", rep.body_len, DATA_BIN_BYTES.len());
            }
            _ => {}
        }
        Ok(())
    }
}
