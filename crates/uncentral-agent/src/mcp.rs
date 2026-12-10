//! Zero-dependency JSON-RPC 2.0 MCP stdio server exposing Uncentral's compact single-gateway
//! `uncentral_achieve` tool and progressive-disclosure resources (`uncentral://cards`,
//! `uncentral://prompt`).

use anyhow::Result;
use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use uncentral_crypto::LocalIdentity;
use uncentral_platform::AppPaths;
use uncentral_storage::EncryptedStore;

use crate::planner::{AchieveRequest, AgentSession};
use crate::{AGENT_ONBOARDING_PROMPT, CARDS_COMPACT};

const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

/// Compact JSON Schema for the single `uncentral_achieve` MCP tool (kept under ~400 tokens,
/// mirroring `wrong-nebula/planner`'s minimal tool-surface discipline).
pub fn tool_definition() -> Value {
    json!({
        "name": "uncentral_achieve",
        "description": "Goal-driven decentralized AI model manager (local HF/Ollama/MLX/LM Studio caches, SHA-256 verification, BEP-19 HF web seeds, Nostr NIP-94 catalog, adaptive seeding, Stealth/Panic). Use {\"catalog\":\"cards\"} for compact syntax. Pass revision + receipt:\"changed\" on follow-up turns.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "catalog": {
                    "type": "string",
                    "enum": ["cards", "examples", "prompt", "all"],
                    "description": "Zero-spawn compact command card or examples."
                },
                "goals": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "string",
                        "enum": ["status", "scan", "ensure_model", "catalog", "configure", "panic"]
                    },
                    "description": "Ordered goals to achieve in one call."
                },
                "model": {
                    "type": "object",
                    "required": ["repo_id"],
                    "properties": {
                        "repo_id": { "type": "string" },
                        "rev": { "type": "string", "default": "main" },
                        "dataset": { "type": "boolean", "default": false },
                        "magnet": { "type": "string" },
                        "peers": { "type": "array", "items": { "type": "string" } },
                        "verify": { "type": "boolean", "default": true },
                        "online": { "type": "boolean", "default": false },
                        "profile": { "type": "string", "enum": ["auto", "compat", "fast"] }
                    },
                    "description": "For ensure_model: checks local caches first (0ms hit), else installs into real HF cache (models or verified pure-data datasets; automatic P2P fallback if HF is unavailable, or direct P2P when magnet is provided)."
                },
                "scan": {
                    "type": "object",
                    "properties": {
                        "verify": { "type": "boolean" },
                        "online": { "type": "boolean" },
                        "profile": { "type": "string", "enum": ["auto", "compat", "fast"] },
                        "extra_dirs": { "type": "array", "items": { "type": "string" } }
                    }
                },
                "catalog_query": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "verified_only": { "type": "boolean" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
                    }
                },
                "configure": {
                    "type": "object",
                    "properties": {
                        "strength": { "type": "string", "enum": ["gentle", "balanced", "helpful"] },
                        "sharing": { "type": "boolean" },
                        "stealth": { "type": "boolean" },
                        "socks5_proxy": { "type": "string" },
                        "model_seeding": {
                            "type": "object",
                            "additionalProperties": { "type": "boolean" }
                        }
                    }
                },
                "plan_only": {
                    "type": "boolean",
                    "description": "Dry-run plan without downloading or mutating config."
                },
                "revision": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Last observed session revision."
                },
                "receipt": {
                    "type": "string",
                    "enum": ["all", "changed"],
                    "description": "Use 'changed' on follow-up turns to omit unchanged results."
                },
                "confirm_panic": {
                    "type": "boolean",
                    "description": "Must be true (after explicit user approval) to execute panic."
                },
                "rotate_identity": { "type": "boolean" }
            }
        }
    })
}

/// Runs the MCP JSON-RPC 2.0 server over process stdin/stdout until EOF.
pub async fn serve_stdio(
    paths: &AppPaths,
    store: &EncryptedStore,
    identity: &mut LocalIdentity,
) -> Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_streams(stdin, stdout, paths, store, identity).await
}

/// Runs the MCP server over arbitrary async streams (enabling fast deterministic unit tests).
pub async fn serve_streams<R, W>(
    mut reader: R,
    mut writer: W,
    paths: &AppPaths,
    store: &EncryptedStore,
    identity: &mut LocalIdentity,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut session = AgentSession::new();
    while let Some((raw, framed)) = read_next_message(&mut reader).await? {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(&Value::Null, -32700, &format!("parse error: {err}"));
                write_message(&mut writer, &resp, framed).await?;
                continue;
            }
        };

        if let Some(resp) =
            handle_jsonrpc_value(&parsed, &mut session, paths, store, identity).await
        {
            write_message(&mut writer, &resp, framed).await?;
        }
    }
    Ok(())
}

/// Processes a single JSON-RPC 2.0 request/notification value.
pub async fn handle_jsonrpc_value(
    msg: &Value,
    session: &mut AgentSession,
    paths: &AppPaths,
    store: &EncryptedStore,
    identity: &mut LocalIdentity,
) -> Option<Value> {
    if !msg.is_object() {
        return Some(jsonrpc_error(
            &Value::Null,
            -32600,
            "invalid request: expected JSON object",
        ));
    }
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications carry no `id` and expect no JSON-RPC response.
    let id = id?;

    match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            Some(jsonrpc_ok(
                &id,
                &json!({
                    "protocolVersion": client_ver,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "uncentral",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "Use `uncentral_achieve` for local AI model discovery, verification, zero-copy HF cache installs, and seeding control. Call {\"catalog\":\"cards\"} for the compact card; pass revision + receipt:\"changed\" on follow-up turns."
                }),
            ))
        }
        "ping" => Some(jsonrpc_ok(&id, &json!({}))),
        "tools/list" => Some(jsonrpc_ok(&id, &json!({ "tools": [tool_definition()] }))),
        "tools/call" => {
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            if tool_name != "uncentral_achieve" {
                return Some(jsonrpc_error(
                    &id,
                    -32602,
                    &format!("unknown tool `{tool_name}`; call `uncentral_achieve`"),
                ));
            }
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let req: AchieveRequest = match serde_json::from_value(args) {
                Ok(r) => r,
                Err(err) => {
                    return Some(jsonrpc_ok(
                        &id,
                        &json!({
                            "isError": true,
                            "content": [{
                                "type": "text",
                                "text": format!("invalid arguments: {err}. Call uncentral_achieve({{\"catalog\":\"cards\"}}) for exact schema.")
                            }]
                        }),
                    ));
                }
            };

            match session.execute(&req, paths, store, identity).await {
                Ok(receipt) => {
                    let structured = serde_json::to_value(&receipt).unwrap_or_else(|_| json!({}));
                    let compact = serde_json::to_string(&structured).unwrap_or_default();
                    Some(jsonrpc_ok(
                        &id,
                        &json!({
                            "content": [{ "type": "text", "text": compact }],
                            "structuredContent": structured,
                            "isError": false
                        }),
                    ))
                }
                Err(err) => Some(jsonrpc_ok(
                    &id,
                    &json!({
                        "content": [{ "type": "text", "text": err.to_string() }],
                        "isError": true
                    }),
                )),
            }
        }
        "resources/list" => Some(jsonrpc_ok(
            &id,
            &json!({
                "resources": [
                    {
                        "uri": "uncentral://cards",
                        "name": "Uncentral Compact Command Card",
                        "mimeType": "text/plain",
                        "description": "Zero-spawn compact syntax card for uncentral_achieve and uncentral-ctl."
                    },
                    {
                        "uri": "uncentral://prompt",
                        "name": "Uncentral Agent Onboarding Prompt",
                        "mimeType": "text/plain",
                        "description": "Copy-paste prompt for connecting Pi, OMP, Hermes, OpenCode, OpenClaw, Grok Build, Codex, Claude Code, and Cursor."
                    }
                ]
            }),
        )),
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            let text = match uri {
                "uncentral://cards" => CARDS_COMPACT,
                "uncentral://prompt" => AGENT_ONBOARDING_PROMPT,
                _ => {
                    return Some(jsonrpc_error(
                        &id,
                        -32602,
                        &format!("unknown resource URI `{uri}`"),
                    ));
                }
            };
            Some(jsonrpc_ok(
                &id,
                &json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/plain",
                        "text": text
                    }]
                }),
            ))
        }
        other => Some(jsonrpc_error(
            &id,
            -32601,
            &format!("method not found: `{other}`"),
        )),
    }
}

fn jsonrpc_ok(id: &Value, result: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

/// Maximum accepted MCP `Content-Length` frame (8 MiB) to prevent OOM on hostile framing.
const MAX_MCP_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// Maximum HTTP/LSP header lines before the blank separator in a single MCP frame.
const MAX_MCP_HEADER_LINES: usize = 32;

/// Reads either a newline-delimited JSON-RPC frame or an LSP-style `Content-Length` frame.
async fn read_next_message<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<(String, bool)>> {
    let mut first_line = String::new();
    let n = read_bounded_line(reader, &mut first_line, MAX_MCP_FRAME_BYTES).await?;
    if n == 0 {
        return Ok(None);
    }

    let first_lower = first_line.to_ascii_lowercase();
    if first_lower.starts_with("content-length:") || first_lower.starts_with("content-type:") {
        let mut content_len: Option<usize> = None;
        if first_lower.starts_with("content-length:") {
            let parsed: usize = first_line
                .split_once(':')
                .and_then(|(_, v)| v.trim().parse().ok())
                .ok_or_else(|| anyhow::anyhow!("invalid MCP Content-Length header"))?;
            content_len = Some(parsed);
        }
        let mut header_count = 1usize;
        loop {
            let mut hdr = String::new();
            let k = read_bounded_line(reader, &mut hdr, 8192).await?;
            if k == 0 || hdr.trim().is_empty() {
                break;
            }
            header_count += 1;
            if header_count > MAX_MCP_HEADER_LINES {
                anyhow::bail!("MCP frame exceeded maximum header count ({MAX_MCP_HEADER_LINES})");
            }
            if hdr.to_ascii_lowercase().starts_with("content-length:") {
                if content_len.is_some() {
                    anyhow::bail!("duplicate MCP Content-Length header");
                }
                let parsed: usize = hdr
                    .split_once(':')
                    .and_then(|(_, v)| v.trim().parse().ok())
                    .ok_or_else(|| anyhow::anyhow!("invalid MCP Content-Length header"))?;
                content_len = Some(parsed);
            }
        }
        let content_len =
            content_len.ok_or_else(|| anyhow::anyhow!("missing MCP Content-Length header"))?;
        if content_len > MAX_MCP_FRAME_BYTES {
            anyhow::bail!(
                "MCP frame Content-Length ({content_len} bytes) exceeds limit ({MAX_MCP_FRAME_BYTES} bytes)"
            );
        }
        let mut buf = vec![0u8; content_len];
        reader.read_exact(&mut buf).await?;
        let text = String::from_utf8_lossy(&buf).into_owned();
        return Ok(Some((text, true)));
    }

    Ok(Some((first_line, false)))
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> Result<usize> {
    let mut raw = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', &mut raw).await?;
    if n > max_bytes {
        anyhow::bail!("MCP line exceeded maximum allowed size ({max_bytes} bytes)");
    }
    *out = String::from_utf8_lossy(&raw).into_owned();
    Ok(n)
}

async fn write_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &Value,
    content_length_framed: bool,
) -> Result<()> {
    let payload = serde_json::to_string(msg)?;
    if content_length_framed {
        let header = format!("Content-Length: {}\r\n\r\n", payload.len());
        writer.write_all(header.as_bytes()).await?;
        writer.write_all(payload.as_bytes()).await?;
    } else {
        writer.write_all(payload.as_bytes()).await?;
        writer.write_all(b"\n").await?;
    }
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_crypto::MasterKey;

    #[tokio::test]
    async fn mcp_stdio_roundtrip_initialize_list_and_achieve() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths {
            data_dir: dir.path().join("data"),
            cache_dir: dir.path().join("cache"),
            runtime_dir: dir.path().join("run"),
            staging_dir: dir.path().join("staging"),
            db_path: dir.path().join("data/uncentral.db"),
        };
        paths.ensure_dirs().expect("dirs");
        let master = MasterKey::generate();
        let store = EncryptedStore::open_in_memory(
            master.derive_db_key().expect("dek"),
            master.derive_identity_wrap_key().expect("wrap"),
        )
        .expect("store");
        let mut id = store.load_or_create_identity().expect("id");

        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}).to_string(),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"uncentral_achieve","arguments":{"catalog":"cards"}}}).to_string(),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"uncentral_achieve","arguments":{"goals":["status"]}}}).to_string(),
            json!({"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"uncentral://cards"}}).to_string(),
        ]
        .join("\n")
            + "\n";

        let mut output = Vec::new();
        serve_streams(
            BufReader::new(input.as_bytes()),
            &mut output,
            &paths,
            &store,
            &mut id,
        )
        .await
        .expect("mcp serve");

        let lines: Vec<Value> = String::from_utf8(output)
            .expect("utf8")
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();

        // Notification produces no reply, so 5 responses for ids 1..5.
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "uncentral");
        assert_eq!(lines[1]["result"]["tools"][0]["name"], "uncentral_achieve");
        assert_eq!(lines[2]["result"]["isError"], false);
        assert!(
            lines[3]["result"]["structuredContent"]["results"]["status"]["anonymous_id"]
                .as_str()
                .is_some()
        );
        assert!(
            lines[4]["result"]["contents"][0]["text"]
                .as_str()
                .is_some_and(|s| s.contains("uncentral_achieve"))
        );
    }

    #[tokio::test]
    async fn fuzz_mcp_framing_rejects_oversized_and_survives_malformed_json() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths {
            data_dir: dir.path().join("data"),
            cache_dir: dir.path().join("cache"),
            runtime_dir: dir.path().join("run"),
            staging_dir: dir.path().join("staging"),
            db_path: dir.path().join("data/uncentral.db"),
        };
        let mk = MasterKey::generate();
        let store = EncryptedStore::open_in_memory(
            mk.derive_db_key().unwrap(),
            mk.derive_identity_wrap_key().unwrap(),
        )
        .unwrap();
        let mut id = store.load_or_create_identity().unwrap();

        // 1. Hostile oversized Content-Length must fail cleanly before allocation (no OOM).
        let huge = b"Content-Length: 999999999999\r\n\r\n{}";
        let mut out = Vec::new();
        assert!(
            serve_streams(BufReader::new(&huge[..]), &mut out, &paths, &store, &mut id)
                .await
                .is_err()
        );

        // 2. Runaway header count must fail cleanly.
        let mut many_headers = String::from("Content-Length: 2\r\n");
        for i in 0..40 {
            use std::fmt::Write as _;
            let _ = writeln!(many_headers, "X-Noise-{i}: junk\r");
        }
        many_headers.push_str("\r\n{}");
        let mut out2 = Vec::new();
        assert!(
            serve_streams(
                BufReader::new(many_headers.as_bytes()),
                &mut out2,
                &paths,
                &store,
                &mut id
            )
            .await
            .is_err()
        );

        // 3. Fuzz 250 malformed / adversarial JSON-RPC messages + unconfirmed panic safety gate.
        let mut x: u64 = 0xCAFE_BABE_1234_5678;
        let mut corpus = String::new();
        // Safety gate invariant: panic without confirm_panic: true must NEVER succeed.
        corpus.push_str(
            r#"{"jsonrpc":"2.0","id":9001,"method":"tools/call","params":{"name":"uncentral_achieve","arguments":{"goals":["panic"],"confirm_panic":false}}}"#,
        );
        corpus.push('\n');
        let junk_tokens = [
            "{",
            "}",
            "[",
            "]",
            "\"",
            ":",
            ",",
            "null",
            "true",
            "false",
            "123",
            "jsonrpc",
            "method",
            "params",
            "tools/call",
            "uncentral_achieve",
            "unknown",
            "\\u0000",
        ];
        for _ in 0..250 {
            let mut line = String::new();
            for _ in 0..8 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                line.push_str(junk_tokens[(x as usize) % junk_tokens.len()]);
            }
            corpus.push_str(&line);
            corpus.push('\n');
        }

        let mut fuzz_out = Vec::new();
        serve_streams(
            BufReader::new(corpus.as_bytes()),
            &mut fuzz_out,
            &paths,
            &store,
            &mut id,
        )
        .await
        .expect("server must never crash on malformed newline JSON-RPC");

        let first_reply: Value = serde_json::from_str(
            String::from_utf8(fuzz_out)
                .expect("utf8")
                .lines()
                .next()
                .expect("panic reply"),
        )
        .expect("json");
        assert_eq!(first_reply["id"], 9001);
        assert_eq!(first_reply["result"]["isError"], true);
    }
}
