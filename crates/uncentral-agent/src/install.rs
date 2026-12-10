//! Out-of-the-box agent harness installer wiring `SKILL.md` and `uncentral-ctl mcp` for
//! Pi, OMP (`oh-my-pi`), Hermes (`hermes-agent`), OpenCode, OpenClaw, Grok Build (`grok-cli`),
//! Codex, Claude Code, Cursor, Antigravity, and the universal `~/.agents/skills` standard.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{SKILL_MD, redact_home_path};

/// Supported agent harness targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentHarness {
    Universal,
    Pi,
    Omp,
    Hermes,
    Opencode,
    Openclaw,
    Grok,
    Codex,
    Claude,
    Cursor,
    Antigravity,
}

impl AgentHarness {
    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Universal => "universal",
            Self::Pi => "pi",
            Self::Omp => "omp",
            Self::Hermes => "hermes",
            Self::Opencode => "opencode",
            Self::Openclaw => "openclaw",
            Self::Grok => "grok",
            Self::Codex => "codex",
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Antigravity => "antigravity",
        }
    }
}

/// Options controlling how agent configs and skills are installed.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub home_dir: PathBuf,
    pub binary_path: String,
    pub targets: Vec<AgentHarness>,
    pub dry_run: bool,
}

/// One action performed (or planned in `--dry-run`) during agent integration setup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallAction {
    pub harness: String,
    pub kind: String,
    pub path: String,
    pub status: String,
}

/// Summary report of `uncentral-ctl agent install`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallReport {
    pub dry_run: bool,
    pub binary_path: String,
    pub detected_harnesses: Vec<String>,
    pub actions: Vec<InstallAction>,
}

/// Detects which agent harnesses exist under `home_dir` (always includes `Universal`).
pub fn detect_installed_harnesses(home_dir: &Path) -> Vec<AgentHarness> {
    let mut found = vec![AgentHarness::Universal];
    if home_dir.join(".pi").exists() {
        found.push(AgentHarness::Pi);
    }
    if home_dir.join(".omp").exists() {
        found.push(AgentHarness::Omp);
    }
    if home_dir.join(".hermes").exists() {
        found.push(AgentHarness::Hermes);
    }
    if home_dir.join(".config/opencode").exists() {
        found.push(AgentHarness::Opencode);
    }
    if home_dir.join(".openclaw").exists() {
        found.push(AgentHarness::Openclaw);
    }
    if home_dir.join(".grok").exists() {
        found.push(AgentHarness::Grok);
    }
    if home_dir.join(".codex").exists() {
        found.push(AgentHarness::Codex);
    }
    if home_dir.join(".claude").exists() || home_dir.join(".claude.json").exists() {
        found.push(AgentHarness::Claude);
    }
    if home_dir.join(".cursor").exists() {
        found.push(AgentHarness::Cursor);
    }
    if home_dir.join(".gemini/antigravity").exists() {
        found.push(AgentHarness::Antigravity);
    }
    found
}

/// Installs `SKILL.md` and merges `uncentral` MCP stdio config for all selected harnesses.
pub fn install_for_harnesses(opts: &InstallOptions) -> Result<InstallReport> {
    let detected = detect_installed_harnesses(&opts.home_dir);
    let targets = if opts.targets.is_empty() {
        detected.clone()
    } else {
        opts.targets.clone()
    };

    let mut actions = Vec::new();
    for harness in &targets {
        match harness {
            AgentHarness::Universal => {
                let p = opts.home_dir.join(".agents/skills/uncentral/SKILL.md");
                actions.push(write_text_file(
                    "universal",
                    "skill",
                    &p,
                    SKILL_MD,
                    opts.dry_run,
                )?);
            }
            AgentHarness::Pi => {
                let p = opts.home_dir.join(".pi/agent/skills/uncentral/SKILL.md");
                actions.push(write_text_file("pi", "skill", &p, SKILL_MD, opts.dry_run)?);
            }
            AgentHarness::Omp => {
                if !targets.contains(&AgentHarness::Universal) {
                    let skill = opts.home_dir.join(".agents/skills/uncentral/SKILL.md");
                    actions.push(write_text_file(
                        "omp",
                        "skill",
                        &skill,
                        SKILL_MD,
                        opts.dry_run,
                    )?);
                }
                let mcp = opts.home_dir.join(".omp/agent/mcp.json");
                actions.push(merge_json_mcp_servers(
                    "omp",
                    &mcp,
                    &opts.binary_path,
                    opts.dry_run,
                )?);
            }
            AgentHarness::Hermes => {
                let skill = opts.home_dir.join(".hermes/skills/uncentral/SKILL.md");
                actions.push(write_text_file(
                    "hermes",
                    "skill",
                    &skill,
                    SKILL_MD,
                    opts.dry_run,
                )?);
                let cfg = opts.home_dir.join(".hermes/config.yaml");
                actions.push(merge_hermes_yaml_mcp(
                    &cfg,
                    &opts.binary_path,
                    opts.dry_run,
                )?);
            }
            AgentHarness::Opencode => {
                let skill = opts
                    .home_dir
                    .join(".config/opencode/skills/uncentral/SKILL.md");
                actions.push(write_text_file(
                    "opencode",
                    "skill",
                    &skill,
                    SKILL_MD,
                    opts.dry_run,
                )?);
                let cfg = opts.home_dir.join(".config/opencode/opencode.json");
                actions.push(merge_opencode_json_mcp(
                    &cfg,
                    &opts.binary_path,
                    opts.dry_run,
                )?);
            }
            AgentHarness::Openclaw => {
                let skill = opts.home_dir.join(".openclaw/skills/uncentral/SKILL.md");
                actions.push(write_text_file(
                    "openclaw",
                    "skill",
                    &skill,
                    SKILL_MD,
                    opts.dry_run,
                )?);
                let cfg = opts.home_dir.join(".openclaw/openclaw.json");
                actions.push(merge_openclaw_json_mcp(
                    &cfg,
                    &opts.binary_path,
                    opts.dry_run,
                )?);
            }
            AgentHarness::Grok => {
                let skill = opts.home_dir.join(".grok/skills/uncentral/SKILL.md");
                actions.push(write_text_file(
                    "grok",
                    "skill",
                    &skill,
                    SKILL_MD,
                    opts.dry_run,
                )?);
                let cfg = opts.home_dir.join(".grok/config.toml");
                actions.push(merge_toml_mcp_servers(
                    "grok",
                    &cfg,
                    &opts.binary_path,
                    opts.dry_run,
                )?);
            }
            AgentHarness::Codex => {
                if !targets.contains(&AgentHarness::Universal) {
                    let skill = opts.home_dir.join(".agents/skills/uncentral/SKILL.md");
                    actions.push(write_text_file(
                        "codex",
                        "skill",
                        &skill,
                        SKILL_MD,
                        opts.dry_run,
                    )?);
                }
                let cfg = opts.home_dir.join(".codex/config.toml");
                actions.push(merge_toml_mcp_servers(
                    "codex",
                    &cfg,
                    &opts.binary_path,
                    opts.dry_run,
                )?);
            }
            AgentHarness::Claude => {
                let skill = opts.home_dir.join(".claude/skills/uncentral/SKILL.md");
                actions.push(write_text_file(
                    "claude",
                    "skill",
                    &skill,
                    SKILL_MD,
                    opts.dry_run,
                )?);
                let mcp = opts.home_dir.join(".claude.json");
                actions.push(merge_json_mcp_servers(
                    "claude",
                    &mcp,
                    &opts.binary_path,
                    opts.dry_run,
                )?);
            }
            AgentHarness::Cursor => {
                let mcp = opts.home_dir.join(".cursor/mcp.json");
                actions.push(merge_json_mcp_servers(
                    "cursor",
                    &mcp,
                    &opts.binary_path,
                    opts.dry_run,
                )?);
            }
            AgentHarness::Antigravity => {
                let mcp = opts.home_dir.join(".gemini/antigravity/mcp_config.json");
                actions.push(merge_json_mcp_servers(
                    "antigravity",
                    &mcp,
                    &opts.binary_path,
                    opts.dry_run,
                )?);
            }
        }
    }

    Ok(InstallReport {
        dry_run: opts.dry_run,
        binary_path: opts.binary_path.clone(),
        detected_harnesses: detected.iter().map(|h| h.as_str().to_owned()).collect(),
        actions,
    })
}

fn write_text_file(
    harness: &str,
    kind: &str,
    path: &Path,
    content: &str,
    dry_run: bool,
) -> Result<InstallAction> {
    let status = if dry_run {
        "planned"
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create parent dir {}", parent.display()))?;
        }
        fs::write(path, content).with_context(|| format!("write {}", path.display()))?;
        "written"
    };
    Ok(InstallAction {
        harness: harness.to_owned(),
        kind: kind.to_owned(),
        path: redact_home_path(path),
        status: status.to_owned(),
    })
}

fn read_json_object_or_empty(path: &Path) -> Result<Value> {
    if !path.exists() {
        return Ok(json!({}));
    }
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    if raw.trim().is_empty() {
        Ok(json!({}))
    } else {
        serde_json::from_str(&raw).with_context(|| format!("parse JSON {}", path.display()))
    }
}

/// Idempotently merges `mcpServers.uncentral` into a standard JSON MCP config file
/// (OMP, Claude Code, Cursor, Antigravity).
pub fn merge_json_mcp_servers(
    harness: &str,
    path: &Path,
    binary_path: &str,
    dry_run: bool,
) -> Result<InstallAction> {
    let mut root = read_json_object_or_empty(path)?;
    let obj = root
        .as_object_mut()
        .context("MCP config root must be a JSON object")?;
    let servers = obj
        .entry("mcpServers")
        .or_insert_with(|| Value::Object(Map::new()));
    let servers_map = servers
        .as_object_mut()
        .context("`mcpServers` must be a JSON object")?;
    servers_map.insert(
        String::from("uncentral"),
        json!({
            "command": binary_path,
            "args": ["mcp"]
        }),
    );

    let rendered = format!("{}\n", serde_json::to_string_pretty(&root)?);
    write_text_file(harness, "mcp_config", path, &rendered, dry_run)
}

/// Idempotently merges `mcp.uncentral` (`type: "local"`, `command: [bin, "mcp"]`) into OpenCode's
/// `~/.config/opencode/opencode.json`.
pub fn merge_opencode_json_mcp(
    path: &Path,
    binary_path: &str,
    dry_run: bool,
) -> Result<InstallAction> {
    let mut root = read_json_object_or_empty(path)?;
    let obj = root
        .as_object_mut()
        .context("opencode.json root must be a JSON object")?;
    obj.entry("$schema")
        .or_insert_with(|| json!("https://opencode.ai/config.json"));
    let mcp = obj
        .entry("mcp")
        .or_insert_with(|| Value::Object(Map::new()));
    let mcp_map = mcp
        .as_object_mut()
        .context("`mcp` in opencode.json must be a JSON object")?;
    mcp_map.insert(
        String::from("uncentral"),
        json!({
            "type": "local",
            "command": [binary_path, "mcp"]
        }),
    );

    let rendered = format!("{}\n", serde_json::to_string_pretty(&root)?);
    write_text_file("opencode", "mcp_config", path, &rendered, dry_run)
}

/// Idempotently merges `mcp.servers.uncentral` into OpenClaw's `~/.openclaw/openclaw.json`.
pub fn merge_openclaw_json_mcp(
    path: &Path,
    binary_path: &str,
    dry_run: bool,
) -> Result<InstallAction> {
    let mut root = read_json_object_or_empty(path)?;
    let obj = root
        .as_object_mut()
        .context("openclaw.json root must be a JSON object")?;
    let mcp = obj
        .entry("mcp")
        .or_insert_with(|| Value::Object(Map::new()));
    let mcp_map = mcp
        .as_object_mut()
        .context("`mcp` in openclaw.json must be a JSON object")?;
    let servers = mcp_map
        .entry("servers")
        .or_insert_with(|| Value::Object(Map::new()));
    let servers_map = servers
        .as_object_mut()
        .context("`mcp.servers` in openclaw.json must be a JSON object")?;
    servers_map.insert(
        String::from("uncentral"),
        json!({
            "command": binary_path,
            "args": ["mcp"]
        }),
    );

    let rendered = format!("{}\n", serde_json::to_string_pretty(&root)?);
    write_text_file("openclaw", "mcp_config", path, &rendered, dry_run)
}

/// Idempotently merges `[mcp_servers.uncentral]` into a TOML config file (Grok Build, Codex)
/// without disturbing existing tables or comments.
pub fn merge_toml_mcp_servers(
    harness: &str,
    path: &Path,
    binary_path: &str,
    dry_run: bool,
) -> Result<InstallAction> {
    let escaped = binary_path.replace('\\', "\\\\").replace('"', "\\\"");
    let block = format!("[mcp_servers.uncentral]\ncommand = \"{escaped}\"\nargs = [\"mcp\"]\n");

    let existing = if path.exists() {
        fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?
    } else {
        String::new()
    };

    let updated = update_toml_table_text(&existing, "[mcp_servers.uncentral]", &block);
    write_text_file(harness, "mcp_config", path, &updated, dry_run)
}

fn update_toml_table_text(existing: &str, table_header: &str, replacement_block: &str) -> String {
    if existing.trim().is_empty() {
        return replacement_block.to_owned();
    }

    let lines: Vec<&str> = existing.lines().collect();
    let mut start_idx: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == table_header {
            start_idx = Some(i);
            break;
        }
    }

    let Some(start) = start_idx else {
        let mut out = existing.trim_end().to_owned();
        out.push_str("\n\n");
        out.push_str(replacement_block);
        return out;
    };

    let mut end = lines.len();
    for (i, line) in lines.iter().enumerate().skip(start + 1) {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && !trimmed.starts_with("[[") {
            end = i;
            break;
        }
        if trimmed.starts_with("[[") {
            end = i;
            break;
        }
    }

    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len() + 4);
    for line in &lines[..start] {
        out_lines.push((*line).to_owned());
    }
    for line in replacement_block.lines() {
        out_lines.push(line.to_owned());
    }
    if end < lines.len() && !lines[end].trim().is_empty() {
        out_lines.push(String::new());
    }
    for line in &lines[end..] {
        out_lines.push((*line).to_owned());
    }

    let mut joined = out_lines.join("\n");
    joined.push('\n');
    joined
}

/// Idempotently merges `mcp_servers.uncentral` into Hermes' `~/.hermes/config.yaml` without
/// disturbing existing YAML keys or comments.
pub fn merge_hermes_yaml_mcp(
    path: &Path,
    binary_path: &str,
    dry_run: bool,
) -> Result<InstallAction> {
    let escaped = binary_path.replace('"', "\\\"");
    let block = format!("  uncentral:\n    command: \"{escaped}\"\n    args:\n      - \"mcp\"\n");

    let existing = if path.exists() {
        fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?
    } else {
        String::new()
    };

    let updated = update_hermes_yaml_text(&existing, &block);
    write_text_file("hermes", "mcp_config", path, &updated, dry_run)
}

fn update_hermes_yaml_text(existing: &str, uncentral_block: &str) -> String {
    if existing.trim().is_empty() {
        return format!("mcp_servers:\n{uncentral_block}");
    }

    let lines: Vec<&str> = existing.lines().collect();
    let mut mcp_idx: Option<usize> = None;
    for (i, line) in lines.iter().enumerate() {
        if line.trim_end() == "mcp_servers:" && !line.starts_with(' ') {
            mcp_idx = Some(i);
            break;
        }
    }

    let Some(start) = mcp_idx else {
        let mut out = existing.trim_end().to_owned();
        out.push_str("\n\nmcp_servers:\n");
        out.push_str(uncentral_block);
        return out;
    };

    let mut section_end = lines.len();
    let mut existing_entry_range: Option<(usize, usize)> = None;
    let mut i = start + 1;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !line.starts_with(' ') {
            section_end = i;
            break;
        }
        if line.starts_with("  uncentral:") {
            let entry_start = i;
            let mut j = i + 1;
            while j < lines.len() {
                let sub = lines[j];
                let st = sub.trim();
                if !st.is_empty() && !st.starts_with('#') && !sub.starts_with("    ") {
                    break;
                }
                j += 1;
            }
            existing_entry_range = Some((entry_start, j));
            i = j;
            continue;
        }
        i += 1;
    }

    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len() + 6);
    if let Some((e_start, e_end)) = existing_entry_range {
        for line in &lines[..e_start] {
            out_lines.push((*line).to_owned());
        }
        for line in uncentral_block.lines() {
            out_lines.push(line.to_owned());
        }
        for line in &lines[e_end..] {
            out_lines.push((*line).to_owned());
        }
    } else {
        for line in &lines[..section_end] {
            out_lines.push((*line).to_owned());
        }
        for line in uncentral_block.lines() {
            out_lines.push(line.to_owned());
        }
        for line in &lines[section_end..] {
            out_lines.push((*line).to_owned());
        }
    }

    let mut joined = out_lines.join("\n");
    joined.push('\n');
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_for_pi_omp_hermes_opencode_openclaw_grok_and_codex_idempotently() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path();

        fs::create_dir_all(home.join(".pi/agent")).expect("pi dir");
        fs::create_dir_all(home.join(".omp/agent")).expect("omp dir");
        fs::create_dir_all(home.join(".hermes")).expect("hermes dir");
        fs::create_dir_all(home.join(".config/opencode")).expect("opencode dir");
        fs::create_dir_all(home.join(".openclaw")).expect("openclaw dir");
        fs::create_dir_all(home.join(".grok")).expect("grok dir");
        fs::create_dir_all(home.join(".codex")).expect("codex dir");

        fs::write(
            home.join(".omp/agent/mcp.json"),
            r#"{"mcpServers":{"existing":{"command":"foo","args":[]}}}"#,
        )
        .expect("omp existing");
        fs::write(
            home.join(".hermes/config.yaml"),
            "model: nous/hermes-3\nmcp_servers:\n  github:\n    command: \"npx\"\n    args:\n      - \"-y\"\n",
        )
        .expect("hermes existing");
        fs::write(
            home.join(".config/opencode/opencode.json"),
            r#"{"mcp":{"fs":{"type":"local","command":["npx","fs"]}}}"#,
        )
        .expect("opencode existing");
        fs::write(
            home.join(".openclaw/openclaw.json"),
            r#"{"mcp":{"servers":{"n8n":{"url":"http://localhost:5678"}}}}"#,
        )
        .expect("openclaw existing");
        fs::write(
            home.join(".grok/config.toml"),
            "model = \"grok-code\"\n\n[mcp_servers.git]\ncommand = \"git-mcp\"\n",
        )
        .expect("grok existing");

        let report = install_for_harnesses(&InstallOptions {
            home_dir: home.to_path_buf(),
            binary_path: String::from("/usr/local/bin/uncentral-ctl"),
            targets: Vec::new(),
            dry_run: false,
        })
        .expect("install");

        for expected in [
            "pi", "omp", "hermes", "opencode", "openclaw", "grok", "codex",
        ] {
            assert!(
                report.detected_harnesses.contains(&expected.to_owned()),
                "missing detected harness {expected}"
            );
        }

        // Skills
        assert!(home.join(".agents/skills/uncentral/SKILL.md").exists());
        assert!(home.join(".pi/agent/skills/uncentral/SKILL.md").exists());
        assert!(home.join(".hermes/skills/uncentral/SKILL.md").exists());
        assert!(
            home.join(".config/opencode/skills/uncentral/SKILL.md")
                .exists()
        );
        assert!(home.join(".openclaw/skills/uncentral/SKILL.md").exists());
        assert!(home.join(".grok/skills/uncentral/SKILL.md").exists());

        // OpenCode native format (`mcp.uncentral.type = "local"`, `command: [bin, "mcp"]`)
        let oc_json: Value = serde_json::from_str(
            &fs::read_to_string(home.join(".config/opencode/opencode.json")).expect("read oc"),
        )
        .expect("parse oc");
        assert_eq!(oc_json["mcp"]["fs"]["type"], "local");
        assert_eq!(oc_json["mcp"]["uncentral"]["type"], "local");
        assert_eq!(
            oc_json["mcp"]["uncentral"]["command"],
            json!(["/usr/local/bin/uncentral-ctl", "mcp"])
        );

        // OpenClaw native format (`mcp.servers.uncentral`)
        let claw_json: Value = serde_json::from_str(
            &fs::read_to_string(home.join(".openclaw/openclaw.json")).expect("read openclaw"),
        )
        .expect("parse openclaw");
        assert_eq!(
            claw_json["mcp"]["servers"]["n8n"]["url"],
            "http://localhost:5678"
        );
        assert_eq!(
            claw_json["mcp"]["servers"]["uncentral"]["command"],
            "/usr/local/bin/uncentral-ctl"
        );

        // Grok Build & Codex TOML (`[mcp_servers.uncentral]`)
        let grok_toml = fs::read_to_string(home.join(".grok/config.toml")).expect("read grok toml");
        assert!(grok_toml.contains("model = \"grok-code\""));
        assert!(grok_toml.contains("[mcp_servers.git]"));
        assert!(grok_toml.contains(
            "[mcp_servers.uncentral]\ncommand = \"/usr/local/bin/uncentral-ctl\"\nargs = [\"mcp\"]"
        ));

        // Reinstall idempotency for Grok TOML and Hermes YAML
        install_for_harnesses(&InstallOptions {
            home_dir: home.to_path_buf(),
            binary_path: String::from("/usr/local/bin/uncentral-ctl"),
            targets: vec![AgentHarness::Grok, AgentHarness::Hermes],
            dry_run: false,
        })
        .expect("reinstall");
        let grok_toml2 =
            fs::read_to_string(home.join(".grok/config.toml")).expect("read grok toml 2");
        assert_eq!(grok_toml2.matches("[mcp_servers.uncentral]").count(), 1);
        let hermes_yaml2 =
            fs::read_to_string(home.join(".hermes/config.yaml")).expect("read hermes 2");
        assert_eq!(hermes_yaml2.matches("  uncentral:").count(), 1);
    }
}
