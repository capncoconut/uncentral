//! SPDX license detection and auto-seeding safety classification for open-weight AI models.
//!
//! Default-safe policy:
//! - Clearly redistributable SPDX licenses (e.g., Apache-2.0, MIT, BSD-2/3-Clause, CC-BY-4.0, CC0)
//!   are eligible for automatic seeding (`LicensePolicy::AutoSeedPermissive`).
//! - Restricted, gated, non-commercial, custom, or unknown licenses (e.g., Llama Community License,
//!   Gemma Terms, CC-BY-NC, OpenRAIL-M with restrictions, or missing license) are STILL detected
//!   and verified, but surfaced strictly as `LicensePolicy::ManualOnly`.

use std::fs;
use std::path::Path;

use uncentral_core::LicensePolicy;

/// Strict allowlist of SPDX identifiers that unambiguously permit redistribution without special
/// click-through gates or non-commercial restrictions.
const PERMISSIVE_SPDX_ALLOWLIST: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSD-3-Clause-Clear",
    "ISC",
    "CC0-1.0",
    "CC-BY-4.0",
    "CC-BY-3.0",
    "CC-BY-SA-4.0",
    "Unlicense",
    "0BSD",
    "Zlib",
    "MPL-2.0",
    "WTFPL",
    "BSL-1.0",
    "CDLA-Permissive-2.0",
    "CDLA-Permissive-1.0",
    "ODC-By-1.0",
    "PDDL-1.0",
];

/// Classifies a raw license string (SPDX identifier, SPDX expression, or HF card alias).
pub fn classify_license_str(raw: &str) -> LicensePolicy {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return LicensePolicy::ManualOnly {
            detected_raw: None,
            reason: String::from("no license metadata found"),
        };
    }

    let normalized = normalize_common_alias(trimmed);

    // Parse as SPDX expression and evaluate whether all required terms (or at least one OR branch)
    // are satisfied solely by our permissive allowlist.
    if let Ok(expr) = spdx::Expression::parse(&normalized) {
        let allowed = expr.evaluate(|req| {
            req.license
                .id()
                .is_some_and(|id| PERMISSIVE_SPDX_ALLOWLIST.contains(&id.name))
        });
        if allowed {
            return LicensePolicy::AutoSeedPermissive {
                spdx_id: normalized,
            };
        }
        return LicensePolicy::ManualOnly {
            detected_raw: Some(trimmed.to_owned()),
            reason: String::from("license is not in the default redistributable allowlist"),
        };
    }

    LicensePolicy::ManualOnly {
        detected_raw: Some(trimmed.to_owned()),
        reason: String::from("custom or non-SPDX license requires manual opt-in"),
    }
}

/// Inspects a model directory (`README.md` YAML frontmatter, `config.json`, `LICENSE*`) plus an
/// optional metadata hint (e.g., from GGUF `general.license`) to classify its license.
pub fn detect_model_license(root_dir: &Path, metadata_hint: Option<&str>) -> LicensePolicy {
    // 1. Hugging Face README.md YAML frontmatter (`license: apache-2.0`)
    let readme = root_dir.join("README.md");
    if let Ok(content) = fs::read_to_string(&readme) {
        if let Some(yaml_lic) = extract_readme_frontmatter_license(&content) {
            return classify_license_str(&yaml_lic);
        }
    }

    // 2. Metadata hint (GGUF `general.license` or Ollama manifest license layer)
    if let Some(hint) = metadata_hint {
        let policy = classify_license_str(hint);
        if policy.allows_auto_seed()
            || matches!(
                policy,
                LicensePolicy::ManualOnly {
                    detected_raw: Some(_),
                    ..
                }
            )
        {
            return policy;
        }
    }

    // 3. config.json `"license"` field (some model repos embed it)
    let config_path = root_dir.join("config.json");
    if let Ok(text) = fs::read_to_string(&config_path) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(lic) = val.get("license").and_then(serde_json::Value::as_str) {
                return classify_license_str(lic);
            }
        }
    }

    // 4. Plain LICENSE / LICENSE.txt / LICENSE.md header heuristics
    for candidate in ["LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"] {
        let path = root_dir.join(candidate);
        if let Ok(text) = fs::read_to_string(&path) {
            if let Some(detected) = sniff_license_file_text(&text) {
                return classify_license_str(detected);
            }
            return LicensePolicy::ManualOnly {
                detected_raw: Some(String::from("custom LICENSE file")),
                reason: String::from("unrecognized license text; manual opt-in required"),
            };
        }
    }

    LicensePolicy::ManualOnly {
        detected_raw: None,
        reason: String::from("no license metadata detected"),
    }
}

/// Extracts `license:` from YAML frontmatter (`--- ... ---`) at the top of a Hugging Face README.md.
/// Supports scalar (`license: apache-2.0`), inline list (`license: [mit, llama3.1]`), and
/// multi-line YAML lists (`license:\n- mit\n- llama3.1`), joining multi-license lists with `AND`
/// so dual-licensed repos with any non-permissive license never bypass manual review.
pub fn extract_readme_frontmatter_license(readme: &str) -> Option<String> {
    let mut lines = readme.lines().peekable();
    let first = lines.next()?.trim();
    if first != "---" {
        return None;
    }
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("license:") {
            let without_comment = rest.split('#').next().unwrap_or(rest).trim();
            if without_comment.starts_with('[') && without_comment.ends_with(']') {
                let inner = &without_comment[1..without_comment.len() - 1];
                let items: Vec<String> = inner
                    .split(',')
                    .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !items.is_empty() {
                    return Some(items.join(" AND "));
                }
            } else if !without_comment.is_empty() {
                let val = without_comment.trim_matches('"').trim_matches('\'');
                if !val.is_empty() {
                    return Some(val.to_owned());
                }
            } else {
                // Multi-line YAML sequence (`- mit`, `- llama3.1`)
                let mut items = Vec::new();
                while let Some(&next_line) = lines.peek() {
                    let nt = next_line.trim();
                    if nt == "---" || nt == "..." {
                        break;
                    }
                    if let Some(item_raw) = nt.strip_prefix('-') {
                        lines.next();
                        let clean = item_raw
                            .split('#')
                            .next()
                            .unwrap_or(item_raw)
                            .trim()
                            .trim_matches('"')
                            .trim_matches('\'');
                        if !clean.is_empty() {
                            items.push(clean.to_owned());
                        }
                    } else if nt.is_empty() {
                        lines.next();
                    } else {
                        break;
                    }
                }
                if !items.is_empty() {
                    return Some(items.join(" AND "));
                }
            }
        }
    }
    None
}

fn normalize_common_alias(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "apache-2.0" | "apache 2.0" | "apache2" | "apache-2" => String::from("Apache-2.0"),
        "mit" | "mit license" => String::from("MIT"),
        "bsd-3-clause" | "bsd 3-clause" | "bsd3" => String::from("BSD-3-Clause"),
        "bsd-2-clause" | "bsd 2-clause" | "bsd2" => String::from("BSD-2-Clause"),
        "cc-by-4.0" | "cc by 4.0" => String::from("CC-BY-4.0"),
        "cc-by-sa-4.0" => String::from("CC-BY-SA-4.0"),
        "cc0-1.0" | "cc0" => String::from("CC0-1.0"),
        "isc" => String::from("ISC"),
        "unlicense" => String::from("Unlicense"),
        "mpl-2.0" => String::from("MPL-2.0"),
        "odc-by" | "odc-by-1.0" => String::from("ODC-By-1.0"),
        "pddl" | "pddl-1.0" => String::from("PDDL-1.0"),
        "cdla-permissive-2.0" => String::from("CDLA-Permissive-2.0"),
        "cdla-permissive-1.0" => String::from("CDLA-Permissive-1.0"),
        _ => raw.to_owned(),
    }
}

fn sniff_license_file_text(text: &str) -> Option<&'static str> {
    let head: String = text.chars().take(1200).collect();
    let lower = head.to_ascii_lowercase();
    if lower.contains("apache license") && lower.contains("version 2.0") {
        Some("Apache-2.0")
    } else if lower.contains("permission is hereby granted, free of charge")
        && lower.contains("the mit license")
        || (lower.contains("permission is hereby granted, free of charge")
            && lower.contains("without restriction"))
    {
        Some("MIT")
    } else if lower.contains("llama 3")
        || lower.contains("llama 2")
        || lower.contains("meta platforms")
    {
        Some("llama-community")
    } else if lower.contains("gemma terms of use") {
        Some("gemma")
    } else if lower.contains("creative commons attribution 4.0") && !lower.contains("noncommercial")
    {
        Some("CC-BY-4.0")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_permissive_spdx_and_blocks_restricted() {
        assert!(classify_license_str("apache-2.0").allows_auto_seed());
        assert!(classify_license_str("MIT").allows_auto_seed());
        assert!(classify_license_str("BSD-3-Clause").allows_auto_seed());
        assert!(classify_license_str("MIT OR Apache-2.0").allows_auto_seed());
        assert!(classify_license_str("cc-by-4.0").allows_auto_seed());

        assert!(!classify_license_str("llama3.1").allows_auto_seed());
        assert!(!classify_license_str("gemma").allows_auto_seed());
        assert!(!classify_license_str("CC-BY-NC-4.0").allows_auto_seed());
        assert!(!classify_license_str("other").allows_auto_seed());
        assert!(!classify_license_str("").allows_auto_seed());
    }

    #[test]
    fn extracts_hf_frontmatter_license() {
        let md = "---\nlanguage:\n- en\nlicense: apache-2.0\ntags:\n- mlx\n---\n# Model Card";
        assert_eq!(
            extract_readme_frontmatter_license(md).as_deref(),
            Some("apache-2.0")
        );
    }
}
