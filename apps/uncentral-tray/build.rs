use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = entries.flatten().collect();
    items.sort_by_key(fs::DirEntry::file_name);
    for entry in items {
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, out);
        } else if path.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            let web_path = rel.to_string_lossy().replace('\\', "/");
            out.push((web_path, path));
        }
    }
}

fn mime_for(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "woff2" => "font/woff2",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let dist_dir = manifest_dir.join("../../web/dist");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let dest = out_dir.join("embedded_web.rs");

    println!("cargo:rerun-if-changed=../../web/dist");

    let mut files = Vec::new();
    if dist_dir.join("index.html").is_file() {
        collect_files(&dist_dir, &dist_dir, &mut files);
    }

    let mut code = String::new();
    code.push_str(
        "pub fn embedded_web_asset(path: &str) -> Option<(&'static [u8], &'static str)> {\n",
    );
    code.push_str("    let normalized = path.trim_start_matches('/');\n");
    code.push_str(
        "    let key = if normalized.is_empty() { \"index.html\" } else { normalized };\n",
    );
    code.push_str("    match key {\n");

    if files.is_empty() {
        // Fallback page when compiled without `web/dist` (e.g., pure-Rust CI unit tests).
        code.push_str(
            "        \"index.html\" => Some((FALLBACK_HTML.as_bytes(), \"text/html; charset=utf-8\")),\n",
        );
    } else {
        for (rel, abs) in &files {
            println!("cargo:rerun-if-changed={}", abs.display());
            let mime = mime_for(rel);
            let _ = writeln!(
                code,
                "        {rel:?} => Some((include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../web/dist/\", {rel:?})).as_slice(), {mime:?})),"
            );
        }
    }

    code.push_str("        _ => None,\n");
    code.push_str("    }\n");
    code.push_str("}\n");

    if files.is_empty() {
        code.push_str(
            r#"const FALLBACK_HTML: &str = "<!doctype html><html><head><meta charset='utf-8'><title>Uncentral</title><style>body{margin:0;padding:32px;background:#0b0d11;color:#e6e9ef;font:14px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace}code{color:#34d399}</style></head><body><h2>Uncentral Desktop</h2><p>Web UI bundle not embedded in this dev build. Build the frontend with <code>cd web &amp;&amp; npm run build</code> and rebuild <code>uncentral</code>.</p></body></html>";"#,
        );
        code.push('\n');
    }

    fs::write(&dest, code).expect("write embedded_web.rs");
}
