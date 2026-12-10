use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg::{Options, Tree};

const TRAY_ICON_SIZE: u32 = 32;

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

/// Pre-rasterizes the 5 canonical Uncentral monochrome SVG tray masters at compile time so
/// `resvg`/`usvg`/`tiny-skia` are excluded completely from the shipped runtime binary.
fn generate_pre_rasterized_tray_icons(manifest_dir: &Path, out_dir: &Path) {
    let icons_dir = manifest_dir.join("../../assets/icons");
    let specs = [
        ("MASK_SEED", "uncentral-seed-24.svg"),
        ("MASK_IDLE", "uncentral-idle-24.svg"),
        ("MASK_PAUSED", "uncentral-paused-24.svg"),
        ("MASK_STEALTH", "uncentral-stealth-24.svg"),
        ("MASK_PANIC", "uncentral-panic-24.svg"),
    ];

    let mut code = String::new();
    let _ = writeln!(code, "pub const TRAY_ICON_SIZE: u32 = {TRAY_ICON_SIZE};");
    let pixel_count = (TRAY_ICON_SIZE * TRAY_ICON_SIZE) as usize;

    for (const_name, filename) in specs {
        let svg_path = icons_dir.join(filename);
        println!("cargo:rerun-if-changed={}", svg_path.display());
        let raw_svg = fs::read_to_string(&svg_path)
            .unwrap_or_else(|e| panic!("failed reading {}: {e}", svg_path.display()));
        let tinted = raw_svg.replace("currentColor", "#ffffff");
        let tree = Tree::from_str(&tinted, &Options::default())
            .unwrap_or_else(|e| panic!("failed parsing {}: {e}", svg_path.display()));
        let mut pixmap = Pixmap::new(TRAY_ICON_SIZE, TRAY_ICON_SIZE)
            .expect("tray icon pixmap size must be non-zero");
        let svg_size = tree.size();
        let sx = (TRAY_ICON_SIZE as f32) / svg_size.width();
        let sy = (TRAY_ICON_SIZE as f32) / svg_size.height();
        resvg::render(&tree, Transform::from_scale(sx, sy), &mut pixmap.as_mut());

        let alphas: Vec<u8> = pixmap.pixels().iter().map(|p| p.alpha()).collect();
        assert_eq!(alphas.len(), pixel_count);
        let _ = writeln!(code, "pub const {const_name}: [u8; {pixel_count}] = [");
        for chunk in alphas.chunks(32) {
            code.push_str("    ");
            for b in chunk {
                let _ = write!(code, "{b},");
            }
            code.push('\n');
        }
        code.push_str("];\n");
    }

    fs::write(out_dir.join("tray_icons.rs"), code).expect("write tray_icons.rs");
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let dist_dir = manifest_dir.join("../../web/dist");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));

    generate_pre_rasterized_tray_icons(&manifest_dir, &out_dir);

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
