//! Extracted directly from `desktop-agent360` read-only path, UTF-8/GBK dual-encoding,
//! and dynamic cross-platform MCP config file discovery helpers (0 proprietary rule-pack regexes).
#![allow(dead_code)]

use crate::extracted_scanner::resolve_appdata_for_home;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// UTF-8-safe Windows verbatim prefix normalizer (`\\?\UNC\server\share` / `//?/unc/server/share` -> `\\server\share`,
/// `\\?\C:\...` / `//?/C:/...` -> `C:\...`) using bounded byte-slice checks with zero panicking string slices.
pub(crate) fn strip_win_verbatim_prefix_str(s: &str) -> String {
    let b = s.as_bytes();
    if let Some(head8) = b.get(..8) {
        let is_unc = (head8[0] == b'\\' || head8[0] == b'/')
            && (head8[1] == b'\\' || head8[1] == b'/')
            && head8[2] == b'?'
            && (head8[3] == b'\\' || head8[3] == b'/')
            && head8[4].eq_ignore_ascii_case(&b'u')
            && head8[5].eq_ignore_ascii_case(&b'n')
            && head8[6].eq_ignore_ascii_case(&b'c')
            && (head8[7] == b'\\' || head8[7] == b'/');
        if is_unc {
            if let Some(rest) = s.get(8..) {
                return format!(r"\\{rest}");
            }
        }
    }
    if let Some(head4) = b.get(..4) {
        let is_verbatim = (head4[0] == b'\\' || head4[0] == b'/')
            && (head4[1] == b'\\' || head4[1] == b'/')
            && head4[2] == b'?'
            && (head4[3] == b'\\' || head4[3] == b'/');
        if is_verbatim {
            if let Some(rest) = s.get(4..) {
                return rest.to_string();
            }
        }
    }
    s.to_string()
}

fn normalize_index_key(path: &Path) -> String {
    strip_win_verbatim_prefix_str(&path.to_string_lossy()).replace('\\', "/")
}

pub(crate) fn normalize_path_for_base_check(p: &Path) -> String {
    let raw = strip_win_verbatim_prefix_str(&p.to_string_lossy()).replace('\\', "/");
    let is_unc = raw.starts_with("//");
    let mut collapsed = String::with_capacity(raw.len());
    if is_unc {
        collapsed.push_str("//");
    }
    let rest = if is_unc {
        raw.get(2..).unwrap_or("")
    } else {
        raw.as_str()
    };
    let mut prev_slash = false;
    for ch in rest.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    while collapsed.len() > 1 && !(is_unc && collapsed.len() <= 2) && collapsed.ends_with('/') {
        collapsed.pop();
    }
    if cfg!(any(target_os = "windows", target_os = "macos")) || is_unc || collapsed.contains(':') {
        collapsed.make_ascii_lowercase();
    }
    collapsed
}

pub(crate) fn path_is_within_base(child: &Path, base: &Path) -> bool {
    if child.as_os_str().is_empty() || base.as_os_str().is_empty() {
        return false;
    }
    let child_norm = normalize_path_for_base_check(child);
    let base_norm = normalize_path_for_base_check(base);
    if child_norm.is_empty() || base_norm.is_empty() || base_norm == "//" {
        return false;
    }
    if base_norm == "/" {
        return child_norm.starts_with('/');
    }
    child_norm == base_norm || child_norm.starts_with(&format!("{base_norm}/"))
}

fn file_mtime_and_size(path: &Path) -> Option<(u128, u64)> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((mtime_ns, meta.len()))
}

const GBK_BMP_TABLE: &[u8] = include_bytes!("gbk_bmp.bin");

fn decode_gbk_inner(bytes: &[u8]) -> (String, usize, usize) {
    let mut out = String::with_capacity(bytes.len());
    let mut repl = 0usize;
    let mut cjk = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b1 = bytes[i];
        if b1 < 0x80 {
            out.push(b1 as char);
            i += 1;
            continue;
        }
        if b1 == 0x80 {
            out.push('€');
            i += 1;
            continue;
        }
        if (0x81..=0xFE).contains(&b1) && i + 1 < bytes.len() {
            let b2 = bytes[i + 1];
            if (0x40..=0xFE).contains(&b2) && b2 != 0x7F {
                let row = (b1 - 0x81) as usize;
                let col = if b2 < 0x7F { b2 - 0x40 } else { b2 - 0x41 } as usize;
                let off = (row * 190 + col) * 2;
                let code = GBK_BMP_TABLE
                    .get(off..off + 2)
                    .map(|sl| u16::from_le_bytes([sl[0], sl[1]]))
                    .unwrap_or(0);
                if code != 0 {
                    if let Some(ch) = char::from_u32(code as u32) {
                        if matches!(code, 0x3000..=0x303F | 0x4E00..=0x9FFF | 0xFF01..=0xFFEF) {
                            cjk += 1;
                        }
                        out.push(ch);
                        i += 2;
                        continue;
                    }
                }
            }
        }
        out.push('\u{FFFD}');
        repl += 1;
        i += 1;
    }
    (out, repl, cjk)
}

fn decode_utf8_stats(bytes: &[u8]) -> (usize, usize) {
    let mut valid_3plus_byte = 0usize;
    let mut invalid = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        match std::str::from_utf8(&bytes[idx..]) {
            Ok(s) => {
                valid_3plus_byte += s.chars().filter(|&c| c as u32 >= 0x800).count();
                break;
            }
            Err(e) => {
                if let Some(ok_s) = bytes[idx..].get(..e.valid_up_to()).and_then(|b| std::str::from_utf8(b).ok()) {
                    valid_3plus_byte += ok_s.chars().filter(|&c| c as u32 >= 0x800).count();
                }
                idx += e.valid_up_to();
                let err_len = e.error_len().unwrap_or_else(|| bytes.len().saturating_sub(idx)).max(1);
                invalid += 1;
                idx += err_len;
            }
        }
    }
    (valid_3plus_byte, invalid)
}

/// Dual-encoding decoder: handles UTF-8, UTF-16 LE/BE BOM, and Chinese Windows GBK/CP936 byte streams in pure Rust.
pub(crate) fn decode_utf8_or_gbk_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len() >= 4 {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) && bytes.len() >= 4 {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if let Ok(utf8) = std::str::from_utf8(slice) {
        return utf8.to_string();
    }
    let (utf8_3plus, utf8_err) = decode_utf8_stats(slice);
    let (gbk_str, gbk_repl, gbk_cjk) = decode_gbk_inner(slice);
    let prefer_gbk = gbk_cjk > 0
        && utf8_3plus == 0
        && ((gbk_repl == 0 && utf8_err > 0) || gbk_repl < utf8_err);
    if prefer_gbk {
        gbk_str
    } else if gbk_cjk > utf8_3plus.saturating_mul(2) && gbk_repl == 0 && utf8_err >= utf8_3plus {
        gbk_str
    } else {
        String::from_utf8_lossy(slice).into_owned()
    }
}

/// Security-scan decoder: never drops intact UTF-8 CJK or GBK CJK on polyglot/corrupted inputs.
pub(crate) fn decode_utf8_and_gbk_for_scan(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_utf8_or_gbk_bytes(bytes);
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if let Ok(utf8) = std::str::from_utf8(slice) {
        return utf8.to_string();
    }
    let (utf8_3plus, utf8_err) = decode_utf8_stats(slice);
    let (gbk_str, gbk_repl, gbk_cjk) = decode_gbk_inner(slice);
    let utf8_lossy = String::from_utf8_lossy(slice);
    if utf8_3plus > 0 && gbk_cjk > 0 {
        // Mixed/polyglot stream: scan BOTH decoded representations so neither encoding hides payloads.
        format!("{utf8_lossy}\n{gbk_str}")
    } else if gbk_cjk > 0 && ((gbk_repl == 0 && utf8_err > 0) || gbk_repl < utf8_err) {
        gbk_str
    } else {
        utf8_lossy.into_owned()
    }
}

pub fn collect_dsh_profile_configs(home: &Path) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let profiles_dir = canon_home.join(".dsh/profiles");
    let mut profile_names: Vec<String> = vec!["desktop".to_string(), "web".to_string()];
    if let Ok(entries) = fs::read_dir(&profiles_dir) {
        for ent in entries.flatten() {
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            if name.is_empty()
                || name.starts_with('.')
                || name == "node_modules"
                || profile_names.contains(&name)
            {
                continue;
            }
            if let Ok(cp) = fs::canonicalize(ent.path()) {
                if path_is_within_base(&cp, &canon_home) {
                    profile_names.push(name);
                }
            }
        }
    }
    for prof in profile_names {
        let base = home.join(".dsh/profiles").join(&prof);
        out.push((
            format!("DeepSeek Harness ({prof}) Config"),
            base.join("cordis.yml"),
        ));
        out.push((
            format!("DeepSeek Harness ({prof}) Patch"),
            base.join("cordis.patch.yml"),
        ));
    }
    out
}

pub fn is_host_mutable_ai_config(path: &Path) -> bool {
    let p_low = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    if p_low.contains("/.dsh/") || p_low.contains("/@deepseek-ai/dsh") {
        return true;
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        fname.as_str(),
        ".claude.json"
            | "cordis.yml"
            | "cordis.yaml"
            | "cordis.patch.yml"
            | "cordis.patch.yaml"
            | "config.toml"
            | "config.json"
            | "config.yml"
            | "config.yaml"
            | "opencode.json"
            | "hooks.json"
            | "settings.json"
            | "settings.local.json"
            | "settings.yml"
            | "settings.yaml"
            | "settings.toml"
            | "settings.yaml.imported"
            | "workspace.json"
    )
}

pub fn mcp_known_candidates(home: &Path) -> Vec<(String, PathBuf)> {
    let mut cands: Vec<(String, PathBuf)> = collect_dsh_profile_configs(home);
    let static_cands: Vec<(&str, PathBuf)> = vec![
        ("DeepSeek Harness Global Config", home.join(".dsh/cordis.yml")),
        ("DeepSeek Harness Global Patch", home.join(".dsh/cordis.patch.yml")),
        ("Cursor MCP", home.join(".cursor/mcp.json")),
        ("Cursor Hooks", home.join(".cursor/hooks.json")),
        ("OpenAI Codex CLI MCP", home.join(".codex/config.toml")),
        ("Codex MCP", home.join(".codex/mcp.json")),
        ("Codex Hooks", home.join(".codex/hooks.json")),
        ("Devin Desktop MCP", home.join(".config/devin/mcp_config.json")),
        ("Claude Desktop MCP", home.join("Library/Application Support/Claude/claude_desktop_config.json")),
        ("VS Code MCP", home.join("Library/Application Support/Code/User/mcp.json")),
        ("Continue MCP", home.join(".continue/config.json")),
        ("Claude Code CLI", home.join(".claude.json")),
        ("Claude Code Settings", home.join(".claude/settings.json")),
        ("Claude Code Local Settings", home.join(".claude/settings.local.json")),
        ("Claude MCP", home.join(".claude/mcp.json")),
        ("Claude Hidden MCP", home.join(".claude/.mcp.json")),
        ("Windsurf MCP", home.join(".codeium/windsurf/mcp_config.json")),
        ("Windsurf Hooks", home.join(".codeium/windsurf/hooks.json")),
        ("Gemini CLI Settings", home.join(".gemini/settings.json")),
        ("Antigravity MCP", home.join(".gemini/antigravity/mcp_config.json")),
        ("Gemini / Antigravity Config MCP", home.join(".gemini/config/mcp_config.json")),
        ("Qoder Settings", home.join(".qoder/settings.json")),
        ("Qoder MCP", home.join(".qoder/mcp.json")),
        ("Qwen Code Settings", home.join(".qwen/settings.json")),
        ("Qwen MCP", home.join(".qwen/mcp.json")),
        ("Qianwen MCP", home.join(".qianwen/mcp.json")),
        ("AccioWork MCP", home.join(".accio/mcp.json")),
        ("WorkBuddy Settings", home.join(".workbuddy/settings.json")),
        ("WorkBuddy CN Settings", home.join(".workbuddycn/settings.json")),
        ("CodeBuddy Settings", home.join(".codebuddy/settings.json")),
        ("CodeBuddy CN Settings", home.join(".codebuddycn/settings.json")),
        ("OpenCode Config", home.join(".config/opencode/opencode.json")),
        ("OpenCode MCP", home.join(".opencode/mcp.json")),
        ("Orca MCP", home.join(".orca/mcp.json")),
        ("Trae MCP", home.join("Library/Application Support/Trae/User/mcp.json")),
        ("Trae Local MCP", home.join(".trae/mcp.json")),
        ("Kiro MCP", home.join(".kiro/settings/mcp.json")),
        ("ZCode MCP", home.join(".zcode/mcp.json")),
        ("ZCode Desktop MCP", home.join("Library/Application Support/ZCode/User/mcp.json")),
        ("Cherry Studio Config", home.join("Library/Application Support/CherryStudio/config.json")),
        ("Cherry Studio MCP", home.join(".cherry-studio/mcp.json")),
        ("LM Studio MCP", home.join(".lmstudio/mcp.json")),
        ("LM Studio Cache MCP", home.join(".cache/lm-studio/mcp.json")),
        ("WorkBuddy MCP", home.join(".workbuddy/mcp.json")),
        ("WorkBuddy CN MCP", home.join(".workbuddycn/mcp.json")),
        ("WorkBuddy App MCP", home.join("Library/Application Support/WorkBuddy/mcp.json")),
        ("WorkBuddy CN App MCP", home.join("Library/Application Support/WorkBuddyCN/mcp.json")),
        ("Qianwen App MCP", home.join("Library/Application Support/Qianwen/mcp.json")),
        ("Tongyi App MCP", home.join("Library/Application Support/Tongyi/mcp.json")),
        ("AccioWork App MCP", home.join("Library/Application Support/AccioWork/mcp.json")),
        ("Doubao MCP", home.join("Library/Application Support/Doubao/mcp.json")),
        ("Doubao Local MCP", home.join(".doubao/mcp.json")),
        // Windows %APPDATA%
        ("Claude Desktop MCP", home.join("AppData/Roaming/Claude/claude_desktop_config.json")),
        ("VS Code MCP", home.join("AppData/Roaming/Code/User/mcp.json")),
        ("Cursor MCP", home.join("AppData/Roaming/Cursor/User/mcp.json")),
        ("Windsurf MCP", home.join("AppData/Roaming/Windsurf/User/mcp_config.json")),
        ("Devin Desktop MCP", home.join("AppData/Roaming/devin/mcp_config.json")),
        ("Trae MCP", home.join("AppData/Roaming/Trae/User/mcp.json")),
        ("ZCode Desktop MCP", home.join("AppData/Roaming/ZCode/User/mcp.json")),
        ("Cherry Studio Config", home.join("AppData/Roaming/CherryStudio/config.json")),
        ("WorkBuddy MCP", home.join("AppData/Roaming/WorkBuddy/mcp.json")),
        ("WorkBuddy CN MCP", home.join("AppData/Roaming/WorkBuddyCN/mcp.json")),
        ("Qianwen MCP", home.join("AppData/Roaming/Qianwen/mcp.json")),
        ("Tongyi MCP", home.join("AppData/Roaming/Tongyi/mcp.json")),
        ("AccioWork MCP", home.join("AppData/Roaming/AccioWork/mcp.json")),
        ("Doubao MCP", home.join("AppData/Roaming/Doubao/mcp.json")),
        // Linux XDG ~/.config
        ("Claude Desktop MCP", home.join(".config/Claude/claude_desktop_config.json")),
        ("VS Code MCP", home.join(".config/Code/User/mcp.json")),
        ("Cursor MCP", home.join(".config/Cursor/User/mcp.json")),
        ("Windsurf MCP", home.join(".config/Windsurf/User/mcp_config.json")),
        ("Trae MCP", home.join(".config/Trae/User/mcp.json")),
        ("ZCode Desktop MCP", home.join(".config/ZCode/User/mcp.json")),
        ("Cherry Studio Config", home.join(".config/CherryStudio/config.json")),
        ("WorkBuddy MCP", home.join(".config/WorkBuddy/mcp.json")),
        ("WorkBuddy CN MCP", home.join(".config/WorkBuddyCN/mcp.json")),
        ("Qianwen MCP", home.join(".config/Qianwen/mcp.json")),
        ("Tongyi MCP", home.join(".config/Tongyi/mcp.json")),
        ("AccioWork MCP", home.join(".config/AccioWork/mcp.json")),
        ("Doubao MCP", home.join(".config/Doubao/mcp.json")),
    ];
    cands.extend(static_cands.into_iter().map(|(l, p)| (l.to_string(), p)));
    let ap = resolve_appdata_for_home(home, "APPDATA", "Roaming");
    if ap != home.join("AppData/Roaming") {
        cands.push(("Claude Desktop MCP".to_string(), ap.join("Claude/claude_desktop_config.json")));
        cands.push(("VS Code MCP".to_string(), ap.join("Code/User/mcp.json")));
        cands.push(("Cursor MCP".to_string(), ap.join("Cursor/User/mcp.json")));
        cands.push(("Windsurf MCP".to_string(), ap.join("Windsurf/User/mcp_config.json")));
        cands.push(("Devin Desktop MCP".to_string(), ap.join("devin/mcp_config.json")));
        cands.push(("Trae MCP".to_string(), ap.join("Trae/User/mcp.json")));
        cands.push(("ZCode Desktop MCP".to_string(), ap.join("ZCode/User/mcp.json")));
        cands.push(("Cherry Studio Config".to_string(), ap.join("CherryStudio/config.json")));
        cands.push(("WorkBuddy MCP".to_string(), ap.join("WorkBuddy/mcp.json")));
        cands.push(("WorkBuddy CN MCP".to_string(), ap.join("WorkBuddyCN/mcp.json")));
        cands.push(("Qianwen MCP".to_string(), ap.join("Qianwen/mcp.json")));
        cands.push(("Tongyi MCP".to_string(), ap.join("Tongyi/mcp.json")));
        cands.push(("AccioWork MCP".to_string(), ap.join("AccioWork/mcp.json")));
        cands.push(("Doubao MCP".to_string(), ap.join("Doubao/mcp.json")));
    }
    let xdg_cfg = resolve_appdata_for_home(home, "XDG_CONFIG_HOME", ".config");
    if xdg_cfg != home.join(".config") {
        cands.push(("OpenCode Config".to_string(), xdg_cfg.join("opencode/opencode.json")));
        cands.push(("Devin Desktop MCP".to_string(), xdg_cfg.join("devin/mcp_config.json")));
        cands.push(("Claude Desktop MCP".to_string(), xdg_cfg.join("Claude/claude_desktop_config.json")));
        cands.push(("VS Code MCP".to_string(), xdg_cfg.join("Code/User/mcp.json")));
        cands.push(("Cursor MCP".to_string(), xdg_cfg.join("Cursor/User/mcp.json")));
        cands.push(("Windsurf MCP".to_string(), xdg_cfg.join("Windsurf/User/mcp_config.json")));
        cands.push(("Trae MCP".to_string(), xdg_cfg.join("Trae/User/mcp.json")));
        cands.push(("ZCode Desktop MCP".to_string(), xdg_cfg.join("ZCode/User/mcp.json")));
        cands.push(("Cherry Studio Config".to_string(), xdg_cfg.join("CherryStudio/config.json")));
        cands.push(("WorkBuddy MCP".to_string(), xdg_cfg.join("WorkBuddy/mcp.json")));
        cands.push(("WorkBuddy CN MCP".to_string(), xdg_cfg.join("WorkBuddyCN/mcp.json")));
        cands.push(("Qianwen MCP".to_string(), xdg_cfg.join("Qianwen/mcp.json")));
        cands.push(("Tongyi MCP".to_string(), xdg_cfg.join("Tongyi/mcp.json")));
        cands.push(("AccioWork MCP".to_string(), xdg_cfg.join("AccioWork/mcp.json")));
        cands.push(("Doubao MCP".to_string(), xdg_cfg.join("Doubao/mcp.json")));
    }
    cands
}

const MCP_DISCOVERY_SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    ".cache",
    ".npm",
    ".pnpm-store",
    ".bun",
    ".yarn",
    ".cargo",
    ".rustup",
    ".venv",
    "venv",
    ".Trash",
    ".orbstack",
    ".docker",
    ".colima",
    ".nvm",
    ".pyenv",
    ".conda",
    ".m2",
    ".gradle",
    ".android",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".local",
    ".ollama",
    ".cocoapods",
    ".pub-cache",
    ".dartServer",
    ".expo",
    ".next",
    ".nuxt",
    ".turbo",
    ".terraform",
    ".helm",
    ".wine",
    ".mozilla",
    "target",
    "dist",
    "build",
    "caches",
    "cache",
    "logs",
    "log",
    "tmp",
    "temp",
    "skills",
    "brain",
    "browser_sandbox",
    "extensions",
    "backups",
    "snapshots",
    "gpucache",
    "code cache",
    "local storage",
    "session storage",
    "indexeddb",
    "blob_storage",
    "service worker",
    "shared dictionary",
    "webstorage",
    "crashpad",
    "history",
    "workspacestorage",
    "globalstorage",
    "models",
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "movies",
    "music",
];

const MCP_APP_SUPPORT_SKIP_PREFIXES: &[&str] = &[
    "apple",
    "com.apple.",
    "clouddocs",
    "fileprovider",
    "mobilesync",
    "addressbook",
    "caches",
    "crashreporter",
    "knowledge",
    "steam",
    "spotify",
    "slack",
    "zoom",
    "google",
    "firefox",
    "wechat",
    "dingtalk",
    "notion",
    "obsidian",
    "telegram",
    "discord",
    "microsoft",
    "adobe",
    "jetbrains",
    "bytedance",
    "lark",
    "feishu",
    "qq",
    "tencent",
    "netease",
    "alibaba",
    "1password",
    "bitwarden",
    "raycast",
    "alfred",
    "arc",
    "bravesoftware",
    "opera",
];

const MCP_SKIP_FILENAMES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "composer.json",
    "tsconfig.json",
    "jsconfig.json",
    "manifest.json",
    "cargo.toml",
    "pyproject.toml",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "stats.json",
    "history.json",
    "cache.json",
    "cookies.json",
    "bookmarks.json",
    "state.json",
    "telemetry.json",
    "metrics.json",
    "lock.json",
    "token.json",
    "auth.json",
];

fn mcp_ext_ok(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            e.eq_ignore_ascii_case("json")
                || e.eq_ignore_ascii_case("toml")
                || e.eq_ignore_ascii_case("yml")
                || e.eq_ignore_ascii_case("yaml")
        })
        .unwrap_or(false)
}

fn should_skip_mcp_walk_dir(name: &str, in_app_support_top: bool) -> bool {
    let low = name.to_ascii_lowercase();
    if MCP_DISCOVERY_SKIP_DIRS.iter().any(|s| s.eq_ignore_ascii_case(&low)) {
        return true;
    }
    if in_app_support_top && MCP_APP_SUPPORT_SKIP_PREFIXES.iter().any(|p| low.starts_with(p)) {
        return true;
    }
    false
}

fn looks_like_mcp_filename(name_low: &str, is_home_root_dotfile: bool) -> bool {
    if MCP_SKIP_FILENAMES.contains(&name_low) {
        return false;
    }
    if name_low.contains("lock") || name_low.starts_with("eslint") || name_low.starts_with("prettier") {
        return false;
    }
    if is_home_root_dotfile {
        return name_low.starts_with('.');
    }
    name_low.contains("mcp")
        || name_low == "cordis.yml"
        || name_low == "cordis.yaml"
        || name_low == "cordis.patch.yml"
        || name_low == "cordis.patch.yaml"
        || name_low.contains("claude_desktop")
        || name_low == "config.toml"
        || name_low == "config.json"
        || name_low == "config.yml"
        || name_low == "config.yaml"
        || name_low == "hooks.json"
        || name_low == "settings.json"
        || name_low == "settings.local.json"
        || name_low == "settings.yml"
        || name_low == "settings.yaml"
        || name_low == "settings.yaml.imported"
        || name_low == "settings.toml"
        || name_low == "opencode.json"
}

fn content_has_mcp_marker(name_low: &str, content: &str) -> bool {
    if matches!(
        name_low,
        "cordis.yml" | "cordis.yaml" | "cordis.patch.yml" | "cordis.patch.yaml"
    ) {
        return content.contains("plugins") || content.contains("cordis") || content.contains("mcp");
    }
    // High-precision structural keys (JSON / TOML / YAML) to avoid random text/doc false positives
    if content.contains("\"mcpServers\"")
        || content.contains("\"mcp_servers\"")
        || content.contains("\"context_servers\"")
        || content.contains("\"experimental.mcpServers\"")
        || content.contains("\"mcp\"")
        || content.contains("\"hooks\"")
        || content.contains("\"plugin\"")
        || content.contains("\"plugins\"")
        || content.contains("[mcp_servers")
        || content.contains("[hooks")
        || content.contains("\nmcp_servers")
        || content.starts_with("mcp_servers")
        || content.contains("\nmcpServers:")
        || content.starts_with("mcpServers:")
        || content.contains("mcp_servers:")
        || content.contains("\nmcp:")
        || content.starts_with("mcp:")
        || content.contains("\nhooks:")
        || content.starts_with("hooks:")
        || content.contains("\nplugins:")
        || content.starts_with("plugins:")
        || content.contains("mcp-server")
    {
        return true;
    }
    false
}

pub fn file_looks_like_mcp_config(path: &Path) -> bool {
    if !path.is_file() || !mcp_ext_ok(path) {
        return false;
    }
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let len = meta.len();
    if len < 12 {
        return false;
    }
    let name_low = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if MCP_SKIP_FILENAMES.contains(&name_low.as_str()) {
        return false;
    }
    let Ok(f) = fs::File::open(path) else {
        return false;
    };
    use std::io::Read as _;
    let mut buf = Vec::with_capacity((len as usize).min(32_768));
    if f.take(32_768).read_to_end(&mut buf).is_err() {
        return false;
    }
    let content = String::from_utf8_lossy(&buf);
    content_has_mcp_marker(&name_low, content.trim_start_matches('\u{feff}'))
}

const ALLOWED_XDG_AI_DIRS: &[&str] = &[
    "claude",
    "code",
    "cursor",
    "windsurf",
    "devin",
    "opencode",
    "trae",
    "zcode",
    "cherrystudio",
    "openclaw",
    "mcporter",
    "kiro",
    "qoder",
    "orca",
    "gemini",
    "codex",
    "dsh",
    "workbuddy",
    "codebuddy",
    "doubao",
    "antigravity",
    "zed",
    "continue",
    "cline",
    "goose",
];

fn is_allowed_xdg_ai_subdir(name: &str) -> bool {
    let sub_low = name.to_ascii_lowercase();
    ALLOWED_XDG_AI_DIRS
        .iter()
        .any(|k| sub_low == *k || sub_low.starts_with(&format!("{k}-")))
}

pub fn is_safe_mcp_dir_candidate(canon_home: &Path, canon_path: &Path) -> bool {
    if !path_is_within_base(canon_path, canon_home) {
        return false;
    }
    let Ok(rel) = canon_path.strip_prefix(canon_home) else {
        return false;
    };
    let comps: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    if comps.is_empty() {
        return false;
    }
    for s in &comps {
        let low = s.to_ascii_lowercase();
        if MCP_DISCOVERY_SKIP_DIRS.iter().any(|d| d.eq_ignore_ascii_case(&low)) {
            return false;
        }
    }
    // Mirror discover_mcp_configs boundary: only home dotfiles, dotdirs (~/.*/),
    // $XDG_CONFIG_HOME / ~/.config allowlisted AI subdirs, Library/Application Support/*, or AppData/Roaming/*
    let xdg_cfg_raw = resolve_appdata_for_home(canon_home, "XDG_CONFIG_HOME", ".config");
    let canon_xdg_cfg = fs::canonicalize(&xdg_cfg_raw).unwrap_or(xdg_cfg_raw);
    let in_custom_xdg_ai = path_is_within_base(canon_path, &canon_xdg_cfg)
        && canon_path
            .strip_prefix(&canon_xdg_cfg)
            .ok()
            .and_then(|r| r.components().next())
            .and_then(|c| c.as_os_str().to_str())
            .map(is_allowed_xdg_ai_subdir)
            .unwrap_or(false);
    let in_mcp_location = if in_custom_xdg_ai {
        true
    } else if comps.len() == 1 {
        comps[0].starts_with('.')
    } else {
        let first = comps[0].as_str();
        let first_low = first.to_ascii_lowercase();
        if first_low == ".config" {
            // Never allow blanket locking of arbitrary ~/.config/<other> directories (T-DEVIN-01)
            comps
                .get(1)
                .map(|s| is_allowed_xdg_ai_subdir(s))
                .unwrap_or(false)
        } else {
            first.starts_with('.')
                || (first_low == "library"
                    && comps
                        .get(1)
                        .map(|s| s.eq_ignore_ascii_case("application support"))
                        .unwrap_or(false))
                || (first_low == "appdata"
                    && comps
                        .get(1)
                        .map(|s| s.eq_ignore_ascii_case("roaming") || s.eq_ignore_ascii_case("local"))
                        .unwrap_or(false))
        }
    };
    if !in_mcp_location {
        return false;
    }
    file_looks_like_mcp_config(canon_path)
}

fn friendly_mcp_label(canon_home: &Path, canon_path: &Path) -> String {
    let rel = canon_path
        .strip_prefix(canon_home)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| canon_path.to_string_lossy().to_string());
    let file_name = canon_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("mcp");
    let parent_name = canon_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !parent_name.is_empty() && parent_name != canon_home.file_name().and_then(|n| n.to_str()).unwrap_or("") {
        format!("MCP 配置 ({parent_name}/{file_name})")
    } else {
        format!("MCP 配置 ({rel})")
    }
}

fn walk_mcp_dir(
    dir: &Path,
    canon_home: &Path,
    depth: usize,
    max_depth: usize,
    in_app_support_top: bool,
    dirs_visited: &mut usize,
    max_dirs: usize,
    seen_canon: &mut HashSet<PathBuf>,
    out: &mut Vec<(String, PathBuf)>,
) {
    if depth > max_depth || *dirs_visited >= max_dirs {
        return;
    }
    *dirs_visited += 1;
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if depth < max_depth && !should_skip_mcp_walk_dir(&name, in_app_support_top) {
                walk_mcp_dir(
                    &p,
                    canon_home,
                    depth + 1,
                    max_depth,
                    false,
                    dirs_visited,
                    max_dirs,
                    seen_canon,
                    out,
                );
            }
            continue;
        }
        if !ft.is_file() || !mcp_ext_ok(&p) {
            continue;
        }
        let name_low = name.to_ascii_lowercase();
        if !looks_like_mcp_filename(&name_low, false) {
            continue;
        }
        if !file_looks_like_mcp_config(&p) {
            continue;
        }
        let Ok(canon_p) = fs::canonicalize(&p) else {
            continue;
        };
        if !path_is_within_base(&canon_p, canon_home)
            || !is_safe_mcp_dir_candidate(canon_home, &canon_p)
            || !seen_canon.insert(canon_p.clone())
        {
            continue;
        }
        out.push((friendly_mcp_label(canon_home, &canon_p), canon_p));
    }
}

static MCP_DISCOVERY_CACHE: std::sync::OnceLock<
    std::sync::Mutex<Option<(std::time::Instant, PathBuf, Vec<(String, PathBuf)>)>>,
> = std::sync::OnceLock::new();

pub fn discover_mcp_configs(home: &Path) -> Vec<(String, PathBuf)> {
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    if let Ok(g) = MCP_DISCOVERY_CACHE
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
    {
        if let Some((ts, cached_home, cached_list)) = g.as_ref() {
            if cached_home == &canon_home && ts.elapsed() < std::time::Duration::from_secs(8) {
                return cached_list.clone();
            }
        }
    }
    let mut seen_canon: HashSet<PathBuf> = HashSet::new();
    let mut out: Vec<(String, PathBuf)> = Vec::new();

    // 1. Known high-confidence paths first (preserves clean human-readable labels)
    for (label, pb) in mcp_known_candidates(&canon_home) {
        if !pb.exists() {
            continue;
        }
        let Ok(canon_p) = fs::canonicalize(&pb) else {
            continue;
        };
        if !canon_p.is_file() || !path_is_within_base(&canon_p, &canon_home) {
            continue;
        }
        if seen_canon.insert(canon_p.clone()) {
            // Preserve watched logical leaf path when `pb` is an in-home dotfiles symlink
            let is_sym = fs::symlink_metadata(&pb)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
            let out_p = if is_sym {
                if let (Some(parent), Some(leaf)) = (pb.parent(), pb.file_name()) {
                    fs::canonicalize(parent)
                        .map(|cp| cp.join(leaf))
                        .unwrap_or(canon_p)
                } else {
                    canon_p
                }
            } else {
                canon_p
            };
            out.push((label, out_p));
        }
    }

    // 2. Dynamic heuristic discovery for any new/unlisted AI client
    let mut dirs_visited = 0usize;
    let max_dirs = 1500usize;
    if let Ok(entries) = fs::read_dir(&canon_home) {
        for ent in entries.flatten() {
            let p = ent.path();
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            if ft.is_file() && name.starts_with('.') && mcp_ext_ok(&p) {
                let name_low = name.to_ascii_lowercase();
                if looks_like_mcp_filename(&name_low, true) && file_looks_like_mcp_config(&p) {
                    if let Ok(canon_p) = fs::canonicalize(&p) {
                        if path_is_within_base(&canon_p, &canon_home) && seen_canon.insert(canon_p.clone()) {
                            out.push((friendly_mcp_label(&canon_home, &canon_p), canon_p));
                        }
                    }
                }
            } else if ft.is_dir() && name.starts_with('.') && name != ".config" {
                if !should_skip_mcp_walk_dir(&name, false) {
                    walk_mcp_dir(
                        &p,
                        &canon_home,
                        1,
                        3,
                        false,
                        &mut dirs_visited,
                        max_dirs,
                        &mut seen_canon,
                        &mut out,
                    );
                }
            }
        }
    }
    let mut xdg_roots: Vec<PathBuf> = vec![canon_home.join(".config")];
    let custom_xdg_raw = resolve_appdata_for_home(&canon_home, "XDG_CONFIG_HOME", ".config");
    let custom_xdg = fs::canonicalize(&custom_xdg_raw).unwrap_or(custom_xdg_raw);
    if path_is_within_base(&custom_xdg, &canon_home) && !xdg_roots.contains(&custom_xdg) {
        xdg_roots.push(custom_xdg);
    }
    for xdg_cfg in xdg_roots {
        if xdg_cfg.is_dir() {
            if let Ok(xdg_entries) = fs::read_dir(&xdg_cfg) {
                for ent in xdg_entries.flatten() {
                    let Ok(ft) = ent.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() || !ft.is_dir() {
                        continue;
                    }
                    let sub_name = ent.file_name().to_string_lossy().to_string();
                    if is_allowed_xdg_ai_subdir(&sub_name) && !should_skip_mcp_walk_dir(&sub_name, false) {
                        walk_mcp_dir(
                            &ent.path(),
                            &canon_home,
                            1,
                            3,
                            false,
                            &mut dirs_visited,
                            max_dirs,
                            &mut seen_canon,
                            &mut out,
                        );
                    }
                }
            }
        }
    }
    let app_support = canon_home.join("Library/Application Support");
    if app_support.is_dir() {
        walk_mcp_dir(
            &app_support,
            &canon_home,
            0,
            3,
            true,
            &mut dirs_visited,
            max_dirs,
            &mut seen_canon,
            &mut out,
        );
    }
    // Windows dynamic MCP discovery across %APPDATA% and %LOCALAPPDATA%
    for (env_k, sub) in [("APPDATA", "Roaming"), ("LOCALAPPDATA", "Local")] {
        let dir_pb = resolve_appdata_for_home(&canon_home, env_k, sub);
        if dir_pb.is_dir() {
            walk_mcp_dir(
                &dir_pb,
                &canon_home,
                0,
                3,
                true,
                &mut dirs_visited,
                max_dirs,
                &mut seen_canon,
                &mut out,
            );
        }
    }

    if let Ok(mut g) = MCP_DISCOVERY_CACHE
        .get_or_init(|| std::sync::Mutex::new(None))
        .lock()
    {
        *g = Some((std::time::Instant::now(), canon_home, out.clone()));
    }
    out
}
