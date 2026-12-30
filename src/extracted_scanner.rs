//! Extracted directly from `desktop-agent360/src-tauri/src/scanner.rs` (read-only discovery &
//! `agent360.offline_checkup.v1` <=2KB checkup snapshot/merge engine).
#![allow(dead_code)]

use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

fn clean_win_verbatim(p: &Path) -> String {
    crate::poison::strip_win_verbatim_prefix_str(&p.to_string_lossy())
}

pub(crate) fn env_dir_or(var: &str, fallback: PathBuf) -> PathBuf {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or(fallback)
}

fn is_host_home_dir(home: &Path) -> bool {
    let default_home = crate::identity::user_home_dir();
    if home == default_home {
        return true;
    }
    match (fs::canonicalize(home).ok(), fs::canonicalize(&default_home).ok()) {
        (Some(ch), Some(cd)) => ch == cd,
        _ => false,
    }
}

pub(crate) fn resolve_appdata_for_home(home: &Path, env_key: &str, sub: &str) -> PathBuf {
    let fallback = home.join("AppData").join(sub);
    let Some(env_val) = std::env::var_os(env_key).filter(|v| !v.is_empty()) else {
        return fallback;
    };
    let env_pb = PathBuf::from(env_val);
    let canon_home = fs::canonicalize(home).ok();
    let home_matches_default = is_host_home_dir(home);
    let env_inside_home = (!home.as_os_str().is_empty()
        && crate::poison::path_is_within_base(&env_pb, home))
        || match (&canon_home, fs::canonicalize(&env_pb).ok()) {
            (Some(ch), Some(ce)) => crate::poison::path_is_within_base(&ce, ch),
            _ => false,
        };
    if home_matches_default || env_inside_home {
        env_pb
    } else {
        fallback
    }
}

#[cfg(any(windows, test))]
const AUTO_DEV_DIR_NAMES: &[&str] = &[
    "code",
    "projects",
    "project",
    "workspace",
    "workspaces",
    "work",
    "dev",
    "src",
    "repos",
    "git",
    "github",
    "代码",
    "项目",
    "工作",
    "工作区",
    "开发",
    "源码",
    "工程",
    "仓库",
];

#[cfg(any(windows, test))]
const DRIVE_TOP_SKIP_NAMES: &[&str] = &[
    "$recycle.bin",
    "system volume information",
    "recovery",
    "windows",
    "windowsapps",
    "program files",
    "program files (x86)",
    "programdata",
    "perflogs",
    "msocache",
    "config.msi",
    "intel",
    "amd",
    "nvidia",
    "users",
    "temp",
    "tmp",
    "cache",
    "downloads",
    "下载",
    "movies",
    "music",
    "pictures",
    "video",
    "videos",
    "photos",
    "wechat files",
    "xwechat_files",
    "tencent files",
    "baidunetdiskdownload",
    "quarkclouddrive",
    "steamlibrary",
    "games",
    "game",
    "boot",
    "efi",
];

#[cfg(any(windows, test))]
const PROJECT_MARKER_NAMES: &[&str] = &[
    ".git",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "pyproject.toml",
    "pom.xml",
    "requirements.txt",
    "CMakeLists.txt",
    "build.gradle",
];

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct OsKnownDirs {
    pub desktop: Option<PathBuf>,
    pub documents: Option<PathBuf>,
    pub downloads: Option<PathBuf>,
}

fn expand_home_token(raw: &str, home: &Path) -> PathBuf {
    let trimmed = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if let Some(rest) = trimmed
        .strip_prefix("$HOME/")
        .or_else(|| trimmed.strip_prefix("$HOME\\"))
        .or_else(|| trimmed.strip_prefix("${HOME}/"))
        .or_else(|| trimmed.strip_prefix("${HOME}\\"))
        .or_else(|| trimmed.strip_prefix("~/"))
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        return home.join(rest);
    }
    if trimmed == "$HOME" || trimmed == "${HOME}" || trimmed == "~" {
        return home.to_path_buf();
    }
    PathBuf::from(trimmed)
}

fn parse_xdg_user_dirs(raw: &str, home: &Path) -> OsKnownDirs {
    let mut out = OsKnownDirs::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let pb = expand_home_token(v, home);
        if pb.as_os_str().is_empty() || pb == Path::new("/") || pb == home {
            continue;
        }
        match key {
            "XDG_DESKTOP_DIR" => out.desktop = Some(pb),
            "XDG_DOCUMENTS_DIR" => out.documents = Some(pb),
            "XDG_DOWNLOAD_DIR" => out.downloads = Some(pb),
            _ => {}
        }
    }
    out
}

#[cfg(windows)]
fn win_known_folder_path(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Option<PathBuf> {
    #[repr(C)]
    struct WinGuid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }
    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const WinGuid,
            dw_flags: u32,
            h_token: *mut core::ffi::c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }
    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut core::ffi::c_void);
    }
    let guid = WinGuid {
        data1: d1,
        data2: d2,
        data3: d3,
        data4: d4,
    };
    let mut ptr: *mut u16 = std::ptr::null_mut();
    let hr = unsafe { SHGetKnownFolderPath(&guid, 0, std::ptr::null_mut(), &mut ptr) };
    if ptr.is_null() {
        return None;
    }
    let res = if hr >= 0 {
        let mut len = 0usize;
        unsafe {
            while *ptr.add(len) != 0 && len < 4096 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let s = String::from_utf16_lossy(slice);
            if s.is_empty() {
                None
            } else {
                Some(PathBuf::from(s))
            }
        }
    } else {
        None
    };
    unsafe { CoTaskMemFree(ptr.cast()) };
    res
}

pub(crate) fn discover_os_known_user_dirs(home: &Path) -> OsKnownDirs {
    let mut out = OsKnownDirs::default();
    let xdg_file = home.join(".config").join("user-dirs.dirs");
    if xdg_file.is_file() {
        if let Some(raw) = read_bounded_lossy(&xdg_file, 64 * 1024) {
            out = parse_xdg_user_dirs(&raw, home);
        }
    }
    if is_host_home_dir(home) {
        #[cfg(target_os = "linux")]
        if let Some(cfg_home) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(cfg_home).join("user-dirs.dirs");
            if p != xdg_file && p.is_file() {
                if let Some(raw) = read_bounded_lossy(&p, 64 * 1024) {
                    let parsed = parse_xdg_user_dirs(&raw, home);
                    if out.desktop.is_none() {
                        out.desktop = parsed.desktop;
                    }
                    if out.documents.is_none() {
                        out.documents = parsed.documents;
                    }
                    if out.downloads.is_none() {
                        out.downloads = parsed.downloads;
                    }
                }
            }
        }
        #[cfg(windows)]
        {
            if let Some(p) = win_known_folder_path(
                0xB4BFCC3A,
                0xDB2C,
                0x424C,
                [0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41],
            ) {
                out.desktop = Some(p);
            }
            if let Some(p) = win_known_folder_path(
                0xFDD39AD0,
                0x238F,
                0x46AF,
                [0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7],
            ) {
                out.documents = Some(p);
            }
            if let Some(p) = win_known_folder_path(
                0x374DE290,
                0x123F,
                0x4565,
                [0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B],
            ) {
                out.downloads = Some(p);
            }
        }
    }
    out
}

#[cfg(any(windows, test))]
fn has_dev_root_suffix(name_raw: &str, name_lc: &str) -> bool {
    const ZH_SUFFIXES: &[&str] = &["项目", "代码", "工程", "源码", "仓库", "工作区"];
    const ASCII_SUFFIXES: &[&str] = &[
        "-code",
        "_code",
        "-projects",
        "_projects",
        "-project",
        "_project",
        "-workspace",
        "_workspace",
        "-repos",
        "_repos",
    ];
    ZH_SUFFIXES.iter().any(|s| name_raw.ends_with(s))
        || ASCII_SUFFIXES.iter().any(|s| name_lc.ends_with(s))
}

#[cfg(any(windows, test))]
fn looks_like_project_dir(dir: &Path) -> bool {
    PROJECT_MARKER_NAMES.iter().any(|m| dir.join(m).exists())
}

#[cfg(any(windows, test))]
fn has_project_fingerprint_within_depth1(dir: &Path) -> bool {
    if looks_like_project_dir(dir) {
        return true;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    let mut checked = 0usize;
    for entry in rd.flatten() {
        if checked >= 24 {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let sub_name = entry.file_name().to_string_lossy().to_string();
        let sub_lc = sub_name.to_ascii_lowercase();
        if sub_name.starts_with('.') || DRIVE_TOP_SKIP_NAMES.contains(&sub_lc.as_str()) {
            continue;
        }
        checked += 1;
        if looks_like_project_dir(&entry.path()) {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn enumerate_windows_fixed_drive_roots() -> Vec<PathBuf> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    }
    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for idx in 0..26u32 {
        if (mask & (1u32 << idx)) == 0 {
            continue;
        }
        let letter = (b'A' + idx as u8) as char;
        let root_str = format!("{letter}:\\");
        let wide: Vec<u16> = root_str.encode_utf16().chain(std::iter::once(0)).collect();
        let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
        if dtype == DRIVE_FIXED {
            out.push(PathBuf::from(root_str));
        }
    }
    out
}

#[cfg(any(windows, test))]
fn collect_dev_subdirs_on_drive_roots(
    drive_roots: &[PathBuf],
    skip_downloads: Option<&Path>,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for drv in drive_roots {
        let Ok(rd) = fs::read_dir(drv) else {
            continue;
        };
        let mut probed_custom = 0usize;
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let name_raw = entry.file_name().to_string_lossy().to_string();
            let name_lc = name_raw.to_ascii_lowercase();
            if name_raw.starts_with('.')
                || name_raw.starts_with('$')
                || DRIVE_TOP_SKIP_NAMES.contains(&name_lc.as_str())
            {
                continue;
            }
            let p = entry.path();
            let canon = fs::canonicalize(&p).unwrap_or(p);
            if !canon.is_dir() {
                continue;
            }
            if let Some(dl) = skip_downloads {
                if canon == dl || crate::poison::path_is_within_base(&canon, dl) {
                    continue;
                }
            }
            let name_match =
                AUTO_DEV_DIR_NAMES.contains(&name_lc.as_str()) || has_dev_root_suffix(&name_raw, &name_lc);
            let matched = if name_match {
                true
            } else if probed_custom < 48 {
                probed_custom += 1;
                has_project_fingerprint_within_depth1(&canon)
            } else {
                false
            };
            if matched && seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
    }
    out
}

fn uri_or_path_to_workspace_dir(raw: &str) -> Option<PathBuf> {
    let t = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if t.is_empty() {
        return None;
    }
    let low = t.to_ascii_lowercase();
    if low.starts_with("vscode-remote://")
        || low.starts_with("ssh-remote://")
        || low.starts_with("http://")
        || low.starts_with("https://")
        || low.starts_with("untitled:")
    {
        return None;
    }
    let owned = if low.starts_with("file://") {
        let after = t.get(7..).unwrap_or("");
        let no_host = after
            .strip_prefix("localhost/")
            .or_else(|| after.strip_prefix("localhost\\"))
            .map(|r| format!("/{r}"))
            .unwrap_or_else(|| after.to_string());
        let decoded = crate::vault::percent_decode_str(&no_host);
        let db = decoded.as_bytes();
        let is_bare_win_drive = db.len() >= 3
            && db[0].is_ascii_alphabetic()
            && db[1] == b':'
            && (db[2] == b'/' || db[2] == b'\\');
        if !decoded.starts_with('/') && !is_bare_win_drive {
            // Skip `file://server/share/...` network UNC URIs
            return None;
        }
        let cleaned = crate::poison::strip_win_verbatim_prefix_str(&decoded);
        let b = cleaned.as_bytes();
        if b.len() >= 4 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' {
            cleaned[1..].to_string()
        } else {
            cleaned
        }
    } else {
        if low.contains("://") {
            return None;
        }
        crate::poison::strip_win_verbatim_prefix_str(t)
    };
    let norm = owned.replace('\\', "/");
    if norm.starts_with("//") {
        return None;
    }
    Some(PathBuf::from(owned))
}

fn is_safe_auto_workspace_dir(cand: &Path, home: &Path) -> Option<PathBuf> {
    is_safe_auto_workspace_dir_inner(cand, home, None)
}

fn is_safe_auto_workspace_dir_inner(
    cand: &Path,
    home: &Path,
    #[allow(unused_variables)] test_exempt_root: Option<&Path>,
) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(cand).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let canon = fs::canonicalize(cand).ok()?;
    if !canon.is_dir() || canon.parent().is_none() {
        return None;
    }
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    // Reject `$HOME` itself and any strict ancestor of `$HOME` (e.g. `/Users`, `/`, `C:\Users`)
    if canon == canon_home || crate::poison::path_is_within_base(&canon_home, &canon) {
        return None;
    }
    const BAD_SEGMENTS: &[&str] = &[
        "/temp/",
        "/appdata/",
        "/library/caches/",
        "/library/application support/",
        "/library/containers/",
        "/.agent360",
        "/node_modules",
        "/.git",
        "/target",
    ];
    if crate::poison::path_is_within_base(&canon, &canon_home) {
        // Check relative suffix inside `$HOME` so cache/internal subdirs stay blocked while
        // isolated test `$HOME` under temp directories does not drop real nested projects.
        let rel = canon.strip_prefix(&canon_home).ok()?;
        let rel_norm = format!("/{}", rel.to_string_lossy().replace('\\', "/").to_ascii_lowercase());
        for bad_seg in BAD_SEGMENTS {
            if rel_norm.contains(bad_seg) || rel_norm.ends_with(bad_seg.trim_end_matches('/')) {
                return None;
            }
        }
        return Some(canon);
    }
    #[cfg(test)]
    if let Some(ex) = test_exempt_root {
        if let Ok(canon_ex) = fs::canonicalize(ex) {
            if crate::poison::path_is_within_base(&canon, &canon_ex) {
                let rel = canon.strip_prefix(&canon_ex).ok()?;
                let rel_norm = format!("/{}", rel.to_string_lossy().replace('\\', "/").to_ascii_lowercase());
                for bad_seg in BAD_SEGMENTS {
                    if rel_norm.contains(bad_seg) || rel_norm.ends_with(bad_seg.trim_end_matches('/')) {
                        return None;
                    }
                }
                return Some(canon);
            }
        }
    }
    let norm_lc = clean_win_verbatim(&canon).replace('\\', "/").to_ascii_lowercase();
    let trimmed = norm_lc.trim_end_matches('/');
    if trimmed.is_empty() || (trimmed.len() == 2 && trimmed.ends_with(':')) {
        return None;
    }
    if matches!(
        trimmed,
        "/system"
            | "/library"
            | "/usr"
            | "/bin"
            | "/sbin"
            | "/etc"
            | "/var"
            | "/private"
            | "/dev"
            | "/volumes"
            | "/applications"
            | "/opt"
            | "/proc"
            | "/sys"
            | "/run"
            | "/tmp"
            | "/private/tmp"
            | "/var/tmp"
            | "/var/folders"
            | "/private/var/folders"
            | "c:/windows"
            | "c:/program files"
            | "c:/program files (x86)"
            | "c:/programdata"
    ) {
        return None;
    }
    for bad_prefix in [
        "/system/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/etc/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/var/folders/",
        "/private/var/folders/",
        "/downloads/",
        "/下载/",
        "c:/windows/",
        "c:/program files/",
        "c:/program files (x86)/",
        "c:/programdata/",
    ] {
        if norm_lc.starts_with(bad_prefix) {
            return None;
        }
    }
    for bad_seg in BAD_SEGMENTS {
        if norm_lc.contains(bad_seg) || trimmed.ends_with(bad_seg.trim_end_matches('/')) {
            return None;
        }
    }
    for dl_seg in ["/downloads/", "/下载/"] {
        if norm_lc.contains(dl_seg) || trimmed.ends_with(dl_seg.trim_end_matches('/')) {
            return None;
        }
    }
    if let Ok(sys_tmp) = fs::canonicalize(std::env::temp_dir()) {
        if canon == sys_tmp || crate::poison::path_is_within_base(&canon, &sys_tmp) {
            return None;
        }
    }
    Some(canon)
}

fn push_safe_auto_workspace(
    raw: &str,
    home: &Path,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
    cap: usize,
    test_exempt_root: Option<&Path>,
) {
    if out.len() >= cap {
        return;
    }
    let Some(pb) = uri_or_path_to_workspace_dir(raw) else {
        return;
    };
    if let Some(safe) = is_safe_auto_workspace_dir_inner(&pb, home, test_exempt_root) {
        if seen.insert(safe.clone()) {
            out.push(safe);
        }
    }
}

fn extract_storage_json_workspaces(
    storage_path: &Path,
    home: &Path,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
    cap: usize,
    test_exempt_root: Option<&Path>,
) {
    if out.len() >= cap || !storage_path.is_file() {
        return;
    }
    let Some(raw) = read_bounded_lossy(storage_path, 2 * 1024 * 1024) else {
        return;
    };
    let Ok(val) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
        return;
    };
    if let Some(ws_map) = val
        .get("profileAssociations")
        .and_then(|v| v.get("workspaces"))
        .and_then(|v| v.as_object())
    {
        for k in ws_map.keys() {
            push_safe_auto_workspace(k, home, seen, out, cap, test_exempt_root);
        }
    }
    if let Some(opl) = val.get("openedPathsList").and_then(|v| v.as_object()) {
        if let Some(entries) = opl.get("entries").and_then(|v| v.as_array()) {
            for ent in entries {
                if let Some(uri) = ent.get("folderUri").and_then(|v| v.as_str()) {
                    push_safe_auto_workspace(uri, home, seen, out, cap, test_exempt_root);
                } else if let Some(cfg) = ent
                    .get("workspace")
                    .and_then(|w| w.get("configPath"))
                    .and_then(|v| v.as_str())
                {
                    if let Some(pb) = uri_or_path_to_workspace_dir(cfg) {
                        if let Some(parent) = pb.parent() {
                            if let Some(safe) =
                                is_safe_auto_workspace_dir_inner(parent, home, test_exempt_root)
                            {
                                if seen.insert(safe.clone()) && out.len() < cap {
                                    out.push(safe);
                                }
                            }
                        }
                    }
                }
            }
        }
        for key in ["workspaces3", "folders"] {
            if let Some(arr) = opl.get(key).and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        push_safe_auto_workspace(s, home, seen, out, cap, test_exempt_root);
                    }
                }
            }
        }
    }
    if let Some(folders) = val
        .get("backupWorkspaces")
        .and_then(|v| v.get("folders"))
        .and_then(|v| v.as_array())
    {
        for item in folders {
            if let Some(s) = item.as_str() {
                push_safe_auto_workspace(s, home, seen, out, cap, test_exempt_root);
            } else if let Some(uri) = item.get("folderUri").and_then(|v| v.as_str()) {
                push_safe_auto_workspace(uri, home, seen, out, cap, test_exempt_root);
            }
        }
    }
    if let Some(ws) = val.get("windowsState").and_then(|v| v.as_object()) {
        if let Some(last) = ws.get("lastActiveWindow").and_then(|v| v.as_object()) {
            for k in ["folder", "folderUri"] {
                if let Some(s) = last.get(k).and_then(|v| v.as_str()) {
                    push_safe_auto_workspace(s, home, seen, out, cap, test_exempt_root);
                }
            }
        }
        if let Some(opened) = ws.get("openedWindows").and_then(|v| v.as_array()) {
            for w in opened {
                for k in ["folder", "folderUri"] {
                    if let Some(s) = w.get(k).and_then(|v| v.as_str()) {
                        push_safe_auto_workspace(s, home, seen, out, cap, test_exempt_root);
                    }
                }
            }
        }
    }
}

pub(crate) fn discover_ai_client_workspace_roots(home: &Path) -> Vec<PathBuf> {
    discover_ai_client_workspace_roots_inner(home, None)
}

fn discover_ai_client_workspace_roots_inner(
    home: &Path,
    test_exempt_root: Option<&Path>,
) -> Vec<PathBuf> {
    const MAX_IDE_ROOTS: usize = 64;
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    // 1. Claude Code (`~/.claude.json` -> `projects`)
    let claude_json = home.join(".claude.json");
    if claude_json.is_file() {
        if let Some(raw) = read_bounded_lossy(&claude_json, 2 * 1024 * 1024) {
            if let Ok(val) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) {
                if let Some(projs) = val.get("projects").and_then(|v| v.as_object()) {
                    for k in projs.keys() {
                        push_safe_auto_workspace(
                            k,
                            home,
                            &mut seen,
                            &mut out,
                            MAX_IDE_ROOTS,
                            test_exempt_root,
                        );
                    }
                }
            }
        }
    }

    // 2. Codex CLI (`~/.codex/.codex-global-state.json`)
    let codex_state = home.join(".codex").join(".codex-global-state.json");
    if codex_state.is_file() {
        if let Some(raw) = read_bounded_lossy(&codex_state, 2 * 1024 * 1024) {
            if let Ok(val) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) {
                for key in [
                    "active-workspace-roots",
                    "electron-saved-workspace-roots",
                    "thread-writable-roots",
                ] {
                    if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                push_safe_auto_workspace(
                                    s,
                                    home,
                                    &mut seen,
                                    &mut out,
                                    MAX_IDE_ROOTS,
                                    test_exempt_root,
                                );
                            }
                        }
                    }
                }
                if let Some(arr) = val.get("local-projects").and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            push_safe_auto_workspace(
                                s,
                                home,
                                &mut seen,
                                &mut out,
                                MAX_IDE_ROOTS,
                                test_exempt_root,
                            );
                        }
                    }
                } else if let Some(obj) = val.get("local-projects").and_then(|v| v.as_object()) {
                    for k in obj.keys() {
                        push_safe_auto_workspace(
                            k,
                            home,
                            &mut seen,
                            &mut out,
                            MAX_IDE_ROOTS,
                            test_exempt_root,
                        );
                    }
                }
            }
        }
    }

    // 3. Cursor CLI/IDE recent files (`~/.cursor/ide_state.json`) -> strip relativePath suffix to recover exact project root
    let cursor_ide = home.join(".cursor").join("ide_state.json");
    if cursor_ide.is_file() {
        if let Some(raw) = read_bounded_lossy(&cursor_ide, 1024 * 1024) {
            if let Ok(val) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) {
                if let Some(arr) = val.get("recentlyViewedFiles").and_then(|v| v.as_array()) {
                    for item in arr {
                        let abs = item.get("absolutePath").and_then(|v| v.as_str()).unwrap_or("");
                        let rel = item.get("relativePath").and_then(|v| v.as_str()).unwrap_or("");
                        let abs_norm = abs.replace('\\', "/");
                        let rel_norm = rel.replace('\\', "/");
                        let rel_trim = rel_norm.trim_start_matches('/');
                        if !abs_norm.is_empty() && !rel_trim.is_empty() {
                            let suffix = format!("/{rel_trim}");
                            let root_opt = if abs_norm.ends_with(&suffix) {
                                Some(&abs_norm[..abs_norm.len() - suffix.len()])
                            } else if cfg!(windows)
                                && abs_norm.to_ascii_lowercase().ends_with(&suffix.to_ascii_lowercase())
                            {
                                Some(&abs_norm[..abs_norm.len() - suffix.len()])
                            } else {
                                None
                            };
                            if let Some(root_str) = root_opt {
                                push_safe_auto_workspace(
                                    root_str,
                                    home,
                                    &mut seen,
                                    &mut out,
                                    MAX_IDE_ROOTS,
                                    test_exempt_root,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 4. VSCode / Cursor / Windsurf / Antigravity / Kiro / Trae (+ CN) / Qoder / CodeBuddy (+ CN) / WorkBuddy (+ CN) / ZCode / Lingma / MarsCode / Comate (`storage.json`)
    let mac_appsup = home.join("Library").join("Application Support");
    let appdata_roam = resolve_appdata_for_home(home, "APPDATA", "Roaming");
    let xdg_cfg = home.join(".config");
    for app in [
        "Cursor",
        "Code",
        "Windsurf",
        "Antigravity",
        "Kiro",
        "Trae",
        "Trae CN",
        "Qoder",
        "CodeBuddy",
        "CodeBuddyCN",
        "WorkBuddy",
        "WorkBuddyCN",
        "ZCode",
        "Lingma",
        "MarsCode",
        "Comate",
    ] {
        if out.len() >= MAX_IDE_ROOTS {
            break;
        }
        let mut bases = vec![
            mac_appsup.join(app),
            appdata_roam.join(app),
            xdg_cfg.join(app),
        ];
        let lc_app = app.to_ascii_lowercase();
        if lc_app != app {
            bases.push(xdg_cfg.join(lc_app));
        }
        for b in bases {
            let st = b.join("User").join("globalStorage").join("storage.json");
            extract_storage_json_workspaces(
                &st,
                home,
                &mut seen,
                &mut out,
                MAX_IDE_ROOTS,
                test_exempt_root,
            );
        }
    }

    // 5. Git safe.directory entries (`~/.gitconfig` / `~/.config/git/config`) — completely language-agnostic
    for gitcfg in [
        home.join(".gitconfig"),
        home.join(".config").join("git").join("config"),
    ] {
        if out.len() >= MAX_IDE_ROOTS || !gitcfg.is_file() {
            continue;
        }
        if let Some(raw) = read_bounded_lossy(&gitcfg, 512 * 1024) {
            let mut in_safe = false;
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                    continue;
                }
                if t.starts_with('[') && t.ends_with(']') {
                    in_safe = t[1..t.len() - 1].trim().eq_ignore_ascii_case("safe");
                    continue;
                }
                if !in_safe {
                    continue;
                }
                if let Some((k, v)) = t.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("directory") {
                        let clean_v = v
                            .trim()
                            .trim_matches('"')
                            .trim_matches('\'')
                            .trim();
                        if clean_v.is_empty()
                            || clean_v == "*"
                            || clean_v.starts_with("%(")
                        {
                            continue;
                        }
                        let expanded = expand_home_token(clean_v, home);
                        push_safe_auto_workspace(
                            &expanded.to_string_lossy(),
                            home,
                            &mut seen,
                            &mut out,
                            MAX_IDE_ROOTS,
                            test_exempt_root,
                        );
                    }
                }
            }
        }
    }

    // 6. JetBrains IDEs (IDEA / PyCharm / WebStorm / GoLand / CLion / RustRover `recentProjects.xml` / `recentSolutions.xml`)
    let home_str = home.to_string_lossy().into_owned();
    let home_norm = home_str.replace('\\', "/");
    for jb_base in [
        mac_appsup.join("JetBrains"),
        appdata_roam.join("JetBrains"),
        xdg_cfg.join("JetBrains"),
    ] {
        if out.len() >= MAX_IDE_ROOTS || !jb_base.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&jb_base) else {
            continue;
        };
        let mut prod_count = 0usize;
        for ent in rd.flatten() {
            if out.len() >= MAX_IDE_ROOTS || prod_count >= 16 {
                break;
            }
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            prod_count += 1;
            let opt_dir = p.join("options");
            for xml_name in ["recentProjects.xml", "recentSolutions.xml"] {
                let xp = opt_dir.join(xml_name);
                if !xp.is_file() {
                    continue;
                }
                if let Some(raw) = read_bounded_lossy(&xp, 1024 * 1024) {
                    for (attr_pat, prefix_skip, quote) in [
                        ("key=\"", 5usize, '"'),
                        ("key='", 5usize, '\''),
                        ("value=\"$USER_HOME$", 7usize, '"'),
                        ("value='$USER_HOME$", 7usize, '\''),
                    ] {
                        let mut search_from = 0usize;
                        while out.len() < MAX_IDE_ROOTS {
                            let Some(idx) = raw[search_from..].find(attr_pat) else {
                                break;
                            };
                            let val_start = search_from + idx + prefix_skip;
                            let Some(end_rel) = raw[val_start..].find(quote) else {
                                break;
                            };
                            let raw_val = &raw[val_start..val_start + end_rel];
                            search_from = val_start + end_rel + 1;
                            if !raw_val.is_empty() && raw_val.len() <= 512 {
                                let unescaped = raw_val
                                    .replace("&amp;", "&")
                                    .replace("&quot;", "\"")
                                    .replace("&apos;", "'");
                                let resolved = unescaped.replace("$USER_HOME$", &home_norm);
                                push_safe_auto_workspace(
                                    &resolved,
                                    home,
                                    &mut seen,
                                    &mut out,
                                    MAX_IDE_ROOTS,
                                    test_exempt_root,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 7. Standard developer workspace environment variables on host (`GOPATH`, `WORKSPACE`, `PROJECT_HOME`, `CODE_HOME`)
    if is_host_home_dir(home) {
        for var in ["GOPATH", "WORKSPACE", "PROJECT_HOME", "CODE_HOME"] {
            if out.len() >= MAX_IDE_ROOTS {
                break;
            }
            if let Some(raw_paths) = std::env::var_os(var) {
                for p in std::env::split_paths(&raw_paths) {
                    if let Some(safe) = is_safe_auto_workspace_dir_inner(&p, home, test_exempt_root) {
                        if seen.insert(safe.clone()) && out.len() < MAX_IDE_ROOTS {
                            out.push(safe);
                        }
                    }
                }
            }
        }
    }

    out
}

type AutoWorkspaceCacheSlot = (
    std::time::Instant,
    PathBuf,
    u64,
    (Vec<PathBuf>, Vec<PathBuf>, OsKnownDirs),
);
static AUTO_WORKSPACE_CACHE: OnceLock<Mutex<Option<AutoWorkspaceCacheSlot>>> = OnceLock::new();

fn workspace_hint_files_fingerprint(home: &Path) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    is_host_home_dir(home).hash(&mut h);
    for rel in [
        ".claude.json",
        ".codex/.codex-global-state.json",
        ".cursor/ide_state.json",
        ".gitconfig",
        ".config/user-dirs.dirs",
    ] {
        if let Some((m, sz)) = file_sig_ns_and_size(&home.join(rel)) {
            rel.hash(&mut h);
            m.hash(&mut h);
            sz.hash(&mut h);
        }
    }
    h.finish()
}

pub(crate) fn discover_auto_workspace_roots_and_known(
    home: &Path,
) -> (Vec<PathBuf>, Vec<PathBuf>, OsKnownDirs) {
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let fp = workspace_hint_files_fingerprint(&canon_home);
    if let Ok(g) = AUTO_WORKSPACE_CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
    {
        if let Some((ts, cached_home, cached_fp, res)) = g.as_ref() {
            if cached_home == &canon_home
                && *cached_fp == fp
                && ts.elapsed() < std::time::Duration::from_secs(15)
            {
                return res.clone();
            }
        }
    }

    let known = discover_os_known_user_dirs(home);
    let dl_canon = known
        .downloads
        .as_ref()
        .and_then(|d| fs::canonicalize(d).ok().or_else(|| Some(d.clone())));
    let mut drive_dev_roots = Vec::new();
    let mut seen_drv = HashSet::new();

    if is_host_home_dir(home) {
        #[cfg(windows)]
        {
            for p in collect_dev_subdirs_on_drive_roots(
                &enumerate_windows_fixed_drive_roots(),
                dl_canon.as_deref(),
            ) {
                if seen_drv.insert(p.clone()) {
                    drive_dev_roots.push(p);
                }
            }
        }
        #[cfg(not(windows))]
        {
            for ws in ["/workspace", "/workspaces"] {
                let p = Path::new(ws);
                if p.is_dir() {
                    if let Some(safe) = is_safe_auto_workspace_dir(p, home) {
                        if seen_drv.insert(safe.clone()) {
                            drive_dev_roots.push(safe);
                        }
                    }
                }
            }
        }
    }

    // Redirected OS Desktop / Documents outside `$HOME` (common on Chinese Windows moved to `D:\Desktop` / `D:\文档`)
    for opt_dir in [&known.desktop, &known.documents] {
        if let Some(d) = opt_dir {
            if let Some(safe) = is_safe_auto_workspace_dir(d, home) {
                if !crate::poison::path_is_within_base(&safe, &canon_home)
                    && seen_drv.insert(safe.clone())
                {
                    drive_dev_roots.push(safe);
                }
            }
        }
    }

    let mut ide_roots = discover_ai_client_workspace_roots(home);
    if let Some(ref dl) = dl_canon {
        ide_roots.retain(|p| p != dl && !crate::poison::path_is_within_base(p, dl));
        drive_dev_roots.retain(|p| p != dl && !crate::poison::path_is_within_base(p, dl));
    }

    let res = (drive_dev_roots, ide_roots, known);
    if let Ok(mut g) = AUTO_WORKSPACE_CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
    {
        *g = Some((std::time::Instant::now(), canon_home, fp, res.clone()));
    }
    res
}

pub(crate) fn discover_nonstandard_home_workspace_roots(
    home: &Path,
    skip_downloads: Option<&Path>,
) -> Vec<PathBuf> {
    const MARKERS: &[&str] = &[".claude", ".cursor", ".codex", ".agents", ".git", ".env"];
    const HOME_SKIP_DIRS: &[&str] = &[
        "downloads",
        "下载",
        "pictures",
        "图片",
        "movies",
        "videos",
        "视频",
        "music",
        "音乐",
        "library",
        "appdata",
        "applications",
        "public",
        "公共",
        "templates",
        "模板",
        "snap",
        "onedrive",
    ];
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let Ok(top_entries) = fs::read_dir(&canon_home) else {
        return out;
    };
    let mut dirs_checked = 0usize;
    for ent in top_entries.flatten() {
        if dirs_checked >= 120 {
            break;
        }
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        let name_lc = name.to_ascii_lowercase();
        if name.starts_with('.') || HOME_SKIP_DIRS.contains(&name_lc.as_str()) {
            continue;
        }
        let Ok(canon_top) = fs::canonicalize(ent.path()) else {
            continue;
        };
        if !crate::poison::path_is_within_base(&canon_top, &canon_home) || canon_top == canon_home {
            continue;
        }
        if let Some(dl) = skip_downloads {
            if canon_top == dl || crate::poison::path_is_within_base(&canon_top, dl) {
                continue;
            }
        }
        dirs_checked += 1;
        let has_direct_marker = MARKERS.iter().any(|m| canon_top.join(m).exists());
        let has_child_marker = if has_direct_marker {
            true
        } else if let Ok(sub_entries) = fs::read_dir(&canon_top) {
            sub_entries.flatten().take(200).any(|sub| {
                let Ok(sft) = sub.file_type() else {
                    return false;
                };
                if sft.is_symlink() || !sft.is_dir() {
                    return false;
                }
                let sname = sub.file_name().to_string_lossy().to_string();
                if sname.starts_with('.') || sname == "node_modules" || sname == "target" {
                    return false;
                }
                let sp = sub.path();
                MARKERS.iter().any(|m| sp.join(m).exists())
            })
        } else {
            false
        };
        if has_child_marker && seen.insert(canon_top.clone()) {
            out.push(canon_top);
        }
    }
    out
}

pub(crate) fn discover_auto_workspace_roots(home: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (drv, ide, known) = discover_auto_workspace_roots_and_known(home);
    let dl_canon = known
        .downloads
        .as_ref()
        .and_then(|d| fs::canonicalize(d).ok().or_else(|| Some(d.clone())));
    let mut nonstd = discover_nonstandard_home_workspace_roots(home, dl_canon.as_deref());
    let mut drv_all = drv;
    for p in nonstd.drain(..) {
        if !drv_all.contains(&p) {
            drv_all.push(p);
        }
    }
    (drv_all, ide)
}

fn read_bounded_lossy(path: &Path, max_bytes: u64) -> Option<String> {
    let f = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(crate::poison::decode_utf8_and_gbk_for_scan(&buf))
}

fn is_secret_placeholder(raw_val: &str) -> bool {
    let v = raw_val
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if v.is_empty()
    {
        return true;
    }
    let v_lc = v.to_ascii_lowercase();
    v_lc.starts_with("<your_")
        || v_lc.starts_with("your_")
        || v_lc.starts_with("changeme")
        || v_lc.starts_with("example")
}

static ENV_SCAN_CACHE: OnceLock<Mutex<HashMap<PathBuf, (u128, u64, Vec<String>)>>> =
    OnceLock::new();

pub(crate) fn scan_env_file_secret_keys(path: &Path) -> Vec<String> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return Vec::new(),
    };
    if meta.len() > 1_048_576 {
        return Vec::new();
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let steady_age = meta
        .modified()
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs() >= 2)
        .unwrap_or(false);
    if steady_age && mtime_ns > 0 {
        if let Ok(cache) = ENV_SCAN_CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
        {
            if let Some((cm, cl, cached_keys)) = cache.get(path) {
                if *cm == mtime_ns && *cl == meta.len() {
                    return cached_keys.clone();
                }
            }
        }
    }
    let Some(raw) = read_bounded_lossy(path, 1_048_576) else {
        return Vec::new();
    };
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let path_lc = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let entries: Vec<(String, String)> = if matches!(
        fname.as_str(),
        ".zshrc" | ".zprofile" | ".bashrc" | ".bash_profile" | ".profile"
    ) {
        crate::parse_shell_rc_secret_entries(&raw).0
    } else if fname.ends_with(".yaml") || fname.ends_with(".yml") || path_lc.ends_with(".kube/config") {
        crate::parse_yaml_credential_entries(&raw).0
    } else if fname.ends_with(".json") {
        crate::parse_json_secret_entries(&raw).0
    } else if fname.ends_with(".toml") {
        crate::parse_toml_secret_entries(&raw).0
    } else if fname == ".npmrc" {
        crate::parse_npmrc_entries(&raw).0
    } else if fname == ".pypirc" {
        crate::parse_pypirc_entries(&raw).0
    } else if fname == ".netrc" || fname == "_netrc" {
        crate::parse_netrc_entries(&raw).0
    } else if fname == ".git-credentials" {
        crate::parse_git_credentials_entries(&raw).0
    } else if path_lc.ends_with(".aws/credentials") {
        crate::parse_aws_credentials_entries(&raw).0
    } else {
        crate::parse_env_secret_entries(&raw).0
    };
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for (k, val) in entries {
        if is_secret_placeholder(&val) {
            continue;
        }
        if seen.insert(k.clone()) {
            keys.push(k);
        }
    }
    if mtime_ns > 0 {
        if let Ok(mut cache) = ENV_SCAN_CACHE
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
        {
            if cache.len() >= 2048 {
                cache.clear();
            }
            cache.insert(path.to_path_buf(), (mtime_ns, meta.len(), keys.clone()));
        }
    }
    keys
}

#[cfg(test)]
fn collect_env_candidates(home: &Path, extra_roots: &[PathBuf]) -> Vec<PathBuf> {
    let (auto_drive_roots, auto_ide_roots, known) = discover_auto_workspace_roots_and_known(home);
    let dl_skip = known
        .downloads
        .as_ref()
        .and_then(|d| fs::canonicalize(d).ok().or_else(|| Some(d.clone())));
    let combined: Vec<PathBuf> = auto_drive_roots.into_iter().chain(auto_ide_roots).collect();
    collect_env_candidates_with_auto(home, extra_roots, &combined, dl_skip.as_deref(), None)
}

fn collect_env_candidates_with_auto(
    home: &Path,
    extra_roots: &[PathBuf],
    auto_roots: &[PathBuf],
    skip_downloads: Option<&Path>,
    mut denied_out: Option<&mut Vec<String>>,
) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = vec![home.to_path_buf()];
    for r in extra_roots {
        if r.is_dir() {
            roots.push(r.clone());
        }
    }
    for r in auto_roots {
        if r.is_dir() {
            roots.push(r.clone());
        }
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push_if_file = |p: PathBuf| {
        if p.is_file() {
            let canon = fs::canonicalize(&p).unwrap_or(p);
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
    };

    push_if_file(home.join(".env"));
    push_if_file(home.join(".env.local"));
    push_if_file(home.join(".zshrc"));
    push_if_file(home.join(".zprofile"));
    push_if_file(home.join(".bashrc"));
    push_if_file(home.join(".bash_profile"));
    push_if_file(home.join(".profile"));
    push_if_file(home.join(".aws").join("credentials"));
    push_if_file(home.join(".dsh").join(".credentials.yaml"));
    if let Ok(rd) = fs::read_dir(home.join(".dsh").join("profiles")) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                push_if_file(p.join(".credentials.yaml"));
                push_if_file(p.join(".credentials.yml"));
            }
        }
    }
    push_if_file(home.join(".codex").join("config.toml"));
    push_if_file(home.join(".config").join("gh").join("hosts.yml"));
    let appdata = resolve_appdata_for_home(home, "APPDATA", "Roaming");
    push_if_file(appdata.join("GitHub CLI").join("hosts.yml"));
    push_if_file(home.join(".docker").join("config.json"));
    push_if_file(home.join(".kube").join("config"));
    push_if_file(home.join(".npmrc"));
    push_if_file(home.join(".pypirc"));
    push_if_file(home.join(".netrc"));
    push_if_file(home.join("_netrc"));
    push_if_file(home.join(".git-credentials"));
    push_if_file(home.join(".claude.json"));

    let mut queue: std::collections::VecDeque<(PathBuf, usize)> = std::collections::VecDeque::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    for root in roots {
        if root.is_dir() {
            let canon = fs::canonicalize(&root).unwrap_or(root);
            if let Some(dl) = skip_downloads {
                if canon == dl || crate::poison::path_is_within_base(&canon, dl) {
                    continue;
                }
            }
            if visited_dirs.insert(canon.clone()) {
                queue.push_back((canon, 0));
            }
        }
    }
    let dl_leaf_lc = skip_downloads
        .and_then(|d| d.file_name())
        .map(|n| n.to_string_lossy().to_ascii_lowercase());

    let max_depth: usize = 4;
    let max_dirs: usize = 8000;
    let mut scanned_dirs: usize = 0;

    while let Some((dir, depth)) = queue.pop_front() {
        if scanned_dirs >= max_dirs {
            break;
        }
        scanned_dirs += 1;

        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    if let Some(ref mut list) = denied_out {
                        if list.len() < 16 {
                            let clean = clean_win_verbatim(&dir);
                            if !list.contains(&clean) {
                                list.push(clean);
                            }
                        }
                    }
                }
                continue;
            }
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().to_string();
            if matches!(
                name.as_str(),
                ".env"
                    | ".env.local"
                    | ".env.production"
                    | ".env.staging"
                    | ".env.development"
                    | ".env.prod"
                    | ".env.dev"
                    | ".env.secret"
            ) && (ft.is_file() || (ft.is_symlink() && entry.path().is_file()))
            {
                let p = entry.path();
                let canon = fs::canonicalize(&p).unwrap_or(p);
                if seen.insert(canon.clone()) {
                    out.push(canon);
                }
                continue;
            }
            if depth >= max_depth || ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let name_lc = name.to_ascii_lowercase();
            if name.starts_with('.')
                || matches!(
                    name_lc.as_str(),
                    "node_modules"
                        | "target"
                        | "dist"
                        | "build"
                        | "venv"
                        | "__pycache__"
                        | "vendor"
                        | "pods"
                        | "deriveddata"
                        | "library"
                        | "applications"
                        | "movies"
                        | "music"
                        | "pictures"
                        | "public"
                        | "downloads"
                        | "下载"
                        | "cloudstorage"
                        | "containers"
                        | "onedrive"
                        | "dropbox"
                        | "trash"
                        | "appdata"
                        | "application data"
                        | "local settings"
                        | "ntuser.dat"
                        | "intelgraphicsprofiles"
                        | "saved games"
                        | "searches"
                        | "contacts"
                        | "favorites"
                        | "links"
                        | "3d objects"
                        | "anaconda3"
                        | "miniconda3"
                        | "miniforge3"
                        | "wechat files"
                        | "xwechat_files"
                        | "tencent files"
                        | "baidunetdiskdownload"
                        | "quarkclouddrive"
                        | "scoop"
                )
            {
                continue;
            }
            let p = entry.path();
            if let (Some(dl), Some(ref dl_nm)) = (skip_downloads, &dl_leaf_lc) {
                if &name_lc == dl_nm
                    && fs::canonicalize(&p)
                        .map(|cp| cp == dl || crate::poison::path_is_within_base(&cp, dl))
                        .unwrap_or(false)
                {
                    continue;
                }
            }
            if visited_dirs.insert(p.clone()) {
                queue.push_back((p, depth + 1));
            }
        }
    }
    out
}

fn contains_ascii_word_boundary(haystack_low: &str, needle_low: &str) -> bool {
    if needle_low.is_empty() {
        return false;
    }
    let hb = haystack_low.as_bytes();
    let nb = needle_low.as_bytes();
    if hb.len() < nb.len() {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_alphanumeric();
    let mut start = 0usize;
    while let Some(pos) = haystack_low[start..].find(needle_low) {
        let idx = start + pos;
        let left_ok = idx == 0 || !is_alnum(hb[idx - 1]);
        let right_idx = idx + nb.len();
        let right_ok = right_idx >= hb.len() || !is_alnum(hb[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = idx + nb.len();
    }
    false
}

fn matches_app_label(candidate_low: &str, label: &str) -> bool {
    let lbl = label.to_lowercase();
    if lbl.is_ascii() && lbl.len() <= 4 {
        contains_ascii_word_boundary(candidate_low, &lbl)
    } else {
        candidate_low.contains(&lbl)
    }
}

fn normalize_tool_dedup_key(name: &str) -> String {
    let trimmed = name
        .trim()
        .trim_end_matches(".app")
        .trim_end_matches(".exe")
        .trim();
    let low = trimmed.to_lowercase();
    match low.as_str() {
        "claude code" | "claude code cli" => return "claude-code".to_string(),
        "claude" | "claude desktop" => return "claude-desktop".to_string(),
        "cursor" | "cursor cli" => return "cursor".to_string(),
        "codex" | "codex cli" | "openai codex" => return "codex".to_string(),
        "windsurf" | "windsurf cli" => return "windsurf".to_string(),
        "gemini" | "gemini cli" => return "gemini-cli".to_string(),
        "qwen" | "qwen code" | "qwen code cli" => return "qwen-code".to_string(),
        "opencode" | "opencode cli" => return "opencode".to_string(),
        "devin / dsh" | "devin" | "dsh" | "deepseek harness" | "deepseek harness cli" => {
            return "dsh".to_string()
        }
        "workbuddy" | "workbuddy ai" | "workbuddycn" => return "workbuddy".to_string(),
        "codebuddy" | "codebuddycn" => return "codebuddy".to_string(),
        "trae" | "trae cn" | "trae cli" => return "trae".to_string(),
        "kiro" | "kiro cli" => return "kiro".to_string(),
        "qoder" => return "qoder".to_string(),
        "doubao" | "豆包" => return "doubao".to_string(),
        "豆包浏览器" => return "doubao-browser".to_string(),
        "kimi" | "moonshot" => return "kimi".to_string(),
        "qianwen" | "通义" | "通义千问" | "千问" | "千问办公" | "acciowork" | "qwenwork"
        | "qwen desktop" | "tongyi" => return "qianwen".to_string(),
        "ima" | "tencent ima" => return "ima".to_string(),
        "qingyan" | "智谱清言" => return "qingyan".to_string(),
        "coze" | "扣子" => return "coze".to_string(),
        "antigravity" | "antigravity cli" | "agy" => return "antigravity".to_string(),
        "ollama" | "ollama cli" => return "ollama".to_string(),
        "lm studio" | "lmstudio" => return "lmstudio".to_string(),
        "cherry studio" | "cherrystudio" => return "cherrystudio".to_string(),
        "anythingllm" | "anythingllm-desktop" => return "anythingllm".to_string(),
        "openclaw" | "openclaw cli" => return "openclaw".to_string(),
        "github copilot" | "copilot" => return "copilot".to_string(),
        "github desktop" => return "github-desktop".to_string(),
        _ => {}
    }
    let base = low
        .strip_suffix(" cli")
        .or_else(|| low.strip_suffix(" desktop"))
        .unwrap_or(&low)
        .trim();
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch.is_alphanumeric() {
            out.push(ch);
        }
    }
    if out.is_empty() {
        low
    } else {
        out
    }
}

struct DiscoveredTool {
    name: String,
    kind: String,
    source: String,
    config_paths: Vec<String>,
}

struct ToolRegistry {
    order: Vec<String>,
    by_key: HashMap<String, DiscoveredTool>,
}

impl ToolRegistry {
    fn new() -> Self {
        Self {
            order: Vec::new(),
            by_key: HashMap::new(),
        }
    }

    fn upsert(&mut self, name: &str, kind: &str, source: &str, paths: Vec<String>) {
        if name.trim().is_empty() {
            return;
        }
        let key = normalize_tool_dedup_key(name);
        if let Some(existing) = self.by_key.get_mut(&key) {
            if existing.source.is_empty() && !source.is_empty() {
                existing.source = source.to_string();
            }
            if existing.kind.is_empty() && !kind.is_empty() {
                existing.kind = kind.to_string();
            }
            for p in paths {
                if !p.is_empty() && !existing.config_paths.contains(&p) {
                    existing.config_paths.push(p);
                }
            }
            if !source.is_empty() && !existing.config_paths.contains(&source.to_string()) {
                existing.config_paths.push(source.to_string());
            }
        } else {
            let mut cfg_paths = paths;
            if !source.is_empty() && !cfg_paths.contains(&source.to_string()) {
                cfg_paths.push(source.to_string());
            }
            let effective_src = if !source.is_empty() {
                source.to_string()
            } else {
                cfg_paths.first().cloned().unwrap_or_default()
            };
            self.order.push(key.clone());
            self.by_key.insert(
                key,
                DiscoveredTool {
                    name: name.to_string(),
                    kind: kind.to_string(),
                    source: effective_src,
                    config_paths: cfg_paths,
                },
            );
        }
    }

    fn into_json_vec(self) -> Vec<Value> {
        let mut out = Vec::with_capacity(self.order.len());
        let mut by_key = self.by_key;
        for k in self.order {
            if let Some(t) = by_key.remove(&k) {
                out.push(json!({
                    "name": t.name,
                    "kind": t.kind,
                    "source": t.source,
                    "config_paths": t.config_paths,
                    "mcp_servers": [],
                }));
            }
        }
        out
    }
}

const KNOWN_AI_APP_CATALOG: &[(&str, &str)] = &[
    ("DeepSeek Harness", "开放式 Agent 运行时桌面端"),
    ("DeepSeek", "桌面 AI 客户端"),
    ("Grok Bot", "开放式 AI Agent 桌面端"),
    ("Grok", "桌面 AI 客户端"),
    ("OpenClaw", "开放式 Agent 编排客户端"),
    ("Orca", "开放式 Agent 编排桌面端"),
    ("Manus", "开放式自主 Agent 客户端"),
    ("ChatGPT", "桌面 AI 客户端"),
    ("Claude", "开放式桌面 AI 客户端"),
    ("Perplexity", "桌面 AI 搜索/Agent 客户端"),
    ("Comet", "AI 浏览器 Agent"),
    ("Dia", "AI 浏览器 Agent"),
    ("Poe", "聚合 AI 桌面客户端"),
    ("GitHub Copilot", "AI 编程助手"),
    ("GitHub Desktop", "代码协作桌面客户端"),
    ("Copilot", "桌面 AI 助手"),
    ("Granola", "AI 会议纪要客户端"),
    ("Cluely", "桌面 AI 屏幕助手"),
    ("Pieces", "AI 开发记忆客户端"),
    ("Raycast", "AI 启动器与扩展平台"),
    ("Antigravity", "开放式 AI IDE"),
    ("Cursor", "开放式 AI IDE"),
    ("Windsurf", "开放式 AI IDE"),
    ("Trae", "开放式 AI IDE"),
    ("Kiro", "开放式 AI IDE"),
    ("ZCode", "AI 编程 IDE"),
    ("Qoder", "封闭式 AI 编程客户端"),
    ("CodeBuddy", "开放式 AI 编程客户端"),
    ("OpenCode", "开放式 AI 编程桌面端/CLI"),
    ("Zed", "开放式 AI 代码编辑器"),
    ("Warp", "开放式 AI 终端"),
    ("PearAI", "开放式 AI IDE"),
    ("BoltAI", "开放式 macOS AI 客户端"),
    ("Void", "开放式 AI IDE"),
    ("Bolt", "AI 全栈开发客户端"),
    ("Replit", "AI 开发客户端"),
    ("WorkBuddy", "封闭式办公 AI 客户端"),
    ("WorkBuddyCN", "封闭式办公 AI 客户端"),
    ("CodeBuddy", "开放式 AI 编程客户端"),
    ("豆包浏览器", "封闭式 AI 浏览器客户端"),
    ("Doubao", "封闭式桌面 AI 客户端"),
    ("豆包", "封闭式桌面 AI 客户端"),
    ("Kimi", "封闭式桌面 AI 客户端"),
    ("Kimi Work", "封闭式办公 AI 客户端"),
    ("Kimi Code", "AI 编程客户端"),
    ("通义", "封闭式桌面 AI 客户端"),
    ("千问", "封闭式桌面 AI 客户端"),
    ("千问办公", "封闭式桌面 AI 客户端"),
    ("Qianwen", "封闭式桌面 AI 客户端"),
    ("AccioWork", "封闭式办公 AI 客户端"),
    ("QwenWork", "封闭式办公 AI 客户端"),
    ("智谱清言", "封闭式桌面 AI 客户端"),
    ("Qingyan", "封闭式桌面 AI 客户端"),
    ("文心一言", "封闭式桌面 AI 客户端"),
    ("讯飞星火", "封闭式桌面 AI 客户端"),
    ("秘塔", "AI 搜索桌面客户端"),
    ("ima", "AI 个人知识库客户端"),
    ("Coze", "AI Agent 编排客户端"),
    ("扣子", "AI Agent 编排客户端"),
    ("Cherry Studio", "开放式桌面客户端"),
    ("CherryStudio", "开放式桌面客户端"),
    ("Chatbox", "开放式桌面客户端"),
    ("LM Studio", "本地模型运行时"),
    ("Ollama", "本地模型运行时"),
    ("Jan", "开放式本地 AI 客户端"),
    ("Msty", "开放式本地 AI 客户端"),
    ("AnythingLLM", "开放式本地 RAG/Agent 平台"),
    ("GPT4All", "本地模型运行时"),
    ("MindMac", "开放式 macOS AI 客户端"),
    ("TypingMind", "开放式 AI 客户端"),
    ("Enchanted", "本地 Ollama 桌面客户端"),
    ("MacWhisper", "本地语音 AI 客户端"),
    ("Superwhisper", "桌面语音 AI 助手"),
    ("LobeChat", "开放式 AI 客户端"),
    ("NextChat", "开放式 AI 客户端"),
    ("Dify", "AI Agent 编排平台"),
    ("Flowise", "AI Agent 编排平台"),
    ("LangFlow", "AI Agent 编排平台"),
    ("n8n", "自动化与 AI Agent 编排平台"),
];

const HEURISTIC_EXCLUDE_APPS: &[&str] = &[
    "safari",
    "google chrome",
    "firefox",
    "microsoft edge",
    "arc",
    "brave",
    "wechat",
    "weixin",
    "qq",
    "dingtalk",
    "feishu",
    "lark",
    "slack",
    "discord",
    "telegram",
    "zoom",
    "obsidian",
    "visual studio code",
    "iterm",
    "docker",
    "orbstack",
    "1password",
    "bitwarden",
    "spotify",
    "vlc",
    "adobe",
    "mail",
    "tailscale",
    "finder",
    "system settings",
    "activity monitor",
    "preview",
    "terminal",
    "xcode",
    "keynote",
    "pages",
    "numbers",
    "agent360",
    "agentsafe",
    "mumu",
    "filebot",
    "certbot",
];

fn extract_bundle_plist_hint(app_path: &Path) -> String {
    let plist_p = app_path.join("Contents").join("Info.plist");
    if !plist_p.is_file() {
        return String::new();
    }
    // Works for both XML Info.plist and binary bplist00 (ASCII bundle IDs sit verbatim in string table)
    read_bounded_lossy(&plist_p, 16_384)
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn scan_macos_app_bundles_inner(home: &Path, include_host_apps: bool, reg: &mut ToolRegistry) {
    let mut app_dirs = vec![home.join("Applications")];
    if include_host_apps {
        app_dirs.insert(0, PathBuf::from("/Applications"));
    }
    for app_dir in app_dirs {
        let Ok(rd) = fs::read_dir(&app_dir) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !fname.ends_with(".app") || !p.join("Contents").is_dir() {
                continue;
            }
            let raw_pname = &fname[..fname.len() - 4];
            let raw_low = raw_pname.to_lowercase();
            // Skip tiny protocol/URL-handler helper shells (e.g. `Claude Code URL Handler.app`)
            if raw_low.contains("url handler") || raw_low.contains("url-handler") {
                continue;
            }
            // Coalesce proxy launcher wrappers like `Antigravity (VPN).app` into the primary app name
            let pname = if raw_low.ends_with(" (vpn)") {
                raw_pname[..raw_pname.len() - 6].trim()
            } else {
                raw_pname
            };
            let pname_low = pname.to_lowercase();
            let src = clean_win_verbatim(&p);

            let mut matched = false;
            for &(label, kind) in KNOWN_AI_APP_CATALOG {
                if matches_app_label(&pname_low, label) {
                    reg.upsert(pname, kind, &src, vec![src.clone()]);
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
            if HEURISTIC_EXCLUDE_APPS.iter().any(|ex| pname_low.contains(ex)) {
                continue;
            }
            let plist_low = extract_bundle_plist_hint(&p);
            let word_ai = [
                "ai",
                "bot",
                "gpt",
                "llm",
                "copilot",
                "aibot",
                "chatbot",
                "agent",
                "openclaw",
                "deepseek",
                "qwen",
                "gemini",
                "anthropic",
                "openai",
                "mistral",
                "perplexity",
                "ollama",
                "lmstudio",
                "anysphere",
            ]
            .iter()
            .any(|tok| contains_ascii_word_boundary(&pname_low, tok));
            let bundle_ai = [
                "com.openai.",
                "com.anthropic.",
                "com.anysphere.",
                "com.deepseek.",
                "ai.perplexity.",
                "com.ollama.",
                "ai.lmstudio.",
                "ai.coze.",
                "ai.dify.",
                "com.todesktop.230313mzl4w4u92",
            ]
            .iter()
            .any(|b| plist_low.contains(b));
            if word_ai || bundle_ai {
                let src_clone = src.clone();
                reg.upsert(pname, "自动发现 AI 应用（启发式识别）", &src, vec![src_clone]);
            }
        }
    }
}

fn win_dir_has_real_exe(dir: &Path, depth: usize) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_file() {
            let fname_low = ent.file_name().to_string_lossy().to_ascii_lowercase();
            if fname_low.ends_with(".exe")
                && !fname_low.starts_with("unins")
                && !fname_low.contains("uninstall")
            {
                return true;
            }
        } else if depth < 2 && p.is_dir() {
            if win_dir_has_real_exe(&p, depth + 1) {
                return true;
            }
        }
    }
    false
}

fn scan_windows_app_folders_inner(
    appdata: &Path,
    localappdata: &Path,
    include_host_apps: bool,
    reg: &mut ToolRegistry,
) {
    let mut win_roots: Vec<(PathBuf, bool)> = vec![
        (localappdata.join("Programs"), true),
        (localappdata.to_path_buf(), false),
    ];
    if include_host_apps
        && (cfg!(target_os = "windows")
            || std::env::var_os("AGENT360_WIN_PROGRAM_FILES").is_some()
            || std::env::var_os("ProgramFiles").is_some()
            || std::env::var_os("ProgramFiles(x86)").is_some())
    {
        let sys_drive = env_dir_or("SystemDrive", PathBuf::from("C:"));
        let sys_drive_root = format!("{}\\", sys_drive.to_string_lossy().trim_end_matches(['\\', '/']));
        win_roots.push((
            env_dir_or(
                "AGENT360_WIN_PROGRAM_FILES",
                env_dir_or("ProgramFiles", PathBuf::from(format!("{sys_drive_root}Program Files"))),
            ),
            true,
        ));
        if let Some(pf86) = std::env::var_os("ProgramFiles(x86)").filter(|s| !s.is_empty()) {
            win_roots.push((PathBuf::from(pf86), true));
        } else if cfg!(target_os = "windows") {
            win_roots.push((PathBuf::from(format!("{sys_drive_root}Program Files (x86)")), true));
        }
    }
    const WIN_VENDOR_PARENT_DIRS: &[&str] = &[
        "tencent",
        "tencent technology",
        "alibaba",
        "aliyun",
        "bytedance",
        "bytedance ltd",
        "anthropic",
        "openai",
        "deepseek",
        "moonshot",
        "baidu",
        "zhipu",
        "minimax",
        "microsoft",
        "google",
        "sensetime",
        "iflytek",
    ];
    let try_register_win_dir = |dir: &Path, dname_low: &str, reg: &mut ToolRegistry| -> bool {
        if HEURISTIC_EXCLUDE_APPS.iter().any(|ex| dname_low.contains(ex)) {
            return false;
        }
        // Prevent uninstalled ghost dirs (AppData\Roaming\Cursor, empty Programs\cursor, or leftover Uninstall.exe)
        if !win_dir_has_real_exe(dir, 0) {
            return false;
        }
        for &(label, kind) in KNOWN_AI_APP_CATALOG {
            if matches_app_label(dname_low, label) {
                let src = clean_win_verbatim(dir);
                let src_clone = src.clone();
                reg.upsert(label, kind, &src, vec![src_clone]);
                return true;
            }
        }
        false
    };
    for (root, _is_program_root) in win_roots {
        let Ok(rd) = fs::read_dir(&root) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            let dname = ent.file_name().to_string_lossy().to_string();
            let dname_low = dname.to_lowercase();
            if HEURISTIC_EXCLUDE_APPS.iter().any(|ex| dname_low.contains(ex)) {
                continue;
            }
            if try_register_win_dir(&p, &dname_low, reg) {
                continue;
            }
            // Descend one level into vendor parent folders (e.g. `C:\Program Files\Alibaba\AccioWork\AccioWork.exe`,
            // `Tencent\WorkBuddy`, `ByteDance\Doubao`, `Alibaba\Qianwen`) while still verifying a real exe exists.
            if WIN_VENDOR_PARENT_DIRS
                .iter()
                .any(|v| dname_low == *v || dname_low.starts_with(&format!("{v} ")))
            {
                if let Ok(sub_rd) = fs::read_dir(&p) {
                    for sub_ent in sub_rd.flatten() {
                        let sub_p = sub_ent.path();
                        if !sub_p.is_dir() {
                            continue;
                        }
                        let sub_name = sub_ent.file_name().to_string_lossy().to_lowercase();
                        let _ = try_register_win_dir(&sub_p, &sub_name, reg);
                    }
                }
            }
        }
    }
    if include_host_apps {
        scan_windows_registry_apps(reg);
        scan_windows_start_menu_lnks(appdata, true, reg);
    }
}

/// Pure parser for batched `reg query ... /s` output covering Uninstall\* and App Paths\*.
/// Returns `(display_or_key_name, install_location, icon_or_exe_path)` tuples across `C:\` ~ `Z:\`.
fn parse_windows_reg_uninstall_and_app_paths(raw: &str) -> Vec<(String, Option<PathBuf>, Option<PathBuf>)> {
    let mut out = Vec::new();
    let mut cur_key = String::new();
    let mut disp_name: Option<String> = None;
    let mut install_loc: Option<PathBuf> = None;
    let mut icon_exe: Option<PathBuf> = None;

    let clean_reg_exe = |val: &str| -> Option<PathBuf> {
        let mut s = val.trim().trim_matches('"').trim();
        if s.is_empty() {
            return None;
        }
        // Strip trailing icon index `,0` or `,-101`
        if let Some((head, tail)) = s.rsplit_once(',') {
            if tail.trim().chars().all(|c| c.is_ascii_digit() || c == '-') && !tail.trim().is_empty() {
                s = head.trim().trim_matches('"').trim();
            }
        }
        let s_clean = clean_win_verbatim_str(s);
        if s_clean.to_ascii_lowercase().contains(".exe") {
            let trimmed = if let Some(idx) = s_clean.to_ascii_lowercase().find(".exe") {
                &s_clean[..idx + 4]
            } else {
                s_clean.as_str()
            };
            Some(PathBuf::from(trimmed.trim_matches('"')))
        } else {
            None
        }
    };

    let flush = |out: &mut Vec<(String, Option<PathBuf>, Option<PathBuf>)>,
                 cur_key: &str,
                 disp_name: &mut Option<String>,
                 install_loc: &mut Option<PathBuf>,
                 icon_exe: &mut Option<PathBuf>| {
        let key_leaf = cur_key
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .trim()
            .to_string();
        let name = disp_name.take().unwrap_or(key_leaf);
        let loc = install_loc.take();
        let exe = icon_exe.take();
        if !name.is_empty() && (loc.is_some() || exe.is_some()) {
            out.push((name, loc, exe));
        }
    };

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("HKEY_") || t.starts_with("HKLM\\") || t.starts_with("HKCU\\") {
            flush(&mut out, &cur_key, &mut disp_name, &mut install_loc, &mut icon_exe);
            cur_key = t.to_string();
            continue;
        }
        let parts: Vec<&str> = t.splitn(3, "    ").collect();
        if parts.len() < 3 {
            continue;
        }
        let val_name = parts[0].trim();
        let val_data = parts[2].trim();
        let v_low = val_name.to_ascii_lowercase();
        if v_low == "displayname" && !val_data.is_empty() {
            disp_name = Some(val_data.to_string());
        } else if (v_low == "installlocation" || v_low == "path") && !val_data.is_empty() {
            install_loc = Some(PathBuf::from(val_data.trim_matches('"')));
        } else if v_low == "displayicon" || v_low == "(default)" {
            if let Some(ep) = clean_reg_exe(val_data) {
                icon_exe = Some(ep);
            }
        }
    }
    flush(&mut out, &cur_key, &mut disp_name, &mut install_loc, &mut icon_exe);
    out
}

fn clean_win_verbatim_str(s: &str) -> String {
    let t = s.trim();
    t.strip_prefix(r"\\?\")
        .or_else(|| t.strip_prefix("//?/"))
        .unwrap_or(t)
        .to_string()
}

fn register_windows_discovered_entry(
    display_name: &str,
    install_loc: Option<&Path>,
    exe_path: Option<&Path>,
    reg: &mut ToolRegistry,
) -> bool {
    let name_low = display_name.to_ascii_lowercase();
    let exe_low = exe_path
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if HEURISTIC_EXCLUDE_APPS
        .iter()
        .any(|ex| name_low.contains(ex) || exe_low.contains(ex))
    {
        return false;
    }
    let valid_exe = exe_path.filter(|p| p.is_file());
    let valid_dir = install_loc.filter(|d| d.is_dir() && win_dir_has_real_exe(d, 0));
    if valid_exe.is_none() && valid_dir.is_none() {
        return false;
    }
    let src_pb = valid_exe.or(valid_dir).unwrap();
    let src = clean_win_verbatim(src_pb);
    for &(label, kind) in KNOWN_AI_APP_CATALOG {
        if matches_app_label(&name_low, label) || (!exe_low.is_empty() && matches_app_label(&exe_low, label)) {
            let src_clone = src.clone();
            reg.upsert(label, kind, &src, vec![src_clone]);
            return true;
        }
    }
    false
}

fn scan_windows_registry_apps(reg: &mut ToolRegistry) {
    #[cfg(target_os = "windows")]
    {
        const REG_ROOTS: &[&str] = &[
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        ];
        for root in REG_ROOTS {
            let Ok(out) = crate::hidden_command(crate::system32_exe("reg.exe"))
                .args(["query", root, "/s"])
                .output()
            else {
                continue;
            };
            if !out.status.success() {
                continue;
            }
            let text = crate::poison::decode_utf8_or_gbk_bytes(&out.stdout);
            for (name, loc, exe) in parse_windows_reg_uninstall_and_app_paths(&text) {
                let _ = register_windows_discovered_entry(&name, loc.as_deref(), exe.as_deref(), reg);
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = reg;
    }
}

/// Pure byte parser extracting local drive `X:\...\.exe` targets from Windows `.lnk` files
/// (handles both ANSI/ASCII and UTF-16LE embedded target strings with zero COM dependencies).
fn extract_exe_targets_from_lnk_bytes(bytes: &[u8]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut push_unique = |cand: &str| {
        let s = cand.trim_matches(|c: char| c.is_control() || matches!(c, '"' | '\'' | '\0'));
        let sl = s.to_ascii_lowercase();
        if s.len() >= 6
            && s.as_bytes()[0].is_ascii_alphabetic()
            && s.as_bytes()[1] == b':'
            && s.as_bytes()[2] == b'\\'
            && sl.ends_with(".exe")
        {
            let pb = PathBuf::from(s);
            if !out.contains(&pb) {
                out.push(pb);
            }
        }
    };

    // 1. ASCII / UTF-8 scan
    let mut i = 0usize;
    while i + 6 < bytes.len() {
        if bytes[i].is_ascii_alphabetic() && bytes[i + 1] == b':' && bytes[i + 2] == b'\\' {
            let mut j = i + 3;
            while j < bytes.len() && bytes[j] >= 0x20 && bytes[j] != 0x7f && !matches!(bytes[j], b'"' | b'*' | b'?' | b'<' | b'>' | b'|') {
                j += 1;
            }
            let slice = String::from_utf8_lossy(&bytes[i..j]);
            if let Some(pos) = slice.to_ascii_lowercase().find(".exe") {
                push_unique(&slice[..pos + 4]);
            }
            i = j.max(i + 1);
            continue;
        }
        i += 1;
    }

    // 2. UTF-16LE scan (covers Unicode/Chinese folders like `E:\办公软件\千问\Qianwen.exe`)
    if bytes.len() >= 12 {
        for off in [0usize, 1usize] {
            let mut idx = off;
            while idx + 11 < bytes.len() {
                let u0 = u16::from_le_bytes([bytes[idx], bytes[idx + 1]]);
                let u1 = u16::from_le_bytes([bytes[idx + 2], bytes[idx + 3]]);
                let u2 = u16::from_le_bytes([bytes[idx + 4], bytes[idx + 5]]);
                if (u0 < 128 && (u0 as u8).is_ascii_alphabetic()) && u1 == b':' as u16 && u2 == b'\\' as u16 {
                    let mut units = vec![u0, u1, u2];
                    let mut j = idx + 6;
                    while j + 1 < bytes.len() && units.len() < 260 {
                        let u = u16::from_le_bytes([bytes[j], bytes[j + 1]]);
                        if u == 0 || u < 0x20 || matches!(u as u32, 0x22 | 0x2a | 0x3f | 0x3c | 0x3e | 0x7c) {
                            break;
                        }
                        units.push(u);
                        j += 2;
                    }
                    let decoded = String::from_utf16_lossy(&units);
                    if let Some(pos) = decoded.to_ascii_lowercase().find(".exe") {
                        push_unique(&decoded[..pos + 4]);
                    }
                    idx = j.max(idx + 2);
                    continue;
                }
                idx += 2;
            }
        }
    }
    out
}

fn scan_windows_start_menu_lnks(appdata: &Path, include_host_apps: bool, reg: &mut ToolRegistry) {
    let mut roots = vec![appdata.join("Microsoft/Windows/Start Menu/Programs")];
    if include_host_apps && cfg!(target_os = "windows") {
        let prog_data = env_dir_or("PROGRAMDATA", PathBuf::from(r"C:\ProgramData"));
        roots.push(prog_data.join("Microsoft/Windows/Start Menu/Programs"));
    }
    fn walk_lnks(dir: &Path, depth: usize, reg: &mut ToolRegistry) {
        if depth > 3 {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                walk_lnks(&p, depth + 1, reg);
                continue;
            }
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if !ext.eq_ignore_ascii_case("lnk") {
                continue;
            }
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let stem_low = stem.to_ascii_lowercase();
            let matches_known = KNOWN_AI_APP_CATALOG
                .iter()
                .any(|(label, _)| matches_app_label(&stem_low, label));
            if !matches_known {
                continue;
            }
            let Ok(bytes) = fs::read(&p) else {
                continue;
            };
            for target_exe in extract_exe_targets_from_lnk_bytes(&bytes) {
                if register_windows_discovered_entry(stem, None, Some(&target_exe), reg) {
                    break;
                }
            }
        }
    }
    for r in roots {
        if r.is_dir() {
            walk_lnks(&r, 0, reg);
        }
    }
}

fn resolve_linux_real_exe_path(pid: u32, cmdline: &str) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(env_raw) = fs::read(format!("/proc/{pid}/environ")) {
            for entry in env_raw.split(|b| *b == 0) {
                if let Some(val) = entry.strip_prefix(b"APPIMAGE=") {
                    let s = String::from_utf8_lossy(val).trim().to_string();
                    let pb = PathBuf::from(&s);
                    if !s.is_empty() && pb.is_file() {
                        return Some(pb);
                    }
                }
            }
        }
        if let Ok(exe_link) = fs::read_link(format!("/proc/{pid}/exe")) {
            let s = exe_link.to_string_lossy();
            if !s.starts_with("/tmp/.mount_") && !s.ends_with(" (deleted)") && exe_link.is_file() {
                return Some(exe_link);
            }
        }
    }
    let _ = pid;
    let exe_s = cmdline.trim();
    if exe_s.is_empty() {
        return None;
    }
    let first_tok = if exe_s.starts_with('"') {
        exe_s[1..].split('"').next().unwrap_or("")
    } else {
        exe_s.split_whitespace().next().unwrap_or("")
    };
    if first_tok.starts_with("/tmp/.mount_") {
        return None;
    }
    let pb = PathBuf::from(first_tok);
    if pb.is_file() {
        Some(pb)
    } else {
        None
    }
}

fn scan_active_ai_process_exes(reg: &mut ToolRegistry) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = fs::read_dir("/proc") {
            for ent in entries.flatten().take(2048) {
                let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                let cmdline = fs::read(ent.path().join("cmdline"))
                    .map(|b| {
                        b.into_iter()
                            .map(|c| if c == 0 { b' ' } else { c })
                            .collect::<Vec<u8>>()
                    })
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default();
                if let Some(pb) = resolve_linux_real_exe_path(pid, &cmdline) {
                    let stem = pb
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    for &(label, kind) in KNOWN_AI_APP_CATALOG {
                        if matches_app_label(&stem, &label.to_ascii_lowercase()) {
                            let src = clean_win_verbatim(&pb);
                            reg.upsert(label, kind, &src, vec![src.clone()]);
                            break;
                        }
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = reg;
    }
}
fn split_desktop_exec_tokens(exec_val: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    for ch in exec_val.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if in_dq {
            if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_dq = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_sq {
            if ch == '\'' {
                in_sq = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\\' => esc = true,
            '"' => in_dq = true,
            '\'' => in_sq = true,
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn expand_tilde_home(tok: &str, home: &Path) -> PathBuf {
    if let Some(rest) = tok.strip_prefix("~/") {
        home.join(rest)
    } else if let Some(rest) = tok.strip_prefix("$HOME/") {
        home.join(rest)
    } else if let Some(rest) = tok.strip_prefix("${HOME}/") {
        home.join(rest)
    } else {
        PathBuf::from(tok)
    }
}

fn resolve_desktop_cmd_or_path(
    cmd: &str,
    home: &Path,
    cli_search_dirs: &[PathBuf],
) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.starts_with('~') || trimmed.starts_with("$HOME") {
        let target = expand_tilde_home(trimmed, home);
        if is_live_cli_candidate(&target, cli_search_dirs, "", false) {
            return true;
        }
        // Check if Snap wrapper pointing inside `/snap/<app>/current` or `$HOME/snap/<app>/current`
        let norm = target.to_string_lossy().replace('\\', "/");
        if let Some(idx) = norm.find("/snap/") {
            let tail = &norm[idx + 6..];
            if let Some((app, _)) = tail.split_once('/') {
                if app != "bin" {
                    return fs::metadata(home.join("snap").join(app).join("current")).is_ok()
                        || fs::metadata(PathBuf::from("/snap").join(app).join("current")).is_ok();
                }
            }
        }
        return false;
    }
    find_cli_binary_for_os(trimmed, cli_search_dirs, false).is_some()
}

fn flatpak_app_is_installed(app_id: &str, home: &Path, include_host_apps: bool) -> bool {
    let id = app_id.trim();
    if id.is_empty() || id.contains("..") || id.contains('/') || id.contains('\\') {
        return false;
    }
    if home
        .join(".local/share/flatpak/app")
        .join(id)
        .join("current")
        .is_dir()
    {
        return true;
    }
    include_host_apps && PathBuf::from("/var/lib/flatpak/app").join(id).join("current").is_dir()
}

fn snap_app_is_installed(app_name: &str, home: &Path, include_host_apps: bool) -> bool {
    let name = app_name.trim();
    if name.is_empty() || name.contains("..") || name.contains('/') || name.contains('\\') {
        return false;
    }
    if fs::metadata(home.join("snap").join(name).join("current")).is_ok() {
        return true;
    }
    include_host_apps && fs::metadata(PathBuf::from("/snap").join(name).join("current")).is_ok()
}

fn linux_desktop_entry_name_and_alive(
    desktop_path: &Path,
    raw: &str,
    home: &Path,
    cli_search_dirs: &[PathBuf],
    include_host_apps: bool,
) -> Option<String> {
    let mut in_main_entry = false;
    let mut saw_any_section = false;
    let mut app_name = String::new();
    let mut exec_line = String::new();
    let mut try_exec = String::new();
    let mut x_flatpak = String::new();
    let mut x_snap = String::new();
    let mut hidden = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            saw_any_section = true;
            in_main_entry = trimmed == "[Desktop Entry]";
            continue;
        }
        if saw_any_section && !in_main_entry {
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("Name=") {
            if app_name.is_empty() {
                app_name = v.trim().to_string();
            }
        } else if let Some(v) = trimmed.strip_prefix("Exec=") {
            if exec_line.is_empty() {
                exec_line = v.trim().to_string();
            }
        } else if let Some(v) = trimmed.strip_prefix("TryExec=") {
            if try_exec.is_empty() {
                try_exec = v.trim().to_string();
            }
        } else if let Some(v) = trimmed.strip_prefix("X-Flatpak=") {
            if x_flatpak.is_empty() {
                x_flatpak = v.trim().to_string();
            }
        } else if let Some(v) = trimmed.strip_prefix("X-SnapInstanceName=") {
            if x_snap.is_empty() {
                x_snap = v.trim().to_string();
            }
        } else if let Some(v) = trimmed.strip_prefix("Hidden=") {
            if v.trim().eq_ignore_ascii_case("true") {
                hidden = true;
            }
        }
    }
    if hidden || app_name.is_empty() {
        return None;
    }

    // Verify Snap instance if entry comes from ~/snap/ or carries X-SnapInstanceName
    let dp_norm = desktop_path.to_string_lossy().replace('\\', "/");
    if !x_snap.is_empty() && !snap_app_is_installed(&x_snap, home, include_host_apps) {
        return None;
    }
    if let Some(idx) = dp_norm.find("/snap/") {
        let rest = &dp_norm[idx + 6..];
        if let Some((snap_app, _)) = rest.split_once('/') {
            if snap_app != "bin" && !snap_app_is_installed(snap_app, home, include_host_apps) {
                return None;
            }
        }
    }
    if !x_flatpak.is_empty() && !flatpak_app_is_installed(&x_flatpak, home, include_host_apps) {
        return None;
    }
    if dp_norm.contains("/flatpak/exports/share/applications/") {
        let stem = desktop_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !x_flatpak.is_empty() {
            if !flatpak_app_is_installed(&x_flatpak, home, include_host_apps) {
                return None;
            }
        } else if !stem.is_empty() && !flatpak_app_is_installed(stem, home, include_host_apps) {
            return None;
        }
    }

    if !try_exec.is_empty() && !resolve_desktop_cmd_or_path(&try_exec, home, cli_search_dirs) {
        return None;
    }

    if !exec_line.is_empty() {
        let tokens = split_desktop_exec_tokens(&exec_line);
        let mut idx = 0usize;
        while idx < tokens.len() {
            let t = tokens[idx].as_str();
            if matches!(t, "env" | "nohup" | "setsid" | "dbus-launch" | "pkexec")
                || (t.contains('=') && !t.starts_with('/') && !t.starts_with('-'))
            {
                idx += 1;
                continue;
            }
            break;
        }
        let Some(cmd_tok) = tokens.get(idx).map(|s| s.as_str()) else {
            return None;
        };
        let cmd_base = cmd_tok.rsplit('/').next().unwrap_or(cmd_tok);
        if cmd_base == "flatpak" && tokens.get(idx + 1).map(|s| s.as_str()) == Some("run") {
            let fp_id = tokens
                .iter()
                .skip(idx + 2)
                .find(|a| !a.starts_with('-') && !a.starts_with('%'))
                .map(|s| s.as_str())
                .unwrap_or("");
            if !flatpak_app_is_installed(fp_id, home, include_host_apps) {
                return None;
            }
        } else if cmd_base == "snap" && tokens.get(idx + 1).map(|s| s.as_str()) == Some("run") {
            let snap_name = tokens
                .iter()
                .skip(idx + 2)
                .find(|a| !a.starts_with('-') && !a.starts_with('%'))
                .map(|s| s.as_str())
                .unwrap_or("");
            if !snap_app_is_installed(snap_name, home, include_host_apps) {
                return None;
            }
        } else if !resolve_desktop_cmd_or_path(cmd_tok, home, cli_search_dirs) {
            return None;
        }
    } else if try_exec.is_empty() && x_flatpak.is_empty() && x_snap.is_empty() {
        return None;
    }

    Some(app_name)
}

fn scan_linux_bare_apps_and_appimages_in_roots(
    opt_roots: &[PathBuf],
    download_dirs: &[PathBuf],
    reg: &mut ToolRegistry,
) {
    let mut try_register = |p: &Path, name_hint: &str| {
        if !is_executable_candidate_for_os(p, false) {
            return;
        }
        let low = name_hint.to_ascii_lowercase();
        if HEURISTIC_EXCLUDE_APPS.iter().any(|ex| low.contains(ex)) {
            return;
        }
        for &(label, kind) in KNOWN_AI_APP_CATALOG {
            if matches_app_label(&low, label) {
                let src = clean_win_verbatim(p);
                let src_c = src.clone();
                reg.upsert(label, kind, &src, vec![src_c]);
                break;
            }
        }
    };

    let dir_has_exec_matching = |dir: &Path, name_hint: &str| -> Option<PathBuf> {
        let Ok(rd) = fs::read_dir(dir) else {
            return None;
        };
        let hint_low = name_hint.to_ascii_lowercase();
        let mut fallback_exec: Option<PathBuf> = None;
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let fname = ent.file_name().to_string_lossy().to_string();
            let fl = fname.to_ascii_lowercase();
            if matches!(
                fl.as_str(),
                "chrome-sandbox" | "chrome_crashpad_handler" | "crashpad_handler" | "libffmpeg.so"
            ) || fl.ends_with(".so")
                || fl.ends_with(".desktop")
                || fl.ends_with(".png")
                || fl.ends_with(".svg")
                || fl.ends_with(".json")
                || fl.ends_with(".txt")
            {
                continue;
            }
            if !is_executable_candidate_for_os(&p, false) {
                continue;
            }
            if fl.contains(&hint_low) || hint_low.contains(fl.trim_end_matches(".appimage")) {
                return Some(p);
            }
            if fallback_exec.is_none() && (fl.ends_with(".appimage") || !fl.contains('.')) {
                fallback_exec = Some(p);
            }
        }
        fallback_exec
    };

    for root in opt_roots {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let fname = ent.file_name().to_string_lossy().to_string();
            let fl = fname.to_ascii_lowercase();
            if p.is_file() && fl.ends_with(".appimage") {
                try_register(&p, &fname);
                continue;
            }
            if !p.is_dir() {
                continue;
            }
            // Level 1: /opt/Cursor or /opt/tencent/...
            if let Some(exec_p) = dir_has_exec_matching(&p, &fname) {
                try_register(&exec_p, &fname);
            }
            // Level 2: vendor subdirs (e.g. /opt/moonshot/Kimi, /opt/apps/com.xxx)
            if let Ok(sub_rd) = fs::read_dir(&p) {
                for sub_ent in sub_rd.flatten() {
                    let sp = sub_ent.path();
                    let sf = sub_ent.file_name().to_string_lossy().to_string();
                    let sfl = sf.to_ascii_lowercase();
                    if sp.is_file() && sfl.ends_with(".appimage") {
                        try_register(&sp, &sf);
                    } else if sp.is_dir() && !matches!(sfl.as_str(), "resources" | "locales" | "swiftshader" | "lib") {
                        if let Some(exec_p) = dir_has_exec_matching(&sp, &sf) {
                            try_register(&exec_p, &sf);
                        }
                    }
                }
            }
        }
    }

    for dl in download_dirs {
        let Ok(rd) = fs::read_dir(dl) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let fname = ent.file_name().to_string_lossy().to_string();
            if p.is_file() && fname.to_ascii_lowercase().ends_with(".appimage") {
                try_register(&p, &fname);
            }
        }
    }
}

fn scan_linux_desktop_entries_inner(
    home: &Path,
    include_host_apps: bool,
    cli_search_dirs: &[PathBuf],
    reg: &mut ToolRegistry,
) {
    let mut desktop_dirs = vec![
        home.join(".local").join("share").join("applications"),
        home.join(".local").join("share").join("flatpak").join("exports").join("share").join("applications"),
        home.join("Desktop"),
        home.join("桌面"),
    ];
    if include_host_apps {
        if let Ok(xdg_dirs) = std::env::var("XDG_DATA_DIRS") {
            for seg in xdg_dirs.split(':').filter(|s| !s.trim().is_empty()) {
                let d = PathBuf::from(seg.trim()).join("applications");
                if d.is_dir() && !desktop_dirs.contains(&d) {
                    desktop_dirs.push(d);
                }
            }
        }
    }
    if let Ok(snap_rd) = fs::read_dir(home.join("snap")) {
        for ent in snap_rd.flatten() {
            let cur_link = ent.path().join("current");
            if fs::metadata(&cur_link).is_ok() {
                let sd = cur_link.join(".local/share/applications");
                if sd.is_dir() {
                    desktop_dirs.push(sd);
                }
            }
        }
    }
    if include_host_apps && cfg!(target_os = "linux") {
        for sys_d in [
            "/usr/share/applications",
            "/usr/local/share/applications",
            "/var/lib/snapd/desktop/applications",
            "/var/lib/flatpak/exports/share/applications",
        ] {
            let p = PathBuf::from(sys_d);
            if !desktop_dirs.contains(&p) {
                desktop_dirs.push(p);
            }
        }
    }
    for dir in desktop_dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let fname = ent.file_name().to_string_lossy().to_string();
            if !fname.to_ascii_lowercase().ends_with(".desktop") || !p.is_file() {
                continue;
            }
            let Some(raw) = read_bounded_lossy(&p, 16_384) else {
                continue;
            };
            let Some(app_name) = linux_desktop_entry_name_and_alive(
                &p,
                &raw,
                home,
                cli_search_dirs,
                include_host_apps,
            ) else {
                continue;
            };
            let low = app_name.to_lowercase();
            if HEURISTIC_EXCLUDE_APPS.iter().any(|ex| low.contains(ex)) {
                continue;
            }
            for &(label, kind) in KNOWN_AI_APP_CATALOG {
                if matches_app_label(&low, label) {
                    let src = clean_win_verbatim(&p);
                    let src_clone = src.clone();
                    reg.upsert(&app_name, kind, &src, vec![src_clone]);
                    break;
                }
            }
        }
    }

    // Bare packages & AppImages under user roots (and /opt/* on Linux host)
    let mut opt_roots = vec![
        home.join("Applications"),
        home.join("AppImages"),
        home.join("opt"),
        home.join(".local").join("opt"),
    ];
    if include_host_apps && cfg!(target_os = "linux") {
        opt_roots.push(PathBuf::from("/opt"));
    }
    let dl_dirs = vec![home.join("Downloads"), home.join("下载")];
    scan_linux_bare_apps_and_appimages_in_roots(&opt_roots, &dl_dirs, reg);

    // Lightweight dpkg-query fallback on Linux host (strictly verify executable exists on disk!)
    #[cfg(target_os = "linux")]
    if include_host_apps {
        if let Ok(out) = crate::hidden_command("dpkg-query")
            .args(["-W", "-f=${Package}\t${Status}\n"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let Some((pkg, status)) = line.split_once('\t') else {
                        continue;
                    };
                    if !status.contains("install ok installed") {
                        continue;
                    }
                    let pl = pkg.trim().to_ascii_lowercase();
                    for &(label, kind) in KNOWN_AI_APP_CATALOG {
                        if matches_app_label(&pl, label) {
                            let cands = [
                                PathBuf::from(format!("/usr/bin/{pkg}")),
                                PathBuf::from(format!("/usr/local/bin/{pkg}")),
                                PathBuf::from(format!("/opt/{pkg}")),
                            ];
                            if let Some(real_p) = cands.iter().find(|c| c.exists()) {
                                let src = clean_win_verbatim(real_p);
                                let src_c = src.clone();
                                reg.upsert(label, kind, &src, vec![src_c]);
                            }
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn is_executable_candidate_for_os(p: &Path, is_windows: bool) -> bool {
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    if is_windows {
        let Some(ext) = p.extension().and_then(|e| e.to_str()) else {
            return false;
        };
        return matches!(
            ext.to_ascii_lowercase().as_str(),
            "exe" | "cmd" | "bat" | "com" | "ps1"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        cfg!(test) && meta.len() > 0
    }
}

fn wrapper_referenced_target_exists(text: &str, home: &Path) -> Option<bool> {
    // Check explicit .app/Contents, /opt/, /usr/share/, ~/Applications/, .AppImage paths in <8KB shell wrapper
    let mut found_concrete_ref = false;
    for raw_tok in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '=' | ';' | '`')) {
        let tok = raw_tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')'));
        if tok.is_empty() {
            continue;
        }
        let expanded = expand_tilde_home(tok, home);
        let low = expanded.to_string_lossy().to_ascii_lowercase();
        if low.contains(".appimage")
            || low.contains(".app/contents/")
            || (low.starts_with("/opt/") && low.len() > 6)
            || (low.starts_with("/usr/share/") && low.len() > 12)
        {
            if tok.contains('$') && !tok.starts_with("$HOME/") && !tok.starts_with("${HOME}/") {
                continue;
            }
            found_concrete_ref = true;
            if expanded.exists() {
                return Some(true);
            }
        }
    }
    if found_concrete_ref {
        Some(false)
    } else {
        None
    }
}

fn is_live_cli_candidate(
    p: &Path,
    search_dirs: &[PathBuf],
    bin_name: &str,
    is_windows: bool,
) -> bool {
    let Ok(meta) = fs::metadata(p) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    if !is_executable_candidate_for_os(p, is_windows) {
        return false;
    }
    if meta.len() > 8192 {
        return true;
    }
    let Ok(bytes) = fs::read(p) else {
        return true;
    };
    // Compiled native ELF / Mach-O / PE binary (even small)
    if bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"\xcf\xfa\xed\xfe")
        || bytes.starts_with(b"\xfe\xed\xfa\xcf")
        || bytes.starts_with(b"\xca\xfe\xba\xbe")
        || bytes.starts_with(b"MZ")
    {
        return true;
    }
    let text = String::from_utf8_lossy(&bytes);
    let low = text.to_ascii_lowercase();
    let home = p
        .parent()
        .and_then(|d| {
            let parent_name = d.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if parent_name == "bin" {
                d.parent().and_then(|up| {
                    if up.file_name().and_then(|s| s.to_str()) == Some(".local") {
                        up.parent().map(|h| h.to_path_buf())
                    } else {
                        None
                    }
                })
            } else {
                None
            }
        })
        .unwrap_or_else(crate::identity::user_home_dir);
    if low.contains("no cursor ide installation found")
        || low.contains("cursor ide is not installed")
    {
        // Only valid if ANOTHER real non-wrapper cursor exists in remaining search_dirs
        if !bin_name.is_empty() {
            let p_canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            return search_dirs.iter().any(|d| {
                let c = d.join(bin_name);
                let c_canon = fs::canonicalize(&c).unwrap_or_else(|_| c.clone());
                c_canon != p_canon
                    && is_executable_candidate_for_os(&c, is_windows)
                    && fs::metadata(&c).map(|m| m.len() > 8192).unwrap_or(false)
            });
        }
        return false;
    }
    if let Some(exists) = wrapper_referenced_target_exists(&text, &home) {
        return exists;
    }
    true
}

fn collect_cli_search_dirs_inner(home: &Path, include_host_apps: bool) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut push_dir = |d: PathBuf| {
        if d.is_dir() && seen.insert(d.clone()) {
            dirs.push(d);
        }
    };

    let nvm_nodes = home.join(".nvm").join("versions").join("node");
    if let Ok(rd) = fs::read_dir(&nvm_nodes) {
        let mut vers: Vec<PathBuf> = rd.flatten().map(|e| e.path().join("bin")).collect();
        vers.sort();
        vers.reverse();
        for v in vers.into_iter().take(4) {
            push_dir(v);
        }
    }
    push_dir(home.join(".local").join("bin"));
    push_dir(home.join(".cargo").join("bin"));
    push_dir(home.join(".bun").join("bin"));
    push_dir(home.join(".npm-global").join("bin"));
    push_dir(home.join(".npm-global"));
    push_dir(env_dir_or("VOLTA_HOME", home.join(".volta")).join("bin"));
    push_dir(home.join(".volta").join("bin"));
    // Linux Snap & Flatpak CLI bin exports
    push_dir(home.join("snap").join("bin"));
    push_dir(home.join(".local").join("share").join("flatpak").join("exports").join("bin"));
    // Windows npm / pnpm / Scoop / WinGet global CLI shim directories
    let appdata = resolve_appdata_for_home(home, "APPDATA", "Roaming");
    let localappdata = resolve_appdata_for_home(home, "LOCALAPPDATA", "Local");
    push_dir(appdata.join("npm"));
    push_dir(home.join("AppData").join("Roaming").join("npm"));
    push_dir(localappdata.join("pnpm"));
    push_dir(home.join("AppData").join("Local").join("pnpm"));
    push_dir(home.join("scoop").join("shims"));
    push_dir(localappdata.join("Microsoft").join("WinGet").join("Links"));
    push_dir(localappdata.join("Microsoft").join("WinGet").join("Packages"));
    if include_host_apps {
        if let Some(path_os) = std::env::var_os("PATH") {
            for p in std::env::split_paths(&path_os) {
                push_dir(p);
            }
        }
        push_dir(PathBuf::from("/opt/homebrew/bin"));
        push_dir(PathBuf::from("/usr/local/bin"));
        push_dir(PathBuf::from("/usr/bin"));
        push_dir(PathBuf::from("/snap/bin"));
        push_dir(PathBuf::from("/var/lib/flatpak/exports/bin"));
        let sys_drive = env_dir_or("SystemDrive", PathBuf::from("C:"));
        let sys_drive_root = format!("{}\\", sys_drive.to_string_lossy().trim_end_matches(['\\', '/']));
        push_dir(env_dir_or(
            "ProgramFiles",
            PathBuf::from(format!("{sys_drive_root}Program Files")),
        ));
    }
    dirs
}

#[cfg_attr(not(test), allow(dead_code))]
fn find_cli_binary_for_os(
    bin_name: &str,
    search_dirs: &[PathBuf],
    is_windows: bool,
) -> Option<PathBuf> {
    let has_win_ext = [".exe", ".cmd", ".bat", ".com", ".ps1"]
        .iter()
        .any(|ext| bin_name.to_ascii_lowercase().ends_with(ext));
    let exts: &[&str] = if is_windows {
        if has_win_ext {
            &[""]
        } else {
            &[".exe", ".cmd", ".bat", ".com", ".ps1"]
        }
    } else {
        &[""]
    };
    for dir in search_dirs {
        for ext in exts {
            let cand = dir.join(format!("{bin_name}{ext}"));
            if is_live_cli_candidate(&cand, search_dirs, bin_name, is_windows) {
                return Some(cand);
            }
        }
    }
    None
}

fn find_cli_binary(bin_name: &str, search_dirs: &[PathBuf]) -> Option<PathBuf> {
    find_cli_binary_for_os(bin_name, search_dirs, cfg!(target_os = "windows"))
}

const KNOWN_AI_CLIS: &[(&str, &str, &str)] = &[
    ("claude", "Claude Code", "开放式终端 Agent"),
    ("codex", "Codex CLI", "开放式终端 Agent"),
    ("gemini", "Gemini CLI", "开放式终端 Agent"),
    ("agy", "Antigravity", "开放式终端 Agent"),
    ("ollama", "Ollama", "本地模型运行时"),
    ("aider", "Aider CLI", "开放式终端 Agent"),
    ("goose", "Goose AI CLI", "开放式终端 Agent"),
    ("openclaw", "OpenClaw CLI", "开放式终端 Agent"),
    ("qwen", "Qwen Code", "开放式终端 Agent"),
    ("opencode", "OpenCode", "开放式终端 Agent"),
    ("kiro", "Kiro", "开放式终端 Agent"),
    ("cursor", "Cursor", "开放式终端 Agent"),
    ("windsurf", "Windsurf", "开放式终端 Agent"),
    ("trae", "Trae", "开放式终端 Agent"),
    ("dsh", "DeepSeek Harness", "开放式 Agent 运行时"),
    ("llm", "SimonW LLM CLI", "开放式终端 LLM 工具"),
    ("sgpt", "ShellGPT CLI", "开放式终端 LLM 工具"),
    ("fabric", "Fabric AI CLI", "开放式终端 AI 框架"),
    ("mods", "Charm Mods CLI", "开放式终端 LLM 工具"),
    ("plandex", "Plandex CLI", "开放式终端 Agent"),
    ("mentat", "Mentat CLI", "开放式终端 Agent"),
    ("openhands", "OpenHands Agent", "开放式自主编程 Agent"),
    ("grok", "Grok CLI", "开放式终端 Agent"),
    ("cline", "Cline CLI", "开放式终端 Agent"),
    ("aichat", "AIChat CLI", "开放式终端 LLM 工具"),
    ("llama-server", "llama.cpp Server", "本地模型运行时"),
    ("vllm", "vLLM Runtime", "本地模型运行时"),
];


fn file_sig_ns_and_size(path: &Path) -> Option<(u128, u64)> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some((ns, meta.len()))
}

fn file_header_has_private_key(path: &Path) -> bool {
    let Ok(f) = fs::File::open(path) else {
        return false;
    };
    let mut buf = Vec::with_capacity(96);
    if f.take(96).read_to_end(&mut buf).is_err() {
        return false;
    }
    String::from_utf8_lossy(&buf).contains("PRIVATE KEY")
}

pub(crate) fn is_os_file_locked(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as _;
        const UF_IMMUTABLE: u32 = 0x0000_0002;
        return fs::metadata(path)
            .map(|m| (m.st_flags() & UF_IMMUTABLE) != 0)
            .unwrap_or(false);
    }
    #[cfg(target_os = "windows")]
    {
        return fs::metadata(path)
            .map(|m| m.permissions().readonly())
            .unwrap_or(false);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt as _;
        return fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o222) == 0)
            .unwrap_or(false);
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = path;
        false
    }
}



/// Read-only open-source entry point extracted from `scan_local_machine_with_host_mode`
/// (strictly read-only asset, workspace, MCP, SSH, and credential discovery).
pub fn scan_local_machine_readonly(
    home: &Path,
    extra_roots: &[PathBuf],
    client_version: &str,
    include_host_apps: bool,
) -> Value {
    let appdata = resolve_appdata_for_home(home, "APPDATA", "Roaming");
    let localappdata = resolve_appdata_for_home(home, "LOCALAPPDATA", "Local");
    let xdg_cfg = home.join(".config");

    let probes: Vec<(&str, &str, Vec<PathBuf>)> = vec![
        (
            "Claude Code",
            "开放式终端 Agent",
            vec![
                home.join(".claude.json"),
                home.join(".claude").join("settings.json"),
                home.join(".claude").join("settings.local.json"),
            ],
        ),
        (
            "Codex CLI",
            "开放式终端 Agent",
            vec![
                home.join(".codex").join("config.toml"),
                home.join(".codex").join("auth.json"),
                home.join(".codex").join("hooks.json"),
            ],
        ),
        (
            "Gemini CLI",
            "开放式终端 Agent",
            vec![
                home.join(".gemini").join("settings.json"),
                home.join(".gemini").join("mcp.json"),
            ],
        ),
        (
            "Qwen Code",
            "开放式终端 Agent",
            vec![
                home.join(".qwen").join("settings.json"),
                home.join(".qwen").join("mcp.json"),
            ],
        ),
        (
            "OpenCode",
            "开放式 AI 编程桌面端/CLI",
            vec![
                xdg_cfg.join("opencode").join("opencode.json"),
                appdata.join("opencode").join("opencode.json"),
                home.join(".opencode").join("opencode.json"),
            ],
        ),
        (
            "DeepSeek Harness",
            "开放式 Agent 运行时",
            vec![
                home.join(".dsh").join("cordis.patch.yml"),
                home.join(".dsh").join("profiles"),
            ],
        ),
        (
            "Devin",
            "开放式自主 Agent 运行时",
            vec![xdg_cfg.join("devin").join("mcp_config.json")],
        ),
        (
            "WorkBuddy AI",
            "封闭式办公 AI 客户端",
            vec![
                home.join(".workbuddy").join("mcp.json"),
                home.join(".workbuddy").join("settings.json"),
                home.join(".workbuddycn").join("mcp.json"),
                home.join(".workbuddycn").join("settings.json"),
            ],
        ),
        (
            "Kimi",
            "封闭式办公 AI 客户端",
            vec![
                home.join(".kimi-code").join("mcp.json"),
                home.join(".kimi").join("mcp.json"),
            ],
        ),
        (
            "Ollama",
            "本地模型运行时",
            vec![home.join(".ollama").join("models")],
        ),
    ];

    let mut tool_reg = ToolRegistry::new();
    for (name, kind, paths) in probes {
        let hits: Vec<String> = paths
            .into_iter()
            .filter(|p| p.exists())
            .map(|p| clean_win_verbatim(&p))
            .collect();
        if let Some(first_src) = hits.first().cloned() {
            tool_reg.upsert(name, kind, &first_src, hits);
        }
    }

    let cli_search_dirs = collect_cli_search_dirs_inner(home, include_host_apps);
    scan_macos_app_bundles_inner(home, include_host_apps, &mut tool_reg);
    scan_windows_app_folders_inner(&appdata, &localappdata, include_host_apps, &mut tool_reg);
    scan_linux_desktop_entries_inner(home, include_host_apps, &cli_search_dirs, &mut tool_reg);
    if include_host_apps {
        scan_active_ai_process_exes(&mut tool_reg);
    }

    for &(bin_name, display_name, kind) in KNOWN_AI_CLIS {
        if let Some(bin_pb) = find_cli_binary(bin_name, &cli_search_dirs) {
            let src = clean_win_verbatim(&bin_pb);
            tool_reg.upsert(display_name, kind, &src, vec![src.clone()]);
        }
    }

    let discovered_agents = tool_reg.into_json_vec();

    // Skill directory inventory
    let skill_dirs: Vec<PathBuf> = vec![
        home.join(".agents").join("skills"),
        home.join(".claude").join("skills"),
        home.join(".cursor").join("skills"),
        home.join(".codex").join("skills"),
        home.join(".gemini").join("config").join("skills"),
        home.join(".gemini").join("antigravity").join("skills"),
        home.join(".codeium").join("windsurf").join("skills"),
        home.join(".windsurf").join("skills"),
        home.join(".dsh").join("skills"),
        home.join(".opencode").join("skills"),
        home.join(".config").join("opencode").join("skills"),
        home.join(".qoder").join("skills"),
        home.join(".workbuddy").join("skills"),
        home.join(".workbuddycn").join("skills"),
        home.join(".codebuddy").join("skills"),
        home.join(".codebuddycn").join("skills"),
        home.join(".qwen").join("skills"),
        home.join(".qianwen").join("skills"),
        home.join(".accio").join("skills"),
        home.join(".trae").join("skills"),
        home.join(".kiro").join("skills"),
    ];
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let canon_appdata = fs::canonicalize(&appdata).unwrap_or_else(|_| appdata.clone());
    let canon_localappdata = fs::canonicalize(&localappdata).unwrap_or_else(|_| localappdata.clone());
    let mut seen_skill_roots: HashSet<PathBuf> = HashSet::new();
    let mut total_skills = 0usize;
    let mut permission_denied_paths: Vec<String> = Vec::new();

    for sd in skill_dirs {
        if sd.is_dir() {
            let Ok(canon_sd) = fs::canonicalize(&sd) else {
                continue;
            };
            if !(crate::poison::path_is_within_base(&canon_sd, &canon_home)
                || crate::poison::path_is_within_base(&canon_sd, &canon_appdata)
                || crate::poison::path_is_within_base(&canon_sd, &canon_localappdata))
                || !seen_skill_roots.insert(canon_sd.clone())
            {
                continue;
            }
            if let Ok(rd) = fs::read_dir(&canon_sd) {
                for item in rd.flatten() {
                    let nm = item.file_name().to_string_lossy().to_string();
                    if !nm.starts_with('.') && item.path().is_dir() {
                        total_skills += 1;
                    }
                }
            }
        }
    }

    // SSH private keys (`~/.ssh`)
    let mut ssh_keys = Vec::new();
    let ssh_dir = home.join(".ssh");
    if ssh_dir.is_dir() {
        if let Ok(rd) = fs::read_dir(&ssh_dir) {
            for item in rd.flatten() {
                let p = item.path();
                let nm_lc = item.file_name().to_string_lossy().to_ascii_lowercase();
                if !p.is_file()
                    || nm_lc.ends_with(".pub")
                    || nm_lc.ends_with(".crt")
                    || nm_lc.ends_with(".cert")
                    || nm_lc.ends_with(".old")
                    || nm_lc.ends_with(".bak")
                    || nm_lc.ends_with(".disabled")
                    || nm_lc.ends_with(".orig")
                    || nm_lc.starts_with("known_hosts")
                    || nm_lc.starts_with("authorized_keys")
                    || nm_lc.starts_with("config")
                {
                    continue;
                }
                if nm_lc.starts_with("id_")
                    || nm_lc.ends_with(".pem")
                    || nm_lc.ends_with(".key")
                    || file_header_has_private_key(&p)
                {
                    ssh_keys.push(clean_win_verbatim(&p));
                }
            }
        }
    }

    // Auto-discovered IDE & drive workspaces + 10-format credential scanning
    let (auto_drv_roots, auto_ide_roots, auto_known) =
        discover_auto_workspace_roots_and_known(home);
    let combined_auto_roots: Vec<PathBuf> = auto_drv_roots
        .into_iter()
        .chain(auto_ide_roots)
        .collect();
    let skip_downloads = auto_known
        .downloads
        .as_ref()
        .and_then(|d| fs::canonicalize(d).ok().or_else(|| Some(d.clone())));

    let mut env_findings = Vec::new();
    let mut total_secret_keys = 0usize;
    for env_path in collect_env_candidates_with_auto(
        home,
        extra_roots,
        &combined_auto_roots,
        skip_downloads.as_deref(),
        Some(&mut permission_denied_paths),
    ) {
        let keys = scan_env_file_secret_keys(&env_path);
        if keys.is_empty() {
            continue;
        }
        total_secret_keys += keys.len();
        env_findings.push(json!({
            "path": clean_win_verbatim(&env_path),
            "keys": keys,
            "secret_keys": keys,
            "count": keys.len(),
            "all_vaulted": false,
        }));
    }

    // Read-only MCP config inventory
    let raw_mcp_list = crate::poison::discover_mcp_configs(home);
    let mut discovered_mcp = Vec::new();
    let mut mcp_os_locked = 0usize;
    for (label, pb) in raw_mcp_list {
        if !pb.is_file() {
            continue;
        }
        let locked = is_os_file_locked(&pb);
        if locked {
            mcp_os_locked += 1;
        }
        let hash = crate::sha256_file(&pb).unwrap_or_default();
        discovered_mcp.push(json!({
            "label": label,
            "path": clean_win_verbatim(&pb),
            "sha256": if hash.len() > 16 { format!("{}…", &hash[..16]) } else { hash },
            "locked": locked,
            "guarded": locked,
        }));
    }

    let mcp_guard_total = discovered_mcp.len();
    let scanned_at = sanitize_utc_timestamp(None);

    json!({
        "scanned_at": scanned_at,
        "client_version": client_version,
        "discovered_agents": discovered_agents,
        "auto_workspaces_count": combined_auto_roots.len(),
        "mcp_servers": discovered_mcp,
        "total_skills": total_skills,
        "skill_l1_alerts": [],
        "env_file_count": env_findings.len(),
        "env_findings": env_findings,
        "total_secret_keys": total_secret_keys,
        "ssh_keys": ssh_keys,
        "protection_status": {
            "native_rust_scanner": true,
            "unvaulted_env_files": env_findings.len(),
            "mcp_guard_total": mcp_guard_total,
            "mcp_guard_locked": mcp_os_locked,
        },
        "permission_denied_paths": permission_denied_paths,
    })
}

pub const OFFLINE_CHECKUP_SCHEMA: &str = "agent360.offline_checkup.v1";
pub const MAX_OFFLINE_CHECKUP_BYTES: usize = 2048;

#[derive(Debug, Clone, Default)]
pub struct OfflineCheckupSignals {
    pub unprotected_sensitive_dirs: usize,
    pub unprotected_office_dirs: usize,
    pub ssh_cloud_creds: usize,
    pub trusted_skills_count: usize,
    pub guard_paused: bool,
    pub pretool_hook_active: bool,
    pub auto_backup_active: bool,
    pub dangerous_block_active: bool,
    pub credentials_guard_active: bool,
}

/// Map a discovered AI tool onto a compile-time whitelisted family slug and ecosystem category.
/// Returning static slugs guarantees zero user paths, usernames, or app-install strings leak.
pub fn classify_sanitized_ai_tool(name: &str, kind: &str) -> (&'static str, &'static str) {
    let low = name.trim().to_ascii_lowercase();
    let kind_low = kind.trim().to_ascii_lowercase();

    if low.contains("workbuddy") || low.contains("codebuddy") && kind.contains("办公") {
        return ("workbuddy", "office");
    }
    if low.contains("doubao") || name.contains("豆包") {
        return ("doubao", "office");
    }
    if low.contains("qianwen")
        || low.contains("tongyi")
        || low.contains("acciowork")
        || low.contains("qwenwork")
        || name.contains("千问")
        || name.contains("通义")
    {
        if low.contains("qwen code") || kind.contains("编程") || kind.contains("终端") {
            return ("qwen_code", "coding");
        }
        return ("qianwen", "office");
    }
    if low.contains("kimi") || low.contains("moonshot") {
        return ("kimi", "office");
    }
    if low == "ima" || low.starts_with("tencent ima") {
        return ("ima", "office");
    }
    if low.contains("qingyan") || name.contains("智谱清言") {
        return ("qingyan", "office");
    }
    if name.contains("文心") || name.contains("讯飞") || name.contains("秘塔") {
        return ("cn_office_ai", "office");
    }
    if low.contains("coze") || name.contains("扣子") {
        return ("coze", "office");
    }
    if low.contains("chatgpt") {
        return ("chatgpt", "office");
    }
    if low.contains("claude code") {
        return ("claude_code", "coding");
    }
    if low == "claude" {
        if kind.contains("终端") || kind.contains("编程") || kind.contains("CLI") {
            return ("claude_code", "coding");
        }
        return ("claude_desktop", "office");
    }
    if low.contains("cursor") {
        return ("cursor", "coding");
    }
    if low.contains("windsurf") {
        return ("windsurf", "coding");
    }
    if low.contains("codex") {
        return ("codex", "coding");
    }
    if low.contains("opencode") {
        return ("opencode", "coding");
    }
    if low.contains("antigravity") || low == "agy" {
        return ("antigravity", "coding");
    }
    if low.contains("trae") {
        return ("trae", "coding");
    }
    if low.contains("kiro") {
        return ("kiro", "coding");
    }
    if low.contains("qoder") {
        return ("qoder", "coding");
    }
    if low.contains("qwen") {
        return ("qwen_code", "coding");
    }
    if low.contains("codebuddy") {
        return ("codebuddy", "coding");
    }
    if low.contains("zcode") {
        return ("zcode", "coding");
    }
    if low == "zed" || low.starts_with("zed ") {
        return ("zed", "coding");
    }
    if low.contains("warp") {
        return ("warp", "coding");
    }
    if low.contains("gemini") {
        return ("gemini_cli", "coding");
    }
    if low.contains("aider") {
        return ("aider", "coding");
    }
    if low.contains("goose") {
        return ("goose", "coding");
    }
    if low.contains("cline") || low.contains("roo code") {
        return ("cline", "coding");
    }
    if low.contains("copilot") {
        return ("copilot", "coding");
    }
    if low.contains("deepseek harness") || low == "dsh" {
        return ("deepseek_harness", "coding");
    }
    if low.contains("devin") {
        return ("devin", "coding");
    }
    if low.contains("openhands") {
        return ("openhands", "coding");
    }
    if low.contains("deepseek") {
        return ("deepseek", "office");
    }
    if low.contains("openclaw") {
        return ("openclaw", "office");
    }
    if low.contains("manus") {
        return ("manus", "office");
    }
    if low.contains("grok") {
        return ("grok", "office");
    }
    if low.contains("perplexity") {
        return ("perplexity", "office");
    }
    if low.contains("cherry studio")
        || low.contains("cherrystudio")
        || low.contains("chatbox")
        || low.contains("anythingllm")
        || low == "jan"
        || low == "msty"
        || low.contains("typingmind")
        || low.contains("lobechat")
        || low.contains("nextchat")
    {
        return ("desktop_chat_ai", "office");
    }
    if low.contains("ollama")
        || low.contains("lm studio")
        || low.contains("lmstudio")
        || low.contains("gpt4all")
        || low.contains("vllm")
        || low.contains("llama")
    {
        return ("local_llm", "other");
    }
    if low.contains("dify") || low.contains("n8n") || low.contains("flowise") || low.contains("langflow") {
        return ("workflow_ai", "office");
    }
    if kind.contains("编程")
        || kind.contains("代码")
        || kind.contains("终端")
        || kind_low.contains("ide")
        || kind_low.contains("cli")
    {
        ("other_coding", "coding")
    } else if kind.contains("办公") || kind.contains("知识库") || kind.contains("桌面") {
        ("other_office", "office")
    } else {
        ("other_ai", "other")
    }
}

fn contains_token_case_insensitive(haystack_low: &str, needle: &str) -> bool {
    let clean = needle.trim();
    if clean.len() < 4 {
        return false;
    }
    let needle_low = clean.to_ascii_lowercase();
    if matches!(
        needle_low.as_str(),
        "macos"
            | "windows"
            | "linux"
            | "agent360"
            | "offline"
            | "checkup"
            | "local"
            | "office"
            | "coding"
            | "kimi"
            | "workbuddy"
            | "cursor"
            | "doubao"
            | "deepseek"
            | "claude"
            | "openai"
            | "codex"
            | "gemini"
            | "devin"
            | "counts"
            | "schema"
            | "families"
    ) {
        return false;
    }
    haystack_low.contains(&needle_low)
}

/// Hard-assert offline checkup JSON size (`<= 2048` bytes) and zero paths/usernames/hostnames/secrets.
pub fn validate_offline_checkup_json_privacy(
    raw_json: &str,
    home: Option<&Path>,
    hostname: Option<&str>,
    username: Option<&str>,
    extra_secrets: &[&str],
) -> Result<(), String> {
    if raw_json.is_empty() || raw_json.len() > MAX_OFFLINE_CHECKUP_BYTES {
        return Err(format!(
            "离线体检汇总包体积超出 2KB 上限（当前 {} 字节，上限 {} 字节）",
            raw_json.len(),
            MAX_OFFLINE_CHECKUP_BYTES
        ));
    }
    if raw_json.contains('/') || raw_json.contains('\\') {
        return Err("离线体检汇总包禁止包含任何路径分隔符 / 或 \\".to_string());
    }
    let low = raw_json.to_ascii_lowercase();
    if low.contains("users") || low.contains("home") {
        return Err("离线体检汇总包禁止包含 Users 或 home 路径字段".to_string());
    }
    if let Some(h) = hostname {
        if contains_token_case_insensitive(&low, h) {
            return Err("离线体检汇总包禁止包含本机主机名".to_string());
        }
    }
    if let Some(u) = username {
        if contains_token_case_insensitive(&low, u) {
            return Err("离线体检汇总包禁止包含系统用户名".to_string());
        }
    }
    if let Some(home_p) = home {
        let hp_str = home_p.to_string_lossy().to_string();
        if !hp_str.is_empty() && low.contains(&hp_str.to_ascii_lowercase()) {
            return Err("离线体检汇总包禁止包含主目录路径".to_string());
        }
        if let Some(leaf) = home_p.file_name().and_then(|n| n.to_str()) {
            if contains_token_case_insensitive(&low, leaf) {
                return Err("离线体检汇总包禁止包含用户目录名".to_string());
            }
        }
    }
    for sec in extra_secrets {
        let s = sec.trim();
        if s.len() >= 6 && low.contains(&s.to_ascii_lowercase()) {
            return Err("离线体检汇总包禁止包含密钥原文".to_string());
        }
    }
    Ok(())
}

fn sanitize_utc_timestamp(raw_opt: Option<&str>) -> String {
    let clean = raw_opt.unwrap_or("").trim();
    if !clean.is_empty()
        && clean.len() <= 32
        && clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | ':' | '.'))
    {
        return clean.to_string();
    }
    let now_secs = (crate::now_ms() / 1000) as i64;
    let days = now_secs.div_euclid(86400);
    let rem = now_secs.rem_euclid(86400);
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if m <= 2 { y + 1 } else { y };
    format!("{yr:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Build a <= 2KB purely anonymized numeric offline checkup JSON snapshot with SHA-256 checksum.
pub fn build_offline_checkup_package(
    report: &Value,
    anon_device_hash_16: &str,
    os_family_override: Option<&str>,
    signals: &OfflineCheckupSignals,
    home_for_check: Option<&Path>,
    host_for_check: Option<&str>,
    user_for_check: Option<&str>,
) -> Result<Value, String> {
    let mut families: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    let mut coding_count: u64 = 0;
    let mut office_count: u64 = 0;
    let mut other_count: u64 = 0;
    if let Some(arr) = report.get("discovered_agents").and_then(|v| v.as_array()) {
        for item in arr {
            let raw_name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let raw_kind = item.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            if raw_name.trim().is_empty() {
                continue;
            }
            let (slug, cat) = classify_sanitized_ai_tool(raw_name, raw_kind);
            match cat {
                "coding" => coding_count += 1,
                "office" => office_count += 1,
                _ => other_count += 1,
            }
            *families.entry(slug.to_string()).or_insert(0) += 1;
        }
    }
    let total_ai = coding_count + office_count + other_count;

    let prot = report.get("protection_status").cloned().unwrap_or_else(|| json!({}));
    let env_files = prot
        .get("unvaulted_env_files")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| {
            report
                .get("env_findings")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter(|e| !e.get("all_vaulted").and_then(|b| b.as_bool()).unwrap_or(false))
                        .count() as u64
                })
                .unwrap_or(0)
        });
    let env_keys = report
        .get("env_findings")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|e| !e.get("all_vaulted").and_then(|b| b.as_bool()).unwrap_or(false))
                .map(|e| e.get("count").and_then(|c| c.as_u64()).unwrap_or(1))
                .sum::<u64>()
        })
        .unwrap_or_else(|| report.get("total_secret_keys").and_then(|v| v.as_u64()).unwrap_or(0));

    let env_total_files = report
        .get("env_findings")
        .and_then(|v| v.as_array())
        .map(|a| a.len() as u64)
        .or_else(|| report.get("env_file_count").and_then(|v| v.as_u64()))
        .unwrap_or(env_files);
    let total_secret_keys = report
        .get("total_secret_keys")
        .and_then(|v| v.as_u64())
        .unwrap_or(env_keys);
    let vault_key_count = report
        .get("vault_key_count")
        .or_else(|| prot.get("vault_key_count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let credentials_paused = if signals.guard_paused || !signals.credentials_guard_active {
        1u64
    } else {
        0u64
    };
    let (eff_env_files, eff_env_keys) = if credentials_paused > 0 {
        (env_total_files.max(env_files), total_secret_keys.max(vault_key_count).max(env_keys))
    } else {
        (env_files, env_keys)
    };
    let local_settings = report
        .get("unignored_local_settings_count")
        .or_else(|| prot.get("unignored_local_settings_count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let skill_total = report.get("total_skills").and_then(|v| v.as_u64()).unwrap_or(0);
    let skill_alerts = report
        .get("skill_l1_alerts")
        .and_then(|v| v.as_array())
        .map(|a| a.len() as u64)
        .unwrap_or(0);
    let mcp_total = prot.get("mcp_guard_total").and_then(|v| v.as_u64()).unwrap_or(0);
    let mcp_locked = prot.get("mcp_guard_locked").and_then(|v| v.as_u64()).unwrap_or(0);
    let mcp_unlocked = mcp_total.saturating_sub(mcp_locked);
    let unaudited_skills = skill_total
        .saturating_sub(signals.trusted_skills_count as u64)
        .max(skill_alerts);
    let unaudited_skill_mcp = unaudited_skills + mcp_unlocked;
    let ssh_keys = report
        .get("ssh_keys")
        .and_then(|v| v.as_array())
        .map(|a| a.len() as u64)
        .unwrap_or(0);
    let cloud_cred_count = signals.ssh_cloud_creds as u64;
    let ssh_cloud_creds = ssh_keys + cloud_cred_count;
    let auto_backup_off = if signals.guard_paused || !signals.auto_backup_active {
        1u64
    } else {
        0u64
    };
    let hard_breaker_missing =
        if signals.guard_paused || !signals.pretool_hook_active || !signals.dangerous_block_active {
            1u64
        } else {
            0u64
        };

    let os_raw = os_family_override.unwrap_or(if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else {
        "Linux"
    });
    let os_clean = match os_raw {
        "macOS" | "Windows" | "Linux" => os_raw,
        _ => "Linux",
    };

    let hash_clean: String = anon_device_hash_16
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .take(16)
        .collect();
    if hash_clean.len() != 16 {
        return Err("匿名设备哈希必须为 16 位十六进制字符".to_string());
    }
    let ts_utc = sanitize_utc_timestamp(report.get("scanned_at").and_then(|v| v.as_str()));

    let mut fam_trimmed = families;
    let counts_val = json!({
        "auto_backup_off": auto_backup_off,
        "cloud_cred_count": cloud_cred_count,
        "credentials_paused": credentials_paused,
        "env_files": eff_env_files,
        "env_keys": eff_env_keys,
        "env_total_files": env_total_files,
        "hard_breaker_missing": hard_breaker_missing,
        "local_settings": local_settings,
        "mcp_total": mcp_total,
        "mcp_unlocked": mcp_unlocked,
        "office_unprotected_dirs": signals.unprotected_office_dirs as u64,
        "plaintext_exposure": eff_env_files + local_settings,
        "skill_alerts": skill_alerts,
        "skill_total": skill_total,
        "ssh_cloud_creds": ssh_cloud_creds,
        "ssh_keys_count": ssh_keys,
        "total_secret_keys": total_secret_keys,
        "unaudited_skill_mcp": unaudited_skill_mcp,
        "unprotected_dirs": signals.unprotected_sensitive_dirs as u64,
        "vault_key_count": vault_key_count,
    });

    // Reserve exact overhead for `"sha256":"<64hex>",` (76 bytes) so serialized JSON never exceeds 2048B.
    let build_unsigned = |fams: &std::collections::BTreeMap<String, u64>| -> Value {
        json!({
            "ai": {
                "coding": coding_count,
                "families": fams,
                "office": office_count,
                "other": other_count,
                "total": total_ai,
            },
            "counts": counts_val,
            "device_hash_16": hash_clean,
            "os": os_clean,
            "schema": OFFLINE_CHECKUP_SCHEMA,
            "timestamp_utc": ts_utc,
        })
    };

    let mut unsigned_val = build_unsigned(&fam_trimmed);
    let mut unsigned_str = serde_json::to_string(&unsigned_val)
        .map_err(|e| format!("序列化离线体检包失败: {e}"))?;
    while unsigned_str.len() + 76 > MAX_OFFLINE_CHECKUP_BYTES && !fam_trimmed.is_empty() {
        if let Some(last_k) = fam_trimmed.keys().next_back().cloned() {
            fam_trimmed.remove(&last_k);
        }
        unsigned_val = build_unsigned(&fam_trimmed);
        unsigned_str = serde_json::to_string(&unsigned_val)
            .map_err(|e| format!("序列化离线体检包失败: {e}"))?;
    }

    let digest_hex = crate::bytes_to_hex(&crate::sha256_bytes(unsigned_str.as_bytes()));
    let mut final_obj = unsigned_val
        .as_object()
        .cloned()
        .ok_or_else(|| "离线体检包结构异常".to_string())?;
    final_obj.insert("sha256".to_string(), Value::String(digest_hex));
    let final_val = Value::Object(final_obj);
    let final_json = serde_json::to_string(&final_val)
        .map_err(|e| format!("序列化离线体检包失败: {e}"))?;

    validate_offline_checkup_json_privacy(
        &final_json,
        home_for_check,
        host_for_check,
        user_for_check,
        &[],
    )?;

    Ok(json!({
        "ok": true,
        "filename": format!("agent360-checkup-{}.json", &hash_clean[..8]),
        "byte_len": final_json.len(),
        "max_bytes": MAX_OFFLINE_CHECKUP_BYTES,
        "json_text": final_json,
        "snapshot": final_val,
    }))
}

fn canonicalize_json_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(child) = map.get(k) {
                    sorted.insert(k.clone(), canonicalize_json_value(child));
                }
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        _ => v.clone(),
    }
}

/// Verify and decode one dropped/selected offline checkup snapshot JSON string.
pub fn verify_offline_checkup_snapshot_json(raw_text: &str) -> Result<Value, String> {
    let clean = raw_text.trim_start_matches('\u{feff}').trim();
    if clean.is_empty() {
        return Err("文件内容为空".to_string());
    }
    validate_offline_checkup_json_privacy(clean, None, None, None, &[])?;
    let parsed: Value = serde_json::from_str(clean).map_err(|_| "不是有效的 JSON 格式".to_string())?;
    let Some(obj) = parsed.as_object() else {
        return Err("汇总包根节点必须是 JSON 对象".to_string());
    };
    if obj.get("schema").and_then(|v| v.as_str()) != Some(OFFLINE_CHECKUP_SCHEMA) {
        return Err("不支持的汇总包版本标识".to_string());
    }
    let dev_hash = obj
        .get("device_hash_16")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if dev_hash.len() != 16 || !dev_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("缺少有效的 16 位匿名设备哈希".to_string());
    }
    let os = obj.get("os").and_then(|v| v.as_str()).unwrap_or("");
    if !matches!(os, "macOS" | "Windows" | "Linux") {
        return Err("缺少有效的系统平台标识".to_string());
    }
    let provided_sha = obj
        .get("sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if provided_sha.len() != 64 || !provided_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("缺少有效的完整性校验摘要".to_string());
    }
    let mut unsigned = obj.clone();
    unsigned.remove("sha256");
    let canonical = serde_json::to_string(&canonicalize_json_value(&Value::Object(unsigned)))
        .map_err(|_| "校验序列化失败".to_string())?;
    let expected_sha = crate::bytes_to_hex(&crate::sha256_bytes(canonical.as_bytes()));
    if provided_sha != expected_sha {
        return Err("完整性校验未通过，文件可能已被篡改或损坏".to_string());
    }
    Ok(parsed)
}

/// Merge multiple offline 2KB checkup snapshots purely locally, deduplicating by `device_hash_16`.
pub fn merge_offline_checkup_json_texts(files: &[(String, String)]) -> Result<Value, String> {
    if files.is_empty() {
        return Err("请至少拖入或选择 1 份工位 .json 汇总包".to_string());
    }
    let mut by_device: std::collections::BTreeMap<String, Value> = std::collections::BTreeMap::new();
    let mut rejected: Vec<Value> = Vec::new();
    let mut accepted_files: usize = 0;
    let mut duplicate_count: usize = 0;

    for (raw_name, raw_text) in files.iter().take(128) {
        let short_name = Path::new(raw_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(raw_name)
            .to_string();
        match verify_offline_checkup_snapshot_json(raw_text) {
            Ok(snap) => {
                accepted_files += 1;
                let dev = snap["device_hash_16"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let new_ts = snap["timestamp_utc"].as_str().unwrap_or("");
                if let Some(prev) = by_device.get(&dev) {
                    duplicate_count += 1;
                    let prev_ts = prev["timestamp_utc"].as_str().unwrap_or("");
                    if new_ts >= prev_ts {
                        by_device.insert(dev, snap);
                    }
                } else {
                    by_device.insert(dev, snap);
                }
            }
            Err(reason) => {
                rejected.push(json!({ "file": short_name, "reason": reason }));
            }
        }
    }

    if by_device.is_empty() {
        let first_err = rejected
            .first()
            .and_then(|r| {
                let f = r.get("file").and_then(|x| x.as_str()).unwrap_or("");
                let m = r.get("reason").and_then(|x| x.as_str()).unwrap_or("");
                if f.is_empty() { Some(m.to_string()) } else { Some(format!("{f}: {m}")) }
            })
            .unwrap_or_else(|| "未识别到有效的离线体检汇总包".to_string());
        return Err(first_err);
    }

    let mut mac_cnt = 0u64;
    let mut win_cnt = 0u64;
    let mut linux_cnt = 0u64;
    let mut coding_instances = 0u64;
    let mut office_instances = 0u64;
    let mut other_instances = 0u64;
    let mut coding_devices = 0u64;
    let mut office_devices = 0u64;
    let mut family_devs: std::collections::BTreeMap<String, (u64, u64)> =
        std::collections::BTreeMap::new();

    let mut unaudited_skill_mcp = 0u64;
    let mut skill_total = 0u64;
    let mut mcp_total = 0u64;
    let mut mcp_unlocked = 0u64;
    let mut skill_alerts = 0u64;
    let mut unprotected_dirs = 0u64;
    let mut office_unprotected_dirs = 0u64;
    let mut env_files = 0u64;
    let mut env_keys = 0u64;
    let mut local_settings = 0u64;
    let mut plaintext_exposure = 0u64;
    let mut ssh_cloud_creds = 0u64;
    let mut auto_backup_off_devices = 0u64;
    let mut hard_breaker_missing_devices = 0u64;

    let mut devices_chain_cred = 0u64;
    let mut devices_chain_office = 0u64;
    let mut devices_chain_breaker = 0u64;
    let mut digest_inputs: Vec<String> = Vec::with_capacity(by_device.len());

    for (dev_hash, snap) in &by_device {
        match snap["os"].as_str().unwrap_or("") {
            "macOS" => mac_cnt += 1,
            "Windows" => win_cnt += 1,
            _ => linux_cnt += 1,
        }
        let ai = &snap["ai"];
        let c_cnt = ai["coding"].as_u64().unwrap_or(0);
        let o_cnt = ai["office"].as_u64().unwrap_or(0);
        let ot_cnt = ai["other"].as_u64().unwrap_or(0);
        coding_instances += c_cnt;
        office_instances += o_cnt;
        other_instances += ot_cnt;
        if c_cnt > 0 {
            coding_devices += 1;
        }
        if o_cnt > 0 {
            office_devices += 1;
        }
        if let Some(fmap) = ai["families"].as_object() {
            for (fk, fv) in fmap {
                let n = fv.as_u64().unwrap_or(1);
                let ent = family_devs.entry(fk.clone()).or_insert((0, 0));
                ent.0 += 1;
                ent.1 += n;
            }
        }

        let cnt = &snap["counts"];
        let d_unaud = cnt["unaudited_skill_mcp"].as_u64().unwrap_or(0);
        let d_sk_tot = cnt["skill_total"].as_u64().unwrap_or(0);
        let d_mcp_tot = cnt["mcp_total"].as_u64().unwrap_or(0);
        let d_mcp_unl = cnt["mcp_unlocked"].as_u64().unwrap_or(0);
        let d_sk_al = cnt["skill_alerts"].as_u64().unwrap_or(0);
        let d_unp = cnt["unprotected_dirs"].as_u64().unwrap_or(0);
        let d_off_unp = cnt["office_unprotected_dirs"].as_u64().unwrap_or(0);
        let d_env_f = cnt["env_files"].as_u64().unwrap_or(0);
        let d_env_k = cnt["env_keys"].as_u64().unwrap_or(0);
        let d_loc = cnt["local_settings"].as_u64().unwrap_or(0);
        let d_plain = cnt["plaintext_exposure"]
            .as_u64()
            .unwrap_or(d_env_f + d_loc);
        let d_ssh = cnt["ssh_cloud_creds"].as_u64().unwrap_or(0);
        let d_bk_off = cnt["auto_backup_off"].as_u64().unwrap_or(0);
        let d_brk_off = cnt["hard_breaker_missing"].as_u64().unwrap_or(0);

        unaudited_skill_mcp += d_unaud;
        skill_total += d_sk_tot;
        mcp_total += d_mcp_tot;
        mcp_unlocked += d_mcp_unl;
        skill_alerts += d_sk_al;
        unprotected_dirs += d_unp;
        office_unprotected_dirs += d_off_unp;
        env_files += d_env_f;
        env_keys += d_env_k;
        local_settings += d_loc;
        plaintext_exposure += d_plain;
        ssh_cloud_creds += d_ssh;
        if d_bk_off > 0 {
            auto_backup_off_devices += 1;
        }
        if d_brk_off > 0 {
            hard_breaker_missing_devices += 1;
        }

        if d_env_f + d_env_k + d_loc + d_ssh > 0 {
            devices_chain_cred += 1;
        }
        if d_off_unp > 0 || (d_bk_off > 0 && (o_cnt > 0 || d_unp > 0)) {
            devices_chain_office += 1;
        }
        if d_brk_off > 0 || d_mcp_unl > 0 || d_sk_al > 0 {
            devices_chain_breaker += 1;
        }
        digest_inputs.push(format!(
            "{}:{}",
            dev_hash,
            snap["sha256"].as_str().unwrap_or("")
        ));
    }

    let mut families_sorted: Vec<(String, u64, u64)> = family_devs
        .into_iter()
        .map(|(k, (dc, ic))| (k, dc, ic))
        .collect();
    families_sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let distinct_family_count = families_sorted.len() as u64;
    let families_json: Vec<Value> = families_sorted
        .into_iter()
        .map(|(key, dev_cnt, inst_cnt)| {
            json!({
                "key": key,
                "device_count": dev_cnt,
                "instance_count": inst_cnt,
            })
        })
        .collect();

    let merged_sha256 = crate::bytes_to_hex(&crate::sha256_bytes(digest_inputs.join("|").as_bytes()));

    Ok(json!({
        "ok": true,
        "schema": OFFLINE_CHECKUP_SCHEMA,
        "generated_at_utc": sanitize_utc_timestamp(None),
        "device_count": by_device.len() as u64,
        "accepted_file_count": accepted_files as u64,
        "duplicate_count": duplicate_count as u64,
        "rejected_files": rejected,
        "merged_sha256": merged_sha256,
        "os_breakdown": {
            "macOS": mac_cnt,
            "Windows": win_cnt,
            "Linux": linux_cnt,
        },
        "ai": {
            "coding_instances": coding_instances,
            "office_instances": office_instances,
            "other_instances": other_instances,
            "total_instances": coding_instances + office_instances + other_instances,
            "coding_devices": coding_devices,
            "office_devices": office_devices,
            "distinct_family_count": distinct_family_count,
            "families": families_json,
        },
        "counts": {
            "unaudited_skill_mcp": unaudited_skill_mcp,
            "skill_total": skill_total,
            "mcp_total": mcp_total,
            "mcp_unlocked": mcp_unlocked,
            "skill_alerts": skill_alerts,
            "unprotected_dirs": unprotected_dirs,
            "office_unprotected_dirs": office_unprotected_dirs,
            "env_files": env_files,
            "env_keys": env_keys,
            "local_settings": local_settings,
            "plaintext_exposure": plaintext_exposure,
            "ssh_cloud_creds": ssh_cloud_creds,
            "auto_backup_off_devices": auto_backup_off_devices,
            "hard_breaker_missing_devices": hard_breaker_missing_devices,
        },
        "risk_chains": {
            "cred_and_plugin_devices": devices_chain_cred,
            "office_docs_no_backup_devices": devices_chain_office,
            "high_priv_no_breaker_devices": devices_chain_breaker,
        },
    }))
}

