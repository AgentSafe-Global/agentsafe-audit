//! Thin read-only filesystem & privacy-redaction wrapper over `crate::poison` (extracted from `desktop-agent360`).

use crate::poison::{decode_utf8_or_gbk_bytes, strip_win_verbatim_prefix_str};
use std::env;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub fn normalize_display_path_str(raw: &str) -> String {
    strip_win_verbatim_prefix_str(raw).replace('\\', "/")
}

#[derive(Debug, Clone)]
pub struct HostRoots {
    pub home: PathBuf,
    pub appdata_roaming: PathBuf,
    pub appdata_local: PathBuf,
    pub xdg_config: PathBuf,
    pub mac_app_support: PathBuf,
    pub os_label: String,
    pub arch_label: String,
}

impl HostRoots {
    pub fn detect(custom_home: Option<&Path>) -> Self {
        let home = match custom_home {
            Some(p) => p.to_path_buf(),
            None => crate::identity::user_home_dir(),
        };
        let appdata_roaming =
            crate::extracted_scanner::resolve_appdata_for_home(&home, "APPDATA", "Roaming");
        let appdata_local =
            crate::extracted_scanner::resolve_appdata_for_home(&home, "LOCALAPPDATA", "Local");
        let xdg_config =
            crate::extracted_scanner::resolve_appdata_for_home(&home, "XDG_CONFIG_HOME", ".config");
        let mac_app_support = home.join("Library").join("Application Support");

        Self {
            home,
            appdata_roaming,
            appdata_local,
            xdg_config,
            mac_app_support,
            os_label: env::consts::OS.to_string(),
            arch_label: env::consts::ARCH.to_string(),
        }
    }

    pub fn redact_user_path(&self, target: &Path) -> String {
        self.redact_user_path_str(&target.to_string_lossy())
    }

    pub fn redact_user_path_str(&self, raw_target: &str) -> String {
        let norm_target = normalize_display_path_str(raw_target);
        let canon_home = std::fs::canonicalize(&self.home).unwrap_or_else(|_| self.home.clone());
        let replacements: [(&Path, &str); 5] = [
            (&self.appdata_roaming, "%APPDATA%"),
            (&self.appdata_local, "%LOCALAPPDATA%"),
            (&self.mac_app_support, "~/Library/Application Support"),
            (&canon_home, "~"),
            (&self.home, "~"),
        ];

        for (prefix_path, token) in replacements {
            let norm_prefix = normalize_display_path_str(&prefix_path.to_string_lossy());
            let clean_prefix = norm_prefix.trim_end_matches('/');
            if clean_prefix.is_empty() {
                continue;
            }
            if norm_target == clean_prefix {
                return token.to_string();
            }
            if let Some(suffix) = norm_target.strip_prefix(clean_prefix) {
                if suffix.starts_with('/') {
                    return format!("{}{}", token, suffix);
                }
            }
            if norm_target.len() >= clean_prefix.len()
                && norm_target.is_char_boundary(clean_prefix.len())
                && norm_target[..clean_prefix.len()].eq_ignore_ascii_case(clean_prefix)
            {
                let suffix = &norm_target[clean_prefix.len()..];
                if suffix.is_empty() {
                    return token.to_string();
                }
                if suffix.starts_with('/') {
                    return format!("{}{}", token, suffix);
                }
            }
        }
        norm_target
    }
}

pub fn decode_text_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    if !bytes.starts_with(&[0xFF, 0xFE]) && !bytes.starts_with(&[0xFE, 0xFF]) {
        let sample_len = bytes.len().min(4096);
        if bytes[..sample_len].contains(&0) {
            return None;
        }
    }
    let decoded = decode_utf8_or_gbk_bytes(bytes);
    if decoded.contains('\r') {
        Some(decoded.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Some(decoded)
    }
}

pub fn read_text_bounded_head_tail(
    path: &Path,
    head_bytes: usize,
    tail_bytes: usize,
) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let len = meta.len();
    if len == 0 {
        return Some(String::new());
    }
    let total_cap = (head_bytes + tail_bytes) as u64;
    if len <= total_cap {
        let mut buf = Vec::with_capacity(len as usize);
        file.take(total_cap).read_to_end(&mut buf).ok()?;
        return decode_text_bytes(&buf);
    }

    let mut head_buf = vec![0u8; head_bytes];
    let n_head = file.read(&mut head_buf).ok()?;
    head_buf.truncate(n_head);
    let mut combined = decode_text_bytes(&head_buf)?;

    if tail_bytes > 0 && file.seek(SeekFrom::End(-(tail_bytes as i64))).is_ok() {
        let mut tail_buf = vec![0u8; tail_bytes];
        if let Ok(n_tail) = file.read(&mut tail_buf) {
            tail_buf.truncate(n_tail);
            let start_idx = tail_buf
                .iter()
                .take(4)
                .position(|&b| (b & 0b1100_0000) != 0b1000_0000)
                .unwrap_or(0);
            if let Some(tail_str) = decode_text_bytes(&tail_buf[start_idx..]) {
                combined.push_str("\n---[SESSION_TAIL_WINDOW]---\n");
                combined.push_str(&tail_str);
            }
        }
    }
    Some(combined)
}

pub fn walk_files_bounded<F>(root: &Path, max_depth: usize, max_files: usize, mut visit: F)
where
    F: FnMut(&Path),
{
    let mut visited = 0usize;
    walk_inner(root, 0, max_depth, &mut visited, max_files, &mut visit);
}

fn walk_inner<F>(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    visited: &mut usize,
    max_files: usize,
    visit: &mut F,
) where
    F: FnMut(&Path),
{
    if depth > max_depth || *visited >= max_files {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *visited >= max_files {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_file() {
            *visited += 1;
            visit(&path);
        } else if ft.is_dir() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if matches!(
                name_str.as_ref(),
                "node_modules"
                    | "target"
                    | ".git"
                    | ".hg"
                    | ".svn"
                    | "__pycache__"
                    | ".venv"
                    | "venv"
                    | "dist"
                    | "build"
                    | ".next"
                    | ".nuxt"
                    | "Caches"
                    | "Cache"
                    | "GPUCache"
            ) {
                continue;
            }
            walk_inner(&path, depth + 1, max_depth, visited, max_files, visit);
        }
    }
}
