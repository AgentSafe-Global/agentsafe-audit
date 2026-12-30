//! Multi-Environment Runtime Topology Detection, Windows UTF-8 Console Setup,
//! Writable Output Path Fallback, Shared Test-Server Multi-User Enumeration,
//! and Redacted Process Environment Variable Secret Audit.

use crate::redaction::{hash8, is_likely_placeholder, mask_secret_value, RedactedSecretHit};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeEnvironment {
    pub os: String,
    pub arch: String,
    /// e.g. `"Native Desktop/Host"`, `"WSL2 (Linux on Windows)"`, `"Docker / OCI Container"`,
    /// `"Kubernetes Pod"`, `"CI/CD Runner"`, `"SSH Remote Server"`
    pub topology: String,
    pub is_container: bool,
    pub is_wsl: bool,
    pub is_ssh_session: bool,
    pub is_ci: bool,
    pub detected_caller_agent: Option<String>,
    pub wsl_windows_homes: Vec<String>,
}

/// Enable UTF-8 console output on Windows CMD / legacy PowerShell 5.1 (`SetConsoleOutputCP(65001)`)
/// using zero external crates, preventing Chinese mojibake on GBK/CP936 Windows machines.
pub fn init_console_utf8() {
    #[cfg(windows)]
    {
        extern "system" {
            fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
            fn SetConsoleCP(wCodePageID: u32) -> i32;
        }
        const CP_UTF8: u32 = 65001;
        unsafe {
            let _ = SetConsoleOutputCP(CP_UTF8);
            let _ = SetConsoleCP(CP_UTF8);
        }
    }
}

pub fn detect_runtime_environment() -> RuntimeEnvironment {
    let os = env::consts::OS.to_string();
    let arch = env::consts::ARCH.to_string();

    let is_k8s = env::var_os("KUBERNETES_SERVICE_HOST").is_some();
    let is_docker = Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || fs::read_to_string("/proc/1/cgroup")
            .map(|c| {
                let low = c.to_ascii_lowercase();
                low.contains("docker") || low.contains("kubepods") || low.contains("containerd")
            })
            .unwrap_or(false);
    let is_container = is_k8s || is_docker;

    let is_wsl = env::var_os("WSL_DISTRO_NAME").is_some()
        || env::var_os("WSL_INTEROP").is_some()
        || fs::read_to_string("/proc/version")
            .map(|v| {
                let low = v.to_ascii_lowercase();
                low.contains("microsoft") || low.contains("wsl")
            })
            .unwrap_or(false);

    let is_ssh_session =
        env::var_os("SSH_CONNECTION").is_some() || env::var_os("SSH_TTY").is_some();
    let is_ci = env::var_os("CI").is_some()
        || env::var_os("GITHUB_ACTIONS").is_some()
        || env::var_os("GITLAB_CI").is_some()
        || env::var_os("JENKINS_URL").is_some();

    let detected_caller_agent = detect_calling_agent_env();
    let wsl_windows_homes = if is_wsl {
        discover_wsl_windows_user_homes()
            .into_iter()
            .map(|p| p.to_string_lossy().to_string())
            .collect()
    } else {
        Vec::new()
    };

    let topology = if is_k8s {
        "Kubernetes Pod 容器环境".to_string()
    } else if is_container {
        "Docker / OCI 容器环境".to_string()
    } else if is_wsl {
        "WSL2 (Windows Linux 子系统)".to_string()
    } else if is_ci {
        "CI/CD 自动化构建环境".to_string()
    } else if is_ssh_session {
        "SSH 远程服务器环境".to_string()
    } else {
        "本地原生主机环境".to_string()
    };

    RuntimeEnvironment {
        os,
        arch,
        topology,
        is_container,
        is_wsl,
        is_ssh_session,
        is_ci,
        detected_caller_agent,
        wsl_windows_homes,
    }
}

fn detect_calling_agent_env() -> Option<String> {
    const MARKERS: &[(&str, &str)] = &[
        ("CLAUDECODE", "Claude Code"),
        ("CLAUDE_CODE_ENTRYPOINT", "Claude Code"),
        ("CURSOR_AGENT", "Cursor Agent"),
        ("CURSOR_TRACE_ID", "Cursor"),
        ("CODEX_CI", "OpenAI Codex"),
        ("CODEX_SANDBOX", "OpenAI Codex"),
        ("OPENCODE", "OpenCode"),
        ("ANTIGRAVITY_AGENT", "Google Antigravity"),
        ("WINDSURF_AGENT", "Windsurf"),
        ("WORKBUDDY_SESSION", "WorkBuddy"),
    ];
    for (env_k, label) in MARKERS {
        if env::var_os(env_k).filter(|v| !v.is_empty()).is_some() {
            return Some((*label).to_string());
        }
    }
    None
}

/// Discover mounted Windows user homes when running inside WSL2 (`/mnt/c/Users/*`),
/// skipping Windows system accounts.
pub fn discover_wsl_windows_user_homes() -> Vec<PathBuf> {
    enumerate_user_homes_under(Path::new("/mnt/c/Users"))
}

/// Enumerate all readable real user home directories on a shared Linux/macOS/Windows server
/// (`--all-users` mode), skipping system pseudo-directories.
pub fn discover_all_server_user_homes(extra_root: Option<&Path>) -> Vec<PathBuf> {
    let mut homes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut push_if_valid = |p: PathBuf| {
        if p.is_dir() && fs::read_dir(&p).is_ok() {
            let canon = fs::canonicalize(&p).unwrap_or(p);
            if seen.insert(canon.clone()) {
                homes.push(canon);
            }
        }
    };

    if let Some(root) = extra_root {
        for h in enumerate_user_homes_under(root) {
            push_if_valid(h);
        }
        return homes;
    }

    push_if_valid(crate::identity::user_home_dir());

    #[cfg(target_os = "linux")]
    {
        push_if_valid(PathBuf::from("/root"));
        for h in enumerate_user_homes_under(Path::new("/home")) {
            push_if_valid(h);
        }
        for h in discover_wsl_windows_user_homes() {
            push_if_valid(h);
        }
    }

    #[cfg(target_os = "macos")]
    {
        for h in enumerate_user_homes_under(Path::new("/Users")) {
            push_if_valid(h);
        }
    }

    #[cfg(windows)]
    {
        let sys_drive = env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        let users_dir = PathBuf::from(format!("{}\\Users", sys_drive.trim_end_matches(['\\', '/'])));
        for h in enumerate_user_homes_under(&users_dir) {
            push_if_valid(h);
        }
    }

    homes
}

pub fn enumerate_user_homes_under(base: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !base.is_dir() {
        return out;
    }
    let Ok(rd) = fs::read_dir(base) else {
        return out;
    };
    const SKIP_USERS: &[&str] = &[
        "shared",
        "public",
        "default",
        "default user",
        "all users",
        "defaultapppool",
        "guest",
        "lost+found",
    ];
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let nm = ent.file_name().to_string_lossy().to_ascii_lowercase();
        if nm.starts_with('.') || SKIP_USERS.contains(&nm.as_str()) {
            continue;
        }
        if fs::read_dir(&p).is_ok() {
            out.push(p);
        }
    }
    out
}

/// Write a report file with automatic writable-directory fallback when current working directory
/// is read-only (e.g., Windows Administrator `C:\Windows\System32` or container `/`).
pub fn write_file_with_writable_fallback(
    preferred: &Path,
    default_filename: &str,
    content: &str,
) -> Result<(PathBuf, bool), String> {
    if let Some(parent) = preferred.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = fs::create_dir_all(parent);
    }
    if fs::write(preferred, content).is_ok() {
        return Ok((preferred.to_path_buf(), false));
    }

    // Fallback 1: User Home Directory
    let home_candidate = crate::identity::user_home_dir().join(default_filename);
    if fs::write(&home_candidate, content).is_ok() {
        return Ok((home_candidate, true));
    }

    // Fallback 2: OS Temp Directory
    let tmp_candidate = env::temp_dir().join(default_filename);
    fs::write(&tmp_candidate, content)
        .map(|_| (tmp_candidate, true))
        .map_err(|e| format!("无法写入默认目录及回退目录: {e}"))
}

/// Inspect active process environment variables for exposed plaintext API keys / DB URIs
/// (especially critical in Docker / Kubernetes / CI / Cloud Test Servers where child AI Agents
/// automatically inherit all exported secrets!). Strictly redacted at match time.
pub fn scan_process_env_vars_redacted<I, K, V>(vars: I) -> Vec<RedactedSecretHit>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut hits = Vec::new();
    for (k_raw, v_raw) in vars {
        let key = k_raw.as_ref().trim();
        let val = v_raw.as_ref().trim();
        if key.is_empty() || val.len() < 12 || is_likely_placeholder(val) {
            continue;
        }
        let k_up = key.to_ascii_uppercase();
        // Skip harmless OS/shell/path vars
        if matches!(
            k_up.as_str(),
            "PATH" | "PWD" | "OLDPWD" | "HOME" | "SHELL" | "TERM" | "LANG" | "LS_COLORS" | "SSH_AUTH_SOCK"
        ) || k_up.ends_with("_PATH")
            || k_up.ends_with("_DIR")
            || k_up.ends_with("_URL") && !val.contains('@')
        {
            continue;
        }

        let looks_like_secret_key = k_up.contains("API_KEY")
            || k_up.contains("SECRET_KEY")
            || k_up.contains("ACCESS_KEY")
            || k_up.contains("PRIVATE_KEY")
            || k_up.contains("AUTH_TOKEN")
            || k_up.contains("GITHUB_TOKEN")
            || k_up.contains("GITLAB_TOKEN")
            || k_up.contains("DATABASE_URL")
            || k_up.contains("DB_PASSWORD");

        let looks_like_known_prefix = val.starts_with("sk-ant-")
            || val.starts_with("sk-proj-")
            || val.starts_with("sk-live-")
            || val.starts_with("AKIA")
            || val.starts_with("ASIA")
            || val.starts_with("LTAI")
            || val.starts_with("AKID")
            || val.starts_with("ghp_")
            || val.starts_with("github_pat_")
            || val.starts_with("glpat-")
            || (val.contains("://") && val.contains('@') && val.contains(':'));

        if looks_like_secret_key || looks_like_known_prefix {
            let mode = if val.contains("://") && val.contains('@') {
                Some("URI")
            } else {
                None
            };
            hits.push(RedactedSecretHit {
                rule_id: "KEY-PROC-ENV".to_string(),
                secret_kind: format!("进程环境变量明文密钥 ({})", key),
                severity: "HIGH".to_string(),
                carrier: "process_env".to_string(),
                location_masked: format!("env:${}", key),
                line: 0,
                masked_preview: mask_secret_value(val, mode),
                secret_hash8: hash8(val),
            });
            if hits.len() >= 25 {
                break;
            }
        }
    }
    hits
}
