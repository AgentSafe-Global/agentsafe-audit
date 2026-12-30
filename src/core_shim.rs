//! Extracted directly from `desktop-agent360` cross-platform command wrappers,
//! SHA-256 helpers, and 10-format credential key parsers (`.env`, YAML, `.zshrc`/`.bashrc`/fish,
//! JSON, TOML, `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, `.aws/credentials`).
#![allow(dead_code)]

use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub mod identity {
    use std::path::PathBuf;
    pub fn user_home_dir() -> PathBuf {
        if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(h);
        }
        if let Some(up) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return PathBuf::from(up);
        }
        let drive = std::env::var_os("HOMEDRIVE").unwrap_or_default();
        let path = std::env::var_os("HOMEPATH").unwrap_or_default();
        if !drive.is_empty() && !path.is_empty() {
            let mut pb = PathBuf::from(drive);
            pb.push(path);
            return pb;
        }
        PathBuf::from(".")
    }
}

pub mod vault {
    pub fn percent_decode_str(input: &str) -> String {
        if !input.contains('%') {
            return input.to_string();
        }
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let res = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&res);
    arr
}

pub(crate) fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

pub(crate) fn sha256_file(path: &Path) -> Option<String> {
    let mut f = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

pub(crate) fn generate_ephemeral_salt_16() -> [u8; 16] {
    let mut salt = [0u8; 16];
    // Best-effort OS CSPRNG on Unix (`/dev/urandom`) without adding any external crates
    #[cfg(unix)]
    {
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let _ = f.read_exact(&mut salt);
        }
    }
    // Always mix high-resolution time, process ID, ASLR stack pointer, and monotonic counter
    // so Windows and restricted sandboxes also get strong per-run unlinkable entropy.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stack_addr = (&salt as *const [u8; 16]) as usize;
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(stack_addr.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

pub(crate) fn compute_anon_device_hash_16(home: &Path) -> String {
    // Mix a fresh per-run 128-bit random salt so `device_hash_16` cannot be brute-forced
    // offline via dictionary guessing of `/Users/<username>` or `C:\Users\<username>`.
    let salt = generate_ephemeral_salt_16();
    let mut hasher = Sha256::new();
    hasher.update(b"agentsafe-audit-anon-v2:");
    hasher.update(salt);
    hasher.update(home.to_string_lossy().as_bytes());
    hasher.update(b":");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b":");
    hasher.update(std::env::consts::ARCH.as_bytes());
    let digest = hasher.finalize();
    bytes_to_hex(&digest[..8])
}

pub(crate) fn hidden_command<S: AsRef<std::ffi::OsStr>>(program: S) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.env("PYTHONIOENCODING", "utf-8");
        cmd.env("PYTHONUTF8", "1");
    }
    cmd
}

/// Windows 系统程序绝对路径解析器：优先定位 `%SystemRoot%\System32` 下的原生程序，防止 CWD 同名二进制劫持及第三方环境冲突。
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn system32_exe(name: &str) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let cand = if name.eq_ignore_ascii_case("powershell.exe") || name.eq_ignore_ascii_case("powershell") {
            root.join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
        } else {
            root.join("System32").join(name)
        };
        if cand.is_file() {
            return cand;
        }
    }
    PathBuf::from(name)
}

/// 纯函数解析 `.env` 内容，提取合法非空的 `(KEY, VALUE)` 对，自动跳过注释、空行、行内未加引号注释以及空值变量（如 `REDIS_PASSWORD=`）
pub(crate) fn parse_env_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, usize) {
    let mut entries = Vec::new();
    let mut skipped_empty_keys = Vec::new();
    let mut skipped_malformed = 0usize;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            skipped_malformed += 1;
            continue;
        };
        let key = raw_key.trim();
        let valid_key = !key.is_empty()
            && key
                .chars()
                .next()
                .map(|c| c.is_ascii_alphabetic() || c == '_')
                .unwrap_or(false)
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !valid_key {
            skipped_malformed += 1;
            continue;
        }

        let val_trimmed = raw_val.trim();
        let val = if let Some(q) = val_trimmed.chars().next().filter(|c| *c == '"' || *c == '\'') {
            // Quoted value: extract up to matching unescaped closing quote (supports trailing `# comment`)
            let rest = &val_trimmed[1..];
            let mut extracted = String::new();
            let mut escaped = false;
            let mut found_close = false;
            for ch in rest.chars() {
                if escaped {
                    extracted.push(ch);
                    escaped = false;
                } else if ch == '\\' && q == '"' {
                    escaped = true;
                } else if ch == q {
                    found_close = true;
                    break;
                } else {
                    extracted.push(ch);
                }
            }
            if found_close {
                extracted
            } else {
                val_trimmed.trim_matches(q).to_string()
            }
        } else if val_trimmed.starts_with('#') {
            String::new()
        } else if let Some((before_comment, _)) = val_trimmed.split_once(" #") {
            before_comment.trim_end().to_string()
        } else if let Some((before_comment, _)) = val_trimmed.split_once("\t#") {
            before_comment.trim_end().to_string()
        } else {
            val_trimmed.to_string()
        };

        if val.trim().is_empty() {
            skipped_empty_keys.push(key.to_string());
            continue;
        }
        entries.push((key.to_string(), val));
    }

    (entries, skipped_empty_keys, skipped_malformed)
}

fn is_secret_env_key(key: &str, val: &str) -> bool {
    let k_up = key.trim().to_ascii_uppercase();
    if k_up.is_empty() {
        return false;
    }
    let v_clean = val.trim();
    const SECRET_URL_KEYS: [&str; 11] = [
        "DATABASE_URL",
        "POSTGRES_URL",
        "POSTGRESQL_URL",
        "MYSQL_URL",
        "MONGO_URL",
        "MONGODB_URL",
        "REDIS_URL",
        "AMQP_URL",
        "WEBHOOK_URL",
        "SQLALCHEMY_DATABASE_URI",
        "DSN",
    ];
    if SECRET_URL_KEYS.contains(&k_up.as_str())
        || k_up.ends_with("_DATABASE_URL")
        || k_up.ends_with("_DSN")
    {
        return true;
    }
    if let Some((_, rest)) = v_clean.split_once("://") {
        let auth_part = rest.split('/').next().unwrap_or("");
        if let Some((creds, _)) = auth_part.split_once('@') {
            if creds.contains(':') {
                return true;
            }
        }
    }
    const NON_SECRET_EXACT: [&str; 15] = [
        "TIMEZONE",
        "TZ",
        "DEBUG",
        "ENV",
        "NODE_ENV",
        "APP_ENV",
        "PYTHON_ENV",
        "RAILS_ENV",
        "PORT",
        "HOST",
        "HOSTNAME",
        "LOG_LEVEL",
        "VERSION",
        "LANG",
        "LOCALE",
    ];
    if NON_SECRET_EXACT.contains(&k_up.as_str()) {
        return false;
    }
    const NON_SECRET_SUFFIXES: [&str; 42] = [
        "_EXPIRE",
        "_EXPIRE_MINUTES",
        "_EXPIRE_HOURS",
        "_EXPIRE_DAYS",
        "_EXPIRES_IN",
        "_TTL",
        "_TIMEOUT",
        "_ENABLED",
        "_ENABLE",
        "_DISABLED",
        "_DISABLE",
        "_MODE",
        "_STRATEGY",
        "_CACHE",
        "_USE_APP_CACHE",
        "_TIME",
        "_TIMEZONE",
        "_TZ",
        "_PORT",
        "_HOST",
        "_HOSTNAME",
        "_REGION",
        "_MODEL",
        "_MODELS",
        "_BASE_URL",
        "_API_BASE",
        "_ENDPOINT",
        "_PATH",
        "_DIR",
        "_LEVEL",
        "_DEBUG",
        "_ENV",
        "_FORMAT",
        "_LIMIT",
        "_MAX",
        "_MIN",
        "_COUNT",
        "_SIZE",
        "_INTERVAL",
        "_VERSION",
        "_NAME",
        "_TITLE",
    ];
    if NON_SECRET_SUFFIXES.iter().any(|sfx| k_up.ends_with(sfx)) {
        return false;
    }
    const NON_SECRET_TAIL_2: [&str; 7] = [
        "_LANG",
        "_LOCALE",
        "_LOG_LEVEL",
        "_RETRIES",
        "_WORKERS",
        "_CONCURRENCY",
        "_URL",
    ];
    if NON_SECRET_TAIL_2.iter().any(|sfx| k_up.ends_with(sfx)) || k_up.ends_with("_URI") {
        return false;
    }
    const SECRET_CONTAINS: [&str; 17] = [
        "API_KEY",
        "APIKEY",
        "SECRET_KEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "ENCRYPTION_KEY",
        "SIGNING_KEY",
        "AUTH_KEY",
        "JWT_SECRET",
        "CLIENT_SECRET",
        "APP_SECRET",
        "COOKIE_SECRET",
        "WEBHOOK_SECRET",
        "SESSION_SECRET",
        "SECRET",
        "TOKEN",
        "PASSWORD",
    ];
    if SECRET_CONTAINS.iter().any(|kw| k_up.contains(kw))
        || ["PASSWD", "PASSPHRASE", "CREDENTIAL", "BEARER", "CONNECTION_STRING"]
            .iter()
            .any(|kw| k_up.contains(kw))
        || ["_KEY", "_PWD", "_PASS", "_AUTH", "_DSN"]
            .iter()
            .any(|sfx| k_up.ends_with(sfx))
    {
        return true;
    }
    let v_low = v_clean.to_ascii_lowercase();
    [
        "sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
        "akia", "asia", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "aiza",
        "npm_", "hf_", "sbp_", "sk_live_", "rk_live_", "sq0csp-", "sq0atp-",
        "pmak-", "lin_api_", "r8_", "tvly-",
    ]
        .iter()
        .any(|pfx| v_low.starts_with(pfx))
}

pub(crate) fn parse_env_secret_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, Vec<String>, usize) {
    let (all_entries, skipped_empty_keys, skipped_malformed) = parse_env_entries(content);
    let mut secret_entries = Vec::new();
    let mut skipped_non_secret = Vec::new();
    for (k, v) in all_entries {
        if is_secret_env_key(&k, &v) {
            secret_entries.push((k, v));
        } else {
            skipped_non_secret.push(k);
        }
    }
    (secret_entries, skipped_empty_keys, skipped_non_secret, skipped_malformed)
}

fn is_yaml_secret_leaf_key(k_upper: &str) -> bool {
    if matches!(
        k_upper,
        "VERSION" | "KIND" | "TYPE" | "NAME" | "ID" | "HOST" | "PORT" | "FORMAT" | "CREATED_AT" | "UPDATED_AT"
    ) {
        return false;
    }
    ["KEY", "TOKEN", "SECRET", "PASS", "AUTH", "CREDENTIAL", "API", "BEARER", "DSN", "PWD"]
        .iter()
        .any(|kw| k_upper.contains(kw))
}

fn norm_yaml_key_segment(raw_key: &str) -> String {
    let raw = raw_key.trim().trim_matches(|c| c == '"' || c == '\'');
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    out.trim_end_matches('_').to_string()
}

/// 解析 YAML 落盘凭证文件（如 DeepSeek Harness `~/.dsh/.credentials.yaml`），将 `key: value` 安全归一化为保险箱键名，跳过空值与非密钥元数据头
pub(crate) fn parse_yaml_credential_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, usize) {
    let mut entries = Vec::new();
    let mut skipped_empty_keys = Vec::new();
    let mut skipped_malformed = 0usize;
    let mut section_stack: Vec<(usize, String)> = Vec::new();
    let mut seen_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();

    for raw_line in content.trim_start_matches('\u{feff}').lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = raw_line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        let clean_line = trimmed.trim_start_matches('-').trim_start();
        let Some((raw_k, raw_v)) = clean_line.split_once(':') else {
            skipped_malformed += 1;
            continue;
        };
        let k_clean = norm_yaml_key_segment(raw_k);
        if k_clean.is_empty() {
            skipped_malformed += 1;
            continue;
        }

        while let Some((prev_indent, _)) = section_stack.last() {
            if *prev_indent >= indent {
                section_stack.pop();
            } else {
                break;
            }
        }

        let v_trimmed = raw_v.trim();
        if v_trimmed.is_empty() {
            // Section header (e.g. `providers:` or `deepseek:`)
            section_stack.push((indent, k_clean));
            continue;
        }

        let val = if (v_trimmed.starts_with('"') && v_trimmed.ends_with('"') && v_trimmed.len() >= 2)
            || (v_trimmed.starts_with('\'') && v_trimmed.ends_with('\'') && v_trimmed.len() >= 2)
        {
            v_trimmed[1..v_trimmed.len() - 1].to_string()
        } else if let Some((before_comment, _)) = v_trimmed.split_once(" #") {
            before_comment.trim_end().to_string()
        } else {
            v_trimmed.to_string()
        };

        let base_key = if section_stack.is_empty() {
            format!("YAML_{k_clean}")
        } else {
            let prefix = section_stack
                .iter()
                .map(|(_, s)| s.as_str())
                .collect::<Vec<_>>()
                .join("_");
            format!("{prefix}_{k_clean}")
        };

        let v_norm = val.trim();
        if v_norm.is_empty()
            || matches!(v_norm, "{}" | "[]" | "null" | "NULL" | "~" | "|" | ">")
        {
            skipped_empty_keys.push(base_key);
            continue;
        }
        if !is_yaml_secret_leaf_key(&k_clean) {
            continue;
        }
        let count = seen_counts.entry(base_key.clone()).or_insert(0);
        *count += 1;
        let full_key = if *count == 1 {
            base_key
        } else {
            format!("{base_key}_{}", *count)
        };
        entries.push((full_key, val));
    }

    (entries, skipped_empty_keys, skipped_malformed)
}

fn is_placeholder_secret_val(val: &str) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return true;
    }
    let vl = v.to_ascii_lowercase();
    if v.starts_with('$')
        || vl.starts_with("http://")
        || vl.starts_with("https://")
        || v.contains('<')
        || v.contains('>')
        || (v.len() >= 10
            && v.len() <= 35
            && v.as_bytes()[0..4].iter().all(|b| b.is_ascii_digit())
            && v.as_bytes()[4] == b'-'
            && v.as_bytes()[7] == b'-')
    {
        return true;
    }
    const PLACEHOLDERS: &[&str] = &[
        "your_",
        "your-",
        "example",
        "placeholder",
        "changeme",
        "replace_me",
        "replace-me",
        "xxxx",
        "****",
        "dummy",
        "mock_key",
        "test_key",
    ];
    PLACEHOLDERS.iter().any(|p| vl.contains(p))
}

fn is_secret_value_signature(val: &str) -> bool {
    let v = val.trim();
    if is_placeholder_secret_val(v) || v.len() < 16 {
        return false;
    }
    let is_tok_chars = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    };
    if let Some(rest) = v.strip_prefix("sk-") {
        return v.len() >= 20 && is_tok_chars(rest);
    }
    if let Some(rest) = v.strip_prefix("AIza") {
        return v.len() >= 30 && is_tok_chars(rest);
    }
    if let Some(rest) = v.strip_prefix("npm_") {
        return v.len() >= 24 && is_tok_chars(rest);
    }
    if let Some(rest) = v
        .strip_prefix("ghp_")
        .or_else(|| v.strip_prefix("gho_"))
        .or_else(|| v.strip_prefix("ghu_"))
        .or_else(|| v.strip_prefix("ghs_"))
        .or_else(|| v.strip_prefix("ghr_"))
    {
        return v.len() >= 24 && is_tok_chars(rest);
    }
    if let Some(rest) = v.strip_prefix("github_pat_") {
        return v.len() >= 30 && is_tok_chars(rest);
    }
    if let Some(rest) = v.strip_prefix("glpat-") {
        return v.len() >= 20 && is_tok_chars(rest);
    }
    if (v.starts_with("AKIA") || v.starts_with("ASIA")) && v.len() == 20 {
        return v.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    }
    if let Some(rest) = v
        .strip_prefix("xoxb-")
        .or_else(|| v.strip_prefix("xoxp-"))
        .or_else(|| v.strip_prefix("xoxa-"))
        .or_else(|| v.strip_prefix("xoxr-"))
        .or_else(|| v.strip_prefix("xoxs-"))
    {
        return v.len() >= 24 && is_tok_chars(rest);
    }
    if let Some(rest) = v
        .strip_prefix("hf_")
        .or_else(|| v.strip_prefix("tvly-"))
    {
        return v.len() >= 20 && is_tok_chars(rest);
    }
    if let Some(rest) = v
        .strip_prefix("sbp_")
        .or_else(|| v.strip_prefix("sq0csp-"))
        .or_else(|| v.strip_prefix("sq0atp-"))
        .or_else(|| v.strip_prefix("PMAK-"))
        .or_else(|| v.strip_prefix("lin_api_"))
        .or_else(|| v.strip_prefix("r8_"))
    {
        return v.len() >= 24 && is_tok_chars(rest);
    }
    if let Some(rest) = v.strip_prefix("sk_live_").or_else(|| v.strip_prefix("rk_live_")) {
        return v.len() >= 20 && is_tok_chars(rest);
    }
    false
}

fn is_secret_key_name_general(key: &str) -> bool {
    let k_up = key.trim().to_ascii_uppercase();
    if k_up.is_empty() {
        return false;
    }
    const NON_SECRET_SUFFIXES: &[&str] = &[
        "_URL", "_URI", "_BASE", "_HOST", "_PORT", "_MODEL", "_DIR", "_PATH",
        "_TIMEOUT", "_ENABLED", "_DEBUG", "_ENV", "_FORMAT", "_LEVEL", "_MODE",
        "_NAME", "_REGION", "_VERSION", "_PUBLIC_URL", "_ENDPOINT", "_BASE_URL",
        "_TYPE", "_COUNT", "_LIMIT", "_SECONDS", "_MS", "_FILE", "_ROOT", "_HOME",
        "_DATE", "DATE", "_TIME", "TIMESTAMP", "_AT",
    ];
    if NON_SECRET_SUFFIXES.iter().any(|sfx| k_up.ends_with(sfx)) {
        return false;
    }
    const SECRET_SUFFIXES: &[&str] = &[
        "_API_KEY", "_APIKEY", "_SECRET", "_SECRET_KEY", "_TOKEN", "_PASSWORD",
        "_PASSWD", "_ACCESS_KEY", "_PRIVATE_KEY", "_DSN", "_CREDENTIAL",
        "_AUTH_TOKEN", "_API_TOKEN", "_OAUTH_TOKEN", "_BOT_TOKEN", "_CLIENT_SECRET",
        "_PWD",
    ];
    if SECRET_SUFFIXES.iter().any(|sfx| k_up.ends_with(sfx)) {
        return true;
    }
    matches!(
        k_up.as_str(),
        "API_KEY"
            | "APIKEY"
            | "SECRET_KEY"
            | "SECRET"
            | "ACCESS_TOKEN"
            | "AUTH_TOKEN"
            | "OAUTH_TOKEN"
            | "OPENAI_API_KEY"
            | "ANTHROPIC_API_KEY"
            | "DEEPSEEK_API_KEY"
            | "GEMINI_API_KEY"
            | "KIMI_API_KEY"
            | "NPM_TOKEN"
            | "TYPESAFE_API_KEY"
            | "DSKEY"
            | "DS_KEY"
            | "PASSWORD"
            | "PASSWD"
    )
}

fn detect_shell_func_header(trimmed: &str) -> Option<String> {
    let valid_ident = |s: &str| {
        !s.is_empty()
            && s.chars()
                .next()
                .map(|c| c.is_ascii_alphabetic() || c == '_')
                .unwrap_or(false)
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let rest = trimmed
        .strip_prefix("function ")
        .or_else(|| trimmed.strip_prefix("fucntion "))
        .map(str::trim_start);
    if let Some(after_kw) = rest {
        let name: String = after_kw
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if valid_ident(&name) {
            return Some(name);
        }
    }
    if let Some((left, right)) = trimmed.split_once("()") {
        let name = left.trim();
        let r_trim = right.trim();
        if valid_ident(name) && (r_trim.is_empty() || r_trim.starts_with('{')) {
            return Some(name.to_string());
        }
    }
    None
}

fn count_shell_braces(line: &str) -> (usize, usize) {
    let mut open = 0usize;
    let mut close = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double {
            if ch == '#' {
                break;
            }
            if ch == '{' {
                open += 1;
            } else if ch == '}' {
                close += 1;
            }
        }
    }
    (open, close)
}

pub(crate) fn parse_fish_set_assignment(trimmed: &str) -> Option<(&str, &str)> {
    let after_set = trimmed
        .strip_prefix("set ")
        .or_else(|| trimmed.strip_prefix("set\t"))?
        .trim_start();
    let mut cur = after_set;
    let mut saw_flag = false;
    while cur.starts_with('-') {
        let end = cur.find(|c: char| c.is_whitespace()).unwrap_or(cur.len());
        let flag = cur.get(..end)?;
        if flag == "--" {
            cur = cur.get(end..)?.trim_start();
            break;
        }
        if matches!(flag, "--export" | "--global" | "--universal") {
            saw_flag = true;
        } else if let Some(short_flags) = flag.strip_prefix('-') {
            if !short_flags.starts_with('-')
                && short_flags.chars().any(|c| matches!(c, 'x' | 'g' | 'U'))
            {
                saw_flag = true;
            }
        }
        cur = cur.get(end..)?.trim_start();
    }
    if !saw_flag || cur.is_empty() {
        return None;
    }
    let key_end = cur.find(|c: char| c.is_whitespace())?;
    let raw_key = cur.get(..key_end)?.trim();
    let raw_val = cur.get(key_end..)?.trim().trim_end_matches(';').trim();
    if raw_key.is_empty() || raw_val.is_empty() {
        return None;
    }
    Some((raw_key, raw_val))
}

pub(crate) fn parse_shell_rc_secret_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, usize) {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut index_by_key: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut brace_depth = 0usize;
    let mut func_stack: Vec<(String, usize)> = Vec::new();
    let mut pending_func: Option<String> = None;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (opens, closes) = count_shell_braces(trimmed);
        if let Some(fname) = detect_shell_func_header(trimmed) {
            if opens > 0 {
                func_stack.push((fname, brace_depth));
                pending_func = None;
            } else {
                pending_func = Some(fname);
            }
        } else if let Some(pf) = pending_func.clone() {
            if opens > 0 {
                func_stack.push((pf, brace_depth));
                pending_func = None;
            }
        }

        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let kv_opt = body
            .split_once('=')
            .or_else(|| parse_fish_set_assignment(trimmed));
        if let Some((raw_key, raw_val)) = kv_opt {
            let key = raw_key.trim();
            let valid_key = !key.is_empty()
                && key
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_alphabetic() || c == '_')
                    .unwrap_or(false)
                && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if valid_key {
                let val_trimmed = raw_val.trim();
                let val = if let Some(after_q) = val_trimmed.strip_prefix('"') {
                    after_q
                        .find('"')
                        .and_then(|end| after_q.get(..end))
                        .unwrap_or(val_trimmed)
                        .to_string()
                } else if let Some(after_q) = val_trimmed.strip_prefix('\'') {
                    after_q
                        .find('\'')
                        .and_then(|end| after_q.get(..end))
                        .unwrap_or(val_trimmed)
                        .to_string()
                } else if let Some((before_comment, _)) = val_trimmed.split_once(" #") {
                    before_comment.trim_end().to_string()
                } else {
                    val_trimmed.to_string()
                };
                let v_clean = val.trim();
                let is_secret = !v_clean.is_empty()
                    && !v_clean.starts_with('$')
                    && (is_secret_value_signature(v_clean)
                        || (is_secret_key_name_general(key) && !is_placeholder_secret_val(v_clean)));
                if is_secret {
                    let scoped_key = if let Some((cur_fn, _)) = func_stack.last() {
                        let fn_up = norm_yaml_key_segment(cur_fn);
                        format!("FN_{fn_up}__{}", key.to_ascii_uppercase())
                    } else {
                        key.to_string()
                    };
                    // Last definition wins (matches real bash/zsh execution semantics)
                    if let Some(&idx) = index_by_key.get(&scoped_key) {
                        entries[idx].1 = val;
                    } else {
                        let idx = entries.len();
                        entries.push((scoped_key.clone(), val));
                        index_by_key.insert(scoped_key, idx);
                    }
                }
            }
        }

        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
        while let Some((_, entry_depth)) = func_stack.last() {
            if brace_depth <= *entry_depth {
                func_stack.pop();
            } else {
                break;
            }
        }
    }
    (entries, Vec::new(), 0)
}

fn collect_json_secrets(
    val: &Value,
    prefix: &str,
    depth: usize,
    out: &mut Vec<(String, String)>,
    seen: &mut std::collections::HashSet<String>,
) {
    if depth > 10 || out.len() >= 120 {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "tipshistory"
                        | "oauthaccount"
                        | "cachedstat"
                        | "changelog"
                        | "lastmodelusage"
                        | "cachedfeatureflags"
                        | "cachedgrowthbookfeatures"
                        | "history"
                ) {
                    continue;
                }
                let seg = norm_yaml_key_segment(k);
                match v {
                    Value::String(s) => {
                        let sv = s.trim();
                        if !sv.is_empty()
                            && (is_secret_value_signature(sv)
                                || (is_secret_key_name_general(k) && sv.len() >= 8 && !is_placeholder_secret_val(sv)))
                        {
                            let final_key = if is_secret_key_name_general(k) && k.contains('_') {
                                k.to_ascii_uppercase()
                            } else if prefix.is_empty() {
                                seg
                            } else {
                                format!("{prefix}_{seg}")
                            };
                            if !final_key.is_empty() && seen.insert(final_key.clone()) {
                                out.push((final_key, sv.to_string()));
                            }
                        }
                    }
                    Value::Object(_) | Value::Array(_) => {
                        // Inside `projects`, only descend into mcpServers / mcp_servers / env to skip usage stats noise
                        if kl == "projects" {
                            if let Value::Object(pmap) = v {
                                for (_, pval) in pmap {
                                    if let Value::Object(inner) = pval {
                                        for mk in ["mcpServers", "mcp_servers", "env"] {
                                            if let Some(sub) = inner.get(mk) {
                                                collect_json_secrets(sub, "", depth + 2, out, seen);
                                            }
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        let next_prefix = if prefix.is_empty() {
                            if matches!(kl.as_str(), "env" | "mcpservers" | "mcp_servers") {
                                String::new()
                            } else {
                                seg
                            }
                        } else if matches!(kl.as_str(), "env") {
                            prefix.to_string()
                        } else {
                            format!("{prefix}_{seg}")
                        };
                        collect_json_secrets(v, &next_prefix, depth + 1, out, seen);
                    }
                    _ => {}
                }
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                if i >= 20 {
                    break;
                }
                collect_json_secrets(item, prefix, depth + 1, out, seen);
            }
        }
        _ => {}
    }
}

pub(crate) fn parse_json_secret_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, usize) {
    let Ok(val) = serde_json::from_str::<Value>(content.trim_start_matches('\u{feff}')) else {
        return (Vec::new(), Vec::new(), 1);
    };
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    collect_json_secrets(&val, "", 0, &mut out, &mut seen);
    (out, Vec::new(), 0)
}

pub(crate) fn parse_toml_secret_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, usize) {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut section = String::new();
    for raw_line in content.trim_start_matches('\u{feff}').lines() {
        let s = raw_line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if s.starts_with('[') && s.ends_with(']') {
            let inner = s.trim_matches(|c| c == '[' || c == ']').trim();
            section = norm_yaml_key_segment(inner);
            continue;
        }
        let Some((rk, rv)) = s.split_once('=') else {
            continue;
        };
        let key = rk.trim().trim_matches(|c| c == '"' || c == '\'');
        let val_no_comment = rv.split(" #").next().unwrap_or(rv).trim();
        let val = val_no_comment.trim_matches(|c| c == '"' || c == '\'');
        if val.is_empty() {
            continue;
        }
        if is_secret_value_signature(val)
            || (is_secret_key_name_general(key) && val.len() >= 8 && !is_placeholder_secret_val(val))
        {
            let k_up = norm_yaml_key_segment(key);
            let full_key = if section.is_empty() || section == "DEFAULT" {
                k_up
            } else {
                format!("{section}__{k_up}")
            };
            if !full_key.is_empty() && seen.insert(full_key.clone()) {
                out.push((full_key, val.to_string()));
            }
        }
    }
    (out, Vec::new(), 0)
}

pub(crate) fn parse_npmrc_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, usize) {
    let mut e = Vec::new();
    for raw_ln in content.trim_start_matches('\u{feff}').lines() {
        let s = raw_ln.trim();
        if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
            continue;
        }
        let Some((k_raw, v_raw)) = s.split_once('=') else {
            continue;
        };
        let v_clean = v_raw.trim().trim_matches(|c| c == '"' || c == '\'');
        if v_clean.is_empty() || v_clean.starts_with('$') || is_placeholder_secret_val(v_clean) {
            continue;
        }
        let kl = k_raw.to_ascii_lowercase();
        if kl.contains("_authtoken")
            || kl.contains("_auth")
            || kl.contains("_password")
            || kl.contains("token")
            || is_secret_value_signature(v_clean)
        {
            let norm_k = if kl.contains("_authtoken") {
                "NPMRC_AUTH_TOKEN".to_string()
            } else {
                "NPMRC_CREDENTIAL".to_string()
            };
            if !e.iter().any(|(ek, _): &(String, String)| ek == &norm_k) {
                e.push((norm_k, v_clean.to_string()));
            }
        }
    }
    (e, Vec::new(), 0)
}

pub(crate) fn parse_pypirc_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, usize) {
    let mut e = Vec::new();
    let mut section = "PYPI".to_string();
    for raw_ln in content.trim_start_matches('\u{feff}').lines() {
        let s = raw_ln.trim();
        if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
            continue;
        }
        if s.starts_with('[') && s.ends_with(']') {
            let sec = norm_yaml_key_segment(&s[1..s.len() - 1]);
            section = if sec.is_empty() { "PYPI".to_string() } else { sec };
            continue;
        }
        let Some((k_raw, v_raw)) = s.split_once(':').or_else(|| s.split_once('=')) else {
            continue;
        };
        let k_low = k_raw.trim().to_ascii_lowercase();
        let v_clean = v_raw.trim();
        if (k_low == "password" || is_secret_value_signature(v_clean))
            && !v_clean.is_empty()
            && !is_placeholder_secret_val(v_clean)
        {
            e.push((format!("PYPIRC_{section}_PASSWORD"), v_clean.to_string()));
        }
    }
    (e, Vec::new(), 0)
}

pub(crate) fn parse_netrc_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, usize) {
    let mut e = Vec::new();
    let mut machine = "DEFAULT".to_string();
    let no_comments: String = content
        .trim_start_matches('\u{feff}')
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join(" ");
    let toks: Vec<&str> = no_comments.split_whitespace().collect();
    let mut i = 0usize;
    while i < toks.len() {
        match toks[i].to_ascii_lowercase().as_str() {
            "default" => {
                machine = "DEFAULT".to_string();
                i += 1;
            }
            "machine" if i + 1 < toks.len() => {
                machine = norm_yaml_key_segment(toks[i + 1]);
                i += 2;
            }
            "password" if i + 1 < toks.len() => {
                let pw = toks[i + 1].trim();
                if !pw.is_empty() && !is_placeholder_secret_val(pw) {
                    e.push((format!("NETRC_{machine}_PASSWORD"), pw.to_string()));
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    (e, Vec::new(), 0)
}

pub(crate) fn parse_git_credentials_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, usize) {
    let mut e = Vec::new();
    for raw_ln in content.trim_start_matches('\u{feff}').lines() {
        let s = raw_ln.trim();
        if s.is_empty() || s.starts_with('#') || !s.contains("://") || !s.contains('@') {
            continue;
        }
        let rest = s.split_once("://").map(|(_, r)| r).unwrap_or("");
        let Some((userinfo, host_and_path)) = rest.split_once('@') else {
            continue;
        };
        let Some((_, pw)) = userinfo.split_once(':') else {
            continue;
        };
        let host = host_and_path.split('/').next().unwrap_or("GIT");
        let host_norm = norm_yaml_key_segment(host);
        if !pw.is_empty() && !is_placeholder_secret_val(pw) {
            e.push((format!("GIT_CRED_{host_norm}_PASSWORD"), pw.to_string()));
        }
    }
    (e, Vec::new(), 0)
}

pub(crate) fn parse_aws_credentials_entries(content: &str) -> (Vec<(String, String)>, Vec<String>, usize) {
    let mut entries = Vec::new();
    let mut section = "DEFAULT".to_string();
    for raw_line in content.trim_start_matches('\u{feff}').lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let clean_sec = norm_yaml_key_segment(&trimmed[1..trimmed.len() - 1]);
            section = if clean_sec.is_empty() { "DEFAULT".to_string() } else { clean_sec };
            continue;
        }
        let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
            continue;
        };
        let k_up = norm_yaml_key_segment(raw_k);
        let v_clean = raw_v.trim().to_string();
        if v_clean.is_empty() || !(k_up.contains("KEY") || k_up.contains("TOKEN") || k_up.contains("SECRET")) {
            continue;
        }
        let full_key = if section == "DEFAULT" {
            k_up
        } else {
            format!("AWS_{section}_{k_up}")
        };
        entries.push((full_key, v_clean));
    }
    (entries, Vec::new(), 0)
}
