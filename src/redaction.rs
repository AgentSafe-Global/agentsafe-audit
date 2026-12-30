//! Strict secret detection & redacted fingerprint engine.
//!
//! DESIGN INVARIANT:
//! Matched secret payloads are NEVER stored in output structs, logs, JSON, or HTML strings.
//! Every hit is immediately reduced at match time to:
//!   `masked_preview` (public type prefix <= 4 chars + `****[len=N]`, zero payload chars)
//!   + `secret_hash8` (8-hex-char SHA-256 keyed with an ephemeral per-run random salt).

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedactedSecretHit {
    pub rule_id: String,
    pub secret_kind: String,
    pub severity: String,
    /// Where it was found: `offline_ai_session`, `agent_config`, `ssh_private_key`, `cloud_credential`, `workspace_env`
    pub carrier: String,
    pub location_masked: String,
    pub line: usize,
    /// Strictly masked preview (public type identifier <= 4 chars + length only, e.g. `sk-****[len=45]`)
    pub masked_preview: String,
    /// Ephemeral per-run salted 8-hex-char SHA-256 digest for in-run duplicate correlation without offline brute-forceability
    pub secret_hash8: String,
}

struct SecretPattern {
    rule_id: &'static str,
    kind: &'static str,
    severity: &'static str,
    regex: Regex,
    capture_group: usize,
    is_pem_or_uri: Option<&'static str>,
}

fn compiled_patterns() -> &'static Vec<SecretPattern> {
    static PATTERNS: OnceLock<Vec<SecretPattern>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            SecretPattern {
                rule_id: "KEY-PEM-01",
                kind: "PEM / OpenSSH 私钥块",
                severity: "CRITICAL",
                regex: Regex::new(r"-----BEGIN ((?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY)-----")
                    .expect("valid regex"),
                capture_group: 0,
                is_pem_or_uri: Some("PEM"),
            },
            SecretPattern {
                rule_id: "KEY-AI-ANTHROPIC",
                kind: "Anthropic Claude API 密钥",
                severity: "CRITICAL",
                regex: Regex::new(r"\b(sk-ant-(?:api\d{2}-)?[A-Za-z0-9\-_]{20,})\b")
                    .expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: None,
            },
            SecretPattern {
                rule_id: "KEY-AI-OPENAI",
                kind: "OpenAI / 兼容大模型 API 密钥",
                severity: "HIGH",
                regex: Regex::new(
                    r"\b(sk-(?:proj-|svcacct-|live-)?[A-Za-z0-9\-_]{24,})\b",
                )
                .expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: None,
            },
            SecretPattern {
                rule_id: "KEY-CLOUD-AWS",
                kind: "AWS 访问密钥 (AKIA/ASIA)",
                severity: "CRITICAL",
                regex: Regex::new(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b").expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: None,
            },
            SecretPattern {
                rule_id: "KEY-CLOUD-ALIYUN",
                kind: "阿里云 AccessKey (LTAI)",
                severity: "CRITICAL",
                regex: Regex::new(r"\b(LTAI[A-Za-z0-9]{12,24})\b").expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: None,
            },
            SecretPattern {
                rule_id: "KEY-CLOUD-TENCENT",
                kind: "腾讯云 SecretId (AKID)",
                severity: "CRITICAL",
                regex: Regex::new(r"\b(AKID[A-Za-z0-9]{16,36})\b").expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: None,
            },
            SecretPattern {
                rule_id: "KEY-CLOUD-GCP",
                kind: "Google Cloud / Gemini API 密钥",
                severity: "HIGH",
                regex: Regex::new(r"\b(AIza[0-9A-Za-z\-_]{35})\b").expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: None,
            },
            SecretPattern {
                rule_id: "KEY-DEV-GITHUB",
                kind: "GitHub 个人访问令牌 (PAT)",
                severity: "CRITICAL",
                regex: Regex::new(
                    r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{35,})\b",
                )
                .expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: None,
            },
            SecretPattern {
                rule_id: "KEY-DEV-GITLAB",
                kind: "GitLab 访问令牌 / 包管理令牌",
                severity: "HIGH",
                regex: Regex::new(r"\b(glpat-[A-Za-z0-9\-_]{20,}|npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{28,})\b")
                    .expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: None,
            },
            SecretPattern {
                rule_id: "KEY-WEB3-HEX64",
                kind: "签名私钥 / 钱包 64 位十六进制私钥",
                severity: "CRITICAL",
                regex: Regex::new(
                    r#"(?i)(?:private[_\-]?key|signing[_\-]?key|wallet[_\-]?key|deployer[_\-]?key)\s*[:=]\s*["']?(0x[0-9a-fA-F]{64}|[0-9a-fA-F]{64})["']?"#,
                )
                .expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: None,
            },
            SecretPattern {
                rule_id: "KEY-DB-URI",
                kind: "含明文口令的数据库 / 中间件连接串",
                severity: "CRITICAL",
                regex: Regex::new(
                    r#"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s"'`]+:([^@/\s"'`]{4,})@[^/\s"'`]+)"#,
                )
                .expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: Some("URI"),
            },
            SecretPattern {
                rule_id: "KEY-ENV-GENERIC",
                kind: "配置明文高危密钥赋值",
                severity: "HIGH",
                regex: Regex::new(
                    r#"(?i)\b(?:api[_\-]?key|secret[_\-]?key|access[_\-]?secret|client[_\-]?secret|auth[_\-]?token|bot[_\-]?token)\s*[:=]\s*["']?([A-Za-z0-9/\+=_\-]{20,})["']?"#,
                )
                .expect("valid regex"),
                capture_group: 1,
                is_pem_or_uri: None,
            },
        ]
    })
}

fn per_run_hash_salt() -> &'static [u8; 16] {
    static SALT: OnceLock<[u8; 16]> = OnceLock::new();
    SALT.get_or_init(crate::core_shim::generate_ephemeral_salt_16)
}

pub fn hash8(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"agentsafe-audit-v2:");
    hasher.update(per_run_hash_salt());
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

pub fn is_likely_placeholder(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    if lower.len() < 8 {
        return true;
    }
    const PLACEHOLDERS: &[&str] = &[
        "your_",
        "your-",
        "<your",
        "changeme",
        "change_me",
        "example",
        "placeholder",
        "xxxx",
        "000000000000",
        "111111111111",
        "12345678",
        "abcdef012345",
        "dummy",
        "mock_",
        "test_key",
        "sample_",
        "replace_me",
        "todo_",
        "redacted",
        "****",
        "${",
    ];
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return true;
    }
    // Reject low-variety repeated character strings like `aaaaaaaaaaaaaaaaaaaaaaaa`
    let mut chars: Vec<char> = lower.chars().collect();
    chars.sort_unstable();
    chars.dedup();
    chars.len() <= 4
}

/// Strictly mask a secret value so ONLY a known public type prefix (at most 3-4 chars, e.g. `sk-`, `AKIA`)
/// and total character length are retained; zero random payload head/tail characters are ever exposed.
pub fn mask_secret_value(raw: &str, special_mode: Option<&str>) -> String {
    match special_mode {
        Some("PEM") => "PEM:PRIVATE_KEY_HEADER[REDACTED]".to_string(),
        Some("URI") => {
            let proto = raw.split("://").next().unwrap_or("db");
            format!("{}://****:****@[REDACTED_HOST]", proto)
        }
        _ => {
            let n = raw.chars().count();
            const KNOWN_PUBLIC_PREFIXES: &[(&str, &str)] = &[
                ("sk-", "sk-"),
                ("AKIA", "AKIA"),
                ("ASIA", "ASIA"),
                ("LTAI", "LTAI"),
                ("AKID", "AKID"),
                ("AIza", "AIza"),
                ("ghp_", "ghp_"),
                ("gho_", "gho_"),
                ("ghu_", "ghu_"),
                ("ghs_", "ghs_"),
                ("ghr_", "ghr_"),
                ("github_pat_", "ghp_"),
                ("glpat-", "glp-"),
                ("npm_", "npm_"),
                ("hf_", "hf_"),
                ("0x", "0x"),
            ];
            for (match_pfx, display_pfx) in KNOWN_PUBLIC_PREFIXES {
                if raw.starts_with(match_pfx) {
                    return format!("{}****[len={}]", display_pfx, n);
                }
            }
            format!("****[len={}]", n)
        }
    }
}

/// Scan multiline text in memory and return strictly redacted secret hits (capped per file to avoid flood).
pub fn scan_text_for_secrets(
    text: &str,
    carrier: &str,
    location_masked: &str,
    max_hits_per_file: usize,
) -> Vec<RedactedSecretHit> {
    let mut hits = Vec::new();
    let patterns = compiled_patterns();

    for (idx, line) in text.lines().enumerate() {
        if hits.len() >= max_hits_per_file {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.len() > 32_768 {
            continue;
        }
        // Skip pure comment lines in `.env` / shell configs (still scan JSONL transcripts!)
        if carrier == "workspace_env" && trimmed.starts_with('#') {
            continue;
        }

        let mut matched_spans: Vec<(usize, usize)> = Vec::new();
        for pat in patterns {
            if hits.len() >= max_hits_per_file {
                break;
            }
            for caps in pat.regex.captures_iter(trimmed) {
                if hits.len() >= max_hits_per_file {
                    break;
                }
                let Some(m) = caps.get(pat.capture_group) else {
                    continue;
                };
                let span = (m.start(), m.end());
                if matched_spans
                    .iter()
                    .any(|&(s, e)| span.0 < e && span.1 > s)
                {
                    continue;
                }
                let candidate = m.as_str();

                if pat.is_pem_or_uri == Some("URI") {
                    if let Some(pw) = caps.get(2) {
                        if is_likely_placeholder(pw.as_str()) {
                            continue;
                        }
                    }
                } else if pat.is_pem_or_uri != Some("PEM") && is_likely_placeholder(candidate) {
                    continue;
                }

                matched_spans.push(span);
                let h8 = if pat.is_pem_or_uri == Some("PEM") {
                    hash8(&format!("{}:{}:{}", location_masked, idx + 1, candidate))
                } else {
                    hash8(candidate)
                };

                let masked = mask_secret_value(candidate, pat.is_pem_or_uri);
                hits.push(RedactedSecretHit {
                    rule_id: pat.rule_id.to_string(),
                    secret_kind: pat.kind.to_string(),
                    severity: pat.severity.to_string(),
                    carrier: carrier.to_string(),
                    location_masked: location_masked.to_string(),
                    line: idx + 1,
                    masked_preview: masked,
                    secret_hash8: h8,
                });
            }
        }
    }
    hits
}

/// Inspect an SSH private key file (`~/.ssh/id_*`, `*.pem`, `*.key`) using a bounded 512-byte header read.
/// Determines whether it is an **unencrypted** private key (no passphrase -> any local Agent can use it immediately!)
/// vs passphrase-protected encrypted private key, without keeping key material in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshKeyPosture {
    NotPrivateKey,
    EncryptedPrivateKey,
    UnencryptedPrivateKey,
}

pub fn inspect_ssh_private_key_posture(path: &Path) -> SshKeyPosture {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
        return SshKeyPosture::NotPrivateKey;
    };
    if name.ends_with(".pub")
        || name.ends_with(".bak")
        || name.ends_with(".old")
        || name.starts_with("known_hosts")
        || name.starts_with("authorized_keys")
        || name == "config"
        || name.starts_with("agent.")
    {
        return SshKeyPosture::NotPrivateKey;
    }

    let Ok(mut f) = File::open(path) else {
        return SshKeyPosture::NotPrivateKey;
    };
    let mut header = [0u8; 768];
    let Ok(n) = f.read(&mut header) else {
        return SshKeyPosture::NotPrivateKey;
    };
    if n < 32 {
        return SshKeyPosture::NotPrivateKey;
    }
    let text = String::from_utf8_lossy(&header[..n]);
    if !text.contains("-----BEGIN ") || !text.contains("PRIVATE KEY-----") {
        return SshKeyPosture::NotPrivateKey;
    }
    if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") || text.contains("Proc-Type: 4,ENCRYPTED") {
        return SshKeyPosture::EncryptedPrivateKey;
    }

    // OpenSSH format (`-----BEGIN OPENSSH PRIVATE KEY-----`): decode first base64 body chunk to inspect ciphername!
    if text.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
        let b64_body: String = text
            .lines()
            .skip_while(|l| !l.contains("-----BEGIN OPENSSH PRIVATE KEY-----"))
            .skip(1)
            .take_while(|l| !l.contains("-----END"))
            .take(3)
            .map(|l| l.trim())
            .collect();
        if let Some(decoded) = decode_base64_prefix(&b64_body, 64) {
            // Layout: "openssh-key-v1\0" (15 bytes) + u32 ciphername_len + ciphername_bytes
            const MAGIC: &[u8] = b"openssh-key-v1\0";
            if decoded.starts_with(MAGIC) && decoded.len() >= MAGIC.len() + 8 {
                let len_bytes = &decoded[MAGIC.len()..MAGIC.len() + 4];
                let cipher_len = u32::from_be_bytes([
                    len_bytes[0],
                    len_bytes[1],
                    len_bytes[2],
                    len_bytes[3],
                ]) as usize;
                let c_start = MAGIC.len() + 4;
                if cipher_len > 0 && decoded.len() >= c_start + cipher_len {
                    let cipher = &decoded[c_start..c_start + cipher_len];
                    if cipher == b"none" {
                        return SshKeyPosture::UnencryptedPrivateKey;
                    } else {
                        return SshKeyPosture::EncryptedPrivateKey;
                    }
                }
            }
        }
    }

    // Classic PKCS#1 / SEC1 (`BEGIN RSA PRIVATE KEY` without `Proc-Type: 4,ENCRYPTED`) is unencrypted!
    SshKeyPosture::UnencryptedPrivateKey
}

fn decode_base64_prefix(input: &str, max_out: usize) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .take(max_out * 2)
        .collect();
    let mut out = Vec::with_capacity(max_out);
    for chunk in clean.chunks(4) {
        if chunk.len() < 4 || out.len() >= max_out {
            break;
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}
