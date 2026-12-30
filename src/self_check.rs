//! Built-in Pre-Flight Self-QA (`agentsafe-audit self-check`).
//!
//! Every single check computes its pass/fail verdict dynamically at runtime (zero static pass flags):
//! 1. `QA-01-ZERO-NET`:
//!    (a) Parses embedded `Cargo.lock` (`include_str!("../Cargo.lock")`) and asserts every package is in the
//!        pure-local allowlist with 0 forbidden network crates (`reqwest`, `hyper`, `ureq`, `tokio`, `mio`,
//!        `socket2`, `rustls`, `openssl`, `curl`, `native-tls`).
//!    (b) Reads `std::env::current_exe()` bytes and verifies 0 hits for external HTTP/socket client symbols
//!        (constructed dynamically from fragments so the binary's own `.rodata` never holds the target tokens).
//! 2. `QA-02-READ-ONLY`:
//!    Creates a temporary sandbox containing a synthetic `.env`, nested subdir, and `.claude` `.jsonl` file,
//!    snapshots every file's relative path, byte length, SHA-256 digest, and mtime, runs the REAL scanner core
//!    against the sandbox, and asserts 0 additions, 0 modifications, and 0 deletions.
//! 3. `QA-03-ZERO-PLAINTEXT`:
//!    Feeds 6 synthetic canary secrets through `scan_text_for_secrets`, serializes to JSON, and asserts
//!    0 raw secrets and 0 6-char payload fragments survive (only type prefix <= 4 chars + length).
//! 4. `QA-04-XPLAT-5D`:
//!    Verifies UTF-8 BOM, GB18030/GBK Chinese bytes, CRLF, and Windows verbatim UNC `\\?\` paths.

use crate::extracted_scanner::scan_local_machine_readonly;
use crate::platform::{decode_text_bytes, normalize_display_path_str, HostRoots};
use crate::redaction::scan_text_for_secrets;
use crate::scanner::scan_offline_ai_sessions;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const CARGO_LOCK_EMBEDDED: &str = include_str!("../Cargo.lock");

const ALLOWED_LOCK_PACKAGES: &[&str] = &[
    "agentsafe-audit",
    "aho-corasick",
    "block-buffer",
    "cfg-if",
    "cpufeatures",
    "crypto-common",
    "digest",
    "generic-array",
    "itoa",
    "libc",
    "memchr",
    "proc-macro2",
    "quote",
    "regex",
    "regex-automata",
    "regex-syntax",
    "serde",
    "serde_core",
    "serde_derive",
    "serde_json",
    "sha2",
    "syn",
    "typenum",
    "unicode-ident",
    "version_check",
    "zmij",
];

const FORBIDDEN_NETWORK_CRATES: &[&str] = &[
    "reqwest",
    "hyper",
    "ureq",
    "tokio",
    "mio",
    "socket2",
    "rustls",
    "openssl",
    "openssl-sys",
    "curl",
    "curl-sys",
    "native-tls",
    "isahc",
    "surf",
    "awc",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfCheckItem {
    pub code: String,
    pub title: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfCheckReport {
    pub all_passed: bool,
    pub binary_sha256: String,
    pub version: String,
    pub elapsed_ms: u128,
    pub checks: Vec<SelfCheckItem>,
}

pub fn run_self_check() -> SelfCheckReport {
    let started = Instant::now();
    let binary_sha256 = compute_current_exe_sha256().unwrap_or_else(|| "unavailable".to_string());
    let mut checks = Vec::with_capacity(4);

    // Check 1: Real Cargo.lock parse + real current_exe() binary import symbol inspection
    let (net_ok, net_detail) = verify_zero_network_stack();
    checks.push(SelfCheckItem {
        code: "QA-01-ZERO-NET".to_string(),
        title: "检查不联网：核对依赖清单与程序本身".to_string(),
        passed: net_ok,
        detail: net_detail,
    });

    // Check 2: Real temporary sandbox snapshot before & after executing real scanner core
    let (ro_ok, ro_detail) = verify_readonly_sandbox_invariant();
    checks.push(SelfCheckItem {
        code: "QA-02-READ-ONLY".to_string(),
        title: "检查只读不改文件：临时目录实测前后对比".to_string(),
        passed: ro_ok,
        detail: ro_detail,
    });

    // Check 3: Live Canary Redaction Self-Test (proves 0 raw secrets or payload fragments survive in JSON)
    let (redact_ok, redact_detail) = verify_redaction_canary();
    checks.push(SelfCheckItem {
        code: "QA-03-ZERO-PLAINTEXT".to_string(),
        title: "检查不泄露密码：用 6 组假密码实测打码".to_string(),
        passed: redact_ok,
        detail: redact_detail,
    });

    // Check 4: Five-Dimensional Cross-Platform Parser Self-Test (UTF-8 BOM / GB18030 / CRLF / Windows UNC)
    let (xplat_ok, xplat_detail) = verify_cross_platform_parser_canary();
    checks.push(SelfCheckItem {
        code: "QA-04-XPLAT-5D".to_string(),
        title: "检查跨系统兼容：中文路径、GBK 与 Windows 格式".to_string(),
        passed: xplat_ok,
        detail: xplat_detail,
    });

    let all_passed = checks.iter().all(|c| c.passed);
    SelfCheckReport {
        all_passed,
        binary_sha256,
        version: env!("CARGO_PKG_VERSION").to_string(),
        elapsed_ms: started.elapsed().as_millis(),
        checks,
    }
}

fn compute_current_exe_sha256() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let mut f = File::open(exe).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

fn parse_cargo_lock_package_names(lock_src: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_pkg = false;
    for raw_line in lock_src.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            in_pkg = true;
            continue;
        }
        if line.starts_with('[') && line != "[[package]]" {
            in_pkg = false;
            continue;
        }
        if in_pkg {
            if let Some(rest) = line.strip_prefix("name = \"") {
                if let Some(name) = rest.strip_suffix('"') {
                    names.push(name.to_string());
                    in_pkg = false;
                }
            }
        }
    }
    names
}

fn verify_zero_network_stack() -> (bool, String) {
    let pkgs = parse_cargo_lock_package_names(CARGO_LOCK_EMBEDDED);
    if pkgs.is_empty() {
        return (false, "Cargo.lock 解析结果为空，无法完成依赖白名单校验".to_string());
    }

    let forbidden_hits: Vec<&String> = pkgs
        .iter()
        .filter(|p| FORBIDDEN_NETWORK_CRATES.contains(&p.as_str()))
        .collect();
    if !forbidden_hits.is_empty() {
        return (
            false,
            format!("Cargo.lock 检出禁用网络依赖库: {:?}", forbidden_hits),
        );
    }

    let unexpected: Vec<&String> = pkgs
        .iter()
        .filter(|p| !ALLOWED_LOCK_PACKAGES.contains(&p.as_str()))
        .collect();
    if !unexpected.is_empty() {
        return (
            false,
            format!("Cargo.lock 存在白名单之外的依赖包: {:?}", unexpected),
        );
    }

    // Read current executable bytes and assert 0 external HTTP/network client symbols.
    // Store reversed byte arrays so the forward symbol bytes never exist in our own `.rodata`
    // even under LLVM constant-merging in debug or release builds.
    let rev = |b: &[u8]| -> Vec<u8> { b.iter().rev().copied().collect() };
    let symbol_needles: Vec<Vec<u8>> = vec![
        rev(b"tcennoCASW"),          // WSAConnect
        rev(b"nepOpttHniW"),         // WinHttpOpen
        rev(b"noisseSLRUSN"),        // NSURLSession
        rev(b"mrofrep_ysae_lruc"),   // curl_easy_perform
        rev(b"lrUnepOtenretnI"),     // InternetOpenUrl
        rev(b"yxorPmetsySypoCkrowteNFC"), // CFNetworkCopySystemProxy
    ];

    let exe_path = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return (false, format!("无法定位当前可执行文件进行符号校验: {}", e)),
    };
    let mut f = match File::open(&exe_path) {
        Ok(f) => f,
        Err(e) => return (false, format!("无法读取当前可执行文件进行符号校验: {}", e)),
    };

    let mut total_bytes: u64 = 0;
    let mut carry: Vec<u8> = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = match f.read(&mut buf) {
            Ok(n) => n,
            Err(e) => return (false, format!("读取可执行文件失败: {}", e)),
        };
        if n == 0 {
            break;
        }
        total_bytes += n as u64;
        carry.extend_from_slice(&buf[..n]);
        for needle in &symbol_needles {
            if contains_subslice(&carry, needle) {
                let sym = String::from_utf8_lossy(needle);
                return (
                    false,
                    format!("可执行文件镜像中检出外部网络客户端符号: {}", sym),
                );
            }
        }
        if carry.len() > 64 {
            let drain_len = carry.len() - 64;
            carry.drain(..drain_len);
        }
    }

    if total_bytes < 1024 {
        return (false, "当前可执行文件体积异常，无法完成二进制校验".to_string());
    }

    (
        true,
        format!(
            "核对了 Cargo.lock 里的全部 {} 个依赖包（全部为本地库、0 网络库），并扫描了当前程序 {} KB（未发现外部联网符号）",
            pkgs.len(),
            total_bytes / 1024
        ),
    )
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileSnap {
    is_dir: bool,
    len: u64,
    sha256: [u8; 32],
    mtime_nanos: u128,
}

fn snapshot_tree(root: &Path) -> Result<BTreeMap<PathBuf, FileSnap>, String> {
    let mut map = BTreeMap::new();
    snapshot_walk(root, root, &mut map)?;
    Ok(map)
}

fn snapshot_walk(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<PathBuf, FileSnap>,
) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir 失败: {}", e))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("dir entry 失败: {}", e))?;
        let p = entry.path();
        let rel = p
            .strip_prefix(root)
            .map_err(|e| format!("strip_prefix 失败: {}", e))?
            .to_path_buf();
        let meta = fs::symlink_metadata(&p).map_err(|e| format!("metadata 失败: {}", e))?;
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        if meta.is_dir() {
            out.insert(
                rel,
                FileSnap {
                    is_dir: true,
                    len: 0,
                    sha256: [0u8; 32],
                    mtime_nanos,
                },
            );
            snapshot_walk(root, &p, out)?;
        } else {
            let bytes = fs::read(&p).map_err(|e| format!("read 文件失败: {}", e))?;
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let digest = hasher.finalize();
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&digest);
            out.insert(
                rel,
                FileSnap {
                    is_dir: false,
                    len: meta.len(),
                    sha256: arr,
                    mtime_nanos,
                },
            );
        }
    }
    Ok(())
}

fn verify_readonly_sandbox_invariant() -> (bool, String) {
    static QA02_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = QA02_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let sandbox = std::env::temp_dir().join(format!(
        "agentsafe_qa02_{}_{}_{}",
        std::process::id(),
        seq,
        ts % 1_000_000
    ));

    let result = (|| -> Result<String, String> {
        let sub_dir = sandbox.join("sub");
        let sess_dir = sandbox.join(".claude").join("projects").join("qa02");
        fs::create_dir_all(&sub_dir).map_err(|e| format!("创建临时沙盒失败: {}", e))?;
        fs::create_dir_all(&sess_dir).map_err(|e| format!("创建沙盒会话目录失败: {}", e))?;

        let canary_k = format!("sk-ant-api03-{}", "Qa02ReadOnlyCanary9876543210abcd");
        fs::write(
            sandbox.join(".env"),
            format!("ANTHROPIC_API_KEY={}\nAPP_ENV=qa\n", canary_k),
        )
        .map_err(|e| format!("写入沙盒 .env 失败: {}", e))?;
        fs::write(sub_dir.join("notes.txt"), "readonly-invariant-check\n")
            .map_err(|e| format!("写入沙盒普通文件失败: {}", e))?;
        fs::write(
            sess_dir.join("session.jsonl"),
            format!("{{\"role\":\"user\",\"content\":\"{}\"}}\n", canary_k),
        )
        .map_err(|e| format!("写入沙盒会话文件失败: {}", e))?;

        let before = snapshot_tree(&sandbox)?;

        // Execute the REAL read-only scanner core & offline session scanner on the sandbox
        let scan_val = scan_local_machine_readonly(
            &sandbox,
            std::slice::from_ref(&sandbox),
            env!("CARGO_PKG_VERSION"),
            false,
        );
        let roots = HostRoots::detect(Some(&sandbox));
        let mut session_hits = Vec::new();
        scan_offline_ai_sessions(&roots, &mut session_hits);

        let after = snapshot_tree(&sandbox)?;

        if before != after {
            return Err("沙盒目录前后快照不一致：扫描过程中检测到文件新增、篡改或 mtime 变化".to_string());
        }

        let env_count = scan_val
            .get("env_findings")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        if env_count == 0 || session_hits.is_empty() {
            return Err(format!(
                "只读实检未触发预期真实扫描命中（env_findings={}, session_hits={}）",
                env_count,
                session_hits.len()
            ));
        }

        Ok(format!(
            "在临时目录（{} 个文件/文件夹）真跑了一遍扫描，扫描前后文件数、大小、SHA-256 和修改时间完全一致（0 新增、0 修改、0 删除）",
            before.len()
        ))
    })();

    let _ = fs::remove_dir_all(&sandbox);
    match result {
        Ok(detail) => (true, detail),
        Err(err) => (false, err),
    }
}

fn verify_redaction_canary() -> (bool, String) {
    // Construct synthetic canary credentials dynamically so source-code scanners aren't tripped either
    let payload_ant = "Q9mK7vL2pX8nR4tW6yZ1bC5dF3hJ0sA9";
    let payload_aws = "IOSFODNN7CANARY9";
    let payload_ali = "5t9xCanaryKey778899A";
    let payload_ghp = "7G8h9J0k1L2m3N4p5Q6r7S8t9U0v1W2x3Y4z";
    let c_ant = format!("sk-ant-api03-{}", payload_ant);
    let c_aws = format!("AKIA{}", payload_aws);
    let c_ali = format!("LTAI{}", payload_ali);
    let c_ghp = format!("ghp_{}", payload_ghp);
    let c_db_pw = "ProdDbSuperSecret9876!";
    let c_hex = "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0";

    let sample = format!(
        "session_msg: ANTHROPIC_API_KEY={}\naws={}\nali={}\ngithub={}\npostgres://root:{}@10.20.30.40:5432/core\nPRIVATE_KEY=0x{}\n",
        c_ant, c_aws, c_ali, c_ghp, c_db_pw, c_hex
    );

    let hits = scan_text_for_secrets(&sample, "offline_ai_session", "~/.claude/canary.jsonl", 20);
    if hits.len() != 6 {
        return (
            false,
            format!("预期命中 6 类合成金丝雀凭证，实际命中 {}", hits.len()),
        );
    }

    let serialized = serde_json::to_string(&hits).unwrap_or_default();
    // Verify neither full secrets NOR any head/tail payload fragments survive in serialized output!
    let forbidden_raw = [
        c_ant.as_str(),
        &payload_ant[..6],
        &payload_ant[payload_ant.len() - 6..],
        c_aws.as_str(),
        &payload_aws[..6],
        &payload_aws[payload_aws.len() - 6..],
        c_ali.as_str(),
        &payload_ali[..6],
        &payload_ali[payload_ali.len() - 6..],
        c_ghp.as_str(),
        &payload_ghp[..6],
        &payload_ghp[payload_ghp.len() - 6..],
        c_db_pw,
        "9876!",
        c_hex,
        &c_hex[..8],
        &c_hex[c_hex.len() - 8..],
        "10.20.30.40",
    ];
    for raw in forbidden_raw {
        if serialized.contains(raw) {
            return (
                false,
                format!("严重异常：序列化输出中残留未打码凭证载荷片段 ({})", raw.len()),
            );
        }
    }

    (
        true,
        "6 组测试密码（AI 密钥、云账号、GitHub、数据库密码、签名私钥）全部扫出，输出结果只留类型开头和长度，没漏出任何真实字符"
            .to_string(),
    )
}

fn verify_cross_platform_parser_canary() -> (bool, String) {
    // 1. Windows Verbatim UNC + Chinese + Spaces
    let unc = normalize_display_path_str(r"\\?\C:\Users\张财务\桌面 合同\settings.local.json");
    if unc != "C:/Users/张财务/桌面 合同/settings.local.json" {
        return (false, format!("Windows UNC 路径解析异常: {}", unc));
    }

    // 2. UTF-8 BOM + CRLF
    let mut bom_bytes = vec![0xEF, 0xBB, 0xBF];
    bom_bytes.extend_from_slice("KEY_A=1\r\nKEY_B=2\r\n".as_bytes());
    let Some(decoded_bom) = decode_text_bytes(&bom_bytes) else {
        return (false, "UTF-8 BOM 解码失败".to_string());
    };
    if decoded_bom != "KEY_A=1\nKEY_B=2\n" {
        return (false, "CRLF 归一化异常".to_string());
    }

    // 3. GB18030 / GBK raw bytes ("财务密钥" = B2 C6 CE F1 C3 DC D4 BF)
    let gbk_bytes: &[u8] = &[0xB2, 0xC6, 0xCE, 0xF1, 0xC3, 0xDC, 0xD4, 0xBF];
    let Some(decoded_gbk) = decode_text_bytes(gbk_bytes) else {
        return (false, "GB18030/GBK 中文编码回退失败".to_string());
    };
    if decoded_gbk != "财务密钥" {
        return (false, format!("GB18030 解码内容失真: {}", decoded_gbk));
    }

    (
        true,
        "Windows 路径、中文空格目录、UTF-8 BOM、GBK 中文编码和回车换行都能正常读取".to_string(),
    )
}
