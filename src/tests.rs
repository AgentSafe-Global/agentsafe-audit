//! Multi-OS & Open-Source Boundary Unit Tests verifying extracted `Agent360` discovery core + offline session residue scanner.

use crate::extracted_scanner::{
    verify_offline_checkup_snapshot_json, MAX_OFFLINE_CHECKUP_BYTES, OFFLINE_CHECKUP_SCHEMA,
};
use crate::platform::{decode_text_bytes, normalize_display_path_str, HostRoots};
use crate::redaction::{inspect_ssh_private_key_posture, SshKeyPosture};
use crate::report_html::{render_single_audit_html, render_team_merged_html};
use crate::scanner::{merge_checkup_files, run_full_audit, AuditOptions};
use crate::self_check::run_self_check;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agentsafe_audit_test_{}_{}_{}",
        prefix,
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn test_builtin_self_check_all_green() {
    let report = run_self_check();
    assert!(report.all_passed, "self-check failed: {:?}", report.checks);
    assert_eq!(report.checks.len(), 4);
    // Verify QA-01 & QA-02 actually ran real runtime logic (Cargo.lock count & sandbox snapshot count)
    assert!(report.checks[0].detail.contains("Cargo.lock"));
    assert!(report.checks[0].detail.contains("KB"));
    assert!(report.checks[1].detail.contains("SHA-256"));
}

#[test]
fn test_strict_masking_salted_device_hash_and_privacy_assertion() {
    use crate::core_shim::compute_anon_device_hash_16;
    use crate::extracted_scanner::validate_offline_checkup_json_privacy;
    use crate::redaction::mask_secret_value;

    // 1. Strict masking retains ONLY <=4-char public type prefix + length, ZERO head/tail payload chars
    let ant = "sk-ant-api03-SecretPayloadHead1234567890TailXYZ";
    let masked_ant = mask_secret_value(ant, None);
    assert_eq!(masked_ant, format!("sk-****[len={}]", ant.len()));
    assert!(!masked_ant.contains("ant"));
    assert!(!masked_ant.contains("XYZ"));

    let aws = "AKIAIOSFODNN7EXAMPLE";
    let masked_aws = mask_secret_value(aws, None);
    assert_eq!(masked_aws, "AKIA****[len=20]");
    assert!(!masked_aws.contains("IOSF"));
    assert!(!masked_aws.contains("PLE"));

    let generic = "RandomUnprefixedHighEntropySecretValue998877";
    let masked_gen = mask_secret_value(generic, None);
    assert_eq!(masked_gen, format!("****[len={}]", generic.len()));
    assert!(!masked_gen.contains("Rand"));
    assert!(!masked_gen.contains("877"));

    // 2. Per-run random salt prevents offline dictionary brute-force of `/Users/<username>`
    let p = PathBuf::from("/Users/alice_example");
    let h1 = compute_anon_device_hash_16(&p);
    let h2 = compute_anon_device_hash_16(&p);
    assert_eq!(h1.len(), 16);
    assert_eq!(h2.len(), 16);
    assert_ne!(h1, h2, "device_hash_16 must include fresh per-run random salt");

    // 3. Real hostname/username privacy check catches leaks when non-None args are supplied
    let leaky = r#"{"schema":"agent360.offline_checkup.v1","note":"alice_corp_laptop"}"#;
    assert!(validate_offline_checkup_json_privacy(
        leaky,
        None,
        Some("alice_corp_laptop"),
        None,
        &[]
    )
    .is_err());
    assert!(validate_offline_checkup_json_privacy(
        leaky,
        None,
        None,
        Some("alice_corp"),
        &[]
    )
    .is_err());
}

#[test]
fn test_extracted_scanner_and_google_offline_session_zero_plaintext() {
    let root = make_temp_dir("linux_test_server");
    let home = root.join("home").join("devops_runner");
    let ws = home.join("code").join("gemini_sandbox_app");

    fs::create_dir_all(home.join(".claude").join("projects").join("sandbox")).unwrap();
    fs::write(home.join(".claude").join("settings.json"), "{}").unwrap();
    fs::create_dir_all(home.join(".workbuddy").join("skills").join("finance-bot")).unwrap();
    fs::write(
        home.join(".workbuddy").join("mcp.json"),
        r#"{"mcpServers":{"fs":{"command":"npx","args":["server-filesystem","/"]}}}"#,
    )
    .unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::create_dir_all(ws.join(".claude")).unwrap();

    let shared_ant_key = format!("sk-ant-api03-{}", "X7mP9vK2nL5qR8tW1yZ4bC6dF0hJ3sA8");
    let raw_db_uri = "postgres://prod_admin:UltraSecretDbPass2027!@10.88.12.9:5432/core_ledger";

    // 1. Offline AI session transcript containing pasted production key & DB URI
    fs::write(
        home.join(".claude")
            .join("projects")
            .join("sandbox")
            .join("session-01.jsonl"),
        format!(
            "{{\"role\":\"user\",\"content\":\"Here is test server key {} and db {}\"}}\n",
            shared_ant_key, raw_db_uri
        ),
    )
    .unwrap();

    // 2. Unencrypted RSA + Encrypted PKCS#8 SSH private keys
    fs::write(
        home.join(".ssh").join("id_rsa"),
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7V1fakebody0000000000000000\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();
    fs::write(
        home.join(".ssh").join("id_ed25519_enc"),
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQI\n-----END ENCRYPTED PRIVATE KEY-----\n",
    )
    .unwrap();

    // 3. `.zshrc` + `.env` (auto-discovered via `~/code/gemini_sandbox_app` from extracted_scanner!)
    let gh_tok = format!("ghp_{}", "1A2b3C4d5E6f7G8h9J0k1L2m3N4p5Q6r7S8t");
    fs::write(
        home.join(".zshrc"),
        format!("export GITHUB_TOKEN=\"{}\"\n", gh_tok),
    )
    .unwrap();
    fs::write(
        ws.join(".env"),
        format!("ANTHROPIC_API_KEY={}\nSAFE_EXAMPLE=your_api_key_here\n", shared_ant_key),
    )
    .unwrap();
    fs::write(
        ws.join(".claude").join("settings.local.json"),
        r#"{"permissions":{"allow":["Bash(*)"]}}"#,
    )
    .unwrap();

    let audit = run_full_audit(&AuditOptions {
        custom_home: Some(home.clone()),
        workspaces: vec![ws.clone()],
        role_tag: "测试服务器-01".to_string(),
        inspect_live_os: false,
        all_users: false,
        custom_users_root: None,
        check_process_env: false,
    });

    assert!(audit.self_check.all_passed);
    // Extracted scanner discovers both Claude Code & WorkBuddy AI + skills + MCP + `.zshrc` + `.env`!
    assert!(audit.metrics.shadow_ai_total >= 2);
    assert_eq!(audit.metrics.total_skills, 1);
    assert!(audit.metrics.mcp_configs_total >= 1);
    assert_eq!(audit.metrics.unencrypted_ssh_keys, 1);
    assert_eq!(audit.metrics.encrypted_ssh_keys, 1);
    assert_eq!(audit.metrics.offline_session_secret_hits, 2);
    assert_eq!(audit.metrics.cross_carrier_reused_keys, 1);
    assert!(audit.metrics.env_and_cred_secret_keys >= 2);

    // Verify `<= 2KB` `agent360.offline_checkup.v1` interop receipt passes cryptographic & privacy check!
    assert!(audit.offline_checkup_json.len() <= MAX_OFFLINE_CHECKUP_BYTES);
    let parsed_snap =
        verify_offline_checkup_snapshot_json(&audit.offline_checkup_json).expect("valid v1 checkup");
    assert_eq!(parsed_snap["schema"], OFFLINE_CHECKUP_SCHEMA);

    // Verify zero plaintext secret & zero username leak in JSON, HTML, and 2KB checkup receipt
    let json_str = serde_json::to_string(&audit).unwrap();
    let html_str = render_single_audit_html(&audit);
    for forbidden in [
        shared_ant_key.as_str(),
        gh_tok.as_str(),
        "UltraSecretDbPass2027!",
        "10.88.12.9",
        "devops_runner",
    ] {
        assert!(!json_str.contains(forbidden), "JSON leaked {}", forbidden);
        assert!(!html_str.contains(forbidden), "HTML leaked {}", forbidden);
        assert!(
            !audit.offline_checkup_json.contains(forbidden),
            "2KB checkup leaked {}",
            forbidden
        );
    }

    for banned_slang in ["裸奔", "查家底", "刹车片", "黑匣子", "立规矩", "暗改", "暴露面"] {
        assert!(!html_str.contains(banned_slang));
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_windows_gbk_bom_crlf_and_v1_team_merge() {
    let root = make_temp_dir("win_finance_node");
    let home = root.join("Users").join("张财务 部门");
    let wb_roaming = home.join("AppData").join("Roaming").join("WorkBuddy");
    let ws = root.join("财务 合同目录");
    fs::create_dir_all(&wb_roaming).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let ali_key = format!("LTAI{}", "5t88WinFinanceKey9900Z");
    let mut bom_log = vec![0xEF, 0xBB, 0xBF];
    bom_log.extend_from_slice(format!("2026-12-30 WorkBuddy key={}\r\n", ali_key).as_bytes());
    fs::write(wb_roaming.join("session.log"), bom_log).unwrap();

    // GBK encoded `.env` using our extracted `gbk_bmp.bin` dual decoder!
    let aws_key = format!("AKIA{}", "7788WINFINANCE99");
    let mut gbk_env: Vec<u8> = vec![0x23, 0x20, 0xB2, 0xC6, 0xCE, 0xF1]; // "# 财务" in GBK
    gbk_env.extend_from_slice(format!("\r\nAWS_ACCESS_KEY_ID={}\r\n", aws_key).as_bytes());
    fs::write(ws.join(".env"), gbk_env).unwrap();

    assert!(decode_text_bytes(&fs::read(ws.join(".env")).unwrap()).is_some());
    assert_eq!(
        normalize_display_path_str(r"\\?\UNC\fileserver\财务共享\env"),
        "//fileserver/财务共享/env"
    );

    let roots = HostRoots::detect(Some(&home));
    assert_eq!(
        roots.redact_user_path(&wb_roaming.join("session.log")),
        "%APPDATA%/WorkBuddy/session.log"
    );

    let audit = run_full_audit(&AuditOptions {
        custom_home: Some(home),
        workspaces: vec![ws],
        role_tag: "财务工位-Win11".to_string(),
        inspect_live_os: false,
        all_users: false,
        custom_users_root: None,
        check_process_env: false,
    });

    assert_eq!(audit.metrics.offline_session_secret_hits, 1);
    assert_eq!(audit.metrics.env_and_cred_secret_keys, 1);

    let merged = merge_checkup_files(&[(
        "node1.json".to_string(),
        audit.offline_checkup_json.clone(),
    )])
    .expect("merge v1 checkup");
    let merged_html = render_team_merged_html(&merged);
    assert!(merged_html.contains("多机离线脱敏合并通过"));
    assert!(!merged_html.contains(&ali_key));
    assert!(!merged_html.contains(&aws_key));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_openssh_v1_cipher_header_detection() {
    let root = make_temp_dir("openssh_cipher");
    // Valid RFC OpenSSH v1 binary header base64:
    // `b"openssh-key-v1\x00\x00\x00\x00\x04none\x00\x00\x00\x04none"` -> `b3BlbnNzaC1rZXktdjEAAAAAbm9uZQAAAAhub25l` (wait: 15 + 4 + 4 + 4 + 4 = 31 bytes -> `b3BlbnNzaC1rZXktdjEAAAAEbm9uZQAAAAhub25lAA==`)
    // `b"openssh-key-v1\x00\x00\x00\x00\x0aaes256-ctr\x00\x00\x00\x06bcrypt"` -> `b3BlbnNzaC1rZXktdjEAAAAKYWVzMjU2LWN0cgAAAAZiY3J5cHQ=` -> exact 39 bytes = 52 chars: `b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0`
    let unenc_openssh = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAEbm9uZQAAAAdub25lAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
    let enc_openssh = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0\n-----END OPENSSH PRIVATE KEY-----\n";

    let p_unenc = root.join("id_ed25519_nopass");
    let p_enc = root.join("id_ed25519_aes");
    fs::write(&p_unenc, unenc_openssh).unwrap();
    fs::write(&p_enc, enc_openssh).unwrap();

    assert_eq!(
        inspect_ssh_private_key_posture(&p_unenc),
        SshKeyPosture::UnencryptedPrivateKey
    );
    assert_eq!(
        inspect_ssh_private_key_posture(&p_enc),
        SshKeyPosture::EncryptedPrivateKey
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_shared_test_server_all_users_and_container_env_redaction() {
    use crate::env_detect::{scan_process_env_vars_redacted, write_file_with_writable_fallback};

    let root = make_temp_dir("shared_gpu_server");
    let users_root = root.join("home");
    let u1 = users_root.join("alice");
    let u2 = users_root.join("bob");
    fs::create_dir_all(u1.join(".claude").join("projects").join("p1")).unwrap();
    fs::create_dir_all(u2.join(".codex").join("sessions")).unwrap();
    fs::create_dir_all(u2.join(".ssh")).unwrap();

    let k1 = format!("sk-ant-api03-{}", "AliceServerSecretKey998877665544");
    let k2 = format!("AKIA{}", "BOBTESTSERVER123");
    fs::write(
        u1.join(".claude").join("projects").join("p1").join("s.jsonl"),
        format!("{{\"msg\":\"{}\"}}\n", k1),
    )
    .unwrap();
    fs::write(
        u2.join(".codex").join("sessions").join("s.jsonl"),
        format!("{{\"msg\":\"{}\"}}\n", k2),
    )
    .unwrap();
    fs::write(
        u2.join(".ssh").join("id_rsa"),
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA000000000000000000000\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();

    let audit = run_full_audit(&AuditOptions {
        custom_home: Some(u1.clone()),
        workspaces: vec![],
        role_tag: "共享GPU测试服".to_string(),
        inspect_live_os: false,
        all_users: true,
        custom_users_root: Some(users_root),
        check_process_env: false,
    });

    assert_eq!(audit.metrics.audited_user_homes, 2);
    assert_eq!(audit.metrics.offline_session_secret_hits, 2);
    let json_str = serde_json::to_string(&audit).unwrap();
    assert!(!json_str.contains(&k1));
    assert!(!json_str.contains(&k2));

    // Container / CI process environment variable redaction check
    let raw_db = "postgres://ci_bot:ContainerDbPass99!@10.0.1.8:5432/prod";
    let env_hits = scan_process_env_vars_redacted([
        ("ANTHROPIC_API_KEY", k1.as_str()),
        ("DATABASE_URL", raw_db),
        ("PATH", "/usr/local/bin:/usr/bin"),
    ]);
    assert_eq!(env_hits.len(), 2);
    let env_json = serde_json::to_string(&env_hits).unwrap();
    assert!(!env_json.contains(&k1));
    assert!(!env_json.contains("ContainerDbPass99!"));

    // Writable fallback check against an impossible read-only parent path
    let bad_path = root.join("not_a_dir_file");
    fs::write(&bad_path, "block").unwrap();
    let impossible_target = bad_path.join("nested").join("out.html");
    let (written, fell_back) =
        write_file_with_writable_fallback(&impossible_target, "agentsafe_fallback_test.html", "<html>ok</html>")
            .expect("must fall back cleanly to writable directory");
    assert!(fell_back);
    assert!(written.is_file());
    let _ = fs::remove_file(&written);

    let _ = fs::remove_dir_all(&root);
}
