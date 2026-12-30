//! Audit Orchestrator powered directly by `extracted_scanner` (90+ AI app/CLI discovery,
//! IDE workspace auto-discovery, 10-format credential parsers, MCP discovery, and
//! `agent360.offline_checkup.v1` <=2KB checkup snapshot/merge engine), plus:
//! - Offline AI Session Transcript Private Key Residue Scanner (Google Christmas Test-Server Blind Spot)
//! - OpenSSH `none` cipher unencrypted vs passphrase-encrypted SSH key inspection
//! - Public OWASP MCP & `settings.local.json` auto-approval / `.gitignore` checks & `0.0.0.0` AI port check

use crate::core_shim::compute_anon_device_hash_16;
use crate::env_detect::{
    detect_runtime_environment, discover_all_server_user_homes, scan_process_env_vars_redacted,
    RuntimeEnvironment,
};
use crate::extracted_scanner::{
    build_offline_checkup_package, classify_sanitized_ai_tool, scan_local_machine_readonly,
    OfflineCheckupSignals,
};
use crate::platform::{read_text_bounded_head_tail, walk_files_bounded, HostRoots};
use crate::redaction::{
    hash8, inspect_ssh_private_key_posture, scan_text_for_secrets, RedactedSecretHit,
    SshKeyPosture,
};
use crate::self_check::{run_self_check, SelfCheckReport};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredAgentView {
    pub name: String,
    pub kind: String,
    pub family_slug: String,
    pub category: String, // "coding" | "office" | "other"
    pub detected_paths_masked: Vec<String>,
    pub offline_session_files: usize,
    pub offline_session_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExposedAiPort {
    pub port: u16,
    pub service_guess: String,
    pub bind_address: String,
    pub is_public_wildcard: bool,
    pub severity: String,
    pub risk_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfigRisk {
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    pub location_masked: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlastRadiusChain {
    pub chain_id: String,
    pub severity: String,
    pub title: String,
    pub evidence_summary: String,
    pub business_impact: String,
    pub immediate_mitigation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditMetrics {
    pub node_anon_id: String,
    pub role_tag: String,
    pub os: String,
    pub arch: String,
    pub env_topology: String,
    pub audited_user_homes: usize,
    pub process_env_secret_hits: usize,
    pub health_score: u32,
    pub risk_grade: String,
    pub shadow_ai_total: usize,
    pub coding_agents_count: usize,
    pub office_agents_count: usize,
    pub other_ai_count: usize,
    pub total_skills: usize,
    pub mcp_configs_total: usize,
    pub auto_workspaces_count: usize,
    pub offline_session_secret_hits: usize,
    pub unencrypted_ssh_keys: usize,
    pub encrypted_ssh_keys: usize,
    pub env_and_cred_files: usize,
    pub env_and_cred_secret_keys: usize,
    pub unignored_sensitive_files: usize,
    pub cross_carrier_reused_keys: usize,
    pub high_risk_agent_configs: usize,
    pub wildcard_exposed_ai_ports: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullAuditReport {
    pub tool_name: String,
    pub tool_version: String,
    pub scanned_at_unix: u64,
    pub elapsed_ms: u128,
    pub self_check: SelfCheckReport,
    pub runtime_env: RuntimeEnvironment,
    pub metrics: AuditMetrics,
    pub shadow_agents: Vec<DiscoveredAgentView>,
    pub exposed_ports: Vec<ExposedAiPort>,
    pub secret_hits: Vec<RedactedSecretHit>,
    pub config_risks: Vec<AgentConfigRisk>,
    pub blast_chains: Vec<BlastRadiusChain>,
    /// Exact `<= 2048` byte `agent360.offline_checkup.v1` JSON string (100% compatible with `Agent360.app` offline merge!)
    pub offline_checkup_json: String,
}

pub struct AuditOptions {
    pub custom_home: Option<PathBuf>,
    pub workspaces: Vec<PathBuf>,
    pub role_tag: String,
    pub inspect_live_os: bool,
    pub all_users: bool,
    pub custom_users_root: Option<PathBuf>,
    pub check_process_env: bool,
}

pub fn run_full_audit(opts: &AuditOptions) -> FullAuditReport {
    let started = Instant::now();
    let self_check = run_self_check();
    let runtime_env = detect_runtime_environment();
    let roots = HostRoots::detect(opts.custom_home.as_deref());

    // Build list of homes to audit: single home by default, or all readable server homes in `--all-users` mode
    // (plus mounted Windows user homes automatically when running inside WSL2!)
    let mut audit_homes: Vec<PathBuf> = if opts.all_users {
        discover_all_server_user_homes(opts.custom_users_root.as_deref())
    } else {
        vec![roots.home.clone()]
    };
    if !opts.all_users && opts.custom_home.is_none() && runtime_env.is_wsl {
        for wh in &runtime_env.wsl_windows_homes {
            let pb = PathBuf::from(wh);
            if pb.is_dir() && !audit_homes.contains(&pb) {
                audit_homes.push(pb);
            }
        }
    }
    if audit_homes.is_empty() {
        audit_homes.push(roots.home.clone());
    }
    let audited_user_homes = audit_homes.len();

    // 1. Run our directly extracted `desktop-agent360` cross-platform discovery & 10-format credential scanner!
    let mut base_report = scan_local_machine_readonly(
        &roots.home,
        &opts.workspaces,
        env!("CARGO_PKG_VERSION"),
        opts.inspect_live_os,
    );

    // Map discovered agents & count offline session transcripts per family
    let session_stats = collect_session_volume_by_family(&roots);
    let mut shadow_agents = Vec::new();
    let mut coding_cnt = 0usize;
    let mut office_cnt = 0usize;
    let mut other_cnt = 0usize;

    if let Some(arr) = base_report
        .get("discovered_agents")
        .and_then(|v| v.as_array())
    {
        for item in arr {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                continue;
            }
            let kind = item
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("AI 客户端")
                .to_string();
            let (slug, cat) = classify_sanitized_ai_tool(&name, &kind);
            match cat {
                "coding" => coding_cnt += 1,
                "office" => office_cnt += 1,
                _ => other_cnt += 1,
            }
            let mut masked_paths = Vec::new();
            if let Some(srcs) = item.get("sources").and_then(|v| v.as_array()) {
                for s in srcs.iter().take(3) {
                    if let Some(ps) = s.as_str() {
                        masked_paths.push(roots.redact_user_path_str(ps));
                    }
                }
            }
            if masked_paths.is_empty() {
                if let Some(src) = item.get("source").and_then(|v| v.as_str()) {
                    masked_paths.push(roots.redact_user_path_str(src));
                }
            }
            let (s_files, s_kb) = session_stats.get(slug).copied().unwrap_or((0, 0));
            shadow_agents.push(DiscoveredAgentView {
                name,
                kind,
                family_slug: slug.to_string(),
                category: cat.to_string(),
                detected_paths_masked: masked_paths,
                offline_session_files: s_files,
                offline_session_kb: s_kb,
            });
        }
    }

    let mut secret_hits: Vec<RedactedSecretHit> = Vec::new();
    let mut config_risks: Vec<AgentConfigRisk> = Vec::new();

    // 2. Scan Offline AI Session Transcripts & Caches across primary home AND any extra `--all-users` / WSL2 homes!
    for h_dir in &audit_homes {
        let h_roots = HostRoots::detect(Some(h_dir));
        scan_offline_ai_sessions(&h_roots, &mut secret_hits);
        // For secondary user homes in `--all-users` / WSL2 mode, also scan their SSH private keys & `.env`
        if h_dir != &roots.home {
            let ssh_sub = h_dir.join(".ssh");
            if ssh_sub.is_dir() {
                walk_files_bounded(&ssh_sub, 2, 32, |fp| {
                    if inspect_ssh_private_key_posture(fp) == SshKeyPosture::UnencryptedPrivateKey {
                        let loc = format!(
                            "user#{}::{}",
                            hash8(&h_dir.to_string_lossy()),
                            h_roots.redact_user_path(fp)
                        );
                        secret_hits.push(RedactedSecretHit {
                            rule_id: "KEY-SSH-NOPASS".to_string(),
                            secret_kind: "没设密码的服务器登录钥匙（其他账号目录）".to_string(),
                            severity: "CRITICAL".to_string(),
                            carrier: "ssh_private_key".to_string(),
                            location_masked: loc.clone(),
                            line: 1,
                            masked_preview: "SSH:UNENCRYPTED_PRIVATE_KEY".to_string(),
                            secret_hash8: hash8(&loc),
                        });
                    }
                });
            }
        }
    }

    // 2b. Scan active process environment variables for exposed plaintext keys (Container / CI / Test Server blind spot!)
    let mut process_env_secret_hits = 0usize;
    if opts.check_process_env {
        let env_hits = scan_process_env_vars_redacted(std::env::vars());
        process_env_secret_hits = env_hits.len();
        secret_hits.extend(env_hits);
    }

    // 3. Inspect SSH Private Keys discovered by `extracted_scanner` for unencrypted (`none` cipher) vs passphrase-encrypted posture
    let mut unenc_ssh = 0usize;
    let mut enc_ssh = 0usize;
    if let Some(ssh_arr) = base_report.get("ssh_keys").and_then(|v| v.as_array()) {
        for sv in ssh_arr {
            let Some(p_str) = sv.as_str() else {
                continue;
            };
            let pb = PathBuf::from(p_str);
            match inspect_ssh_private_key_posture(&pb) {
                SshKeyPosture::UnencryptedPrivateKey => {
                    unenc_ssh += 1;
                    let loc = roots.redact_user_path(&pb);
                    secret_hits.push(RedactedSecretHit {
                        rule_id: "KEY-SSH-NOPASS".to_string(),
                        secret_kind: "没设密码的服务器登录钥匙（SSH 私钥）".to_string(),
                        severity: "CRITICAL".to_string(),
                        carrier: "ssh_private_key".to_string(),
                        location_masked: loc.clone(),
                        line: 1,
                        masked_preview: "SSH:UNENCRYPTED_PRIVATE_KEY".to_string(),
                        secret_hash8: hash8(&loc),
                    });
                }
                SshKeyPosture::EncryptedPrivateKey => {
                    enc_ssh += 1;
                }
                SshKeyPosture::NotPrivateKey => {}
            }
        }
    }

    // 4. Convert 10-format credential findings from `extracted_scanner` into strictly redacted hits + value fingerprint correlation
    let mut env_and_cred_files = 0usize;
    let mut env_and_cred_secret_keys = 0usize;
    let mut unignored_sensitive_files = 0usize;

    if let Some(ef_arr) = base_report.get("env_findings").and_then(|v| v.as_array()) {
        env_and_cred_files = ef_arr.len();
        for ef in ef_arr {
            let Some(p_str) = ef.get("path").and_then(|v| v.as_str()) else {
                continue;
            };
            let pb = PathBuf::from(p_str);
            let loc = roots.redact_user_path(&pb);
            let cnt = ef.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            env_and_cred_secret_keys += cnt;

            let is_home_cred = loc.starts_with("~/.aws")
                || loc.starts_with("~/.aliyun")
                || loc.starts_with("~/.kube")
                || loc.starts_with("~/.config/gcloud")
                || loc.starts_with("~/.npmrc")
                || loc.starts_with("~/.pypirc")
                || loc.starts_with("~/.netrc")
                || loc.starts_with("~/.git-credentials")
                || loc.starts_with("~/.dsh")
                || loc.starts_with("~/.zshrc")
                || loc.starts_with("~/.bashrc")
                || loc.starts_with("~/.bash_profile")
                || loc.starts_with("~/.zprofile");

            let carrier = if is_home_cred {
                "cloud_credential"
            } else {
                "workspace_env"
            };

            // Also run pattern value redaction on the file so `secret_hash8` correlates identical keys pasted into `.jsonl` sessions!
            let mut file_value_hits = if let Some(text) = read_text_bounded_head_tail(&pb, 128 * 1024, 0) {
                scan_text_for_secrets(&text, carrier, &loc, 10)
            } else {
                Vec::new()
            };

            if file_value_hits.is_empty() {
                // Fall back to key-name-only redacted entries from our 10-format parser (zero secret values stored!)
                if let Some(keys) = ef.get("keys").and_then(|v| v.as_array()) {
                    for k in keys.iter().take(8) {
                        if let Some(ks) = k.as_str() {
                            file_value_hits.push(RedactedSecretHit {
                                rule_id: "KEY-PARSED-CRED".to_string(),
                                secret_kind: format!("明文配置密钥项 ({})", ks),
                                severity: "HIGH".to_string(),
                                carrier: carrier.to_string(),
                                location_masked: loc.clone(),
                                line: 1,
                                masked_preview: format!("{}=****[REDACTED]", ks),
                                secret_hash8: hash8(&format!("{}:{}", loc, ks)),
                            });
                        }
                    }
                }
            }
            secret_hits.extend(file_value_hits);

            // Check `.gitignore` coverage for workspace `.env*` inside git repositories
            let fname_low = pb
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if fname_low.starts_with(".env") {
                if let Some(parent) = pb.parent() {
                    if !is_covered_by_gitignore(parent, &fname_low, ".env") {
                        unignored_sensitive_files += 1;
                        config_risks.push(AgentConfigRisk {
                            rule_id: "CFG-ENV-UNIGNORED".to_string(),
                            severity: "CRITICAL".to_string(),
                            title: "含真实密钥的 .env 文件未被 .gitignore 保护".to_string(),
                            location_masked: loc,
                            detail: "处于 Git 仓库中但缺少忽略规则，面临代码误提交与智能体直接读取双重外泄风险".to_string(),
                        });
                    }
                }
            }
        }
    }

    // 5. Inspect discovered MCP configs & workspace `settings.local.json` for public OWASP MCP / Auto-Approval risks
    let mcp_paths: Vec<PathBuf> = base_report
        .get("mcp_servers")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("path").and_then(|p| p.as_str()).map(PathBuf::from))
                .collect()
        })
        .unwrap_or_default();
    let mcp_configs_total = mcp_paths.len();

    scan_public_agent_and_mcp_posture(
        &roots,
        &mcp_paths,
        &opts.workspaces,
        &mut secret_hits,
        &mut config_risks,
        &mut unignored_sensitive_files,
    );

    // 6. Detect exposed `0.0.0.0` local AI inference / CDP ports
    let exposed_ports = detect_exposed_ai_ports(opts.inspect_live_os);
    let wildcard_ports = exposed_ports
        .iter()
        .filter(|p| p.is_public_wildcard)
        .count();

    dedup_secret_hits(&mut secret_hits);
    let cross_carrier_reused_keys = count_cross_carrier_sprawl(&secret_hits);
    let offline_session_secret_hits = secret_hits
        .iter()
        .filter(|h| h.carrier == "offline_ai_session")
        .count();

    let total_skills = base_report
        .get("total_skills")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let auto_workspaces_count = base_report
        .get("auto_workspaces_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;

    let blast_chains = build_blast_radius_chains(
        shadow_agents.len(),
        offline_session_secret_hits,
        unenc_ssh,
        env_and_cred_secret_keys,
        unignored_sensitive_files,
        cross_carrier_reused_keys,
        &config_risks,
        wildcard_ports,
    );

    let (health_score, risk_grade) = compute_health_score(
        offline_session_secret_hits,
        unenc_ssh,
        env_and_cred_secret_keys,
        unignored_sensitive_files,
        cross_carrier_reused_keys,
        config_risks.len(),
        wildcard_ports,
        shadow_agents.len(),
    );

    // Feed unignored count back into `base_report` and generate the official `<= 2KB` `agent360.offline_checkup.v1` package!
    if let Some(obj) = base_report.as_object_mut() {
        obj.insert(
            "unignored_local_settings_count".to_string(),
            serde_json::json!(unignored_sensitive_files + offline_session_secret_hits),
        );
    }
    let anon_hash_16 = compute_anon_device_hash_16(&roots.home);
    let signals = OfflineCheckupSignals {
        unprotected_sensitive_dirs: unenc_ssh + unignored_sensitive_files,
        unprotected_office_dirs: if office_cnt > 0 { 1 } else { 0 },
        ssh_cloud_creds: offline_session_secret_hits,
        trusted_skills_count: 0,
        guard_paused: false,
        pretool_hook_active: false,
        auto_backup_active: false,
        dangerous_block_active: false,
        credentials_guard_active: false,
    };
    let real_username = detect_current_username(&roots.home);
    let real_hostname = detect_current_hostname();
    let offline_checkup_json = build_offline_checkup_package(
        &base_report,
        &anon_hash_16,
        None,
        &signals,
        Some(&roots.home),
        real_hostname.as_deref(),
        real_username.as_deref(),
    )
    .ok()
    .and_then(|pkg| {
        pkg.get("json_text")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    })
    .unwrap_or_else(|| "{}".to_string());

    let scanned_at_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let metrics = AuditMetrics {
        node_anon_id: format!("node-{}", &anon_hash_16[..8]),
        role_tag: opts.role_tag.clone(),
        os: roots.os_label,
        arch: roots.arch_label,
        env_topology: runtime_env.topology.clone(),
        audited_user_homes,
        process_env_secret_hits,
        health_score,
        risk_grade,
        shadow_ai_total: shadow_agents.len(),
        coding_agents_count: coding_cnt,
        office_agents_count: office_cnt,
        other_ai_count: other_cnt,
        total_skills,
        mcp_configs_total,
        auto_workspaces_count,
        offline_session_secret_hits,
        unencrypted_ssh_keys: unenc_ssh,
        encrypted_ssh_keys: enc_ssh,
        env_and_cred_files,
        env_and_cred_secret_keys,
        unignored_sensitive_files,
        cross_carrier_reused_keys,
        high_risk_agent_configs: config_risks.len(),
        wildcard_exposed_ai_ports: wildcard_ports,
    };

    FullAuditReport {
        tool_name: "agentsafe-audit".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        scanned_at_unix,
        elapsed_ms: started.elapsed().as_millis(),
        self_check,
        runtime_env,
        metrics,
        shadow_agents,
        exposed_ports,
        secret_hits,
        config_risks,
        blast_chains,
        offline_checkup_json,
    }
}

fn collect_session_volume_by_family(roots: &HostRoots) -> HashMap<&'static str, (usize, u64)> {
    let probes: &[(&'static str, PathBuf)] = &[
        ("claude_code", roots.home.join(".claude").join("projects")),
        ("codex", roots.home.join(".codex").join("sessions")),
        ("cursor", roots.home.join(".cursor-server")),
        ("opencode", roots.xdg_config.join("opencode")),
        ("deepseek_harness", roots.home.join(".dsh")),
        ("workbuddy", roots.home.join(".workbuddy")),
        ("workbuddy", roots.appdata_roaming.join("WorkBuddy")),
        ("openclaw", roots.home.join(".openclaw")),
    ];
    let mut map: HashMap<&'static str, (usize, u64)> = HashMap::new();
    for (slug, dir) in probes {
        if !dir.exists() {
            continue;
        }
        let mut files = 0usize;
        let mut bytes = 0u64;
        walk_files_bounded(dir, 5, 400, |fp| {
            let Some(nm) = fp.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
                return;
            };
            if nm.ends_with(".jsonl")
                || nm.ends_with(".log")
                || nm.contains("session")
                || nm.contains("history")
            {
                files += 1;
                bytes += fp.metadata().map(|m| m.len()).unwrap_or(0);
            }
        });
        if files > 0 {
            let ent = map.entry(*slug).or_insert((0, 0));
            ent.0 += files;
            ent.1 += bytes / 1024;
        }
    }
    map
}

pub(crate) fn scan_offline_ai_sessions(roots: &HostRoots, out_hits: &mut Vec<RedactedSecretHit>) {
    let session_roots: Vec<PathBuf> = vec![
        roots.home.join(".claude").join("projects"),
        roots.home.join(".claude").join("history.jsonl"),
        roots.home.join(".codex").join("sessions"),
        roots.home.join(".codex").join("history.jsonl"),
        roots.home.join(".cursor-server"),
        roots.home.join(".cursor").join("projects"),
        roots.home.join(".aider.chat.history.md"),
        roots.home.join(".openclaw"),
        roots.home.join(".workbuddy"),
        roots.home.join(".workbuddycn"),
        roots.home.join(".dsh"),
        roots.home.join(".continue").join("sessions"),
        roots.xdg_config.join("opencode"),
        roots.appdata_roaming.join("WorkBuddy"),
        roots.appdata_roaming.join("CherryStudio"),
        roots.mac_app_support.join("WorkBuddy"),
        roots.mac_app_support.join("CherryStudio"),
    ];

    for sr in session_roots {
        if !sr.exists() {
            continue;
        }
        if sr.is_file() {
            scan_single_session_file(roots, &sr, out_hits);
            continue;
        }
        walk_files_bounded(&sr, 5, 250, |fp| {
            if out_hits.len() >= 120 {
                return;
            }
            let Some(fname) = fp.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
                return;
            };
            if fname.ends_with(".jsonl")
                || fname.ends_with(".log")
                || fname.ends_with(".md")
                || fname.contains("history")
                || fname.contains("session")
                || fname.contains("transcript")
            {
                scan_single_session_file(roots, fp, out_hits);
            }
        });
    }
}

fn scan_single_session_file(
    roots: &HostRoots,
    path: &Path,
    out_hits: &mut Vec<RedactedSecretHit>,
) {
    let Some(content) = read_text_bounded_head_tail(path, 256 * 1024, 256 * 1024) else {
        return;
    };
    let loc = roots.redact_user_path(path);
    let mut file_hits = scan_text_for_secrets(&content, "offline_ai_session", &loc, 8);
    out_hits.append(&mut file_hits);
}

fn scan_public_agent_and_mcp_posture(
    roots: &HostRoots,
    discovered_mcp_paths: &[PathBuf],
    workspaces: &[PathBuf],
    out_hits: &mut Vec<RedactedSecretHit>,
    out_risks: &mut Vec<AgentConfigRisk>,
    unignored_count: &mut usize,
) {
    let mut targets: Vec<(PathBuf, Option<PathBuf>)> = discovered_mcp_paths
        .iter()
        .map(|p| (p.clone(), None))
        .collect();
    targets.push((roots.home.join(".claude").join("settings.local.json"), None));
    targets.push((roots.home.join(".claude").join("settings.json"), None));
    targets.push((roots.home.join(".codex").join("config.toml"), None));

    for ws in workspaces {
        for sub in [".claude", ".workbuddy", ".codebuddy"] {
            targets.push((
                ws.join(sub).join("settings.local.json"),
                Some(ws.clone()),
            ));
        }
        targets.push((ws.join(".mcp.json"), Some(ws.clone())));
        targets.push((ws.join(".cursor").join("mcp.json"), Some(ws.clone())));
        targets.push((ws.join(".codex").join("config.toml"), Some(ws.clone())));
    }

    let mut seen = HashSet::new();
    for (cfg_path, ws_opt) in targets {
        if !cfg_path.is_file() || !seen.insert(cfg_path.clone()) {
            continue;
        }
        let Some(text) = read_text_bounded_head_tail(&cfg_path, 256 * 1024, 0) else {
            continue;
        };
        let loc = roots.redact_user_path(&cfg_path);
        let hits = scan_text_for_secrets(&text, "agent_config", &loc, 8);
        let has_inline_secret = !hits.is_empty();
        out_hits.extend(hits);

        if text.contains("Bash(*)")
            || text.contains("\"Bash(rm:")
            || text.contains("\"Bash(sudo:")
            || text.contains("dangerouslySkipPermissions")
            || text.contains("approval_policy = \"never\"")
            || text.contains("sandbox_mode = \"danger-full-access\"")
        {
            out_risks.push(AgentConfigRisk {
                rule_id: "CFG-AUTO-APPROVE".to_string(),
                severity: "CRITICAL".to_string(),
                title: "智能体开启全局免确认高危命令执行权限".to_string(),
                location_masked: loc.clone(),
                detail: "检测到 Bash(*) / dangerouslySkipPermissions / approval_policy=never，遭遇提示词注入时可免确认直接执行系统命令".to_string(),
            });
        }

        let fname = cfg_path
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        if text.contains("server-filesystem")
            && (text.contains("\"/\"")
                || text.contains("\"C:\\\\\"")
                || text.contains("\"C:/\""))
        {
            out_risks.push(AgentConfigRisk {
                rule_id: "CFG-MCP-ROOTFS".to_string(),
                severity: "HIGH".to_string(),
                title: "MCP 文件系统连接器直接挂载整盘根目录".to_string(),
                location_masked: loc.clone(),
                detail: "filesystem 连接器被授予整盘读写视野，建议收敛至单一业务项目目录".to_string(),
            });
        }

        if has_inline_secret && (fname.contains("mcp") || fname.contains("claude") || fname.contains("config")) {
            out_risks.push(AgentConfigRisk {
                rule_id: "CFG-INLINE-SECRET".to_string(),
                severity: "HIGH".to_string(),
                title: "智能体 / MCP 配置文件硬编码明文密钥".to_string(),
                location_masked: loc.clone(),
                detail: "配置文件内嵌长期有效的 API Key 或访问令牌，易随点击“以后不再询问”或备份同步外泄".to_string(),
            });
        }

        if fname == "settings.local.json" {
            if let Some(ws) = ws_opt {
                if !is_covered_by_gitignore(&ws, "settings.local.json", ".claude") {
                    *unignored_count += 1;
                    out_risks.push(AgentConfigRisk {
                        rule_id: "CFG-LOCAL-UNIGNORED".to_string(),
                        severity: "HIGH".to_string(),
                        title: "项目级 settings.local.json 未加入 .gitignore".to_string(),
                        location_masked: loc,
                        detail: "员工点击“不再询问”固化的本地命令与参数极易随 git add . 误推至代码仓".to_string(),
                    });
                }
            }
        }
    }
}

fn is_covered_by_gitignore(workspace: &Path, exact_name: &str, prefix_hint: &str) -> bool {
    let gi = workspace.join(".gitignore");
    let Some(content) = read_text_bounded_head_tail(&gi, 64 * 1024, 0) else {
        return !workspace.join(".git").exists();
    };
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('!') {
            continue;
        }
        if t.contains(exact_name)
            || t == ".env*"
            || t == "*.env"
            || (prefix_hint == ".env" && t == ".env")
            || (prefix_hint == ".claude"
                && (t == ".claude" || t == ".claude/" || t == ".claude/*" || t == ".workbuddy" || t == ".workbuddy/"))
        {
            return true;
        }
    }
    false
}

fn detect_exposed_ai_ports(inspect_live_os: bool) -> Vec<ExposedAiPort> {
    if !inspect_live_os {
        return Vec::new();
    }
    let watched_ports: &[(u16, &str)] = &[
        (11434, "Ollama 本地大模型推理 API"),
        (8000, "vLLM / 本地推理 HTTP 接口"),
        (1234, "LM Studio 本地模型接口"),
        (9222, "Chrome CDP 浏览器远程接管调试端口"),
        (6333, "Qdrant 本地向量知识库端口"),
    ];

    let raw_listeners = collect_local_tcp_listeners();
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    for (addr, port) in raw_listeners {
        let Some((_, label)) = watched_ports.iter().find(|(p, _)| *p == port) else {
            continue;
        };
        let is_wildcard = addr == "0.0.0.0" || addr == "*" || addr == "::" || addr == "[::]";
        if !seen.insert(format!("{}:{}", port, is_wildcard)) {
            continue;
        }
        if is_wildcard {
            results.push(ExposedAiPort {
                port,
                service_guess: (*label).to_string(),
                bind_address: addr,
                is_public_wildcard: true,
                severity: "HIGH".to_string(),
                risk_note: format!(
                    "端口 :{} 绑定在全网卡地址上，同网段或公网可直接免密调用本地模型或接管浏览器会话",
                    port
                ),
            });
        } else {
            results.push(ExposedAiPort {
                port,
                service_guess: (*label).to_string(),
                bind_address: addr,
                is_public_wildcard: false,
                severity: "INFO".to_string(),
                risk_note: format!("端口 :{} 仅绑定本机回环地址，未对外网敞口", port),
            });
        }
    }
    results
}

fn collect_local_tcp_listeners() -> Vec<(String, u16)> {
    let mut listeners = Vec::new();
    for (proc_path, is_v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        if let Ok(content) = fs::read_to_string(proc_path) {
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 && cols[3] == "0A" {
                    if let Some((ip_hex, port_hex)) = cols[1].split_once(':') {
                        if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                            let bind = if !is_v6 && ip_hex == "00000000" {
                                "0.0.0.0".to_string()
                            } else if is_v6 && ip_hex == "00000000000000000000000000000000" {
                                "::".to_string()
                            } else {
                                "127.0.0.1".to_string()
                            };
                            listeners.push((bind, port));
                        }
                    }
                }
            }
        }
    }
    if !listeners.is_empty() {
        return listeners;
    }

    if let Ok(out) = crate::hidden_command(crate::system32_exe("netstat"))
        .args(["-an", "-p", "tcp"])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if !line.to_ascii_uppercase().contains("LISTEN") {
                continue;
            }
            let cols: Vec<&str> = line.split_whitespace().collect();
            for col in cols.iter().skip(1).take(3) {
                if let Some((addr, port_str)) = split_addr_port(col) {
                    if let Ok(port) = port_str.parse::<u16>() {
                        if port > 0 {
                            listeners.push((addr, port));
                            break;
                        }
                    }
                }
            }
        }
    }
    listeners
}

fn split_addr_port(token: &str) -> Option<(String, &str)> {
    if let Some((a, p)) = token.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit()) {
            return Some((a.to_string(), p));
        }
    }
    if let Some((a, p)) = token.rsplit_once('.') {
        if p.chars().all(|c| c.is_ascii_digit()) {
            let norm_a = if a == "*" { "0.0.0.0" } else { a };
            return Some((norm_a.to_string(), p));
        }
    }
    None
}

fn dedup_secret_hits(hits: &mut Vec<RedactedSecretHit>) {
    let mut seen = HashSet::new();
    hits.retain(|h| {
        seen.insert(format!(
            "{}:{}:{}:{}",
            h.location_masked, h.line, h.rule_id, h.secret_hash8
        ))
    });
}

fn count_cross_carrier_sprawl(hits: &[RedactedSecretHit]) -> usize {
    let mut by_hash: HashMap<&str, HashSet<&str>> = HashMap::new();
    for h in hits {
        by_hash
            .entry(h.secret_hash8.as_str())
            .or_default()
            .insert(h.carrier.as_str());
    }
    by_hash
        .values()
        .filter(|carriers| carriers.contains("offline_ai_session") && carriers.len() >= 2)
        .count()
}

#[allow(clippy::too_many_arguments)]
fn build_blast_radius_chains(
    shadow_ai_count: usize,
    offline_session_hits: usize,
    unenc_ssh: usize,
    env_cred_keys: usize,
    unignored_files: usize,
    cross_reused: usize,
    config_risks: &[AgentConfigRisk],
    wildcard_ports: usize,
) -> Vec<BlastRadiusChain> {
    let mut chains = Vec::new();

    if offline_session_hits > 0 {
        let sprawl_note = if cross_reused > 0 {
            format!("（其中 {} 个密码同时出现在配置文件和 AI 旧聊天记录里，属于同一个密码在多处重复使用）", cross_reused)
        } else {
            String::new()
        };
        chains.push(BlastRadiusChain {
            chain_id: "CHAIN-01-OFFLINE-SESSION".to_string(),
            severity: "CRITICAL".to_string(),
            title: "AI 旧聊天记录里留着真实密码".to_string(),
            evidence_summary: format!(
                "在本地 AI 历史聊天记录文件（.jsonl / history）里查到 {} 处真实密钥或数据库连接密码{}",
                offline_session_hits, sprawl_note
            ),
            business_impact: "测试机或个人电脑一旦账号被登、日志被同步备份，或者装了来路不明的插件，别人直接翻开这些旧聊天文件就能拿走代码仓和数据库权限。".to_string(),
            immediate_mitigation: "先清理这些存着密码的旧聊天文件，并把已经出现过的密码全部换新；以后尽量不要把真实密钥直接贴进 AI 对话框。".to_string(),
        });
    }

    if shadow_ai_count > 0 && (unenc_ssh > 0 || env_cred_keys > 0 || !config_risks.is_empty()) {
        chains.push(BlastRadiusChain {
            chain_id: "CHAIN-02-LATERAL-PIVOT".to_string(),
            severity: if unenc_ssh > 0 && !config_risks.is_empty() {
                "CRITICAL".to_string()
            } else {
                "HIGH".to_string()
            },
            title: "电脑里装了多个 AI 工具，同时放着没设密码的钥匙和明文配置".to_string(),
            evidence_summary: format!(
                "同一台电脑里查到 {} 款 AI 工具、{} 把没设密码的服务器登录钥匙、{} 项配置文件明文密码以及 {} 项偏宽松的权限设置",
                shadow_ai_count,
                unenc_ssh,
                env_cred_keys,
                config_risks.len()
            ),
            business_impact: "万一不小心拉到带恶意指令的项目或装了问题插件，AI 工具可以直接顺手用这台机器上没设密码的 SSH 钥匙和云账号登录其他服务器。".to_string(),
            immediate_mitigation: "给 SSH 私钥补设解锁密码、关掉免确认执行全部终端命令的设置（如 Bash(*)），把重要密码从明文文件里清走。".to_string(),
        });
    }

    if unignored_files > 0 || wildcard_ports > 0 {
        chains.push(BlastRadiusChain {
            chain_id: "CHAIN-03-UNIGNORED-AND-PORTS".to_string(),
            severity: "HIGH".to_string(),
            title: "敏感文件没放进 .gitignore，或本机 AI 端口对局域网敞开".to_string(),
            evidence_summary: format!(
                "查到 {} 份没被 .gitignore 忽略的敏感文件，以及 {} 个监听在 0.0.0.0 的本地模型/浏览器调试端口",
                unignored_files, wildcard_ports
            ),
            business_impact: "一不小心执行 git push 就可能把本地密码传上代码仓库；端口开在 0.0.0.0 时，同网段其他机器能直接连上你的本地模型或浏览器会话。".to_string(),
            immediate_mitigation: "把 .env 和本地 AI 配置文件加进 .gitignore，并把本地模型或调试端口改成只监听 127.0.0.1。".to_string(),
        });
    }

    chains
}

#[allow(clippy::too_many_arguments)]
fn compute_health_score(
    offline_session_hits: usize,
    unenc_ssh: usize,
    env_cred_keys: usize,
    unignored_files: usize,
    cross_reused: usize,
    config_risks_len: usize,
    wildcard_ports: usize,
    shadow_ai_len: usize,
) -> (u32, String) {
    let mut penalty: u32 = 0;
    penalty += (offline_session_hits as u32).min(4) * 14;
    penalty += (cross_reused as u32).min(2) * 8;
    penalty += (unenc_ssh as u32).min(3) * 10;
    penalty += (env_cred_keys as u32).min(6) * 4;
    penalty += (unignored_files as u32).min(3) * 10;
    penalty += (config_risks_len as u32).min(4) * 8;
    penalty += (wildcard_ports as u32).min(2) * 12;
    if shadow_ai_len >= 4 {
        penalty += 4;
    }

    let score = 100u32.saturating_sub(penalty).max(15);
    let grade = if score >= 85 {
        "LOW"
    } else if score >= 65 {
        "MEDIUM"
    } else if score >= 40 {
        "HIGH"
    } else {
        "CRITICAL"
    };
    (score, grade.to_string())
}

/// Detect current OS username (env vars + home leaf fallback) for real privacy-leak assertion.
pub(crate) fn detect_current_username(home: &Path) -> Option<String> {
    for key in ["USER", "USERNAME", "LOGNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if trimmed.len() >= 3 {
                return Some(trimmed.to_string());
            }
        }
    }
    home.file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() >= 3)
}

/// Detect current machine hostname (env vars + `/etc/hostname` + local `hostname` binary) for real privacy-leak assertion.
pub(crate) fn detect_current_hostname() -> Option<String> {
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if trimmed.len() >= 3 {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if trimmed.len() >= 3 {
            return Some(trimmed.to_string());
        }
    }
    let out = crate::hidden_command(crate::system32_exe("hostname"))
        .output()
        .ok()?;
    if out.status.success() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.len() >= 3 {
            return Some(s);
        }
    }
    None
}

/// Merge multiple `<= 2KB` `agent360.offline_checkup.v1` JSON files using the exact extracted engine!
pub fn merge_checkup_files(named_texts: &[(String, String)]) -> Result<Value, String> {
    crate::extracted_scanner::merge_offline_checkup_json_texts(named_texts)
}
