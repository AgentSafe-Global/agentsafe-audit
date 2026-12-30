//! `agentsafe-audit`: Zero-network, read-only, ephemeral audit CLI extracted from `Agent360`
//! discovery core, adding offline AI session transcript residue scanning & instant HTML reports.

mod core_shim;
mod env_detect;
mod extracted_scanner;
mod platform;
mod poison;
mod redaction;
mod report_html;
mod scanner;
mod self_check;
#[cfg(test)]
mod tests;

pub(crate) use core_shim::*;

use env_detect::{init_console_utf8, write_file_with_writable_fallback};
use report_html::{render_single_audit_html, render_team_merged_html};
use scanner::{merge_checkup_files, run_full_audit, AuditOptions, FullAuditReport};
use self_check::run_self_check;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HELP_TEXT: &str = r#"agentsafe-audit v0.1.3 — 不联网、只读不改文件、查完自动清理的本地密码与 AI 工具体检工具
开源许可: Apache-2.0 OR MIT | 项目主页: https://github.com/AgentSafe-Global/agentsafe-audit

用法:
  agentsafe-audit [选项]                       默认执行：先做 4 项安全自检 ➔ 扫描电脑里的 AI 工具与残留密码 ➔ 生成本地 HTML 体检报告
  agentsafe-audit scan [选项]                  同上（可额外指定项目目录或排查服务器所有账号）
  agentsafe-audit self-check [--json]          单独运行 4 项安全自检（查不联网 / 查只读不改文件 / 查打码不漏密码 / 查中文路径兼容）
  agentsafe-audit merge <统计1.json...> [-o]   把多台电脑不到 2KB 的纯数字统计线下合成一份团队总表 HTML

常用选项:
  -w, --workspace <DIR>     指定想额外检查的项目或办公文件夹（可写多次；默认也会查当前目录和常用 IDE 工作区）
      --home <DIR>          指定要查的用户主目录（适合排查测试服务器里的某个账号）
      --all-users           共享测试服务器模式：只读检查这台机器上所有可读账号的主目录
      --check-env           同时检查当前终端/容器环境变量里的明文密码（输出只留开头类型与长度）
      --role <TAG>          给这台机器打个标签（如 "测试机-01"、"研发电脑"、"财务电脑"）
  -o, --out <HTML_PATH>     指定生成的网页体检报告路径（默认: ./agentsafe-audit-report.html）
      --summary-out <JSON>  指定不到 2KB 的纯数字统计文件路径（默认: ./agentsafe-audit-summary.json，仅用于线下汇总、不会上传）
      --no-files            只在终端看结果，不生成 HTML 和 JSON 文件
      --agent               简洁摘要模式（输出只保留密码开头类型与长度，不打印密码本身）
      --json                向标准输出打印完整脱敏 JSON 结果
      --open                扫完后自动用浏览器打开 HTML 体检报告
      --skip-live-os        只查磁盘文件，跳过本机已装应用、运行中进程和端口检查
  -h, --help                显示本帮助说明
  -V, --version             显示版本号
"#;

fn main() -> ExitCode {
    init_console_utf8();
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{}", HELP_TEXT);
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("agentsafe-audit {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    match args.first().map(|s| s.as_str()) {
        Some("self-check") => cmd_self_check(&args[1..]),
        Some("merge") => cmd_merge(&args[1..]),
        Some("scan") => cmd_scan(&args[1..]),
        _ => cmd_scan(&args),
    }
}

fn cmd_self_check(args: &[String]) -> ExitCode {
    let json_only = args.iter().any(|a| a == "--json");
    let report = run_self_check();
    if json_only {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!(
            "=== agentsafe-audit v{} · 运行前 4 项安全自检 ===",
            report.version
        );
        println!("当前程序 SHA-256 : {}", report.binary_sha256);
        for item in &report.checks {
            let mark = if item.passed { "[PASS]" } else { "[FAIL]" };
            println!("  {} {} — {}", mark, item.code, item.title);
            println!("         {}", item.detail);
        }
        println!(
            "自检结论         : {} (耗时 {}ms)",
            if report.all_passed {
                "4/4 全部通过（不联网 / 只读不改文件 / 打码不漏密码 / 跨系统兼容）"
            } else {
                "自检未通过，已停止运行"
            },
            report.elapsed_ms
        );
    }
    if report.all_passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn cmd_merge(args: &[String]) -> ExitCode {
    let mut out_path = PathBuf::from("agentsafe-team-readout.html");
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut open_after = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                if i + 1 < args.len() {
                    out_path = PathBuf::from(&args[i + 1]);
                    i += 2;
                    continue;
                }
            }
            "--open" => open_after = true,
            other if !other.starts_with('-') => inputs.push(PathBuf::from(other)),
            _ => {}
        }
        i += 1;
    }

    if inputs.is_empty() {
        eprintln!("用法错误: 请传入至少 1 份 <=2KB 脱敏回执文件（schema: agent360.offline_checkup.v1）。");
        return ExitCode::from(1);
    }

    let mut named_texts: Vec<(String, String)> = Vec::new();
    for p in &inputs {
        let Ok(raw) = fs::read_to_string(p) else {
            eprintln!("无法读取回执文件: {}", p.display());
            return ExitCode::from(1);
        };
        named_texts.push((p.to_string_lossy().to_string(), raw));
    }

    let merged = match merge_checkup_files(&named_texts) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("回执完整性或隐私校验未通过: {}", e);
            return ExitCode::from(1);
        }
    };

    let html = render_team_merged_html(&merged);
    if let Err(e) = fs::write(&out_path, html) {
        eprintln!("写入团队合并 HTML 报告失败 ({}): {}", out_path.display(), e);
        return ExitCode::from(1);
    }

    println!(
        "[OK] 已离线合并 {} 台节点回执（agent360.offline_checkup.v1 校验通过），生成团队一页纸体检总单：{}",
        merged["device_count"].as_u64().unwrap_or(0),
        out_path.display()
    );
    if open_after {
        open_in_browser(&out_path);
    }
    ExitCode::SUCCESS
}

fn cmd_scan(args: &[String]) -> ExitCode {
    let mut custom_home: Option<PathBuf> = None;
    let mut workspaces: Vec<PathBuf> = Vec::new();
    let mut role_tag = format!("{}-节点", env::consts::OS);
    let mut out_html = PathBuf::from("agentsafe-audit-report.html");
    let mut out_summary = PathBuf::from("agentsafe-audit-summary.json");
    let mut no_files = false;
    let mut agent_mode = false;
    let mut json_mode = false;
    let mut open_after = false;
    let mut inspect_live_os = true;
    let mut all_users = false;
    let mut custom_users_root: Option<PathBuf> = None;
    let mut check_process_env = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-w" | "--workspace" => {
                if i + 1 < args.len() {
                    workspaces.push(PathBuf::from(&args[i + 1]));
                    i += 2;
                    continue;
                }
            }
            "--home" => {
                if i + 1 < args.len() {
                    custom_home = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                    continue;
                }
            }
            "--all-users" => all_users = true,
            "--users-root" => {
                if i + 1 < args.len() {
                    all_users = true;
                    custom_users_root = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                    continue;
                }
            }
            "--check-env" => check_process_env = true,
            "--role" => {
                if i + 1 < args.len() {
                    role_tag = args[i + 1].clone();
                    i += 2;
                    continue;
                }
            }
            "-o" | "--out" => {
                if i + 1 < args.len() {
                    out_html = PathBuf::from(&args[i + 1]);
                    i += 2;
                    continue;
                }
            }
            "--summary-out" => {
                if i + 1 < args.len() {
                    out_summary = PathBuf::from(&args[i + 1]);
                    i += 2;
                    continue;
                }
            }
            "--no-files" => no_files = true,
            "--agent" => agent_mode = true,
            "--json" => json_mode = true,
            "--open" => open_after = true,
            "--skip-live-os" => inspect_live_os = false,
            _ => {}
        }
        i += 1;
    }

    if workspaces.is_empty() {
        if let Ok(cwd) = env::current_dir() {
            workspaces.push(cwd);
        }
    }

    let report = run_full_audit(&AuditOptions {
        custom_home,
        workspaces,
        role_tag,
        inspect_live_os,
        all_users,
        custom_users_root,
        check_process_env,
    });

    if !report.self_check.all_passed {
        eprintln!("[ABORT] 内置安全与零明文脱敏质检未通过，已自动中止扫描！");
        return ExitCode::from(2);
    }

    let mut written_html: Option<PathBuf> = None;
    let mut written_summary: Option<PathBuf> = None;

    if !no_files {
        let html_content = render_single_audit_html(&report);
        if let Ok((p, fell_back)) =
            write_file_with_writable_fallback(&out_html, "agentsafe-audit-report.html", &html_content)
        {
            if fell_back {
                eprintln!(
                    "[INFO] 当前工作目录不可写，HTML 报告已自动安全回退写入至: {}",
                    p.display()
                );
            }
            written_html = Some(p);
        }

        if !report.offline_checkup_json.is_empty() && report.offline_checkup_json != "{}" {
            if let Ok((p, _)) = write_file_with_writable_fallback(
                &out_summary,
                "agentsafe-audit-summary.json",
                &report.offline_checkup_json,
            ) {
                written_summary = Some(p);
            }
        }
    }

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    } else if agent_mode {
        print_agent_digest(&report, written_html.as_deref(), written_summary.as_deref());
    } else {
        print_human_terminal_card(&report, written_html.as_deref(), written_summary.as_deref());
    }

    if open_after {
        if let Some(ref p) = written_html {
            open_in_browser(p);
        }
    }

    ExitCode::SUCCESS
}

fn print_human_terminal_card(
    report: &FullAuditReport,
    html_path: Option<&Path>,
    summary_path: Option<&Path>,
) {
    let m = &report.metrics;
    let sha_short: String = report.self_check.binary_sha256.chars().take(16).collect();
    let agent_names: Vec<&str> = report.shadow_agents.iter().map(|a| a.name.as_str()).collect();

    println!("========================================================================");
    println!(
        " MateriaMind | AgentSafe · 本机密码、私钥与 AI 工具体检报告 (v{})",
        report.tool_version
    );
    println!("========================================================================");
    println!(
        " [安全自检] 4/4 通过（不联网 / 只读不改文件 / 打码不漏密码 / 跨系统兼容）· sha256:{}…",
        sha_short
    );
    println!(
        " [当前环境] {} ({}/{})  |  检查账号数: {}  |  用时: {} ms",
        m.env_topology, m.os, m.arch, m.audited_user_homes, report.elapsed_ms
    );
    println!(
        " [体检得分] {} / 100  |  整体判断: {}",
        m.health_score,
        risk_grade_plain(&m.risk_grade)
    );
    println!("------------------------------------------------------------------------");
    println!(
        " • 电脑里装了哪些 AI 工具   : {} 款（编程 {} / 办公 {} / 其他 {} | 插件技能 {} 个 | MCP 配置 {} 份）",
        m.shadow_ai_total,
        m.coding_agents_count,
        m.office_agents_count,
        m.other_ai_count,
        m.total_skills,
        m.mcp_configs_total
    );
    if !agent_names.is_empty() {
        println!("   └─ 查到的工具            : {}", agent_names.join(", "));
    }
    println!(
        " • AI 旧聊天记录里留的密码  : {} 处（同一个密码在多处重复使用: {} 个）",
        m.offline_session_secret_hits, m.cross_carrier_reused_keys
    );
    println!(
        " • 服务器钥匙与配置明文密码 : 没设密码的服务器登录钥匙 {} 把（已加密 {} 把）| 配置文件明文密码 {} 项（{} 份文件）",
        m.unencrypted_ssh_keys,
        m.encrypted_ssh_keys,
        m.env_and_cred_secret_keys,
        m.env_and_cred_files
    );
    println!(
        " • 容易漏传或敞开的高危项   : 没进 .gitignore 的敏感文件 {} 份 | 自动放行命令/对外开放端口 {} 项",
        m.unignored_sensitive_files,
        m.high_risk_agent_configs + m.wildcard_exposed_ai_ports
    );

    if !report.blast_chains.is_empty() {
        println!("------------------------------------------------------------------------");
        println!(" [最需要留意的几处隐患]");
        for (idx, c) in report.blast_chains.iter().enumerate() {
            println!("  {}. [{}] {}", idx + 1, severity_plain(&c.severity), c.title);
            println!("     查到了什么: {}", c.evidence_summary);
            println!("     建议怎么做: {}", c.immediate_mitigation);
        }
    }

    println!("------------------------------------------------------------------------");
    if let Some(hp) = html_path {
        println!(" [网页报告] 本地 HTML 体检单 : {}", hp.display());
    }
    if let Some(sp) = summary_path {
        println!(
            " [团队汇总] <=2KB 纯数字统计 : {}（仅用于线下汇总，不会上传）",
            sp.display()
        );
    }
    println!(" [长期防护] 免费安装实时防泄露护栏 : https://materiamind.cn/agentsafe");
    println!("========================================================================");
}

fn risk_grade_plain(grade: &str) -> &'static str {
    match grade {
        "CRITICAL" => "需要马上处理",
        "HIGH" => "建议尽快处理",
        "MEDIUM" => "建议留意",
        _ => "整体较安全",
    }
}

fn severity_plain(sev: &str) -> &'static str {
    match sev {
        "CRITICAL" => "需要马上处理",
        "HIGH" => "建议尽快处理",
        "MEDIUM" => "建议留意",
        _ => "提示",
    }
}

fn print_agent_digest(
    report: &FullAuditReport,
    html_path: Option<&Path>,
    summary_path: Option<&Path>,
) {
    let m = &report.metrics;
    let sha_short: String = report.self_check.binary_sha256.chars().take(16).collect();
    let agent_names: Vec<&str> = report.shadow_agents.iter().map(|a| a.name.as_str()).collect();

    println!("## 本机密码、私钥与 AI 工具体检摘要");
    println!(
        "- **运行前自检**: 4/4 通过（已当场核对不联网、只读不改文件、打码不漏密码，程序 `sha256:{}…`）",
        sha_short
    );
    println!(
        "- **体检得分与判断**: **{} / 100**（{}）· 用时 `{} ms`",
        m.health_score,
        risk_grade_plain(&m.risk_grade),
        report.elapsed_ms
    );
    println!(
        "- **电脑里装的 AI 工具**: 共 **{} 款**（{}）· 插件技能 **{} 个** · MCP 配置 **{} 份**",
        m.shadow_ai_total,
        if agent_names.is_empty() {
            "未查到".to_string()
        } else {
            agent_names.join(", ")
        },
        m.total_skills,
        m.mcp_configs_total
    );
    println!(
        "- **密码与钥匙排查**: AI 旧聊天记录里留着的密码 **{} 处**（同一个密码在多处重复使用 **{} 个**）、没设密码的服务器登录钥匙 **{} 把**、配置文件明文密码 **{} 项**、没放进 `.gitignore` 的敏感文件 **{} 份**",
        m.offline_session_secret_hits,
        m.cross_carrier_reused_keys,
        m.unencrypted_ssh_keys,
        m.env_and_cred_secret_keys,
        m.unignored_sensitive_files
    );
    if !report.blast_chains.is_empty() {
        println!("- **需要优先处理的隐患**:");
        for c in &report.blast_chains {
            println!(
                "  - **[{}] {}**: {} -> {}",
                severity_plain(&c.severity),
                c.title,
                c.evidence_summary,
                c.immediate_mitigation
            );
        }
    }
    if let Some(hp) = html_path {
        println!("- **已生成本地 HTML 体检报告**: `{}`", hp.display());
    }
    if let Some(sp) = summary_path {
        println!(
            "- **已生成 <=2KB 线下汇总纯数字统计**: `{}`（仅用于线下汇总，不会上传）",
            sp.display()
        );
    }
    println!("- **打码说明**: 以上摘要与 HTML 报告只保留密码开头的类型标记与长度，不会输出密码本身。");
    println!("- **长期实时防护（个人版免费）**: 如需平时自动拦住 AI 偷读密码与误改文件，可访问 https://materiamind.cn/agentsafe");
}

fn open_in_browser(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(path).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
    #[cfg(windows)]
    {
        let _ = crate::hidden_command("cmd")
            .args(["/C", "start", ""])
            .arg(path)
            .spawn();
    }
}
