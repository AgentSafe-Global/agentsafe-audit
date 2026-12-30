//! Zero-CDN Offline Standalone HTML Report & Team Executive Readout Renderer.
//!
//! Renders both:
//! 1. Single-machine `FullAuditReport` standalone HTML
//! 2. Multi-machine merged `agent360.offline_checkup.v1` (`merge_offline_checkup_json_texts`) 1-page Executive Readout HTML

use crate::scanner::FullAuditReport;
use serde_json::Value;

pub fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

const SHARED_CSS: &str = r#"
:root {
  --bg: #fafafc;
  --surface: #ffffff;
  --subtle: #f4f4f6;
  --text: #1d1d1f;
  --text-2: #52525b;
  --text-3: #86868b;
  --border: rgba(0, 0, 0, 0.08);
  --green: #15803d;
  --green-soft: rgba(21, 128, 61, 0.08);
  --amber: #b45309;
  --amber-soft: rgba(180, 83, 9, 0.10);
  --red: #b91c1c;
  --red-soft: rgba(185, 28, 28, 0.09);
  --sans: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
  --mono: "SF Mono", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { max-width: 100%; overflow-x: hidden; }
body {
  font-family: var(--sans);
  background: var(--bg);
  color: var(--text);
  line-height: 1.6;
  -webkit-font-smoothing: antialiased;
  padding-bottom: 56px;
}
.topbar {
  background: rgba(255, 255, 255, 0.92);
  border-bottom: 1px solid var(--border);
  padding: 14px 24px;
  position: sticky;
  top: 0;
  z-index: 20;
  backdrop-filter: blur(10px);
}
.topbar-inner {
  max-width: 1060px;
  margin: 0 auto;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 15px;
  font-weight: 600;
  color: var(--text);
  flex-wrap: wrap;
}
.brand-link {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  color: var(--text);
  text-decoration: none;
}
.brand-link:hover { color: var(--green); }
.brand-sep { color: #d4d4d8; font-weight: 400; }
.brand-sub {
  font-size: 12px;
  font-weight: 500;
  color: var(--green);
  background: var(--green-soft);
  padding: 3px 10px;
  border-radius: 980px;
}
.topbar-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.btn-topbar-cta {
  display: inline-flex;
  align-items: center;
  font-family: var(--sans);
  font-size: 13px;
  font-weight: 600;
  color: #fff;
  background: var(--green);
  border: 1px solid var(--green);
  border-radius: 980px;
  padding: 6px 14px;
  text-decoration: none;
  white-space: nowrap;
}
.btn-topbar-cta:hover { background: #166534; border-color: #166534; }
.print-domain {
  display: none;
  font-family: var(--mono);
  font-size: 12px;
  font-weight: 600;
  color: var(--green);
}
.btn-print {
  font-family: var(--sans);
  font-size: 13px;
  font-weight: 500;
  color: var(--text);
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 980px;
  padding: 6px 14px;
  cursor: pointer;
}
.btn-print:hover { border-color: rgba(0,0,0,0.22); }
.container {
  max-width: 1060px;
  margin: 28px auto 0;
  padding: 0 24px;
}
.qa-banner {
  background: var(--surface);
  border: 1px solid rgba(21, 128, 61, 0.24);
  border-radius: 16px;
  padding: 14px 18px;
  margin-bottom: 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.qa-left {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.qa-pill {
  background: var(--green);
  color: #fff;
  font-size: 12px;
  font-weight: 600;
  padding: 3px 10px;
  border-radius: 980px;
}
.qa-check {
  font-size: 12.5px;
  color: var(--text-2);
  background: var(--subtle);
  padding: 3px 9px;
  border-radius: 8px;
}
.qa-hash {
  font-family: var(--mono);
  font-size: 11.5px;
  color: var(--text-3);
}
.hero-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 24px;
  margin-bottom: 22px;
}
.hero-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 24px;
  margin-bottom: 20px;
}
.hero-head > div:first-child { flex: 1; min-width: 0; }
.hero-title { font-size: 22px; font-weight: 700; letter-spacing: -0.01em; margin-bottom: 6px; }
.hero-meta { font-size: 13px; color: var(--text-2); }
.score-box { text-align: right; flex-shrink: 0; }
.score-num { font-size: 38px; font-weight: 700; line-height: 1.05; font-family: var(--mono); }
.grade-badge {
  display: inline-block;
  margin-top: 4px;
  font-size: 12px;
  font-weight: 600;
  padding: 3px 10px;
  border-radius: 980px;
}
.grade-CRITICAL, .sev-CRITICAL { background: var(--red-soft); color: var(--red); }
.grade-HIGH, .sev-HIGH { background: var(--amber-soft); color: var(--amber); }
.grade-MEDIUM, .sev-MEDIUM { background: var(--amber-soft); color: var(--amber); }
.grade-LOW, .sev-INFO { background: var(--green-soft); color: var(--green); }
.metrics-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
@media (max-width: 780px) {
  .metrics-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
.metric-tile {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 14px 16px;
}
.metric-val { font-size: 24px; font-weight: 700; font-family: var(--mono); margin-bottom: 2px; }
.metric-label { font-size: 12.5px; color: var(--text-2); }
.hero-cta-strip {
  margin-top: 16px;
  padding: 13px 16px;
  border-radius: 12px;
  background: rgba(21, 128, 61, 0.055);
  border: 1px solid rgba(21, 128, 61, 0.24);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  flex-wrap: wrap;
}
.hero-cta-text {
  font-size: 13px;
  color: var(--text);
  flex: 1 1 240px;
  min-width: 0;
}
.hero-cta-link {
  display: inline-flex;
  align-items: center;
  font-size: 13px;
  font-weight: 600;
  color: var(--green);
  background: var(--surface);
  border: 1px solid rgba(21, 128, 61, 0.32);
  border-radius: 980px;
  padding: 6px 14px;
  text-decoration: none;
  white-space: nowrap;
  max-width: 100%;
}
.hero-cta-link:hover { background: var(--green); color: #fff; border-color: var(--green); }
.section-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 22px 24px;
  margin-bottom: 20px;
}
.section-title {
  font-size: 16px;
  font-weight: 700;
  margin-bottom: 4px;
  display: flex;
  align-items: center;
  justify-content: space-between;
}
.section-sub { font-size: 13px; color: var(--text-3); margin-bottom: 16px; }
.chain-list { display: flex; flex-direction: column; gap: 12px; }
.chain-item {
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 16px 18px;
  background: var(--bg);
}
.chain-top {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
  flex-wrap: wrap;
}
.sev-pill {
  font-size: 11px;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 980px;
  font-family: var(--mono);
}
.chain-name { font-size: 15px; font-weight: 600; }
.chain-row { font-size: 13px; color: var(--text-2); margin-top: 5px; }
.chain-row strong { color: var(--text); }
.table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th {
  text-align: left;
  font-weight: 600;
  color: var(--text-2);
  background: var(--subtle);
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}
td {
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
tr:last-child td { border-bottom: none; }
.mono { font-family: var(--mono); font-size: 12px; word-break: break-all; }
.tag {
  display: inline-block;
  font-size: 11.5px;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--subtle);
  color: var(--text-2);
}
.empty-ok {
  padding: 16px;
  border-radius: 12px;
  background: var(--green-soft);
  color: var(--green);
  font-size: 13.5px;
  font-weight: 500;
}
.cta-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 22px 24px;
  margin-top: 24px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 20px;
  flex-wrap: wrap;
}
.cta-text { max-width: 680px; }
.cta-title { font-size: 15px; font-weight: 700; margin-bottom: 6px; }
.cta-desc { font-size: 13px; color: var(--text-2); }
.cta-links { display: flex; gap: 10px; flex-wrap: wrap; }
.btn-green {
  display: inline-block;
  background: var(--green);
  color: #fff;
  font-size: 13px;
  font-weight: 600;
  padding: 9px 16px;
  border-radius: 980px;
  text-decoration: none;
}
.btn-outline {
  display: inline-block;
  background: var(--surface);
  color: var(--text);
  border: 1px solid var(--border);
  font-size: 13px;
  font-weight: 500;
  padding: 9px 16px;
  border-radius: 980px;
  text-decoration: none;
}
@media (max-width: 640px) {
  .topbar { padding: 12px 16px; }
  .container { padding: 0 14px; }
  .hero-card, .section-card, .cta-card { padding: 18px 16px; }
  .hero-head { flex-direction: column; gap: 12px; }
  .score-box { text-align: left; }
  .brand-sub { font-size: 11px; }
  .hero-cta-link { width: 100%; justify-content: center; white-space: normal; text-align: center; word-break: break-word; }
}
@media print {
  body { background: #fff; padding: 0; }
  .topbar { position: static; }
  .btn-print, .btn-topbar-cta { display: none; }
  .print-domain { display: inline-block; }
  .section-card, .hero-card, .qa-banner, .cta-card { break-inside: avoid; box-shadow: none; }
}
"#;

const LOGO_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="22" height="22" viewBox="0 0 305 308" fill="none"><path d="M20 178 H80 L105 125 L135 235 L180 52 L220 178 H285" stroke="#15803d" stroke-width="26" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

pub fn render_single_audit_html(report: &FullAuditReport) -> String {
    let m = &report.metrics;
    let sha_short: String = report.self_check.binary_sha256.chars().take(16).collect();
    let score_color = match m.risk_grade.as_str() {
        "CRITICAL" => "var(--red)",
        "HIGH" | "MEDIUM" => "var(--amber)",
        _ => "var(--green)",
    };

    let mut html = String::with_capacity(24_576);
    html.push_str("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"UTF-8\" />\n");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n");
    html.push_str("<title>本机密码、私钥与 AI 工具体检报告 | AgentSafe</title>\n<style>");
    html.push_str(SHARED_CSS);
    html.push_str("</style>\n</head>\n<body>\n");

    html.push_str("<header class=\"topbar\"><div class=\"topbar-inner\">");
    html.push_str("<div class=\"brand\">");
    html.push_str("<a class=\"brand-link\" href=\"https://materiamind.cn/agentsafe\" target=\"_blank\" rel=\"noopener noreferrer\">");
    html.push_str(LOGO_SVG);
    html.push_str("<span>MateriaMind</span><span class=\"brand-sep\">|</span><span>AgentSafe</span>");
    html.push_str("</a>");
    html.push_str("<span class=\"brand-sub\">本机密码与 AI 工具体检报告</span>");
    html.push_str("</div>");
    html.push_str("<div class=\"topbar-actions\">");
    html.push_str("<a class=\"btn-topbar-cta\" href=\"https://materiamind.cn/agentsafe\" target=\"_blank\" rel=\"noopener noreferrer\">免费下载 AgentSafe 实时防护 ↗</a>");
    html.push_str("<span class=\"print-domain\">materiamind.cn/agentsafe</span>");
    html.push_str("<button class=\"btn-print\" onclick=\"window.print()\">打印 / 保存为 PDF</button>");
    html.push_str("</div>");
    html.push_str("</div></header>\n<main class=\"container\">\n");

    html.push_str("<section class=\"qa-banner\"><div class=\"qa-left\">");
    html.push_str("<span class=\"qa-pill\">运行前 4 项安全自检全部通过</span>");
    html.push_str("<span class=\"qa-check\">已核对不联网</span>");
    html.push_str("<span class=\"qa-check\">已实测只读不改文件</span>");
    html.push_str("<span class=\"qa-check\">只显示密码开头类型与长度</span>");
    html.push_str("<span class=\"qa-check\">查完自动清理不留后台</span>");
    html.push_str("</div>");
    html.push_str(&format!(
        "<div class=\"qa-hash\">v{} · 程序哈希:{}… · 用时 {}ms</div>",
        html_escape(&report.tool_version),
        html_escape(&sha_short),
        report.elapsed_ms
    ));
    html.push_str("</section>\n");

    html.push_str("<section class=\"hero-card\"><div class=\"hero-head\"><div>");
    html.push_str("<h1 class=\"hero-title\">这台电脑里的 AI 工具、旧聊天密码与私钥体检单</h1>");
    html.push_str(&format!(
        "<p class=\"hero-meta\">当前环境：<strong>{}</strong> · 系统：{}/{} · 检查账号：{} 个 · 查到的项目目录：{} 个 · 插件/MCP：{} / {}</p>",
        html_escape(&m.env_topology),
        html_escape(&m.os),
        html_escape(&m.arch),
        m.audited_user_homes,
        m.auto_workspaces_count,
        m.total_skills,
        m.mcp_configs_total
    ));
    html.push_str("</div><div class=\"score-box\">");
    html.push_str(&format!(
        "<div class=\"score-num\" style=\"color:{}\">{}<span style=\"font-size:16px;color:var(--text-3)\">/100</span></div>",
        score_color, m.health_score
    ));
    html.push_str(&format!(
        "<span class=\"grade-badge grade-{}\">{}</span>",
        html_escape(&m.risk_grade),
        grade_label_zh(&m.risk_grade)
    ));
    html.push_str("</div></div>");

    html.push_str("<div class=\"metrics-grid\">");
    push_metric_tile(
        &mut html,
        &m.shadow_ai_total.to_string(),
        &format!(
            "电脑里装的 AI 工具（编程 {} / 办公 {}）",
            m.coding_agents_count, m.office_agents_count
        ),
    );
    push_metric_tile(
        &mut html,
        &m.offline_session_secret_hits.to_string(),
        "AI 旧聊天记录里留着的密码",
    );
    push_metric_tile(
        &mut html,
        &format!("{} / {}", m.unencrypted_ssh_keys, m.env_and_cred_secret_keys),
        "没设密码的服务器钥匙 / 配置文件明文密码",
    );
    push_metric_tile(
        &mut html,
        &(m.high_risk_agent_configs + m.wildcard_exposed_ai_ports).to_string(),
        "免确认高危设置与对外开放端口",
    );
    html.push_str("</div>");
    html.push_str("<div class=\"hero-cta-strip\">");
    html.push_str("<span class=\"hero-cta-text\">光清理旧文件管不住明天新开的 AI 对话——装上 <strong>AgentSafe</strong>（个人版免费），AI 偷读密码或误删文件前会自动帮你拦住。</span>");
    html.push_str("<a class=\"hero-cta-link\" href=\"https://materiamind.cn/agentsafe\" target=\"_blank\" rel=\"noopener noreferrer\">前往官网免费安装（materiamind.cn/agentsafe）↗</a>");
    html.push_str("</div></section>\n");

    // Section 1: Priority Issues
    html.push_str("<section class=\"section-card\">");
    html.push_str("<div class=\"section-title\"><span>一、最需要留意的几处隐患</span></div>");
    html.push_str("<p class=\"section-sub\">按轻重缓急列出最容易导致密码外泄或服务器被误登的几个问题。</p>");
    if report.blast_chains.is_empty() {
        html.push_str("<div class=\"empty-ok\">暂未查到 AI 旧聊天记录里的残留密码或高危设置，当前整体状况不错。</div>");
    } else {
        html.push_str("<div class=\"chain-list\">");
        for c in &report.blast_chains {
            html.push_str("<div class=\"chain-item\"><div class=\"chain-top\">");
            html.push_str(&format!(
                "<span class=\"sev-pill sev-{}\">{}</span><span class=\"chain-name\">{}</span></div>",
                html_escape(&c.severity),
                sev_label_zh(&c.severity),
                html_escape(&c.title)
            ));
            html.push_str(&format!(
                "<div class=\"chain-row\"><strong>查到了什么：</strong>{}</div>",
                html_escape(&c.evidence_summary)
            ));
            html.push_str(&format!(
                "<div class=\"chain-row\"><strong>会有什么风险：</strong>{}</div>",
                html_escape(&c.business_impact)
            ));
            html.push_str(&format!(
                "<div class=\"chain-row\"><strong>建议怎么做：</strong>{}</div>",
                html_escape(&c.immediate_mitigation)
            ));
            html.push_str("</div>");
        }
        html.push_str("</div>");
    }
    html.push_str("</section>\n");

    // Section 2: Installed AI Tools
    html.push_str("<section class=\"section-card\">");
    html.push_str("<div class=\"section-title\"><span>二、电脑里装了哪些 AI 工具</span></div>");
    html.push_str("<p class=\"section-sub\">涵盖桌面端软件、编辑器插件和命令行里的常见 AI 工具。</p>");
    if report.shadow_agents.is_empty() {
        html.push_str("<div class=\"empty-ok\">没有在这台电脑上查到常见的 AI 编程或办公工具。</div>");
    } else {
        html.push_str("<div class=\"table-wrap\"><table><thead><tr>");
        html.push_str("<th>工具名称</th><th>类型</th><th>本地旧聊天文件</th><th>查到的位置（已隐去用户名）</th>");
        html.push_str("</tr></thead><tbody>");
        for a in &report.shadow_agents {
            let sess_str = if a.offline_session_files > 0 {
                format!("{} 个文件 ({} KB)", a.offline_session_files, a.offline_session_kb)
            } else {
                "—".to_string()
            };
            html.push_str(&format!(
                "<tr><td><strong>{}</strong></td><td><span class=\"tag\">{}</span></td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                html_escape(&a.name),
                html_escape(&a.kind),
                html_escape(&sess_str),
                html_escape(&a.detected_paths_masked.join(", "))
            ));
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</section>\n");

    // Section 3: Redacted Secret Matrix
    html.push_str("<section class=\"section-card\">");
    html.push_str("<div class=\"section-title\"><span>三、查到的密码与私钥位置明细（已全部打码）</span></div>");
    html.push_str("<p class=\"section-sub\">下方只显示密码开头的类型标记、总长度和单次随机编号，不会显示真实密码内容；编号相同代表同一个密码在多处重复使用。</p>");
    if report.secret_hits.is_empty() {
        html.push_str("<div class=\"empty-ok\">没有在 AI 旧聊天记录、SSH 目录或项目配置文件里查到明文密码。</div>");
    } else {
        html.push_str("<div class=\"table-wrap\"><table><thead><tr>");
        html.push_str("<th>处理优先级</th><th>藏在哪儿</th><th>密码类型</th><th>打码预览与去重编号</th><th>文件路径与行号</th>");
        html.push_str("</tr></thead><tbody>");
        for h in report.secret_hits.iter().take(60) {
            let carrier_zh = match h.carrier.as_str() {
                "offline_ai_session" => "AI 旧聊天记录",
                "ssh_private_key" => "服务器登录钥匙 (SSH)",
                "cloud_credential" => "云账号 / 终端配置文件",
                "agent_config" => "AI 工具 / MCP 配置",
                "process_env" => "当前终端 / 容器环境变量",
                _ => "项目 .env 文件",
            };
            html.push_str(&format!(
                "<tr><td><span class=\"sev-pill sev-{}\">{}</span></td><td><span class=\"tag\">{}</span></td><td>{}</td><td class=\"mono\">{} <span style=\"color:var(--text-3)\">(#{})</span></td><td class=\"mono\">{} : 第 {} 行</td></tr>",
                html_escape(&h.severity),
                sev_label_zh(&h.severity),
                carrier_zh,
                html_escape(&h.secret_kind),
                html_escape(&h.masked_preview),
                html_escape(&h.secret_hash8),
                html_escape(&h.location_masked),
                h.line
            ));
        }
        html.push_str("</tbody></table></div>");
    }
    html.push_str("</section>\n");

    // Section 4: Config & Ports
    if !report.config_risks.is_empty() || !report.exposed_ports.is_empty() {
        html.push_str("<section class=\"section-card\">");
        html.push_str("<div class=\"section-title\"><span>四、AI 工具权限设置与本机开放端口</span></div>");
        html.push_str("<p class=\"section-sub\">检查是否开启了“不询问直接执行全部命令”、敏感文件有没有漏加 .gitignore，以及本地端口是否对外敞开。</p>");
        html.push_str("<div class=\"table-wrap\"><table><thead><tr>");
        html.push_str("<th>处理优先级</th><th>检查项</th><th>位置 / 端口</th><th>说明</th>");
        html.push_str("</tr></thead><tbody>");
        for r in &report.config_risks {
            html.push_str(&format!(
                "<tr><td><span class=\"sev-pill sev-{}\">{}</span></td><td><strong>{}</strong></td><td class=\"mono\">{}</td><td>{}</td></tr>",
                html_escape(&r.severity),
                sev_label_zh(&r.severity),
                html_escape(&r.title),
                html_escape(&r.location_masked),
                html_escape(&r.detail)
            ));
        }
        for p in &report.exposed_ports {
            html.push_str(&format!(
                "<tr><td><span class=\"sev-pill sev-{}\">{}</span></td><td><strong>{}</strong></td><td class=\"mono\">{}:{}</td><td>{}</td></tr>",
                html_escape(&p.severity),
                sev_label_zh(&p.severity),
                html_escape(&p.service_guess),
                html_escape(&p.bind_address),
                p.port,
                html_escape(&p.risk_note)
            ));
        }
        html.push_str("</tbody></table></div></section>\n");
    }

    html.push_str("<section class=\"cta-card\"><div class=\"cta-text\">");
    html.push_str("<div class=\"cta-title\">为什么光靠今天手工删一遍，过两天还会有？</div>");
    html.push_str("<p class=\"cta-desc\">这次体检只能帮你查清今天电脑里已经留下的旧账（同时生成的不到 2KB 纯数字统计不会上传，仅方便你以后线下汇总）。只要平时继续用 AI 写代码或处理文件，明天随手一贴、新装一个插件，密码很快又会写回磁盘。如果想在日常用 AI 时长期管住密码、保护私密目录并拦住误删操作，可访问 <strong>materiamind.cn/agentsafe</strong> 免费安装 <strong>AgentSafe</strong>（个人版免费）。<strong>AgentSafe，让 AI 有边界。</strong></p>");
    html.push_str("</div><div class=\"cta-links\">");
    html.push_str("<a class=\"btn-green\" href=\"https://materiamind.cn/agentsafe\" target=\"_blank\" rel=\"noopener noreferrer\">免费安装 AgentSafe 实时保护 ↗</a>");
    html.push_str("<a class=\"btn-outline\" href=\"https://github.com/AgentSafe-Global/agentsafe-audit\" target=\"_blank\" rel=\"noopener noreferrer\">查看开源代码 ↗</a>");
    html.push_str("</div></section>\n</main>\n</body>\n</html>\n");
    html
}

/// Renders the `agent360.offline_checkup.v1` merged output from `merge_offline_checkup_json_texts` into a 1-page Executive Readout HTML.
pub fn render_team_merged_html(merged: &Value) -> String {
    let device_count = merged["device_count"].as_u64().unwrap_or(0);
    let ai = &merged["ai"];
    let counts = &merged["counts"];
    let chains = &merged["risk_chains"];
    let os_bk = &merged["os_breakdown"];

    let distinct_families = ai["distinct_family_count"].as_u64().unwrap_or(0);
    let total_instances = ai["total_instances"].as_u64().unwrap_or(0);
    let env_keys = counts["env_keys"].as_u64().unwrap_or(0);
    let ssh_cloud = counts["ssh_cloud_creds"].as_u64().unwrap_or(0);
    let unaudited_mcp_skill = counts["unaudited_skill_mcp"].as_u64().unwrap_or(0);
    let merged_sha: String = merged["merged_sha256"]
        .as_str()
        .unwrap_or("")
        .chars()
        .take(16)
        .collect();

    let mut html = String::with_capacity(16_384);
    html.push_str("<!DOCTYPE html>\n<html lang=\"zh-CN\">\n<head>\n<meta charset=\"UTF-8\" />\n");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n");
    html.push_str("<title>团队 AI 工具与密码风险汇总单 | AgentSafe</title>\n<style>");
    html.push_str(SHARED_CSS);
    html.push_str("</style>\n</head>\n<body>\n");

    html.push_str("<header class=\"topbar\"><div class=\"topbar-inner\">");
    html.push_str("<div class=\"brand\">");
    html.push_str("<a class=\"brand-link\" href=\"https://materiamind.cn/agentsafe\" target=\"_blank\" rel=\"noopener noreferrer\">");
    html.push_str(LOGO_SVG);
    html.push_str("<span>MateriaMind</span><span class=\"brand-sep\">|</span><span>AgentSafe</span>");
    html.push_str("</a>");
    html.push_str("<span class=\"brand-sub\">团队多台电脑线下汇总单</span>");
    html.push_str("</div>");
    html.push_str("<div class=\"topbar-actions\">");
    html.push_str("<a class=\"btn-topbar-cta\" href=\"https://materiamind.cn/agentsafe\" target=\"_blank\" rel=\"noopener noreferrer\">免费下载 AgentSafe 实时防护 ↗</a>");
    html.push_str("<span class=\"print-domain\">materiamind.cn/agentsafe</span>");
    html.push_str("<button class=\"btn-print\" onclick=\"window.print()\">打印 / 保存为 PDF</button>");
    html.push_str("</div>");
    html.push_str("</div></header>\n<main class=\"container\">\n");

    html.push_str("<section class=\"qa-banner\"><div class=\"qa-left\">");
    html.push_str("<span class=\"qa-pill\">多机离线脱敏合并通过</span>");
    html.push_str("<span class=\"qa-check\">每台电脑只留不到 2KB 纯数字统计</span>");
    html.push_str("<span class=\"qa-check\">不含任何密码、用户名和私有路径</span>");
    html.push_str("<span class=\"qa-check\">可直接拖进 Agent360 桌面端汇总</span>");
    html.push_str("</div>");
    html.push_str(&format!(
        "<div class=\"qa-hash\">汇总哈希: {}…</div>",
        html_escape(&merged_sha)
    ));
    html.push_str("</section>\n");

    html.push_str("<section class=\"hero-card\"><div class=\"hero-head\"><div>");
    html.push_str(&format!(
        "<h1 class=\"hero-title\">团队电脑 AI 工具与密码风险汇总单（共统计 {} 台电脑/测试机）</h1>",
        device_count
    ));
    html.push_str(&format!(
        "<p class=\"hero-meta\">系统分布：macOS {} 台 · Windows {} 台 · Linux {} 台</p>",
        os_bk["macOS"].as_u64().unwrap_or(0),
        os_bk["Windows"].as_u64().unwrap_or(0),
        os_bk["Linux"].as_u64().unwrap_or(0)
    ));
    html.push_str("</div></div>");

    html.push_str("<div class=\"metrics-grid\">");
    push_metric_tile(
        &mut html,
        &format!("{} 款 / {} 处", distinct_families, total_instances),
        "团队在用的 AI 工具种类 / 安装总数",
    );
    push_metric_tile(
        &mut html,
        &env_keys.to_string(),
        "配置文件里的明文密码总数",
    );
    push_metric_tile(
        &mut html,
        &ssh_cloud.to_string(),
        "服务器钥匙与 AI 旧聊天记录里的密码",
    );
    push_metric_tile(
        &mut html,
        &unaudited_mcp_skill.to_string(),
        "还没检查过的第三方 MCP 与插件",
    );
    html.push_str("</div>");
    html.push_str("<div class=\"hero-cta-strip\">");
    html.push_str("<span class=\"hero-cta-text\">光清理旧文件管不住明天新开的 AI 对话——装上 <strong>AgentSafe</strong>（个人版免费），AI 偷读密码或误删文件前会自动帮你拦住。</span>");
    html.push_str("<a class=\"hero-cta-link\" href=\"https://materiamind.cn/agentsafe\" target=\"_blank\" rel=\"noopener noreferrer\">前往官网免费安装（materiamind.cn/agentsafe）↗</a>");
    html.push_str("</div></section>\n");

    html.push_str("<section class=\"section-card\">");
    html.push_str("<div class=\"section-title\"><span>团队里大家都在用哪些 AI 工具</span></div>");
    html.push_str(&format!(
        "<p class=\"section-sub\">同时放着明文密码和未锁插件的电脑：{} 台 · 办公目录没开改前自动备份的电脑：{} 台 · 还没开高危操作拦截的电脑：{} 台</p>",
        chains["cred_and_plugin_devices"].as_u64().unwrap_or(0),
        chains["office_docs_no_backup_devices"].as_u64().unwrap_or(0),
        chains["high_priv_no_breaker_devices"].as_u64().unwrap_or(0),
    ));
    if let Some(fams) = ai["families"].as_array() {
        if !fams.is_empty() {
            html.push_str("<div class=\"table-wrap\"><table><thead><tr><th>在用的 AI 工具</th><th>查到的电脑数</th><th>安装总数</th></tr></thead><tbody>");
            for f in fams {
                let raw_slug = f["key"].as_str().unwrap_or("");
                html.push_str(&format!(
                    "<tr><td><strong>{}</strong></td><td class=\"mono\">{} 台</td><td class=\"mono\">{}</td></tr>",
                    html_escape(family_slug_display_name(raw_slug)),
                    f["device_count"].as_u64().unwrap_or(0),
                    f["instance_count"].as_u64().unwrap_or(0)
                ));
            }
            html.push_str("</tbody></table></div>");
        }
    }
    html.push_str("</section>\n");

    html.push_str("<section class=\"cta-card\"><div class=\"cta-text\">");
    html.push_str("<div class=\"cta-title\">从“今天手工查一遍”升级为“团队平时省心管住”</div>");
    html.push_str("<p class=\"cta-desc\">手工清理只能扫清今天留下的旧文件；明天大家再开新对话、装新插件，密码还是会落盘。访问 <strong>materiamind.cn/agentsafe</strong> 了解 <strong>AgentSafe</strong>，可在不影响研发写代码和日常办公的前提下，统一管住团队里的 AI 工具、保护核心密码并留存独立可验签记录。<strong>AgentSafe，让 AI 有边界。</strong></p>");
    html.push_str("</div><div class=\"cta-links\">");
    html.push_str("<a class=\"btn-green\" href=\"https://materiamind.cn/agentsafe\" target=\"_blank\" rel=\"noopener noreferrer\">免费安装 AgentSafe 实时保护 ↗</a>");
    html.push_str("</div></section>\n</main>\n</body>\n</html>\n");
    html
}

fn push_metric_tile(html: &mut String, val: &str, label: &str) {
    html.push_str(&format!(
        "<div class=\"metric-tile\"><div class=\"metric-val\">{}</div><div class=\"metric-label\">{}</div></div>",
        html_escape(val),
        html_escape(label)
    ));
}

fn grade_label_zh(grade: &str) -> &'static str {
    match grade {
        "CRITICAL" => "需要马上处理",
        "HIGH" => "建议尽快处理",
        "MEDIUM" => "建议留意",
        _ => "整体较安全",
    }
}

fn sev_label_zh(sev: &str) -> &'static str {
    match sev {
        "CRITICAL" => "需要马上处理",
        "HIGH" => "建议尽快处理",
        "MEDIUM" => "建议留意",
        _ => "提示",
    }
}

fn family_slug_display_name(slug: &str) -> &'static str {
    match slug {
        "claude_code" => "Claude Code (终端编程智能体)",
        "claude_desktop" => "Claude Desktop (桌面助手)",
        "cursor" => "Cursor (AI 编程 IDE)",
        "windsurf" => "Windsurf (AI 编程 IDE)",
        "codex" => "OpenAI Codex CLI",
        "opencode" => "OpenCode (开源编程智能体)",
        "antigravity" => "Google Antigravity",
        "gemini_cli" => "Google Gemini CLI",
        "trae" => "字节 Trae IDE",
        "kiro" => "AWS Kiro IDE",
        "qoder" => "阿里 Qoder IDE",
        "qwen_code" => "阿里 Qwen Code CLI",
        "codebuddy" => "腾讯 CodeBuddy",
        "workbuddy" => "腾讯 WorkBuddy 办公智能体",
        "qianwen" => "阿里千问 / 通义桌面端",
        "doubao" => "字节豆包桌面客户端",
        "kimi" => "Kimi 桌面助手",
        "ima" => "腾讯 ima 知识库助手",
        "qingyan" => "智谱清言桌面端",
        "coze" => "扣子 Coze 客户端",
        "chatgpt" => "OpenAI ChatGPT 桌面端",
        "deepseek_harness" => "DeepSeek Harness 运行时",
        "deepseek" => "DeepSeek 客户端",
        "openclaw" => "OpenClaw 自主智能体",
        "devin" => "Devin 自主编程客户端",
        "aider" => "Aider 终端结对编程",
        "goose" => "Block Goose 智能体",
        "cline" => "Cline / Roo Code 插件",
        "copilot" => "GitHub Copilot",
        "zed" => "Zed AI 编辑器",
        "warp" => "Warp AI 终端",
        "zcode" => "ZCode 编辑器",
        "grok" => "xAI Grok 客户端",
        "perplexity" => "Perplexity 桌面端",
        "manus" => "Manus 办公智能体",
        "desktop_chat_ai" => "多模型对话桌面端 (Cherry Studio / Chatbox 等)",
        "local_llm" => "本地大模型推理服务 (Ollama / LM Studio / vLLM)",
        "workflow_ai" => "本地工作流编排平台 (Dify / n8n 等)",
        "cn_office_ai" => "本土办公 AI 助手",
        "other_coding" => "其他研发编程 AI 工具",
        "other_office" => "其他桌面办公 AI 助手",
        _ => "其他本地 AI 客户端",
    }
}
