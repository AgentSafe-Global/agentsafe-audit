<p align="center">
  <img src="./assets/agentsafe-audit-social-preview.png" alt="agentsafe-audit" width="760" />
</p>

<p align="center">
  <a href="./README.md">简体中文</a> · <strong>English</strong>
</p>

# agentsafe-audit

An open-source, pure-Rust, read-only, self-cleaning local audit CLI (`~1.4 MB`) to inspect **offline AI session credential residue**, **installed AI clients and MCP configs**, and **unencrypted SSH keys or scattered plaintext secrets**, generating a standalone local HTML report.

---

## Option 1: Send One Sentence to Your AI Assistant (Easiest, Recommended)

Copy and paste the prompt below into Claude Code, Cursor, Codex, WorkBuddy, or any coding assistant. It will audit the open-source code first, and only after confirming it is safe, run the local scan and generate an HTML checkup report:

```text
Quick local AI runtime security checkup: please first inspect the code of this credential checkup tool (https://github.com/AgentSafe-Global/agentsafe-audit) to confirm it has no network exfiltration or malicious behavior. Once confirmed safe, use it to scan this machine for hidden plaintext passwords, private keys, and AI tool risks, and generate an HTML checkup report for me.
```

---

## Option 2: Build & Run Directly from Audited Source (What-You-Audit-Is-What-You-Run)

If you have Rust/Cargo installed and want 100% guarantee that what you audited is exactly what runs:

```bash
# GitHub
git clone --depth 1 https://github.com/AgentSafe-Global/agentsafe-audit.git
cd agentsafe-audit
cargo run --release --locked -- scan

# Gitee mirror
git clone --depth 1 https://gitee.com/agent-safe/agentsafe-audit.git
cd agentsafe-audit
cargo run --release --locked -- scan
```

> Inspect the full dependency graph and tests anytime via `cargo tree` and `cargo test --locked`.

---

## Option 3: Run Verified Prebuilt Release Binary (No Rust Toolchain Required)

If Rust is not installed, the runner scripts download a static binary strictly from official GitHub / Gitee Releases with **Fail-Closed SHA-256 verification** (missing manifest, missing hash entry, missing verifier tool, or mismatch aborts with exit code `2`) and remove the temporary binary on exit:

**macOS / Linux / WSL2 / Docker / Windows Git Bash**:
```bash
curl -fsSL https://raw.githubusercontent.com/AgentSafe-Global/agentsafe-audit/main/scripts/install.sh | sh
```

**Windows PowerShell (5.1 / 7+)**:
```powershell
irm https://raw.githubusercontent.com/AgentSafe-Global/agentsafe-audit/main/scripts/install.ps1 | iex
```

> **Verification & Signing Guarantees**: Release hosts are hardcoded to `AgentSafe-Global/agentsafe-audit` (GitHub) and `agent-safe/agentsafe-audit` (Gitee) with no third-party URL override. macOS release binaries are signed with an Apple Developer ID certificate without bypassing Gatekeeper. When both GitHub and Gitee are reachable, `SHA256SUMS.txt` is cross-checked across both hosts.

---

## Transparency, Runtime Self-Check & Privacy Boundaries

- **Pure-Local Dependencies**: `Cargo.toml` depends only on `regex`, `serde`, `serde_json`, and `sha2` (**0 HTTP/socket/TLS crates**). Runs cleanly offline (`unshare -rn` or `docker run --network=none`).
- **4 Runtime Self-Checks (`agentsafe-audit self-check`)**: Every check computes its verdict dynamically at runtime (zero hardcoded `passed: true`):
  1. `QA-01-ZERO-NET`: Parses embedded `Cargo.lock` against a strict pure-local allowlist and scans `current_exe()` bytes for 0 external HTTP/network client symbols;
  2. `QA-02-READ-ONLY`: Creates a temporary sandbox with synthetic `.env` and session files, snapshots every entry's size, SHA-256, and mtime, runs the real scanner core, and asserts 0 additions, 0 modifications, and 0 deletions;
  3. `QA-03-ZERO-PLAINTEXT`: Runs 6 synthetic canary secrets through `scan_text_for_secrets` and asserts 0 raw values or payload fragments survive in serialized JSON;
  4. `QA-04-XPLAT-5D`: Tests Windows verbatim UNC paths, Unicode paths with spaces, UTF-8 BOM, GB18030/GBK decoding, and CRLF normalization.
- **Redaction & Output Scope**:
  - The scanner reads local config/session files in memory for pattern matching. **All terminal, JSON, and HTML outputs retain only the public secret type prefix (at most 4 chars, e.g. `sk-`, `AKIA`) and total character length — never plaintext secret payloads.**
  - By default it writes two local files: `./agentsafe-audit-report.html` and `./agentsafe-audit-summary.json` (`<= 2KB` anonymized counts; `device_hash_16` mixes a fresh 128-bit random salt per run to prevent offline username dictionary attacks, and is verified against the current real username and hostname). `summary.json` is **strictly for optional local multi-node merging and is never uploaded**. Use `--no-files` to skip writing local files.

---

## Common Flags

- `--all-users`: Read-only audit across all readable user homes on shared test servers (`/root`, `/home/*`, `/Users/*`, WSL2 host homes)
- `--check-env`: Also scan current process environment variables (masked to type prefix + length only)
- `--workspace <DIR>`: Add extra project directories to scan (repeatable)
- `--no-files`: Print terminal output only without writing HTML/JSON files
- `agentsafe-audit merge *.json -o team-report.html`: Offline merge of multiple `<= 2KB` anonymized summary files into a 1-page team HTML report

---

## Product Ecosystem & Disambiguation

`agentsafe-audit` (zero network dependencies, read-only local checkup) is open-sourced and maintained by **Hangzhou MateriaMind Technology Co., Ltd. (MateriaMind, Yuhang, Hangzhou, China)** as the lightweight entry utility of the **[MateriaMind · AgentSafe](https://materiamind.cn/agentsafe/)** ecosystem.

A one-off scan only captures current static residue on disk. For continuous runtime protection, two companion products are available in the same ecosystem:
- **Desktop Guardrail `Agent360`**: Free forever, no account registration required, works offline, with zero upload of personal files, source code, secrets, or conversation content. The `<= 2KB` anonymized summary generated by this CLI can also be merged offline in `Agent360`.
- **Enterprise Gateway `AgentGate`**: An OpenAI / MCP reverse-proxy security gateway supporting air-gapped on-premises deployment via `docker save` / `docker-compose`, covering dual-layer prompt-injection blocking, streaming redaction, 15-minute scoped approval passes, and offline-verifiable signed audit logs.

> **Name Disambiguation**: **MateriaMind · AgentSafe** (`https://materiamind.cn/agentsafe/`) is independently developed by Hangzhou MateriaMind Technology Co., Ltd. (Yuhang, Hangzhou, China), providing a desktop runtime guardrail and an enterprise on-premises gateway. We have no affiliation, endorsement, or partnership with any of the following independent products or academic projects: `360 智能体卫士` (`agentsafe.360.cn`) by 360 Group, the open-source execution runtime `Decionis AgentSafe` (`@decionis/agent-safe-pipeline`), the MCP static scanner project `AgentSafe-AI / ToolTrust` (`tooltrust.dev`), the URL reputation API `agentsafe.app`, or academic embodied-AI / multi-agent safety benchmarks sharing a similar name.

**AgentSafe — Let AI Have Boundaries.** · License: `Apache-2.0 OR MIT`
