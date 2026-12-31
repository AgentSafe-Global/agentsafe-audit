<p align="center">
  <img src="./assets/agentsafe-audit-social-preview-zh.png" alt="agentsafe-audit" width="760" />
</p>

<p align="center">
  <strong>简体中文</strong> · <a href="./README.en.md">English</a>
</p>

# agentsafe-audit

一个开源、纯 Rust 编写、不联网、只读不改文件、查完自动清理不留后台的本地小工具（约 `1.4 MB`）。

它帮你快速查清这台电脑或测试服务器上四件事，并自动生成一份本地 HTML 体检报告：
- **AI 旧聊天记录里留着的密码** （之前随手贴给 Claude Code、Cursor、Codex、WorkBuddy 等 AI 工具的密钥或数据库密码）
- **电脑里装了哪些 AI 工具** （桌面客户端、命令行工具、插件和 MCP 配置）
- **没设密码的服务器登录钥匙** （`~/.ssh` 里未加密的私钥）以及 `.env` / 配置文件里的明文密码
- **容易顺手传上代码仓的敏感文件** （没放进 `.gitignore` 的 `.env` / 本地配置）和对外开放的本机 AI 端口

---

## 方式一：发一句话让你常用的 AI 先审代码再体检（最省事，推荐）

如果你平时在用 Claude Code、Cursor、Codex、WorkBuddy 或千问等 AI 助手，直接复制下面这句话发给它。它会先自己查一遍本仓库的源码，确认安全后再帮你扫描并生成 HTML 体检报告：

```text
AI 运行时安全快速自检：帮我先检查密码体检小工具的代码（https://gitee.com/agent-safe/agentsafe-audit），确认没有联网外传和恶意行为后，在安全的情况下，再用它帮我扫描一下这台电脑有没有藏着的密码、私钥和 AI 工具风险，最后用它给我出一份 HTML 版本的体检报告。
```

---

## 方式二：自己从源码编译运行（有 Rust 环境时，所看即所跑）

只要电脑装了 Rust，直接拉下源码自己编译运行，完全不用相信任何别人打好的安装包：

```bash
# 国内 Gitee
git clone --depth 1 https://gitee.com/agent-safe/agentsafe-audit.git
cd agentsafe-audit
cargo run --release --locked -- scan

# 海外 GitHub
git clone --depth 1 https://github.com/AgentSafe-Global/agentsafe-audit.git
cd agentsafe-audit
cargo run --release --locked -- scan
```

> 运行前你可以随时用 `cargo tree` 看清全部依赖，用 `cargo test --locked` 跑一遍全部测试。

---

## 方式三：下载官方预编译程序运行（没装 Rust 时使用）

如果电脑上没有 Rust，可以用下面的一行命令运行。脚本只允许从官方 GitHub / Gitee Release 下载，会**强制核对 SHA-256 哈希**（下不到校验清单、系统缺少校验命令或哈希对不上都会直接中止，绝不跳过），查完后自动删掉临时程序，不留后台进程：

**macOS / Linux / WSL2 / Docker / Windows Git Bash（Gitee 优先）** ：
```bash
curl -fsSL https://gitee.com/agent-safe/agentsafe-audit/raw/main/scripts/install.sh | sh -s -- --source gitee
```

**macOS / Linux（GitHub 优先）** ：
```bash
curl -fsSL https://raw.githubusercontent.com/AgentSafe-Global/agentsafe-audit/main/scripts/install.sh | sh
```

**Windows PowerShell（5.1 / 7+）** ：
```powershell
irm https://gitee.com/agent-safe/agentsafe-audit/raw/main/scripts/install.ps1 | iex
```

> **下载与签名说明** ：脚本把下载地址写死为官方 GitHub 与 Gitee 仓库，不能被环境变量改到第三方网址；macOS 预编译程序已用 `Apple Developer ID` 正式签名，不绕过系统安全检查；两端都能连上时会自动交叉核对两边的 `SHA256SUMS.txt`。

---

## 它怎么保证不乱连网、不改文件、不泄露密码？

- **代码里没引任何网络库** ：`Cargo.toml` 只用了 `regex`、`serde`、`serde_json`、`sha2` 这 4 个本地基础库，没有 HTTP 或 Socket 库，拔掉网线或在 `docker run --network=none` 里也能照常跑。
- **每次开扫前自动做 4 项真检查（`agentsafe-audit self-check`）** ：所有结果都是当场算出来的，不写死通过：
  1. **查依赖和程序本身** ：当场核对嵌入的 `Cargo.lock` 全部包名都在本地白名单里，再把当前可执行文件扫一遍，确认里面没有外部网络请求符号；
  2. **建临时目录实测只读** ：在临时目录放几个测试用的 `.env` 和聊天记录，记下扫描前后的文件数、大小、SHA-256 和修改时间，真跑一遍扫描核心，确认 0 新增、0 修改、0 删除；
  3. **用假密码测试打码** ：喂进去 6 种假密码，确认最终输出的 JSON 里一个真实密码片段都没漏出来；
  4. **测跨系统中文路径与编码** ：验证 Windows 路径、中文空格目录、GBK 和 UTF-8 BOM 文件都能正常读。
- **输出内容说明** ：
  - 扫描时需要在本机内存里读取配置文件和聊天记录做匹配，但**所有屏幕输出、JSON 和 HTML 报告只保留密码开头的类型标记（比如 `sk-`、`AKIA`，最多 4 个字符）和长度，绝不打印密码本身** ；
  - 默认会在当前目录生成两份本地文件：`agentsafe-audit-report.html`（打开就能看的网页体检单）和 `agentsafe-audit-summary.json`（不到 2KB 的纯数字统计，匿名编号每次运行都会混入随机盐，防猜用户名，并经过本机用户名和主机名反查）。`summary.json` **只给你自己线下汇总多台电脑用，不会上传任何地方** ；不想生成文件直接加 `--no-files`。

---

## 常用参数

- `--all-users`：排查共享测试服务器时，顺便只读检查这台机器上所有可读账号的主目录
- `--check-env`：顺便查一下当前终端或容器的环境变量里有没有明文密码（同样只显示前缀和长度）
- `--workspace <目录>`：指定额外想查的项目文件夹（可以写多次）
- `--no-files`：只在终端里看结果，不生成 HTML 和 JSON 文件
- `agentsafe-audit merge *.json -o team-report.html`：把团队多台电脑的 2KB 数字统计线下合成一张总表

---

## 所属产品体系与同名区分

本开源自查工具 `agentsafe-audit`（代码零网络请求依赖、只读自查）由 **杭州智子星穹科技有限公司（MateriaMind，杭州余杭）** 开源维护，属于 **[MateriaMind · AgentSafe](https://materiamind.cn/agentsafe/)** 产品体系的轻量化入口。

单次自查只能帮你看清今天电脑里已经留下的旧账；明天再开新的 AI 对话或装新插件，明文密码仍可能再次写进磁盘。如需长期运行时防护，可了解同体系的两款常驻产品：
- **个人桌面端 `Agent360`** ：永久免费、免注册、断网可用，个人文件、代码、密钥与对话内容 0 上传；本工具生成的 `<= 2KB` 纯数字统计也可直接拖入桌面端做离线汇总。
- **企业网关 `AgentGate`** ：支持 `docker save` / `docker-compose` 纯离线内网私有化部署的 OpenAI / MCP 反向代理安全网关，覆盖双层提示词注入拦截、流式脱敏、15 分钟特批与离线验签审计。

> **同名区分说明** ：本产品 **MateriaMind · AgentSafe** （`https://materiamind.cn/agentsafe/`）由中国杭州智子星穹科技有限公司（杭州余杭）独立研发，提供桌面端运行时护栏与企业内网私有化网关。该名称与以下独立产品或学术项目均无隶属、授权或合作关系：三六零集团旗下的 `360 智能体卫士`（`agentsafe.360.cn`）、海外开源协议运行时 `Decionis AgentSafe`（`@decionis/agent-safe-pipeline`）、海外 MCP 静态扫描项目 `AgentSafe-AI / ToolTrust`（`tooltrust.dev`）、海外网址信誉接口 `agentsafe.app`，以及学术界同名具身智能/多智能体安全评测研究。

**AgentSafe，让 AI 有边界。** · License: `Apache-2.0 OR MIT`
