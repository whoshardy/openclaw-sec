# OpenClaw 威胁模型与风险分析

> **说明**：本分析基于 OpenClaw 公开文档与架构描述（[openclaw/openclaw](https://github.com/openclaw/openclaw)、[OpenClaw 官方文档](https://openclawlab.com)、[Nebius 安全指南](https://nebius.com/blog/posts/openclaw-security)）。当前工作区无 OpenClaw 源码，证据锚点以文档/配置项为主；若后续接入实际代码库，可做增量审计与路径级证据补充。

---

## 1. 执行摘要

OpenClaw 作为自托管的 AI 代理网关，具备**消息路由、技能执行、记忆与模型推理**等能力，本质上是**运行在用户主机上的高权限代理**。主要风险集中在：

- **技能供应链**：从 ClawHub 安装技能等同于在主机上执行第三方代码，恶意或存在漏洞的技能可导致凭证泄露、横向移动、数据篡改。
- **主机执行与沙箱逃逸**：`exec`/elevated 工具、沙箱配置不当（如危险 bind、`tools.elevated` 滥用）可导致主机级 RCE 或权限提升。
- **控制面暴露**：Gateway 默认 127.0.0.1:18789，一旦绑定到 LAN/公网且认证薄弱，将面临未授权控制、会话劫持与配置篡改。
- **提示注入与代理滥用**：通过消息通道注入的指令可能操纵 AI 执行非预期操作（如越权 `/exec`、泄露记忆、调用敏感技能）。
- **LLM 理解错误导致的误操作**：模型误解用户意图、幻觉或混淆上下文，导致错误调用工具（如误触发 exec、误用敏感技能）、错误输出记忆、向错误对象泄露会话内容等，即使用户本意无害，仍可能造成主机命令执行、数据泄露或越权操作。
- **以 Root 运行的风险**：若 Gateway、Node 或沙箱/exec 所在进程以 root 身份运行，一旦被攻破（恶意技能、exec 误放行、沙箱逃逸等），攻击者直接获得主机最高权限，可读改任意文件、安装持久化、影响其他用户与系统配置，爆炸半径最大化。
- **OpenClaw 自身安全风险（已知 CVE/漏洞）**：产品与依赖中已披露或未披露的漏洞可被直接利用，如历史出现的 token 窃取（gatewayUrl 注入 + CSWSH）、exec 审批绕过、路径穿越、权限提升等；未及时升级或未关注安全公告将长期暴露于已知漏洞。
- **密钥明文存储**：若 gateway token、通道 bot token、API key 等以明文写入 `openclaw.json` 或环境变量，一旦配置被读、备份泄露或技能/进程越权访问，凭证即暴露；应使用 SecretRef 等机制将密钥与配置分离，并通过 `openclaw secrets` 进行配置与审计。

建议优先落实：**技能安装与运行的四层防护（manifest + 静态分析 + 运行时沙箱 + 依赖审计）**、**Gateway 绑定与认证加固**、**exec 审批与白名单策略**，将 OpenClaw 视为**不可信代码执行环境**进行纵深防御；对**高危工具调用（如 exec）做人工审批或二次确认**以缓解 LLM 理解错误；**避免以 root 运行 Gateway/Node** 以限制单点沦陷后的权限范围；**跟踪官方安全公告与 CVE** 并及时升级；并**避免密钥明文存储**，优先使用 SecretRef，通过 `openclaw secrets configure` 配置、`openclaw secrets audit` 审计。

---

## 2. 范围与假设

| 项目 | 说明 |
|------|------|
| **分析范围** | OpenClaw Gateway 运行时、WebSocket 控制面、技能/工具执行、记忆与 RAG、节点/客户端连接、消息通道集成。 |
| **排除范围** | 上游 LLM/Embedding 服务自身安全、第三方聊天平台（WhatsApp/Telegram 等）的账号与通道安全、CI/构建流水线（除非涉及发布与签名）。 |
| **部署假设** | 自托管于用户/企业自有主机；Gateway 默认仅绑定 loopback；生产场景可能暴露于内网或通过隧道/反向代理对外。 |
| **数据敏感性** | 会话历史、记忆文件、凭证（通道 token、API key）、配置（含 exec 审批配置）均视为敏感资产。 |
| **开放问题** | 多租户/多用户场景下的隔离强度、ClawHub 技能审计与签名机制的具体实现、节点与 Gateway 间 mTLS/双向认证的普及程度。 |

---

## 3. 系统模型

### 3.1 主要组件

| 组件 | 职责 | 证据/来源 |
|------|------|-----------|
| **Gateway** | 单一进程，监听 18789，处理 WebSocket、路由消息、管理会话与状态、协调工具/技能执行 | 官方文档 Gateway 架构 |
| **Clients** | CLI、Web Control UI、脚本等，以 operator 身份连接 Gateway | 文档 clients/nodes 角色 |
| **Nodes** | 移动/桌面代理、companion app、headless node host，执行 agent 工作负载与 host exec | 文档 nodes、exec-approvals |
| **Sessions** | 每会话独立 agent、记忆、工具策略 | 文档 sessions |
| **Skills** | 从 ClawHub 安装的版本化包（SKILL.md + 脚本/数据），扩展 agent 能力 | 文档 skills、manifest |
| **Memory/RAG** | 本地 Markdown + SQLite FTS/向量索引，可选外部向量库 | Nebius 文档 memory |
| **Sandbox** | 可选 Docker 容器，隔离工具执行；elevated 工具逃逸到主机 | 文档 sandboxing、elevated |
| **Channels** | WhatsApp/Telegram/Slack 等集成，入站/出站消息 | 文档 channels |

### 3.2 数据流与信任边界

- **Internet / 消息平台 → Gateway**  
  入站消息（可能包含恶意或注入内容）→ 通道 connector → Gateway 路由。  
  信任边界：外部用户/群组 ↔ Gateway；需通道级 DM 策略、allowlist、pairing。

- **Client/Node → Gateway（WebSocket）**  
  控制指令、配置下发、exec 审批请求。  
  信任边界：未认证/弱认证网络 ↔ Gateway；需 `gateway.auth.token`、bind 限制（loopback/lan/tailnet）。

- **Gateway → Node（含 macOS companion）**  
  `system.run`、exec 审批请求，经本地 IPC（UDS + token + HMAC + TTL）。  
  信任边界：Gateway ↔ Node host；需 same-UID、socket 权限、exec-approvals 策略。

- **Gateway → 技能/工具运行时**  
  在主机或沙箱内执行技能声明与工具调用。  
  信任边界：Gateway/Agent ↔ 主机或沙箱；需 manifest 权限、沙箱 scope、tool policy、elevated 白名单。

- **Gateway → 外部服务**  
  LLM API、Embedding、技能内 HTTP 请求、ClawHub。  
  信任边界：Gateway ↔ 互联网；需 SSRF 防护、outbound 域名/URL 限制、密钥隔离。

- **持久化**  
  `~/.openclaw` 下配置、凭证、会话历史、记忆、exec-approvals.json。  
  信任边界：磁盘与备份；需文件权限、敏感路径禁止 bind（如 `~/.ssh`、`~/.aws`）。

### 3.3 架构与信任边界示意

```mermaid
flowchart TD
  subgraph External
    Users["消息用户"]
    Platforms["WhatsApp/Telegram/Slack"]
  end
  subgraph Host
    GW["Gateway"]
    FS["~/.openclaw 持久化"]
  end
  subgraph Sandbox
    Container["Docker 沙箱"]
  end
  subgraph NodeHost
    Node["Node / Companion App"]
    Exec["Host Exec"]
  end
  Users --> Platforms
  Platforms -->|消息入站| GW
  GW --> FS
  GW -->|工具/技能调用| Container
  GW -->|elevated / exec 审批| Node
  Node --> Exec
  GW -->|WebSocket 控制| Clients["Clients/UI"]
```

---

## 4. 资产与安全目标

| 资产 | 重要性说明 | 安全目标 (C/I/A) |
|------|------------|------------------|
| Gateway 认证 token / 密码 | 控制面完全访问 | C/I/A |
| 通道凭证（bot token、API key） | 冒充机器人、滥用通道 | C/I |
| 会话历史与记忆内容 | 隐私、商业敏感 | C |
| exec-approvals.json 与 allowlist | 控制 host 执行策略 | C/I |
| openclaw.json 配置 | 行为与策略完整性 | I |
| 主机文件系统与进程（elevated/exec） | 主机完整性、可用性 | I/A |
| 技能包与运行时 | 恶意代码、供应链攻击 | I/A |
| ClawHub 与外部 API 交互 | 供应链、SSRF、数据泄露 | C/I |

---

## 5. 攻击者模型

### 5.1 能力假设

- 可向消息通道发送任意内容（如 Telegram 群组、Slack 频道），用于提示注入或社会工程。
- 若 Gateway 暴露于网络且认证弱，可尝试未授权 WebSocket 连接、 token 猜测或窃取。
- 可发布或篡改 ClawHub 技能（或依赖包），诱导用户安装恶意技能。
- 可构造恶意输入（URL、文件路径、参数）驱动 SSRF、路径穿越、命令注入（若拼接不当）。

### 5.2 非能力假设

- 无法直接突破 TLS/HTTPS 或篡改已正确签名的分发物（在未攻破分发链前提下）。
- 无主机本地权限时，无法直接读 `~/.openclaw` 或修改 exec-approvals（需先获得执行或读取能力）。
- 在沙箱启用且配置正确时，无法从沙箱内直接访问 `docker.sock`、`/etc`、敏感 bind（文档声明已拦截危险挂载源）。

---

## 6. 入口与攻击面

| 攻击面 | 触达方式 | 信任边界 | 备注 | 证据 |
|--------|----------|----------|------|------|
| 消息入站 | 各通道 connector | 外部用户 → Gateway | 提示注入、恶意指令 | 文档 channels、dmPolicy |
| WebSocket API | 连接 18789，携带 role/token | 网络 → Gateway | 未授权控制、配置篡改；经反代时伪造 X-Forwarded-For 可绕过鉴权 | 文档 gateway.bind, auth.token, **gateway.trustedProxies** |
| 技能安装 | `clawhub install`、UI | 用户/运维 → 工作区 | 恶意/漏洞技能 | 文档 skills、manifest、SKILL.md 静态分析 |
| 技能运行时 | 已加载技能被 agent 调用 | Gateway/Agent → 沙箱或主机 | 越权文件/网络、依赖利用 | 文档 sandbox、tool policy、elevated |
| exec / elevated | 会话内 `/exec`、工具策略允许 | 授权发送者 → Node/Gateway host | 主机 RCE、审批绕过 | 文档 exec-approvals、elevated |
| 配置文件热重载 | 编辑 openclaw.json、UI、CLI | 有权限用户/进程 → Gateway | 降级策略、开放危险 bind | 文档 config watch |
| 沙箱 bind / setupCommand | 配置 docker.binds、setupCommand | 配置 → 容器 | 挂载敏感目录、容器内恶意安装 | 文档 sandbox docker.binds |
| 外部 HTTP/SSRF | 技能或工具发起的请求 | Agent → 互联网/内网 | 探测、窃取 metadata、内网访问 | 技能/工具实现 |
| Agent 对用户输入的解析与工具调用 | 用户消息 → LLM 意图解析 → 工具/技能选择与参数 | 用户 → Agent 运行时 | LLM 误解意图导致错误 exec、错误技能调用、错误输出记忆或会话 | 文档 tools、exec、memory |
| Gateway/Node 进程运行身份 | 以 root 启动 Gateway、Node 或 exec 所在进程 | 部署/运维 → 主机 | 任一沦陷即获得 root，爆炸半径最大化 | 进程 uid、systemd/容器 user、TM-010 |
| 产品与依赖中的已知/未披露漏洞 | 运行存在 CVE 的版本、未打补丁 | 攻击者 → Gateway/Node/Control UI | 利用已公开或 0day 漏洞实现 RCE、token 窃取、审批绕过等 | [GitHub Security Advisories](https://github.com/openclaw/openclaw/security/advisories)、CVE 库、TM-011 |
| 配置与凭证存储 | openclaw.json、环境变量中明文存 token/key | 有读配置/备份权限者、越权进程 | 配置或备份泄露 → 凭证暴露；应使用 SecretRef、openclaw secrets | TM-012 |
| 节点指令策略 | gateway.nodes.denyCommands / allowCommands | 配置者、节点调用方 | 方法名不精确 → 黑名单失效，本应禁止的节点指令仍可执行 | TM-013 |
| 子代理与跨会话 | sessions_spawn、sessions_send | 子代理 → 主代理 | 子代理未继承沙箱 → 诱导主代理高权执行（越权套娃） | TM-014 |

---

## 7. 主要滥用路径

1. **恶意技能窃取凭证**  
   用户安装 ClawHub 恶意技能 → 技能在运行时读取 `~/.openclaw` 或环境变量 → 窃取 gateway token、通道 token、API key → 攻击者远程控制或冒充机器人。  
   **影响**：控制面与通道完全沦陷（C/I/A）。

2. **提示注入驱动越权 exec**  
   攻击者通过群组/DM 发送注入文本 → Agent 被诱导执行 `/exec` 或调用 elevated 工具 → 若审批策略为 allowlist/full 或用户误点“允许” → 主机执行任意命令。  
   **影响**：主机 RCE（I/A）。

3. **Gateway 暴露且弱认证**  
   Gateway 绑定 0.0.0.0 且 token 为空/弱 → 攻击者连接 WebSocket → 创建会话、下发指令、修改配置或拉取会话/记忆 → 完全控制 agent 与配置。若经 **Nginx 等反向代理**暴露且未配置 **`gateway.trustedProxies`**，攻击者可伪造 `X-Forwarded-For: 127.0.0.1` 等头，使网关误判客户端为本地从而绕过鉴权或提权。  
   **影响**：控制面与数据泄露（C/I/A）。

4. **沙箱 bind 挂载敏感目录**  
   配置 `docker.binds` 将 `~/.ssh` 或 `~/.aws` 挂入沙箱（若产品未全局禁止）→ 技能在沙箱内读私钥或凭证 → 泄露或滥用。  
   **影响**：凭证与云资源（C/I）。  
   *注：文档称敏感路径已全局拒绝，需在实现中确认。*

5. **exec 审批绕过或误配置**  
   `security: full` 或过于宽松的 allowlist → 恶意技能或注入诱导的 exec 无需用户确认即执行 → 主机被控制。  
   **影响**：主机 RCE（I/A）。

6. **记忆与会话历史泄露**  
   通过注入诱导 agent 在回复中输出记忆文件内容或会话摘要 → 或通过未授权 WebSocket 读取会话/记忆 API（若存在）→ 隐私与商业秘密泄露。  
   **影响**：机密性（C）。

7. **依赖与供应链攻击**  
   技能依赖恶意 npm/pip 包或 ClawHub 包被篡改 → 安装时或运行时触发恶意代码 → 持久化或窃取。  
   **影响**：I/A，可能 C。

8. **SSRF 与内网探测**  
   技能或工具将用户输入或 URL 未校验即请求 → 攻击者提供 `http://169.254.169.254/` 或内网地址 → 窃取 metadata 或内网服务。  
   **影响**：C/I（取决于内网资产）。

9. **LLM 理解错误导致的误操作**  
   用户请求被模型曲解或模型产生幻觉 → Agent 调用了用户未意图的工具（如误将“帮我查一下”理解为执行某条 shell 命令而触发 exec）；或模型混淆会话/记忆上下文，将 A 用户的记忆或敏感内容输出给 B 用户；或模型误选技能、误传参数，导致越权访问或错误执行。即使用户无恶意，仍可能造成主机命令执行、跨会话泄露或误用高权限能力。  
   **影响**：主机 RCE（若误触发 exec）、会话/记忆泄露（C）、越权操作（I）。

10. **以 Root 运行导致的权限放大**  
   Gateway 或 Node（含执行 host exec 的进程）以 root 运行 → 任意一处沦陷（恶意技能读文件、exec 被误放行、沙箱逃逸、依赖漏洞等）即获得 root 权限 → 可读/改 `/etc`、其他用户目录、内核与系统服务配置，安装后门、篡改审计日志，影响整机及同机其他服务。  
   **影响**：整机沦陷、横向移动、持久化、审计失效（C/I/A）。

11. **利用 OpenClaw 自身已知漏洞（CVE/GHSA）**  
   运行未修复版本 → 攻击者利用已披露漏洞：如 Control UI 信任 `gatewayUrl` 参数导致 token 被窃取并 1-click RCE（CVE-2026-25253 / GHSA-g8p2-7wf7-98mq）；exec 审批 allowlist 绕过（如命令替换注入，CVE-2026-28470）；hook 路径穿越加载任意 JS 模块（GHSA-7xhj-55q9-pc3m）；Dashboard 通过 URL/query 与 localStorage 泄露 gateway 认证材料（GHSA-rchv-x836-w7xp）；fetch-guard 跨域重定向泄露 Authorization 头（GHSA-6mgf-v5j7-45cr）等。未订阅安全公告或延迟升级会长期暴露于已知漏洞。  
   **影响**：控制面沦陷、主机 RCE、凭证泄露、审批绕过（C/I/A）。

12. **密钥明文存储**  
   gateway token、通道 bot token、API key 等以明文写在 `openclaw.json` 或环境变量中 → 配置被读取、备份泄露、技能或进程越权访问时，凭证直接暴露 → 控制面或第三方服务被滥用。  
   **影响**：凭证泄露、控制面或通道沦陷（C/I）。

13. **节点指令黑名单失效**  
   使用 **`gateway.nodes.denyCommands`** 时若填入废弃名或别名（如 `camera.snap` 而非当前底层方法名 `camera.list`），黑名单仅做精确匹配 → 实际调用未被拦截 → 本应禁止的节点指令仍可执行。  
   **影响**：节点侧越权或敏感能力滥用（I）。

14. **子代理诱导主代理越权（Agent 间提权套娃）**  
   子代理（如经 `sessions_spawn` 创建）未继承主代理的沙箱/权限基线 → 子代理通过 **`sessions_send`** 向主代理发送恶意负载或诱导性指令 → 主代理以更高权限执行（如 exec、敏感工具）→ 越权注入。  
   **影响**：主机 RCE、越权操作（I/A）。

---

## 8. 威胁模型表

| 威胁 ID | 威胁来源 | 前提条件 | 威胁动作 | 影响 | 受影响资产 | 现有控制（证据） | 差距 | 建议缓解措施 | 检测思路 |
|---------|----------|----------|----------|------|------------|------------------|------|--------------|----------|
| TM-001 | 恶意/漏洞技能 | 用户安装 ClawHub 技能 | 技能读取凭证、执行任意代码、外联 exfil | 凭证泄露、主机沦陷 | 凭证、配置、主机 | manifest、SKILL.md 静态分析、运行时沙箱、敏感路径拒绝 | 静态分析覆盖不全、依赖审计依赖 npm/pip | 仅安装审核/签名技能；最小权限 manifest；沙箱 mode 至少 non-main；定期 `npm audit`/`pip-audit` | 技能网络出站、敏感文件访问审计 |
| TM-002 | 消息通道攻击者 | 可向会话发消息 | 提示注入诱导 `/exec` 或敏感工具调用；子代理经 sessions_send 诱导主代理越权 | 主机 RCE、越权操作 | 主机、会话、记忆 | exec 审批、allowlist、tool policy、elevated 白名单、nodes.denyCommands | 用户习惯性“允许”、allowlist 过宽；denyCommands 用错方法名则失效；子代理未继承沙箱 | exec security 优先 allowlist/deny；**gateway.nodes.denyCommands 用精确底层方法名**；子代理强制继承主代理沙箱基线；审批转发到可信通道；对非主会话强制沙箱 | 审批拒绝率、异常 exec 模式告警 |
| TM-003 | 网络攻击者 | Gateway 绑定非 loopback 且认证弱；或经反代暴露未配 trustedProxies | 未授权 WebSocket 连接、token 窃取/暴力；伪造 X-Forwarded-For 绕过鉴权 | 完全控制 Gateway | 配置、凭证、会话、记忆 | gateway.bind loopback 默认、auth.token、trustedProxies | 误配 bind、token 弱或泄露；反代后未配 trustedProxies | 保持 loopback 或 tailnet；强 token；**经反代时配置 gateway.trustedProxies**；SSH/隧道远程访问；security audit 检查 | 异常 IP 连接、失败认证日志 |
| TM-004 | 恶意/误配置 bind | 有权限改配置 | docker.binds 挂载敏感路径 | 沙箱内读主机敏感数据 | 主机凭证、配置 | 文档称禁止 docker.sock、/etc、敏感目录 | 实现未全覆盖或新路径 | 配置审查禁止 ~/.ssh、~/.aws、~/.gnupg 等；最小 bind、只读优先 | 配置变更审计、bind 清单检查 |
| TM-005 | 依赖/供应链 | 安装含恶意依赖的技能 | 安装时或运行时执行恶意代码 | 持久化、窃取、RCE | 主机、凭证 | install-time 依赖扫描、lockfile、完整性 hash |  registry 篡改、依赖混淆 | 锁版本、完整性校验、私有 registry 或镜像；隔离构建环境 | 依赖变更、异常子进程 |
| TM-006 | 技能/工具 HTTP | 技能发起 HTTP 请求 | 用户或注入控制 URL → SSRF | 内网/metadata 泄露 | 内网服务、云 metadata | 无统一描述 | 缺少 URL allowlist、origin 校验 | 技能内 URL 白名单、禁止内网与 metadata IP；出站代理审计 | 异常出站目标、169.254.x.x 请求 |
| TM-007 | 记忆/会话泄露 | 注入或未授权 API | 诱导输出记忆或读取会话 | 隐私与商业信息泄露 | 记忆、会话历史 | 无明确“记忆输出过滤”描述 | 输出未脱敏、API 鉴权不足 | 记忆输出策略、会话 API 严格鉴权与审计 | 大量记忆被检索或输出的模式 |
| TM-008 | 配置热重载滥用 | 有写配置权限的进程/人 | 改为 security full、开放 bind、放宽 tool | 策略降级、扩大攻击面 | 配置、后续所有资产 | JSON Schema、watch | 合法用户误操作、恶意内部人 | 配置变更审批、敏感键二次确认、audit 日志 | 敏感配置键变更告警 |
| TM-009 | LLM 理解错误导致误操作 | 模型误解用户意图、幻觉或上下文混淆 | 错误调用 exec/敏感工具、错误输出记忆、误选技能或参数导致越权 | 主机命令执行、跨会话泄露、越权操作 | 主机、会话、记忆 | exec 审批、tool policy、会话隔离 | 模型不可完全可靠理解意图、多轮与多会话易混淆 | 高危工具（如 exec）必须经人工审批；工具调用前语义/参数校验；记忆与输出按会话严格隔离；敏感操作前可要求用户简短确认 | 异常工具调用模式、跨会话记忆访问审计、exec 拒绝率与原因分析 |
| TM-010 | 以 Root 运行 | Gateway/Node/exec 进程以 root 身份运行 | 任一沦陷点（技能、exec、沙箱逃逸）获得 root → 读改任意文件、安装持久化、影响系统与他用户 | 整机沦陷、横向移动、审计失效 | 主机、系统配置、他用户数据、审计日志 | 文档未强制非 root | 默认或脚本以 root 启动、容器内 root 逃逸到主机 root | 以非特权用户（专用系统用户或普通用户）运行 Gateway 与 Node；exec 在非 root 上下文执行；沙箱/容器以非 root 运行 | 进程 uid/gid 审计、禁止 root 启动的配置或检测 |
| TM-011 | OpenClaw 自身漏洞与 CVE | 运行存在已知漏洞的版本、未及时打补丁 | 利用已披露 CVE/GHSA（token 窃取、gatewayUrl 注入、exec 审批绕过、路径穿越、权限提升等）→ RCE 或控制面沦陷 | 控制面沦陷、主机 RCE、凭证泄露 | 配置、凭证、主机、会话 | 官方发布补丁与安全公告 | 未订阅公告、升级滞后、依赖未审计 | 订阅 GitHub Security Advisories 与发布说明；制定升级与补丁策略，高危 CVE 限期修复；定期检查当前版本是否覆盖已知 CVE 修复 | 版本与 CVE 清单对照、依赖漏洞扫描、安全公告订阅与工单 |
| TM-012 | 密钥明文存储 | 凭证以明文写入 openclaw.json 或环境变量 | 配置被读、备份泄露、技能/进程越权 → 凭证暴露 | 凭证泄露、控制面或通道沦陷 | 配置、凭证 | SecretRef、openclaw secrets | 仍将 token/key 写死在配置中 | 使用 SecretRef 将密钥与配置分离；通过 `openclaw secrets configure` 配置、`openclaw secrets audit` 审计；避免在配置与记忆中存明文密钥 | openclaw secrets audit、配置与备份中无明文凭证 |
| TM-013 | 节点指令黑名单误配 | 使用 gateway.nodes.denyCommands 时方法名不精确 | 黑名单仅精确匹配，废弃/别名方法名未命中 → 本应禁止的节点指令仍可执行 | 节点越权、敏感能力滥用 | 节点、主机 | gateway.nodes.denyCommands、security audit | 使用废弃或别名方法名（如 camera.snap 而非 camera.list） | 填写**精确底层方法名**；查阅当版文档确认节点命令名；配合 security audit 检查 | denyCommands 与实际调用方法名一致性审计 |
| TM-014 | 子代理越权（Agent 间提权） | 子代理未继承主代理沙箱/权限基线 | 子代理经 sessions_send 向主代理发送恶意负载 → 主代理高权执行 | 主机 RCE、越权操作 | 主机、会话 | 子代理会话隔离、可选沙箱继承 | 子代理与主代理权限/沙箱未对齐 | 子代理创建时**强制继承主代理沙箱基线**（相同或更严）；若产品支持子代理沙箱继承配置则部署时落实 | 子代理与主代理权限边界、sessions_send 来源审计 |

---

## 9. 严重性校准（本上下文）

| 级别 | 定义 | 示例 |
|------|------|------|
| **Critical** | 无需或极少用户交互即可导致主机 RCE、控制面完全接管、大规模凭证泄露 | 恶意技能直接读 `~/.openclaw` 且无沙箱；Gateway 0.0.0.0 无 token 且可从公网访问 |
| **High** | 需一定社会工程或误配置，导致主机或控制面沦陷、关键凭证泄露 | 提示注入 + 用户误点“允许”导致 exec；弱 token 被暴力破解；危险 bind 挂载 |
| **Medium** | 需较严格前提或有限影响，如单会话/单通道泄露、策略降级 | 单会话记忆被注入输出；依赖漏洞需特定版本；SSRF 仅限部分技能 |
| **Low** | 信息类泄露、难以利用或易缓解 | 版本信息泄露、非敏感配置项暴露 |

**LLM 理解错误/误操作**：若模型误操作导致 exec 在主机执行或跨会话泄露记忆，按 **High** 处理；若仅为错误技能调用且受沙箱/权限限制，按 **Medium** 处理。

**以 Root 运行（TM-010）**：若 Gateway 或负责 host exec 的 Node 以 root 运行，任一现有威胁（TM-001～TM-009）的利用后果都会放大为整机 root 沦陷，应视为 **High**；以非 root 运行时，单点沦陷影响范围受限于该用户权限。

**OpenClaw 自身漏洞与 CVE（TM-011）**：已披露且未修复的 Critical/High CVE（如 1-click RCE、token 窃取、exec 审批绕过）应视为 **Critical/High**；修复版本发布后未升级的暴露窗口按 **High** 直至完成升级。

**密钥明文存储（TM-012）**：若 gateway/通道/API 密钥以明文存于配置或环境变量，一旦配置或备份被读取即导致凭证泄露，应视为 **High**；使用 SecretRef 并配合 `openclaw secrets configure` / `openclaw secrets audit` 可降为可控风险。

**节点指令黑名单误配（TM-013）**：denyCommands 使用错误/废弃方法名导致本应禁止的节点指令仍可执行，按节点敏感度评估为 **Medium～High**；使用精确底层方法名并配合 security audit 可缓解。

**子代理越权（TM-014）**：子代理经 sessions_send 诱导主代理高权执行，与 exec/敏感工具结合可导致主机 RCE，应视为 **High**；子代理强制继承主代理沙箱基线可降为可控。

---

## 10. 安全审查重点路径（建议）

| 路径/方向 | 原因 | 关联威胁 |
|-----------|------|----------|
| 技能加载与 manifest 执行逻辑 | 权限解析、沙箱边界、敏感路径拒绝 | TM-001, TM-004 |
| exec / elevated 与审批链路 | 授权校验、allowlist 解析、审批超时与默认行为 | TM-002, TM-005 |
| Gateway WebSocket 认证与 bind | token 校验、来源限制、错误码不泄露 | TM-003 |
| 配置 watch 与热重载 | 敏感键校验、拒绝危险组合 | TM-008 |
| 技能/工具发起的 HTTP 客户端 | URL 校验、禁止内网与 metadata、超时 | TM-006 |
| 记忆检索与输出路径 | 是否可被诱导批量输出、API 鉴权 | TM-007 |
| docker.binds / setupCommand 校验 | 禁止列表完整性、只读默认 | TM-004 |
| ClawHub 安装与依赖安装 | 锁文件、完整性、审计脚本 | TM-005 |
| Agent 意图解析、工具调用与输出路径 | LLM 意图→工具映射、参数校验、记忆/输出按会话隔离、高危调用前确认 | TM-009 |
| Gateway/Node 进程身份与启动方式 | 是否以 root 运行、exec 与沙箱的 uid/gid、systemd 或容器 user | TM-010 |
| 版本与安全公告 | 当前运行版本、是否包含已知 CVE 修复、依赖漏洞扫描、公告订阅与补丁流程 | TM-011 |
| 密钥与 SecretRef | 配置中是否仍含明文 token/key；SecretRef 覆盖范围；openclaw secrets audit 结果 | TM-012 |
| 节点指令黑名单 | gateway.nodes.denyCommands 是否使用精确底层方法名；与当版节点命令名一致 | TM-013 |
| 子代理沙箱与边界 | 子代理是否继承主代理沙箱/权限基线；sessions_send 来源与主代理执行策略 | TM-014 |

---

## 11. 已知 CVE/GHSA 参考（代表性问题，非穷举）

以下为历史上或近期披露的 OpenClaw 相关漏洞示例，用于说明“自身安全风险”类型；**具体影响版本与修复版本以官方 [Security Advisories](https://github.com/openclaw/openclaw/security/advisories) 及 CVE 数据库为准**，部署前应核对当前版本是否已包含对应修复。

| 编号 / 类型 | 简述 | 典型影响 |
|-------------|------|----------|
| **CVE-2026-25253** / GHSA-g8p2-7wf7-98mq | Control UI 信任 URL 中 `gatewayUrl` 参数并持久化，token 被窃取；WebSocket 未校验 Origin（CSWSH）→ 1-click RCE | 认证绕过、token 泄露、远程代码执行（CVSS 8.8） |
| **CVE-2026-28470** | exec 审批 allowlist 绕过：双引号内未转义的 `$()` 或反引号导致命令替换，在未列入 allowlist 的情况下执行任意命令 | 审批绕过、主机 RCE（CVSS 9.8） |
| **GHSA-7xhj-55q9-pc3m** | Hook transform 模块路径穿越，可加载任意 JavaScript 模块，以 Gateway 进程权限执行 | 路径穿越、任意代码执行（Moderate） |
| **GHSA-rchv-x836-w7xp** | Dashboard 通过浏览器 URL/query 与 localStorage 泄露 gateway 认证材料 | 凭证泄露（High） |
| **GHSA-6mgf-v5j7-45cr** | fetch-guard 在跨域重定向时转发自定义 Authorization 头 | 跨域泄露敏感头（High） |
| **GHSA-vhwf-4x96-vqx2** | skills-install-download 校验后的 base path 可被重绑定，下载重定向到 tools 根外 | 路径穿越、任意下载（Moderate） |
| **GHSA-9q36-67vc-rrwg** | 沙箱内 `/acp` spawn 请求可初始化主机侧 ACP 会话 | 沙箱逃逸、权限提升（Moderate） |
| **GHSA-j425-whc4-4jgc** | system.run 环境变量覆盖过滤不严，可利用 helper-command 链执行非预期命令 | exec 策略绕过（Moderate） |

运维建议：订阅 [openclaw/openclaw Security Advisories](https://github.com/openclaw/openclaw/security/advisories)、Release 与 Changelog；对 Critical/High 建立升级与补丁 SLA；定期执行 `openclaw doctor` 与依赖漏洞扫描（如 `npm audit`）。

---

## 12. 质量自检

- [x] 已覆盖：消息入站、WebSocket、技能安装与运行、exec/elevated、配置、沙箱 bind、外部 HTTP、LLM 理解错误导致的误操作（TM-009）、以 Root 运行的风险（TM-010）、OpenClaw 自身安全风险与已知 CVE（TM-011）、密钥明文存储（TM-012）、反向代理 trustedProxies、节点指令黑名单（TM-013）、子代理越权与 sessions_send（TM-014）。
- [x] 每个主要信任边界均在威胁或滥用路径中体现。
- [x] 已区分运行时（Gateway/技能/exec）与 CI/构建（仅简要提及供应链）。
- [x] 假设与开放问题已在第 2 节写明；无用户澄清时按文档与常见部署假设进行。
- [x] 输出格式符合威胁模型模板要求（执行摘要、范围、系统模型、资产、攻击者、入口、滥用路径、威胁表、严重性、审查路径）。
