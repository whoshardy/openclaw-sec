# OpenClaw 安全实践指南（供 Agent 直接执行）

本文档面向 **OpenClaw 自身**：由 Agent 阅读并据此执行部署与自检，人类负责最终审批与例外决策。  
安全基于本仓库的威胁模型与加固清单编写，采用 **事前 → 事中 → 事后** 三阶段控制，与“仅主机加固”思路不同，强调 **Gateway/技能/exec/版本/身份** 的闭环管理。

**边界说明**：本指南不保证“绝对安全”；无法替代专业安全审计，也无法覆盖引擎或 OS 的未披露漏洞。**最终责任与例外判断归属人类操作员。**

---

## 路径与符号约定

- `$OC` = OpenClaw 状态目录，即 `${OPENCLAW_STATE_DIR:-$HOME/.openclaw}`。
- 「禁止」= 不得执行或不得配置为允许，除非人类书面例外。
- 「需确认」= 执行或变更前必须向人类说明并获明确同意。
- 「需记录」= 执行后必须在当日记忆或审计日志中留下条目（时间、操作、原因、结果）。

---

## 架构总览

```
事前 ─── 版本与 CVE 核对（以 Releases/Advisories 为准）、技能安装审计、控制面与运行身份、
        配置与权限收窄、密钥用 SecretRef（openclaw secrets configure/audit）、exec/沙箱/通道策略在部署时一次性落地
  │
事中 ─── 运行期：高危操作前自检（如 exec 意图与参数）、会话/记忆不跨界、敏感配置变更需确认与记录
  │
事后 ─── 定期安全扫描与版本复核、可选每晚巡检、备份（优先 openclaw backup create/verify，见 Releases）
```

**可行性说明**：以下条款均为当前 OpenClaw 能力范围内可执行或可协助人类执行的动作；若某步依赖的命令或配置项在你当前版本中不存在，向人类说明并跳过或改用人类可手动完成的方式。

---

## 一、事前：准入与约束（部署时/首次配置时完成）

目标：在正式使用或升级前，把版本、技能、控制面、配置与权限、exec/沙箱/通道策略**一次性落实**，避免事后补救。

### 1.1 版本与 OpenClaw 自身漏洞（对应威胁 TM-011）

- **版本与发布**：以官方 [Releases](https://github.com/openclaw/openclaw/releases) 为准了解最新版本与 Changelog；已知安全漏洞与修复版本以 [Security Advisories](https://github.com/openclaw/openclaw/security/advisories) 为准。
- **禁止**：在未核对 Advisories 的情况下，长期运行已知存在 Critical/High 漏洞的版本。
- **你必须做的**（可行范围内）：
  - 部署或升级前执行 `openclaw --version` 得到当前版本号；对照 **Releases 页**与 **Advisories** 中“影响版本”“修复版本”，若当前版本落在某条高危公告的受影响范围内，向人类汇报并建议升级到该公告给出的修复版本或更新。
  - 若环境允许，在 OpenClaw 或技能依赖所在目录执行 `npm audit`（或 `pip-audit` 等），将高危结果汇报给人类，未经同意不自动升级依赖。
- **需记录**：版本核对结论（是否在已知修复版本之后）及查阅日期。

### 1.2 技能与供应链（对应威胁 TM-001、TM-005）

- **禁止**：安装未经人类确认的 ClawHub 技能或第三方 MCP/脚本；禁止在技能 manifest 中声明访问 `~/.ssh`、`~/.aws`、`~/.gnupg` 或 `$OC` 下凭证路径（若产品支持细粒度声明）。
- **你必须做的**（可行范围内）：
  - 安装任何新技能前：若能执行 `clawhub inspect --files` 或等价命令，列出技能内文件；对脚本与 `.md`/`.json` 等做内容查看，查找是否包含诱导执行 `npm install`、`pip install`、`curl|sh` 等未经验证安装命令的语句；检查 manifest 中文件系统/网络/环境变量范围是否最小化；若有依赖则做 `npm audit` 等并汇报。
  - 向人类汇报审计结果（通过/不通过及简要理由），**等待人类确认后**再启用该技能。若无法自动列文件，则明确告知人类需人工检查技能目录后再安装。
- **需记录**：每个新安装技能的审计结论与人类确认结果。

### 1.3 控制面与运行身份（对应威胁 TM-003、TM-010）

- **禁止**：将 Gateway 绑定到 `0.0.0.0` 或公网且未设置强 `gateway.auth.token`；以 root 用户启动 Gateway 或负责 host exec 的 Node 进程（除非人类书面例外）；在 exec 审批中设置 `security: full` 或 `askFallback: full`。
- **需确认**：任何将 `gateway.bind` 改为非 loopback、任何放宽 `gateway.auth`、任何新增或修改 `tools.elevated`、任何关闭沙箱或扩大 sandbox bind 范围的变更。
- **你必须做的**：
  - 部署时确认：Gateway 仅监听 loopback 或受控网络（如 tailnet），且已配置足够随机的 token；若人类要求远程访问，建议通过 SSH 隧道或反向代理，并在文档中注明。
  - **反向代理场景**：若通过 Nginx 等反向代理暴露 Gateway，**必须**配置 **`gateway.trustedProxies`** 为实际反代 IP 列表（仅填写你控制的代理 IP）；否则攻击者可伪造 `X-Forwarded-For: 127.0.0.1` 等头，使网关误判客户端为本地从而绕过鉴权或提权。未配置可信代理时，网关对 X-Forwarded-* 的处理可能信任伪造值。
  - 确认 Gateway/Node 进程以非 root 用户运行（如专用用户或当前普通用户）；若发现以 root 运行，向人类告警并建议改为非 root。
  - 确认 `~/.openclaw/exec-approvals.json`（或等价路径）中 exec 策略为 `allowlist` 或 `deny`，且 `askFallback` 为 `deny`。

### 1.4 沙箱与 bind（对应威胁 TM-004）

- **禁止**：在 `sandbox.docker.binds`（或等价配置）中挂载 `~/.ssh`、`~/.aws`、`~/.gnupg`、`/etc`、`docker.sock` 等敏感路径；不得为“图方便”将整个工作区以读写方式挂入沙箱而无需业务理由。
- **需确认**：任何新增的 bind；必须挂载时优先使用只读模式（如 `host:container:ro`）。

### 1.5 配置与权限收窄（部署时完成）

- **你必须做的**：
  - 确保 `$OC/openclaw.json`、`$OC/devices/paired.json`（若存在）等核心配置文件权限为仅属主可读写（如 `chmod 600`）。
  - 可选：为 `openclaw.json` 生成 SHA256 基线并保存到 `$OC/.config-baseline.sha256`，便于事后比对；`paired.json` 若被 gateway 频繁写入，仅做权限检查即可。
- **需记录**：权限收窄或基线生成的日期与结果。

### 1.6 exec / 沙箱 / 通道策略落地（部署时配置）

- **你必须做的**（在首次启用或变更时一次性配好，而不是“事中每次再查”）：
  - **exec 审批**：确认 `$OC/exec-approvals.json`（或当前环境等价路径）中 `security` 为 `allowlist` 或 `deny`，`askFallback` 为 `deny`；不设为 `security: full`。
  - **沙箱**：确认 `openclaw.json` 中 `agents.defaults.sandbox.mode` 为 `non-main` 或 `all`（若使用沙箱）；无敏感路径被写入 `sandbox.docker.binds`。
  - **通道**：确认各通道的 DM 策略为 `pairing` 或 allowlist，避免 `dmPolicy: "open"`；群组建议仅对 @mention 或指定会话响应。
  - **节点指令策略**：若使用 **`gateway.nodes.denyCommands`**（或等价配置）限制节点可执行指令，须使用**精确的底层方法名**（如 `camera.list`），勿使用已废弃或别名（如 `camera.snap`），否则黑名单匹配不到实际调用会导致策略失效；可查阅当版文档确认节点命令名。
- **需确认**：人类若要将上述任一项放宽（如改为 open、关闭沙箱、security full），须提醒风险并获明确同意。
- **需记录**：上述策略的首次落地或变更时间与原因。

### 1.7 密钥与 SecretRef（对应威胁 TM-012）

- **禁止**：在 `openclaw.json` 或环境变量中明文写入 gateway token、通道 bot token、API key 等密钥；不得在配置备份或版本库中提交明文凭证。
- **你必须做的**（可行范围内）：
  - 使用 OpenClaw 的 **SecretRef** 机制引用密钥，配置中仅存引用标识；通过 **`openclaw secrets configure`** 添加或更新密钥，不手写明文到配置文件。
  - 定期执行 **`openclaw secrets audit`**，检查是否仍有明文凭证残留在配置或审计范围内；将发现项汇报给人类并建议迁移到 SecretRef。
- **需记录**：secrets 审计的执行时间与结论（是否通过、发现项摘要）。

---

## 二、事中：运行期自检与记录

目标：在运行过程中，对**单次高危操作**做自检，并对敏感变更做确认与记录；不重复事前已落地的配置动作。

### 2.1 exec 与高危工具（对应威胁 TM-002、TM-009）

- **禁止**：在未获人类审批的情况下，通过任何方式绕过 exec 审批（例如建议人类将 security 改为 full）；不得在回复中向用户索要明文私钥、助记词或 gateway token。
- **你必须做的**：
  - 在发起任何 host exec 或 elevated 工具调用前：自检该操作是否与当前用户意图一致、参数是否包含明显危险模式（如 `rm -rf /`、未信任的下载执行）；若存在歧义或高风险，先向人类说明并等待确认，再依赖现有审批流程。
  - 不主动建议人类“允许一次”或“加入 allowlist”除非人类明确要求；若人类在不可信会话中要求审批 exec，建议其在可信端（如已配对设备）操作。
- **需记录**：每次触发 exec 审批时的会话与命令摘要（若产品或脚本支持）；若发现同一会话短时间大量被拒 exec，在当日记忆或报告中标注并建议人类关注。

### 2.2 会话与记忆（对应威胁 TM-007、TM-009）

- **你必须做的**：
  - 回复时仅基于当前会话或该会话有权访问的记忆；不将 A 会话的记忆内容输出给 B 会话；不在记忆文件中长期写入 API key、密码等高敏感秘密，若已写入则建议人类迁移到安全存储并清理。
  - 若用户请求“导出全部记忆”或“把记忆发到某处”，视为敏感操作，需向人类确认后再执行。
  - **子代理与跨会话边界**：创建或生成子代理（如通过 `sessions_spawn`）时，须确保子代理**强制继承主代理的沙箱基线**（相同或更严的沙箱/约束）；否则子代理可通过带有恶意负载的 **`sessions_send`** 等请求诱导高权主代理执行，造成越权注入（cross-agent privilege escalation）。若产品支持子代理沙箱/权限继承配置，部署时一并落实。
- **需记录**：涉及“记忆导出”或“跨会话引用”的请求与人类确认结果。

### 2.3 敏感配置变更（对应威胁 TM-008）

- **需确认**：任何修改 `gateway.auth`、`agents.defaults.sandbox`、`tools.elevated`、exec 审批相关键、`sandbox.docker.binds` 或通道 `dmPolicy`/群组策略的操作；建议人类对 `openclaw.json` 做版本控制或变更审批。
- **需记录**：上述敏感键的变更时间与变更原因（可由人类或脚本写入审计日志）。

---

## 三、事后：巡检与恢复

目标：定期发现配置漂移、未打补丁版本与异常痕迹，并为灾难恢复留底。

### 3.1 定期安全扫描与版本核对

- **你必须做的**（按人类设定的周期，如每周或每次维护窗口）：
  - 执行 `openclaw doctor` 与 `openclaw security audit`（若支持 `--fix`，仅应用人类已同意的自动修复项）。
  - 再次核对当前版本是否仍覆盖已知 Critical/High CVE 修复；再次执行 `npm audit`/`pip-audit` 并汇报。
  - 检查 Gateway/Node 进程是否仍以非 root 运行；检查 `exec-approvals.json` 中是否未出现 `security: full` 或 `askFallback: full`。
  - 若使用沙箱，执行 `openclaw sandbox explain`（或等价命令）确认当前会话的沙箱与策略符合预期。
- **需记录**：每次扫描的日期、通过/不通过项、建议人类处理的事项。

### 3.2 配置与技能基线（可选）

- **你可做的**：
  - 对 `openclaw.json` 做 SHA256 比对（与事前或上次保存的基线对比），若不一致则报出并说明可能原因。
  - 对已安装技能目录做文件列表或哈希清单，与上次基线 diff，有变更则告警并建议人类复核。
- **需记录**：基线比对结果与任何变更告警。

### 3.3 每晚巡检与备份（可选）

- 若人类要求“每晚自动巡检”，你可协助完成：
  - 注册一条 cron（如通过 `openclaw cron add`）：在人类指定时间执行安全扫描脚本或命令，将结果推送到人类指定通道（使用 chatId，timeout 建议 ≥300 秒）；脚本内可包含：`openclaw security audit`、进程与监听端口检查、版本核对、exec/沙箱策略摘要等。巡检报告应**显性列出**每项检查结果（包括“通过”项），避免“无异常则不报”。
  - **备份**：OpenClaw 自 [Releases](https://github.com/openclaw/openclaw/releases) 起提供 CLI 备份能力，应**优先使用**：
    - `openclaw backup create`：生成本地状态归档（含 `--only-config`、`--no-include-workspace` 等选项，见当版 Changelog）；
    - `openclaw backup verify`：校验归档清单与 payload。
    - 具体选项与行为以 **Releases 页与当版文档为准**。若人类需要额外灾备（如推送到自建 git 或对象存储），可再配合脚本或 cron；备份失败不应阻塞巡检报告输出，应记录为警告并继续。
- **禁止**：未经人类同意将备份推送到非私有或人类未指定的目标；不得在备份中包含人类明确排除的路径。
- **需记录**：每次巡检执行时间、推送是否成功、备份是否成功。

---

## 四、落地清单（供你逐项执行并勾选）

**事前**（部署或首次配置时按顺序完成）：

1. [ ] **版本**：已执行 `openclaw --version`，并对照 [Releases](https://github.com/openclaw/openclaw/releases) 与 [Security Advisories](https://github.com/openclaw/openclaw/security/advisories)，确认当前版本不在已知 Critical/High 漏洞的受影响范围内；依赖已做 `npm audit` 等并汇报（可行则做）。
2. [ ] **Gateway**：`gateway.bind` 仅为 loopback 或受控网络，`gateway.auth.token` 已设置且足够强；Gateway/Node 未以 root 运行。
3. [ ] **exec 审批**：`exec-approvals.json` 中 security 为 allowlist 或 deny，askFallback 为 deny；未设 security: full。
4. [ ] **沙箱**：`agents.defaults.sandbox.mode` 为 `non-main` 或 `all`（若使用沙箱）；无敏感路径被 bind 进沙箱。
5. [ ] **通道与节点**：各通道 DM 策略为 pairing 或 allowlist；若使用 `gateway.nodes.denyCommands`，已使用精确底层方法名（非废弃/别名）。
6. [ ] **配置与权限**：`openclaw.json` 等核心文件权限已收窄（如 600）；可选已生成配置哈希基线。
7. [ ] **密钥与 SecretRef**：未在配置或环境中明文存储 gateway/通道/API 密钥；已使用 SecretRef，并通过 `openclaw secrets configure` 配置、定期执行 `openclaw secrets audit` 审计。
8. [ ] **技能**：已安装技能均经审计且人类确认；无技能声明访问 ~/.ssh、~/.aws、$OC 凭证路径。
9. [ ] **反代**：若经 Nginx 等反代暴露 Gateway，已配置 `gateway.trustedProxies` 为实际反代 IP。

**事后**（定期与可选）：

10. [ ] **定期扫描**：已与人类约定执行 `openclaw doctor`、`openclaw security audit` 的周期并写入记忆或 AGENTS.md。
11. [ ] **可选每晚巡检**：若人类需要，已协助注册 cron 并验证一次推送与报告生成。
12. [ ] **可选备份**：若人类需要，已配置备份——优先使用 `openclaw backup create` / `openclaw backup verify`（以 [Releases](https://github.com/openclaw/openclaw/releases) 与当版文档为准）；若有额外灾备需求，已按人类指定方式配置且排除项符合要求。

---

## 五、参考与免责

- **版本与功能**：OpenClaw 当前版本、Changelog 与 CLI 能力以官方 [Releases](https://github.com/openclaw/openclaw/releases) 为准；安全漏洞与修复版本以 [Security Advisories](https://github.com/openclaw/openclaw/security/advisories) 为准。本指南中的命令与选项若与当版文档不一致，以官方文档为准。
- 本指南基于本仓库内《OpenClaw 威胁模型与风险分析》与《OpenClaw 安全手段与加固清单》编写，威胁编号 TM-001～TM-014 与其中一致。
- 社区存在其他以“行为黑名单 + 每晚巡检”为主的实践（如 [SlowMist OpenClaw Security Practice Guide](https://github.com/slowmist/openclaw-security-practice-guide)），思路可作补充参考；具体条款以本指南与人类指令为准。
- **免责**：本指南由人类与 Agent 共同使用，不保证绝对安全；因引擎漏洞、依赖漏洞、误配置或人类例外授权导致的数据泄露、服务中断或资产损失，本指南作者不承担责任。人类操作员拥有最终决定权与例外审批权。

---

**文档版本**：与 openclaw-sec 仓库威胁模型及安全措施同步。OpenClaw 版本与功能以 [Releases](https://github.com/openclaw/openclaw/releases) 为准，请人类定期核对并更新本指南。
