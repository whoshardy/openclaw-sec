# OpenClaw 安全手段与加固清单

本文档对应《OpenClaw 威胁模型与风险分析》中的威胁，给出可落地的安全手段与配置/运维清单，便于逐项实施与验收。

---

## 1. Gateway 与控制面

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **绑定与网络** | Gateway 仅监听受控接口，避免暴露公网 | TM-003 | `gateway.bind: "loopback"`（默认）；若需远程，使用 `tailnet` 或 SSH 隧道/反向代理，禁止 `0.0.0.0` 直连公网。 |
| **反向代理与可信代理** | 经 Nginx 等反代暴露时防止伪造 IP 绕过鉴权 | TM-003 | 配置 **`gateway.trustedProxies`** 为实际反代 IP 列表（仅你控制的代理）；否则攻击者可伪造 `X-Forwarded-For: 127.0.0.1` 使网关误判为本地并绕过鉴权。 |
| **强认证** | 所有非 loopback 访问必须带 token | TM-003 | 设置足够随机的 `gateway.auth.token`；定期轮换；不在日志/前端暴露 token。 |
| **安全审计** | 定期检查配置与暴露面 | TM-003, TM-008 | 运行 `openclaw doctor`、`openclaw security audit`；配置变更后执行 `openclaw security audit --fix` 修正可自动修复项。 |
| **配置变更管控** | 避免误改或恶意降低安全策略 | TM-008 | 对 `openclaw.json` 做版本控制或审批流程；敏感键（如 `gateway.auth`、`agents.defaults.sandbox`、`tools.elevated`）变更需二次确认或审计。 |

---

## 2. 技能与供应链

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **技能来源管控** | 仅安装可信/审核过的技能 | TM-001, TM-005 | 优先使用团队内部或已审计的 ClawHub 技能；对不明来源技能做代码评审后再安装。 |
| **Manifest 最小权限** | 技能仅声明必要权限 | TM-001 | 安装前检查 `manifest.json` 中的文件系统、网络、环境变量范围；拒绝访问 `~/.ssh`、`~/.aws`、`~/.gnupg` 等敏感路径的声明（若产品支持细粒度声明）。 |
| **静态与依赖审计** | 安装前扫描恶意模式与依赖漏洞 | TM-001, TM-005 | 依赖官方 SKILL.md 静态分析（提示注入、可疑内容）；对技能依赖执行 `npm audit`/`pip-audit`；使用 lockfile 与完整性校验。 |
| **沙箱必开（非主会话）** | 降低恶意技能影响范围 | TM-001 | `agents.defaults.sandbox.mode: "non-main"` 或 `"all"`；非主会话或群组会话在容器内执行，避免默认主机执行。 |
| **敏感路径全局拒绝** | 沙箱与技能均不可访问敏感目录 | TM-001, TM-004 | 确认产品已全局拒绝 `~/.ssh`、`~/.gnupg`、`~/.aws` 等；若自研插件/技能，禁止请求上述路径。 |

---

## 3. 执行（exec / elevated）与审批

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **exec 审批策略** | 主机执行必须经过策略与可选人工审批 | TM-002 | 使用 `exec-approvals.json`；`security` 优先 `allowlist` 或 `deny`，避免默认 `full`。 |
| **allowlist 最小化** | 仅放行确需的二进制路径 | TM-002 | 按需添加 glob 规则（如 `~/Projects/**/bin/rg`）；定期用“最后使用”信息清理不再需要的条目。 |
| **审批 fallback 为拒绝** | UI 不可用时避免默认放行 | TM-002 | `askFallback: "deny"`；避免 `askFallback: "full"`。 |
| **elevated 白名单** | 仅对确需主机能力的工具开放 elevated | TM-002 | 在 `tools.elevated` 中显式列出工具；结合 tool policy 的 allow/deny，禁止会话随意提升。 |
| **审批转发到可信通道** | 在可信端完成“允许/拒绝”决策 | TM-002 | 使用 `approvals.exec` 将审批请求转发到受控 Slack/Telegram 等，用 `/approve` 在可信会话中操作；避免在不可信会话中做关键审批。 |

---

## 4. 沙箱与隔离

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **沙箱模式** | 至少对非主会话启用沙箱 | TM-001, TM-004 | `sandbox.mode: "non-main"` 或 `"all"`；主会话若需主机能力，用 exec 审批 + allowlist 控制。 |
| **workspace 最小挂载** | 减少沙箱内可见主机数据 | TM-001 | 无写需求时 `workspaceAccess: "ro"` 或 `"none"`；避免不必要的 `rw` 挂载。 |
| **bind 禁止敏感源** | 不将敏感目录挂入容器 | TM-004 | 不在 `sandbox.docker.binds` 中挂载 `~/.ssh`、`~/.aws`、`/etc`、`docker.sock` 等；产品已禁止的源不要覆盖。 |
| **bind 只读优先** | 必须挂载时优先只读 | TM-004 | 使用 `host:container:ro`；仅在对写入有明确需求时使用 `:rw`。 |
| **setupCommand 与镜像** | 避免容器内任意安装或持久化恶意物 | TM-001 | 限制 `setupCommand` 与自定义镜像来源；必要时使用无外网的构建与审计过的基础镜像。 |

---

## 5. 通道与入站消息

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **DM 策略** | 限制谁可与 bot 私聊 | TM-002, TM-007 | 使用 `dmPolicy: "pairing"` 或 allowlist；避免 `dmPolicy: "open"`。 |
| **群组与 mention** | 群组中仅响应明确 @ 或允许的会话 | TM-002 | 配置群组策略，要求 @mention 或指定会话才触发 agent，减少被动触发与注入面。 |
| **节点指令黑名单** | 限制节点可执行指令，避免误配导致失效 | TM-002 | 使用 **`gateway.nodes.denyCommands`** 时须填**精确底层方法名**（如 `camera.list`），勿用废弃或别名（如 `camera.snap`），否则黑名单不匹配会失效；可配合 security audit 检查。 |
| **通道凭证保护** | 避免 token 落入技能或日志 | TM-001, TM-003 | 凭证仅放在配置或安全存储中；禁止技能声明读取配置目录；日志脱敏。 |

---

## 6. 记忆、会话与输出

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **记忆与敏感数据** | 不在记忆中长期存放高敏感秘密 | TM-007 | 避免将 API key、密码等写入 MEMORY.md 或日志；必要时对记忆做分类与访问控制。 |
| **输出与脱敏** | 降低被注入诱导批量输出记忆的风险 | TM-007 | 若产品支持，配置记忆检索/输出的策略或长度限制；对含敏感字段的回复做脱敏或二次确认。 |
| **会话历史访问控制** | 仅授权身份可读会话/历史 | TM-003, TM-007 | WebSocket 与 Control UI 严格鉴权；会话/历史 API（若有）仅对 operator 或授权角色开放并审计。 |
| **子代理沙箱继承** | 防止子代理通过 sessions_send 诱导主代理越权执行 | TM-002, TM-009 | 子代理（如经 `sessions_spawn` 创建）须**强制继承主代理的沙箱基线**（相同或更严约束），避免子代理以恶意负载经 `sessions_send` 诱导高权主代理执行（Agent 间提权套娃）；若产品支持子代理沙箱/权限继承配置，部署时落实。 |

---

## 7. LLM 理解错误与误操作（TM-009）

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **高危工具必须经人工审批** | 即使 LLM 误解析意图触发 exec，也由人做最终放行/拒绝 | TM-009 | exec 始终走审批流程（`security: allowlist` + `ask: on-miss` 或 `always`）；不设 `security: full`，避免模型误触发的主机命令被自动执行。 |
| **工具调用参数与语义校验** | 在执行前校验工具参数是否合理、是否与用户意图可解释地相关 | TM-009 | 对 exec 参数做格式与危险模式检查（如禁止 `rm -rf /`、可疑下载等）；技能调用时校验参数 schema 与允许范围，异常时要求确认或拒绝。 |
| **会话与记忆严格隔离** | 防止模型混淆上下文后把 A 的会话/记忆输出给 B | TM-009 | 记忆与 RAG 检索严格按 session/user 隔离；输出前校验当前回复目标与记忆所属是否一致；多租户/多用户场景下禁止跨会话引用记忆。 |
| **敏感操作前可选用户确认** | 对“执行主机命令”“发送到外部”等由模型发起前做一次用户确认 | TM-009 | 在审批流程中展示即将执行的命令与来源会话；可选在首次或高风险模式下发“是否允许执行此命令？”给发信用户确认，再进入审批。 |
| **工具描述与意图澄清** | 降低模型对用户意图的误判 | TM-009 | 为工具/技能提供清晰、无歧义的描述与示例，减少“查一下”被误解析为“执行某命令”；对模糊请求可要求模型先澄清再调用高危工具。 |
| **异常与审计** | 发现模型反复误触发或跨会话访问时告警 | TM-009 | 记录并分析 exec 被拒绝的原因（误解析 vs 恶意）；监控跨会话记忆访问、异常工具调用序列；对同一会话内短时间大量被拒 exec 可告警并限流。 |

---

## 8. 外部请求与 SSRF

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **技能内 HTTP** | 限制技能可请求的 URL/域名 | TM-006 | 在技能实现中做 URL allowlist、禁止内网段与 metadata IP（如 169.254.0.0/16）；使用产品提供的 allowedControlHosts 等配置（若适用）。 |
| **出站审计** | 发现异常外联与 SSRF 尝试 | TM-006 | 记录或监控技能/工具的出站请求；对 169.254、10.x、172.16.x 等目标告警。 |

---

## 9. 以非 Root 运行（TM-010）

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **Gateway 以非特权用户运行** | 降低 Gateway 进程被攻破后的权限范围 | TM-010 | 使用专用系统用户（如 `openclaw`）或普通用户启动 Gateway/daemon；避免 `sudo openclaw` 或 systemd 中 `User=root`。 |
| **Node / exec 以非 root 执行** | host exec 与 Node 进程不以 root 运行 | TM-010 | Node 与负责 `system.run` 的进程（如 macOS Companion App、headless node host）以同一非 root 用户运行；exec 审批放行的命令在该用户上下文执行，避免整机 root。 |
| **沙箱与容器非 root** | 容器内也避免 root，减少逃逸后影响 | TM-010 | 沙箱容器配置非 root 用户（如 Docker `user`、镜像内 non-root）；若需安装包用 `setupCommand`，仅在必要时临时提权并限制范围。 |
| **权限与目录** | 仅对必要目录赋权，避免进程拥有过大范围写权限 | TM-010 | `~/.openclaw` 等数据目录归属运行用户，权限最小化；若需绑定主机目录，用 bind 只读或限定子目录，避免暴露 `/` 或 `/etc`。 |
| **审计与检测** | 发现以 root 运行时的告警或阻断 | TM-010 | 部署或 security audit 时检查 Gateway/Node 进程 uid/gid；CI 或运维脚本禁止默认以 root 启动；可选在启动时若检测到 root 则拒绝或警告。 |

---

## 10. OpenClaw 自身漏洞与 CVE（TM-011）

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **订阅安全公告** | 及时获知已披露 CVE 与修复版本 | TM-011 | 订阅 [openclaw/openclaw Security Advisories](https://github.com/openclaw/openclaw/security/advisories)、Release 与 Changelog；可选 GitHub Watch 或 RSS；将公告转发至内部安全/运维通道。 |
| **版本与 CVE 清单对照** | 确认当前运行版本已包含已知漏洞修复 | TM-011 | 定期核对当前部署版本与 Advisories 中“影响版本”“修复版本”；对 Critical/High 建立清单（如 CVE-2026-25253、CVE-2026-28470、GHSA-g8p2-7wf7-98mq 等），确保已升级到修复版本。 |
| **升级与补丁策略** | 对高危漏洞设定修复时限，避免长期暴露 | TM-011 | 制定策略：Critical/High CVE 在 N 天内完成评估与升级（如 7/14 天）；在测试环境先验证再生产发布；保留回滚方案。 |
| **依赖漏洞扫描** | 覆盖 OpenClaw 依赖与技能依赖 | TM-011, TM-005 | 对 Gateway/Node 所在环境执行 `npm audit`、`pip-audit` 等；CI 或定期任务中集成依赖扫描，对高危依赖升级或缓解。 |
| **控制面与 UI 加固** | 降低历史 CVE 同类问题复现面 | TM-011 | 不信任 URL/query 中的 `gatewayUrl` 等控制面参数；Control UI 仅通过受控入口访问；启用设备认证与 Origin 校验（若产品支持），减少 token 泄露与 CSWSH 风险。 |

---

## 11. 密钥与 SecretRef（TM-012）

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **SecretRef 替代明文** | 将密钥与配置分离，避免 token/API key 写死在 openclaw.json | TM-012 | 使用 OpenClaw 的 SecretRef 机制引用密钥；配置中仅存引用标识，不存明文。 |
| **secrets 配置** | 通过官方 CLI 管理密钥，减少手写配置错误与泄露面 | TM-012 | 使用 `openclaw secrets configure` 添加/更新密钥；避免在 openclaw.json 或环境变量中直接写 gateway token、通道 bot token、API key。 |
| **secrets 审计** | 定期检查密钥使用与是否仍有明文残留 | TM-012 | 定期执行 `openclaw secrets audit`，确认无明文凭证残留在配置或指定审计范围内；将审计结果纳入巡检与变更检查。 |
| **备份与权限** | 配置与备份中不包含明文密钥 | TM-012 | 备份前确认使用 SecretRef 的配置不会导出明文；对含敏感引用的配置与备份做权限与访问控制。 |

---

## 12. 运维与持续保障

| 手段 | 说明 | 对应威胁 | 实施要点 |
|------|------|----------|----------|
| **定期审计** | 配置、依赖、技能与权限定期复查 | 全盘 | 定期运行 `openclaw security audit`、`openclaw sandbox explain`；检查新装技能与依赖、exec allowlist、bind 配置。 |
| **权限与备份** | 限制谁可改配置、谁可访问持久化目录 | TM-003, TM-008 | `~/.openclaw` 仅限运行 OpenClaw 的用户与必要运维；备份时排除或加密凭证文件；exec-approvals.json 权限最小化。 |
| **升级与依赖** | 及时修复已知漏洞 | TM-005, TM-011 | 关注 OpenClaw 官方 Security Advisories 与技能依赖的安全公告；对 Critical/High CVE 限期升级；在测试环境先验证再生产升级；定期做版本与 CVE 清单对照。 |
| **事件响应** | 凭证泄露或异常时的处置 | TM-001, TM-003 | 准备 token 与通道凭证的轮换流程；发现异常 exec、异常技能行为时能快速禁用会话/技能或下线节点。 |

---

## 13. 清单速查（按优先级）

**P0（必须）**

- [ ] Gateway 仅 bind loopback 或受控网络，且设置强 `gateway.auth.token`；**经 Nginx 等反代暴露时配置 `gateway.trustedProxies`**（反代 IP 列表）
- [ ] exec 审批启用，`security` 为 allowlist 或 deny，`askFallback: "deny"`
- [ ] 沙箱至少对非主会话开启（`sandbox.mode: "non-main"` 或 `"all"`）
- [ ] 不安装未审核的 ClawHub 技能；新技能安装前做 manifest 与依赖检查
- [ ] Gateway 与 Node（及 host exec）**不以 root 运行**，使用专用或普通用户
- [ ] **关注 OpenClaw 自身 CVE**：订阅 GitHub Security Advisories；当前版本已包含已知 Critical/High 漏洞修复，并制定升级与补丁策略
- [ ] **密钥避免明文存储**：使用 SecretRef；通过 `openclaw secrets configure` 配置密钥，定期执行 `openclaw secrets audit` 审计

**P1（强烈建议）**

- [ ] 通道 DM 策略为 pairing 或 allowlist，避免 open；若使用 `gateway.nodes.denyCommands`，填写**精确底层方法名**（非废弃/别名）
- [ ] `tools.elevated` 与 tool policy 最小化，仅放行必要工具
- [ ] 子代理（sessions_spawn）创建时强制继承主代理沙箱/权限基线，防范 sessions_send 诱导主代理越权
- [ ] 无敏感目录挂入沙箱（无危险 `docker.binds`）
- [ ] 定期执行 `openclaw security audit` 与 `openclaw doctor`

**P2（增强）**

- [ ] 配置变更审批或版本控制，敏感键变更告警
- [ ] 技能内 HTTP 使用 URL/域名白名单，禁止内网与 metadata
- [ ] 记忆与输出策略（脱敏/长度/访问控制）
- [ ] 备份与权限策略、事件响应与凭证轮换流程

**LLM 理解错误/误操作（TM-009）**

- [ ] exec 等高危工具必须经人工审批，不依赖模型“自动执行”；会话/记忆严格按会话隔离
- [ ] 对工具调用做参数与语义校验，异常或高敏感操作前可要求用户/审批人确认
- [ ] 监控异常工具调用与 exec 拒绝率，便于发现模型误解析或滥用模式

**以 Root 运行（TM-010）**

- [ ] 确认 Gateway、Node 及执行 host exec 的进程均以非 root 用户运行；沙箱/容器内也使用非 root
- [ ] 部署或审计时检查进程 uid/gid，禁止默认以 root 启动

**OpenClaw 自身漏洞与 CVE（TM-011）**

- [ ] 订阅 [openclaw/openclaw Security Advisories](https://github.com/openclaw/openclaw/security/advisories)，定期核对当前版本是否覆盖已知 CVE 修复
- [ ] 对 Critical/High CVE 设定升级时限（如 7～14 天内评估并完成升级）；依赖扫描（npm audit 等）纳入 CI 或定期审计

**密钥与 SecretRef（TM-012）**

- [ ] 使用 SecretRef 引用 gateway/通道/API 等密钥，不在 openclaw.json 或环境变量中写明文
- [ ] 通过 `openclaw secrets configure` 配置密钥；定期执行 `openclaw secrets audit` 并处理发现项

**节点指令黑名单（TM-013）**

- [ ] `gateway.nodes.denyCommands` 使用**精确底层方法名**（如 camera.list），非废弃或别名（如 camera.snap）；可配合 security audit 检查

**子代理与跨会话边界（TM-014）**

- [ ] 子代理（如经 sessions_spawn 创建）强制继承主代理沙箱/权限基线，防范经 sessions_send 诱导主代理高权执行（越权套娃）

将上述项纳入部署检查表与运维手册，并随产品版本与威胁模型更新而迭代。
