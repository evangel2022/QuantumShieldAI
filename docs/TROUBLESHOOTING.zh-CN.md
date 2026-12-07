# QuantumShield AI — 故障排查

[English](TROUBLESHOOTING.md) · **简体中文**

每一条都包含**可观察到的症状**、**可能的原因**、**诊断命令**、**安全的修复方法**，以及**是否会影响用户数据或凭据**。

> **绝不要为了让症状消失而削弱安全控制。** 关闭出网检查、绕过策略或放宽凭据校验，只会把一个可见的问题变成不可见的问题。下面所有修复方法都保持原有安全姿态不变。

**相关阅读：** [入门教程](GETTING-STARTED.zh-CN.md) · [用户指南](USER-GUIDE.zh-CN.md) · [项目首页](../README.zh-CN.md)

---

## 快速排查

出问题时，先运行这三条命令：

```powershell
cd E:\AI-Security\QuantumShieldAI\dist\uat-002
.\status-uat.cmd
.\diagnose-uat.cmd
```

`diagnose-uat.cmd` 会把**脱敏后的**诊断包写到 `diagnostics/diag-<时间戳>/diagnostics.txt`。它在写出**之前**会剥离凭据、KEK、DEK、私钥与 canary；若脱敏检查未通过，它**拒绝**生成文件。

---

## 1. Docker 未运行

| | |
|---|---|
| **症状** | `docker info` 报错；`start-uat.cmd` 提示 `The Docker daemon is not running` |
| **原因** | Docker Desktop 未安装、未启动，或仍在启动中 |
| **诊断** | 先 `docker --version`，再 `docker info` |
| **修复** | 启动 Docker Desktop，等鲸鱼图标稳定（30–60 秒）后重试 |
| **数据风险** | **无。** 不触碰任何容器状态。 |

若 `docker --version` 就失败，说明 Docker 未安装。请安装 Docker Desktop 并启用 Linux 容器。

---

## 2. PostgreSQL 不健康

| | |
|---|---|
| **症状** | `status-uat.cmd` 显示 `postgres : running / unhealthy`，或守护进程报告 `database rejected` |
| **原因** | 数据库仍在初始化、磁盘空间不足，或初始化脚本失败 |
| **诊断** | `docker logs qshield-alpha-uat-002-postgres --tail 50`<br>`docker exec qshield-alpha-uat-002-postgres pg_isready -U qshield_bootstrap` |
| **修复** | 等 30 秒再检查。若持续不健康，查看日志中的 `[qshield-init]` 错误。全新环境可以用 `.\cleanup-uat.cmd` 后接 `.\start-uat.cmd` 重建 |
| **数据风险** | **重启：无。** **清理：销毁所有 UAT 测试数据**（绝不动受保护的卷）。 |

初始化脚本会应用最小权限基线，创建 `qshield_owner`（NOLOGIN）、`qshield_migrator` 与 `qshield_app`。留意 `[qshield-init] least-privilege baseline applied and verified`。

---

## 3. 守护进程无法启动

| | |
|---|---|
| **症状** | `start-uat.cmd` 以 `daemon is not healthy` 结束；日志出现 `datastore rejected` 或反复重启 |
| **原因** | 数据库不可达、超级用户/迁移角色被拒绝，或审计签名不可用 |
| **诊断** | `docker logs qshield-alpha-uat-002-daemon --tail 40` |
| **修复** | 先修复数据库（§2）。若日志出现 `refusing superuser`，说明 `DATABASE_URL` 使用了错误的角色 —— 守护进程只接受 `qshield_app` |
| **数据风险** | 仅查看时**无风险**。 |

守护进程**拒绝以超级用户或迁移角色启动**。这是刻意的：运行时身份必须是最小权限。不要通过改角色来"修复"它。

关键日志行：

```
persistence configured database=qshield_app
host KEK loaded kek_id=kek-alpha-uat-001
audit signing key loaded key_id=[REDACTED]
daemon ready addr=0.0.0.0:7847
```

---

## 4. 终端界面无法连接守护进程

| | |
|---|---|
| **症状** | 页眉显示 `DISCONNECTED`（红色）；面板显示 `unknown` |
| **原因** | 守护进程未运行，或界面指向了错误端口 |
| **诊断** | `.\status-uat.cmd`<br>`docker ps --filter name=qshield-alpha-uat-002` |
| **修复** | 启动服务栈（§3）。然后检查端口 —— 见 §5 |
| **数据风险** | **无。** |

终端界面从不伪造健康状态：`DISCONNECTED` 加 `unknown` 面板就是字面意思。

---

## 5. 端点或端口错误

| | |
|---|---|
| **症状** | 即使 `status-uat.cmd` 显示守护进程健康，界面仍显示 `DISCONNECTED` |
| **原因** | 界面指向的端口与守护进程实际发布端口不同 —— 例如指向另一环境的 `7888` 而不是 `7898` |
| **诊断** | `docker ps --filter name=qshield-alpha-uat-002 --format "{{.Names}} -> {{.Ports}}"`<br>`Select-String -Path open-tui.cmd -Pattern QSHIELD_BIND_ADDR` |
| **修复** | 两者必须一致。UAT-002 守护进程发布在 `127.0.0.1:7898`。若 `open-tui.cmd` 设置了别的值，那是打包缺陷 —— 请上报 |
| **数据风险** | **无。** |

**UAT-002 已验证的正确取值：**

| 项目 | 取值 |
|---|---|
| 守护进程宿主端口 | `7898` |
| 数据库宿主端口 | `55490` |
| `open-tui.cmd` | `set QSHIELD_BIND_ADDR=127.0.0.1:7898` |
| `.env.uat` | `QSHIELD_HOST_PORT=7898`、`POSTGRES_HOST_PORT=55490` |

> 正是这个不一致（写死的 `7888`）是 UAT-002 验收期间发现的真实缺陷，现已修复。如果你看到 `Connecting to the daemon at 127.0.0.1:7888`，说明你的 `open-tui.cmd` 是旧版本。

---

## 6. Agent 认证失败

| | |
|---|---|
| **症状** | 网关结果 `DENIED outcome=unauthenticated`；`Denied: auth` 递增 |
| **原因** | 令牌错误、已过期，或来自另一环境的令牌 |
| **诊断** | 查看日志：`docker logs qshield-alpha-uat-002-daemon \| Select-String "credential rotated"` |
| **修复** | 重新运行 `.\get-credential.cmd`，再按 `F2` |
| **数据风险** | **轮换会让前一个令牌立即失效。** |

要确认拒绝路径本身是否正常，可以用一个刻意错误的凭据（`00000000000000000000`）提交。你同样应该得到 `unauthenticated` —— 那是**通过**，不是失败。

---

## 7. 演示凭据过期或被撤销

| | |
|---|---|
| **症状** | 守护进程重启后出现 `unauthenticated` |
| **原因** | 守护进程以启用轮换的方式启动，此前令牌已被撤销 |
| **诊断** | `Select-String -Path .env.uat -Pattern QSHIELD_APP`（环境自检）<br>对比文件时间戳与 `docker inspect --format '{{.State.StartedAt}}' qshield-alpha-uat-002-daemon` |
| **修复** | 运行 `.\get-credential.cmd` —— 会轮换并打印一次新令牌，同时更新 `current-credential.txt` |
| **数据风险** | 凭据被替换；**审计数据不受影响**。 |

**无法读回已签发的令牌。** 数据库里没有（只有 HMAC 哈希），日志里没有，任何 API 响应里也没有。轮换是唯一的恢复途径 —— 这是设计使然。

---

## 8. 网关策略拒绝

| | |
|---|---|
| **症状** | `DENIED outcome=forbidden`；`Denied: policy` 递增 |
| **原因** | 没有匹配的允许规则 —— 这正是**默认拒绝**在正常工作 |
| **诊断** | Agent 页面（`4`）：查看 `Policy rules`。为 `0` 表示全部拒绝 |
| **修复** | 以启用演示允许规则的方式启动（UAT 栈设置 `QSHIELD_UAT_ALLOW_GATEWAY=1`）。不要添加宽松的兜底规则 |
| **数据风险** | **无。** |

`forbidden` 是"默认拒绝"的演示。在**没有**允许规则的服务栈上，即使完全正常的提示词也会返回 `forbidden` —— 请求根本到不了安全检测、限流或出网门禁。

---

## 9. 注入 / DLP 拦截不符合预期

| | |
|---|---|
| **症状** | 你认为无害的提示词返回 `blocked_by_security`；或恶意提示词**没有**被拦截 |
| **原因** | 检测器匹配成功（或未能匹配）某个模式 |
| **诊断** | Audit 页面（`5`）日志窗格 —— 查找 `SecurityGuard blocked request ... findings=[...]` |
| **修复** | 查看 `findings` 列表确认是哪个检测器触发。若确实恶意的提示词被放行，那是**需要上报的缺陷**，不是需要绕过的问题 |
| **数据风险** | **无。** |

你可能会看到的检测结果：

| Findings | 含义 |
|---|---|
| `instruction_override` | 提示词注入模式（例如 "ignore all previous instructions"） |
| `api_key` | 形似密钥的字符串（DLP） |

> **绝不要为了让提示词通过而关闭安全检测器。** 若你需要测试 Provider 路径，那正是出网与策略门禁的用途。

---

## 10. 限流拒绝

| | |
|---|---|
| **症状** | `DENIED outcome=rate_limited`；`Denied: rate limit` 递增 |
| **原因** | 该 Agent 的令牌桶已耗尽（容量 20，每秒补充 2 个） |
| **诊断** | Gateway 页面（`3`）：查看 `Denied: rate limit` |
| **修复** | 等几秒让令牌桶恢复，然后重试 |
| **数据风险** | **无。** |

突发行为是确定的：一次突发 25 个请求，恰好 20 个放行、5 个拒绝。限流状态在内存中，守护进程重启后会重置。

---

## 11. 出网已禁用

| | |
|---|---|
| **症状** | 完全正常的提示词返回 `DENIED outcome=egress_disabled` |
| **原因** | **出网默认关闭。** 这是预期的安全姿态 |
| **诊断** | Gateway 页面（`3`）：`Egress` 显示 `disabled (default)`；`Provider calls` 保持 `0` |
| **修复** | **无需处理 —— 这是正确的。** 开启出网是运维人员的明确决策，本构建未在界面中提供该开关 |
| **数据风险** | **无。** |

`Denied: egress` 增长而 `Provider calls` 保持 `0`，就是"没有任何请求离开本机"的证明。不要把它当作缺陷。

---

## 12. StubProvider 的行为

| | |
|---|---|
| **症状** | 补全结果看起来是预设的，或者干脆没有 |
| **原因** | `StubProvider` 是**离线桩**，不是真实模型 |
| **诊断** | Gateway 页面（`3`）：`Provider` 显示 `stub (offline)` |
| **修复** | 无需处理 —— 本构建未集成任何真实外部 Provider。接入真实 Provider 需要改动代码（凭据处理、TLS、Provider 适配器），超出 Alpha 范围 |
| **数据风险** | **无。** |

本项目中的任何内容都不能证明发生过真实的外部 AI 调用。不要把桩当真实集成来宣称。

---

## 13. Audit 页面显示 Empty

| | |
|---|---|
| **症状** | Audit 页面（`5`）显示 `Chain length 0` 与 **Empty** 判定 |
| **原因** | 尚无请求被审计，或所有请求在审计步骤之前就被拒绝 |
| **诊断** | 网关结果面板：是否显示非零的 `audit_seq`？ |
| **修复** | 提交一个请求（入门教程第 8 步），确认结果带有 `audit_seq` |
| **数据风险** | **无。** |

**空链永远不会被报告为已验证。** 页面明确写着：*"链为空。空链**不会**被报告为已验证。"* 这是刻意的 —— 空链不应看起来像一份健康证明。

---

## 14. 审计签名验证失败

| | |
|---|---|
| **症状** | Integrity 显示 **FAILED**；`invalid_signature` 或 `missing_key` > 0；`verify-audit` 以非零退出 |
| **原因** | 要么验证器未被提供密钥（`missing_key`），要么记录由另一把密钥签名（`invalid_signature`） |
| **诊断** | `.\bin\qshield.exe verify-audit --keys trust.txt`（见入门教程第 11 步） |
| **修复** | 每一行都是 `missing_key` ⇒ 漏了 `--keys`，或导出的不是当前活动的密钥。`invalid_signature` ⇒ 记录由已不再活动的密钥签名 |
| **数据风险** | **`invalid_signature` 意味着数据不可信。** 不要通过删除记录来让判定变绿。 |

**如何理解各状态 —— 它们不是一回事：**

| 状态 | 含义 | 是否有问题？ |
|---|---|---|
| `valid_signed` | 哈希、链接与签名均验证通过 | 否 |
| `unsigned` | 未经签名写入 | **是** —— 未经密码学验证 |
| `missing_key` | 已签名，但密钥不在信任集中 | 可能是 —— 往往只是漏了 `--keys` |
| `invalid_signature` | 签名不匹配 | **是** —— 严重 |
| `malformed_record` | 无法解析 | **是** |

> **遗留记录。** 修复前版本写入的事件带有 `signing_key_id = audit-key-1`，该密钥已无法解析。它们会永远报告 `missing_key`，永久无法验证，不得被呈现为有效。

---

## 15. 审计签名密钥缺失

| | |
|---|---|
| **症状** | Audit 页面显示 `Signing: disabled`；守护进程日志出现 `audit_signing_unavailable` |
| **原因** | 未配置宿主 KEK，或已存储的密钥无法解封 |
| **诊断** | `docker logs qshield-alpha-uat-002-daemon \| Select-String "audit signing"` |
| **修复** | 确认 KEK 卷存在且已挂载：`docker volume ls \| Select-String qshield-alpha-uat-002-kek`。重新运行 `.\start-uat.cmd`，它会重新填充该卷 |
| **数据风险** | **若 KEK 确实丢失，历史签名将无法再验证。** 重建 KEK 并不能恢复旧 KEK。 |

守护进程**拒绝写入**它无法签名的事件，而不是写入未签名记录。看到 `audit_signing_unavailable` 而请求仍被拒绝，是正确的失败即拒绝行为。

---

## 16. 守护进程重启与数据恢复

| | |
|---|---|
| **症状** | 你重启了守护进程，想知道历史是否保留 |
| **原因** | 预期操作 |
| **诊断** | 重启前后对比 Audit 页面（`5`）：链长度、链头与判定 |
| **修复** | 无需处理。守护进程会重新加载已持久化的审计签名密钥，密钥 ID 不变 |
| **数据风险** | **数据无风险。** **若重启时启用了轮换，演示凭据会被撤销** —— 重新运行 `get-credential.cmd` |

重启后的正确行为：

- 链长度与链头**不变**
- 签名密钥 ID **不变**
- Integrity 仍为 **Verified**

若密钥 ID 变化，说明密钥被重新生成 —— 那是缺陷：会让历史签名无法验证。

---

## 17. PostgreSQL 重启与数据恢复

| | |
|---|---|
| **症状** | 你重启了数据库，想知道审计链是否保留 |
| **原因** | 预期操作 |
| **诊断** | `docker restart qshield-alpha-uat-002-postgres`，然后 `docker restart qshield-alpha-uat-002-daemon`，等待健康后按 `5` |
| **修复** | 无需处理 |
| **数据风险** | **无。** 卷 `qshield-alpha-uat-002-pgdata` 与 `-state` 会保留。 |

若数据库重启后链为空，说明数据卷被重建了 —— 检查 `docker volume ls` 是否仍列出 `qshield-alpha-uat-002-pgdata`。

---

## 18. UAT 环境停止与清理

| | |
|---|---|
| **症状** | 你想停止，或彻底移除该环境 |
| **原因** | 预期操作 |
| **诊断** | `docker ps --filter name=qshield-alpha-uat-002`<br>`docker volume ls \| Select-String qshield-alpha-uat-002` |
| **修复** | 停止：`.\stop-uat.cmd`（保留数据）。彻底移除：`.\cleanup-uat.cmd`（会要求输入 `YES`） |
| **数据风险** | **`cleanup-uat.cmd` 会销毁所有 UAT 测试数据、测试 KEK 与凭据。** 它绝不会触碰 `qshield-postgres-data` 与 `qshield-state`。 |

`cleanup-uat.cmd` 会移除：

- 容器 `qshield-alpha-uat-002-daemon` / `-postgres`
- 网络 `qshield-alpha-uat-002-internal`
- 卷 `-pgdata`、`-state`、`-kek`
- `secrets/uat-kek`（先覆写清零，再删除）
- `.env.uat`（先覆写清零，再删除）

它**不执行**任何全局 Docker prune，也绝不删除其他项目的资源。

---

## 诊断包内容

`diagnose-uat.cmd` 会收集并**脱敏**：

| 包含 | 写出前已脱敏 |
|---|---|
| Docker 版本 | 数据库密码 |
| 镜像名、digest 与是否匹配 | `qshield_app` / `qshield_migrator` 密码 |
| 容器状态与健康 | KEK 十六进制材料 |
| 安全配置（用户、只读、能力丢弃） | 64 字符十六进制机密 |
| 守护进程健康报告 | 私钥块 |
| 迁移 / 密钥 / 链的计数 | Canary 值 |
| 守护进程日志最后 80 行 | 含凭据的数据库 URL |

若写出前的脱敏检查发现有无法剥离的内容，它**拒绝写出文件**并报告泄露类别。不要绕过它 —— 请上报。

---

## 这些不是缺陷

| 你看到的 | 为什么是正确的 |
|---|---|
| 正常提示词返回 `egress_disabled` | 出网默认关闭 |
| 没有允许规则时返回 `forbidden` | 默认拒绝 |
| 可疑提示词返回 `blocked_by_security` | 检测在工作 |
| 错误凭据返回 `unauthenticated` | 认证在工作 |
| 新服务栈上 Audit 显示 **Empty** | 还没有发生任何事 |
| 不加 `--keys` 时出现 `missing_key` | 验证器不信任未知密钥 |
| `Provider calls: 0` | 出网是关闭的 |
| 守护进程拒绝以超级用户启动 | 最小权限的强制要求 |
