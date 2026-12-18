---
name: agent-runtime-governance
description: Read-only AI Agent runtime governance, global configuration auditing, security PreToolUse & context-budget hooks, context-safe file probing, and multi-session token ledger tooling. Use when auditing ~/.gemini/config/ rules, permissions, MCP credential hygiene, hooks integrity, plugin/skill/agent architecture drift, or diagnosing high-watermark agent sessions.
metadata:
  author: "ryan.song"
  repository: "https://github.com/ryangucheng2022-sudo/agent-runtime-governance"
---
# Agent Runtime Governance（运行时治理与只读体检）

> **定位声明**：本技能是**按需调用的只读治理能力**，不是日常业务总控调度 Agent。禁止将具体业务规则或日常业务数据接入本技能。

## 1. 核心工作流（先体检、后汇报、授权再改）

1. **只读全局体检 + 架构审计**：
   ```bash
   python3 scripts/audit_global_env.py --skip-dept
   ```
2. **输出插件 / Agent / 全局技能架构拓扑清单**（排查能力归属与跨插件挂载）：
   ```bash
   python3 scripts/audit_global_env.py --skip-dept --arch-report --json
   ```
3. **联动跨插件审计或环境检查脚本（可选）**：
   ```bash
   python3 scripts/audit_global_env.py --dept-script /path/to/audit_dept.py --with-doctor --doctor-script /path/to/doctor.py
   ```
4. **Token 效能门禁、四本账采集与轻量只读探针**：
   ```bash
   # 静态分类 Token 预算与插件实体快照守卫
   python3 scripts/audit_global_env.py --skip-dept --token-budget
   # 父子会话树合并与四本账汇总（BUILD / RUN / MAINTAIN / GOVERN）
   python3 scripts/token_ledger.py --cutoff NONE
   # 统一轻量只读工程探针（替代临时内联 Python 与 >25KB 盲读）
   python3 scripts/context_probe.py {excel|json|kb|pbip|context|profile|transcript} ...
   # 异常会话证据化切片（按行号提取报错/大输出/切模/重复调用）
   python3 scripts/context_probe.py transcript --cid <CONVERSATION_ID> --only all
   ```
5. **按需参考手册（执行对应任务时实时读盘，不占常驻 Token）**：
   - 异常会话（高水位 / 跑偏 / 反复重试）证据化复盘 → 读取 [references/session-diagnosis-playbook.md](references/session-diagnosis-playbook.md)
   - 新增/重构 Skill 的写法规范、抗压缩拆分与压力测试 → 读取 [references/skill-authoring-standards.md](references/skill-authoring-standards.md)

## 2. 审计与运行时防护矩阵

| 检查项 / 钩子 | 覆盖内容 | 载体 |
| :--- | :--- | :--- |
| `global_rules` | `rules/*.md` YAML frontmatter、字节上限（`<24KB`）、`always_on` Token 预算 | `scripts/audit_global_env.py` |
| `permissions_baseline` | `config.json` 合法性、`allow` 高危条目扫描、`deny` 覆盖与沙箱配置 | `scripts/audit_global_env.py` |
| `mcp_security` | `mcp_config.json` `0600` 权限、CLI `args` 明文敏感参数扫描（绝不输出值） | `scripts/audit_global_env.py` |
| `hooks_integrity` | `hooks.json` 合法性、启用脚本存在性与 `py_compile` 语法校验 | `scripts/audit_global_env.py` |
| `plugin_architecture_sync` | 本地插件 `plugin.json`、`SKILL.md` frontmatter（`name` 匹配目录名）、Agent 悬空引用与漏挂载 | `scripts/audit_global_env.py` |
| `token_budget` | 分类 Token 预算、抗压缩字符上限（15k 预警 / 20k 红线）、残留临时文件与 `>200KB` 实体快照扫描 | `scripts/audit_global_env.py` |
| `pre_tool_guard` | 阻止读取 `~/.ssh` / `.env` / 私钥与灾难性 `rm -rf`，对修改核心配置或受保护生产插件目录触发 `force_ask` | `hooks/pre_tool_guard.py` |
| `context_budget_hook` | O(1) 尾部读取，仅在跨越 `120k/150k/200k` 档位或高水位（`>80k`）切模时单次提醒，0 缓存破坏 | `hooks/context_budget_hook.py` |

## 3. 任务经验资产化六分流评审模板

每次复杂迭代或用户纠正后，先判定经验性质、可信度与敏感度，再归入唯一正确载体（不重复维护）：

| 经验性质 | 目标载体 | 判断标准 |
| :--- | :--- | :--- |
| 跨场景通用约束 | `Rules`（`rules/*.md`） | 对所有或特定类型任务都成立的红线或行为规范 |
| 可复用专业流程 | `Skills`（对应 Plugin 或全局 `skills/`） | 含明确触发条件、输入输出与执行步骤的方法论 |
| 业务事实与口径 | `Knowledge Base`（`references/`） | 团队业务定义、指标口径、历史疑点与案例 |
| 确定性重复计算 | `Scripts`（`scripts/`） | 公式计算、SQL 抽取、格式校验等确定性逻辑 |
| 强制拦截与权限 | `Hooks / Permissions` | 仅靠提示词不可靠的高危/凭证保护或状态门禁 |
| 典型缺陷与回归 | `Tests / Runbook` | 用 `unittest` / `pytest` 固化防回潮，或写入故障手册 |

## 4. 开发前归属与开发后四项对齐红线

- **四处声明对齐**：插件 `skills/` 目录 ↔ `agents/*.md` 白名单与路由 ↔ `README.md` 清单 ↔ `plugin.json` 描述及技能计数 100% 一致。
- **边界隔离不泄密**：不将含私有内网地址、私人网盘链接或本机 `Documents/Desktop` 绝对路径带入可分发团队插件。
- **清理工作区影子副本**：开发调试期间留在业务工作区下的过渡脚本副本，验收固化后及时清理。
