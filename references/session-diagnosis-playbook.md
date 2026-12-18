# 异常会话证据化诊断剧本（按需参考）

> 本剧本仅在复盘异常会话（高水位、Token 激增、反复报错、计划偏离）时按需读取，不占用日常会话常驻 Token。

## 铁律（Evidence Before Claims）

1. **每条发现必须附 `transcript.jsonl:<line>` 或 `transcript_full.jsonl:<line>` 引用**；无行号引用的推论不得写入正式结论。
2. **所有数值（Token、请求数、模型切换、重复次数）必须来自 `token_ledger.py` / `context_probe.py` 实测输出**，严禁凭记忆估算。
3. **只读、脱敏、先报告后改动**：诊断本身严禁修改业务数据或全局配置；若需调整 Rules / Skills / Hooks，须先输出报告并获用户授权后再改。

---

## 标准 4 步诊断流程

### 第 1 步：问题界定与会话定位
- 明确目标 `conversation_id`（可由 `token_ledger.py --cutoff NONE` 中标记为 `>15万` / `>20万` / `HIGH_WATER` 的异常会话定位）。
- 写清 3 要素：**预期行为**、**实际现象**、**关注指标**（耗时 / Token 消耗 / 重复动作 / 某次特定失败）。

### 第 2 步：探针分层切片（严禁通读整份日志）
按“先水位 → 再切片 → 最后局部精读”顺序执行：

```bash
# 1. 看水位、模型与缓存命中率
python3 scripts/context_probe.py context --cid <CONVERSATION_ID>

# 2. 按关注维度切片（all / errors / tools / subagents / large / high-water）
python3 scripts/context_probe.py transcript --cid <CONVERSATION_ID> --only high-water
python3 scripts/context_probe.py transcript --cid <CONVERSATION_ID> --only errors
python3 scripts/context_probe.py transcript --cid <CONVERSATION_ID> --only large
```

- 定位到具体行号后，仅用 `read_file` 按 `StartLine` / `EndLine` 局部读取该行及前后 5–10 行上下文（若 `transcript.jsonl` 存在 `truncated_fields`，再到同目录 `transcript_full.jsonl` 读取对应行）。

### 第 3 步：五维证据核查表

| 核查维度 | 关注信号（探针字段） | 常见根因 |
|---|---|---|
| **1. 缓存失效与切模** | `model_switches` 非空、`cumulative_cache_hit_rate` 骤降 | 高水位（>8万）中途切换模型或首轮系统提示变化导致前缀缓存全量重刷 |
| **2. 大块输出膨胀** | `large_output_count` 高、`--only large` 命中整表/整日志输出 | 未用 `context_probe.py` 摘要，直接全量读大文件或未限流命令输出 |
| **3. 报错重试与死循环** | `repeated_tool_signatures` 出现 `>=3` 次、`error_event_count` 高 | 同一报错反复重试未做根因定位，或绕过失败继续调用 |
| **4. 规则与计划偏离** | `--only all` 中早期 `USER_INPUT` / 规划指令与后续 `tool_calls` 偏离 | 长会话压缩丢失尾部约束，或未按既定计划/Skill 边界执行 |
| **5. 子代理委派成本** | `subagents_dispatched` 数量过多、模型选型过重 | 简单只读探测未设轻量模型，或重复派发同类子代理 |

### 第 4 步：输出诊断报告与六分流闭环
按以下结构输出报告：
1. **问题综述**：会话 ID、类型（`BUILD/RUN/MAINTAIN/GOVERN`）、核心异常一句话总结。
2. **关键指标**：`peak_prompt_tokens`（附 `peak_cite`）、`cumulative_net_tokens`、`cumulative_cache_hit_rate`、`error_event_count`。
3. **证据链（每条必带 `path:line`）**：按时间线列出关键触发事件与行号。
4. **根因归类**：对照五维核查表定性（区分已证实事实与合理推断）。
5. **经验资产化六分流建议**：依据 `agent-runtime-governance` 第 3 节，将可防复发的改进归入唯一载体（`Rules` / `Skills` / `Knowledge Base` / `Scripts` / `Hooks` / `Tests`）。

> **安全红线**：若需对外分享或留档诊断结果，必须先剥离/脱敏业务敏感数据、内网地址、`scode` 私链及任何凭据信息。
