# agent-runtime-governance

[English](README.md)

面向多插件 AI Agent 运行环境（Antigravity 等）的**只读环境体检、安全防线 Hook、零缓存破坏上下文水位监控、防爆窗工程探针与跨会话 Token 账本套件**（核心治理与 Hook 纯 Python 标准库实现）。

## 五大核心组件

1. **全局环境只读治理体检（`scripts/audit_global_env.py`）**：
   - 审计 `rules/*.md` 大小与 `always_on` 预算、`config.json` 权限基线、`mcp_config.json` `0600` 权限与 CLI 参数明文密钥扫描（绝不打印值）；
   - 校验 `hooks.json` 与 `py_compile` 语法、本地插件 `plugin.json`/`SKILL.md`/Agent 挂载四项对齐，以及 `--token-budget` 抗压缩字符门禁（15k 预警 / 20k 红线）与 `>200KB` 物理数据残留扫描。
2. **工具调用前安全守卫 Hook（`hooks/pre_tool_guard.py`）**：
   - 对 `~/.ssh`、`.env`、私钥证书及灾难性 `rm -rf` 执行硬拦截（`deny`）；
   - 对修改 `config.json`、`hooks/` 或受保护生产插件目录（支持环境变量 `GUARD_PROTECTED_PLUGIN_PREFIX` 自定义前缀）的操作强制人工确认（`force_ask`），同时解析 Shell 重定向与内联写脚本。
3. **零缓存破坏上下文水位 Hook（`hooks/context_budget_hook.py`）**：
   - `O(1)` 尾部读取 `transcript.jsonl` 末尾 64KB：`<120k` 时返回空对象 `{}`（100% 保护前缀缓存），仅在首次跨档（`120k` / `150k` / `200k`）或 `>80k` 中途切模时注入单次提示。
4. **统一轻量只读工程探针（`scripts/context_probe.py`）**：
   - 支持 `excel` / `json` / `kb` / `pbip` / `context` / `profile` / `transcript` 七合一精准切片，杜绝把大表、长日志塞进上下文。
5. **跨会话 Token 四本账采集器（`scripts/token_ledger.py`）**：
   - 按 `BUILD / RUN / MAINTAIN / GOVERN` 聚合父子会话树、缓存命中率与水位分布。

## 快速使用

```bash
# 只读审计本地配置目录
python3 scripts/audit_global_env.py --config-dir ~/.gemini/config --skip-dept --token-budget --arch-report

# 用探针只读摘要大 JSON（避免刷屏）
python3 scripts/context_probe.py json /path/to/large.json --max-keys 20

# 运行离线单元测试
python3 -m unittest discover -s tests -v
```

## 开源协议

MIT License，详见 [LICENSE](LICENSE)。
