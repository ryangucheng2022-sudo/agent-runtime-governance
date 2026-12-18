# agent-runtime-governance

[中文文档](README.zh-CN.md)

Read-only **AI Agent Runtime Governance, Security Guard Hooks, Context-Budget Monitor, Lightweight File Probe, and Multi-Session Token Ledger** (Python 3.10+, zero required third-party dependencies for core governance & hooks).

Designed for Antigravity / multi-plugin agent environments to catch permission drift, credential exposure, compaction traps, runaway context bloat, and unsafe shell/file tool calls before they cause damage.

## Core Modules

1. **Read-Only Global Environment & Architecture Auditor (`scripts/audit_global_env.py`)**:
   - Validates `rules/*.md` frontmatter & always-on token caps, `config.json` permission allow/deny hygiene, `mcp_config.json` file permissions (`0600`) & plaintext credential flag detection (never prints secret values).
   - Verifies `hooks.json` & `py_compile` syntax, enabled plugin `SKILL.md` frontmatter/agent mount alignment (`--plugin-prefix`), and per-class `SKILL.md` character caps (`15k` warn / `20k` compaction-risk fail) via `--token-budget`.
2. **PreToolUse Security Guard (`hooks/pre_tool_guard.py`)**:
   - Mechanically blocks (`deny`) reads/writes to SSH keys, `.env` secrets, `.pem`/`.key` certs, and catastrophic recursive `rm -rf`.
   - Enforces `force_ask` when editing `config.json`, `hooks/`, or protected production plugin directories (`GUARD_PROTECTED_PLUGIN_PREFIX`, default `team-`), inspecting both direct file tools and shell redirects / inline script writes.
3. **Zero-Cache-Busting Context Budget Hook (`hooks/context_budget_hook.py`)**:
   - O(1) tail reader (last 64 KiB of `transcript.jsonl`, `<15 ms`). Returns `{}` below 120k tokens so prompt prefix caching stays 100% intact; warns once per threshold (`120k` / `150k` / `200k`) or on mid-session model switches above `80k`.
4. **Unified Context-Safe Probe (`scripts/context_probe.py`)**:
   - Fast bounded inspection for Excel (`excel`), JSON (`json`), local Markdown/Schema knowledge bases (`kb`), Power BI PBIP/TMDL/PBIR projects (`pbip`), live token watermark (`context`), plugin profile switching (`profile`), and line-cited transcript slicing (`transcript`).
5. **Multi-Session Token & Trajectory Ledger (`scripts/token_ledger.py`)**:
   - Aggregates parent/subagent execution trees across `BUILD / RUN / MAINTAIN / GOVERN` categories with cache-hit rates and watermark buckets.

## Quick Start

```bash
# Audit an Antigravity-style config directory (read-only)
python3 scripts/audit_global_env.py --config-dir ~/.gemini/config --skip-dept --token-budget --arch-report

# Probe a large JSON without loading it into chat context
python3 scripts/context_probe.py json /path/to/large.json --max-keys 20

# Run offline tests (stdlib only)
python3 -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
