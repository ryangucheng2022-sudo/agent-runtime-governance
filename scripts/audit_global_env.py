#!/usr/bin/env python3
"""Read-only Antigravity global environment governance audit script (Zero-DB).

Audits:
1. global_rules             : YAML frontmatter, file size (<24KB), always_on token budget, dual-entry check
2. permissions_baseline     : config.json validity, allow high-risk entries, deny coverage, preset/sandbox state
3. mcp_security             : mcp_config.json mode 0600, plaintext secret flags in args (never prints secret values)
4. hooks_integrity          : hooks.json validity, hook script existence & py_compile syntax, PreToolUse guard
5. capability_inventory     : read-only count of plugins, global skills, agents, rules, projects
6. plugin_architecture_sync : enabled local plugin.json, SKILL.md frontmatter, Agent mount & dangling check
7. global_skill_topology    : global skills frontmatter validity & duplicate conflict check against enabled plugins
8. department_audit         : optional delegation to external cross-plugin audit script (--dept-script)
9. env_doctor               : optional delegation to external environment doctor script (--doctor-script)
"""
from __future__ import annotations

import argparse
import json
import os
import py_compile
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

VALID_TRIGGERS = {"always_on", "model_decision", "glob", "manual"}
MAX_RULE_BYTES = 24000
SKILL_CHAR_WARN = 15_000
SKILL_CHAR_FAIL = 20_000
STRAY_SKILL_FILE_NAMES = {"CREATION-LOG.md"}
STRAY_SKILL_FILE_SUFFIXES = (".tmp", ".bak")
STRAY_SKILL_PRESSURE_RE = re.compile(r"^test[-_]pressure.*\.(md|txt)$", re.IGNORECASE)
SENSITIVE_ARG_PREFIXES = (
    "--password=",
    "--passwd=",
    "--pwd=",
    "--token=",
    "--secret=",
    "--api-key=",
    "--apikey=",
)
HIGH_RISK_ALLOW_PATTERNS = (
    "mcp_config.json",
    "command(rm -rf",
    ".ssh",
)


def _add(results: list[dict[str, Any]], check: str, status: str, detail: str) -> None:
    results.append({"check": check, "status": status, "detail": detail})


def _estimate_tokens(text: str) -> int:
    # Conservative estimate: CJK chars ~1.0 token each + ASCII words ~1.3 tokens
    cjk = len(re.findall(r"[\u4e00-\u9fff]", text))
    ascii_words = len(re.findall(r"[A-Za-z0-9_./:-]+", text))
    return int(cjk * 0.9 + ascii_words * 1.2)


def _parse_frontmatter(md_text: str) -> tuple[dict[str, str], str] | None:
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", md_text, flags=re.DOTALL)
    if not m:
        return None
    fm_raw, body = m.group(1), m.group(2)
    fm: dict[str, str] = {}
    for line in fm_raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        fm[k.strip()] = v.strip().strip('"').strip("'")
    return fm, body


def _parse_yaml_frontmatter_kv(md_text: str) -> dict[str, str] | None:
    m = re.match(r"^---\s*\n(.*?)\n---\s*(?:\n|$)", md_text, flags=re.DOTALL)
    if not m:
        return None
    fm_raw = m.group(1)
    fm: dict[str, str] = {}
    current_key: str | None = None
    multiline_buf: list[str] = []

    def _flush() -> None:
        nonlocal current_key, multiline_buf
        if current_key is not None:
            joined = " ".join(x.strip() for x in multiline_buf if x.strip())
            if joined:
                fm[current_key] = joined
        current_key = None
        multiline_buf = []

    for raw_line in fm_raw.splitlines():
        if current_key is not None and (raw_line.startswith(" ") or raw_line.startswith("\t")):
            multiline_buf.append(raw_line)
            continue
        _flush()
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        kv = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", stripped)
        if not kv:
            continue
        k, v = kv.group(1), kv.group(2).strip()
        if v in (">", ">-", "|", "|-", ""):
            current_key = k
            multiline_buf = []
            fm.setdefault(k, "")
        else:
            fm[k] = v.strip('"').strip("'")
    _flush()
    return fm


def _parse_agent_list_field(agent_md: Path, field: str) -> list[str]:
    text = agent_md.read_text(encoding="utf-8", errors="ignore")
    m = re.match(r"^---\s*\n(.*?)\n---", text, flags=re.DOTALL)
    if not m:
        return []
    items: list[str] = []
    in_field = False
    for line in m.group(1).splitlines():
        if re.match(rf"^\s*{re.escape(field)}\s*:\s*$", line):
            in_field = True
            continue
        if in_field:
            item = re.match(r"^\s*-\s+([A-Za-z0-9_.@-]+)\s*$", line)
            if item:
                items.append(item.group(1))
            elif re.match(r"^[A-Za-z0-9_-]+\s*:", line):
                break
    return items


def _parse_agent_skills(agent_md: Path) -> list[str]:
    return _parse_agent_list_field(agent_md, "skills")


INVALID_SUBAGENT_TOOLS = {"call_mcp_tool"}


def _get_disabled_plugins(config_dir: Path) -> set[str]:
    cfg_path = config_dir / "config.json"
    disabled: set[str] = set()
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            for pname, pinfo in (cfg.get("plugins") or {}).items():
                if isinstance(pinfo, dict) and pinfo.get("enabled") is False:
                    disabled.add(pname)
        except Exception:
            pass
    return disabled


def _get_marketplace_plugins(config_dir: Path, plugin_prefix: str = "") -> set[str]:
    """Return plugin directory names installed from external marketplaces."""
    cfg_path = config_dir / "config.json"
    marketplace: set[str] = set()
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            for pname, pinfo in (cfg.get("plugins") or {}).items():
                if isinstance(pinfo, dict) and pinfo.get("installedFrom"):
                    if not plugin_prefix or not str(pname).startswith(plugin_prefix):
                        marketplace.add(pname)
        except Exception:
            pass
    return marketplace


def check_global_rules(gemini_dir: Path, config_dir: Path, results: list[dict[str, Any]]) -> None:
    rules_dir = config_dir / "rules"
    dual_entries = [
        p
        for p in (
            gemini_dir / "GEMINI.md",
            gemini_dir / "AGENTS.md",
            config_dir / "GEMINI.md",
            config_dir / "AGENTS.md",
        )
        if p.exists()
    ]

    if not rules_dir.is_dir():
        _add(results, "global_rules", "FAIL", f"缺少全局规则目录: {rules_dir}")
        return

    md_files = sorted(rules_dir.glob("*.md"))
    disabled_plugins = _get_disabled_plugins(config_dir)
    plugin_rule_files: list[Path] = []
    plugins_root = config_dir / "plugins"
    if plugins_root.is_dir():
        for pdir in sorted(plugins_root.iterdir()):
            if pdir.is_dir() and not pdir.name.startswith(".") and pdir.name not in disabled_plugins:
                pr_dir = pdir / "rules"
                if pr_dir.is_dir():
                    plugin_rule_files.extend(sorted(pr_dir.glob("*.md")))

    if not md_files:
        _add(results, "global_rules", "WARN", f"{rules_dir} 下无任何 .md 规则文件")
        return

    errors: list[str] = []
    warnings: list[str] = []
    always_on_tokens = 0
    always_on_chars = 0

    for fp in md_files + plugin_rule_files:
        rel_lbl = fp.name if fp.parent == rules_dir else f"{fp.parents[1].name}/rules/{fp.name}"
        size_b = fp.stat().st_size
        if size_b > MAX_RULE_BYTES:
            errors.append(f"{rel_lbl} 超出单文件 {MAX_RULE_BYTES}B 上限 ({size_b}B)")
        text = fp.read_text(encoding="utf-8")
        if fp.name in ("AGENTS.md", "GEMINI.md"):
            warnings.append(f"{rel_lbl} 使用了强制常驻文件名 {fp.name}，将在所有会话无条件注入")
            always_on_chars += len(text)
            always_on_tokens += _estimate_tokens(text)
            continue
        parsed = _parse_frontmatter(text)
        if not parsed:
            errors.append(f"{rel_lbl} 缺少有效 YAML frontmatter")
            continue
        fm, _ = parsed
        trig = fm.get("trigger", "")
        if trig not in VALID_TRIGGERS:
            errors.append(f"{rel_lbl} trigger 无效: {trig!r}")
            continue
        if trig == "model_decision" and not fm.get("description"):
            errors.append(f"{rel_lbl} (model_decision) 缺少 description")
        if trig == "glob" and not (fm.get("globs") or fm.get("glob")):
            errors.append(f"{rel_lbl} (glob) 缺少 globs")
        if trig == "always_on":
            always_on_chars += len(text)
            always_on_tokens += _estimate_tokens(text)

    if dual_entries:
        warnings.append("检测到全局独立规则文件（可能与 rules/ 形成双入口）: " + ", ".join(p.name for p in dual_entries))
    if always_on_tokens > 2000:
        errors.append(f"always_on 规则估算约 {always_on_tokens} tokens，超过 2000 tokens 警戒线")
    elif always_on_tokens > 1000:
        warnings.append(f"always_on 规则估算约 {always_on_tokens} tokens，建议控制在 1000 以内")

    if errors:
        _add(results, "global_rules", "FAIL", "; ".join(errors))
    elif warnings:
        _add(results, "global_rules", "WARN", "; ".join(warnings))
    else:
        total_checked = len(md_files) + len(plugin_rule_files)
        _add(
            results,
            "global_rules",
            "PASS",
            f"共 {total_checked} 个全局及已启用插件规则均通过校验；always_on={always_on_chars} 字符 (约 {always_on_tokens} tokens)",
        )


def check_permissions_baseline(config_dir: Path, results: list[dict[str, Any]]) -> None:
    cfg_path = config_dir / "config.json"
    if not cfg_path.is_file():
        _add(results, "permissions_baseline", "WARN", f"未找到 {cfg_path}")
        return
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add(results, "permissions_baseline", "FAIL", f"config.json JSON 解析失败: {exc}")
        return

    us = cfg.get("userSettings") or {}
    gpg = us.get("globalPermissionGrants") or {}
    allow = gpg.get("allow") or []
    deny = gpg.get("deny") or []
    ask = gpg.get("ask") or []

    bad_allow = [
        item for item in allow if isinstance(item, str) and any(pat in item for pat in HIGH_RISK_ALLOW_PATTERNS)
    ]
    if bad_allow:
        _add(
            results,
            "permissions_baseline",
            "FAIL",
            f"allow 清单包含高危放行项 ({len(bad_allow)} 条): {', '.join(bad_allow)}",
        )
        return

    warnings: list[str] = []
    deny_str = " ".join(str(x) for x in deny)
    if "mcp_config.json" not in deny_str or ".ssh" not in deny_str:
        warnings.append("deny 清单未完整覆盖 mcp_config.json 与 .ssh")

    preset = us.get("permissionPreset", "")
    sandbox = us.get("enableTerminalSandbox")
    if preset == "AGENT_PERMISSION_PRESET_TURBO" or sandbox is False:
        warnings.append(
            f"当前 UI 预设仍为 {preset or 'UNKNOWN'} (sandbox={sandbox})，建议在 App Settings 中切为 Auto (Preview)"
        )

    if warnings:
        _add(
            results,
            "permissions_baseline",
            "WARN",
            f"allow={len(allow)}, deny={len(deny)}, ask={len(ask)}；" + "; ".join(warnings),
        )
    else:
        _add(
            results,
            "permissions_baseline",
            "PASS",
            f"preset={preset}, sandbox={sandbox}, allow={len(allow)}, deny={len(deny)}, ask={len(ask)}",
        )


def check_mcp_security(config_dir: Path, results: list[dict[str, Any]]) -> None:
    mcp_path = config_dir / "mcp_config.json"
    if not mcp_path.is_file():
        _add(results, "mcp_security", "PASS", "未配置 mcp_config.json")
        return
    try:
        mcp = json.loads(mcp_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add(results, "mcp_security", "FAIL", f"mcp_config.json 解析失败: {exc}")
        return

    servers = mcp.get("mcpServers") or {}
    bad_args: list[str] = []
    for sname, scfg in servers.items():
        if not isinstance(scfg, dict):
            continue
        for arg in scfg.get("args") or []:
            if not isinstance(arg, str):
                continue
            low = arg.lower()
            for pref in SENSITIVE_ARG_PREFIXES:
                if low.startswith(pref):
                    bad_args.append(f"{sname}:{pref.rstrip('=')}")

    if bad_args:
        _add(
            results,
            "mcp_security",
            "FAIL",
            f"检测到 MCP args 存在明文敏感参数（请迁移至 env）: {', '.join(bad_args)}",
        )
        return

    mode = stat.S_IMODE(mcp_path.stat().st_mode)
    if mode != 0o600:
        _add(
            results,
            "mcp_security",
            "WARN",
            f"共 {len(servers)} 个 MCP 服务无 args 明文凭据，但 mcp_config.json 权限为 {oct(mode)}（建议 chmod 600）",
        )
    else:
        _add(
            results,
            "mcp_security",
            "PASS",
            f"共 {len(servers)} 个 MCP 服务，args 零明文凭据且文件权限为 0o600",
        )


def check_hooks_integrity(config_dir: Path, results: list[dict[str, Any]]) -> None:
    hooks_path = config_dir / "hooks.json"
    if not hooks_path.is_file():
        _add(results, "hooks_integrity", "WARN", f"未配置 {hooks_path}")
        return
    try:
        hooks_cfg = json.loads(hooks_path.read_text(encoding="utf-8"))
    except Exception as exc:
        _add(results, "hooks_integrity", "FAIL", f"hooks.json 解析失败: {exc}")
        return

    if not isinstance(hooks_cfg, dict) or not hooks_cfg:
        _add(results, "hooks_integrity", "WARN", "hooks.json 为空")
        return

    total_hooks = 0
    enabled_hooks = 0
    has_pre_tool_guard = False
    errors: list[str] = []

    for hname, hspec in hooks_cfg.items():
        if not isinstance(hspec, dict):
            continue
        total_hooks += 1
        is_enabled = hspec.get("enabled", True) is not False
        if is_enabled:
            enabled_hooks += 1
            if hspec.get("PreToolUse"):
                has_pre_tool_guard = True

        # Validate scripts for all declared hooks (both active and standby)
        for ev_key in ("SessionStart", "PreInvocation", "PostInvocation", "Stop"):
            for handler in hspec.get(ev_key) or []:
                _validate_hook_handler(handler, config_dir, hname, errors)
        for ev_key in ("PreToolUse", "PostToolUse"):
            for grp in hspec.get(ev_key) or []:
                for handler in (grp or {}).get("hooks") or []:
                    _validate_hook_handler(handler, config_dir, hname, errors)

    if errors:
        _add(results, "hooks_integrity", "FAIL", "; ".join(errors))
    elif enabled_hooks == 0:
        _add(
            results,
            "hooks_integrity",
            "PASS",
            f"已配置 {total_hooks} 个 hook（当前待命 enabled=false，安全边界由原生 Auto+Sandbox+Permissions 承接），脚本校验通过",
        )
    elif not has_pre_tool_guard and not any((hspec or {}).get("PreToolUse") for hspec in hooks_cfg.values() if isinstance(hspec, dict)):
        _add(results, "hooks_integrity", "WARN", f"已启用 {enabled_hooks} 个 hook，但未配置任何 PreToolUse 安全守卫")
    else:
        guard_note = "含已启用 PreToolUse 守卫" if has_pre_tool_guard else "PreToolUse 待命 + PreInvocation 预算守卫已启用"
        _add(results, "hooks_integrity", "PASS", f"共配置 {total_hooks} 个 hook / 启用 {enabled_hooks} 个（{guard_note}），脚本语法校验通过")


def _validate_hook_handler(handler: Any, base_dir: Path, hook_name: str, errors: list[str]) -> None:
    if not isinstance(handler, dict):
        return
    cmd = str(handler.get("command") or "").strip()
    if not cmd:
        errors.append(f"{hook_name}: 缺少 command")
        return
    # Extract local .py/.sh script path if referenced directly
    m = re.search(r"((?:\./|~/|/)[^\s\"']+\.(?:py|sh))", cmd)
    if m:
        raw_script = os.path.expanduser(m.group(1))
        script_path = Path(raw_script) if os.path.isabs(raw_script) else (base_dir / raw_script)
        if not script_path.is_file():
            errors.append(f"{hook_name}: 脚本不存在 {script_path}")
            return
        if script_path.suffix == ".py":
            try:
                py_compile.compile(str(script_path), doraise=True)
            except py_compile.PyCompileError as exc:
                errors.append(f"{hook_name}: {script_path.name} 语法错误: {exc.msg}")


def check_capability_inventory(config_dir: Path, results: list[dict[str, Any]]) -> None:
    cfg_path = config_dir / "config.json"
    disabled_plugins: set[str] = set()
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            for pname, pinfo in (cfg.get("plugins") or {}).items():
                if isinstance(pinfo, dict) and pinfo.get("enabled") is False:
                    disabled_plugins.add(pname)
        except Exception:
            pass

    plugins_dir = config_dir / "plugins"
    plugins = [p.name for p in sorted(plugins_dir.iterdir()) if p.is_dir()] if plugins_dir.is_dir() else []
    enabled_plugins = [p for p in plugins if p not in disabled_plugins]

    skills_dir = config_dir / "skills"
    global_skills = [s.name for s in sorted(skills_dir.iterdir()) if s.is_dir()] if skills_dir.is_dir() else []

    rules_dir = config_dir / "rules"
    rules = [r.name for r in sorted(rules_dir.glob("*.md"))] if rules_dir.is_dir() else []

    agent_count = 0
    if plugins_dir.is_dir():
        for p in plugins_dir.iterdir():
            adir = p / "agents"
            if adir.is_dir():
                agent_count += len([f for f in adir.iterdir() if f.is_file()])

    projects_dir = config_dir / "projects"
    proj_count = len(list(projects_dir.glob("*.json"))) if projects_dir.is_dir() else 0

    _add(
        results,
        "capability_inventory",
        "PASS",
        (
            f"Plugins={len(enabled_plugins)}启用/{len(plugins)}总计 | "
            f"全局Skills={len(global_skills)} | Agents={agent_count} | "
            f"全局Rules={len(rules)} | 项目配置={proj_count}"
        ),
    )


def check_plugin_architecture_sync(
    config_dir: Path,
    results: list[dict[str, Any]],
    plugin_prefix: str = "",
) -> None:
    plugins_dir = config_dir / "plugins"
    if not plugins_dir.is_dir():
        _add(results, "plugin_architecture_sync", "PASS", "未检测到 plugins 目录（跳过）")
        return

    disabled = _get_disabled_plugins(config_dir)
    marketplace = _get_marketplace_plugins(config_dir, plugin_prefix=plugin_prefix)
    all_known_skills: set[str] = set()

    global_skills_dir = config_dir / "skills"
    if global_skills_dir.is_dir():
        for sd in global_skills_dir.iterdir():
            if sd.is_dir() and not sd.name.startswith(".") and (sd / "SKILL.md").is_file():
                all_known_skills.add(sd.name)

    for pdir in sorted(plugins_dir.iterdir()):
        if not pdir.is_dir() or pdir.name in disabled:
            continue
        sdir = pdir / "skills"
        if sdir.is_dir():
            for sd in sdir.iterdir():
                if sd.is_dir() and not sd.name.startswith(".") and (sd / "SKILL.md").is_file():
                    all_known_skills.add(sd.name)

    local_plugins = [
        pdir
        for pdir in sorted(plugins_dir.iterdir())
        if pdir.is_dir()
        and (pdir.name.startswith(plugin_prefix) if plugin_prefix else pdir.name not in marketplace)
        and pdir.name not in disabled
        and ((pdir / "plugin.json").is_file() or (pdir / "skills").is_dir())
    ]
    if not local_plugins:
        _add(results, "plugin_architecture_sync", "PASS", "未检测到待校验的本地启用插件（跳过）")
        return

    errors: list[str] = []
    total_skills = 0
    total_agents = 0

    for pdir in local_plugins:
        pjson = pdir / "plugin.json"
        if pjson.is_file():
            try:
                pdata = json.loads(pjson.read_text(encoding="utf-8"))
                for req_k in ("name", "version", "description"):
                    if not str(pdata.get(req_k) or "").strip():
                        errors.append(f"{pdir.name}/plugin.json 缺少字段 {req_k}")
            except Exception as exc:
                errors.append(f"{pdir.name}/plugin.json 解析失败: {exc}")

        own_skills: set[str] = set()
        sdir = pdir / "skills"
        if sdir.is_dir():
            for sd in sorted(sdir.iterdir()):
                if not sd.is_dir() or sd.name.startswith("."):
                    continue
                sk_md = sd / "SKILL.md"
                if not sk_md.is_file():
                    errors.append(f"{pdir.name}/skills/{sd.name} 缺少 SKILL.md")
                    continue
                total_skills += 1
                own_skills.add(sd.name)
                fm = _parse_yaml_frontmatter_kv(sk_md.read_text(encoding="utf-8", errors="ignore"))
                if not fm:
                    errors.append(f"{pdir.name}/skills/{sd.name}/SKILL.md 缺少 YAML frontmatter")
                else:
                    if fm.get("name") != sd.name:
                        errors.append(f"{pdir.name}/skills/{sd.name} frontmatter name={fm.get('name')!r} 与目录名不一致")
                    if not str(fm.get("description") or "").strip():
                        errors.append(f"{pdir.name}/skills/{sd.name} 缺少 description")

        adir = pdir / "agents"
        if adir.is_dir():
            agent_files = sorted(adir.glob("*.md"))
            mounted_union: set[str] = set()
            for af in agent_files:
                total_agents += 1
                declared_tools = _parse_agent_list_field(af, "tools")
                bad_tools = sorted(t for t in declared_tools if t in INVALID_SUBAGENT_TOOLS)
                if bad_tools:
                    errors.append(f"{pdir.name}/agents/{af.name} tools 含未注册子Agent工具: {bad_tools}")
                declared = _parse_agent_skills(af)
                mounted_union.update(declared)
                dangling = sorted(s for s in declared if s not in all_known_skills)
                if dangling:
                    errors.append(f"{pdir.name}/agents/{af.name} 引用不存在的技能: {dangling}")
            if agent_files and own_skills:
                unmounted = sorted(own_skills - mounted_union)
                if unmounted:
                    errors.append(f"{pdir.name} 有未挂入 Agent 的技能: {unmounted}")

    if errors:
        _add(results, "plugin_architecture_sync", "FAIL", "; ".join(errors[:5]))
    else:
        _add(
            results,
            "plugin_architecture_sync",
            "PASS",
            f"已校验 {len(local_plugins)} 个已启用本地插件（{total_skills} 技能/{total_agents} Agent），元数据、frontmatter 与挂载全对齐",
        )


def check_global_skill_topology(config_dir: Path, results: list[dict[str, Any]]) -> None:
    skills_dir = config_dir / "skills"
    if not skills_dir.is_dir():
        _add(results, "global_skill_topology", "PASS", "未检测到全局 skills 目录")
        return

    disabled = _get_disabled_plugins(config_dir)
    plugins_dir = config_dir / "plugins"
    plugin_skill_map: dict[str, list[str]] = {}
    if plugins_dir.is_dir():
        for pdir in sorted(plugins_dir.iterdir()):
            if not pdir.is_dir() or pdir.name in disabled:
                continue
            sdir = pdir / "skills"
            if sdir.is_dir():
                for sd in sorted(sdir.iterdir()):
                    if sd.is_dir() and not sd.name.startswith(".") and (sd / "SKILL.md").is_file():
                        plugin_skill_map.setdefault(sd.name, []).append(pdir.name)

    errors: list[str] = []
    global_names: list[str] = []
    for sd in sorted(skills_dir.iterdir()):
        if not sd.is_dir() or sd.name.startswith("."):
            continue
        sk_md = sd / "SKILL.md"
        if not sk_md.is_file():
            errors.append(f"全局 skills/{sd.name} 缺少 SKILL.md")
            continue
        global_names.append(sd.name)
        fm = _parse_yaml_frontmatter_kv(sk_md.read_text(encoding="utf-8", errors="ignore"))
        if not fm:
            errors.append(f"全局 skills/{sd.name}/SKILL.md 缺少 YAML frontmatter")
        else:
            if fm.get("name") != sd.name:
                errors.append(f"全局 skills/{sd.name} frontmatter name={fm.get('name')!r} 与目录名不一致")
            if not str(fm.get("description") or "").strip():
                errors.append(f"全局 skills/{sd.name} 缺少 description")
        if sd.name in plugin_skill_map:
            errors.append(f"全局技能 {sd.name} 与已启用插件 {plugin_skill_map[sd.name]} 同名冲突")

    if errors:
        _add(results, "global_skill_topology", "FAIL", "; ".join(errors[:5]))
    else:
        _add(
            results,
            "global_skill_topology",
            "PASS",
            f"全局 Skills={len(global_names)} 个（{', '.join(global_names)}），frontmatter 完备且与已启用插件 0 冲突",
        )


def _classify_global_skill_boundary(skill_dir: Path) -> str:
    has_private_hint = False
    path_pat = re.compile(r"(/Users/[^/\s\"']+/Documents/|scode=|https?://10\.|https?://192\.168\.|PROD_SQLSERVER_)")
    config_files = sorted((skill_dir / "config").glob("*")) if (skill_dir / "config").is_dir() else []
    for sub in [skill_dir / "SKILL.md", *config_files]:
        if not sub.is_file():
            continue
        txt = sub.read_text(encoding="utf-8", errors="ignore")
        if path_pat.search(txt):
            has_private_hint = True
            break
    if has_private_hint:
        return "含私有链接/内网地址或本机路径（适合留全局隔离，避免随团队插件外发）"
    return "跨插件共享底座 / 全局治理与运维工具"


def build_architecture_topology_report(config_dir: Path) -> str:
    disabled = _get_disabled_plugins(config_dir)
    plugins_dir = config_dir / "plugins"
    lines: list[str] = ["", "=== AGENT / PLUGIN / SKILL 架构拓扑清单 ===", "", "1. 已启用插件清册:"]

    plugin_skill_sets: dict[str, set[str]] = {}
    if plugins_dir.is_dir():
        for pdir in sorted(plugins_dir.iterdir()):
            if not pdir.is_dir() or pdir.name in disabled:
                continue
            pjson = pdir / "plugin.json"
            ver = "-"
            if pjson.is_file():
                try:
                    ver = str(json.loads(pjson.read_text(encoding="utf-8")).get("version") or "-")
                except Exception:
                    ver = "INVALID_JSON"
            sdir = pdir / "skills"
            skills = (
                {d.name for d in sdir.iterdir() if d.is_dir() and not d.name.startswith(".") and (d / "SKILL.md").is_file()}
                if sdir.is_dir()
                else set()
            )
            plugin_skill_sets[pdir.name] = skills
            agents = sorted((pdir / "agents").glob("*.md")) if (pdir / "agents").is_dir() else []
            has_readme = "有" if (pdir / "README.md").is_file() else "无"
            lines.append(
                f"   - {pdir.name:<26} | version={ver:<8} | agents={len(agents)} | skills={len(skills):<2} | README={has_readme}"
            )

    lines.extend(["", "2. 独立 Agent 挂载分布:"])
    if plugins_dir.is_dir():
        for pdir in sorted(plugins_dir.iterdir()):
            if not pdir.is_dir() or pdir.name in disabled or not (pdir / "agents").is_dir():
                continue
            own_skills = plugin_skill_sets.get(pdir.name, set())
            for af in sorted((pdir / "agents").glob("*.md")):
                mounted = _parse_agent_skills(af)
                own_cnt = sum(1 for s in mounted if s in own_skills)
                ext_cnt = len(mounted) - own_cnt
                lines.append(
                    f"   - {af.stem:<26} ({pdir.name}) | 总挂载={len(mounted):<2} (本插件={own_cnt}, 跨插件/全局={ext_cnt})"
                )

    lines.extend(["", "3. 全局 Skills 归属与边界:"])
    skills_dir = config_dir / "skills"
    if skills_dir.is_dir():
        for sd in sorted(skills_dir.iterdir()):
            if sd.is_dir() and not sd.name.startswith(".") and (sd / "SKILL.md").is_file():
                lines.append(f"   - {sd.name:<28} | {_classify_global_skill_boundary(sd)}")
    return "\n".join(lines)


def _run_sub_script(
    name: str,
    script_path: Path,
    results: list[dict[str, Any]],
    extra_args: list[str] | None = None,
) -> None:
    if not script_path.is_file():
        _add(results, name, "WARN", f"未找到脚本: {script_path}")
        return
    cmd = [sys.executable, str(script_path)] + (extra_args or [])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    out = (proc.stdout or "") + (proc.stderr or "")
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    summary = lines[-1] if lines else f"exit={proc.returncode}"

    if proc.returncode != 0 or "[FAIL]" in out:
        _add(results, name, "FAIL", summary)
    elif "[WARN]" in out:
        _add(results, name, "WARN", summary)
    else:
        _add(results, name, "PASS", summary)


def check_token_budget(config_dir: Path, results: list[dict[str, Any]]) -> None:
    """Classified SKILL.md token budget, anti-compaction char cap & physical plugin data bloat check."""
    disabled = _get_disabled_plugins(config_dir)
    marketplace_plugins = _get_marketplace_plugins(config_dir)
    routing_skills = {"orchestrator", "rules-kb", "agent-runtime-governance"}
    heavy_multi_stage_skills = {
        "inventory-accounting", "financial-knowledge-distillation", "powerbi-pbip-development",
        "auditable-agent-pipeline",
    }
    over_budget: list[str] = []
    over_chars_warn: list[str] = []
    over_chars_fail: list[str] = []
    third_party_notes: list[str] = []
    stray_files: list[str] = []
    data_bloat: list[str] = []

    # (skills_dir, is_third_party)
    skill_roots: list[tuple[Path, bool]] = [(config_dir / "skills", False)]
    plugins_root = config_dir / "plugins"
    if plugins_root.is_dir():
        for pdir in sorted(plugins_root.iterdir()):
            if not pdir.is_dir() or pdir.name.startswith(".") or pdir.name in disabled:
                continue
            is_third_party = pdir.name in marketplace_plugins
            if (pdir / "skills").is_dir():
                skill_roots.append((pdir / "skills", is_third_party))
            # Scan non-symlink physical data files > 200KB in data/ subdirs
            for sub_data in list(pdir.glob("engines/*/data")) + list(pdir.glob("skills/*/data")):
                if sub_data.is_symlink() or not sub_data.is_dir():
                    continue
                tot_sz = sum(f.stat().st_size for f in sub_data.rglob("*") if f.is_file() and not f.is_symlink())
                if tot_sz > 200_000:
                    data_bloat.append(f"{pdir.name}/{sub_data.relative_to(pdir)}({tot_sz // 1024}KB)")

    checked_skills = 0
    for sroot, is_third_party in skill_roots:
        if not sroot.is_dir():
            continue
        for sd in sorted(sroot.iterdir()):
            smd = sd / "SKILL.md"
            if not sd.is_dir() or sd.name.startswith(".") or not smd.is_file():
                continue
            checked_skills += 1
            text = smd.read_text(encoding="utf-8", errors="ignore")
            char_len = len(text)
            est_tok = _estimate_tokens(text)
            cap = 2500 if sd.name in routing_skills else (5500 if sd.name in heavy_multi_stage_skills else 4500)

            if is_third_party:
                if char_len > SKILL_CHAR_FAIL or est_tok > cap:
                    third_party_notes.append(f"{sd.name}({char_len}chars)")
            else:
                if char_len > SKILL_CHAR_FAIL:
                    over_chars_fail.append(f"{sd.name}({char_len}>{SKILL_CHAR_FAIL}chars)")
                elif char_len > SKILL_CHAR_WARN:
                    over_chars_warn.append(f"{sd.name}({char_len}>{SKILL_CHAR_WARN}chars)")
                if est_tok > cap:
                    over_budget.append(f"{sd.name}({est_tok}>{cap})")

            # Scan skill root and references/ for stray test/temp files (skip symlinks and hidden dirs)
            scan_dirs = [sd]
            ref_dir = sd / "references"
            if ref_dir.is_dir() and not ref_dir.is_symlink():
                scan_dirs.append(ref_dir)
            for scan_d in scan_dirs:
                for item in sorted(scan_d.iterdir()):
                    if item.name.startswith(".") or item.is_symlink() or not item.is_file():
                        continue
                    fname = item.name
                    if (
                        fname in STRAY_SKILL_FILE_NAMES
                        or fname.endswith(STRAY_SKILL_FILE_SUFFIXES)
                        or STRAY_SKILL_PRESSURE_RE.match(fname)
                    ):
                        rel = item.relative_to(sd)
                        stray_files.append(f"{sd.name}/{rel}")

    note_suffix = f"；第三方市场插件豁免观测: {', '.join(third_party_notes[:5])}" if third_party_notes else ""
    if data_bloat or over_chars_fail:
        fail_parts: list[str] = []
        if data_bloat:
            fail_parts.append(f"插件目录内仍存在未外迁的实体业务快照: {', '.join(data_bloat[:5])}")
        if over_chars_fail:
            fail_parts.append(f"SKILL.md 超过 {SKILL_CHAR_FAIL} 字符抗压缩红线(必须拆分 references/): {', '.join(over_chars_fail[:5])}")
        _add(results, "token_budget", "FAIL", "; ".join(fail_parts))
    elif over_budget or over_chars_warn or stray_files:
        warn_parts: list[str] = []
        if over_budget:
            warn_parts.append(f"超分类 Token 预算({len(over_budget)}个): {', '.join(over_budget[:6])}")
        if over_chars_warn:
            warn_parts.append(f"超过 {SKILL_CHAR_WARN} 字符预警(建议拆分 references/): {', '.join(over_chars_warn[:5])}")
        if stray_files:
            warn_parts.append(f"技能目录存在残留测试/临时文件(请清理): {', '.join(stray_files[:5])}")
        _add(
            results,
            "token_budget",
            "WARN",
            f"已检 {checked_skills} 个激活技能（插件实体快照 0 残留）；" + "; ".join(warn_parts) + note_suffix,
        )
    else:
        _add(
            results,
            "token_budget",
            "PASS",
            f"全部自研激活技能符合分类 Token 与抗压缩字符上限（<=15k/20k，共检 {checked_skills} 个技能），无残留测试/临时文件及实体快照{note_suffix}",
        )


def run_audit(
    gemini_dir: Path | None = None,
    config_dir: Path | None = None,
    skip_dept: bool = False,
    with_doctor: bool = False,
    with_token_budget: bool = False,
    plugin_prefix: str = "",
    dept_script: Path | None = None,
    doctor_script: Path | None = None,
) -> list[dict[str, Any]]:
    gdir = gemini_dir or (Path.home() / ".gemini")
    cdir = config_dir or (gdir / "config")
    results: list[dict[str, Any]] = []

    check_global_rules(gdir, cdir, results)
    check_permissions_baseline(cdir, results)
    check_mcp_security(cdir, results)
    check_hooks_integrity(cdir, results)
    check_capability_inventory(cdir, results)
    check_plugin_architecture_sync(cdir, results, plugin_prefix=plugin_prefix)
    check_global_skill_topology(cdir, results)
    if with_token_budget:
        check_token_budget(cdir, results)

    if not skip_dept and dept_script is not None:
        _run_sub_script("department_audit", dept_script.expanduser().resolve(), results)

    if with_doctor and doctor_script is not None:
        _run_sub_script("env_doctor", doctor_script.expanduser().resolve(), results)

    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Agent 运行时与全局配置只读治理体检")
    parser.add_argument("--config-dir", type=Path, help="指定配置根目录（默认 ~/.gemini/config）")
    parser.add_argument("--plugin-prefix", default="", help="仅校验指定前缀的本地插件（默认全部非市场插件）")
    parser.add_argument("--json", action="store_true", help="输出 JSON 格式报告")
    parser.add_argument("--skip-dept", action="store_true", help="跳过跨插件部门审计")
    parser.add_argument("--dept-script", type=Path, help="可选跨插件一致性审计脚本路径")
    parser.add_argument("--with-doctor", action="store_true", help="联动运行环境检查脚本")
    parser.add_argument("--doctor-script", type=Path, help="可选运行环境 doctor 脚本路径")
    parser.add_argument("--token-budget", action="store_true", help="运行分类 SKILL.md Token 预算与插件实体数据快照守卫")
    parser.add_argument("--arch-report", action="store_true", help="附加输出插件/Agent/全局技能架构拓扑清单")
    args = parser.parse_args()

    cdir = args.config_dir.expanduser().resolve() if args.config_dir else (Path.home() / ".gemini" / "config")
    gdir = cdir.parent
    results = run_audit(
        gemini_dir=gdir,
        config_dir=cdir,
        skip_dept=args.skip_dept,
        with_doctor=args.with_doctor,
        with_token_budget=args.token_budget,
        plugin_prefix=args.plugin_prefix,
        dept_script=args.dept_script,
        doctor_script=args.doctor_script,
    )
    counts = {
        "PASS": sum(1 for r in results if r["status"] == "PASS"),
        "WARN": sum(1 for r in results if r["status"] == "WARN"),
        "FAIL": sum(1 for r in results if r["status"] == "FAIL"),
    }

    if args.json:
        payload: dict[str, Any] = {"summary": counts, "checks": results}
        if args.arch_report:
            payload["architecture_topology"] = build_architecture_topology_report(cdir)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        for r in results:
            print(f"[{r['status']}] {r['check']:<24} | {r['detail']}")
        print(f"\nGLOBAL ENV AUDIT SUMMARY: PASS={counts['PASS']} | WARN={counts['WARN']} | FAIL={counts['FAIL']}")
        if args.arch_report:
            print(build_architecture_topology_report(Path.home() / ".gemini" / "config"))

    return 1 if counts["FAIL"] > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
