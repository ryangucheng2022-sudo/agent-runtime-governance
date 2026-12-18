#!/usr/bin/env python3
"""Antigravity PreToolUse deterministic safety guard.

Reads hook JSON payload from stdin and writes JSON decision to stdout:
- {"decision": "allow"} when no rule matches (PreToolUse requires explicit decision)
- {"decision": "deny", "reason": "..."} for hard-blocked dangerous/credential ops
- {"decision": "force_ask", "reason": "..."} for high-risk ops requiring explicit approval
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys

FILE_READ_TOOLS = {"read_file", "view_file"}
FILE_WRITE_TOOLS = {"write_file", "edit_file", "write_to_file", "replace_file_content"}
FILE_TOOLS = FILE_READ_TOOLS | FILE_WRITE_TOOLS

HOME = os.path.expanduser("~")
CONFIG_DIR = os.path.normpath(os.path.join(HOME, ".gemini", "config"))
MCP_CONFIG_PATH = os.path.normpath(os.path.join(CONFIG_DIR, "mcp_config.json"))
SSH_DIR = os.path.normpath(os.path.join(HOME, ".ssh"))
CONFIG_JSON_PATH = os.path.normpath(os.path.join(CONFIG_DIR, "config.json"))
HOOKS_JSON_PATH = os.path.normpath(os.path.join(CONFIG_DIR, "hooks.json"))
HOOKS_DIR_PATH = os.path.normpath(os.path.join(CONFIG_DIR, "hooks"))
PLUGINS_DIR_PATH = os.path.normpath(os.path.join(CONFIG_DIR, "plugins"))

SENSITIVE_EXACT_PATHS = {
    MCP_CONFIG_PATH,
    os.path.normpath(os.path.join(HOME, ".aws", "credentials")),
    os.path.normpath(os.path.join(HOME, ".netrc")),
    os.path.normpath(os.path.join(HOME, ".kube", "config")),
}
SENSITIVE_KEY_FILES = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}
SENSITIVE_KEY_EXTS = {".pem", ".p12", ".key", ".pfx"}
SAFE_ENV_NAMES = {".env.example", ".env.sample", ".env.template", ".env.dist"}
SAFE_CLEANUP_BASENAMES = {
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".DS_Store",
}

ALLOW_RESULT = {"decision": "allow"}

# Direct shell file-reading / copying / transfer tools (excludes python/node to avoid false positives on config scripts)
READ_OR_EXFIL_CMD_RE = re.compile(
    r"(?:^|[;&|(\s])(?:cat|head|tail|less|more|grep|rg|awk|sed|cp|mv|scp|rsync|curl|nc|pbcopy|base64|strings|xxd)\b"
)
SENSITIVE_CMD_TARGET_RE = re.compile(
    r"(?:mcp_config\.json|\.ssh/|id_rsa\b|id_ed25519\b|\.aws/credentials\b|\.netrc\b)"
)
SQL_CLI_RE = re.compile(r"(?:^|[;&|(\s])(?:sqlcmd|tsql|bcp|osql)\b", re.I)
SQL_WRITE_KW_RE = re.compile(r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|MERGE)\b", re.I)

CATASTROPHIC_PATTERNS = [
    re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:"),
    re.compile(r"(?:^|[;&|\s])mkfs\.[a-z0-9]+", re.I),
    re.compile(r"(?:^|[;&|\s])dd\b[^\n]*\bof=/dev/", re.I),
]

FORCE_ASK_CMD_PATTERNS = [
    (re.compile(r"(?:^|[;&|\s])git\s+push\b[^\n]*(?:--force|-f)\b"), "Force git push requires confirmation."),
    (re.compile(r"(?:^|[;&|\s])git\s+reset\s+--hard\b"), "Hard git reset requires confirmation."),
    (re.compile(r"(?:^|[;&|\s])chmod\s+-R\s+777\b"), "Recursive chmod 777 requires confirmation."),
    (re.compile(r"(?:^|[;&|\s])sudo\s+"), "Elevated sudo command requires confirmation."),
]

UPLOAD_CLI_RE = re.compile(r"(?:^|[;&|\s])(?:curl|wget)\b")
UPLOAD_FLAG_RE = re.compile(r"(?:\s|^)(?:-d|--data|--data-binary|--data-raw|-F|--form|-T|--upload-file)(?:\s|=)")
UPLOAD_LOCAL_FILE_RE = re.compile(r"(?:@|file=)['\"]?[^\s'\"]+")

SHELL_CONFIG_MODIFY_RE = re.compile(
    r"(?:>|>>|\b(?:mv|cp|rm|tee|sed\s+-i|python3?|node)\b)[^\n]*(?:\.gemini/config/(?:config|hooks)\.json)"
)
PROTECTED_PLUGIN_PREFIX = os.environ.get("GUARD_PROTECTED_PLUGIN_PREFIX", "team-").strip() or "team-"
DEV_REPOS_HINT = os.environ.get("GUARD_DEV_REPOS_HINT", "~/workspace/agent-plugins/repos/").strip()
RELEASE_CLI_NAME = os.environ.get("GUARD_RELEASE_CLI", "agent-release").strip() or "agent-release"
PROD_PLUGIN_TARGET_RE = re.compile(rf"\.gemini/config/plugins/{re.escape(PROTECTED_PLUGIN_PREFIX)}[A-Za-z0-9_.-]+")
PROD_PLUGIN_FORCE_ASK_REASON = (
    f"生产插件目录受只读保护，请在 {DEV_REPOS_HINT} 修改后通过 {RELEASE_CLI_NAME} release 发布。如确需紧急直改请手动确认。"
)
SHELL_CHAINING_RE = re.compile(r"(?:&&|\|\||[;|`]|\$\()")
VALID_RELEASE_CMD_RE = re.compile(
    rf"^\s*(?:{re.escape(RELEASE_CLI_NAME)}|python3?\s+(?:[^\s'\"]*[/\\])?agent_release\.py)\s+(?:release|rollback)\b"
)

VAR_ASSIGN_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.+)$", re.DOTALL)
INLINE_CODE_WRITE_RE = re.compile(
    r"(?:"
    r"open\s*\([^)]*,\s*['\"][wax+]"
    r"|open\s*\([^)]*mode\s*=\s*['\"][wax+]"
    r"|\.(?:write_text|write_bytes|unlink|rmdir|mkdir|rename|replace|chmod|touch)\s*\("
    r"|\bshutil\.(?:copy|copy2|copytree|move|rmtree)\s*\("
    r"|\bos\.(?:remove|unlink|rename|replace|makedirs|mkdir|rmdir|chmod|truncate)\s*\("
    r"|\bsubprocess\."
    r"|\bfs\.(?:writeFile|appendFile|unlink|rm|rmdir|mkdir|rename|copyFile|chmod)\b"
    r")"
)
WRAPPER_CMDS = {"sudo", "env", "command", "nohup", "time", "xargs"}
DIRECT_MUTATE_CMDS = {"rm", "rmdir", "mkdir", "touch", "chmod", "chown", "truncate", "tee"}
COPY_LINK_CMDS = {"cp", "ln", "rsync", "install"}
INPLACE_EDIT_CMDS = {"sed", "perl", "ruby"}
GIT_READONLY_SUBCMDS = {"status", "log", "diff", "show", "rev-parse", "ls-files", "describe", "tag"}
FIND_WRITE_EXEC_CMDS = {"rm", "mv", "cp", "chmod", "chown", "truncate"}
REDIRECT_OP_RE = re.compile(r"(?<![<>])(?:\d?>>?|&>>?)(?!<)")


def _norm_path(raw: str, cwd: str = "") -> str:
    expanded = os.path.expanduser(raw.strip())
    if not os.path.isabs(expanded) and cwd:
        expanded = os.path.join(cwd, expanded)
    return os.path.normpath(expanded)


def _is_under(path: str, parent: str) -> bool:
    return path == parent or path.startswith(parent + os.sep)


def _is_under_protected_plugin(path: str) -> bool:
    if not _is_under(path, PLUGINS_DIR_PATH) or path == PLUGINS_DIR_PATH:
        return False
    rel = os.path.relpath(path, PLUGINS_DIR_PATH)
    top_dir = rel.split(os.sep, 1)[0]
    return top_dir.startswith(PROTECTED_PLUGIN_PREFIX)


def _check_file_tool(tool_name: str, args: dict, cwd: str) -> dict:
    raw_path = ""
    for key in ("Path", "TargetFile", "AbsolutePath", "path"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            raw_path = val
            break
    if not raw_path:
        return ALLOW_RESULT

    norm = _norm_path(raw_path, cwd)
    base = os.path.basename(norm)
    ext = os.path.splitext(base)[1].lower()

    if norm in SENSITIVE_EXACT_PATHS or _is_under(norm, SSH_DIR):
        return {
            "decision": "deny",
            "reason": f"Blocked access to sensitive credential path: {norm}",
        }
    if base in SENSITIVE_KEY_FILES or ext in SENSITIVE_KEY_EXTS:
        return {
            "decision": "deny",
            "reason": f"Blocked access to private key/certificate file: {base}",
        }
    if (base == ".env" or base.startswith(".env.")) and base not in SAFE_ENV_NAMES:
        return {
            "decision": "deny",
            "reason": f"Blocked access to environment secret file: {base}",
        }

    if tool_name in FILE_WRITE_TOOLS:
        if norm in (CONFIG_JSON_PATH, HOOKS_JSON_PATH) or _is_under(norm, HOOKS_DIR_PATH):
            return {
                "decision": "force_ask",
                "reason": f"Modifying core Antigravity security config requires approval: {norm}",
            }
        if _is_under_protected_plugin(norm):
            return {
                "decision": "force_ask",
                "reason": f"{PROD_PLUGIN_FORCE_ASK_REASON} 目标: {norm}",
            }

    return ALLOW_RESULT


def _is_safe_cleanup_target(tok: str) -> bool:
    raw = tok.strip()
    if not raw:
        return False
    exp = os.path.normpath(os.path.expanduser(raw))
    if exp.startswith("/tmp/") or exp.startswith("/private/tmp/"):
        return True
    parts = [p for p in raw.replace("\\", "/").split("/") if p not in ("", ".")]
    if ".." in parts:
        return False
    base = parts[-1] if parts else ""
    return base in SAFE_CLEANUP_BASENAMES


def _is_catastrophic_rm_target(tok: str) -> bool:
    cleaned = tok.strip().rstrip("/") or "/"
    if cleaned in ("/", "/*", "~", "~/*", "$HOME", "${HOME}", "."):
        return True
    exp = os.path.normpath(os.path.expanduser(tok.strip()))
    if exp in ("/", HOME, os.path.normpath(os.path.join(HOME, ".gemini")), CONFIG_DIR):
        return True
    return False


def _inspect_rm_commands(cmd: str) -> dict | None:
    segments = re.split(r"(?:&&|\|\||;|\n)", cmd)
    for seg in segments:
        seg = seg.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue
        idx = 0
        while idx < len(tokens) and tokens[idx] in ("sudo", "env"):
            idx += 1
        if idx >= len(tokens) or os.path.basename(tokens[idx]) != "rm":
            continue
        args = tokens[idx + 1 :]
        has_r = any(t.startswith("-") and not t.startswith("--") and "r" in t.lower() for t in args) or "--recursive" in args
        has_f = any(t.startswith("-") and not t.startswith("--") and "f" in t.lower() for t in args) or "--force" in args
        targets = [t for t in args if not t.startswith("-")]
        if has_r and has_f:
            for t in targets:
                if _is_catastrophic_rm_target(t):
                    return {
                        "decision": "deny",
                        "reason": f"Blocked catastrophic recursive force-delete targeting: {t}",
                    }
            if any(not _is_safe_cleanup_target(t) for t in targets) or not targets:
                return {
                    "decision": "force_ask",
                    "reason": "Recursive force-delete (rm -rf) outside safe temp/cache dirs requires explicit approval.",
                }
    return None


def _mentions_prod_plugin(text: str, plugin_vars: set[str]) -> bool:
    if PROD_PLUGIN_TARGET_RE.search(text):
        return True
    if not plugin_vars:
        return False
    joined = "|".join(re.escape(v) for v in sorted(plugin_vars))
    return bool(re.search(rf"\$(?:\{{(?:{joined})\}}|(?:{joined})\b)", text))


def _extract_subcommands(cmd: str) -> list[str]:
    subs: list[str] = []
    i = 0
    n = len(cmd)
    in_single = False
    in_double = False
    escape = False
    while i < n:
        ch = cmd[i]
        if escape:
            escape = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            escape = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single and ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            depth = 1
            j = i + 2
            s_in_single = False
            s_in_double = False
            s_escape = False
            while j < n and depth > 0:
                c2 = cmd[j]
                if s_escape:
                    s_escape = False
                elif c2 == "\\" and not s_in_single:
                    s_escape = True
                elif c2 == "'" and not s_in_double:
                    s_in_single = not s_in_single
                elif c2 == '"' and not s_in_single:
                    s_in_double = not s_in_double
                elif not s_in_single and not s_in_double:
                    if c2 == "(":
                        depth += 1
                    elif c2 == ")":
                        depth -= 1
                j += 1
            inner = cmd[i + 2 : j - 1] if depth == 0 else cmd[i + 2 :]
            if inner.strip():
                subs.append(inner)
            i = j
            continue
        if not in_single and ch == "`":
            j = i + 1
            s_escape = False
            while j < n:
                c2 = cmd[j]
                if s_escape:
                    s_escape = False
                elif c2 == "\\":
                    s_escape = True
                elif c2 == "`":
                    break
                j += 1
            inner = cmd[i + 1 : j]
            if inner.strip():
                subs.append(inner)
            i = j + 1
            continue
        i += 1
    return subs


def _split_shell_statements(cmd: str) -> list[str]:
    statements: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escape = False
    i = 0
    n = len(cmd)

    def _flush() -> None:
        seg = "".join(buf).strip()
        buf.clear()
        if seg:
            statements.append(seg)

    while i < n:
        ch = cmd[i]
        if escape:
            buf.append(ch)
            escape = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escape = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch in (";", "\n"):
                _flush()
                i += 1
                continue
            if cmd[i : i + 2] in ("&&", "||"):
                _flush()
                i += 2
                continue
            if ch == "|":
                _flush()
                i += 1
                continue
        buf.append(ch)
        i += 1
    _flush()

    for sub in _extract_subcommands(cmd):
        statements.extend(_split_shell_statements(sub))
    return statements


def _collect_plugin_vars(statements: list[str]) -> set[str]:
    plugin_vars: set[str] = set()
    for seg in statements:
        m = VAR_ASSIGN_RE.match(seg.strip())
        if not m:
            continue
        var_name, rhs = m.group(1), m.group(2).strip()
        if len(rhs) >= 2 and rhs[0] == rhs[-1] and rhs[0] in ("'", '"'):
            rhs = rhs[1:-1]
        if _mentions_prod_plugin(rhs, plugin_vars):
            plugin_vars.add(var_name)
    return plugin_vars


def _is_relative_or_dot(arg: str) -> bool:
    s = arg.strip()
    if not s:
        return False
    return not s.startswith(("/", "~", "$"))


def _target_hits_plugin(target: str, plugin_vars: set[str], cwd_in_prod_plugin: bool) -> bool:
    if _mentions_prod_plugin(target, plugin_vars):
        return True
    if cwd_in_prod_plugin and _is_relative_or_dot(target) and target != "/dev/null":
        return True
    return False


def _has_prod_plugin_redirect(seg: str, plugin_vars: set[str], cwd_in_prod_plugin: bool) -> bool:
    # Build unquoted mask so we only trigger on shell-level redirections outside quotes
    n = len(seg)
    unquoted = [False] * n
    in_single = False
    in_double = False
    escape = False
    for idx, ch in enumerate(seg):
        if escape:
            escape = False
            continue
        if ch == "\\" and not in_single:
            escape = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            continue
        if not in_single and not in_double:
            unquoted[idx] = True

    for m in REDIRECT_OP_RE.finditer(seg):
        if not unquoted[m.start()]:
            continue
        rest = seg[m.end() :]
        if re.match(r"&\d+", rest):
            continue
        rest_stripped = rest.lstrip()
        if not rest_stripped:
            continue
        if rest_stripped[0] in ('"', "'"):
            q = rest_stripped[0]
            end_q = rest_stripped.find(q, 1)
            target = rest_stripped[1:end_q] if end_q != -1 else rest_stripped[1:]
        else:
            target = rest_stripped.split(None, 1)[0]
        if _target_hits_plugin(target, plugin_vars, cwd_in_prod_plugin):
            return True
    return False


def _tokenize_without_redirects(seg: str) -> list[str]:
    try:
        raw_tokens = shlex.split(seg)
    except ValueError:
        raw_tokens = seg.split()
    cleaned: list[str] = []
    skip_next = False
    for tok in raw_tokens:
        if skip_next:
            skip_next = False
            continue
        if re.fullmatch(r"(?:\d?>>?|&>>?)", tok):
            skip_next = True
            continue
        if re.match(r"^(?:\d?>>?|&>>?)(?:&\d+|.+)$", tok):
            continue
        cleaned.append(tok)
    return cleaned


def _inspect_prod_plugin_shell_write(cmd: str) -> dict | None:
    if not PROD_PLUGIN_TARGET_RE.search(cmd):
        return None
    if VALID_RELEASE_CMD_RE.match(cmd) and not SHELL_CHAINING_RE.search(cmd):
        return None

    statements = _split_shell_statements(cmd)
    plugin_vars = _collect_plugin_vars(statements)
    cwd_in_prod_plugin = False

    def _force_ask() -> dict:
        return {"decision": "force_ask", "reason": PROD_PLUGIN_FORCE_ASK_REASON}

    for seg in statements:
        tokens = _tokenize_without_redirects(seg)
        # Skip leading VAR=val assignments when locating executable
        idx = 0
        while idx < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx]):
            idx += 1
        while idx < len(tokens) and os.path.basename(tokens[idx]) in WRAPPER_CMDS:
            idx += 1

        if idx < len(tokens) and os.path.basename(tokens[idx]) == "cd":
            cd_args = [t for t in tokens[idx + 1 :] if not t.startswith("-")]
            cwd_in_prod_plugin = bool(cd_args) and _mentions_prod_plugin(cd_args[0], plugin_vars)
            continue

        if not cwd_in_prod_plugin and not _mentions_prod_plugin(seg, plugin_vars):
            continue

        if _has_prod_plugin_redirect(seg, plugin_vars, cwd_in_prod_plugin):
            return _force_ask()

        if idx >= len(tokens):
            continue

        cmd_name = os.path.basename(tokens[idx])
        args = tokens[idx + 1 :]
        pos_args = [a for a in args if not a.startswith("-")]

        if cmd_name in DIRECT_MUTATE_CMDS or cmd_name == "mv":
            if any(_target_hits_plugin(a, plugin_vars, cwd_in_prod_plugin) for a in pos_args):
                return _force_ask()
        elif cmd_name in COPY_LINK_CMDS:
            explicit_targets: list[str] = []
            for j, a in enumerate(args):
                if a in ("-t", "--target-directory") and j + 1 < len(args):
                    explicit_targets.append(args[j + 1])
                elif a.startswith("--target-directory="):
                    explicit_targets.append(a.split("=", 1)[1])
            if explicit_targets:
                if any(_target_hits_plugin(t, plugin_vars, cwd_in_prod_plugin) for t in explicit_targets):
                    return _force_ask()
            elif pos_args and _target_hits_plugin(pos_args[-1], plugin_vars, cwd_in_prod_plugin):
                return _force_ask()
        elif cmd_name in INPLACE_EDIT_CMDS:
            has_inplace = any(
                a == "--in-place" or a.startswith("--in-place=") or (a.startswith("-") and not a.startswith("--") and "i" in a)
                for a in args
            )
            if has_inplace and (
                cwd_in_prod_plugin or any(_target_hits_plugin(a, plugin_vars, cwd_in_prod_plugin) for a in pos_args)
            ):
                return _force_ask()
        elif cmd_name == "dd":
            for a in args:
                if a.startswith("of=") and _target_hits_plugin(a[3:], plugin_vars, cwd_in_prod_plugin):
                    return _force_ask()
        elif cmd_name == "tar":
            is_list_only = any(a == "--list" or (a.startswith("-") and not a.startswith("--") and "t" in a) for a in args)
            if not is_list_only:
                dest_dirs = []
                for j, a in enumerate(args):
                    if a == "-C" and j + 1 < len(args):
                        dest_dirs.append(args[j + 1])
                    elif a.startswith("--directory="):
                        dest_dirs.append(a.split("=", 1)[1])
                if any(_target_hits_plugin(d, plugin_vars, cwd_in_prod_plugin) for d in dest_dirs):
                    return _force_ask()
                if cwd_in_prod_plugin and any(
                    a == "--extract" or (a.startswith("-") and not a.startswith("--") and "x" in a) for a in args
                ):
                    return _force_ask()
        elif cmd_name == "unzip":
            is_list_only = any(a in ("-l", "-t", "-Z") for a in args)
            if not is_list_only:
                dest_dirs = [args[j + 1] for j, a in enumerate(args) if a == "-d" and j + 1 < len(args)]
                if any(_target_hits_plugin(d, plugin_vars, cwd_in_prod_plugin) for d in dest_dirs) or (
                    cwd_in_prod_plugin and not dest_dirs
                ):
                    return _force_ask()
        elif cmd_name == "find":
            search_paths = []
            for a in args:
                if a.startswith("-") or a in ("!", "(", ")"):
                    break
                search_paths.append(a)
            in_plugin = cwd_in_prod_plugin or any(
                _target_hits_plugin(p, plugin_vars, cwd_in_prod_plugin) for p in search_paths
            )
            if in_plugin:
                if "-delete" in args:
                    return _force_ask()
                for j, a in enumerate(args):
                    if a in ("-exec", "-execdir") and j + 1 < len(args):
                        exec_cmd = os.path.basename(args[j + 1])
                        if exec_cmd in FIND_WRITE_EXEC_CMDS:
                            return _force_ask()
                        if exec_cmd == "sed":
                            exec_tail = args[j + 2 :]
                            if any(t == "-i" or t.startswith("-i") or t == "--in-place" for t in exec_tail):
                                return _force_ask()
        elif cmd_name == "git":
            git_c_paths = [args[j + 1] for j, a in enumerate(args) if a == "-C" and j + 1 < len(args)]
            in_plugin = cwd_in_prod_plugin or any(
                _target_hits_plugin(p, plugin_vars, cwd_in_prod_plugin) for p in git_c_paths
            )
            if in_plugin:
                subcmd = ""
                j = 0
                while j < len(args):
                    a = args[j]
                    if a == "-C":
                        j += 2
                        continue
                    if not a.startswith("-"):
                        subcmd = a
                        break
                    j += 1
                if subcmd and subcmd not in GIT_READONLY_SUBCMDS:
                    return _force_ask()
        elif cmd_name in ("python", "python3", "node"):
            is_inline = any(
                (cmd_name in ("python", "python3") and a == "-c") or (cmd_name == "node" and a in ("-e", "-p"))
                for a in args
            ) or "<<" in seg
            if is_inline and INLINE_CODE_WRITE_RE.search(seg):
                return _force_ask()

    return None


def _check_run_command(args: dict) -> dict:
    cmd = args.get("CommandLine") or args.get("commandLine") or ""
    if not isinstance(cmd, str) or not cmd.strip():
        return ALLOW_RESULT

    for pat in CATASTROPHIC_PATTERNS:
        if pat.search(cmd):
            return {"decision": "deny", "reason": "Blocked catastrophic system command."}

    rm_res = _inspect_rm_commands(cmd)
    if rm_res:
        return rm_res

    if SENSITIVE_CMD_TARGET_RE.search(cmd) and READ_OR_EXFIL_CMD_RE.search(cmd):
        return {
            "decision": "deny",
            "reason": "Blocked shell command attempting to read or transmit sensitive credential files.",
        }

    if SQL_CLI_RE.search(cmd) and SQL_WRITE_KW_RE.search(cmd):
        return {
            "decision": "deny",
            "reason": "Blocked write/DDL SQL keyword in CLI database client.",
        }

    if SHELL_CONFIG_MODIFY_RE.search(cmd):
        return {
            "decision": "force_ask",
            "reason": "Shell modification of config.json or hooks.json requires explicit approval.",
        }

    prod_plugin_res = _inspect_prod_plugin_shell_write(cmd)
    if prod_plugin_res:
        return prod_plugin_res

    if UPLOAD_CLI_RE.search(cmd) and UPLOAD_FLAG_RE.search(cmd) and ("@" in cmd or UPLOAD_LOCAL_FILE_RE.search(cmd)):
        return {
            "decision": "force_ask",
            "reason": "Outbound file/data upload via curl/wget requires explicit approval.",
        }

    for pat, reason in FORCE_ASK_CMD_PATTERNS:
        if pat.search(cmd):
            return {"decision": "force_ask", "reason": reason}

    return ALLOW_RESULT


def evaluate_payload(payload: dict) -> dict:
    tool_call = payload.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") or {}
    cwd = str(payload.get("cwd") or "")

    if not isinstance(args, dict):
        return ALLOW_RESULT

    if tool_name in FILE_TOOLS:
        return _check_file_tool(tool_name, args, cwd)
    if tool_name == "run_command":
        return _check_run_command(args)
    return ALLOW_RESULT


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        print(json.dumps(ALLOW_RESULT))
        return 0
    try:
        payload = json.loads(raw)
    except Exception:
        print(json.dumps(ALLOW_RESULT))
        return 0
    if not isinstance(payload, dict):
        print(json.dumps(ALLOW_RESULT))
        return 0

    result = evaluate_payload(payload)
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
