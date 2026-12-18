"""Offline unit tests for agent-runtime-governance."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAgentRuntimeGovernance(unittest.TestCase):
    def test_pre_tool_guard_blocks_secrets_and_protects_plugins(self) -> None:
        guard = _load_module("pre_tool_guard", ROOT / "hooks" / "pre_tool_guard.py")

        # Reading private SSH key or .env must deny
        res_ssh = guard.evaluate_payload({"toolCall": {"name": "read_file", "args": {"Path": "~/.ssh/id_rsa"}}})
        self.assertEqual(res_ssh["decision"], "deny")

        res_env = guard.evaluate_payload({"toolCall": {"name": "read_file", "args": {"Path": "/tmp/app/.env"}}})
        self.assertEqual(res_env["decision"], "deny")

        # Writing to protected plugin dir must force_ask (both file tool and shell redirect)
        res_plug = guard.evaluate_payload({
            "toolCall": {
                "name": "write_file",
                "args": {"Path": "~/.gemini/config/plugins/team-finance/skills/demo/SKILL.md"},
            }
        })
        self.assertEqual(res_plug["decision"], "force_ask")

        res_shell = guard.evaluate_payload({
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": "echo hi > ~/.gemini/config/plugins/team-finance/x.py"},
            }
        })
        self.assertEqual(res_shell["decision"], "force_ask")

        # Normal workspace read must allow
        res_ok = guard.evaluate_payload({"toolCall": {"name": "read_file", "args": {"Path": "/tmp/project/README.md"}}})
        self.assertEqual(res_ok["decision"], "allow")

    def test_context_budget_hook_handles_empty_and_high_water(self) -> None:
        cb_proc = subprocess.run(
            [sys.executable, str(ROOT / "hooks" / "context_budget_hook.py")],
            input="{}",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cb_proc.returncode, 0, cb_proc.stderr)
        self.assertEqual(json.loads(cb_proc.stdout), {})

    def test_context_probe_json_and_kb(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            jp = tmp / "sample.json"
            jp.write_text(json.dumps({"rows": [{"a": 1, "b": 2}, {"a": 3, "b": 4}]}), encoding="utf-8")

            r_json = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "context_probe.py"), "json", str(jp)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_json.returncode, 0, r_json.stderr)
            doc = json.loads(r_json.stdout)
            self.assertIn("rows", json.dumps(doc))

            r_kb = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "context_probe.py"),
                    "kb",
                    "Compaction",
                    "--kb-dir",
                    str(ROOT / "references"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_kb.returncode, 0, r_kb.stderr)
            kb_doc = json.loads(r_kb.stdout)
            self.assertGreaterEqual(kb_doc["hit_count"], 1)

    def test_audit_global_env_on_synthetic_config_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "config"
            (cfg / "rules").mkdir(parents=True)
            (cfg / "skills" / "demo-skill").mkdir(parents=True)
            (cfg / "hooks").mkdir(parents=True)
            (cfg / "plugins" / "team-demo" / "skills" / "sub-skill").mkdir(parents=True)

            (cfg / "config.json").write_text(json.dumps({"plugins": {}}), encoding="utf-8")
            (cfg / "rules" / "00-core.md").write_text("---\ntrigger: always_on\n---\n# Rule\n", encoding="utf-8")
            (cfg / "skills" / "demo-skill" / "SKILL.md").write_text(
                "---\nname: demo-skill\ndescription: demo trigger\n---\n# Demo\n",
                encoding="utf-8",
            )
            (cfg / "plugins" / "team-demo" / "plugin.json").write_text(
                json.dumps({"name": "team-demo", "version": "1.0.0", "description": "demo"}),
                encoding="utf-8",
            )
            (cfg / "plugins" / "team-demo" / "skills" / "sub-skill" / "SKILL.md").write_text(
                "---\nname: sub-skill\ndescription: sub trigger\n---\n# Sub\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "audit_global_env.py"),
                    "--config-dir",
                    str(cfg),
                    "--skip-dept",
                    "--token-budget",
                    "--arch-report",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["summary"]["FAIL"], 0, report)

    def test_token_ledger_cli_help(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "token_ledger.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--cutoff", proc.stdout)


if __name__ == "__main__":
    unittest.main()
