#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
context_budget_hook.py — Antigravity PreInvocation 零缓存破坏上下文水位与切模守卫

设计准则（严格对齐 03_CONTEXT_BUDGET_POLICY）：
1. O(1) 尾部读取（仅读 transcript.jsonl 末尾 64KB），单次执行耗时 < 15ms，任何异常静默返回 {} 绝不阻断业务；
2. 水位 < 120,000 Token 且未发生高水位切模时，返回空对象 {}（0 Token 注入，100% 保护前缀缓存）；
3. 仅在会话首次跨越 120k（高风险）/ 150k（重点管控）/ 200k（异常审查）档位线时，每档单次注入简短提醒（不强制切断进行中步骤）；
4. 当上轮窗口 > 80,000 Token 且检测到用户切换模型时，通过 metadata.user_markdown 向用户发送零模型 Token 的缓存重刷提示。
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HOME = Path.home()
AGY_DIR = HOME / ".gemini" / "antigravity"
STATE_DIR = AGY_DIR / "cache" / "context_budget_state"

TIERS = (
    (200_000, 3, "20万（异常审查）", "当前会话上下文已突破 20万 Token（单次缓存失效将重刷 >20万 Token）。请勿强制中断当前计算，但在完成本子步骤闭环后务必落盘交接结果，并建议开启新会话或委派 Specialist 子 Agent 承接后续工作。"),
    (150_000, 2, "15万（重点管控）", "当前会话上下文已超过 15万 Token 重点管控线。完成当前阶段后原则上不再在本会话开启新的独立业务阶段，请优先采用结构化 JSON 落盘 + 子 Agent 隔离或提示用户执行 /compact。"),
    (120_000, 1, "12万（高风险评估）", "当前会话上下文已达 12万 Token 阶段收敛评估线。请控制工具返回规模（优先用 context_probe.py 摘要），并在阶段边界评估落盘交接条件；请勿在中途切换模型。"),
)


def _read_tail_last_planner(tpath: Path) -> dict | None:
    if not tpath.is_file():
        return None
    size = tpath.stat().st_size
    if size == 0:
        return None
    with open(tpath, "rb") as fh:
        fh.seek(max(0, size - 65536))
        chunk = fh.read().decode("utf-8", errors="ignore")
    lines = chunk.splitlines()
    if size > 65536 and lines:
        lines = lines[1:]  # drop partial first line
    for ln in reversed(lines):
        if '"PLANNER_RESPONSE"' not in ln:
            continue
        try:
            obj = json.loads(ln)
            if obj.get("type") == "PLANNER_RESPONSE" and obj.get("input_tokens") is not None:
                return obj
        except Exception:
            continue
    return None


def run_hook(payload: dict) -> dict:
    cid = str(payload.get("conversationId") or "").strip()
    if not cid:
        return {}

    raw_tp = payload.get("transcriptPath")
    tpath = Path(raw_tp) if (raw_tp and Path(raw_tp).is_file()) else (
        AGY_DIR / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
    )
    last_pr = _read_tail_last_planner(tpath)
    if not last_pr:
        return {}

    prompt_tok = int((last_pr.get("input_tokens") or 0) + (last_pr.get("cache_read_tokens") or 0))
    last_logged_model = str(last_pr.get("model") or "")
    incoming_model = str(payload.get("modelName") or "")

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    st_file = STATE_DIR / f"{cid}.json"
    state = {"max_notified_tier": 0, "last_model": last_logged_model}
    if st_file.is_file():
        try:
            state.update(json.loads(st_file.read_text(encoding="utf-8")))
        except Exception:
            pass

    inject_steps = []
    mutated = False

    # 1. Check high-watermark model switch (>80k) -> zero-LLM-token UI warning
    prev_m = state.get("last_model") or last_logged_model
    if (
        prompt_tok > 80_000
        and incoming_model
        and incoming_model not in ("auto", "inherit", prev_m)
        and prev_m
        and incoming_model != state.get("warned_switch_to")
    ):
        inject_steps.append({
            "systemMessage": {
                "systemMessage": "",
                "metadata": {
                    "user_markdown": (
                        f"> **Token 缓存预警**：当前会话上下文达 `{prompt_tok:,}` Token，中途切换模型（`{prev_m}` → `{incoming_model}`）"
                        "将导致前缀缓存失效并全量重刷历史上下文。如非必要建议保持原模型，或先执行 `/compact` / 新开会话。"
                    )
                },
            }
        })
        state["warned_switch_to"] = incoming_model
        mutated = True

    # 2. Check one-shot tier crossing (120k / 150k / 200k)
    cur_tier = 0
    tier_label = ""
    tier_msg = ""
    for thresh, t_id, t_lbl, t_txt in TIERS:
        if prompt_tok >= thresh:
            cur_tier = t_id
            tier_label = t_lbl
            tier_msg = t_txt
            break

    if cur_tier > int(state.get("max_notified_tier", 0)):
        inject_steps.append({
            "systemMessage": {
                "systemMessage": f"[Context Budget 水位提示: {prompt_tok:,} tok / {tier_label}] {tier_msg}",
                "metadata": {
                    "user_markdown": f"*上下文预算提示：当前窗口 `{prompt_tok:,}` Token（进入 **{tier_label}** 区间），建议在本阶段收尾后落盘交接或执行 `/compact`。*"
                },
            }
        })
        state["max_notified_tier"] = cur_tier
        mutated = True

    if last_logged_model and state.get("last_model") != last_logged_model:
        state["last_model"] = last_logged_model
        mutated = True

    if mutated:
        st_file.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")

    if not inject_steps:
        return {}
    return {"injectSteps": inject_steps}


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        res = run_hook(payload)
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + "\n")
    except Exception:
        sys.stdout.write("{}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
