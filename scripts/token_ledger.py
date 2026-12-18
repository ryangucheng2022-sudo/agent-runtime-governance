#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
token_ledger.py — Antigravity Token 四本账（BUILD/RUN/MAINTAIN/GOVERN）与父子会话树聚合采集器

功能（只读零副作用）：
1. 统一解析 transcript_full.jsonl + conversations/*.db + conversation_summaries.db；
2. 严格按同一有效遥测集（input_tokens & output_tokens 均非 null）计算：
   - 分模型消耗（含 CHECKPOINT 归口透明列示，与请求级 JSONL 100% 对齐）
   - 非缓存输入 7 类去向严格守恒拆解（0 Token 误差；将 TTL / 副本失效显式标为 Inferred）
   - 上下文水位分段集中度（>8万 / >12万 / >15万 / >20万 / >30万 / >40万）
3. 父子会话树聚合（Root-Task Rollup）：将子 Agent 消耗自动归集至根业务任务，防止委派漏计；
4. 客观行为驱动的四本账分类：
   - BUILD    : 新建或大规模修改 ~/.gemini/config 下插件/技能/引擎代码，或执行知识蒸馏/资产建库
   - MAINTAIN : 业务运行中伴随少量 ~/.gemini/config 脚本/配置/映射修补（1~3 处 edit_file）
   - GOVERN   : 只读环境治理、架构审计、数仓质量体检、权限/契约/Token 审计
   - RUN      : 零修改 ~/.gemini/config 代码，纯调用既有能力完成业务核算、经营报告、问数或办公任务
5. 标记含无遥测槽位（custom-gemini-4-hydrogen-high）的会话为 PARTIAL_TELEMETRY，与 COMPLETE_TELEMETRY 分列统计。
"""
from __future__ import annotations

import argparse
import csv
import glob
import hashlib
import json
import os
import re
import sqlite3
import statistics
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

HOME = os.path.expanduser("~")
AGY_DIR = os.path.join(HOME, ".gemini", "antigravity")
CFG_DIR = os.path.join(HOME, ".gemini", "config")


def parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def recover_db_models(cid: str) -> tuple[dict[int, str], str | None]:
    dbp = os.path.join(AGY_DIR, "conversations", f"{cid}.db")
    step_to_model: dict[int, str] = {}
    default_model: str | None = None
    if not os.path.exists(dbp):
        return step_to_model, default_model
    try:
        conn = sqlite3.connect(f"file:{dbp}?mode=ro", uri=True)
        cur = conn.cursor()
        cur.execute("SELECT idx, data FROM gen_metadata")
        for _, blob in cur.fetchall():
            b = blob or b""
            m_found = None
            for pat in (
                b"gemini-4-carbon-high", b"gemini-4-carbon",
                b"custom-gemini-4-hydrogen-high", b"gemini-4-hydrogen-tiered-high",
                b"gemini-4-hydrogen-high", b"gemini-4-hydrogen-medium", b"gemini-4-hydrogen",
                b"gemini-4-neon-high", b"gemini-4-neon-medium", b"gemini-4-neon",
                b"gpt-6.2-astra", b"claude-opus-5-5-medium",
            ):
                if pat in b:
                    m_found = pat.decode("ascii")
                    break
            if not m_found and b"MODEL_PLACEHOLDER_M505" in b:
                m_found = "custom-gemini-4-hydrogen-high"
            if m_found:
                if default_model is None:
                    default_model = m_found
                if len(b) >= 2 and b[0] == 0x12:
                    plen = b[1]
                    pos = 2
                    end = min(2 + plen, len(b))
                    while pos < end:
                        val, shift = 0, 0
                        while pos < end:
                            byte = b[pos]
                            pos += 1
                            val |= (byte & 0x7F) << shift
                            if not (byte & 0x80):
                                break
                            shift += 7
                        step_to_model[val] = m_found
        conn.close()
    except Exception:
        pass
    return step_to_model, default_model


def load_summaries() -> dict[str, dict]:
    summaries: dict[str, dict] = {}
    sum_db = os.path.join(AGY_DIR, "conversation_summaries.db")
    if os.path.exists(sum_db):
        conn = sqlite3.connect(f"file:{sum_db}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT * FROM conversation_summaries")
        for row in cur.fetchall():
            summaries[row["conversation_id"]] = dict(row)
        conn.close()
    return summaries


def classify_ledger(
    cfg_writes: int,
    cfg_edits: int,
    ws_code_writes: int,
    skills_touched: set[str],
    cmds_joined: str,
    agent_name: str,
) -> str:
    """Objective action-based classification into BUILD / MAINTAIN / GOVERN / RUN."""
    total_cfg_mut = cfg_writes + cfg_edits
    if cfg_writes >= 1 or total_cfg_mut >= 4 or any(
        s in skills_touched for s in ("financial-knowledge-distillation", "asset-registry", "plugin", "migrate-agent-settings")
    ):
        return "BUILD"
    if 1 <= total_cfg_mut <= 3:
        return "MAINTAIN"
    if (
        any(s in skills_touched for s in ("ai-environment-governance", "bp-dm-data-quality-audit"))
        or "audit_global_env.py" in cmds_joined
        or "audit_global_env.py" in cmds_joined
        or agent_name in ("capability-auditor", "config-auditor", "knowledge-auditor", "permission-auditor", "verifier")
        or ("contract_demo.py" in cmds_joined and ws_code_writes > 0)
    ):
        return "GOVERN"
    return "RUN"


def collect_ledger(cutoff_iso: str | None = None, exclude_cids: set[str] | None = None) -> dict:
    exclude_cids = exclude_cids or set()
    cutoff_dt = parse_iso(cutoff_iso) if cutoff_iso else None
    summaries = load_summaries()

    # Check relative links to rules/AGENTS.md while scanning? No, keep ledger clean.
    brain_cids = sorted(
        os.path.basename(d)
        for d in glob.glob(os.path.join(AGY_DIR, "brain", "*"))
        if os.path.isdir(d) and os.path.basename(d) not in exclude_cids
    )

    trajectories: dict[str, dict] = {}
    inferred_parent: dict[str, str] = {}

    # Global strict conservation counters
    uncached_decomp = Counter()
    by_model = defaultdict(lambda: Counter())
    watermark_bins = {wm: Counter() for wm in (80_000, 120_000, 150_000, 200_000, 300_000, 400_000)}
    ts_min_global, ts_max_global = None, None

    for cid in brain_cids:
        full_p = os.path.join(AGY_DIR, "brain", cid, ".system_generated", "logs", "transcript_full.jsonl")
        comp_p = os.path.join(AGY_DIR, "brain", cid, ".system_generated", "logs", "transcript.jsonl")
        tp_file = full_p if os.path.exists(full_p) else comp_p
        if not os.path.exists(tp_file):
            continue

        rows = []
        with open(tp_file, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                if cutoff_dt:
                    r_dt = parse_iso(obj.get("created_at"))
                    if r_dt and r_dt > cutoff_dt:
                        continue
                rows.append(obj)
        if not rows:
            continue

        smeta = summaries.get(cid, {})
        agent_name = smeta.get("agent_name") or "coordinator"
        parent_cid = smeta.get("parent_conversation_id") or ""
        killed = bool(smeta.get("killed", 0))
        step_to_model, default_db_model = recover_db_models(cid)

        u_in_sum, cr_sum, out_sum = 0, 0, 0
        m_calls, unm_calls, cp_calls, tool_calls, err_cnt = 0, 0, 0, 0, 0
        peak_ctx, turn1_u_in = 0, 0
        models_used_set: set[str] = set()
        cfg_writes, cfg_edits, ws_code_writes = 0, 0, 0
        skills_touched: set[str] = set()
        cmds_list: list[str] = []

        prev_prompt = 0
        prev_pr_ts: datetime | None = None
        saw_cp = False
        pr_seen = 0
        t_min, t_max = None, None
        active_sec = 0.0
        prev_any_ts: datetime | None = None

        for idx_pos, st in enumerate(rows):
            tp = st.get("type", "")
            s_idx = st.get("step_index", idx_pos)
            ts = parse_iso(st.get("created_at"))
            if ts:
                if t_min is None or ts < t_min:
                    t_min = ts
                if t_max is None or ts > t_max:
                    t_max = ts
                if ts_min_global is None or ts < ts_min_global:
                    ts_min_global = ts
                if ts_max_global is None or ts > ts_max_global:
                    ts_max_global = ts
                if prev_any_ts is not None:
                    gap = (ts - prev_any_ts).total_seconds()
                    if tp == "USER_INPUT":
                        if 0 < gap <= 60:
                            active_sec += gap
                    elif 0 < gap <= 1800:
                        active_sec += gap
                prev_any_ts = ts

            if tp == "ERROR_MESSAGE" or st.get("error") or st.get("status") == "ERROR":
                err_cnt += 1

            # Check subagent child ID in GENERIC response of invoke_subagent
            if tp == "GENERIC":
                cont = st.get("content") or ""
                for m_sub in re.findall(r"conversationId[\"':\s]+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", cont):
                    if m_sub != cid:
                        inferred_parent[m_sub] = cid

            if tp in ("PLANNER_RESPONSE", "CHECKPOINT"):
                m_name = st.get("model") or step_to_model.get(s_idx) or default_db_model or "UNKNOWN_MODEL"
                if tp == "CHECKPOINT":
                    cp_calls += 1
                    saw_cp = True
                else:
                    pr_seen += 1

                for tc in st.get("tool_calls") or []:
                    tool_calls += 1
                    fn = tc.get("name") or tc.get("tool_name") or ""
                    args = tc.get("args") or tc.get("arguments") or {}
                    if isinstance(args, str):
                        try:
                            args = json.loads(args)
                        except Exception:
                            args = {}
                    if isinstance(args, dict):
                        p = str(args.get("Path") or "")
                        norm_p = os.path.expanduser(p) if p.startswith("~") else p
                        for m_sk in re.findall(r"/skills/([A-Za-z0-9_.@-]+)/", norm_p):
                            skills_touched.add(m_sk)
                        if fn == "write_file":
                            if norm_p.startswith(CFG_DIR):
                                cfg_writes += 1
                            elif norm_p.endswith(".py"):
                                ws_code_writes += 1
                        elif fn == "edit_file":
                            if norm_p.startswith(CFG_DIR):
                                cfg_edits += 1
                        elif fn == "run_command":
                            cmd = str(args.get("CommandLine") or "")
                            cmds_list.append(cmd[:200])
                            for m_sk in re.findall(r"/skills/([A-Za-z0-9_.@-]+)/", cmd):
                                skills_touched.add(m_sk)

                in_tok = st.get("input_tokens")
                cr_tok = st.get("cache_read_tokens")
                out_tok = st.get("output_tokens")
                # Strict conservation check: exact same predicate as 03 & 04!
                if in_tok is not None and out_tok is not None:
                    m_calls += 1
                    in_v = int(in_tok)
                    cr_v = int(cr_tok or 0)
                    out_v = int(out_tok)
                    prompt_v = in_v + cr_v
                    net_v = in_v + out_v
                    gross_v = prompt_v + out_v

                    u_in_sum += in_v
                    cr_sum += cr_v
                    out_sum += out_v
                    if prompt_v > peak_ctx:
                        peak_ctx = prompt_v

                    if tp == "PLANNER_RESPONSE" and turn1_u_in == 0:
                        turn1_u_in = in_v
                    models_used_set.add(m_name)
                    by_model[m_name]["calls"] += 1
                    if tp == "CHECKPOINT":
                        by_model[m_name]["checkpoint_calls"] += 1
                    by_model[m_name]["u_in"] += in_v
                    by_model[m_name]["cr"] += cr_v
                    by_model[m_name]["out"] += out_v
                    if prompt_v > by_model[m_name]["peak"]:
                        by_model[m_name]["peak"] = prompt_v

                    for wm in watermark_bins:
                        if prompt_v > wm:
                            watermark_bins[wm]["calls"] += 1
                            watermark_bins[wm]["net"] += net_v
                            watermark_bins[wm]["gross"] += gross_v

                    # Exact 7-way conservation decomposition of uncached_input_tokens
                    gap_s = (ts - prev_pr_ts).total_seconds() if (ts and prev_pr_ts) else 0.0
                    if tp == "CHECKPOINT":
                        uncached_decomp["7_checkpoint_compactor_input"] += in_v
                    elif pr_seen == 1 and prev_prompt == 0:
                        uncached_decomp["1_cold_start_turn1"] += in_v
                    elif saw_cp:
                        uncached_decomp["2_post_checkpoint_rebuild"] += in_v
                        saw_cp = False
                    elif prev_prompt > 20_000 and cr_v == 0:
                        if gap_s >= 300:
                            uncached_decomp["3_zero_cache_gt5m_inferred_ttl"] += in_v
                        else:
                            uncached_decomp["4_zero_cache_lt5m_inferred_switch_or_replica"] += in_v
                    elif prev_prompt > 25_000 and cr_v < 0.7 * prev_prompt:
                        rebill = min(in_v, max(0, prev_prompt - cr_v))
                        uncached_decomp["5_partial_prefix_invalidation"] += rebill
                        uncached_decomp["6_pure_incremental_new_input"] += (in_v - rebill)
                    else:
                        uncached_decomp["6_pure_incremental_new_input"] += in_v

                    if tp != "CHECKPOINT":
                        prev_prompt = prompt_v
                else:
                    unm_calls += 1
                    by_model[m_name]["unmeasured_calls"] += 1

                if ts and tp != "CHECKPOINT":
                    prev_pr_ts = ts

        ledger_type = classify_ledger(
            cfg_writes, cfg_edits, ws_code_writes, skills_touched, " ".join(cmds_list), agent_name
        )
        last_st = rows[-1].get("status", "")
        if killed:
            end_state = "ABORTED_KILLED"
        elif last_st == "ERROR" or rows[-1].get("type") == "ERROR_MESSAGE":
            end_state = "TERMINATED_WITH_ERROR"
        elif (pr_seen + cp_calls) == 0:
            end_state = "EMPTY_SESSION"
        else:
            end_state = "SESSION_COMPLETED"  # Explicitly named session completion, NOT business QA approval!

        tel_completeness = (
            "COMPLETE" if (m_calls > 0 and unm_calls == 0)
            else ("PARTIAL_CUSTOM_SLOT" if m_calls > 0 else "UNMEASURED_ONLY")
        )

        trajectories[cid] = {
            "task_id": cid,
            "parent_task_id": parent_cid,
            "agent_name": agent_name,
            "ledger_type": ledger_type,
            "telemetry_completeness": tel_completeness,
            "session_end_state": end_state,
            "cfg_writes": cfg_writes,
            "cfg_edits": cfg_edits,
            "model_calls": pr_seen + cp_calls,
            "measured_calls": m_calls,
            "unmeasured_calls": unm_calls,
            "checkpoint_calls": cp_calls,
            "tool_calls": tool_calls,
            "error_events": err_cnt,
            "u_in": u_in_sum,
            "cr": cr_sum,
            "cache_hit_rate": round(cr_sum / max(1, u_in_sum + cr_sum), 4),
            "out": out_sum,
            "net": u_in_sum + out_sum,
            "gross": u_in_sum + cr_sum + out_sum,
            "peak_ctx": peak_ctx,
            "turn1_u_in": turn1_u_in,
            "models_used": sorted(models_used_set),
            "active_sec": round(active_sec, 1),
            "first_ts": t_min.isoformat() if t_min else "",
            "last_ts": t_max.isoformat() if t_max else "",
        }

    # Resolve parent-child trees (Root-Task Rollup)
    for cid, tr in trajectories.items():
        if not tr["parent_task_id"] and cid in inferred_parent:
            tr["parent_task_id"] = inferred_parent[cid]

    def find_root(c: str) -> str:
        seen = {c}
        cur = c
        while trajectories.get(cur, {}).get("parent_task_id"):
            nxt = trajectories[cur]["parent_task_id"]
            if nxt not in trajectories or nxt in seen:
                break
            seen.add(nxt)
            cur = nxt
        return cur

    children_by_root: dict[str, list[str]] = defaultdict(list)
    for cid in trajectories:
        rt = find_root(cid)
        trajectories[cid]["root_task_id"] = rt
        if rt != cid:
            children_by_root[rt].append(cid)

    root_rollups = []
    for cid, tr in trajectories.items():
        if tr["root_task_id"] != cid:
            continue
        desc = children_by_root.get(cid, [])
        fam = [tr] + [trajectories[d] for d in desc]
        # Ledger priority if mixed in tree: BUILD > MAINTAIN > GOVERN > RUN
        l_prio = {"BUILD": 4, "MAINTAIN": 3, "GOVERN": 2, "RUN": 1}
        dom_ledger = max((x["ledger_type"] for x in fam), key=lambda k: l_prio[k])
        has_unm = any(x["unmeasured_calls"] > 0 for x in fam)
        has_m = any(x["measured_calls"] > 0 for x in fam)
        root_rollups.append({
            "root_task_id": cid,
            "child_subagent_count": len(desc),
            "subagents_used": ";".join(sorted(set(trajectories[d]["agent_name"] for d in desc))) if desc else "NONE",
            "ledger_type": dom_ledger,
            "telemetry_completeness": "PARTIAL_CUSTOM_SLOT" if (has_unm and has_m) else ("COMPLETE" if has_m else "UNMEASURED_ONLY"),
            "session_end_state": tr["session_end_state"],
            "own_net_tokens": tr["net"],
            "children_net_tokens": sum(trajectories[d]["net"] for d in desc),
            "rollup_u_in": sum(x["u_in"] for x in fam),
            "rollup_cr": sum(x["cr"] for x in fam),
            "rollup_out": sum(x["out"] for x in fam),
            "rollup_net": sum(x["net"] for x in fam),
            "rollup_gross": sum(x["gross"] for x in fam),
            "max_tree_peak_ctx": max(x["peak_ctx"] for x in fam),
            "rollup_model_calls": sum(x["model_calls"] for x in fam),
            "rollup_measured_calls": sum(x["measured_calls"] for x in fam),
            "rollup_unmeasured_calls": sum(x["unmeasured_calls"] for x in fam),
            "rollup_tool_calls": sum(x["tool_calls"] for x in fam),
            "rollup_active_sec": round(sum(x["active_sec"] for x in fam), 1),
        })

    window_days = round((ts_max_global - ts_min_global).total_seconds() / 86400.0, 2) if (ts_min_global and ts_max_global) else 0.0

    return {
        "window_start": ts_min_global.isoformat() if ts_min_global else None,
        "window_end": ts_max_global.isoformat() if ts_max_global else None,
        "window_days": window_days,
        "trajectory_count": len(trajectories),
        "root_task_count": len(root_rollups),
        "child_trajectory_count": len(trajectories) - len(root_rollups),
        "uncached_decomp": dict(uncached_decomp),
        "by_model": {k: dict(v) for k, v in by_model.items()},
        "watermark_bins": {str(k): dict(v) for k, v in watermark_bins.items()},
        "trajectories": list(trajectories.values()),
        "root_rollups": root_rollups,
    }


def get_git_freeze_info() -> list[dict]:
    info = []
    plugins_dir = os.path.join(CFG_DIR, "plugins")
    if not os.path.isdir(plugins_dir):
        return info
    for p in sorted(os.listdir(plugins_dir)):
        gp = os.path.join(plugins_dir, p)
        if not os.path.isdir(gp) or not os.path.isdir(os.path.join(gp, ".git")):
            continue
        sha = subprocess.run(["git", "-C", gp, "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
        dirty = len([x for x in subprocess.run(["git", "-C", gp, "status", "--porcelain"], capture_output=True, text=True).stdout.splitlines() if x.strip()])
        pjson = os.path.join(gp, "plugin.json")
        ver = json.loads(open(pjson, encoding="utf-8").read()).get("version", "unknown") if os.path.exists(pjson) else "unknown"
        info.append({"plugin": p, "version": ver, "git_head": sha, "dirty_files": dirty})
    return info


def main() -> int:
    ap = argparse.ArgumentParser(description="Antigravity Token 四本账与父子会话树聚合采集器")
    ap.add_argument("--cutoff", default="NONE", help="可选统计截止 ISO 时间（默认 NONE 统计全量历史）")
    ap.add_argument("--exclude-cid", action="append", default=[], help="排除的会话ID")
    ap.add_argument("--export-dir", help="导出修正账本 CSV 与摘要 JSON 的目录")
    ap.add_argument("--cids", help="逗号分隔的指定会话 ID 列表，用于 A/B 成对采集")
    ap.add_argument("--ab-report", action="store_true", help="输出指定 --cids 的六维 A/B 实测对照 JSON")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    args = ap.parse_args()

    cutoff = None if (args.cutoff == "NONE" or args.cids) else args.cutoff
    data = collect_ledger(cutoff_iso=cutoff, exclude_cids=set(args.exclude_cid))
    data["git_baseline"] = get_git_freeze_info()

    if args.cids:
        req_cids = [c.strip() for c in args.cids.split(",") if c.strip()]
        tr_map = {t["task_id"]: t for t in data["trajectories"]}
        rr_map = {r["root_task_id"]: r for r in data["root_rollups"]}
        selected = []
        for cid in req_cids:
            tr = tr_map.get(cid)
            rr = rr_map.get(cid)
            selected.append({
                "cid": cid,
                "found": tr is not None,
                "trajectory": tr,
                "root_rollup": rr,
            })
        out_ab = {"cids": req_cids, "sessions": selected}
        if args.ab_report or args.json:
            print(json.dumps(out_ab, ensure_ascii=False, indent=2))
        else:
            for item in selected:
                t = item["trajectory"] or {}
                print(
                    f"{item['cid']} | agent={t.get('agent_name')} | net={t.get('net', 0):,} | "
                    f"u_in={t.get('u_in', 0):,} | cr={t.get('cr', 0):,} ({t.get('cache_hit_rate', 0):.1%}) | "
                    f"out={t.get('out', 0):,} | peak={t.get('peak_ctx', 0):,} | turn1={t.get('turn1_u_in', 0):,} | "
                    f"calls={t.get('model_calls', 0)}/{t.get('tool_calls', 0)} | sec={t.get('active_sec', 0)}"
                )
        return 0

    tot_u_in = sum(t["u_in"] for t in data["trajectories"])
    tot_cr = sum(t["cr"] for t in data["trajectories"])
    tot_out = sum(t["out"] for t in data["trajectories"])
    tot_net = tot_u_in + tot_out
    tot_gross = tot_u_in + tot_cr + tot_out
    decomp_sum = sum(data["uncached_decomp"].values())
    rollup_net_sum = sum(r["rollup_net"] for r in data["root_rollups"])

    assert decomp_sum == tot_u_in, f"Uncached decomp mismatch: {decomp_sum} != {tot_u_in}"
    assert rollup_net_sum == tot_net, f"Root rollup mismatch: {rollup_net_sum} != {tot_net}"

    if args.export_dir:
        os.makedirs(args.export_dir, exist_ok=True)
        csv_p = os.path.join(args.export_dir, "01b_ROOT_TASK_FOUR_LEDGER.csv")
        rows_sorted = sorted(data["root_rollups"], key=lambda x: -x["rollup_net"])
        with open(csv_p, "w", encoding="utf-8-sig", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows_sorted[0].keys()))
            w.writeheader()
            w.writerows(rows_sorted)
        with open(os.path.join(args.export_dir, "ledger_reconciled_summary.json"), "w", encoding="utf-8") as fh:
            out_s = {k: v for k, v in data.items() if k not in ("trajectories", "root_rollups")}
            # Add 4-ledger summary
            l_agg = defaultdict(lambda: Counter())
            for r in data["root_rollups"]:
                lt = r["ledger_type"]
                l_agg[lt]["root_tasks"] += 1
                l_agg[lt]["child_tasks"] += r["child_subagent_count"]
                l_agg[lt]["calls"] += r["rollup_model_calls"]
                l_agg[lt]["u_in"] += r["rollup_u_in"]
                l_agg[lt]["cr"] += r["rollup_cr"]
                l_agg[lt]["out"] += r["rollup_out"]
                l_agg[lt]["net"] += r["rollup_net"]
                l_agg[lt]["gross"] += r["rollup_gross"]
                if r["telemetry_completeness"] == "COMPLETE" and r["rollup_net"] > 0:
                    l_agg[lt]["complete_tasks"] += 1
            out_s["four_ledgers"] = {k: dict(v) for k, v in l_agg.items()}
            # Top 10 trajectories exact sum
            tr_sorted = sorted(data["trajectories"], key=lambda x: -x["net"])
            out_s["top10_trajectory_net_sum"] = sum(x["net"] for x in tr_sorted[:10])
            out_s["top10_root_rollup_net_sum"] = sum(x["rollup_net"] for x in rows_sorted[:10])
            json.dump(out_s, fh, ensure_ascii=False, indent=2)

    if args.json:
        print(json.dumps({k: v for k, v in data.items() if k not in ("trajectories", "root_rollups")}, ensure_ascii=False, indent=2))
    else:
        print(f"Window: {data['window_start']} -> {data['window_end']} ({data['window_days']} days)")
        print(f"Trajectories: {data['trajectory_count']} | Root Tasks: {data['root_task_count']} | Child Subagents: {data['child_trajectory_count']}")
        print(f"Conservation Check [PASS]: u_in={tot_u_in:,} == decomp_sum={decomp_sum:,} | net={tot_net:,} == rollup_net={rollup_net_sum:,}")
        print("\n=== FOUR LEDGERS (ROOT-TASK ROLLUP) ===")
        for lt in ("BUILD", "RUN", "MAINTAIN", "GOVERN"):
            rs = [r for r in data["root_rollups"] if r["ledger_type"] == lt]
            comp_nets = [r["rollup_net"] for r in rs if r["telemetry_completeness"] == "COMPLETE" and r["rollup_net"] > 0]
            s_net = sum(r["rollup_net"] for r in rs)
            s_gross = sum(r["rollup_gross"] for r in rs)
            med = int(statistics.median(comp_nets)) if comp_nets else 0
            print(
                f"  {lt:10s} | root_tasks={len(rs):2d} (+{sum(r['child_subagent_count'] for r in rs):2d} child) | "
                f"calls={sum(r['rollup_model_calls'] for r in rs):4d} | net={s_net:11,d} ({s_net/max(1,tot_net):5.1%}) | "
                f"median_clean_net={med:9,d} | gross={s_gross:13,d}"
            )
        print("\n=== STRICT CONSERVATION 7-WAY UNCACHED INPUT DECOMPOSITION ===")
        for k, v in sorted(data["uncached_decomp"].items()):
            print(f"  {k:46s}: {v:12,d} ({v/max(1,tot_u_in):6.2%})")
        print("\n=== GIT BASELINE FINGERPRINT ===")
        for g in data["git_baseline"]:
            print(" ", g)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
