#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
context_probe.py — 统一轻量只读工程探针 CLI（替代临时内联 Python 与 >25KB 盲读）

子命令：
  1. excel <file> [--sheet S] [--sample-rows 3] [--formulas]
     输出 Sheet 清单、行列规模、表头样例、裸 XLOOKUP 与公式错误统计（#REF!/#DIV/0!/#VALUE!/#NAME?）
  2. json  <file> [--max-keys 25]
     输出顶层结构、记录数、字段类型与数值列（count/sum/min/max）摘要，零原始明细刷屏
  3. kb    <query> [--domain all|dw|metric|doubt|mapping|terms] [--limit 6]
     按键/关键词毫秒级检索数仓 Schema(466KB)、01-04字典、指标字典、疑点台账、费用映射(124KB)与术语口径
  4. pbip  <project_dir>
     提取 Power BI PBIP/TMDL/PBIR 工程的表、关系、DAX 度量值行号索引与页面视觉统计
  5. context [--cid CONVERSATION_ID]
     读取当前会话实时上下文水位（8万/12万/15万/20万分级策略）与缓存命中率
  6. profile {status|ops|dev}
     查看或一键切换「经营精简模式(ops)」与「全量研发模式(dev)」外部插件配置（自动备份 config.json）
  7. transcript [--cid CONVERSATION_ID] [--full] [--from-line N] [--to-line M] [--only {all,errors,tools,subagents,large,high-water}]
     按行号切片提取会话事件时间线、报错、大块输出、切模、子代理派发与重复调用签名（带 path:line 证据引用）
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import shutil
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

HOME = Path.home()
CFG_DIR = HOME / ".gemini" / "config"
AGY_DIR = HOME / ".gemini" / "antigravity"
PLUGINS_DIR = CFG_DIR / "plugins"
SKILLS_DIR = CFG_DIR / "skills"

DEV_EXTERNAL_PLUGINS = (
    "gemini-api",
    "chrome-devtools-plugin",
    "google-antigravity-sdk",
    "google-developer-knowledge",
)
EXCEL_ERR_TOKENS = ("#REF!", "#DIV/0!", "#VALUE!", "#NAME?", "#N/A", "#NUM!", "#NULL!")


def cmd_excel(args: argparse.Namespace) -> int:
    fpath = Path(args.file).expanduser().resolve()
    if not fpath.is_file():
        sys.stderr.write(f"[ERROR] Excel 文件不存在: {fpath}\n")
        return 2
    try:
        import openpyxl
    except ImportError:
        sys.stderr.write("[ERROR] 当前 Python 环境缺少 openpyxl\n")
        return 2

    wb_val = openpyxl.load_workbook(fpath, read_only=True, data_only=True)
    wb_fml = openpyxl.load_workbook(fpath, read_only=True, data_only=False) if args.formulas else None

    target_sheets = [args.sheet] if args.sheet else wb_val.sheetnames
    sheets_out: list[dict[str, Any]] = []

    for sname in target_sheets:
        if sname not in wb_val.sheetnames:
            continue
        ws_v = wb_val[sname]
        headers: list[list[str]] = []
        err_counts: Counter[str] = Counter()
        err_locs: list[str] = []
        non_empty_rows = 0

        for r_idx, row in enumerate(ws_v.iter_rows(values_only=True), 1):
            if any(v is not None and str(v).strip() != "" for v in row):
                non_empty_rows += 1
                if len(headers) < args.sample_rows:
                    trimmed = [str(v).strip()[:40] if v is not None else "" for v in row[:20]]
                    while trimmed and trimmed[-1] == "":
                        trimmed.pop()
                    headers.append(trimmed)
            if r_idx <= 20000:
                for c_idx, v in enumerate(row, 1):
                    if isinstance(v, str) and v in EXCEL_ERR_TOKENS:
                        err_counts[v] += 1
                        if len(err_locs) < 8:
                            err_locs.append(f"R{r_idx}C{c_idx}:{v}")

        fml_info = None
        if wb_fml is not None:
            ws_f = wb_fml[sname]
            fml_cnt = 0
            xlookup_cnt = 0
            for r_idx, row in enumerate(ws_f.iter_rows(values_only=True), 1):
                if r_idx > 20000:
                    break
                for v in row:
                    if isinstance(v, str) and v.startswith("="):
                        fml_cnt += 1
                        if "XLOOKUP" in v.upper():
                            xlookup_cnt += 1
            fml_info = {"formula_cells": fml_cnt, "naked_xlookup_cells": xlookup_cnt}

        s_entry: dict[str, Any] = {
            "sheet": sname,
            "state": ws_v.sheet_state,
            "max_row": ws_v.max_row,
            "max_col": ws_v.max_column,
            "non_empty_rows": non_empty_rows,
            "sample_headers": headers,
            "formula_value_errors": dict(err_counts),
        }
        if err_locs:
            s_entry["error_sample_coords"] = err_locs
        if fml_info is not None:
            s_entry.update(fml_info)
        sheets_out.append(s_entry)

    wb_val.close()
    if wb_fml is not None:
        wb_fml.close()

    out = {
        "file": fpath.name,
        "size_bytes": fpath.stat().st_size,
        "sheet_count": len(sheets_out),
        "sheets": sheets_out,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _summarize_list_of_dicts(items: list[dict], max_keys: int) -> dict[str, Any]:
    key_types: dict[str, Counter[str]] = {}
    num_stats: dict[str, list[float]] = {}
    sample = items[:5000]
    for row in sample:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            key_types.setdefault(k, Counter())[type(v).__name__] += 1
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                num_stats.setdefault(k, []).append(float(v))

    fields = {}
    for idx, (k, tc) in enumerate(key_types.items()):
        if idx >= max_keys:
            break
        entry: dict[str, Any] = {"types": dict(tc)}
        if k in num_stats and num_stats[k]:
            vals = num_stats[k]
            entry["numeric"] = {
                "count": len(vals),
                "sum": round(sum(vals), 4),
                "min": round(min(vals), 4),
                "max": round(max(vals), 4),
            }
        fields[k] = entry
    return {"sampled_records": len(sample), "total_fields": len(key_types), "fields": fields}


def cmd_json(args: argparse.Namespace) -> int:
    fpath = Path(args.file).expanduser().resolve()
    if not fpath.is_file():
        sys.stderr.write(f"[ERROR] JSON 文件不存在: {fpath}\n")
        return 2
    data = json.loads(fpath.read_text(encoding="utf-8"))
    out: dict[str, Any] = {"file": fpath.name, "size_bytes": fpath.stat().st_size, "root_type": type(data).__name__}

    if isinstance(data, list):
        out["record_count"] = len(data)
        if data and isinstance(data[0], dict):
            out["schema_summary"] = _summarize_list_of_dicts(data, args.max_keys)
        else:
            out["item_types"] = dict(Counter(type(x).__name__ for x in data[:1000]))
    elif isinstance(data, dict):
        out["top_key_count"] = len(data)
        top_summary = {}
        for idx, (k, v) in enumerate(data.items()):
            if args.key_filter and not re.search(args.key_filter, str(k), re.I):
                continue
            if idx >= args.max_keys and not args.key_filter:
                break
            if isinstance(v, list):
                sub: dict[str, Any] = {"type": "list", "len": len(v)}
                if v and isinstance(v[0], dict):
                    sub["item_keys"] = list(v[0].keys())[:15]
                top_summary[k] = sub
            elif isinstance(v, dict):
                top_summary[k] = {"type": "dict", "len": len(v), "sample_keys": list(v.keys())[:15]}
            else:
                top_summary[k] = {"type": type(v).__name__, "preview": str(v)[:80]}
        out["keys"] = top_summary
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def _search_markdown_sections(md_path: Path, q_low: str, limit: int) -> list[dict[str, Any]]:
    if not md_path.is_file():
        return []
    lines = md_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    sections: list[tuple[int, int, str, str]] = []
    cur_start = 1
    cur_title = md_path.name
    buf: list[str] = []
    for idx, ln in enumerate(lines, 1):
        if ln.startswith(("# ", "## ", "### ")):
            if buf:
                sections.append((cur_start, idx - 1, cur_title, "\n".join(buf)))
            cur_start = idx
            cur_title = ln.strip()
            buf = [ln]
        else:
            buf.append(ln)
    if buf:
        sections.append((cur_start, len(lines), cur_title, "\n".join(buf)))

    hits = []
    for s_ln, e_ln, title, body in sections:
        if q_low in title.lower() or q_low in body.lower():
            snippet = body[:650] + ("..." if len(body) > 650 else "")
            hits.append({
                "source": f"{md_path.name}#L{s_ln}-L{e_ln}",
                "heading": title,
                "excerpt": snippet,
            })
            if len(hits) >= limit:
                break
    return hits


def cmd_kb(args: argparse.Namespace) -> int:
    q = args.query.strip()
    q_low = q.lower()
    dom = args.domain
    limit = args.limit
    results: list[dict[str, Any]] = []

    raw_kb = getattr(args, "kb_dir", None) or os.environ.get("AGENT_KB_DIR") or str(Path.cwd() / "references")
    kb_root = Path(raw_kb).expanduser().resolve()

    # 1. Optional schema.json
    if dom in ("all", "dw") and kb_root.is_dir():
        schema_json = kb_root / "schema.json"
        if schema_json.is_file():
            sdata = json.loads(schema_json.read_text(encoding="utf-8"))
            tables = sdata.get("tables") if isinstance(sdata, dict) and "tables" in sdata else sdata
            if isinstance(tables, dict):
                for tname, tinfo in tables.items():
                    if q_low in tname.lower() or q_low in json.dumps(tinfo, ensure_ascii=False).lower():
                        cols = tinfo.get("columns", tinfo) if isinstance(tinfo, dict) else tinfo
                        col_preview = cols[:25] if isinstance(cols, list) else (list(cols.keys())[:25] if isinstance(cols, dict) else str(cols)[:400])
                        results.append({"domain": "dw_schema", "table": tname, "columns_preview": col_preview})
                        if len(results) >= limit:
                            break
            elif isinstance(tables, list):
                for tinfo in tables:
                    tstr = json.dumps(tinfo, ensure_ascii=False)
                    if q_low in tstr.lower():
                        results.append({"domain": "dw_schema", "match": json.loads(tstr[:900]) if len(tstr) < 900 else tstr[:650] + "..."})
                        if len(results) >= limit:
                            break

    # 2. Markdown references under kb_root
    if dom in ("all", "dw", "metric", "doubt", "terms") and kb_root.is_dir():
        for md_f in sorted(kb_root.rglob("*.md")):
            results.extend(_search_markdown_sections(md_f, q_low, max(1, limit - len(results))))
            if len(results) >= limit * 2:
                break

    # 3. Optional mappings.json
    exp_map_path = kb_root / "mappings.json"
    if dom in ("all", "mapping") and exp_map_path.is_file():
        mdata = json.loads(exp_map_path.read_text(encoding="utf-8"))
        m_hits = []
        if isinstance(mdata, dict):
            for top_k, top_v in mdata.items():
                if isinstance(top_v, dict):
                    for sub_k, sub_v in top_v.items():
                        blob = f"{sub_k} {json.dumps(sub_v, ensure_ascii=False)}"
                        if q_low in blob.lower():
                            m_hits.append({"section": top_k, "key": sub_k, "value": sub_v})
                            if len(m_hits) >= limit:
                                break
                elif isinstance(top_v, list):
                    for item in top_v:
                        blob = json.dumps(item, ensure_ascii=False)
                        if q_low in blob.lower():
                            m_hits.append({"section": top_k, "item": item})
                            if len(m_hits) >= limit:
                                break
                if len(m_hits) >= limit:
                    break
        if m_hits:
            results.append({"domain": "mappings", "source": str(exp_map_path.name), "matches": m_hits})

    print(json.dumps({"query": q, "domain": dom, "kb_dir": str(kb_root), "hit_count": len(results[:limit * 2]), "results": results[:limit * 2]}, ensure_ascii=False, indent=2))
    return 0


def cmd_pbip(args: argparse.Namespace) -> int:
    proot = Path(args.project_dir).expanduser().resolve()
    if not proot.exists():
        sys.stderr.write(f"[ERROR] PBIP 路径不存在: {proot}\n")
        return 2
    base_dir = proot.parent if proot.is_file() else proot

    tmdl_tables = []
    measures = []
    rel_count = 0

    for tmdl in sorted(base_dir.rglob("*.tmdl")):
        lines = tmdl.read_text(encoding="utf-8", errors="ignore").splitlines()
        rel_p = str(tmdl.relative_to(base_dir))
        if tmdl.name == "relationships.tmdl":
            rel_count += sum(1 for ln in lines if ln.strip().startswith("relationship "))
            continue
        for idx, ln in enumerate(lines, 1):
            st = ln.strip()
            if st.startswith("table "):
                tmdl_tables.append({"table": st[6:].strip().strip("'"), "file": rel_p, "line": idx})
            elif st.startswith("measure "):
                m_head = st[8:].split("=", 1)[0].strip().strip("'")
                measures.append({"measure": m_head, "file": rel_p, "line": idx})

    pages = []
    for pjson in sorted(base_dir.rglob("page.json")):
        try:
            pdata = json.loads(pjson.read_text(encoding="utf-8"))
            vis_cnt = len(list(pjson.parent.glob("visuals/*/visual.json")))
            pages.append({
                "page_id": pjson.parent.name,
                "display_name": pdata.get("displayName", ""),
                "visual_count": vis_cnt,
                "path": str(pjson.relative_to(base_dir)),
            })
        except Exception:
            pass

    flt = (getattr(args, "filter", None) or "").strip().lower()
    summary_only = bool(getattr(args, "summary", False))

    if flt:
        tmdl_tables_out = [t for t in tmdl_tables if flt in t["table"].lower() or flt in t["file"].lower()]
        measures_out = [m for m in measures if flt in m["measure"].lower() or flt in m["file"].lower()]
        pages_out = [p for p in pages if flt in p["display_name"].lower() or flt in p["page_id"].lower()]
    else:
        tmdl_tables_out = tmdl_tables[:40]
        measures_out = [] if summary_only else measures[:60]
        pages_out = pages

    out = {
        "project_dir": str(base_dir),
        "table_count": len(tmdl_tables),
        "relationship_count": rel_count,
        "measure_count": len(measures),
        "page_count": len(pages),
        "tables": tmdl_tables_out,
        "measures": measures_out,
        "pages": pages_out,
    }
    if flt:
        out["filter"] = args.filter
    if summary_only:
        out["summary_only"] = True
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def classify_watermark(prompt_tokens: int) -> tuple[str, str]:
    if prompt_tokens <= 50_000:
        return "NORMAL (<5万)", "正常执行"
    if prompt_tokens <= 80_000:
        return "WATCH (5万-8万)", "控制工具返回规模，优先使用 context_probe 摘要替代整文件读取"
    if prompt_tokens <= 120_000:
        return "WARN (8万-12万)", "预警：禁止中途切换模型；评估当前阶段结束后的状态落盘收敛条件"
    if prompt_tokens <= 150_000:
        return "HIGH_RISK (12万-15万)", "高风险：完成当前子步骤后优先落盘交接 JSON，通过 Specialist 子 Agent 或提示 /compact 承接下一阶段"
    if prompt_tokens <= 200_000:
        return "STRICT_CONTROL (15万-20万)", "重点管控：原则上不再在本会话开启新的独立业务阶段"
    return "ANOMALY_REVIEW (>20万)", "异常审查：单次缓存失效将损失 >20万 Token，强烈建议落盘交接并在独立新上下文继续"


def cmd_context(args: argparse.Namespace) -> int:
    cid = args.cid or os.environ.get("ANTIGRAVITY_CONVERSATION_ID")
    if not cid:
        sys.stderr.write("[ERROR] 未提供 --cid 且当前环境无 ANTIGRAVITY_CONVERSATION_ID\n")
        return 2
    tpath = AGY_DIR / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
    if not tpath.is_file():
        print(json.dumps({"conversation_id": cid, "status": "NO_TRANSCRIPT_YET"}, ensure_ascii=False))
        return 0

    last_pr = None
    u_sum, cr_sum, out_sum, pr_cnt = 0, 0, 0, 0
    with open(tpath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if obj.get("type") in ("PLANNER_RESPONSE", "CHECKPOINT") and obj.get("input_tokens") is not None:
                pr_cnt += 1
                u_sum += int(obj.get("input_tokens") or 0)
                cr_sum += int(obj.get("cache_read_tokens") or 0)
                out_sum += int(obj.get("output_tokens") or 0)
                if obj.get("type") == "PLANNER_RESPONSE":
                    last_pr = obj

    cur_prompt = int((last_pr.get("input_tokens") or 0) + (last_pr.get("cache_read_tokens") or 0)) if last_pr else 0
    tier, advice = classify_watermark(cur_prompt)
    out = {
        "conversation_id": cid,
        "measured_requests": pr_cnt,
        "current_model": last_pr.get("model") if last_pr else None,
        "current_prompt_tokens": cur_prompt,
        "watermark_tier": tier,
        "recommended_action": advice,
        "cumulative_net_tokens": u_sum + out_sum,
        "cumulative_cache_hit_rate": round(cr_sum / max(1, u_sum + cr_sum), 4),
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_profile(args: argparse.Namespace) -> int:
    cfg_path = CFG_DIR / "config.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
    pmap = cfg.setdefault("plugins", {})

    if args.mode in ("ops", "dev"):
        enable_flag = (args.mode == "dev")
        bak_dir = CFG_DIR / ".backups"
        bak_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        shutil.copy2(cfg_path, bak_dir / f"config.json.{ts}_{args.mode}.bak")
        for dp in DEV_EXTERNAL_PLUGINS:
            pmap.setdefault(dp, {})["enabled"] = enable_flag
        cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    enabled_list, disabled_list = [], []
    for pdir in sorted(PLUGINS_DIR.iterdir()) if PLUGINS_DIR.is_dir() else []:
        if not pdir.is_dir() or pdir.name.startswith("."):
            continue
        st = pmap.get(pdir.name, {})
        if isinstance(st, dict) and st.get("enabled") is False:
            disabled_list.append(pdir.name)
        else:
            enabled_list.append(pdir.name)

    cur_profile = "ops (精简模式)" if all(dp in disabled_list for dp in DEV_EXTERNAL_PLUGINS) else "dev (全量研发模式)"
    print(json.dumps({
        "active_profile": cur_profile,
        "enabled_plugins_count": len(enabled_list),
        "enabled_plugins": enabled_list,
        "disabled_plugins": disabled_list,
    }, ensure_ascii=False, indent=2))
    return 0


TRANSCRIPT_ERR_RE = re.compile(
    r"(Command exited with code [1-9]|Traceback \(most recent call last\)|\[ERROR\]|\[FAIL\])"
)
SUBAGENT_TOOL_NAMES = {"invoke_subagent", "send_message", "swarm", "manage_subagents"}


def _parse_tool_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str):
        s = raw_args.strip()
        if s.startswith("{"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass
        return {"_raw": s[:80]}
    return {}


def _compact_str(val: Any, max_len: int = 160) -> str:
    s = re.sub(r"\s+", " ", str(val or "")).strip()
    if len(s) > max_len:
        return s[: max_len - 3] + "..."
    return s


def cmd_transcript(args: argparse.Namespace) -> int:
    cid = args.cid or os.environ.get("ANTIGRAVITY_CONVERSATION_ID")
    if not cid:
        sys.stderr.write("[ERROR] 未提供 --cid 且当前环境无 ANTIGRAVITY_CONVERSATION_ID\n")
        return 2

    logs_dir = AGY_DIR / "brain" / cid / ".system_generated" / "logs"
    primary_name = "transcript_full.jsonl" if args.full else "transcript.jsonl"
    tpath = logs_dir / primary_name
    if not tpath.is_file() and not args.full:
        fallback = logs_dir / "transcript_full.jsonl"
        if fallback.is_file():
            tpath = fallback
    if not tpath.is_file():
        print(json.dumps({"conversation_id": cid, "status": "NO_TRANSCRIPT_FOUND"}, ensure_ascii=False))
        return 0

    from_line = args.from_line or 1
    to_line = args.to_line

    total_lines = 0
    scanned_lines = 0
    malformed_lines = 0
    event_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    tool_call_counts: Counter[str] = Counter()
    sig_cites: dict[str, list[str]] = {}

    peak_prompt_tokens = 0
    peak_cite: str | None = None
    prev_model: str | None = None
    model_switches: list[dict[str, Any]] = []
    subagents_dispatched: list[dict[str, Any]] = []
    error_event_count = 0
    large_output_count = 0
    events: list[dict[str, Any]] = []

    tname = tpath.name
    with open(tpath, "r", encoding="utf-8", errors="replace") as fh:
        for line_no, raw_line in enumerate(fh, 1):
            total_lines = line_no
            if line_no < from_line:
                continue
            if to_line is not None and line_no > to_line:
                continue
            scanned_lines += 1
            raw_stripped = raw_line.strip()
            if not raw_stripped:
                continue
            try:
                obj = json.loads(raw_stripped)
            except Exception:
                malformed_lines += 1
                continue
            if not isinstance(obj, dict):
                malformed_lines += 1
                continue

            cite = f"{tname}:{line_no}"
            ev_type = str(obj.get("type") or "UNKNOWN")
            ev_status = str(obj.get("status") or "")
            step_idx = obj.get("step_index")
            created_at = obj.get("created_at")
            line_bytes = len(raw_line.encode("utf-8", errors="ignore"))

            event_counts[ev_type] += 1
            if ev_status:
                status_counts[ev_status] += 1

            content_str = str(obj.get("content") or "")
            trunc_fields = obj.get("truncated_fields") or []
            is_large = line_bytes >= args.large_bytes or bool(trunc_fields)
            if is_large:
                large_output_count += 1

            is_err = ev_status in ("ERROR", "INVALID") or (
                ev_type == "GENERIC" and bool(TRANSCRIPT_ERR_RE.search(content_str))
            )
            if is_err:
                error_event_count += 1

            prompt_tokens: int | None = None
            cache_hit_rate: float | None = None
            switched_here = False
            cur_model = obj.get("model")

            if ev_type in ("PLANNER_RESPONSE", "CHECKPOINT") and obj.get("input_tokens") is not None:
                in_tok = int(obj.get("input_tokens") or 0)
                cr_tok = int(obj.get("cache_read_tokens") or 0)
                prompt_tokens = in_tok + cr_tok
                cache_hit_rate = round(cr_tok / max(1, prompt_tokens), 4)
                if prompt_tokens > peak_prompt_tokens:
                    peak_prompt_tokens = prompt_tokens
                    peak_cite = cite

            if ev_type == "PLANNER_RESPONSE" and cur_model:
                if prev_model is not None and cur_model != prev_model:
                    switched_here = True
                    model_switches.append({
                        "cite": cite,
                        "line": line_no,
                        "from_model": prev_model,
                        "to_model": cur_model,
                        "prompt_tokens": prompt_tokens,
                    })
                prev_model = cur_model

            tcalls = obj.get("tool_calls") or []
            tool_names: list[str] = []
            tool_previews: list[str] = []
            has_subagent_call = False
            if isinstance(tcalls, list):
                for tc in tcalls:
                    if not isinstance(tc, dict):
                        continue
                    tname_call = str(tc.get("name") or "UNKNOWN")
                    tool_names.append(tname_call)
                    tool_call_counts[tname_call] += 1
                    parsed_args = _parse_tool_args(tc.get("args"))
                    args_norm = _compact_str(json.dumps(parsed_args, ensure_ascii=False, sort_keys=True), 80)
                    sig_key = f"{tname_call}({args_norm})"
                    sig_cites.setdefault(sig_key, []).append(cite)
                    tool_previews.append(f"{tname_call}:{args_norm}")

                    if tname_call in SUBAGENT_TOOL_NAMES:
                        has_subagent_call = True
                    if tname_call == "invoke_subagent":
                        subagents_dispatched.append({
                            "cite": cite,
                            "line": line_no,
                            "step_index": step_idx,
                            "role": parsed_args.get("Role"),
                            "type_name": parsed_args.get("TypeName"),
                            "model": parsed_args.get("Model"),
                        })

            # Filter for events output
            keep = False
            if args.only == "all":
                keep = ev_type in ("USER_INPUT", "PLANNER_RESPONSE", "CHECKPOINT") or is_err or is_large
            elif args.only == "errors":
                keep = is_err
            elif args.only == "tools":
                keep = ev_type == "PLANNER_RESPONSE" and bool(tool_names)
            elif args.only == "subagents":
                keep = has_subagent_call
            elif args.only == "large":
                keep = is_large
            elif args.only == "high-water":
                keep = (prompt_tokens is not None and prompt_tokens >= 120_000) or switched_here

            if keep and len(events) < args.limit:
                ev_entry: dict[str, Any] = {
                    "cite": cite,
                    "line": line_no,
                    "step_index": step_idx,
                    "type": ev_type,
                    "status": ev_status,
                    "created_at": created_at,
                }
                if args.only == "tools":
                    ev_entry["summary"] = _compact_str(" | ".join(tool_previews), 160)
                elif args.only == "large":
                    ev_entry["line_bytes"] = line_bytes
                    ev_entry["truncated_fields"] = trunc_fields
                    ev_entry["summary"] = _compact_str(content_str or f"tools={tool_names}", 160)
                elif ev_type == "USER_INPUT":
                    ev_entry["summary"] = _compact_str(content_str, 160)
                elif ev_type in ("PLANNER_RESPONSE", "CHECKPOINT"):
                    parts = []
                    if cur_model:
                        parts.append(f"model={cur_model}")
                    if prompt_tokens is not None:
                        parts.append(f"prompt={prompt_tokens}")
                    if cache_hit_rate is not None:
                        parts.append(f"hit={cache_hit_rate}")
                    if tool_names:
                        parts.append(f"tools={','.join(tool_names)}")
                    ev_entry["summary"] = _compact_str(" | ".join(parts), 160)
                else:
                    ev_entry["summary"] = _compact_str(content_str, 160)
                events.append(ev_entry)

    repeated_sigs = [
        {"signature": sig, "count": len(cites), "sample_cites": cites[:5]}
        for sig, cites in sorted(sig_cites.items(), key=lambda kv: len(kv[1]), reverse=True)
        if len(cites) >= 3
    ][:10]

    out = {
        "conversation_id": cid,
        "transcript_path": str(tpath),
        "total_lines": total_lines,
        "scanned_lines": scanned_lines,
        "malformed_lines": malformed_lines,
        "event_counts": dict(event_counts),
        "status_counts": dict(status_counts),
        "tool_call_counts": dict(tool_call_counts.most_common(20)),
        "peak_prompt_tokens": peak_prompt_tokens,
        "peak_cite": peak_cite,
        "model_switches": model_switches,
        "subagents_dispatched": subagents_dispatched,
        "error_event_count": error_event_count,
        "large_output_count": large_output_count,
        "repeated_tool_signatures": repeated_sigs,
        "filter_only": args.only,
        "events_returned": len(events),
        "events": events,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="统一轻量只读工程探针 CLI")
    sub = ap.add_subparsers(dest="subcmd", required=True)

    p_xl = sub.add_parser("excel", help="探查 Excel 工作簿 Sheet/表头/公式错误")
    p_xl.add_argument("file")
    p_xl.add_argument("--sheet", help="仅探查指定 Sheet")
    p_xl.add_argument("--sample-rows", type=int, default=3)
    p_xl.add_argument("--formulas", action="store_true", help="同时统计公式数与裸 XLOOKUP")
    p_xl.set_defaults(func=cmd_excel)

    p_js = sub.add_parser("json", help="探查 JSON 顶层键/记录数/数值统计摘要")
    p_js.add_argument("file")
    p_js.add_argument("--max-keys", type=int, default=25)
    p_js.add_argument("--key-filter", help="键名正则过滤")
    p_js.set_defaults(func=cmd_json)

    p_kb = sub.add_parser("kb", help="按键毫秒级检索本地知识库 Markdown/Schema/Mappings")
    p_kb.add_argument("query")
    p_kb.add_argument("--kb-dir", help="知识库目录（默认读取 $AGENT_KB_DIR 或 ./references）")
    p_kb.add_argument("--domain", choices=["all", "dw", "metric", "doubt", "mapping", "terms"], default="all")
    p_kb.add_argument("--limit", type=int, default=5)
    p_kb.set_defaults(func=cmd_kb)

    p_pb = sub.add_parser("pbip", help="提取 PBIP/TMDL/PBIR 表/度量值行号索引与页面统计")
    p_pb.add_argument("project_dir")
    p_pb.add_argument("--filter", help="按关键词筛选表/度量值/页面（支持大工程精准定位）")
    p_pb.add_argument("--summary", action="store_true", help="仅输出计数、表清单与页面清单，省略度量值明细")
    p_pb.set_defaults(func=cmd_pbip)

    p_cx = sub.add_parser("context", help="查看当前会话实时上下文水位与分级建议")
    p_cx.add_argument("--cid", help="指定会话 ID（默认读取 $ANTIGRAVITY_CONVERSATION_ID）")
    p_cx.set_defaults(func=cmd_context)

    p_pf = sub.add_parser("profile", help="查看或切换 ops/dev 插件精简模式")
    p_pf.add_argument("mode", choices=["status", "ops", "dev"])
    p_pf.set_defaults(func=cmd_profile)

    p_tr = sub.add_parser("transcript", help="按行号切片提取会话事件、报错、大输出与重复调用签名")
    p_tr.add_argument("--cid", help="指定会话 ID（默认读取 $ANTIGRAVITY_CONVERSATION_ID）")
    p_tr.add_argument("--full", action="store_true", help="优先读取 transcript_full.jsonl")
    p_tr.add_argument("--from-line", type=int, default=None, help="起始行号（1-based）")
    p_tr.add_argument("--to-line", type=int, default=None, help="结束行号（1-based）")
    p_tr.add_argument(
        "--only",
        choices=["all", "errors", "tools", "subagents", "large", "high-water"],
        default="all",
        help="事件过滤维度",
    )
    p_tr.add_argument("--large-bytes", type=int, default=8000, help="判定大块输出的单行字节阈值")
    p_tr.add_argument("--limit", type=int, default=60, help="最多返回的事件条数")
    p_tr.set_defaults(func=cmd_transcript)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
