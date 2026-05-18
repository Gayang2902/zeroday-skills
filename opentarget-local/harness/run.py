#!/usr/bin/env python3
"""
opentarget-local unified runner
Runs v2.1 (crash-class) and/or v3 (logic-class) pipelines,
merges results into a single ranked shortlist for Claude Phase 5-6.

Usage:
  python3 run.py                     # both pipelines
  python3 run.py --pipeline native   # crash-class only
  python3 run.py --pipeline logic    # logic-class only
  python3 run.py --seed 42           # reproducible
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

OUTPUT_DIR = Path("/tmp/opentarget-unified")


def run_pipeline(script: str, args: list[str], label: str) -> dict | None:
    cmd = [sys.executable, script] + args
    print(f"\n{'='*60}")
    print(f"  Running: {label}")
    print(f"  Command: {' '.join(cmd)}")
    print(f"{'='*60}\n")

    start = time.time()
    result = subprocess.run(cmd, capture_output=False, text=True)
    elapsed = time.time() - start

    if result.returncode != 0:
        print(f"\n[!] {label} failed (exit {result.returncode})")
        return None

    print(f"\n  [{label}] completed in {elapsed:.0f}s")
    return {"label": label, "elapsed": elapsed}


def load_results(output_dir: Path, pipeline_type: str) -> list[dict]:
    scored_file = output_dir / "scored.json"
    if not scored_file.exists():
        return []

    scored = json.loads(scored_file.read_text())

    signals_file = output_dir / "signals.json"
    deep_file = output_dir / "deep_analysis.json"

    signals = {}
    if signals_file.exists():
        signals = {s.get("project", s.get("name", "")): s for s in json.loads(signals_file.read_text())}

    deep = {}
    if deep_file.exists():
        deep = {d.get("project", d.get("name", "")): d for d in json.loads(deep_file.read_text()) if isinstance(d, dict)}

    for item in scored:
        item["_pipeline"] = pipeline_type
        name = item.get("name", "")
        if name in signals:
            item["_patch_score"] = signals[name].get("signal_score", 0)
        if name in deep:
            item["_deep"] = deep[name]

    return scored


def merge_and_rank(native_results: list[dict], logic_results: list[dict]) -> list[dict]:
    combined = []

    for item in native_results:
        total = item.get("total", 0)
        patch_bonus = item.get("_patch_score", 0)
        combined.append({
            "name": item.get("name", "?"),
            "pipeline": "crash-class",
            "score": total,
            "patch_signal": patch_bonus,
            "effective_score": total + patch_bonus,
            "scores": item.get("scores", {}),
            "tier": "strong" if total >= 55 else "viable" if total >= 38 else "weak",
        })

    for item in logic_results:
        total = item.get("total", 0)
        deep_info = item.get("_deep", {})
        exploitable = deep_info.get("code_exec_reachable", False)
        combined.append({
            "name": item.get("name", "?"),
            "pipeline": "logic-class",
            "score": total,
            "exploitable": exploitable,
            "effective_score": total + (5 if exploitable else 0),
            "scores": item.get("scores", {}),
            "bug_classes": item.get("bug_classes", []),
            "tier": "strong" if total >= 55 else "viable" if total >= 38 else "weak",
        })

    # Deduplicate: keep highest-scoring entry per project
    seen = {}
    for item in combined:
        name = item["name"]
        if name not in seen or item["effective_score"] > seen[name]["effective_score"]:
            seen[name] = item
    combined = list(seen.values())

    combined.sort(key=lambda x: x["effective_score"], reverse=True)
    return combined


def print_phase4_summary(ranked: list[dict], elapsed: float):
    """Brief summary after Phase 1-4, before deep analysis."""
    print(f"\n  Phase 1-4 done ({elapsed:.0f}s). {len(ranked)} candidates scored.")
    top3 = ', '.join(f"{r['name']} ({r['effective_score']})" for r in ranked[:3])
    print(f"  Top 3: {top3}")
    print(f"  Starting deep analysis...\n")


def print_final_report(ranked: list[dict], deep_results: list[dict], handoff: dict, elapsed: float, phase7: dict = None):
    """Single clean final report combining all phases."""
    W = 75
    print(f"\n\n{'━'*W}")
    print(f"  OPENTARGET-LOCAL — FINAL REPORT")
    print(f"  {time.strftime('%Y-%m-%d %H:%M')}  |  {elapsed:.0f}s total")
    print(f"{'━'*W}")

    # Shortlist with deep analysis results merged
    print(f"\n  {'#':<3} {'Project':<32} {'Type':<7} {'Base':<5} {'Deep':<5} {'Final':<6} {'Notes'}")
    print(f"  {'─'*70}")

    deep_map = {d["name"]: d for d in deep_results}
    ranked_map = {r["name"]: r for r in ranked}
    shown = set()

    for i, item in enumerate(deep_results[:5] if deep_results else ranked[:10], 1):
        name = item.get("name", "?")
        shown.add(name)
        pipeline = item.get("pipeline", "?")
        ptype = "crash" if "crash" in pipeline else "logic"

        if name in deep_map:
            d = deep_map[name]
            base = ranked_map.get(name, {}).get("effective_score", item.get("score", 0))
            adj = d.get("final_effective_score", 0) - base
            final = d.get("final_effective_score", 0)
            reach = d.get("reachability", {})
            prior = d.get("prior_research", {}).get("prior_research_score", 0)

            notes = []
            if reach.get("reachable"):
                notes.append(f"✓reach({reach.get('confidence','?')[:3]})")
            else:
                notes.append(f"✗reach({reach.get('confidence','?')[:3]})")
            if d.get("prior_research", {}).get("in_oss_fuzz"):
                notes.append("oss-fuzz")
            if prior >= 3:
                notes.append(f"prior={prior}")
            note_str = " ".join(notes)
        else:
            base = item.get("effective_score", item.get("score", 0))
            adj = 0
            final = base
            note_str = ""

        adj_str = f"{adj:+d}" if adj != 0 else "  0"
        print(f"  {i:<3} {name:<32} {ptype:<7} {base:<5} {adj_str:<5} {final:<6} {note_str}")

    # Show a few more from the pre-deep ranking if space
    for item in ranked[:10]:
        if item["name"] not in shown and len(shown) < 8:
            shown.add(item["name"])
            ptype = "crash" if "crash" in item.get("pipeline", "") else "logic"
            score = item.get("effective_score", 0)
            print(f"  {'·':<3} {item['name']:<32} {ptype:<7} {score:<5} {'—':<5} {'—':<6} (not deep-analyzed)")

    # Handoff
    if handoff:
        print(f"\n{'━'*W}")
        print(f"  TARGET: {handoff.get('target', '?')}")
        print(f"{'━'*W}")
        print(f"  Category:     {handoff.get('category', '?')}")
        print(f"  Language:     {handoff.get('implementation_language', '?')}")
        print(f"  Entry:        {handoff.get('entry_surface', '?')}")
        print(f"  Attack:       {str(handoff.get('attack_vector', '?'))}")
        print(f"  Bug class:    {', '.join(handoff.get('expected_bug_class', []))}")
        print(f"  Strategy:     {handoff.get('research_strategy', '?')}")
        print(f"  Feasibility:  {handoff.get('feasibility_score', '?')}/5 (~{handoff.get('time_estimate_min', '?')}min)")
        harness = str(handoff.get('harness_strategy', ''))
        if harness:
            print(f"  Harness/PoC:  {harness}")
        seed = handoff.get('seed_corpus', '')
        if seed:
            print(f"  Seeds:        {str(seed)}")
        oracle = handoff.get('differential_oracle')
        if oracle and oracle != "None":
            print(f"  Diff oracle:  {oracle}")

        backups = handoff.get('backup_targets', [])
        if backups:
            print(f"\n  Backups:")
            for b in backups:
                print(f"    {b['name']:<35} score={b['score']:<4} {b['pipeline']}")

    # Phase 7 results
    if phase7 and not phase7.get("skipped"):
        vulns = phase7.get("vulnerability_analysis", {}).get("vulnerabilities", [])
        artifact = phase7.get("generated_artifact", {})
        if vulns:
            print(f"\n{'━'*W}")
            print(f"  PHASE 7 — VULNERABILITY ANALYSIS ({len(vulns)} candidates)")
            print(f"{'━'*W}")
            for i, v in enumerate(vulns[:5], 1):
                sev = v.get("severity", "?")
                vtype = v.get("type", "?")
                vfile = v.get("file", "?")
                print(f"  {i}. [{sev}] {vtype} — {vfile}:{v.get('line', '?')}")
                if v.get("trigger"):
                    print(f"     Trigger: {str(v['trigger'])[:70]}")
        if artifact:
            atype = "Fuzz harness" if artifact.get("type") == "fuzz_harness" else "PoC script"
            print(f"\n  Generated: {atype}")
            print(f"  Output:    /tmp/opentarget-unified/phase7/")

    print(f"\n{'━'*W}")
    print(f"  Data: {OUTPUT_DIR}/handoff.json")
    print(f"{'━'*W}\n")


def main():
    parser = argparse.ArgumentParser(description="opentarget-local unified runner")
    parser.add_argument("--pipeline", default="both", choices=["native", "logic", "both"])
    parser.add_argument("--llm-url", default="http://127.0.0.1:32145")
    parser.add_argument("--model", default="openai/gpt-oss-20b")
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--skip-collect", action="store_true")
    parser.add_argument("--skip-deep", action="store_true", help="Skip Phase 4.5 deep analysis")
    parser.add_argument("--skip-analysis", action="store_true", help="Skip Phase 7 vulnerability analysis")
    parser.add_argument("--no-cache", action="store_true", help="Force fresh deep analysis (ignore cache)")
    args = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    base = Path(__file__).parent
    start = time.time()

    native_results = []
    logic_results = []

    common_args = ["--llm-url", args.llm_url, "--model", args.model, "--quiet"]
    if args.skip_collect:
        common_args.append("--skip-collect")

    if args.pipeline in ("native", "both"):
        native_args = common_args + ["--mode", "crash"]
        if args.seed is not None:
            native_args += ["--seed", str(args.seed)]
        run_pipeline(str(base / "harness.py"), native_args, "v2.1 crash-class")
        native_results = load_results(Path("/tmp/opentarget-run"), "crash-class")

    if args.pipeline in ("logic", "both"):
        logic_args = common_args + ["--mode", "all"]
        run_pipeline(str(base / "harness_v3.py"), logic_args, "v3 logic-class")
        logic_results = load_results(Path("/tmp/opentarget-v3"), "logic-class")

    ranked = merge_and_rank(native_results, logic_results)
    (OUTPUT_DIR / "shortlist.json").write_text(json.dumps(ranked, indent=2, default=str))

    elapsed_phase4 = time.time() - start
    print_phase4_summary(ranked, elapsed_phase4)

    # Phase 4.5 + 5 + 6: Deep local analysis → feasibility → handoff
    if ranked and not args.skip_deep:
        from deep_local import full_deep_pipeline
        output = full_deep_pipeline(ranked[:5], llm_url=args.llm_url, llm_model=args.model, quiet=True, no_cache=args.no_cache, skip_analysis=args.skip_analysis)
        deep_results = output["deep_results"]
        handoff = output["handoff"]
        phase7 = output.get("phase7", {})
        (OUTPUT_DIR / "deep_local.json").write_text(json.dumps(deep_results, indent=2, default=str))
        (OUTPUT_DIR / "handoff.json").write_text(json.dumps(handoff, indent=2, default=str))
        if phase7 and not phase7.get("skipped"):
            (OUTPUT_DIR / "phase7.json").write_text(json.dumps(phase7, indent=2, default=str))
    else:
        deep_results = []
        handoff = {}
        phase7 = {}

    elapsed = time.time() - start
    print_final_report(ranked, deep_results, handoff, elapsed, phase7)

    # Save machine-readable summary
    final_primary = deep_results[0] if deep_results else (ranked[0] if ranked else None)
    summary = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "pipelines_run": args.pipeline,
        "total_time_s": round(elapsed),
        "phase1_4_time_s": round(elapsed_phase4),
        "primary": final_primary,
        "backup_1": (deep_results[1] if len(deep_results) > 1 else ranked[1]) if len(ranked) > 1 else None,
        "backup_2": (deep_results[2] if len(deep_results) > 2 else ranked[2]) if len(ranked) > 2 else None,
        "top_10_pre_deep": ranked[:10],
        "deep_analysis": deep_results,
        "handoff": handoff,
        "phase7": phase7 if phase7 and not phase7.get("skipped") else None,
    }
    (OUTPUT_DIR / "summary.json").write_text(json.dumps(summary, indent=2, default=str))


if __name__ == "__main__":
    main()
