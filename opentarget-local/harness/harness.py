#!/usr/bin/env python3
"""
opentarget-local harness v2.1
All 8 improvements applied:
  1. temperature=0 (deterministic scoring)
  2. Post-LLM hard-caps (Python enforced)
  3. Expanded DROP keywords (tutorials, educational)
  4. Batch size 2 (no truncation)
  5. Score override for large teams
  6. temperature=0 for patch signals
  7. Randomized collection queries
  8. Deprecated/archived detection

Usage:
  python3 harness.py [--mode native|llm-agent|web-framework|all]
"""

import argparse
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_LLM_URL = "http://127.0.0.1:32145"
DEFAULT_LLM_MODEL = "openai/gpt-oss-20b"
PROMPTS_DIR = Path(__file__).parent / "prompts"
OUTPUT_DIR = Path("/tmp/opentarget-run")

LLM_URL = DEFAULT_LLM_URL
LLM_MODEL = DEFAULT_LLM_MODEL


def _update_config(url: str, model: str):
    global LLM_URL, LLM_MODEL
    LLM_URL = url
    LLM_MODEL = model


# --- OSS-Fuzz Registry ---

_OSS_FUZZ_CACHE = None


def get_oss_fuzz_projects() -> set[str]:
    global _OSS_FUZZ_CACHE
    if _OSS_FUZZ_CACHE is not None:
        return _OSS_FUZZ_CACHE

    cache_file = OUTPUT_DIR / "oss_fuzz_projects.json"
    if cache_file.exists():
        _OSS_FUZZ_CACHE = set(json.loads(cache_file.read_text()))
        return _OSS_FUZZ_CACHE

    try:
        result = subprocess.run(
            ["gh", "api", "repos/google/oss-fuzz/contents/projects", "--jq", ".[].name"],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            projects = set(result.stdout.strip().split("\n"))
            cache_file.parent.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps(list(projects)))
            _OSS_FUZZ_CACHE = projects
            return projects
    except subprocess.TimeoutExpired:
        pass

    _OSS_FUZZ_CACHE = set()
    return _OSS_FUZZ_CACHE


def is_on_oss_fuzz(repo_name: str) -> bool:
    projects = get_oss_fuzz_projects()
    name = repo_name.split("/")[-1].lower()
    variants = [name, name.replace("-", ""), name.replace("_", ""), name.replace("lib", "")]
    return any(v in projects for v in variants)


# --- LLM Interface ---

def llm_query(system_prompt: str, user_content: str, max_tokens: int = 2000, temperature: float = 0.0) -> dict:
    """All queries use temperature=0 for determinism."""
    import urllib.request

    payload = json.dumps({
        "model": LLM_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ],
        "max_tokens": max_tokens,
        "temperature": temperature,
    }).encode()

    req = urllib.request.Request(
        f"{LLM_URL}/v1/chat/completions",
        data=payload,
        headers={"Content-Type": "application/json"},
    )

    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read())
    except Exception as e:
        return {"error": str(e), "elapsed": time.time() - start}

    elapsed = time.time() - start
    content = data["choices"][0]["message"]["content"]
    import re as _re
    content = _re.sub(r'<think>.*?</think>\s*', '', content, flags=_re.DOTALL)
    usage = data.get("usage", {})

    return {
        "content": content,
        "elapsed": elapsed,
        "tokens": usage.get("completion_tokens", 0),
        "tok_per_sec": usage.get("completion_tokens", 0) / elapsed if elapsed > 0 else 0,
    }


def parse_json_response(content: str) -> list | dict | None:
    text = content.strip()
    if text.startswith("```"):
        lines = text.split("\n")
        lines = lines[1:]
        end = next((i for i, l in enumerate(lines) if l.strip() == "```"), len(lines))
        text = "\n".join(lines[:end])
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for start_char, end_char in [("[", "]"), ("{", "}")]:
            s = text.find(start_char)
            e = text.rfind(end_char)
            if s != -1 and e != -1:
                try:
                    return json.loads(text[s:e+1])
                except json.JSONDecodeError:
                    continue
        return None


# --- Phase 1: Collection (with query rotation) ---

NATIVE_QUERIES = [
    ("napi addon", "C++", ">50"),
    ("node binding", "C++", ">100"),
    ("parser library", "C", ">200"),
    ("decoder", "C++", ">100"),
    ("parser", "Rust", ">200"),
    ("single header", "C", ">100"),
    ("codec", "C", ">100"),
    ("image format", "C", ">50"),
    ("protocol parser", "C++", ">100"),
    ("audio decoder", "C", ">50"),
]

LLM_AGENT_QUERIES = [
    ("llm agent", None, ">500"),
    ("mcp server", None, ">50"),
    ("code interpreter", None, ">100"),
    ("ai agent framework", None, ">300"),
    ("tool execution", None, ">100"),
    ("sandbox python", None, ">100"),
]

WEB_FRAMEWORK_QUERIES = [
    ("web framework", "Go", "500..20000"),
    ("web framework", "Rust", "500..20000"),
    ("asgi framework", "Python", "300..15000"),
    ("web framework", "TypeScript", "500..15000"),
    ("template engine", "Python", ">200"),
    ("http server", "Go", "200..10000"),
    ("middleware", "TypeScript", "200..10000"),
    ("http router", "Go", "200..15000"),
]

SUPPLY_CHAIN_QUERIES = [
    # Native supply chain: C extensions used by popular frameworks
    ("python c extension", "C", ">100"),
    ("node-gyp", "C++", ">100"),
    ("wasm module", "C", ">50"),
    ("libxml binding", "C", ">50"),
    ("image processing", "C", "200..10000"),
    ("crypto library", "C", "200..10000"),
    ("compression library", "C", "100..5000"),
    ("database driver", "C", "100..5000"),
]


def collect_github(mode: str) -> list[dict]:
    """Collect with randomized query rotation."""
    print(f"[Phase 1] Collecting candidates (mode={mode}, randomized)...")

    out_dir = OUTPUT_DIR / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)

    queries = []
    if mode in ("native", "crash", "all"):
        queries.extend([(q, "native") for q in NATIVE_QUERIES])
    if mode in ("llm-agent", "all"):
        queries.extend([(q, "llm-agent") for q in LLM_AGENT_QUERIES])
    if mode in ("web-framework", "all"):
        queries.extend([(q, "web-framework") for q in WEB_FRAMEWORK_QUERIES])
    if mode in ("supply-chain", "crash", "all"):
        queries.extend([(q, "supply-chain") for q in SUPPLY_CHAIN_QUERIES])

    # Shuffle for variety (different rate-limit ordering)
    random.shuffle(queries)

    # Take up to 12 queries to avoid rate limits
    queries = queries[:18]

    candidates = []
    seen = set()

    for (term, lang, stars), category in queries:
        cmd = ["gh", "search", "repos", term, "--sort=updated", f"--stars={stars}", "--limit=15",
               "--json", "name,owner,stargazersCount,updatedAt,description,url"]
        if lang:
            cmd.append(f"--language={lang}")

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            if result.returncode == 0:
                data = json.loads(result.stdout)
                for item in data:
                    key = f"{item.get('owner', {}).get('login', '')}/{item.get('name', '')}"
                    if key not in seen and key != "/":
                        seen.add(key)
                        candidates.append({
                            "name": key,
                            "stars": item.get("stargazersCount", 0),
                            "description": item.get("description", "") or "",
                            "updated": item.get("updatedAt", ""),
                            "url": item.get("url", ""),
                            "category": category,
                        })
        except (subprocess.TimeoutExpired, json.JSONDecodeError):
            continue

    candidates.sort(key=lambda x: x["stars"], reverse=True)
    print(f"  -> {len(candidates)} unique candidates ({len(queries)} queries)")
    return candidates


# --- Phase 2: Hard Filter (expanded) ---

DROP_KEYWORDS = [
    # Tutorial/educational
    "awesome", "tutorial", "example", "learn", "course",
    "boilerplate", "starter", "demo", "documentation", "cheatsheet",
    "interview", "algorithm", "leetcode", "guide", "handbook",
    "curated list", "list of",
    # Educational project patterns
    "7days", "from-scratch", "build-your-own", "from scratch",
    "实现", "从零", "手写", "toy-", "tiny-clone",
    "replica",
    # Benchmark/comparison tools
    "benchmark", "comparison", "ranking", "-stars",
    "performance test", "load test",
    # ML training (not runtime)
    "training", "fine-tune", "finetune", "rl-tuning", "rl tuning",
    "dataset", "pretrain", "pre-train",
    # UI/design (no attacker input) — only for non-native
    "design system", "component library",
    "animation library", "css framework",
]

# Keywords that only drop if language is NOT C/C++/Rust
DROP_KEYWORDS_NON_NATIVE_ONLY = [
    "ui library", "ui framework", "icon pack",
    "collection of", "mini-",
]

# Projects known to be invalid targets
BLOCKLIST = {
    "geektutu/7days-golang",
    "TheAlgorithms/Go",
    "TheAlgorithms/Python",
    "TheAlgorithms/Rust",
    "mingrammer/go-web-framework-stars",
    "arwes/arwes",
    "OpenManus/OpenManus-RL",
}

# No attacker-controlled input possible
CLI_ONLY_PATTERNS = [
    "command line argument", "cli tool", "terminal emulator",
    "argument parser", "dotfiles", "config manager",
    "development tool", "linter", "formatter",
    "static analysis", "code quality",
]


def check_archived(repo: str) -> bool:
    """Check if repo is archived."""
    try:
        result = subprocess.run(
            ["gh", "repo", "view", repo, "--json", "isArchived"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            data = json.loads(result.stdout)
            return data.get("isArchived", False)
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        pass
    return False


def phase2_hard_filter(candidates: list[dict]) -> list[dict]:
    """Aggressive deterministic filter."""
    print(f"\n[Phase 2] Hard-filtering {len(candidates)} candidates...")

    kept = []
    drop_reasons = {}

    for c in candidates:
        name = c["name"].lower()
        desc = (c.get("description") or "").lower()
        stars = c.get("stars", 0)
        updated = c.get("updated", "")

        # Blocklist
        if c["name"] in BLOCKLIST:
            drop_reasons[c["name"]] = "blocklist"
            continue

        # Minimum stars
        if stars < 50:
            drop_reasons[c["name"]] = f"stars={stars}<50"
            continue

        # Tutorial/educational keywords
        if any(kw in desc for kw in DROP_KEYWORDS) or any(kw in name for kw in DROP_KEYWORDS):
            drop_reasons[c["name"]] = "tutorial/educational"
            continue

        # Non-native-only keywords (skip for C/C++/Rust projects)
        lang = c.get("primaryLanguage") or c.get("language") or ""
        if isinstance(lang, dict):
            lang = lang.get("name", "").lower()
        else:
            lang = str(lang).lower()
        is_native_lang = lang in ("c", "c++", "rust", "zig", "d")
        if not is_native_lang:
            if any(kw in desc for kw in DROP_KEYWORDS_NON_NATIVE_ONLY) or any(kw in name for kw in DROP_KEYWORDS_NON_NATIVE_ONLY):
                drop_reasons[c["name"]] = "tutorial/educational"
                continue

        # Stale (no update in 12+ months)
        if updated and updated < "2025-05-01":
            drop_reasons[c["name"]] = f"stale ({updated[:10]})"
            continue

        # CLI-only (no attacker input) → flag but keep for now
        if any(kw in desc for kw in CLI_ONLY_PATTERNS):
            c["_cli_only"] = True

        kept.append(c)

    # Check archived status for top candidates (only top 30 to save API calls)
    print(f"  Checking archived status (top 30)...")
    archived_drop = []
    for c in kept[:30]:
        if check_archived(c["name"]):
            archived_drop.append(c["name"])
            drop_reasons[c["name"]] = "archived"

    kept = [c for c in kept if c["name"] not in archived_drop]

    total_dropped = len(candidates) - len(kept)
    print(f"  Dropped: {total_dropped} ({total_dropped*100//max(len(candidates),1)}%)")
    for name, reason in list(drop_reasons.items())[:8]:
        print(f"    DROP: {name} — {reason}")
    if len(drop_reasons) > 8:
        print(f"    ... and {len(drop_reasons)-8} more")
    print(f"  -> {len(kept)} candidates remaining")
    return kept


# --- Phase 3: Enrichment + Scoring ---

def enrich_candidate(repo: str) -> dict:
    info = {"name": repo}

    try:
        result = subprocess.run(
            ["gh", "repo", "view", repo, "--json",
             "name,owner,stargazersCount,description,primaryLanguage,updatedAt"],
            capture_output=True, text=True, timeout=15
        )
        if result.returncode == 0:
            info.update(json.loads(result.stdout))
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        pass

    # SECURITY.md
    try:
        result = subprocess.run(
            ["gh", "api", f"repos/{repo}/contents/SECURITY.md"],
            capture_output=True, text=True, timeout=10
        )
        info["has_security_md"] = result.returncode == 0
    except subprocess.TimeoutExpired:
        info["has_security_md"] = "unknown"

    # Contributors (up to 100)
    try:
        result = subprocess.run(
            ["gh", "api", f"repos/{repo}/contributors?per_page=100"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            contribs = json.loads(result.stdout)
            info["contributor_count"] = len(contribs)
        else:
            info["contributor_count"] = "unknown"
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        info["contributor_count"] = "unknown"

    # Org check
    owner = repo.split("/")[0]
    try:
        result = subprocess.run(
            ["gh", "api", f"orgs/{owner}"],
            capture_output=True, text=True, timeout=10
        )
        info["is_org"] = result.returncode == 0
    except subprocess.TimeoutExpired:
        info["is_org"] = "unknown"

    # Recent commits
    try:
        result = subprocess.run(
            ["gh", "api", f"repos/{repo}/commits?per_page=5"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            commits = json.loads(result.stdout)
            info["recent_commits"] = [
                {"message": c["commit"]["message"].split("\n")[0], "date": c["commit"]["author"]["date"]}
                for c in commits[:5]
            ]
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        pass

    # CI fuzzing check
    try:
        result = subprocess.run(
            ["gh", "api", f"repos/{repo}/contents/.github/workflows"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            workflows = json.loads(result.stdout)
            workflow_names = [w.get("name", "").lower() for w in workflows]
            info["has_ci_fuzzing"] = any(
                "fuzz" in n or "asan" in n or "sanitize" in n or "afl" in n
                for n in workflow_names
            )
        else:
            info["has_ci_fuzzing"] = False
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        info["has_ci_fuzzing"] = False

    # oss-fuzz
    info["oss_fuzz"] = is_on_oss_fuzz(repo)

    # Latest release date (for deprecated detection)
    try:
        result = subprocess.run(
            ["gh", "api", f"repos/{repo}/releases?per_page=1", "--jq", ".[0].published_at"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0 and result.stdout.strip():
            info["latest_release"] = result.stdout.strip()
    except subprocess.TimeoutExpired:
        pass

    # --- Disclosure path viability ---
    # Private vulnerability reporting
    try:
        result = subprocess.run(
            ["gh", "api", f"repos/{repo}/private-vulnerability-reporting"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            pvr = json.loads(result.stdout)
            info["private_vuln_reporting"] = pvr.get("enabled", False)
        else:
            info["private_vuln_reporting"] = False
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        info["private_vuln_reporting"] = False

    # Maintainer responsiveness: check last 10 issues for owner/member comments
    try:
        result = subprocess.run(
            ["gh", "issue", "list", "--repo", repo, "--state", "all",
             "--limit", "10", "--json", "number,comments"],
            capture_output=True, text=True, timeout=15
        )
        if result.returncode == 0:
            issues = json.loads(result.stdout)
            if issues:
                responded = 0
                for iss in issues:
                    comments = iss.get("comments", [])
                    if isinstance(comments, list):
                        has_owner = any(
                            c.get("authorAssociation") in ("OWNER", "MEMBER", "COLLABORATOR")
                            for c in comments
                        )
                        if has_owner:
                            responded += 1
                    elif isinstance(comments, int) and comments > 0:
                        responded += 1
                info["issue_response_rate"] = responded / len(issues)
            else:
                info["issue_response_rate"] = 1.0
        else:
            info["issue_response_rate"] = 0.5
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        info["issue_response_rate"] = 0.5

    # Compute disclosure_path_viable
    has_disclosure_path = (
        info.get("private_vuln_reporting", False)
        or info.get("has_security_md", False)
        or info.get("issue_response_rate", 0) >= 0.3
    )
    info["disclosure_path_viable"] = has_disclosure_path

    return info


def _slim_for_scoring(candidate: dict) -> dict:
    lang = candidate.get("primaryLanguage", {})
    if isinstance(lang, dict):
        lang = lang.get("name", "unknown")
    elif not lang:
        lang = "unknown"

    return {
        "name": candidate.get("name", ""),
        "stars": candidate.get("stars", candidate.get("stargazersCount", 0)),
        "description": (candidate.get("description") or "")[:120],
        "language": lang,
        "has_security_md": candidate.get("has_security_md", "unknown"),
        "has_ci_fuzzing": candidate.get("has_ci_fuzzing", "unknown"),
        "oss_fuzz": candidate.get("oss_fuzz", False),
        "contributor_count": candidate.get("contributor_count", "unknown"),
        "is_org": candidate.get("is_org", "unknown"),
        "recent_commits": [c["message"] for c in candidate.get("recent_commits", [])][:3],
        "updated": str(candidate.get("updated", candidate.get("updatedAt", "")))[:10],
        "_cli_only": candidate.get("_cli_only", False),
    }


def _apply_hard_caps(scored_item: dict, enriched: dict) -> dict:
    """Post-LLM score override based on ground truth data."""
    scores = scored_item.get("scores", {})
    contributor_count = enriched.get("contributor_count", 0)
    if isinstance(contributor_count, str):
        contributor_count = 0

    # Hard cap: large teams
    if contributor_count >= 50:
        scores["SRG"] = min(scores.get("SRG", 0), 2)
        scores["Crack"] = min(scores.get("Crack", 0), 2)
    elif contributor_count >= 20:
        scores["SRG"] = min(scores.get("SRG", 0), 3)
        scores["Crack"] = min(scores.get("Crack", 0), 3)

    # Hard cap: oss-fuzz registered
    if enriched.get("oss_fuzz", False):
        scores["SRG"] = min(scores.get("SRG", 0), 2)
        scores["Crack"] = min(scores.get("Crack", 0), 3)

    # Hard cap: CI fuzzing
    if enriched.get("has_ci_fuzzing", False):
        scores["Crack"] = min(scores.get("Crack", 0), 3)

    # Hard cap: no disclosure path (unmaintained / unresponsive)
    if not enriched.get("disclosure_path_viable", True):
        scores["Crack"] = min(scores.get("Crack", 0), 1)
        scores["SRG"] = min(scores.get("SRG", 0), 1)

    # Hard cap: CLI-only (no attacker input)
    if enriched.get("_cli_only", False):
        scores["AS"] = min(scores.get("AS", 0), 1)

    # Hard cap: non-native language → NCR ≤ 1
    lang = enriched.get("primaryLanguage", {})
    if isinstance(lang, dict):
        lang = lang.get("name", "").lower()
    elif lang:
        lang = str(lang).lower()
    else:
        lang = ""
    native_langs = {"c", "c++", "rust", "zig", "d"}
    if lang and lang not in native_langs:
        scores["NCR"] = min(scores.get("NCR", 0), 1)
        scores["Reach"] = min(scores.get("Reach", 0), 1)

    # Hard cap: native code → LBP ≤ 1 (no eval/exec in C/C++)
    if lang in native_langs:
        scores["LBP"] = min(scores.get("LBP", 0), 1)

    # Fix: RSH must be non-negative (LLM sometimes outputs negative)
    scores["RSH"] = max(scores.get("RSH", 0), 0)

    # Recalculate total
    total = (
        scores.get("AS", 0) * 2 +
        scores.get("NCR", 0) * 3 +
        scores.get("SRG", 0) * 3 +
        scores.get("Crack", 0) * 3 +
        scores.get("LBP", 0) * 2 +
        scores.get("RC", 0) * 1 +
        scores.get("Reach", 0) * 2 +
        scores.get("Cost", 0) * 1 +
        scores.get("RSH", 0) * (-2)
    )

    scored_item["scores"] = scores
    scored_item["total"] = total
    scored_item["tier"] = "strong" if total >= 55 else ("viable" if total >= 38 else "drop")

    return scored_item


def phase3_score(candidates: list[dict]) -> list[dict]:
    """Enrich + score with hard caps applied."""
    print(f"\n[Phase 3] Scoring top candidates...")
    prompt = (PROMPTS_DIR / "scorer.md").read_text()

    to_enrich = candidates[:20]
    print(f"  Enriching top {len(to_enrich)} via gh API + oss-fuzz...")
    enriched = []
    enriched_map = {}
    for c in to_enrich:
        repo = c["name"]
        if "/" in repo:
            detail = enrich_candidate(repo)
            c.update(detail)
            enriched_map[repo] = c
        enriched.append(c)
        sys.stdout.write(".")
        sys.stdout.flush()
    print()

    # Score in batches of 2 (prevent truncation)
    scored = []
    for i in range(0, len(enriched), 2):
        batch = enriched[i:i+2]
        slim_batch = [_slim_for_scoring(c) for c in batch]
        user_input = json.dumps(slim_batch, indent=2, ensure_ascii=False)

        result = llm_query(prompt, user_input, max_tokens=1000, temperature=0.0)
        if "error" in result:
            print(f"  [!] LLM error: {result['error']}")
            continue

        parsed = parse_json_response(result["content"])
        if parsed and isinstance(parsed, list):
            # Apply hard caps
            for item in parsed:
                name = item.get("name", "")
                enriched_data = enriched_map.get(name, {})
                item = _apply_hard_caps(item, enriched_data)
                scored.append(item)
            print(f"  Batch {i//2+1}: scored {len(parsed)} ({result['elapsed']:.1f}s, {result['tok_per_sec']:.0f} tok/s)")
        else:
            print(f"  [!] Parse failed: {result['content'][:100]}")

    scored.sort(key=lambda x: x.get("total", 0), reverse=True)
    print(f"  -> Top 5: {[(s.get('name','?'), s.get('total',0)) for s in scored[:5]]}")
    return scored


# --- Phase 4: Patch Signal ---

def phase4_patch_signals(top_candidates: list[dict]) -> list[dict]:
    print(f"\n[Phase 4] Patch signal analysis (top 5)...")
    prompt = (PROMPTS_DIR / "patch_signal.md").read_text()

    results = []
    for candidate in top_candidates[:5]:
        repo = candidate.get("name", "")
        if "/" not in repo:
            continue

        try:
            result = subprocess.run(
                ["gh", "api", f"repos/{repo}/commits?per_page=20"],
                capture_output=True, text=True, timeout=15
            )
            if result.returncode != 0:
                continue
            commits = json.loads(result.stdout)
            commit_messages = [
                {"sha": c["sha"][:8], "message": c["commit"]["message"].split("\n")[0], "date": c["commit"]["author"]["date"]}
                for c in commits
            ]
        except (subprocess.TimeoutExpired, json.JSONDecodeError):
            continue

        user_input = json.dumps({"project": repo, "recent_commits": commit_messages}, indent=2)
        llm_result = llm_query(prompt, user_input, max_tokens=800, temperature=0.0)

        if "error" not in llm_result:
            parsed = parse_json_response(llm_result["content"])
            if parsed:
                results.append(parsed)
                score = parsed.get("signal_score", 0)
                print(f"  {repo}: signal_score={score} ({llm_result['elapsed']:.1f}s)")

    return results


# --- Final Report ---

def print_final_report(scored: list[dict], signals: list[dict]):
    print("\n" + "="*70)
    print("  OPENTARGET-LOCAL v2.1 — FINAL REPORT")
    print("  (deterministic scoring + hard caps + expanded filter)")
    print("="*70)

    signal_map = {s.get("project", ""): s for s in signals}

    print(f"\n{'#':<4} {'Project':<35} {'Score':<6} {'Patch':<6} {'Tier':<8} {'Caps Applied'}")
    print("-"*70)
    for i, s in enumerate(scored[:10], 1):
        name = s.get("name", "?")
        total = s.get("total", 0)
        tier = s.get("tier", "?")
        sig = signal_map.get(name, {}).get("signal_score", "-")
        # Show if caps were applied
        caps = ""
        scores = s.get("scores", {})
        if scores.get("SRG", 5) <= 2 or scores.get("Crack", 5) <= 2:
            caps = "SRG/Crack capped"
        print(f"{i:<4} {name:<35} {total:<6} {sig:<6} {tier:<8} {caps}")

    if scored:
        top = scored[0]
        print(f"\n{'='*70}")
        print(f">>> PRIMARY TARGET: {top.get('name', '?')}")
        print(f"    Score: {top.get('total', 0)} | Tier: {top.get('tier', '?')}")
        print(f"    Reasoning: {top.get('reasoning', 'N/A')}")
        scores = top.get("scores", {})
        print(f"    AS={scores.get('AS','?')}×2 NCR={scores.get('NCR','?')}×3 SRG={scores.get('SRG','?')}×3 Crack={scores.get('Crack','?')}×3 LBP={scores.get('LBP','?')}×2 Reach={scores.get('Reach','?')}×2 Cost={scores.get('Cost','?')}×1 RSH={scores.get('RSH','?')}×(-2)")

        sig_data = signal_map.get(top.get("name", ""), {})
        if sig_data:
            print(f"    Patch signals: score={sig_data.get('signal_score', 0)}")
            for s in sig_data.get("strong_signals", []):
                print(f"      [STRONG] {s}")

        if len(scored) > 1:
            print(f"\n>>> BACKUP 1: {scored[1].get('name', '?')} (score={scored[1].get('total', 0)})")
        if len(scored) > 2:
            print(f">>> BACKUP 2: {scored[2].get('name', '?')} (score={scored[2].get('total', 0)})")

    print(f"\n{'='*70}")


# --- Main ---

def main():
    parser = argparse.ArgumentParser(description="opentarget-local v2.1")
    parser.add_argument("--mode", default="all", choices=["native", "crash", "llm-agent", "web-framework", "supply-chain", "all"])
    parser.add_argument("--llm-url", default=DEFAULT_LLM_URL)
    parser.add_argument("--model", default=DEFAULT_LLM_MODEL)
    parser.add_argument("--skip-collect", action="store_true")
    parser.add_argument("--seed", type=int, default=None, help="Random seed for reproducible collection")
    parser.add_argument("--quiet", action="store_true", help="Suppress final report (used by run.py)")
    args = parser.parse_args()

    _update_config(args.llm_url, args.model)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    if args.seed is not None:
        random.seed(args.seed)

    start_time = time.time()

    # Phase 0
    print("[Phase 0] Loading oss-fuzz registry...")
    oss_fuzz = get_oss_fuzz_projects()
    print(f"  -> {len(oss_fuzz)} projects in oss-fuzz")

    # Phase 1
    if args.skip_collect and (OUTPUT_DIR / "candidates.json").exists():
        candidates = json.loads((OUTPUT_DIR / "candidates.json").read_text())
        print(f"\n[Phase 1] Loaded {len(candidates)} cached candidates")
    else:
        candidates = collect_github(args.mode)
        (OUTPUT_DIR / "candidates.json").write_text(json.dumps(candidates, indent=2))

    if not candidates:
        print("[!] No candidates. Check gh auth.")
        sys.exit(1)

    # Phase 2
    filtered = phase2_hard_filter(candidates)
    (OUTPUT_DIR / "filtered.json").write_text(json.dumps(filtered, indent=2, default=str))

    # Phase 3
    scored = phase3_score(filtered)
    (OUTPUT_DIR / "scored.json").write_text(json.dumps(scored, indent=2, default=str))

    # Phase 4
    signals = phase4_patch_signals(scored)
    (OUTPUT_DIR / "signals.json").write_text(json.dumps(signals, indent=2, default=str))

    # Report
    if not args.quiet:
        print_final_report(scored, signals)

        elapsed = time.time() - start_time
        print(f"\n[Time] {elapsed:.0f}s total")
        print(f"[Data] {OUTPUT_DIR}/")


if __name__ == "__main__":
    main()
