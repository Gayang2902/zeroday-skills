#!/usr/bin/env python3
"""
opentarget-local v3 — Logic Bug Target Discovery
Web frameworks (PyPI/npm) + LLM agent frameworks.

Targets: RCE, SSRF, SSTI, path traversal, auth bypass, sandbox escape, cmd injection.
NOT crash-class (no fuzzing). Code review + PoC approach.

Usage:
  python3 harness_v3.py [--mode web-npm|web-pypi|llm-agent|all]
"""

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_LLM_URL = "http://127.0.0.1:32145"
DEFAULT_LLM_MODEL = "openai/gpt-oss-20b"
PROMPTS_DIR = Path(__file__).parent / "prompts-v3"
OUTPUT_DIR = Path("/tmp/opentarget-v3")

LLM_URL = DEFAULT_LLM_URL
LLM_MODEL = DEFAULT_LLM_MODEL


def _update_config(url: str, model: str):
    global LLM_URL, LLM_MODEL
    LLM_URL = url
    LLM_MODEL = model


# --- Dangerous pattern detection ---

DANGEROUS_PATTERNS = {
    "python": {
        "critical": [
            "eval(", "exec(", "compile(", "subprocess.run(", "subprocess.Popen(",
            "os.system(", "os.popen(", "pickle.loads(", "yaml.unsafe_load(",
            "marshal.loads(", "__import__(", "importlib.import_module(",
        ],
        "high": [
            "requests.get(", "urllib.request.urlopen(", "httpx.get(",
            "open(", "os.path.join(", "shutil.copy(",
            "redirect(", "render_template_string(", "Template(",
            "from_string(", "jinja2.Environment(",
        ],
        "medium": [
            "jwt.decode(", "hashlib.", "hmac.", "secrets.",
            "setattr(", "getattr(", "globals()[",
        ],
    },
    "javascript": {
        "critical": [
            "eval(", "Function(", "child_process.exec(", "child_process.spawn(",
            "require('child_process')", "execSync(", "spawnSync(",
            "vm.runInContext(", "vm.createScript(",
        ],
        "high": [
            "fetch(", "axios.get(", "http.request(",
            "fs.readFile(", "fs.createReadStream(", "path.join(",
            "res.redirect(", "res.sendFile(",
            "new Function(", "setTimeout(str", "setInterval(str",
        ],
        "medium": [
            "jwt.verify(", "jwt.sign(", "crypto.",
            "Object.assign(", "JSON.parse(",
        ],
    },
}


def grep_dangerous_patterns(repo: str, language: str) -> list[dict]:
    """Search repo for dangerous code patterns using GitHub search API."""
    lang_key = "python" if language.lower() in ("python", "py") else "javascript"
    patterns = DANGEROUS_PATTERNS.get(lang_key, DANGEROUS_PATTERNS["python"])
    found = []

    # Use gh api search/code (the CLI gh search code returns empty)
    critical_to_check = patterns["critical"][:5]
    for pattern in critical_to_check:
        clean_pattern = pattern.rstrip("(")
        try:
            result = subprocess.run(
                ["gh", "api", f"search/code?q={clean_pattern}+repo:{repo}&per_page=3",
                 "--jq", "[.items[].path]"],
                capture_output=True, text=True, timeout=15
            )
            if result.returncode == 0 and result.stdout.strip():
                paths = json.loads(result.stdout)
                for p in paths[:2]:
                    found.append({
                        "pattern": clean_pattern,
                        "file": p,
                        "severity": "critical",
                    })
        except (subprocess.TimeoutExpired, json.JSONDecodeError):
            continue
        time.sleep(0.5)  # rate limit

    # Check high patterns
    high_to_check = patterns["high"][:3]
    for pattern in high_to_check:
        clean_pattern = pattern.rstrip("(")
        try:
            result = subprocess.run(
                ["gh", "api", f"search/code?q={clean_pattern}+repo:{repo}&per_page=2",
                 "--jq", "[.items[].path]"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0 and result.stdout.strip():
                paths = json.loads(result.stdout)
                for p in paths[:1]:
                    found.append({
                        "pattern": clean_pattern,
                        "file": p,
                        "severity": "high",
                    })
        except (subprocess.TimeoutExpired, json.JSONDecodeError):
            continue
        time.sleep(0.5)  # rate limit

    return found


# --- LLM Interface ---

def llm_query(system_prompt: str, user_content: str, max_tokens: int = 1500, temperature: float = 0.0) -> dict:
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


# --- Phase 1: Collection ---

def collect_github(mode: str) -> list[dict]:
    script = Path(__file__).parent / "collectors" / "logic_collect.sh"
    out_dir = OUTPUT_DIR / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"[Phase 1] Collecting candidates via gh CLI (mode={mode})...")
    subprocess.run(["bash", str(script), mode, str(out_dir)], capture_output=True)

    candidates = []
    seen = set()
    for f in out_dir.glob("*.json"):
        try:
            data = json.loads(f.read_text())
            if isinstance(data, list):
                for item in data:
                    key = f"{item.get('owner', {}).get('login', '')}/{item.get('name', '')}"
                    if key not in seen and key != "/":
                        seen.add(key)
                        # Detect category from filename
                        fname = f.name
                        if "llm" in fname or "mcp" in fname or "rag" in fname:
                            category = "llm-agent"
                        elif fname.startswith("sc_"):
                            category = "supply-chain"
                        elif "python" in fname or "pypi" in fname:
                            category = "web-pypi"
                        else:
                            category = "web-npm"

                        candidates.append({
                            "name": key,
                            "stars": item.get("stargazersCount", 0),
                            "description": item.get("description", "") or "",
                            "updated": item.get("updatedAt", ""),
                            "url": item.get("url", ""),
                            "category": category,
                        })
        except (json.JSONDecodeError, KeyError):
            continue

    candidates.sort(key=lambda x: x["stars"], reverse=True)
    print(f"  -> {len(candidates)} unique candidates collected")
    return candidates


# --- Phase 2: Hard Filter ---

DROP_KEYWORDS = [
    "awesome", "tutorial", "example", "learn", "course", "template",
    "boilerplate", "starter", "demo", "documentation", "cheatsheet",
    "interview", "algorithm", "leetcode", "guide", "handbook",
    "collection", "list of", "curated",
    # Educational
    "7days", "from-scratch", "build-your-own", "from scratch",
    "实现", "从零", "手写", "clone", "replica",
    # Benchmark
    "benchmark", "comparison", "ranking", "-stars",
    # ML training only
    "training", "fine-tune", "finetune", "rl-tuning", "dataset", "pretrain",
    # UI/design
    "ui library", "design system", "component library", "animation library",
]

BLOCKLIST = {
    "geektutu/7days-golang",
    "TheAlgorithms/Go",
    "TheAlgorithms/Python",
    "mingrammer/go-web-framework-stars",
    "arwes/arwes",
    "OpenManus/OpenManus-RL",
}

KEEP_BOOST_KEYWORDS = [
    "eval", "exec", "sandbox", "interpreter", "template", "render",
    "proxy", "redirect", "upload", "serialize", "deserialize",
    "inject", "execute", "subprocess", "shell", "command",
    "mcp", "agent", "tool", "function call",
]


def phase2_hard_filter(candidates: list[dict]) -> list[dict]:
    """Python deterministic filter for logic bug targets."""
    print(f"\n[Phase 2] Hard-filtering {len(candidates)} candidates...")

    kept = []
    dropped = 0

    for c in candidates:
        name = c["name"].lower()
        desc = (c.get("description") or "").lower()
        stars = c.get("stars", 0)
        updated = c.get("updated", "")

        # Blocklist
        if c["name"] in BLOCKLIST:
            dropped += 1
            continue

        # Hard drops
        if stars < 30:
            dropped += 1
            continue
        if any(kw in desc for kw in DROP_KEYWORDS) or any(kw in name for kw in DROP_KEYWORDS):
            dropped += 1
            continue
        if updated and updated < "2025-01-01":
            dropped += 1
            continue

        # Boost score for interesting keywords
        c["_boost"] = sum(1 for kw in KEEP_BOOST_KEYWORDS if kw in desc)
        kept.append(c)

    # Sort by stars * boost
    kept.sort(key=lambda x: x["stars"] * (1 + x.get("_boost", 0) * 0.5), reverse=True)

    print(f"  Dropped: {dropped} ({dropped*100//(dropped+len(kept))}%)")
    print(f"  -> {len(kept)} candidates remaining")
    print(f"  Top boosted: {[(c['name'], c.get('_boost',0)) for c in kept[:5] if c.get('_boost',0) > 0]}")
    return kept


# --- Phase 3: Enrichment ---

def enrich_for_logic(repo: str) -> dict:
    """Enrich candidate with logic-bug-relevant metadata."""
    info = {"name": repo}

    # Basic info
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

    # Contributors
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

    # Dangerous code patterns
    lang = info.get("primaryLanguage", {})
    if isinstance(lang, dict):
        lang = lang.get("name", "Python")
    info["dangerous_patterns"] = grep_dangerous_patterns(repo, lang or "Python")

    # Recent commits
    try:
        result = subprocess.run(
            ["gh", "api", f"repos/{repo}/commits?per_page=5"],
            capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0:
            commits = json.loads(result.stdout)
            info["recent_commits"] = [
                c["commit"]["message"].split("\n")[0] for c in commits[:5]
            ]
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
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

    # Maintainer responsiveness: check last 10 issues for comments
    try:
        result = subprocess.run(
            ["gh", "issue", "list", "--repo", repo, "--state", "all",
             "--limit", "10", "--json", "number,comments,createdAt"],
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
    info["disclosure_path_viable"] = (
        info.get("private_vuln_reporting", False)
        or info.get("has_security_md", False)
        or info.get("issue_response_rate", 0) >= 0.3
    )

    return info


def _slim_for_logic_scoring(candidate: dict) -> dict:
    """Prepare candidate data for logic bug scoring."""
    lang = candidate.get("primaryLanguage", {})
    if isinstance(lang, dict):
        lang = lang.get("name", "unknown")
    elif not lang:
        lang = "unknown"

    dangerous = candidate.get("dangerous_patterns", [])
    pattern_names = list(set(p.get("pattern", "") for p in dangerous))

    return {
        "name": candidate.get("name", ""),
        "stars": candidate.get("stars", candidate.get("stargazersCount", 0)),
        "description": (candidate.get("description") or "")[:150],
        "language": lang,
        "category": candidate.get("category", "unknown"),
        "has_security_md": candidate.get("has_security_md", "unknown"),
        "contributor_count": candidate.get("contributor_count", "unknown"),
        "dangerous_patterns": pattern_names[:8],
        "dangerous_files": list(set(p.get("file", "") for p in dangerous))[:5],
        "critical_pattern_count": len([p for p in dangerous if p.get("severity") == "critical"]),
        "recent_commits": candidate.get("recent_commits", [])[:3],
    }


def _apply_logic_caps(scored_item: dict, enriched: dict) -> dict:
    """Post-LLM hard caps for logic bug scoring."""
    scores = scored_item.get("scores", {})
    contributor_count = enriched.get("contributor_count", 0)
    if isinstance(contributor_count, str):
        contributor_count = 0

    if contributor_count >= 50:
        scores["SRG"] = min(scores.get("SRG", 0), 2)
        scores["Crack"] = min(scores.get("Crack", 0), 2)
    elif contributor_count >= 20:
        scores["SRG"] = min(scores.get("SRG", 0), 3)
        scores["Crack"] = min(scores.get("Crack", 0), 3)

    # Hard cap: no disclosure path (unmaintained / unresponsive)
    if not enriched.get("disclosure_path_viable", True):
        scores["Crack"] = min(scores.get("Crack", 0), 1)
        scores["SRG"] = min(scores.get("SRG", 0), 1)

    # No dangerous patterns found = CEP capped
    if enriched.get("critical_pattern_count", 0) == 0 and not enriched.get("dangerous_patterns"):
        scores["CEP"] = min(scores.get("CEP", 0), 2)

    # CEP cap for web frameworks without actual exec patterns
    category = enriched.get("category", "")
    dangerous_names = [str(p) for p in (enriched.get("dangerous_patterns") or [])]
    exec_keywords = {"eval(", "exec(", "subprocess", "os.system", "child_process", "spawn("}
    has_exec = any(kw in pn for pn in dangerous_names for kw in exec_keywords)
    if "web" in category and not has_exec:
        scores["CEP"] = min(scores.get("CEP", 0), 2)

    # Bug class cleanup: strip LLM-only classes from non-LLM targets
    bug_classes = scored_item.get("bug_classes", [])
    is_llm_target = any(k in category for k in ("llm", "agent", "interpreter", "sandbox"))
    if not is_llm_target:
        bug_classes = [b for b in bug_classes if b not in ("prompt_injection_rce", "sandbox_escape")]
        scored_item["bug_classes"] = bug_classes

    # Fix: RSH must be non-negative (LLM sometimes outputs negative)
    scores["RSH"] = max(scores.get("RSH", 0), 0)

    # Recalculate total
    total = (
        scores.get("AS", 0) * 2 +
        scores.get("CEP", 0) * 3 +
        scores.get("SRG", 0) * 3 +
        scores.get("Crack", 0) * 3 +
        scores.get("TB", 0) * 2 +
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
    """Enrich + score for logic bugs."""
    print(f"\n[Phase 3] Enriching + scoring top candidates...")
    prompt = (PROMPTS_DIR / "scorer_logic.md").read_text()

    # Enrich top candidates
    to_enrich = candidates[:25]
    print(f"  Enriching top {len(to_enrich)} (gh API + code pattern search)...")
    enriched = []
    for c in to_enrich:
        repo = c["name"]
        if "/" in repo:
            detail = enrich_for_logic(repo)
            c.update(detail)
            dp = c.get("dangerous_patterns", [])
            critical = len([p for p in dp if p.get("severity") == "critical"])
            if critical > 0:
                sys.stdout.write("!")
            else:
                sys.stdout.write(".")
            sys.stdout.flush()
        enriched.append(c)
    print()

    # Build enriched map for caps
    enriched_map = {c.get("name", ""): c for c in enriched}

    # Score in batches of 2 (prevent truncation)
    scored = []
    for i in range(0, len(enriched), 2):
        batch = enriched[i:i+2]
        slim_batch = [_slim_for_logic_scoring(c) for c in batch]
        user_input = json.dumps(slim_batch, indent=2, ensure_ascii=False)

        result = llm_query(prompt, user_input, max_tokens=1000, temperature=0.0)
        if "error" in result:
            print(f"  [!] LLM error: {result['error']}")
            continue

        parsed = parse_json_response(result["content"])
        if parsed and isinstance(parsed, list):
            # Apply hard caps
            for item in parsed:
                item = _apply_logic_caps(item, enriched_map.get(item.get("name", ""), {}))
                scored.append(item)
            print(f"  Batch {i//2+1}: scored {len(parsed)} ({result['elapsed']:.1f}s, {result['tok_per_sec']:.0f} tok/s)")
        else:
            print(f"  [!] Parse failed: {result['content'][:120]}")

    scored.sort(key=lambda x: x.get("total", 0), reverse=True)
    print(f"  -> Top 5: {[(s.get('name','?'), s.get('total',0)) for s in scored[:5]]}")
    return scored


# --- Phase 4: Deep code path analysis (top 3 only) ---

def phase4_deep_analysis(top_scored: list[dict], enriched_map: dict) -> list[dict]:
    """Deep analysis of code execution paths for top candidates."""
    print(f"\n[Phase 4] Deep code path analysis (top 3)...")
    prompt = (PROMPTS_DIR / "code_path_analysis.md").read_text()

    results = []
    for candidate in top_scored[:3]:
        repo = candidate.get("name", "")
        if "/" not in repo:
            continue

        # Get the enriched data with dangerous patterns
        enriched = enriched_map.get(repo, {})
        dangerous = enriched.get("dangerous_patterns", [])

        if not dangerous:
            print(f"  {repo}: no dangerous patterns found, skipping")
            results.append({"project": repo, "code_exec_reachable": False, "primary_attack_vector": "none"})
            continue

        # Get sample code from flagged files
        code_samples = []
        seen_files = set()
        for p in dangerous[:5]:
            fpath = p.get("file", "")
            if fpath and fpath not in seen_files:
                seen_files.add(fpath)
                try:
                    result = subprocess.run(
                        ["gh", "api", f"repos/{repo}/contents/{fpath}",
                         "--jq", ".content"],
                        capture_output=True, text=True, timeout=10
                    )
                    if result.returncode == 0:
                        import base64
                        try:
                            content = base64.b64decode(result.stdout.strip()).decode("utf-8", errors="replace")
                            # Only first 100 lines
                            lines = content.split("\n")[:100]
                            code_samples.append({"file": fpath, "excerpt": "\n".join(lines)[:2000]})
                        except Exception:
                            pass
                except subprocess.TimeoutExpired:
                    pass

        user_input = json.dumps({
            "project": repo,
            "language": enriched.get("primaryLanguage", {}).get("name", "unknown") if isinstance(enriched.get("primaryLanguage"), dict) else "unknown",
            "dangerous_patterns_found": dangerous,
            "code_samples": code_samples[:3],
        }, indent=2, ensure_ascii=False)

        # Truncate if too long
        if len(user_input) > 6000:
            user_input = user_input[:6000] + "\n...]"

        llm_result = llm_query(prompt, user_input, max_tokens=800)
        if "error" not in llm_result:
            parsed = parse_json_response(llm_result["content"])
            if parsed:
                results.append(parsed)
                reachable = parsed.get("code_exec_reachable", False)
                vector = parsed.get("primary_attack_vector", "none")
                print(f"  {repo}: exec_reachable={reachable}, vector={vector} ({llm_result['elapsed']:.1f}s)")
            else:
                print(f"  {repo}: parse failed")
        else:
            print(f"  {repo}: LLM error")

    return results


# --- Final Report ---

def print_final_report(scored: list[dict], deep_results: list[dict]):
    print("\n" + "="*75)
    print("  OPENTARGET v3 — LOGIC BUG TARGET DISCOVERY")
    print("  Focus: Web Frameworks (PyPI/npm) + LLM Agents")
    print("="*75)

    deep_map = {d.get("project", ""): d for d in deep_results}

    print(f"\n{'#':<3} {'Project':<35} {'Score':<6} {'CEP':<4} {'Bug Classes':<30} {'Tier'}")
    print("-"*75)
    for i, s in enumerate(scored[:12], 1):
        name = s.get("name", "?")
        total = s.get("total", 0)
        cep = s.get("scores", {}).get("CEP", "?")
        bugs = ", ".join(s.get("bug_classes", [])[:3])
        tier = s.get("tier", "?")
        print(f"{i:<3} {name:<35} {total:<6} {cep:<4} {bugs:<30} {tier}")

    # Deep analysis results
    if deep_results:
        print(f"\n{'='*75}")
        print("  DEEP CODE PATH ANALYSIS")
        print("-"*75)
        for d in deep_results:
            proj = d.get("project", "?")
            reachable = d.get("code_exec_reachable", False)
            vector = d.get("primary_attack_vector", "none")
            summary = d.get("summary", "")
            icon = "✓ EXPLOITABLE" if reachable else "✗ not reachable"
            print(f"  {proj}: [{icon}] vector={vector}")
            if summary:
                print(f"    {summary}")
            for pat in d.get("dangerous_patterns", [])[:3]:
                print(f"    [{pat.get('severity','?')}] {pat.get('pattern','')} in {pat.get('file','')}")

    # Primary target
    if scored:
        print(f"\n{'='*75}")
        top = scored[0]
        deep = deep_map.get(top.get("name", ""), {})
        print(f">>> PRIMARY TARGET: {top.get('name', '?')}")
        print(f"    Score: {top.get('total', 0)} | Tier: {top.get('tier', '?')}")
        print(f"    Bug classes: {top.get('bug_classes', [])}")
        print(f"    Reasoning: {top.get('reasoning', '')}")
        scores = top.get("scores", {})
        print(f"    CEP={scores.get('CEP','?')}×3 AS={scores.get('AS','?')}×2 SRG={scores.get('SRG','?')}×3 Crack={scores.get('Crack','?')}×3 TB={scores.get('TB','?')}×2")
        if deep:
            print(f"    Code exec reachable: {deep.get('code_exec_reachable', '?')}")
            print(f"    Primary vector: {deep.get('primary_attack_vector', '?')}")

        if len(scored) > 1:
            print(f"\n>>> BACKUP 1: {scored[1].get('name','?')} (score={scored[1].get('total',0)}, bugs={scored[1].get('bug_classes',[])})")
        if len(scored) > 2:
            print(f">>> BACKUP 2: {scored[2].get('name','?')} (score={scored[2].get('total',0)}, bugs={scored[2].get('bug_classes',[])})")

    print(f"\n{'='*75}")


# --- Main ---

def main():
    parser = argparse.ArgumentParser(description="opentarget v3 - logic bug targets")
    parser.add_argument("--mode", default="all", choices=["web-npm", "web-pypi", "llm-agent", "all"])
    parser.add_argument("--llm-url", default=DEFAULT_LLM_URL)
    parser.add_argument("--model", default=DEFAULT_LLM_MODEL)
    parser.add_argument("--skip-collect", action="store_true")
    parser.add_argument("--top", type=int, default=25)
    parser.add_argument("--quiet", action="store_true", help="Suppress final report (used by run.py)")
    args = parser.parse_args()

    _update_config(args.llm_url, args.model)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    start_time = time.time()

    # Phase 1: Collect
    if args.skip_collect and (OUTPUT_DIR / "candidates.json").exists():
        candidates = json.loads((OUTPUT_DIR / "candidates.json").read_text())
        print(f"[Phase 1] Loaded {len(candidates)} cached candidates")
    else:
        candidates = collect_github(args.mode)
        (OUTPUT_DIR / "candidates.json").write_text(json.dumps(candidates, indent=2))

    if not candidates:
        print("[!] No candidates. Check gh auth.")
        sys.exit(1)

    # Phase 2: Hard filter
    filtered = phase2_hard_filter(candidates)
    (OUTPUT_DIR / "filtered.json").write_text(json.dumps(filtered, indent=2, default=str))

    # Phase 3: Enrich + Score
    scored = phase3_score(filtered)
    (OUTPUT_DIR / "scored.json").write_text(json.dumps(scored, indent=2, default=str))

    # Build enriched map for Phase 4
    enriched_map = {}
    for c in filtered[:args.top]:
        if "/" in c.get("name", ""):
            enriched_map[c["name"]] = c

    # Phase 4: Deep analysis (top 3)
    deep_results = phase4_deep_analysis(scored, enriched_map)
    (OUTPUT_DIR / "deep_analysis.json").write_text(json.dumps(deep_results, indent=2, default=str))

    # Report
    if not args.quiet:
        print_final_report(scored, deep_results)

        elapsed = time.time() - start_time
        print(f"\n[Time] Total: {elapsed:.0f}s")
        print(f"[Data] {OUTPUT_DIR}/")


if __name__ == "__main__":
    main()
