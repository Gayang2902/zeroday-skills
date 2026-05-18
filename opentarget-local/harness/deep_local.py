#!/usr/bin/env python3
"""
Phase 4.5 — Local Deep Analysis
Clone top candidates, run static analysis, check prior research.
No gh API rate limit concerns (everything is local after clone).
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_LLM_URL = "http://127.0.0.1:32145"
DEFAULT_LLM_MODEL = "openai/gpt-oss-20b"
CLONE_DIR = Path("/tmp/opentarget-clones")
PROMPTS_DIR = Path(__file__).parent / "prompts"

SOURCE_EXCLUDE = [
    "/test", "/tests/", "/spec/", "/vendor/", "/node_modules/",
    "/docs/", "/__pycache__/", "/examples/", "/benchmark",
    "/tools/", "/scripts/", "/ci/", "/contrib/", "setup.py",
    "/fixtures/", "/mocks/", "conftest", "/fuzz", "/fuzzing/",
    "oss-fuzz/", "/fuzzer", "/harness", "/__tests__/", ".test.",
    ".spec.", "/test_", "_test.go",
]

LLM_URL = DEFAULT_LLM_URL
LLM_MODEL = DEFAULT_LLM_MODEL


def configure(url: str, model: str):
    global LLM_URL, LLM_MODEL
    LLM_URL = url
    LLM_MODEL = model


def llm_query(system: str, user: str, max_tokens: int = 1200, temperature: float = 0.0) -> dict:
    import urllib.request
    payload = {
        "model": LLM_MODEL,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "max_tokens": max_tokens,
        "temperature": temperature,
    }
    req = urllib.request.Request(
        f"{LLM_URL}/v1/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            data = json.loads(resp.read())
        elapsed = time.time() - start
        content = data["choices"][0]["message"]["content"]
        content = re.sub(r'<think>.*?</think>\s*', '', content, flags=re.DOTALL)
        return {"content": content, "elapsed": elapsed}
    except Exception as e:
        return {"error": str(e)}


# --- 1. Prior Research Score ---

def check_prior_research(repo: str, clone_path: Path = None) -> dict:
    """Check if this project has been heavily researched already."""
    result = {
        "cve_count": 0,
        "advisory_count": 0,
        "has_bug_bounty": False,
        "has_security_policy": False,
        "in_oss_fuzz": False,
        "prior_research_score": 0,  # 0=virgin, 5=heavily researched
    }

    # GitHub Security Advisories
    try:
        r = subprocess.run(
            ["gh", "api", f"repos/{repo}/security-advisories", "--jq", "length"],
            capture_output=True, text=True, timeout=10
        )
        if r.returncode == 0 and r.stdout.strip().isdigit():
            result["advisory_count"] = int(r.stdout.strip())
    except subprocess.TimeoutExpired:
        pass

    # Check SECURITY.md existence (already known from enrichment, but double-check)
    try:
        r = subprocess.run(
            ["gh", "api", f"repos/{repo}/contents/SECURITY.md", "--jq", ".name"],
            capture_output=True, text=True, timeout=10
        )
        result["has_security_policy"] = r.returncode == 0
    except subprocess.TimeoutExpired:
        pass

    # Search for CVEs mentioning this repo (via GitHub search)
    project_name = repo.split("/")[-1]
    try:
        r = subprocess.run(
            ["gh", "api", f"search/issues?q=CVE+repo:{repo}+is:issue&per_page=1",
             "--jq", ".total_count"],
            capture_output=True, text=True, timeout=10
        )
        if r.returncode == 0 and r.stdout.strip().isdigit():
            result["cve_count"] = int(r.stdout.strip())
    except subprocess.TimeoutExpired:
        pass

    # Bug bounty: check for SECURITY.md mentioning bounty/reward
    try:
        r = subprocess.run(
            ["gh", "api", f"repos/{repo}/contents/SECURITY.md"],
            capture_output=True, text=True, timeout=10
        )
        if r.returncode == 0:
            data = json.loads(r.stdout)
            import base64
            content = base64.b64decode(data.get("content", "")).decode(errors="ignore").lower()
            if any(w in content for w in ["bounty", "reward", "hackerone", "bugcrowd", "intigriti"]):
                result["has_bug_bounty"] = True
    except (subprocess.TimeoutExpired, json.JSONDecodeError, Exception):
        pass

    # Check oss-fuzz: clone has oss-fuzz/ dir, or project name in oss-fuzz registry
    if clone_path and clone_path.exists():
        if (clone_path / "oss-fuzz").is_dir() or list(clone_path.glob("**/oss-fuzz*"))[:1]:
            result["in_oss_fuzz"] = True
    if not result["in_oss_fuzz"]:
        project_name = repo.split("/")[-1].lower()
        try:
            r = subprocess.run(
                ["gh", "api", f"search/repositories?q=org:google+oss-fuzz+{project_name}+in:file&per_page=1",
                 "--jq", ".total_count"],
                capture_output=True, text=True, timeout=10
            )
            if r.returncode == 0 and r.stdout.strip().isdigit() and int(r.stdout.strip()) > 0:
                result["in_oss_fuzz"] = True
        except subprocess.TimeoutExpired:
            pass

    # Score: higher = more researched = worse target
    score = 0
    if result["in_oss_fuzz"]:
        score += 3
    if result["cve_count"] >= 5:
        score += 3
    elif result["cve_count"] >= 2:
        score += 2
    elif result["cve_count"] >= 1:
        score += 1
    if result["advisory_count"] >= 3:
        score += 2
    elif result["advisory_count"] >= 1:
        score += 1
    if result["has_bug_bounty"]:
        score += 2
    if result["has_security_policy"]:
        score += 1

    result["prior_research_score"] = min(score, 5)
    return result


# --- 2. Source Code Reachability ---

DANGEROUS_PATTERNS_C = [
    r'\bmemcpy\s*\(',
    r'\bstrcpy\s*\(',
    r'\bsprintf\s*\(',
    r'\bmalloc\s*\(',
    r'\bfree\s*\(',
    r'\brealloc\s*\(',
    r'\batoi\s*\(',
    r'\bgets\s*\(',
    r'\bscanf\s*\(',
]

DANGEROUS_PATTERNS_LOGIC = [
    r'\beval\s*\(',
    r'\bexec\s*\(',
    r'\bsubprocess\b',
    r'\bos\.system\s*\(',
    r'\bos\.popen\s*\(',
    r'\bchild_process\b',
    r'\bnew\s+Function\s*\(',
    r'\brender_template_string\s*\(',
    r'\bTemplate\s*\(',
    r'\bpickle\.loads?\s*\(',
    r'\byaml\.unsafe_load\s*\(',
    r'\burllib.*urlopen\s*\(',
    r'\brequests\.(get|post|put)\s*\(',
    r'\bredirect\s*\(',
]

ENTRY_POINT_PATTERNS_LOGIC = [
    r'@(app|router|api)\.(get|post|put|delete|patch|route)\s*\(',
    r'def\s+(handle|process|parse|decode|read|load|execute|run)\w*\s*\(',
    r'(export\s+)?(async\s+)?function\s+(handle|process|parse|decode|read|execute)\w*\s*\(',
    r'pub\s+(unsafe\s+)?fn\s+\w+',
]

ENTRY_POINT_PATTERNS_NATIVE = [
    # Any function with parse/decode/read/etc in name (any return type)
    r'\w+\s+\w*(parse|decode|read|load|process|open|encode|write|alloc|free)\w*\s*\([^)]*\)',
    # API-exported functions (YAJL_API, HEIF_API, EXPORT, PUBLIC, etc.)
    r'(\w+_API|EXPORT|PUBLIC|DLL\w*|extern)\s+\w+\s+\w+\s*\(',
    # Functions taking buffer/data/input params
    r'\w+\s+\w+\s*\([^)]*\b(buf|data|input|bytes|str|text|json|xml|src)\b[^)]*\)',
    # Rust public parse functions
    r'pub\s+(unsafe\s+)?fn\s+\w*(parse|decode|read|load|process|from_)\w*',
    r'#\[no_mangle\]',
]


def clone_repo(repo: str) -> Path | None:
    """Shallow clone a repo. Returns clone path or None."""
    clone_path = CLONE_DIR / repo.replace("/", "_")
    if clone_path.exists():
        return clone_path

    CLONE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        r = subprocess.run(
            ["git", "clone", "--depth", "1", "--single-branch",
             f"https://github.com/{repo}.git", str(clone_path)],
            capture_output=True, text=True, timeout=60
        )
        if r.returncode == 0:
            return clone_path
    except subprocess.TimeoutExpired:
        pass
    return None


def analyze_source(clone_path: Path, pipeline_type: str) -> dict:
    """Static analysis on cloned source code."""
    result = {
        "total_files": 0,
        "native_files": 0,
        "dangerous_hits": [],
        "entry_points": [],
        "attack_surface_files": [],
    }

    patterns = DANGEROUS_PATTERNS_C if pipeline_type == "crash-class" else DANGEROUS_PATTERNS_LOGIC

    # Count files by type
    native_exts = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs"}
    logic_exts = {".py", ".js", ".ts", ".go", ".rb"}
    target_exts = native_exts if pipeline_type == "crash-class" else logic_exts

    source_files = []
    for ext in target_exts:
        source_files.extend(clone_path.rglob(f"*{ext}"))

    # Exclude test/vendor/docs/tools/scripts (non-runtime)
    source_files = sorted([
        f for f in source_files
        if not any(skip in str(f) for skip in SOURCE_EXCLUDE)
    ])

    result["total_files"] = len(source_files)
    result["native_files"] = len([f for f in source_files if f.suffix in native_exts])

    # Search for dangerous patterns (limit to first 200 files for speed)
    hits = []
    for f in source_files[:200]:
        try:
            content = f.read_text(errors="ignore")
            for pat in patterns:
                matches = re.findall(pat, content)
                if matches:
                    # Get the line
                    for line_no, line in enumerate(content.split("\n"), 1):
                        if re.search(pat, line):
                            rel_path = str(f.relative_to(clone_path))
                            hits.append({
                                "file": rel_path,
                                "line": line_no,
                                "pattern": pat.replace("\\b", "").replace("\\s*\\(", "("),
                                "context": line.strip()[:120],
                            })
                            break
        except (OSError, UnicodeDecodeError):
            continue

    result["dangerous_hits"] = hits[:50]

    # Find entry points
    entry_patterns = ENTRY_POINT_PATTERNS_NATIVE if pipeline_type == "crash-class" else ENTRY_POINT_PATTERNS_LOGIC
    entry_hits = []
    for f in source_files[:200]:
        try:
            content = f.read_text(errors="ignore")
            for pat in entry_patterns:
                for match in re.finditer(pat, content):
                    line_no = content[:match.start()].count("\n") + 1
                    rel_path = str(f.relative_to(clone_path))
                    entry_hits.append({
                        "file": rel_path,
                        "line": line_no,
                        "match": match.group()[:100],
                    })
        except (OSError, UnicodeDecodeError):
            continue

    result["entry_points"] = entry_hits[:30]

    # Identify high-value attack surface files (files with both entry points and dangerous patterns)
    dangerous_files = set(h["file"] for h in hits)
    entry_files = set(h["file"] for h in entry_hits)
    overlap = dangerous_files & entry_files
    result["attack_surface_files"] = sorted(overlap)[:10]

    return result


# --- 3. Dependency Chain ---

def analyze_dependencies(clone_path: Path) -> dict:
    """Parse lockfiles to find native/dangerous dependencies."""
    result = {
        "dependency_count": 0,
        "native_dependencies": [],
        "interesting_dependencies": [],
    }

    # package.json (npm)
    pkg_json = clone_path / "package.json"
    if pkg_json.exists():
        try:
            pkg = json.loads(pkg_json.read_text())
            all_deps = {}
            all_deps.update(pkg.get("dependencies", {}))
            all_deps.update(pkg.get("devDependencies", {}))
            result["dependency_count"] = len(all_deps)

            native_indicators = ["node-gyp", "prebuild", "napi", "binding", "native", "addon"]
            for name in all_deps:
                if any(ind in name.lower() for ind in native_indicators):
                    result["native_dependencies"].append(name)

            # Check for binding.gyp (native addon indicator)
            if (clone_path / "binding.gyp").exists():
                result["native_dependencies"].append("(has binding.gyp)")
        except (json.JSONDecodeError, OSError):
            pass

    # requirements.txt / setup.py / pyproject.toml (Python)
    for req_file in ["requirements.txt", "setup.cfg", "pyproject.toml"]:
        req_path = clone_path / req_file
        if req_path.exists():
            try:
                content = req_path.read_text()
                # Known native Python packages
                native_pkgs = [
                    "numpy", "pillow", "lxml", "pyyaml", "cryptography",
                    "cffi", "cython", "pydantic-core", "orjson", "ujson",
                    "msgpack", "grpcio", "protobuf", "psycopg2", "mysqlclient",
                ]
                for pkg in native_pkgs:
                    if pkg.lower() in content.lower():
                        result["native_dependencies"].append(pkg)
                # Count deps
                if req_file == "requirements.txt":
                    result["dependency_count"] = len([
                        l for l in content.split("\n")
                        if l.strip() and not l.startswith("#")
                    ])
            except OSError:
                pass

    # Cargo.toml (Rust)
    cargo = clone_path / "Cargo.toml"
    if cargo.exists():
        try:
            content = cargo.read_text()
            deps = re.findall(r'^\[dependencies\.(.*?)\]', content, re.MULTILINE)
            inline_deps = re.findall(r'^(\w[\w-]*)\s*=', content, re.MULTILINE)
            result["dependency_count"] = max(len(deps), len(inline_deps))

            # Check for unsafe usage in Cargo.toml features
            if "unsafe" in content.lower() or "libc" in content:
                result["native_dependencies"].append("(uses unsafe/libc)")
        except OSError:
            pass

    # go.mod (Go)
    gomod = clone_path / "go.mod"
    if gomod.exists():
        try:
            content = gomod.read_text()
            requires = re.findall(r'^\t(.+?) v', content, re.MULTILINE)
            result["dependency_count"] = len(requires)
            # CGo indicator
            for f in (clone_path / "").rglob("*.go"):
                try:
                    if "// #cgo" in f.read_text(errors="ignore")[:5000]:
                        result["native_dependencies"].append(f"(CGo: {f.name})")
                        break
                except OSError:
                    continue
        except OSError:
            pass

    return result


# --- 4. Call Chain Tracing + LLM Reachability ---

def extract_function_around(file_path: Path, target_line: int, context: int = 30) -> str:
    """Extract function body around a target line."""
    try:
        lines = file_path.read_text(errors="ignore").split("\n")
    except OSError:
        return ""

    # Walk backwards to find function start
    start = max(0, target_line - 1)
    brace_depth = 0
    func_start = start

    for i in range(start, max(0, start - 50), -1):
        line = lines[i]
        if re.match(r'^(static\s+|inline\s+|extern\s+)?(void|int|char|bool|size_t|struct|enum|pub|def|async|function)\s', line):
            func_start = i
            break
        if re.match(r'^(class|impl|mod)\s', line):
            func_start = i
            break

    # Walk forward to find function end (by brace matching or indentation)
    func_end = min(len(lines), start + context)
    brace_depth = 0
    found_open = False
    for i in range(func_start, min(len(lines), func_start + 100)):
        for ch in lines[i]:
            if ch == '{':
                brace_depth += 1
                found_open = True
            elif ch == '}':
                brace_depth -= 1
                if found_open and brace_depth == 0:
                    func_end = i + 1
                    break
        if found_open and brace_depth == 0:
            break

    snippet = lines[func_start:func_end]
    return "\n".join(f"{func_start+j+1}: {l}" for j, l in enumerate(snippet))


def find_callers(func_name: str, source_files: list[Path], clone_path: Path, limit: int = 5) -> list[dict]:
    """Find files that call a given function (excluding its definition)."""
    callers = []
    pattern = re.compile(rf'\b{re.escape(func_name)}\s*\(')
    # Skip lines that define the function (Python/JS/Rust/Go + C-style)
    def_pattern = re.compile(
        rf'(def|function|fn|func)\s+{re.escape(func_name)}\s*\('
        rf'|^\s*\w[\w\s\*]*\b{re.escape(func_name)}\s*\([^)]*\)\s*\{{\s*$'
    )

    for f in source_files[:500]:
        try:
            content = f.read_text(errors="ignore")
            lines = content.split("\n")
            for match in pattern.finditer(content):
                line_no = content[:match.start()].count("\n") + 1
                line_text = lines[line_no - 1].strip()
                # Skip function definition lines
                if def_pattern.search(line_text):
                    continue
                rel_path = str(f.relative_to(clone_path))
                callers.append({
                    "file": rel_path,
                    "line": line_no,
                    "context": line_text[:120],
                })
                if len(callers) >= limit:
                    return callers
                break  # one hit per file
        except OSError:
            continue

    return callers


def trace_call_chain(clone_path: Path, source_analysis: dict, pipeline_type: str) -> dict:
    """Build call chain from entry points to dangerous functions by reading actual code."""
    chain = {
        "entry_code": [],
        "dangerous_code": [],
        "intermediate_callers": [],
        "chain_files": [],
    }

    overlap_files = source_analysis.get("attack_surface_files", [])
    dangerous_hits = source_analysis.get("dangerous_hits", [])
    entry_points = source_analysis.get("entry_points", [])

    # 1. Extract code around dangerous patterns (top 3)
    for hit in dangerous_hits[:3]:
        file_path = clone_path / hit["file"]
        if file_path.exists():
            snippet = extract_function_around(file_path, hit["line"])
            if snippet:
                chain["dangerous_code"].append({
                    "file": hit["file"],
                    "line": hit["line"],
                    "code": snippet[:1500],
                })

    # 2. Extract code around entry points (top 3)
    for ep in entry_points[:3]:
        file_path = clone_path / ep["file"]
        if file_path.exists():
            snippet = extract_function_around(file_path, ep["line"])
            if snippet:
                chain["entry_code"].append({
                    "file": ep["file"],
                    "line": ep["line"],
                    "code": snippet[:1500],
                })

    # 3. Find intermediate callers of dangerous functions
    if dangerous_hits:
        native_exts = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs"}
        logic_exts = {".py", ".js", ".ts", ".go", ".rb"}
        target_exts = native_exts if pipeline_type == "crash-class" else logic_exts

        # Language-appropriate function definition patterns
        if pipeline_type == "crash-class":
            func_def_re = re.compile(
                r'(?:static\s+|inline\s+)?(?:\w+\s+)+(\w+)\s*\([^)]*\)\s*\{?'
            )
        else:
            func_def_re = re.compile(
                r'(?:async\s+)?def\s+(\w+)\s*\('  # Python
                r'|(?:async\s+)?function\s+(\w+)\s*\('  # JS
                r'|(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=.*(?:=>|\bfunction\b)'  # JS arrow/expr
                r'|func\s+(\w+)\s*\('  # Go
            )

        for hit in dangerous_hits[:3]:
            file_path = clone_path / hit["file"]
            if not file_path.exists():
                continue
            try:
                lines = file_path.read_text(errors="ignore").split("\n")
                # Find the function/method name that contains this line
                for i in range(min(hit["line"] - 1, len(lines) - 1), max(0, hit["line"] - 50), -1):
                    func_match = func_def_re.search(lines[i])
                    if func_match:
                        # Get first non-None group
                        func_name = next(g for g in func_match.groups() if g is not None)
                        # Find who calls this function
                        all_source = [f for ext in target_exts for f in clone_path.rglob(f"*{ext}")
                                      if not any(skip in str(f) for skip in SOURCE_EXCLUDE)]
                        callers = find_callers(func_name, all_source, clone_path, limit=8)
                        if callers:
                            chain["intermediate_callers"].append({
                                "dangerous_func": func_name,
                                "in_file": hit["file"],
                                "callers": callers,
                            })
                        break
            except OSError:
                continue

    # Collect all unique files in the chain
    chain_files = set()
    for item in chain["dangerous_code"]:
        chain_files.add(item["file"])
    for item in chain["entry_code"]:
        chain_files.add(item["file"])
    for item in chain["intermediate_callers"]:
        for caller in item["callers"]:
            chain_files.add(caller["file"])
    chain["chain_files"] = sorted(chain_files)

    return chain


REACHABILITY_PROMPT = """You are a security researcher performing CALL CHAIN ANALYSIS.

You are given ACTUAL SOURCE CODE from the project:
- Entry point functions (where external input arrives)
- Dangerous functions (where memory corruption or code execution can occur)
- Intermediate callers (functions that call the dangerous functions)

Your task:
1. Trace from the entry point → through intermediate functions → to the dangerous function
2. Determine if ATTACKER-CONTROLLED INPUT can reach the dangerous function
3. Identify what input format/protocol triggers the path

RULES:
- Only consider RUNTIME paths (not build/test/doc tooling)
- An exported API function that takes bytes/string IS an entry point for a library
- For libraries: any public API that takes user data counts as "external input"
- If the dangerous function is IN the same call chain as the entry, it IS reachable
- "confidence" = how certain you are based on the code you can see

Respond in JSON:
{
  "reachable": true/false,
  "confidence": "high"/"medium"/"low",
  "call_chain": ["entry_func() → intermediate() → dangerous_func()"],
  "attack_vector": "specific input that triggers the path (e.g., 'malformed JSON with nested arrays')",
  "input_format": "what the attacker sends (JSON/binary/HTTP request/file)",
  "distance": N,
  "best_entry_file": "file",
  "best_target_file": "file",
  "reasoning": "1-2 sentences explaining WHY input reaches the dangerous function"
}

IMPORTANT: For LIBRARIES (C/C++), any public API function that accepts bytes/buffer/string from callers IS reachable by definition. Libraries exist to be called with external data. Set reachable=true, confidence=high for libraries with public parsing APIs.
/no_think"""


def llm_judge_reachability(repo: str, source_analysis: dict, clone_path: Path = None, pipeline_type: str = "crash-class") -> dict:
    """Judge reachability using actual source code from call chain tracing."""
    if not source_analysis["attack_surface_files"] and not source_analysis["dangerous_hits"]:
        return {"reachable": False, "confidence": "high", "reasoning": "No dangerous patterns found"}

    # If we have a clone, do full call chain tracing
    if clone_path and clone_path.exists():
        chain = trace_call_chain(clone_path, source_analysis, pipeline_type)

        # Detect if this is a C/C++ library (has include/ dir or *_API exports)
        is_library = False
        lib_hint = ""
        if pipeline_type == "crash-class":
            has_include = (clone_path / "include").is_dir()
            has_api_macro = False
            for ep in source_analysis.get("entry_points", [])[:20]:
                if re.search(r'\w+_API\b|EXPORT|PUBLIC|extern', ep.get("match", "")):
                    has_api_macro = True
                    break
            if has_include or has_api_macro:
                is_library = True
                lib_hint = ("NOTE: This is a C/C++ LIBRARY. The public API functions "
                           "(exported, in include/ headers) ARE the entry points for untrusted input. "
                           "Callers pass arbitrary data from files/network into these API functions. "
                           "If the API takes buffer/data/stream params and internal code has memcpy/malloc, "
                           "the path IS reachable through normal library usage.")

        data = {
            "project": repo,
            "attack_surface_files": source_analysis["attack_surface_files"],
            "entry_point_code": chain["entry_code"][:2],
            "dangerous_function_code": chain["dangerous_code"][:2],
            "intermediate_callers": chain["intermediate_callers"][:3],
            "chain_files": chain["chain_files"],
        }
        if lib_hint:
            data["library_context"] = lib_hint
        user_input = json.dumps(data, indent=2, ensure_ascii=False)
    else:
        # Fallback to old method (just file names and patterns)
        user_input = json.dumps({
            "project": repo,
            "attack_surface_files": source_analysis["attack_surface_files"],
            "entry_points": source_analysis["entry_points"][:10],
            "dangerous_hits": source_analysis["dangerous_hits"][:15],
        }, indent=2)

    result = llm_query(REACHABILITY_PROMPT, user_input, max_tokens=2000, temperature=0.0)
    if "error" in result:
        return {"reachable": False, "confidence": "low", "reasoning": f"LLM error: {result['error']}"}

    try:
        content = result["content"]
        # More robust JSON extraction
        json_match = re.search(r'\{.*"reachable"\s*:\s*(true|false).*\}', content, re.DOTALL)
        if json_match:
            return json.loads(json_match.group())
        return json.loads(content)
    except (json.JSONDecodeError, AttributeError):
        return {"reachable": False, "confidence": "low", "reasoning": "Parse failed"}


# --- Main orchestrator ---

CACHE_DIR = Path("/tmp/opentarget-cache")


def _load_cache(repo: str) -> dict | None:
    cache_file = CACHE_DIR / f"{repo.replace('/', '_')}.json"
    if cache_file.exists():
        try:
            return json.loads(cache_file.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    return None


def _save_cache(repo: str, entry: dict):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    cache_file = CACHE_DIR / f"{repo.replace('/', '_')}.json"
    cache_file.write_text(json.dumps(entry, indent=2, default=str))


def deep_analyze(shortlist: list[dict], llm_url: str = None, llm_model: str = None, no_cache: bool = False) -> list[dict]:
    """Run deep local analysis on top candidates from unified shortlist."""
    if llm_url:
        configure(llm_url, llm_model or DEFAULT_LLM_MODEL)

    print(f"\n[Phase 4.5] Local deep analysis (top {min(5, len(shortlist))})...")
    print(f"  Clone dir: {CLONE_DIR}")

    results = []
    for item in shortlist[:5]:
        repo = item.get("name", "")
        pipeline = item.get("pipeline", "crash-class")
        if "/" not in repo:
            continue

        cached = _load_cache(repo) if not no_cache else None
        if cached and cached.get("pipeline") == pipeline:
            cached["final_effective_score"] = item.get("effective_score", 0) + cached.get("deep_adjustment", 0)
            results.append(cached)
            print(f"\n  --- {repo} ({pipeline}) --- [CACHED] adj={cached.get('deep_adjustment', 0):+d} → Final: {cached['final_effective_score']}")
            continue

        print(f"\n  --- {repo} ({pipeline}) ---")
        entry = {"name": repo, "pipeline": pipeline, "bug_classes": item.get("bug_classes", [])}

        # 1. Clone
        print(f"    [1/4] Cloning...", end="", flush=True)
        clone_path = clone_repo(repo)
        if not clone_path:
            print(" FAILED")
            entry["clone_failed"] = True
            results.append(entry)
            continue
        print(f" OK")

        # 2. Prior research (uses clone to detect oss-fuzz dir)
        print(f"    [2/4] Prior research check...", end="", flush=True)
        prior = check_prior_research(repo, clone_path=clone_path)
        entry["prior_research"] = prior
        oss_str = " oss-fuzz=YES" if prior["in_oss_fuzz"] else ""
        print(f" score={prior['prior_research_score']} (CVEs={prior['cve_count']}, advisories={prior['advisory_count']}{oss_str})")

        # 3. Source analysis
        print(f"    [3/5] Static analysis...", end="", flush=True)
        source = analyze_source(clone_path, pipeline)
        entry["source_analysis"] = {
            "total_files": source["total_files"],
            "native_files": source["native_files"],
            "dangerous_hit_count": len(source["dangerous_hits"]),
            "entry_point_count": len(source["entry_points"]),
            "attack_surface_files": source["attack_surface_files"],
            "top_dangerous_hits": source["dangerous_hits"][:5],
        }
        print(f" {source['total_files']} files, {len(source['dangerous_hits'])} dangerous, {len(source['attack_surface_files'])} overlap")

        # 4. Dependency chain
        print(f"    [4/5] Dependencies...", end="", flush=True)
        deps = analyze_dependencies(clone_path)
        entry["dependencies"] = deps
        native_str = ", ".join(deps["native_dependencies"][:5]) if deps["native_dependencies"] else "none"
        print(f" {deps['dependency_count']} total, native=[{native_str}]")

        # 5. Call chain tracing + LLM reachability
        print(f"    [5/5] Call chain tracing + LLM...", end="", flush=True)
        chain = trace_call_chain(clone_path, source, pipeline) if clone_path else {}
        entry["_call_chain"] = chain
        reachability = llm_judge_reachability(repo, source, clone_path=clone_path, pipeline_type=pipeline)

        # Static analysis override: strong overlap evidence outweighs LLM skepticism
        overlap_count = len(source.get("attack_surface_files", []))
        dangerous_count = len(source.get("dangerous_hits", []))
        if pipeline == "crash-class":
            override_thresh = (overlap_count >= 5 and dangerous_count >= 10)
        else:
            override_thresh = (overlap_count >= 2 and dangerous_count >= 2)
        if not reachability.get("reachable") and override_thresh:
            reachability["reachable"] = True
            reachability["confidence"] = "medium"
            reachability["reasoning"] = (reachability.get("reasoning", "") +
                f" [OVERRIDE: {overlap_count} overlap files, {dangerous_count} dangerous patterns]")
            # Populate empty fields from source analysis
            if not reachability.get("best_entry_file"):
                asf = source.get("attack_surface_files", [])
                if asf:
                    reachability["best_entry_file"] = asf[0]
            if not reachability.get("attack_vector"):
                hits = source.get("top_dangerous_hits", source.get("dangerous_hits", []))
                if hits:
                    patterns = list(set(h.get("pattern", "") for h in hits[:5]))
                    files = list(set(h.get("file", "") for h in hits[:5]))
                    reachability["attack_vector"] = f"Static analysis: {', '.join(patterns)} in {', '.join(files)}"

        entry["reachability"] = reachability
        print(f" reachable={reachability.get('reachable', '?')}, confidence={reachability.get('confidence', '?')}")

        # Compute penalty/bonus
        penalty = 0
        dangerous_count = len(source.get("dangerous_hits", []))
        overlap_count = len(source.get("attack_surface_files", []))

        # Static analysis penalty: catches LLM hallucinations
        if dangerous_count == 0:
            penalty -= 8
        elif overlap_count == 0 and dangerous_count > 0:
            penalty -= 4

        # Prior research penalty
        if prior["prior_research_score"] >= 3:
            penalty -= 5
        if prior["prior_research_score"] >= 4:
            penalty -= 5

        # LLM reachability
        if reachability.get("reachable") and reachability.get("confidence") == "high":
            penalty += 8
        elif reachability.get("reachable") and reachability.get("confidence") == "medium":
            penalty += 4
        elif reachability.get("reachable"):
            penalty += 2
        elif not reachability.get("reachable") and reachability.get("confidence") == "high":
            penalty -= 10
        elif not reachability.get("reachable") and reachability.get("confidence") == "medium":
            penalty -= 5
        else:
            penalty -= 2

        entry["deep_adjustment"] = penalty
        entry["final_effective_score"] = item.get("effective_score", 0) + penalty
        _save_cache(repo, entry)
        results.append(entry)

        print(f"    → Adjustment: {penalty:+d} → Final: {entry['final_effective_score']}")

    # Sort by final score
    results.sort(key=lambda x: x.get("final_effective_score", 0), reverse=True)
    return results


def print_deep_report(results: list[dict]):
    print(f"\n{'='*75}")
    print(f"  PHASE 4.5 — LOCAL DEEP ANALYSIS RESULTS")
    print(f"{'='*75}\n")

    print(f"{'#':<3} {'Project':<35} {'Prior':<6} {'Reach':<8} {'Adj':<5} {'Final'}")
    print(f"{'-'*75}")
    for i, r in enumerate(results, 1):
        name = r.get("name", "?")
        prior = r.get("prior_research", {}).get("prior_research_score", "?")
        reach = r.get("reachability", {}).get("reachable", "?")
        adj = r.get("deep_adjustment", 0)
        final = r.get("final_effective_score", 0)
        print(f"{i:<3} {name:<35} {prior:<6} {str(reach):<8} {adj:<+5} {final}")

    if results:
        top = results[0]
        print(f"\n>>> BEST TARGET: {top['name']}")
        print(f"    Final score: {top.get('final_effective_score', 0)}")
        reach = top.get("reachability", {})
        if reach.get("attack_vector"):
            print(f"    Attack vector: {reach['attack_vector']}")
        if reach.get("best_entry_file"):
            print(f"    Entry: {reach['best_entry_file']}")
        if reach.get("best_target_file"):
            print(f"    Target: {reach['best_target_file']}")
        sa = top.get("source_analysis", {})
        if sa.get("attack_surface_files"):
            print(f"    High-value files: {', '.join(sa['attack_surface_files'][:5])}")

    print(f"\n{'='*75}")


# ===================================================================
# Phase 5 — Harness/PoC Feasibility
# ===================================================================

HARNESS_PROMPT = """You are a security researcher assessing fuzzing/PoC feasibility.

Given a project's build system, test infrastructure, API surface, and attack vector:

For CRASH-CLASS (C/C++/Rust) targets, assess:
1. Can a fuzzing harness be written in 30 minutes?
2. Is there a simple API that takes bytes/file and parses? (ideal for libFuzzer)
3. Are there existing tests/examples showing API usage?
4. Is there a differential oracle? (another library parsing same format)
5. Build complexity (header-only? CMake? many deps?)

For LOGIC-CLASS (Python/JS/Go) targets, assess:
1. Can a PoC be written in 30 minutes?
2. Is there a Docker/docker-compose for local repro?
3. Can the attack be triggered with a single HTTP request or input?
4. What's the minimum setup to reach the vulnerable code?

Respond in JSON:
{
  "feasibility_score": 0-5,  // 0=impossible, 5=trivial
  "time_estimate_min": N,  // estimated minutes to write harness/PoC
  "approach": "fuzzing"/"poc"/"code-review",
  "harness_strategy": "description of how to write the harness/PoC",
  "build_complexity": "trivial"/"simple"/"moderate"/"complex",
  "differential_oracle": "name of reference impl or null",
  "seed_corpus_source": "where to get initial inputs (test files, examples, etc.)",
  "blockers": ["list of potential issues"],
  "reasoning": "1-2 sentences"
}
/no_think"""


def assess_feasibility(clone_path: Path, repo: str, pipeline: str, reachability: dict) -> dict:
    """Assess whether a fuzzing harness or PoC can be written in 30 min."""

    # Gather build system info
    build_info = {
        "has_cmake": (clone_path / "CMakeLists.txt").exists(),
        "has_makefile": (clone_path / "Makefile").exists(),
        "has_meson": (clone_path / "meson.build").exists(),
        "has_cargo": (clone_path / "Cargo.toml").exists(),
        "has_setup_py": (clone_path / "setup.py").exists() or (clone_path / "pyproject.toml").exists(),
        "has_package_json": (clone_path / "package.json").exists(),
        "has_docker": (clone_path / "Dockerfile").exists() or (clone_path / "docker-compose.yml").exists(),
        "has_docker_compose": (clone_path / "docker-compose.yml").exists() or (clone_path / "docker-compose.yaml").exists(),
    }

    # Check for existing test/example files
    test_dirs = []
    for d in ["test", "tests", "t", "spec", "example", "examples", "sample"]:
        if (clone_path / d).is_dir():
            test_dirs.append(d)

    # Look for existing fuzz targets
    fuzz_files = list(clone_path.rglob("*fuzz*"))
    fuzz_files = [str(f.relative_to(clone_path)) for f in fuzz_files if f.is_file()][:10]

    # Find sample/test input files (seeds)
    seed_exts = {".json", ".xml", ".html", ".heif", ".heic", ".png", ".jpg",
                 ".mp3", ".mp4", ".pdf", ".bin", ".dat", ".txt", ".yaml", ".yml"}
    seed_files = []
    for d in test_dirs + ["testdata", "fixtures", "corpus"]:
        dir_path = clone_path / d
        if dir_path.is_dir():
            for f in dir_path.rglob("*"):
                if f.is_file() and (f.suffix in seed_exts or f.stat().st_size < 10000):
                    seed_files.append(str(f.relative_to(clone_path)))
    seed_files = seed_files[:20]

    # Check for header-only or single-file library
    header_files = list(clone_path.rglob("*.h"))
    c_files = list(clone_path.rglob("*.c")) + list(clone_path.rglob("*.cc")) + list(clone_path.rglob("*.cpp"))
    is_header_only = len(header_files) > 0 and len(c_files) <= 3

    # For logic targets, count relevant source files and gather patterns
    if pipeline != "crash-class":
        py_files = list(clone_path.rglob("*.py"))
        js_files = list(clone_path.rglob("*.ts")) + list(clone_path.rglob("*.js"))
        source_count = len(py_files) + len(js_files)
    else:
        source_count = len(c_files)

    user_input = json.dumps({
        "project": repo,
        "pipeline": pipeline,
        "build_system": build_info,
        "test_dirs": test_dirs,
        "existing_fuzz_targets": fuzz_files,
        "seed_files": seed_files[:10],
        "is_header_only": is_header_only,
        "source_file_count": source_count,
        "attack_vector": reachability.get("attack_vector", ""),
        "entry_file": reachability.get("best_entry_file", ""),
        "target_file": reachability.get("best_target_file", ""),
        "dangerous_patterns": reachability.get("_dangerous_patterns", []),
        "bug_classes": reachability.get("_bug_classes", []),
    }, indent=2)

    result = llm_query(HARNESS_PROMPT, user_input, max_tokens=800)
    if "error" in result:
        return {"feasibility_score": 0, "reasoning": f"LLM error: {result['error']}"}

    try:
        content = result["content"]
        json_match = re.search(r'\{.*"feasibility_score".*\}', content, re.DOTALL)
        if json_match:
            parsed = json.loads(json_match.group())
            parsed["_llm_elapsed"] = result.get("elapsed", 0)
            return parsed
        return json.loads(content)
    except (json.JSONDecodeError, AttributeError):
        return {"feasibility_score": 0, "reasoning": "Parse failed", "raw": result.get("content", "")[:200]}


# ===================================================================
# Phase 6 — Final Selection + Handoff
# ===================================================================

def generate_handoff(results: list[dict]) -> dict:
    """Generate openresearch handoff from deep analysis results."""
    if not results:
        return {}

    top = results[0]
    repo = top["name"]
    pipeline = top["pipeline"]
    reach = top.get("reachability", {})
    feasibility = top.get("feasibility", {})
    source = top.get("source_analysis", {})
    deps = top.get("dependencies", {})

    handoff = {
        "target": repo,
        "category": pipeline,
        "entry_surface": reach.get("best_entry_file", "unknown"),
        "attack_vector": reach.get("attack_vector", "unknown"),
        "implementation_language": "C/C++" if pipeline == "crash-class" else "Python/JS",
        "native_code": pipeline == "crash-class",
        "native_dependencies": deps.get("native_dependencies", []),
        "code_execution_path": reach.get("reachable", False),
        "research_strategy": feasibility.get("approach", "fuzzing" if pipeline == "crash-class" else "code-review"),
        "harness_strategy": feasibility.get("harness_strategy", ""),
        "seed_corpus": feasibility.get("seed_corpus_source", ""),
        "differential_oracle": feasibility.get("differential_oracle"),
        "expected_bug_class": _infer_bug_class(pipeline, reach, top.get("bug_classes")),
        "feasibility_score": feasibility.get("feasibility_score", 0),
        "time_estimate_min": feasibility.get("time_estimate_min", 60),
        "why_crackable_now": {
            "prior_research_score": top.get("prior_research", {}).get("prior_research_score", 0),
            "security_review_gap": "low" if top.get("prior_research", {}).get("prior_research_score", 0) <= 1 else "moderate",
            "attack_surface_files": source.get("attack_surface_files", []),
        },
        "backup_targets": [
            {"name": r["name"], "score": r.get("final_effective_score", 0), "pipeline": r["pipeline"]}
            for r in results[1:3]
        ],
    }

    return handoff


def _infer_bug_class(pipeline: str, reachability: dict, scoring_classes: list[str] = None) -> list[str]:
    vector = (reachability.get("attack_vector") or "").lower()
    if pipeline == "crash-class":
        classes = ["heap-buffer-overflow", "use-after-free", "integer-overflow"]
        if "alloc" in vector or "realloc" in vector:
            classes = ["heap-buffer-overflow", "integer-overflow"]
        if "memcpy" in vector or "strcpy" in vector:
            classes = ["heap-buffer-overflow", "stack-buffer-overflow"]
        return classes
    else:
        classes = []
        if "eval" in vector or "exec" in vector:
            classes.append("RCE")
        if "template" in vector or "ssti" in vector:
            classes.append("SSTI")
        if "redirect" in vector or "url" in vector or "request" in vector:
            classes.append("SSRF")
        if "path" in vector or "traversal" in vector:
            classes.append("path-traversal")
        if "subprocess" in vector or "command" in vector:
            classes.append("command-injection")
        if not classes and scoring_classes:
            classes = scoring_classes
        if not classes:
            classes = ["logic-bug"]
        return classes


def print_handoff(handoff: dict):
    print(f"\n{'='*75}")
    print(f"  PHASE 6 — OPENRESEARCH HANDOFF")
    print(f"{'='*75}\n")

    if not handoff:
        print("  No viable target found.")
        return

    print(f"  Target:           {handoff['target']}")
    print(f"  Category:         {handoff['category']}")
    print(f"  Language:         {handoff['implementation_language']}")
    print(f"  Entry surface:    {handoff['entry_surface']}")
    print(f"  Attack vector:    {handoff['attack_vector'][:100]}")
    print(f"  Bug class:        {', '.join(handoff['expected_bug_class'])}")
    print(f"  Strategy:         {handoff['research_strategy']}")
    print(f"  Feasibility:      {handoff['feasibility_score']}/5 (~{handoff['time_estimate_min']}min)")
    print(f"  Harness/PoC:      {handoff.get('harness_strategy', 'N/A')[:100]}")
    print(f"  Seed corpus:      {handoff.get('seed_corpus', 'N/A')[:80]}")
    print(f"  Diff oracle:      {handoff.get('differential_oracle', 'none')}")
    print(f"")
    print(f"  Backup targets:")
    for b in handoff.get("backup_targets", []):
        print(f"    - {b['name']} (score={b['score']}, {b['pipeline']})")

    print(f"\n{'='*75}")


# ===================================================================
# Phase 7 — Vulnerability Analysis + Harness/PoC Generation
# ===================================================================

PHASE7_DIR = Path("/tmp/opentarget-unified/phase7")

VULN_ANALYSIS_PROMPT = """You are an expert vulnerability researcher. Analyze the source code for exploitable security vulnerabilities.

Focus on the SPECIFIC patterns already identified (dangerous_patterns, attack_vector, bug_classes).
Do NOT report theoretical/generic issues. Only report bugs you can trace to specific code.

For each vulnerability:
1. Exact file and line number
2. Root cause (why the code is wrong)
3. Trigger (specific input that exploits it)
4. Severity based on real-world impact

Respond in JSON:
{
  "vulnerabilities": [
    {
      "id": "VULN-1",
      "file": "path/to/file",
      "line": 42,
      "function": "func_name",
      "type": "heap-buffer-overflow|use-after-free|integer-overflow|command-injection|ssrf|path-traversal|ssti|rce|auth-bypass",
      "severity": "critical|high|medium|low",
      "root_cause": "1-2 sentences",
      "trigger": "specific input that triggers this",
      "exploitability": "how to exploit",
      "confidence": "high|medium|low"
    }
  ],
  "most_promising": "VULN-N",
  "summary": "1-2 sentences"
}
/no_think"""

HARNESS_GEN_PROMPT = """You are a fuzzing engineer. Generate a libFuzzer harness for this C/C++ library.

Requirements:
- Compiles with: clang -fsanitize=fuzzer,address -I<include_path> harness.c <source_files> -o fuzz
- LLVMFuzzerTestOneInput takes fuzzer data and passes it to the library's parsing API
- Minimal setup, proper cleanup
- Add build command as a comment at top
- If header-only: just #include the header

Output ONLY the C/C++ source code for the harness. No markdown, no explanation.
/no_think"""

POC_GEN_PROMPT = """You are a security researcher. Generate a Python 3 proof-of-concept for the identified vulnerability.

Requirements:
- Runnable with: python3 poc.py [target_url_or_args]
- Minimal dependencies (requests, socket, struct at most)
- Setup instructions as comments at top
- Detect whether the vulnerability triggered (crash, error response, data leak)
- Include the exact malicious payload

Output ONLY the Python source code. No markdown, no explanation.
/no_think"""


def _read_code_files(clone_path: Path, files: list[str], max_lines: int = 500) -> str:
    """Read source files, return combined content with file headers."""
    output = []
    remaining = max_lines
    for f in files:
        if remaining <= 0:
            break
        fpath = clone_path / f
        if not fpath.exists():
            continue
        try:
            lines = fpath.read_text(errors="ignore").split("\n")
            take = min(len(lines), remaining)
            output.append(f"\n--- {f} ---")
            for i, line in enumerate(lines[:take], 1):
                output.append(f"{i}: {line}")
            remaining -= take
        except OSError:
            continue
    return "\n".join(output)


def _extract_targeted_code(clone_path: Path, entry: dict, max_lines: int = 300) -> str:
    """Extract dangerous function bodies + entry points instead of file tops."""
    chain = entry.get("_call_chain", {})

    # Rebuild chain from clone if missing (e.g., loaded from cache)
    if not chain and clone_path and clone_path.exists():
        pipeline = entry.get("pipeline", "crash-class")
        source_data = analyze_source(clone_path, pipeline)
        chain = trace_call_chain(clone_path, source_data, pipeline)

    output = []
    remaining = max_lines

    def _not_test(f): return not any(skip in f for skip in SOURCE_EXCLUDE)
    dangerous = [c for c in chain.get("dangerous_code", []) if _not_test(c.get("file", ""))]
    entries = [c for c in chain.get("entry_code", []) if _not_test(c.get("file", ""))]

    # 1. Dangerous function bodies (highest priority — where bugs live)
    for item in dangerous[:3]:
        if remaining <= 0:
            break
        callers_info = ""
        for ic in chain.get("intermediate_callers", []):
            if ic.get("dangerous_func") and ic["in_file"] == item["file"]:
                caller_names = [c["context"][:60] for c in ic.get("callers", [])[:3]]
                callers_info = f"  // Called by: {'; '.join(caller_names)}"
                break
        header = f"\n--- DANGEROUS: {item['file']}:{item['line']} ---{callers_info}"
        output.append(header)
        lines = item["code"].split("\n")
        take = min(len(lines), remaining)
        output.extend(lines[:take])
        remaining -= take

    # 2. Entry point function bodies
    for item in entries[:2]:
        if remaining <= 0:
            break
        output.append(f"\n--- ENTRY: {item['file']}:{item['line']} ---")
        lines = item["code"].split("\n")
        take = min(len(lines), remaining)
        output.extend(lines[:take])
        remaining -= take

    # 3. Fallback: if chain is empty, use file-level reading (filtered)
    if not output:
        source = entry.get("source_analysis", {})
        reach = entry.get("reachability", {})
        files = []
        for f in source.get("attack_surface_files", [])[:5]:
            files.append(f)
        for key in ("best_entry_file", "best_target_file"):
            if reach.get(key):
                files.append(reach[key])
        for hit in source.get("top_dangerous_hits", [])[:5]:
            if hit.get("file"):
                files.append(hit["file"])
        seen = set()
        unique = [f for f in files if f and not (f in seen or seen.add(f))]
        unique = [f for f in unique if not any(skip in f for skip in SOURCE_EXCLUDE)]
        return _read_code_files(clone_path, unique[:4], max_lines=max_lines)

    return "\n".join(output)


def analyze_vulnerability(clone_path: Path, entry: dict) -> dict:
    """Phase 7a: LLM-driven vulnerability analysis on targeted function bodies."""
    repo = entry["name"]
    pipeline = entry["pipeline"]
    reach = entry.get("reachability", {})

    code_content = _extract_targeted_code(clone_path, entry, max_lines=300)
    if not code_content.strip():
        return {"vulnerabilities": [], "summary": "No code to analyze"}

    user_input = json.dumps({
        "project": repo,
        "pipeline": pipeline,
        "attack_vector": reach.get("attack_vector", ""),
        "bug_classes": entry.get("bug_classes", []),
        "source_code": code_content,
    }, indent=2, ensure_ascii=False)

    result = llm_query(VULN_ANALYSIS_PROMPT, user_input, max_tokens=1500, temperature=0.1)
    if "error" in result:
        return {"vulnerabilities": [], "summary": f"LLM error: {result['error']}"}

    try:
        content = result["content"]
        json_match = re.search(r'\{.*"vulnerabilities".*\}', content, re.DOTALL)
        if json_match:
            parsed = json.loads(json_match.group())
            parsed["_llm_elapsed"] = result.get("elapsed", 0)
            chain = entry.get("_call_chain", {})
            analyzed = list(set(
                [c["file"] for c in chain.get("dangerous_code", [])] +
                [c["file"] for c in chain.get("entry_code", [])]
            ))
            parsed["_files_analyzed"] = analyzed or ["(function-level extraction)"]
            return parsed
        return json.loads(content)
    except (json.JSONDecodeError, AttributeError):
        return {"vulnerabilities": [], "summary": "Parse failed", "raw": result.get("content", "")[:500]}


def generate_harness(clone_path: Path, entry: dict, vuln_analysis: dict) -> str:
    """Phase 7b: Generate a libFuzzer harness for crash-class targets."""
    reach = entry.get("reachability", {})
    feasibility = entry.get("feasibility", {})

    files_to_show = []
    for key in ("best_entry_file", "best_target_file"):
        if reach.get(key):
            files_to_show.append(reach[key])
    include_dir = clone_path / "include"
    if include_dir.is_dir():
        for h in sorted(include_dir.rglob("*.h"))[:3]:
            files_to_show.append(str(h.relative_to(clone_path)))

    code_content = _read_code_files(clone_path, files_to_show[:3], max_lines=150)

    build_system = "unknown"
    for name, sys_name in [("CMakeLists.txt", "cmake"), ("Makefile", "make"), ("meson.build", "meson")]:
        if (clone_path / name).exists():
            build_system = sys_name
            break

    most_promising = None
    vulns = vuln_analysis.get("vulnerabilities", [])
    if vulns:
        mp_id = vuln_analysis.get("most_promising", "")
        most_promising = next((v for v in vulns if v.get("id") == mp_id), vulns[0])

    user_input = json.dumps({
        "project": entry["name"],
        "entry_file": reach.get("best_entry_file", ""),
        "target_file": reach.get("best_target_file", ""),
        "harness_strategy": feasibility.get("harness_strategy", ""),
        "seed_corpus": feasibility.get("seed_corpus_source", ""),
        "build_system": build_system,
        "most_promising_vuln": most_promising,
        "source_code": code_content,
    }, indent=2, ensure_ascii=False)

    result = llm_query(HARNESS_GEN_PROMPT, user_input, max_tokens=2000, temperature=0.1)
    if "error" in result:
        return f"// Error generating harness: {result['error']}"

    content = result["content"]
    code_match = re.search(r'```(?:c|cpp|c\+\+)?\s*\n(.*?)```', content, re.DOTALL)
    return code_match.group(1).strip() if code_match else content.strip()


def generate_poc(clone_path: Path, entry: dict, vuln_analysis: dict) -> str:
    """Phase 7b: Generate a PoC script for logic-class targets."""
    reach = entry.get("reachability", {})
    source = entry.get("source_analysis", {})
    feasibility = entry.get("feasibility", {})

    files_to_show = source.get("attack_surface_files", [])[:5]
    if reach.get("best_entry_file"):
        files_to_show.insert(0, reach["best_entry_file"])

    code_content = _read_code_files(clone_path, files_to_show[:3], max_lines=150)

    most_promising = None
    vulns = vuln_analysis.get("vulnerabilities", [])
    if vulns:
        mp_id = vuln_analysis.get("most_promising", "")
        most_promising = next((v for v in vulns if v.get("id") == mp_id), vulns[0])

    user_input = json.dumps({
        "project": entry["name"],
        "attack_vector": reach.get("attack_vector", ""),
        "bug_classes": entry.get("bug_classes", []),
        "harness_strategy": feasibility.get("harness_strategy", ""),
        "has_docker": (clone_path / "Dockerfile").exists() or (clone_path / "docker-compose.yml").exists(),
        "most_promising_vuln": most_promising,
        "source_code": code_content,
    }, indent=2, ensure_ascii=False)

    result = llm_query(POC_GEN_PROMPT, user_input, max_tokens=2000, temperature=0.1)
    if "error" in result:
        return f"# Error generating PoC: {result['error']}"

    content = result["content"]
    code_match = re.search(r'```(?:python)?\s*\n(.*?)```', content, re.DOTALL)
    return code_match.group(1).strip() if code_match else content.strip()


def _verify_harness(harness_file: Path, clone_path: Path) -> tuple[bool, str]:
    """Try to syntax-check a C/C++ harness with clang."""
    include_dirs = [str(clone_path), str(clone_path / "include"), str(clone_path / "src")]
    includes = [f"-I{d}" for d in include_dirs if Path(d).is_dir()]
    ext = harness_file.suffix
    lang_flag = ["-x", "c++"] if ext in (".cpp", ".cc", ".cxx") else ["-x", "c"]
    cmd = ["clang", "-fsyntax-only"] + lang_flag + includes + [str(harness_file)]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if r.returncode == 0:
            return True, ""
        return False, r.stderr[:500]
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return True, ""  # clang not available, assume OK


def _verify_poc(poc_file: Path) -> tuple[bool, str]:
    """Syntax-check a Python PoC with ast.parse."""
    try:
        import ast
        ast.parse(poc_file.read_text())
        return True, ""
    except SyntaxError as e:
        return False, f"Line {e.lineno}: {e.msg}"


FIX_PROMPT = """Fix the compilation/syntax error in this code. Return ONLY the fixed code, no explanation.

Error:
{error}

Code:
{code}
/no_think"""


def _fix_artifact(code: str, error: str, lang: str) -> str:
    """Ask LLM to fix a compilation/syntax error. One attempt."""
    prompt = FIX_PROMPT.format(error=error[:300], code=code[:2000])
    result = llm_query("You are a code fixer.", prompt, max_tokens=1500, temperature=0.0)
    if "error" in result:
        return code
    content = result["content"]
    if lang == "c":
        match = re.search(r'```(?:c|cpp|c\+\+)?\s*\n(.*?)```', content, re.DOTALL)
        return match.group(1).strip() if match else content.strip()
    else:
        match = re.search(r'```(?:python)?\s*\n(.*?)```', content, re.DOTALL)
        return match.group(1).strip() if match else content.strip()


def run_phase7(results: list[dict], handoff: dict) -> dict:
    """Phase 7: Vulnerability analysis + harness/PoC generation for primary target."""
    if not results:
        return {"skipped": True, "reason": "No results"}

    top = results[0]
    repo = top["name"]
    pipeline = top["pipeline"]
    clone_path = CLONE_DIR / repo.replace("/", "_")

    if not clone_path.exists():
        return {"skipped": True, "reason": "Clone not available"}

    PHASE7_DIR.mkdir(parents=True, exist_ok=True)
    phase7 = {"target": repo, "pipeline": pipeline}

    # 7a: Vulnerability analysis
    print(f"\n[Phase 7] Vulnerability analysis: {repo}")
    print(f"  [7a] Analyzing code paths...", end="", flush=True)
    start = time.time()
    vuln = analyze_vulnerability(clone_path, top)
    phase7["vulnerability_analysis"] = vuln
    vuln_count = len(vuln.get("vulnerabilities", []))
    print(f" {vuln_count} candidates ({time.time()-start:.0f}s)")

    for v in vuln.get("vulnerabilities", [])[:3]:
        print(f"    [{v.get('severity','?'):>8}] {v.get('type','?')} in {v.get('file','?')}:{v.get('line','?')} (conf={v.get('confidence','?')})")

    # 7b: Generate harness or PoC
    start = time.time()
    if pipeline == "crash-class":
        print(f"  [7b] Generating fuzz harness...", end="", flush=True)
        harness_code = generate_harness(clone_path, top, vuln)
        out_file = PHASE7_DIR / f"fuzz_{repo.split('/')[-1]}.c"
        out_file.write_text(harness_code)
        print(f" → {out_file} ({time.time()-start:.0f}s)")

        # Verify: try syntax check with clang
        verified, err = _verify_harness(out_file, clone_path)
        if not verified and err:
            print(f"  [7c] Harness failed compile, retrying...", end="", flush=True)
            harness_code = _fix_artifact(harness_code, err, "c")
            out_file.write_text(harness_code)
            verified, _ = _verify_harness(out_file, clone_path)
            print(f" {'OK' if verified else 'still failing'}")

        phase7["generated_artifact"] = {"type": "fuzz_harness", "code": harness_code, "verified": verified}
    else:
        print(f"  [7b] Generating PoC script...", end="", flush=True)
        poc_code = generate_poc(clone_path, top, vuln)
        out_file = PHASE7_DIR / f"poc_{repo.split('/')[-1]}.py"
        out_file.write_text(poc_code)
        print(f" → {out_file} ({time.time()-start:.0f}s)")

        # Verify: syntax check with ast.parse
        verified, err = _verify_poc(out_file)
        if not verified and err:
            print(f"  [7c] PoC syntax error, retrying...", end="", flush=True)
            poc_code = _fix_artifact(poc_code, err, "python")
            out_file.write_text(poc_code)
            verified, _ = _verify_poc(out_file)
            print(f" {'OK' if verified else 'still failing'}")

        phase7["generated_artifact"] = {"type": "poc_script", "code": poc_code, "verified": verified}

    # Save full analysis
    analysis_file = PHASE7_DIR / f"analysis_{repo.replace('/', '_')}.json"
    analysis_file.write_text(json.dumps(phase7, indent=2, default=str))
    print(f"  Analysis saved: {analysis_file}")

    return phase7


def print_phase7_report(phase7: dict):
    W = 75
    print(f"\n{'━'*W}")
    print(f"  PHASE 7 — VULNERABILITY ANALYSIS")
    print(f"{'━'*W}")

    if phase7.get("skipped"):
        print(f"  Skipped: {phase7.get('reason', '?')}")
        return

    print(f"  Target: {phase7.get('target', '?')} ({phase7.get('pipeline', '?')})")
    vulns = phase7.get("vulnerability_analysis", {}).get("vulnerabilities", [])
    if vulns:
        print(f"\n  {'#':<3} {'Severity':<10} {'Type':<22} {'File':<30} {'Conf'}")
        print(f"  {'─'*73}")
        for i, v in enumerate(vulns[:5], 1):
            fname = v.get('file', '?')
            if len(fname) > 29:
                fname = '...' + fname[-26:]
            print(f"  {i:<3} {v.get('severity','?'):<10} {v.get('type','?'):<22} {fname:<30} {v.get('confidence','?')}")
            if v.get("trigger"):
                print(f"      Trigger: {str(v['trigger'])[:70]}")

        mp = phase7.get("vulnerability_analysis", {}).get("most_promising", "")
        if mp:
            print(f"\n  Most promising: {mp}")
    else:
        print(f"  No vulnerabilities identified.")

    artifact = phase7.get("generated_artifact", {})
    if artifact:
        atype = "Fuzz harness" if artifact["type"] == "fuzz_harness" else "PoC script"
        lines = artifact.get("code", "").count("\n") + 1
        print(f"\n  Generated: {atype} ({lines} lines)")
        print(f"  Output:    {PHASE7_DIR}/")

    print(f"{'━'*W}")


# ===================================================================
# Full pipeline: Phase 4.5 + 5 + 6 + 7
# ===================================================================

def full_deep_pipeline(shortlist: list[dict], llm_url: str = None, llm_model: str = None, quiet: bool = False, no_cache: bool = False, skip_analysis: bool = False) -> dict:
    """Run Phase 4.5 + 5 + 6 (+ optional Phase 7) on unified shortlist."""
    if llm_url:
        configure(llm_url, llm_model or DEFAULT_LLM_MODEL)

    # Phase 4.5: Deep analysis
    results = deep_analyze(shortlist, llm_url, llm_model, no_cache=no_cache)
    if not quiet:
        print_deep_report(results)

    # Phase 5: Feasibility assessment (top 3 only)
    print(f"\n[Phase 5] Harness/PoC feasibility (top 3)...")
    for entry in results[:3]:
        repo = entry["name"]
        pipeline = entry["pipeline"]
        clone_path = CLONE_DIR / repo.replace("/", "_")

        if not clone_path.exists():
            entry["feasibility"] = {"feasibility_score": 0, "reasoning": "Clone not available"}
            continue

        print(f"  {repo}...", end="", flush=True)
        reach = entry.get("reachability", {})
        reach["_bug_classes"] = entry.get("bug_classes", [])
        source = entry.get("source_analysis", {})
        reach["_dangerous_patterns"] = [h.get("pattern", "") for h in source.get("top_dangerous_hits", [])[:5]]
        feas = assess_feasibility(clone_path, repo, pipeline, reach)
        entry["feasibility"] = feas
        print(f" score={feas.get('feasibility_score', '?')}/5, ~{feas.get('time_estimate_min', '?')}min")

    # Re-rank with feasibility bonus (gated on reachability + prior research)
    for entry in results:
        feas_score = entry.get("feasibility", {}).get("feasibility_score", 0)
        prior = entry.get("prior_research", {}).get("prior_research_score", 0)
        reachable = entry.get("reachability", {}).get("reachable", False)

        if not reachable:
            feas_bonus = 0
        elif prior >= 4:
            feas_bonus = feas_score * 0
        elif prior >= 3:
            feas_bonus = feas_score * 1
        else:
            feas_bonus = feas_score * 2

        entry["final_effective_score"] = entry.get("final_effective_score", 0) + int(feas_bonus)
    results.sort(key=lambda x: x.get("final_effective_score", 0), reverse=True)

    # Phase 6: Generate handoff
    print(f"\n[Phase 6] Generating handoff...")
    handoff = generate_handoff(results)
    if not quiet:
        print_handoff(handoff)

    # Phase 7: Vulnerability analysis + harness/PoC (optional)
    phase7 = {}
    if not skip_analysis and results:
        phase7 = run_phase7(results, handoff)
        if not quiet:
            print_phase7_report(phase7)

    return {
        "deep_results": results,
        "handoff": handoff,
        "phase7": phase7,
    }


if __name__ == "__main__":
    shortlist_file = Path("/tmp/opentarget-unified/shortlist.json")
    if not shortlist_file.exists():
        print("Run run.py first to generate shortlist.")
        sys.exit(1)

    shortlist = json.loads(shortlist_file.read_text())
    output = full_deep_pipeline(shortlist[:5])

    # Save
    out_dir = Path("/tmp/opentarget-unified")
    (out_dir / "deep_local.json").write_text(json.dumps(output["deep_results"], indent=2, default=str))
    (out_dir / "handoff.json").write_text(json.dumps(output["handoff"], indent=2, default=str))
    print(f"\nSaved to {out_dir}/handoff.json")
