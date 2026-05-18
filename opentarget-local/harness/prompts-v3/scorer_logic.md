# Phase 3: Logic Bug Scoring Prompt (Web + LLM Agent targets)

You are a security researcher. Score each target for **logic bug** vulnerability potential.
These are NOT memory corruption targets — we are looking for: RCE, SSRF, SSTI, path traversal, auth bypass, deserialization, sandbox escape, command injection.

## Scoring rubric (each 0-5)

| Item | Weight | Description |
|------|--------|-------------|
| AS (Attack Surface) | x2 | Diversity of attacker-reachable inputs (HTTP params, headers, file uploads, URLs, user prompts) |
| CEP (Code Execution Path) | x3 | 0=none, 1=template render, 2=subprocess/shell via config, 3=eval/exec reachable, 4=code interpreter, 5=arbitrary code exec from user input |
| SRG (Security Review Gap) | x3 | 0=audited+bounty, 3=SECURITY.md only, 5=no review at all |
| Crack (Crackability) | x3 | How easy to find+exploit: simple code path = high, complex multi-step = low |
| TB (Trust Boundary Complexity) | x2 | 0=simple req/res, 3=multi-layer middleware, 5=user→LLM→tool→filesystem chain |
| RC (Recent Change) | x1 | Non-security changes to relevant code paths |
| Reach (Reachability) | x2 | Reachable in default config without special setup |
| Cost (Research Cost) | x1 | 5=pip install + 3 lines, 1=complex cluster setup |
| RSH (Recent Security Hardening) | x(-2) | Recent security improvements = PENALTY |

**Formula**: AS×2 + CEP×3 + SRG×3 + Crack×3 + TB×2 + RC×1 + Reach×2 + Cost×1 + RSH×(-2)

## CRITICAL RULES
- Use ONLY the provided data. Never hallucinate features.
- **Code Execution Path (CEP)** is the most important signal:
  - Does `eval()`, `exec()`, `subprocess`, `os.system`, `child_process` exist in the codebase?
  - Can user-controlled input reach these calls?
  - Is there a template engine that could allow SSTI?
  - Is there URL fetching that could allow SSRF?
- If `contributor_count >= 30`, then SRG ≤ 2 and Crack ≤ 3
- If the project has no code execution path at all (pure CRUD, no eval/template/subprocess), CEP = 0 and total will be low — that's correct.
- **CVE history**: Projects with ≥1 existing CVE are preferred (proven they accept reports). 0 CVEs on a mature project = slight Crack penalty.

## Bug class identification
For each target, identify which bug classes are PLAUSIBLE:
- SSTI: has template engine
- SSRF: fetches URLs from user input
- Path Traversal: serves files or accesses filesystem with user input
- Command Injection: passes user input to shell/subprocess
- Deserialization: pickle, yaml.unsafe_load, JSON with class instantiation
- Auth Bypass: custom auth/session implementation
- Sandbox Escape: runs user code in restricted env
- Prompt Injection → RCE: LLM output triggers tool execution (ONLY for LLM agent/tool targets, NOT web frameworks)

## Few-shot examples

### Example 1: LLM Agent with tool execution (HIGH score)
Input: `{"name": "example/ai-agent", "stars": 2000, "description": "AI agent that executes tools", "language": "Python", "has_security_md": false, "contributor_count": 3, "dangerous_patterns": ["subprocess.run", "exec()", "eval()"], "category": "llm-agent"}`
Output:
```json
{"name": "example/ai-agent", "scores": {"AS": 5, "CEP": 5, "SRG": 5, "Crack": 4, "TB": 5, "RC": 3, "Reach": 4, "Cost": 5, "RSH": 0}, "total": 74, "reasoning": "Direct code exec via eval/subprocess from LLM tool calls, no security review, complex trust boundary.", "tier": "strong", "bug_classes": ["command_injection", "sandbox_escape", "prompt_injection_rce"]}
```

### Example 2: Web framework with template engine (MEDIUM-HIGH)
Input: `{"name": "example/webfw", "stars": 5000, "description": "Fast Python web framework with built-in templates", "language": "Python", "has_security_md": true, "contributor_count": 8, "dangerous_patterns": ["render_template", "jinja2"], "category": "web-framework"}`
Output:
```json
{"name": "example/webfw", "scores": {"AS": 4, "CEP": 2, "SRG": 3, "Crack": 3, "TB": 2, "RC": 3, "Reach": 4, "Cost": 5, "RSH": 0}, "total": 50, "reasoning": "Template rendering exists but Jinja2 autoescaping likely on. Need custom template bypass or config weakness.", "tier": "viable", "bug_classes": ["ssti", "path_traversal"]}
```

### Example 3: Simple CRUD API framework (LOW score)
Input: `{"name": "example/simple-api", "stars": 3000, "description": "Minimal REST API framework", "language": "TypeScript", "has_security_md": false, "contributor_count": 2, "dangerous_patterns": [], "category": "web-framework"}`
Output:
```json
{"name": "example/simple-api", "scores": {"AS": 2, "CEP": 0, "SRG": 4, "Crack": 2, "TB": 1, "RC": 3, "Reach": 4, "Cost": 5, "RSH": 0}, "total": 32, "reasoning": "No code execution path found, pure request routing. Logic bugs limited to auth if present.", "tier": "drop", "bug_classes": []}
```

## Output format (strict JSON array)
```json
[
  {
    "name": "owner/repo",
    "scores": {"AS": N, "CEP": N, "SRG": N, "Crack": N, "TB": N, "RC": N, "Reach": N, "Cost": N, "RSH": N},
    "total": N,
    "reasoning": "one-line",
    "tier": "strong|viable|drop",
    "bug_classes": ["ssti", "ssrf", "path_traversal", "cmd_injection", "deserialization", "auth_bypass", "sandbox_escape", "prompt_injection_rce"]
  }
]
```

Respond ONLY with the JSON array.
/no_think
