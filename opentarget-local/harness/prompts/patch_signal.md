# Phase 4: Patch Signal Classification

You are a security researcher. Classify recent commit messages and diffs for security-relevant signals.

## Signal levels

### Strong (+2 each)
- bounds check added
- auth condition strengthened
- parser state transition changed
- length/size validation added
- path normalization changed
- integer overflow fix
- memory allocation pattern changed
- sandbox/isolation logic changed
- tool execution permission check added
- eval/exec call pattern changed

### Medium (+1 each)
- error handling path changed
- new protocol/encoding support
- async/concurrency logic changed
- new tool/plugin interface added
- LLM output parsing logic changed
- URL fetch/redirect logic changed

### Weak (0, ignore)
- refactor only, logging/metrics, style/formatting, test-only, docs

### Negative (-1 each)
- security input validation added
- fuzzing infrastructure added
- SECURITY.md added
- sandbox hardening / isolation layer added
- tool execution allowlist introduced

## Input
You will receive a list of recent commit messages (and optionally short diffs) for a project.

## Output format (strict JSON)
```json
{
  "project": "owner/repo",
  "signal_score": N,
  "strong_signals": ["description of each"],
  "medium_signals": ["description of each"],
  "negative_signals": ["description of each"],
  "summary": "one sentence assessment"
}
```

Respond ONLY with JSON.
/no_think
