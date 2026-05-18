#!/bin/bash
# Real data collector using GitHub CLI
# Usage: ./github_collect.sh <mode> [query]
# Modes: native, llm-agent, web-framework, dependency

set -euo pipefail

MODE="${1:-native}"
OUTPUT_DIR="${2:-/tmp/opentarget-candidates}"
mkdir -p "$OUTPUT_DIR"

collect_native() {
  echo ">>> Collecting native addon / C/C++ parser targets..."

  # Node.js native addons (napi, node-gyp based, with stars)
  gh search repos "napi addon" --language=C++ --sort=stars --stars=">50" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/native_node_napi.json" || true

  # Node.js binding libraries
  gh search repos "node binding" --language=C++ --sort=stars --stars=">100" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/native_node_binding.json" || true

  # C parser libraries (file/network format parsers)
  gh search repos "parser library" --language=C --sort=updated --stars=">200" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/native_parser_c.json" || true

  # C++ codec/decoder/encoder
  gh search repos "decoder" --language=C++ --sort=updated --stars=">100" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/native_codec.json" || true

  # Rust parsers (potential unsafe)
  gh search repos "parser" --language=Rust --sort=updated --stars=">200" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/native_rust_parser.json" || true

  # Single-header C/C++ libraries (often minimal review)
  gh search repos "single header" --language=C --sort=stars --stars=">100" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/native_single_header.json" || true
}

collect_llm_agent() {
  echo ">>> Collecting LLM agent / AI tool targets..."

  # LLM agent frameworks
  gh search repos "llm agent" --sort=updated --stars=">500" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_agent_frameworks.json" || true

  # MCP servers
  gh search repos "mcp server" --sort=updated --stars=">50" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_mcp_servers.json" || true

  # Code interpreter / sandbox
  gh search repos "code interpreter sandbox" --sort=updated --stars=">100" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_code_interpreter.json" || true

  # Tool execution frameworks
  gh search repos "tool execution agent" --sort=updated --stars=">200" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_tool_exec.json" || true
}

collect_web_framework() {
  echo ">>> Collecting small/medium web framework targets..."

  # Bun/Deno frameworks
  gh search repos "bun framework" --sort=stars --stars="100..20000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_bun.json" || true

  # Python ASGI
  gh search repos "asgi framework" --language=Python --sort=stars --stars="100..20000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_python_asgi.json" || true

  # Go web frameworks
  gh search repos "web framework" --language=Go --sort=updated --stars="500..20000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_go.json" || true

  # Rust web frameworks
  gh search repos "web framework" --language=Rust --sort=updated --stars="500..20000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_rust.json" || true
}

enrich_repo() {
  # Get detailed info for a specific repo
  local repo="$1"
  local out="$OUTPUT_DIR/detail_$(echo $repo | tr '/' '_').json"

  echo "{" > "$out"

  # Basic info
  gh repo view "$repo" --json name,owner,stargazersCount,description,primaryLanguage,languages,createdAt,updatedAt,securityPolicyUrl,vulnerabilityAlerts 2>/dev/null \
    | python3 -c "import json,sys; d=json.load(sys.stdin); print(json.dumps(d, indent=2)[1:-1])" >> "$out" 2>/dev/null || true

  echo ',' >> "$out"

  # Contributors count (proxy for maintainers)
  contributors=$(gh api "repos/$repo/contributors?per_page=5" 2>/dev/null | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo "0")
  echo "\"contributor_count\": $contributors," >> "$out"

  # Check for SECURITY.md
  has_security=$(gh api "repos/$repo/contents/SECURITY.md" 2>/dev/null && echo "true" || echo "false")
  echo "\"has_security_md\": $has_security," >> "$out"

  # Check for fuzzing in CI
  has_fuzz=$(gh api "repos/$repo/contents/.github/workflows" 2>/dev/null | grep -qi "fuzz" && echo "true" || echo "false")
  echo "\"has_ci_fuzzing\": $has_fuzz," >> "$out"

  # Recent commits (last 3 months)
  recent_commits=$(gh api "repos/$repo/commits?since=$(date -v-3m +%Y-%m-%dT00:00:00Z 2>/dev/null || date -d '3 months ago' +%Y-%m-%dT00:00:00Z 2>/dev/null)&per_page=1" 2>/dev/null | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null || echo "0")
  echo "\"recent_commits_exist\": $([ "$recent_commits" -gt 0 ] && echo true || echo false)" >> "$out"

  echo "}" >> "$out"
  cat "$out"
}

case "$MODE" in
  native) collect_native ;;
  llm-agent) collect_llm_agent ;;
  web-framework) collect_web_framework ;;
  all)
    collect_native
    collect_llm_agent
    collect_web_framework
    ;;
  enrich) enrich_repo "$3" ;;
  *) echo "Unknown mode: $MODE"; exit 1 ;;
esac

echo ">>> Collection complete. Results in $OUTPUT_DIR/"
ls -la "$OUTPUT_DIR/"
