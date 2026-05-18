#!/bin/bash
# Logic bug target collector - web frameworks + LLM agents
# Usage: ./logic_collect.sh <mode> <output_dir>

set -euo pipefail

MODE="${1:-all}"
OUTPUT_DIR="${2:-/tmp/opentarget-v3/raw}"
mkdir -p "$OUTPUT_DIR"

collect_web_npm() {
  echo ">>> [npm] Web frameworks & middleware..."

  # Small/medium web frameworks on npm
  gh search repos "web framework" --language=TypeScript --sort=stars --stars="500..15000" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_ts_frameworks.json" || true

  # Template engines (SSTI surface)
  gh search repos "template engine" --language=JavaScript --sort=stars --stars="200..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_template_engines.json" || true

  # Bun/Deno ecosystem
  gh search repos "bun" --language=TypeScript --sort=updated --stars="500..20000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_bun_deno.json" || true

  # Proxy / SSRF surface
  gh search repos "proxy middleware" --sort=stars --stars="100..8000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_proxy.json" || true

  # File upload / multipart parsers
  gh search repos "multipart upload" --language=JavaScript --sort=stars --stars="200..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_upload.json" || true
}

collect_web_pypi() {
  echo ">>> [PyPI] Python web frameworks & ASGI..."

  # Python ASGI/web frameworks
  gh search repos "asgi framework" --language=Python --sort=stars --stars="300..15000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_python_asgi.json" || true

  # Python template engines
  gh search repos "template engine" --language=Python --sort=stars --stars="200..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_python_template.json" || true

  # Python serialization/deserialization
  gh search repos "serialization" --language=Python --sort=stars --stars="200..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_python_serial.json" || true

  # Python auth/session libs
  gh search repos "authentication" --language=Python --sort=updated --stars="500..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_python_auth.json" || true

  # FastAPI/Starlette plugins
  gh search repos "fastapi" --language=Python --sort=updated --stars="200..8000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_python_fastapi.json" || true
}

collect_llm_agent() {
  echo ">>> [LLM] Agent frameworks & tool execution..."

  # LLM agent frameworks
  gh search repos "ai agent framework" --sort=stars --stars="500..50000" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_agent_framework.json" || true

  # MCP servers (Model Context Protocol)
  gh search repos "mcp server" --sort=updated --stars="50..10000" --limit=20 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_mcp.json" || true

  # Code interpreter / sandbox
  gh search repos "code interpreter" --sort=stars --stars="100..20000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_interpreter.json" || true

  # LLM tool calling / function execution
  gh search repos "function calling llm" --sort=updated --stars="100..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_function_call.json" || true

  # RAG pipelines (injection surface)
  gh search repos "rag pipeline" --sort=updated --stars="100..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_rag.json" || true

  # Sandbox / isolation
  gh search repos "sandbox execution python" --sort=stars --stars="100..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_sandbox.json" || true

  # LangChain ecosystem tools
  gh search repos "langchain tool" --sort=updated --stars="50..5000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/llm_langchain_tools.json" || true
}

collect_supply_chain() {
  echo ">>> [Supply Chain] npm/PyPI parsers, validators, middleware..."

  # npm: parsers & validators (high download, low review)
  gh search repos "validator" --language=JavaScript --sort=stars --stars="200..8000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_npm_validator.json" || true

  gh search repos "sanitize" --language=JavaScript --sort=stars --stars="100..5000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_npm_sanitize.json" || true

  gh search repos "xml parser" --language=JavaScript --sort=stars --stars="200..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_npm_xml.json" || true

  gh search repos "yaml parser" --language=JavaScript --sort=stars --stars="200..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_npm_yaml.json" || true

  gh search repos "multipart" --language=JavaScript --sort=stars --stars="100..5000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_npm_multipart.json" || true

  gh search repos "cookie" --language=JavaScript --sort=stars --stars="200..8000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_npm_cookie.json" || true

  # npm: auth/JWT/OAuth (auth bypass surface)
  gh search repos "jwt" --language=TypeScript --sort=stars --stars="200..8000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_npm_jwt.json" || true

  gh search repos "oauth" --language=JavaScript --sort=stars --stars="200..8000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_npm_oauth.json" || true

  # PyPI: parsers & validators
  gh search repos "url parse" --language=Python --sort=stars --stars="100..5000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_pypi_url.json" || true

  gh search repos "markdown parser" --language=Python --sort=stars --stars="200..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_pypi_markdown.json" || true

  gh search repos "html sanitizer" --language=Python --sort=stars --stars="100..5000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_pypi_sanitizer.json" || true

  # Serialization (deserialization attacks)
  gh search repos "msgpack" --sort=stars --stars="100..5000" --limit=10 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_msgpack.json" || true

  gh search repos "protobuf parser" --sort=stars --stars="100..5000" --limit=10 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/sc_protobuf.json" || true
}

collect_web_extended() {
  echo ">>> [Web Extended] Specific frameworks & middleware..."

  # Express/Koa/Fastify middleware
  gh search repos "express middleware" --language=JavaScript --sort=stars --stars="200..8000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_express_mw.json" || true

  gh search repos "fastify plugin" --language=JavaScript --sort=stars --stars="100..5000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_fastify_plugin.json" || true

  # Specific small frameworks (Hono, Elysia, Fresh, etc.)
  gh search repos "hono" --language=TypeScript --sort=updated --stars="100..20000" --limit=10 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_hono.json" || true

  gh search repos "elysia" --language=TypeScript --sort=updated --stars="100..15000" --limit=10 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_elysia.json" || true

  # GraphQL engines (injection surface)
  gh search repos "graphql server" --language=TypeScript --sort=stars --stars="200..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_graphql.json" || true

  # Go/Rust middleware & routers
  gh search repos "middleware" --language=Go --sort=stars --stars="200..10000" --limit=15 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_go_middleware.json" || true

  gh search repos "actix middleware" --language=Rust --sort=stars --stars="100..5000" --limit=10 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_rust_actix.json" || true

  # Static file serving / upload (path traversal surface)
  gh search repos "static file server" --sort=stars --stars="100..5000" --limit=10 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_static_serve.json" || true

  gh search repos "file upload" --language=Python --sort=stars --stars="100..5000" --limit=10 \
    --json name,owner,stargazersCount,updatedAt,description,url 2>/dev/null > "$OUTPUT_DIR/web_upload_py.json" || true
}

case "$MODE" in
  web-npm) collect_web_npm ;;
  web-pypi) collect_web_pypi ;;
  llm-agent) collect_llm_agent ;;
  supply-chain) collect_supply_chain ;;
  web-extended) collect_web_extended ;;
  all)
    collect_web_npm
    collect_web_pypi
    collect_llm_agent
    collect_supply_chain
    collect_web_extended
    ;;
  *) echo "Unknown mode: $MODE"; exit 1 ;;
esac

echo ">>> Collection complete. Results in $OUTPUT_DIR/"
ls -la "$OUTPUT_DIR/"
