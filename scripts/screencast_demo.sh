#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
CONFIG_EXAMPLE="${CONFIG_EXAMPLE:-configs/audit.screencast.yml.example}"
CONFIG_PATH="${CONFIG_PATH:-configs/audit.screencast.yml}"

cd "$ROOT_DIR"

print_step() {
  printf '\n== %s ==\n' "$1"
}

require_token() {
  if [[ -z "${SECURITM_TOKEN:-}" ]]; then
    echo "SECURITM_TOKEN is not set"
    exit 2
  fi
}

ensure_config() {
  if [[ ! -f "$CONFIG_PATH" ]]; then
    cp "$CONFIG_EXAMPLE" "$CONFIG_PATH"
    echo "Created local screencast config: $CONFIG_PATH"
  fi
}

run_agent() {
  "$PYTHON_BIN" -m securitm_audit_agent -c "$CONFIG_PATH" "$@"
}

prepare() {
  print_step "Prepare demo config"
  ensure_config
  echo "Template: $CONFIG_EXAMPLE"
  echo "Local config: $CONFIG_PATH"
  echo "JSON report: audit-report.screencast.json"
  echo "PDF report: audit-report.screencast.pdf"
  echo "Fallback tasks: securitm-task-fallback.screencast.json"
}

dry_run() {
  print_step "Dry-run"
  ensure_config
  run_agent --dry-run -v
}

local_run() {
  print_step "Local run without API"
  ensure_config
  run_agent --no-api -v
}

api_run() {
  print_step "Run with SecurITM API"
  ensure_config
  require_token
  run_agent -vv
}

api_repeat() {
  print_step "Repeat run to show task reuse"
  ensure_config
  require_token
  run_agent -vv
}

show_outputs() {
  print_step "Show generated files"
  ls -l \
    audit-report.screencast.json \
    audit-report.screencast.pdf \
    securitm-task-fallback.screencast.json 2>/dev/null || true
}

all() {
  prepare
  dry_run
  local_run
  api_run
  api_repeat
  show_outputs
}

usage() {
  cat <<'EOF'
Usage: ./scripts/screencast_demo.sh <command>

Commands:
  prepare     Copy configs/audit.screencast.yml.example to local config if needed
  dry-run     Show planned checks
  local       Run audit without API
  api         Run audit with SecurITM API
  api-repeat  Run audit again to demonstrate duplicate protection
  show        Show generated report files
  all         Run the whole scenario in sequence
EOF
}

case "${1:-}" in
  prepare) prepare ;;
  dry-run) dry_run ;;
  local) local_run ;;
  api) api_run ;;
  api-repeat) api_repeat ;;
  show) show_outputs ;;
  all) all ;;
  *)
    usage
    exit 1
    ;;
esac
