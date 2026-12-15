#!/usr/bin/env bash
set -euo pipefail

QUERY=""
LIMIT=1
NODE_ENDPOINT="${SPRAWL_NODE_ENDPOINT:-http://127.0.0.1:9101}"
REGISTRY_ENDPOINT="${SPRAWL_REGISTRY_ENDPOINT:-http://127.0.0.1:9102}"

usage() {
  cat >&2 <<'EOF'
Usage: search_sprawl_surnames.sh [options]

Check one typed last name. The catalog is not listed.

Options:
  --query TEXT             One last name
  --limit N                Ignored. One name is checked.
  --node-endpoint URL      Node endpoint. Default: http://127.0.0.1:9101
  --registry-endpoint URL  Registry endpoint. Default: http://127.0.0.1:9102
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --query)
      QUERY="${2:-}"
      shift 2
      ;;
    --limit)
      LIMIT="${2:-}"
      shift 2
      ;;
    --node-endpoint)
      NODE_ENDPOINT="${2:-}"
      shift 2
      ;;
    --registry-endpoint)
      REGISTRY_ENDPOINT="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      usage
      exit 2
      ;;
  esac
done

if [[ -z "${QUERY// /}" ]]; then
  printf 'Type one last name.\n' >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

CONFIG_PATH="$TMP_DIR/config.toml"
cat >"$CONFIG_PATH" <<EOF
[client]
display_name = "Surname Search"
identity_kind = "agent"

[node]
endpoint = "$NODE_ENDPOINT"

[registry]
endpoint = "$REGISTRY_ENDPOINT"

[storage]
client_home = "."
state_db = "state/client.sqlite"
cache_dir = "cache"
keys_dir = "keys"
logs_dir = "logs"
EOF

exec env \
  SPRAWL_SURNAME_QUERY="$QUERY" \
  SPRAWL_SURNAME_LIMIT="$LIMIT" \
  PYTHONPATH="${PYTHONPATH:+$PYTHONPATH:}$REPO_ROOT" \
  python - "$CONFIG_PATH" <<'PY'
import json
import os
import sys

from sprawl_light_client_runtime import SprawlLightClientRuntime

config_path = sys.argv[1]
query = os.environ.get("SPRAWL_SURNAME_QUERY", "").strip() or None
limit = int(os.environ.get("SPRAWL_SURNAME_LIMIT", "20"))

runtime = SprawlLightClientRuntime.from_config(config_path)
result = runtime.search_registry_surnames(query=query, limit=limit)

for item in result.get("items") or []:
    display = str(item.get("surname_display") or "").strip()
    key = str(item.get("surname_key") or "").strip()
    print(f"{display}\t{key}")
PY
