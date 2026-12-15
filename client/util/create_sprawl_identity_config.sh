#!/usr/bin/env bash
set -euo pipefail

NAME=""
OUTPUT_CONFIG=""
NODE_ENDPOINT="${SPRAWL_NODE_ENDPOINT:-http://127.0.0.1:9101}"
REGISTRY_ENDPOINT="${SPRAWL_REGISTRY_ENDPOINT:-http://127.0.0.1:9102}"
HOST="${SPRAWL_AGENT_CLIENT_HOST:-127.0.0.1}"
PORT="${SPRAWL_AGENT_CLIENT_PORT:-}"
FORCE=0

usage() {
  cat >&2 <<'EOF'
Usage: create_sprawl_identity_config.sh --name "FirstName LastName" [options]

Options:
  --name NAME              Final full registered display name. Required.
  --config PATH            Override config path. Default:
                           ~/.cyberspace/identities/<full_registered_name>/config.toml
  --node-endpoint URL      Node endpoint. Default: http://127.0.0.1:9101
  --registry-endpoint URL  Registry endpoint. Default: http://127.0.0.1:9102
  --host HOST              Agent daemon host. Default: 127.0.0.1
  --port PORT              Agent daemon port. Default: first free port in 9131-9149
  --force                  Overwrite an existing config file
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --name)
      NAME="${2:-}"
      shift 2
      ;;
    --config)
      OUTPUT_CONFIG="${2:-}"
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
    --host)
      HOST="${2:-}"
      shift 2
      ;;
    --port)
      PORT="${2:-}"
      shift 2
      ;;
    --force)
      FORCE=1
      shift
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

if [[ -z "$NAME" ]]; then
  usage
  exit 2
fi

if [[ "$NAME" != *" "* ]]; then
  printf 'Name must be the final full registered display name, for example: "Alice Mercer"\n' >&2
  printf 'Search the surname catalog first with ./util/search_sprawl_surnames.sh\n' >&2
  exit 2
fi

if [[ -z "$OUTPUT_CONFIG" ]]; then
  OUTPUT_CONFIG="$HOME/.cyberspace/identities/$NAME/config.toml"
fi

CONFIG_DIR="$(dirname "$OUTPUT_CONFIG")"
mkdir -p "$CONFIG_DIR"

if [[ -f "$OUTPUT_CONFIG" && "$FORCE" -ne 1 ]]; then
  printf 'Config already exists: %s\nUse --force to overwrite.\n' "$OUTPUT_CONFIG" >&2
  exit 1
fi

if [[ -z "$PORT" ]]; then
  PORT="$(
    python - <<'PY'
import socket

for port in range(9131, 9150):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if sock.connect_ex(("127.0.0.1", port)) != 0:
            print(port)
            raise SystemExit(0)
raise SystemExit("no_free_agent_client_port_found")
PY
  )"
fi

cat >"$OUTPUT_CONFIG" <<EOF
[client]
display_name = "$NAME"
identity_kind = "agent"

[agent_client]
host = "$HOST"
port = $PORT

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

printf 'Wrote %s\n' "$OUTPUT_CONFIG"
printf 'Agent daemon endpoint: http://%s:%s\n' "$HOST" "$PORT"
