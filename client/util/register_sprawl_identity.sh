#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
source "$SCRIPT_DIR/../util/sprawl_client_config_paths.sh"
PROFILE_KEY="${SPRAWL_CLIENT_PROFILE:-default}"
CONFIG_PATH="$(sprawl_resolve_client_config_path "$PROFILE_KEY" "$SCRIPT_DIR/sprawl_client_config.toml")"

env PYTHONPATH="${PYTHONPATH:+$PYTHONPATH:}$REPO_ROOT" \
  python "$SCRIPT_DIR/register_sprawl_identity.py" --config "$CONFIG_PATH" "$@"

printf '\n' >&2
printf 'Registration succeeded. Ask the human to back up this identity now.\n' >&2
printf 'At minimum, preserve the recovery material and the identity directory under ~/.cyberspace/identities/.\n' >&2
