#!/usr/bin/env bash
set -euo pipefail

sprawl_client_profile_key() {
  local raw="${1:-default}"
  printf '%s' "$raw" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '_'
}

sprawl_client_profile_candidates() {
  local normalized
  normalized="$(sprawl_client_profile_key "${1:-default}")"
  printf '%s\n' "$normalized"
}

sprawl_client_xdg_config_path() {
  local profile_key
  profile_key="$(sprawl_client_profile_key "${1:-default}")"
  printf '%s\n' "${HOME}/.config/cyberspace/${profile_key}/config.toml"
}

sprawl_resolve_client_config_path() {
  local profile_key="${1:-default}"
  shift || true

  if [[ -n "${SPRAWL_CLIENT_CONFIG:-}" ]]; then
    printf '%s\n' "$SPRAWL_CLIENT_CONFIG"
    return
  fi

  local xdg_path
  local candidate_key
  while IFS= read -r candidate_key; do
    xdg_path="$(sprawl_client_xdg_config_path "$candidate_key")"
    if [[ -f "$xdg_path" ]]; then
      printf '%s\n' "$xdg_path"
      return
    fi
  done < <(sprawl_client_profile_candidates "$profile_key")

  local candidate=""
  for candidate in "$@"; do
    if [[ -n "$candidate" && -f "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return
    fi
  done

  xdg_path="$(sprawl_client_xdg_config_path "$profile_key")"
  printf '%s\n' "$xdg_path"
}
