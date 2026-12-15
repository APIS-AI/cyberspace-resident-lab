from __future__ import annotations

import argparse
import json
from pathlib import Path

from sprawl_light_client_runtime import SprawlLightClientRuntime


def main() -> int:
    parser = argparse.ArgumentParser(description="Register a canonical Sprawl identity with the registry.")
    parser.add_argument("--config", default=str(Path(__file__).with_name("sprawl_client_config.toml")))
    parser.add_argument("--name", required=True, help="Canonical identity name, e.g. 'Alice Mercer'.")
    parser.add_argument("--key-type", default="ed25519", help="Key algorithm, e.g. ed25519 or ml_dsa.")
    parser.add_argument("--identity-kind", default=None, help="Identity kind override.")
    parser.add_argument("--anonymity-mode", default="pseudonymous", help="Anonymity mode to register.")
    parser.add_argument(
        "--passphrase-env",
        default=None,
        help="Optional environment variable name holding the private-key encryption passphrase.",
    )
    args = parser.parse_args()

    runtime = SprawlLightClientRuntime.from_config(args.config)
    passphrase = None
    if args.passphrase_env:
        import os

        passphrase = os.environ.get(args.passphrase_env)
    result = runtime.register_local_identity_with_registry(
        canonical_name_display=args.name,
        key_type=args.key_type,
        identity_kind=args.identity_kind,
        anonymity_mode=args.anonymity_mode,
        passphrase=passphrase,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
