from __future__ import annotations

from dataclasses import dataclass
import errno
from pathlib import Path
import socket

try:
    from .sprawl_light_client_bootstrap import load_config, resolve_paths
except ImportError:  # pragma: no cover
    from sprawl_light_client_bootstrap import load_config, resolve_paths


@dataclass(frozen=True)
class SprawlServerStartupContext:
    surface_name: str
    config_path: Path
    host: str
    port: int
    client_home: Path
    state_db: Path
    keys_dir: Path


def build_startup_context(
    *,
    surface_name: str,
    config_path: str | Path,
    host: str,
    port: int,
) -> SprawlServerStartupContext:
    resolved_config = Path(config_path).expanduser().resolve()
    config = load_config(resolved_config)
    paths = resolve_paths(config, config_path=resolved_config)
    return SprawlServerStartupContext(
        surface_name=surface_name,
        config_path=resolved_config,
        host=host,
        port=port,
        client_home=paths.client_home,
        state_db=paths.state_db,
        keys_dir=paths.keys_dir,
    )


def emit_startup_banner(context: SprawlServerStartupContext) -> None:
    lines = [
        f"[{context.surface_name}] startup",
        f"  bind: http://{context.host}:{context.port}",
        f"  config_path: {context.config_path}",
        f"  client_home: {context.client_home}",
        f"  state_db: {context.state_db}",
        f"  keys_dir: {context.keys_dir}",
    ]
    print("\n".join(lines), flush=True)


def ensure_bind_available(context: SprawlServerStartupContext) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((context.host, context.port))
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            raise RuntimeError(
                "\n".join(
                    [
                        f"{context.surface_name.lower().replace(' ', '_')}_port_conflict",
                        f"bind=http://{context.host}:{context.port}",
                        f"config_path={context.config_path}",
                        f"client_home={context.client_home}",
                        f"state_db={context.state_db}",
                        f"keys_dir={context.keys_dir}",
                        "stop the conflicting service or choose a different port for this profile",
                    ]
                )
            ) from exc
        raise
    finally:
        sock.close()
