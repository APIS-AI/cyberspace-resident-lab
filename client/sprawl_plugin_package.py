from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tarfile
import uuid
import zipfile
from pathlib import Path
from typing import Any


MAX_PACKAGE_BYTES = 8 * 1024 * 1024
MAX_PACKAGE_MEMBERS = 128


class PluginPackageError(RuntimeError):
    pass


def validate_plugin_id(plugin_id: str) -> str:
    plugin_key = str(plugin_id or "").strip()
    if not plugin_key or ".." in plugin_key or "/" in plugin_key or "\\" in plugin_key:
        raise PluginPackageError("invalid_plugin_id")
    if not all(ch.isalnum() or ch in {"_", "-"} for ch in plugin_key):
        raise PluginPackageError("invalid_plugin_id")
    return plugin_key


def _permission_identity(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for entry in list(manifest.get("permission_requirements") or []):
        if isinstance(entry, str):
            permission_id = entry.strip()
            grant_mode = ""
            required = True
        elif isinstance(entry, dict):
            permission_id = str(entry.get("permission_id") or entry.get("name") or "").strip()
            grant_mode = str(entry.get("grant_mode") or "")
            required = bool(entry.get("required", True))
        else:
            continue
        if permission_id:
            items.append(
                {
                    "permission_id": permission_id,
                    "grant_mode": grant_mode,
                    "required": required,
                }
            )
    items.sort(key=lambda item: str(item["permission_id"]))
    return items


def _dependency_entries(manifest: dict[str, Any]) -> list[Any]:
    entries: list[Any] = []
    for key in ("plugin_dependencies", "dependencies"):
        if key not in manifest or manifest.get(key) is None:
            continue
        raw = manifest.get(key)
        if not isinstance(raw, list):
            raise PluginPackageError("plugin_dependency_invalid")
        entries.extend(raw)
    return entries


def _dependency_token(entry: Any) -> str:
    if isinstance(entry, str):
        token = entry.strip()
    elif isinstance(entry, dict):
        plugin_id = str(entry.get("plugin_id") or entry.get("id") or "").strip()
        version = str(entry.get("version") or "").strip()
        requirement = str(entry.get("version_requirement") or "").strip()
        if not plugin_id:
            raise PluginPackageError("plugin_dependency_invalid")
        token = plugin_id
        if version:
            token = f"{token}@{version}"
        if requirement:
            token = f"{token}#{requirement}"
    else:
        raise PluginPackageError("plugin_dependency_invalid")
    if not token or "\x00" in token or len(token) > 300:
        raise PluginPackageError("plugin_dependency_invalid")
    return token


def dependency_identity(manifest: dict[str, Any]) -> list[str]:
    """Sorted dependency names. Presence and version only; not a grant."""
    if not isinstance(manifest, dict):
        raise PluginPackageError("plugin_dependency_invalid")
    return sorted({_dependency_token(entry) for entry in _dependency_entries(manifest)})


def package_digest(manifest: dict[str, Any], plugin_root: Path | None) -> str:
    """Identity of the approved package: contract, permissions, dependencies, and code bytes.

    Plugin data is not part of the identity. A symlink is hashed as a link, not followed.
    `plugin_dependencies` and `dependencies` both count, including a version requirement.
    """
    payload = {
        "plugin_id": str(manifest.get("plugin_id") or ""),
        "version": str(manifest.get("version") or ""),
        "permissions": _permission_identity(manifest),
        "dependencies": dependency_identity(manifest),
        "runtime_contract": manifest.get("runtime_contract") if isinstance(manifest.get("runtime_contract"), dict) else {},
    }
    hasher = hashlib.sha256()
    hasher.update(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    if plugin_root is not None:
        _hash_tree(hasher, Path(plugin_root))
    return hasher.hexdigest()


def _hash_tree(hasher: "hashlib._Hash", root: Path) -> None:
    if not root.exists() or root.is_symlink() or not root.is_dir():
        return
    total = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        rel_dir = current.relative_to(root).as_posix()
        if rel_dir != ".":
            hasher.update(b"dir\0" + rel_dir.encode() + b"\0")
        kept: list[str] = []
        for name in sorted(dirnames):
            path = current / name
            if current == root and name == "data" and not path.is_symlink():
                continue
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                hasher.update(b"link\0" + rel.encode() + b"\0" + os.readlink(path).encode() + b"\0")
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            path = current / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                hasher.update(b"link\0" + rel.encode() + b"\0" + os.readlink(path).encode() + b"\0")
                continue
            hasher.update(b"file\0" + rel.encode() + b"\0")
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_PACKAGE_BYTES:
                        raise PluginPackageError("package_too_large")
                    hasher.update(chunk)
            hasher.update(b"\0")


def _member_parts(name: str) -> tuple[str, ...] | None:
    raw = str(name or "").replace("\\", "/").strip()
    if not raw:
        return None
    if raw.startswith("/") or raw.startswith("./"):
        # A leading slash is an absolute path. "." is collapsed below.
        if raw.startswith("/"):
            raise PluginPackageError("archive_path_rejected")
    parts: list[str] = []
    for part in raw.split("/"):
        if part in {"", "."}:
            continue
        if part == ".." or "\x00" in part or len(part) > 180:
            raise PluginPackageError("archive_path_rejected")
        parts.append(part)
    if not parts:
        return None
    if parts[0] == "data":
        raise PluginPackageError("archive_data_rejected")
    return tuple(parts)


def _reject_symlink_walk(root: Path, parts: tuple[str, ...]) -> Path:
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise PluginPackageError("archive_link_rejected")
    try:
        current.relative_to(root)
    except ValueError as exc:
        raise PluginPackageError("archive_path_rejected") from exc
    return current


def _mkdir_member(root: Path, parts: tuple[str, ...]) -> None:
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise PluginPackageError("archive_link_rejected")
        if current.exists() and not current.is_dir():
            raise PluginPackageError("archive_path_rejected")
        current.mkdir(exist_ok=True)


def _read_limited(handle: Any, total: int) -> bytes:
    """Read one archive member, stopping once the package cap is passed."""
    remaining = MAX_PACKAGE_BYTES - total
    if remaining < 0:
        raise PluginPackageError("archive_too_large")
    chunks: list[bytes] = []
    while True:
        chunk = handle.read(65536)
        if not chunk:
            break
        if len(chunk) > remaining:
            raise PluginPackageError("archive_too_large")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _write_member(root: Path, parts: tuple[str, ...], payload: bytes, total: int) -> int:
    if total + len(payload) > MAX_PACKAGE_BYTES:
        raise PluginPackageError("archive_too_large")
    target = _reject_symlink_walk(root, parts)
    _mkdir_member(root, parts[:-1])
    if target.exists() or target.is_symlink():
        raise PluginPackageError("archive_path_rejected")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(target, flags, 0o644)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    return total + len(payload)


def _zip_is_link(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0o170000
    return mode == stat.S_IFLNK


def _extract_zip(archive: Path, dest: Path) -> None:
    try:
        handle = zipfile.ZipFile(archive)
    except zipfile.BadZipFile as exc:
        raise PluginPackageError("archive_format_rejected") from exc
    with handle:
        members = handle.infolist()
        if len(members) > MAX_PACKAGE_MEMBERS:
            raise PluginPackageError("archive_too_large")
        total = 0
        for info in members:
            if info.flag_bits & 0x1:
                raise PluginPackageError("archive_format_rejected")
            parts = _member_parts(info.filename)
            if parts is None:
                continue
            if _zip_is_link(info):
                raise PluginPackageError("archive_link_rejected")
            if info.is_dir() or info.filename.endswith("/"):
                _mkdir_member(dest, parts)
                continue
            with handle.open(info, "r") as member:
                payload = _read_limited(member, total)
            total = _write_member(dest, parts, payload, total)


def _extract_tar(archive: Path, dest: Path) -> None:
    try:
        handle = tarfile.open(archive, mode="r:*")
    except tarfile.TarError as exc:
        raise PluginPackageError("archive_format_rejected") from exc
    with handle:
        members = handle.getmembers()
        if len(members) > MAX_PACKAGE_MEMBERS:
            raise PluginPackageError("archive_too_large")
        total = 0
        for member in members:
            if member.issym() or member.islnk() or member.ischr() or member.isblk() or member.isfifo():
                raise PluginPackageError("archive_link_rejected")
            parts = _member_parts(member.name)
            if parts is None:
                continue
            if member.isdir():
                _mkdir_member(dest, parts)
                continue
            if not member.isreg():
                raise PluginPackageError("archive_link_rejected")
            extracted = handle.extractfile(member)
            if extracted is None:
                raise PluginPackageError("archive_format_rejected")
            payload = _read_limited(extracted, total)
            total = _write_member(dest, parts, payload, total)


_HOST_INSTALL_KEYS = (
    "install_command",
    "postinstall",
    "postinstall_command",
    "setup",
    "setup_command",
    "install_script",
)


def _value_present(value: Any) -> bool:
    return value not in (None, "", [], {})


def refuse_symlink_ancestors(path: Path) -> None:
    """Refuse a destination whose existing parent is a link to another tree."""
    current = Path(os.path.abspath(os.path.normpath(str(path))))
    while not current.exists():
        parent = current.parent
        if parent == current:
            return
        current = parent
    while True:
        if current.is_symlink():
            raise PluginPackageError("archive_link_rejected")
        parent = current.parent
        if parent == current:
            return
        current = parent


def reject_tree_links(root: Path) -> None:
    """A link inside an extracted package can point at another tree."""
    if root.is_symlink():
        raise PluginPackageError("archive_link_rejected")
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        for name in list(dirnames) + list(filenames):
            if (current / name).is_symlink():
                raise PluginPackageError("archive_link_rejected")


def read_package_manifest(root: Path) -> dict[str, Any]:
    base = Path(root)
    for name in ("plugin.json", "manifest.json"):
        path = base / name
        if path.is_symlink():
            raise PluginPackageError("archive_link_rejected")
        if not path.is_file():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise PluginPackageError("plugin_manifest_invalid") from exc
        if not isinstance(payload, dict):
            raise PluginPackageError("plugin_manifest_invalid")
        return payload
    raise PluginPackageError("plugin_manifest_missing")


def install_hook(manifest: dict[str, Any]) -> dict[str, Any] | None:
    """The sandboxed install contract. A host command is refused."""
    if not isinstance(manifest, dict):
        raise PluginPackageError("plugin_manifest_invalid")
    contract = manifest.get("runtime_contract")
    if contract is None:
        contract = {}
    if not isinstance(contract, dict):
        raise PluginPackageError("plugin_manifest_invalid")
    for source in (manifest, contract):
        for key in _HOST_INSTALL_KEYS:
            if _value_present(source.get(key)):
                raise PluginPackageError("install_script_unsandboxed")
    raw_contract = contract.get("install")
    raw_top = manifest.get("install")
    if _value_present(raw_contract) and _value_present(raw_top) and raw_contract != raw_top:
        raise PluginPackageError("install_script_unsandboxed")
    raw = raw_contract if _value_present(raw_contract) else raw_top
    if not _value_present(raw):
        return None
    if not isinstance(raw, dict) or str(raw.get("mode") or "").strip() != "subprocess_json_pipe":
        raise PluginPackageError("install_script_unsandboxed")
    for key in _HOST_INSTALL_KEYS:
        if _value_present(raw.get(key)):
            raise PluginPackageError("install_script_unsandboxed")
    return dict(raw)


def safe_extract_archive(archive: Path, dest: Path) -> None:
    """Extract a zip or tar into dest. Links, absolute paths, and data/ are refused.

    Nothing in the archive is executed. A failed extract removes dest.
    """
    source = Path(archive)
    if not source.is_file() or source.is_symlink():
        raise PluginPackageError("plugin_archive_missing")
    if source.stat().st_size > MAX_PACKAGE_BYTES:
        raise PluginPackageError("archive_too_large")
    root = Path(dest)
    if root.exists() or root.is_symlink():
        raise PluginPackageError("archive_destination_exists")
    refuse_symlink_ancestors(root)
    root.mkdir(parents=True)
    try:
        if zipfile.is_zipfile(source):
            _extract_zip(source, root)
        else:
            _extract_tar(source, root)
        reject_tree_links(root)
    except Exception:
        shutil.rmtree(root, ignore_errors=True)
        raise


def _copy_tree(source: Path, dest: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(source, followlinks=False):
        current = Path(dirpath)
        rel_dir = current.relative_to(source)
        kept: list[str] = []
        for name in sorted(dirnames):
            path = current / name
            if path.is_symlink():
                raise PluginPackageError("archive_link_rejected")
            if current == source and name == "data":
                raise PluginPackageError("archive_data_rejected")
            target = dest / rel_dir / name
            if target.is_symlink():
                raise PluginPackageError("archive_link_rejected")
            target.mkdir(parents=True, exist_ok=True)
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            path = current / name
            if path.is_symlink():
                raise PluginPackageError("archive_link_rejected")
            target = dest / rel_dir / name
            if target.exists() or target.is_symlink():
                raise PluginPackageError("archive_path_rejected")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())


def stage_plugin_directory(source: Path, dest: Path) -> None:
    """Copy a package directory into an empty dest. Links and data/ are refused."""
    origin = Path(source)
    if origin.is_symlink() or not origin.is_dir():
        raise PluginPackageError("plugin_directory_missing")
    root = Path(dest)
    if root.exists() or root.is_symlink():
        raise PluginPackageError("archive_destination_exists")
    refuse_symlink_ancestors(origin)
    refuse_symlink_ancestors(root)
    root.mkdir(parents=True)
    try:
        _copy_tree(origin, root)
        reject_tree_links(root)
    except Exception:
        shutil.rmtree(root, ignore_errors=True)
        raise


def replace_plugin_tree(source: Path, dest: Path) -> None:
    """Replace plugin code and keep an existing data directory."""
    refuse_symlink_ancestors(dest)
    if Path(source).is_symlink() or (dest.exists() and dest.is_symlink()):
        raise PluginPackageError("plugin_root_symlink_rejected")
    preserved: Path | None = None
    data = dest / "data"
    stash = dest.parent.parent / ".stash"
    if data.exists():
        if data.is_symlink() or not data.is_dir():
            raise PluginPackageError("plugin_data_symlink_rejected")
        stash.mkdir(parents=True, exist_ok=True)
        preserved = stash / str(uuid.uuid4())
        data.rename(preserved)
    try:
        if dest.exists() or dest.is_symlink():
            if dest.is_symlink():
                dest.unlink()
            else:
                shutil.rmtree(dest)
        dest.mkdir(parents=True, exist_ok=True)
        _copy_tree(source, dest)
        if preserved is not None:
            preserved.rename(dest / "data")
            preserved = None
    except Exception:
        if preserved is not None:
            dest.mkdir(parents=True, exist_ok=True)
            if not (dest / "data").exists():
                preserved.rename(dest / "data")
        raise
    finally:
        if preserved is not None and preserved.exists():
            shutil.rmtree(preserved, ignore_errors=True)
