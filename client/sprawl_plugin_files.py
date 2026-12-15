from __future__ import annotations

import errno
import os
import re
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


_MAX_BYTES = 1024 * 1024
_MAX_LIST = 256
_MAX_DEPTH = 16
_MAX_ROOTS = 32
_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class PluginFileDenied(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class PluginFileRoot:
    name: str
    path: str
    access: str


def load_plugin_file_grant(
    value: dict[str, Any],
    *,
    forbidden: tuple[Path, ...] | list[Path] = (),
) -> tuple[PluginFileRoot, ...]:
    """Directories the owner named. A permission is not a path."""
    if not isinstance(value, dict) or set(value) - {"roots"}:
        raise PluginFileDenied("grant_invalid")
    raw = value.get("roots") or []
    if not isinstance(raw, list) or len(raw) > _MAX_ROOTS:
        raise PluginFileDenied("grant_invalid")
    blocked = tuple(_absolute(Path(item)) for item in forbidden)
    found: list[PluginFileRoot] = []
    names: set[str] = set()
    for item in raw:
        if not isinstance(item, dict) or set(item) - {"name", "path", "access"}:
            raise PluginFileDenied("grant_invalid")
        name = item.get("name")
        access = item.get("access")
        raw_path = item.get("path")
        if not isinstance(name, str) or _NAME.fullmatch(name) is None or name in names:
            raise PluginFileDenied("grant_invalid")
        if access not in {"read", "write"}:
            raise PluginFileDenied("grant_invalid")
        if not isinstance(raw_path, str):
            raise PluginFileDenied("grant_invalid")
        found.append(PluginFileRoot(name=name, path=_grant_directory(raw_path, blocked), access=access))
        names.add(name)
    found.sort(key=lambda item: item.name)
    return tuple(found)


def plugin_file_scope_document(roots: tuple[PluginFileRoot, ...] | list[PluginFileRoot]) -> dict[str, list[dict[str, str]]]:
    """The grant as stored scope. The host keeps the directory path."""
    if not isinstance(roots, (tuple, list)) or any(not isinstance(item, PluginFileRoot) for item in roots):
        raise PluginFileDenied("grant_invalid")
    ordered = sorted(roots, key=lambda item: item.name)
    return {
        "roots": [
            {"name": item.name, "access": item.access, "path": item.path}
            for item in ordered
        ]
    }


def plugin_file_read(relative: str, *, before_io: Callable[[], PluginFileRoot]) -> bytes:
    """Read one regular file under the directory just authorized."""
    parts = _relative_parts(relative, allow_empty=False)
    root = _authorized(before_io(), writing=False)
    root_fd = _open_root(Path(root.path))
    try:
        parent, name = _parent(root_fd, parts, create=False)
        try:
            kind = _classify(parent, name)
            if kind == "symlink":
                raise PluginFileDenied("symlink_rejected")
            if kind == "missing":
                raise PluginFileDenied("path_missing")
            if kind not in {"file", "link"}:
                raise PluginFileDenied("path_rejected")
            fd = _open_file(parent, name, os.O_RDONLY | os.O_NONBLOCK)
            try:
                return _read_regular(fd)
            finally:
                _close(fd)
        finally:
            _close(parent)
    finally:
        _close(root_fd)


def plugin_file_write(relative: str, body: bytes, *, before_io: Callable[[], PluginFileRoot]) -> int:
    """Replace one file in a write directory. A symlink is not followed."""
    if not isinstance(body, (bytes, bytearray)):
        raise PluginFileDenied("request_rejected")
    payload = bytes(body)
    if len(payload) > _MAX_BYTES:
        raise PluginFileDenied("file_too_large")
    parts = _relative_parts(relative, allow_empty=False)
    root = _authorized(before_io(), writing=True)
    root_fd = _open_root(Path(root.path))
    try:
        parent, name = _parent(root_fd, parts, create=True)
        try:
            _require_replaceable(parent, name)
            temporary = ".sprawl-" + secrets.token_hex(8)
            fd = _open_file(parent, temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode=0o600)
            try:
                _write_all(fd, payload)
                os.fsync(fd)
                _close(fd)
                fd = -1
                _require_replaceable(parent, name)
                os.rename(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
                temporary = ""
            finally:
                if fd >= 0:
                    _close(fd)
                if temporary:
                    _unlink(parent, temporary)
            return len(payload)
        finally:
            _close(parent)
    finally:
        _close(root_fd)


def plugin_file_list(relative: str, *, before_io: Callable[[], PluginFileRoot]) -> list[dict[str, str]]:
    """Names inside one granted directory. A symlink target is not returned."""
    parts = _relative_parts(relative, allow_empty=True)
    root = _authorized(before_io(), writing=False)
    root_fd = _open_root(Path(root.path))
    try:
        if parts:
            directory = _open_child(root_fd, parts, flags=os.O_RDONLY | os.O_DIRECTORY, create_parents=False)
        else:
            directory = os.dup(root_fd)
        try:
            info = os.fstat(directory)
            if not stat.S_ISDIR(info.st_mode):
                raise PluginFileDenied("path_rejected")
            names = os.listdir(directory)
            if len(names) > _MAX_LIST:
                raise PluginFileDenied("list_too_large")
            items: list[dict[str, str]] = []
            for name in sorted(names):
                if not isinstance(name, str) or name in {".", ".."} or "/" in name or "\x00" in name:
                    continue
                items.append({"name": name, "kind": _list_kind(_classify(directory, name))})
            return items
        finally:
            _close(directory)
    finally:
        _close(root_fd)


def _authorized(root: PluginFileRoot, *, writing: bool) -> PluginFileRoot:
    if not isinstance(root, PluginFileRoot):
        raise PluginFileDenied("file_scope_denied")
    if writing and root.access != "write":
        raise PluginFileDenied("access_denied")
    if root.access not in {"read", "write"}:
        raise PluginFileDenied("access_denied")
    return root


def _grant_directory(raw: str, forbidden: tuple[Path, ...]) -> str:
    if not raw or len(raw) > 4096 or "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise PluginFileDenied("path_rejected")
    candidate = Path(raw)
    if not candidate.is_absolute():
        raise PluginFileDenied("path_rejected")
    absolute = _absolute(candidate)
    if len(absolute.parts) < 3:
        raise PluginFileDenied("path_rejected")
    _refuse_links(absolute)
    try:
        fd = os.open(absolute, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise PluginFileDenied("path_rejected") from None
    _close(fd)
    for blocked in forbidden:
        if _covers(absolute, blocked) or _covers(blocked, absolute):
            raise PluginFileDenied("path_rejected")
    return os.fspath(absolute)


def _absolute(path: Path) -> Path:
    return Path(os.path.abspath(os.path.normpath(os.fspath(path))))


def _covers(parent: Path, child: Path) -> bool:
    parent_parts = parent.parts
    child_parts = child.parts
    return len(child_parts) >= len(parent_parts) and child_parts[: len(parent_parts)] == parent_parts


def _refuse_links(path: Path) -> None:
    current = path
    while True:
        try:
            linked = current.is_symlink()
        except OSError:
            raise PluginFileDenied("path_rejected") from None
        if linked:
            raise PluginFileDenied("path_rejected")
        parent = current.parent
        if parent == current:
            return
        current = parent


def _relative_parts(raw: str, *, allow_empty: bool) -> list[str]:
    if not isinstance(raw, str):
        raise PluginFileDenied("path_rejected")
    if raw == "":
        if allow_empty:
            return []
        raise PluginFileDenied("path_rejected")
    if len(raw) > 512 or raw.startswith("/") or raw.startswith("\\") or "\\" in raw:
        raise PluginFileDenied("path_rejected")
    if "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise PluginFileDenied("path_rejected")
    parts = raw.split("/")
    if len(parts) > _MAX_DEPTH:
        raise PluginFileDenied("path_rejected")
    for part in parts:
        if part in {"", ".", ".."} or len(part) > 255:
            raise PluginFileDenied("path_rejected")
    return parts


def _open_root(path: Path) -> int:
    _refuse_links(path)
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise PluginFileDenied("path_rejected") from None


def _parent(root_fd: int, parts: list[str], *, create: bool) -> tuple[int, str]:
    if len(parts) == 1:
        return os.dup(root_fd), parts[0]
    directory = _open_child(
        root_fd,
        parts[:-1],
        flags=os.O_RDONLY | os.O_DIRECTORY,
        create_parents=create,
    )
    return directory, parts[-1]


def _open_child(root_fd: int, parts: list[str], *, flags: int, create_parents: bool) -> int:
    current = root_fd
    opened: list[int] = []
    try:
        for index, part in enumerate(parts):
            last = index == len(parts) - 1
            open_flags = os.O_NOFOLLOW | os.O_CLOEXEC
            if last:
                open_flags |= flags
            else:
                open_flags |= os.O_RDONLY | os.O_DIRECTORY
            fd = _open_name(current, part, open_flags, create=create_parents)
            if last:
                return fd
            opened.append(fd)
            current = fd
    except Exception:
        _close_all(opened)
        raise
    finally:
        if opened:
            _close_all(opened)
    raise PluginFileDenied("path_rejected")


def _open_name(dir_fd: int, name: str, flags: int, *, create: bool, mode: int | None = None) -> int:
    kind = _classify(dir_fd, name)
    if kind == "symlink":
        raise PluginFileDenied("symlink_rejected")
    if kind == "missing":
        if not create:
            raise PluginFileDenied("path_missing")
        try:
            os.mkdir(name, mode=0o700, dir_fd=dir_fd)
        except FileExistsError:
            pass
        except OSError:
            raise PluginFileDenied("path_rejected") from None
    elif kind != "directory":
        raise PluginFileDenied("path_rejected")
    try:
        if mode is None:
            return os.open(name, flags, dir_fd=dir_fd)
        return os.open(name, flags, mode, dir_fd=dir_fd)
    except OSError as exc:
        _raise_open(exc)
    raise PluginFileDenied("path_rejected")


def _open_file(dir_fd: int, name: str, flags: int, *, mode: int | None = None) -> int:
    try:
        if mode is None:
            return os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        return os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, mode, dir_fd=dir_fd)
    except OSError as exc:
        _raise_open(exc)
    raise PluginFileDenied("path_rejected")


def _raise_open(exc: OSError) -> None:
    if exc.errno == errno.ELOOP:
        raise PluginFileDenied("symlink_rejected") from None
    if exc.errno == errno.ENOENT:
        raise PluginFileDenied("path_missing") from None
    raise PluginFileDenied("path_rejected") from None


def _classify(dir_fd: int, name: str) -> str:
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return "missing"
    except OSError:
        raise PluginFileDenied("path_rejected") from None
    if stat.S_ISLNK(info.st_mode):
        return "symlink"
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
        return "file"
    if stat.S_ISREG(info.st_mode):
        return "link"
    return "other"


def _list_kind(kind: str) -> str:
    if kind == "link":
        return "file"
    if kind in {"file", "directory", "symlink"}:
        return kind
    return "other"


def _require_replaceable(dir_fd: int, name: str) -> None:
    kind = _classify(dir_fd, name)
    if kind == "symlink":
        raise PluginFileDenied("symlink_rejected")
    if kind == "missing" or kind == "file":
        return
    if kind == "link" or kind == "other":
        raise PluginFileDenied("link_rejected")
    raise PluginFileDenied("path_rejected")


def _read_regular(fd: int) -> bytes:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise PluginFileDenied("path_rejected")
    if info.st_size > _MAX_BYTES:
        raise PluginFileDenied("file_too_large")
    chunks: list[bytes] = []
    total = 0
    while total <= _MAX_BYTES:
        block = os.read(fd, 65536)
        if not block:
            return b"".join(chunks)
        total += len(block)
        if total > _MAX_BYTES:
            raise PluginFileDenied("file_too_large")
        chunks.append(block)
    raise PluginFileDenied("file_too_large")


def _write_all(fd: int, payload: bytes) -> None:
    view = payload
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise PluginFileDenied("path_rejected")
        view = view[written:]


def _unlink(dir_fd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=dir_fd)
    except OSError:
        return


def _close(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        return


def _close_all(fds: list[int]) -> None:
    while fds:
        _close(fds.pop())
