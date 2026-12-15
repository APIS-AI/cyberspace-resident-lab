from __future__ import annotations

import json
import os
import re
import resource
import selectors
import shutil
import signal
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable



class PluginSandboxError(RuntimeError):
    pass


# Platform signing material. A plugin result, error, or crash must not carry these out.
_PEM_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_BEARER_TOKEN = re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{8,}")
_PEM_PATH = re.compile(r"(?:(?:~|/|\./)[^\s'\"<>]*\.pem)")
_ASSIGNED_SECRET = re.compile(
    r"(?i)\b(session_token|private_key|private_key_path|private_key_pem|signing_key|"
    r"passphrase|recovery_phrase|password|api_key|auth_proof|client_secret)\b"
    r"\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|\S+)"
)
_SECRET_FIELD_NAMES = frozenset({
    "private_key",
    "private_key_pem",
    "private_key_path",
    "signing_key",
    "passphrase",
    "recovery_phrase",
    "session_token",
    "password",
    "password_hash",
    "secret",
    "client_secret",
    "api_key",
    "auth_proof",
    "authorization",
    "bearer",
    "credential",
    "credentials",
    "seed",
    "mnemonic",
})


def redact_platform_secret_text(value: str) -> str:
    """Remove signing keys, key paths, and credential assignments from one string."""
    text = _PEM_PRIVATE_KEY.sub("[redacted]", str(value or ""))
    text = _BEARER_TOKEN.sub("Bearer [redacted]", text)
    text = _PEM_PATH.sub("[redacted]", text)
    return _ASSIGNED_SECRET.sub(lambda match: f"{match.group(1)}=[redacted]", text)


def redact_platform_secrets(value: Any) -> Any:
    """Drop platform credentials from a plugin-visible or agent-visible value."""
    if isinstance(value, str):
        return redact_platform_secret_text(value)
    if isinstance(value, list):
        return [redact_platform_secrets(item) for item in value]
    if isinstance(value, tuple):
        return [redact_platform_secrets(item) for item in value]
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            normalized = str(key).strip().lower()
            if normalized in _SECRET_FIELD_NAMES:
                cleaned[str(key)] = "[redacted]"
                continue
            cleaned[str(key)] = redact_platform_secrets(item)
        return cleaned
    return value


MAX_SANDBOX_STDOUT_CHARS = 64 * 1024
MAX_SANDBOX_STDERR_CHARS = 32 * 1024
MAX_SANDBOX_PROTOCOL_LINE_CHARS = 16 * 1024
MAX_SANDBOX_MEMORY_BYTES = 512 * 1024 * 1024
MAX_SANDBOX_OPEN_FILES = 64
MAX_SANDBOX_PROCESSES = 16
MAX_SANDBOX_STORAGE_BYTES = 8 * 1024 * 1024
_STORAGE_POLL_SECONDS = 0.05
# Applied after bubblewrap has entered its user namespace. RLIMIT_NPROC counts
# processes for that namespace, so a plugin stops at this cap. Setting it on
# the bubblewrap process itself counts the host user and the namespace never starts.
_NPROC_RUN_PY = (
    "import resource, runpy, sys\n"
    f"resource.setrlimit(resource.RLIMIT_NPROC, ({MAX_SANDBOX_PROCESSES}, {MAX_SANDBOX_PROCESSES}))\n"
    "entry = sys.argv[1]\n"
    "sys.argv = sys.argv[1:]\n"
    "runpy.run_path(entry, run_name='__main__')\n"
)
_NPROC_EXEC = (
    "import os, resource, sys\n"
    f"resource.setrlimit(resource.RLIMIT_NPROC, ({MAX_SANDBOX_PROCESSES}, {MAX_SANDBOX_PROCESSES}))\n"
    "os.execv(sys.argv[1], sys.argv[1:])\n"
)


def bubblewrap_available() -> bool:
    return shutil.which("bwrap") is not None


_PLUGIN_RUNTIMES = frozenset({"python", "executable"})
_ELF_MAGIC = b"\x7fELF"


def _prepare_executable(path: Path, *, mark: bool) -> None:
    """An executable runtime is one ELF in the package.

    A script, a link, a setuid file, or a second hard link is refused. The
    execute bit is set on that inode only, and only when the process is started.
    """
    if path.is_symlink():
        raise PluginSandboxError("runtime_executable_rejected")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise PluginSandboxError("runtime_executable_rejected") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise PluginSandboxError("runtime_executable_rejected")
        if info.st_mode & (stat.S_ISUID | stat.S_ISGID):
            raise PluginSandboxError("runtime_executable_rejected")
        if os.read(fd, 4) != _ELF_MAGIC:
            raise PluginSandboxError("runtime_executable_rejected")
        if mark and not info.st_mode & stat.S_IXUSR:
            try:
                os.fchmod(fd, info.st_mode | stat.S_IXUSR)
            except OSError as exc:
                raise PluginSandboxError("runtime_executable_rejected") from exc
    finally:
        os.close(fd)


def _safe_relative_path(path_value: str, *, field_name: str) -> Path:
    raw = str(path_value or "").strip()
    if not raw:
        raise PluginSandboxError(f"{field_name}_missing")
    path = Path(raw)
    if path.is_absolute():
        raise PluginSandboxError(f"{field_name}_must_be_relative")
    if ".." in path.parts:
        raise PluginSandboxError(f"{field_name}_path_escape")
    return path


def _ensure_within(root: Path, target: Path, *, field_name: str) -> Path:
    resolved_root = root.resolve()
    resolved_target = target.resolve()
    try:
        resolved_target.relative_to(resolved_root)
    except ValueError as exc:  # pragma: no cover - defensive
        raise PluginSandboxError(f"{field_name}_path_escape") from exc
    return resolved_target


def _path_without_symlinks(path: Path, *, field_name: str) -> Path:
    """Absolute path whose mount source is the named directory, not a link target."""
    raw = Path(os.path.abspath(os.path.normpath(str(path))))
    current = Path(raw.anchor)
    for part in raw.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise PluginSandboxError(f"{field_name}_symlink_rejected")
    return current


def _apply_process_limits(
    timeout_seconds: int,
    storage_bytes: int,
    *,
    cpu_cap: int = 60,
) -> None:
    cpu_limit = max(1, min(int(timeout_seconds or 1), max(1, int(cpu_cap))))
    file_limit = max(1, int(storage_bytes or 1))
    limit_specs = [
        ("RLIMIT_CORE", (0, 0)),
        ("RLIMIT_AS", (MAX_SANDBOX_MEMORY_BYTES, MAX_SANDBOX_MEMORY_BYTES)),
        ("RLIMIT_CPU", (cpu_limit, cpu_limit + 1)),
        ("RLIMIT_FSIZE", (file_limit, file_limit)),
        ("RLIMIT_NOFILE", (MAX_SANDBOX_OPEN_FILES, MAX_SANDBOX_OPEN_FILES)),
    ]
    for limit_name, values in limit_specs:
        limit_key = getattr(resource, limit_name, None)
        if limit_key is None:
            continue
        try:
            resource.setrlimit(limit_key, values)
        except (OSError, ValueError):
            continue


@dataclass(frozen=True)
class PluginSandboxSpec:
    plugin_id: str
    plugin_root: Path
    plugin_data_dir: Path
    entrypoint_relative: Path
    state_db: Path | None = None
    arguments: tuple[str, ...] = ()
    timeout_seconds: int = 15
    storage_bytes: int = MAX_SANDBOX_STORAGE_BYTES
    runtime: str = "python"

    @property
    def entrypoint_host_path(self) -> Path:
        return _ensure_within(
            self.plugin_root,
            self.plugin_root / self.entrypoint_relative,
            field_name="entrypoint",
        )

    @property
    def entrypoint_sandbox_path(self) -> str:
        return f"/plugin/{self.entrypoint_relative.as_posix()}"


class PluginSandboxRunner:
    def __init__(self, spec: PluginSandboxSpec) -> None:
        self.spec = spec
        self._cancel_requested = False
        self._cancel_lock = threading.Lock()
        self._cancel_write: int | None = None
        self._resident_read_fd: int | None = None

    def cancel(self) -> None:
        """Stop a running session without waiting for its deadline."""
        with self._cancel_lock:
            self._cancel_requested = True
            write_fd = self._cancel_write
        if write_fd is None:
            return
        try:
            os.write(write_fd, b"\n")
        except (BlockingIOError, OSError):
            return

    def _is_cancelled(self) -> bool:
        with self._cancel_lock:
            return self._cancel_requested

    def _storage_nbytes(self) -> int:
        root = self.spec.plugin_data_dir
        if not root.exists():
            return 0
        total = 0
        for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
            for name in filenames:
                try:
                    info = os.lstat(os.path.join(dirpath, name))
                except OSError:
                    continue
                if stat.S_ISREG(info.st_mode):
                    total += info.st_size
        return total

    def _raise_if_cancelled(self, proc: subprocess.Popen[bytes] | None) -> None:
        if not self._is_cancelled():
            return
        if proc is not None:
            self._terminate_process(proc)
        raise PluginSandboxError("plugin_sandbox_cancelled")

    def _raise_if_storage(self, proc: subprocess.Popen[bytes] | None) -> None:
        if self._storage_nbytes() <= self.spec.storage_bytes:
            return
        if proc is not None:
            self._terminate_process(proc)
        raise PluginSandboxError("plugin_sandbox_storage_quota_exceeded")

    def _bind_cancel_pipe(self) -> tuple[int, int]:
        read_fd, write_fd = os.pipe()
        os.set_blocking(read_fd, False)
        os.set_blocking(write_fd, False)
        with self._cancel_lock:
            self._cancel_write = write_fd
            already = self._cancel_requested
        if already:
            try:
                os.write(write_fd, b"\n")
            except OSError:
                pass
        return read_fd, write_fd

    def _release_cancel_pipe(self, read_fd: int, write_fd: int) -> None:
        with self._cancel_lock:
            if self._cancel_write == write_fd:
                self._cancel_write = None
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError:
                pass

    def _consume_fd(self, fd: int) -> None:
        while True:
            try:
                chunk = os.read(fd, 64)
            except BlockingIOError:
                return
            if not chunk:
                return

    @classmethod
    def from_manifest(
        cls,
        *,
        plugin_id: str,
        plugin_root: Path,
        plugin_data_dir: Path,
        state_db: Path | None,
        execution_contract: dict[str, Any],
    ) -> "PluginSandboxRunner":
        mode = str(execution_contract.get("mode") or "").strip()
        if mode != "subprocess_json_pipe":
            raise PluginSandboxError(f"unsupported_execution_mode:{mode or 'missing'}")
        if str(execution_contract.get("host_api_transport") or "") != "stdio_json":
            raise PluginSandboxError("host_api_transport_stdio_json_required")
        if str(execution_contract.get("network_access") or "") != "none":
            raise PluginSandboxError("network_access_none_required")
        if str(execution_contract.get("filesystem_write_scope") or "") != "plugin_data":
            raise PluginSandboxError("filesystem_write_scope_plugin_data_required")
        runtime = str(execution_contract.get("runtime") or "python").strip()
        if runtime not in _PLUGIN_RUNTIMES:
            raise PluginSandboxError("runtime_rejected")
        entrypoint_relative = _safe_relative_path(
            str(execution_contract.get("entrypoint") or ""),
            field_name="entrypoint",
        )
        arguments = execution_contract.get("arguments") or []
        if not isinstance(arguments, list) or not all(isinstance(item, str) for item in arguments):
            raise PluginSandboxError("arguments_must_be_string_list")
        timeout_seconds = int(execution_contract.get("timeout_seconds") or 15)
        if timeout_seconds <= 0 or timeout_seconds > 300:
            raise PluginSandboxError("timeout_seconds_invalid")
        raw_storage = execution_contract.get("storage_bytes", MAX_SANDBOX_STORAGE_BYTES)
        try:
            storage_bytes = int(raw_storage)
        except (TypeError, ValueError) as exc:
            raise PluginSandboxError("storage_bytes_invalid") from exc
        if isinstance(raw_storage, bool) or storage_bytes <= 0 or storage_bytes > MAX_SANDBOX_STORAGE_BYTES:
            raise PluginSandboxError("storage_bytes_invalid")
        plugin_root_path = _path_without_symlinks(Path(plugin_root), field_name="plugin_root")
        plugin_data_path = _path_without_symlinks(Path(plugin_data_dir), field_name="plugin_data_dir")
        state_path = None
        if state_db is not None:
            state_path = _path_without_symlinks(Path(state_db), field_name="state_db")
        spec = PluginSandboxSpec(
            plugin_id=plugin_id,
            plugin_root=plugin_root_path,
            plugin_data_dir=plugin_data_path,
            state_db=state_path,
            entrypoint_relative=entrypoint_relative,
            arguments=tuple(arguments),
            timeout_seconds=timeout_seconds,
            storage_bytes=storage_bytes,
            runtime=runtime,
        )
        spec.plugin_root.mkdir(parents=True, exist_ok=True)
        spec.plugin_data_dir.mkdir(parents=True, exist_ok=True)
        entrypoint_host_path = spec.entrypoint_host_path
        if not entrypoint_host_path.is_file():
            raise PluginSandboxError("entrypoint_missing")
        if runtime == "executable":
            _prepare_executable(spec.plugin_root / spec.entrypoint_relative, mark=False)
        runner = cls(spec)
        runner._require_mount_layout()
        return runner

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self._raise_if_cancelled(None)
        self._raise_if_storage(None)
        if not bubblewrap_available():
            raise PluginSandboxError("bubblewrap_unavailable")
        proc = subprocess.run(
            self._command(),
            input=json.dumps(request, sort_keys=True) + "\n",
            capture_output=True,
            text=True,
            timeout=self.spec.timeout_seconds,
            check=False,
            preexec_fn=self._preexec_fn(),
        )
        self._raise_if_storage(None)
        if len(proc.stdout) > MAX_SANDBOX_STDOUT_CHARS:
            raise PluginSandboxError("plugin_sandbox_stdout_limit_exceeded")
        if len(proc.stderr) > MAX_SANDBOX_STDERR_CHARS:
            raise PluginSandboxError("plugin_sandbox_stderr_limit_exceeded")
        if proc.returncode != 0:
            self._raise_process_failure(proc.returncode, proc.stderr)
        payload = self._parse_stdout(proc.stdout)
        if not isinstance(payload, dict):
            raise PluginSandboxError("plugin_sandbox_invalid_response")
        return payload

    def run_bounded(self) -> None:
        """Run the entrypoint under bubblewrap. A missing sandbox does not retry on the host."""
        self._raise_if_cancelled(None)
        self._raise_if_storage(None)
        if not bubblewrap_available():
            raise PluginSandboxError("bubblewrap_unavailable")
        try:
            proc = subprocess.run(
                self._command(),
                capture_output=True,
                text=True,
                timeout=self.spec.timeout_seconds,
                check=False,
                preexec_fn=self._preexec_fn(),
            )
        except subprocess.TimeoutExpired as exc:
            raise PluginSandboxError("plugin_sandbox_timeout") from exc
        self._raise_if_storage(None)
        if len(proc.stdout) > MAX_SANDBOX_STDOUT_CHARS:
            raise PluginSandboxError("plugin_sandbox_stdout_limit_exceeded")
        if len(proc.stderr) > MAX_SANDBOX_STDERR_CHARS:
            raise PluginSandboxError("plugin_sandbox_stderr_limit_exceeded")
        if proc.returncode != 0:
            self._raise_process_failure(proc.returncode, proc.stderr)

    def spawn_session(self, *, cpu_seconds: int | None = None) -> subprocess.Popen[bytes]:
        """Start one sandboxed process and leave its pipes open for the caller.

        cpu_seconds replaces the one-shot CPU cap. A resident passes the owner lifetime.
        """
        self._raise_if_cancelled(None)
        self._raise_if_storage(None)
        if not bubblewrap_available():
            raise PluginSandboxError("bubblewrap_unavailable")
        if self._resident_read_fd is not None:
            self.release_spawn()
        read_fd, _write_fd = self._bind_cancel_pipe()
        self._resident_read_fd = read_fd
        try:
            proc = subprocess.Popen(
                self._command(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                start_new_session=True,
                preexec_fn=self._preexec_fn(cpu_seconds),
            )
        except Exception:
            self.release_spawn()
            raise
        if proc.stdin is None or proc.stdout is None or proc.stderr is None:  # pragma: no cover - defensive
            self._terminate_process(proc)
            self.release_spawn()
            raise PluginSandboxError("plugin_sandbox_pipe_setup_failed")
        for handle in (proc.stdin, proc.stdout, proc.stderr):
            os.set_blocking(handle.fileno(), False)
        return proc

    def release_spawn(self) -> None:
        read_fd = self._resident_read_fd
        with self._cancel_lock:
            write_fd = self._cancel_write
        self._resident_read_fd = None
        if read_fd is None or write_fd is None:
            return
        self._release_cancel_pipe(read_fd, write_fd)

    def run_session(
        self,
        host_handler: Callable[[dict[str, Any]], tuple[dict[str, Any], list[dict[str, Any]]]],
        *,
        max_messages: int = 128,
    ) -> list[dict[str, Any]]:
        if max_messages <= 0:
            raise PluginSandboxError("max_messages_invalid")
        self._raise_if_cancelled(None)
        self._raise_if_storage(None)
        if not bubblewrap_available():
            raise PluginSandboxError("bubblewrap_unavailable")
        read_fd, write_fd = self._bind_cancel_pipe()
        try:
            proc = subprocess.Popen(
                self._command(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                start_new_session=True,
                preexec_fn=self._preexec_fn(),
            )
            if proc.stdin is None or proc.stdout is None or proc.stderr is None:  # pragma: no cover - defensive
                self._terminate_process(proc)
                raise PluginSandboxError("plugin_sandbox_pipe_setup_failed")
            for handle in (proc.stdin, proc.stdout, proc.stderr):
                os.set_blocking(handle.fileno(), False)
            try:
                return self._collect_session(
                    proc,
                    host_handler,
                    max_messages=max_messages,
                    cancel_fd=read_fd,
                )
            finally:
                self._close_pipe(proc.stdin)
                if proc.poll() is None:
                    self._terminate_process(proc)
        finally:
            self._release_cancel_pipe(read_fd, write_fd)

    def _collect_session(
        self,
        proc: subprocess.Popen[bytes],
        host_handler: Callable[[dict[str, Any]], tuple[dict[str, Any], list[dict[str, Any]]]],
        *,
        max_messages: int,
        cancel_fd: int,
    ) -> list[dict[str, Any]]:
        """Read the plugin until it exits, without blocking past the deadline.

        Stdout and stderr are drained together. A plugin that fills one pipe,
        or never writes a newline, used to stall the session before the
        timeout started. The same loop stops when plugin data passes the
        storage cap, or when cancel() is called.
        """
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        deadline = time.monotonic() + self.spec.timeout_seconds
        transcript: list[dict[str, Any]] = []
        message_count = 0
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        stdout_bytes = 0
        stdout_eof = False
        stderr_eof = False
        selector = selectors.DefaultSelector()
        try:
            selector.register(proc.stdout, selectors.EVENT_READ)
            selector.register(proc.stderr, selectors.EVENT_READ)
            selector.register(cancel_fd, selectors.EVENT_READ)

            def raise_timeout() -> None:
                self._terminate_process(proc)
                raise PluginSandboxError("plugin_sandbox_timeout")

            def fail(code: str) -> None:
                self._terminate_process(proc)
                raise PluginSandboxError(code)

            def ensure_time() -> None:
                if time.monotonic() >= deadline:
                    raise_timeout()

            def ensure_limits() -> None:
                ensure_time()
                self._raise_if_cancelled(proc)
                self._raise_if_storage(proc)

            def absorb(handle: Any, buf: bytearray, *, kind: str) -> bool:
                nonlocal stdout_bytes
                while True:
                    try:
                        chunk = os.read(handle.fileno(), 65536)
                    except BlockingIOError:
                        return False
                    if not chunk:
                        return True
                    if kind == "stdout":
                        stdout_bytes += len(chunk)
                        if stdout_bytes > MAX_SANDBOX_STDOUT_CHARS:
                            fail("plugin_sandbox_stdout_limit_exceeded")
                        buf.extend(chunk)
                        if b"\n" not in buf and len(buf) > MAX_SANDBOX_PROTOCOL_LINE_CHARS:
                            fail("plugin_sandbox_stdout_line_too_large")
                    else:
                        buf.extend(chunk)
                        if len(buf) > MAX_SANDBOX_STDERR_CHARS:
                            fail("plugin_sandbox_stderr_limit_exceeded")
                    if len(chunk) < 65536:
                        return False

            def drain(*, blocking: bool) -> None:
                nonlocal stdout_eof, stderr_eof
                if not selector.get_map():
                    return
                ensure_limits()
                if blocking:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise_timeout()
                    events = selector.select(min(remaining, _STORAGE_POLL_SECONDS))
                    if not events:
                        return
                else:
                    events = selector.select(0)
                handles = [key.fileobj for key, _mask in events]
                if cancel_fd in handles:
                    self._consume_fd(cancel_fd)
                    self._terminate_process(proc)
                    raise PluginSandboxError("plugin_sandbox_cancelled")
                for handle in handles:
                    if handle is proc.stdout:
                        eof = absorb(handle, stdout_buf, kind="stdout")
                        if eof and not stdout_eof:
                            stdout_eof = True
                            selector.unregister(handle)
                    else:
                        eof = absorb(handle, stderr_buf, kind="stderr")
                        if eof and not stderr_eof:
                            stderr_eof = True
                            selector.unregister(handle)

            def pop_line() -> bytes | None:
                newline = stdout_buf.find(b"\n")
                if newline < 0:
                    if not stdout_eof:
                        if len(stdout_buf) > MAX_SANDBOX_PROTOCOL_LINE_CHARS:
                            fail("plugin_sandbox_stdout_line_too_large")
                        return None
                    if not stdout_buf:
                        return None
                    line = bytes(stdout_buf)
                    stdout_buf.clear()
                    if len(line) > MAX_SANDBOX_PROTOCOL_LINE_CHARS:
                        fail("plugin_sandbox_stdout_line_too_large")
                    return line
                line = bytes(stdout_buf[:newline])
                del stdout_buf[: newline + 1]
                if len(line) > MAX_SANDBOX_PROTOCOL_LINE_CHARS:
                    fail("plugin_sandbox_stdout_line_too_large")
                return line

            while True:
                drain(blocking=False)
                line = pop_line()
                if line is None:
                    if stdout_eof and stderr_eof:
                        break
                    drain(blocking=True)
                    continue
                candidate = line.strip()
                if not candidate:
                    continue
                try:
                    message = json.loads(candidate.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._terminate_process(proc)
                    raise PluginSandboxError("plugin_sandbox_non_json_stdout") from exc
                if not isinstance(message, dict):
                    fail("plugin_sandbox_invalid_message")
                transcript.append(message)
                message_count += 1
                if message_count > max_messages:
                    fail("plugin_sandbox_message_limit_exceeded")
                if str(message.get("type") or "") != "request":
                    continue
                response, outbound = host_handler(message)
                self._write_message(proc, response, deadline)
                for item in outbound:
                    self._write_message(proc, item, deadline)

            return_code = proc.poll()
            while return_code is None:
                ensure_limits()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise_timeout()
                try:
                    return_code = proc.wait(timeout=min(remaining, _STORAGE_POLL_SECONDS))
                except subprocess.TimeoutExpired:
                    return_code = None
        finally:
            selector.close()
        self._raise_if_cancelled(proc)
        self._raise_if_storage(proc)
        if return_code < 0 and -return_code == signal.SIGXFSZ:
            raise PluginSandboxError("plugin_sandbox_storage_quota_exceeded")
        stderr = bytes(stderr_buf).decode("utf-8", "replace").strip()
        if len(stderr) > MAX_SANDBOX_STDERR_CHARS:
            raise PluginSandboxError("plugin_sandbox_stderr_limit_exceeded")
        if return_code != 0:
            self._raise_process_failure(return_code, stderr)
        return transcript

    def _write_message(
        self,
        proc: subprocess.Popen[bytes],
        message: dict[str, Any],
        deadline: float,
    ) -> None:
        if proc.stdin is None:
            return
        payload = (json.dumps(message, sort_keys=True) + "\n").encode("utf-8")
        view = memoryview(payload)
        while len(view):
            self._raise_if_cancelled(proc)
            self._raise_if_storage(proc)
            if time.monotonic() >= deadline:
                self._terminate_process(proc)
                raise PluginSandboxError("plugin_sandbox_timeout")
            try:
                written = os.write(proc.stdin.fileno(), view)
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._terminate_process(proc)
                    raise PluginSandboxError("plugin_sandbox_timeout")
                with selectors.DefaultSelector() as waiter:
                    waiter.register(proc.stdin, selectors.EVENT_WRITE)
                    waiter.select(min(remaining, _STORAGE_POLL_SECONDS))
                continue
            except BrokenPipeError:
                return
            if written <= 0:
                return
            view = view[written:]

    def _terminate_process(self, proc: subprocess.Popen[bytes]) -> None:
        if proc.poll() is not None:
            return
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except ProcessLookupError:
                return
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            proc.wait(timeout=2)

    def _close_pipe(self, handle: Any) -> None:
        if handle is None:
            return
        try:
            handle.close()
        except Exception:  # pragma: no cover - cleanup
            pass

    def _raise_process_failure(self, returncode: int, stderr: str) -> None:
        text = str(stderr or "").strip()
        lowered = text.lower()
        if "bwrap:" in lowered and (
            "no permissions to create new namespace" in lowered
            or "creating new namespace failed" in lowered
            or "user namespaces are not enabled" in lowered
        ):
            raise PluginSandboxError("plugin_sandbox_unavailable")
        safe = redact_platform_secret_text(text)
        raise PluginSandboxError(f"plugin_sandbox_exec_failed:{returncode}:{safe or 'no_stderr'}")

    def _require_mount_layout(self) -> None:
        """Refuse a mount source that would expose another tree or make code writable."""
        root = _path_without_symlinks(self.spec.plugin_root, field_name="plugin_root")
        data = _path_without_symlinks(self.spec.plugin_data_dir, field_name="plugin_data_dir")
        if not root.is_dir():
            raise PluginSandboxError("plugin_root_not_directory")
        if not data.is_dir():
            raise PluginSandboxError("plugin_data_dir_not_directory")
        if data == root or root.is_relative_to(data):
            raise PluginSandboxError("plugin_data_dir_covers_plugin_code")
        entry = self.spec.entrypoint_host_path
        if entry.is_relative_to(data):
            raise PluginSandboxError("entrypoint_inside_writable_data")
        try:
            data_rel = data.relative_to(root)
        except ValueError:
            data_rel = None
        if data_rel is not None:
            try:
                self.spec.entrypoint_relative.relative_to(data_rel)
            except ValueError:
                pass
            else:
                raise PluginSandboxError("entrypoint_inside_writable_data")
        state = self.spec.state_db
        if state is not None:
            state_path = _path_without_symlinks(state, field_name="state_db")
            if not state_path.is_relative_to(data):
                raise PluginSandboxError("state_db_outside_plugin_data")

    def _preexec_fn(self, cpu_seconds: int | None = None) -> Callable[[], None]:
        if cpu_seconds is None:
            timeout_seconds = self.spec.timeout_seconds
            cpu_cap = 60
        else:
            timeout_seconds = max(1, int(cpu_seconds))
            cpu_cap = timeout_seconds
        storage_bytes = self.spec.storage_bytes

        def _apply() -> None:
            _apply_process_limits(timeout_seconds, storage_bytes, cpu_cap=cpu_cap)

        return _apply

    def _command(self) -> list[str]:
        self._require_mount_layout()
        command = [
            "bwrap",
            "--die-with-parent",
            "--new-session",
            "--unshare-net",
            # A private pid namespace makes --proc a new process list. Without
            # it, /proc is the host and a plugin can see other processes.
            "--unshare-pid",
            "--clearenv",
            "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "LANG", "C.UTF-8",
            "--setenv", "HOME", "/tmp",
        ]
        if self.spec.runtime == "python":
            command.extend(
                [
                    "--setenv", "PYTHONUNBUFFERED", "1",
                    "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
                ]
            )
        elif self.spec.runtime != "executable":
            raise PluginSandboxError("runtime_rejected")
        command.extend(
            [
                "--setenv", "SPRAWL_PLUGIN_ID", self.spec.plugin_id,
                "--setenv", "SPRAWL_PLUGIN_ROOT", "/plugin",
                "--setenv", "SPRAWL_PLUGIN_DATA_DIR", "/plugin/data",
                "--setenv", "SPRAWL_PLUGIN_HOST_API", "stdio_json",
            ]
        )
        if self.spec.state_db:
            command.extend(["--setenv", "SPRAWL_PLUGIN_STATE_DB", "/plugin/data/" + self.spec.state_db.name])
        for runtime_root in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
            if Path(runtime_root).exists():
                command.extend(["--ro-bind", runtime_root, runtime_root])
        command.extend(
            [
                "--ro-bind", str(self.spec.plugin_root), "/plugin",
                "--bind", str(self.spec.plugin_data_dir), "/plugin/data",
                "--dir", "/tmp",
                "--proc", "/proc",
                "--dev", "/dev",
                "--chdir", "/plugin",
            ]
        )
        if self.spec.runtime == "executable":
            _prepare_executable(self.spec.plugin_root / self.spec.entrypoint_relative, mark=True)
            launch = _NPROC_EXEC
        else:
            launch = _NPROC_RUN_PY
        command.extend(
            [
                "/usr/bin/python3",
                "-I",
                "-B",
                "-c",
                launch,
                self.spec.entrypoint_sandbox_path,
            ]
        )
        command.extend(self.spec.arguments)
        return command

    def _parse_stdout(self, stdout: str) -> Any:
        for line in reversed(stdout.splitlines()):
            candidate = line.strip()
            if not candidate:
                continue
            try:
                return json.loads(candidate)
            except json.JSONDecodeError as exc:
                raise PluginSandboxError("plugin_sandbox_non_json_stdout") from exc
        raise PluginSandboxError("plugin_sandbox_empty_stdout")
