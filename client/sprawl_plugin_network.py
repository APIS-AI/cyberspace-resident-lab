from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit, urlunsplit


_METADATA_HOSTS = frozenset({"metadata", "metadata.google.internal", "instance-data"})
_METADATA_IPS = frozenset(
    {
        ip_address("169.254.169.254"),
        ip_address("169.254.170.2"),
        ip_address("fd00:ec2::254"),
    }
)
_INTERNAL_SPACES = (
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
    ip_network("127.0.0.0/8"),
    ip_network("::1/128"),
    ip_network("fc00::/7"),
)
_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE"})
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
_DROPPED_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "cookie2",
        "host",
        "content-length",
    }
)
_MAX_BODY = 1024 * 1024
_MAX_REDIRECTS = 4
_MAX_ADDRESSES = 8


class PluginNetworkDenied(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class PluginNetworkGrant:
    external: tuple[tuple[str, int | None], ...]
    internal: tuple[tuple[Any, int | None], ...]


@dataclass(frozen=True)
class PluginDial:
    method: str
    url: str
    host: str
    port: int
    addresses: tuple[str, ...]
    headers: tuple[tuple[str, str], ...]
    body: bytes


@dataclass(frozen=True)
class PluginHttpResult:
    status: int
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""


@dataclass(frozen=True)
class PluginHttpResponse:
    status: int
    url: str
    addresses: tuple[str, ...]
    body: bytes
    hops: int


@dataclass(frozen=True)
class PluginHostCredential:
    """A secret the host holds for one https host. Plugin input cannot supply it."""

    host: str
    port: int
    scheme: str
    authorization: str = field(repr=False, compare=False)

    def __repr__(self) -> str:
        return (
            f"PluginHostCredential(host={self.host!r}, port={self.port}, "
            f"scheme={self.scheme!r})"
        )

    def __str__(self) -> str:
        return repr(self)


def load_plugin_network_grant(value: dict[str, Any]) -> PluginNetworkGrant:
    """A destination grant. A permission name is not a list of hosts."""
    if not isinstance(value, dict) or set(value) - {"external_hosts", "internal_targets"}:
        raise PluginNetworkDenied("grant_invalid")
    external_raw = value.get("external_hosts") or []
    internal_raw = value.get("internal_targets") or []
    if (
        not isinstance(external_raw, list)
        or not isinstance(internal_raw, list)
        or len(external_raw) > 32
        or len(internal_raw) > 32
    ):
        raise PluginNetworkDenied("grant_invalid")
    return PluginNetworkGrant(
        external=tuple(_external_entry(item) for item in external_raw),
        internal=tuple(_internal_entry(item) for item in internal_raw),
    )


def plugin_network_scope_document(grant: PluginNetworkGrant) -> dict[str, list[str]]:
    """The grant as stored scope. Loading that document returns the same destinations."""
    if not isinstance(grant, PluginNetworkGrant):
        raise PluginNetworkDenied("grant_invalid")

    def external(item: tuple[str, int | None]) -> str:
        host, port = item
        if port is None:
            return host
        return f"{host}:{port}"

    def internal(item: tuple[Any, int | None]) -> str:
        net, port = item
        text = str(net)
        if port is None:
            return text
        if ":" in text:
            return f"[{text}]:{port}"
        return f"{text}:{port}"

    return {
        "external_hosts": [external(item) for item in grant.external],
        "internal_targets": [internal(item) for item in grant.internal],
    }


def plugin_url_destination(url: str) -> tuple[str, str, int]:
    """Scheme, normalized host, and port. A credential is compared to this, not to the raw text."""
    scheme, host, port, _path, _query = _parse_http_url(url)
    literal = _literal_address(host)
    if literal is not None:
        return scheme, str(literal), port
    return scheme, _host_key(host), port


def plugin_network_exchange(
    grant: PluginNetworkGrant | dict[str, Any],
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    host_credential: PluginHostCredential | None = None,
    resolve: Callable[[str, int], list[str]],
    transact: Callable[[PluginDial], PluginHttpResult],
) -> PluginHttpResponse:
    """Connect only after this hop's lookup, then apply the same rule to each redirect."""
    loaded = grant if isinstance(grant, PluginNetworkGrant) else load_plugin_network_grant(grant)
    verb = str(method or "").upper()
    if verb not in _METHODS:
        raise PluginNetworkDenied("method_rejected")
    if not isinstance(body, (bytes, bytearray)):
        raise PluginNetworkDenied("request_rejected")
    payload = bytes(body)
    if len(payload) > _MAX_BODY:
        raise PluginNetworkDenied("request_too_large")
    if verb in {"GET", "HEAD"}:
        payload = b""
    safe_headers = _safe_headers(headers)
    current = url
    for hop in range(_MAX_REDIRECTS + 1):
        dial = _authorize(loaded, current, resolve)
        request = PluginDial(
            method=verb,
            url=dial.url,
            host=dial.host,
            port=dial.port,
            addresses=dial.addresses,
            headers=safe_headers + _credential_header(host_credential, dial),
            body=payload,
        )
        try:
            response = transact(request)
        except PluginNetworkDenied:
            raise
        except Exception:
            raise PluginNetworkDenied("exchange_failed") from None
        status = int(getattr(response, "status", 0) or 0)
        raw_body = getattr(response, "body", b"") or b""
        if not isinstance(raw_body, (bytes, bytearray)) or len(raw_body) > _MAX_BODY:
            raise PluginNetworkDenied("response_too_large")
        if status not in _REDIRECTS:
            return PluginHttpResponse(
                status=status,
                url=dial.url,
                addresses=dial.addresses,
                body=bytes(raw_body),
                hops=hop + 1,
            )
        if hop == _MAX_REDIRECTS:
            raise PluginNetworkDenied("redirect_limit")
        location = _location(getattr(response, "headers", ()))
        current = urljoin(dial.url, location)
        if status in {301, 302, 303}:
            verb = "GET"
            payload = b""
    raise PluginNetworkDenied("redirect_limit")


def connect_pinned(
    port: int,
    addresses: tuple[str, ...] | list[str],
    *,
    socket_module: Any,
    timeout: float = 10.0,
):
    """Dial the addresses from the lookup that was just allowed. Do not resolve again."""
    pinned: list[str] = []
    for item in addresses:
        try:
            ip = _normalize_ip(item)
        except ValueError:
            raise PluginNetworkDenied("address_not_pinned") from None
        if _is_metadata(ip):
            raise PluginNetworkDenied("metadata_address")
        pinned.append(str(ip))
    if not pinned:
        raise PluginNetworkDenied("dns_failed")
    for address in pinned:
        ip = ip_address(address)
        family = socket_module.AF_INET6 if ip.version == 6 else socket_module.AF_INET
        sock = socket_module.socket(family, socket_module.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect((address, port))
            peer = sock.getpeername()[0]
            if str(_normalize_ip(peer)) != address:
                sock.close()
                raise PluginNetworkDenied("peer_not_pinned")
            return sock
        except PluginNetworkDenied:
            raise
        except Exception:
            try:
                sock.close()
            except Exception:
                pass
    raise PluginNetworkDenied("connect_failed")


def plugin_resolve(host: str, port: int) -> list[str]:
    """Addresses for one granted host. The caller checks them before it dials."""
    import socket

    if isinstance(port, bool):
        raise PluginNetworkDenied("dns_failed")
    try:
        port_number = int(port)
    except (TypeError, ValueError):
        raise PluginNetworkDenied("dns_failed") from None
    if port_number < 1 or port_number > 65535:
        raise PluginNetworkDenied("dns_failed")
    try:
        infos = socket.getaddrinfo(str(host), port_number, type=socket.SOCK_STREAM)
    except OSError:
        raise PluginNetworkDenied("dns_failed") from None
    found: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            found.append(str(sockaddr[0]))
    if not found:
        raise PluginNetworkDenied("dns_failed")
    return list(dict.fromkeys(found))


def plugin_http_transact(
    dial: PluginDial,
    *,
    socket_module: Any = None,
    ssl_module: Any = None,
    timeout: float = 10.0,
) -> PluginHttpResult:
    """One HTTP response on the addresses already allowed. A redirect is data, not another dial."""
    import socket as socket_lib
    import ssl as ssl_lib

    scheme = urlsplit(dial.url).scheme.casefold()
    if scheme not in {"http", "https"}:
        raise PluginNetworkDenied("scheme_rejected")
    raw = connect_pinned(
        dial.port,
        dial.addresses,
        socket_module=socket_module or socket_lib,
        timeout=timeout,
    )
    sock = raw
    try:
        if scheme == "https":
            context = (ssl_module or ssl_lib).create_default_context()
            sock = context.wrap_socket(raw, server_hostname=dial.host)
        sock.sendall(_http_request_bytes(dial))
        return _read_http_response(sock)
    except PluginNetworkDenied:
        raise
    except Exception:
        raise PluginNetworkDenied("exchange_failed") from None
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _http_request_bytes(dial: PluginDial) -> bytes:
    parts = urlsplit(dial.url)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    if path.startswith("//") or any(ord(ch) < 32 or ch == " " for ch in path):
        raise PluginNetworkDenied("url_rejected")
    host = f"[{dial.host}]" if ":" in dial.host and not str(dial.host).startswith("[") else dial.host
    default_port = (parts.scheme == "https" and dial.port == 443) or (
        parts.scheme == "http" and dial.port == 80
    )
    if not default_port:
        host = f"{host}:{dial.port}"
    lines = [
        f"{dial.method} {path} HTTP/1.1",
        f"Host: {host}",
        "Connection: close",
        "Accept: */*",
    ]
    lines.extend(f"{name}: {value}" for name, value in dial.headers)
    if dial.body or dial.method not in {"GET", "HEAD"}:
        lines.append(f"Content-Length: {len(dial.body)}")
    encoded: list[bytes] = []
    for line in lines:
        if any(ord(ch) < 32 or ord(ch) > 126 for ch in line):
            raise PluginNetworkDenied("request_rejected")
        encoded.append(line.encode("ascii"))
    return b"\r\n".join(encoded) + b"\r\n\r\n" + dial.body


def _read_http_response(sock: Any) -> PluginHttpResult:
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        chunk = sock.recv(8192)
        if not chunk:
            break
        buffer += chunk
        if len(buffer) > 65536:
            raise PluginNetworkDenied("response_too_large")
    head, separator, rest = buffer.partition(b"\r\n\r\n")
    if not separator:
        raise PluginNetworkDenied("exchange_failed")
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
    status_parts = lines[0].split(" ", 2)
    if len(status_parts) < 2 or not status_parts[1].isdigit():
        raise PluginNetworkDenied("exchange_failed")
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers.append((name.strip(), value.strip()))
    lengths = [value for name, value in headers if name.casefold() == "content-length"]
    encodings = [value for name, value in headers if name.casefold() == "transfer-encoding"]
    if len(lengths) > 1:
        raise PluginNetworkDenied("exchange_failed")
    if any("chunked" in value.casefold() for value in encodings):
        body = _read_chunked(sock, rest)
    elif lengths:
        try:
            size = int(lengths[0])
        except ValueError:
            raise PluginNetworkDenied("exchange_failed") from None
        if size < 0 or size > _MAX_BODY:
            raise PluginNetworkDenied("response_too_large")
        body = _read_exact(sock, rest, size)[:size]
    else:
        body_buf = bytearray(rest)
        while len(body_buf) <= _MAX_BODY:
            chunk = sock.recv(8192)
            if not chunk:
                break
            body_buf.extend(chunk)
        if len(body_buf) > _MAX_BODY:
            raise PluginNetworkDenied("response_too_large")
        body = bytes(body_buf)
    return PluginHttpResult(status=int(status_parts[1]), headers=tuple(headers), body=body)


def _read_exact(sock: Any, initial: bytes, size: int) -> bytes:
    buf = initial
    while len(buf) < size:
        chunk = sock.recv(min(8192, size - len(buf)))
        if not chunk:
            raise PluginNetworkDenied("exchange_failed")
        buf += chunk
        if len(buf) > _MAX_BODY + 65536:
            raise PluginNetworkDenied("response_too_large")
    return buf


def _read_chunked(sock: Any, initial: bytes) -> bytes:
    buf = initial
    body = b""
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(8192)
            if not chunk:
                raise PluginNetworkDenied("exchange_failed")
            buf += chunk
            if len(buf) > 65536 and b"\r\n" not in buf:
                raise PluginNetworkDenied("response_too_large")
        line, _, buf = buf.partition(b"\r\n")
        size_text = line.split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            raise PluginNetworkDenied("exchange_failed") from None
        if size < 0 or size > _MAX_BODY or len(body) + size > _MAX_BODY:
            raise PluginNetworkDenied("response_too_large")
        if size == 0:
            return body
        needed = _read_exact(sock, buf, size + 2)
        if needed[size : size + 2] != b"\r\n":
            raise PluginNetworkDenied("exchange_failed")
        body += needed[:size]
        buf = needed[size + 2 :]


def plugin_confirm_dial(grant: PluginNetworkGrant | dict[str, Any], dial: PluginDial) -> None:
    """The current scope still allows this dial. This does not look the name up again."""
    loaded = grant if isinstance(grant, PluginNetworkGrant) else load_plugin_network_grant(grant)
    literal = _literal_address(dial.host)
    if literal is not None:
        _require_internal(loaded, literal, dial.port)
        for address in dial.addresses:
            try:
                ip = _normalize_ip(address)
            except ValueError:
                raise PluginNetworkDenied("address_not_pinned") from None
            if ip != literal:
                raise PluginNetworkDenied("address_not_pinned")
            _require_internal(loaded, ip, dial.port)
        return
    key = _host_key(dial.host)
    if not _external_match(loaded, key, dial.port):
        raise PluginNetworkDenied("destination_not_granted")
    if not dial.addresses:
        raise PluginNetworkDenied("dns_failed")
    for address in dial.addresses:
        try:
            ip = _normalize_ip(address)
        except ValueError:
            raise PluginNetworkDenied("address_not_pinned") from None
        if _is_metadata(ip):
            raise PluginNetworkDenied("metadata_address")
        if not ip.is_global:
            raise PluginNetworkDenied("internal_address")


def _authorize(
    grant: PluginNetworkGrant,
    url: str,
    resolve: Callable[[str, int], list[str]],
) -> PluginDial:
    scheme, host, port, path, query = _parse_http_url(url)
    literal = _literal_address(host)
    if literal is not None:
        addresses = (str(literal),)
        _require_internal(grant, literal, port)
        dial_host = addresses[0]
    else:
        key = _host_key(host)
        if not _external_match(grant, key, port):
            raise PluginNetworkDenied("destination_not_granted")
        addresses = _resolve(key, port, resolve)
        for address in addresses:
            ip = ip_address(address)
            if _is_metadata(ip):
                raise PluginNetworkDenied("metadata_address")
            if not ip.is_global:
                raise PluginNetworkDenied("internal_address")
        dial_host = key
    return PluginDial(
        method="GET",
        url=_display_url(scheme, dial_host, port, path, query),
        host=dial_host,
        port=port,
        addresses=addresses,
        headers=(),
        body=b"",
    )


def _require_internal(grant: PluginNetworkGrant, ip: Any, port: int) -> None:
    if _is_metadata(ip):
        raise PluginNetworkDenied("metadata_address")
    if ip.is_global:
        raise PluginNetworkDenied("destination_not_granted")
    if not _internal_match(grant, ip, port):
        raise PluginNetworkDenied("internal_not_granted")


def _resolve(
    host: str,
    port: int,
    resolve: Callable[[str, int], list[str]],
) -> tuple[str, ...]:
    try:
        found = resolve(host, port)
    except PluginNetworkDenied:
        raise
    except Exception:
        raise PluginNetworkDenied("dns_failed") from None
    if not isinstance(found, (list, tuple)) or not found or len(found) > _MAX_ADDRESSES:
        raise PluginNetworkDenied("dns_failed")
    addresses: list[str] = []
    for item in found:
        try:
            addresses.append(str(_normalize_ip(item)))
        except ValueError:
            raise PluginNetworkDenied("dns_failed") from None
    return tuple(dict.fromkeys(addresses))


def _external_match(grant: PluginNetworkGrant, host: str, port: int) -> bool:
    if _blocked_name(host):
        return False
    return any(
        name == host and not _blocked_name(name) and (granted_port is None or granted_port == port)
        for name, granted_port in grant.external
    )


def _internal_match(grant: PluginNetworkGrant, ip: Any, port: int) -> bool:
    return any(
        _acceptable_internal(net)
        and ip in net
        and (granted_port is None or granted_port == port)
        for net, granted_port in grant.internal
    )


def _external_entry(raw: Any) -> tuple[str, int | None]:
    if not isinstance(raw, str):
        raise PluginNetworkDenied("grant_invalid")
    text = _visible(raw)
    if not text or "*" in text or "/" in text or "@" in text or text.startswith("[") or text.startswith("//"):
        raise PluginNetworkDenied("grant_invalid")
    host, port = _split_name_port(text)
    key = _host_key(host)
    if _blocked_name(key) or _literal_address(key) is not None or _ambiguous_numeric(key):
        raise PluginNetworkDenied("grant_invalid")
    if not _dns_labels(key):
        raise PluginNetworkDenied("grant_invalid")
    return key, port


def _internal_entry(raw: Any) -> tuple[Any, int | None]:
    if not isinstance(raw, str):
        raise PluginNetworkDenied("grant_invalid")
    text = _visible(raw)
    if not text or "*" in text or "@" in text:
        raise PluginNetworkDenied("grant_invalid")
    port: int | None = None
    target = text
    if text.startswith("["):
        body, separator, tail = text[1:].partition("]")
        if not body or (separator and tail and not tail.startswith(":")):
            raise PluginNetworkDenied("grant_invalid")
        if tail.startswith(":"):
            port = _port(tail[1:])
        target = body
    elif "/" in text and ":" in text.split("/", 1)[1]:
        prefix, port_text = text.rsplit(":", 1)
        port = _port(port_text)
        target = prefix
    elif "/" not in text and text.count(":") == 1 and text.split(":", 1)[0].count(".") == 3:
        prefix, port_text = text.rsplit(":", 1)
        port = _port(port_text)
        target = prefix
    try:
        if "/" in target:
            net = ip_network(target, strict=True)
        else:
            ip = _normalize_ip(target)
            net = ip_network(f"{ip}/{ip.max_prefixlen}", strict=True)
    except ValueError:
        raise PluginNetworkDenied("grant_invalid") from None
    if not _acceptable_internal(net):
        raise PluginNetworkDenied("grant_invalid")
    return net, port


def _acceptable_internal(net: Any) -> bool:
    if getattr(net, "prefixlen", 0) == 0 or any(ip in net for ip in _METADATA_IPS):
        return False
    return any(net.subnet_of(space) for space in _INTERNAL_SPACES)


def _parse_http_url(raw: str) -> tuple[str, str, int, str, str]:
    text = _visible(raw)
    if not text or len(text) > 2048 or text.startswith("//") or chr(92) in text:
        raise PluginNetworkDenied("url_rejected")
    parts = urlsplit(text)
    scheme = parts.scheme.casefold()
    if scheme not in {"http", "https"}:
        raise PluginNetworkDenied("scheme_rejected")
    if parts.username or parts.password:
        raise PluginNetworkDenied("credential_in_url")
    host = parts.hostname
    if not host:
        raise PluginNetworkDenied("url_rejected")
    try:
        parsed_port = parts.port
    except ValueError:
        raise PluginNetworkDenied("url_rejected") from None
    port = parsed_port if parsed_port is not None else (443 if scheme == "https" else 80)
    if _literal_address(host) is None:
        if _metadata_name(host):
            raise PluginNetworkDenied("metadata_host")
        if _internal_name(host):
            raise PluginNetworkDenied("internal_name")
    if _ambiguous_numeric(host):
        raise PluginNetworkDenied("ambiguous_address")
    return scheme, host, port, parts.path or "/", parts.query


def _literal_address(host: str):
    text = str(host or "").strip().rstrip(".")
    if text.isdigit():
        value = int(text)
        if 0 <= value <= 0xFFFFFFFF:
            return _normalize_ip(value)
        raise PluginNetworkDenied("ambiguous_address")
    try:
        return _normalize_ip(text)
    except ValueError:
        return None


def _normalize_ip(value: Any):
    ip = ip_address(value)
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        return mapped
    return ip


def _is_metadata(ip: Any) -> bool:
    return ip in _METADATA_IPS


def _metadata_name(host: str) -> bool:
    try:
        key = _host_key(host)
    except PluginNetworkDenied:
        return False
    return key in _METADATA_HOSTS


def _internal_name(host: str) -> bool:
    try:
        key = _host_key(host)
    except PluginNetworkDenied:
        return True
    if _literal_address(key) is not None:
        return False
    return _blocked_name(key)


def _blocked_name(host: str) -> bool:
    if host in _METADATA_HOSTS or host in {"localhost", "localhost.localdomain"}:
        return True
    if "." not in host:
        return True
    return host.endswith((".localhost", ".local", ".internal", ".localdomain"))


def _ambiguous_numeric(host: str) -> bool:
    text = str(host or "")
    if _literal_address(text) is not None:
        return False
    return bool(re.fullmatch(r"[0-9.]+|0x[0-9a-f.]*", text.casefold()))


def _host_key(host: str) -> str:
    text = str(host or "").strip().rstrip(".").casefold()
    if not text:
        raise PluginNetworkDenied("url_rejected")
    try:
        return text.encode("idna").decode("ascii")
    except UnicodeError:
        raise PluginNetworkDenied("url_rejected") from None


def _dns_labels(host: str) -> bool:
    labels = host.split(".")
    return all(
        re.fullmatch(r"[a-z0-9-]+", label) and not label.startswith("-") and not label.endswith("-")
        for label in labels
    )


def _split_name_port(text: str) -> tuple[str, int | None]:
    if text.count(":") > 1:
        raise PluginNetworkDenied("grant_invalid")
    if ":" not in text:
        return text, None
    host, port_text = text.rsplit(":", 1)
    return host, _port(port_text)


def _port(text: str) -> int:
    if not str(text).isdigit():
        raise PluginNetworkDenied("grant_invalid")
    port = int(text)
    if port < 1 or port > 65535:
        raise PluginNetworkDenied("grant_invalid")
    return port


def _display_url(scheme: str, host: str, port: int, path: str, query: str) -> str:
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    bracket = f"[{host}]" if ":" in host else host
    netloc = bracket if default else f"{bracket}:{port}"
    return urlunsplit((scheme, netloc, path or "/", query, ""))


def _credential_header(
    credential: PluginHostCredential | None,
    dial: PluginDial,
) -> tuple[tuple[str, str], ...]:
    """Attach a host secret only on the hop whose scheme, host, and port are that credential."""
    if credential is None:
        return ()
    if credential.scheme != urlsplit(dial.url).scheme:
        return ()
    if dial.host != credential.host or dial.port != credential.port:
        return ()
    if _literal_address(credential.host) is not None or _blocked_name(credential.host):
        return ()
    value = credential.authorization
    if not value or any(ord(ch) < 32 or ch == "\x7f" for ch in value):
        return ()
    return (("Authorization", value),)


def _safe_headers(headers: dict[str, str] | None) -> tuple[tuple[str, str], ...]:
    if not headers:
        return ()
    if not isinstance(headers, dict):
        raise PluginNetworkDenied("request_rejected")
    kept: list[tuple[str, str]] = []
    for key, value in headers.items():
        name = str(key).strip()
        text = str(value)
        folded = name.casefold()
        if folded in _DROPPED_HEADERS or folded.startswith("proxy-"):
            continue
        if not name or any(ord(ch) < 32 or ch in ":\r\n" for ch in name):
            continue
        if any(ord(ch) < 32 for ch in text):
            continue
        kept.append((name, text))
    return tuple(kept)


def _location(headers: Any) -> str:
    pairs = headers.items() if isinstance(headers, dict) else headers
    found: list[str] = []
    try:
        for key, value in pairs:
            if str(key).strip().casefold() == "location":
                found.append(str(value).strip())
    except Exception:
        raise PluginNetworkDenied("redirect_missing") from None
    if len(found) != 1 or not found[0] or any(ord(ch) < 32 for ch in found[0]):
        raise PluginNetworkDenied("redirect_missing")
    return found[0]


def _visible(raw: Any) -> str:
    return "".join(ch for ch in str(raw or "") if ch >= " " and ch != "\x7f").strip()
