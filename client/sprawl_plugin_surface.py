from __future__ import annotations

import re
from html.parser import HTMLParser
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit, urlunsplit


_DISPLAY_KEYS = frozenset({
    "message",
    "text",
    "html",
    "markdown",
    "svg",
    "markup",
    "body",
    "description",
    "content",
    "title",
    "label",
    "note",
    "display_name",
    "caption",
    "alt",
})
_URL_KEYS = frozenset({"href", "url", "src", "action"})
_SECRET_KEYS = frozenset({
    "cookie",
    "cookies",
    "authorization",
    "token",
    "session_token",
    "password",
    "secret",
    "private_key",
    "private_key_path",
    "credential",
    "credentials",
    "api_key",
    "access_token",
    "refresh_token",
})
_DROP_WITH_CHILDREN = frozenset({
    "script",
    "style",
    "iframe",
    "object",
    "embed",
    "svg",
    "math",
    "noscript",
    "template",
})
_VOID_REJECT = frozenset({
    "form",
    "button",
    "input",
    "textarea",
    "select",
    "option",
    "link",
    "meta",
    "base",
    "frame",
    "frameset",
    "img",
    "video",
    "audio",
    "source",
    "applet",
})
_UNSAFE_SCHEMES = frozenset({"javascript", "data", "blob", "file", "vbscript", "about"})
_METADATA_HOSTS = frozenset({"metadata", "metadata.google.internal", "instance-data"})
_METADATA_IPS = frozenset({ip_address("169.254.169.254"), ip_address("fd00:ec2::254")})
_MARKDOWN_LINK = re.compile(
    r"!\[([^\]\n]{0,200})\]\(([^)\s]{1,2048})\)|\[([^\]\n]{0,200})\]\(([^)\s]{1,2048})\)"
)
_MAX_LINKS = 16
_MAX_MARKUP = 32768
_MAX_TEXT = 4000


def classify_plugin_url(raw: str) -> tuple[str, str]:
    """A plugin URL is http(s) to a public host, or it is not a link."""
    text = "".join(ch for ch in str(raw or "") if ch >= " " and ch != "\x7f").strip()
    if not text or len(text) > 2048:
        return ("url_rejected", "")
    if text.startswith("//"):
        return ("relative_url", "")
    parts = urlsplit(text)
    scheme = parts.scheme.casefold()
    if scheme in _UNSAFE_SCHEMES:
        return (f"{scheme}_url", "")
    if not scheme:
        return ("relative_url", "")
    if scheme not in {"http", "https"}:
        return ("unsafe_scheme", "")
    if parts.username or parts.password:
        return ("credential_in_url", "")
    host = (parts.hostname or "").casefold().rstrip(".")
    if not host:
        return ("relative_url", "")
    if host in _METADATA_HOSTS:
        return ("metadata_host", "")
    if host in {"localhost", "localhost.localdomain"} or host.endswith(
        (".localhost", ".local", ".internal", ".localdomain")
    ):
        return ("internal_destination", "")
    parsed = _parse_ip(host)
    if parsed is None and (host.isdigit() or host.startswith("0x") or all(label.isdigit() for label in host.split("."))):
        return ("internal_destination", "")
    if parsed is not None:
        mapped = getattr(parsed, "ipv4_mapped", None)
        if mapped is not None:
            parsed = mapped
        if parsed in _METADATA_IPS:
            return ("metadata_address", "")
        if not parsed.is_global:
            return ("internal_destination", "")
        host = str(parsed)
    else:
        labels = host.split(".")
        if any(not re.fullmatch(r"[a-z0-9-]+", label) for label in labels):
            return ("url_rejected", "")
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return ("url_rejected", "")
    port = parts.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    else:
        netloc = f"[{host}]" if ":" in host else host
    cleaned = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))
    return ("ok", cleaned)


def present_plugin_surface(value: Any) -> dict[str, Any]:
    """Text and public links a renderer may show. Markup is not returned."""
    links: list[dict[str, str]] = []
    rejected: list[str] = []
    texts: list[str] = []

    def add_markup(text: str) -> None:
        if len(text) > _MAX_MARKUP:
            rejected.append("too_large")
            return
        visible, found, reasons = _render_markup(text)
        if visible:
            texts.append(visible)
        room = _MAX_LINKS - len(links)
        if room > 0:
            links.extend(found[:room])
        if len(found) > max(room, 0):
            rejected.append("link_limit")
        rejected.extend(reasons)

    def walk(item: Any, key: str = "") -> None:
        if isinstance(item, dict):
            for child_key, child in item.items():
                normalized = str(child_key).strip().lower()
                if normalized in _SECRET_KEYS or normalized.endswith(("_token", "_secret")):
                    rejected.append("credential_field")
                    continue
                walk(child, normalized)
            return
        if isinstance(item, list):
            for child in item:
                walk(child, key)
            return
        if not isinstance(item, str):
            return
        if key in _URL_KEYS:
            if key == "src":
                rejected.append("image_fetch")
            elif key == "action":
                rejected.append("form_target")
            kind, target = classify_plugin_url(item)
            if kind != "ok":
                rejected.append(kind)
            elif key == "href" and len(links) < _MAX_LINKS:
                links.append({"text": "", "href": target})
            elif key == "href":
                rejected.append("link_limit")
            return
        if key in _DISPLAY_KEYS or key == "":
            add_markup(item)

    walk(value)
    text = "\n".join(part for part in texts if part)
    if len(text) > _MAX_TEXT:
        text = text[:_MAX_TEXT]
        rejected.append("text_limit")
    return {
        "source": "plugin",
        "trust": "untrusted",
        "text": text,
        "links": links,
        "rejected": sorted(set(rejected)),
    }


def _parse_ip(host: str):
    try:
        return ip_address(host)
    except ValueError:
        return None


class _MarkupParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.text_parts: list[str] = []
        self.links: list[dict[str, str]] = []
        self.rejected: list[str] = []
        self._drop_depth = 0
        self._anchor: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._open(tag, attrs, closed=False)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._open(tag, attrs, closed=True)

    def handle_endtag(self, tag: str) -> None:
        name = (tag or "").lower()
        if self._drop_depth:
            if name in _DROP_WITH_CHILDREN:
                self._drop_depth -= 1
            return
        if name == "a" and self._anchor is not None:
            self._finish_anchor()
        if name in {"p", "div", "li", "tr", "h1", "h2", "h3", "h4"}:
            self.text_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._drop_depth or not data:
            return
        if self._anchor is not None:
            self._anchor["parts"].append(data)
            return
        self.text_parts.append(data)

    def handle_comment(self, data: str) -> None:
        self.rejected.append("comment")

    def close(self) -> None:
        super().close()
        if self._anchor is not None:
            self._finish_anchor()

    def _open(self, tag: str, attrs: list[tuple[str, str | None]], *, closed: bool) -> None:
        name = (tag or "").lower()
        if self._drop_depth:
            if name in _DROP_WITH_CHILDREN and not closed:
                self._drop_depth += 1
            return
        attributes = {(key or "").lower(): value or "" for key, value in attrs}
        for key, value in attributes.items():
            if key.startswith("on") or key in {"srcdoc", "formaction"}:
                self.rejected.append("event_handler" if key.startswith("on") else "active_content")
                kind, _target = classify_plugin_url(value)
                if kind != "ok":
                    self.rejected.append(kind)
        if name in _DROP_WITH_CHILDREN:
            self.rejected.append(_tag_reason(name))
            if not closed:
                self._drop_depth += 1
            return
        if name in _VOID_REJECT:
            self.rejected.append(_tag_reason(name))
            raw = attributes.get("href") or attributes.get("src") or attributes.get("action") or ""
            if raw:
                kind, _target = classify_plugin_url(raw)
                if kind != "ok":
                    self.rejected.append(kind)
            return
        if name == "br":
            self.text_parts.append("\n")
            return
        if name == "a":
            kind, target = classify_plugin_url(attributes.get("href") or "")
            self._anchor = {"href": target if kind == "ok" else "", "parts": []}
            if kind != "ok":
                self.rejected.append(kind)

    def _finish_anchor(self) -> None:
        anchor = self._anchor or {"href": "", "parts": []}
        text = " ".join("".join(anchor["parts"]).split())[:200]
        if anchor["href"]:
            self.links.append({"text": text, "href": anchor["href"]})
        if text:
            self.text_parts.append(text)
        self._anchor = None


def _tag_reason(name: str) -> str:
    if name == "script":
        return "script"
    if name == "svg":
        return "svg"
    if name in {"form", "button", "input", "textarea", "select"}:
        return "client_control"
    if name == "img":
        return "image_fetch"
    return "active_content"


def _render_markup(value: str) -> tuple[str, list[dict[str, str]], list[str]]:
    parser = _MarkupParser()
    try:
        parser.feed(value)
        parser.close()
    except Exception:
        return ("", [], ["markup_rejected"])
    visible = "\n".join(
        " ".join(line.split())
        for line in "".join(parser.text_parts).splitlines()
        if " ".join(line.split())
    )
    links = list(parser.links)
    rejected = list(parser.rejected)
    visible, md_links, md_rejected = _markdown_links(visible)
    links.extend(md_links)
    rejected.extend(md_rejected)
    return (visible, links, rejected)


def _markdown_links(value: str) -> tuple[str, list[dict[str, str]], list[str]]:
    links: list[dict[str, str]] = []
    rejected: list[str] = []

    def replace(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            rejected.append("image_fetch")
            kind, _target = classify_plugin_url(match.group(2))
            if kind != "ok":
                rejected.append(kind)
            return match.group(1)
        text = " ".join((match.group(3) or "").split())[:200]
        kind, target = classify_plugin_url(match.group(4) or "")
        if kind == "ok":
            links.append({"text": text, "href": target})
        else:
            rejected.append(kind)
        return text

    return (_MARKDOWN_LINK.sub(replace, value), links, rejected)
