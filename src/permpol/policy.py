"""Permissions-Policy parsing, inheritance and merging for an embed sandbox."""

from __future__ import annotations

import re
from typing import Dict, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

KNOWN_FEATURES = (
    "camera",
    "fullscreen",
    "geolocation",
    "microphone",
    "payment",
)

ERR_MALFORMED = "permpol-malformed"

_FEATURE_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _normalise_origin(value: str) -> str:
    parts = urlsplit(str(value).strip())
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    if scheme not in _DEFAULT_PORTS or not host:
        raise ValueError(ERR_MALFORMED)
    try:
        port = parts.port
    except ValueError:
        raise ValueError(ERR_MALFORMED) from None
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        return "%s://%s:%d" % (scheme, host, port)
    return "%s://%s" % (scheme, host)


def _site_of(origin: str) -> str:
    scheme, separator, rest = origin.partition("://")
    if not separator:
        return origin
    labels = rest.split(".")
    if len(labels) > 2:
        rest = ".".join(labels[-2:])
    return "%s://%s" % (scheme, rest)


def _split_directives(text: str):
    parts = []
    buffer = []
    depth = 0
    quoted = False
    for char in text:
        if quoted:
            buffer.append(char)
            if char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
            buffer.append(char)
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise ValueError(ERR_MALFORMED)
        if char == "," and depth == 0:
            parts.append("".join(buffer))
            buffer = []
            continue
        buffer.append(char)
    if quoted or depth != 0:
        raise ValueError(ERR_MALFORMED)
    parts.append("".join(buffer))
    return [part.strip() for part in parts if part.strip()]


def _parse_allowlist(text: str, self_value: Optional[str]) -> Tuple[str, ...]:
    if text == "*":
        return ("*",)
    if not (text.startswith("(") and text.endswith(")")):
        raise ValueError(ERR_MALFORMED)
    inner = text[1:-1].strip()
    if not inner:
        return ("*",)
    tokens = []
    for raw in inner.split():
        token = raw
        if token.startswith('"') or token.endswith('"'):
            if len(token) < 2 or token[0] != '"' or token[-1] != '"':
                raise ValueError(ERR_MALFORMED)
            token = token[1:-1]
        lowered = token.lower()
        if lowered == "self":
            tokens.append(self_value if self_value is not None else "self")
        elif token == "*":
            tokens.append("*")
        else:
            tokens.append(_normalise_origin(token))
    return tuple(tokens)


def parse_policy(
    header: str, *, self_origin: Optional[str] = None
) -> Dict[str, Tuple[str, ...]]:
    """Parse a Permissions-Policy header into feature allowlists."""
    self_value: Optional[str] = None
    if self_origin is not None:
        self_value = _site_of(_normalise_origin(self_origin))
    policy: Dict[str, Tuple[str, ...]] = {}
    for directive in _split_directives(str(header or "")):
        name, separator, value = directive.partition("=")
        if not separator:
            raise ValueError(ERR_MALFORMED)
        feature = name.strip()
        if not _FEATURE_RE.match(feature):
            raise ValueError(ERR_MALFORMED)
        if feature not in KNOWN_FEATURES:
            raise ValueError("permpol-unknown-feature: %s" % feature)
        policy[feature] = _parse_allowlist(value.strip(), self_value)
    return policy


def _host_matches(token: str, origin: str) -> bool:
    token_host = token.partition("://")[2]
    origin_host = origin.partition("://")[2]
    return origin_host.endswith(token_host) or token_host.endswith(origin_host)


def allows(feature: str, origin: str, policy: Mapping[str, Sequence[str]]) -> bool:
    """Return whether ``origin`` may use ``feature`` under ``policy``."""
    if not isinstance(policy, Mapping):
        raise ValueError(ERR_MALFORMED)
    granted = policy.get(feature)
    if not granted:
        return True
    for token in granted:
        if token in ("*", "self"):
            return True
        if _host_matches(token, origin):
            return True
    return False


def check_frame(
    policy: Mapping[str, Sequence[str]], frame_origin: str
) -> Dict[str, Tuple[str, ...]]:
    """Return the effective policy of a child frame at ``frame_origin``."""
    if not isinstance(policy, Mapping):
        raise ValueError(ERR_MALFORMED)
    _normalise_origin(frame_origin)
    return {str(feature): tuple(tokens) for feature, tokens in policy.items()}


def merge(
    a: Mapping[str, Sequence[str]], b: Mapping[str, Sequence[str]]
) -> Dict[str, Tuple[str, ...]]:
    """Return the most restrictive combination of two policies."""
    if not isinstance(a, Mapping) or not isinstance(b, Mapping):
        raise ValueError(ERR_MALFORMED)
    merged: Dict[str, Tuple[str, ...]] = {}
    for name in sorted(set(a) | set(b)):
        tokens = set()
        for source in (a, b):
            for token in source.get(name, ()):
                tokens.add(str(token))
        if "*" in tokens:
            merged[name] = ("*",)
        elif tokens:
            merged[name] = tuple(sorted(tokens))
        else:
            merged[name] = ()
    return merged


def batch_check(items: Sequence[Tuple]) -> Dict[int, bool]:
    """Check several requests, each one independently of the others."""
    results: Dict[int, bool] = {}
    shared: Dict[str, Sequence[str]] = {}
    for index, item in enumerate(items):
        feature = item[0]
        origin = item[1]
        policy = item[2] if len(item) > 2 else {}
        shared.update(policy)
        results[index] = allows(feature, origin, shared)
    return results