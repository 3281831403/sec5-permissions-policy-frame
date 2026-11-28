"""Permissions-Policy parsing, inheritance and merging for an embed sandbox."""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, Mapping, Optional, Sequence, Tuple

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
_HOST_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.-]*)://(.*)$", re.IGNORECASE)


def _malformed() -> ValueError:
    return ValueError(ERR_MALFORMED)


def _normalise_origin(value: str) -> str:
    """Validate ``scheme://host[:port]`` strictly and return its canonical form.

    Anything that is not exactly an http/https origin (paths, queries,
    fragments, userinfo, wildcard or otherwise illegal hosts, bad ports,
    non-http(s) schemes) is rejected with :data:`ERR_MALFORMED`.
    """
    if not isinstance(value, str):
        raise _malformed()
    text = value.strip()
    if not text or any(char.isspace() for char in text):
        raise _malformed()
    match = _SCHEME_RE.match(text)
    if match is None:
        raise _malformed()
    scheme = match.group(1).lower()
    authority = match.group(2)
    if scheme not in _DEFAULT_PORTS:
        raise _malformed()
    # No userinfo, path, query or fragment are permitted.
    if any(char in authority for char in "@/?#"):
        raise _malformed()

    port: Optional[int] = None
    if authority.startswith("["):
        close = authority.find("]")
        if close <= 1 or authority.find("[", 1) != -1:
            raise _malformed()
        literal = authority[1:close]
        tail = authority[close + 1:]
        if tail:
            if not tail.startswith(":") or tail.count(":") != 1:
                raise _malformed()
            port = _parse_port(tail[1:])
        try:
            ipaddress.IPv6Address(literal)
        except ValueError:
            raise _malformed() from None
        # Brackets are part of the canonical serialised IPv6 origin.
        host = "[%s]" % literal.lower()
    else:
        if authority.count(":") > 1:
            raise _malformed()
        host, separator, port_text = authority.partition(":")
        if separator:
            port = _parse_port(port_text)
        host = _validate_host(host)

    if port is not None and port != _DEFAULT_PORTS[scheme]:
        return "%s://%s:%d" % (scheme, host, port)
    return "%s://%s" % (scheme, host)


def _parse_port(port_text: str) -> int:
    if not port_text or not port_text.isdigit():
        raise _malformed()
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise _malformed()
    return port


def _validate_host(host: str) -> str:
    if not host or "*" in host:
        raise _malformed()
    host = host.lower()
    if _IPV4_RE.match(host):
        octets = host.split(".")
        if any(not (0 <= int(octet) <= 255) for octet in octets):
            raise _malformed()
        return host
    if len(host) > 253 or any(
        _HOST_LABEL_RE.match(label) is None for label in host.split(".")
    ):
        raise _malformed()
    return host


def _split_directives(text: str):
    """Split on top-level commas; commas inside parentheses or quotes stay."""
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
                raise _malformed()
        if char == "," and depth == 0:
            parts.append("".join(buffer))
            buffer = []
            continue
        buffer.append(char)
    if quoted or depth != 0:
        raise _malformed()
    parts.append("".join(buffer))
    return [part.strip() for part in parts if part.strip()]


def _parse_allowlist(text: str, self_value: Optional[str]) -> Tuple[str, ...]:
    if text == "*":
        return ("*",)
    if not (text.startswith("(") and text.endswith(")")):
        raise _malformed()
    inner = text[1:-1].strip()
    if not inner:
        # () is an explicit deny, equivalent to the feature being absent.
        return ()
    tokens = []
    for raw in inner.split():
        if raw == "self":
            tokens.append(self_value if self_value is not None else "self")
        elif raw == "*":
            tokens.append("*")
        else:
            token = raw
            if '"' in token:
                # Quoted entries must be fully wrapped origin literals.
                if len(token) < 2 or token[0] != '"' or token[-1] != '"':
                    raise _malformed()
                token = token[1:-1]
                if not token:
                    raise _malformed()
            tokens.append(_normalise_origin(token))
    return tuple(tokens)


def parse_policy(
    header: str, *, self_origin: Optional[str] = None
) -> Dict[str, Tuple[str, ...]]:
    """Parse a Permissions-Policy header into feature allowlists."""
    self_value: Optional[str] = None
    if self_origin is not None:
        # ``self`` expands to the exact document origin, never to a site.
        self_value = _normalise_origin(self_origin)
    policy: Dict[str, Tuple[str, ...]] = {}
    for directive in _split_directives(str(header or "")):
        name, separator, value = directive.partition("=")
        if not separator:
            raise _malformed()
        feature = name.strip().lower()
        if not _FEATURE_RE.match(feature):
            raise _malformed()
        if feature not in KNOWN_FEATURES:
            # Unrecognised features are ignored, not errors.
            continue
        policy[feature] = _parse_allowlist(value.strip(), self_value)
    return policy


def allows(feature: str, origin: str, policy: Mapping[str, Sequence[str]]) -> bool:
    """Return whether ``origin`` may use ``feature`` under ``policy``.

    Matching is exact-origin after default-port normalisation; prefix and
    suffix matching are never used. Missing features, empty allowlists and
    unknown features always deny.
    """
    if not isinstance(policy, Mapping):
        raise _malformed()
    feature = str(feature).lower()
    if feature not in KNOWN_FEATURES:
        return False
    granted = policy.get(feature)
    if not granted:
        return False
    try:
        target = _normalise_origin(origin)
    except ValueError:
        return False
    for token in granted:
        token = str(token)
        if token == "*":
            # Normalised origins are always http/https, so this is any
            # http/https origin, exactly as contracted.
            return True
        if token == "self":
            # Unexpanded ``self`` never matches any concrete origin.
            continue
        try:
            allowed = _normalise_origin(token)
        except ValueError:
            continue
        if allowed == target:
            return True
    return False


def check_frame(
    policy: Mapping[str, Sequence[str]], frame_origin: str
) -> Dict[str, Tuple[str, ...]]:
    """Return the effective policy of a child frame at ``frame_origin``.

    Only allowlist entries that are explicit origin literals are inherited:
    ``*`` does not reach child frames, and an unexpanded ``self`` keyword
    matches nothing. An already-expanded ``self`` is an origin literal and
    therefore reaches same-origin children naturally.
    """
    if not isinstance(policy, Mapping):
        raise _malformed()
    _normalise_origin(frame_origin)
    effective: Dict[str, Tuple[str, ...]] = {}
    for feature, tokens in policy.items():
        inherited = tuple(
            str(token)
            for token in tokens
            if str(token) not in ("*", "self")
        )
        effective[str(feature).lower()] = inherited
    return effective


def merge(
    a: Mapping[str, Sequence[str]], b: Mapping[str, Sequence[str]]
) -> Dict[str, Tuple[str, ...]]:
    """Return the most restrictive combination of two policies.

    Combination is intersection: a feature missing on either side denies,
    ``*`` only survives when both sides are ``*``, and otherwise the common
    origins (sorted lexicographically) remain. Set semantics make the result
    commutative and idempotent, independent of operation order.
    """
    if not isinstance(a, Mapping) or not isinstance(b, Mapping):
        raise _malformed()
    merged: Dict[str, Tuple[str, ...]] = {}
    for name in sorted({str(key).lower() for key in set(a) | set(b)}):
        left = a.get(name)
        right = b.get(name)
        # A missing side, or an explicit deny on either side, denies.
        if not left or not right:
            merged[name] = ()
            continue
        left_star, left_origins = _classify_allowlist(left)
        right_star, right_origins = _classify_allowlist(right)
        if left_star and right_star:
            merged[name] = ("*",)
        elif left_star:
            merged[name] = tuple(sorted(right_origins))
        elif right_star:
            merged[name] = tuple(sorted(left_origins))
        else:
            merged[name] = tuple(sorted(left_origins & right_origins))
    return merged


def _classify_allowlist(tokens: Sequence[str]) -> Tuple[bool, set]:
    """Split an allowlist into (contains wildcard, concrete origins)."""
    star = False
    origins = set()
    for raw in tokens:
        token = str(raw)
        if token == "*":
            star = True
        elif token == "self":
            # An unexpanded keyword grants nothing concrete.
            continue
        else:
            try:
                origins.add(_normalise_origin(token))
            except ValueError:
                continue
    return star, origins


def batch_check(items: Sequence[Tuple]) -> Dict[int, bool]:
    """Check several requests, each one independently of the others."""
    results: Dict[int, bool] = {}
    for index, item in enumerate(items):
        feature = item[0]
        origin = item[1]
        policy = item[2] if len(item) > 2 else {}
        # No state is carried from one item to the next.
        results[index] = allows(feature, origin, policy)
    return results
