"""Public interface for the sec5-permissions-policy-frame exercise."""

from .policy import (
    KNOWN_FEATURES,
    allows,
    batch_check,
    check_frame,
    merge,
    parse_policy,
)

__all__ = [
    "KNOWN_FEATURES",
    "parse_policy",
    "allows",
    "check_frame",
    "merge",
    "batch_check",
]