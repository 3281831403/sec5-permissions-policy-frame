"""Public smoke tests for Permissions-Policy evaluation."""

from __future__ import annotations

from permpol import allows, batch_check, check_frame, parse_policy


def test_feature_names_are_case_insensitive() -> None:
    assert parse_policy("Camera=*") == {"camera": ("*",)}
    assert parse_policy("CAMERA=()") == {"camera": ()}


def test_feature_missing_from_policy_is_denied() -> None:
    assert allows("camera", "https://a.example.com", {}) is False


def test_star_allows_but_unexpanded_self_does_not() -> None:
    assert allows("camera", "https://a.example.com", {"camera": ("*",)}) is True
    assert allows("camera", "https://a.example.com", {"camera": ("self",)}) is False


def test_star_is_not_inherited_by_child_frames() -> None:
    assert check_frame({"camera": ("*",)}, "https://cdn.example.net") == {"camera": ()}


def test_batch_items_do_not_share_policy_state() -> None:
    items = [
        ("camera", "https://a.example.com", {"camera": ("*",)}),
        ("camera", "https://a.example.com", {}),
    ]
    assert batch_check(items) == {0: True, 1: False}