from __future__ import annotations

import hashlib

import pytest

from btv_redact import canonical_json, default_strict_policy, sha256_hex
from btv_redact.canonical import canonical_bytes


def test_compact_sorted_output() -> None:
    assert canonical_json({"b": 1, "a": [True, None, "x"]}) == '{"a":[true,null,"x"],"b":1}'


def test_unicode_is_kept_and_normalized_to_nfc() -> None:
    assert canonical_json("e\u0301") == '"\u00e9"'
    assert canonical_bytes("\u00e9") == b'"\xc3\xa9"'


def test_bool_is_not_confused_with_int() -> None:
    assert canonical_json(True) == "true"
    assert canonical_json(1) == "1"
    assert canonical_json([True, 1]) == "[true,1]"


@pytest.mark.parametrize("value", [1.5, 1.0, float("nan"), float("inf"), {"a": [0.1]}])
def test_floats_are_rejected(value: object) -> None:
    with pytest.raises(TypeError):
        canonical_json(value)


def test_duplicate_keys_after_normalization_are_rejected() -> None:
    with pytest.raises(ValueError):
        canonical_json({"\u00e9": 1, "e\u0301": 2})


@pytest.mark.parametrize("value", [{1: "a"}, {"a": {1, 2}}, b"bytes", object()])
def test_unsupported_values_are_rejected(value: object) -> None:
    with pytest.raises(TypeError):
        canonical_json(value)


def test_sha256_matches_hashlib() -> None:
    assert sha256_hex({"a": 1}) == hashlib.sha256(b'{"a":1}').hexdigest()


def test_policy_hash_is_stable_and_hex() -> None:
    policy = default_strict_policy()
    digest = policy.policy_hash()
    assert len(digest) == 64
    assert set(digest) <= set("0123456789abcdef")
    reordered = dict(reversed(list(policy.to_json_dict().items())))
    assert sha256_hex(reordered) == digest
