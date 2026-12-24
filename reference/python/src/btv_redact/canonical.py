"""Canonical JSON without floats, and the SHA-256 digest used for policy hashes."""

from __future__ import annotations

import hashlib
import json
import unicodedata
from typing import Any


def _nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def _normalize(value: Any) -> Any:
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, float):
        raise TypeError("float values are not allowed in canonical JSON")
    if isinstance(value, str):
        return _nfc(value)
    if isinstance(value, list | tuple):
        return [_normalize(item) for item in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("canonical JSON keys must be strings")
            norm_key = _nfc(key)
            if norm_key in out:
                raise ValueError("duplicate key after Unicode normalization")
            out[norm_key] = _normalize(item)
        return out
    raise TypeError(f"unsupported type for canonical JSON: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """Return compact, key-sorted, NFC-normalized JSON text. Floats are rejected."""
    return json.dumps(
        _normalize(value),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    )


def canonical_bytes(value: Any) -> bytes:
    """Return the canonical JSON encoded as UTF-8."""
    return canonical_json(value).encode("utf-8")


def sha256_hex(value: Any) -> str:
    """Return the SHA-256 hex digest of the canonical JSON of ``value``."""
    return hashlib.sha256(canonical_bytes(value)).hexdigest()
