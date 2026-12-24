"""Redaction engine: pure, deterministic and free of matched values in reports."""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from datetime import UTC, datetime
from typing import Any

from .detectors import detect, only_digits
from .models import (
    DEFAULT_SENSITIVE_URL_PARAMS,
    FINDING_TYPES,
    NO_MASK_TYPES,
    URL_TYPES,
    RedactionFinding,
    RedactionPolicy,
    RedactionReport,
)

TRUNCATED = "[TRUNCATED]"
_SAFE_KEY = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")
_MAX_PATH = 1024
_ROOT_PATH = "$"
_UNSAFE_ROOT = '$["?"]'
_DIGIT_NORMALIZED = frozenset({"br_cpf", "br_cnpj", "br_phone", "credit_card"})


class RedactionLimitError(ValueError):
    """A configured input limit was exceeded. The message never carries input text."""


def _key_bytes(policy: RedactionPolicy, hmac_key: bytes | str | None) -> bytes | None:
    if hmac_key is None or len(hmac_key) == 0:
        if policy.needs_key():
            raise ValueError("hmac_key is required by this policy")
        return None
    return hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)


def _keep_last_digits(raw: str, keep: int) -> str:
    total = sum(1 for ch in raw if "0" <= ch <= "9")
    seen = 0
    out = []
    for ch in raw:
        if "0" <= ch <= "9":
            seen += 1
            out.append(ch if seen > total - keep else "*")
        else:
            out.append(ch)
    return "".join(out)


def _keep_last_alnum(raw: str, keep: int) -> str:
    total = sum(1 for ch in raw if ch != "-")
    seen = 0
    out = []
    for ch in raw:
        if ch == "-":
            out.append(ch)
            continue
        seen += 1
        out.append(ch if seen > total - keep else "*")
    return "".join(out)


def _mask(finding_type: str, raw: str) -> str:
    if finding_type in ("br_cpf", "br_cnpj"):
        return _keep_last_digits(raw, 2)
    if finding_type in ("br_phone", "credit_card"):
        return _keep_last_digits(raw, 4)
    if finding_type == "email":
        local, _, domain = raw.rpartition("@")
        return f"{local[:1]}***@{domain}"
    if finding_type == "ipv4_address":
        return raw.split(".")[0] + ".*.*.*"
    if finding_type == "br_pix_evp":
        return _keep_last_alnum(raw, 4)
    raise ValueError("mask is not supported for this finding type")


def _normalized_value(finding_type: str, raw: str) -> str:
    if finding_type in _DIGIT_NORMALIZED:
        return only_digits(raw)
    if finding_type == "email":
        return raw.lower()
    return raw


def _child_path(path: str, key: Any) -> str:
    if isinstance(key, str) and _SAFE_KEY.match(key):
        child = f"{path}.{key}"
    else:
        child = f'{path}["?"]'
    return child if len(child) <= _MAX_PATH else _UNSAFE_ROOT


class _Run:
    def __init__(self, policy: RedactionPolicy, key: bytes | None) -> None:
        self.policy = policy
        self.key = key
        self.findings: list[RedactionFinding] = []
        self.limits_exceeded = False

    def _bound(self, text: str) -> str:
        limit = self.policy.max_input_chars
        if len(text) <= limit:
            return text
        if self.policy.on_limit_exceeded == "fail_closed":
            raise RedactionLimitError("input string exceeds max_input_chars")
        self.limits_exceeded = True
        return text[:limit]

    def _digest(self, finding_type: str, raw: str) -> str:
        assert self.key is not None
        message = (
            finding_type.encode("ascii") + b"\x00" + _normalized_value(finding_type, raw).encode()
        )
        return hmac.new(self.key, message, hashlib.sha256).hexdigest()

    def _apply(self, finding_type: str, action: str, raw: str) -> tuple[str, str, str | None]:
        label = finding_type.upper()
        digest = None
        if action == "pseudonymize" or self.policy.emit_value_hmac:
            digest = self._digest(finding_type, raw)
        if action == "detect_only":
            return raw, "none", digest
        if action == "redact":
            token = f"[REDACTED:{label}]"
            return token, token, digest
        if action == "mask":
            masked = _mask(finding_type, raw)
            return masked, masked, digest
        if action == "pseudonymize":
            assert digest is not None
            token = f"[PSEUDO:{label}:{digest[:12]}]"
            return token, token, digest
        if finding_type == "url_userinfo":
            return "", "removed", digest
        token = f"[REDACTED:{label}]"
        return token, token, digest

    def _record(
        self,
        match_type: str,
        action: str,
        start: int,
        end: int,
        path: str | None,
        token: str,
        digest: str | None,
    ) -> None:
        try:
            finding = RedactionFinding(
                finding_type=match_type,  # type: ignore[arg-type]
                action_applied=action,  # type: ignore[arg-type]
                location_kind="string_span" if path is None else "json_path",
                start=start,
                end=end,
                json_path=path,
                match_length=end - start,
                replacement_token=token,
                value_hmac=digest if self.policy.emit_value_hmac else None,
            )
        except ValueError:
            raise RuntimeError("internal error while building a finding") from None
        self.findings.append(finding)

    def string(self, text: str, path: str | None) -> str:
        text = self._bound(text)
        if self.policy.normalize_nfc:
            text = self._bound(unicodedata.normalize("NFC", text))
        matches = detect(text, self.policy.sensitive_url_params)
        if not matches:
            return text
        pieces: list[str] = []
        cursor = 0
        for match in matches:
            action = self.policy.action_for(match.finding_type)
            raw = text[match.start : match.end]
            written, token, digest = self._apply(match.finding_type, action, raw)
            if action != "detect_only":
                pieces.append(text[cursor : match.start])
                pieces.append(written)
                cursor = match.end
                if match.finding_type == "url_userinfo" and action == "strip_url_creds":
                    cursor += 1
            self._record(match.finding_type, action, match.start, match.end, path, token, digest)
        pieces.append(text[cursor:])
        return "".join(pieces)

    def _too_deep(self) -> str:
        if self.policy.on_limit_exceeded == "fail_closed":
            raise RedactionLimitError("nesting exceeds max_depth")
        self.limits_exceeded = True
        return TRUNCATED

    def walk(self, node: Any, path: str, depth: int) -> Any:
        if isinstance(node, str):
            return self.string(node, path)
        if isinstance(node, dict):
            if depth > self.policy.max_depth:
                return self._too_deep()
            return {k: self.walk(v, _child_path(path, k), depth + 1) for k, v in node.items()}
        if isinstance(node, list | tuple):
            if depth > self.policy.max_depth:
                return self._too_deep()
            items = [self.walk(v, self._index_path(path, i), depth + 1) for i, v in enumerate(node)]
            return tuple(items) if isinstance(node, tuple) else items
        return node

    @staticmethod
    def _index_path(path: str, index: int) -> str:
        child = f"{path}[{index}]"
        return child if len(child) <= _MAX_PATH else _UNSAFE_ROOT

    def report(self, checked_at: str | None, metadata: dict[str, Any] | None) -> RedactionReport:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.finding_type] = counts.get(finding.finding_type, 0) + 1
        changed = any(f.action_applied != "detect_only" for f in self.findings)
        stamp = checked_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return RedactionReport(
            policy_id=self.policy.policy_id,
            policy_hash=self.policy.policy_hash(),
            checked_at=stamp,
            modified=changed or self.limits_exceeded,
            findings_count=len(self.findings),
            counts_by_type=counts,  # type: ignore[arg-type]
            limits_exceeded=self.limits_exceeded,
            findings=self.findings,
            metadata=metadata,
        )


def redact_text(
    text: str,
    policy: RedactionPolicy,
    *,
    hmac_key: bytes | str | None = None,
    checked_at: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> tuple[str, RedactionReport]:
    """Redact one string. Returns the new text and a report without matched values."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    run = _Run(policy, _key_bytes(policy, hmac_key))
    output = run.string(text, None)
    return output, run.report(checked_at, metadata)


def redact_mapping(
    payload: Any,
    policy: RedactionPolicy,
    *,
    hmac_key: bytes | str | None = None,
    checked_at: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> tuple[Any, RedactionReport]:
    """Redact every string value of a JSON-like structure without mutating the input."""
    run = _Run(policy, _key_bytes(policy, hmac_key))
    try:
        output = run.walk(payload, _ROOT_PATH, 1)
    except RecursionError:
        raise RedactionLimitError("nesting is too deep for the interpreter") from None
    return output, run.report(checked_at, metadata)


class DefaultRedactor:
    """Object form of the module functions, usable where a ``Redactor`` is expected."""

    def redact_text(
        self, text: str, policy: RedactionPolicy, *, hmac_key: bytes | str | None = None
    ) -> tuple[str, RedactionReport]:
        return redact_text(text, policy, hmac_key=hmac_key)

    def redact_mapping(
        self, payload: Any, policy: RedactionPolicy, *, hmac_key: bytes | str | None = None
    ) -> tuple[Any, RedactionReport]:
        return redact_mapping(payload, policy, hmac_key=hmac_key)


def _policy(policy_id: str, default: str, rules: dict[str, str], **extra: Any) -> RedactionPolicy:
    return RedactionPolicy(
        policy_id=policy_id,
        default_action=default,  # type: ignore[arg-type]
        rules=rules,  # type: ignore[arg-type]
        sensitive_url_params=list(DEFAULT_SENSITIVE_URL_PARAMS),
        normalize_nfc=True,
        emit_value_hmac=False,
        **extra,
    )


def default_strict_policy() -> RedactionPolicy:
    """Redact every finding type; URL credentials are stripped. Fails closed on limits."""
    rules = {t: ("strip_url_creds" if t in URL_TYPES else "redact") for t in FINDING_TYPES}
    return _policy(
        "strict.v1",
        "redact",
        rules,
        max_input_chars=1_000_000,
        max_depth=32,
        on_limit_exceeded="fail_closed",
    )


def default_url_policy() -> RedactionPolicy:
    """Strip URL credentials and sensitive query values; only report other findings."""
    rules = {t: "strip_url_creds" for t in URL_TYPES}
    return _policy(
        "url.v1",
        "detect_only",
        rules,
        max_input_chars=8192,
        max_depth=8,
        on_limit_exceeded="fail_closed",
    )


def default_log_policy() -> RedactionPolicy:
    """Mask personal identifiers, redact secrets, strip URL credentials, truncate on limits."""
    rules: dict[str, str] = {}
    for finding_type in FINDING_TYPES:
        if finding_type in URL_TYPES:
            rules[finding_type] = "strip_url_creds"
        elif finding_type in NO_MASK_TYPES:
            rules[finding_type] = "redact"
        else:
            rules[finding_type] = "mask"
    return _policy(
        "log.v1",
        "redact",
        rules,
        max_input_chars=100_000,
        max_depth=16,
        on_limit_exceeded="truncate_and_flag",
    )
