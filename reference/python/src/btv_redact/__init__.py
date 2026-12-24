"""btv-redact: deterministic redaction of personal data, secrets and URL credentials."""

from __future__ import annotations

from .canonical import canonical_json, sha256_hex
from .engine import (
    DefaultRedactor,
    RedactionLimitError,
    default_log_policy,
    default_strict_policy,
    default_url_policy,
    redact_mapping,
    redact_text,
)
from .models import (
    ACTIONS,
    FINDING_TYPES,
    LedgerTarget,
    RedactionFinding,
    RedactionPolicy,
    RedactionReport,
)
from .protocols import AuditSink, Redactor

__version__ = "0.1.0"

__all__ = [
    "ACTIONS",
    "FINDING_TYPES",
    "AuditSink",
    "DefaultRedactor",
    "LedgerTarget",
    "RedactionFinding",
    "RedactionLimitError",
    "RedactionPolicy",
    "RedactionReport",
    "Redactor",
    "__version__",
    "canonical_json",
    "default_log_policy",
    "default_strict_policy",
    "default_url_policy",
    "redact_mapping",
    "redact_text",
    "sha256_hex",
]
