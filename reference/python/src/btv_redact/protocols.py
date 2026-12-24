"""Structural interfaces a host can implement or mock."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from .models import RedactionPolicy, RedactionReport


@runtime_checkable
class Redactor(Protocol):
    """Anything that redacts text and JSON-like payloads under a policy."""

    def redact_text(
        self, text: str, policy: RedactionPolicy, *, hmac_key: bytes | str | None = None
    ) -> tuple[str, RedactionReport]: ...

    def redact_mapping(
        self, payload: Any, policy: RedactionPolicy, *, hmac_key: bytes | str | None = None
    ) -> tuple[Any, RedactionReport]: ...


@runtime_checkable
class AuditSink(Protocol):
    """Receives reports. Reports hold no matched values, so a sink may persist them freely."""

    def record(self, report: RedactionReport) -> None: ...
