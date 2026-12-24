"""Strict Pydantic v2 mirrors of the three BTV redact JSON Schemas."""

from __future__ import annotations

import collections
import re
from typing import Annotated, Any, Literal, get_args

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

from .canonical import sha256_hex

FindingType = Literal[
    "br_cpf",
    "br_cnpj",
    "br_phone",
    "email",
    "credit_card",
    "jwt_token",
    "bearer_token",
    "api_key_generic",
    "private_key_block",
    "url_userinfo",
    "url_sensitive_query",
    "ipv4_address",
    "br_pix_evp",
]
Action = Literal["redact", "mask", "pseudonymize", "strip_url_creds", "detect_only"]

FINDING_TYPES: tuple[str, ...] = get_args(FindingType)
ACTIONS: tuple[str, ...] = get_args(Action)
NO_MASK_TYPES = frozenset(
    {
        "jwt_token",
        "bearer_token",
        "api_key_generic",
        "private_key_block",
        "url_userinfo",
        "url_sensitive_query",
    }
)
URL_TYPES = frozenset({"url_userinfo", "url_sensitive_query"})
DEFAULT_SENSITIVE_URL_PARAMS: tuple[str, ...] = (
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "key",
    "password",
    "secret",
    "signature",
    "token",
)

PolicyId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
ParamName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_.-]{1,64}$")]
Hex64 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
JsonPath = Annotated[
    str,
    StringConstraints(
        max_length=1024,
        pattern=r'^\$(\.[a-z_][a-z0-9_]{0,63}|\[[0-9]+\]|\["\?"\])*$',
    ),
]
Token = Annotated[str, StringConstraints(min_length=1, max_length=512, pattern=r"^[^\r\n]+$")]
Timestamp = Annotated[
    str,
    StringConstraints(
        pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
    ),
]
_META_KEY = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class RedactionPolicy(_Strict):
    schema_version: Literal["btv.redact.policy.v1"] = "btv.redact.policy.v1"
    policy_id: PolicyId
    default_action: Literal["redact", "detect_only"]
    rules: dict[FindingType, Action]
    sensitive_url_params: Annotated[list[ParamName], Field(max_length=64)]
    max_input_chars: Annotated[int, Field(ge=1, le=10_000_000)]
    max_depth: Annotated[int, Field(ge=1, le=1000)]
    on_limit_exceeded: Literal["fail_closed", "truncate_and_flag"]
    normalize_nfc: bool
    emit_value_hmac: bool

    @field_validator("sensitive_url_params")
    @classmethod
    def _unique_params(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("sensitive_url_params must be unique")
        return value

    @model_validator(mode="after")
    def _check_rules(self) -> RedactionPolicy:
        for finding_type, action in self.rules.items():
            if action == "mask" and finding_type in NO_MASK_TYPES:
                raise ValueError(f"mask is forbidden for {finding_type}")
            if action == "strip_url_creds" and finding_type not in URL_TYPES:
                raise ValueError(f"strip_url_creds is not valid for {finding_type}")
        return self

    def action_for(self, finding_type: str) -> str:
        return self.rules.get(finding_type, self.default_action)  # type: ignore[call-overload]

    def needs_key(self) -> bool:
        return self.emit_value_hmac or "pseudonymize" in self.rules.values()

    def to_json_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

    def policy_hash(self) -> str:
        return sha256_hex(self.to_json_dict())


class RedactionFinding(_Strict):
    finding_type: FindingType
    action_applied: Action
    location_kind: Literal["string_span", "json_path"]
    start: Annotated[int, Field(ge=0)] | None = None
    end: Annotated[int, Field(ge=1)] | None = None
    json_path: JsonPath | None = None
    match_length: Annotated[int, Field(ge=1)]
    replacement_token: Token
    value_hmac: Hex64 | None = None

    @model_validator(mode="after")
    def _check_shape(self) -> RedactionFinding:
        if self.location_kind == "string_span":
            if self.start is None or self.end is None:
                raise ValueError("string_span requires start and end")
            if self.json_path is not None:
                raise ValueError("string_span must not carry json_path")
        elif self.json_path is None:
            raise ValueError("json_path location requires json_path")
        if self.start is not None and self.end is not None and self.end <= self.start:
            raise ValueError("end must be greater than start")
        if self.action_applied == "detect_only" and self.replacement_token != "none":
            raise ValueError("detect_only requires replacement_token none")
        if (
            self.finding_type == "url_userinfo"
            and self.action_applied == "strip_url_creds"
            and self.replacement_token != "removed"
        ):
            raise ValueError("removed userinfo requires replacement_token removed")
        return self

    def to_json_dict(self) -> dict[str, Any]:
        data = self.model_dump(mode="json")
        for key in ("start", "end", "json_path", "value_hmac"):
            if data[key] is None:
                del data[key]
        return data


class LedgerTarget(_Strict):
    source_pillar: Literal["host"] = "host"
    actor_kind: Literal["system"] = "system"
    subsystem: Literal["btv-redact"] = "btv-redact"


class RedactionReport(_Strict):
    schema_version: Literal["btv.redact.report.v1"] = "btv.redact.report.v1"
    policy_id: PolicyId
    policy_hash: Hex64
    checked_at: Timestamp
    modified: bool
    findings_count: Annotated[int, Field(ge=0)]
    counts_by_type: dict[FindingType, Annotated[int, Field(ge=1)]]
    limits_exceeded: bool
    findings: list[RedactionFinding]
    ledger_target: LedgerTarget = LedgerTarget()
    metadata: dict[str, str | int | bool | None] | None = None

    @field_validator("metadata")
    @classmethod
    def _check_metadata(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return value
        if len(value) > 31:
            raise ValueError("metadata allows at most 31 keys")
        for key, item in value.items():
            if key == "subsystem" or not _META_KEY.match(key):
                raise ValueError("metadata key is not allowed")
            if isinstance(item, str) and len(item) > 256:
                raise ValueError("metadata string value is too long")
        return value

    @model_validator(mode="after")
    def _check_counts(self) -> RedactionReport:
        if self.findings_count != len(self.findings):
            raise ValueError("findings_count differs from len(findings)")
        if sum(self.counts_by_type.values()) != self.findings_count:
            raise ValueError("sum(counts_by_type) differs from findings_count")
        actual = collections.Counter(f.finding_type for f in self.findings)
        if dict(actual) != dict(self.counts_by_type):
            raise ValueError("counts_by_type differs from findings")
        changed = any(f.action_applied != "detect_only" for f in self.findings)
        if self.modified != (changed or self.limits_exceeded):
            raise ValueError("modified differs from findings")
        return self

    def to_json_dict(self) -> dict[str, Any]:
        data = self.model_dump(mode="json")
        data["findings"] = [finding.to_json_dict() for finding in self.findings]
        if self.metadata is None:
            del data["metadata"]
        return data
