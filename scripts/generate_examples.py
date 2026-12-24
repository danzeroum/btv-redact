"""Regenerate the synthetic example documents under examples/."""
from __future__ import annotations

import copy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "examples"
(ROOT / "invalid").mkdir(parents=True, exist_ok=True)

PARAMS = ["access_token", "api_key", "apikey", "auth", "key", "password", "secret", "signature", "token"]
HEX_A = "0123456789abcdef" * 4
HEX_B = "fedcba9876543210" * 4


def policy(pid, default, rules, **over):
    doc = {
        "schema_version": "btv.redact.policy.v1",
        "policy_id": pid,
        "default_action": default,
        "rules": rules,
        "sensitive_url_params": PARAMS,
        "max_input_chars": 1000,
        "max_depth": 16,
        "on_limit_exceeded": "fail_closed",
        "normalize_nfc": True,
        "emit_value_hmac": False,
    }
    doc.update(over)
    return doc


STRICT = policy(
    "strict.v1",
    "redact",
    {
        "br_cpf": "redact",
        "br_cnpj": "redact",
        "credit_card": "redact",
        "email": "pseudonymize",
        "jwt_token": "redact",
        "bearer_token": "redact",
        "api_key_generic": "redact",
        "private_key_block": "redact",
        "url_userinfo": "strip_url_creds",
        "url_sensitive_query": "strip_url_creds",
    },
    max_input_chars=100000,
    emit_value_hmac=True,
)
URLP = policy(
    "url.v1",
    "detect_only",
    {"url_userinfo": "strip_url_creds", "url_sensitive_query": "strip_url_creds"},
    max_input_chars=4096,
    max_depth=4,
)
LOGP = policy(
    "log.v1",
    "redact",
    {"br_cpf": "mask", "br_phone": "mask", "email": "mask", "ipv4_address": "mask", "credit_card": "mask"},
    max_input_chars=20000,
    on_limit_exceeded="truncate_and_flag",
)

F_SPAN = {
    "finding_type": "br_cpf",
    "action_applied": "redact",
    "location_kind": "string_span",
    "start": 10,
    "end": 24,
    "match_length": 14,
    "replacement_token": "[REDACTED:BR_CPF]",
}
F_PATH = {
    "finding_type": "email",
    "action_applied": "mask",
    "location_kind": "json_path",
    "json_path": "$.users[0].email",
    "match_length": 17,
    "replacement_token": "a***@mail.example",
}
F_SAFE = {
    "finding_type": "email",
    "action_applied": "pseudonymize",
    "location_kind": "json_path",
    "json_path": '$.items[2]["?"]',
    "start": 0,
    "end": 17,
    "match_length": 17,
    "replacement_token": "[PSEUDO:EMAIL:0123456789ab]",
    "value_hmac": HEX_A,
}
F_URL = {
    "finding_type": "url_userinfo",
    "action_applied": "strip_url_creds",
    "location_kind": "string_span",
    "start": 40,
    "end": 52,
    "match_length": 12,
    "replacement_token": "[REDACTED:URL_USERINFO]",
}
F_DETECT = {
    "finding_type": "ipv4_address",
    "action_applied": "detect_only",
    "location_kind": "string_span",
    "start": 5,
    "end": 16,
    "match_length": 11,
    "replacement_token": "none",
}

REP_CLEAN = {
    "schema_version": "btv.redact.report.v1",
    "policy_id": "strict.v1",
    "policy_hash": HEX_B,
    "checked_at": "2026-12-24T19:00:00Z",
    "modified": False,
    "findings_count": 0,
    "counts_by_type": {},
    "limits_exceeded": False,
    "findings": [],
    "ledger_target": {"source_pillar": "host", "actor_kind": "system", "subsystem": "btv-redact"},
}
REP_FIND = copy.deepcopy(REP_CLEAN)
REP_FIND.update(
    modified=True,
    findings_count=2,
    counts_by_type={"br_cpf": 1, "url_userinfo": 1},
    findings=[F_SPAN, F_URL],
    metadata={"source": "gateway", "batch_size": 3, "dry_run": False, "note": None},
)
REP_LIMIT = copy.deepcopy(REP_CLEAN)
REP_LIMIT.update(
    policy_id="log.v1",
    modified=False,
    findings_count=1,
    counts_by_type={"ipv4_address": 1},
    limits_exceeded=True,
    findings=[F_DETECT],
)


def mod(base, **kw):
    doc = copy.deepcopy(base)
    doc.update(kw)
    return doc


def dump(path, doc, repl=None):
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if repl:
        assert repl[0] in text, repl
        text = text.replace(*repl)
    Path(path).write_text(text, encoding="utf-8")


valid = {
    "policy.strict": STRICT,
    "policy.url": URLP,
    "policy.log": LOGP,
    "finding.string-span": F_SPAN,
    "finding.json-path": F_PATH,
    "finding.safe-key-path": F_SAFE,
    "finding.detect-only": F_DETECT,
    "report.clean": REP_CLEAN,
    "report.with-findings": REP_FIND,
    "report.limits-exceeded": REP_LIMIT,
}
for name, doc in valid.items():
    dump(ROOT / f"{name}.json", doc)

MANY = {f"k{i:02d}": i for i in range(32)}
F_BADPATH = dict(F_PATH, json_path="$.Nome.Completo")
F_NOSTART = {k: v for k, v in F_SPAN.items() if k != "start"}
LEDGER_WRONG = {"source_pillar": "host", "actor_kind": "system", "subsystem": "btv-guard"}
invalid = {
    "policy.mask-on-secret": (mod(STRICT, rules={"jwt_token": "mask"}), None),
    "policy.mask-on-url": (mod(STRICT, rules={"url_userinfo": "mask"}), None),
    "policy.strip-on-email": (mod(STRICT, rules={"email": "strip_url_creds"}), None),
    "policy.default-mask": (mod(STRICT, default_action="mask"), None),
    "policy.extra-field": (mod(STRICT, allow_raw=True), None),
    "policy.float-limit": (mod(STRICT, max_input_chars=1000), ('"max_input_chars": 1000', '"max_input_chars": 1000.5')),
    "policy.zero-depth": (mod(STRICT, max_depth=0), None),
    "policy.unknown-type": (mod(STRICT, rules={"phone_us": "redact"}), None),
    "finding.raw-value": (mod(F_SPAN, raw_value="synthetic"), None),
    "finding.end-le-start-semantic": (mod(F_SPAN, start=20, end=10), None),
    "finding.json-path-bad-key": (F_BADPATH, None),
    "finding.missing-start": (F_NOSTART, None),
    "finding.hmac-short": (mod(F_SAFE, value_hmac="abc"), None),
    "finding.detect-only-token": (mod(F_DETECT, replacement_token="[REDACTED:IPV4_ADDRESS]"), None),
    "finding.zero-length": (mod(F_SPAN, match_length=0), None),
    "report.subsystem-metadata": (mod(REP_CLEAN, metadata={"subsystem": "other"}), None),
    "report.metadata-32-keys": (mod(REP_CLEAN, metadata=MANY), None),
    "report.count-mismatch-semantic": (mod(REP_FIND, findings_count=3), None),
    "report.sum-mismatch-semantic": (mod(REP_FIND, counts_by_type={"br_cpf": 2}), None),
    "report.float-count": (REP_CLEAN, ('"findings_count": 0', '"findings_count": 0.0')),
    "report.metadata-float": (mod(REP_CLEAN, metadata={"ratio": 5}), ('"ratio": 5', '"ratio": 0.5')),
    "report.ledger-wrong": (mod(REP_CLEAN, ledger_target=LEDGER_WRONG), None),
    "report.extra-field": (mod(REP_CLEAN, raw_text="synthetic"), None),
    "report.bad-timestamp": (mod(REP_CLEAN, checked_at="2026-12-24 16:00:00"), None),
}
for name, (doc, repl) in invalid.items():
    dump(ROOT / "invalid" / f"{name}.json", doc, repl)
print(f"generated {len(valid)} valid and {len(invalid)} invalid examples")
