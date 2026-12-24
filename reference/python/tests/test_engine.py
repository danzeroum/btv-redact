from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
from typing import Any

import pytest
from pydantic import ValidationError
from synth import (
    DUMMY,
    UUID4,
    format_cnpj,
    format_cpf,
    group_card,
    make_card,
    make_cnpj,
    make_cpf,
    make_ip,
    make_jwt,
    make_key_block,
    make_phone,
)

from btv_redact import (
    FINDING_TYPES,
    AuditSink,
    DefaultRedactor,
    RedactionLimitError,
    RedactionPolicy,
    RedactionReport,
    Redactor,
    default_log_policy,
    default_strict_policy,
    default_url_policy,
    redact_mapping,
    redact_text,
)
from btv_redact.models import NO_MASK_TYPES

KEY = "btv_test_dummy_key"
CPF = make_cpf()
FMT = format_cpf(CPF)
CARD = make_card()
EMAIL = "ana@mail.example"
URL = "scheme://user:pw@host.example/p?x=1&token=abc12345&y=2"


def policy(
    rules: dict[str, str] | None = None, default: str = "redact", **over: Any
) -> RedactionPolicy:
    data: dict[str, Any] = {
        "schema_version": "btv.redact.policy.v1",
        "policy_id": "test.v1",
        "default_action": default,
        "rules": rules or {},
        "sensitive_url_params": ["token", "api_key", "access_token"],
        "max_input_chars": 10000,
        "max_depth": 8,
        "on_limit_exceeded": "fail_closed",
        "normalize_nfc": True,
        "emit_value_hmac": False,
    }
    data.update(over)
    return RedactionPolicy.model_validate(data)


def digest(finding_type: str, value: str, key: str = KEY) -> str:
    message = finding_type.encode() + b"\x00" + value.encode()
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def test_redact_action_and_finding_location() -> None:
    out, report = redact_text(f"cpf {FMT}", policy())
    assert out == "cpf [REDACTED:BR_CPF]"
    finding = report.findings[0]
    assert (finding.start, finding.end, finding.match_length) == (4, 4 + len(FMT), len(FMT))
    assert finding.location_kind == "string_span"
    assert finding.replacement_token == "[REDACTED:BR_CPF]"
    assert report.modified and report.findings_count == 1


@pytest.mark.parametrize(
    ("finding_type", "text", "expected"),
    [
        ("br_cpf", f"cpf {FMT}", f"cpf ***.***.***-{CPF[-2:]}"),
        ("email", f"to {EMAIL}", "to a***@mail.example"),
        ("br_phone", f"tel {make_phone()}", "tel +** ** *****-4321"),
        ("credit_card", f"c {group_card(CARD)}", f"c **** **** **** {CARD[-4:]}"),
        ("ipv4_address", f"ip {make_ip()}", "ip 192.*.*.*"),
        ("br_pix_evp", f"chave pix: {UUID4}", "chave pix: ********-****-****-****-********89ab"),
    ],
)
def test_mask_action(finding_type: str, text: str, expected: str) -> None:
    out, report = redact_text(text, policy({finding_type: "mask"}, default="detect_only"))
    assert out == expected
    assert report.findings[0].action_applied == "mask"


def test_mask_keeps_the_last_two_cnpj_digits() -> None:
    cnpj = make_cnpj("112223330001")
    out, _ = redact_text(f"id {format_cnpj(cnpj)}", policy({"br_cnpj": "mask"}))
    assert out.endswith(cnpj[-2:]) and "*" in out and cnpj[:12] not in out


def test_pseudonymize_is_keyed_deterministic_and_case_insensitive() -> None:
    pol = policy({"email": "pseudonymize"})
    out, _ = redact_text(f"mail {EMAIL}", pol, hmac_key=KEY)
    expected = digest("email", EMAIL)[:12]
    assert out == f"mail [PSEUDO:EMAIL:{expected}]"
    assert redact_text(f"mail {EMAIL.upper()}", pol, hmac_key=KEY)[0] == out
    assert redact_text(f"mail {EMAIL}", pol, hmac_key=KEY.encode())[0] == out
    assert redact_text(f"mail {EMAIL}", pol, hmac_key=KEY + "x")[0] != out


def test_strip_url_creds_removes_userinfo_and_hides_sensitive_values() -> None:
    pol = policy({"url_userinfo": "strip_url_creds", "url_sensitive_query": "strip_url_creds"})
    out, report = redact_text(f"go {URL} end", pol)
    assert out == "go scheme://host.example/p?x=1&token=[REDACTED:URL_SENSITIVE_QUERY]&y=2 end"
    tokens = {f.finding_type: f.replacement_token for f in report.findings}
    assert tokens == {
        "url_userinfo": "removed",
        "url_sensitive_query": "[REDACTED:URL_SENSITIVE_QUERY]",
    }
    start = len("go scheme://")
    userinfo = next(f for f in report.findings if f.finding_type == "url_userinfo")
    assert (userinfo.start, userinfo.end) == (start, start + len("user:pw"))


def test_redact_and_pseudonymize_on_userinfo_keep_the_url_parseable() -> None:
    out, _ = redact_text(URL, policy({"url_userinfo": "redact"}))
    assert out.startswith("scheme://[REDACTED:URL_USERINFO]@host.example/")
    out, _ = redact_text(URL, policy({"url_userinfo": "pseudonymize"}), hmac_key=KEY)
    assert re.match(r"scheme://\[PSEUDO:URL_USERINFO:[0-9a-f]{12}\]@host\.example/", out)


def test_detect_only_reports_without_changing_the_text() -> None:
    text = f"cpf {FMT} mail {EMAIL}"
    out, report = redact_text(text, policy(default="detect_only"))
    assert out == text
    assert report.modified is False
    assert {f.replacement_token for f in report.findings} == {"none"}
    assert report.counts_by_type == {"br_cpf": 1, "email": 1}


def test_spans_and_order_in_one_string() -> None:
    text = f"a {FMT} b {EMAIL} c"
    out, report = redact_text(text, policy())
    assert out == "a [REDACTED:BR_CPF] b [REDACTED:EMAIL] c"
    spans = [(f.start, f.end) for f in report.findings]
    assert spans == [
        (text.index(FMT), text.index(FMT) + len(FMT)),
        (text.index(EMAIL), text.index(EMAIL) + len(EMAIL)),
    ]


def test_nfc_normalization_defines_the_offsets() -> None:
    text = f"ca\u0301 {EMAIL}"
    out, report = redact_text(text, policy())
    assert out == "c\u00e1 [REDACTED:EMAIL]" and report.findings[0].start == 3
    out, report = redact_text(text, policy(normalize_nfc=False))
    assert out == "ca\u0301 [REDACTED:EMAIL]" and report.findings[0].start == 4


def rich_text() -> tuple[str, list[str]]:
    jwt, bearer, key_block = make_jwt(), DUMMY + "B" * 16, make_key_block()
    cnpj = format_cnpj(make_cnpj("112223330001"))
    raws = [
        FMT,
        CPF,
        cnpj,
        group_card(CARD),
        CARD,
        EMAIL,
        make_phone(),
        jwt,
        bearer,
        DUMMY + "pw1",
        "user:pw9",
        DUMMY + "qry1",
        make_ip(),
        UUID4,
        *key_block.split("\n")[1:3],
    ]
    text = "\n".join(
        [
            f"cpf {FMT}",
            f"cnpj {cnpj}",
            f"card {group_card(CARD)}",
            f"mail {EMAIL}",
            f"tel {make_phone()}",
            f"jwt {jwt}",
            f"Authorization: Bearer {bearer}",
            f"password={DUMMY}pw1",
            key_block,
            f"url scheme://user:pw9@host.example/p?token={DUMMY}qry1",
            f"ip {make_ip()}",
            f"chave pix: {UUID4}",
        ]
    )
    return text, raws


def pseudonym_policy() -> RedactionPolicy:
    rules = {t: "pseudonymize" for t in FINDING_TYPES}
    rules["url_userinfo"] = "strip_url_creds"
    rules["url_sensitive_query"] = "strip_url_creds"
    return policy(rules, emit_value_hmac=True)


def leak_surface(report: RedactionReport) -> str:
    parts = [json.dumps(report.to_json_dict()), repr(report), str(report)]
    parts += [repr(f) for f in report.findings]
    return "\n".join(parts)


@pytest.mark.parametrize("name", ["strict", "pseudonym", "log"])
def test_never_echo(name: str, validators: dict) -> None:
    text, raws = rich_text()
    pol = {
        "strict": default_strict_policy(),
        "pseudonym": pseudonym_policy(),
        "log": default_log_policy(),
    }[name]
    out, report = redact_text(text, pol, hmac_key=KEY)
    assert set(report.counts_by_type) == set(FINDING_TYPES)
    surface = leak_surface(report)
    for raw in raws:
        assert raw not in out
        assert raw not in surface
    assert validators["report"].is_valid(report.to_json_dict())


def test_never_echo_in_mapping_reports_and_paths() -> None:
    text, raws = rich_text()
    payload = {"Nome Completo": text, "ok_key": [text], "Chave Privada": {"inner": text}}
    out, report = redact_mapping(payload, default_strict_policy())
    surface = leak_surface(report)
    for raw in raws:
        assert raw not in json.dumps(out)
        assert raw not in surface
    assert "Nome" not in surface and "Privada" not in surface


def test_errors_never_echo_input() -> None:
    leaked = "SECRETVALUE" * 3
    with pytest.raises(RedactionLimitError) as long_text:
        redact_text(leaked, policy(max_input_chars=5))
    with pytest.raises(RedactionLimitError) as deep:
        redact_mapping({"a": {"b": {"c": leaked}}}, policy(max_depth=2))
    with pytest.raises(ValueError) as no_key:
        redact_text(f"x {EMAIL}", policy({"email": "pseudonymize"}))
    for error in (long_text, deep, no_key):
        assert "SECRET" not in str(error.value) + repr(error.value)
        assert EMAIL not in str(error.value) + repr(error.value)


def test_json_paths_hide_unsafe_keys() -> None:
    payload = {
        "Nome Completo": f"cpf {FMT}",
        "ok_key": EMAIL,
        "lista": [f"x {FMT}", {"inner": EMAIL}],
        "n": 1,
        "none": None,
        7: EMAIL,
    }
    out, report = redact_mapping(payload, policy())
    paths = [f.json_path for f in report.findings]
    assert paths == ['$["?"]', "$.ok_key", "$.lista[0]", "$.lista[1].inner", '$["?"]']
    assert out["Nome Completo"] == "cpf [REDACTED:BR_CPF]" and out["n"] == 1
    assert out[7] == "[REDACTED:EMAIL]"
    assert all(f.location_kind == "json_path" for f in report.findings)
    assert "Nome" not in json.dumps(report.to_json_dict())


def test_root_string_path_and_start_end_inside_the_string() -> None:
    out, report = redact_mapping(f"cpf {FMT}", policy())
    finding = report.findings[0]
    assert out == "cpf [REDACTED:BR_CPF]" and finding.json_path == "$" and finding.start == 4


def test_input_is_never_mutated_and_tuples_stay_tuples() -> None:
    payload = {"a": [f"x {FMT}", {"b": EMAIL}], "t": (EMAIL, 1), "n": None}
    before = copy.deepcopy(payload)
    out, _ = redact_mapping(payload, policy())
    assert payload == before
    assert out is not payload and out["a"] is not payload["a"]
    assert out["t"] == ("[REDACTED:EMAIL]", 1) and isinstance(out["t"], tuple)


def test_text_limits() -> None:
    with pytest.raises(RedactionLimitError):
        redact_text("a" * 50, policy(max_input_chars=10))
    truncate = policy(max_input_chars=10, on_limit_exceeded="truncate_and_flag")
    out, report = redact_text("a" * 50, truncate)
    assert out == "a" * 10 and report.limits_exceeded and report.modified
    assert report.findings_count == 0 and report.counts_by_type == {}
    cut = policy(max_input_chars=20, on_limit_exceeded="truncate_and_flag")
    out, _ = redact_text(FMT + " " + "z" * 50, cut)
    assert out == "[REDACTED:BR_CPF] zzzzz"


def test_depth_limits_in_both_modes() -> None:
    fits = {"a": {"b": "x"}}
    deep = {"a": {"b": {"c": "x"}}}
    assert redact_mapping(fits, policy(max_depth=2))[0] == fits
    with pytest.raises(RedactionLimitError):
        redact_mapping(deep, policy(max_depth=2))
    truncate = policy(max_depth=2, on_limit_exceeded="truncate_and_flag")
    out, report = redact_mapping(deep, truncate)
    assert out == {"a": {"b": "[TRUNCATED]"}} and report.limits_exceeded and report.modified
    out, _ = redact_mapping([[["x"]]], policy(max_depth=2, on_limit_exceeded="truncate_and_flag"))
    assert out == [["[TRUNCATED]"]]


def test_cycles_and_very_deep_input_are_bounded() -> None:
    loop: dict[str, Any] = {}
    loop["self"] = loop
    with pytest.raises(RedactionLimitError):
        redact_mapping(loop, policy())
    out, report = redact_mapping(loop, policy(on_limit_exceeded="truncate_and_flag"))
    assert report.limits_exceeded and out is not loop
    nested: Any = "x"
    for _ in range(5000):
        nested = {"k": nested}
    with pytest.raises(RedactionLimitError):
        redact_mapping(nested, policy(max_depth=1000))


def test_key_is_required_before_any_work() -> None:
    needs_key = policy({"email": "pseudonymize"})
    for key in (None, "", b""):
        with pytest.raises(ValueError, match="hmac_key"):
            redact_text("nothing", needs_key, hmac_key=key)
    with pytest.raises(ValueError, match="hmac_key"):
        redact_text("nothing", policy(emit_value_hmac=True))
    out, report = redact_text(f"cpf {FMT}", policy(), hmac_key=KEY)
    assert out == "cpf [REDACTED:BR_CPF]" and report.findings[0].value_hmac is None


def test_value_hmac_is_the_keyed_digest_of_the_normalized_value() -> None:
    out, report = redact_text(f"cpf {FMT}", policy(emit_value_hmac=True), hmac_key=KEY)
    assert report.findings[0].value_hmac == digest("br_cpf", CPF)
    assert FMT not in out + leak_surface(report)


def test_report_metadata_clock_and_hash(validators: dict) -> None:
    pol = policy()
    meta = {"source": "gateway", "batch": 3, "dry_run": False, "note": None}
    stamp = "2026-12-24T19:00:00Z"
    _, report = redact_text(f"cpf {FMT}", pol, checked_at=stamp, metadata=meta)
    assert report.checked_at == stamp and report.metadata == meta
    assert report.policy_hash == pol.policy_hash() and report.policy_id == "test.v1"
    assert report.ledger_target.subsystem == "btv-redact"
    assert validators["report"].is_valid(report.to_json_dict())
    _, again = redact_text(f"cpf {FMT}", pol, checked_at=stamp, metadata=meta)
    assert again.to_json_dict() == report.to_json_dict()
    _, now = redact_text("clean", pol)
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", now.checked_at)
    assert now.modified is False and now.findings == []
    with pytest.raises(ValidationError):
        redact_text("x", pol, metadata={"subsystem": "other"})


def test_report_round_trips_through_the_model() -> None:
    _, report = redact_text(f"cpf {FMT} {URL}", default_strict_policy())
    assert RedactionReport.model_validate(report.to_json_dict()) == report


@pytest.mark.parametrize("factory", [default_strict_policy, default_url_policy, default_log_policy])
def test_default_policies(factory: Any, validators: dict) -> None:
    pol = factory()
    assert validators["policy"].is_valid(pol.to_json_dict())
    assert RedactionPolicy.model_validate(pol.to_json_dict()) == pol
    assert pol.on_limit_exceeded in ("fail_closed", "truncate_and_flag")
    assert all(a != "mask" or t not in NO_MASK_TYPES for t, a in pol.rules.items())
    assert not pol.needs_key()


def test_url_policy_strips_credentials_and_only_detects_the_rest() -> None:
    out, report = redact_text(f"{URL} {EMAIL}", default_url_policy())
    assert out == f"scheme://host.example/p?x=1&token=[REDACTED:URL_SENSITIVE_QUERY]&y=2 {EMAIL}"
    assert report.counts_by_type == {"url_userinfo": 1, "url_sensitive_query": 1, "email": 1}


def test_protocols() -> None:
    class Sink:
        def record(self, report: RedactionReport) -> None:
            self.last = report

    assert isinstance(DefaultRedactor(), Redactor)
    assert isinstance(Sink(), AuditSink)
    assert not isinstance(object(), Redactor)
    out, report = DefaultRedactor().redact_text(f"cpf {FMT}", policy())
    sink = Sink()
    sink.record(report)
    assert out == "cpf [REDACTED:BR_CPF]" and sink.last is report
    assert DefaultRedactor().redact_mapping({"a": EMAIL}, policy())[0] == {"a": "[REDACTED:EMAIL]"}
