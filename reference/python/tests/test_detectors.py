from __future__ import annotations

import time

import pytest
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

from btv_redact.detectors import PRIORITY, cnpj_valid, cpf_valid, detect, luhn_valid
from btv_redact.models import FINDING_TYPES

PARAMS = ("token", "api_key", "access_token", "auth")
CPF = make_cpf()
CARD = make_card()


def found(text: str, params: tuple[str, ...] = ()) -> list[tuple[str, str]]:
    return [(m.finding_type, text[m.start : m.end]) for m in detect(text, params)]


def kinds(text: str, params: tuple[str, ...] = ()) -> list[str]:
    return [kind for kind, _ in found(text, params)]


def plain_cnpj() -> str:
    for n in range(100):
        candidate = make_cnpj(f"11222333{n:04d}")
        if not luhn_valid(candidate):
            return candidate
    raise AssertionError("no CNPJ without a Luhn collision")


CNPJ = plain_cnpj()


def test_priority_covers_every_finding_type_once() -> None:
    assert sorted(PRIORITY) == sorted(FINDING_TYPES)


def test_validators_accept_generated_numbers() -> None:
    assert cpf_valid(CPF)
    assert cnpj_valid(CNPJ)
    assert luhn_valid(CARD)


def test_cpf_formatted_and_bare() -> None:
    assert found(f"cpf {format_cpf(CPF)} ok") == [("br_cpf", format_cpf(CPF))]
    assert found(f"cpf {CPF} ok") == [("br_cpf", CPF)]


def test_cpf_rejects_wrong_check_digit_and_repeated_digits() -> None:
    bad = CPF[:-1] + str((int(CPF[-1]) + 1) % 10)
    assert kinds(f"x {bad} y") == []
    assert kinds(f"x {format_cpf(bad)} y") == []
    assert kinds("x 11111111111 y") == []
    assert kinds(f"x {format_cpf('0' * 11)} y") == []


def test_cpf_is_not_taken_from_inside_longer_digit_runs() -> None:
    assert kinds(f"9{CPF}") == []
    assert kinds(f"{CPF}9") == []


def test_cnpj_formatted_and_bare() -> None:
    assert found(f"id {format_cnpj(CNPJ)}.") == [("br_cnpj", format_cnpj(CNPJ))]
    assert found(f"id {CNPJ} ok") == [("br_cnpj", CNPJ)]


def test_cnpj_rejects_wrong_check_digit_and_repeated_digits() -> None:
    bad = CNPJ[:-1] + str((int(CNPJ[-1]) + 1) % 10)
    assert "br_cnpj" not in kinds(f"x {bad} y")
    assert kinds("x 11111111111111 y") == []
    assert kinds(f"x {format_cnpj('0' * 14)} y") == []


@pytest.mark.parametrize("sep", [" ", "-", ""])
def test_card_with_luhn_is_found_in_any_grouping(sep: str) -> None:
    text = f"pay {group_card(CARD, sep)} now"
    assert found(text) == [("credit_card", group_card(CARD, sep))]


@pytest.mark.parametrize("body", ["900000000000", "900000000000000000"])
def test_card_length_range(body: str) -> None:
    card = make_card(body)
    assert len(card) in (13, 19)
    assert found(f"c {card} c") == [("credit_card", card)]


def test_card_rejects_bad_luhn_repeats_and_wrong_lengths() -> None:
    bad = CARD[:-1] + str((int(CARD[-1]) + 1) % 10)
    assert kinds(f"c {bad} c") == []
    assert kinds("c 0000000000000000 c") == []
    assert kinds("c 900000000000 c") == []
    assert kinds(f"c {CARD}{CARD[:4]} c") == []


@pytest.mark.parametrize(
    "phone",
    [make_phone(), "(11) 98765-4321", "98765-4321", "11 98765-4321", "+5511987654321"],
)
def test_phone_formats(phone: str) -> None:
    assert found(f"tel {phone} fim") == [("br_phone", phone)]


@pytest.mark.parametrize(
    "text",
    ["1735084800", "1735084800123", "id 123456789012345678", "2026-12-24", "1234567-8901"],
)
def test_phone_ignores_timestamps_and_long_ids(text: str) -> None:
    assert kinds(text) == []


@pytest.mark.parametrize(
    "email", ["ana@mail.example", "a.b+tag@sub.mail.example", "x_y@mail-host.sub.example"]
)
def test_email_positive(email: str) -> None:
    assert found(f"to {email}. next") == [("email", email)]


@pytest.mark.parametrize("text", ["user@localhost", "a@b", "@mail.example", "ana@@mail.example"])
def test_email_negative(text: str) -> None:
    assert kinds(text) == []


def test_email_over_254_characters_is_ignored() -> None:
    domain = ".".join(["b" * 63] * 3) + ".com"
    assert kinds("a" * 64 + "@" + domain) == []


def test_jwt_and_bearer() -> None:
    jwt = make_jwt()
    assert found(f"t {jwt} t") == [("jwt_token", jwt)]
    token = DUMMY + "A" * 16
    assert found(f"Authorization: Bearer {token}") == [("bearer_token", token)]
    assert found(f"authorization: BEARER {token}") == [("bearer_token", token)]
    assert kinds("Bearer short") == []


def test_jwt_inside_bearer_is_reported_once_as_jwt() -> None:
    jwt = make_jwt()
    assert found(f"Authorization: Bearer {jwt}") == [("jwt_token", jwt)]


def test_api_key_assignments() -> None:
    value = DUMMY + "pw1"
    assert found(f"password={value}") == [("api_key_generic", value)]
    assert found(f"PASSWORD={value}") == [("api_key_generic", value)]
    assert found(f"api_key = {value}") == [("api_key_generic", value)]
    assert found('{"token": "' + value + '"}') == [("api_key_generic", value)]
    assert kinds("token=" + "x" * 7) == []
    assert kinds("mytoken=" + value) == []


def test_private_key_block_complete_and_unterminated() -> None:
    block = make_key_block()
    assert found(f"before\n{block}\nafter") == [("private_key_block", block)]
    open_block = "\n".join(block.split("\n")[:-1])
    assert found(f"x {open_block}") == [("private_key_block", open_block)]
    assert kinds(f"{block}\n{make_key_block('')}") == ["private_key_block"] * 2


def test_private_key_block_swallows_inner_findings() -> None:
    lines = make_key_block().split("\n")
    lines.insert(1, "ana@mail.example")
    assert kinds("\n".join(lines)) == ["private_key_block"]


def test_url_userinfo_and_sensitive_query() -> None:
    url = "scheme://user:pw@host.example/a?x=1&token=abc12345&y=2"
    assert found(url, PARAMS) == [("url_userinfo", "user:pw"), ("url_sensitive_query", "abc12345")]
    assert found("scheme://user@host.example/x", PARAMS) == [("url_userinfo", "user")]


def test_url_keeps_safe_parameters_untouched() -> None:
    assert kinds("scheme://host.example/a?x=1&y=2#frag", PARAMS) == []


def test_url_fragment_case_and_percent_encoded_names() -> None:
    assert found("scheme://host.example/cb#access_token=abcdef12&state=9", PARAMS) == [
        ("url_sensitive_query", "abcdef12")
    ]
    assert found("scheme://h.example/?TOKEN=zzzz1111", PARAMS) == [
        ("url_sensitive_query", "zzzz1111")
    ]
    assert found("scheme://h.example/?%74oken=aaaa1111", PARAMS) == [
        ("url_sensitive_query", "aaaa1111")
    ]


def test_url_trailing_punctuation_is_not_part_of_the_value() -> None:
    assert found("(see scheme://host.example/p?token=abc123).", PARAMS) == [
        ("url_sensitive_query", "abc123")
    ]


def test_url_without_configured_params_falls_back_to_api_key() -> None:
    assert found("scheme://host.example/p?token=abc12345") == [("api_key_generic", "abc12345")]


def test_malformed_url_does_not_crash() -> None:
    assert kinds("scheme://[bad/x", PARAMS) == []


def test_ipv4() -> None:
    ip = make_ip()
    assert found(f"ip {ip}.") == [("ipv4_address", ip)]
    for text in (
        ".".join(["256", "1", "1", "1"]),
        ".".join(["01", "2", "3", "4"]),
        ".".join(["1", "2", "3", "4", "5"]),
        "v1.2.3",
    ):
        assert kinds(text) == []


def test_pix_key_needs_context_inside_the_24_character_window() -> None:
    assert found(f"chave pix: {UUID4}") == [("br_pix_evp", UUID4)]
    assert found(f"CHAVE PIX {UUID4.upper()}") == [("br_pix_evp", UUID4.upper())]
    assert found("pix" + " " * 21 + UUID4) == [("br_pix_evp", UUID4)]
    assert kinds("pix" + " " * 22 + UUID4) == []
    assert kinds(UUID4) == []
    assert kinds("pix " + UUID4.replace("-4", "-1", 1)) == []


def test_overlap_precedence_follows_the_standard_order() -> None:
    assert kinds("scheme://u:pw@host.example/p") == ["url_userinfo"]
    url = f"scheme://host.example/?token={DUMMY}1234"
    assert kinds(url, PARAMS) == ["url_sensitive_query"]
    assert kinds(url) == ["api_key_generic"]


def test_matches_are_sorted_and_do_not_overlap() -> None:
    text = ", ".join(
        [format_cpf(CPF), "ana@mail.example", make_phone(), make_ip(), group_card(CARD)]
    )
    matches = detect(text, PARAMS)
    assert [m.finding_type for m in matches] == [
        "br_cpf",
        "email",
        "br_phone",
        "ipv4_address",
        "credit_card",
    ]
    assert all(a.end <= b.start for a, b in zip(matches, matches[1:], strict=False))


SIZE = 100_000
ADVERSARIAL = {
    "alnum": "a" * SIZE,
    "digits": "1" * SIZE,
    "digit_space": "1 " * (SIZE // 2),
    "hyphens": "-" * SIZE,
    "at_signs": "a@" * (SIZE // 2),
    "dots": "a." * (SIZE // 2),
    "label_chain": "a@" + "a." * (SIZE // 2),
    "jwt_prefix": "eyJ" + "a" * SIZE,
    "dotted_jwt": "eyJaaaa." * (SIZE // 8),
    "begin_markers": "-----BEGIN " * (SIZE // 11),
    "schemes": "scheme://" * (SIZE // 9),
    "ip_like": "1." * (SIZE // 2),
    "uuid_like": "0123abcd-" * (SIZE // 9),
    "assignments": "token=" * (SIZE // 6),
    "bearers": "bearer " * (SIZE // 7),
    "phone_like": "11 98765-" * (SIZE // 9),
    "unterminated_key": "-----BEGIN RSA " + "PRIVATE KEY-----\n" + "A" * SIZE,
}


@pytest.mark.parametrize("name", sorted(ADVERSARIAL))
def test_detection_time_stays_linear_on_adversarial_input(name: str) -> None:
    started = time.perf_counter()
    detect(ADVERSARIAL[name], PARAMS)
    assert time.perf_counter() - started < 5
