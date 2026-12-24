"""Deterministic, linear-time detectors for BTV-REDACT-STD-001 (rule X1)."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

PRIORITY: tuple[str, ...] = (
    "private_key_block",
    "jwt_token",
    "bearer_token",
    "url_userinfo",
    "url_sensitive_query",
    "email",
    "api_key_generic",
    "credit_card",
    "br_cnpj",
    "br_cpf",
    "br_phone",
    "br_pix_evp",
    "ipv4_address",
)
_RANK = {name: index for index, name in enumerate(PRIORITY)}
PIX_WINDOW = 24
EMAIL_MAX_LENGTH = 254
_A = re.ASCII


@dataclass(frozen=True, slots=True)
class Match:
    start: int
    end: int
    finding_type: str


def only_digits(text: str) -> str:
    return "".join(ch for ch in text if "0" <= ch <= "9")


def cpf_valid(digits: str) -> bool:
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    nums = [int(ch) for ch in digits]
    for i in (9, 10):
        total = sum(nums[j] * (i + 1 - j) for j in range(i))
        if (total * 10 % 11) % 10 != nums[i]:
            return False
    return True


_W1 = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
_W2 = (6, *_W1)


def cnpj_valid(digits: str) -> bool:
    if len(digits) != 14 or len(set(digits)) == 1:
        return False
    nums = [int(ch) for ch in digits]
    for weights, index in ((_W1, 12), (_W2, 13)):
        remainder = sum(n * w for n, w in zip(nums, weights, strict=False)) % 11
        check = 0 if remainder < 2 else 11 - remainder
        if check != nums[index]:
            return False
    return True


def luhn_valid(digits: str) -> bool:
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for index, ch in enumerate(reversed(digits)):
        value = int(ch)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


_PRIV_BEGIN = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----", _A)
_PRIV_END = re.compile(r"-----END [A-Z ]{0,40}PRIVATE KEY-----", _A)
_JWT = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}", _A
)
_BEARER = re.compile(r"(?<![A-Za-z0-9_])bearer ([A-Za-z0-9._~+/=-]{16,})", _A | re.IGNORECASE)
_API_KEY = re.compile(
    r"(?<![A-Za-z0-9])(?:api_key|apikey|secret|password|passwd|token|access_token|auth)"
    r"[\"']? {0,4}[=:] {0,4}[\"']?([A-Za-z0-9._~+/=-]{8,})",
    _A | re.IGNORECASE,
)
_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@"
    r"(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}(?![A-Za-z0-9-])",
    _A,
)
_CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?!\d)", _A)
_CPF = re.compile(r"(?<!\d)(?<!\d[.\-/])(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})(?!\d)(?![.\-/]\d)", _A)
_CNPJ = re.compile(
    r"(?<!\d)(?<!\d[.\-/])(?:\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\d{14})(?!\d)(?![.\-/]\d)", _A
)
_PHONE = re.compile(
    r"(?<![\w+])(?:\+55 ?(?:\(\d{2}\)|\d{2}) ?\d{4,5}[ -]?\d{4}"
    r"|(?:\+55 ?)?(?:\(\d{2}\) ?|\d{2} )?\d{4,5}-\d{4})(?!\d)",
    _A,
)
_UUID4 = re.compile(
    r"(?<![0-9A-Fa-f-])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-4[0-9A-Fa-f]{3}-[89abAB][0-9A-Fa-f]{3}"
    r"-[0-9A-Fa-f]{12}(?![0-9A-Fa-f-])",
    _A,
)
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)", _A)
_URL = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{1,15}://[^\s<>\"'`\\]{1,2048}", _A)
_TRAILING = ".,;:!?)]}"


def _private_keys(text: str) -> Iterator[Match]:
    pos = 0
    while True:
        begin = _PRIV_BEGIN.search(text, pos)
        if begin is None:
            return
        end_match = _PRIV_END.search(text, begin.end())
        end = end_match.end() if end_match else len(text)
        yield Match(begin.start(), end, "private_key_block")
        pos = end


def _group(pattern: re.Pattern[str], text: str, finding_type: str) -> Iterator[Match]:
    for found in pattern.finditer(text):
        yield Match(found.start(1), found.end(1), finding_type)


def _plain(pattern: re.Pattern[str], text: str, finding_type: str) -> Iterator[Match]:
    for found in pattern.finditer(text):
        yield Match(found.start(), found.end(), finding_type)


def _emails(text: str) -> Iterator[Match]:
    for found in _EMAIL.finditer(text):
        if found.end() - found.start() <= EMAIL_MAX_LENGTH:
            yield Match(found.start(), found.end(), "email")


def _cards(text: str) -> Iterator[Match]:
    for found in _CARD.finditer(text):
        if luhn_valid(only_digits(found.group())):
            yield Match(found.start(), found.end(), "credit_card")


def _cnpjs(text: str) -> Iterator[Match]:
    for found in _CNPJ.finditer(text):
        if cnpj_valid(only_digits(found.group())):
            yield Match(found.start(), found.end(), "br_cnpj")


def _cpfs(text: str) -> Iterator[Match]:
    for found in _CPF.finditer(text):
        if cpf_valid(only_digits(found.group())):
            yield Match(found.start(), found.end(), "br_cpf")


def _pix_keys(text: str) -> Iterator[Match]:
    for found in _UUID4.finditer(text):
        window = text[max(0, found.start() - PIX_WINDOW) : found.start()].lower()
        if "pix" in window or "chave" in window:
            yield Match(found.start(), found.end(), "br_pix_evp")


def _ipv4(text: str) -> Iterator[Match]:
    for found in _IPV4.finditer(text):
        parts = found.group().split(".")
        if all(int(p) <= 255 and (len(p) == 1 or p[0] != "0") for p in parts):
            yield Match(found.start(), found.end(), "ipv4_address")


def _param_matches(
    raw: str, low: int, high: int, base: int, params: frozenset[str]
) -> Iterator[Match]:
    pos = low
    for segment in raw[low:high].split("&"):
        name, sep, value = segment.partition("=")
        if sep and value and unquote(name).lower() in params:
            yield Match(
                base + pos + len(name) + 1, base + pos + len(segment), "url_sensitive_query"
            )
        pos += len(segment) + 1


def _urls(text: str, params: frozenset[str]) -> Iterator[Match]:
    for found in _URL.finditer(text):
        raw = found.group().rstrip(_TRAILING)
        try:
            parts = urlsplit(raw)
        except ValueError:
            continue
        base = found.start()
        auth_start = raw.index("://") + 3
        netloc = parts.netloc
        if raw[auth_start : auth_start + len(netloc)] != netloc:
            continue
        at = netloc.rfind("@")
        if at > 0:
            yield Match(base + auth_start, base + auth_start + at, "url_userinfo")
        rest = auth_start + len(netloc)
        query_at = raw.find("?", rest)
        frag_at = raw.find("#", rest)
        if query_at != -1 and (frag_at == -1 or query_at < frag_at):
            high = frag_at if frag_at != -1 else len(raw)
            yield from _param_matches(raw, query_at + 1, high, base, params)
        if frag_at != -1:
            yield from _param_matches(raw, frag_at + 1, len(raw), base, params)


def detect(text: str, sensitive_params: Iterable[str] = ()) -> list[Match]:
    """Return non-overlapping matches sorted by position, resolved by rule X1 priority."""
    params = frozenset(p.lower() for p in sensitive_params)
    candidates: list[Match] = []
    candidates.extend(_private_keys(text))
    candidates.extend(_plain(_JWT, text, "jwt_token"))
    candidates.extend(_group(_BEARER, text, "bearer_token"))
    candidates.extend(_urls(text, params))
    candidates.extend(_emails(text))
    candidates.extend(_group(_API_KEY, text, "api_key_generic"))
    candidates.extend(_cards(text))
    candidates.extend(_cnpjs(text))
    candidates.extend(_cpfs(text))
    candidates.extend(_plain(_PHONE, text, "br_phone"))
    candidates.extend(_pix_keys(text))
    candidates.extend(_ipv4(text))
    candidates.sort(key=lambda m: (_RANK[m.finding_type], -(m.end - m.start), m.start))
    occupied = bytearray(len(text))
    chosen: list[Match] = []
    for match in candidates:
        if occupied.find(1, match.start, match.end) != -1:
            continue
        occupied[match.start : match.end] = b"\x01" * (match.end - match.start)
        chosen.append(match)
    chosen.sort(key=lambda m: m.start)
    return chosen
