from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path

import pytest
from synth import DUMMY, format_cpf, make_cpf

from btv_redact import __version__
from btv_redact.cli import build_parser, main

ROOT = Path(__file__).resolve().parents[3]
FMT = format_cpf(make_cpf())
EMAIL = "ana@mail.example"
URL = "scheme://user:pw@host.example/a?token=abc12345&x=1"
CLEAN_URL = "scheme://host.example/a?token=[REDACTED:URL_SENSITIVE_QUERY]&x=1"
KEY = DUMMY + "key"
KEY_ENV = "BTV_TEST_KEY"


def run(capsys, monkeypatch, argv: list[str], stdin: str = "") -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_text_from_stdin(capsys, monkeypatch) -> None:
    code, out, err = run(capsys, monkeypatch, ["text"], f"cpf {FMT} mail {EMAIL}\n")
    assert (code, err) == (0, "")
    assert out == "cpf [REDACTED:BR_CPF] mail [REDACTED:EMAIL]\n"


def test_text_from_file_writes_a_valid_zero_pii_report(
    capsys, monkeypatch, tmp_path: Path, validators: dict
) -> None:
    source = tmp_path / "in.txt"
    source.write_text(f"cpf {FMT} mail {EMAIL}\n", encoding="utf-8")
    report_path = tmp_path / "report.json"
    argv = ["text", "--input", str(source), "--report", str(report_path)]
    code, out, _ = run(capsys, monkeypatch, argv)
    assert code == 0 and FMT not in out
    report_text = report_path.read_text(encoding="utf-8")
    report = json.loads(report_text)
    assert validators["report"].is_valid(report)
    assert report["findings_count"] == 2
    assert FMT not in report_text and EMAIL not in report_text


def test_log_policy_masks(capsys, monkeypatch) -> None:
    code, out, _ = run(capsys, monkeypatch, ["text", "--policy", "log"], f"cpf {FMT}\n")
    assert code == 0 and out == f"cpf ***.***.***-{FMT[-2:]}\n"


def test_json_command_keeps_keys_and_redacts_values(capsys, monkeypatch) -> None:
    payload = {"Nome": f"cpf {FMT}", "n": 1, "lista": [EMAIL]}
    code, out, _ = run(capsys, monkeypatch, ["json"], json.dumps(payload))
    assert code == 0
    assert json.loads(out) == {
        "Nome": "cpf [REDACTED:BR_CPF]",
        "n": 1,
        "lista": ["[REDACTED:EMAIL]"],
    }


def test_url_command(capsys, monkeypatch, tmp_path: Path, validators: dict) -> None:
    report_path = tmp_path / "r.json"
    argv = ["url", URL, URL, "--report", str(report_path)]
    code, out, _ = run(capsys, monkeypatch, argv)
    assert code == 0 and out == (CLEAN_URL + "\n") * 2
    assert validators["report"].is_valid(json.loads(report_path.read_text(encoding="utf-8")))


def test_check_exit_codes(capsys, monkeypatch) -> None:
    code, out, _ = run(capsys, monkeypatch, ["check"], "nothing to see\n")
    assert code == 0 and json.loads(out)["findings_count"] == 0
    code, out, _ = run(capsys, monkeypatch, ["check"], f"cpf {FMT}\n")
    summary = json.loads(out)
    assert code == 1 and summary["counts_by_type"] == {"br_cpf": 1}
    assert FMT not in out


def test_missing_file_is_exit_two_without_a_traceback(capsys, monkeypatch, tmp_path: Path) -> None:
    code, out, err = run(capsys, monkeypatch, ["check", "--input", str(tmp_path / "none.txt")])
    assert code == 2 and out == ""
    assert err.startswith("btv-redact: error:") and "Traceback" not in err


def test_errors_do_not_echo_input(capsys, monkeypatch, tmp_path: Path) -> None:
    code, out, err = run(capsys, monkeypatch, ["json"], '{"a": SECRETVALUE')
    assert code == 2 and "SECRET" not in out + err
    policy = json.loads((ROOT / "examples" / "policy.strict.json").read_text(encoding="utf-8"))
    policy["schema_version"] = "SECRETVALUE"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(policy), encoding="utf-8")
    code, out, err = run(capsys, monkeypatch, ["text", "--policy-file", str(bad)], "x")
    assert code == 2 and "SECRET" not in out + err


def test_policy_file_that_needs_a_key(capsys, monkeypatch) -> None:
    policy_file = str(ROOT / "examples" / "policy.strict.json")
    base = ["text", "--policy-file", policy_file]
    monkeypatch.delenv(KEY_ENV, raising=False)
    code, _, err = run(capsys, monkeypatch, base, f"mail {EMAIL}\n")
    assert code == 2 and "--hmac-key-env" in err
    code, _, err = run(capsys, monkeypatch, [*base, "--hmac-key-env", KEY_ENV], f"mail {EMAIL}\n")
    assert code == 2 and "not set or empty" in err
    monkeypatch.setenv(KEY_ENV, KEY)
    code, out, err = run(capsys, monkeypatch, [*base, "--hmac-key-env", KEY_ENV], f"mail {EMAIL}\n")
    assert code == 0 and out.startswith("mail [PSEUDO:EMAIL:")
    assert KEY not in out + err and EMAIL not in out


def test_float_in_policy_file_is_rejected(capsys, monkeypatch, tmp_path: Path) -> None:
    text = (ROOT / "examples" / "policy.strict.json").read_text(encoding="utf-8")
    bad = tmp_path / "float.json"
    bad.write_text(text.replace('"max_depth": 16', '"max_depth": 16.5'), encoding="utf-8")
    code, _, err = run(capsys, monkeypatch, ["text", "--policy-file", str(bad)], "x")
    assert code == 2 and "float" in err


def _parsers() -> list[argparse.ArgumentParser]:
    parser = build_parser()
    subs = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    return [parser, *subs.choices.values()]


def test_abbreviations_are_disabled_in_every_parser() -> None:
    parsers = _parsers()
    assert len(parsers) == 5
    assert all(p.allow_abbrev is False for p in parsers)


def test_only_the_env_form_of_the_key_option_exists() -> None:
    for parser in _parsers():
        names = [n for n in parser._option_string_actions if n.startswith("--hmac")]
        assert names in ([], ["--hmac-key-env"])


@pytest.mark.parametrize(
    "argv",
    [
        ["text", "--hmac-key", "x"],
        ["text", "--pol", "strict"],
        ["check", "--rep", "report.json"],
        ["--vers"],
        [],
        ["text", "--policy", "strict", "--policy-file", "x.json"],
    ],
)
def test_bad_usage_exits_with_code_two(argv: list[str], capsys, monkeypatch) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2


def test_version(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"btv-redact {__version__}"
