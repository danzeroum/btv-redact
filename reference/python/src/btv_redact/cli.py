"""Command line tool: ``btv-redact text | json | url | check``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from . import __version__
from .engine import (
    RedactionLimitError,
    default_log_policy,
    default_strict_policy,
    default_url_policy,
    redact_mapping,
    redact_text,
)
from .models import FINDING_TYPES, RedactionPolicy, RedactionReport

_POLICIES: dict[str, Callable[[], RedactionPolicy]] = {
    "strict": default_strict_policy,
    "url": default_url_policy,
    "log": default_log_policy,
}


class _CliError(Exception):
    """A usage error whose message is safe to print."""


def _no_float(text: str) -> Any:
    raise _CliError("float literals are not allowed in a policy file")


def _no_constant(text: str) -> Any:
    raise _CliError("non-finite constants are not allowed in a policy file")


def _load_policy(args: argparse.Namespace, default_name: str) -> RedactionPolicy:
    if args.policy_file:
        raw = Path(args.policy_file).read_text(encoding="utf-8")
        data = json.loads(raw, parse_float=_no_float, parse_constant=_no_constant)
        return RedactionPolicy.model_validate(data)
    return _POLICIES[args.policy or default_name]()


def _load_key(args: argparse.Namespace, policy: RedactionPolicy) -> str | None:
    name = args.hmac_key_env
    if name is None:
        if policy.needs_key():
            raise _CliError("this policy needs a key: pass --hmac-key-env NAME")
        return None
    value = os.environ.get(name, "")
    if not value:
        raise _CliError(f"environment variable {name} is not set or empty")
    return value


def _read(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return Path(path).read_text(encoding="utf-8")


def _write_report(path: str | None, report: RedactionReport) -> None:
    if path:
        text = json.dumps(report.to_json_dict(), indent=2, sort_keys=True, ensure_ascii=False)
        Path(path).write_text(text + "\n", encoding="utf-8")


def _cmd_text(args: argparse.Namespace) -> int:
    policy = _load_policy(args, "strict")
    output, report = redact_text(_read(args.input), policy, hmac_key=_load_key(args, policy))
    sys.stdout.write(output)
    _write_report(args.report, report)
    return 0


def _cmd_json(args: argparse.Namespace) -> int:
    policy = _load_policy(args, "strict")
    payload = json.loads(_read(args.input))
    output, report = redact_mapping(payload, policy, hmac_key=_load_key(args, policy))
    sys.stdout.write(json.dumps(output, ensure_ascii=False) + "\n")
    _write_report(args.report, report)
    return 0


def _cmd_url(args: argparse.Namespace) -> int:
    policy = _load_policy(args, "url")
    output, report = redact_mapping(list(args.urls), policy, hmac_key=_load_key(args, policy))
    for line in output:
        sys.stdout.write(f"{line}\n")
    _write_report(args.report, report)
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    base = _load_policy(args, "strict")
    data = base.to_json_dict()
    data["default_action"] = "detect_only"
    data["rules"] = dict.fromkeys(FINDING_TYPES, "detect_only")
    data["emit_value_hmac"] = False
    policy = RedactionPolicy.model_validate(data)
    _, report = redact_text(_read(args.input), policy)
    summary = {
        "findings_count": report.findings_count,
        "counts_by_type": dict(report.counts_by_type),
        "limits_exceeded": report.limits_exceeded,
    }
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    _write_report(args.report, report)
    return 1 if report.findings_count else 0


_COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "text": _cmd_text,
    "json": _cmd_json,
    "url": _cmd_url,
    "check": _cmd_check,
}


def _common(parser: argparse.ArgumentParser) -> None:
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--policy", choices=sorted(_POLICIES), help="built-in policy")
    group.add_argument("--policy-file", metavar="PATH", help="policy JSON file")
    parser.add_argument(
        "--hmac-key-env",
        metavar="NAME",
        help="name of the environment variable that holds the HMAC key",
    )
    parser.add_argument("--report", metavar="PATH", help="write the Zero-PII report as JSON")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="btv-redact",
        description="Deterministic redaction of personal data, secrets and URL credentials.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"btv-redact {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("text", "redact text from a file or stdin"),
        ("json", "redact every string of a JSON document"),
        ("check", "report findings without changing anything (exit 1 when found)"),
    ):
        command = sub.add_parser(name, help=help_text, allow_abbrev=False)
        _common(command)
        command.add_argument("--input", default="-", metavar="PATH", help="input file, - for stdin")
    url = sub.add_parser("url", help="strip credentials from URLs", allow_abbrev=False)
    _common(url)
    url.add_argument("urls", nargs="+", metavar="URL")
    return parser


def _fail(message: str) -> int:
    sys.stderr.write(f"btv-redact: error: {message}\n")
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _COMMANDS[args.command](args)
    except _CliError as exc:
        return _fail(str(exc))
    except RedactionLimitError as exc:
        return _fail(str(exc))
    except ValidationError:
        return _fail("invalid policy")
    except json.JSONDecodeError:
        return _fail("input is not valid JSON")
    except (OSError, UnicodeDecodeError) as exc:
        return _fail(f"cannot read or write a file ({type(exc).__name__})")
    except ValueError:
        return _fail("invalid input or policy")


if __name__ == "__main__":
    raise SystemExit(main())
