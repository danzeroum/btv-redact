"""Validate schemas, examples and spec/schema parity for btv-redact."""
from __future__ import annotations

import collections
import json
import re
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = {
    "policy": ROOT / "schemas" / "btv.redact.policy.v1.schema.json",
    "finding": ROOT / "schemas" / "btv.redact.finding.v1.schema.json",
    "report": ROOT / "schemas" / "btv.redact.report.v1.schema.json",
}
SPEC = ROOT / "spec" / "BTV-REDACT-STD-001.md"
NO_MASK = {"jwt_token", "bearer_token", "api_key_generic", "private_key_block", "url_userinfo", "url_sensitive_query"}


def _no_float(text: str):
    raise ValueError("float literal rejected")


def _no_constant(text: str):
    raise ValueError("non-finite constant rejected")


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"), parse_float=_no_float, parse_constant=_no_constant)


def walk(node, path="$"):
    if isinstance(node, dict):
        if node.get("type") == "number":
            yield f"{path}: type number is forbidden"
        if "properties" in node and node.get("type") == "object" and node.get("additionalProperties") is not False:
            if not (path.endswith("/metadata") or path.endswith("/$defs")):
                yield f"{path}: object with properties must set additionalProperties false"
        for key, value in node.items():
            yield from walk(value, f"{path}/{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk(value, f"{path}/{index}")


def semantic(kind: str, doc) -> list[str]:
    errors: list[str] = []
    if kind == "finding":
        start, end = doc.get("start"), doc.get("end")
        if start is not None and end is not None and end <= start:
            errors.append("end must be greater than start")
    if kind == "report":
        findings = doc["findings"]
        counts = doc["counts_by_type"]
        if doc["findings_count"] != len(findings):
            errors.append("findings_count differs from len(findings)")
        if sum(counts.values()) != doc["findings_count"]:
            errors.append("sum(counts_by_type) differs from findings_count")
        if dict(collections.Counter(f["finding_type"] for f in findings)) != counts:
            errors.append("counts_by_type differs from findings")
        changed = any(f["action_applied"] != "detect_only" for f in findings) or doc["limits_exceeded"]
        if doc["modified"] != changed:
            errors.append("modified differs from findings")
        for finding in findings:
            errors.extend(semantic("finding", finding))
    return errors


def spec_sets() -> tuple[set[str], set[str], str]:
    text = SPEC.read_text(encoding="utf-8")
    x1 = text.split("### X1.")[1].split("### X2.")[0]
    x2 = text.split("### X2.")[1].split("### X3.")[0]
    row = re.compile(r"^\| `([a-z0-9_]+)` \|", re.M)
    types = set(row.findall(x1)) - {"finding_type"}
    actions = set(row.findall(x2.split("Rules:")[0])) - {"action"}
    mask_rule = next(line for line in x2.splitlines() if line.startswith("1. `mask` is forbidden"))
    return types, actions, mask_rule


def parity(schemas: dict) -> list[str]:
    errors: list[str] = []
    types, actions, mask_rule = spec_sets()
    policy, finding, report = schemas["policy"], schemas["finding"], schemas["report"]
    got = {
        "policy.rules": set(policy["properties"]["rules"]["properties"]),
        "finding.finding_type": set(finding["properties"]["finding_type"]["enum"]),
        "report.counts_by_type": set(report["properties"]["counts_by_type"]["properties"]),
    }
    for name, value in got.items():
        if value != types:
            errors.append(f"types mismatch in {name}: {sorted(value ^ types)}")
    defs = policy["$defs"]
    union = set().union(*(set(d["enum"]) for d in defs.values()))
    if union != actions:
        errors.append(f"actions mismatch in policy defs: {sorted(union ^ actions)}")
    applied = set(finding["properties"]["action_applied"]["enum"])
    if applied != actions:
        errors.append(f"actions mismatch in finding: {sorted(applied ^ actions)}")
    if not set(policy["properties"]["default_action"]["enum"]) <= actions:
        errors.append("default_action enum is not a subset of the action vocabulary")
    for ftype in types:
        ref = policy["properties"]["rules"]["properties"][ftype]["$ref"].split("/")[-1]
        allowed = set(defs[ref]["enum"])
        if (ftype in NO_MASK) == ("mask" in allowed):
            errors.append(f"mask rule mismatch for {ftype}")
        if (ftype in {"url_userinfo", "url_sensitive_query"}) != ("strip_url_creds" in allowed):
            errors.append(f"strip_url_creds rule mismatch for {ftype}")
        if ftype in NO_MASK and f"`{ftype}`" not in mask_rule:
            errors.append(f"spec mask rule does not list {ftype}")
    return errors


def main() -> int:
    failures: list[str] = []
    schemas = {name: load(path) for name, path in SCHEMAS.items()}
    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
        failures += [f"{name}: {m}" for m in walk(schema)]
    registry = Registry().with_resources(
        [(s["$id"], Resource.from_contents(s, default_specification=DRAFT202012)) for s in schemas.values()]
    )
    validators = {n: Draft202012Validator(s, registry=registry) for n, s in schemas.items()}

    valid_ok = 0
    for path in sorted((ROOT / "examples").glob("*.json")):
        kind = path.name.split(".")[0]
        try:
            doc = load(path)
            errs = [e.message for e in validators[kind].iter_errors(doc)] + semantic(kind, doc)
        except ValueError as exc:
            errs = [str(exc)]
        if errs:
            failures.append(f"valid example rejected: {path.name}: {errs[0]}")
        else:
            valid_ok += 1

    rejected = collections.Counter()
    for path in sorted((ROOT / "examples" / "invalid").glob("*.json")):
        kind = path.name.split(".")[0]
        try:
            doc = load(path)
        except ValueError:
            rejected["loader"] += 1
            continue
        if list(validators[kind].iter_errors(doc)):
            if path.stem.endswith("-semantic"):
                failures.append(f"semantic example failed schema: {path.name}")
            rejected["schema"] += 1
        elif semantic(kind, doc):
            if not path.stem.endswith("-semantic"):
                failures.append(f"schema example only failed semantically: {path.name}")
            rejected["semantic"] += 1
        else:
            failures.append(f"invalid example accepted: {path.name}")

    parity_errors = parity(schemas)
    failures += parity_errors
    print(f"schemas checked: {len(schemas)}")
    print(f"valid examples accepted: {valid_ok}")
    print(f"invalid examples rejected: {sum(rejected.values())} (schema={rejected['schema']}, semantic={rejected['semantic']}, loader={rejected['loader']})")
    print(f"spec/schema parity: {'OK' if not parity_errors else 'FAIL'}")
    for line in failures:
        print(f"FAIL {line}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
