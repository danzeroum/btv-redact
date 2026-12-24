from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parents[3]
KINDS = ("policy", "finding", "report")


def _load(kind: str) -> dict:
    path = ROOT / "schemas" / f"btv.redact.{kind}.v1.schema.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def schemas() -> dict[str, dict]:
    return {kind: _load(kind) for kind in KINDS}


@pytest.fixture(scope="session")
def validators(schemas: dict[str, dict]) -> dict[str, Draft202012Validator]:
    registry = Registry().with_resources(
        [
            (s["$id"], Resource.from_contents(s, default_specification=DRAFT202012))
            for s in schemas.values()
        ]
    )
    return {kind: Draft202012Validator(s, registry=registry) for kind, s in schemas.items()}
