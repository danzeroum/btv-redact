from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from btv_redact import (
    ACTIONS,
    FINDING_TYPES,
    RedactionFinding,
    RedactionPolicy,
    RedactionReport,
)
from btv_redact.models import NO_MASK_TYPES, URL_TYPES

ROOT = Path(__file__).resolve().parents[3]
MODELS = {"policy": RedactionPolicy, "finding": RedactionFinding, "report": RedactionReport}


def _load_script():
    path = ROOT / "scripts" / "validate_examples.py"
    spec = importlib.util.spec_from_file_location("validate_examples", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SCRIPT = _load_script()
VALID = sorted((ROOT / "examples").glob("*.json"))
INVALID = sorted((ROOT / "examples" / "invalid").glob("*.json"))


def test_example_sets_are_not_empty() -> None:
    assert len(VALID) == 10
    assert len(INVALID) == 24


def test_vocabularies_match_the_standard() -> None:
    types, actions, _ = SCRIPT.spec_sets()
    assert set(FINDING_TYPES) == types
    assert set(ACTIONS) == actions
    assert len(FINDING_TYPES) == 13
    assert len(ACTIONS) == 5


def test_spec_and_schemas_agree() -> None:
    schemas = {name: SCRIPT.load(path) for name, path in SCRIPT.SCHEMAS.items()}
    assert SCRIPT.parity(schemas) == []


@pytest.mark.parametrize("kind", sorted(MODELS))
def test_model_fields_match_schema_properties(kind: str, schemas: dict) -> None:
    assert set(schemas[kind]["properties"]) == set(MODELS[kind].model_fields)


@pytest.mark.parametrize("kind", sorted(MODELS))
def test_required_fields_match(kind: str, schemas: dict) -> None:
    model_required = {n for n, f in MODELS[kind].model_fields.items() if f.is_required()}
    schema_required = set(schemas[kind]["required"])
    assert model_required <= schema_required
    assert schema_required - model_required <= {"schema_version", "ledger_target"}


def test_mask_and_strip_rules_match_the_schema(schemas: dict) -> None:
    rules = schemas["policy"]["properties"]["rules"]["properties"]
    defs = schemas["policy"]["$defs"]
    assert set(rules) == set(FINDING_TYPES)
    for finding_type, rule in rules.items():
        allowed = set(defs[rule["$ref"].split("/")[-1]]["enum"])
        assert ("mask" in allowed) == (finding_type not in NO_MASK_TYPES)
        assert ("strip_url_creds" in allowed) == (finding_type in URL_TYPES)


@pytest.mark.parametrize("path", VALID, ids=lambda p: p.name)
def test_valid_examples_load_into_models(path: Path, validators: dict) -> None:
    kind = path.name.split(".")[0]
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert validators[kind].is_valid(doc)
    model = MODELS[kind].model_validate(doc)
    assert model.to_json_dict() == doc


@pytest.mark.parametrize("path", INVALID, ids=lambda p: p.name)
def test_invalid_examples_are_rejected_by_models(path: Path) -> None:
    kind = path.name.split(".")[0]
    doc = json.loads(path.read_text(encoding="utf-8"))
    with pytest.raises(ValidationError):
        MODELS[kind].model_validate(doc)
