# btv-redact

Deterministic redaction of personal data, secrets and URL credentials for the Build to Value (BTV) suite. Draft standard `BTV-REDACT-STD-001`, version `0.1.0`.

## Purpose

`btv-redact` is a pure, deterministic and stateless primitive. It detects personal data, secrets and credentials embedded in URLs inside text, JSON-like payloads and URLs, and it rewrites them under a closed policy. It has no network access, no storage and no model.

It closes pending item O1 of the suite: one shared redaction behavior instead of separate copies in `btv-guard`, `btv-sync`, `btv-qr`, `btv-ledger`, `btv-hitl` and `btv-data`. Siblings interoperate through JSON contracts only. No code is shared.

The analogy is a pair of safety scissors with a fixed list of cuts. The policy says which cuts are allowed, the engine makes them the same way every time, and the report counts the cuts without keeping what was cut.

## What it provides

- A closed vocabulary of 13 finding types (rule X1) and 5 actions (rule X2).
- Real validation where a standard exists: CPF and CNPJ check digits, Luhn for payment cards, safe URL parsing.
- Zero-PII reports: a finding stores a type, a location and a length, never the matched value (rule X3).
- Input and recursion bounds with a fail-closed default (rule X4).
- A registry of known detection gaps, stated openly (rule X5).
- Three JSON Schemas (Draft 2020-12): policy, finding and report.
- A pure Python reference package and the `btv-redact` command line tool.

## What `btv-redact` is NOT

- Not a decision or routing guardrail. That belongs to `btv-guard`.
- Not a schema or data governance classifier. That belongs to `btv-data`.
- Not a probabilistic detector. Version 0.1 uses no language model and no named entity recognition in the core.
- Not a guarantee of finding every piece of obscure free text. The known gaps are listed in rule X5.
- Not a legal certification. It gives a technical redaction behavior only. It does not confirm LGPD, ISO or any other compliance.

## Safety model

- Reports, findings, exceptions and logs never contain a raw matched value.
- Pseudonymization uses HMAC-SHA-256 with a key supplied from outside. The key is never logged, never stored in a policy and never passed as a command line argument.
- Limits on input size and nesting depth apply before any detection runs.
- The only runtime dependency is `pydantic>=2,<3`. No code is imported from other BTV pillars.

## Target layout

```text
btv-redact/
  README.md
  AGENTS.md
  llms.txt
  LICENSE
  spec/
    BTV-REDACT-STD-001.md
    HOST-OPERATIONS-CHECKLIST.md
  schemas/
    btv.redact.policy.v1.schema.json
    btv.redact.finding.v1.schema.json
    btv.redact.report.v1.schema.json
  examples/
    invalid/
  scripts/
    validate_examples.py
  docs/
    PROVENANCE_AND_DECISIONS.md
    agent-integration-playbook.md
  reference/python/
    pyproject.toml
    src/btv_redact/
    tests/
  .github/workflows/ci.yml
```

## Status

Stage 1 (this document set) defines the standard. Schemas, the Python package and the command line tool arrive in later stacked pull requests.
