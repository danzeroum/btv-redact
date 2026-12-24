# AGENTS.md

Rules for agents working in this repository. The normative source is `spec/BTV-REDACT-STD-001.md`.

## MUST

- Use `pydantic>=2,<3` as the only runtime dependency. `pytest`, `ruff` and `jsonschema` live only in the `dev` extra.
- Keep the engine pure, deterministic and stateless: no network, no files, no randomness, no global mutable state. The only clock read is the report timestamp `checked_at`, which a host can inject.
- Never echo a raw matched value in a `RedactionReport`, a `RedactionFinding`, an exception message, a log line or a test failure message. Record only type, action, location, length and the optional keyed digest.
- Validate CPF and CNPJ check digits, reject repeated-digit sequences, and validate payment card numbers with the Luhn algorithm before reporting them.
- Parse URLs with `urllib.parse`. Keep non-sensitive query parameters, scheme, host and path readable.
- Apply `max_input_chars` and `max_depth` before detection. Default to fail-closed when a limit is exceeded.
- Fail closed when `pseudonymize` or `emit_value_hmac` is requested without a non-empty key.
- Read the HMAC key only from a named environment variable or a function parameter. Never from a literal command line argument, a policy file, a report or a log.
- Create every `argparse.ArgumentParser`, including subparsers, with `allow_abbrev=False`.
- Never mutate the input object. Return a new value and a report.
- Keep the standard, the schemas and the models in strict parity: a change to one is a change to the others in the same pull request.
- Reject `float` in policies and in canonical serialization (including `NaN` and `Inf`). Keep `bool` distinct from `int`.
- Keep `metadata` sent to `btv-ledger` at 31 keys or fewer and never use the key `subsystem`.
- Write all files in English, concise, with no placeholders.
- Use only synthetic test data: generated check digits, reserved example domains, fictitious phone prefixes, test card numbers that do not belong to any issuer, and dummy credentials with the prefix `btv_test_dummy_`.
- State only technical claims for the inspected scope, and declare what is out of scope.

## MUST NOT

- Import code from `btv_data`, `btv_guard`, `btv_sync`, `btv_qr`, `btv_ledger`, `btv_rls_kit`, `btv_hitl` or any other pillar. Interoperate only through JSON contracts.
- Use a language model, a network call or probabilistic entity recognition in the core.
- Use `mask` for `jwt_token`, `bearer_token`, `api_key_generic`, `private_key_block`, `url_userinfo` or `url_sensitive_query`.
- Add a detector regular expression with nested quantifiers or unbounded backtracking.
- Include real personal data, real credentials, real client names, hostnames or addresses anywhere, including tests and history.
- Claim legal, LGPD, ISO or any other certification.
- Commit `build/`, `dist/`, `.venv/`, `.pytest_cache/`, `.ruff_cache/` or `*.egg-info`.
- Merge pull requests, create tags, create releases or change repository visibility without an explicit owner decision.

## Workflow

One stage per pull request, stacked in order. Open the pull request without merging and wait for green CI.
