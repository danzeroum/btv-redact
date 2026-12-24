# btv-redact (Python reference)

Pure Python reference of `BTV-REDACT-STD-001`. Version 0.1.0. Python 3.11 or newer. The only runtime dependency is `pydantic>=2,<3`.

## Install for development

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## Library

```python
from btv_redact import default_strict_policy, redact_mapping, redact_text

text, report = redact_text("contact: ana@mail.example", default_strict_policy())
payload, report = redact_mapping({"note": "ana@mail.example"}, default_strict_policy())
```

The report holds the finding type, action, location, length and replacement token of each finding. It never holds the matched value. `pseudonymize` and `emit_value_hmac` need a key passed as `hmac_key`. The functions never mutate their input.

Built-in policies: `default_strict_policy()` redacts everything and fails closed on limits, `default_url_policy()` strips URL credentials, and `default_log_policy()` masks identifiers, redacts secrets and truncates on limits.

## Command line

```bash
btv-redact text --policy strict --input notes.txt
btv-redact json --policy log --input payload.json --report report.json
btv-redact url "scheme://user:pw@host.example/path?token=value"
btv-redact check --input notes.txt
```

`check` exits `0` when clean, `1` when findings exist and `2` on error. The HMAC key is read only from an environment variable named with `--hmac-key-env`. Option abbreviations are disabled, so `--hmac-key` is rejected.

## Test

```bash
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/pytest
```

The parity test reads the standard and the three schemas from the repository root, so run it from a full checkout.
