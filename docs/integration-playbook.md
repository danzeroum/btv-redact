# Integration playbook

Where to put btv-redact in a pipeline, and how to keep it safe. The rule behind every item: sensitive data is redacted before it leaves the process that owns it, and the redactor never keeps or prints what it removed.

## Where to apply it

| Boundary | Policy | Why |
| --- | --- | --- |
| Application logs | `log` | Masks identifiers but keeps the last digits, enough to correlate a report. |
| Error and exception messages | `strict` | Messages are copied into trackers and chats. |
| Text sent to an external model or API | `strict` | Nothing identifying should cross the trust boundary. |
| Data shared between services | a policy file | Pseudonymization keeps joins possible without exposing the value. |
| Human review queues | `strict` | Reviewers see the type of finding, not the value. |

## Command line

- `btv-redact text` reads stdin or `--input` and prints redacted text.
- `btv-redact json` redacts string values and keeps keys, numbers and structure.
- `btv-redact url URL...` removes credentials and sensitive query values from each URL.
- `btv-redact check` prints a summary and exits 1 when anything was found, so it works as a gate in CI or a pre-commit hook.
- `--report FILE` writes a report that holds counts and types only, never values.

Exit codes: 0 clean or done, 1 findings in `check`, 2 usage or input error. Error messages never repeat the input.

## Pseudonymization keys

A policy file that pseudonymizes needs an HMAC key. Pass the name of an environment variable with `--hmac-key-env NAME`. There is no option that takes the key itself, so it never appears in a process list or shell history.

- Keep one key per environment and rotate it on a schedule.
- A new key changes every pseudonym, so plan for that before you rotate.
- Never commit the key. Store it in the secret manager of the platform.

## Limits and failure

- Input size, nesting depth and finding counts are capped by the policy. Going over a cap stops the run with an error instead of returning partial output.
- Treat a failed redaction as a failed send: drop the message, do not forward the original.
- Policy files reject float literals and unknown fields, so a typo fails loudly.

## Reading reports

A report lists finding types, counts and the policy used. With value hashing enabled it also carries a keyed hash per finding, which lets you count distinct values without seeing them. Reports are safe to attach to tickets.

## Before you merge

1. Run the test suite and `ruff`.
2. Run `python scripts/anti_leak.py` so no real-looking identifier lands in the repository.
3. Use generated or documentation-reserved values in tests and examples.
