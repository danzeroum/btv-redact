# Host operations checklist

One page for a host that embeds `btv-redact`. It follows `BTV-REDACT-STD-001`. All names are synthetic.

## Where to apply redaction

- [ ] Application logs: redact every message and every structured field before it is written.
- [ ] HTTP error responses and exception messages: redact before the response is built, never after.
- [ ] Calls to external language models and third-party APIs: redact the outgoing payload under a strict policy.
- [ ] Sync feeds and queue messages: apply the URL policy to every URL and to every `failed_refs` entry.
- [ ] Handoff summaries for human agents: redact before the summary is stored or shown.
- [ ] Analytics and tracing attributes: redact or drop free-text fields.

## Order of operations

- [ ] Redact first, then log. Never log the raw error and redact later.
- [ ] Redact inside the exception handler of the redaction call itself: if it fails, log only a fixed message and the error class.
- [ ] Treat a limit error (`max_input_chars`, `max_depth`) as a failure to deliver the value, not as permission to pass it through.

## Policy choices

- [ ] Use `redact` or `pseudonymize` for secrets, tokens and URL credentials. `mask` is not allowed for them.
- [ ] Use `detect_only` only in a controlled shadow window, and never for output that leaves the host.
- [ ] Keep `on_limit_exceeded` as `fail_closed` unless the host has a documented reason to use `truncate_and_flag`.
- [ ] Review the known gaps in rule X5 and add host controls for names, addresses and encoded values.

## Pseudonymization key

- [ ] Store the HMAC key in the host secret store and pass it through an environment variable or a function parameter.
- [ ] Never place the key in a policy file, a report, a log line, a command line argument or a repository.
- [ ] Rotate the key on a schedule and after any suspected exposure. Pseudonyms change after rotation, so plan how joins across periods are handled.
- [ ] Use a different key for each environment.

## Reports

- [ ] Store reports freely: they contain no matched values. Do not add the original text to `metadata`.
- [ ] Keep `metadata` at 31 keys or fewer and never use the key `subsystem` when appending to `btv-ledger`.
- [ ] Alert on a rising count of findings per type at an edge where the count should be zero.

## Verification

- [ ] Run `btv-redact check` in CI against fixtures that must stay clean. Exit `0` means no findings, `1` means findings, `2` means an error.
- [ ] Keep test data synthetic: generated check digits, reserved example domains and dummy credentials.

This checklist covers technical operation only. It is not legal advice and does not confirm LGPD or any other compliance.
