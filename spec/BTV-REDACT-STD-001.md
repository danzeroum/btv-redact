# BTV-REDACT-STD-001

> Status: **Draft**. Version: 0.1.0. Keywords MUST, MUST NOT, SHOULD and MAY follow RFC 2119.

## 1. Purpose and scope

This standard defines a pure, deterministic and stateless primitive that detects personal data, secrets and credentials embedded in URLs, and rewrites them under a closed policy. It defines vocabularies, detection rules, report contracts and limits. It does not define a transport, a storage engine, a decision gate or a user interface.

The standard converges the redaction behavior that sibling pillars each implemented separately (pending item O1). It gives a technical behavior only. It is not a legal certification and does not confirm LGPD, ISO or any other compliance.

## 2. Terms

- **Finding**: one detected span of text that matches a finding type.
- **Policy**: a closed document that maps finding types to actions and sets limits.
- **Report**: the record of what was found and done, free of the matched values.
- **Host**: the application that embeds the primitive and owns persistence, logging and transport.
- **Value digest**: an optional HMAC-SHA-256 hex digest of a matched value, computed with a key supplied from outside.

## 3. Normative rules

### X1. Deterministic stateless primitives and closed finding vocabulary

1. The engine MUST be a pure function of its input, the policy and the optional key. It MUST NOT use a network, files or randomness. The only clock read is the report timestamp `checked_at`, which a host MAY supply and which never affects the output text.
2. The set of finding types is closed:

| `finding_type` | Detection rule |
| --- | --- |
| `br_cpf` | 11 digits, bare or formatted `NNN.NNN.NNN-NN`, with two valid check digits. A sequence of one repeated digit MUST be rejected. |
| `br_cnpj` | 14 digits, bare or formatted `NN.NNN.NNN/NNNN-NN`, with two valid check digits. A sequence of one repeated digit MUST be rejected. |
| `br_phone` | Optional `+55`, optional two-digit area code (parentheses allowed), then 8 or 9 subscriber digits. It requires either the `+55` prefix or a hyphen inside the subscriber number, so that bare digit runs such as timestamps and identifiers are not reported. |
| `email` | Local part, `@`, domain with at least one dot and an alphabetic top-level label. The whole address MUST NOT exceed 254 characters. |
| `credit_card` | 13 to 19 digits, optionally grouped by single spaces or hyphens, with a valid Luhn sum. A sequence of one repeated digit MUST be rejected. |
| `jwt_token` | Three non-empty base64url segments separated by dots, the first starting with `eyJ`. |
| `bearer_token` | The credential after the word `Bearer` (case-insensitive) and one space, at least 16 characters from the set `A-Z a-z 0-9 . _ ~ + / = -`. The word `Bearer` is kept. |
| `api_key_generic` | The value of an assignment whose name is one of `api_key`, `apikey`, `secret`, `password`, `passwd`, `token`, `access_token`, `auth`, written with `=` or `:`, with a value of at least 8 characters from the set `A-Z a-z 0-9 . _ ~ + / = -`. Only the value is the span. |
| `private_key_block` | A block from a line starting `-----BEGIN` and containing `PRIVATE KEY-----` through the matching `-----END` line. An unterminated block MUST extend to the end of the text. |
| `url_userinfo` | The `user[:password]` part before `@` in the authority of a URL with a scheme. |
| `url_sensitive_query` | The value of a query parameter whose name is in `sensitive_url_params`, matched case-insensitively. |
| `ipv4_address` | Four dot-separated decimal octets from 0 to 255, not adjacent to other digits or dots. |
| `br_pix_evp` | A random key shaped as a version 4 UUID, reported only when the words `pix` or `chave` appear within the 24 characters before it (case-insensitive). |

3. URL detection MUST use `urllib.parse`. Scheme, host and path of a URL MUST remain readable after redaction. Query parameters not in `sensitive_url_params` MUST be preserved.
4. Detectors MUST run in linear time on the input length. Patterns with nested quantifiers are forbidden.
5. When spans overlap, the span whose type appears first in this order wins: `private_key_block`, `jwt_token`, `bearer_token`, `url_userinfo`, `url_sensitive_query`, `email`, `api_key_generic`, `credit_card`, `br_cnpj`, `br_cpf`, `br_phone`, `br_pix_evp`, `ipv4_address`. Among spans of the same type, the longer wins, then the earlier.

### X2. Closed action vocabulary

Each rule of a policy maps one `finding_type` to one action. The set of actions is closed:

| `action` | Effect |
| --- | --- |
| `redact` | Replace the span with the canonical placeholder `[REDACTED:<TYPE>]`, where `<TYPE>` is the upper-case finding type. |
| `mask` | Replace characters with `*` and keep only the minimum structure listed below. Irreversible. |
| `pseudonymize` | Replace the span with `[PSEUDO:<TYPE>:<hex12>]`, where `<hex12>` is the first 12 hex characters of HMAC-SHA-256 over the finding type, a zero byte and the normalized value. The key MUST come from outside. |
| `strip_url_creds` | Valid only for `url_userinfo` and `url_sensitive_query`. Remove the userinfo (with its `@`), or replace the query value with `[REDACTED:<TYPE>]`, and keep the rest of the URL. |
| `detect_only` | Count and report. The text is not changed. |

Rules:

1. `mask` is forbidden for `jwt_token`, `bearer_token`, `api_key_generic`, `private_key_block`, `url_userinfo` and `url_sensitive_query`. A policy that uses it MUST be rejected.
2. `strip_url_creds` is forbidden for every other finding type.
3. `redact` on a URL finding type replaces only the credential part, not the whole URL.
4. `default_action` applies to finding types without a rule and MUST be `redact` or `detect_only`.
5. `mask` preserves: the last 2 digits for `br_cpf` and `br_cnpj`; the last 4 digits for `br_phone` and `credit_card`; the first character of the local part and the whole domain for `email`; the first octet for `ipv4_address`; the last 4 characters for `br_pix_evp`. Separators are kept in place.
6. The normalized value for pseudonymization is the digits only for `br_cpf`, `br_cnpj`, `br_phone` and `credit_card`; the lower-cased text for `email`; the exact text otherwise.
7. A request for `pseudonymize`, or for `emit_value_hmac`, without a non-empty key MUST fail with an error before any text is processed.

### X3. Strict Zero-PII reports and never-echo invariant

1. A finding MUST NOT contain the matched text, any part of it, or any text around it.
2. A finding records only: `finding_type`, `action_applied`, a location, `match_length`, `replacement_token` and the optional `value_hmac`.
3. A location is either `string_span` (`start` and `end`, integer code point offsets in the processed string, `end` greater than `start`) or `json_path`. A `json_path` starts with `$`, uses `[n]` for list items and `.key` for mapping keys that match `^[a-z_][a-z0-9_]{0,63}$`. Any other key MUST be written as `["?"]`, because keys may carry personal data.
4. `value_hmac` MUST be present only when the policy sets `emit_value_hmac` and a key was supplied.
5. `replacement_token` is the exact placeholder, pseudonym or masked pattern written into the output, `none` for `detect_only`, or `removed` when `strip_url_creds` deletes the userinfo of a URL. A masked pattern contains only `*` and preserved characters allowed by X2.
6. Errors raised by the primitive MUST NOT include input text.
7. A report carries `policy_id`, `policy_hash` (SHA-256 of the canonical policy), `checked_at`, counts per type and the findings. `metadata` MUST have at most 31 keys and MUST NOT use the key `subsystem`.

### X4. Safe normalization and recursion bounds

1. When `normalize_nfc` is true, every string is normalized to Unicode NFC before detection, and offsets refer to the normalized string.
2. `max_input_chars` is the largest accepted length of a single string, in code points. `max_depth` is the deepest accepted nesting of mappings and lists, with the root at depth 1.
3. Limits MUST be checked before detection runs on the affected value.
4. With `on_limit_exceeded` set to `fail_closed`, exceeding a limit MUST raise an error that carries no input text.
5. With `truncate_and_flag`, a string over the limit is cut to the limit before detection, a subtree beyond `max_depth` is replaced by the string `[TRUNCATED]`, and the report sets `limits_exceeded` and `modified` to true.
6. Mapping keys are not scanned and not changed (see X5). The input object MUST NOT be mutated.
7. Tuples are treated as lists. Other values that are not strings or mappings are returned unchanged.

### X5. Known masking gaps registry

A deterministic detector has limits. Hosts MUST NOT treat a clean report as proof that no personal data remains. Known gaps in version 0.1.0:

1. Personal names in free text without a surrounding pattern.
2. Postal addresses without a postal code or other fixed pattern.
3. Document numbers or phone numbers that are partly spelled out in words, or encoded (for example hexadecimal or base64).
4. Digits split by other characters, such as zero-width characters or line breaks inside a number.
5. Mapping keys that carry personal data.
6. Personal data inside images, scanned documents and other binary content.
7. Secrets without a recognizable shape, assignment name or prefix.
8. Locales other than Brazilian Portuguese for national document and phone formats.

These gaps are registered so that a host can add its own controls. This list tracks item O6 of `btv-guard`.

### X6. Zero-coupling sibling interoperability

1. This pillar MUST NOT import code from another pillar. Interoperation is by JSON contracts.
2. `btv-data`: a column classified `pii`, `sensitive_pii` or `secret` marks a place where a host SHOULD apply this primitive at the edge. The two pillars share no code and no schema.
3. `btv-guard`: the closed vocabularies of X1 and X2 are the proposed convergence target for item O1. Adoption by `btv-guard` is a separate decision.
4. `btv-sync`: URL sanitization and bounded `failed_refs` text MAY be produced by applying a URL policy at the sync boundary.
5. `btv-qr`: public-surface text MAY be passed through this primitive before validation.
6. `btv-ledger`: a report MAY be carried as a ledger entry through `ledger_target` with `source_pillar` set to `host`, `actor_kind` set to `system` and `subsystem` set to `btv-redact`. The ledger limit of 32 `metadata` keys holds because the report keeps at most 31 keys and never sets `subsystem`.

## 4. Host interfaces

A host calls the primitive with a policy and, when needed, a key. It receives the new value and a report. The reference package exposes `redact_text`, `redact_mapping`, the protocols `Redactor` and `AuditSink`, and the `btv-redact` command line tool. The key is read from an environment variable named by the host, never from a command line value.

## 5. Non-goals

- Decision, routing or blocking of messages.
- Data classification of schemas or columns.
- Probabilistic or model-based entity detection.
- Reversible tokenization or a token vault.
- Legal, LGPD, ISO or DPA approval.

## 6. Open items

1. O1: Adoption of this primitive by `btv-guard`, `btv-sync` and `btv-qr`, after a shadow window.
2. O2: Additional locale detectors beyond Brazilian Portuguese.
3. O3: A policy field to make `br_pix_evp` context words configurable.
