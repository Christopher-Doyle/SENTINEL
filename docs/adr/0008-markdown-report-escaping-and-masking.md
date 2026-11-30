# ADR 0008: Escaped, defanged and masked-by-default incident reports

Status: accepted (as implemented in `services/api/sentinel_api/services/reports.py`,
`services/detector/sentinel_detector/lifecycle.py`, `services/api/sentinel_api/security.py`;
updated 2026-12-01 for commits `9c740d2` and `1b7effe`)

## Context

Incident reports embed values that originate in untrusted telemetry (actor names, hosts, rule
rationales built from them, analyst notes). Reports are downloaded and often opened in Markdown
viewers, which may render HTML, links and autolinks. Reports may also be shared outside the
analyst's machine. `fixtures/imports/hostile-content.jsonl` exercises such content.

## Decision

* Reports are available as Markdown (default) or JSON via
  `GET /api/v1/incidents/{id}/report?format=md|json&mask=true|false`, and every export is
  audited (`report.exported`).
* Every interpolated Markdown value goes through `md()`:
  * `&`, `<`, `>` are entity-encoded (no raw HTML);
  * whitespace, including newlines, is collapsed, so a value cannot start a new block or break a
    table row;
  * backslash, backtick, `*`, `_`, `[`, `]`, `|` and `~` are backslash-escaped, so links, images,
    emphasis and table breaks cannot form;
  * URLs are defanged without word-boundary anchors, because GFM autolinks can also start after
    `_` or a digit: every `://` becomes `[:]//` whatever the scheme, `http`/`https` directly before
    it become `hxxp`/`hxxps` (so `https://` -> `hxxps[:]//`, `ftp://` -> `ftp[:]//`), and every
    `www.` becomes `www[.]`;
  * block markers at the start of a value (`-`, `+`, `#`, `>`, `1.`, `1)`) are escaped.
* Masking is on by default (`mask=true`): actors, assets and the incident assignee become
  pseudonyms (`ab***#<6 hex of SHA-256(salt|value)>`), IPv4 becomes `a.b.c.x`, IPv6 its /48
  network; titles, rationales and notes are replaced; event `data` and non-numeric observations
  are omitted.
* The pseudonym salt is a per-install secret: `AccessToken.mask_salt`, an HMAC-SHA256 keyed by the
  stored hash of the owner token, passed as `build_report(..., salt=)`. It is never equal to the
  token and is not exposed by the API.
* Reports state the data origin (synthetic vs imported) and the scoring disclaimer.

## Consequences

* Hostile log content cannot inject HTML, links or structure into a rendered report.
* Escaped characters appear as backslashes in plain-text viewers, and defanged URLs must be
  re-fanged by hand if needed.
* Without the owner token, a reader cannot recover a masked name by hashing guesses, which a
  public constant salt previously allowed.
* Pseudonyms are stable for correlation only while the owner token stays the same. Rotating
  `SENTINEL_ACCESS_TOKEN`, or restarting an instance whose token is generated at start-up on
  loopback, changes every pseudonym, so reports from before and after cannot be matched by
  pseudonym.
* Pseudonyms keep the first one or two characters and only 6 hex digits of the hash; masking
  reduces exposure and is not anonymisation.
* `md()` also escapes `@`, so GFM cannot autolink e-mail addresses or `mailto:`/`xmpp:` values.
  Defanging is indiscriminate: non-URL text containing `://` or `www.` is altered too.
* The JSON format is not escaped for Markdown; consumers must treat its strings as untrusted.

## Alternatives considered

* **HTML or PDF reports**: richer formatting, but a larger injection surface and more
  dependencies.
* **Code-fencing all untrusted values**: simple, but breaks tables, and backticks inside values
  can still close the fence.
* **Unmasked by default**: convenient, but makes accidental sharing of identifiers the default.
