# ADR 0008: Escaped, defanged and masked-by-default incident reports

Status: accepted (as implemented in `services/api/sentinel_api/services/reports.py`,
`services/detector/sentinel_detector/lifecycle.py`)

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
  * URLs are defanged (`http://` -> `hxxp[:]//`, `www.` -> `www[.]`) so GFM autolinks are inert;
  * block markers at the start of a value (`-`, `+`, `#`, `>`, `1.`, `1)`) are escaped.
* Masking is on by default (`mask=true`): actors/assets become stable pseudonyms
  (`ab***#<6 hex of SHA-256>`), IPv4 becomes `a.b.c.x`, IPv6 its /48 network; titles, rationales
  and notes are replaced; event `data` and non-numeric observations are omitted.
* Reports state the data origin (synthetic vs imported) and the scoring disclaimer.

## Consequences

* Hostile log content cannot inject HTML, links or structure into a rendered report.
* Escaped characters appear as backslashes in plain-text viewers, and defanged URLs must be
  re-fanged by hand if needed.
* Pseudonyms are stable for correlation but use a fixed, public salt (`"sentinel"`), so short
  or guessable identifiers can be recovered by hashing candidates; masking reduces casual
  exposure and is not anonymisation. The `assignee` field is not masked.
* The JSON format is not escaped for Markdown; consumers must treat its strings as untrusted.

## Alternatives considered

* **HTML or PDF reports**: richer formatting, but a larger injection surface and more
  dependencies.
* **Code-fencing all untrusted values**: simple, but breaks tables, and backticks inside values
  can still close the fence.
* **Unmasked by default**: convenient, but makes accidental sharing of identifiers the default.
