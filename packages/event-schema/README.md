# event-schema

[`event.schema.json`](event.schema.json) is a JSON Schema (draft 2020-12) for the telemetry
records that SENTINEL imports: one object per JSONL line, or one CSV row with the same column
names. Use it to check a file before importing it, or to generate producers in other languages.

The Python normaliser in `services/detector/sentinel_detector/normalise.py` is the source of
truth. It applies stricter checks than a schema can express:
- identifiers are NFKC-normalised and case-folded, then limited to 128 characters
- timestamps must fall inside the accepted window, with at most 5 minutes of clock skew
- nesting depth and string, list and key sizes are capped
- secrets are redacted
- the serialised `data` object is limited to 16 KiB

`tests/unit/test_event_schema.py` keeps the two in step. It checks that the kinds and limits
match the code, and that every bundled fixture record the normaliser accepts fits this schema.

Minimal record:

```json
{"event_time": "2026-11-28T08:00:08Z", "kind": "auth.failure", "actor": "liam.chen", "ip": "203.0.113.66", "data": {"service": "vpn", "reason": "bad_password"}}
```

CSV files use the same field names as columns. Flat `geo_lat`, `geo_lon` and `geo_label`
columns are folded into `data.geo`, and any other column becomes a key in `data`.
