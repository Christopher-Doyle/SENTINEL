"""Safe parsing of untrusted JSONL/CSV telemetry files (ST-F01, threat model "Import attack").

Defences, in order:
* extension allow-list (.jsonl/.ndjson/.csv) and filename sanitisation;
* content sniffing: binary/archive/XML/HTML signatures and NUL bytes rejected;
* strict UTF-8 decoding, per-line byte limit, total row limit;
* JSON parsed without NaN/Infinity and with duplicate keys rejected;
* local imports resolved strictly inside DATA_DIR/imports (no traversal, no symlink escape).
Rows that fail are reported (line, field, reason, short excerpt) without
stopping the rest of the import.
"""

from __future__ import annotations

import csv
import io
import json
import re
import unicodedata
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

from sentinel_api.errors import DomainError
from sentinel_api.services.pipeline import RawItem

EXTENSIONS = {".jsonl": "jsonl", ".ndjson": "jsonl", ".csv": "csv"}
BINARY_SIGNATURES = (
    b"PK\x03\x04",  # zip / office documents
    b"%PDF",
    b"MZ",  # Windows executables
    b"\x7fELF",
    b"\x1f\x8b",  # gzip
    b"\x89PNG",
    b"\xff\xd8\xff",  # jpeg
    b"GIF8",
    b"Rar!",
    b"7z\xbc\xaf",
)
MAX_CSV_COLUMNS = 64
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._ -]")


def sanitise_filename(name: str) -> str:
    base = re.split(r"[\\/]", unicodedata.normalize("NFKC", name or ""))[-1]
    base = "".join(ch for ch in base if unicodedata.category(ch)[0] != "C")
    base = _SAFE_NAME.sub("_", base).strip(" .")
    return base[:200] or "upload"


def detect_format(filename: str) -> str:
    suffix = Path(filename).suffix.lower()
    fmt = EXTENSIONS.get(suffix)
    if fmt is None:
        raise DomainError(
            422,
            "Unsupported file type. Only .jsonl, .ndjson and .csv files can be imported.",
            fields=[{"field": "file", "message": "unsupported extension"}],
        )
    return fmt


def sniff_content(head: bytes, fmt: str) -> None:
    """Validate that the first bytes look like UTF-8 text of the declared format."""
    if not head.strip():
        raise DomainError(422, "The file is empty.", fields=[{"field": "file", "message": "empty file"}])
    if any(head.startswith(sig) for sig in BINARY_SIGNATURES) or b"\x00" in head:
        raise DomainError(
            422,
            "The file content is binary, not text telemetry.",
            fields=[{"field": "file", "message": "binary content"}],
        )
    sample = head[3:] if head.startswith(b"\xef\xbb\xbf") else head
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        # Tolerate a multi-byte character cut at the sniff boundary.
        if exc.start < len(sample) - 4:
            raise DomainError(
                422, "The file is not valid UTF-8 text.", fields=[{"field": "file", "message": "invalid UTF-8"}]
            ) from exc
        text = sample[: exc.start].decode("utf-8")
    first = next((line.strip() for line in text.splitlines() if line.strip()), "")
    if first.startswith("<"):
        raise DomainError(
            422,
            "XML/HTML content is not a supported telemetry format.",
            fields=[{"field": "file", "message": "markup content"}],
        )
    if fmt == "jsonl" and not first.startswith("{"):
        raise DomainError(
            422,
            "JSONL files must contain one JSON object per line.",
            fields=[{"field": "file", "message": "first line is not a JSON object"}],
        )
    if fmt == "csv":
        header = [h.strip().lower() for h in first.split(",")]
        if "kind" not in header or not ({"event_time", "timestamp", "time"} & set(header)):
            raise DomainError(
                422,
                "CSV files need a header row with 'kind' and 'event_time' columns.",
                fields=[{"field": "file", "message": "missing required CSV header"}],
            )


def resolve_local_import(imports_dir: Path, filename: str) -> Path:
    """Resolve a file name strictly inside the permitted import directory."""
    if not filename or filename != Path(filename).name or filename in {".", ".."} or "\x00" in filename:
        raise DomainError(403, "Only files directly inside the permitted import directory can be imported.")
    base = imports_dir.resolve()
    candidate = (base / filename).resolve()
    if not candidate.is_relative_to(base) or candidate.parent != base:
        raise DomainError(403, "Only files directly inside the permitted import directory can be imported.")
    if not candidate.is_file():
        raise DomainError(404, "Import file not found.")
    return candidate


def list_local_imports(imports_dir: Path) -> list[tuple[str, int, str]]:
    if not imports_dir.is_dir():
        return []
    out = []
    base = imports_dir.resolve()
    for path in sorted(imports_dir.iterdir()):
        fmt = EXTENSIONS.get(path.suffix.lower())
        if fmt and path.is_file() and path.resolve().parent == base:
            out.append((path.name, path.stat().st_size, fmt))
    return out


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-standard JSON constant {value}")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key '{key[:40]}'")
        out[key] = value
    return out


def _excerpt(raw: bytes | str) -> str:
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    return "".join(ch if ch.isprintable() else "?" for ch in text[:200])


def iter_jsonl(fh: IO[bytes], max_line_bytes: int, max_rows: int) -> Iterator[RawItem]:
    line_no = 0
    rows = 0
    while True:
        line = fh.readline(max_line_bytes + 1)
        if not line:
            return
        line_no += 1
        if len(line) > max_line_bytes and not line.endswith(b"\n"):
            while True:  # discard the remainder of the oversized line
                rest = fh.readline(max_line_bytes)
                if not rest or rest.endswith(b"\n"):
                    break
            yield RawItem(
                line_no,
                None,
                parse_error=("line", f"line exceeds {max_line_bytes} bytes"),
                excerpt=_excerpt(line[:200]),
            )
            continue
        if line_no == 1 and line.startswith(b"\xef\xbb\xbf"):
            line = line[3:]
        stripped = line.strip()
        if not stripped:
            continue
        rows += 1
        if rows > max_rows:
            yield RawItem(line_no, None, parse_error=("file", f"row limit of {max_rows} reached; stopping"))
            return
        try:
            text = stripped.decode("utf-8")
            record = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_no_duplicate_keys)
        except UnicodeDecodeError:
            yield RawItem(line_no, None, parse_error=("line", "not valid UTF-8"), excerpt=_excerpt(stripped))
            continue
        except RecursionError:
            yield RawItem(line_no, None, parse_error=("line", "JSON nesting too deep"), excerpt=_excerpt(stripped))
            continue
        except ValueError as exc:
            yield RawItem(
                line_no, None, parse_error=("line", f"invalid JSON: {str(exc)[:120]}"), excerpt=_excerpt(stripped)
            )
            continue
        if not isinstance(record, dict):
            yield RawItem(
                line_no, None, parse_error=("line", "each line must be a JSON object"), excerpt=_excerpt(stripped)
            )
            continue
        yield RawItem(line_no, record, raw_bytes=stripped, excerpt=_excerpt(stripped))


def iter_csv(fh: IO[bytes], max_line_bytes: int, max_rows: int) -> Iterator[RawItem]:
    text = io.TextIOWrapper(fh, encoding="utf-8-sig", errors="strict", newline="")
    csv.field_size_limit(max_line_bytes)
    reader = csv.reader(text, strict=True)
    try:
        header_row = next(reader)
    except (StopIteration, csv.Error, UnicodeDecodeError):
        yield RawItem(1, None, parse_error=("header", "missing or unreadable CSV header"))
        return
    header = [h.strip().lower() for h in header_row]
    if len(header) > MAX_CSV_COLUMNS or len(set(header)) != len(header) or any(not h for h in header):
        yield RawItem(1, None, parse_error=("header", "CSV header must have 1-64 unique, non-empty column names"))
        return
    rows = 0
    while True:
        try:
            row = next(reader)
        except StopIteration:
            return
        except UnicodeDecodeError:
            yield RawItem(reader.line_num, None, parse_error=("line", "not valid UTF-8; import stopped"))
            return
        except csv.Error as exc:
            yield RawItem(reader.line_num, None, parse_error=("line", f"malformed CSV: {str(exc)[:120]}"))
            continue
        if not any(cell.strip() for cell in row):
            continue
        rows += 1
        if rows > max_rows:
            yield RawItem(reader.line_num, None, parse_error=("file", f"row limit of {max_rows} reached; stopping"))
            return
        raw_line = ",".join(row)
        if len(row) != len(header):
            yield RawItem(
                reader.line_num,
                None,
                parse_error=("line", f"expected {len(header)} columns, found {len(row)}"),
                excerpt=_excerpt(raw_line),
            )
            continue
        record = {k: v for k, v in zip(header, row, strict=True) if v != ""}
        yield RawItem(reader.line_num, record, raw_bytes=raw_line.encode("utf-8"), excerpt=_excerpt(raw_line))


def iter_file(path: Path, fmt: str, max_line_bytes: int, max_rows: int) -> Iterator[RawItem]:
    with path.open("rb") as fh:
        if fmt == "jsonl":
            yield from iter_jsonl(fh, max_line_bytes, max_rows)
        else:
            yield from iter_csv(fh, max_line_bytes, max_rows)
