"""SENTINEL deterministic detection engine.

This package contains *pure* business logic only: no database, network or
framework imports. Everything here is unit-testable with plain inputs, which
is what makes the detections explainable and reproducible (spec section 04,
module ``rules``/``normalise``/``dedupe``/``replay``).
"""

SCHEMA_VERSION = "1.0"

__all__ = ["SCHEMA_VERSION"]
