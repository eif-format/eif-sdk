"""Canonical serialisation.

Signatures are computed over bytes, not over objects. Two implementations
that serialise the same Capture Attestation Block differently would produce
different signatures over identical data, so the specification fixes exactly
one byte representation.

EIF v1.0 uses JSON Canonicalization Scheme (RFC 8785) semantics, restricted
to the subset of JSON the format actually uses: objects, arrays, strings,
integers, booleans and null. Floating-point values are prohibited in
signed structures precisely because their shortest round-trip representation
is the hardest part of RFC 8785 to implement consistently; where a decimal
quantity is needed (latitude, for example) the specification stores it as a
string.
"""

from __future__ import annotations

import json
from typing import Any

from .errors import EIFCanonicalisationError


def _check(value: Any, path: str = "$") -> None:
    """Reject values that cannot be canonicalised deterministically."""
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, float):
        raise EIFCanonicalisationError(
            f"floating-point value at {path}; use a string-encoded decimal instead"
        )
    if isinstance(value, int):
        # JSON numbers beyond 2^53 lose precision in many parsers.
        if abs(value) > 2**53 - 1:
            raise EIFCanonicalisationError(
                f"integer at {path} exceeds the safe range; encode it as a string"
            )
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise EIFCanonicalisationError(f"non-string object key at {path}")
            _check(item, f"{path}.{key}")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check(item, f"{path}[{index}]")
        return
    raise EIFCanonicalisationError(
        f"value of type {type(value).__name__} at {path} is not representable"
    )


def canonicalise(value: Any) -> bytes:
    """Serialise ``value`` to the single byte string EIF signs over.

    Object keys are sorted by Unicode code point, no insignificant whitespace
    is emitted, and the result is UTF-8.
    """
    _check(value)
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def parse(data: bytes) -> Any:
    """Parse canonical JSON bytes back into Python objects."""
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EIFCanonicalisationError(f"payload is not valid canonical JSON: {exc}") from exc
