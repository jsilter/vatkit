"""Canonical serialization. Every hash and signature in the protocol covers these bytes.

RFC 8785 (JSON Canonicalization Scheme), implemented on the standard library:

- object members sorted by the UTF-16 code units of their names (RFC 8785 section 3.2.3);
- strings escaped as ECMAScript ``JSON.stringify`` does, then encoded as UTF-8;
- numbers serialized as ECMAScript ``Number.prototype.toString`` does (section 3.2.2.3).

Integers are limited to the IEEE 754 exact range, +/-(2**53 - 1), because JCS treats every
number as a double. NaN, infinities, lone surrogates, non-string keys and any type outside
JSON's data model are rejected rather than coerced.
"""

from __future__ import annotations

import hashlib
import json
import math
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1

_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


class CanonicalizationError(ValueError):
    """The value is outside the canonical JSON data model."""


def _string(value: str) -> str:
    parts = ['"']
    for char in value:
        escaped = _ESCAPES.get(char)
        if escaped is not None:
            parts.append(escaped)
        elif char < " ":
            parts.append(f"\\u{ord(char):04x}")
        elif "\ud800" <= char <= "\udfff":
            raise CanonicalizationError("strings cannot contain lone surrogates")
        else:
            parts.append(char)
    parts.append('"')
    return "".join(parts)


def _number(value: float) -> str:
    """ECMAScript Number::toString for a finite double."""
    if not math.isfinite(value):
        raise CanonicalizationError("NaN and infinities are not JSON numbers")
    if value == 0:
        return "0"
    if value < 0:
        return "-" + _number(-value)
    # repr() yields the shortest digit string that round-trips, as ECMAScript requires.
    mantissa, _, exponent = repr(value).partition("e")
    whole, _, fraction = mantissa.partition(".")
    digits = (whole + fraction).lstrip("0")
    point = len(whole) + (int(exponent) if exponent else 0) - (len(whole + fraction) - len(digits))
    digits = digits.rstrip("0")
    k, n = len(digits), point
    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * -n + digits
    sign = "+" if n - 1 >= 0 else "-"
    head = digits[0] + ("." + digits[1:] if k > 1 else "")
    return f"{head}e{sign}{abs(n - 1)}"


def _serialize(value: Any, parts: list[str]) -> None:
    if value is None:
        parts.append("null")
    elif value is True:
        parts.append("true")
    elif value is False:
        parts.append("false")
    elif type(value) is int:
        if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise CanonicalizationError("integer outside +/-(2**53 - 1)")
        parts.append(str(value))
    elif type(value) is float:
        parts.append(_number(value))
    elif type(value) is str:
        parts.append(_string(value))
    elif type(value) is list:
        parts.append("[")
        for index, item in enumerate(value):
            if index:
                parts.append(",")
            _serialize(item, parts)
        parts.append("]")
    elif type(value) is dict:
        if any(type(key) is not str for key in value):
            raise CanonicalizationError("object keys must be strings")
        parts.append("{")
        for index, key in enumerate(sorted(value, key=lambda name: name.encode("utf-16-be"))):
            if index:
                parts.append(",")
            parts.append(_string(key))
            parts.append(":")
            _serialize(value[key], parts)
        parts.append("}")
    else:
        raise CanonicalizationError(f"unsupported type: {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    """Serialize a JSON value to its RFC 8785 byte form."""
    parts: list[str] = []
    try:
        _serialize(value, parts)
    except RecursionError as exc:
        raise CanonicalizationError("value is too deeply nested") from exc
    return "".join(parts).encode("utf-8")


def parse_json(data: str | bytes) -> Any:
    """Read untrusted JSON without duplicate keys or non-JSON numeric constants."""
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError(f"invalid JSON constant: {value}")

    try:
        return json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    except (RecursionError, UnicodeError) as exc:
        raise ValueError("invalid or excessively nested JSON") from exc


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
