"""Strict JSON parsing helpers."""

from __future__ import annotations

import json
from typing import Any

from .errors import validation_error


class StrictJsonError(ValueError):
    pass


def _no_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise StrictJsonError(f"duplicate object key: {key!r}")
        result[key] = value
    return result


def _reject_constant(value):
    raise StrictJsonError(f"invalid JSON constant: {value!r}")


def parse_strict_json(raw: bytes) -> Any:
    if type(raw) is not bytes and type(raw) is not bytearray:
        raise StrictJsonError("body is not bytes")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictJsonError("body is not valid UTF-8") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except StrictJsonError:
        raise
    except Exception as exc:
        raise StrictJsonError(f"malformed JSON body: {exc}") from exc


def parse_json_object(raw: bytes) -> dict:
    try:
        value = parse_strict_json(raw)
    except StrictJsonError as exc:
        raise validation_error(str(exc)) from exc
    if type(value) is not dict:
        raise validation_error("request body must be a JSON object")
    return value


def json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
