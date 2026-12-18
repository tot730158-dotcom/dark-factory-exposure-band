"""Strict conversion of stage-3 export documents into stage-4 state."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .errors import validation_error
from .validation import is_int, require_object, validate_day, validate_token

STAGE3_FORMAT = "exposure-stage3-export"
STAGE3_VERSION = 4
STAGE3_SCHEMA = "exposure-stage3-state-v4"

_STAGE3_STATE_KEYS = (
    "highest_day",
    "feed_token",
    "scanner_token",
    "ops_token",
    "teams",
    "deployments",
    "used_tokens",
    "releases",
    "yanks",
    "freezes",
    "advisories",
    "scans",
    "changes",
    "token_changes",
    "exposures",
    "plans",
    "idempotency",
)
_STAGE3_OPTIONAL_STATE_KEYS = ("legacy_stage1_keys", "as_of_floor")
_CHECKSUM_RE = re.compile(r"sha256:[0-9a-f]{64}")


def _clone(value: Any) -> Any:
    if type(value) is dict:
        return {key: _clone(item) for key, item in value.items()}
    if type(value) is list:
        return [_clone(item) for item in value]
    return value


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _checksum_for(format_value: str, version_value: int, schema_value: str, state: Any) -> str:
    payload = {
        "format": format_value,
        "version": version_value,
        "schema": schema_value,
        "state": state,
    }
    digest = hashlib.sha256(_canonical_json(payload)).hexdigest()
    return f"sha256:{digest}"


def _records_max_day(records: list[dict]) -> int:
    maximum = 0
    for record in records:
        stack = [record]
        while stack:
            current = stack.pop()
            if type(current) is dict:
                for record_key, item in current.items():
                    if type(record_key) is str and (
                        record_key == "day" or record_key.endswith("_day")
                    ):
                        if type(item) is int and item > maximum:
                            maximum = item
                    if type(item) in (dict, list):
                        stack.append(item)
            elif type(current) is list:
                for item in current:
                    if type(item) in (dict, list):
                        stack.append(item)
    return maximum


def _validate_raw_structure(raw: Any) -> None:
    if type(raw) is not dict:
        raise validation_error("state must be an object")
    required = set(_STAGE3_STATE_KEYS)
    allowed = required | set(_STAGE3_OPTIONAL_STATE_KEYS)
    if not required <= set(raw.keys()) or not set(raw.keys()) <= allowed:
        missing = sorted(required - set(raw.keys()))
        extra = sorted(set(raw.keys()) - allowed)
        raise validation_error(
            f"state has invalid fields (missing={missing}, extra={extra})"
        )
    validate_day(raw["highest_day"], "state.highest_day")
    if "as_of_floor" in raw:
        validate_day(raw["as_of_floor"], "state.as_of_floor")
    set_tokens = 0
    for key in ("feed_token", "scanner_token", "ops_token"):
        value = raw[key]
        if value is not None:
            validate_token(value, f"state.{key}")
            set_tokens += 1
    if set_tokens not in (0, 3):
        raise validation_error("state token fields must be all set or all null")
    for key in ("teams", "deployments", "advisories", "exposures", "plans", "idempotency"):
        if type(raw[key]) is not dict:
            if key == "exposures" and type(raw[key]) is list and raw[key] == []:
                continue
            raise validation_error(f"state.{key} must be an object")
    for key in (
        "used_tokens",
        "releases",
        "yanks",
        "freezes",
        "scans",
        "changes",
        "token_changes",
    ):
        if type(raw[key]) is not list:
            raise validation_error(f"state.{key} must be a list")
    for advisory_id, advisory in raw["advisories"].items():
        if type(advisory_id) is not str or type(advisory) is not dict:
            raise validation_error("state.advisories must map ids to objects")
        require_object(
            advisory,
            (
                "advisory_id",
                "ecosystem",
                "package",
                "ranges",
                "severity",
                "likelihood",
                "published_day",
                "exploited_day",
                "event_seq",
            ),
            field=f"state.advisories[{advisory_id}]",
        )
    for caller_key, scope in raw["idempotency"].items():
        if type(caller_key) is not str or type(scope) is not dict:
            raise validation_error("state.idempotency must map strings to objects")
        for key, record in scope.items():
            if type(key) is not str or type(record) is not dict:
                raise validation_error("state.idempotency entries must be objects")
            for forbidden in (
                "accept_seq",
                "scan_event_seq",
                "request_acceptance_count",
            ):
                if forbidden in record:
                    raise validation_error(
                        f"state.idempotency[{caller_key!r}][{key!r}] carries stage-4 acceptance context"
                    )
    if "legacy_stage1_keys" in raw and type(raw["legacy_stage1_keys"]) is not list:
        raise validation_error("state.legacy_stage1_keys must be a list")
    for key in ("yanks", "freezes", "scans", "changes", "token_changes"):
        for item in raw[key]:
            if type(item) is not dict:
                raise validation_error(f"state.{key} entries must be objects")
    for index, scan in enumerate(raw["scans"]):
        require_object(
            scan,
            ("deployment_id", "day", "packages", "source", "event_seq"),
            field=f"state.scans[{index}]",
        )
    for index, change in enumerate(raw["changes"]):
        require_object(
            change,
            (
                "deployment_id",
                "day",
                "criticality",
                "windows",
                "previous_criticality",
                "previous_windows",
            ),
            field=f"state.changes[{index}]",
        )
    for key in ("releases",):
        for item in raw[key]:
            if type(item) is not dict:
                raise validation_error(f"state.{key} entries must be objects")


def convert_stage3_document(doc: Any) -> dict:
    """Validate a stage-3 export document and return converted stage-4 state."""
    require_object(doc, ("format", "version", "schema", "checksum", "state"))
    if type(doc["format"]) is not str or doc["format"] != STAGE3_FORMAT:
        raise validation_error("unsupported export format")
    if not is_int(doc["version"]) or doc["version"] != STAGE3_VERSION:
        raise validation_error("unsupported export version")
    if type(doc["schema"]) is not str or doc["schema"] != STAGE3_SCHEMA:
        raise validation_error("unsupported export schema")
    checksum = doc["checksum"]
    if type(checksum) is not str or _CHECKSUM_RE.fullmatch(checksum) is None:
        raise validation_error("invalid export checksum")
    expected = _checksum_for(
        doc["format"], doc["version"], doc["schema"], doc["state"]
    )
    if checksum != expected:
        raise validation_error("export checksum mismatch")
    raw = doc["state"]
    _validate_raw_structure(raw)

    state = _clone(raw)
    state["accept_seq"] = 0
    state["amendments"] = []
    state["withdrawals"] = []
    state["acceptances"] = []
    for advisory in state["advisories"].values():
        advisory["published_ranges"] = _clone(advisory["ranges"])
        advisory["published_severity"] = advisory["severity"]
        advisory["amended_day"] = None
        advisory["withdrawn_day"] = None
        advisory["exploited_flag_day"] = advisory["exploited_day"]
        advisory["accept_seq"] = 0
        advisory["exploited_accept_seq"] = (
            0 if advisory["exploited_day"] is not None else None
        )
    for scan in state["scans"]:
        scan["accept_seq"] = 0
    for change in state["changes"]:
        change["accept_seq"] = 0
    all_records = []
    for scope in state["idempotency"].values():
        for record in scope.values():
            record["request_acceptance_count"] = 0
            record["legacy_stage3"] = True
            for optional in ("legacy_stage1", "legacy_stage2"):
                if optional in record and record[optional] is not True:
                    raise validation_error(
                        f"state.idempotency legacy marker {optional} must be true"
                    )
            all_records.append(record)
    recorded_floor = _records_max_day(all_records)
    if recorded_floor > 0:
        state["takeover_floor"] = recorded_floor
    return state
