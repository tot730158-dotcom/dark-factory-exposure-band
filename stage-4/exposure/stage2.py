"""Strict conversion of stage-2 export documents into stage-3 state."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .errors import validation_error
from .validation import (
    is_int,
    require_object,
    validate_criticality,
    validate_day,
    validate_id,
    validate_int_range,
    validate_package,
    validate_ranges,
    validate_token,
    validate_windows,
)
from .versions import validate_ecosystem, validate_version

STAGE2_FORMAT = "exposure-stage2-export"
STAGE2_VERSION = 3
STAGE2_SCHEMA = "exposure-stage2-state-v3"

_STAGE2_STATE_KEYS = (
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
_STAGE2_OPTIONAL_STATE_KEYS = ("legacy_stage1_keys",)
_DEPLOYMENT_STATE_KEYS = (
    "deployment_id",
    "team_id",
    "criticality",
    "windows",
    "packages",
    "last_scan_day",
)
_ADVISORY_STATE_KEYS = (
    "advisory_id",
    "ecosystem",
    "package",
    "ranges",
    "severity",
    "likelihood",
    "published_day",
    "exploited_day",
    "event_seq",
)
_SCAN_KEYS = ("deployment_id", "day", "packages", "source", "event_seq")
_CHANGE_KEYS = (
    "deployment_id",
    "day",
    "criticality",
    "windows",
    "previous_criticality",
    "previous_windows",
)
_EXPOSURE_KEYS = (
    "deployment_id",
    "advisory_id",
    "ecosystem",
    "opened_day",
    "fix_by",
    "version",
)
_TOKEN_CHANGE_KEYS = ("role", "team_id", "old_token", "new_token", "day")
_PLAN_KEYS = ("day", "slots", "upgrades")
_PLAN_UPGRADE_KEYS = ("deployment_id", "ecosystem", "package", "version")
_IDEMPOTENCY_RECORD_KEYS = (
    "path",
    "request_body",
    "status",
    "response_body",
    "request_highest_day",
    "unreleased_pairs",
    "plan_event_seq",
    "plan_release_count",
    "plan_change_count",
    "plan_exploited_advisories",
    "request_yank_count",
    "request_freeze_count",
)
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


def _validate_packages(packages: Any, field: str) -> None:
    if type(packages) is not list:
        raise validation_error(f"{field} must be a list")
    for index, item in enumerate(packages):
        sub = f"{field}[{index}]"
        require_object(item, ("ecosystem", "package", "version"), field=sub)
        ecosystem = validate_ecosystem(item["ecosystem"], f"{sub}.ecosystem")
        validate_package(item["package"], f"{sub}.package")
        validate_version(item["version"], ecosystem, f"{sub}.version")


def _validate_raw_state_structure(state: Any) -> None:
    if type(state) is not dict:
        raise validation_error("state must be an object")
    required_keys = set(_STAGE2_STATE_KEYS)
    allowed_keys = required_keys | set(_STAGE2_OPTIONAL_STATE_KEYS)
    if not required_keys <= set(state.keys()) or not set(state.keys()) <= allowed_keys:
        missing = sorted(required_keys - set(state.keys()))
        extra = sorted(set(state.keys()) - allowed_keys)
        raise validation_error(
            f"state has invalid fields (missing={missing}, extra={extra})"
        )
    validate_day(state["highest_day"], "state.highest_day")

    set_tokens = 0
    for key in ("feed_token", "scanner_token", "ops_token"):
        value = state[key]
        if value is not None:
            validate_token(value, f"state.{key}")
            set_tokens += 1
    if set_tokens not in (0, 3):
        raise validation_error("state token fields must be all set or all null")

    teams = state["teams"]
    if type(teams) is not dict:
        raise validation_error("state.teams must be an object")
    for team_id, team in teams.items():
        validate_id(team_id, "state.teams key")
        field = f"state.teams[{team_id}]"
        require_object(team, ("team_id", "token"), field=field)
        if validate_id(team["team_id"], f"{field}.team_id") != team_id:
            raise validation_error(f"{field}.team_id must match its map key")
        validate_token(team["token"], f"{field}.token")

    releases = state["releases"]
    if type(releases) is not list:
        raise validation_error("state.releases must be a list")
    for index, item in enumerate(releases):
        field = f"state.releases[{index}]"
        require_object(item, ("ecosystem", "package", "version", "day"), field=field)
        ecosystem = validate_ecosystem(item["ecosystem"], f"{field}.ecosystem")
        validate_package(item["package"], f"{field}.package")
        validate_version(item["version"], ecosystem, f"{field}.version")
        validate_day(item["day"], f"{field}.day")

    for list_key, keys in (
        ("yanks", ("ecosystem", "package", "version", "day")),
        ("freezes", ("deployment_id", "from", "until", "day")),
    ):
        records = state[list_key]
        if type(records) is not list:
            raise validation_error(f"state.{list_key} must be a list")
        for index, item in enumerate(records):
            field = f"state.{list_key}[{index}]"
            require_object(item, keys, field=field)
            if list_key == "yanks":
                ecosystem = validate_ecosystem(item["ecosystem"], f"{field}.ecosystem")
                validate_package(item["package"], f"{field}.package")
                validate_version(item["version"], ecosystem, f"{field}.version")
                validate_day(item["day"], f"{field}.day")
            else:
                validate_id(item["deployment_id"], f"{field}.deployment_id")
                for sub_key in ("from", "until", "day"):
                    validate_day(item[sub_key], f"{field}.{sub_key}")

    advisories = state["advisories"]
    if type(advisories) is not dict:
        raise validation_error("state.advisories must be an object")
    for advisory_id, item in advisories.items():
        validate_id(advisory_id, "state.advisories key")
        field = f"state.advisories[{advisory_id}]"
        require_object(item, _ADVISORY_STATE_KEYS, field=field)
        if validate_id(item["advisory_id"], f"{field}.advisory_id") != advisory_id:
            raise validation_error(f"{field}.advisory_id must match its map key")
        ecosystem = validate_ecosystem(item["ecosystem"], f"{field}.ecosystem")
        validate_package(item["package"], f"{field}.package")
        validate_ranges(item["ranges"], ecosystem, f"{field}.ranges")
        validate_int_range(item["severity"], 0, 100, f"{field}.severity")
        validate_int_range(item["likelihood"], 0, 1000, f"{field}.likelihood")
        validate_day(item["published_day"], f"{field}.published_day")
        if item["exploited_day"] is not None:
            validate_day(item["exploited_day"], f"{field}.exploited_day")
        if not is_int(item["event_seq"]) or item["event_seq"] < 1:
            raise validation_error(f"{field}.event_seq must be an integer >= 1")

    deployments = state["deployments"]
    if type(deployments) is not dict:
        raise validation_error("state.deployments must be an object")
    for deployment_id, item in deployments.items():
        validate_id(deployment_id, "state.deployments key")
        field = f"state.deployments[{deployment_id}]"
        require_object(item, _DEPLOYMENT_STATE_KEYS, field=field)
        if validate_id(item["deployment_id"], f"{field}.deployment_id") != deployment_id:
            raise validation_error(f"{field}.deployment_id must match its map key")
        validate_id(item["team_id"], f"{field}.team_id")
        validate_criticality(item["criticality"], f"{field}.criticality")
        validate_windows(item["windows"], f"{field}.windows")
        _validate_packages(item["packages"], f"{field}.packages")
        if item["last_scan_day"] is not None:
            validate_day(item["last_scan_day"], f"{field}.last_scan_day")

    scans = state["scans"]
    if type(scans) is not list:
        raise validation_error("state.scans must be a list")
    for index, item in enumerate(scans):
        field = f"state.scans[{index}]"
        require_object(item, _SCAN_KEYS, field=field)
        validate_id(item["deployment_id"], f"{field}.deployment_id")
        validate_day(item["day"], f"{field}.day")
        _validate_packages(item["packages"], f"{field}.packages")
        if type(item["source"]) is not str:
            raise validation_error(f"{field}.source must be a string")
        if not is_int(item["event_seq"]) or item["event_seq"] < 1:
            raise validation_error(f"{field}.event_seq must be an integer >= 1")

    changes = state["changes"]
    if type(changes) is not list:
        raise validation_error("state.changes must be a list")
    for index, item in enumerate(changes):
        field = f"state.changes[{index}]"
        require_object(item, _CHANGE_KEYS, field=field)
        validate_id(item["deployment_id"], f"{field}.deployment_id")
        validate_day(item["day"], f"{field}.day")
        validate_criticality(item["criticality"], f"{field}.criticality")
        validate_windows(item["windows"], f"{field}.windows")
        validate_criticality(
            item["previous_criticality"], f"{field}.previous_criticality"
        )
        validate_windows(item["previous_windows"], f"{field}.previous_windows")

    token_changes = state["token_changes"]
    if type(token_changes) is not list:
        raise validation_error("state.token_changes must be a list")
    for index, item in enumerate(token_changes):
        field = f"state.token_changes[{index}]"
        require_object(item, _TOKEN_CHANGE_KEYS, field=field)
        role = item["role"]
        if type(role) is not str or role not in ("feed", "scanner", "team"):
            raise validation_error(f"{field}.role must be feed, scanner or team")
        if role == "team":
            validate_id(item["team_id"], f"{field}.team_id")
        elif item["team_id"] is not None:
            raise validation_error(f"{field}.team_id must be null for role {role}")
        validate_token(item["old_token"], f"{field}.old_token")
        validate_token(item["new_token"], f"{field}.new_token")
        validate_day(item["day"], f"{field}.day")

    exposures = state["exposures"]
    if type(exposures) is list:
        if exposures != []:
            raise validation_error("state.exposures must be an object")
    elif type(exposures) is dict:
        for key, item in exposures.items():
            field = f"state.exposures[{key}]"
            require_object(item, _EXPOSURE_KEYS, field=field)
            validate_id(item["deployment_id"], f"{field}.deployment_id")
            validate_id(item["advisory_id"], f"{field}.advisory_id")
            ecosystem = validate_ecosystem(item["ecosystem"], f"{field}.ecosystem")
            validate_day(item["opened_day"], f"{field}.opened_day")
            validate_day(item["fix_by"], f"{field}.fix_by")
            validate_version(item["version"], ecosystem, f"{field}.version")
    else:
        raise validation_error("state.exposures must be an object")

    plans = state["plans"]
    if type(plans) is not dict:
        raise validation_error("state.plans must be an object")
    for key, item in plans.items():
        if type(key) is not str or re.fullmatch(r"0|[1-9][0-9]*", key) is None:
            raise validation_error(
                "state.plans keys must be canonical non-negative day strings"
            )
        field = f"state.plans[{key}]"
        require_object(item, _PLAN_KEYS, field=field)
        validate_day(item["day"], f"{field}.day")
        validate_int_range(item["slots"], 0, 1000, f"{field}.slots")
        upgrades = item["upgrades"]
        if type(upgrades) is not list:
            raise validation_error(f"{field}.upgrades must be a list")
        for u_index, upgrade in enumerate(upgrades):
            sub = f"{field}.upgrades[{u_index}]"
            require_object(upgrade, _PLAN_UPGRADE_KEYS, field=sub)
            validate_id(upgrade["deployment_id"], f"{sub}.deployment_id")
            ecosystem = validate_ecosystem(upgrade["ecosystem"], f"{sub}.ecosystem")
            validate_package(upgrade["package"], f"{sub}.package")
            validate_version(upgrade["version"], ecosystem, f"{sub}.version")

    used_tokens = state["used_tokens"]
    if type(used_tokens) is not list:
        raise validation_error("state.used_tokens must be a list")
    for index, token in enumerate(used_tokens):
        validate_token(token, f"state.used_tokens[{index}]")

    idempotency = state["idempotency"]
    if type(idempotency) is not dict:
        raise validation_error("state.idempotency must be an object")
    for caller_key, scope in idempotency.items():
        if type(caller_key) is not str:
            raise validation_error("state.idempotency caller scope must be a string")
        if type(scope) is not dict:
            raise validation_error("state.idempotency caller scopes must be objects")
        for key, record in scope.items():
            if type(key) is not str or not (1 <= len(key) <= 200):
                raise validation_error(
                    "state.idempotency keys must be strings of 1 to 200 characters"
                )
            field = f"state.idempotency[{caller_key!r}][{key!r}]"
            require_object(
                record,
                _IDEMPOTENCY_RECORD_KEYS,
                ("legacy_stage1",),
                field=field,
            )
            if type(record["request_body"]) is not dict:
                raise validation_error(f"{field}.request_body must be an object")
            if type(record["response_body"]) is not dict:
                raise validation_error(f"{field}.response_body must be an object")
            if not is_int(record["status"]):
                raise validation_error(f"{field}.status must be an integer")
            validate_day(
                record["request_highest_day"], f"{field}.request_highest_day"
            )
            for count_key in (
                "plan_event_seq",
                "plan_release_count",
                "plan_change_count",
                "request_yank_count",
                "request_freeze_count",
            ):
                if not is_int(record[count_key]) or record[count_key] < 0:
                    raise validation_error(f"{field}.{count_key} must be an integer >= 0")
            if type(record["plan_exploited_advisories"]) is not list:
                raise validation_error(
                    f"{field}.plan_exploited_advisories must be a list"
                )
            unreleased = record["unreleased_pairs"]
            if type(unreleased) is not list:
                raise validation_error(f"{field}.unreleased_pairs must be a list")
            for u_index, pair in enumerate(unreleased):
                sub = f"{field}.unreleased_pairs[{u_index}]"
                require_object(
                    pair, ("ecosystem", "package", "version"), field=sub
                )
                eco = validate_ecosystem(pair["ecosystem"], f"{sub}.ecosystem")
                validate_package(pair["package"], f"{sub}.package")
                validate_version(pair["version"], eco, f"{sub}.version")



def _max_body_day(value: Any, maximum: int) -> int:
    stack = [value]
    while stack:
        current = stack.pop()
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is str and (
                    key == "day" or key.endswith("_day")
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


def _max_recorded_day(raw: dict) -> int:
    maximum = raw["highest_day"]
    for key in ("releases", "yanks", "scans", "changes", "token_changes"):
        for item in raw[key]:
            if item["day"] > maximum:
                maximum = item["day"]
    for item in raw["freezes"]:
        if item["day"] > maximum:
            maximum = item["day"]
    for advisory in raw["advisories"].values():
        if advisory["published_day"] > maximum:
            maximum = advisory["published_day"]
        if (
            advisory["exploited_day"] is not None
            and advisory["exploited_day"] > maximum
        ):
            maximum = advisory["exploited_day"]
    exposures = raw["exposures"]
    if type(exposures) is dict:
        for exposure in exposures.values():
            if exposure["opened_day"] > maximum:
                maximum = exposure["opened_day"]
    for plan in raw["plans"].values():
        if plan["day"] > maximum:
            maximum = plan["day"]
    for deployment in raw["deployments"].values():
        if (
            deployment["last_scan_day"] is not None
            and deployment["last_scan_day"] > maximum
        ):
            maximum = deployment["last_scan_day"]
    for scope in raw["idempotency"].values():
        for record in scope.values():
            if record["request_highest_day"] > maximum:
                maximum = record["request_highest_day"]
            maximum = _max_body_day(record["request_body"], maximum)
            maximum = _max_body_day(record["response_body"], maximum)
    return maximum


def convert_stage2_document(doc: Any) -> dict:
    """Validate a stage-2 export document and return converted stage-3 state."""
    require_object(doc, ("format", "version", "schema", "checksum", "state"))
    if type(doc["format"]) is not str or doc["format"] != STAGE2_FORMAT:
        raise validation_error("unsupported export format")
    if not is_int(doc["version"]) or doc["version"] != STAGE2_VERSION:
        raise validation_error("unsupported export version")
    if type(doc["schema"]) is not str or doc["schema"] != STAGE2_SCHEMA:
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
    _validate_raw_state_structure(raw)

    raw_exposures = raw["exposures"]
    if type(raw_exposures) is list:
        raw_exposures = {}
    exposures = {}
    for key, item in raw_exposures.items():
        advisory = raw["advisories"].get(item["advisory_id"])
        via_package = (
            advisory.get("package")
            if type(advisory) is dict and type(advisory.get("package")) is str
            else None
        )
        exposures[key] = {
            "deployment_id": item["deployment_id"],
            "advisory_id": item["advisory_id"],
            "ecosystem": item["ecosystem"],
            "opened_day": item["opened_day"],
            "fix_by": item["fix_by"],
            "version": item["version"],
            "via": [via_package] if via_package is not None else [],
        }

    idempotency = {}
    for caller_key, scope in raw["idempotency"].items():
        new_scope = {}
        for key, record in scope.items():
            new_record = {
                "path": record["path"],
                "request_body": _clone(record["request_body"]),
                "status": record["status"],
                "response_body": _clone(record["response_body"]),
                "request_highest_day": record["request_highest_day"],
                "unreleased_pairs": _clone(record["unreleased_pairs"]),
                "plan_event_seq": record["plan_event_seq"],
                "plan_release_count": record["plan_release_count"],
                "plan_change_count": record["plan_change_count"],
                "plan_exploited_advisories": _clone(
                    record["plan_exploited_advisories"]
                ),
                "request_yank_count": record["request_yank_count"],
                "request_freeze_count": record["request_freeze_count"],
                "request_acceptance_count": 0,
                "legacy_stage2": True,
            }
            if "legacy_stage1" in record:
                new_record["legacy_stage1"] = record["legacy_stage1"]
            new_scope[key] = new_record
        idempotency[caller_key] = new_scope

    converted = {
        "highest_day": raw["highest_day"],
        "accept_seq": 0,
        "feed_token": raw["feed_token"],
        "scanner_token": raw["scanner_token"],
        "ops_token": raw["ops_token"],
        "teams": _clone(raw["teams"]),
        "deployments": {
            deployment_id: {
                "deployment_id": item["deployment_id"],
                "team_id": item["team_id"],
                "criticality": item["criticality"],
                "windows": list(item["windows"]),
                "packages": _clone(item["packages"]),
                "last_scan_day": item["last_scan_day"],
            }
            for deployment_id, item in raw["deployments"].items()
        },
        "used_tokens": list(raw["used_tokens"]),
        "releases": [
            {
                "ecosystem": item["ecosystem"],
                "package": item["package"],
                "version": item["version"],
                "day": item["day"],
                "requires": [],
            }
            for item in raw["releases"]
        ],
        "yanks": _clone(raw["yanks"]),
        "freezes": _clone(raw["freezes"]),
        "advisories": {
            advisory_id: {
                "advisory_id": item["advisory_id"],
                "ecosystem": item["ecosystem"],
                "package": item["package"],
                "ranges": _clone(item["ranges"]),
                "severity": item["severity"],
                "likelihood": item["likelihood"],
                "published_day": item["published_day"],
                "exploited_day": item["exploited_day"],
                "amended_day": None,
                "withdrawn_day": None,
                "published_ranges": _clone(item["ranges"]),
                "published_severity": item["severity"],
                "exploited_flag_day": item["exploited_day"],
                "event_seq": item["event_seq"],
                "accept_seq": 0,
                "exploited_accept_seq": (
                    0 if item["exploited_day"] is not None else None
                ),
            }
            for advisory_id, item in raw["advisories"].items()
        },
        "amendments": [],
        "withdrawals": [],
        "acceptances": [],
        "scans": [
            {**item, "accept_seq": 0} for item in _clone(raw["scans"])
        ],
        "changes": [
            {**item, "accept_seq": 0} for item in _clone(raw["changes"])
        ],
        "token_changes": _clone(raw["token_changes"]),
        "exposures": exposures,
        "plans": {
            key: {
                "day": item["day"],
                "slots": item["slots"],
                "upgrades": _clone(item["upgrades"]),
            }
            for key, item in raw["plans"].items()
        },
        "idempotency": idempotency,
    }
    recorded_floor = _max_recorded_day(raw)
    if recorded_floor > 0 or any(
        len(scope) > 0 for scope in raw["idempotency"].values()
    ):
        converted["as_of_floor"] = recorded_floor
    if "legacy_stage1_keys" in raw:
        converted["legacy_stage1_keys"] = _clone(raw["legacy_stage1_keys"])
    return converted
