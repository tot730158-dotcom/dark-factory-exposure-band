"""Stage-1 export validation and conversion for Stage-2 takeover.

This module is self-contained in stage-2: it never imports the stage-1 tree.
It verifies a stage-1 export document and validates its raw structure before
converting it to the internal Stage-2 state shape (every package is plain and
stored legacy responses carry a marker so import validation remains strict).
"""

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
from .versions import validate_version

STAGE1_FORMAT = "exposure-stage1-export"
STAGE1_VERSION = 1
STAGE1_SCHEMA = "exposure-stage1-state"

STAGE1_STATE_KEYS = (
    "highest_day",
    "feed_token",
    "scanner_token",
    "ops_token",
    "teams",
    "deployments",
    "used_tokens",
    "releases",
    "advisories",
    "scans",
    "changes",
    "token_changes",
    "exposures",
    "plans",
    "idempotency",
)

_DEPLOYMENT_STATE_KEYS = (
    "deployment_id",
    "team_id",
    "criticality",
    "windows",
    "packages",
    "last_scan_day",
)
_ADVISORY_RESPONSE_KEYS = (
    "advisory_id",
    "package",
    "ranges",
    "severity",
    "likelihood",
    "published_day",
    "exploited_day",
)
_ADVISORY_STATE_KEYS = _ADVISORY_RESPONSE_KEYS + ("event_seq",)
_SCAN_KEYS = ("deployment_id", "day", "packages", "source", "event_seq")
_CHANGE_KEYS = (
    "deployment_id",
    "day",
    "criticality",
    "windows",
    "previous_criticality",
    "previous_windows",
)
_EXPOSURE_KEYS = ("deployment_id", "advisory_id", "opened_day", "fix_by", "version")
_TOKEN_CHANGE_KEYS = ("role", "team_id", "old_token", "new_token", "day")
_PLAN_KEYS = ("day", "slots", "upgrades")
_PLAN_UPGRADE_KEYS = ("deployment_id", "package", "version")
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
)
_CHECKSUM_RE = re.compile(r"sha256:[0-9a-f]{64}")


def _clone(value: Any) -> Any:
    if type(value) is dict:
        return {key: _clone(item) for key, item in value.items()}
    if type(value) is list:
        return [_clone(item) for item in value]
    return value


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def stage1_checksum_for(
    format_value: str, version_value: int, schema_value: str, state: Any
) -> str:
    payload = {
        "format": format_value,
        "version": version_value,
        "schema": schema_value,
        "state": state,
    }
    digest = hashlib.sha256(canonical_json(payload)).hexdigest()
    return f"sha256:{digest}"


def _plain_version(value: Any, field: str) -> str:
    return validate_version(value, "plain", field)


def _validate_release_body(body: Any) -> dict:
    require_object(body, ("package", "version", "day"))
    return {
        "package": validate_package(body["package"], "package"),
        "version": _plain_version(body["version"], "version"),
        "day": validate_day(body["day"], "day"),
    }


def _validate_advisory_body(body: Any) -> dict:
    require_object(
        body,
        ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
    )
    return {
        "advisory_id": validate_id(body["advisory_id"], "advisory_id"),
        "package": validate_package(body["package"], "package"),
        "ranges": validate_ranges(body["ranges"], "plain", "ranges"),
        "severity": validate_int_range(body["severity"], 0, 100, "severity"),
        "likelihood": validate_int_range(body["likelihood"], 0, 1000, "likelihood"),
        "day": validate_day(body["day"], "day"),
    }


def _validate_exploited_body(body: Any) -> dict:
    require_object(body, ("day",))
    return {"day": validate_day(body["day"], "day")}


def _validate_token_body(body: Any) -> dict:
    if type(body) is not dict:
        raise validation_error("body must be an object")
    has_role = "role" in body
    has_team = "team_id" in body
    if has_role and has_team:
        raise validation_error("body must name exactly one of role or team_id")
    if has_role:
        require_object(body, ("role", "token", "day"))
        role = body["role"]
        if type(role) is not str or role not in ("feed", "scanner"):
            raise validation_error("role must be 'feed' or 'scanner'")
        return {
            "kind": "role",
            "role": role,
            "token": validate_token(body["token"], "token"),
            "day": validate_day(body["day"], "day"),
        }
    if has_team:
        require_object(body, ("team_id", "token", "day"))
        return {
            "kind": "team",
            "team_id": validate_id(body["team_id"], "team_id"),
            "token": validate_token(body["token"], "token"),
            "day": validate_day(body["day"], "day"),
        }
    raise validation_error("body must name exactly one of role or team_id")


def _validate_scan_body(body: Any) -> dict:
    require_object(body, ("day", "packages"))
    day = validate_day(body["day"], "day")
    raw_packages = body["packages"]
    if type(raw_packages) is not list:
        raise validation_error("packages must be a list")
    seen = set()
    packages = []
    for index, item in enumerate(raw_packages):
        field = f"packages[{index}]"
        require_object(item, ("package", "version"), field=field)
        package = validate_package(item["package"], f"{field}.package")
        version = _plain_version(item["version"], f"{field}.version")
        if package in seen:
            raise validation_error(f"duplicate package in packages: {package}")
        seen.add(package)
        packages.append({"package": package, "version": version})
    return {"day": day, "packages": packages}


def _validate_change_body(body: Any) -> dict:
    if type(body) is not dict:
        raise validation_error("body must be an object")
    require_object(body, ("day",), ("criticality", "windows"))
    day = validate_day(body["day"], "day")
    if "criticality" not in body and "windows" not in body:
        raise validation_error("body must include criticality or windows")
    criticality = None
    windows = None
    if "criticality" in body:
        criticality = validate_criticality(body["criticality"], "criticality")
    if "windows" in body:
        windows = validate_windows(body["windows"], "windows")
    return {"day": day, "criticality": criticality, "windows": windows}


def _validate_plan_body(body: Any) -> dict:
    require_object(body, ("day", "slots"))
    return {
        "day": validate_day(body["day"], "day"),
        "slots": validate_int_range(body["slots"], 0, 1000, "slots"),
    }


def validate_stage1_release_body(body: Any) -> dict:
    return _validate_release_body(body)


def validate_stage1_advisory_body(body: Any) -> dict:
    return _validate_advisory_body(body)


def validate_stage1_exploited_body(body: Any) -> dict:
    return _validate_exploited_body(body)


def validate_stage1_token_body(body: Any) -> dict:
    return _validate_token_body(body)


def validate_stage1_scan_body(body: Any) -> dict:
    return _validate_scan_body(body)


def validate_stage1_change_body(body: Any) -> dict:
    return _validate_change_body(body)


def validate_stage1_plan_body(body: Any) -> dict:
    return _validate_plan_body(body)


def validate_legacy_release_response(response_body: Any, field: str) -> dict:
    require_object(response_body, ("release",), field=field)
    rel = response_body["release"]
    require_object(rel, ("package", "version", "day"), field=f"{field}.release")
    return {
        "package": validate_package(rel["package"], f"{field}.release.package"),
        "version": _plain_version(rel["version"], f"{field}.release.version"),
        "day": validate_day(rel["day"], f"{field}.release.day"),
    }


def validate_legacy_advisory_response(response_body: Any, field: str) -> dict:
    require_object(response_body, ("advisory",), field=field)
    advisory = response_body["advisory"]
    require_object(advisory, _ADVISORY_RESPONSE_KEYS, field=f"{field}.advisory")
    advisory_id = validate_id(
        advisory["advisory_id"], f"{field}.advisory.advisory_id"
    )
    package = validate_package(advisory["package"], f"{field}.advisory.package")
    ranges = validate_ranges(
        advisory["ranges"], "plain", f"{field}.advisory.ranges"
    )
    severity = validate_int_range(
        advisory["severity"], 0, 100, f"{field}.advisory.severity"
    )
    likelihood = validate_int_range(
        advisory["likelihood"], 0, 1000, f"{field}.advisory.likelihood"
    )
    published_day = validate_day(
        advisory["published_day"], f"{field}.advisory.published_day"
    )
    exploited_day = advisory["exploited_day"]
    if exploited_day is not None:
        exploited_day = validate_day(
            exploited_day, f"{field}.advisory.exploited_day"
        )
    return {
        "advisory_id": advisory_id,
        "package": package,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "published_day": published_day,
        "exploited_day": exploited_day,
    }


def legacy_advisory_view(advisory: dict) -> dict:
    return {
        "advisory_id": advisory["advisory_id"],
        "package": advisory["package"],
        "ranges": [dict(rng) for rng in advisory["ranges"]],
        "severity": advisory["severity"],
        "likelihood": advisory["likelihood"],
        "published_day": advisory["published_day"],
        "exploited_day": advisory["exploited_day"],
    }


def legacy_plan_view(plan: dict) -> dict:
    return {
        "day": plan["day"],
        "slots": plan["slots"],
        "upgrades": [
            {
                "deployment_id": upgrade["deployment_id"],
                "package": upgrade["package"],
                "version": upgrade["version"],
            }
            for upgrade in plan["upgrades"]
        ],
    }


def _validate_raw_state_structure(state: Any) -> None:
    if type(state) is not dict:
        raise validation_error("state must be an object")
    if set(state.keys()) != set(STAGE1_STATE_KEYS):
        missing = sorted(set(STAGE1_STATE_KEYS) - set(state.keys()))
        extra = sorted(set(state.keys()) - set(STAGE1_STATE_KEYS))
        raise validation_error(
            f"state has invalid fields (missing={missing}, extra={extra})"
        )
    validate_day(state["highest_day"], "state.highest_day")
    token_fields = ("feed_token", "scanner_token", "ops_token")
    set_tokens = 0
    for key in token_fields:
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
        validate_id(team["team_id"], f"{field}.team_id")
        if team["team_id"] != team_id:
            raise validation_error(f"{field}.team_id must match its map key")
        validate_token(team["token"], f"{field}.token")

    releases = state["releases"]
    if type(releases) is not list:
        raise validation_error("state.releases must be a list")
    for index, item in enumerate(releases):
        field = f"state.releases[{index}]"
        require_object(item, ("package", "version", "day"), field=field)
        validate_package(item["package"], f"{field}.package")
        _plain_version(item["version"], f"{field}.version")
        validate_day(item["day"], f"{field}.day")

    advisories = state["advisories"]
    if type(advisories) is not dict:
        raise validation_error("state.advisories must be an object")
    for advisory_id, item in advisories.items():
        validate_id(advisory_id, "state.advisories key")
        field = f"state.advisories[{advisory_id}]"
        require_object(item, _ADVISORY_STATE_KEYS, field=field)
        if validate_id(item["advisory_id"], f"{field}.advisory_id") != advisory_id:
            raise validation_error(f"{field}.advisory_id must match its map key")
        validate_package(item["package"], f"{field}.package")
        validate_ranges(item["ranges"], "plain", f"{field}.ranges")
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
        packages = item["packages"]
        if type(packages) is not list:
            raise validation_error(f"{field}.packages must be a list")
        for p_index, package_item in enumerate(packages):
            sub = f"{field}.packages[{p_index}]"
            require_object(package_item, ("package", "version"), field=sub)
            validate_package(package_item["package"], f"{sub}.package")
            _plain_version(package_item["version"], f"{sub}.version")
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
        packages = item["packages"]
        if type(packages) is not list:
            raise validation_error(f"{field}.packages must be a list")
        for p_index, package_item in enumerate(packages):
            sub = f"{field}.packages[{p_index}]"
            require_object(package_item, ("package", "version"), field=sub)
            validate_package(package_item["package"], f"{sub}.package")
            _plain_version(package_item["version"], f"{sub}.version")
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
            validate_day(item["opened_day"], f"{field}.opened_day")
            validate_day(item["fix_by"], f"{field}.fix_by")
            _plain_version(item["version"], f"{field}.version")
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
            validate_package(upgrade["package"], f"{sub}.package")
            _plain_version(upgrade["version"], f"{sub}.version")

    used_tokens = state["used_tokens"]
    if type(used_tokens) is not list:
        raise validation_error("state.used_tokens must be a list")
    for index, token in enumerate(used_tokens):
        validate_token(token, f"state.used_tokens[{index}]")

    idempotency = state["idempotency"]
    if type(idempotency) is not dict:
        raise validation_error("state.idempotency must be an object")
    for caller_key, scope in idempotency.items():
        if type(scope) is not dict:
            raise validation_error("state.idempotency caller scopes must be objects")
        for key, record in scope.items():
            if type(key) is not str or not (1 <= len(key) <= 200):
                raise validation_error(
                    "state.idempotency keys must be strings of 1 to 200 characters"
                )
            field = f"state.idempotency[{caller_key!r}][{key!r}]"
            require_object(record, _IDEMPOTENCY_RECORD_KEYS, field=field)
            unreleased = record["unreleased_pairs"]
            if type(unreleased) is not list:
                raise validation_error(f"{field}.unreleased_pairs must be a list")
            for u_index, pair in enumerate(unreleased):
                sub = f"{field}.unreleased_pairs[{u_index}]"
                require_object(pair, ("package", "version"), field=sub)
                validate_package(pair["package"], f"{sub}.package")
                _plain_version(pair["version"], f"{sub}.version")


def convert_stage1_document(doc: Any) -> dict:
    """Validate a stage-1 export document and return converted stage-2 state."""
    require_object(doc, ("format", "version", "schema", "checksum", "state"))
    if type(doc["format"]) is not str or doc["format"] != STAGE1_FORMAT:
        raise validation_error("unsupported export format")
    if not is_int(doc["version"]) or doc["version"] != STAGE1_VERSION:
        raise validation_error("unsupported export version")
    if type(doc["schema"]) is not str or doc["schema"] != STAGE1_SCHEMA:
        raise validation_error("unsupported export schema")
    checksum = doc["checksum"]
    if type(checksum) is not str or _CHECKSUM_RE.fullmatch(checksum) is None:
        raise validation_error("invalid export checksum")
    expected = stage1_checksum_for(
        doc["format"], doc["version"], doc["schema"], doc["state"]
    )
    if checksum != expected:
        raise validation_error("export checksum mismatch")
    raw = doc["state"]
    _validate_raw_state_structure(raw)

    conversions = lambda packages: [
        {"ecosystem": "plain", "package": item["package"], "version": item["version"]}
        for item in packages
    ]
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
            "ecosystem": "plain",
            "opened_day": item["opened_day"],
            "fix_by": item["fix_by"],
            "version": item["version"],
            "via": [via_package] if via_package is not None else [],
        }
    idempotency = {}
    legacy_keys = []
    for caller_key, scope in raw["idempotency"].items():
        new_scope = {}
        for key, record in scope.items():
            legacy_keys.append([caller_key, key])
            new_record = {
                "path": record["path"],
                "request_body": _clone(record["request_body"]),
                "status": record["status"],
                "response_body": _clone(record["response_body"]),
                "request_highest_day": record["request_highest_day"],
                "unreleased_pairs": [
                    {
                        "ecosystem": "plain",
                        "package": pair["package"],
                        "version": pair["version"],
                    }
                    for pair in record["unreleased_pairs"]
                ],
                "plan_event_seq": record["plan_event_seq"],
                "plan_release_count": record["plan_release_count"],
                "plan_change_count": record["plan_change_count"],
                "plan_exploited_advisories": _clone(
                    record["plan_exploited_advisories"]
                ),
                "request_yank_count": 0,
                "request_freeze_count": 0,
                "request_acceptance_count": 0,
                "legacy_stage1": True,
            }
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
                "packages": conversions(item["packages"]),
                "last_scan_day": item["last_scan_day"],
            }
            for deployment_id, item in raw["deployments"].items()
        },
        "used_tokens": list(raw["used_tokens"]),
        "releases": [
            {
                "ecosystem": "plain",
                "package": item["package"],
                "version": item["version"],
                "day": item["day"],
                "requires": [],
            }
            for item in raw["releases"]
        ],
        "yanks": [],
        "freezes": [],
        "advisories": {
            advisory_id: {
                "advisory_id": item["advisory_id"],
                "ecosystem": "plain",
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
            {
                "deployment_id": item["deployment_id"],
                "day": item["day"],
                "packages": conversions(item["packages"]),
                "source": item["source"],
                "event_seq": item["event_seq"],
                "accept_seq": 0,
            }
            for item in raw["scans"]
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
                "upgrades": [
                    {
                        "deployment_id": upgrade["deployment_id"],
                        "ecosystem": "plain",
                        "package": upgrade["package"],
                        "version": upgrade["version"],
                    }
                    for upgrade in item["upgrades"]
                ],
            }
            for key, item in raw["plans"].items()
        },
        "idempotency": idempotency,
    }
    if legacy_keys:
        converted["legacy_stage1_keys"] = sorted(legacy_keys)
    return converted
