"""State model, durable storage, reset/export/import validation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from typing import Any

from .errors import ApiError, validation_error
from .jsonio import StrictJsonError, parse_strict_json
from .validation import (
    is_int,
    require_object,
    validate_advisory_body,
    validate_criticality,
    validate_day,
    validate_exploited_body,
    validate_id,
    validate_int_range,
    validate_package,
    validate_ranges,
    validate_release_body,
    validate_token,
    validate_token_body,
    validate_version,
    validate_windows,
)

FORMAT = "exposure-stage1-export"
VERSION = 1
SCHEMA = "exposure-stage1-state"

STATE_KEYS = (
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
_ADVISORY_STATE_KEYS = (
    "advisory_id",
    "package",
    "ranges",
    "severity",
    "likelihood",
    "published_day",
    "exploited_day",
)
_TOKEN_CHANGE_KEYS = ("role", "team_id", "old_token", "new_token", "day")
_IDEMPOTENCY_RECORD_KEYS = ("path", "request_body", "status", "response_body")

_CHECKSUM_RE = re.compile(r"sha256:[0-9a-f]{64}")
_ADVISORY_EXPLOITED_PATH_RE = re.compile(r"/advisories/([^/]+)/exploited")


def empty_state() -> dict:
    return {
        "highest_day": 0,
        "feed_token": None,
        "scanner_token": None,
        "ops_token": None,
        "teams": {},
        "deployments": {},
        "used_tokens": [],
        "releases": [],
        "advisories": {},
        "scans": [],
        "changes": [],
        "token_changes": [],
        "exposures": [],
        "plans": {},
        "idempotency": {},
    }


def canonical_json(value: Any) -> bytes:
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
    digest = hashlib.sha256(canonical_json(payload)).hexdigest()
    return f"sha256:{digest}"


def make_export_document(state: dict) -> dict:
    checksum = _checksum_for(FORMAT, VERSION, SCHEMA, state)
    return {
        "format": FORMAT,
        "version": VERSION,
        "schema": SCHEMA,
        "checksum": checksum,
        "state": state,
    }


def validate_reset_body(body: Any) -> dict:
    require_object(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))

    feed_token = validate_token(body["feed_token"], "feed_token")
    scanner_token = validate_token(body["scanner_token"], "scanner_token")
    ops_token = validate_token(body["ops_token"], "ops_token")

    all_tokens = {feed_token, scanner_token, ops_token}
    seen_tokens = [feed_token, scanner_token, ops_token]
    if len(all_tokens) != 3:
        raise validation_error("tokens must be unique across all token fields and team tokens")

    raw_teams = body["teams"]
    if type(raw_teams) is not list:
        raise validation_error("teams must be a list")
    teams: dict[str, dict] = {}
    for index, item in enumerate(raw_teams):
        field = f"teams[{index}]"
        require_object(item, ("team_id", "token"), field=field)
        team_id = validate_id(item["team_id"], f"{field}.team_id")
        token = validate_token(item["token"], f"{field}.token")
        if team_id in teams:
            raise validation_error(f"duplicate team_id: {team_id}")
        if token in all_tokens:
            raise validation_error("tokens must be unique across all token fields and team tokens")
        all_tokens.add(token)
        seen_tokens.append(token)
        teams[team_id] = {"team_id": team_id, "token": token}

    raw_deployments = body["deployments"]
    if type(raw_deployments) is not list:
        raise validation_error("deployments must be a list")
    deployments: dict[str, dict] = {}
    for index, item in enumerate(raw_deployments):
        field = f"deployments[{index}]"
        require_object(item, ("deployment_id", "team_id", "criticality", "windows"), field=field)
        deployment_id = validate_id(item["deployment_id"], f"{field}.deployment_id")
        team_id = validate_id(item["team_id"], f"{field}.team_id")
        criticality = validate_criticality(item["criticality"], f"{field}.criticality")
        windows = validate_windows(item["windows"], f"{field}.windows")
        if deployment_id in deployments:
            raise validation_error(f"duplicate deployment_id: {deployment_id}")
        if team_id not in teams:
            raise validation_error(f"{field}.team_id references unknown team: {team_id}")
        deployments[deployment_id] = {
            "deployment_id": deployment_id,
            "team_id": team_id,
            "criticality": criticality,
            "windows": windows,
            "packages": [],
            "last_scan_day": None,
        }

    return {
        "highest_day": 0,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
        "teams": teams,
        "deployments": deployments,
        "used_tokens": sorted(seen_tokens),
        "releases": [],
        "advisories": {},
        "scans": [],
        "changes": [],
        "token_changes": [],
        "exposures": [],
        "plans": {},
        "idempotency": {},
    }


def _validate_releases(raw: Any, highest_day: int) -> list[dict]:
    if type(raw) is not list:
        raise validation_error("state.releases must be a list")
    releases = []
    seen = set()
    for index, item in enumerate(raw):
        field = f"state.releases[{index}]"
        require_object(item, ("package", "version", "day"), field=field)
        package = validate_package(item["package"], f"{field}.package")
        version = validate_version(item["version"], f"{field}.version")
        day = validate_day(item["day"], f"{field}.day")
        if day > highest_day:
            raise validation_error(f"{field}.day exceeds highest_day")
        pair = (package, version)
        if pair in seen:
            raise validation_error(f"duplicate release: {package} {version}")
        seen.add(pair)
        releases.append({"package": package, "version": version, "day": day})
    return releases


def _validate_advisories(raw: Any, highest_day: int) -> dict[str, dict]:
    if type(raw) is not dict:
        raise validation_error("state.advisories must be an object")
    advisories = {}
    for advisory_id, item in raw.items():
        validate_id(advisory_id, "state.advisories key")
        field = f"state.advisories[{advisory_id}]"
        require_object(item, _ADVISORY_STATE_KEYS, field=field)
        if validate_id(item["advisory_id"], f"{field}.advisory_id") != advisory_id:
            raise validation_error(f"{field}.advisory_id must match its map key")
        package = validate_package(item["package"], f"{field}.package")
        ranges = validate_ranges(item["ranges"], f"{field}.ranges")
        severity = validate_int_range(item["severity"], 0, 100, f"{field}.severity")
        likelihood = validate_int_range(item["likelihood"], 0, 1000, f"{field}.likelihood")
        published_day = validate_day(item["published_day"], f"{field}.published_day")
        if published_day > highest_day:
            raise validation_error(f"{field}.published_day exceeds highest_day")
        exploited_day = item["exploited_day"]
        if exploited_day is not None:
            exploited_day = validate_day(exploited_day, f"{field}.exploited_day")
            if exploited_day < published_day:
                raise validation_error(f"{field}.exploited_day precedes published_day")
            if exploited_day > highest_day:
                raise validation_error(f"{field}.exploited_day exceeds highest_day")
        advisories[advisory_id] = {
            "advisory_id": advisory_id,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": published_day,
            "exploited_day": exploited_day,
        }
    return advisories


def _advisory_view(advisory: dict) -> dict:
    return {
        "advisory_id": advisory["advisory_id"],
        "package": advisory["package"],
        "ranges": [dict(rng) for rng in advisory["ranges"]],
        "severity": advisory["severity"],
        "likelihood": advisory["likelihood"],
        "published_day": advisory["published_day"],
        "exploited_day": advisory["exploited_day"],
    }


def _validate_token_changes(
    raw: Any,
    teams: dict[str, dict],
    current_roles: dict[str, str],
    highest_day: int,
    used_tokens_raw: Any,
) -> tuple[list[dict], list[str], set[str]]:
    if type(raw) is not list:
        raise validation_error("state.token_changes must be a list")
    changes = []
    last_day = -1
    for index, item in enumerate(raw):
        field = f"state.token_changes[{index}]"
        require_object(item, _TOKEN_CHANGE_KEYS, field=field)
        role = item["role"]
        if type(role) is not str or role not in ("feed", "scanner", "team"):
            raise validation_error(f"{field}.role must be feed, scanner or team")
        team_id = item["team_id"]
        if role == "team":
            team_id = validate_id(team_id, f"{field}.team_id")
            if team_id not in teams:
                raise validation_error(f"{field}.team_id references unknown team")
        else:
            if team_id is not None:
                raise validation_error(f"{field}.team_id must be null for role {role}")
        old_token = validate_token(item["old_token"], f"{field}.old_token")
        new_token = validate_token(item["new_token"], f"{field}.new_token")
        if old_token == new_token:
            raise validation_error(f"{field} old and new token must differ")
        day = validate_day(item["day"], f"{field}.day")
        if day > highest_day:
            raise validation_error(f"{field}.day exceeds highest_day")
        if day < last_day:
            raise validation_error("state.token_changes days must be nondecreasing")
        last_day = day
        changes.append(
            {
                "role": role,
                "team_id": team_id,
                "old_token": old_token,
                "new_token": new_token,
                "day": day,
            }
        )

    current_targets = {
        "feed": current_roles["feed_token"],
        "scanner": current_roles["scanner_token"],
    }
    for team_id, team in teams.items():
        current_targets[f"team:{team_id}"] = team["token"]

    grouped: dict[str, list[dict]] = {}
    for change in changes:
        target = f"team:{change['team_id']}" if change["role"] == "team" else change["role"]
        grouped.setdefault(target, []).append(change)

    sim: dict[str, str] = {}
    for target, current in current_targets.items():
        seq = grouped.get(target)
        if seq:
            if seq[-1]["new_token"] != current:
                raise validation_error(f"token history for {target} does not match current token")
            sim[target] = seq[0]["old_token"]
        else:
            sim[target] = current

    used_sim: set[str] = set()
    for target, token in sim.items():
        if token in used_sim:
            raise validation_error("token history initial tokens must be unique")
        used_sim.add(token)
    ops_token = current_roles["ops_token"]
    if ops_token in used_sim:
        raise validation_error("token history reuses the ops token")
    used_sim.add(ops_token)

    for change in changes:
        target = f"team:{change['team_id']}" if change["role"] == "team" else change["role"]
        if change["old_token"] != sim[target]:
            raise validation_error(f"token history chain is inconsistent for {target}")
        if change["new_token"] in used_sim:
            raise validation_error("token history reuses a token that was already held")
        sim[target] = change["new_token"]
        used_sim.add(change["new_token"])

    for target, current in current_targets.items():
        if sim[target] != current:
            raise validation_error(f"token history does not end at the current token for {target}")

    if type(used_tokens_raw) is not list:
        raise validation_error("state.used_tokens must be a list")
    used_list = []
    seen_used = set()
    for index, token in enumerate(used_tokens_raw):
        token = validate_token(token, f"state.used_tokens[{index}]")
        if token in seen_used:
            raise validation_error("state.used_tokens must not contain duplicates")
        seen_used.add(token)
        used_list.append(token)
    if used_list != sorted(used_list):
        raise validation_error("state.used_tokens must be sorted")
    if seen_used != used_sim:
        raise validation_error("state.used_tokens does not match the token history")
    return changes, used_list, used_sim


def _validate_error_response(response_body: Any, field: str) -> str:
    require_object(response_body, ("error",), field=field)
    err = response_body["error"]
    require_object(err, ("code", "message"), field=f"{field}.error")
    code = err["code"]
    message = err["message"]
    if type(code) is not str or code == "":
        raise validation_error(f"{field}.error.code must be a non-empty string")
    if type(message) is not str:
        raise validation_error(f"{field}.error.message must be a string")
    return code


def _validate_advisory_response(response_body: Any, field: str) -> dict:
    require_object(response_body, ("advisory",), field=field)
    advisory = response_body["advisory"]
    require_object(advisory, _ADVISORY_STATE_KEYS, field=f"{field}.advisory")
    return advisory


def _validate_idempotency_record(
    caller_key: str,
    scope_key: str,
    record: Any,
    teams: dict[str, dict],
    releases: list[dict],
    advisories: dict[str, dict],
    used_tokens: set[str],
    highest_day: int,
) -> None:
    field = f"state.idempotency[{caller_key!r}][{scope_key!r}]"
    require_object(record, _IDEMPOTENCY_RECORD_KEYS, field=field)
    path = record["path"]
    if type(path) is not str:
        raise validation_error(f"{field}.path must be a string")
    request_body = record["request_body"]
    status = record["status"]
    response_body = record["response_body"]
    if not is_int(status):
        raise validation_error(f"{field}.status must be an integer")
    if type(response_body) is not dict:
        raise validation_error(f"{field}.response_body must be an object")

    exploited_match = _ADVISORY_EXPLOITED_PATH_RE.fullmatch(path)
    if path == "/tokens":
        if caller_key != "ops":
            raise validation_error(f"{field}.path /tokens is only reachable by ops")
        parsed = validate_token_body(request_body)
        allowed_statuses = (200, 404, 409)
        if status not in allowed_statuses:
            raise validation_error(f"{field}.status is invalid for /tokens")
        if status == 200:
            require_object(response_body, ("token",), field=f"{field}.response_body")
            token_obj = response_body["token"]
            if parsed["kind"] == "role":
                require_object(token_obj, ("role", "day"), field=f"{field}.response_body.token")
                if token_obj["role"] != parsed["role"] or token_obj["day"] != parsed["day"]:
                    raise validation_error(f"{field} token response does not match request")
            else:
                require_object(token_obj, ("team_id", "day"), field=f"{field}.response_body.token")
                if token_obj["team_id"] != parsed["team_id"] or token_obj["day"] != parsed["day"]:
                    raise validation_error(f"{field} token response does not match request")
        elif status == 404:
            code = _validate_error_response(response_body, f"{field}.response_body")
            if code != "not_found":
                raise validation_error(f"{field} 404 response code must be not_found")
            if parsed["kind"] != "team" or parsed["team_id"] in teams:
                raise validation_error(f"{field} 404 /tokens record is inconsistent with teams")
        else:
            code = _validate_error_response(response_body, f"{field}.response_body")
            if code not in ("stale_time", "token_taken"):
                raise validation_error(f"{field} 409 response code is invalid for /tokens")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "token_taken":
                if parsed["kind"] == "team" and parsed["team_id"] not in teams:
                    raise validation_error(f"{field} token_taken record has unknown team")
                if parsed["token"] not in used_tokens:
                    raise validation_error(f"{field} token_taken record token is not in used_tokens")
        return

    if path == "/releases":
        if caller_key != "feed":
            raise validation_error(f"{field}.path /releases is only reachable by feed")
        parsed = validate_release_body(request_body)
        if status not in (201, 409):
            raise validation_error(f"{field}.status is invalid for /releases")
        if status == 201:
            require_object(response_body, ("release",), field=f"{field}.response_body")
            rel = response_body["release"]
            require_object(rel, ("package", "version", "day"), field=f"{field}.response_body.release")
            if (
                rel["package"] != parsed["package"]
                or rel["version"] != parsed["version"]
                or rel["day"] != parsed["day"]
            ):
                raise validation_error(f"{field} release response does not match request")
            if not any(
                r["package"] == parsed["package"]
                and r["version"] == parsed["version"]
                and r["day"] == parsed["day"]
                for r in releases
            ):
                raise validation_error(f"{field} release success record has no matching release")
        else:
            code = _validate_error_response(response_body, f"{field}.response_body")
            if code not in ("stale_time", "already_released"):
                raise validation_error(f"{field} 409 response code is invalid for /releases")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "already_released" and not any(
                r["package"] == parsed["package"] and r["version"] == parsed["version"]
                for r in releases
            ):
                raise validation_error(f"{field} already_released record has no matching release")
        return

    if path == "/advisories":
        if caller_key != "feed":
            raise validation_error(f"{field}.path /advisories is only reachable by feed")
        parsed = validate_advisory_body(request_body)
        if status not in (201, 409):
            raise validation_error(f"{field}.status is invalid for /advisories")
        if status == 201:
            advisory = _validate_advisory_response(response_body, f"{field}.response_body")
            if (
                advisory["advisory_id"] != parsed["advisory_id"]
                or advisory["package"] != parsed["package"]
                or advisory["ranges"] != parsed["ranges"]
                or advisory["severity"] != parsed["severity"]
                or advisory["likelihood"] != parsed["likelihood"]
                or advisory["published_day"] != parsed["day"]
                or advisory["exploited_day"] is not None
            ):
                raise validation_error(f"{field} advisory response does not match request")
            current = advisories.get(parsed["advisory_id"])
            if current is None:
                raise validation_error(f"{field} advisory success record has no advisory")
            if (
                current["package"] != parsed["package"]
                or current["ranges"] != parsed["ranges"]
                or current["severity"] != parsed["severity"]
                or current["likelihood"] != parsed["likelihood"]
                or current["published_day"] != parsed["day"]
            ):
                raise validation_error(f"{field} advisory success record disagrees with advisory state")
        else:
            code = _validate_error_response(response_body, f"{field}.response_body")
            if code not in ("stale_time", "already_exists"):
                raise validation_error(f"{field} 409 response code is invalid for /advisories")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "already_exists" and parsed["advisory_id"] not in advisories:
                raise validation_error(f"{field} already_exists record has no matching advisory")
        return

    if exploited_match:
        if caller_key != "feed":
            raise validation_error(f"{field}.path exploited is only reachable by feed")
        path_id = validate_id(exploited_match.group(1), f"{field}.path advisory_id")
        if path_id not in advisories:
            raise validation_error(f"{field}.path references unknown advisory")
        parsed = validate_exploited_body(request_body)
        if status not in (200, 409):
            raise validation_error(f"{field}.status is invalid for exploited")
        if status == 200:
            advisory = _validate_advisory_response(response_body, f"{field}.response_body")
            current = advisories[path_id]
            if current["exploited_day"] != parsed["day"]:
                raise validation_error(f"{field} exploited success record day does not match state")
            if advisory != _advisory_view(current):
                raise validation_error(f"{field} exploited response does not match advisory state")
        else:
            code = _validate_error_response(response_body, f"{field}.response_body")
            if code not in ("stale_time", "already_exploited"):
                raise validation_error(f"{field} 409 response code is invalid for exploited")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "already_exploited" and advisories[path_id]["exploited_day"] is None:
                raise validation_error(f"{field} already_exploited record has no exploited advisory")
        return

    raise validation_error(f"{field}.path is not a supported idempotent endpoint")


def _validate_idempotency(
    raw: Any,
    teams: dict[str, dict],
    releases: list[dict],
    advisories: dict[str, dict],
    token_changes: list[dict],
    used_tokens: set[str],
    highest_day: int,
) -> dict:
    if type(raw) is not dict:
        raise validation_error("state.idempotency must be an object")
    idempotency = {}
    token_success_list = []
    release_success_list = []
    advisory_success_list = []
    exploited_success_list = []

    for caller_key, scope in raw.items():
        if type(caller_key) is not str:
            raise validation_error("state.idempotency caller scope must be a string")
        if caller_key in ("ops", "feed", "scanner"):
            pass
        elif caller_key.startswith("team:"):
            team_id = validate_id(caller_key[len("team:"):], "state.idempotency caller team_id")
            if team_id not in teams:
                raise validation_error("state.idempotency references unknown team scope")
        else:
            raise validation_error("state.idempotency has an invalid caller scope")
        if type(scope) is not dict or len(scope) == 0:
            raise validation_error("state.idempotency caller scopes must be non-empty objects")
        new_scope = {}
        for key, record in scope.items():
            if type(key) is not str or not (1 <= len(key) <= 200):
                raise validation_error("state.idempotency keys must be strings of 1 to 200 characters")
            _validate_idempotency_record(
                caller_key, key, record, teams, releases, advisories, used_tokens, highest_day
            )
            new_scope[key] = record
            path = record["path"]
            body = record["request_body"]
            status = record["status"]
            if path == "/tokens" and status == 200:
                parsed = validate_token_body(body)
                if parsed["kind"] == "role":
                    token_success_list.append((parsed["role"], None, parsed["token"], parsed["day"]))
                else:
                    token_success_list.append(("team", parsed["team_id"], parsed["token"], parsed["day"]))
            elif path == "/releases" and status == 201:
                parsed = validate_release_body(body)
                release_success_list.append((parsed["package"], parsed["version"], parsed["day"]))
            elif path == "/advisories" and status == 201:
                parsed = validate_advisory_body(body)
                advisory_success_list.append(parsed["advisory_id"])
            elif _ADVISORY_EXPLOITED_PATH_RE.fullmatch(path) and status == 200:
                match = _ADVISORY_EXPLOITED_PATH_RE.fullmatch(path)
                exploited_success_list.append(match.group(1))
        idempotency[caller_key] = new_scope

    token_success = set(token_success_list)
    if len(token_success) != len(token_success_list):
        raise validation_error("duplicate token rotation success records")
    change_success = {
        (c["role"], c["team_id"], c["new_token"], c["day"]) for c in token_changes
    }
    if token_success != change_success:
        raise validation_error("token history and idempotency success records disagree")
    release_success = set(release_success_list)
    if len(release_success) != len(release_success_list):
        raise validation_error("duplicate release success records")
    if release_success != {
        (r["package"], r["version"], r["day"]) for r in releases
    }:
        raise validation_error("releases and idempotency success records disagree")
    advisory_success = set(advisory_success_list)
    if len(advisory_success) != len(advisory_success_list):
        raise validation_error("duplicate advisory success records")
    if advisory_success != set(advisories.keys()):
        raise validation_error("advisories and idempotency success records disagree")
    exploited_success = set(exploited_success_list)
    if len(exploited_success) != len(exploited_success_list):
        raise validation_error("duplicate exploited success records")
    if exploited_success != {
        advisory_id for advisory_id, adv in advisories.items() if adv["exploited_day"] is not None
    }:
        raise validation_error("exploited advisories and idempotency success records disagree")
    return idempotency


def validate_state(state: Any) -> dict:
    if type(state) is not dict:
        raise validation_error("state must be an object")
    if set(state.keys()) != set(STATE_KEYS):
        missing = sorted(set(STATE_KEYS) - set(state.keys()))
        extra = sorted(set(state.keys()) - set(STATE_KEYS))
        raise validation_error(f"state has invalid fields (missing={missing}, extra={extra})")

    highest_day = validate_day(state["highest_day"], "state.highest_day")

    token_fields = ("feed_token", "scanner_token", "ops_token")
    role_tokens = {}
    for key in token_fields:
        value = state[key]
        if value is not None:
            role_tokens[key] = validate_token(value, f"state.{key}")
    if role_tokens and len(role_tokens) != 3:
        raise validation_error("state token fields must be all set or all null")
    initialized = len(role_tokens) == 3

    teams_raw = state["teams"]
    if type(teams_raw) is not dict:
        raise validation_error("state.teams must be an object")
    current_tokens = set(role_tokens.values())
    if len(current_tokens) != len(role_tokens):
        raise validation_error("state role tokens must be unique")
    teams = {}
    for team_id, team in teams_raw.items():
        validate_id(team_id, "state.teams key")
        field = f"state.teams[{team_id}]"
        require_object(team, ("team_id", "token"), field=field)
        validate_id(team["team_id"], f"{field}.team_id")
        if team["team_id"] != team_id:
            raise validation_error(f"{field}.team_id must match its map key")
        token = validate_token(team["token"], f"{field}.token")
        if token in current_tokens:
            raise validation_error("state current tokens must be unique")
        current_tokens.add(token)
        teams[team_id] = {"team_id": team_id, "token": token}

    deployments_raw = state["deployments"]
    if type(deployments_raw) is not dict:
        raise validation_error("state.deployments must be an object")
    deployments = {}
    for deployment_id, deployment in deployments_raw.items():
        validate_id(deployment_id, "state.deployments key")
        field = f"state.deployments[{deployment_id}]"
        require_object(deployment, _DEPLOYMENT_STATE_KEYS, field=field)
        validate_id(deployment["deployment_id"], f"{field}.deployment_id")
        if deployment["deployment_id"] != deployment_id:
            raise validation_error(f"{field}.deployment_id must match its map key")
        team_id = validate_id(deployment["team_id"], f"{field}.team_id")
        if team_id not in teams:
            raise validation_error(f"{field}.team_id references unknown team")
        validate_criticality(deployment["criticality"], f"{field}.criticality")
        validate_windows(deployment["windows"], f"{field}.windows")
        if type(deployment["packages"]) is not list or deployment["packages"] != []:
            raise validation_error(f"{field}.packages must be an empty list in this format")
        if deployment["last_scan_day"] is not None:
            raise validation_error(f"{field}.last_scan_day must be null in this format")
        deployments[deployment_id] = deployment

    releases = _validate_releases(state["releases"], highest_day)
    advisories = _validate_advisories(state["advisories"], highest_day)

    for key in ("scans", "changes", "exposures"):
        if type(state[key]) is not list or state[key] != []:
            raise validation_error(f"state.{key} must be an empty list in this format")
    if type(state["plans"]) is not dict or state["plans"] != {}:
        raise validation_error("state.plans must be an empty object in this format")

    if not initialized:
        if highest_day != 0:
            raise validation_error("uninitialized state must have highest_day 0")
        if teams or deployments_raw or releases or advisories:
            raise validation_error("uninitialized state must not contain teams, deployments, releases or advisories")
        if type(state["used_tokens"]) is not list or state["used_tokens"] != []:
            raise validation_error("uninitialized state must have empty used_tokens")
        if type(state["token_changes"]) is not list or state["token_changes"] != []:
            raise validation_error("uninitialized state must have empty token_changes")
        if type(state["idempotency"]) is not dict or state["idempotency"] != {}:
            raise validation_error("uninitialized state must have empty idempotency")
        return state

    token_changes, used_list, used_set = _validate_token_changes(
        state["token_changes"], teams, role_tokens, highest_day, state["used_tokens"]
    )
    max_recorded_day = 0
    for release in releases:
        max_recorded_day = max(max_recorded_day, release["day"])
    for advisory in advisories.values():
        max_recorded_day = max(max_recorded_day, advisory["published_day"])
        if advisory["exploited_day"] is not None:
            max_recorded_day = max(max_recorded_day, advisory["exploited_day"])
    for change in token_changes:
        max_recorded_day = max(max_recorded_day, change["day"])
    if highest_day != max_recorded_day:
        raise validation_error("state.highest_day does not match the highest recorded day")
    idempotency = _validate_idempotency(
        state["idempotency"], teams, releases, advisories, token_changes, used_set, highest_day
    )

    state["token_changes"] = token_changes
    state["idempotency"] = idempotency
    return state


def validate_export_document(doc: Any) -> dict:
    require_object(doc, ("format", "version", "schema", "checksum", "state"))
    if type(doc["format"]) is not str or doc["format"] != FORMAT:
        raise validation_error("unsupported export format")
    if not is_int(doc["version"]) or doc["version"] != VERSION:
        raise validation_error("unsupported export version")
    if type(doc["schema"]) is not str or doc["schema"] != SCHEMA:
        raise validation_error("unsupported export schema")
    checksum = doc["checksum"]
    if type(checksum) is not str or _CHECKSUM_RE.fullmatch(checksum) is None:
        raise validation_error("invalid export checksum")
    expected = _checksum_for(doc["format"], doc["version"], doc["schema"], doc["state"])
    if checksum != expected:
        raise validation_error("export checksum mismatch")
    return validate_state(doc["state"])


class StateStore:
    """Single-process durable state store with a global serialization lock."""

    def __init__(self, data_dir: str) -> None:
        self.data_dir = data_dir
        self.state_path = os.path.join(data_dir, "state.json")
        self.lock = threading.Lock()
        os.makedirs(data_dir, exist_ok=True)
        self.state = self._load()

    def _load(self) -> dict:
        if not os.path.exists(self.state_path):
            return empty_state()
        with open(self.state_path, "rb") as handle:
            raw = handle.read()
        try:
            doc = parse_strict_json(raw)
        except StrictJsonError as exc:
            raise RuntimeError(f"corrupt state file {self.state_path}: {exc}") from exc
        try:
            state = validate_export_document(doc)
        except Exception as exc:
            raise RuntimeError(f"invalid state file {self.state_path}: {exc}") from exc
        return state

    def _write_durable(self, doc: dict) -> None:
        os.makedirs(self.data_dir, exist_ok=True)
        payload = canonical_json(doc)
        temp_path = f"{self.state_path}.tmp.{os.getpid()}.{threading.get_ident()}"
        try:
            with open(temp_path, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, self.state_path)
            dir_fd = os.open(self.data_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except BaseException:
            try:
                if os.path.exists(temp_path):
                    os.unlink(temp_path)
            except OSError:
                pass
            raise

    def _commit_state(self, new_state: dict) -> None:
        doc = make_export_document(new_state)
        self._write_durable(doc)
        self.state = new_state

    def persist(self) -> None:
        """Durably persist the current in-memory state before a response is sent."""
        self._write_durable(make_export_document(self.state))

    def reset(self, body: Any) -> None:
        new_state = validate_reset_body(body)
        self._commit_state(new_state)

    def export_document(self) -> dict:
        return make_export_document(self.state)

    def export_bytes(self) -> bytes:
        return canonical_json(make_export_document(self.state))

    def import_document(self, doc: Any) -> None:
        new_state = validate_export_document(doc)
        self._commit_state(new_state)
