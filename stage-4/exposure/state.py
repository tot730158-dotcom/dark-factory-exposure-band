"""State model, strict export/import validation, and incremental durable storage."""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import uuid
from typing import Any

from .errors import ApiError, validation_error
from .jsonio import StrictJsonError, parse_strict_json
from .requirements import DeploymentRequirementGraph
from .stage2 import STAGE2_FORMAT, convert_stage2_document
from .stage3_legacy import STAGE3_FORMAT, convert_stage3_document
from .stage3_plans import Stage3PlanSelector, plan_rule3_valid
from .timeline import ExposureEngine, parse_ranges as _parse_timeline_ranges, version_in_parsed_ranges
from .stage1 import (
    STAGE1_FORMAT,
    convert_stage1_document,
    legacy_advisory_view,
    legacy_plan_view,
    validate_legacy_advisory_response,
    validate_legacy_release_response,
    validate_stage1_advisory_body,
    validate_stage1_change_body,
    validate_stage1_exploited_body,
    validate_stage1_plan_body,
    validate_stage1_release_body,
    validate_stage1_scan_body,
    validate_stage1_token_body,
)
from .validation import (
    fix_by_offset,
    is_int,
    require_object,
    validate_acceptance_body,
    validate_advisory_body,
    validate_amendment_body,
    validate_change_body,
    validate_criticality,
    validate_day,
    validate_exploited_body,
    validate_freeze_body,
    validate_id,
    validate_int_range,
    validate_package,
    validate_plan_body,
    validate_ranges,
    validate_release_body,
    validate_requires,
    validate_scan_body,
    validate_token,
    validate_token_body,
    validate_windows,
    validate_withdrawal_body,
    validate_yank_body,
)
from .versions import (
    parse_version,
    same_version,
    validate_ecosystem,
    validate_version,
    version_in_ranges,
)

FORMAT = "exposure-stage4-export"
VERSION = 5
SCHEMA = "exposure-stage4-state-v5"

STATE_KEYS = (
    "highest_day",
    "accept_seq",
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
    "amendments",
    "withdrawals",
    "acceptances",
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
    "ecosystem",
    "package",
    "ranges",
    "severity",
    "likelihood",
    "published_day",
    "exploited_day",
    "amended_day",
    "withdrawn_day",
)
_ADVISORY_STATE_KEYS = _ADVISORY_RESPONSE_KEYS + (
    "published_ranges",
    "published_severity",
    "exploited_flag_day",
    "event_seq",
    "accept_seq",
    "exploited_accept_seq",
)
_AMENDMENT_KEYS = (
    "advisory_id",
    "day",
    "ranges",
    "severity",
    "event_seq",
    "accept_seq",
)
_WITHDRAWAL_KEYS = ("advisory_id", "day", "event_seq", "accept_seq")
_ACCEPTANCE_KEYS = ("deployment_id", "advisory_id", "from", "until", "accept_seq")
_SCAN_KEYS = (
    "deployment_id",
    "day",
    "packages",
    "source",
    "event_seq",
    "accept_seq",
)
_CHANGE_KEYS = (
    "deployment_id",
    "day",
    "criticality",
    "windows",
    "previous_criticality",
    "previous_windows",
    "accept_seq",
)
_EXPOSURE_KEYS = (
    "deployment_id",
    "advisory_id",
    "ecosystem",
    "opened_day",
    "fix_by",
    "version",
    "via",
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
    "request_acceptance_count",
)
_IDEMPOTENCY_OPTIONAL_KEYS = (
    "legacy_stage1",
    "legacy_stage2",
    "legacy_stage3",
    "accept_seq",
    "scan_event_seq",
)
_STATE_OPTIONAL_KEYS = ("legacy_stage1_keys", "as_of_floor", "takeover_floor")


def _build_release_catalog(releases: list[dict]) -> dict[tuple[str, str], dict]:
    catalog: dict[tuple[str, str], dict] = {}
    for release in releases:
        ecosystem = release["ecosystem"]
        parsed = parse_version(ecosystem, release["version"])
        catalog.setdefault((ecosystem, release["package"]), {})[parsed] = release
    return catalog


def _find_release(catalog: dict, ecosystem: str, package: str, version: str):
    parsed = parse_version(ecosystem, version)
    return catalog.get((ecosystem, package), {}).get(parsed)


def _yank_day_bounds(yanks: list[dict], day: int) -> tuple[int, int]:
    return _record_day_bounds(yanks, day)


def _record_day_bounds(records: list[dict], day: int) -> tuple[int, int]:
    before = 0
    through = 0
    for record in records:
        if record["day"] < day:
            before += 1
        if record["day"] <= day:
            through += 1
    return before, through


def _freeze_day_bounds(freezes: list[dict], day: int) -> tuple[int, int]:
    return _record_day_bounds(freezes, day)


def _acceptance_day_bounds(acceptances: list[dict], day: int) -> tuple[int, int]:
    before = 0
    through = 0
    for record in acceptances:
        if record["from"] < day:
            before += 1
        if record["from"] <= day:
            through += 1
    return before, through


def _check_record_request_day(
    request_day: int,
    request_highest_day: int,
    stale_refusal: bool,
    field: str,
) -> None:
    if stale_refusal:
        if not (request_day < request_highest_day):
            raise validation_error(
                f"{field} stale_time refusal day is not below its request highest day"
            )
    else:
        if not (request_day >= request_highest_day):
            raise validation_error(
                f"{field} non-stale record day is below its request highest day"
            )

_CHECKSUM_RE = re.compile(r"sha256:[0-9a-f]{64}")
_ADVISORY_EXPLOITED_PATH_RE = re.compile(r"/advisories/([^/]+)/exploited")
_ADVISORY_AMENDMENTS_PATH_RE = re.compile(r"/advisories/([^/]+)/amendments")
_ADVISORY_WITHDRAWAL_PATH_RE = re.compile(r"/advisories/([^/]+)/withdrawal")
_SCAN_PATH_RE = re.compile(r"/deployments/([^/]+)/scans")
_CHANGE_PATH_RE = re.compile(r"/deployments/([^/]+)/changes")


def _record_bundle_max_day(records: list[dict]) -> int:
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


def empty_state() -> dict:
    return {
        "highest_day": 0,
        "accept_seq": 0,
        "feed_token": None,
        "scanner_token": None,
        "ops_token": None,
        "teams": {},
        "deployments": {},
        "used_tokens": [],
        "releases": [],
        "yanks": [],
        "freezes": [],
        "advisories": {},
        "amendments": [],
        "withdrawals": [],
        "acceptances": [],
        "scans": [],
        "changes": [],
        "token_changes": [],
        "exposures": {},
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
        "accept_seq": 0,
        "feed_token": feed_token,
        "scanner_token": scanner_token,
        "ops_token": ops_token,
        "teams": teams,
        "deployments": deployments,
        "used_tokens": sorted(seen_tokens),
        "releases": [],
        "yanks": [],
        "freezes": [],
        "advisories": {},
        "amendments": [],
        "withdrawals": [],
        "acceptances": [],
        "scans": [],
        "changes": [],
        "token_changes": [],
        "exposures": {},
        "plans": {},
        "idempotency": {},
    }


def _validate_releases(raw: Any, highest_day: int) -> list[dict]:
    if type(raw) is not list:
        raise validation_error("state.releases must be a list")
    releases = []
    seen: dict[tuple[str, str], set] = {}
    last_day = -1
    for index, item in enumerate(raw):
        field = f"state.releases[{index}]"
        require_object(
            item,
            ("ecosystem", "package", "version", "day", "requires"),
            field=field,
        )
        ecosystem = validate_ecosystem(item["ecosystem"], f"{field}.ecosystem")
        package = validate_package(item["package"], f"{field}.package")
        version = validate_version(item["version"], ecosystem, f"{field}.version")
        day = validate_day(item["day"], f"{field}.day")
        requires = validate_requires(
            item["requires"], ecosystem, package, f"{field}.requires"
        )
        if day > highest_day:
            raise validation_error(f"{field}.day exceeds highest_day")
        if day < last_day:
            raise validation_error("state.releases days must be nondecreasing")
        last_day = day
        parsed_versions = seen.setdefault((ecosystem, package), set())
        parsed = parse_version(ecosystem, version)
        if parsed in parsed_versions:
            raise validation_error(
                f"duplicate release: {ecosystem} {package} {version}"
            )
        parsed_versions.add(parsed)
        releases.append(
            {
                "ecosystem": ecosystem,
                "package": package,
                "version": version,
                "day": day,
                "requires": requires,
            }
        )
    return releases


def _validate_yanks(
    raw: Any, release_catalog: dict, highest_day: int
) -> list[dict]:
    if type(raw) is not list:
        raise validation_error("state.yanks must be a list")
    yanks = []
    seen: dict[tuple[str, str], set] = {}
    last_day = -1
    for index, item in enumerate(raw):
        field = f"state.yanks[{index}]"
        require_object(item, ("ecosystem", "package", "version", "day"), field=field)
        ecosystem = validate_ecosystem(item["ecosystem"], f"{field}.ecosystem")
        package = validate_package(item["package"], f"{field}.package")
        version = validate_version(item["version"], ecosystem, f"{field}.version")
        day = validate_day(item["day"], f"{field}.day")
        if day > highest_day:
            raise validation_error(f"{field}.day exceeds highest_day")
        if day < last_day:
            raise validation_error("state.yanks days must be nondecreasing")
        last_day = day
        release = _find_release(release_catalog, ecosystem, package, version)
        if release is None:
            raise validation_error(f"{field} references an unreleased package version")
        if release["version"] != version:
            raise validation_error(
                f"{field}.version must be the exact released version text"
            )
        if day < release["day"]:
            raise validation_error(f"{field}.day precedes the release day")
        parsed_versions = seen.setdefault((ecosystem, package), set())
        parsed = parse_version(ecosystem, version)
        if parsed in parsed_versions:
            raise validation_error(
                f"duplicate yank: {ecosystem} {package} {version}"
            )
        parsed_versions.add(parsed)
        yanks.append(
            {
                "ecosystem": ecosystem,
                "package": package,
                "version": version,
                "day": day,
            }
        )
    return yanks


def _validate_freezes(
    raw: Any, deployments: dict[str, dict], highest_day: int
) -> list[dict]:
    if type(raw) is not list:
        raise validation_error("state.freezes must be a list")
    freezes = []
    last_day = -1
    for index, item in enumerate(raw):
        field = f"state.freezes[{index}]"
        require_object(item, ("deployment_id", "from", "until", "day"), field=field)
        deployment_id = validate_id(item["deployment_id"], f"{field}.deployment_id")
        if deployment_id not in deployments:
            raise validation_error(f"{field}.deployment_id references unknown deployment")
        day = validate_day(item["day"], f"{field}.day")
        if day > highest_day:
            raise validation_error(f"{field}.day exceeds highest_day")
        if day < last_day:
            raise validation_error("state.freezes days must be nondecreasing")
        last_day = day
        from_day = validate_day(item["from"], f"{field}.from")
        until_day = validate_day(item["until"], f"{field}.until")
        if from_day < day:
            raise validation_error(f"{field}.from precedes its request day")
        if until_day < from_day:
            raise validation_error(f"{field}.until precedes from")
        freezes.append(
            {
                "deployment_id": deployment_id,
                "from": from_day,
                "until": until_day,
                "day": day,
            }
        )
    return freezes


def _validate_record_accept_seq(value: Any, field: str, allow_zero: bool = True) -> int:
    if not is_int(value) or (value < 0 if allow_zero else value < 1):
        if allow_zero:
            raise validation_error(f"{field} must be an integer >= 0")
        raise validation_error(f"{field} must be an integer >= 1")
    return value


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
        ecosystem = validate_ecosystem(item["ecosystem"], f"{field}.ecosystem")
        package = validate_package(item["package"], f"{field}.package")
        ranges = validate_ranges(item["ranges"], ecosystem, f"{field}.ranges")
        severity = validate_int_range(item["severity"], 0, 100, f"{field}.severity")
        published_ranges = validate_ranges(
            item["published_ranges"], ecosystem, f"{field}.published_ranges"
        )
        published_severity = validate_int_range(
            item["published_severity"], 0, 100, f"{field}.published_severity"
        )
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
        exploited_flag_day = item["exploited_flag_day"]
        if exploited_day is None:
            if exploited_flag_day is not None:
                raise validation_error(
                    f"{field}.exploited_flag_day must be null when exploited_day is null"
                )
        else:
            if exploited_flag_day is None:
                raise validation_error(
                    f"{field}.exploited_flag_day is required when exploited_day is set"
                )
            exploited_flag_day = validate_day(
                exploited_flag_day, f"{field}.exploited_flag_day"
            )
            if exploited_flag_day > highest_day:
                raise validation_error(
                    f"{field}.exploited_flag_day exceeds highest_day"
                )
            if exploited_flag_day < published_day:
                raise validation_error(
                    f"{field}.exploited_flag_day precedes published_day"
                )
            if exploited_day > exploited_flag_day:
                raise validation_error(
                    f"{field}.exploited_day exceeds exploited_flag_day"
                )
        amended_day = item["amended_day"]
        if amended_day is not None:
            amended_day = validate_day(amended_day, f"{field}.amended_day")
            if amended_day < published_day:
                raise validation_error(f"{field}.amended_day precedes published_day")
            if amended_day > highest_day:
                raise validation_error(f"{field}.amended_day exceeds highest_day")
        withdrawn_day = item["withdrawn_day"]
        if withdrawn_day is not None:
            withdrawn_day = validate_day(withdrawn_day, f"{field}.withdrawn_day")
            if withdrawn_day < published_day:
                raise validation_error(f"{field}.withdrawn_day precedes published_day")
            if withdrawn_day > highest_day:
                raise validation_error(f"{field}.withdrawn_day exceeds highest_day")
            if amended_day is not None and withdrawn_day < amended_day:
                raise validation_error(
                    f"{field}.withdrawn_day precedes its last amendment"
                )
        event_seq = item["event_seq"]
        if not is_int(event_seq) or event_seq < 1:
            raise validation_error(f"{field}.event_seq must be an integer >= 1")
        accept_seq = _validate_record_accept_seq(
            item["accept_seq"], f"{field}.accept_seq"
        )
        exploited_accept_seq = item["exploited_accept_seq"]
        if exploited_day is None:
            if exploited_accept_seq is not None:
                raise validation_error(
                    f"{field}.exploited_accept_seq must be null when exploited_day is null"
                )
        else:
            exploited_accept_seq = _validate_record_accept_seq(
                exploited_accept_seq, f"{field}.exploited_accept_seq"
            )
        advisories[advisory_id] = {
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": package,
            "ranges": ranges,
            "severity": severity,
            "likelihood": likelihood,
            "published_day": published_day,
            "exploited_day": exploited_day,
            "amended_day": amended_day,
            "withdrawn_day": withdrawn_day,
            "published_ranges": published_ranges,
            "published_severity": published_severity,
            "exploited_flag_day": exploited_flag_day,
            "event_seq": event_seq,
            "accept_seq": accept_seq,
            "exploited_accept_seq": exploited_accept_seq,
        }
    return advisories


def _validate_amendments(
    raw: Any, advisories: dict[str, dict], highest_day: int
) -> list[dict]:
    if type(raw) is not list:
        raise validation_error("state.amendments must be a list")
    amendments = []
    last_day = -1
    seen_sequences = set()
    for index, item in enumerate(raw):
        field = f"state.amendments[{index}]"
        require_object(item, _AMENDMENT_KEYS, field=field)
        advisory_id = validate_id(item["advisory_id"], f"{field}.advisory_id")
        advisory = advisories.get(advisory_id)
        if advisory is None:
            raise validation_error(f"{field}.advisory_id references unknown advisory")
        day = validate_day(item["day"], f"{field}.day")
        if day > highest_day:
            raise validation_error(f"{field}.day exceeds highest_day")
        if day < advisory["published_day"]:
            raise validation_error(f"{field}.day precedes advisory publication")
        if day < last_day:
            raise validation_error("state.amendments days must be nondecreasing")
        last_day = day
        ranges = validate_ranges(
            item["ranges"], advisory["ecosystem"], f"{field}.ranges"
        )
        severity = validate_int_range(item["severity"], 0, 100, f"{field}.severity")
        event_seq = item["event_seq"]
        if not is_int(event_seq) or event_seq < 1:
            raise validation_error(f"{field}.event_seq must be an integer >= 1")
        if event_seq in seen_sequences:
            raise validation_error("amendment event_seq values must be unique")
        seen_sequences.add(event_seq)
        accept_seq = _validate_record_accept_seq(
            item["accept_seq"], f"{field}.accept_seq", allow_zero=False
        )
        amendments.append(
            {
                "advisory_id": advisory_id,
                "day": day,
                "ranges": ranges,
                "severity": severity,
                "event_seq": event_seq,
                "accept_seq": accept_seq,
            }
        )
    return amendments


def _validate_withdrawals(
    raw: Any, advisories: dict[str, dict], highest_day: int
) -> list[dict]:
    if type(raw) is not list:
        raise validation_error("state.withdrawals must be a list")
    withdrawals = []
    last_day = -1
    seen_sequences = set()
    seen_advisories = set()
    for index, item in enumerate(raw):
        field = f"state.withdrawals[{index}]"
        require_object(item, _WITHDRAWAL_KEYS, field=field)
        advisory_id = validate_id(item["advisory_id"], f"{field}.advisory_id")
        advisory = advisories.get(advisory_id)
        if advisory is None:
            raise validation_error(f"{field}.advisory_id references unknown advisory")
        if advisory_id in seen_advisories:
            raise validation_error(f"{field} duplicates a withdrawal for its advisory")
        seen_advisories.add(advisory_id)
        day = validate_day(item["day"], f"{field}.day")
        if day > highest_day:
            raise validation_error(f"{field}.day exceeds highest_day")
        if day < advisory["published_day"]:
            raise validation_error(f"{field}.day precedes advisory publication")
        if day < last_day:
            raise validation_error("state.withdrawals days must be nondecreasing")
        last_day = day
        event_seq = item["event_seq"]
        if not is_int(event_seq) or event_seq < 1:
            raise validation_error(f"{field}.event_seq must be an integer >= 1")
        if event_seq in seen_sequences:
            raise validation_error("withdrawal event_seq values must be unique")
        seen_sequences.add(event_seq)
        accept_seq = _validate_record_accept_seq(
            item["accept_seq"], f"{field}.accept_seq", allow_zero=False
        )
        withdrawals.append(
            {
                "advisory_id": advisory_id,
                "day": day,
                "event_seq": event_seq,
                "accept_seq": accept_seq,
            }
        )
    return withdrawals


def _validate_advisory_history(
    advisories: dict[str, dict],
    amendments: list[dict],
    withdrawals: list[dict],
) -> None:
    by_advisory: dict[str, list[tuple[int, str, Any]]] = {
        advisory_id: [] for advisory_id in advisories
    }
    for amendment in amendments:
        by_advisory[amendment["advisory_id"]].append(
            (amendment["event_seq"], "amendment", amendment)
        )
    for withdrawal in withdrawals:
        by_advisory[withdrawal["advisory_id"]].append(
            (withdrawal["event_seq"], "withdrawal", withdrawal)
        )
    for advisory_id, advisory in advisories.items():
        events = by_advisory[advisory_id]
        pub_seq = advisory["event_seq"]
        amendment_events = [
            event for event in events if event[1] == "amendment"
        ]
        withdrawal_events = [
            event for event in events if event[1] == "withdrawal"
        ]
        for seq, _kind, _rec in amendment_events + withdrawal_events:
            if seq <= pub_seq:
                raise validation_error(
                    f"state advisory {advisory_id} has amendment or withdrawal before publication"
                )
        if len(withdrawal_events) > 1:
            raise validation_error(
                f"state advisory {advisory_id} has multiple withdrawals"
            )
        last_amendment = None
        if amendment_events:
            amendment_events.sort(key=lambda event: event[0])
            last_amendment = amendment_events[-1][2]
        if withdrawal_events:
            withdrawal_event = withdrawal_events[0]
            if last_amendment is not None and withdrawal_event[0] < last_amendment["event_seq"]:
                raise validation_error(
                    f"state advisory {advisory_id} is amended after its withdrawal"
                )
        expected_ranges = advisory["published_ranges"]
        expected_severity = advisory["published_severity"]
        if last_amendment is not None:
            expected_ranges = last_amendment["ranges"]
            expected_severity = last_amendment["severity"]
        if (
            advisory["ranges"] != expected_ranges
            or advisory["severity"] != expected_severity
        ):
            raise validation_error(
                f"state advisory {advisory_id} current values do not match its history"
            )
        expected_amended = (
            last_amendment["day"] if last_amendment is not None else None
        )
        if advisory["amended_day"] != expected_amended:
            raise validation_error(
                f"state advisory {advisory_id} amended_day does not match its amendments"
            )
        expected_withdrawn = (
            withdrawal_events[0][2]["day"] if withdrawal_events else None
        )
        if advisory["withdrawn_day"] != expected_withdrawn:
            raise validation_error(
                f"state advisory {advisory_id} withdrawn_day does not match its withdrawal"
            )


def _advisory_view(advisory: dict) -> dict:
    return {
        "advisory_id": advisory["advisory_id"],
        "ecosystem": advisory["ecosystem"],
        "package": advisory["package"],
        "ranges": [dict(rng) for rng in advisory["ranges"]],
        "severity": advisory["severity"],
        "likelihood": advisory["likelihood"],
        "published_day": advisory["published_day"],
        "exploited_day": advisory["exploited_day"],
        "amended_day": advisory["amended_day"],
        "withdrawn_day": advisory["withdrawn_day"],
    }


def _validate_package_list(
    raw: Any,
    field: str,
    release_catalog: dict,
    require_sorted: bool = True,
) -> list[dict]:
    if type(raw) is not list:
        raise validation_error(f"{field} must be a list")
    packages = []
    seen = set()
    for index, item in enumerate(raw):
        sub = f"{field}[{index}]"
        require_object(item, ("ecosystem", "package", "version"), field=sub)
        ecosystem = validate_ecosystem(item["ecosystem"], f"{sub}.ecosystem")
        package = validate_package(item["package"], f"{sub}.package")
        version = validate_version(item["version"], ecosystem, f"{sub}.version")
        if (ecosystem, package) in seen:
            raise validation_error(
                f"{field} has duplicate package {ecosystem} {package}"
            )
        seen.add((ecosystem, package))
        if _find_release(release_catalog, ecosystem, package, version) is None:
            raise validation_error(f"{sub} references an unreleased package version")
        packages.append(
            {"ecosystem": ecosystem, "package": package, "version": version}
        )
    if require_sorted:
        ordering = [(item["ecosystem"], item["package"]) for item in packages]
        if ordering != sorted(ordering):
            raise validation_error(f"{field} must be sorted by ecosystem and package")
    return packages


def _validate_deployments(
    raw: Any,
    teams: dict[str, dict],
    release_catalog: dict,
    highest_day: int,
) -> dict[str, dict]:
    if type(raw) is not dict:
        raise validation_error("state.deployments must be an object")
    deployments = {}
    for deployment_id, item in raw.items():
        validate_id(deployment_id, "state.deployments key")
        field = f"state.deployments[{deployment_id}]"
        require_object(item, _DEPLOYMENT_STATE_KEYS, field=field)
        if validate_id(item["deployment_id"], f"{field}.deployment_id") != deployment_id:
            raise validation_error(f"{field}.deployment_id must match its map key")
        team_id = validate_id(item["team_id"], f"{field}.team_id")
        if team_id not in teams:
            raise validation_error(f"{field}.team_id references unknown team")
        criticality = validate_criticality(item["criticality"], f"{field}.criticality")
        windows = validate_windows(item["windows"], f"{field}.windows")
        packages = _validate_package_list(
            item["packages"], f"{field}.packages", release_catalog, require_sorted=True
        )
        last_scan_day = item["last_scan_day"]
        if last_scan_day is not None:
            last_scan_day = validate_day(last_scan_day, f"{field}.last_scan_day")
            if last_scan_day > highest_day:
                raise validation_error(f"{field}.last_scan_day exceeds highest_day")
        if last_scan_day is None and packages:
            raise validation_error(f"{field} has packages but null last_scan_day")
        if last_scan_day is not None:
            for package_item in packages:
                release = _find_release(
                    release_catalog,
                    package_item["ecosystem"],
                    package_item["package"],
                    package_item["version"],
                )
                if release is None:
                    raise validation_error(
                        f"{field}.packages references an unreleased package version"
                    )
                if release["day"] > last_scan_day:
                    raise validation_error(
                        f"{field}.packages references a version released after the latest scan"
                    )
        deployments[deployment_id] = {
            "deployment_id": deployment_id,
            "team_id": team_id,
            "criticality": criticality,
            "windows": windows,
            "packages": packages,
            "last_scan_day": last_scan_day,
        }
    return deployments


def _validate_scans(
    raw: Any,
    deployments: dict[str, dict],
    release_catalog: dict,
    highest_day: int,
    takeover_floor: int = 0,
) -> list[dict]:
    if type(raw) is not list:
        raise validation_error("state.scans must be a list")
    scans = []
    per_deployment: dict[str, list[dict]] = {
        deployment_id: [] for deployment_id in deployments
    }
    last_event_seq = 0
    for index, item in enumerate(raw):
        field = f"state.scans[{index}]"
        require_object(item, _SCAN_KEYS, field=field)
        deployment_id = validate_id(item["deployment_id"], f"{field}.deployment_id")
        if deployment_id not in deployments:
            raise validation_error(f"{field}.deployment_id references unknown deployment")
        day = validate_day(item["day"], f"{field}.day")
        if day > highest_day:
            raise validation_error(f"{field}.day exceeds highest_day")
        event_seq = item["event_seq"]
        if not is_int(event_seq) or event_seq < 1:
            raise validation_error(f"{field}.event_seq must be an integer >= 1")
        if event_seq <= last_event_seq:
            raise validation_error("state.scans event_seq must be strictly increasing")
        last_event_seq = event_seq
        packages = _validate_package_list(
            item["packages"], f"{field}.packages", release_catalog, require_sorted=True
        )
        for package_item in packages:
            release = _find_release(
                release_catalog,
                package_item["ecosystem"],
                package_item["package"],
                package_item["version"],
            )
            if release is None:
                raise validation_error(
                    f"{field}.packages references an unreleased package version"
                )
            if release["day"] > day:
                raise validation_error(
                    f"{field}.packages references a version released after the scan day"
                )
        source = item["source"]
        if type(source) is not str or source != "direct":
            raise validation_error(f"{field}.source must be 'direct' in this format")
        accept_seq = _validate_record_accept_seq(
            item["accept_seq"], f"{field}.accept_seq"
        )
        if accept_seq > 0 and day < takeover_floor:
            raise validation_error(
                f"{field}.day precedes the stage-3 takeover floor"
            )
        record = {
            "deployment_id": deployment_id,
            "day": day,
            "packages": packages,
            "source": source,
            "event_seq": event_seq,
            "accept_seq": accept_seq,
        }
        scans.append(record)
        per_deployment[deployment_id].append(record)

    for deployment_id, deployment in deployments.items():
        dep_scans = per_deployment[deployment_id]
        if not dep_scans:
            if deployment["last_scan_day"] is not None:
                raise validation_error(
                    f"deployment {deployment_id} has last_scan_day without a scan record"
                )
            if deployment["packages"]:
                raise validation_error(
                    f"deployment {deployment_id} has packages without a scan record"
                )
            continue
        latest = max(dep_scans, key=lambda scan: (scan["day"], scan["event_seq"]))
        highest_scan_day = max(scan["day"] for scan in dep_scans)
        if deployment["last_scan_day"] != highest_scan_day:
            raise validation_error(
                f"deployment {deployment_id} last_scan_day does not match its latest scan"
            )
        if deployment["packages"] != latest["packages"]:
            raise validation_error(
                f"deployment {deployment_id} packages do not match its latest scan"
            )
    return scans


def _validate_changes(
    raw: Any,
    deployments: dict[str, dict],
    highest_day: int,
) -> list[dict]:
    if type(raw) is not list:
        raise validation_error("state.changes must be a list")
    changes = []
    latest: dict[str, dict] = {}
    previous_by_deployment: dict[str, tuple[int, list[int]]] = {}
    last_day = -1
    for index, item in enumerate(raw):
        field = f"state.changes[{index}]"
        require_object(item, _CHANGE_KEYS, field=field)
        deployment_id = validate_id(item["deployment_id"], f"{field}.deployment_id")
        if deployment_id not in deployments:
            raise validation_error(f"{field}.deployment_id references unknown deployment")
        day = validate_day(item["day"], f"{field}.day")
        if day > highest_day:
            raise validation_error(f"{field}.day exceeds highest_day")
        if day < last_day:
            raise validation_error("state.changes days must be nondecreasing")
        last_day = day
        criticality = validate_criticality(item["criticality"], f"{field}.criticality")
        windows = validate_windows(item["windows"], f"{field}.windows")
        previous_criticality = validate_criticality(
            item["previous_criticality"], f"{field}.previous_criticality"
        )
        previous_windows = validate_windows(
            item["previous_windows"], f"{field}.previous_windows"
        )
        accept_seq = _validate_record_accept_seq(
            item["accept_seq"], f"{field}.accept_seq"
        )
        record = {
            "deployment_id": deployment_id,
            "day": day,
            "criticality": criticality,
            "windows": windows,
            "previous_criticality": previous_criticality,
            "previous_windows": previous_windows,
            "accept_seq": accept_seq,
        }
        previous = previous_by_deployment.get(deployment_id)
        if previous is not None and previous != (previous_criticality, previous_windows):
            raise validation_error(
                f"{field} previous values do not match the deployment's previous change"
            )
        previous_by_deployment[deployment_id] = (criticality, windows)
        changes.append(record)
        latest[deployment_id] = record

    for deployment_id, deployment in deployments.items():
        latest_change = latest.get(deployment_id)
        if latest_change is not None:
            if (
                deployment["criticality"] != latest_change["criticality"]
                or deployment["windows"] != latest_change["windows"]
            ):
                raise validation_error(
                    f"deployment {deployment_id} values do not match its latest change record"
                )
    return changes


def _validate_acceptances(
    raw: Any,
    deployments: dict[str, dict],
    advisories: dict[str, dict],
    highest_day: int,
) -> list[dict]:
    if type(raw) is not list:
        raise validation_error("state.acceptances must be a list")
    acceptances = []
    last_from = -1
    seen_sequences = set()
    for index, item in enumerate(raw):
        field = f"state.acceptances[{index}]"
        require_object(item, _ACCEPTANCE_KEYS, field=field)
        deployment_id = validate_id(item["deployment_id"], f"{field}.deployment_id")
        if deployment_id not in deployments:
            raise validation_error(
                f"{field}.deployment_id references unknown deployment"
            )
        advisory_id = validate_id(item["advisory_id"], f"{field}.advisory_id")
        if advisory_id not in advisories:
            raise validation_error(f"{field}.advisory_id references unknown advisory")
        from_day = validate_day(item["from"], f"{field}.from")
        if from_day > highest_day:
            raise validation_error(f"{field}.from exceeds highest_day")
        until_day = validate_day(item["until"], f"{field}.until")
        if until_day < from_day:
            raise validation_error(f"{field}.until precedes from")
        if from_day < last_from:
            raise validation_error("state.acceptances days must be nondecreasing")
        last_from = from_day
        accept_seq = _validate_record_accept_seq(
            item["accept_seq"], f"{field}.accept_seq", allow_zero=False
        )
        if accept_seq in seen_sequences:
            raise validation_error("acceptance accept_seq values must be unique")
        if acceptances and accept_seq <= acceptances[-1]["accept_seq"]:
            raise validation_error(
                "state.acceptances accept_seq values must be strictly increasing"
            )
        seen_sequences.add(accept_seq)
        acceptances.append(
            {
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "from": from_day,
                "until": until_day,
                "accept_seq": accept_seq,
            }
        )
    return acceptances


def _parse_ranges(ranges: list[dict], ecosystem: str) -> tuple:
    parsed = []
    for rng in ranges:
        intro = (
            None
            if rng["introduced"] is None
            else parse_version(ecosystem, rng["introduced"])
        )
        fixed = (
            None
            if rng["fixed"] is None
            else parse_version(ecosystem, rng["fixed"])
        )
        parsed.append((intro, fixed))
    return tuple(parsed)


def _parsed_version_in_ranges(version_text: str, parsed_ranges: tuple, ecosystem: str) -> bool:
    v = parse_version(ecosystem, version_text)
    for intro, fixed in parsed_ranges:
        if (intro is None or v >= intro) and (fixed is None or v < fixed):
            return True
    return False


def _advisory_snapshot_at(
    advisories: dict[str, dict],
    amendments: list[dict],
    withdrawals: list[dict],
    cutoff: int,
) -> dict[str, dict]:
    snapshot: dict[str, dict] = {}
    for advisory_id, advisory in advisories.items():
        if advisory["event_seq"] > cutoff:
            continue
        ranges = advisory["published_ranges"]
        severity = advisory["published_severity"]
        best_seq = advisory["event_seq"]
        for amendment in amendments:
            if (
                amendment["advisory_id"] == advisory_id
                and amendment["event_seq"] <= cutoff
                and amendment["event_seq"] > best_seq
            ):
                best_seq = amendment["event_seq"]
                ranges = amendment["ranges"]
                severity = amendment["severity"]
        copy = dict(advisory)
        copy["ranges"] = [dict(rng) for rng in ranges]
        copy["severity"] = severity
        snapshot[advisory_id] = copy
    return snapshot


def _simulate_open_exposures(
    deployments: dict[str, dict],
    advisories: dict[str, dict],
    scans: list[dict],
    releases: list[dict],
    amendments: list[dict] | None = None,
    withdrawals: list[dict] | None = None,
    max_event_seq: int | None = None,
    compute_via: bool = True,
) -> dict[str, dict]:
    engine = ExposureEngine(
        deployments,
        advisories,
        scans,
        releases,
        amendments or [],
        withdrawals or [],
        cutoff_event_seq=max_event_seq,
    )
    engine.process_all()
    return engine.snapshot_exposures(compute_via=compute_via)


def _validate_event_timeline(
    advisories: dict[str, dict],
    scans: list[dict],
    amendments: list[dict],
    withdrawals: list[dict],
) -> None:
    events = []
    for advisory in advisories.values():
        events.append(
            (
                advisory["event_seq"],
                advisory["published_day"],
                "advisory",
                advisory["accept_seq"],
            )
        )
    for scan in scans:
        events.append((scan["event_seq"], scan["day"], "scan", scan["accept_seq"]))
    for amendment in amendments:
        events.append(
            (
                amendment["event_seq"],
                amendment["day"],
                "amendment",
                amendment["accept_seq"],
            )
        )
    for withdrawal in withdrawals:
        events.append(
            (
                withdrawal["event_seq"],
                withdrawal["day"],
                "withdrawal",
                withdrawal["accept_seq"],
            )
        )
    events.sort(key=lambda item: item[0])
    expected_seq = 1
    last_non_scan_day = -1
    seen_native_accept = False
    last_event_accept = 0
    for event_seq, day, kind, accept_seq in events:
        if event_seq != expected_seq:
            if event_seq < expected_seq:
                raise validation_error("scan/advisory event_seq values must be unique")
            raise validation_error("scan/advisory event_seq values must be contiguous from 1")
        expected_seq += 1
        if kind != "scan":
            if day < last_non_scan_day:
                raise validation_error(
                    "advisory/amendment/withdrawal event days must be nondecreasing by event_seq"
                )
            last_non_scan_day = day
        if accept_seq == 0:
            if seen_native_accept:
                raise validation_error(
                    "legacy exposure event appears after native acceptance context"
                )
        else:
            if accept_seq <= last_event_accept:
                raise validation_error(
                    "exposure event accept_seq conflicts with event_seq ordering"
                )
            seen_native_accept = True
            last_event_accept = accept_seq


def _validate_exposures(
    raw: Any,
    deployments: dict[str, dict],
    advisories: dict[str, dict],
    scans: list[dict],
    releases: list[dict],
    amendments: list[dict],
    withdrawals: list[dict],
    highest_day: int,
) -> dict[str, dict]:
    if type(raw) is list:
        if raw == []:
            raw = {}
        else:
            raise validation_error("state.exposures must be an object")
    if type(raw) is not dict:
        raise validation_error("state.exposures must be an object")
    expected = _simulate_open_exposures(
        deployments, advisories, scans, releases, amendments, withdrawals
    )
    if set(raw.keys()) != set(expected.keys()):
        raise validation_error("state.exposures does not match open exposure history")
    exposures: dict[str, dict] = {}
    for key, item in raw.items():
        field = f"state.exposures[{key}]"
        require_object(item, _EXPOSURE_KEYS, field=field)
        deployment_id = validate_id(item["deployment_id"], f"{field}.deployment_id")
        advisory_id = validate_id(item["advisory_id"], f"{field}.advisory_id")
        ecosystem = validate_ecosystem(item["ecosystem"], f"{field}.ecosystem")
        version = validate_version(item["version"], ecosystem, f"{field}.version")
        opened_day = validate_day(item["opened_day"], f"{field}.opened_day")
        fix_by = validate_day(item["fix_by"], f"{field}.fix_by")
        raw_via = item["via"]
        if type(raw_via) is not list:
            raise validation_error(f"{field}.via must be a list")
        via = []
        seen_via = set()
        for index, name in enumerate(raw_via):
            package_name = validate_package(
                name, f"{field}.via[{index}]"
            )
            if package_name in seen_via:
                raise validation_error(f"{field}.via must not repeat packages")
            seen_via.add(package_name)
            via.append(package_name)
        if via != sorted(via):
            raise validation_error(f"{field}.via must be in package order")
        if opened_day > highest_day:
            raise validation_error(f"{field}.opened_day exceeds highest_day")
        exp = expected[key]
        if key != f"{deployment_id}/{advisory_id}":
            raise validation_error(f"{field} key does not match deployment_id/advisory_id")
        if (
            deployment_id != exp["deployment_id"]
            or advisory_id != exp["advisory_id"]
            or ecosystem != exp["ecosystem"]
            or version != exp["version"]
            or opened_day != exp["opened_day"]
            or fix_by != exp["fix_by"]
            or via != exp["via"]
        ):
            raise validation_error(f"{field} does not match exposure history")
        exposures[key] = {
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "opened_day": opened_day,
            "fix_by": fix_by,
            "version": version,
            "via": via,
        }
    return exposures


def _validate_plans(
    raw: Any,
    deployments: dict[str, dict],
    release_catalog: dict,
    scans: list[dict],
    changes: list[dict],
    highest_day: int,
) -> dict[str, dict]:
    if type(raw) is not dict:
        raise validation_error("state.plans must be an object")
    plans: dict[str, dict] = {}
    state_cache: dict[str, tuple[list[list[int]], list[dict]]] = {}

    def deployment_states_at(deployment_id: str, day: int):
        cache_key = f"{deployment_id}/{day}"
        cached = state_cache.get(cache_key)
        if cached is not None:
            return cached
        dep_changes = [c for c in changes if c["deployment_id"] == deployment_id]
        if dep_changes:
            windows = list(dep_changes[0]["previous_windows"])
        else:
            windows = list(deployments[deployment_id]["windows"])
        for change in dep_changes:
            if change["day"] < day:
                windows = list(change["windows"])
        possible_windows = [windows]
        for change in dep_changes:
            if change["day"] == day:
                possible_windows.append(list(change["windows"]))

        dep_scans = [s for s in scans if s["deployment_id"] == deployment_id and s["day"] <= day]
        possible_packages: list[dict[tuple[str, str], str]] = [{}]
        for scan in dep_scans:
            possible_packages.append(
                {
                    (item["ecosystem"], item["package"]): item["version"]
                    for item in scan["packages"]
                }
            )
        result = (possible_windows, possible_packages)
        state_cache[cache_key] = result
        return result

    for key, item in raw.items():
        if type(key) is not str or re.fullmatch(r"0|[1-9][0-9]*", key) is None:
            raise validation_error("state.plans keys must be canonical non-negative day strings")
        try:
            key_day = int(key)
        except ValueError as exc:
            raise validation_error("state.plans key is out of range") from exc
        field = f"state.plans[{key}]"
        require_object(item, _PLAN_KEYS, field=field)
        day = validate_day(item["day"], f"{field}.day")
        if day != key_day:
            raise validation_error(f"{field}.day must match its map key")
        if day > highest_day:
            raise validation_error(f"{field}.day exceeds highest_day")
        slots = validate_int_range(item["slots"], 0, 1000, f"{field}.slots")
        raw_upgrades = item["upgrades"]
        if type(raw_upgrades) is not list:
            raise validation_error(f"{field}.upgrades must be a list")
        upgrades = []
        seen_pairs = set()
        slot_keys = set()
        slot_count = 0
        for index, upgrade in enumerate(raw_upgrades):
            sub = f"{field}.upgrades[{index}]"
            require_object(upgrade, _PLAN_UPGRADE_KEYS, field=sub)
            deployment_id = validate_id(upgrade["deployment_id"], f"{sub}.deployment_id")
            if deployment_id not in deployments:
                raise validation_error(f"{sub}.deployment_id references unknown deployment")
            ecosystem = validate_ecosystem(upgrade["ecosystem"], f"{sub}.ecosystem")
            package = validate_package(upgrade["package"], f"{sub}.package")
            version = validate_version(upgrade["version"], ecosystem, f"{sub}.version")
            release = _find_release(release_catalog, ecosystem, package, version)
            if release is None:
                raise validation_error(f"{sub} references an unreleased package version")
            if release["version"] != version:
                raise validation_error(
                    f"{sub} version must be the exact released version text"
                )
            if release["day"] > day:
                raise validation_error(f"{sub} uses a version released after the plan day")
            pair = (deployment_id, ecosystem, package)
            if pair in seen_pairs:
                raise validation_error(f"{sub} duplicates a deployment/package upgrade")
            seen_pairs.add(pair)
            possible_windows, possible_packages = deployment_states_at(deployment_id, day)
            if not any((day % 7) in windows for windows in possible_windows):
                raise validation_error(f"{sub} deployment windows do not include plan day")
            target = parse_version(ecosystem, version)
            eligible = False
            for packages in possible_packages:
                running = packages.get((ecosystem, package))
                if (
                    running is not None
                    and parse_version(ecosystem, running) < target
                ):
                    eligible = True
                    break
            if not eligible:
                raise validation_error(
                    f"{sub} is not a newer version of a package the deployment ran on the plan day"
                )
            upgrades.append(
                {
                    "deployment_id": deployment_id,
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": version,
                }
            )
            if ecosystem == "plain":
                slot_count += 1
            else:
                slot_key = (ecosystem, package, target)
                if slot_key not in slot_keys:
                    slot_keys.add(slot_key)
                    slot_count += 1
            if slot_count > slots:
                raise validation_error(f"{field}.upgrades take more than slots slots")
        plans[key] = {"day": day, "slots": slots, "upgrades": upgrades}
    return plans


def _validate_plan_policies(
    plans: dict[str, dict],
    contexts: dict[
        str, tuple[int, int, int, int, int, int, tuple[str, ...]]
    ],
    deployments: dict[str, dict],
    releases: list[dict],
    advisories: dict[str, dict],
    scans: list[dict],
    amendments: list[dict],
    withdrawals: list[dict],
    acceptances: list[dict],
    changes: list[dict],
    yanks: list[dict],
    freezes: list[dict],
    final_exposures: dict[str, dict] | None = None,
) -> None:
    max_event_seq = len(scans) + len(advisories) + len(amendments) + len(withdrawals)
    release_index_by_key: dict[tuple, int] = {}
    for index, release in enumerate(releases):
        release_index_by_key[
            (
                release["ecosystem"],
                release["package"],
                parse_version(release["ecosystem"], release["version"]),
            )
        ] = index
    scan_release_max_by_seq: dict[int, int] = {}
    for scan in scans:
        scan_max = -1
        for package_item in scan["packages"]:
            release_key = (
                package_item["ecosystem"],
                package_item["package"],
                parse_version(package_item["ecosystem"], package_item["version"]),
            )
            release_index = release_index_by_key.get(release_key)
            if release_index is None:
                raise validation_error("scan package release is missing from release history")
            if release_index > scan_max:
                scan_max = release_index
        scan_release_max_by_seq[scan["event_seq"]] = scan_max
    scan_prefix_release_max = [-1] * (max_event_seq + 1)
    running_max = -1
    for event_seq_value in range(1, max_event_seq + 1):
        candidate = scan_release_max_by_seq.get(event_seq_value, -1)
        if candidate > running_max:
            running_max = candidate
        scan_prefix_release_max[event_seq_value] = running_max
    yank_prefix_release_max: list[int] = []
    running_max = -1
    for yank in yanks:
        release_key = (
            yank["ecosystem"],
            yank["package"],
            parse_version(yank["ecosystem"], yank["version"]),
        )
        release_index = release_index_by_key.get(release_key)
        if release_index is None:
            raise validation_error("yank release is missing from release history")
        if release_index > running_max:
            running_max = release_index
        yank_prefix_release_max.append(running_max)
    first_change_by_dep: dict[str, dict] = {}
    for change in changes:
        first_change_by_dep.setdefault(change["deployment_id"], change)
    release_requires_prefix = [0]
    requires_running = 0
    for release in releases:
        if release.get("requires"):
            requires_running += 1
        release_requires_prefix.append(requires_running)
    exposure_sim_cache: dict[int, dict] = {}
    selector_cache: dict[tuple, tuple] = {}

    for key, plan in plans.items():
        context = contexts.get(key)
        if context is None:
            raise validation_error(f"plan {key} has no success idempotency record")
        (
            event_seq,
            release_count,
            change_count,
            yank_count,
            freeze_count,
            acceptance_count,
            exploited_context,
        ) = context
        if event_seq > max_event_seq:
            raise validation_error(f"plan {key} event_seq context exceeds event history")
        if release_count > len(releases):
            raise validation_error(f"plan {key} release context exceeds release history")
        if change_count > len(changes):
            raise validation_error(f"plan {key} change context exceeds change history")
        if yank_count > len(yanks):
            raise validation_error(f"plan {key} yank context exceeds yank history")
        if freeze_count > len(freezes):
            raise validation_error(f"plan {key} freeze context exceeds freeze history")
        if acceptance_count > len(acceptances):
            raise validation_error(
                f"plan {key} acceptance context exceeds acceptance history"
            )
        day = plan["day"]
        for advisory in advisories.values():
            if advisory["published_day"] < day and advisory["event_seq"] > event_seq:
                raise validation_error(
                    f"plan {key} event_seq context conflicts with event day ordering"
                )
            if advisory["published_day"] > day and advisory["event_seq"] <= event_seq:
                raise validation_error(
                    f"plan {key} event_seq context conflicts with event day ordering"
                )
        for amendment in amendments:
            if amendment["day"] < day and amendment["event_seq"] > event_seq:
                raise validation_error(
                    f"plan {key} event_seq context conflicts with event day ordering"
                )
            if amendment["day"] > day and amendment["event_seq"] <= event_seq:
                raise validation_error(
                    f"plan {key} event_seq context conflicts with event day ordering"
                )
        for withdrawal in withdrawals:
            if withdrawal["day"] < day and withdrawal["event_seq"] > event_seq:
                raise validation_error(
                    f"plan {key} event_seq context conflicts with event day ordering"
                )
            if withdrawal["day"] > day and withdrawal["event_seq"] <= event_seq:
                raise validation_error(
                    f"plan {key} event_seq context conflicts with event day ordering"
                )
        for scan in scans:
            if scan["day"] > day and scan["event_seq"] <= event_seq:
                raise validation_error(
                    f"plan {key} event_seq context conflicts with event day ordering"
                )
        releases_before = sum(1 for release in releases if release["day"] < day)
        releases_through = sum(1 for release in releases if release["day"] <= day)
        if not (releases_before <= release_count <= releases_through):
            raise validation_error(
                f"plan {key} release context conflicts with release day ordering"
            )
        changes_before = sum(1 for change in changes if change["day"] < day)
        changes_through = sum(1 for change in changes if change["day"] <= day)
        if not (changes_before <= change_count <= changes_through):
            raise validation_error(
                f"plan {key} change context conflicts with change day ordering"
            )
        yanks_before = sum(1 for yank in yanks if yank["day"] < day)
        yanks_through = sum(1 for yank in yanks if yank["day"] <= day)
        if not (yanks_before <= yank_count <= yanks_through):
            raise validation_error(
                f"plan {key} yank context conflicts with yank day ordering"
            )
        freezes_before = sum(1 for freeze in freezes if freeze["day"] < day)
        freezes_through = sum(1 for freeze in freezes if freeze["day"] <= day)
        if not (freezes_before <= freeze_count <= freezes_through):
            raise validation_error(
                f"plan {key} freeze context conflicts with freeze day ordering"
            )
        acceptances_before = sum(
            1 for acceptance in acceptances if acceptance["from"] < day
        )
        acceptances_through = sum(
            1 for acceptance in acceptances if acceptance["from"] <= day
        )
        if not (acceptances_before <= acceptance_count <= acceptances_through):
            raise validation_error(
                f"plan {key} acceptance context conflicts with acceptance day ordering"
            )
        frozen_at_acceptance = {
            freeze["deployment_id"]
            for freeze in freezes[:freeze_count]
            if freeze["from"] <= day <= freeze["until"]
        }
        for upgrade in plan["upgrades"]:
            if upgrade["deployment_id"] in frozen_at_acceptance:
                raise validation_error(
                    f"plan {key} upgrades a deployment frozen on the plan day"
                )
        required_exploited = {
            advisory_id
            for advisory_id, advisory in advisories.items()
            if advisory["exploited_flag_day"] is not None
            and advisory["exploited_flag_day"] < day
        }
        allowed_exploited = {
            advisory_id
            for advisory_id, advisory in advisories.items()
            if advisory["exploited_flag_day"] is not None
            and advisory["exploited_flag_day"] <= day
        }
        exploited_set = set(exploited_context)
        if not (required_exploited <= exploited_set <= allowed_exploited):
            raise validation_error(
                f"plan {key} exploited context conflicts with exploit day ordering"
            )
        if scan_prefix_release_max[event_seq] >= release_count:
            raise validation_error(
                f"plan {key} event context requires a same-day release accepted after the plan context"
            )
        if yank_count > 0 and yank_prefix_release_max[yank_count - 1] >= release_count:
            raise validation_error(
                f"plan {key} yank context requires a same-day release accepted after the plan context"
            )
        for advisory_id in exploited_set:
            advisory = advisories.get(advisory_id)
            if advisory is None:
                raise validation_error(
                    f"plan {key} exploited context references an unknown advisory"
                )
            if (
                advisory["published_day"] == day
                and advisory["event_seq"] > event_seq
            ):
                raise validation_error(
                    f"plan {key} exploited context conflicts with same-day advisory publication context"
                )
        if plan["slots"] == 0:
            if plan["upgrades"] != []:
                raise validation_error(
                    f"plan {key} upgrades do not match deterministic policy and rule 4"
                )
            continue
        accepted_at_plan = {
            (acceptance["deployment_id"], acceptance["advisory_id"])
            for acceptance in acceptances[:acceptance_count]
            if acceptance["from"] <= day <= acceptance["until"]
        }
        cache_key = (
            event_seq,
            release_count,
            change_count,
            yank_count,
            tuple(sorted(accepted_at_plan)),
            tuple(sorted(exploited_set)),
        )
        prepared = selector_cache.get(cache_key)
        if prepared is None:
            if event_seq == max_event_seq and final_exposures is not None:
                exposures_at_plan = final_exposures
            else:
                exposures_at_plan = exposure_sim_cache.get(event_seq)
                if exposures_at_plan is None:
                    exposures_at_plan = _simulate_open_exposures(
                        deployments,
                        advisories,
                        scans,
                        releases,
                        amendments,
                        withdrawals,
                        max_event_seq=event_seq,
                        compute_via=False,
                    )
                    exposure_sim_cache[event_seq] = exposures_at_plan
            latest_scan_by_dep: dict[str, dict] = {}
            for scan in scans:
                if scan["event_seq"] <= event_seq:
                    deployment_id = scan["deployment_id"]
                    current_scan = latest_scan_by_dep.get(deployment_id)
                    if current_scan is None or (
                        scan["day"],
                        scan["event_seq"],
                    ) > (current_scan["day"], current_scan["event_seq"]):
                        latest_scan_by_dep[deployment_id] = scan
            packages_by_dep: dict[str, list[dict]] = {
                deployment_id: (
                    [dict(item) for item in latest_scan_by_dep[deployment_id]["packages"]]
                    if deployment_id in latest_scan_by_dep
                    else []
                )
                for deployment_id in deployments
            }
            releases_available = releases[:release_count]
            yanks_available = yanks[:yank_count]
            changes_available = changes[:change_count]
            changes_by_dep: dict[str, list[dict]] = {}
            for change in changes_available:
                changes_by_dep.setdefault(change["deployment_id"], []).append(change)
            deployment_values: dict[str, tuple[int, list[int]]] = {}
            for deployment_id, deployment in deployments.items():
                first_change = first_change_by_dep.get(deployment_id)
                if first_change is not None:
                    criticality = first_change["previous_criticality"]
                    windows = list(first_change["previous_windows"])
                else:
                    criticality = deployment["criticality"]
                    windows = list(deployment["windows"])
                for change in changes_by_dep.get(deployment_id, []):
                    if change["day"] <= day:
                        criticality = change["criticality"]
                        windows = list(change["windows"])
                deployment_values[deployment_id] = (criticality, windows)
            advisories_at_plan = _advisory_snapshot_at(
                advisories, amendments, withdrawals, event_seq
            )
            plan_exposures = [
                exposure
                for exposure in exposures_at_plan.values()
                if (exposure["deployment_id"], exposure["advisory_id"])
                not in accepted_at_plan
            ]
            selector = Stage3PlanSelector(
                plan_exposures,
                packages_by_dep,
                deployment_values,
                advisories_at_plan,
                releases_available,
                exploited_set,
                yanks_available,
            )
            prepared = (
                selector,
                packages_by_dep,
                deployment_values,
                releases_available,
                yanks_available,
            )
            selector_cache[cache_key] = prepared
        (
            selector,
            packages_by_dep,
            deployment_values,
            releases_available,
            yanks_available,
        ) = prepared
        if release_requires_prefix[release_count] and not plan_rule3_valid(
            day,
            plan["slots"],
            plan["upgrades"],
            packages_by_dep,
            deployment_values,
            releases_available,
            yanks_available,
            frozen_at_acceptance,
        ):
            raise validation_error(
                f"plan {key} upgrades violate rule 3"
            )
        expected = selector.select(day, plan["slots"], frozen_at_acceptance)
        if plan["upgrades"] != expected:
            raise validation_error(
                f"plan {key} upgrades do not match deterministic policy and rule 4"
            )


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


_ERROR_MESSAGES = {
    "stale_time": "day is lower than the highest accepted day",
    "already_released": "package version is already released",
    "already_exists": "advisory already exists",
    "already_exploited": "advisory is already flagged as exploited",
    "token_taken": "token has already been held by a caller",
    "already_planned": "a plan already exists for this day",
    "already_yanked": "release is already yanked",
    "withdrawn": "advisory is withdrawn",
    "before_publication": "since is earlier than the advisory's published_day",
    "not_exposed": "deployment has no open exposure to advisory",
}


def _expected_error_message(path: str, code: str) -> str | None:
    if code == "not_found":
        if path == "/tokens":
            return "team not found"
        return "deployment not found"
    if code == "unknown_release":
        if path == "/yanks":
            return "yank lists a version that has not been released"
        return "scan lists a package version that has not been released"
    return _ERROR_MESSAGES.get(code)


def _validate_error_response(response_body: Any, field: str, path: str) -> str:
    require_object(response_body, ("error",), field=field)
    err = response_body["error"]
    require_object(err, ("code", "message"), field=f"{field}.error")
    code = err["code"]
    message = err["message"]
    if type(code) is not str or code == "":
        raise validation_error(f"{field}.error.code must be a non-empty string")
    if type(message) is not str:
        raise validation_error(f"{field}.error.message must be a string")
    expected_message = _expected_error_message(path, code)
    if expected_message is not None and message != expected_message:
        raise validation_error(f"{field}.error.message does not match the refusal code")
    return code


def _validate_advisory_response(
    response_body: Any, field: str, legacy_shape: bool = False
) -> dict:
    require_object(response_body, ("advisory",), field=field)
    advisory = response_body["advisory"]
    if legacy_shape:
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
            ),
            field=f"{field}.advisory",
        )
    else:
        require_object(advisory, _ADVISORY_RESPONSE_KEYS, field=f"{field}.advisory")
    advisory_id = validate_id(advisory["advisory_id"], f"{field}.advisory.advisory_id")
    ecosystem = validate_ecosystem(advisory["ecosystem"], f"{field}.advisory.ecosystem")
    package = validate_package(advisory["package"], f"{field}.advisory.package")
    ranges = validate_ranges(advisory["ranges"], ecosystem, f"{field}.advisory.ranges")
    severity = validate_int_range(advisory["severity"], 0, 100, f"{field}.advisory.severity")
    likelihood = validate_int_range(advisory["likelihood"], 0, 1000, f"{field}.advisory.likelihood")
    published_day = validate_day(advisory["published_day"], f"{field}.advisory.published_day")
    exploited_day = advisory["exploited_day"]
    if exploited_day is not None:
        exploited_day = validate_day(exploited_day, f"{field}.advisory.exploited_day")
    amended_day = None
    withdrawn_day = None
    if not legacy_shape:
        amended_day = advisory["amended_day"]
        if amended_day is not None:
            amended_day = validate_day(amended_day, f"{field}.advisory.amended_day")
        withdrawn_day = advisory["withdrawn_day"]
        if withdrawn_day is not None:
            withdrawn_day = validate_day(withdrawn_day, f"{field}.advisory.withdrawn_day")
    return {
        "advisory_id": advisory_id,
        "ecosystem": ecosystem,
        "package": package,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "published_day": published_day,
        "exploited_day": exploited_day,
        "amended_day": amended_day,
        "withdrawn_day": withdrawn_day,
    }


def _validate_release_response(
    response_body: Any, field: str, allow_missing_requires: bool = False
) -> dict:
    require_object(response_body, ("release",), field=field)
    rel = response_body["release"]
    if allow_missing_requires:
        require_object(
            rel,
            ("ecosystem", "package", "version", "day"),
            ("requires",),
            field=f"{field}.release",
        )
    else:
        require_object(
            rel,
            ("ecosystem", "package", "version", "day", "requires"),
            field=f"{field}.release",
        )
    ecosystem = validate_ecosystem(rel["ecosystem"], f"{field}.release.ecosystem")
    package = validate_package(rel["package"], f"{field}.release.package")
    version = validate_version(rel["version"], ecosystem, f"{field}.release.version")
    day = validate_day(rel["day"], f"{field}.release.day")
    if allow_missing_requires and "requires" not in rel:
        requires = []
    else:
        requires = validate_requires(
            rel["requires"], ecosystem, package, f"{field}.release.requires"
        )
    return {
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "day": day,
        "requires": requires,
    }


def _validate_plan_response(response_body: Any, field: str) -> dict:
    require_object(response_body, ("plan",), field=field)
    plan = response_body["plan"]
    require_object(plan, ("day", "slots", "upgrades"), field=f"{field}.plan")
    day = validate_day(plan["day"], f"{field}.plan.day")
    slots = validate_int_range(plan["slots"], 0, 1000, f"{field}.plan.slots")
    raw_upgrades = plan["upgrades"]
    if type(raw_upgrades) is not list:
        raise validation_error(f"{field}.plan.upgrades must be a list")
    upgrades = []
    for index, upgrade in enumerate(raw_upgrades):
        sub = f"{field}.plan.upgrades[{index}]"
        require_object(
            upgrade,
            ("deployment_id", "ecosystem", "package", "version"),
            field=sub,
        )
        upgrades.append(
            {
                "deployment_id": validate_id(
                    upgrade["deployment_id"], f"{sub}.deployment_id"
                ),
                "ecosystem": validate_ecosystem(
                    upgrade["ecosystem"], f"{sub}.ecosystem"
                ),
                "package": validate_package(upgrade["package"], f"{sub}.package"),
                "version": validate_version(
                    upgrade["version"],
                    upgrade["ecosystem"],
                    f"{sub}.version",
                ),
            }
        )
    return {"day": day, "slots": slots, "upgrades": upgrades}


def _validate_deployment_response(
    response_body: Any,
    field: str,
    deployment_id: str,
    deployments: dict[str, dict],
    release_catalog: dict,
    highest_day: int,
) -> tuple[dict, list[dict], int | None]:
    require_object(response_body, ("deployment",), field=field)
    view = response_body["deployment"]
    require_object(
        view,
        ("deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"),
        field=f"{field}.deployment",
    )
    if validate_id(view["deployment_id"], f"{field}.deployment.deployment_id") != deployment_id:
        raise validation_error(f"{field} deployment_id does not match path")
    team_id = validate_id(view["team_id"], f"{field}.deployment.team_id")
    if team_id != deployments[deployment_id]["team_id"]:
        raise validation_error(f"{field} team_id does not match deployment")
    validate_criticality(view["criticality"], f"{field}.deployment.criticality")
    validate_windows(view["windows"], f"{field}.deployment.windows")
    packages = _validate_package_list(
        view["packages"], f"{field}.deployment.packages", release_catalog, require_sorted=True
    )
    last_scan_day = view["last_scan_day"]
    if last_scan_day is not None:
        last_scan_day = validate_day(last_scan_day, f"{field}.deployment.last_scan_day")
        if last_scan_day > highest_day:
            raise validation_error(f"{field}.deployment.last_scan_day exceeds highest_day")
    if last_scan_day is None and packages:
        raise validation_error(f"{field}.deployment has packages with null last_scan_day")
    return view, packages, last_scan_day


def _validate_scan_response_history(
    view: dict,
    packages: list[dict],
    last_scan_day: int | None,
    day: int,
    deployment_id: str,
    deployments: dict[str, dict],
    changes: list[dict],
) -> None:
    dep_changes = [c for c in changes if c["deployment_id"] == deployment_id]
    response_values = (view["criticality"], tuple(view["windows"]))
    if dep_changes:
        initial = (
            dep_changes[0]["previous_criticality"],
            tuple(dep_changes[0]["previous_windows"]),
        )
    else:
        current = deployments[deployment_id]
        initial = (current["criticality"], tuple(current["windows"]))
    earlier = [c for c in dep_changes if c["day"] < day]
    same_day = [c for c in dep_changes if c["day"] == day]
    if earlier:
        baseline = (earlier[-1]["criticality"], tuple(earlier[-1]["windows"]))
    else:
        baseline = initial
    allowed = {baseline}
    for change in same_day:
        allowed.add((change["criticality"], tuple(change["windows"])))
    if response_values not in allowed:
        raise validation_error("scan response deployment values do not match change history")


def _validate_change_response_history(
    packages: list[dict],
    last_scan_day: int | None,
    day: int,
    deployment_id: str,
    scans: list[dict],
    accepted_scans: list[dict] | None = None,
) -> None:
    if accepted_scans is not None:
        dep_scans = [
            scan for scan in accepted_scans if scan["deployment_id"] == deployment_id
        ]
        if not dep_scans:
            expected_packages: list[dict] = []
            expected_last = None
        else:
            latest = max(
                dep_scans, key=lambda scan: (scan["day"], scan["event_seq"])
            )
            expected_packages = latest["packages"]
            expected_last = max(scan["day"] for scan in dep_scans)
        if last_scan_day != expected_last:
            raise validation_error(
                "change response last_scan_day does not match accepted scan history"
            )
        if packages != expected_packages:
            raise validation_error(
                "change response packages do not match accepted scan history"
            )
        return
    dep_scans = [scan for scan in scans if scan["deployment_id"] == deployment_id]
    if last_scan_day is None:
        if packages:
            raise validation_error("change response has packages with null last_scan_day")
        if any(scan["day"] < day for scan in dep_scans):
            raise validation_error("change response last_scan_day is inconsistent with scan history")
        return
    if last_scan_day > day:
        raise validation_error("change response last_scan_day exceeds change day")
    between = [
        scan for scan in dep_scans if last_scan_day < scan["day"] < day
    ]
    if between:
        raise validation_error("change response last_scan_day skips an intervening scan")
    same_day_scans = [scan for scan in dep_scans if scan["day"] == last_scan_day]
    if not same_day_scans:
        raise validation_error("change response last_scan_day has no matching scan")
    if last_scan_day < day:
        if same_day_scans[-1]["packages"] != packages:
            raise validation_error("change response packages do not match its latest scan")
    else:
        if not any(scan["packages"] == packages for scan in same_day_scans):
            raise validation_error("change response packages do not match any scan that day")


def _deployment_allowed_values(
    deployment_id: str,
    deployments: dict[str, dict],
    changes: list[dict],
    max_day: int,
) -> set:
    dep_changes = [
        change for change in changes if change["deployment_id"] == deployment_id
    ]
    if dep_changes:
        initial = (
            dep_changes[0]["previous_criticality"],
            tuple(dep_changes[0]["previous_windows"]),
        )
    else:
        current = deployments[deployment_id]
        initial = (current["criticality"], tuple(current["windows"]))
    allowed = {initial}
    for change in dep_changes:
        if change["day"] > max_day:
            continue
        allowed.add((change["criticality"], tuple(change["windows"])))
    return allowed


def _validate_legacy_deployment_response(
    response_body: Any,
    field: str,
    deployment_id: str,
    deployments: dict[str, dict],
    release_catalog: dict,
    highest_day: int,
) -> tuple[dict, list[dict], list[dict], int | None]:
    require_object(response_body, ("deployment",), field=field)
    view = response_body["deployment"]
    require_object(
        view,
        (
            "deployment_id",
            "team_id",
            "criticality",
            "windows",
            "packages",
            "last_scan_day",
        ),
        field=f"{field}.deployment",
    )
    if validate_id(view["deployment_id"], f"{field}.deployment.deployment_id") != deployment_id:
        raise validation_error(f"{field} deployment_id does not match path")
    team_id = validate_id(view["team_id"], f"{field}.deployment.team_id")
    if team_id != deployments[deployment_id]["team_id"]:
        raise validation_error(f"{field} team_id does not match deployment")
    validate_criticality(view["criticality"], f"{field}.deployment.criticality")
    validate_windows(view["windows"], f"{field}.deployment.windows")
    raw_packages = view["packages"]
    if type(raw_packages) is not list:
        raise validation_error(f"{field}.deployment.packages must be a list")
    legacy_packages = []
    converted_packages = []
    seen = set()
    for index, item in enumerate(raw_packages):
        sub = f"{field}.deployment.packages[{index}]"
        require_object(item, ("package", "version"), field=sub)
        package = validate_package(item["package"], f"{sub}.package")
        version = validate_version(item["version"], "plain", f"{sub}.version")
        if package in seen:
            raise validation_error(
                f"{field}.deployment.packages has duplicate package {package}"
            )
        seen.add(package)
        if _find_release(release_catalog, "plain", package, version) is None:
            raise validation_error(
                f"{sub} references an unreleased package version"
            )
        legacy_packages.append({"package": package, "version": version})
        converted_packages.append(
            {"ecosystem": "plain", "package": package, "version": version}
        )
    ordering = [item["package"] for item in legacy_packages]
    if ordering != sorted(ordering):
        raise validation_error(
            f"{field}.deployment.packages must be sorted by package"
        )
    last_scan_day = view["last_scan_day"]
    if last_scan_day is not None:
        last_scan_day = validate_day(
            last_scan_day, f"{field}.deployment.last_scan_day"
        )
        if last_scan_day > highest_day:
            raise validation_error(
                f"{field}.deployment.last_scan_day exceeds highest_day"
            )
    if last_scan_day is None and legacy_packages:
        raise validation_error(
            f"{field}.deployment has packages with null last_scan_day"
        )
    return view, legacy_packages, converted_packages, last_scan_day


def _validate_legacy_plan_response(response_body: Any, field: str) -> dict:
    require_object(response_body, ("plan",), field=field)
    plan = response_body["plan"]
    require_object(plan, ("day", "slots", "upgrades"), field=f"{field}.plan")
    day = validate_day(plan["day"], f"{field}.plan.day")
    slots = validate_int_range(plan["slots"], 0, 1000, f"{field}.plan.slots")
    raw_upgrades = plan["upgrades"]
    if type(raw_upgrades) is not list:
        raise validation_error(f"{field}.plan.upgrades must be a list")
    upgrades = []
    for index, upgrade in enumerate(raw_upgrades):
        sub = f"{field}.plan.upgrades[{index}]"
        require_object(
            upgrade, ("deployment_id", "package", "version"), field=sub
        )
        upgrades.append(
            {
                "deployment_id": validate_id(
                    upgrade["deployment_id"], f"{sub}.deployment_id"
                ),
                "package": validate_package(upgrade["package"], f"{sub}.package"),
                "version": validate_version(
                    upgrade["version"], "plain", f"{sub}.version"
                ),
            }
        )
    return {"day": day, "slots": slots, "upgrades": upgrades}


def _validate_legacy_idempotency_record(
    field: str,
    caller_key: str,
    path: str,
    request_body: Any,
    status: int,
    response_body: Any,
    unreleased_pairs: list,
    plan_event_seq: int,
    plan_release_count: int,
    plan_change_count: int,
    plan_exploited: Any,
    request_highest_day: int,
    teams: dict[str, dict],
    deployments: dict[str, dict],
    release_catalog: dict,
    releases: list[dict],
    advisories: dict[str, dict],
    scans: list[dict],
    changes: list[dict],
    plans: dict[str, dict],
    used_tokens: set[str],
    highest_day: int,
) -> None:
    exploited_match = _ADVISORY_EXPLOITED_PATH_RE.fullmatch(path)
    scan_match = _SCAN_PATH_RE.fullmatch(path)
    change_match = _CHANGE_PATH_RE.fullmatch(path)

    if path == "/tokens":
        if caller_key != "ops":
            raise validation_error(f"{field}.path /tokens is only reachable by ops")
        parsed = validate_stage1_token_body(request_body)
        if status not in (200, 404, 409):
            raise validation_error(f"{field}.status is invalid for /tokens")
        if status == 200:
            require_object(response_body, ("token",), field=f"{field}.response_body")
            token_obj = response_body["token"]
            if parsed["kind"] == "role":
                require_object(
                    token_obj, ("role", "day"), field=f"{field}.response_body.token"
                )
                if (
                    type(token_obj["role"]) is not str
                    or token_obj["role"] != parsed["role"]
                ):
                    raise validation_error(
                        f"{field} token response does not match request"
                    )
                if (
                    validate_day(
                        token_obj["day"], f"{field}.response_body.token.day"
                    )
                    != parsed["day"]
                ):
                    raise validation_error(
                        f"{field} token response does not match request"
                    )
            else:
                require_object(
                    token_obj,
                    ("team_id", "day"),
                    field=f"{field}.response_body.token",
                )
                if (
                    validate_id(
                        token_obj["team_id"],
                        f"{field}.response_body.token.team_id",
                    )
                    != parsed["team_id"]
                ):
                    raise validation_error(
                        f"{field} token response does not match request"
                    )
                if (
                    validate_day(
                        token_obj["day"], f"{field}.response_body.token.day"
                    )
                    != parsed["day"]
                ):
                    raise validation_error(
                        f"{field} token response does not match request"
                    )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        elif status == 404:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code != "not_found":
                raise validation_error(f"{field} 404 response code must be not_found")
            if parsed["kind"] != "team" or parsed["team_id"] in teams:
                raise validation_error(
                    f"{field} 404 /tokens record is inconsistent with teams"
                )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "token_taken"):
                raise validation_error(f"{field} 409 response code is invalid for /tokens")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(
                    f"{field} stale_time refusal day is not below highest_day"
                )
            if code == "token_taken":
                if parsed["kind"] == "team" and parsed["team_id"] not in teams:
                    raise validation_error(
                        f"{field} token_taken record has unknown team"
                    )
                if parsed["token"] not in used_tokens:
                    raise validation_error(
                        f"{field} token_taken record token is not in used_tokens"
                    )
            _check_record_request_day(
                parsed["day"], request_highest_day, code == "stale_time", field
            )
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for /tokens")
        return

    if path == "/releases":
        if caller_key != "feed":
            raise validation_error(f"{field}.path /releases is only reachable by feed")
        parsed = validate_stage1_release_body(request_body)
        if status not in (201, 409):
            raise validation_error(f"{field}.status is invalid for /releases")
        if status == 201:
            rel = validate_legacy_release_response(
                response_body, f"{field}.response_body"
            )
            if (
                rel["package"] != parsed["package"]
                or rel["version"] != parsed["version"]
                or rel["day"] != parsed["day"]
            ):
                raise validation_error(f"{field} release response does not match request")
            matching_release = _find_release(
                release_catalog, "plain", parsed["package"], parsed["version"]
            )
            if (
                matching_release is None
                or matching_release["version"] != parsed["version"]
                or matching_release["day"] != parsed["day"]
            ):
                raise validation_error(
                    f"{field} release success record has no matching release"
                )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "already_released"):
                raise validation_error(f"{field} 409 response code is invalid for /releases")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(
                    f"{field} stale_time refusal day is not below highest_day"
                )
            if code == "already_released" and _find_release(
                release_catalog,
                "plain",
                parsed["package"],
                parsed["version"],
            ) is None:
                raise validation_error(
                    f"{field} already_released record has no matching release"
                )
            _check_record_request_day(
                parsed["day"], request_highest_day, code == "stale_time", field
            )
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for /releases")
        return

    if path == "/advisories":
        if caller_key != "feed":
            raise validation_error(f"{field}.path /advisories is only reachable by feed")
        parsed = validate_stage1_advisory_body(request_body)
        if status not in (201, 409):
            raise validation_error(f"{field}.status is invalid for /advisories")
        if status == 201:
            advisory = validate_legacy_advisory_response(
                response_body, f"{field}.response_body"
            )
            if (
                advisory["advisory_id"] != parsed["advisory_id"]
                or advisory["package"] != parsed["package"]
                or advisory["ranges"] != parsed["ranges"]
                or advisory["severity"] != parsed["severity"]
                or advisory["likelihood"] != parsed["likelihood"]
                or advisory["published_day"] != parsed["day"]
                or advisory["exploited_day"] is not None
            ):
                raise validation_error(
                    f"{field} advisory response does not match request"
                )
            current = advisories.get(parsed["advisory_id"])
            if current is None:
                raise validation_error(
                    f"{field} advisory success record has no advisory"
                )
            if (
                current["ecosystem"] != "plain"
                or current["package"] != parsed["package"]
                or current["ranges"] != parsed["ranges"]
                or current["severity"] != parsed["severity"]
                or current["likelihood"] != parsed["likelihood"]
                or current["published_day"] != parsed["day"]
            ):
                raise validation_error(
                    f"{field} advisory success record disagrees with advisory state"
                )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "already_exists"):
                raise validation_error(f"{field} 409 response code is invalid for /advisories")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(
                    f"{field} stale_time refusal day is not below highest_day"
                )
            if code == "already_exists" and parsed["advisory_id"] not in advisories:
                raise validation_error(
                    f"{field} already_exists record has no matching advisory"
                )
            _check_record_request_day(
                parsed["day"], request_highest_day, code == "stale_time", field
            )
        if unreleased_pairs:
            raise validation_error(
                f"{field}.unreleased_pairs must be empty for /advisories"
            )
        return

    if exploited_match:
        if caller_key != "feed":
            raise validation_error(f"{field}.path exploited is only reachable by feed")
        path_id = validate_id(exploited_match.group(1), f"{field}.path advisory_id")
        if path_id not in advisories:
            raise validation_error(f"{field}.path references unknown advisory")
        parsed = validate_stage1_exploited_body(request_body)
        if status not in (200, 409):
            raise validation_error(f"{field}.status is invalid for exploited")
        if status == 200:
            advisory = validate_legacy_advisory_response(
                response_body, f"{field}.response_body"
            )
            current = advisories[path_id]
            if current["exploited_day"] != parsed["day"]:
                raise validation_error(
                    f"{field} exploited success record day does not match state"
                )
            if advisory != legacy_advisory_view(current):
                raise validation_error(
                    f"{field} exploited response does not match advisory state"
                )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "already_exploited"):
                raise validation_error(f"{field} 409 response code is invalid for exploited")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(
                    f"{field} stale_time refusal day is not below highest_day"
                )
            if (
                code == "already_exploited"
                and advisories[path_id]["exploited_day"] is None
            ):
                raise validation_error(
                    f"{field} already_exploited record has no exploited advisory"
                )
            _check_record_request_day(
                parsed["day"], request_highest_day, code == "stale_time", field
            )
        if unreleased_pairs:
            raise validation_error(
                f"{field}.unreleased_pairs must be empty for exploited"
            )
        return

    if scan_match:
        if caller_key != "scanner":
            raise validation_error(f"{field}.path scans is only reachable by scanner")
        deployment_id = validate_id(scan_match.group(1), f"{field}.path deployment_id")
        if deployment_id not in deployments:
            raise validation_error(f"{field}.path references unknown deployment")
        parsed = validate_stage1_scan_body(request_body)
        if status not in (200, 409):
            raise validation_error(f"{field}.status is invalid for scans")
        if status == 200:
            view, legacy_packages, converted_packages, last_scan_day = (
                _validate_legacy_deployment_response(
                    response_body,
                    f"{field}.response_body",
                    deployment_id,
                    deployments,
                    release_catalog,
                    highest_day,
                )
            )
            expected_packages = sorted(
                parsed["packages"], key=lambda item: item["package"]
            )
            if legacy_packages != expected_packages:
                raise validation_error(
                    f"{field} scan response packages do not match request"
                )
            if last_scan_day != parsed["day"]:
                raise validation_error(
                    f"{field} scan response last_scan_day does not match request"
                )
            _validate_scan_response_history(
                view,
                converted_packages,
                last_scan_day,
                parsed["day"],
                deployment_id,
                deployments,
                changes,
            )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
            if unreleased_pairs:
                raise validation_error(
                    f"{field}.unreleased_pairs must be empty for successful scans"
                )
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "unknown_release"):
                raise validation_error(f"{field} 409 response code is invalid for scans")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(
                    f"{field} stale_time refusal day is not below highest_day"
                )
            _check_record_request_day(
                parsed["day"], request_highest_day, code == "stale_time", field
            )
            if code == "stale_time":
                if unreleased_pairs:
                    raise validation_error(
                        f"{field}.unreleased_pairs must be empty for stale_time"
                    )
            else:
                if not unreleased_pairs:
                    raise validation_error(
                        f"{field} unknown_release refusal needs unreleased_pairs"
                    )
                request_map = {
                    item["package"]: item["version"] for item in parsed["packages"]
                }
                seen_unreleased = set()
                for index, pair in enumerate(unreleased_pairs):
                    sub = f"{field}.unreleased_pairs[{index}]"
                    require_object(
                        pair, ("ecosystem", "package", "version"), field=sub
                    )
                    eco = validate_ecosystem(pair["ecosystem"], f"{sub}.ecosystem")
                    pkg = validate_package(pair["package"], f"{sub}.package")
                    ver = validate_version(pair["version"], eco, f"{sub}.version")
                    if eco != "plain":
                        raise validation_error(
                            f"{sub} legacy unreleased pair must be plain"
                        )
                    if pkg in seen_unreleased:
                        raise validation_error(
                            f"{field}.unreleased_pairs has duplicate package"
                        )
                    seen_unreleased.add(pkg)
                    if request_map.get(pkg) != ver:
                        raise validation_error(
                            f"{sub} is not one of the request's package versions"
                        )
                    release = _find_release(release_catalog, eco, pkg, ver)
                    release_day = release["day"] if release is not None else None
                    if release_day is not None and release_day < request_highest_day:
                        raise validation_error(
                            f"{sub} was already released before this request could fail"
                        )
        return

    if change_match:
        if caller_key != "ops":
            raise validation_error(f"{field}.path changes is only reachable by ops")
        deployment_id = validate_id(change_match.group(1), f"{field}.path deployment_id")
        if deployment_id not in deployments:
            raise validation_error(f"{field}.path references unknown deployment")
        parsed = validate_stage1_change_body(request_body)
        if status not in (200, 409):
            raise validation_error(f"{field}.status is invalid for changes")
        if status == 200:
            view, legacy_packages, converted_packages, last_scan_day = (
                _validate_legacy_deployment_response(
                    response_body,
                    f"{field}.response_body",
                    deployment_id,
                    deployments,
                    release_catalog,
                    highest_day,
                )
            )
            if (
                parsed["criticality"] is not None
                and view["criticality"] != parsed["criticality"]
            ):
                raise validation_error(
                    f"{field} change response criticality does not match request"
                )
            if (
                parsed["windows"] is not None
                and view["windows"] != parsed["windows"]
            ):
                raise validation_error(
                    f"{field} change response windows do not match request"
                )
            _validate_change_response_history(
                converted_packages, last_scan_day, parsed["day"], deployment_id, scans
            )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
            if unreleased_pairs:
                raise validation_error(
                    f"{field}.unreleased_pairs must be empty for changes"
                )
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code != "stale_time":
                raise validation_error(f"{field} 409 response code is invalid for changes")
            if not (parsed["day"] < highest_day):
                raise validation_error(
                    f"{field} stale_time refusal day is not below highest_day"
                )
            _check_record_request_day(parsed["day"], request_highest_day, True, field)
            if unreleased_pairs:
                raise validation_error(
                    f"{field}.unreleased_pairs must be empty for changes"
                )
        return

    if path == "/plans":
        if caller_key != "ops":
            raise validation_error(f"{field}.path /plans is only reachable by ops")
        parsed = validate_stage1_plan_body(request_body)
        if status not in (201, 409):
            raise validation_error(f"{field}.status is invalid for /plans")
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for /plans")
        if status == 201:
            plan = _validate_legacy_plan_response(
                response_body, f"{field}.response_body"
            )
            seen_exploited = set()
            last_exploited = None
            for advisory_id in plan_exploited:
                if type(advisory_id) is not str:
                    raise validation_error(
                        f"{field}.plan_exploited_advisories entries must be strings"
                    )
                validate_id(advisory_id, f"{field}.plan_exploited_advisories")
                if advisory_id in seen_exploited:
                    raise validation_error(
                        f"{field}.plan_exploited_advisories must be unique"
                    )
                if last_exploited is not None and advisory_id < last_exploited:
                    raise validation_error(
                        f"{field}.plan_exploited_advisories must be sorted"
                    )
                seen_exploited.add(advisory_id)
                last_exploited = advisory_id
                advisory = advisories.get(advisory_id)
                if advisory is None or advisory["exploited_day"] is None:
                    raise validation_error(
                        f"{field}.plan_exploited_advisories references an unexploited advisory"
                    )
            expected_plan = plans.get(str(parsed["day"]))
            if expected_plan is None:
                raise validation_error(f"{field} plan success record has no matching plan")
            if plan != legacy_plan_view(expected_plan):
                raise validation_error(f"{field} plan response does not match stored plan")
            if parsed["slots"] != expected_plan["slots"]:
                raise validation_error(f"{field} plan request slots do not match stored plan")
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            if (
                plan_event_seq
                or plan_release_count
                or plan_change_count
                or plan_exploited
            ):
                raise validation_error(
                    f"{field} plan refusal context fields must be zero"
                )
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "already_planned"):
                raise validation_error(f"{field} 409 response code is invalid for /plans")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(
                    f"{field} stale_time refusal day is not below highest_day"
                )
            if code == "already_planned" and str(parsed["day"]) not in plans:
                raise validation_error(
                    f"{field} already_planned record has no matching plan"
                )
            _check_record_request_day(
                parsed["day"], request_highest_day, code == "stale_time", field
            )
        return

    raise validation_error(f"{field}.path is not a supported stage-1 idempotent endpoint")


def _record_is_success(path: str, status: int) -> bool:
    return (
        (path == "/tokens" and status == 200)
        or (path == "/releases" and status == 201)
        or (path == "/advisories" and status == 201)
        or (
            _ADVISORY_EXPLOITED_PATH_RE.fullmatch(path) is not None
            and status == 200
        )
        or (
            _ADVISORY_AMENDMENTS_PATH_RE.fullmatch(path) is not None
            and status == 200
        )
        or (
            _ADVISORY_WITHDRAWAL_PATH_RE.fullmatch(path) is not None
            and status == 200
        )
        or (_SCAN_PATH_RE.fullmatch(path) is not None and status == 200)
        or (_CHANGE_PATH_RE.fullmatch(path) is not None and status == 200)
        or (path == "/plans" and status == 201)
        or (path == "/yanks" and status == 200)
        or (path == "/freezes" and status == 201)
        or (path == "/acceptances" and status == 201)
    )


def _ranges_signature(ranges: list[dict]) -> tuple:
    def marker(value):
        return (0, "") if value is None else (1, value)

    return tuple(
        (marker(rng["introduced"]), marker(rng["fixed"])) for rng in ranges
    )


def _response_matches_advisory_version(
    advisory: dict,
    amendments: list[dict],
    response: dict,
) -> bool:
    if response["amended_day"] is None:
        return (
            response["ranges"] == advisory["published_ranges"]
            and response["severity"] == advisory["published_severity"]
        )
    for amendment in amendments:
        if (
            amendment["advisory_id"] == advisory["advisory_id"]
            and amendment["day"] == response["amended_day"]
            and amendment["ranges"] == response["ranges"]
            and amendment["severity"] == response["severity"]
        ):
            return True
    return False


def _response_static_matches_advisory(response: dict, advisory: dict) -> bool:
    return (
        response["advisory_id"] == advisory["advisory_id"]
        and response["ecosystem"] == advisory["ecosystem"]
        and response["package"] == advisory["package"]
        and response["likelihood"] == advisory["likelihood"]
        and response["published_day"] == advisory["published_day"]
    )


def _validate_idempotency_record(
    caller_key: str,
    scope_key: str,
    record: Any,
    teams: dict[str, dict],
    deployments: dict[str, dict],
    release_catalog: dict,
    releases: list[dict],
    advisories: dict[str, dict],
    scans: list[dict],
    amendments: list[dict],
    withdrawals: list[dict],
    acceptances: list[dict],
    acceptance_day_cache: dict,
    changes: list[dict],
    plans: dict[str, dict],
    used_tokens: set[str],
    highest_day: int,
    yanks: list[dict],
    yank_day_cache: dict,
    freezes: list[dict],
    freeze_day_cache: dict,
    success_day_counts: dict[int, int],
    legacy_success_day_counts: dict[int, int],
    scan_accept_map: dict[int, int | None],
    takeover_floor: int = 0,
) -> None:
    field = f"state.idempotency[{caller_key!r}][{scope_key!r}]"
    require_object(
        record,
        _IDEMPOTENCY_RECORD_KEYS,
        _IDEMPOTENCY_OPTIONAL_KEYS,
        field=field,
    )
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
    request_highest_day = validate_day(
        record["request_highest_day"], f"{field}.request_highest_day"
    )
    if request_highest_day > highest_day:
        raise validation_error(f"{field}.request_highest_day exceeds highest_day")
    unreleased_pairs = record["unreleased_pairs"]
    if type(unreleased_pairs) is not list:
        raise validation_error(f"{field}.unreleased_pairs must be a list")
    plan_event_seq = validate_day(record["plan_event_seq"], f"{field}.plan_event_seq")
    plan_release_count = validate_day(
        record["plan_release_count"], f"{field}.plan_release_count"
    )
    plan_change_count = validate_day(
        record["plan_change_count"], f"{field}.plan_change_count"
    )
    plan_exploited = record["plan_exploited_advisories"]
    if type(plan_exploited) is not list:
        raise validation_error(f"{field}.plan_exploited_advisories must be a list")
    request_yank_count = validate_day(
        record["request_yank_count"], f"{field}.request_yank_count"
    )
    if request_yank_count > len(yanks):
        raise validation_error(f"{field}.request_yank_count exceeds yank history")
    bounds = yank_day_cache.get(request_highest_day)
    if bounds is None:
        bounds = _yank_day_bounds(yanks, request_highest_day)
        yank_day_cache[request_highest_day] = bounds
    yanks_before, yanks_through = bounds
    if not (yanks_before <= request_yank_count <= yanks_through):
        raise validation_error(
            f"{field}.request_yank_count conflicts with yank day ordering"
        )
    request_freeze_count = validate_day(
        record["request_freeze_count"], f"{field}.request_freeze_count"
    )
    if request_freeze_count > len(freezes):
        raise validation_error(f"{field}.request_freeze_count exceeds freeze history")
    freeze_bounds = freeze_day_cache.get(request_highest_day)
    if freeze_bounds is None:
        freeze_bounds = _freeze_day_bounds(freezes, request_highest_day)
        freeze_day_cache[request_highest_day] = freeze_bounds
    freezes_before, freezes_through = freeze_bounds
    if not (freezes_before <= request_freeze_count <= freezes_through):
        raise validation_error(
            f"{field}.request_freeze_count conflicts with freeze day ordering"
        )
    request_acceptance_count = validate_day(
        record["request_acceptance_count"],
        f"{field}.request_acceptance_count",
    )
    if request_acceptance_count > len(acceptances):
        raise validation_error(
            f"{field}.request_acceptance_count exceeds acceptance history"
        )
    acceptance_bounds = acceptance_day_cache.get(request_highest_day)
    if acceptance_bounds is None:
        acceptance_bounds = _acceptance_day_bounds(
            acceptances, request_highest_day
        )
        acceptance_day_cache[request_highest_day] = acceptance_bounds
    acceptances_before, acceptances_through = acceptance_bounds
    if not (
        acceptances_before
        <= request_acceptance_count
        <= acceptances_through
    ):
        raise validation_error(
            f"{field}.request_acceptance_count conflicts with acceptance day ordering"
        )
    exploited_match = _ADVISORY_EXPLOITED_PATH_RE.fullmatch(path)
    scan_match = _SCAN_PATH_RE.fullmatch(path)
    change_match = _CHANGE_PATH_RE.fullmatch(path)
    is_success = _record_is_success(path, status)
    legacy_shape_early = (
        record.get("legacy_stage1") is True
        or record.get("legacy_stage2") is True
        or record.get("legacy_stage3") is True
    )
    if legacy_shape_early and ("accept_seq" in record or "scan_event_seq" in record):
        raise validation_error(
            f"{field} legacy record cannot carry stage-4 acceptance context"
        )
    if "accept_seq" in record:
        seq_value = record["accept_seq"]
        if not is_int(seq_value) or seq_value < 1:
            raise validation_error(f"{field}.accept_seq must be an integer >= 1")
        if not is_success:
            raise validation_error(f"{field}.accept_seq is only valid on success records")
    elif is_success and not legacy_shape_early:
        raise validation_error(f"{field}.accept_seq is required on native success records")
    if "scan_event_seq" in record:
        seq_value = record["scan_event_seq"]
        if not is_int(seq_value) or seq_value < 1:
            raise validation_error(
                f"{field}.scan_event_seq must be an integer >= 1"
            )
        if scan_match is None or not is_success:
            raise validation_error(
                f"{field}.scan_event_seq is only valid on scan success records"
            )
    elif (
        is_success
        and scan_match is not None
        and not legacy_shape_early
    ):
        raise validation_error(f"{field}.scan_event_seq is required on scan success records")
    raw_request_day = (
        request_body.get("day") if type(request_body) is dict else None
    )
    if is_success and is_int(raw_request_day):
        success_day = raw_request_day
        late_scan_success = (
            scan_match is not None and request_highest_day > success_day
        )
        if late_scan_success:
            if request_highest_day - success_day > 14:
                raise validation_error(
                    f"{field}.request_highest_day exceeds the allowed late scan window"
                )
            if success_day_counts.get(request_highest_day, 0) <= 0:
                raise validation_error(
                    f"{field}.request_highest_day conflicts with accepted history"
                )
        else:
            if request_highest_day > success_day:
                raise validation_error(
                    f"{field}.request_highest_day exceeds the success request day"
                )
            if success_day == 0:
                if request_highest_day != 0:
                    raise validation_error(
                        f"{field}.request_highest_day conflicts with accepted history"
                    )
            else:
                earlier_days = [
                    day for day in success_day_counts if day < success_day
                ]
                highest_prior_day = max(earlier_days) if earlier_days else 0
                same_day_count = success_day_counts.get(success_day, 0)
                if request_highest_day == highest_prior_day:
                    pass
                elif request_highest_day == success_day and same_day_count >= 2:
                    pass
                else:
                    raise validation_error(
                        f"{field}.request_highest_day conflicts with accepted history"
                    )
    elif request_highest_day != 0 and success_day_counts.get(
        request_highest_day, 0
    ) <= 0:
        raise validation_error(
            f"{field}.request_highest_day conflicts with accepted history"
        )
    if path != "/plans" and (
        plan_event_seq or plan_release_count or plan_change_count or plan_exploited
    ):
        raise validation_error(f"{field} plan context fields must be zero for this path")

    if "legacy_stage2" in record and record["legacy_stage2"] is not True:
        raise validation_error(f"{field}.legacy_stage2 must be true when present")
    if "legacy_stage3" in record and record["legacy_stage3"] is not True:
        raise validation_error(f"{field}.legacy_stage3 must be true when present")
    legacy_shape = (
        record.get("legacy_stage1") is True
        or record.get("legacy_stage2") is True
        or record.get("legacy_stage3") is True
    )
    if legacy_shape and (
        _ADVISORY_AMENDMENTS_PATH_RE.fullmatch(path) is not None
        or _ADVISORY_WITHDRAWAL_PATH_RE.fullmatch(path) is not None
        or path == "/acceptances"
    ):
        raise validation_error(
            f"{field} legacy record cannot use a stage-4 endpoint"
        )

    if "legacy_stage1" in record:
        if record["legacy_stage1"] is not True:
            raise validation_error(f"{field}.legacy_stage1 must be true when present")
        if request_yank_count or request_freeze_count or request_acceptance_count:
            raise validation_error(
                f"{field} legacy record must have zero yank, freeze and acceptance context"
            )
        if request_highest_day != 0:
            legacy_effective = legacy_success_day_counts.get(request_highest_day, 0)
            if (
                is_success
                and is_int(raw_request_day)
                and raw_request_day == request_highest_day
            ):
                legacy_effective -= 1
            if legacy_effective <= 0:
                raise validation_error(
                    f"{field}.request_highest_day conflicts with legacy accepted history"
                )
        _validate_legacy_idempotency_record(
            field,
            caller_key,
            path,
            request_body,
            status,
            response_body,
            unreleased_pairs,
            plan_event_seq,
            plan_release_count,
            plan_change_count,
            plan_exploited,
            request_highest_day,
            teams,
            deployments,
            release_catalog,
            releases,
            advisories,
            scans,
            changes,
            plans,
            used_tokens,
            highest_day,
        )
        return

    if path == "/freezes":
        if caller_key not in ("ops",) and not caller_key.startswith("team:"):
            raise validation_error(f"{field}.path /freezes is only reachable by ops or team")
        parsed = validate_freeze_body(request_body)
        if status not in (201, 404, 409):
            raise validation_error(f"{field}.status is invalid for /freezes")
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for /freezes")
        if status == 201:
            require_object(response_body, ("freeze",), field=f"{field}.response_body")
            freeze_obj = response_body["freeze"]
            require_object(
                freeze_obj,
                ("deployment_id", "from", "until", "day"),
                field=f"{field}.response_body.freeze",
            )
            dep = validate_id(
                freeze_obj["deployment_id"],
                f"{field}.response_body.freeze.deployment_id",
            )
            from_day = validate_day(
                freeze_obj["from"], f"{field}.response_body.freeze.from"
            )
            until_day = validate_day(
                freeze_obj["until"], f"{field}.response_body.freeze.until"
            )
            fday = validate_day(
                freeze_obj["day"], f"{field}.response_body.freeze.day"
            )
            if (
                dep != parsed["deployment_id"]
                or from_day != parsed["from"]
                or until_day != parsed["until"]
                or fday != parsed["day"]
            ):
                raise validation_error(f"{field} freeze response does not match request")
            if dep not in deployments:
                raise validation_error(f"{field} freeze success record has unknown deployment")
            if caller_key.startswith("team:"):
                team_id = caller_key[len("team:"):]
                if deployments[dep]["team_id"] != team_id:
                    raise validation_error(
                        f"{field} team freeze success targets another team's deployment"
                    )
            if request_freeze_count >= len(freezes):
                raise validation_error(
                    f"{field} freeze success record has no matching freeze"
                )
            stored = freezes[request_freeze_count]
            if stored != {
                "deployment_id": dep,
                "from": from_day,
                "until": until_day,
                "day": fday,
            }:
                raise validation_error(f"{field} freeze response does not match stored freeze")
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        elif status == 404:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code != "not_found":
                raise validation_error(f"{field} 404 response code must be not_found")
            dep = parsed["deployment_id"]
            if caller_key == "ops":
                if dep in deployments:
                    raise validation_error(
                        f"{field} 404 /freezes record targets an existing deployment"
                    )
            else:
                team_id = caller_key[len("team:"):]
                if dep in deployments and deployments[dep]["team_id"] == team_id:
                    raise validation_error(
                        f"{field} 404 /freezes record targets the team's own deployment"
                    )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code != "stale_time":
                raise validation_error(f"{field} 409 response code is invalid for /freezes")
            if not (parsed["day"] < highest_day):
                raise validation_error(
                    f"{field} stale_time refusal day is not below highest_day"
                )
            _check_record_request_day(parsed["day"], request_highest_day, True, field)
        return

    if path == "/yanks":
        if caller_key != "feed":
            raise validation_error(f"{field}.path /yanks is only reachable by feed")
        parsed = validate_yank_body(request_body)
        if status not in (200, 409):
            raise validation_error(f"{field}.status is invalid for /yanks")
        if status == 200:
            if unreleased_pairs:
                raise validation_error(f"{field}.unreleased_pairs must be empty for /yanks")
            require_object(response_body, ("yank",), field=f"{field}.response_body")
            yank_obj = response_body["yank"]
            require_object(
                yank_obj,
                ("ecosystem", "package", "version", "day"),
                field=f"{field}.response_body.yank",
            )
            eco = validate_ecosystem(
                yank_obj["ecosystem"], f"{field}.response_body.yank.ecosystem"
            )
            pkg = validate_package(
                yank_obj["package"], f"{field}.response_body.yank.package"
            )
            ver = validate_version(
                yank_obj["version"], eco, f"{field}.response_body.yank.version"
            )
            yday = validate_day(yank_obj["day"], f"{field}.response_body.yank.day")
            if (
                eco != parsed["ecosystem"]
                or pkg != parsed["package"]
                or yday != parsed["day"]
            ):
                raise validation_error(f"{field} yank response does not match request")
            if request_yank_count >= len(yanks):
                raise validation_error(
                    f"{field} yank success record has no matching yank"
                )
            stored = yanks[request_yank_count]
            if stored != {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": yday,
            }:
                raise validation_error(f"{field} yank response does not match stored yank")
            if not same_version(eco, ver, parsed["version"]):
                raise validation_error(
                    f"{field} yank response version does not match request version"
                )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "unknown_release", "already_yanked"):
                raise validation_error(f"{field} 409 response code is invalid for /yanks")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(
                    f"{field} stale_time refusal day is not below highest_day"
                )
            if code == "unknown_release":
                if len(unreleased_pairs) != 1:
                    raise validation_error(
                        f"{field} unknown_release refusal needs one unreleased pair"
                    )
                pair = unreleased_pairs[0]
                sub = f"{field}.unreleased_pairs[0]"
                require_object(pair, ("ecosystem", "package", "version"), field=sub)
                eco = validate_ecosystem(pair["ecosystem"], f"{sub}.ecosystem")
                pkg = validate_package(pair["package"], f"{sub}.package")
                ver = validate_version(pair["version"], eco, f"{sub}.version")
                if (
                    eco != parsed["ecosystem"]
                    or pkg != parsed["package"]
                    or ver != parsed["version"]
                ):
                    raise validation_error(
                        f"{sub} is not the request's package version"
                    )
                release = _find_release(release_catalog, eco, pkg, ver)
                if release is not None and release["day"] < request_highest_day:
                    raise validation_error(
                        f"{sub} was already released before this request could fail"
                    )
                if release is not None:
                    for yank in yanks[:request_yank_count]:
                        if (
                            yank["ecosystem"] == eco
                            and yank["package"] == pkg
                            and same_version(eco, yank["version"], release["version"])
                        ):
                            raise validation_error(
                                f"{field} unknown_release record release was already yanked"
                            )
            else:
                if unreleased_pairs:
                    raise validation_error(
                        f"{field}.unreleased_pairs must be empty for {code}"
                    )
            if code == "already_yanked":
                release = _find_release(
                    release_catalog,
                    parsed["ecosystem"],
                    parsed["package"],
                    parsed["version"],
                )
                if release is None:
                    raise validation_error(
                        f"{field} already_yanked record has no released version"
                    )
                matched = False
                for yank in yanks[:request_yank_count]:
                    if (
                        yank["ecosystem"] == parsed["ecosystem"]
                        and yank["package"] == parsed["package"]
                        and same_version(
                            parsed["ecosystem"], yank["version"], release["version"]
                        )
                    ):
                        matched = True
                        break
                if not matched:
                    raise validation_error(
                        f"{field} already_yanked record has no matching prior yank"
                    )
            _check_record_request_day(
                parsed["day"],
                request_highest_day,
                code == "stale_time",
                field,
            )
        return

    if path == "/tokens":
        if caller_key != "ops":
            raise validation_error(f"{field}.path /tokens is only reachable by ops")
        parsed = validate_token_body(request_body)
        if status not in (200, 404, 409):
            raise validation_error(f"{field}.status is invalid for /tokens")
        if status == 200:
            require_object(response_body, ("token",), field=f"{field}.response_body")
            token_obj = response_body["token"]
            if parsed["kind"] == "role":
                require_object(token_obj, ("role", "day"), field=f"{field}.response_body.token")
                if (
                    type(token_obj["role"]) is not str
                    or token_obj["role"] != parsed["role"]
                ):
                    raise validation_error(f"{field} token response does not match request")
                if (
                    validate_day(token_obj["day"], f"{field}.response_body.token.day")
                    != parsed["day"]
                ):
                    raise validation_error(f"{field} token response does not match request")
            else:
                require_object(token_obj, ("team_id", "day"), field=f"{field}.response_body.token")
                if (
                    validate_id(
                        token_obj["team_id"],
                        f"{field}.response_body.token.team_id",
                    )
                    != parsed["team_id"]
                ):
                    raise validation_error(f"{field} token response does not match request")
                if (
                    validate_day(token_obj["day"], f"{field}.response_body.token.day")
                    != parsed["day"]
                ):
                    raise validation_error(f"{field} token response does not match request")
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        elif status == 404:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code != "not_found":
                raise validation_error(f"{field} 404 response code must be not_found")
            if parsed["kind"] != "team" or parsed["team_id"] in teams:
                raise validation_error(f"{field} 404 /tokens record is inconsistent with teams")
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "token_taken"):
                raise validation_error(f"{field} 409 response code is invalid for /tokens")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "token_taken":
                if parsed["kind"] == "team" and parsed["team_id"] not in teams:
                    raise validation_error(f"{field} token_taken record has unknown team")
                if parsed["token"] not in used_tokens:
                    raise validation_error(f"{field} token_taken record token is not in used_tokens")
            _check_record_request_day(parsed["day"], request_highest_day, code == "stale_time", field)
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for /tokens")
        return

    if path == "/releases":
        if caller_key != "feed":
            raise validation_error(f"{field}.path /releases is only reachable by feed")
        legacy_stage2 = record.get("legacy_stage2") is True
        if legacy_stage2 and type(request_body) is dict and "requires" in request_body:
            raise validation_error(
                f"{field}.request_body legacy stage-2 record must not carry requires"
            )
        parsed = validate_release_body(request_body)
        if status not in (201, 409):
            raise validation_error(f"{field}.status is invalid for /releases")
        if status == 201:
            raw_release = (
                response_body.get("release")
                if type(response_body) is dict
                else None
            )
            if (
                legacy_stage2
                and type(raw_release) is dict
                and "requires" in raw_release
            ):
                raise validation_error(
                    f"{field}.response_body legacy stage-2 release must not carry requires"
                )
            rel = _validate_release_response(
                response_body,
                f"{field}.response_body",
                allow_missing_requires=legacy_stage2,
            )
            if (
                rel["ecosystem"] != parsed["ecosystem"]
                or rel["package"] != parsed["package"]
                or rel["version"] != parsed["version"]
                or rel["day"] != parsed["day"]
                or rel["requires"] != parsed["requires"]
            ):
                raise validation_error(f"{field} release response does not match request")
            matching_release = _find_release(
                release_catalog,
                parsed["ecosystem"],
                parsed["package"],
                parsed["version"],
            )
            if (
                matching_release is None
                or matching_release["version"] != parsed["version"]
                or matching_release["day"] != parsed["day"]
                or matching_release["requires"] != parsed["requires"]
            ):
                raise validation_error(f"{field} release success record has no matching release")
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "already_released"):
                raise validation_error(f"{field} 409 response code is invalid for /releases")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "already_released" and _find_release(
                release_catalog,
                parsed["ecosystem"],
                parsed["package"],
                parsed["version"],
            ) is None:
                raise validation_error(f"{field} already_released record has no matching release")
            _check_record_request_day(parsed["day"], request_highest_day, code == "stale_time", field)
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for /releases")
        return

    if path == "/advisories":
        if caller_key != "feed":
            raise validation_error(f"{field}.path /advisories is only reachable by feed")
        parsed = validate_advisory_body(request_body)
        if status not in (201, 409):
            raise validation_error(f"{field}.status is invalid for /advisories")
        if status == 201:
            advisory = _validate_advisory_response(
                response_body, f"{field}.response_body", legacy_shape=legacy_shape
            )
            if (
                advisory["advisory_id"] != parsed["advisory_id"]
                or advisory["ecosystem"] != parsed["ecosystem"]
                or advisory["package"] != parsed["package"]
                or advisory["ranges"] != parsed["ranges"]
                or advisory["severity"] != parsed["severity"]
                or advisory["likelihood"] != parsed["likelihood"]
                or advisory["published_day"] != parsed["day"]
                or advisory["exploited_day"] is not None
                or advisory["amended_day"] is not None
                or advisory["withdrawn_day"] is not None
            ):
                raise validation_error(f"{field} advisory response does not match request")
            current = advisories.get(parsed["advisory_id"])
            if current is None:
                raise validation_error(f"{field} advisory success record has no advisory")
            if (
                current["ecosystem"] != parsed["ecosystem"]
                or current["package"] != parsed["package"]
                or current["published_ranges"] != parsed["ranges"]
                or current["published_severity"] != parsed["severity"]
                or current["likelihood"] != parsed["likelihood"]
                or current["published_day"] != parsed["day"]
                or current["event_seq"] < 1
            ):
                raise validation_error(f"{field} advisory success record disagrees with advisory state")
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "already_exists"):
                raise validation_error(f"{field} 409 response code is invalid for /advisories")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "already_exists" and parsed["advisory_id"] not in advisories:
                raise validation_error(f"{field} already_exists record has no matching advisory")
            _check_record_request_day(parsed["day"], request_highest_day, code == "stale_time", field)
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for /advisories")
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
        current = advisories[path_id]
        if status == 200:
            expected_exploited = (
                parsed["since"] if parsed["since"] is not None else parsed["day"]
            )
            advisory = _validate_advisory_response(
                response_body, f"{field}.response_body", legacy_shape=legacy_shape
            )
            if (
                current["exploited_day"] != expected_exploited
                or current["exploited_flag_day"] != parsed["day"]
                or expected_exploited < current["published_day"]
                or parsed["day"] < current["published_day"]
            ):
                raise validation_error(f"{field} exploited success record does not match state")
            if not _response_static_matches_advisory(advisory, current):
                raise validation_error(f"{field} exploited response does not match advisory state")
            if (
                advisory["exploited_day"] != expected_exploited
                or advisory["withdrawn_day"] is not None
                or not _response_matches_advisory_version(current, amendments, advisory)
            ):
                raise validation_error(f"{field} exploited response does not match advisory state")
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in (
                "stale_time",
                "already_exploited",
                "withdrawn",
                "before_publication",
            ):
                raise validation_error(f"{field} 409 response code is invalid for exploited")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "already_exploited":
                if current["exploited_flag_day"] is None or current["exploited_flag_day"] > parsed["day"]:
                    raise validation_error(f"{field} already_exploited record has no exploited advisory")
            if code == "withdrawn":
                if current["withdrawn_day"] is None or current["withdrawn_day"] > request_highest_day:
                    raise validation_error(f"{field} withdrawn record has no withdrawn advisory")
            if code == "before_publication":
                if (
                    parsed["since"] is None
                    or not (parsed["since"] < current["published_day"])
                    or parsed["day"] < current["published_day"]
                ):
                    raise validation_error(
                        f"{field} before_publication record does not precede publication"
                    )
            _check_record_request_day(parsed["day"], request_highest_day, code == "stale_time", field)
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for exploited")
        return

    amendment_match = _ADVISORY_AMENDMENTS_PATH_RE.fullmatch(path)
    if amendment_match:
        if caller_key != "feed":
            raise validation_error(f"{field}.path amendments is only reachable by feed")
        path_id = validate_id(amendment_match.group(1), f"{field}.path advisory_id")
        if path_id not in advisories:
            raise validation_error(f"{field}.path references unknown advisory")
        current = advisories[path_id]
        parsed = validate_amendment_body(request_body, current["ecosystem"])
        if status not in (200, 409):
            raise validation_error(f"{field}.status is invalid for amendments")
        if status == 200:
            if parsed["day"] < current["published_day"]:
                raise validation_error(f"{field} amendments day precedes advisory publication")
            advisory = _validate_advisory_response(
                response_body, f"{field}.response_body", legacy_shape=False
            )
            if not _response_static_matches_advisory(advisory, current):
                raise validation_error(f"{field} amendment response does not match advisory state")
            if (
                advisory["amended_day"] != parsed["day"]
                or advisory["withdrawn_day"] is not None
                or (
                    advisory["exploited_day"] is not None
                    and advisory["exploited_day"] != current["exploited_day"]
                )
                or (parsed["ranges"] is not None and advisory["ranges"] != parsed["ranges"])
                or (parsed["severity"] is not None and advisory["severity"] != parsed["severity"])
            ):
                raise validation_error(f"{field} amendment response does not match request")
            matched = False
            for amendment in amendments:
                if (
                    amendment["advisory_id"] == path_id
                    and amendment["day"] == parsed["day"]
                    and amendment["ranges"] == advisory["ranges"]
                    and amendment["severity"] == advisory["severity"]
                ):
                    matched = True
                    break
            if not matched:
                raise validation_error(f"{field} amendment response has no matching amendment")
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "withdrawn"):
                raise validation_error(f"{field} 409 response code is invalid for amendments")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "withdrawn":
                if current["withdrawn_day"] is None or current["withdrawn_day"] > request_highest_day:
                    raise validation_error(f"{field} withdrawn record has no withdrawn advisory")
            _check_record_request_day(parsed["day"], request_highest_day, code == "stale_time", field)
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for amendments")
        return

    withdrawal_match = _ADVISORY_WITHDRAWAL_PATH_RE.fullmatch(path)
    if withdrawal_match:
        if caller_key != "feed":
            raise validation_error(f"{field}.path withdrawal is only reachable by feed")
        path_id = validate_id(withdrawal_match.group(1), f"{field}.path advisory_id")
        if path_id not in advisories:
            raise validation_error(f"{field}.path references unknown advisory")
        current = advisories[path_id]
        parsed = validate_withdrawal_body(request_body)
        if status not in (200, 409):
            raise validation_error(f"{field}.status is invalid for withdrawal")
        if status == 200:
            if parsed["day"] < current["published_day"]:
                raise validation_error(f"{field} withdrawal day precedes advisory publication")
            advisory = _validate_advisory_response(
                response_body, f"{field}.response_body", legacy_shape=False
            )
            if not _response_static_matches_advisory(advisory, current):
                raise validation_error(f"{field} withdrawal response does not match advisory state")
            if (
                current["withdrawn_day"] != parsed["day"]
                or advisory["withdrawn_day"] != parsed["day"]
                or advisory["ranges"] != current["ranges"]
                or advisory["severity"] != current["severity"]
                or advisory["amended_day"] != current["amended_day"]
                or (
                    advisory["exploited_day"] is not None
                    and advisory["exploited_day"] != current["exploited_day"]
                )
                or not any(
                    withdrawal["advisory_id"] == path_id
                    and withdrawal["day"] == parsed["day"]
                    for withdrawal in withdrawals
                )
            ):
                raise validation_error(f"{field} withdrawal response does not match state")
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "withdrawn"):
                raise validation_error(f"{field} 409 response code is invalid for withdrawal")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "withdrawn":
                if current["withdrawn_day"] is None or current["withdrawn_day"] > request_highest_day:
                    raise validation_error(f"{field} withdrawn record has no withdrawn advisory")
            _check_record_request_day(parsed["day"], request_highest_day, code == "stale_time", field)
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for withdrawal")
        return

    if path == "/acceptances":
        if caller_key == "ops":
            pass
        elif caller_key.startswith("team:"):
            pass
        else:
            raise validation_error(
                f"{field}.path /acceptances is only reachable by ops or team"
            )
        parsed = validate_acceptance_body(request_body)
        if status not in (201, 404, 409):
            raise validation_error(f"{field}.status is invalid for /acceptances")
        if unreleased_pairs:
            raise validation_error(
                f"{field}.unreleased_pairs must be empty for /acceptances"
            )
        dep_id = parsed["deployment_id"]
        adv_id = parsed["advisory_id"]
        if status == 201:
            require_object(
                response_body, ("acceptance",), field=f"{field}.response_body"
            )
            acceptance_obj = response_body["acceptance"]
            require_object(
                acceptance_obj,
                ("deployment_id", "advisory_id", "from", "until"),
                field=f"{field}.response_body.acceptance",
            )
            if (
                validate_id(
                    acceptance_obj["deployment_id"],
                    f"{field}.response_body.acceptance.deployment_id",
                )
                != dep_id
                or validate_id(
                    acceptance_obj["advisory_id"],
                    f"{field}.response_body.acceptance.advisory_id",
                )
                != adv_id
                or validate_day(
                    acceptance_obj["from"],
                    f"{field}.response_body.acceptance.from",
                )
                != parsed["day"]
                or validate_day(
                    acceptance_obj["until"],
                    f"{field}.response_body.acceptance.until",
                )
                != parsed["until"]
            ):
                raise validation_error(
                    f"{field} acceptance response does not match request"
                )
            if dep_id not in deployments:
                raise validation_error(
                    f"{field} acceptance success record has unknown deployment"
                )
            if adv_id not in advisories:
                raise validation_error(
                    f"{field} acceptance success record has unknown advisory"
                )
            if caller_key.startswith("team:"):
                team_id = caller_key[len("team:"):]
                if deployments[dep_id]["team_id"] != team_id:
                    raise validation_error(
                        f"{field} team acceptance targets another team's deployment"
                    )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        elif status == 404:
            code = _validate_error_response(
                response_body, f"{field}.response_body", path
            )
            if code != "not_found":
                raise validation_error(
                    f"{field} 404 /acceptances response code must be not_found"
                )
            if caller_key == "ops":
                if dep_id in deployments:
                    raise validation_error(
                        f"{field} 404 /acceptances record targets an existing deployment"
                    )
            else:
                team_id = caller_key[len("team:"):]
                if (
                    dep_id in deployments
                    and deployments[dep_id]["team_id"] == team_id
                ):
                    raise validation_error(
                        f"{field} 404 /acceptances record targets the team's own deployment"
                    )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            code = _validate_error_response(
                response_body, f"{field}.response_body", path
            )
            if code not in ("stale_time", "not_exposed"):
                raise validation_error(
                    f"{field} 409 /acceptances response code is invalid"
                )
            if code == "stale_time":
                if not (parsed["day"] < highest_day):
                    raise validation_error(
                        f"{field} stale_time refusal day is not below highest_day"
                    )
                _check_record_request_day(
                    parsed["day"], request_highest_day, True, field
                )
            else:
                dep_obj = deployments.get(dep_id)
                if dep_obj is None:
                    raise validation_error(
                        f"{field} not_exposed record has unknown deployment"
                    )
                if caller_key.startswith("team:"):
                    team_id = caller_key[len("team:"):]
                    if dep_obj["team_id"] != team_id:
                        raise validation_error(
                            f"{field} team not_exposed record targets another team's deployment"
                        )
                _check_record_request_day(
                    parsed["day"], request_highest_day, False, field
                )
        return

    if scan_match:
        if caller_key != "scanner":
            raise validation_error(f"{field}.path scans is only reachable by scanner")
        deployment_id = validate_id(scan_match.group(1), f"{field}.path deployment_id")
        if deployment_id not in deployments:
            raise validation_error(f"{field}.path references unknown deployment")
        parsed = validate_scan_body(request_body)
        if status not in (200, 409):
            raise validation_error(f"{field}.status is invalid for scans")
        if status == 200:
            view, packages, last_scan_day = _validate_deployment_response(
                response_body,
                f"{field}.response_body",
                deployment_id,
                deployments,
                release_catalog,
                highest_day,
            )
            expected_packages = sorted(
                parsed["packages"],
                key=lambda item: (item["ecosystem"], item["package"]),
            )
            if legacy_shape_early:
                if packages != expected_packages:
                    raise validation_error(f"{field} scan response packages do not match request")
                if last_scan_day != parsed["day"]:
                    raise validation_error(f"{field} scan response last_scan_day does not match request")
                _validate_scan_response_history(
                    view, packages, last_scan_day, parsed["day"],
                    deployment_id, deployments, changes,
                )
                _check_record_request_day(parsed["day"], request_highest_day, False, field)
            else:
                scan_seq = record["scan_event_seq"]
                matching_scans = [
                    scan for scan in scans if scan["event_seq"] == scan_seq
                ]
                if len(matching_scans) != 1:
                    raise validation_error(
                        f"{field}.scan_event_seq does not identify one scan"
                    )
                stored_scan = matching_scans[0]
                if (
                    stored_scan["deployment_id"] != deployment_id
                    or stored_scan["day"] != parsed["day"]
                    or stored_scan["packages"] != expected_packages
                ):
                    raise validation_error(
                        f"{field}.scan_event_seq does not match the request"
                    )
                dep_scans = [
                    scan
                    for scan in scans
                    if scan["deployment_id"] == deployment_id
                    and scan["event_seq"] <= scan_seq
                ]
                latest = max(
                    dep_scans, key=lambda item: (item["day"], item["event_seq"])
                )
                if packages != latest["packages"]:
                    raise validation_error(
                        f"{field} scan response packages do not match deployment state"
                    )
                expected_last = max(item["day"] for item in dep_scans)
                if last_scan_day != expected_last:
                    raise validation_error(
                        f"{field} scan response last_scan_day does not match deployment state"
                    )
                allowed_values = _deployment_allowed_values(
                    deployment_id, deployments, changes, request_highest_day
                )
                if (
                    view["criticality"],
                    tuple(view["windows"]),
                ) not in allowed_values:
                    raise validation_error(
                        f"{field} scan response deployment values do not match change history"
                    )
                if parsed["day"] < max(
                    request_highest_day - 14, takeover_floor
                ):
                    raise validation_error(
                        f"{field} scan success day is below the allowed late window"
                    )
            if unreleased_pairs:
                raise validation_error(f"{field}.unreleased_pairs must be empty for successful scans")
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "unknown_release"):
                raise validation_error(f"{field} 409 response code is invalid for scans")
            minimum_scan_day = max(request_highest_day - 14, takeover_floor)
            if legacy_shape_early:
                if code == "stale_time" and not (parsed["day"] < highest_day):
                    raise validation_error(
                        f"{field} stale_time refusal day is not below highest_day"
                    )
                _check_record_request_day(
                    parsed["day"],
                    request_highest_day,
                    code == "stale_time",
                    field,
                )
            elif code == "stale_time":
                if not (parsed["day"] < minimum_scan_day):
                    raise validation_error(
                        f"{field} stale_time refusal day is not below the late-scan floor"
                    )
            else:
                if parsed["day"] < minimum_scan_day:
                    raise validation_error(
                        f"{field} scan refusal day is below the allowed late window"
                    )
                if parsed["day"] >= request_highest_day:
                    _check_record_request_day(
                        parsed["day"], request_highest_day, False, field
                    )
            if code == "stale_time":
                if unreleased_pairs:
                    raise validation_error(f"{field}.unreleased_pairs must be empty for stale_time")
            else:
                if not unreleased_pairs:
                    raise validation_error(f"{field} unknown_release refusal needs unreleased_pairs")
                request_map = {
                    (item["ecosystem"], item["package"]): item["version"]
                    for item in parsed["packages"]
                }
                seen_unreleased = set()
                for index, pair in enumerate(unreleased_pairs):
                    sub = f"{field}.unreleased_pairs[{index}]"
                    require_object(
                        pair, ("ecosystem", "package", "version"), field=sub
                    )
                    eco = validate_ecosystem(pair["ecosystem"], f"{sub}.ecosystem")
                    pkg = validate_package(pair["package"], f"{sub}.package")
                    ver = validate_version(pair["version"], eco, f"{sub}.version")
                    if (eco, pkg) in seen_unreleased:
                        raise validation_error(
                            f"{field}.unreleased_pairs has duplicate package"
                        )
                    seen_unreleased.add((eco, pkg))
                    if request_map.get((eco, pkg)) != ver:
                        raise validation_error(
                            f"{sub} is not one of the request's package versions"
                        )
                    release = _find_release(release_catalog, eco, pkg, ver)
                    release_day = release["day"] if release is not None else None
                    if legacy_shape_early:
                        already_released = (
                            release_day is not None
                            and release_day < request_highest_day
                        )
                    else:
                        already_released = (
                            release_day is not None
                            and release_day <= parsed["day"]
                            and release_day < request_highest_day
                        )
                    if already_released:
                        raise validation_error(
                            f"{sub} was already released before this request could fail"
                        )
        return

    if change_match:
        if caller_key != "ops":
            raise validation_error(f"{field}.path changes is only reachable by ops")
        deployment_id = validate_id(change_match.group(1), f"{field}.path deployment_id")
        if deployment_id not in deployments:
            raise validation_error(f"{field}.path references unknown deployment")
        parsed = validate_change_body(request_body)
        if status not in (200, 409):
            raise validation_error(f"{field}.status is invalid for changes")
        if status == 200:
            view, packages, last_scan_day = _validate_deployment_response(
                response_body,
                f"{field}.response_body",
                deployment_id,
                deployments,
                release_catalog,
                highest_day,
            )
            if parsed["criticality"] is not None and view["criticality"] != parsed["criticality"]:
                raise validation_error(f"{field} change response criticality does not match request")
            if parsed["windows"] is not None and view["windows"] != parsed["windows"]:
                raise validation_error(f"{field} change response windows do not match request")
            if "accept_seq" in record:
                change_accept_seq = record["accept_seq"]
                accepted_scans = [
                    scan
                    for scan in scans
                    if (
                        scan["event_seq"] in scan_accept_map
                        and scan_accept_map[scan["event_seq"]] is not None
                        and scan_accept_map[scan["event_seq"]] < change_accept_seq
                    )
                    or (
                        scan["event_seq"] not in scan_accept_map
                    )
                ]
                _validate_change_response_history(
                    packages,
                    last_scan_day,
                    parsed["day"],
                    deployment_id,
                    scans,
                    accepted_scans=accepted_scans,
                )
            else:
                _validate_change_response_history(
                    packages, last_scan_day, parsed["day"], deployment_id, scans
                )
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
            if unreleased_pairs:
                raise validation_error(f"{field}.unreleased_pairs must be empty for changes")
        else:
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code != "stale_time":
                raise validation_error(f"{field} 409 response code is invalid for changes")
            if not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            _check_record_request_day(parsed["day"], request_highest_day, True, field)
            if unreleased_pairs:
                raise validation_error(f"{field}.unreleased_pairs must be empty for changes")
        return

    if path == "/plans":
        if caller_key != "ops":
            raise validation_error(f"{field}.path /plans is only reachable by ops")
        parsed = validate_plan_body(request_body)
        if status not in (201, 409):
            raise validation_error(f"{field}.status is invalid for /plans")
        if unreleased_pairs:
            raise validation_error(f"{field}.unreleased_pairs must be empty for /plans")
        if status == 201:
            plan = _validate_plan_response(
                response_body, f"{field}.response_body"
            )
            seen_exploited = set()
            last_exploited = None
            for advisory_id in plan_exploited:
                if type(advisory_id) is not str:
                    raise validation_error(
                        f"{field}.plan_exploited_advisories entries must be strings"
                    )
                validate_id(advisory_id, f"{field}.plan_exploited_advisories")
                if advisory_id in seen_exploited:
                    raise validation_error(
                        f"{field}.plan_exploited_advisories must be unique"
                    )
                if last_exploited is not None and advisory_id < last_exploited:
                    raise validation_error(
                        f"{field}.plan_exploited_advisories must be sorted"
                    )
                seen_exploited.add(advisory_id)
                last_exploited = advisory_id
                advisory = advisories.get(advisory_id)
                if advisory is None or advisory["exploited_day"] is None:
                    raise validation_error(
                        f"{field}.plan_exploited_advisories references an unexploited advisory"
                    )
            expected_plan = plans.get(str(parsed["day"]))
            if expected_plan is None:
                raise validation_error(f"{field} plan success record has no matching plan")
            if plan != expected_plan:
                raise validation_error(f"{field} plan response does not match stored plan")
            if parsed["slots"] != expected_plan["slots"]:
                raise validation_error(f"{field} plan request slots do not match stored plan")
            _check_record_request_day(parsed["day"], request_highest_day, False, field)
        else:
            if (
                plan_event_seq
                or plan_release_count
                or plan_change_count
                or plan_exploited
            ):
                raise validation_error(f"{field} plan refusal context fields must be zero")
            code = _validate_error_response(response_body, f"{field}.response_body", path)
            if code not in ("stale_time", "already_planned"):
                raise validation_error(f"{field} 409 response code is invalid for /plans")
            if code == "stale_time" and not (parsed["day"] < highest_day):
                raise validation_error(f"{field} stale_time refusal day is not below highest_day")
            if code == "already_planned" and str(parsed["day"]) not in plans:
                raise validation_error(f"{field} already_planned record has no matching plan")
            _check_record_request_day(
                parsed["day"], request_highest_day, code == "stale_time", field
            )
        return

    raise validation_error(f"{field}.path is not a supported idempotent endpoint")


def _check_ordered_success_contexts(day_map: dict[int, list[tuple]]) -> None:
    for day, entries in day_map.items():
        ordered = sorted(entries, key=lambda item: item[0])
        last_highest = None
        for order_index, highest_day, _identity in ordered:
            if last_highest is not None and highest_day < last_highest:
                raise validation_error(
                    "success request_highest_day order conflicts with accepted history"
                )
            last_highest = highest_day


def _validate_success_context_order(
    idempotency: dict,
    releases: list[dict],
    scans: list[dict],
    changes: list[dict],
    token_changes: list[dict],
    advisories: dict[str, dict],
    yanks: list[dict],
    freezes: list[dict],
) -> None:
    records = [
        record
        for scope in idempotency.values()
        for record in scope.values()
    ]
    release_index = {}
    for index, release in enumerate(releases):
        release_index[
            (
                release["ecosystem"],
                release["package"],
                release["version"],
                release["day"],
            )
        ] = index
    yank_index = {}
    for index, yank in enumerate(yanks):
        yank_index[
            (
                yank["ecosystem"],
                yank["package"],
                yank["version"],
                yank["day"],
            )
        ] = index
    token_index = {}
    for index, change in enumerate(token_changes):
        token_index[change["new_token"]] = index
    advisory_event_seq = {
        advisory_id: advisory["event_seq"]
        for advisory_id, advisory in advisories.items()
    }

    def unique_record_indices(domain_records, key_builder):
        counts: dict[tuple, int] = {}
        for item in domain_records:
            key = key_builder(item)
            counts[key] = counts.get(key, 0) + 1
        result = {}
        for index, item in enumerate(domain_records):
            key = key_builder(item)
            if counts.get(key) == 1:
                result[key] = index
        return result

    scan_index = unique_record_indices(
        scans,
        lambda scan: (
            scan["deployment_id"],
            scan["day"],
            tuple(
                (item["ecosystem"], item["package"], item["version"])
                for item in scan["packages"]
            ),
        ),
    )
    change_index = unique_record_indices(
        changes,
        lambda change: (
            change["deployment_id"],
            change["day"],
            change["criticality"],
            tuple(change["windows"]),
        ),
    )
    freeze_index = unique_record_indices(
        freezes,
        lambda freeze: (
            freeze["deployment_id"],
            freeze["from"],
            freeze["until"],
            freeze["day"],
        ),
    )

    release_by_day: dict[int, list[tuple]] = {}
    yank_by_day: dict[int, list[tuple]] = {}
    token_by_day: dict[int, list[tuple]] = {}
    advisory_by_day: dict[int, list[tuple]] = {}
    scan_by_day: dict[int, list[tuple]] = {}
    change_by_day: dict[int, list[tuple]] = {}
    freeze_by_day: dict[int, list[tuple]] = {}

    for record in records:
        path = record["path"]
        status = record["status"]
        highest_day = record["request_highest_day"]
        if path == "/releases" and status == 201:
            parsed = validate_release_body(record["request_body"])
            key = (
                parsed["ecosystem"],
                parsed["package"],
                parsed["version"],
                parsed["day"],
            )
            index = release_index.get(key)
            if index is not None:
                release_by_day.setdefault(parsed["day"], []).append(
                    (index, highest_day, key)
                )
        elif path == "/yanks" and status == 200:
            yank_obj = record["response_body"]["yank"]
            key = (
                yank_obj["ecosystem"],
                yank_obj["package"],
                yank_obj["version"],
                yank_obj["day"],
            )
            index = yank_index.get(key)
            if index is not None:
                yank_by_day.setdefault(key[3], []).append((index, highest_day, key))
        elif path == "/tokens" and status == 200:
            parsed = validate_token_body(record["request_body"])
            index = token_index.get(parsed["token"])
            if index is not None:
                token_by_day.setdefault(parsed["day"], []).append(
                    (index, highest_day, parsed["token"])
                )
        elif path == "/advisories" and status == 201:
            parsed = validate_advisory_body(record["request_body"])
            event_seq = advisory_event_seq.get(parsed["advisory_id"])
            if event_seq is not None:
                advisory_by_day.setdefault(parsed["day"], []).append(
                    (event_seq, highest_day, parsed["advisory_id"])
                )
        elif _SCAN_PATH_RE.fullmatch(path) and status == 200:
            match = _SCAN_PATH_RE.fullmatch(path)
            parsed = validate_scan_body(record["request_body"])
            key = (
                match.group(1),
                parsed["day"],
                tuple(
                    sorted(
                        (item["ecosystem"], item["package"], item["version"])
                        for item in parsed["packages"]
                    )
                ),
            )
            index = scan_index.get(key)
            if index is not None:
                scan_by_day.setdefault(parsed["day"], []).append(
                    (index, highest_day, key)
                )
        elif _CHANGE_PATH_RE.fullmatch(path) and status == 200:
            match = _CHANGE_PATH_RE.fullmatch(path)
            parsed = validate_change_body(record["request_body"])
            view = record["response_body"]["deployment"]
            key = (
                match.group(1),
                parsed["day"],
                view["criticality"],
                tuple(view["windows"]),
            )
            index = change_index.get(key)
            if index is not None:
                change_by_day.setdefault(parsed["day"], []).append(
                    (index, highest_day, key)
                )
        elif path == "/freezes" and status == 201:
            freeze_obj = record["response_body"]["freeze"]
            key = (
                freeze_obj["deployment_id"],
                freeze_obj["from"],
                freeze_obj["until"],
                freeze_obj["day"],
            )
            index = freeze_index.get(key)
            if index is not None:
                freeze_by_day.setdefault(key[3], []).append(
                    (index, highest_day, key)
                )

    for day_map in (
        release_by_day,
        yank_by_day,
        token_by_day,
        advisory_by_day,
        scan_by_day,
        change_by_day,
        freeze_by_day,
    ):
        _check_ordered_success_contexts(day_map)


def _validate_idempotency(
    raw: Any,
    teams: dict[str, dict],
    deployments: dict[str, dict],
    release_catalog: dict,
    releases: list[dict],
    advisories: dict[str, dict],
    scans: list[dict],
    amendments: list[dict],
    withdrawals: list[dict],
    acceptances: list[dict],
    changes: list[dict],
    plans: dict[str, dict],
    token_changes: list[dict],
    used_tokens: set[str],
    highest_day: int,
    yanks: list[dict],
    freezes: list[dict],
    success_day_counts: dict[int, int],
    accept_seq_counter: int,
    takeover_floor: int = 0,
) -> dict:
    if type(raw) is not dict:
        raise validation_error("state.idempotency must be an object")
    idempotency = {}
    token_success_list = []
    release_success_list = []
    yank_success_entries = []
    freeze_success_entries = []
    advisory_success_list = []
    exploited_success_list = []
    amendment_success_list = []
    withdrawal_success_list = []
    acceptance_success_list = []
    scan_success_list = []
    scan_accept_by_event_seq: dict[int, int] = {}
    advisory_pub_accept: dict[str, int] = {}
    exploit_accept: dict[str, int] = {}
    change_accept_entries = []
    change_success_groups: dict[tuple, list[int]] = {}
    plan_success_days = []
    yank_day_cache: dict[int, tuple[int, int]] = {}
    freeze_day_cache: dict[int, tuple[int, int]] = {}
    acceptance_day_cache: dict[int, tuple[int, int]] = {}
    legacy_success_day_counts: dict[int, int] = {}
    success_contexts_by_day: dict[int, list[int]] = {}
    for scope in raw.values():
        if type(scope) is not dict:
            continue
        for record in scope.values():
            if (
                type(record) is not dict
                or record.get("legacy_stage1") is not True
            ):
                continue
            if not _record_is_success(record.get("path"), record.get("status")):
                continue
            body = record.get("request_body")
            if type(body) is dict:
                body_day = body.get("day")
                if is_int(body_day) and body_day >= 0:
                    legacy_success_day_counts[body_day] = (
                        legacy_success_day_counts.get(body_day, 0) + 1
                    )

    effective_success_day_counts: dict[int, int] = {}
    scan_accept_map: dict[int, int | None] = {}
    for scope in raw.values():
        if type(scope) is not dict:
            continue
        for record in scope.values():
            if type(record) is not dict:
                continue
            path = record.get("path")
            status = record.get("status")
            if type(path) is not str or not is_int(status):
                continue
            if not _record_is_success(path, status):
                continue
            body = record.get("request_body")
            if type(body) is not dict:
                continue
            body_day = body.get("day")
            if not is_int(body_day) or body_day < 0:
                continue
            request_h = record.get("request_highest_day")
            if (
                _SCAN_PATH_RE.fullmatch(path) is not None
                and is_int(request_h)
                and request_h > body_day
            ):
                continue
            effective_success_day_counts[body_day] = (
                effective_success_day_counts.get(body_day, 0) + 1
            )
    for scope in raw.values():
        if type(scope) is not dict:
            continue
        for record in scope.values():
            if type(record) is not dict:
                continue
            path = record.get("path")
            status = record.get("status")
            if type(path) is not str or not _SCAN_PATH_RE.fullmatch(path):
                continue
            if status != 200:
                continue
            event_seq_value = record.get("scan_event_seq")
            accept_value = record.get("accept_seq")
            if is_int(event_seq_value):
                scan_accept_map[event_seq_value] = (
                    accept_value if is_int(accept_value) else None
                )

    accept_records: list[tuple[int, int, int]] = []
    scan_event_seq_values: list[int] = []
    legacy_scan_success_count = 0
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
                caller_key,
                key,
                record,
                teams,
                deployments,
                release_catalog,
                releases,
                advisories,
                scans,
                amendments,
                withdrawals,
                acceptances,
                acceptance_day_cache,
                changes,
                plans,
                used_tokens,
                highest_day,
                yanks,
                yank_day_cache,
                freezes,
                freeze_day_cache,
                effective_success_day_counts,
                legacy_success_day_counts,
                scan_accept_map,
                takeover_floor,
            )
            new_scope[key] = record
            path = record["path"]
            body = record["request_body"]
            status = record["status"]
            if "accept_seq" in record:
                accept_records.append(
                    (
                        record["accept_seq"],
                        record["request_highest_day"],
                        body.get("day") if type(body) is dict else None,
                    )
                )
            if (
                _SCAN_PATH_RE.fullmatch(path) is not None
                and status == 200
            ):
                if "scan_event_seq" in record:
                    scan_event_seq_values.append(record["scan_event_seq"])
                else:
                    legacy_scan_success_count += 1
            if _record_is_success(path, status) and type(body) is dict:
                body_day = body.get("day")
                if is_int(body_day) and body_day >= 0:
                    request_h = record["request_highest_day"]
                    if (
                        _SCAN_PATH_RE.fullmatch(path) is not None
                        and request_h > body_day
                    ):
                        pass
                    else:
                        success_contexts_by_day.setdefault(body_day, []).append(
                            request_h
                        )
            if path == "/tokens" and status == 200:
                parsed = validate_token_body(body)
                if parsed["kind"] == "role":
                    token_success_list.append((parsed["role"], None, parsed["token"], parsed["day"]))
                else:
                    token_success_list.append(("team", parsed["team_id"], parsed["token"], parsed["day"]))
            elif path == "/releases" and status == 201:
                parsed = validate_release_body(body)
                release_success_list.append(
                    (
                        parsed["ecosystem"],
                        parsed["package"],
                        parsed["version"],
                        parsed["day"],
                    )
                )
            elif path == "/yanks" and status == 200:
                parsed = validate_yank_body(body)
                yank_obj = record["response_body"]["yank"]
                yank_success_entries.append(
                    (
                        record["request_yank_count"],
                        (
                            yank_obj["ecosystem"],
                            yank_obj["package"],
                            yank_obj["version"],
                            yank_obj["day"],
                        ),
                    )
                )
            elif path == "/freezes" and status == 201:
                freeze_obj = record["response_body"]["freeze"]
                freeze_success_entries.append(
                    (
                        record["request_freeze_count"],
                        (
                            freeze_obj["deployment_id"],
                            freeze_obj["from"],
                            freeze_obj["until"],
                            freeze_obj["day"],
                        ),
                    )
                )
            elif path == "/advisories" and status == 201:
                parsed = validate_advisory_body(body)
                advisory_success_list.append(parsed["advisory_id"])
                advisory_pub_accept[parsed["advisory_id"]] = record.get(
                    "accept_seq", 0
                )
            elif _ADVISORY_EXPLOITED_PATH_RE.fullmatch(path) and status == 200:
                match = _ADVISORY_EXPLOITED_PATH_RE.fullmatch(path)
                exploited_success_list.append(match.group(1))
                exploit_accept[match.group(1)] = record.get("accept_seq", 0)
            elif _ADVISORY_AMENDMENTS_PATH_RE.fullmatch(path) and status == 200:
                match = _ADVISORY_AMENDMENTS_PATH_RE.fullmatch(path)
                response_advisory = record["response_body"]["advisory"]
                amendment_success_list.append(
                    (
                        match.group(1),
                        response_advisory["amended_day"],
                        _ranges_signature(response_advisory["ranges"]),
                        response_advisory["severity"],
                        record["accept_seq"],
                    )
                )
            elif _ADVISORY_WITHDRAWAL_PATH_RE.fullmatch(path) and status == 200:
                match = _ADVISORY_WITHDRAWAL_PATH_RE.fullmatch(path)
                parsed_withdrawal = validate_withdrawal_body(body)
                withdrawal_success_list.append(
                    (
                        match.group(1),
                        parsed_withdrawal["day"],
                        record["accept_seq"],
                    )
                )
            elif path == "/acceptances" and status == 201:
                parsed_acceptance = validate_acceptance_body(body)
                acceptance_obj = record["response_body"]["acceptance"]
                acceptance_success_list.append(
                    (
                        acceptance_obj["deployment_id"],
                        acceptance_obj["advisory_id"],
                        acceptance_obj["from"],
                        acceptance_obj["until"],
                        record["accept_seq"],
                    )
                )
            elif _SCAN_PATH_RE.fullmatch(path) and status == 200:
                match = _SCAN_PATH_RE.fullmatch(path)
                parsed = validate_scan_body(body)
                packages_sig = tuple(
                    (item["ecosystem"], item["package"], item["version"])
                    for item in sorted(
                        parsed["packages"],
                        key=lambda item: (item["ecosystem"], item["package"]),
                    )
                )
                scan_success_list.append((match.group(1), parsed["day"], packages_sig))
                if "accept_seq" in record and "scan_event_seq" in record:
                    scan_accept_by_event_seq[record["scan_event_seq"]] = record[
                        "accept_seq"
                    ]
            elif _CHANGE_PATH_RE.fullmatch(path) and status == 200:
                match = _CHANGE_PATH_RE.fullmatch(path)
                parsed = validate_change_body(body)
                view = record["response_body"]["deployment"]
                group_key = (
                    match.group(1),
                    parsed["day"],
                    view["criticality"],
                    tuple(view["windows"]),
                )
                change_accept_entries.append(
                    (
                        match.group(1),
                        parsed["day"],
                        view["criticality"],
                        tuple(view["windows"]),
                        record.get("accept_seq", 0),
                    )
                )
                requirement = 0
                if parsed["criticality"] is None:
                    requirement |= 1
                if parsed["windows"] is None:
                    requirement |= 2
                change_success_groups.setdefault(group_key, []).append(requirement)
            elif path == "/plans" and status == 201:
                parsed = validate_plan_body(body)
                plan_success_days.append(parsed["day"])
        idempotency[caller_key] = new_scope

    for success_day, highest_values in success_contexts_by_day.items():
        if success_day == 0:
            if any(value != 0 for value in highest_values):
                raise validation_error(
                    "day 0 success context must have request_highest_day 0"
                )
            continue
        earlier_days = [
            day for day in effective_success_day_counts if day < success_day
        ]
        highest_prior_day = max(earlier_days) if earlier_days else 0
        first_count = sum(1 for value in highest_values if value == highest_prior_day)
        later_count = sum(1 for value in highest_values if value == success_day)
        if first_count != 1 or later_count != len(highest_values) - 1:
            raise validation_error(
                "success request_highest_day distribution conflicts with accepted history"
            )

    _validate_success_context_order(
        idempotency,
        releases,
        scans,
        changes,
        token_changes,
        advisories,
        yanks,
        freezes,
    )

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
        (r["ecosystem"], r["package"], r["version"], r["day"]) for r in releases
    }:
        raise validation_error("releases and idempotency success records disagree")
    if len(yank_success_entries) != len(yanks):
        raise validation_error("yanks and idempotency success records disagree")
    seen_yank_indices = set()
    for yank_index, signature in yank_success_entries:
        if yank_index in seen_yank_indices:
            raise validation_error("duplicate yank success records")
        seen_yank_indices.add(yank_index)
        if yank_index >= len(yanks):
            raise validation_error("yank success record index exceeds yank history")
        stored_yank = yanks[yank_index]
        if signature != (
            stored_yank["ecosystem"],
            stored_yank["package"],
            stored_yank["version"],
            stored_yank["day"],
        ):
            raise validation_error("yanks and idempotency success records disagree")
    if seen_yank_indices != set(range(len(yanks))):
        raise validation_error("yanks and idempotency success records disagree")
    if len(freeze_success_entries) != len(freezes):
        raise validation_error("freezes and idempotency success records disagree")
    seen_freeze_indices = set()
    for freeze_index, signature in freeze_success_entries:
        if freeze_index in seen_freeze_indices:
            raise validation_error("duplicate freeze success records")
        seen_freeze_indices.add(freeze_index)
        if freeze_index >= len(freezes):
            raise validation_error("freeze success record index exceeds freeze history")
        stored_freeze = freezes[freeze_index]
        if signature != (
            stored_freeze["deployment_id"],
            stored_freeze["from"],
            stored_freeze["until"],
            stored_freeze["day"],
        ):
            raise validation_error("freezes and idempotency success records disagree")
    if seen_freeze_indices != set(range(len(freezes))):
        raise validation_error("freezes and idempotency success records disagree")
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
    acceptance_history_signatures = sorted(
        (
            acceptance["deployment_id"],
            acceptance["advisory_id"],
            acceptance["from"],
            acceptance["until"],
            acceptance["accept_seq"],
        )
        for acceptance in acceptances
    )
    if sorted(acceptance_success_list) != acceptance_history_signatures:
        raise validation_error(
            "acceptances and idempotency success records disagree"
        )
    if acceptances:
        scans_by_dep: dict[str, list[dict]] = {}
        for scan in scans:
            scans_by_dep.setdefault(scan["deployment_id"], []).append(scan)
        amendments_by_aid: dict[str, list[dict]] = {}
        for amendment in sorted(
            amendments, key=lambda item: item["accept_seq"]
        ):
            amendments_by_aid.setdefault(amendment["advisory_id"], []).append(
                amendment
            )
        withdrawals_by_aid: dict[str, list[dict]] = {}
        for withdrawal in withdrawals:
            withdrawals_by_aid.setdefault(
                withdrawal["advisory_id"], []
            ).append(withdrawal)
        parsed_published_cache: dict[str, tuple] = {}
        parsed_amendment_cache: dict[tuple, tuple] = {}

        def parsed_amendment_ranges(
            amendment: dict, ecosystem: str
        ) -> tuple:
            cache_key = (
                amendment["advisory_id"],
                amendment["accept_seq"],
            )
            cached = parsed_amendment_cache.get(cache_key)
            if cached is None:
                cached = _parse_timeline_ranges(
                    amendment["ranges"], ecosystem
                )
                parsed_amendment_cache[cache_key] = cached
            return cached

        for acceptance in acceptances:
            accept_position = acceptance["accept_seq"]
            deployment_id = acceptance["deployment_id"]
            advisory_id = acceptance["advisory_id"]
            advisory = advisories.get(advisory_id)
            if advisory is None:
                raise validation_error(
                    "acceptance references an unknown advisory"
                )
            if advisory["accept_seq"] >= accept_position:
                raise validation_error(
                    "acceptance references an advisory published later"
                )
            if any(
                withdrawal["accept_seq"] < accept_position
                for withdrawal in withdrawals_by_aid.get(advisory_id, ())
            ):
                raise validation_error(
                    "acceptance references a withdrawn advisory"
                )
            running: dict[tuple[str, str], str] = {}
            dep_scans = [
                scan
                for scan in scans_by_dep.get(deployment_id, ())
                if scan["accept_seq"] < accept_position
            ]
            if dep_scans:
                latest_scan = max(
                    dep_scans,
                    key=lambda scan: (scan["day"], scan["event_seq"]),
                )
                for item in latest_scan["packages"]:
                    running[(item["ecosystem"], item["package"])] = item[
                        "version"
                    ]
            version = running.get(
                (advisory["ecosystem"], advisory["package"])
            )
            if version is None:
                raise validation_error(
                    "acceptance does not reference an exposure open at its acceptance moment"
                )
            ecosystem = advisory["ecosystem"]
            parsed_ranges = parsed_published_cache.get(advisory_id)
            if parsed_ranges is None:
                parsed_ranges = _parse_timeline_ranges(
                    advisory["published_ranges"], ecosystem
                )
                parsed_published_cache[advisory_id] = parsed_ranges
            for amendment in amendments_by_aid.get(advisory_id, ()):
                if amendment["accept_seq"] < accept_position:
                    parsed_ranges = parsed_amendment_ranges(
                        amendment, ecosystem
                    )
            if not version_in_parsed_ranges(
                version, parsed_ranges, ecosystem
            ):
                raise validation_error(
                    "acceptance does not reference an exposure open at its acceptance moment"
                )
    amendment_history_signatures = sorted(
        (
            amendment["advisory_id"],
            amendment["day"],
            _ranges_signature(amendment["ranges"]),
            amendment["severity"],
            amendment["accept_seq"],
        )
        for amendment in amendments
    )
    if sorted(amendment_success_list) != amendment_history_signatures:
        raise validation_error(
            "amendments and idempotency success records disagree"
        )
    withdrawal_history_signatures = sorted(
        (withdrawal["advisory_id"], withdrawal["day"], withdrawal["accept_seq"])
        for withdrawal in withdrawals
    )
    if sorted(withdrawal_success_list) != withdrawal_history_signatures:
        raise validation_error(
            "withdrawals and idempotency success records disagree"
        )
    for advisory_id, advisory in advisories.items():
        if advisory_id not in advisory_pub_accept:
            raise validation_error(
                "advisory publication accept_seq is missing from success records"
            )
        if advisory["accept_seq"] != advisory_pub_accept[advisory_id]:
            raise validation_error(
                "advisory publication accept_seq disagrees with success records"
            )
        if advisory["exploited_day"] is None:
            if advisory["exploited_accept_seq"] is not None or advisory_id in exploit_accept:
                raise validation_error(
                    "unexploited advisory has exploit acceptance context"
                )
        else:
            if advisory_id not in exploit_accept:
                raise validation_error(
                    "exploited advisory has no exploit success record"
                )
            if advisory["exploited_accept_seq"] != exploit_accept[advisory_id]:
                raise validation_error(
                    "exploited_accept_seq disagrees with exploit success record"
                )
    for scan in scans:
        event_seq_value = scan["event_seq"]
        if event_seq_value in scan_accept_by_event_seq:
            if scan["accept_seq"] != scan_accept_by_event_seq[event_seq_value]:
                raise validation_error(
                    "scan accept_seq disagrees with scan success record"
                )
        elif scan["accept_seq"] != 0:
            raise validation_error(
                "native scan is missing its acceptance context"
            )
    change_state_entries = sorted(
        (
            change["deployment_id"],
            change["day"],
            change["criticality"],
            tuple(change["windows"]),
            change["accept_seq"],
        )
        for change in changes
    )
    if sorted(change_accept_entries) != change_state_entries:
        raise validation_error(
            "change acceptance context disagrees with change history"
        )

    scan_history_sig = sorted(
        (
            scan["deployment_id"],
            scan["day"],
            tuple(
                (item["ecosystem"], item["package"], item["version"])
                for item in scan["packages"]
            ),
        )
        for scan in scans
        if scan["source"] == "direct"
    )
    if sorted(scan_success_list) != scan_history_sig:
        raise validation_error("scan history and idempotency success records disagree")
    change_history_groups: dict[tuple, list[int]] = {}
    for change in changes:
        group_key = (
            change["deployment_id"],
            change["day"],
            change["criticality"],
            tuple(change["windows"]),
        )
        capability = 0
        if change["previous_criticality"] == change["criticality"]:
            capability |= 1
        if change["previous_windows"] == change["windows"]:
            capability |= 2
        change_history_groups.setdefault(group_key, []).append(capability)
    if set(change_success_groups.keys()) != set(change_history_groups.keys()):
        raise validation_error("change history and idempotency success records disagree")
    for group_key, requirements in change_success_groups.items():
        capabilities = change_history_groups[group_key]
        if len(requirements) != len(capabilities):
            raise validation_error("change history and idempotency success records disagree")
        cap_counts = [0, 0, 0, 0]
        req_counts = [0, 0, 0, 0]
        for cap in capabilities:
            cap_counts[cap] += 1
        for req in requirements:
            req_counts[req] += 1
        if req_counts[3] > cap_counts[3]:
            raise validation_error("change request omitted fields do not match prior values")
        cap_counts[3] -= req_counts[3]
        use = min(req_counts[1], cap_counts[1])
        req_counts[1] -= use
        cap_counts[1] -= use
        if req_counts[1] > cap_counts[3]:
            raise validation_error("change request omitted fields do not match prior values")
        cap_counts[3] -= req_counts[1]
        use = min(req_counts[2], cap_counts[2])
        req_counts[2] -= use
        cap_counts[2] -= use
        if req_counts[2] > cap_counts[3]:
            raise validation_error("change request omitted fields do not match prior values")
        cap_counts[3] -= req_counts[2]
        if req_counts[0] > sum(cap_counts):
            raise validation_error("change request omitted fields do not match prior values")
    if len(set(plan_success_days)) != len(plan_success_days):
        raise validation_error("duplicate plan success records")
    if {str(day) for day in plan_success_days} != set(plans.keys()):
        raise validation_error("plans and idempotency success records disagree")
    if len(set(scan_event_seq_values)) != len(scan_event_seq_values):
        raise validation_error("duplicate scan_event_seq context values")
    scan_event_seqs = {scan["event_seq"] for scan in scans}
    for value in scan_event_seq_values:
        if value not in scan_event_seqs:
            raise validation_error(
                "scan_event_seq context does not identify a recorded scan"
            )
    if len(scan_event_seq_values) + legacy_scan_success_count != len(scans):
        raise validation_error(
            "scan acceptance context does not cover the scan history"
        )
    if len(scan_event_seq_values) + len(
        [seq for seq in scan_event_seqs if seq not in set(scan_event_seq_values)]
    ) != len(scans):
        raise validation_error("scan acceptance context mismatch")
    if any(
        scan["event_seq"] not in set(scan_event_seq_values)
        and legacy_scan_success_count <= 0
        for scan in scans
    ):
        raise validation_error("scan acceptance context mismatch")
    if accept_records:
        accept_records.sort(key=lambda item: item[0])
        if [item[0] for item in accept_records] != list(
            range(1, len(accept_records) + 1)
        ):
            raise validation_error("accept_seq values must be contiguous from 1")
        if accept_seq_counter != len(accept_records):
            raise validation_error(
                "state.accept_seq does not match acceptance records"
            )
        current_high = accept_records[0][1]
        for accept_value, request_h, body_day in accept_records:
            if request_h != current_high:
                raise validation_error(
                    "acceptance request_highest_day chain is inconsistent"
                )
            if not is_int(body_day) or body_day < 0:
                raise validation_error("accepted record is missing a day")
            if body_day > current_high:
                current_high = body_day
        if current_high != highest_day:
            raise validation_error(
                "acceptance history does not end at the highest accepted day"
            )
    else:
        if accept_seq_counter != 0:
            raise validation_error(
                "state.accept_seq requires acceptance records"
            )
    return idempotency


def validate_state(state: Any) -> dict:
    if type(state) is not dict:
        raise validation_error("state must be an object")
    required_keys = set(STATE_KEYS)
    allowed_keys = required_keys | set(_STATE_OPTIONAL_KEYS)
    state_keys = set(state.keys())
    if not required_keys <= state_keys or not state_keys <= allowed_keys:
        missing = sorted(required_keys - state_keys)
        extra = sorted(state_keys - allowed_keys)
        raise validation_error(f"state has invalid fields (missing={missing}, extra={extra})")

    highest_day = validate_day(state["highest_day"], "state.highest_day")
    accept_seq_counter = validate_day(state["accept_seq"], "state.accept_seq")
    if "as_of_floor" in state:
        validate_day(state["as_of_floor"], "state.as_of_floor")
    if "takeover_floor" in state:
        validate_day(state["takeover_floor"], "state.takeover_floor")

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

    releases = _validate_releases(state["releases"], highest_day)
    release_catalog = _build_release_catalog(releases)
    yanks = _validate_yanks(state["yanks"], release_catalog, highest_day)
    advisories = _validate_advisories(state["advisories"], highest_day)
    amendments = _validate_amendments(state["amendments"], advisories, highest_day)
    withdrawals = _validate_withdrawals(state["withdrawals"], advisories, highest_day)
    _validate_advisory_history(advisories, amendments, withdrawals)
    deployments = _validate_deployments(
        state["deployments"], teams, release_catalog, highest_day
    )
    freezes = _validate_freezes(state["freezes"], deployments, highest_day)
    takeover_floor = state.get("takeover_floor", 0)
    scans = _validate_scans(
        state["scans"],
        deployments,
        release_catalog,
        highest_day,
        takeover_floor,
    )
    changes = _validate_changes(state["changes"], deployments, highest_day)
    acceptances = _validate_acceptances(
        state["acceptances"], deployments, advisories, highest_day
    )

    if not initialized:
        if highest_day != 0:
            raise validation_error("uninitialized state must have highest_day 0")
        if accept_seq_counter != 0:
            raise validation_error("uninitialized state must have accept_seq 0")
        if type(state["plans"]) is not dict or state["plans"] != {}:
            raise validation_error("uninitialized state must have empty plans")
        if (
            teams
            or deployments
            or releases
            or yanks
            or freezes
            or advisories
            or amendments
            or withdrawals
            or acceptances
            or scans
            or changes
        ):
            raise validation_error("uninitialized state must not contain teams or records")
        if type(state["used_tokens"]) is not list or state["used_tokens"] != []:
            raise validation_error("uninitialized state must have empty used_tokens")
        if type(state["token_changes"]) is not list or state["token_changes"] != []:
            raise validation_error("uninitialized state must have empty token_changes")
        if type(state["idempotency"]) is not dict or state["idempotency"] != {}:
            raise validation_error("uninitialized state must have empty idempotency")
        if state["exposures"] not in ([], {}):
            raise validation_error("uninitialized state must have no exposures")
        if "as_of_floor" in state:
            raise validation_error("uninitialized state must not set as_of_floor")
        if "takeover_floor" in state:
            raise validation_error("uninitialized state must not set takeover_floor")
        state["exposures"] = {}
        return state

    plans = _validate_plans(
        state["plans"],
        deployments,
        release_catalog,
        scans,
        changes,
        highest_day,
    )
    _validate_event_timeline(advisories, scans, amendments, withdrawals)
    token_changes, used_list, used_set = _validate_token_changes(
        state["token_changes"], teams, role_tokens, highest_day, state["used_tokens"]
    )
    exposures = _validate_exposures(
        state["exposures"],
        deployments,
        advisories,
        scans,
        releases,
        amendments,
        withdrawals,
        highest_day,
    )

    max_recorded_day = 0
    for release in releases:
        max_recorded_day = max(max_recorded_day, release["day"])
    for yank in yanks:
        max_recorded_day = max(max_recorded_day, yank["day"])
    for freeze in freezes:
        max_recorded_day = max(max_recorded_day, freeze["day"])
    for advisory in advisories.values():
        max_recorded_day = max(max_recorded_day, advisory["published_day"])
        if advisory["exploited_flag_day"] is not None:
            max_recorded_day = max(
                max_recorded_day, advisory["exploited_flag_day"]
            )
        if advisory["amended_day"] is not None:
            max_recorded_day = max(max_recorded_day, advisory["amended_day"])
        if advisory["withdrawn_day"] is not None:
            max_recorded_day = max(max_recorded_day, advisory["withdrawn_day"])
    for amendment in amendments:
        max_recorded_day = max(max_recorded_day, amendment["day"])
    for withdrawal in withdrawals:
        max_recorded_day = max(max_recorded_day, withdrawal["day"])
    for acceptance in acceptances:
        max_recorded_day = max(max_recorded_day, acceptance["from"])
    for change in token_changes:
        max_recorded_day = max(max_recorded_day, change["day"])
    for scan in scans:
        max_recorded_day = max(max_recorded_day, scan["day"])
    for change in changes:
        max_recorded_day = max(max_recorded_day, change["day"])
    for plan in plans.values():
        max_recorded_day = max(max_recorded_day, plan["day"])
    if highest_day != max_recorded_day:
        raise validation_error("state.highest_day does not match the highest recorded day")

    success_day_counts: dict[int, int] = {}

    def add_success_day(record_day: int) -> None:
        success_day_counts[record_day] = success_day_counts.get(record_day, 0) + 1

    for release in releases:
        add_success_day(release["day"])
    for advisory in advisories.values():
        add_success_day(advisory["published_day"])
        if advisory["exploited_flag_day"] is not None:
            add_success_day(advisory["exploited_flag_day"])
    for amendment in amendments:
        add_success_day(amendment["day"])
    for withdrawal in withdrawals:
        add_success_day(withdrawal["day"])
    for acceptance in acceptances:
        add_success_day(acceptance["from"])
    for scan in scans:
        add_success_day(scan["day"])
    for change in changes:
        add_success_day(change["day"])
    for change in token_changes:
        add_success_day(change["day"])
    for plan in plans.values():
        add_success_day(plan["day"])
    for yank in yanks:
        add_success_day(yank["day"])
    for freeze in freezes:
        add_success_day(freeze["day"])
    idempotency = _validate_idempotency(
        state["idempotency"],
        teams,
        deployments,
        release_catalog,
        releases,
        advisories,
        scans,
        amendments,
        withdrawals,
        acceptances,
        changes,
        plans,
        token_changes,
        used_set,
        highest_day,
        yanks,
        freezes,
        success_day_counts,
        accept_seq_counter,
        takeover_floor,
    )
    legacy_actual = sorted(
        [caller_key, key]
        for caller_key, scope in idempotency.items()
        for key, record in scope.items()
        if record.get("legacy_stage1") is True
    )
    if "legacy_stage1_keys" in state:
        raw_legacy_keys = state["legacy_stage1_keys"]
        if type(raw_legacy_keys) is not list:
            raise validation_error("state.legacy_stage1_keys must be a list")
        listed_legacy = []
        for index, item in enumerate(raw_legacy_keys):
            field = f"state.legacy_stage1_keys[{index}]"
            if (
                type(item) is not list
                or len(item) != 2
                or type(item[0]) is not str
                or type(item[1]) is not str
            ):
                raise validation_error(
                    f"{field} must be a [caller, key] pair of strings"
                )
            listed_legacy.append([item[0], item[1]])
        if len({tuple(item) for item in listed_legacy}) != len(listed_legacy):
            raise validation_error("state.legacy_stage1_keys contains duplicates")
        if listed_legacy != sorted(listed_legacy):
            raise validation_error("state.legacy_stage1_keys must be sorted")
        if not listed_legacy:
            raise validation_error(
                "state.legacy_stage1_keys must not be empty when present"
            )
        if listed_legacy != legacy_actual:
            raise validation_error(
                "state.legacy_stage1_keys does not match legacy idempotency records"
            )
    elif legacy_actual:
        raise validation_error(
            "legacy idempotency records require state.legacy_stage1_keys"
        )

    legacy_stage2_records = [
        record
        for scope in idempotency.values()
        for record in scope.values()
        if record.get("legacy_stage2") is True
    ]
    if "as_of_floor" in state:
        floor = state["as_of_floor"]
        if floor <= 0 and not legacy_stage2_records:
            raise validation_error(
                "state.as_of_floor requires legacy stage-2 import records"
            )
        legacy_max_day = 0
        for record in legacy_stage2_records:
            if record["request_highest_day"] > floor:
                raise validation_error(
                    "legacy stage-2 record request day exceeds state.as_of_floor"
                )
            stack = [record]
            while stack:
                current = stack.pop()
                if type(current) is dict:
                    for record_key, item in current.items():
                        if type(record_key) is str and (
                            record_key == "day" or record_key.endswith("_day")
                        ):
                            if (
                                type(item) is int
                                and item > legacy_max_day
                            ):
                                legacy_max_day = item
                        if type(item) in (dict, list):
                            stack.append(item)
                elif type(current) is list:
                    for item in current:
                        if type(item) in (dict, list):
                            stack.append(item)
        if floor != legacy_max_day:
            raise validation_error(
                "state.as_of_floor does not match the stage-2 import history"
            )
    elif legacy_stage2_records:
        raise validation_error(
            "legacy stage-2 records require state.as_of_floor"
        )

    legacy_stage3_records = [
        record
        for scope in idempotency.values()
        for record in scope.values()
        if record.get("legacy_stage3") is True
    ]
    legacy_stage3_max = _record_bundle_max_day(legacy_stage3_records)
    if "takeover_floor" in state:
        floor = state["takeover_floor"]
        if floor <= 0:
            raise validation_error("state.takeover_floor must be positive")
        if not legacy_stage3_records:
            raise validation_error(
                "state.takeover_floor requires legacy stage-3 import records"
            )
        if floor != legacy_stage3_max:
            raise validation_error(
                "state.takeover_floor does not match the stage-3 import history"
            )
    elif legacy_stage3_max > 0:
        raise validation_error(
            "legacy stage-3 records require state.takeover_floor"
        )

    plan_contexts: dict[
        str, tuple[int, int, int, int, int, int, tuple[str, ...]]
    ] = {}
    for scope in idempotency.values():
        for record in scope.values():
            if record["path"] == "/plans" and record["status"] == 201:
                plan_day_key = str(record["request_body"]["day"])
                plan_contexts[plan_day_key] = (
                    record["plan_event_seq"],
                    record["plan_release_count"],
                    record["plan_change_count"],
                    record["request_yank_count"],
                    record["request_freeze_count"],
                    record["request_acceptance_count"],
                    tuple(record["plan_exploited_advisories"]),
                )
    _validate_plan_policies(
        plans,
        plan_contexts,
        deployments,
        releases,
        advisories,
        scans,
        amendments,
        withdrawals,
        acceptances,
        changes,
        yanks,
        freezes,
        exposures,
    )

    state["releases"] = releases
    state["yanks"] = yanks
    state["freezes"] = freezes
    state["advisories"] = advisories
    state["amendments"] = amendments
    state["withdrawals"] = withdrawals
    state["acceptances"] = acceptances
    state["deployments"] = deployments
    state["scans"] = scans
    state["changes"] = changes
    state["token_changes"] = token_changes
    state["exposures"] = exposures
    state["plans"] = plans
    state["idempotency"] = idempotency
    return state


def validate_export_document(doc: Any) -> dict:
    if type(doc) is dict and doc.get("format") == STAGE1_FORMAT:
        return validate_state(convert_stage1_document(doc))
    if type(doc) is dict and doc.get("format") == STAGE2_FORMAT:
        return validate_state(convert_stage2_document(doc))
    if type(doc) is dict and doc.get("format") == STAGE3_FORMAT:
        try:
            return validate_state(convert_stage3_document(doc))
        except ApiError:
            raise
        except Exception as exc:
            raise validation_error("invalid stage-3 export document") from exc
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


def _apply_op(state: dict, op: dict) -> None:
    kind = op.get("op")
    path = op.get("path")
    if not isinstance(path, list) or not path or any(type(part) is not str for part in path):
        raise ValueError("invalid journal op path")
    if kind == "set":
        if "value" not in op:
            raise ValueError("set op missing value")
        value = op["value"]
        if len(path) == 1:
            state[path[0]] = value
            return
        current = state
        for part in path[:-1]:
            nxt = current.get(part)
            if nxt is None:
                nxt = {}
                current[part] = nxt
            if type(nxt) is not dict:
                raise ValueError("set op parent is not an object")
            current = nxt
        current[path[-1]] = value
    elif kind == "append":
        if "value" not in op:
            raise ValueError("append op missing value")
        current = state
        for part in path:
            current = current[part]
        if type(current) is not list:
            raise ValueError("append op target is not a list")
        current.append(op["value"])
    elif kind == "del":
        current = state
        for part in path[:-1]:
            current = current[part]
        if type(current) is not dict:
            raise ValueError("del op parent is not an object")
        del current[path[-1]]
    else:
        raise ValueError("unknown journal op")


def _apply_ops(state: dict, ops: list) -> None:
    if type(ops) is not list:
        raise ValueError("journal ops must be a list")
    for op in ops:
        if type(op) is not dict:
            raise ValueError("journal op must be an object")
        _apply_op(state, op)


class Mutation:
    """Collects incremental state mutations for one atomic durable commit."""

    def __init__(self, store: "StateStore") -> None:
        self.store = store
        self.ops: list[dict] = []

    def set(self, path: list[str], value: Any) -> None:
        op = {"op": "set", "path": list(path), "value": value}
        _apply_op(self.store.state, op)
        self.ops.append(op)

    def append(self, path: list[str], value: Any) -> None:
        op = {"op": "append", "path": list(path), "value": value}
        _apply_op(self.store.state, op)
        self.ops.append(op)

    def delete(self, path: list[str]) -> None:
        op = {"op": "del", "path": list(path)}
        _apply_op(self.store.state, op)
        self.ops.append(op)

    def accept_day(self, day: int, status: int) -> None:
        if status in (200, 201) and day > self.store.state["highest_day"]:
            self.set(["highest_day"], day)


class StateStore:
    """Single-process state store with a global lock and an incremental journal."""

    def __init__(self, data_dir: str) -> None:
        self.data_dir = data_dir
        self.state_path = os.path.join(data_dir, "state.json")
        self.journal_path = os.path.join(data_dir, "journal.log")
        self.lock = threading.Lock()
        self.state: dict = {}
        self.generation = ""
        self.seq = 0
        self._exposure_keys_cache: list[str] | None = None
        self._plan_candidates_cache = None
        self._summary_cache: bytes | None = None
        self._history_index = None
        os.makedirs(data_dir, exist_ok=True)
        self._load()
        self._ensure_journal()

    def _write_snapshot(self, generation: str, state: dict) -> None:
        wrapper = {
            "generation": generation,
            "document": make_export_document(state),
        }
        payload = canonical_json(wrapper)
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

    def _truncate_journal(self) -> None:
        fd = os.open(self.journal_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _ensure_journal(self) -> None:
        if not os.path.exists(self.journal_path):
            fd = os.open(self.journal_path, os.O_WRONLY | os.O_CREAT, 0o600)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            dir_fd = os.open(self.data_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)

    def _replace_journal_bytes(self, payload: bytes) -> None:
        temp_path = f"{self.journal_path}.tmp.{os.getpid()}.{threading.get_ident()}"
        try:
            with open(temp_path, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, self.journal_path)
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

    def _load(self) -> None:
        if os.path.exists(self.state_path):
            with open(self.state_path, "rb") as handle:
                raw = handle.read()
            try:
                doc = parse_strict_json(raw)
            except StrictJsonError as exc:
                raise RuntimeError(f"corrupt state file {self.state_path}: {exc}") from exc
            try:
                if (
                    type(doc) is dict
                    and set(doc.keys()) == {"generation", "document"}
                ):
                    generation = doc["generation"]
                    if type(generation) is not str or generation == "":
                        raise validation_error("invalid snapshot generation")
                    state = validate_export_document(doc["document"])
                else:
                    generation = "legacy"
                    state = validate_export_document(doc)
            except Exception as exc:
                raise RuntimeError(f"invalid state file {self.state_path}: {exc}") from exc
        else:
            state = empty_state()
            generation = uuid.uuid4().hex

        seq, kept_payload, needs_cleanup = self._replay_journal(generation, state)
        if needs_cleanup:
            self._replace_journal_bytes(kept_payload)
        if seq > 0:
            try:
                state = validate_export_document(make_export_document(state))
            except Exception as exc:
                raise RuntimeError(f"invalid state after journal replay: {exc}") from exc
        self.state = state
        self.generation = generation
        self.seq = seq

    def _replay_journal(self, generation: str, state: dict) -> tuple[int, bytes, bool]:
        if not os.path.exists(self.journal_path):
            return 0, b"", False
        with open(self.journal_path, "rb") as handle:
            raw = handle.read()
        if raw == b"":
            return 0, b"", False

        parts = raw.split(b"\n")
        complete_lines = parts[:-1]
        expected_seq = 0
        kept_chunks = []
        for index, raw_line in enumerate(complete_lines):
            is_last = index == len(complete_lines) - 1
            try:
                entry = parse_strict_json(raw_line)
                if type(entry) is not dict or set(entry.keys()) != {"seq", "generation", "ops"}:
                    raise ValueError("invalid journal entry shape")
                if type(entry["seq"]) is not int or type(entry["generation"]) is not str:
                    raise ValueError("invalid journal entry fields")
                if entry["generation"] != generation:
                    continue
                if entry["seq"] != expected_seq + 1:
                    raise ValueError("journal sequence mismatch")
                _apply_ops(state, entry["ops"])
                expected_seq = entry["seq"]
                kept_chunks.append(raw_line + b"\n")
            except Exception as exc:
                if is_last:
                    break
                raise RuntimeError(f"corrupt journal entry at line {index}: {exc}") from exc

        kept_payload = b"".join(kept_chunks)
        needs_cleanup = kept_payload != raw
        return expected_seq, kept_payload, needs_cleanup

    def _append_journal_entry(self, entry: dict) -> None:
        line = canonical_json(entry) + b"\n"
        fd = os.open(self.journal_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short journal write")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)

    def begin(self) -> Mutation:
        return Mutation(self)

    def commit(self, tx: Mutation) -> None:
        if not tx.ops:
            return
        entry = {
            "seq": self.seq + 1,
            "generation": self.generation,
            "ops": tx.ops,
        }
        self._append_journal_entry(entry)
        self.seq += 1
        summary_dirty = False
        history_dirty = False
        for op in tx.ops:
            if not isinstance(op, dict) or not op.get("path"):
                continue
            collection = op["path"][0]
            if collection == "exposures":
                self._exposure_keys_cache = None
            if collection in (
                "deployments",
                "exposures",
                "advisories",
                "releases",
                "yanks",
                "freezes",
                "acceptances",
            ):
                self._plan_candidates_cache = None
            if collection in (
                "deployments",
                "exposures",
                "advisories",
                "highest_day",
                "acceptances",
            ):
                summary_dirty = True
            if collection in (
                "deployments",
                "exposures",
                "advisories",
                "scans",
                "changes",
                "releases",
                "accept_seq",
                "acceptances",
            ):
                history_dirty = True
        if summary_dirty:
            self._summary_cache = None
        if history_dirty:
            self._history_index = None

    def get_plan_candidates(self, builder, key=()):
        if self._plan_candidates_cache is None:
            self._plan_candidates_cache = {}
        cached = self._plan_candidates_cache.get(key)
        if cached is None:
            cached = builder()
            self._plan_candidates_cache[key] = cached
        return cached

    def sorted_exposure_keys(self) -> list[str]:
        if self._exposure_keys_cache is None:
            exposures = self.state["exposures"]
            self._exposure_keys_cache = sorted(
                exposures.keys(),
                key=lambda key: (exposures[key]["deployment_id"], exposures[key]["advisory_id"]),
            )
        return self._exposure_keys_cache

    def _replace_state(self, new_state: dict) -> None:
        generation = uuid.uuid4().hex
        self._write_snapshot(generation, new_state)
        self._truncate_journal()
        self.state = new_state
        self.generation = generation
        self.seq = 0
        self._exposure_keys_cache = None
        self._plan_candidates_cache = None
        self._summary_cache = None
        self._history_index = None

    def get_history_index(self):
        if self._history_index is None:
            from .history import HistoryIndex

            self._history_index = HistoryIndex(self.state)
        return self._history_index

    def reset(self, body: Any) -> None:
        new_state = validate_reset_body(body)
        self._replace_state(new_state)

    def export_document(self) -> dict:
        return make_export_document(self.state)

    def export_bytes(self) -> bytes:
        return canonical_json(make_export_document(self.state))

    def import_document(self, doc: Any) -> None:
        new_state = validate_export_document(doc)
        self._replace_state(new_state)
