"""HTTP API dispatch and endpoint handlers."""

from __future__ import annotations

import re
from typing import Any, Callable
from urllib.parse import parse_qsl

from .auth import (
    authenticate,
    check_repeated_idempotency,
    require_may,
    validate_idempotency_key_header,
)
from .errors import ApiError, conflict, not_found, validation_error
from .jsonio import json_bytes, parse_json_object
from .plans import frozen_deployments_for_day
from .requirements import DeploymentRequirementGraph, build_release_catalog
from .stage3_plans import Stage3PlanSelector
from .state import StateStore
from .timeline import ExposureEngine
from .validation import (
    fix_by_offset,
    validate_acceptance_body,
    validate_advisory_body,
    validate_amendment_body,
    validate_change_body,
    validate_day,
    validate_exploited_body,
    validate_freeze_body,
    validate_id,
    validate_plan_body,
    validate_release_body,
    validate_scan_body,
    validate_token_body,
    validate_withdrawal_body,
    validate_yank_body,
)
from .versions import (
    optional_ecosystem,
    parse_version,
    same_version,
    validate_ecosystem,
    version_in_ranges,
)

_ADVISORY_EXPLOITED_PATH = re.compile(r"^/advisories/([^/]*)/exploited$")
_ADVISORY_AMENDMENTS_PATH = re.compile(r"^/advisories/([^/]*)/amendments$")
_ADVISORY_WITHDRAWAL_PATH = re.compile(r"^/advisories/([^/]*)/withdrawal$")
_ADVISORY_PATH = re.compile(r"^/advisories/([^/]*)$")
_DEPLOYMENT_PATH = re.compile(r"^/deployments/([^/]*)$")
_SCAN_PATH_RE_DISPATCH = re.compile(r"^/deployments/([^/]*)/scans$")
_CHANGE_PATH_RE_DISPATCH = re.compile(r"^/deployments/([^/]*)/changes$")
_LIMIT_RE = re.compile(r"0|[1-9][0-9]*")
_DAY_QUERY_RE = re.compile(r"0|[1-9][0-9]*")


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


def _deployment_view(deployment: dict) -> dict:
    return {
        "deployment_id": deployment["deployment_id"],
        "team_id": deployment["team_id"],
        "criticality": deployment["criticality"],
        "windows": list(deployment["windows"]),
        "packages": [dict(item) for item in deployment["packages"]],
        "last_scan_day": deployment["last_scan_day"],
    }


def _next_event_seq(state: dict) -> int:
    max_seq = 0
    for scan in state["scans"]:
        if scan["event_seq"] > max_seq:
            max_seq = scan["event_seq"]
    for advisory in state["advisories"].values():
        if advisory["event_seq"] > max_seq:
            max_seq = advisory["event_seq"]
    for amendment in state["amendments"]:
        if amendment["event_seq"] > max_seq:
            max_seq = amendment["event_seq"]
    for withdrawal in state["withdrawals"]:
        if withdrawal["event_seq"] > max_seq:
            max_seq = withdrawal["event_seq"]
    return max_seq + 1


def _exposure_view(
    exposure: dict,
    advisory: dict,
    highest_day: int,
    accepted_until: int | None,
) -> dict:
    return {
        "deployment_id": exposure["deployment_id"],
        "advisory_id": exposure["advisory_id"],
        "ecosystem": advisory["ecosystem"],
        "package": advisory["package"],
        "version": exposure["version"],
        "via": list(exposure["via"]),
        "opened_day": exposure["opened_day"],
        "fix_by": exposure["fix_by"],
        "exploited": advisory["exploited_day"] is not None,
        "overdue": accepted_until is None and highest_day > exposure["fix_by"],
        "accepted_until": accepted_until,
    }


def _historical_exposure_view(
    exposure: dict,
    advisory: dict,
    as_of: int,
    via: list[str],
    exploited_day: int | None,
    accepted_until: int | None,
) -> dict:
    return {
        "deployment_id": exposure["deployment_id"],
        "advisory_id": exposure["advisory_id"],
        "ecosystem": advisory["ecosystem"],
        "package": advisory["package"],
        "version": exposure["version"],
        "via": list(via),
        "opened_day": exposure["opened_day"],
        "fix_by": exposure["fix_by"],
        "exploited": exploited_day is not None and exploited_day <= as_of,
        "overdue": accepted_until is None and as_of > exposure["fix_by"],
        "accepted_until": accepted_until,
    }


def _acceptance_until_map(acceptances: list[dict], read_day: int) -> dict[str, int]:
    result: dict[str, int] = {}
    for acceptance in acceptances:
        if acceptance["from"] <= read_day <= acceptance["until"]:
            key = f"{acceptance['deployment_id']}/{acceptance['advisory_id']}"
            current = result.get(key)
            if current is None or acceptance["until"] > current:
                result[key] = acceptance["until"]
    return result


def _store_refusal(
    store,
    caller,
    key,
    path,
    body,
    status,
    code,
    message,
    request_highest_day,
    unreleased_pairs=None,
):
    tx = store.begin()
    response = {"error": {"code": code, "message": message}}
    tx.set(
        ["idempotency", caller.key, key],
        {
            "path": path,
            "request_body": body,
            "status": status,
            "response_body": response,
            "request_highest_day": request_highest_day,
            "unreleased_pairs": list(unreleased_pairs or []),
            "plan_event_seq": 0,
            "plan_release_count": 0,
            "plan_change_count": 0,
            "plan_exploited_advisories": [],
            "request_yank_count": len(store.state["yanks"]),
            "request_freeze_count": len(store.state["freezes"]),
            "request_acceptance_count": len(store.state["acceptances"]),
        },
    )
    store.commit(tx)
    return status, json_bytes(response)


def _run_idempotent(
    store: StateStore,
    headers: Any,
    path: str,
    body_bytes: bytes,
    *,
    allowed: tuple[str, ...],
    validate_body: Callable[[Any], dict] | None = None,
    validate_body_with_context: Callable[[Any, Any], dict] | None = None,
    state_action: Callable[[Any, dict, Any, Any], tuple[int, dict]],
    path_check: Callable[[Any], Any] | None = None,
    max_late_days: int | None = None,
):
    state = store.state
    caller = authenticate(state, headers)
    require_may(caller, allowed)
    context = path_check(caller) if path_check is not None else None
    body = parse_json_object(body_bytes)
    if validate_body_with_context is not None:
        parsed = validate_body_with_context(body, context)
    else:
        parsed = validate_body(body)
    key = validate_idempotency_key_header(headers)
    replay = check_repeated_idempotency(state, caller, key, path, body)
    if replay is not None:
        return replay[0], json_bytes(replay[1])
    request_highest_day = state["highest_day"]
    day = parsed["day"]
    minimum_day = (
        request_highest_day - max_late_days
        if max_late_days is not None
        else request_highest_day
    )
    if max_late_days is not None:
        minimum_day = max(minimum_day, state.get("takeover_floor", 0))
    if day < minimum_day:
        return _store_refusal(
            store,
            caller,
            key,
            path,
            body,
            409,
            "stale_time",
            "day is lower than the highest accepted day",
            request_highest_day,
        )
    request_yank_count = len(state["yanks"])
    request_freeze_count = len(state["freezes"])
    request_acceptance_count = len(state["acceptances"])
    accept_seq = state["accept_seq"] + 1
    tx = store.begin()
    tx.next_accept_seq = accept_seq
    try:
        status, response = state_action(caller, parsed, context, tx)
    except ApiError as exc:
        if tx.ops:
            raise
        if exc.status in (404, 409):
            extra = getattr(exc, "idempotency_extra", None) or {}
            return _store_refusal(
                store,
                caller,
                key,
                path,
                body,
                exc.status,
                exc.code,
                exc.message,
                request_highest_day,
                extra.get("unreleased_pairs"),
            )
        raise
    tx.set(["accept_seq"], accept_seq)
    record = {
        "path": path,
        "request_body": body,
        "status": status,
        "response_body": response,
        "request_highest_day": request_highest_day,
        "unreleased_pairs": [],
        "plan_event_seq": 0,
        "plan_release_count": 0,
        "plan_change_count": 0,
        "plan_exploited_advisories": [],
        "request_yank_count": request_yank_count,
        "request_freeze_count": request_freeze_count,
        "request_acceptance_count": request_acceptance_count,
        "accept_seq": accept_seq,
    }
    if _SCAN_PATH_RE_DISPATCH.fullmatch(path) is not None and status == 200:
        record["scan_event_seq"] = state["scans"][-1]["event_seq"]
    if path == "/plans" and status == 201:
        record["plan_event_seq"] = _next_event_seq(state) - 1
        record["plan_release_count"] = len(state["releases"])
        record["plan_change_count"] = len(state["changes"])
        record["plan_exploited_advisories"] = sorted(
            advisory_id
            for advisory_id, advisory in state["advisories"].items()
            if advisory["exploited_day"] is not None
        )
    tx.set(["idempotency", caller.key, key], record)
    store.commit(tx)
    return status, json_bytes(response)


def _handle_tokens(store: StateStore, headers: Any, path: str, body_bytes: bytes):
    state = store.state

    def state_action(caller, parsed, context, tx):
        if parsed["kind"] == "team":
            if parsed["team_id"] not in state["teams"]:
                raise not_found("team not found")
        new_token = parsed["token"]
        if new_token in set(state["used_tokens"]):
            raise conflict("token_taken", "token has already been held by a caller")
        day = parsed["day"]
        if parsed["kind"] == "team":
            team_id = parsed["team_id"]
            team = dict(state["teams"][team_id])
            old_token = team["token"]
            team["token"] = new_token
            tx.set(["teams", team_id], team)
            role = "team"
            response = {"token": {"team_id": team_id, "day": day}}
        else:
            role = parsed["role"]
            team_id = None
            old_token = state[f"{role}_token"]
            tx.set([f"{role}_token"], new_token)
            response = {"token": {"role": role, "day": day}}
        tx.append(
            ["token_changes"],
            {
                "role": role,
                "team_id": team_id,
                "old_token": old_token,
                "new_token": new_token,
                "day": day,
            },
        )
        tx.set(["used_tokens"], sorted(set(state["used_tokens"]) | {new_token}))
        tx.accept_day(day, 200)
        return 200, response

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("ops",),
        validate_body=validate_token_body,
        state_action=state_action,
    )


def _handle_releases(store: StateStore, headers: Any, path: str, body_bytes: bytes):
    state = store.state

    def state_action(caller, parsed, context, tx):
        ecosystem = parsed["ecosystem"]
        package = parsed["package"]
        version = parsed["version"]
        day = parsed["day"]
        if any(
            item["ecosystem"] == ecosystem
            and item["package"] == package
            and same_version(ecosystem, item["version"], version)
            for item in state["releases"]
        ):
            raise conflict("already_released", "package version is already released")
        requires = [
            {"package": item["package"], "range": dict(item["range"])}
            for item in parsed["requires"]
        ]
        record = {
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "day": day,
            "requires": requires,
        }
        tx.append(["releases"], record)
        tx.accept_day(day, 201)
        response_record = {
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "day": day,
            "requires": [
                {"package": item["package"], "range": dict(item["range"])}
                for item in requires
            ],
        }
        return 201, {"release": response_record}

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("feed",),
        validate_body=validate_release_body,
        state_action=state_action,
    )


def _handle_advisories(store: StateStore, headers: Any, path: str, body_bytes: bytes):
    state = store.state

    def state_action(caller, parsed, context, tx):
        advisory_id = parsed["advisory_id"]
        if advisory_id in state["advisories"]:
            raise conflict("already_exists", "advisory already exists")
        day = parsed["day"]
        advisory = {
            "advisory_id": advisory_id,
            "ecosystem": parsed["ecosystem"],
            "package": parsed["package"],
            "ranges": [dict(rng) for rng in parsed["ranges"]],
            "severity": parsed["severity"],
            "likelihood": parsed["likelihood"],
            "published_day": day,
            "exploited_day": None,
            "amended_day": None,
            "withdrawn_day": None,
            "published_ranges": [dict(rng) for rng in parsed["ranges"]],
            "published_severity": parsed["severity"],
            "exploited_flag_day": None,
            "event_seq": _next_event_seq(state),
            "accept_seq": tx.next_accept_seq,
            "exploited_accept_seq": None,
        }
        tx.set(["advisories", advisory_id], advisory)
        offset = fix_by_offset(advisory["severity"])
        release_catalog = build_release_catalog(state["releases"])
        for deployment_id, deployment in state["deployments"].items():
            for item in deployment["packages"]:
                if (
                    item["ecosystem"] != advisory["ecosystem"]
                    or item["package"] != advisory["package"]
                ):
                    continue
                if version_in_ranges(
                    item["version"], advisory["ranges"], advisory["ecosystem"]
                ):
                    graph = DeploymentRequirementGraph(
                        deployment["packages"],
                        release_catalog=release_catalog,
                    )
                    exposure = {
                        "deployment_id": deployment_id,
                        "advisory_id": advisory_id,
                        "ecosystem": advisory["ecosystem"],
                        "opened_day": day,
                        "fix_by": day + offset,
                        "version": item["version"],
                        "via": graph.via(
                            advisory["ecosystem"], advisory["package"]
                        ),
                    }
                    tx.set(["exposures", f"{deployment_id}/{advisory_id}"], exposure)
                break
        tx.accept_day(day, 201)
        return 201, {"advisory": _advisory_view(advisory)}

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("feed",),
        validate_body=validate_advisory_body,
        state_action=state_action,
    )


def _handle_yanks(store: StateStore, headers: Any, path: str, body_bytes: bytes):
    state = store.state

    def state_action(caller, parsed, context, tx):
        ecosystem = parsed["ecosystem"]
        package = parsed["package"]
        version = parsed["version"]
        day = parsed["day"]
        target_release = None
        for release in state["releases"]:
            if (
                release["ecosystem"] == ecosystem
                and release["package"] == package
                and same_version(ecosystem, release["version"], version)
            ):
                target_release = release
                break
        if target_release is None:
            exc = conflict(
                "unknown_release",
                "yank lists a version that has not been released",
            )
            exc.idempotency_extra = {
                "unreleased_pairs": [
                    {
                        "ecosystem": ecosystem,
                        "package": package,
                        "version": version,
                    }
                ]
            }
            raise exc
        released_text = target_release["version"]
        for yank in state["yanks"]:
            if (
                yank["ecosystem"] == ecosystem
                and yank["package"] == package
                and same_version(ecosystem, yank["version"], released_text)
            ):
                raise conflict("already_yanked", "release is already yanked")
        record = {
            "ecosystem": ecosystem,
            "package": package,
            "version": released_text,
            "day": day,
        }
        tx.append(["yanks"], dict(record))
        tx.accept_day(day, 200)
        return 200, {"yank": dict(record)}

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("feed",),
        validate_body=validate_yank_body,
        state_action=state_action,
    )


def _handle_freezes(store: StateStore, headers: Any, path: str, body_bytes: bytes):
    state = store.state

    def state_action(caller, parsed, context, tx):
        deployment_id = parsed["deployment_id"]
        deployment = state["deployments"].get(deployment_id)
        if deployment is None or (
            caller.kind == "team" and deployment["team_id"] != caller.team_id
        ):
            raise not_found("deployment not found")
        day = parsed["day"]
        record = {
            "deployment_id": deployment_id,
            "from": parsed["from"],
            "until": parsed["until"],
            "day": day,
        }
        tx.append(["freezes"], dict(record))
        tx.accept_day(day, 201)
        return 201, {"freeze": dict(record)}

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("team", "ops"),
        validate_body=validate_freeze_body,
        state_action=state_action,
    )


def _handle_amendments(
    store: StateStore,
    headers: Any,
    path: str,
    advisory_id: str,
    body_bytes: bytes,
):
    state = store.state

    def path_check(caller):
        validate_id(advisory_id, "advisory_id")
        advisory = state["advisories"].get(advisory_id)
        if advisory is None:
            raise not_found("advisory not found")
        return advisory_id

    def validate_with_context(body, context):
        return validate_amendment_body(body, state["advisories"][context]["ecosystem"])

    def state_action(caller, parsed, context, tx):
        current = state["advisories"][advisory_id]
        if current["withdrawn_day"] is not None:
            raise conflict("withdrawn", "advisory is withdrawn")
        day = parsed["day"]
        new_ranges = (
            [dict(rng) for rng in parsed["ranges"]]
            if parsed["ranges"] is not None
            else [dict(rng) for rng in current["ranges"]]
        )
        new_severity = (
            parsed["severity"]
            if parsed["severity"] is not None
            else current["severity"]
        )
        event_seq = _next_event_seq(state)
        advisory = dict(current)
        advisory["ranges"] = new_ranges
        advisory["severity"] = new_severity
        advisory["amended_day"] = day

        old_exposures = dict(state["exposures"])
        updates = []
        release_catalog = None
        offset = fix_by_offset(new_severity)
        for deployment_id, deployment in state["deployments"].items():
            item = None
            for package_item in deployment["packages"]:
                if (
                    package_item["ecosystem"] == advisory["ecosystem"]
                    and package_item["package"] == advisory["package"]
                ):
                    item = package_item
                    break
            key = f"{deployment_id}/{advisory_id}"
            existing = old_exposures.get(key)
            if item is not None and version_in_ranges(
                item["version"], new_ranges, advisory["ecosystem"]
            ):
                if release_catalog is None:
                    release_catalog = build_release_catalog(state["releases"])
                graph = DeploymentRequirementGraph(
                    deployment["packages"], release_catalog=release_catalog
                )
                via = graph.via(advisory["ecosystem"], advisory["package"])
                if existing is not None:
                    updated = dict(existing)
                    updated["version"] = item["version"]
                    updated["via"] = via
                    updated["fix_by"] = existing["opened_day"] + offset
                    updates.append(("set", key, updated))
                else:
                    updates.append(
                        (
                            "set",
                            key,
                            {
                                "deployment_id": deployment_id,
                                "advisory_id": advisory_id,
                                "ecosystem": advisory["ecosystem"],
                                "opened_day": day,
                                "fix_by": day + offset,
                                "version": item["version"],
                                "via": via,
                            },
                        )
                    )
            elif existing is not None:
                updates.append(("del", key, None))

        tx.set(["advisories", advisory_id], advisory)
        tx.append(
            ["amendments"],
            {
                "advisory_id": advisory_id,
                "day": day,
                "ranges": [dict(rng) for rng in new_ranges],
                "severity": new_severity,
                "event_seq": event_seq,
                "accept_seq": tx.next_accept_seq,
            },
        )
        for kind, key, value in updates:
            if kind == "set":
                tx.set(["exposures", key], value)
            else:
                tx.delete(["exposures", key])
        tx.accept_day(day, 200)
        return 200, {"advisory": _advisory_view(advisory)}

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("feed",),
        validate_body_with_context=validate_with_context,
        path_check=path_check,
        state_action=state_action,
    )


def _handle_withdrawal(
    store: StateStore,
    headers: Any,
    path: str,
    advisory_id: str,
    body_bytes: bytes,
):
    state = store.state

    def path_check(caller):
        validate_id(advisory_id, "advisory_id")
        advisory = state["advisories"].get(advisory_id)
        if advisory is None:
            raise not_found("advisory not found")
        return advisory_id

    def state_action(caller, parsed, context, tx):
        current = state["advisories"][advisory_id]
        if current["withdrawn_day"] is not None:
            raise conflict("withdrawn", "advisory is withdrawn")
        day = parsed["day"]
        event_seq = _next_event_seq(state)
        advisory = dict(current)
        advisory["withdrawn_day"] = day
        exposure_keys = [
            key
            for key, exposure in state["exposures"].items()
            if exposure["advisory_id"] == advisory_id
        ]
        tx.set(["advisories", advisory_id], advisory)
        tx.append(
            ["withdrawals"],
            {
                "advisory_id": advisory_id,
                "day": day,
                "event_seq": event_seq,
                "accept_seq": tx.next_accept_seq,
            },
        )
        for key in exposure_keys:
            tx.delete(["exposures", key])
        tx.accept_day(day, 200)
        return 200, {"advisory": _advisory_view(advisory)}

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("feed",),
        validate_body=validate_withdrawal_body,
        path_check=path_check,
        state_action=state_action,
    )


def _handle_acceptances(
    store: StateStore, headers: Any, path: str, body_bytes: bytes
):
    state = store.state

    def state_action(caller, parsed, context, tx):
        deployment_id = parsed["deployment_id"]
        advisory_id = parsed["advisory_id"]
        deployment = state["deployments"].get(deployment_id)
        if deployment is None or (
            caller.kind == "team" and deployment["team_id"] != caller.team_id
        ):
            raise not_found("deployment not found")
        key = f"{deployment_id}/{advisory_id}"
        if key not in state["exposures"]:
            raise conflict(
                "not_exposed",
                "deployment has no open exposure to advisory",
            )
        day = parsed["day"]
        until = parsed["until"]
        record = {
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "from": day,
            "until": until,
            "accept_seq": tx.next_accept_seq,
        }
        tx.append(["acceptances"], record)
        tx.accept_day(day, 201)
        response = {
            "acceptance": {
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "from": day,
                "until": until,
            }
        }
        return 201, response

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("team", "ops"),
        validate_body=validate_acceptance_body,
        state_action=state_action,
    )


def _handle_exploited(
    store: StateStore,
    headers: Any,
    path: str,
    advisory_id: str,
    body_bytes: bytes,
):
    state = store.state

    def path_check(caller):
        validate_id(advisory_id, "advisory_id")
        advisory = state["advisories"].get(advisory_id)
        if advisory is None:
            raise not_found("advisory not found")
        return advisory_id

    def state_action(caller, parsed, context, tx):
        current = state["advisories"][advisory_id]
        if current["withdrawn_day"] is not None:
            raise conflict("withdrawn", "advisory is withdrawn")
        if current["exploited_day"] is not None:
            raise conflict("already_exploited", "advisory is already flagged as exploited")
        day = parsed["day"]
        since = parsed["since"]
        if since is not None and since < current["published_day"]:
            raise conflict(
                "before_publication",
                "since is earlier than the advisory's published_day",
            )
        advisory = dict(current)
        advisory["exploited_day"] = since if since is not None else day
        advisory["exploited_flag_day"] = day
        advisory["exploited_accept_seq"] = tx.next_accept_seq
        tx.set(["advisories", advisory_id], advisory)
        tx.accept_day(day, 200)
        return 200, {"advisory": _advisory_view(advisory)}

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("feed",),
        validate_body=validate_exploited_body,
        path_check=path_check,
        state_action=state_action,
    )


def _handle_get_advisory(store: StateStore, headers: Any, advisory_id: str):
    state = store.state
    caller = authenticate(state, headers)
    require_may(caller, ("ops",))
    validate_id(advisory_id, "advisory_id")
    advisory = state["advisories"].get(advisory_id)
    if advisory is None:
        raise not_found("advisory not found")
    return 200, json_bytes({"advisory": _advisory_view(advisory)})


def _handle_scans(
    store: StateStore,
    headers: Any,
    path: str,
    deployment_id: str,
    body_bytes: bytes,
):
    state = store.state

    def path_check(caller):
        validate_id(deployment_id, "deployment_id")
        if deployment_id not in state["deployments"]:
            raise not_found("deployment not found")
        return deployment_id

    def state_action(caller, parsed, context, tx):
        day = parsed["day"]
        request_highest_day = state["highest_day"]
        was_late = day < request_highest_day
        released_versions: dict[tuple[str, str], dict] = {}
        for release in state["releases"]:
            eco = release["ecosystem"]
            released_versions.setdefault((eco, release["package"]), {})[
                parse_version(eco, release["version"])
            ] = release["day"]
        unreleased = []
        for item in parsed["packages"]:
            eco = item["ecosystem"]
            parsed_item_version = parse_version(eco, item["version"])
            release_day = released_versions.get((eco, item["package"]), {}).get(
                parsed_item_version
            )
            if release_day is None or release_day > day:
                unreleased.append(
                    {
                        "ecosystem": eco,
                        "package": item["package"],
                        "version": item["version"],
                    }
                )
        if unreleased:
            exc = conflict(
                "unknown_release",
                "scan lists a package version that has not been released",
            )
            exc.idempotency_extra = {"unreleased_pairs": unreleased}
            raise exc
        new_packages = sorted(
            (
                {
                    "ecosystem": item["ecosystem"],
                    "package": item["package"],
                    "version": item["version"],
                }
                for item in parsed["packages"]
            ),
            key=lambda item: (item["ecosystem"], item["package"]),
        )
        event_seq = _next_event_seq(state)
        tx.append(
            ["scans"],
            {
                "deployment_id": deployment_id,
                "day": day,
                "packages": [dict(item) for item in new_packages],
                "source": "direct",
                "event_seq": event_seq,
                "accept_seq": tx.next_accept_seq,
            },
        )
        current_deployment = state["deployments"][deployment_id]
        deployment = dict(current_deployment)
        if (
            current_deployment["last_scan_day"] is None
            or day >= current_deployment["last_scan_day"]
        ):
            deployment["packages"] = new_packages
            deployment["last_scan_day"] = day
            tx.set(["deployments", deployment_id], deployment)

        if was_late:
            engine = ExposureEngine(
                state["deployments"],
                state["advisories"],
                state["scans"],
                state["releases"],
                state["amendments"],
                state["withdrawals"],
            )
            engine.process_all()
            recomputed = engine.snapshot_exposures(compute_via=True)
            old_exposures = dict(state["exposures"])
            for key in old_exposures:
                if key not in recomputed:
                    tx.delete(["exposures", key])
            for key, record in recomputed.items():
                if old_exposures.get(key) != record:
                    tx.set(["exposures", key], record)
        else:
            running = {
                (item["ecosystem"], item["package"]): item["version"]
                for item in new_packages
            }
            new_hold: dict[str, str] = {}
            for advisory_id, advisory in state["advisories"].items():
                if advisory["withdrawn_day"] is not None:
                    continue
                version = running.get((advisory["ecosystem"], advisory["package"]))
                if version is not None and version_in_ranges(
                    version, advisory["ranges"], advisory["ecosystem"]
                ):
                    new_hold[advisory_id] = version
            prefix = f"{deployment_id}/"
            old_exposures: dict[str, dict] = {}
            for key, exposure in state["exposures"].items():
                if key.startswith(prefix):
                    old_exposures[exposure["advisory_id"]] = exposure
            graph = DeploymentRequirementGraph(
                new_packages, state["releases"]
            )
            for advisory_id in old_exposures:
                if advisory_id not in new_hold:
                    tx.delete(["exposures", f"{deployment_id}/{advisory_id}"])
            for advisory_id, version in new_hold.items():
                advisory = state["advisories"][advisory_id]
                via = graph.via(advisory["ecosystem"], advisory["package"])
                old = old_exposures.get(advisory_id)
                if old is not None:
                    updated = dict(old)
                    updated["version"] = version
                    updated["via"] = via
                    updated["fix_by"] = old["opened_day"] + fix_by_offset(
                        advisory["severity"]
                    )
                    if updated != old:
                        tx.set(
                            ["exposures", f"{deployment_id}/{advisory_id}"],
                            updated,
                        )
                else:
                    exposure = {
                        "deployment_id": deployment_id,
                        "advisory_id": advisory_id,
                        "ecosystem": advisory["ecosystem"],
                        "opened_day": day,
                        "fix_by": day + fix_by_offset(advisory["severity"]),
                        "version": version,
                        "via": via,
                    }
                    tx.set(
                        ["exposures", f"{deployment_id}/{advisory_id}"], exposure
                    )
        tx.accept_day(day, 200)
        return 200, {"deployment": _deployment_view(deployment)}

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("scanner",),
        validate_body=validate_scan_body,
        path_check=path_check,
        state_action=state_action,
        max_late_days=14,
    )


def _handle_get_deployment(
    store: StateStore, headers: Any, deployment_id: str, query: str
):
    state = store.state
    caller = authenticate(state, headers)
    require_may(caller, ("team", "ops"))
    validate_id(deployment_id, "deployment_id")
    deployment = state["deployments"].get(deployment_id)
    if deployment is None:
        raise not_found("deployment not found")
    if caller.kind == "team" and deployment["team_id"] != caller.team_id:
        raise not_found("deployment not found")
    as_of = _parse_as_of_query(
        query, state["highest_day"], state.get("as_of_floor", 0)
    )
    if as_of is None:
        return 200, json_bytes({"deployment": _deployment_view(deployment)})
    record = store.get_history_index().deployment_at(deployment_id, as_of)
    return 200, json_bytes({"deployment": record})


def _handle_changes(
    store: StateStore,
    headers: Any,
    path: str,
    deployment_id: str,
    body_bytes: bytes,
):
    state = store.state

    def path_check(caller):
        validate_id(deployment_id, "deployment_id")
        if deployment_id not in state["deployments"]:
            raise not_found("deployment not found")
        return deployment_id

    def state_action(caller, parsed, context, tx):
        day = parsed["day"]
        current = state["deployments"][deployment_id]
        criticality = (
            parsed["criticality"]
            if parsed["criticality"] is not None
            else current["criticality"]
        )
        windows = (
            list(parsed["windows"])
            if parsed["windows"] is not None
            else list(current["windows"])
        )
        deployment = dict(current)
        deployment["criticality"] = criticality
        deployment["windows"] = windows
        tx.set(["deployments", deployment_id], deployment)
        tx.append(
            ["changes"],
            {
                "deployment_id": deployment_id,
                "day": day,
                "criticality": criticality,
                "windows": list(windows),
                "previous_criticality": current["criticality"],
                "previous_windows": list(current["windows"]),
                "accept_seq": tx.next_accept_seq,
            },
        )
        tx.accept_day(day, 200)
        return 200, {"deployment": _deployment_view(deployment)}

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("ops",),
        validate_body=validate_change_body,
        path_check=path_check,
        state_action=state_action,
    )


def _parse_as_of_value(text: str, highest_day: int, floor: int = 0) -> int:
    if _DAY_QUERY_RE.fullmatch(text) is None:
        raise validation_error(
            "as_of must be an integer day from 0 to the highest accepted day"
        )
    try:
        value = int(text)
    except (ValueError, OverflowError) as exc:
        raise validation_error(
            "as_of must be an integer day from 0 to the highest accepted day"
        ) from exc
    if value > highest_day or value < floor:
        raise validation_error(
            "as_of must be an integer day from 0 to the highest accepted day"
        )
    return value


def _parse_as_of_query(query: str, highest_day: int, floor: int = 0) -> int | None:
    if query == "":
        return None
    try:
        pairs = parse_qsl(
            query, keep_blank_values=True, encoding="utf-8", errors="strict"
        )
    except Exception as exc:
        raise validation_error("malformed query string") from exc
    params: dict[str, str] = {}
    for key, value in pairs:
        if key != "as_of":
            raise validation_error(f"unknown query parameter: {key}")
        if key in params:
            raise validation_error(f"duplicate query parameter: {key}")
        params[key] = value
    if "as_of" not in params:
        return None
    return _parse_as_of_value(params["as_of"], highest_day, floor)


def _parse_known_value(
    text: str, as_of: int | None, highest_day: int, floor: int = 0
) -> int:
    if as_of is None:
        raise validation_error("known requires as_of")
    if _DAY_QUERY_RE.fullmatch(text) is None:
        raise validation_error(
            "known must be an integer day from as_of to the highest accepted day"
        )
    try:
        value = int(text)
    except (ValueError, OverflowError) as exc:
        raise validation_error(
            "known must be an integer day from as_of to the highest accepted day"
        ) from exc
    if value < as_of or value > highest_day or value < floor:
        raise validation_error(
            "known must be an integer day from as_of to the highest accepted day"
        )
    return value


def _parse_summary_query(
    query: str, highest_day: int, floor: int = 0, known_floor: int = 0
):
    if query == "":
        return None, None
    try:
        pairs = parse_qsl(
            query, keep_blank_values=True, encoding="utf-8", errors="strict"
        )
    except Exception as exc:
        raise validation_error("malformed query string") from exc
    params: dict[str, str] = {}
    as_of_values: list[str] = []
    known_values: list[str] = []
    for key, value in pairs:
        if key not in ("as_of", "known"):
            raise validation_error(f"unknown query parameter: {key}")
        if key == "as_of":
            as_of_values.append(value)
            continue
        if key == "known":
            known_values.append(value)
            continue
        if key in params:
            raise validation_error(f"duplicate query parameter: {key}")
        params[key] = value
    if len(as_of_values) > 1:
        raise validation_error("duplicate query parameter: as_of")
    as_of = (
        _parse_as_of_value(as_of_values[0], highest_day, floor)
        if as_of_values
        else None
    )
    if len(known_values) > 1:
        raise validation_error("duplicate query parameter: known")
    known = (
        _parse_known_value(
            known_values[0], as_of, highest_day, max(floor, known_floor)
        )
        if known_values
        else None
    )
    return as_of, known


def _parse_exposure_query(
    query: str, highest_day: int, floor: int = 0, known_floor: int = 0
):
    if query == "":
        return None, None, 100, None, None, None
    try:
        pairs = parse_qsl(query, keep_blank_values=True, encoding="utf-8", errors="strict")
    except Exception as exc:
        raise validation_error("malformed query string") from exc
    params: dict[str, str] = {}
    as_of_values: list[str] = []
    known_values: list[str] = []
    for key, value in pairs:
        if key not in (
            "deployment_id",
            "ecosystem",
            "limit",
            "after",
            "as_of",
            "known",
        ):
            raise validation_error(f"unknown query parameter: {key}")
        if key == "as_of":
            as_of_values.append(value)
            continue
        if key == "known":
            known_values.append(value)
            continue
        if key in params:
            raise validation_error(f"duplicate query parameter: {key}")
        params[key] = value
    deployment_id = None
    ecosystem = None
    limit = 100
    after = None
    if "deployment_id" in params:
        deployment_id = validate_id(params["deployment_id"], "deployment_id")
    if "ecosystem" in params:
        ecosystem = validate_ecosystem(params["ecosystem"], "ecosystem")
    if "limit" in params:
        text = params["limit"]
        if len(text) > 3 or _LIMIT_RE.fullmatch(text) is None:
            raise validation_error("limit must be an integer from 1 to 500")
        limit = int(text)
        if limit < 1 or limit > 500:
            raise validation_error("limit must be an integer from 1 to 500")
    if "after" in params:
        parts = params["after"].split("/")
        if len(parts) != 2:
            raise validation_error("after must be <deployment_id>/<advisory_id>")
        after = (
            validate_id(parts[0], "after deployment_id"),
            validate_id(parts[1], "after advisory_id"),
        )
    if len(as_of_values) > 1:
        raise validation_error("duplicate query parameter: as_of")
    as_of = (
        _parse_as_of_value(as_of_values[0], highest_day, floor)
        if as_of_values
        else None
    )
    if len(known_values) > 1:
        raise validation_error("duplicate query parameter: known")
    known = (
        _parse_known_value(
            known_values[0], as_of, highest_day, max(floor, known_floor)
        )
        if known_values
        else None
    )
    return deployment_id, ecosystem, limit, after, as_of, known


def _handle_exposures(store: StateStore, headers: Any, query: str):
    state = store.state
    caller = authenticate(state, headers)
    require_may(caller, ("team", "ops"))
    (
        deployment_filter,
        ecosystem_filter,
        limit,
        after,
        as_of,
        known,
    ) = _parse_exposure_query(
        query,
        state["highest_day"],
        state.get("as_of_floor", 0),
        state.get("takeover_floor", 0),
    )
    if deployment_filter is not None:
        deployment = state["deployments"].get(deployment_filter)
        if deployment is None:
            raise not_found("deployment not found")
        if caller.kind == "team" and deployment["team_id"] != caller.team_id:
            raise not_found("deployment not found")
    if as_of is None:
        exposures = []
        for key in store.sorted_exposure_keys():
            exposure = state["exposures"][key]
            deployment_id = exposure["deployment_id"]
            advisory_id = exposure["advisory_id"]
            deployment = state["deployments"][deployment_id]
            if caller.kind == "team" and deployment["team_id"] != caller.team_id:
                continue
            if deployment_filter is not None and deployment_id != deployment_filter:
                continue
            advisory = state["advisories"][advisory_id]
            if ecosystem_filter is not None and advisory["ecosystem"] != ecosystem_filter:
                continue
            if after is not None:
                after_dep, after_adv = after
                if not (
                    deployment_id > after_dep
                    or (deployment_id == after_dep and advisory_id > after_adv)
                ):
                    continue
            exposures.append(exposure)
            if len(exposures) > limit:
                break
        page = exposures[:limit]
        accepted_map = _acceptance_until_map(
            state["acceptances"], state["highest_day"]
        )
        views = [
            _exposure_view(
                exposure,
                state["advisories"][exposure["advisory_id"]],
                state["highest_day"],
                accepted_map.get(
                    f"{exposure['deployment_id']}/{exposure['advisory_id']}"
                ),
            )
            for exposure in page
        ]
        return 200, json_bytes({"exposures": views, "has_more": len(exposures) > limit})
    history_index = store.get_history_index()
    snapshot = (
        history_index.snapshot_at(as_of)
        if known is None
        else history_index.known_snapshot(as_of, known)
    )
    historical = []
    for key in snapshot.sorted_exposure_keys():
        exposure = snapshot.exposures[key]
        deployment_id = exposure["deployment_id"]
        advisory_id = exposure["advisory_id"]
        deployment = state["deployments"][deployment_id]
        if caller.kind == "team" and deployment["team_id"] != caller.team_id:
            continue
        if deployment_filter is not None and deployment_id != deployment_filter:
            continue
        advisory = state["advisories"][advisory_id]
        if ecosystem_filter is not None and advisory["ecosystem"] != ecosystem_filter:
            continue
        if after is not None:
            after_dep, after_adv = after
            if not (
                deployment_id > after_dep
                or (deployment_id == after_dep and advisory_id > after_adv)
            ):
                continue
        historical.append(exposure)
        if len(historical) > limit:
            break
    page = historical[:limit]
    views = []
    for exposure in page:
        advisory = state["advisories"][exposure["advisory_id"]]
        via = snapshot.via(
            exposure["deployment_id"],
            advisory["ecosystem"],
            advisory["package"],
        )
        exposure_key = f"{exposure['deployment_id']}/{exposure['advisory_id']}"
        views.append(
            _historical_exposure_view(
                exposure,
                advisory,
                as_of,
                via,
                snapshot.advisory_exploited[advisory["advisory_id"]],
                snapshot.accepted_until.get(exposure_key),
            )
        )
    return 200, json_bytes(
        {"exposures": views, "has_more": len(historical) > limit}
    )


def _plan_view(plan: dict) -> dict:
    return {
        "day": plan["day"],
        "slots": plan["slots"],
        "upgrades": [dict(upgrade) for upgrade in plan["upgrades"]],
    }


def _select_plan_upgrades(store: StateStore, day: int, slots: int) -> list[dict]:
    if slots <= 0:
        return []
    state = store.state

    accepted_pairs = {
        (acceptance["deployment_id"], acceptance["advisory_id"])
        for acceptance in state["acceptances"]
        if acceptance["from"] <= day <= acceptance["until"]
    }

    def build_index():
        exposures = [
            state["exposures"][key]
            for key in store.sorted_exposure_keys()
            if (
                state["exposures"][key]["deployment_id"],
                state["exposures"][key]["advisory_id"],
            )
            not in accepted_pairs
        ]
        deployment_packages = {
            deployment_id: deployment["packages"]
            for deployment_id, deployment in state["deployments"].items()
        }
        deployment_values = {
            deployment_id: (deployment["criticality"], deployment["windows"])
            for deployment_id, deployment in state["deployments"].items()
        }
        exploited_ids = {
            advisory_id
            for advisory_id, advisory in state["advisories"].items()
            if advisory["exploited_day"] is not None
        }
        return Stage3PlanSelector(
            exposures,
            deployment_packages,
            deployment_values,
            state["advisories"],
            state["releases"],
            exploited_ids,
            state["yanks"],
        )

    selector = store.get_plan_candidates(
        build_index, key=tuple(sorted(accepted_pairs))
    )
    frozen = frozen_deployments_for_day(state["freezes"], day)
    return selector.select(day, slots, frozen)

def _handle_plans(store: StateStore, headers: Any, path: str, body_bytes: bytes):
    state = store.state

    def state_action(caller, parsed, context, tx):
        day = parsed["day"]
        slots = parsed["slots"]
        if str(day) in state["plans"]:
            raise conflict("already_planned", "a plan already exists for this day")
        upgrades = _select_plan_upgrades(store, day, slots)
        plan = {"day": day, "slots": slots, "upgrades": upgrades}
        tx.set(["plans", str(day)], plan)
        tx.accept_day(day, 201)
        return 201, {"plan": _plan_view(plan)}

    return _run_idempotent(
        store,
        headers,
        path,
        body_bytes,
        allowed=("ops",),
        validate_body=validate_plan_body,
        state_action=state_action,
    )


def _handle_summary(store: StateStore, headers: Any, query: str):
    state = store.state
    caller = authenticate(state, headers)
    require_may(caller, ("ops",))
    as_of, known = _parse_summary_query(
        query,
        state["highest_day"],
        state.get("as_of_floor", 0),
        state.get("takeover_floor", 0),
    )
    if as_of is not None:
        return 200, json_bytes(
            store.get_history_index().summary(as_of, known=known)
        )
    if store._summary_cache is not None:
        return 200, store._summary_cache
    day = state["highest_day"]
    exposures = state["exposures"]
    deployments = state["deployments"]
    advisories = state["advisories"]
    overdue = 0
    exploited_open = 0
    risk = 0
    accepted_map = _acceptance_until_map(state["acceptances"], day)
    for exposure_key, exposure in exposures.items():
        advisory = advisories[exposure["advisory_id"]]
        accepted_until = accepted_map.get(exposure_key)
        is_overdue = accepted_until is None and day > exposure["fix_by"]
        is_exploited = advisory["exploited_day"] is not None
        if is_overdue:
            overdue += 1
        if is_exploited:
            exploited_open += 1
        if accepted_until is not None:
            continue
        weight = deployments[exposure["deployment_id"]]["criticality"] * advisory["severity"]
        if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day:
            weight *= 10
        if is_overdue:
            weight *= 5
        risk += weight
    response = {
        "day": day,
        "open_exposures": len(exposures),
        "overdue": overdue,
        "exploited_open": exploited_open,
        "risk": risk,
    }
    payload = json_bytes(response)
    store._summary_cache = payload
    return 200, payload


def dispatch(
    store: StateStore,
    method: str,
    path: str,
    query: str,
    headers: Any,
    body_bytes: bytes,
):
    if method == "POST" and path == "/_test/reset":
        parsed = parse_json_object(body_bytes)
        store.reset(parsed)
        return 204, None
    if method == "POST" and path == "/_test/import":
        parsed = parse_json_object(body_bytes)
        store.import_document(parsed)
        return 204, None
    if method == "GET" and path == "/_test/export":
        return 200, store.export_bytes()

    if method == "POST" and path == "/tokens":
        return _handle_tokens(store, headers, path, body_bytes)
    if method == "POST" and path == "/releases":
        return _handle_releases(store, headers, path, body_bytes)
    if method == "POST" and path == "/advisories":
        return _handle_advisories(store, headers, path, body_bytes)
    if method == "POST" and path == "/yanks":
        return _handle_yanks(store, headers, path, body_bytes)
    if method == "POST" and path == "/freezes":
        return _handle_freezes(store, headers, path, body_bytes)
    if method == "POST" and path == "/acceptances":
        return _handle_acceptances(store, headers, path, body_bytes)

    match = _ADVISORY_EXPLOITED_PATH.fullmatch(path)
    if method == "POST" and match is not None:
        return _handle_exploited(store, headers, path, match.group(1), body_bytes)

    match = _ADVISORY_AMENDMENTS_PATH.fullmatch(path)
    if method == "POST" and match is not None:
        return _handle_amendments(store, headers, path, match.group(1), body_bytes)

    match = _ADVISORY_WITHDRAWAL_PATH.fullmatch(path)
    if method == "POST" and match is not None:
        return _handle_withdrawal(store, headers, path, match.group(1), body_bytes)

    match = _SCAN_PATH_RE_DISPATCH.fullmatch(path)
    if method == "POST" and match is not None:
        return _handle_scans(store, headers, path, match.group(1), body_bytes)

    match = _CHANGE_PATH_RE_DISPATCH.fullmatch(path)
    if method == "POST" and match is not None:
        return _handle_changes(store, headers, path, match.group(1), body_bytes)

    match = _ADVISORY_PATH.fullmatch(path)
    if method == "GET" and match is not None:
        return _handle_get_advisory(store, headers, match.group(1))

    match = _DEPLOYMENT_PATH.fullmatch(path)
    if method == "GET" and match is not None:
        return _handle_get_deployment(store, headers, match.group(1), query)

    if method == "POST" and path == "/plans":
        return _handle_plans(store, headers, path, body_bytes)
    if method == "GET" and path == "/summary":
        return _handle_summary(store, headers, query)
    if method == "GET" and path == "/exposures":
        return _handle_exposures(store, headers, query)

    raise not_found("route not found")

