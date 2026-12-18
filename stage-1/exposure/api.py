"""HTTP API dispatch and endpoint handlers."""

from __future__ import annotations

import re
from typing import Any, Callable

from .auth import (
    accept_day,
    authenticate,
    check_repeated_idempotency,
    require_may,
    store_idempotency_response,
    validate_idempotency_key_header,
)
from .errors import ApiError, conflict, not_found
from .jsonio import json_bytes, parse_json_object
from .state import StateStore
from .validation import (
    validate_advisory_body,
    validate_exploited_body,
    validate_id,
    validate_release_body,
    validate_token_body,
)

_ADVISORY_EXPLOITED_PATH = re.compile(r"^/advisories/([^/]*)/exploited$")
_ADVISORY_PATH = re.compile(r"^/advisories/([^/]*)$")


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


def _store_refusal(store, caller, key, path, body, status, code, message):
    state = store.state
    response = {"error": {"code": code, "message": message}}
    store_idempotency_response(state, caller, key, path, body, status, response)
    store.persist()
    return status, json_bytes(response)


def _run_idempotent(
    store: StateStore,
    headers: Any,
    path: str,
    body_bytes: bytes,
    *,
    allowed: tuple[str, ...],
    validate_body: Callable[[Any], dict],
    state_action: Callable[[Any, dict, Any], tuple[int, dict]],
    path_check: Callable[[Any], Any] | None = None,
):
    state = store.state
    caller = authenticate(state, headers)
    require_may(caller, allowed)
    context = path_check(caller) if path_check is not None else None
    body = parse_json_object(body_bytes)
    parsed = validate_body(body)
    key = validate_idempotency_key_header(headers)
    replay = check_repeated_idempotency(state, caller, key, path, body)
    if replay is not None:
        return replay[0], json_bytes(replay[1])
    day = parsed["day"]
    if day < state["highest_day"]:
        return _store_refusal(
            store,
            caller,
            key,
            path,
            body,
            409,
            "stale_time",
            "day is lower than the highest accepted day",
        )
    try:
        status, response = state_action(caller, parsed, context)
    except ApiError as exc:
        if exc.status in (404, 409):
            return _store_refusal(
                store, caller, key, path, body, exc.status, exc.code, exc.message
            )
        raise
    store_idempotency_response(state, caller, key, path, body, status, response)
    store.persist()
    return status, json_bytes(response)


def _handle_tokens(store: StateStore, headers: Any, path: str, body_bytes: bytes):
    state = store.state

    def state_action(caller, parsed, context):
        if parsed["kind"] == "team":
            if parsed["team_id"] not in state["teams"]:
                raise not_found("team not found")
        new_token = parsed["token"]
        if new_token in set(state["used_tokens"]):
            raise conflict("token_taken", "token has already been held by a caller")
        day = parsed["day"]
        if parsed["kind"] == "team":
            team_id = parsed["team_id"]
            team = state["teams"][team_id]
            old_token = team["token"]
            team["token"] = new_token
            role = "team"
            response = {"token": {"team_id": team_id, "day": day}}
        else:
            role = parsed["role"]
            team_id = None
            old_token = state[f"{role}_token"]
            state[f"{role}_token"] = new_token
            response = {"token": {"role": role, "day": day}}
        state["token_changes"].append(
            {
                "role": role,
                "team_id": team_id,
                "old_token": old_token,
                "new_token": new_token,
                "day": day,
            }
        )
        state["used_tokens"] = sorted(set(state["used_tokens"]) | {new_token})
        accept_day(state, day, 200)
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

    def state_action(caller, parsed, context):
        package = parsed["package"]
        version = parsed["version"]
        day = parsed["day"]
        if any(
            item["package"] == package and item["version"] == version
            for item in state["releases"]
        ):
            raise conflict("already_released", "package version is already released")
        state["releases"].append({"package": package, "version": version, "day": day})
        accept_day(state, day, 201)
        return 201, {"release": {"package": package, "version": version, "day": day}}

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

    def state_action(caller, parsed, context):
        advisory_id = parsed["advisory_id"]
        if advisory_id in state["advisories"]:
            raise conflict("already_exists", "advisory already exists")
        day = parsed["day"]
        advisory = {
            "advisory_id": advisory_id,
            "package": parsed["package"],
            "ranges": [dict(rng) for rng in parsed["ranges"]],
            "severity": parsed["severity"],
            "likelihood": parsed["likelihood"],
            "published_day": day,
            "exploited_day": None,
        }
        state["advisories"][advisory_id] = advisory
        accept_day(state, day, 201)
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
        return advisory

    def state_action(caller, parsed, advisory):
        if advisory["exploited_day"] is not None:
            raise conflict("already_exploited", "advisory is already flagged as exploited")
        day = parsed["day"]
        advisory["exploited_day"] = day
        accept_day(state, day, 200)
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

    match = _ADVISORY_EXPLOITED_PATH.fullmatch(path)
    if method == "POST" and match is not None:
        return _handle_exploited(store, headers, path, match.group(1), body_bytes)

    match = _ADVISORY_PATH.fullmatch(path)
    if method == "GET" and match is not None:
        return _handle_get_advisory(store, headers, match.group(1))

    raise not_found("route not found")
