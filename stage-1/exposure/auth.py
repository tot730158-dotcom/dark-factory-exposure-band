"""Caller authentication, authorization and the mandated check-order scaffold."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from .errors import conflict, forbidden, not_found, unauthenticated, validation_error
from .state import canonical_json


@dataclass(frozen=True)
class Caller:
    kind: str  # "feed", "scanner", "ops" or "team"
    team_id: str | None = None

    @property
    def key(self) -> str:
        if self.kind == "team":
            return f"team:{self.team_id}"
        return self.kind


def parse_bearer(header_value: Any) -> str:
    if type(header_value) is not str:
        raise unauthenticated()
    prefix = "Bearer "
    if not header_value.startswith(prefix):
        raise unauthenticated()
    token = header_value[len(prefix):]
    if token == "":
        raise unauthenticated()
    return token


def extract_single_header(headers: Any, name: str) -> str | None:
    """Return a single header value, or None when absent/ambiguous."""
    if headers is None:
        return None
    lower = name.lower()
    if hasattr(headers, "get_all"):
        values = headers.get_all(name)
        if not values:
            return None
        if len(values) != 1:
            return None
        return values[0]
    if isinstance(headers, dict):
        matches = [value for key, value in headers.items() if str(key).lower() == lower]
        if len(matches) != 1:
            return None
        return matches[0]
    return None


def authenticate(state: dict, headers: Any) -> Caller:
    """Resolve Authorization: Bearer <token> exactly; missing/malformed/unknown is 401."""
    header_value = extract_single_header(headers, "Authorization")
    token = parse_bearer(header_value)
    if state.get("feed_token") == token:
        return Caller("feed")
    if state.get("scanner_token") == token:
        return Caller("scanner")
    if state.get("ops_token") == token:
        return Caller("ops")
    for team_id, team in state.get("teams", {}).items():
        if team.get("token") == token:
            return Caller("team", team_id)
    raise unauthenticated()


def require_may(caller: Caller, allowed: Iterable[str]) -> Caller:
    if caller.kind not in set(allowed):
        raise forbidden()
    return caller


def check_deployment_path(
    state: dict, caller: Caller, deployment_id: str
) -> dict:
    """Path-id check: unknown deployment or another team's deployment is 404."""
    deployment = state.get("deployments", {}).get(deployment_id)
    if deployment is None:
        raise not_found("deployment not found")
    if caller.kind == "team" and deployment["team_id"] != caller.team_id:
        raise not_found("deployment not found")
    return deployment


def check_advisory_path(state: dict, advisory_id: str) -> dict:
    advisory = state.get("advisories", {}).get(advisory_id)
    if advisory is None:
        raise not_found("advisory not found")
    return advisory


def validate_idempotency_key_header(headers: Any) -> str:
    key = extract_single_header(headers, "Idempotency-Key")
    if key is None or not (1 <= len(key) <= 200):
        raise validation_error("Idempotency-Key header must be 1 to 200 characters")
    return key


def _body_signature(path: str, body: Any) -> str:
    return canonical_json({"path": path, "body": body}).decode("utf-8")


def check_repeated_idempotency(
    state: dict,
    caller: Caller,
    key: str,
    path: str,
    body: Any,
) -> tuple[int, Any, bool] | None:
    """Return (status, response_body, response_is_bytes) for a repeated key, else None.

    Same key + same path + same body returns the first response. Same key with a
    different body or path is 409 idempotency_key_reuse.
    """
    scope = state.get("idempotency", {}).get(caller.key)
    if not scope or key not in scope:
        return None
    record = scope[key]
    if record.get("path") != path or record.get("signature") != _body_signature(path, body):
        raise conflict("idempotency_key_reuse", "idempotency key was used for a different request")
    return (record["status"], record.get("body"), record.get("body_is_bytes", False))


def store_idempotency_response(
    state: dict,
    caller: Caller,
    key: str,
    path: str,
    body: Any,
    status: int,
    response_body: Any,
    body_is_bytes: bool = False,
) -> None:
    scope = state.setdefault("idempotency", {}).setdefault(caller.key, {})
    scope[key] = {
        "path": path,
        "signature": _body_signature(path, body),
        "status": status,
        "body": response_body,
        "body_is_bytes": bool(body_is_bytes),
    }


def check_stale_time(state: dict, day: int) -> int:
    if day < state["highest_day"]:
        raise conflict("stale_time", "day is lower than the highest accepted day")
    return day


def accept_day(state: dict, day: int, status: int) -> None:
    """Raise highest accepted day only on success (200/201)."""
    if status in (200, 201) and day > state["highest_day"]:
        state["highest_day"] = day


class EndpointPipeline:
    """Runs authenticated-endpoint checks in the mandated order.

    Order: token -> may -> ids in path -> body (query/header checks included)
    -> repeated idempotency key -> stale_time -> state checks.
    """

    def __init__(self, state: dict, headers: Any, path: str) -> None:
        self.state = state
        self.headers = headers
        self.path = path
        self.caller: Caller | None = None
        self.idempotency_key: str | None = None
        self.body: Any = None

    def run_token(self) -> Caller:
        self.caller = authenticate(self.state, self.headers)
        return self.caller

    def run_may(self, allowed: Iterable[str]) -> Caller:
        assert self.caller is not None
        return require_may(self.caller, allowed)

    def run_path_ids(self, check_fn: Callable[[Caller], Any]) -> Any:
        assert self.caller is not None
        return check_fn(self.caller)

    def run_body(
        self,
        parse_fn: Callable[[], Any],
        *,
        requires_idempotency: bool = False,
    ) -> Any:
        if requires_idempotency:
            self.idempotency_key = validate_idempotency_key_header(self.headers)
        self.body = parse_fn()
        return self.body

    def run_repeated_idempotency(self) -> tuple[int, Any, bool] | None:
        if self.idempotency_key is None:
            return None
        assert self.caller is not None
        return check_repeated_idempotency(
            self.state, self.caller, self.idempotency_key, self.path, self.body
        )

    def run_stale_time(self, day: int) -> int:
        return check_stale_time(self.state, day)

    def run_state_checks(self, check_fn: Callable[[Caller, Any], Any]) -> Any:
        assert self.caller is not None
        return check_fn(self.caller, self.body)
