"""State model, durable storage, reset/export/import validation."""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from typing import Any

from .errors import validation_error
from .jsonio import StrictJsonError, parse_strict_json
from .validation import (
    is_int,
    require_object,
    validate_criticality,
    validate_day,
    validate_id,
    validate_token,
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

_CHECKSUM_RE = re.compile(r"sha256:[0-9a-f]{64}")

_EMPTY_LIST_KEYS = ("releases", "scans", "changes", "token_changes", "exposures")
_EMPTY_DICT_KEYS = ("advisories", "plans", "idempotency")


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


def validate_state(state: Any) -> dict:
    if type(state) is not dict:
        raise validation_error("state must be an object")
    if set(state.keys()) != set(STATE_KEYS):
        missing = sorted(set(STATE_KEYS) - set(state.keys()))
        extra = sorted(set(state.keys()) - set(STATE_KEYS))
        raise validation_error(f"state has invalid fields (missing={missing}, extra={extra})")

    validate_day(state["highest_day"], "state.highest_day")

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
    if not initialized and (teams or deployments_raw):
        raise validation_error("uninitialized state must not contain teams or deployments")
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

    used_raw = state["used_tokens"]
    if type(used_raw) is not list:
        raise validation_error("state.used_tokens must be a list")
    used_tokens = set()
    for index, token in enumerate(used_raw):
        validate_token(token, f"state.used_tokens[{index}]")
        if token in used_tokens:
            raise validation_error("state.used_tokens must not contain duplicates")
        used_tokens.add(token)
    if used_tokens != current_tokens:
        raise validation_error("state.used_tokens must match the current tokens in this format")

    for key in _EMPTY_LIST_KEYS:
        if type(state[key]) is not list or state[key] != []:
            raise validation_error(f"state.{key} must be an empty list in this format")
    for key in _EMPTY_DICT_KEYS:
        if type(state[key]) is not dict or state[key] != {}:
            raise validation_error(f"state.{key} must be an empty object in this format")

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
