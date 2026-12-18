"""Validation helpers shared by request handlers, reset and import."""

from __future__ import annotations

import re
from typing import Any

from .errors import validation_error
from .versions import (  # noqa: F401
    optional_ecosystem,
    parse_version,
    validate_ecosystem,
    validate_version,
    version_in_range,
    version_in_ranges,
)


def version_tuple(value: Any, field: str = "version"):
    return parse_version("plain", value, field).key

_PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def is_int(value: Any) -> bool:
    """True only for real integers; booleans are not integers."""
    return type(value) is int


def require_object(
    value: Any,
    required: tuple[str, ...] | list[str] | set[str],
    optional: tuple[str, ...] | list[str] | set[str] = (),
    field: str = "body",
) -> dict:
    if type(value) is not dict:
        raise validation_error(f"{field} must be an object")
    required_set = set(required)
    allowed = required_set | set(optional)
    missing = required_set - set(value.keys())
    if missing:
        raise validation_error(f"{field} is missing required field(s): {sorted(missing)}")
    extra = set(value.keys()) - allowed
    if extra:
        raise validation_error(f"{field} has unexpected field(s): {sorted(extra)}")
    return value


def validate_id(value: Any, field: str = "id") -> str:
    if type(value) is not str or _ID_RE.fullmatch(value) is None:
        raise validation_error(f"{field} must match ^[A-Za-z0-9_.:-]{{1,64}}$")
    return value


def validate_package(value: Any, field: str = "package") -> str:
    if type(value) is not str or _PACKAGE_RE.fullmatch(value) is None:
        raise validation_error(f"{field} must match ^[a-z0-9][a-z0-9-]{{0,63}}$")
    return value


def validate_token(value: Any, field: str = "token") -> str:
    if type(value) is not str or value == "":
        raise validation_error(f"{field} must be a non-empty string")
    return value


def validate_range(value: Any, ecosystem: str = "plain", field: str = "range") -> dict:
    require_object(value, ("introduced", "fixed"), field=field)
    introduced = value["introduced"]
    fixed = value["fixed"]
    intro_t = None
    fixed_t = None
    if introduced is not None:
        intro_t = parse_version(ecosystem, introduced, f"{field}.introduced")
    if fixed is not None:
        fixed_t = parse_version(ecosystem, fixed, f"{field}.fixed")
    if intro_t is not None and fixed_t is not None and not (intro_t < fixed_t):
        raise validation_error(f"{field}.introduced must be older than {field}.fixed")
    return {"introduced": introduced, "fixed": fixed}


def validate_ranges(value: Any, ecosystem: str = "plain", field: str = "ranges") -> list:
    if type(value) is not list or not (1 <= len(value) <= 10):
        raise validation_error(f"{field} must be a list of 1 to 10 ranges")
    return [
        validate_range(item, ecosystem, f"{field}[{index}]")
        for index, item in enumerate(value)
    ]


def validate_day(value: Any, field: str = "day") -> int:
    if not is_int(value) or value < 0:
        raise validation_error(f"{field} must be an integer >= 0")
    return value


def validate_int_range(value: Any, low: int, high: int, field: str) -> int:
    if not is_int(value) or value < low or value > high:
        raise validation_error(f"{field} must be an integer from {low} to {high}")
    return value


def validate_criticality(value: Any, field: str = "criticality") -> int:
    return validate_int_range(value, 1, 5, field)


def validate_windows(value: Any, field: str = "windows") -> list:
    if type(value) is not list or len(value) == 0:
        raise validation_error(f"{field} must be a non-empty list of distinct integers from 0 to 6")
    seen = set()
    result = []
    for index, item in enumerate(value):
        if not is_int(item) or item < 0 or item > 6:
            raise validation_error(f"{field}[{index}] must be an integer from 0 to 6")
        if item in seen:
            raise validation_error(f"{field} must contain distinct values")
        seen.add(item)
        result.append(item)
    return result


def validate_optional_str(value: Any, field: str) -> str | None:
    if value is None:
        return None
    if type(value) is not str:
        raise validation_error(f"{field} must be a string or null")
    return value


def validate_requires(
    value: Any,
    ecosystem: str,
    own_package: str,
    field: str = "requires",
) -> list:
    if type(value) is not list or len(value) > 10:
        raise validation_error(f"{field} must be a list of at most 10 requirements")
    seen = set()
    result = []
    for index, item in enumerate(value):
        sub = f"{field}[{index}]"
        require_object(item, ("package", "range"), field=sub)
        package = validate_package(item["package"], f"{sub}.package")
        if package == own_package:
            raise validation_error(
                f"{sub}.package must not name the release's own package"
            )
        if package in seen:
            raise validation_error(
                f"{field} names package more than once: {package}"
            )
        seen.add(package)
        rng = validate_range(item["range"], ecosystem, f"{sub}.range")
        result.append({"package": package, "range": rng})
    return result


def validate_release_body(body: Any) -> dict:
    require_object(body, ("package", "version", "day"), ("ecosystem", "requires"))
    ecosystem = optional_ecosystem(body, "ecosystem")
    package = validate_package(body["package"], "package")
    version = validate_version(body["version"], ecosystem, "version")
    day = validate_day(body["day"], "day")
    if "requires" in body:
        requires = validate_requires(body["requires"], ecosystem, package, "requires")
    else:
        requires = []
    return {
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "day": day,
        "requires": requires,
    }


def validate_advisory_body(body: Any) -> dict:
    require_object(
        body,
        ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
        ("ecosystem",),
    )
    ecosystem = optional_ecosystem(body, "ecosystem")
    advisory_id = validate_id(body["advisory_id"], "advisory_id")
    package = validate_package(body["package"], "package")
    ranges = validate_ranges(body["ranges"], ecosystem, "ranges")
    severity = validate_int_range(body["severity"], 0, 100, "severity")
    likelihood = validate_int_range(body["likelihood"], 0, 1000, "likelihood")
    day = validate_day(body["day"], "day")
    return {
        "advisory_id": advisory_id,
        "ecosystem": ecosystem,
        "package": package,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }


def validate_exploited_body(body: Any) -> dict:
    require_object(body, ("day",), ("since",))
    day = validate_day(body["day"], "day")
    since = None
    if "since" in body:
        since = validate_int_range(body["since"], 0, day, "since")
    return {"day": day, "since": since}


def validate_amendment_body(body: Any, ecosystem: str = "plain") -> dict:
    if type(body) is not dict:
        raise validation_error("body must be an object")
    require_object(body, ("day",), ("ranges", "severity"))
    day = validate_day(body["day"], "day")
    if "ranges" not in body and "severity" not in body:
        raise validation_error("body must include ranges or severity")
    ranges = None
    severity = None
    if "ranges" in body:
        ranges = validate_ranges(body["ranges"], ecosystem, "ranges")
    if "severity" in body:
        severity = validate_int_range(body["severity"], 0, 100, "severity")
    return {"day": day, "ranges": ranges, "severity": severity}


def validate_withdrawal_body(body: Any) -> dict:
    require_object(body, ("day",))
    return {"day": validate_day(body["day"], "day")}


def validate_token_body(body: Any) -> dict:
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
        token = validate_token(body["token"], "token")
        day = validate_day(body["day"], "day")
        return {"kind": "role", "role": role, "token": token, "day": day}
    if has_team:
        require_object(body, ("team_id", "token", "day"))
        team_id = validate_id(body["team_id"], "team_id")
        token = validate_token(body["token"], "token")
        day = validate_day(body["day"], "day")
        return {"kind": "team", "team_id": team_id, "token": token, "day": day}
    raise validation_error("body must name exactly one of role or team_id")


def fix_by_offset(severity: int) -> int:
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def validate_scan_body(body: Any) -> dict:
    require_object(body, ("day", "packages"))
    day = validate_day(body["day"], "day")
    raw_packages = body["packages"]
    if type(raw_packages) is not list:
        raise validation_error("packages must be a list")
    seen = set()
    packages = []
    for index, item in enumerate(raw_packages):
        field = f"packages[{index}]"
        require_object(item, ("package", "version"), ("ecosystem",), field=field)
        ecosystem = optional_ecosystem(item, f"{field}.ecosystem")
        package = validate_package(item["package"], f"{field}.package")
        version = validate_version(item["version"], ecosystem, f"{field}.version")
        if (ecosystem, package) in seen:
            raise validation_error(
                f"duplicate package in packages: {ecosystem} {package}"
            )
        seen.add((ecosystem, package))
        packages.append(
            {"ecosystem": ecosystem, "package": package, "version": version}
        )
    return {"day": day, "packages": packages}


def validate_change_body(body: Any) -> dict:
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


def validate_yank_body(body: Any) -> dict:
    require_object(body, ("package", "version", "day"), ("ecosystem",))
    ecosystem = optional_ecosystem(body, "ecosystem")
    package = validate_package(body["package"], "package")
    version = validate_version(body["version"], ecosystem, "version")
    day = validate_day(body["day"], "day")
    return {
        "ecosystem": ecosystem,
        "package": package,
        "version": version,
        "day": day,
    }


def validate_acceptance_body(body: Any) -> dict:
    require_object(body, ("deployment_id", "advisory_id", "until", "day"))
    deployment_id = validate_id(body["deployment_id"], "deployment_id")
    advisory_id = validate_id(body["advisory_id"], "advisory_id")
    day = validate_day(body["day"], "day")
    until = validate_day(body["until"], "until")
    if until < day:
        raise validation_error("until must be at least day")
    return {
        "deployment_id": deployment_id,
        "advisory_id": advisory_id,
        "until": until,
        "day": day,
    }


def validate_plan_body(body: Any) -> dict:
    require_object(body, ("day", "slots"))
    day = validate_day(body["day"], "day")
    slots = validate_int_range(body["slots"], 0, 1000, "slots")
    return {"day": day, "slots": slots}


def validate_freeze_body(body: Any) -> dict:
    require_object(body, ("deployment_id", "from", "until", "day"))
    deployment_id = validate_id(body["deployment_id"], "deployment_id")
    day = validate_day(body["day"], "day")
    from_day = validate_day(body["from"], "from")
    until_day = validate_day(body["until"], "until")
    if from_day < day:
        raise validation_error("from must be at least day")
    if until_day < from_day:
        raise validation_error("until must be at least from")
    return {
        "deployment_id": deployment_id,
        "from": from_day,
        "until": until_day,
        "day": day,
    }
