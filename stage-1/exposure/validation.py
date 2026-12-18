"""Validation helpers shared by request handlers, reset and import."""

from __future__ import annotations

import re
from typing import Any

from .errors import validation_error

_VERSION_RE = re.compile(
    r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
)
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


def version_tuple(value: Any, field: str = "version") -> tuple[int, int, int]:
    if type(value) is not str:
        raise validation_error(f"{field} must be a version string")
    match = _VERSION_RE.fullmatch(value)
    if match is None:
        raise validation_error(
            f"{field} must be MAJOR.MINOR.PATCH with no leading zeros and at most 9 digits per component"
        )
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def validate_version(value: Any, field: str = "version") -> str:
    version_tuple(value, field)
    return value


def validate_range(value: Any, field: str = "range") -> dict:
    require_object(value, ("introduced", "fixed"), field=field)
    introduced = value["introduced"]
    fixed = value["fixed"]
    intro_t = None
    fixed_t = None
    if introduced is not None:
        validate_version(introduced, f"{field}.introduced")
        intro_t = version_tuple(introduced, f"{field}.introduced")
    if fixed is not None:
        validate_version(fixed, f"{field}.fixed")
        fixed_t = version_tuple(fixed, f"{field}.fixed")
    if intro_t is not None and fixed_t is not None and not (intro_t < fixed_t):
        raise validation_error(f"{field}.introduced must be older than {field}.fixed")
    return {"introduced": introduced, "fixed": fixed}


def validate_ranges(value: Any, field: str = "ranges") -> list:
    if type(value) is not list or not (1 <= len(value) <= 10):
        raise validation_error(f"{field} must be a list of 1 to 10 ranges")
    return [validate_range(item, f"{field}[{index}]") for index, item in enumerate(value)]


def version_in_range(version: tuple[int, int, int] | str, rng: dict) -> bool:
    current = version_tuple(version) if type(version) is str else version
    introduced = rng.get("introduced")
    fixed = rng.get("fixed")
    if introduced is not None and current < version_tuple(introduced):
        return False
    if fixed is not None and not (current < version_tuple(fixed)):
        return False
    return True


def version_in_ranges(version: tuple[int, int, int] | str, ranges: list) -> bool:
    return any(version_in_range(version, rng) for rng in ranges)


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


def validate_release_body(body: Any) -> dict:
    require_object(body, ("package", "version", "day"))
    package = validate_package(body["package"], "package")
    version = validate_version(body["version"], "version")
    day = validate_day(body["day"], "day")
    return {"package": package, "version": version, "day": day}


def validate_advisory_body(body: Any) -> dict:
    require_object(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
    advisory_id = validate_id(body["advisory_id"], "advisory_id")
    package = validate_package(body["package"], "package")
    ranges = validate_ranges(body["ranges"], "ranges")
    severity = validate_int_range(body["severity"], 0, 100, "severity")
    likelihood = validate_int_range(body["likelihood"], 0, 1000, "likelihood")
    day = validate_day(body["day"], "day")
    return {
        "advisory_id": advisory_id,
        "package": package,
        "ranges": ranges,
        "severity": severity,
        "likelihood": likelihood,
        "day": day,
    }


def validate_exploited_body(body: Any) -> dict:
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
        require_object(item, ("package", "version"), field=field)
        package = validate_package(item["package"], f"{field}.package")
        version = validate_version(item["version"], f"{field}.version")
        if package in seen:
            raise validation_error(f"duplicate package in packages: {package}")
        seen.add(package)
        packages.append({"package": package, "version": version})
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


def validate_plan_body(body: Any) -> dict:
    require_object(body, ("day", "slots"))
    day = validate_day(body["day"], "day")
    slots = validate_int_range(body["slots"], 0, 1000, "slots")
    return {"day": day, "slots": slots}
