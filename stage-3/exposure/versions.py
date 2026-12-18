"""Ecosystem names and per-ecosystem version grammars and orders."""

from __future__ import annotations

import re
from functools import lru_cache, total_ordering

from .errors import validation_error

ECOSYSTEMS = ("plain", "wren", "heron", "crane")

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN_RE = re.compile(rf"^({_NUM})\.({_NUM})\.({_NUM})$")
_WREN_RE = re.compile(
    rf"^({_NUM})\.({_NUM})\.({_NUM})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
_ID_NUM_RE = re.compile(rf"^{_NUM}$")
_HERON_RE = re.compile(
    rf"^(?:({_NUM})!)?({_NUM}(?:\.{_NUM}){{0,4}})"
    rf"(?:(a|b|rc)({_NUM})|\.(post|dev)({_NUM}))?$"
)
_CRANE_RE = re.compile(
    rf"^(?:({_NUM}):)?([0-9A-Za-z.+~]+)(?:-([0-9A-Za-z.+~]+))?$"
)
_DIGIT_RUN_RE = re.compile(r"[0-9]+")


def validate_ecosystem(value, field: str = "ecosystem") -> str:
    if type(value) is not str or value not in ECOSYSTEMS:
        raise validation_error(
            f"{field} must be one of plain, wren, heron, crane"
        )
    return value


def optional_ecosystem(body: dict, field: str = "ecosystem") -> str:
    if "ecosystem" in body:
        return validate_ecosystem(body["ecosystem"], field)
    return "plain"


@total_ordering
class _TupleVersion:
    __slots__ = ("key",)

    def __init__(self, key) -> None:
        self.key = key

    def _cmp(self, other) -> int:
        if self.key == other.key:
            return 0
        return -1 if self.key < other.key else 1

    def __eq__(self, other) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        return self.key == other.key

    def __lt__(self, other) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        return self.key < other.key

    def __hash__(self) -> int:
        return hash(self.key)


def _nd_tokens(text: str) -> tuple:
    tokens = []
    for ch in text:
        if ch == "~":
            tokens.append((0, 0))
        elif ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
            tokens.append((2, ord(ch)))
        elif ch == ".":
            tokens.append((3, 0))
        else:
            tokens.append((4, 0))
    tokens.append((1, 0))
    return tuple(tokens)


def _crane_part_runs(part: str) -> tuple:
    runs = []
    index = 0
    length = len(part)
    while index < length:
        start = index
        while index < length and not ("0" <= part[index] <= "9"):
            index += 1
        nondigit = part[start:index]
        start = index
        while index < length and "0" <= part[index] <= "9":
            index += 1
        digits = part[start:index]
        runs.append((_nd_tokens(nondigit), int(digits) if digits else 0))
    if not runs:
        runs.append((_nd_tokens(""), 0))
    return tuple(runs)


def _cmp_crane_part(left: tuple, right: tuple) -> int:
    empty_nd = ((1, 0),)
    count = max(len(left), len(right))
    for index in range(count):
        if index < len(left):
            left_nd, left_digit = left[index]
        else:
            left_nd, left_digit = empty_nd, 0
        if index < len(right):
            right_nd, right_digit = right[index]
        else:
            right_nd, right_digit = empty_nd, 0
        if left_nd != right_nd:
            return -1 if left_nd < right_nd else 1
        if left_digit != right_digit:
            return -1 if left_digit < right_digit else 1
    return 0


@total_ordering
class _CraneVersion:
    __slots__ = ("epoch", "upstream", "revision")

    def __init__(self, epoch: int, upstream: tuple, revision: tuple) -> None:
        self.epoch = epoch
        self.upstream = upstream
        self.revision = revision

    def _cmp(self, other) -> int:
        if self.epoch != other.epoch:
            return -1 if self.epoch < other.epoch else 1
        result = _cmp_crane_part(self.upstream, other.upstream)
        if result != 0:
            return result
        return _cmp_crane_part(self.revision, other.revision)

    def __eq__(self, other) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        return self._cmp(other) == 0

    def __lt__(self, other) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        return self._cmp(other) < 0

    def __hash__(self) -> int:
        return hash((self.epoch, self.upstream, self.revision))


@lru_cache(maxsize=65536)
def _parse_cached(ecosystem: str, text: str):
    if ecosystem == "plain":
        match = _PLAIN_RE.fullmatch(text)
        if match is None:
            return None
        return _TupleVersion(
            (int(match.group(1)), int(match.group(2)), int(match.group(3)))
        )
    if ecosystem == "wren":
        match = _WREN_RE.fullmatch(text)
        if match is None:
            return None
        pre_text = match.group(4)
        if pre_text is not None:
            pre_ids = []
            for ident in pre_text.split("."):
                if all("0" <= ch <= "9" for ch in ident):
                    if _ID_NUM_RE.fullmatch(ident) is None:
                        return None
                    pre_ids.append((1, int(ident)))
                else:
                    pre_ids.append((0, ident))
            pre_key = (0, tuple(pre_ids))
        else:
            pre_key = (1, ())
        return _TupleVersion(
            (
                int(match.group(1)),
                int(match.group(2)),
                int(match.group(3)),
                pre_key,
            )
        )
    if ecosystem == "heron":
        match = _HERON_RE.fullmatch(text)
        if match is None:
            return None
        epoch = int(match.group(1)) if match.group(1) is not None else 0
        release = [int(part) for part in match.group(2).split(".")]
        while len(release) < 5:
            release.append(0)
        if match.group(3) is not None:
            suffix_rank = {"a": 1, "b": 2, "rc": 3}[match.group(3)]
            suffix_number = int(match.group(4))
        elif match.group(5) is not None:
            suffix_rank = 0 if match.group(5) == "dev" else 5
            suffix_number = int(match.group(6))
        else:
            suffix_rank = 4
            suffix_number = 0
        return _TupleVersion(
            (epoch, tuple(release), suffix_rank, suffix_number)
        )
    if ecosystem == "crane":
        match = _CRANE_RE.fullmatch(text)
        if match is None:
            return None
        epoch = int(match.group(1)) if match.group(1) is not None else 0
        upstream = match.group(2)
        revision = match.group(3)
        if not upstream or not ("0" <= upstream[0] <= "9"):
            return None
        for run in _DIGIT_RUN_RE.findall(upstream):
            if len(run) > 9:
                return None
        if revision is not None:
            for run in _DIGIT_RUN_RE.findall(revision):
                if len(run) > 9:
                    return None
        return _CraneVersion(
            epoch,
            _crane_part_runs(upstream),
            _crane_part_runs(revision if revision is not None else "0"),
        )
    return None


def parse_version(ecosystem: str, value, field: str = "version"):
    if type(value) is not str:
        raise validation_error(f"{field} must be a version string")
    if len(value) > 64:
        raise validation_error(f"{field} must be at most 64 characters")
    if ecosystem not in ECOSYSTEMS:
        raise validation_error(f"unknown ecosystem: {ecosystem}")
    parsed = _parse_cached(ecosystem, value)
    if parsed is None:
        raise validation_error(
            f"{field} is not a valid {ecosystem} version"
        )
    return parsed


def validate_version(value, ecosystem: str = "plain", field: str = "version") -> str:
    parse_version(ecosystem, value, field)
    return value


def same_version(ecosystem: str, left, right) -> bool:
    left_parsed = (
        parse_version(ecosystem, left) if type(left) is str else left
    )
    right_parsed = (
        parse_version(ecosystem, right) if type(right) is str else right
    )
    return left_parsed == right_parsed


def version_older(ecosystem: str, left, right) -> bool:
    left_parsed = (
        parse_version(ecosystem, left) if type(left) is str else left
    )
    right_parsed = (
        parse_version(ecosystem, right) if type(right) is str else right
    )
    return left_parsed < right_parsed


def version_in_range(version, rng: dict, ecosystem: str = "plain") -> bool:
    current = parse_version(ecosystem, version) if type(version) is str else version
    introduced = rng.get("introduced")
    fixed = rng.get("fixed")
    if introduced is not None:
        if current < parse_version(ecosystem, introduced):
            return False
    if fixed is not None:
        if not (current < parse_version(ecosystem, fixed)):
            return False
    return True


def version_in_ranges(version, ranges: list, ecosystem: str = "plain") -> bool:
    current = parse_version(ecosystem, version) if type(version) is str else version
    for rng in ranges:
        if version_in_range(current, rng, ecosystem):
            return True
    return False
