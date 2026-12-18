"""Historical state reconstruction for `as_of` reads."""

from __future__ import annotations

from typing import Any

from .requirements import DeploymentRequirementGraph, build_release_catalog
from .validation import fix_by_offset
from .versions import parse_version


def _bisect_right(values: list[int], target: int) -> int:
    low = 0
    high = len(values)
    while low < high:
        middle = (low + high) // 2
        if target < values[middle]:
            high = middle
        else:
            low = middle + 1
    return low


class HistorySnapshot:
    """Fleet state as it stood at the end of one day."""

    __slots__ = (
        "day",
        "exposures",
        "packages",
        "last_scan_day",
        "values",
        "release_catalog",
        "_via_cache",
        "_sorted_keys",
        "_summary",
    )

    def __init__(
        self,
        day: int,
        exposures: dict[str, dict],
        packages: dict[str, dict[tuple[str, str], str]],
        last_scan_day: dict[str, int | None],
        values: dict[str, tuple[int, tuple[int, ...]]],
        release_catalog: dict,
    ) -> None:
        self.day = day
        self.exposures = exposures
        self.packages = packages
        self.last_scan_day = last_scan_day
        self.values = values
        self.release_catalog = release_catalog
        self._via_cache: dict[str, DeploymentRequirementGraph] = {}
        self._sorted_keys: list[str] | None = None
        self._summary: dict | None = None

    def sorted_exposure_keys(self) -> list[str]:
        if self._sorted_keys is None:
            exposures = self.exposures
            self._sorted_keys = sorted(
                exposures,
                key=lambda key: (
                    exposures[key]["deployment_id"],
                    exposures[key]["advisory_id"],
                ),
            )
        return self._sorted_keys

    def via(self, deployment_id: str, ecosystem: str, package: str) -> list[str]:
        graph = self._via_cache.get(deployment_id)
        if graph is None:
            running = self.packages.get(deployment_id, {})
            packages_list = [
                {"ecosystem": eco, "package": pkg, "version": version}
                for (eco, pkg), version in sorted(running.items())
            ]
            graph = DeploymentRequirementGraph(
                packages_list, release_catalog=self.release_catalog
            )
            self._via_cache[deployment_id] = graph
        return graph.via(ecosystem, package)


class HistoryIndex:
    """Rebuilds exposure and deployment histories from recorded events."""

    def __init__(self, state: dict) -> None:
        self.state = state
        self.deployments = state["deployments"]
        self.advisories = state["advisories"]
        self.scans = state["scans"]
        self.changes = state["changes"]
        self.releases = state["releases"]
        self.release_catalog = build_release_catalog(self.releases)

        self._advisory_meta: dict[str, dict] = {}
        for advisory_id, advisory in self.advisories.items():
            ecosystem = advisory["ecosystem"]
            parsed_ranges = tuple(
                (
                    None
                    if rng["introduced"] is None
                    else parse_version(ecosystem, rng["introduced"]),
                    None
                    if rng["fixed"] is None
                    else parse_version(ecosystem, rng["fixed"]),
                )
                for rng in advisory["ranges"]
            )
            self._advisory_meta[advisory_id] = {
                "ecosystem": ecosystem,
                "package_key": (ecosystem, advisory["package"]),
                "ranges": parsed_ranges,
                "offset": fix_by_offset(advisory["severity"]),
                "published_day": advisory["published_day"],
            }
        self._version_cache: dict[tuple[str, str], Any] = {}
        self._hold_cache: dict[tuple[str, str], bool] = {}

        raw_events = []
        for scan in self.scans:
            raw_events.append(
                (scan["event_seq"], scan["day"], "scan", scan)
            )
        for advisory_id, advisory in self.advisories.items():
            raw_events.append(
                (
                    advisory["event_seq"],
                    advisory["published_day"],
                    "advisory",
                    advisory_id,
                )
            )
        raw_events.sort(key=lambda item: item[0])
        groups: list[tuple[int, list[tuple[str, Any]]]] = []
        for _seq, day, kind, payload in raw_events:
            if not groups or groups[-1][0] != day:
                groups.append((day, []))
            groups[-1][1].append((kind, payload))
        self._groups = groups
        self._group_days = [day for day, _ in groups]

        first_previous: dict[str, tuple[int, tuple[int, ...]]] = {}
        self._changes_by_dep: dict[str, list[tuple[int, int, tuple[int, ...]]]] = {
            deployment_id: [] for deployment_id in self.deployments
        }
        for change in self.changes:
            deployment_id = change["deployment_id"]
            if deployment_id not in first_previous:
                first_previous[deployment_id] = (
                    change["previous_criticality"],
                    tuple(change["previous_windows"]),
                )
            self._changes_by_dep[deployment_id].append(
                (
                    change["day"],
                    change["criticality"],
                    tuple(change["windows"]),
                )
            )
        self._deployment_initial: dict[str, tuple[int, tuple[int, ...]]] = {}
        for deployment_id, deployment in self.deployments.items():
            if deployment_id in first_previous:
                self._deployment_initial[deployment_id] = first_previous[deployment_id]
            else:
                self._deployment_initial[deployment_id] = (
                    deployment["criticality"],
                    tuple(deployment["windows"]),
                )

        self._scans_by_dep: dict[str, list[dict]] = {
            deployment_id: [] for deployment_id in self.deployments
        }
        for scan in self.scans:
            self._scans_by_dep[scan["deployment_id"]].append(scan)
        self._scan_days_by_dep: dict[str, list[int]] = {
            deployment_id: [scan["day"] for scan in scans]
            for deployment_id, scans in self._scans_by_dep.items()
        }

        self._engine_initialized = False
        self._engine_day = -1
        self._processed = 0
        self._active_by_pkg: dict[tuple[str, str], list[tuple[str, dict]]] = {}
        self._current_packages: dict[str, dict[tuple[str, str], str]] = {}
        self._open_by_dep: dict[str, dict[str, dict]] = {}
        self._open_by_key: dict[str, dict] = {}
        self._last_scan_day: dict[str, int | None] = {}
        self._snapshots: dict[int, HistorySnapshot] = {}
        self._snapshot_limit = 32

    def _deployment_values_at(
        self, deployment_id: str, day: int
    ) -> tuple[int, tuple[int, ...]]:
        value = self._deployment_initial[deployment_id]
        for change_day, criticality, windows in self._changes_by_dep.get(
            deployment_id, ()
        ):
            if change_day > day:
                break
            value = (criticality, windows)
        return value

    def _all_values_at(self, day: int) -> dict[str, tuple[int, tuple[int, ...]]]:
        values = dict(self._deployment_initial)
        for change in self.changes:
            if change["day"] > day:
                break
            values[change["deployment_id"]] = (
                change["criticality"],
                tuple(change["windows"]),
            )
        return values

    def deployment_at(self, deployment_id: str, day: int) -> dict:
        deployment = self.deployments[deployment_id]
        criticality, windows = self._deployment_values_at(deployment_id, day)
        scans = self._scans_by_dep.get(deployment_id, [])
        scan_days = self._scan_days_by_dep.get(deployment_id, [])
        index = _bisect_right(scan_days, day) - 1
        if index < 0:
            packages: list[dict] = []
            last_scan_day = None
        else:
            scan = scans[index]
            packages = [dict(item) for item in scan["packages"]]
            last_scan_day = scan["day"]
        return {
            "deployment_id": deployment_id,
            "team_id": deployment["team_id"],
            "criticality": criticality,
            "windows": list(windows),
            "packages": packages,
            "last_scan_day": last_scan_day,
        }

    def _holds(self, advisory_id: str, version_text: str) -> bool:
        cache_key = (advisory_id, version_text)
        cached = self._hold_cache.get(cache_key)
        if cached is not None:
            return cached
        meta = self._advisory_meta[advisory_id]
        version_key = (meta["ecosystem"], version_text)
        parsed = self._version_cache.get(version_key)
        if parsed is None:
            parsed = parse_version(meta["ecosystem"], version_text)
            self._version_cache[version_key] = parsed
        result = False
        for introduced, fixed in meta["ranges"]:
            if (introduced is None or parsed >= introduced) and (
                fixed is None or parsed < fixed
            ):
                result = True
                break
        self._hold_cache[cache_key] = result
        return result

    def _reset_engine(self) -> None:
        self._active_by_pkg = {}
        self._current_packages = {
            deployment_id: {} for deployment_id in self.deployments
        }
        self._open_by_dep = {
            deployment_id: {} for deployment_id in self.deployments
        }
        self._open_by_key = {}
        self._last_scan_day = {
            deployment_id: None for deployment_id in self.deployments
        }
        self._processed = 0
        self._engine_day = -1
        self._engine_initialized = True

    def _restore_engine(self, snapshot: HistorySnapshot) -> None:
        active: dict[tuple[str, str], list[tuple[str, dict]]] = {}
        published = [
            (advisory["event_seq"], advisory_id)
            for advisory_id, advisory in self.advisories.items()
            if advisory["published_day"] <= snapshot.day
        ]
        published.sort()
        for _seq, advisory_id in published:
            meta = self._advisory_meta[advisory_id]
            active.setdefault(meta["package_key"], []).append((advisory_id, meta))
        self._active_by_pkg = active
        self._current_packages = {
            deployment_id: dict(packages)
            for deployment_id, packages in snapshot.packages.items()
        }
        self._open_by_key = dict(snapshot.exposures)
        self._open_by_dep = {
            deployment_id: {} for deployment_id in self.deployments
        }
        for record in self._open_by_key.values():
            self._open_by_dep[record["deployment_id"]][
                record["advisory_id"]
            ] = record
        self._last_scan_day = dict(snapshot.last_scan_day)
        self._processed = _bisect_right(self._group_days, snapshot.day)
        self._engine_day = snapshot.day
        self._engine_initialized = True

    def _apply_advisory(self, advisory_id: str) -> None:
        meta = self._advisory_meta[advisory_id]
        package_key = meta["package_key"]
        self._active_by_pkg.setdefault(package_key, []).append(
            (advisory_id, meta)
        )
        published_day = meta["published_day"]
        offset = meta["offset"]
        ecosystem = meta["ecosystem"]
        for deployment_id, running in self._current_packages.items():
            version = running.get(package_key)
            if version is None:
                continue
            if self._holds(advisory_id, version):
                record = {
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    "ecosystem": ecosystem,
                    "opened_day": published_day,
                    "fix_by": published_day + offset,
                    "version": version,
                }
                self._open_by_key[f"{deployment_id}/{advisory_id}"] = record
                self._open_by_dep[deployment_id][advisory_id] = record

    def _apply_scan(self, scan: dict) -> None:
        deployment_id = scan["deployment_id"]
        day = scan["day"]
        new_packages: dict[tuple[str, str], str] = {}
        for item in scan["packages"]:
            new_packages[(item["ecosystem"], item["package"])] = item["version"]
        new_hold: dict[str, str] = {}
        for package_key, version in new_packages.items():
            entries = self._active_by_pkg.get(package_key)
            if not entries:
                continue
            for advisory_id, _meta in entries:
                if self._holds(advisory_id, version):
                    new_hold[advisory_id] = version
        dep_open = self._open_by_dep[deployment_id]
        if dep_open:
            for advisory_id in list(dep_open.keys()):
                if advisory_id not in new_hold:
                    del dep_open[advisory_id]
                    self._open_by_key.pop(
                        f"{deployment_id}/{advisory_id}", None
                    )
        for advisory_id, version in new_hold.items():
            existing = dep_open.get(advisory_id)
            if existing is not None:
                if existing["version"] != version:
                    updated = dict(existing)
                    updated["version"] = version
                    dep_open[advisory_id] = updated
                    self._open_by_key[
                        f"{deployment_id}/{advisory_id}"
                    ] = updated
            else:
                meta = self._advisory_meta[advisory_id]
                record = {
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    "ecosystem": meta["ecosystem"],
                    "opened_day": day,
                    "fix_by": day + meta["offset"],
                    "version": version,
                }
                dep_open[advisory_id] = record
                self._open_by_key[f"{deployment_id}/{advisory_id}"] = record
        self._current_packages[deployment_id] = new_packages
        self._last_scan_day[deployment_id] = day

    def _advance(self, day: int) -> None:
        if not self._engine_initialized or day < self._engine_day:
            base = None
            for snapshot in self._snapshots.values():
                if snapshot.day <= day and (
                    base is None or snapshot.day > base.day
                ):
                    base = snapshot
            if base is not None:
                self._restore_engine(base)
            else:
                self._reset_engine()
        groups = self._groups
        while (
            self._processed < len(groups)
            and groups[self._processed][0] <= day
        ):
            _group_day, events = groups[self._processed]
            for kind, payload in events:
                if kind == "advisory":
                    self._apply_advisory(payload)
                else:
                    self._apply_scan(payload)
            self._processed += 1
        self._engine_day = day

    def snapshot_at(self, day: int) -> HistorySnapshot:
        cached = self._snapshots.get(day)
        if cached is not None:
            return cached
        self._advance(day)
        snapshot = HistorySnapshot(
            day,
            dict(self._open_by_key),
            dict(self._current_packages),
            dict(self._last_scan_day),
            self._all_values_at(day),
            self.release_catalog,
        )
        self._snapshots[day] = snapshot
        if len(self._snapshots) > self._snapshot_limit:
            oldest = next(iter(self._snapshots))
            del self._snapshots[oldest]
        return snapshot

    def summary(self, day: int) -> dict:
        snapshot = self.snapshot_at(day)
        if snapshot._summary is None:
            overdue = 0
            exploited_open = 0
            risk = 0
            advisories = self.advisories
            values = snapshot.values
            for exposure in snapshot.exposures.values():
                advisory = advisories[exposure["advisory_id"]]
                is_overdue = day > exposure["fix_by"]
                exploited_day = advisory["exploited_day"]
                is_exploited = exploited_day is not None and exploited_day <= day
                if is_overdue:
                    overdue += 1
                if is_exploited:
                    exploited_open += 1
                weight = (
                    values[exposure["deployment_id"]][0]
                    * advisory["severity"]
                )
                if is_exploited:
                    weight *= 10
                if is_overdue:
                    weight *= 5
                risk += weight
            snapshot._summary = {
                "day": day,
                "open_exposures": len(snapshot.exposures),
                "overdue": overdue,
                "exploited_open": exploited_open,
                "risk": risk,
            }
        return snapshot._summary
