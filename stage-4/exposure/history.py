"""Historical state reconstruction for `as_of` reads using moment ordering."""

from __future__ import annotations

from typing import Any

from .requirements import DeploymentRequirementGraph, build_release_catalog
from .timeline import ExposureEngine


class HistorySnapshot:
    """Fleet state as it stood at the end of one day."""

    __slots__ = (
        "day",
        "exposures",
        "packages",
        "last_scan_day",
        "values",
        "advisory_severity",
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
        advisory_severity: dict[str, int],
        release_catalog: dict,
    ) -> None:
        self.day = day
        self.exposures = exposures
        self.packages = packages
        self.last_scan_day = last_scan_day
        self.values = values
        self.advisory_severity = advisory_severity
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
        self.amendments = state.get("amendments", [])
        self.withdrawals = state.get("withdrawals", [])
        self.release_catalog = build_release_catalog(self.releases)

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

        self.engine = ExposureEngine(
            self.deployments,
            self.advisories,
            self.scans,
            self.releases,
            self.amendments,
            self.withdrawals,
        )
        self._initial_capture = self.engine.capture()
        self._engine_day: int | None = None
        self._engine_snapshots: dict[int, dict] = {}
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

    def snapshot_at(self, day: int) -> HistorySnapshot:
        cached = self._snapshots.get(day)
        if cached is not None:
            return cached
        if self._engine_day is None:
            self.engine.restore(self._initial_capture)
        elif day < self._engine_day:
            base_day = None
            for candidate in self._engine_snapshots:
                if candidate <= day and (base_day is None or candidate > base_day):
                    base_day = candidate
            if base_day is not None:
                self.engine.restore(self._engine_snapshots[base_day])
            else:
                self.engine.restore(self._initial_capture)
        self.engine.advance_to_day(day)
        self._engine_day = day
        exposures = self.engine.snapshot_exposures(compute_via=False)
        advisory_severity = {
            advisory_id: state["severity"]
            for advisory_id, state in self.engine.advisory_states.items()
            if state["active"]
        }
        snapshot = HistorySnapshot(
            day,
            exposures,
            {
                deployment_id: dict(running)
                for deployment_id, running in self.engine.packages.items()
            },
            dict(self.engine.last_scan_day),
            self._all_values_at(day),
            advisory_severity,
            self.release_catalog,
        )
        self._snapshots[day] = snapshot
        self._engine_snapshots[day] = self.engine.capture()
        if len(self._snapshots) > self._snapshot_limit:
            oldest = next(iter(self._snapshots))
            del self._snapshots[oldest]
            self._engine_snapshots.pop(oldest, None)
        return snapshot

    def deployment_at(self, deployment_id: str, day: int) -> dict:
        snapshot = self.snapshot_at(day)
        deployment = self.deployments[deployment_id]
        criticality, windows = snapshot.values[deployment_id]
        running = snapshot.packages.get(deployment_id, {})
        packages = [
            {"ecosystem": eco, "package": pkg, "version": version}
            for (eco, pkg), version in sorted(running.items())
        ]
        return {
            "deployment_id": deployment_id,
            "team_id": deployment["team_id"],
            "criticality": criticality,
            "windows": list(windows),
            "packages": packages,
            "last_scan_day": snapshot.last_scan_day.get(deployment_id),
        }

    def summary(self, day: int) -> dict:
        snapshot = self.snapshot_at(day)
        if snapshot._summary is None:
            overdue = 0
            exploited_open = 0
            risk = 0
            advisories = self.advisories
            values = snapshot.values
            for exposure in snapshot.exposures.values():
                advisory_id = exposure["advisory_id"]
                advisory = advisories[advisory_id]
                is_overdue = day > exposure["fix_by"]
                exploited_day = advisory["exploited_day"]
                is_exploited = exploited_day is not None and exploited_day <= day
                if is_overdue:
                    overdue += 1
                if is_exploited:
                    exploited_open += 1
                severity = snapshot.advisory_severity.get(
                    advisory_id, advisory.get("severity", 0)
                )
                weight = values[exposure["deployment_id"]][0] * severity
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
