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
        "advisory_exploited",
        "accepted_until",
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
        advisory_exploited: dict[str, int | None],
        accepted_until: dict[str, int | None],
        release_catalog: dict,
    ) -> None:
        self.day = day
        self.exposures = exposures
        self.packages = packages
        self.last_scan_day = last_scan_day
        self.values = values
        self.advisory_severity = advisory_severity
        self.advisory_exploited = advisory_exploited
        self.accepted_until = accepted_until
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
        self.acceptances = state.get("acceptances", [])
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
        self._known_snapshots: dict[tuple[int, int], HistorySnapshot] = {}
        self._snapshot_limit = 32
        accept_days: list[tuple[int, int]] = []
        for scope in state.get("idempotency", {}).values():
            if type(scope) is not dict:
                continue
            for record in scope.values():
                if type(record) is not dict:
                    continue
                accept_seq = record.get("accept_seq")
                body = record.get("request_body")
                if (
                    type(accept_seq) is int
                    and type(body) is dict
                    and type(body.get("day")) is int
                ):
                    accept_days.append((accept_seq, body["day"]))
        accept_days.sort()
        self._accept_days = accept_days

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

    def _all_values_at(
        self, day: int, changes: list[dict] | None = None
    ) -> dict[str, tuple[int, tuple[int, ...]]]:
        values = dict(self._deployment_initial)
        for change in self.changes if changes is None else changes:
            if change["day"] > day:
                break
            values[change["deployment_id"]] = (
                change["criticality"],
                tuple(change["windows"]),
            )
        return values

    def _accepted_until_map(
        self, exposures: dict[str, dict], acceptances: list[dict], read_day: int
    ) -> dict[str, int | None]:
        best_by_pair: dict[tuple[str, str], int] = {}
        for acceptance in acceptances:
            if acceptance["from"] <= read_day <= acceptance["until"]:
                pair = (
                    acceptance["deployment_id"],
                    acceptance["advisory_id"],
                )
                current = best_by_pair.get(pair)
                if current is None or acceptance["until"] > current:
                    best_by_pair[pair] = acceptance["until"]
        return {
            key: best_by_pair.get(
                (exposure["deployment_id"], exposure["advisory_id"])
            )
            for key, exposure in exposures.items()
        }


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
            {
                advisory_id: advisory["exploited_day"]
                for advisory_id, advisory in self.advisories.items()
            },
            self._accepted_until_map(
                exposures, self.acceptances, day
            ),
            self.release_catalog,
        )
        self._snapshots[day] = snapshot
        self._engine_snapshots[day] = self.engine.capture()
        if len(self._snapshots) > self._snapshot_limit:
            oldest = next(iter(self._snapshots))
            del self._snapshots[oldest]
            self._engine_snapshots.pop(oldest, None)
        return snapshot

    def _cutoff_for_known(self, known: int) -> int | None:
        for accept_seq, request_day in self._accept_days:
            if request_day > known:
                return accept_seq
        return None

    def known_snapshot(self, as_of: int, known: int) -> HistorySnapshot:
        cache_key = (as_of, known)
        cached = self._known_snapshots.get(cache_key)
        if cached is not None:
            return cached
        cutoff = self._cutoff_for_known(known)

        def included(accept_seq: Any) -> bool:
            if cutoff is None:
                return True
            if type(accept_seq) is not int:
                return True
            return accept_seq < cutoff

        filtered_advisories = {
            advisory_id: advisory
            for advisory_id, advisory in self.advisories.items()
            if included(advisory.get("accept_seq", 0))
        }
        filtered_scans = [
            scan
            for scan in self.scans
            if included(scan.get("accept_seq", 0))
        ]
        filtered_amendments = [
            amendment
            for amendment in self.amendments
            if included(amendment.get("accept_seq", 0))
        ]
        filtered_withdrawals = [
            withdrawal
            for withdrawal in self.withdrawals
            if included(withdrawal.get("accept_seq", 0))
        ]
        filtered_changes = [
            change
            for change in self.changes
            if included(change.get("accept_seq", 0))
        ]
        filtered_acceptances = [
            acceptance
            for acceptance in self.acceptances
            if included(acceptance.get("accept_seq", 0))
        ]
        engine = ExposureEngine(
            self.deployments,
            filtered_advisories,
            filtered_scans,
            self.releases,
            filtered_amendments,
            filtered_withdrawals,
            cutoff_day=as_of,
        )
        engine.process_all()
        exposures = engine.snapshot_exposures(compute_via=False)
        advisory_severity = {
            advisory_id: state["severity"]
            for advisory_id, state in engine.advisory_states.items()
            if state["active"]
        }
        advisory_exploited: dict[str, int | None] = {}
        for advisory_id, advisory in self.advisories.items():
            exploited_day = advisory["exploited_day"]
            if exploited_day is None:
                advisory_exploited[advisory_id] = None
                continue
            exploited_accept = advisory.get("exploited_accept_seq", 0)
            advisory_exploited[advisory_id] = (
                exploited_day if included(exploited_accept) else None
            )
        snapshot = HistorySnapshot(
            as_of,
            exposures,
            {
                deployment_id: dict(running)
                for deployment_id, running in engine.packages.items()
            },
            dict(engine.last_scan_day),
            self._all_values_at(as_of, filtered_changes),
            advisory_severity,
            advisory_exploited,
            self._accepted_until_map(
                exposures, filtered_acceptances, as_of
            ),
            self.release_catalog,
        )
        self._known_snapshots[cache_key] = snapshot
        if len(self._known_snapshots) > self._snapshot_limit:
            oldest = next(iter(self._known_snapshots))
            del self._known_snapshots[oldest]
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

    def summary(self, day: int, known: int | None = None) -> dict:
        snapshot = (
            self.snapshot_at(day) if known is None else self.known_snapshot(day, known)
        )
        if snapshot._summary is None:
            overdue = 0
            exploited_open = 0
            risk = 0
            advisories = self.advisories
            values = snapshot.values
            for exposure_key, exposure in snapshot.exposures.items():
                advisory_id = exposure["advisory_id"]
                advisory = advisories[advisory_id]
                accepted_until = snapshot.accepted_until.get(exposure_key)
                is_overdue = accepted_until is None and day > exposure["fix_by"]
                exploited_day = snapshot.advisory_exploited.get(
                    advisory_id, advisory["exploited_day"]
                )
                is_exploited = exploited_day is not None and exploited_day <= day
                if is_overdue:
                    overdue += 1
                if is_exploited:
                    exploited_open += 1
                if accepted_until is not None:
                    continue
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
