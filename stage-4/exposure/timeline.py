"""Moment-based exposure simulation shared by validation and history reads."""

from __future__ import annotations

from .requirements import DeploymentRequirementGraph, build_release_catalog
from .validation import fix_by_offset
from .versions import parse_version


def parse_ranges(ranges: list[dict], ecosystem: str) -> tuple:
    parsed = []
    for rng in ranges:
        introduced = (
            None
            if rng["introduced"] is None
            else parse_version(ecosystem, rng["introduced"])
        )
        fixed = (
            None
            if rng["fixed"] is None
            else parse_version(ecosystem, rng["fixed"])
        )
        parsed.append((introduced, fixed))
    return tuple(parsed)


def version_in_parsed_ranges(version_text: str, parsed_ranges: tuple, ecosystem: str) -> bool:
    parsed = parse_version(ecosystem, version_text)
    for introduced, fixed in parsed_ranges:
        if (introduced is None or parsed >= introduced) and (
            fixed is None or parsed < fixed
        ):
            return True
    return False


class ExposureEngine:
    """Simulates exposure state at moments ordered by (day, acceptance order)."""

    def __init__(
        self,
        deployments: dict[str, dict],
        advisories: dict[str, dict],
        scans: list[dict],
        releases: list[dict],
        amendments: list[dict] | None = None,
        withdrawals: list[dict] | None = None,
        cutoff_event_seq: int | None = None,
        cutoff_day: int | None = None,
    ) -> None:
        self.deployments = deployments
        self.releases = releases
        self.release_catalog = None
        amendments = amendments or []
        withdrawals = withdrawals or []
        self._advisory_meta: dict[str, dict] = {}
        events = []
        for advisory_id, advisory in advisories.items():
            ecosystem = advisory.get("ecosystem")
            package = advisory.get("package")
            published_ranges = advisory.get("published_ranges", advisory.get("ranges"))
            published_severity = advisory.get(
                "published_severity", advisory.get("severity")
            )
            published_day = advisory["published_day"]
            event_seq = advisory["event_seq"]
            meta = {
                "ecosystem": ecosystem,
                "package": package,
                "package_key": (ecosystem, package),
                "published_day": published_day,
                "event_seq": event_seq,
                "published_ranges": parse_ranges(published_ranges, ecosystem),
                "published_severity": published_severity,
            }
            self._advisory_meta[advisory_id] = meta
            if cutoff_event_seq is not None and event_seq > cutoff_event_seq:
                continue
            if cutoff_day is not None and published_day > cutoff_day:
                continue
            events.append(
                (
                    published_day,
                    event_seq,
                    0,
                    "advisory",
                    {
                        "advisory_id": advisory_id,
                        "ranges": meta["published_ranges"],
                        "severity": published_severity,
                    },
                )
            )
        for amendment in amendments:
            if (
                cutoff_event_seq is not None
                and amendment["event_seq"] > cutoff_event_seq
            ):
                continue
            if cutoff_day is not None and amendment["day"] > cutoff_day:
                continue
            advisory_id = amendment["advisory_id"]
            meta = self._advisory_meta.get(advisory_id)
            if meta is None:
                continue
            events.append(
                (
                    amendment["day"],
                    amendment["event_seq"],
                    1,
                    "amendment",
                    {
                        "advisory_id": advisory_id,
                        "ranges": parse_ranges(amendment["ranges"], meta["ecosystem"]),
                        "severity": amendment["severity"],
                    },
                )
            )
        for withdrawal in withdrawals:
            if (
                cutoff_event_seq is not None
                and withdrawal["event_seq"] > cutoff_event_seq
            ):
                continue
            if cutoff_day is not None and withdrawal["day"] > cutoff_day:
                continue
            events.append(
                (
                    withdrawal["day"],
                    withdrawal["event_seq"],
                    2,
                    "withdrawal",
                    {"advisory_id": withdrawal["advisory_id"]},
                )
            )
        for scan in scans:
            if cutoff_event_seq is not None and scan["event_seq"] > cutoff_event_seq:
                continue
            if cutoff_day is not None and scan["day"] > cutoff_day:
                continue
            packages = {
                (item["ecosystem"], item["package"]): item["version"]
                for item in scan["packages"]
            }
            events.append(
                (
                    scan["day"],
                    scan["event_seq"],
                    3,
                    "scan",
                    {"deployment_id": scan["deployment_id"], "packages": packages},
                )
            )
        events.sort(key=lambda item: (item[0], item[1]))
        self.events = events
        self.processed = 0
        self.packages: dict[str, dict[tuple[str, str], str]] = {
            deployment_id: {} for deployment_id in deployments
        }
        self.open: dict[str, dict[str, int]] = {
            deployment_id: {} for deployment_id in deployments
        }
        self.last_scan_day: dict[str, int | None] = {
            deployment_id: None for deployment_id in deployments
        }
        self.advisory_states: dict[str, dict] = {}
        self.active_by_package: dict[tuple[str, str], list[str]] = {}

    def process_next(self) -> None:
        if self.processed >= len(self.events):
            return
        day, _seq, _tie, kind, payload = self.events[self.processed]
        self.processed += 1
        if kind == "scan":
            deployment_id = payload["deployment_id"]
            new_packages = payload["packages"]
            self.packages[deployment_id] = new_packages
            self.last_scan_day[deployment_id] = day
            held: set[str] = set()
            for (ecosystem, package), version in new_packages.items():
                for advisory_id in self.active_by_package.get(
                    (ecosystem, package), ()
                ):
                    state = self.advisory_states.get(advisory_id)
                    if state is None or not state["active"]:
                        continue
                    if version_in_parsed_ranges(
                        version, state["ranges"], state["ecosystem"]
                    ):
                        held.add(advisory_id)
            dep_open = self.open[deployment_id]
            for advisory_id in list(dep_open.keys()):
                if advisory_id not in held:
                    del dep_open[advisory_id]
            for advisory_id in held:
                if advisory_id not in dep_open:
                    dep_open[advisory_id] = day
            return
        if kind == "advisory":
            advisory_id = payload["advisory_id"]
            meta = self._advisory_meta[advisory_id]
            self.advisory_states[advisory_id] = {
                "ecosystem": meta["ecosystem"],
                "package": meta["package"],
                "package_key": meta["package_key"],
                "ranges": payload["ranges"],
                "severity": payload["severity"],
                "active": True,
            }
            self.active_by_package.setdefault(meta["package_key"], []).append(
                advisory_id
            )
            for deployment_id, running in self.packages.items():
                version = running.get(meta["package_key"])
                if version is None:
                    continue
                if version_in_parsed_ranges(
                    version, payload["ranges"], meta["ecosystem"]
                ):
                    self.open[deployment_id][advisory_id] = day
            return
        if kind == "amendment":
            advisory_id = payload["advisory_id"]
            state = self.advisory_states.get(advisory_id)
            if state is None:
                return
            state["ranges"] = payload["ranges"]
            state["severity"] = payload["severity"]
            if not state["active"]:
                return
            package_key = state["package_key"]
            ecosystem = state["ecosystem"]
            for deployment_id, running in self.packages.items():
                version = running.get(package_key)
                dep_open = self.open[deployment_id]
                holds = version is not None and version_in_parsed_ranges(
                    version, state["ranges"], ecosystem
                )
                if holds:
                    if advisory_id not in dep_open:
                        dep_open[advisory_id] = day
                elif advisory_id in dep_open:
                    del dep_open[advisory_id]
            return
        withdrawal = payload
        advisory_id = withdrawal["advisory_id"]
        state = self.advisory_states.get(advisory_id)
        if state is not None:
            state["active"] = False
        for dep_open in self.open.values():
            dep_open.pop(advisory_id, None)

    def process_all(self) -> None:
        while self.processed < len(self.events):
            self.process_next()

    def advance_to_day(self, day: int) -> None:
        while self.processed < len(self.events) and self.events[self.processed][0] <= day:
            self.process_next()

    def current_day(self) -> int | None:
        if not self.events:
            return None
        return self.events[self.processed - 1][0] if self.processed else -1

    def snapshot_exposures(self, compute_via: bool = False) -> dict[str, dict]:
        release_catalog = None
        graphs: dict[str, DeploymentRequirementGraph] = {}
        if compute_via:
            release_catalog = build_release_catalog(self.releases)
        exposures: dict[str, dict] = {}
        for deployment_id, dep_open in self.open.items():
            if not dep_open:
                continue
            running = self.packages.get(deployment_id, {})
            for advisory_id, opened_day in dep_open.items():
                state = self.advisory_states[advisory_id]
                package_key = state["package_key"]
                version = running.get(package_key)
                if version is None:
                    continue
                ecosystem = state["ecosystem"]
                record = {
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    "ecosystem": ecosystem,
                    "opened_day": opened_day,
                    "fix_by": opened_day + fix_by_offset(state["severity"]),
                    "version": version,
                }
                if compute_via:
                    graph = graphs.get(deployment_id)
                    if graph is None:
                        packages_list = [
                            {"ecosystem": eco, "package": pkg, "version": ver}
                            for (eco, pkg), ver in sorted(running.items())
                        ]
                        graph = DeploymentRequirementGraph(
                            packages_list, release_catalog=release_catalog
                        )
                        graphs[deployment_id] = graph
                    record["via"] = graph.via(ecosystem, state["package"])
                exposures[f"{deployment_id}/{advisory_id}"] = record
        return exposures

    def capture(self) -> dict:
        return {
            "processed": self.processed,
            "packages": {
                deployment_id: dict(running)
                for deployment_id, running in self.packages.items()
            },
            "open": {
                deployment_id: dict(dep_open)
                for deployment_id, dep_open in self.open.items()
            },
            "last_scan_day": dict(self.last_scan_day),
            "advisory_states": {
                advisory_id: {
                    "ecosystem": state["ecosystem"],
                    "package": state["package"],
                    "package_key": state["package_key"],
                    "ranges": state["ranges"],
                    "severity": state["severity"],
                    "active": state["active"],
                }
                for advisory_id, state in self.advisory_states.items()
            },
            "active_by_package": {
                key: list(value) for key, value in self.active_by_package.items()
            },
        }

    def restore(self, captured: dict) -> None:
        self.processed = captured["processed"]
        self.packages = {
            deployment_id: dict(running)
            for deployment_id, running in captured["packages"].items()
        }
        self.open = {
            deployment_id: dict(dep_open)
            for deployment_id, dep_open in captured["open"].items()
        }
        self.last_scan_day = dict(captured["last_scan_day"])
        self.advisory_states = {
            advisory_id: {
                "ecosystem": state["ecosystem"],
                "package": state["package"],
                "package_key": state["package_key"],
                "ranges": state["ranges"],
                "severity": state["severity"],
                "active": state["active"],
            }
            for advisory_id, state in captured["advisory_states"].items()
        }
        self.active_by_package = {
            key: list(value)
            for key, value in captured["active_by_package"].items()
        }


def simulate_exposures(
    deployments: dict[str, dict],
    advisories: dict[str, dict],
    scans: list[dict],
    releases: list[dict],
    amendments: list[dict] | None = None,
    withdrawals: list[dict] | None = None,
    cutoff_event_seq: int | None = None,
    cutoff_day: int | None = None,
    compute_via: bool = False,
) -> dict[str, dict]:
    engine = ExposureEngine(
        deployments,
        advisories,
        scans,
        releases,
        amendments,
        withdrawals,
        cutoff_event_seq=cutoff_event_seq,
        cutoff_day=cutoff_day,
    )
    engine.process_all()
    return engine.snapshot_exposures(compute_via=compute_via)
