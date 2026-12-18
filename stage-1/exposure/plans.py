"""Deterministic plan selection per the Stage 1 starting policy."""

from __future__ import annotations

from .validation import version_tuple


class PlanCandidateIndex:
    def __init__(self, candidates: list[tuple]) -> None:
        self.candidates = candidates
        self._mod_buckets: dict[int, dict[int, list[tuple]]] = {}

    def _buckets_for_mod(self, day_mod: int) -> dict[int, list[tuple]]:
        buckets = self._mod_buckets.get(day_mod)
        if buckets is None:
            bit = 1 << day_mod
            buckets = {}
            for candidate in self.candidates:
                if candidate[6] & bit:
                    bucket = buckets.get(candidate[4])
                    if bucket is None:
                        buckets[candidate[4]] = [candidate]
                    else:
                        bucket.append(candidate)
            self._mod_buckets[day_mod] = buckets
        return buckets

    def select(self, day: int, slots: int) -> list[dict]:
        if slots <= 0:
            return []
        buckets = self._buckets_for_mod(day % 7)
        if not buckets:
            return []
        levels: set[int] = set()
        for base_weight in buckets:
            levels.add(base_weight)
            levels.add(base_weight * 5)
        selected: set[tuple[str, str]] = set()
        upgrades: list[dict] = []
        for weight in sorted(levels, reverse=True):
            sources = []
            direct = buckets.get(weight)
            if direct is not None:
                sources.append((direct, False))
            if weight % 5 == 0:
                overdue_base = buckets.get(weight // 5)
                if overdue_base is not None:
                    sources.append((overdue_base, True))
            if not sources:
                continue
            pointers = [0] * len(sources)
            while True:
                best_index = None
                best_candidate = None
                for source_index, (source, must_be_overdue) in enumerate(sources):
                    pointer = pointers[source_index]
                    while pointer < len(source):
                        candidate = source[pointer]
                        is_overdue = day > candidate[5]
                        if is_overdue == must_be_overdue:
                            break
                        pointer += 1
                    pointers[source_index] = pointer
                    if pointer < len(source):
                        candidate = source[pointer]
                        if best_candidate is None or (
                            candidate[0],
                            candidate[1],
                        ) < (best_candidate[0], best_candidate[1]):
                            best_candidate = candidate
                            best_index = source_index
                if best_candidate is None:
                    break
                pointers[best_index] += 1
                deployment_id, advisory_id, package, closing_version = best_candidate[:4]
                pair = (deployment_id, package)
                if pair in selected:
                    continue
                selected.add(pair)
                upgrades.append(
                    {
                        "deployment_id": deployment_id,
                        "package": package,
                        "version": closing_version,
                    }
                )
                if len(upgrades) >= slots:
                    return upgrades
        return upgrades


def build_candidate_index(
    exposures: list[dict],
    deployment_values: dict[str, tuple[int, list[int]]],
    advisories: dict[str, dict],
    releases: list[dict],
    exploit_cutoff: int | None = None,
) -> list[tuple]:
    release_versions: dict[str, list[tuple[tuple[int, int, int], str]]] = {}
    for release in releases:
        release_versions.setdefault(release["package"], []).append(
            (version_tuple(release["version"]), release["version"])
        )
    for versions in release_versions.values():
        versions.sort(key=lambda item: item[0])

    advisory_ranges: dict[str, list[tuple]] = {}
    for advisory_id, advisory in advisories.items():
        parsed_ranges = []
        for rng in advisory["ranges"]:
            intro = None if rng["introduced"] is None else version_tuple(rng["introduced"])
            fixed = None if rng["fixed"] is None else version_tuple(rng["fixed"])
            parsed_ranges.append((intro, fixed))
        advisory_ranges[advisory_id] = parsed_ranges

    closing_cache: dict[tuple[str, str], str | None] = {}
    candidates: list[tuple] = []
    for exposure in exposures:
        deployment_id = exposure["deployment_id"]
        advisory_id = exposure["advisory_id"]
        deployment = deployment_values.get(deployment_id)
        if deployment is None:
            continue
        criticality, windows = deployment
        advisory = advisories[advisory_id]
        running_version = exposure["version"]
        cache_key = (advisory_id, running_version)
        if cache_key in closing_cache:
            closing_version = closing_cache[cache_key]
        else:
            ranges = advisory_ranges[advisory_id]
            running_tuple = version_tuple(running_version)
            closing_version = None
            for released_tuple, released_text in release_versions.get(advisory["package"], []):
                if released_tuple <= running_tuple:
                    continue
                inside = False
                for intro, fixed in ranges:
                    if (intro is None or released_tuple >= intro) and (
                        fixed is None or released_tuple < fixed
                    ):
                        inside = True
                        break
                if not inside:
                    closing_version = released_text
                    break
            closing_cache[cache_key] = closing_version
        if closing_version is None:
            continue
        exploited_day = advisory["exploited_day"]
        base_weight = criticality * advisory["severity"]
        if exploited_day is not None and (
            exploit_cutoff is None or exploited_day <= exploit_cutoff
        ):
            base_weight *= 10
        window_mask = 0
        for day_number in windows:
            window_mask |= 1 << day_number
        candidates.append(
            (
                deployment_id,
                advisory_id,
                advisory["package"],
                closing_version,
                base_weight,
                exposure["fix_by"],
                window_mask,
            )
        )
    return candidates


def select_from_candidates(candidates: list[tuple], day: int, slots: int) -> list[dict]:
    return PlanCandidateIndex(candidates).select(day, slots)


def compute_plan_upgrades(
    day: int,
    slots: int,
    exposures: list[dict],
    deployment_values: dict[str, tuple[int, list[int]]],
    advisories: dict[str, dict],
    releases: list[dict],
) -> list[dict]:
    if slots <= 0:
        return []
    ordered = sorted(
        exposures, key=lambda item: (item["deployment_id"], item["advisory_id"])
    )
    candidates = build_candidate_index(
        ordered, deployment_values, advisories, releases, exploit_cutoff=day
    )
    return PlanCandidateIndex(candidates).select(day, slots)
