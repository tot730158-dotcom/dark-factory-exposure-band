"""Deterministic plan selection per the Stage 2 starting policy."""

from __future__ import annotations

from .versions import parse_version


class PlanCandidateIndex:
    def __init__(self, candidates: list[tuple]) -> None:
        self.candidates = candidates
        self._mod_buckets: dict[int, dict[int, list[tuple]]] = {}
        self._non_plain_by_mod: dict[int, dict[tuple[str, str], list[tuple]]] = {}

    def _buckets_for_mod(self, day_mod: int) -> dict[int, list[tuple]]:
        buckets = self._mod_buckets.get(day_mod)
        if buckets is None:
            bit = 1 << day_mod
            buckets = {}
            for candidate in self.candidates:
                if candidate[7] & bit:
                    bucket = buckets.get(candidate[5])
                    if bucket is None:
                        buckets[candidate[5]] = [candidate]
                    else:
                        bucket.append(candidate)
            self._mod_buckets[day_mod] = buckets
        return buckets

    def _non_plain_for_mod(
        self, day_mod: int
    ) -> dict[tuple[str, str], list[tuple]]:
        index = self._non_plain_by_mod.get(day_mod)
        if index is None:
            bit = 1 << day_mod
            index = {}
            for candidate in self.candidates:
                if candidate[2] != "plain" and candidate[7] & bit:
                    key = (candidate[2], candidate[3])
                    bucket = index.get(key)
                    if bucket is None:
                        index[key] = [candidate]
                    else:
                        bucket.append(candidate)
            self._non_plain_by_mod[day_mod] = index
        return index

    def select(
        self,
        day: int,
        slots: int,
        frozen_deployments: set[str] | None = None,
    ) -> list[dict]:
        if slots <= 0:
            return []
        buckets = self._buckets_for_mod(day % 7)
        if not buckets:
            return []
        levels: set[int] = set()
        for base_weight in buckets:
            levels.add(base_weight)
            levels.add(base_weight * 5)
        selected_pairs: set[tuple[str, str, str]] = set()
        slot_keys: set[tuple[str, str, object]] = set()
        slot_count = 0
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
            while slot_count < slots:
                best_index = None
                best_candidate = None
                for source_index, (source, must_be_overdue) in enumerate(sources):
                    pointer = pointers[source_index]
                    while pointer < len(source):
                        candidate = source[pointer]
                        is_overdue = day > candidate[6]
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
                (
                    deployment_id,
                    advisory_id,
                    ecosystem,
                    package,
                    closing_versions,
                ) = best_candidate[:5]
                if frozen_deployments and deployment_id in frozen_deployments:
                    continue
                pair = (deployment_id, ecosystem, package)
                if pair in selected_pairs or not closing_versions:
                    continue
                chosen_parsed, chosen_text = closing_versions[0]
                chosen_key = None
                if ecosystem != "plain":
                    chosen_key = (ecosystem, package, chosen_parsed)
                selected_pairs.add(pair)
                if ecosystem == "plain":
                    slot_count += 1
                elif chosen_key not in slot_keys:
                    slot_keys.add(chosen_key)
                    slot_count += 1
                upgrades.append(
                    {
                        "deployment_id": deployment_id,
                        "ecosystem": ecosystem,
                        "package": package,
                        "version": chosen_text,
                    }
                )
            if slot_count >= slots:
                break
        if slot_count >= slots:
            self._append_remaining_upgrades(
                day,
                slots,
                frozen_deployments,
                selected_pairs,
                slot_keys,
                upgrades,
            )
        return upgrades

    def _append_remaining_upgrades(
        self,
        day: int,
        slots: int,
        frozen_deployments: set[str] | None,
        selected_pairs: set[tuple[str, str, str]],
        slot_keys: set[tuple[str, str, object]],
        upgrades: list[dict],
    ) -> None:
        if not slot_keys:
            return
        non_plain = self._non_plain_for_mod(day % 7)
        eco_packages = {(ecosystem, package) for ecosystem, package, _ in slot_keys}
        extra: list[tuple[tuple, tuple, str]] = []
        for eco_package in eco_packages:
            for candidate in non_plain.get(eco_package, ()):
                deployment_id, advisory_id, ecosystem, package, closing_versions = (
                    candidate[:5]
                )
                if frozen_deployments and deployment_id in frozen_deployments:
                    continue
                pair = (deployment_id, ecosystem, package)
                if pair in selected_pairs:
                    continue
                chosen_text = None
                for released_parsed, released_text in closing_versions:
                    if (ecosystem, package, released_parsed) in slot_keys:
                        chosen_text = released_text
                        break
                if chosen_text is None:
                    continue
                base_weight = candidate[5]
                fix_by = candidate[6]
                level = base_weight * 5 if day > fix_by else base_weight
                sort_key = (-level, deployment_id, advisory_id)
                extra.append((sort_key, candidate, chosen_text))
        extra.sort(key=lambda item: item[0])
        for _, candidate, chosen_text in extra:
            deployment_id, advisory_id, ecosystem, package = candidate[:4]
            pair = (deployment_id, ecosystem, package)
            if pair in selected_pairs:
                continue
            selected_pairs.add(pair)
            upgrades.append(
                {
                    "deployment_id": deployment_id,
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": chosen_text,
                }
            )


def build_release_index(
    releases: list[dict], yanked_keys: set | None = None
) -> dict[tuple[str, str], list[tuple]]:
    release_versions: dict[tuple[str, str], list[tuple]] = {}
    for release in releases:
        ecosystem = release["ecosystem"]
        key = (ecosystem, release["package"])
        parsed = parse_version(ecosystem, release["version"])
        if yanked_keys and (ecosystem, release["package"], parsed) in yanked_keys:
            continue
        release_versions.setdefault(key, []).append(
            (parsed, release["version"])
        )
    for versions in release_versions.values():
        versions.sort(key=lambda item: item[0])
    return release_versions


def build_candidate_index(
    exposures: list[dict],
    deployment_values: dict[str, tuple[int, list[int]]],
    advisories: dict[str, dict],
    releases: list[dict],
    exploited_ids: set[str],
    yanks: list[dict] | None = None,
) -> list[tuple]:
    yanked_keys: set = set()
    if yanks:
        for yank in yanks:
            ecosystem = yank["ecosystem"]
            yanked_keys.add(
                (
                    ecosystem,
                    yank["package"],
                    parse_version(ecosystem, yank["version"]),
                )
            )
    release_versions = build_release_index(releases, yanked_keys)

    advisory_ranges: dict[str, list[tuple]] = {}
    for advisory_id, advisory in advisories.items():
        ecosystem = advisory["ecosystem"]
        parsed_ranges = []
        for rng in advisory["ranges"]:
            intro = (
                None
                if rng["introduced"] is None
                else parse_version(ecosystem, rng["introduced"])
            )
            fixed = (
                None
                if rng["fixed"] is None
                else parse_version(ecosystem, rng["fixed"])
            )
            parsed_ranges.append((intro, fixed))
        advisory_ranges[advisory_id] = parsed_ranges

    closing_cache: dict[tuple[str, str], tuple] = {}
    candidates: list[tuple] = []
    for exposure in exposures:
        deployment_id = exposure["deployment_id"]
        advisory_id = exposure["advisory_id"]
        deployment = deployment_values.get(deployment_id)
        if deployment is None:
            continue
        criticality, windows = deployment
        advisory = advisories[advisory_id]
        ecosystem = advisory["ecosystem"]
        package = advisory["package"]
        running_version = exposure["version"]
        cache_key = (advisory_id, running_version)
        closing_versions = closing_cache.get(cache_key)
        if closing_versions is None:
            ranges = advisory_ranges[advisory_id]
            running_parsed = parse_version(ecosystem, running_version)
            closing_list = []
            for released_parsed, released_text in release_versions.get(
                (ecosystem, package), []
            ):
                if not (running_parsed < released_parsed):
                    continue
                inside = False
                for intro, fixed in ranges:
                    if (intro is None or released_parsed >= intro) and (
                        fixed is None or released_parsed < fixed
                    ):
                        inside = True
                        break
                if not inside:
                    closing_list.append((released_parsed, released_text))
            closing_versions = tuple(closing_list)
            closing_cache[cache_key] = closing_versions
        if not closing_versions:
            continue
        base_weight = criticality * advisory["severity"]
        if advisory_id in exploited_ids:
            base_weight *= 10
        window_mask = 0
        for day_number in windows:
            window_mask |= 1 << day_number
        candidates.append(
            (
                deployment_id,
                advisory_id,
                ecosystem,
                package,
                closing_versions,
                base_weight,
                exposure["fix_by"],
                window_mask,
            )
        )
    return candidates


def frozen_deployments_for_day(
    freezes: list[dict] | None, day: int
) -> set[str]:
    if not freezes:
        return set()
    return {
        freeze["deployment_id"]
        for freeze in freezes
        if freeze["from"] <= day <= freeze["until"]
    }


def select_from_candidates(
    candidates: list[tuple],
    day: int,
    slots: int,
    frozen_deployments: set[str] | None = None,
) -> list[dict]:
    return PlanCandidateIndex(candidates).select(day, slots, frozen_deployments)


def compute_plan_upgrades(
    day: int,
    slots: int,
    exposures: list[dict],
    deployment_values: dict[str, tuple[int, list[int]]],
    advisories: dict[str, dict],
    releases: list[dict],
    exploited_ids: set[str],
    yanks: list[dict] | None = None,
    freezes: list[dict] | None = None,
) -> list[dict]:
    if slots <= 0:
        return []
    frozen = frozen_deployments_for_day(freezes, day)
    ordered = sorted(
        exposures, key=lambda item: (item["deployment_id"], item["advisory_id"])
    )
    candidates = build_candidate_index(
        ordered, deployment_values, advisories, releases, exploited_ids, yanks
    )
    return PlanCandidateIndex(candidates).select(day, slots, frozen)
