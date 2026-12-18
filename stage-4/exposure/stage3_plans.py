"""Stage 3 deterministic plan selection (rule 3 requirements and rule 4)."""

from __future__ import annotations

from .plans import (
    PlanCandidateIndex,
    build_candidate_index,
    build_release_index,
)
from .requirements import build_release_catalog
from .versions import parse_version


def _build_yanked_keys(yanks: list[dict] | None) -> set:
    keys = set()
    for yank in yanks or []:
        ecosystem = yank["ecosystem"]
        keys.add(
            (
                ecosystem,
                yank["package"],
                parse_version(ecosystem, yank["version"]),
            )
        )
    return keys


def _parsed_range(ecosystem: str, rng: dict) -> tuple:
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
    return (intro, fixed)


def _range_holds(version, rng: tuple) -> bool:
    intro, fixed = rng
    if intro is not None and version < intro:
        return False
    if fixed is not None and not (version < fixed):
        return False
    return True


def running_maps_from_packages(
    deployment_packages: dict[str, list[dict]],
) -> dict[str, dict[tuple[str, str], str]]:
    return {
        deployment_id: {
            (item["ecosystem"], item["package"]): item["version"]
            for item in packages
        }
        for deployment_id, packages in deployment_packages.items()
    }


class _RequirementModel:
    def __init__(self, releases: list[dict]) -> None:
        self.catalog = build_release_catalog(releases)
        self._cache: dict[tuple, tuple] = {}

    def requires_for(
        self, ecosystem: str, package: str, parsed_version
    ) -> tuple:
        key = (ecosystem, package, parsed_version)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        release = self.catalog.get((ecosystem, package), {}).get(parsed_version)
        if release is None:
            entries: tuple = ()
        else:
            entries = tuple(
                (
                    (ecosystem, requirement["package"]),
                    _parsed_range(ecosystem, requirement["range"]),
                )
                for requirement in release.get("requires", [])
            )
        self._cache[key] = entries
        return entries

    def release_for(self, ecosystem: str, package: str, parsed_version):
        return self.catalog.get((ecosystem, package), {}).get(parsed_version)


def rule3_deployment_valid(
    running_map: dict[tuple[str, str], str],
    upgrades_map: dict[tuple[str, str], tuple],
    model: _RequirementModel,
) -> bool:
    result_parsed: dict[tuple[str, str], object] = {}
    for key, text in running_map.items():
        result_parsed[key] = parse_version(key[0], text)
    for key, (parsed, _text) in upgrades_map.items():
        result_parsed[key] = parsed
    upgraded_keys = set(upgrades_map.keys())
    for key, parsed in result_parsed.items():
        ecosystem = key[0]
        owner_upgraded = key in upgraded_keys
        for target_key, rng in model.requires_for(ecosystem, key[1], parsed):
            if not owner_upgraded and target_key not in upgraded_keys:
                continue
            target_version = result_parsed.get(target_key)
            if target_version is None:
                return False
            if not _range_holds(target_version, rng):
                return False
    return True


def plan_rule3_valid(
    day: int,
    slots: int,
    upgrades: list[dict],
    deployment_packages: dict[str, list[dict]],
    deployment_values: dict[str, tuple[int, list[int]]],
    releases: list[dict],
    yanks: list[dict] | None,
    frozen_deployments: set[str] | None = None,
) -> bool:
    model = _RequirementModel(releases)
    running_maps = running_maps_from_packages(deployment_packages)
    frozen = frozen_deployments or set()
    yanked_keys = _build_yanked_keys(yanks)
    seen_pairs = set()
    slot_keys = set()
    slot_count = 0
    upgrades_by_dep: dict[str, dict[tuple[str, str], tuple]] = {}
    for upgrade in upgrades:
        deployment_id = upgrade["deployment_id"]
        ecosystem = upgrade["ecosystem"]
        package = upgrade["package"]
        version = upgrade["version"]
        if deployment_id not in running_maps:
            return False
        if deployment_id in frozen:
            return False
        values = deployment_values.get(deployment_id)
        if values is None:
            return False
        if (day % 7) not in values[1]:
            return False
        pair = (deployment_id, ecosystem, package)
        if pair in seen_pairs:
            return False
        seen_pairs.add(pair)
        key = (ecosystem, package)
        running = running_maps[deployment_id]
        if key not in running:
            return False
        target_parsed = parse_version(ecosystem, version)
        running_parsed = parse_version(ecosystem, running[key])
        if not (running_parsed < target_parsed):
            return False
        release = model.release_for(ecosystem, package, target_parsed)
        if release is None or release["version"] != version:
            return False
        if release["day"] > day:
            return False
        if (ecosystem, package, target_parsed) in yanked_keys:
            return False
        upgrades_by_dep.setdefault(deployment_id, {})[key] = (
            target_parsed,
            version,
        )
        if ecosystem == "plain":
            slot_count += 1
        else:
            slot_key = (ecosystem, package, target_parsed)
            if slot_key not in slot_keys:
                slot_keys.add(slot_key)
                slot_count += 1
        if slot_count > slots:
            return False
    for deployment_id, dep_upgrades in upgrades_by_dep.items():
        if not rule3_deployment_valid(
            running_maps[deployment_id], dep_upgrades, model
        ):
            return False
    return True


class _Option:
    __slots__ = ("parsed", "text", "upgraded", "cost", "requires")

    def __init__(
        self,
        parsed,
        text: str,
        upgraded: bool,
        cost: int,
        requires: tuple,
    ) -> None:
        self.parsed = parsed
        self.text = text
        self.upgraded = upgraded
        self.cost = cost
        self.requires = requires


class Stage3PlanSelector:
    """Deterministic Stage 3 policy over one acceptance context."""

    def __init__(
        self,
        exposures: list[dict],
        deployment_packages: dict[str, list[dict]],
        deployment_values: dict[str, tuple[int, list[int]]],
        advisories: dict[str, dict],
        releases: list[dict],
        exploited_ids: set[str],
        yanks: list[dict] | None = None,
    ) -> None:
        self.exposures = sorted(
            exposures,
            key=lambda item: (item["deployment_id"], item["advisory_id"]),
        )
        self.deployment_packages = deployment_packages
        self.deployment_values = deployment_values
        self.advisories = advisories
        self.releases = releases
        self.exploited_ids = exploited_ids
        self.yanks = yanks or []
        self._fast = not any(
            release.get("requires") for release in releases
        )
        self._old_index: PlanCandidateIndex | None = None
        self._prepared = False
        self.running_maps: dict[str, dict[tuple[str, str], str]] = {}
        self.model: _RequirementModel | None = None
        self.release_versions: dict[tuple[str, str], list[tuple]] = {}
        self.exposure_infos: list[tuple] = []

    def _build_old_index(self) -> PlanCandidateIndex:
        candidates = build_candidate_index(
            self.exposures,
            self.deployment_values,
            self.advisories,
            self.releases,
            self.exploited_ids,
            self.yanks,
        )
        return PlanCandidateIndex(candidates)

    def _prepare_general(self) -> None:
        if self._prepared:
            return
        self._prepared = True
        self.running_maps = running_maps_from_packages(
            self.deployment_packages
        )
        self.model = _RequirementModel(self.releases)
        yanked_keys = _build_yanked_keys(self.yanks)
        self.release_versions = build_release_index(
            self.releases, yanked_keys
        )
        advisory_ranges: dict[str, list[tuple]] = {}
        for advisory_id, advisory in self.advisories.items():
            ecosystem = advisory["ecosystem"]
            advisory_ranges[advisory_id] = [
                _parsed_range(ecosystem, rng)
                for rng in advisory["ranges"]
            ]
        closing_cache: dict[tuple[str, str], tuple] = {}
        for exposure in self.exposures:
            deployment_id = exposure["deployment_id"]
            advisory_id = exposure["advisory_id"]
            values = self.deployment_values.get(deployment_id)
            if values is None:
                continue
            advisory = self.advisories.get(advisory_id)
            if advisory is None:
                continue
            ecosystem = advisory["ecosystem"]
            package = advisory["package"]
            running_text = exposure["version"]
            cache_key = (advisory_id, running_text)
            closing = closing_cache.get(cache_key)
            if closing is None:
                ranges = advisory_ranges[advisory_id]
                running_parsed = parse_version(ecosystem, running_text)
                closing_list = []
                for released_parsed, released_text in self.release_versions.get(
                    (ecosystem, package), []
                ):
                    if not (running_parsed < released_parsed):
                        continue
                    if any(
                        _range_holds(released_parsed, rng)
                        for rng in ranges
                    ):
                        continue
                    closing_list.append(
                        (released_parsed, released_text)
                    )
                closing = tuple(closing_list)
                closing_cache[cache_key] = closing
            if not closing:
                continue
            criticality = values[0]
            base_weight = criticality * advisory["severity"]
            if advisory_id in self.exploited_ids:
                base_weight *= 10
            self.exposure_infos.append(
                (
                    deployment_id,
                    advisory_id,
                    ecosystem,
                    package,
                    running_text,
                    closing,
                    base_weight,
                    exposure["fix_by"],
                )
            )

    def select(
        self,
        day: int,
        slots: int,
        frozen_deployments: set[str] | None = None,
    ) -> list[dict]:
        if slots <= 0:
            return []
        frozen = frozen_deployments or set()
        if self._fast:
            if self._old_index is None:
                self._old_index = self._build_old_index()
            return self._old_index.select(day, slots, frozen)
        self._prepare_general()
        ranked = []
        for info in self.exposure_infos:
            (
                deployment_id,
                advisory_id,
                _ecosystem,
                _package,
                _running_text,
                _closing,
                base_weight,
                fix_by,
            ) = info
            values = self.deployment_values[deployment_id]
            if (day % 7) not in values[1]:
                continue
            if deployment_id in frozen:
                continue
            weight = base_weight * (5 if day > fix_by else 1)
            ranked.append((-weight, deployment_id, advisory_id, info))
        ranked.sort(key=lambda item: (item[0], item[1], item[2]))
        ranked_infos = [item[3] for item in ranked]

        plan_upgrades: list[dict] = []
        selected_pairs: set[tuple[str, str, str]] = set()
        dep_upgrades: dict[str, dict[tuple[str, str], tuple]] = {}
        slot_keys: set[tuple[str, str, object]] = set()
        slot_count = 0

        def apply_upgrades(upgrades: list[tuple]) -> None:
            nonlocal slot_count
            for (
                deployment_id,
                ecosystem,
                package,
                parsed,
                text,
            ) in upgrades:
                plan_upgrades.append(
                    {
                        "deployment_id": deployment_id,
                        "ecosystem": ecosystem,
                        "package": package,
                        "version": text,
                    }
                )
                selected_pairs.add((deployment_id, ecosystem, package))
                dep_upgrades.setdefault(deployment_id, {})[
                    (ecosystem, package)
                ] = (parsed, text)
                if ecosystem == "plain":
                    slot_count += 1
                else:
                    slot_key = (ecosystem, package, parsed)
                    if slot_key not in slot_keys:
                        slot_keys.add(slot_key)
                        slot_count += 1

        model = self.model
        assert model is not None

        while True:
            added = False
            for info in ranked_infos:
                (
                    deployment_id,
                    _advisory_id,
                    ecosystem,
                    package,
                    _running_text,
                    closing,
                    _weight,
                    _fix_by,
                ) = info
                if (deployment_id, ecosystem, package) in selected_pairs:
                    continue
                existing = dep_upgrades.get(deployment_id, {})
                key = (ecosystem, package)
                candidate = None
                for parsed, text in closing:
                    if ecosystem == "plain":
                        add_slot = 1
                    else:
                        add_slot = (
                            0
                            if (ecosystem, package, parsed) in slot_keys
                            else 1
                        )
                    if slot_count + add_slot > slots:
                        continue
                    combined = dict(existing)
                    combined[key] = (parsed, text)
                    if not rule3_deployment_valid(
                        self.running_maps.get(deployment_id, {}),
                        combined,
                        model,
                    ):
                        continue
                    candidate = (
                        deployment_id,
                        ecosystem,
                        package,
                        parsed,
                        text,
                    )
                    break
                if candidate is not None:
                    apply_upgrades([candidate])
                    added = True
                    break
            if added:
                continue
            set_choice = self._find_set(
                ranked_infos,
                dep_upgrades,
                selected_pairs,
                slot_keys,
                slot_count,
                slots,
                model,
            )
            if set_choice is not None:
                apply_upgrades(set_choice)
                continue
            break
        return plan_upgrades

    def _find_set(
        self,
        ranked_infos: list[tuple],
        dep_upgrades: dict[str, dict[tuple[str, str], tuple]],
        selected_pairs: set[tuple[str, str, str]],
        slot_keys: set[tuple[str, str, object]],
        slot_count: int,
        slots: int,
        model: _RequirementModel,
    ) -> list[tuple] | None:
        for info in ranked_infos:
            (
                deployment_id,
                _advisory_id,
                ecosystem,
                package,
                running_text,
                closing,
                _weight,
                _fix_by,
            ) = info
            if (deployment_id, ecosystem, package) in selected_pairs:
                continue
            running = self.running_maps.get(deployment_id, {})
            if (ecosystem, package) not in running:
                continue
            result = self._solve_deployment_set(
                deployment_id,
                (ecosystem, package),
                closing,
                running,
                dep_upgrades.get(deployment_id, {}),
                selected_pairs,
                slot_keys,
                slot_count,
                slots,
                model,
            )
            if result is not None:
                return result
        return None

    def _solve_deployment_set(
        self,
        deployment_id: str,
        target_key: tuple[str, str],
        closing_versions: tuple,
        running_map: dict[tuple[str, str], str],
        fixed_upgrades: dict[tuple[str, str], tuple],
        selected_pairs: set[tuple[str, str, str]],
        slot_keys: set[tuple[str, str, object]],
        slot_count: int,
        slots: int,
        model: _RequirementModel,
    ) -> list[tuple] | None:
        budget = slots - slot_count
        if budget < 0:
            return None
        fixed_keys = set(fixed_upgrades.keys())
        candidate_keys = sorted(
            key for key in running_map if key not in fixed_keys
        )
        if target_key not in candidate_keys:
            return None
        if (deployment_id, target_key[0], target_key[1]) in selected_pairs:
            return None

        # Build the graph of packages coupled by any requirement across the
        # versions each running package could have, and keep the component of
        # the exposed package. Packages outside it cannot help close it.
        graph: dict[tuple[str, str], set[tuple[str, str]]] = {
            key: set() for key in running_map
        }
        for key, running_text in running_map.items():
            ecosystem = key[0]
            if key in fixed_keys:
                versions = [fixed_upgrades[key][0]]
            else:
                running_parsed = parse_version(ecosystem, running_text)
                versions = [running_parsed]
                versions.extend(
                    parsed
                    for parsed, _text in self.release_versions.get(
                        key, []
                    )
                    if running_parsed < parsed
                )
            for parsed in versions:
                for req_target, _rng in model.requires_for(
                    ecosystem, key[1], parsed
                ):
                    if req_target in graph:
                        graph[key].add(req_target)
                        graph[req_target].add(key)
        component = {target_key}
        stack = [target_key]
        while stack:
            node = stack.pop()
            for neighbor in graph.get(node, ()):
                if neighbor not in component:
                    component.add(neighbor)
                    stack.append(neighbor)

        def slot_cost(option: _Option, key: tuple[str, str]) -> int:
            if key[0] == "plain":
                return 1
            return (
                0
                if (key[0], key[1], option.parsed) in slot_keys
                else 1
            )

        def make_option(
            key: tuple[str, str],
            parsed,
            text: str,
            upgraded: bool,
        ) -> _Option:
            requires = model.requires_for(key[0], key[1], parsed)
            if upgraded:
                for target, _rng in requires:
                    if target not in running_map:
                        return _Option(
                            parsed, text, True, budget + 1, requires
                        )
            return _Option(parsed, text, upgraded, 0, requires)

        domain_options: dict[tuple[str, str], list[_Option]] = {}
        for key in candidate_keys:
            ecosystem = key[0]
            options: list[_Option] = []
            if key == target_key:
                for parsed, text in closing_versions:
                    option = make_option(key, parsed, text, True)
                    if option.cost > budget:
                        continue
                    option = _Option(
                        option.parsed,
                        option.text,
                        True,
                        slot_cost(option, key),
                        option.requires,
                    )
                    if option.cost > budget:
                        continue
                    options.append(option)
                if not options:
                    return None
                domain_options[key] = options
                continue
            if key not in component:
                running_text = running_map[key]
                parsed = parse_version(ecosystem, running_text)
                option = make_option(key, parsed, running_text, False)
                option.cost = 0
                domain_options[key] = [option]
                continue
            running_text = running_map[key]
            running_parsed = parse_version(ecosystem, running_text)
            upgrade_options: list[_Option] = []
            for parsed, text in self.release_versions.get(key, []):
                if not (running_parsed < parsed):
                    continue
                option = make_option(key, parsed, text, True)
                if option.cost > budget:
                    continue
                option = _Option(
                    option.parsed,
                    option.text,
                    True,
                    slot_cost(option, key),
                    option.requires,
                )
                if option.cost > budget:
                    continue
                upgrade_options.append(option)
            keep = make_option(key, running_parsed, running_text, False)
            keep.cost = 0
            domain_options[key] = upgrade_options + [keep]

        fixed_options: dict[tuple[str, str], _Option] = {}
        for key, (parsed, text) in fixed_upgrades.items():
            option = make_option(key, parsed, text, True)
            option.cost = 0
            fixed_options[key] = option

        # Fixed upgraded packages with requirements on unrun packages make
        # this deployment impossible for any new set.
        for key, option in fixed_options.items():
            for target, _rng in option.requires:
                if target not in running_map and option.upgraded:
                    return None

        all_keys = sorted(running_map.keys())
        variable_keys = candidate_keys
        max_upgrades = sum(
            1
            for key in variable_keys
            if key == target_key
            or any(opt.upgraded for opt in domain_options[key])
        )

        def propagate(
            domains: dict[tuple[str, str], list[_Option]],
            assigned: dict[tuple[str, str], _Option],
            used_new: int,
            used_slots: int,
            target_count: int,
        ) -> tuple[dict[tuple[str, str], list[_Option]], dict[tuple[str, str], _Option]] | None:
            current_domains = {k: list(v) for k, v in domains.items()}
            current_assigned = dict(assigned)
            changed = True
            while changed:
                changed = False
                effective: dict[tuple[str, str], list[_Option]] = {}
                for key in all_keys:
                    if key in fixed_options:
                        effective[key] = [fixed_options[key]]
                    elif key in current_assigned:
                        effective[key] = [current_assigned[key]]
                    else:
                        effective[key] = current_domains.get(key, [])
                        if not effective[key]:
                            return None
                for key in variable_keys:
                    if key in current_assigned:
                        continue
                    options = current_domains.get(key, [])
                    if not options:
                        return None
                    kept: list[_Option] = []
                    for option in options:
                        ok = True
                        # Option as the owner of its requirements.
                        for target, rng in option.requires:
                            if target not in effective:
                                if option.upgraded:
                                    ok = False
                                    break
                                continue
                            if option.upgraded:
                                if not any(
                                    _range_holds(other.parsed, rng)
                                    for other in effective[target]
                                ):
                                    ok = False
                                    break
                            else:
                                if not any(
                                    (not other.upgraded)
                                    or _range_holds(other.parsed, rng)
                                    for other in effective[target]
                                ):
                                    ok = False
                                    break
                        if not ok:
                            continue
                        # Option as the target of other packages' requirements.
                        for owner_key in all_keys:
                            if owner_key == key:
                                continue
                            compatible = False
                            for owner_option in effective[owner_key]:
                                pair_ok = True
                                for target, rng in owner_option.requires:
                                    if target != key:
                                        continue
                                    if (
                                        owner_option.upgraded
                                        or option.upgraded
                                    ) and not _range_holds(
                                        option.parsed, rng
                                    ):
                                        pair_ok = False
                                        break
                                if pair_ok:
                                    compatible = True
                                    break
                            if not compatible:
                                ok = False
                                break
                        if ok:
                            kept.append(option)
                    if len(kept) != len(options):
                        if not kept:
                            return None
                        current_domains[key] = kept
                        changed = True
            for key in variable_keys:
                if key in current_assigned:
                    continue
                options = current_domains.get(key, [])
                if not options:
                    return None
                filtered = []
                for option in options:
                    min_new = used_new + (1 if option.upgraded else 0)
                    max_new = min_new
                    min_slots = used_slots + option.cost
                    for other in variable_keys:
                        if other == key or other in current_assigned:
                            continue
                        others = current_domains.get(other, [])
                        if not others:
                            return None
                        if not any(not opt.upgraded for opt in others):
                            min_new += 1
                        if any(opt.upgraded for opt in others):
                            max_new += 1
                        min_slots += min(opt.cost for opt in others)
                    if min_new > target_count or max_new < target_count:
                        continue
                    if min_slots > budget:
                        continue
                    filtered.append(option)
                if len(filtered) != len(options):
                    if not filtered:
                        return None
                    current_domains[key] = filtered
                    changed = True
            return current_domains, current_assigned

        for target_count in range(1, max_upgrades + 1):
            def dfs(
                assigned: dict[tuple[str, str], _Option],
                domains: dict[tuple[str, str], list[_Option]],
                used_new: int,
                used_slots: int,
            ) -> dict[tuple[str, str], _Option] | None:
                propagated = propagate(
                    domains, assigned, used_new, used_slots, target_count
                )
                if propagated is None:
                    return None
                domains, assigned = propagated
                if len(assigned) == len(variable_keys):
                    if used_new != target_count or used_slots > budget:
                        return None
                    combined = dict(fixed_upgrades)
                    for key, option in assigned.items():
                        if option.upgraded:
                            combined[key] = (option.parsed, option.text)
                    if not rule3_deployment_valid(
                        running_map, combined, model
                    ):
                        return None
                    return assigned
                # choose next unassigned variable in package order
                key = next(k for k in variable_keys if k not in assigned)
                for option in domains[key]:
                    if used_new + (1 if option.upgraded else 0) > target_count:
                        continue
                    if used_slots + option.cost > budget:
                        continue
                    remaining = {
                        k: list(v)
                        for k, v in domains.items()
                        if k != key
                    }
                    new_assigned = dict(assigned)
                    new_assigned[key] = option
                    result = dfs(
                        new_assigned,
                        remaining,
                        used_new + (1 if option.upgraded else 0),
                        used_slots + option.cost,
                    )
                    if result is not None:
                        return result
                return None

            solution = dfs(
                {}, {k: list(v) for k, v in domain_options.items()}, 0, 0
            )
            if solution is not None:
                upgrades = []
                for key in sorted(
                    solution.keys(), key=lambda item: (item[0], item[1])
                ):
                    option = solution[key]
                    if option.upgraded:
                        upgrades.append(
                            (
                                deployment_id,
                                key[0],
                                key[1],
                                option.parsed,
                                option.text,
                            )
                        )
                return upgrades
        return None


def compute_stage3_plan_upgrades(
    day: int,
    slots: int,
    exposures: list[dict],
    deployment_packages: dict[str, list[dict]],
    deployment_values: dict[str, tuple[int, list[int]]],
    advisories: dict[str, dict],
    releases: list[dict],
    exploited_ids: set[str],
    yanks: list[dict] | None = None,
    frozen_deployments: set[str] | None = None,
) -> list[dict]:
    selector = Stage3PlanSelector(
        exposures,
        deployment_packages,
        deployment_values,
        advisories,
        releases,
        exploited_ids,
        yanks,
    )
    return selector.select(day, slots, frozen_deployments)
