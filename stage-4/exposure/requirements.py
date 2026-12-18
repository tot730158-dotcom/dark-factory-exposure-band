"""Release requirement evaluation helpers."""

from __future__ import annotations

from .versions import parse_version, same_version, version_in_range


def find_exact_release(
    releases: list[dict],
    ecosystem: str,
    package: str,
    version: str,
) -> dict | None:
    for release in releases:
        if (
            release["ecosystem"] == ecosystem
            and release["package"] == package
            and same_version(ecosystem, release["version"], version)
        ):
            return release
    return None


def release_requires(
    releases: list[dict],
    ecosystem: str,
    package: str,
    version: str,
) -> list[dict]:
    release = find_exact_release(releases, ecosystem, package, version)
    if release is None:
        return []
    return list(release.get("requires", []))


def requirement_holds(
    requirement: dict,
    requiring_package: str,
    requiring_version: str,
    ecosystem: str,
    deployment_packages: list[dict],
    releases: list[dict],
) -> bool:
    requiring = None
    for package in deployment_packages:
        if (
            package["ecosystem"] == ecosystem
            and package["package"] == requiring_package
        ):
            requiring = package
            break
    if requiring is None:
        return False
    if not same_version(ecosystem, requiring["version"], requiring_version):
        return False
    release = find_exact_release(
        releases, ecosystem, requiring_package, requiring_version
    )
    if release is None:
        return False
    matched = None
    for item in release.get("requires", []):
        if (
            item["package"] == requirement.get("package")
            and item["range"] == requirement.get("range")
        ):
            matched = item
            break
    if matched is None:
        return False
    running = None
    for package in deployment_packages:
        if (
            package["ecosystem"] == ecosystem
            and package["package"] == matched["package"]
        ):
            running = package
            break
    if running is None:
        return False
    return version_in_range(running["version"], matched["range"], ecosystem)


def build_release_catalog(releases: list[dict]) -> dict[tuple[str, str], dict]:
    catalog: dict[tuple[str, str], dict] = {}
    for release in releases:
        ecosystem = release["ecosystem"]
        parsed = parse_version(ecosystem, release["version"])
        catalog.setdefault((ecosystem, release["package"]), {})[parsed] = release
    return catalog


class DeploymentRequirementGraph:
    """Requirement graph over the packages one deployment runs."""

    def __init__(
        self,
        deployment_packages: list[dict],
        releases: list[dict] | None = None,
        release_catalog: dict[tuple[str, str], dict] | None = None,
    ) -> None:
        self._packages = deployment_packages
        if release_catalog is None:
            release_catalog = build_release_catalog(releases or [])
        self._catalog = release_catalog
        self._cache: dict[str, tuple[dict[str, str], dict[str, set[str]], set[str]]] = {}
        self._has_edges: dict[str, bool] = {}

    def _graph(
        self, ecosystem: str
    ) -> tuple[dict[str, str], dict[str, set[str]], set[str]]:
        cached = self._cache.get(ecosystem)
        if cached is not None:
            return cached
        running: dict[str, str] = {}
        for item in self._packages:
            if item["ecosystem"] == ecosystem:
                running[item["package"]] = item["version"]
        edges: dict[str, set[str]] = {name: set() for name in running}
        for name, version in running.items():
            release = self._catalog.get((ecosystem, name), {}).get(
                parse_version(ecosystem, version)
            )
            if release is None:
                continue
            for requirement in release.get("requires", []):
                target = requirement["package"]
                if target in running:
                    edges[name].add(target)
        top_level = {
            name
            for name in running
            if not any(
                name in edges[other]
                for other in running
                if other != name
            )
        }
        result = (running, edges, top_level)
        self._cache[ecosystem] = result
        self._has_edges[ecosystem] = any(edges.values())
        return result

    def top_level(self, ecosystem: str) -> set[str]:
        return set(self._graph(ecosystem)[2])

    def via(self, ecosystem: str, package: str) -> list[str]:
        running, edges, top_level = self._graph(ecosystem)
        if package not in running:
            return []
        if not self._has_edges.get(ecosystem):
            return [package]
        reverse: dict[str, set[str]] = {}
        for source, targets in edges.items():
            for target in targets:
                reverse.setdefault(target, set()).add(source)
        reachable = {package}
        stack = [package]
        while stack:
            node = stack.pop()
            for predecessor in reverse.get(node, ()):
                if predecessor not in reachable:
                    reachable.add(predecessor)
                    stack.append(predecessor)
        return sorted(name for name in reachable if name in top_level)


def top_level_packages(
    ecosystem: str,
    deployment_packages: list[dict],
    releases: list[dict],
) -> list[str]:
    return sorted(
        DeploymentRequirementGraph(deployment_packages, releases).top_level(
            ecosystem
        )
    )


def exposure_via(
    ecosystem: str,
    package: str,
    deployment_packages: list[dict],
    releases: list[dict],
) -> list[str]:
    return DeploymentRequirementGraph(deployment_packages, releases).via(
        ecosystem, package
    )
