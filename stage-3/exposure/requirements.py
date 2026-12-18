"""Release requirement evaluation helpers."""

from __future__ import annotations

from .versions import same_version, version_in_range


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
