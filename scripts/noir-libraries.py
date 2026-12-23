#!/usr/bin/env python3
"""Hold a package's Noir libraries to the commits in noir-libraries.lock.

Nargo.toml names a library by git tag, and a tag can move. This walks the
package's dependencies and theirs, as nargo fetched them into ~/nargo, and
fails unless each is an unchanged checkout of the commit the lock file names.

    scripts/noir-libraries.py <package dir>    # after nargo compile there
"""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK = ROOT / "noir-libraries.lock"
CACHE = pathlib.Path.home() / "nargo"


def git(checkout: pathlib.Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(checkout), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def locked() -> dict[tuple[str, str], str]:
    rows = (line.split() for line in LOCK.read_text().splitlines() if line and not line.startswith("#"))
    return {(url, tag): commit for url, tag, commit in rows}


def fault(checkout: pathlib.Path, commit: str | None) -> str | None:
    """What keeps a fetched library from being the locked one, if anything."""
    if commit is None:
        return f"not in {LOCK.name}"
    # A folder that is no repository of its own would answer for one above it.
    if not (checkout / ".git").is_dir():
        return f"no checkout at {checkout}"
    head = git(checkout, "rev-parse", "HEAD")
    if head != commit:
        return f"fetched at {head}, {LOCK.name} names {commit}"
    if git(checkout, "status", "--porcelain", "--ignored"):
        return f"files changed in {checkout}"
    return None


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <package dir>")
    commits = locked()
    todo = [pathlib.Path(sys.argv[1]).resolve()]
    seen: set[pathlib.Path] = set()
    libraries: set[pathlib.Path] = set()
    while todo:
        package = todo.pop()
        if package in seen:
            continue
        seen.add(package)
        manifest = tomllib.loads((package / "Nargo.toml").read_text())
        for name, source in manifest.get("dependencies", {}).items():
            if "git" not in source:
                todo.append((package / source["path"]).resolve())
                continue
            url, tag = source["git"], source["tag"]
            checkout = CACHE / url.removeprefix("https://") / tag
            if problem := fault(checkout, commits.get((url, tag))):
                raise SystemExit(f"error: {name} ({url} {tag}): {problem}")
            libraries.add(checkout)
            todo.append(checkout / source.get("directory", ""))
    print(f"{len(libraries)} Noir libraries at their locked commits")


if __name__ == "__main__":
    main()
