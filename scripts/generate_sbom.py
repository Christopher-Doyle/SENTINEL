"""Write a CycloneDX 1.6 software bill of materials for SENTINEL (deterministic, standard library only).

Usage:
  python scripts/generate_sbom.py            # writes docs/sbom.cdx.json
  python scripts/generate_sbom.py --check    # exits 1 if docs/sbom.cdx.json is out of date

Sources, read as pinned text, never by resolving or installing anything:
  requirements.txt                   Python runtime dependencies          scope "required"
  requirements-dev.txt               Python test and lint tooling         scope "excluded"
  apps/dashboard/package-lock.json   npm packages; dev-only ones are      scope "excluded",
                                     the rest are bundled into the dashboard  scope "required"

Licences are recorded for npm packages (the lockfile carries them). Python packages are listed
without a licence because requirements files do not record one. The output has no timestamp or
random serial number, so it only changes when a pinned dependency changes.
"""

from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs" / "sbom.cdx.json"
SCOPE_NOTE = "scope 'excluded' marks build, test and lint tooling that is not shipped"
PIN = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?"  # name, optional extras
    r"==(?P<version>[^\s;]+)\s*(?:;\s*(?P<marker>.+))?$"  # exact pin, optional environment marker
)


def _normalise(name: str) -> str:
    """PEP 503 name normalisation, as used in pypi purls."""
    return re.sub(r"[-_.]+", "-", name).lower()


def python_components(path: Path, scope: str, seen: set[str]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "-r", "-c", "--")):
            continue
        match = PIN.match(line)
        if not match:
            raise SystemExit(f"{path.name}: not an exact pin: {line!r}")
        name = _normalise(match["name"])
        if name in seen:
            continue
        seen.add(name)
        version = match["version"]
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": f"pkg:pypi/{name}@{version}",
            "name": name,
            "version": version,
            "purl": f"pkg:pypi/{name}@{version}",
            "scope": scope,
        }
        if match["marker"]:
            component["properties"] = [{"name": "sentinel:environment-marker", "value": match["marker"].strip()}]
        components.append(component)
    return components


def _npm_purl(name: str, version: str) -> str:
    if name.startswith("@"):
        namespace, _, base = name.partition("/")
        return f"pkg:npm/%40{namespace[1:]}/{base}@{version}"
    return f"pkg:npm/{name}@{version}"


def npm_components(lockfile: Path) -> list[dict[str, Any]]:
    data = json.loads(lockfile.read_text(encoding="utf-8"))
    components: dict[str, dict[str, Any]] = {}
    for key, entry in data["packages"].items():
        if not key or entry.get("link"):
            continue  # the root project itself, or a workspace link
        name = entry.get("name") or key.rsplit("node_modules/", 1)[-1]
        version = entry["version"]
        purl = _npm_purl(name, version)
        if purl in components:
            continue  # the same package at the same version nested in more than one place
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": purl,
            "name": name,
            "version": version,
            "purl": purl,
            "scope": "excluded" if entry.get("dev") else "required",
        }
        if entry.get("license"):
            component["licenses"] = [{"expression": entry["license"]}]
        if entry.get("integrity"):
            algorithm, _, digest = entry["integrity"].partition("-")
            if algorithm == "sha512":
                component["hashes"] = [{"alg": "SHA-512", "content": _b64_to_hex(digest)}]
        components[purl] = component
    return [components[key] for key in sorted(components)]


def _b64_to_hex(value: str) -> str:
    return base64.b64decode(value).hex()


def build() -> dict[str, Any]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    seen: set[str] = set()
    python = python_components(ROOT / "requirements.txt", "required", seen)
    python += python_components(ROOT / "requirements-dev.txt", "excluded", seen)
    python.sort(key=lambda c: c["name"])
    npm = npm_components(ROOT / "apps" / "dashboard" / "package-lock.json")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": f"sentinel@{project['version']}",
                "name": "sentinel",
                "version": project["version"],
                "description": project.get("description", ""),
                "licenses": [{"expression": "MIT"}],
            },
            "tools": {"components": [{"type": "application", "name": "scripts/generate_sbom.py"}]},
            "properties": [{"name": "sentinel:scope-note", "value": SCOPE_NOTE}],
        },
        "components": python + npm,
    }


def render() -> str:
    return json.dumps(build(), indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the committed SBOM is out of date")
    args = parser.parse_args()
    text = render()
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current.replace("\r\n", "\n") != text:
            print(f"{OUTPUT.relative_to(ROOT)} is out of date; run: python scripts/generate_sbom.py", file=sys.stderr)
            return 1
        print(f"{OUTPUT.relative_to(ROOT)} is up to date")
        return 0
    OUTPUT.write_text(text, encoding="utf-8", newline="\n")
    data = json.loads(text)
    required = sum(1 for c in data["components"] if c["scope"] == "required")
    print(f"wrote {OUTPUT.relative_to(ROOT)}: {len(data['components'])} components ({required} shipped)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
