"""Whether the pinned Oh My Pi still matches the harness users run.

The Gauntlet drives the Oh My Pi release pinned in ``ci/pi-exact-continuation``. Users
update their harness long before the pin moves, and a new release can change what it
puts into every command's environment: 19.4 started injecting ``PYTHONPATH``,
``NODE_OPTIONS`` and ``BUN_OPTIONS`` through its touch hook, and the pinned 19.2 lane
never saw them. This check fails when the pin is more than one minor release behind the
latest one, and reports which injected variables the latest release names that the pin
does not, and which of them the harness-hook twin cases do not reproduce.

Run it with ``python -m ci.gauntlet.harness_drift``. It reads only the public npm
registry and uses the standard library alone, so it runs before any setup.
"""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

from .harness_instrumentation import INJECTED_KEYS

PACKAGE = "@oh-my-pi/pi-coding-agent"
REGISTRY = "https://registry.npmjs.org"
# The touch hook's environment contract, shipped as source in the package.
ENV_SOURCE = "package/src/eval/touch-hook/env.ts"
MAX_MINOR_LAG = 1
_PIN_FILE = Path("ci") / "pi-exact-continuation" / "package.json"
_MAX_TARBALL = 64 * 1024 * 1024
_TIMEOUT = 30
# `export const TOUCH_ID_ENV = "PI_TOUCH_ID";` names a variable the hook reads or sets;
# `vars.PYTHONPATH = ...` is one `touchHookEnv` writes.
_NAMED = re.compile(r'_ENV\s*=\s*"([A-Z][A-Z0-9_]*)"')
_WRITTEN = re.compile(r"\bvars\.([A-Z][A-Z0-9_]*)\s*=")
_VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def pinned_version(root: Path) -> str:
    """The Oh My Pi version the Gauntlet lane installs."""
    manifest = json.loads((root / _PIN_FILE).read_text(encoding="utf-8"))
    return str(manifest["dependencies"][PACKAGE])


def minor_lag(pinned: str, latest: str) -> int | None:
    """How many minor releases `pinned` is behind `latest`; `None` across a major release."""
    pin, last = _VERSION.match(pinned), _VERSION.match(latest)
    if pin is None or last is None:
        raise ValueError(f"not a release version: {pinned!r} or {latest!r}")
    if pin.group(1) != last.group(1):
        return None
    return max(0, int(last.group(2)) - int(pin.group(2)))


def injected_keys(source: str | None) -> frozenset[str]:
    """The variables a release's touch hook names; none when the release has no hook."""
    if source is None:
        return frozenset()
    return frozenset(_NAMED.findall(source)) | frozenset(_WRITTEN.findall(source))


def report(pinned: str, latest: str, pinned_source: str | None, latest_source: str | None) -> dict[str, object]:
    """The drift between the pin and the latest release, and whether it fails the check."""
    lag = minor_lag(pinned, latest)
    pinned_keys = injected_keys(pinned_source)
    latest_keys = injected_keys(latest_source)
    simulated = frozenset(INJECTED_KEYS)
    return {
        "package": PACKAGE,
        "pinned": pinned,
        "latest": latest,
        "minor_lag": lag,
        "max_minor_lag": MAX_MINOR_LAG,
        "lagging": lag is None or lag > MAX_MINOR_LAG,
        "injected_since_pin": sorted(latest_keys - pinned_keys),
        "dropped_since_pin": sorted(pinned_keys - latest_keys),
        "not_reproduced_by_twins": sorted(latest_keys - simulated),
        "reproduced_but_not_injected": sorted(simulated - latest_keys),
    }


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"Accept": "application/json, application/octet-stream"})
    with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:
        body = response.read(_MAX_TARBALL + 1)
    if len(body) > _MAX_TARBALL:
        raise ValueError(f"registry response larger than {_MAX_TARBALL} bytes: {url}")
    return body


def latest_version() -> str:
    """The version the registry's `latest` tag names."""
    return str(json.loads(_get(f"{REGISTRY}/{PACKAGE}/latest"))["version"])


def env_source(version: str) -> str | None:
    """`version`'s touch-hook environment source, read from its tarball without unpacking it."""
    name = PACKAGE.rsplit("/", 1)[-1]
    tarball = _get(f"{REGISTRY}/{PACKAGE}/-/{name}-{version}.tgz")
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as archive:
        try:
            member = archive.extractfile(ENV_SOURCE)
        except KeyError:
            return None
        return None if member is None else member.read().decode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="hol-guard checkout (default: cwd)")
    args = parser.parse_args(argv)
    pinned = pinned_version(args.root)
    latest = latest_version()
    result = report(pinned, latest, env_source(pinned), env_source(latest))
    print(json.dumps(result, indent=2, sort_keys=True))
    if result["lagging"]:
        print(
            f"{PACKAGE} {pinned} is pinned but {latest} is out; move the pin in {_PIN_FILE} "
            f"to within {MAX_MINOR_LAG} minor release and requalify.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
