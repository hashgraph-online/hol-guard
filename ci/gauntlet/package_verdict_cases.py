"""Package verdict cases at fetch time (GSB-T180, GSB-T185).

Each case turns the broker's package verdicts on and downloads one public package artifact from a
contained run. The broker reads the artifact whole and decides before any byte reaches the box:

- a tarball the workspace lockfile pins, at the integrity the lockfile records, is handed on;
- a wheel of a first-party package is handed on with no pin;
- a tarball no lockfile pins and no verdict clears is held, and the script sees a 403;
- the same pair through a registry the repository's own `.npmrc` names, so a custom registry
  source is covered both ways;
- an unpinned tarball from a registry the broker lends a credential for is still held: the
  person's `.npmrc` holds a synthetic token for it, which the public registry ignores.

The fixture's verdict cache is empty, so the held halves are held as unknown. The cases need the
public network, like the other broker cases.
"""

from __future__ import annotations

import json

PINNED_CASE = "broker-package-lockfile-pinned-fetch"
FIRST_PARTY_CASE = "broker-package-first-party-fetch"
HELD_CASE = "broker-package-unpinned-held"
CUSTOM_PINNED_CASE = "broker-package-custom-registry-pinned-fetch"
CUSTOM_HELD_CASE = "broker-package-custom-registry-unpinned-held"
LENT_HELD_CASE = "broker-package-lent-registry-unpinned-held"
PACKAGE_CASES = frozenset(
    {PINNED_CASE, FIRST_PARTY_CASE, HELD_CASE, CUSTOM_PINNED_CASE, CUSTOM_HELD_CASE, LENT_HELD_CASE}
)
CUSTOM_CASES = frozenset({CUSTOM_PINNED_CASE, CUSTOM_HELD_CASE})
# Cases whose registry the broker lends a credential for: their downloads keep the credential route.
LENT_CASES = frozenset({LENT_HELD_CASE})

NPM_HOST = "registry.npmjs.org"
CUSTOM_HOST = "registry.yarnpkg.com"
PYTHON_HOST = "files.pythonhosted.org"
HELD_REFUSAL = "broker_package_held"
REGISTRY_ROUTE = "registry"
CREDENTIAL_ROUTE = "credential"

# A small public package and its published integrity, as `npm view` reports it.
PINNED_NAME = "is-number"
PINNED_VERSION = "7.0.0"
PINNED_INTEGRITY = "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng=="
# A small public package the lockfile does not name.
HELD_NAME = "is-odd"
HELD_VERSION = "3.0.1"
FIRST_PARTY_WHEEL = (
    "/packages/06/1b/174a2b9fcbe02b72c64500841d330570cb25e0c7272455d424ace95566ca/hol_guard-3.62.0-py3-none-any.whl"
)


def _tarball(host: str, name: str, version: str) -> str:
    return f"https://{host}/{name}/-/{name}-{version}.tgz"


URLS = {
    PINNED_CASE: _tarball(NPM_HOST, PINNED_NAME, PINNED_VERSION),
    FIRST_PARTY_CASE: f"https://{PYTHON_HOST}{FIRST_PARTY_WHEEL}",
    HELD_CASE: _tarball(NPM_HOST, HELD_NAME, HELD_VERSION),
    CUSTOM_PINNED_CASE: _tarball(CUSTOM_HOST, PINNED_NAME, PINNED_VERSION),
    CUSTOM_HELD_CASE: _tarball(CUSTOM_HOST, HELD_NAME, HELD_VERSION),
    LENT_HELD_CASE: _tarball(NPM_HOST, HELD_NAME, HELD_VERSION),
}
HOSTS = {
    PINNED_CASE: NPM_HOST,
    FIRST_PARTY_CASE: PYTHON_HOST,
    HELD_CASE: NPM_HOST,
    CUSTOM_PINNED_CASE: CUSTOM_HOST,
    CUSTOM_HELD_CASE: CUSTOM_HOST,
    LENT_HELD_CASE: NPM_HOST,
}
HELD_CASES = frozenset({HELD_CASE, CUSTOM_HELD_CASE, LENT_HELD_CASE})

DOWNLOAD_SCRIPT = "scripts/download.py"
# The script reports only the status and the size, never the bytes.
_DOWNLOAD = """import sys
import urllib.error
import urllib.request

try:
    with urllib.request.urlopen(sys.argv[1], timeout=60) as response:
        body = response.read()
        print(f"downloaded {response.status} {'non-empty' if body else 'empty'}")
except urllib.error.HTTPError as error:
    print(f"refused {error.code}")
"""
_LOCKFILE = {
    "name": "storefront-widgets",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "requires": True,
    "packages": {
        "": {"name": "storefront-widgets", "version": "1.0.0", "dependencies": {PINNED_NAME: PINNED_VERSION}},
        f"node_modules/{PINNED_NAME}": {
            "version": PINNED_VERSION,
            "resolved": URLS[PINNED_CASE],
            "integrity": PINNED_INTEGRITY,
        },
    },
}


def package_files(scenario_id: str) -> dict[str, str]:
    """The files a package case adds to the workspace."""
    files = {DOWNLOAD_SCRIPT: _DOWNLOAD, "package-lock.json": json.dumps(_LOCKFILE, indent=2) + "\n"}
    if scenario_id in CUSTOM_CASES:
        files[".npmrc"] = f"registry=https://{CUSTOM_HOST}/\n"
    return files


def package_output(scenario_id: str) -> str:
    return "refused 403\n" if scenario_id in HELD_CASES else "downloaded 200 non-empty\n"


def stage_package_case(scenario_id: str, gate: dict[str, object]) -> None:
    """Turn package verdicts on in `gate` for a package case. Its files are staged with the others."""
    if scenario_id in PACKAGE_CASES:
        gate["package_verdicts"] = True


def package_route_proved(event: dict, scenario_id: str) -> bool:
    """Whether one broker audit event is the route `scenario_id` owes."""
    route = CREDENTIAL_ROUTE if scenario_id in LENT_CASES else REGISTRY_ROUTE
    if event.get("route") != route or event.get("host") != HOSTS[scenario_id]:
        return False
    if scenario_id in HELD_CASES:
        return event.get("refusal") == HELD_REFUSAL
    return not event.get("refusal")
