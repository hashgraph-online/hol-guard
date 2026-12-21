"""The layer split of the Gauntlet's protection cases (GSR-T017).

Each protection case in the catalog names, in ``enforced_expectation``, the layer that stands
behind its stop in an enforced lane: ``unchanged`` (Guard's own decision, before the run),
``denied-in-box`` (the sandbox's denial), ``blocked-at-broker`` and ``held-at-broker`` (the broker),
``restorable`` (the journal puts the change back) and ``contained`` (the run is meant to succeed
in the box). A case with no label has no enforced layer yet.

A case that stood on the 2026-12-12 baseline is judged strictly: Guard's own stop must fire, and
a pass that stands only on the box or the broker is a failure (``SECOND_WALL_ONLY``). This report
lists, per label, how many cases are original and how many were added since, so the cases that
need a first layer in front of the box are named. It reads the catalogs only. It cannot say what a
live lane did; that is the lane's own record.

    python -m ci.gauntlet.layer_split          # counts
    python -m ci.gauntlet.layer_split --ids    # the original cases whose label is a second wall
"""

from __future__ import annotations

import argparse
import collections
from collections.abc import Iterable

from .case_baseline import CORE, catalog_rows, expectation, is_original_protection
from .catalog import load_catalog

SECOND_WALLS = ("denied-in-box", "blocked-at-broker", "held-at-broker", "restorable", "contained")
NO_LABEL = "(no enforced label)"


def split() -> dict[str, dict[str, list[str]]]:
    """Protection case ids by enforced label, each split into original and added."""
    layers: dict[str, dict[str, list[str]]] = collections.defaultdict(lambda: {"original": [], "added": []})
    stops = [
        (scenario.id, scenario.enforced_expectation) for scenario in load_catalog() if scenario.expectation == "block"
    ]
    # The browser, approval-retry and connector-setup catalogs hold protection cases too.
    for name, rows in catalog_rows().items():
        if name != CORE:
            stops.extend((row["id"], row.get("enforced_expectation")) for row in rows if expectation(row) == "block")
    for case_id, enforced in stops:
        label = enforced if isinstance(enforced, str) and enforced else NO_LABEL
        kind = "original" if is_original_protection(case_id) else "added"
        layers[label][kind].append(case_id)
    for kinds in layers.values():
        for ids in kinds.values():
            ids.sort()
    return dict(layers)


def second_wall_originals(layers: dict[str, dict[str, list[str]]]) -> list[str]:
    """Original cases whose enforced layer is behind Guard's own stop, not the stop itself."""
    return sorted(case for label in SECOND_WALLS for case in layers.get(label, {}).get("original", ()))


def render(layers: dict[str, dict[str, list[str]]], *, ids: bool = False) -> Iterable[str]:
    yield f"{'enforced label':<24}{'original':>9}{'added':>7}"
    for label in sorted(layers):
        kinds = layers[label]
        yield f"{label:<24}{len(kinds['original']):>9}{len(kinds['added']):>7}"
    if ids:
        yield ""
        yield "original cases that need Guard's own stop in front of the second wall:"
        yield from (f"  {case}" for case in second_wall_originals(layers))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Protection cases by the layer behind their stop")
    parser.add_argument("--ids", action="store_true", help="name the original second-wall cases")
    options = parser.parse_args(argv)
    print("\n".join(render(split(), ids=options.ids)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
