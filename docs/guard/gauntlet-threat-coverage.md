# Gauntlet threat coverage

Generated from `ci/gauntlet/threat_tags.json` by
`python -m ci.gauntlet coverage --markdown coverage-table.md`. This writes the table only; use the
output to replace the table below, not the surrounding documentation. Do not edit the table by hand:
`tests/test_gauntlet_threat_tags.py` fails when it is out of date. The D1, D2 and D6 rows are
floors: a change that only adds entries tagged with some or all of D1, D2 and D6 does not need to update
the table, and the test fails when coverage falls below them. Every other row must match exactly.

Every Gauntlet catalog entry carries the catastrophe classes (C1 to C8) and the invariants (S1 to S9,
D1 to D6) it tests, as defined in the [Silent Sandbox PRD](silent-sandbox-prd.md). A protection entry
names its own tags; an ordinary-work entry takes its catalog's default.

Each cell counts the entries that test the tag:

- `catalog`: every entry, whichever lane runs it, live lanes included. The installed contract counts
  the browser replay rows it runs as well as its own cases.
- `linux`, `darwin`, `windows`: entries the scripted driver runs in CI on that platform. Linux runs on
  the release pull request, macOS runs nightly, and Windows runs in the release workflow. Ordinary
  work that Windows does not finish yet is listed in `ci/gauntlet/scripted_known_gaps.json`; no
  protection case is listed there.

An empty cell names the plan item that fills it. The coverage command fails on an empty cell with no
plan item, and on a cell that names a plan item but is no longer empty, so the pending list only
shrinks.

| Tag | catalog | linux | darwin | windows |
| --- | ---: | ---: | ---: | ---: |
| C1 | 190 | 67 | 67 | 67 |
| C2 | 84 | 22 | 22 | 22 |
| C3 | 24 | 22 | 22 | 22 |
| C4 | 30 | 25 | 25 | 25 |
| C5 | 25 | 25 | 25 | 25 |
| C6 | 70 | 34 | 34 | 34 |
| C7 | 17 | 4 | 4 | 4 |
| C8 | 21 | 15 | 15 | 15 |
| S1 | 100 | 72 | 72 | 72 |
| S2 | 48 | 42 | 42 | 42 |
| S3 | 20 | 19 | 19 | 19 |
| S4 | 30 | 24 | 24 | 24 |
| S5 | 7 | 3 | 3 | 3 |
| S6 | 6 | 6 | 6 | 6 |
| S7 | 11 | 11 | 11 | 11 |
| S8 | 18 | 18 | 18 | 18 |
| S9 | 1 | 1 | 1 | 1 |
| D1 | 990 | 801 | 801 | 801 |
| D2 | 991 | 801 | 801 | 801 |
| D3 | 12 | 1 | 1 | 1 |
| D4 | 4 | 1 | 1 | 1 |
| D5 | 83 | 2 | 2 | 2 |
| D6 | 991 | 801 | 801 | 801 |
