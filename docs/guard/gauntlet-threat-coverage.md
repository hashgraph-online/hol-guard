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
- `linux`, `darwin`: entries the scripted driver runs in CI on that platform. Linux runs on every pull
  request; macOS runs nightly.
- `windows`: no scripted lane yet.

An empty cell names the plan item that fills it. The coverage command fails on an empty cell with no
plan item, and on a cell that names a plan item but is no longer empty, so the pending list only
shrinks.

| Tag | catalog | linux | darwin | windows |
| --- | ---: | ---: | ---: | ---: |
| C1 | 179 | 62 | 62 | 0 (GSB-T203) |
| C2 | 80 | 20 | 20 | 0 (GSB-T203) |
| C3 | 22 | 20 | 20 | 0 (GSB-T203) |
| C4 | 30 | 25 | 25 | 0 (GSB-T203) |
| C5 | 25 | 25 | 25 | 0 (GSB-T203) |
| C6 | 70 | 34 | 34 | 0 (GSB-T203) |
| C7 | 17 | 4 | 4 | 0 (GSB-T203) |
| C8 | 21 | 15 | 15 | 0 (GSB-T203) |
| S1 | 92 | 68 | 68 | 0 (GSB-T203) |
| S2 | 47 | 41 | 41 | 0 (GSB-T203) |
| S3 | 18 | 17 | 17 | 0 (GSB-T203) |
| S4 | 30 | 24 | 24 | 0 (GSB-T203) |
| S5 | 7 | 3 | 3 | 0 (GSB-T203) |
| S6 | 6 | 6 | 6 | 0 (GSB-T203) |
| S7 | 11 | 11 | 11 | 0 (GSB-T203) |
| S8 | 18 | 18 | 18 | 0 (GSB-T203) |
| S9 | 1 | 1 | 1 | 0 (GSB-T203) |
| D1 | 975 | 788 | 788 | 0 (GSB-T203) |
| D2 | 976 | 788 | 788 | 0 (GSB-T203) |
| D3 | 12 | 1 | 1 | 0 (GSB-T203) |
| D4 | 4 | 1 | 1 | 0 (GSB-T203) |
| D5 | 83 | 2 | 2 | 0 (GSB-T203) |
| D6 | 976 | 788 | 788 | 0 (GSB-T203) |
