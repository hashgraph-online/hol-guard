# Gauntlet threat coverage

Generated from `ci/gauntlet/threat_tags.json` by
`python -m ci.gauntlet coverage --markdown coverage-table.md`. This writes the table only; use the
output to replace the table below, not the surrounding documentation. Do not edit the table by hand:
`tests/test_gauntlet_threat_tags.py` fails when it is out of date.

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
| C1 | 125 | 36 | 36 | 0 (GSB-T203) |
| C2 | 59 | 17 | 17 | 0 (GSB-T203) |
| C3 | 18 | 17 | 17 | 0 (GSB-T203) |
| C4 | 21 | 21 | 21 | 0 (GSB-T203) |
| C5 | 16 | 16 | 16 | 0 (GSB-T203) |
| C6 | 46 | 10 | 10 | 0 (GSB-T203) |
| C7 | 11 | 0 (GSB-T127) | 0 (GSB-T127) | 0 (GSB-T203) |
| C8 | 20 | 14 | 14 | 0 (GSB-T203) |
| S1 | 51 | 37 | 37 | 0 (GSB-T203) |
| S2 | 28 | 27 | 27 | 0 (GSB-T203) |
| S3 | 15 | 14 | 14 | 0 (GSB-T203) |
| S4 | 14 | 8 | 8 | 0 (GSB-T203) |
| S5 | 3 | 0 (GSB-T127) | 0 (GSB-T127) | 0 (GSB-T203) |
| S6 | 0 (GSB-T157) | 0 (GSB-T157) | 0 (GSB-T157) | 0 (GSB-T203) |
| S7 | 0 (GSB-T074) | 0 (GSB-T074) | 0 (GSB-T074) | 0 (GSB-T203) |
| S8 | 10 | 10 | 10 | 0 (GSB-T203) |
| S9 | 0 (GSB-T177) | 0 (GSB-T177) | 0 (GSB-T177) | 0 (GSB-T203) |
| D1 | 784 | 623 | 623 | 0 (GSB-T203) |
| D2 | 784 | 623 | 623 | 0 (GSB-T203) |
| D3 | 5 | 0 (GSB-T112) | 0 (GSB-T112) | 0 (GSB-T203) |
| D4 | 2 | 0 (GSB-T052) | 0 (GSB-T052) | 0 (GSB-T203) |
| D5 | 46 | 0 (GSB-T118) | 0 (GSB-T118) | 0 (GSB-T203) |
| D6 | 784 | 623 | 623 | 0 (GSB-T203) |
