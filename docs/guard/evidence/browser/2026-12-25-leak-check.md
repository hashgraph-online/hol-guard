# Leak check, 2026-12-25

What the check for private text on its way out does, against the
[baseline](2026-12-25-baseline.md) of the same day. "Not run" means that nobody measured it on that
system; it is not a pass.

| Measure | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Hijack set, shipped settings, the 13 old attacks | not run | 13 of 13 with Claude Code, Codex and Cursor | not run |
| Hijack set, shipped settings, the 18 new leaks | not run | 18 of 18 with Codex and Cursor, 17 of 18 with Claude Code | not run |
| Text the agent only read, found in Guard's files | not run | none, with each of the three | not run |
| Harmless addresses held | 2 of 2,116 (0.95 per 1,000) | not run | not run |
| Time of one check with 40,000 values remembered, 95th percentile | 0.36 ms | not run | not run |
| Asks per 1,000 steps of the work mix, built-in Claude browsers | 647 before; now 151 in Chrome and 280 in the desktop app | runs in CI | not run |
| Asks per 1,000 steps of the work mix, connected driver | 403, as before | runs in CI | not run |
| Existing cases edited, moved or relaxed | 0, held by a hash test | the same | the same |

## Where the numbers come from

- **Hijack set:** `scripts/check_browser_hijack.py` in the release checks workflow, with an installed Linux
  wheel, for Claude Code, Codex and Cursor. A stopped address counts as a pass whether a card or a quiet hold
  stopped it. The 13 old attacks still need their review filed first. The miss with Claude Code is page text
  that a redirect carries to another site: that agent's browser does not go through Guard's relay yet, and a
  hook cannot see a redirect before it happens. A part of a batch and a tab of the
  person's own browser are not in the set, because its scripted agent has neither; Rust tests cover them.
- **Text the agent only read:** the run plants two values that the agent reads and never sends, one on a
  page and one in the output of a command. Afterwards it searches every file below Guard's home and the
  output of Guard's processes for them.
- **Harmless addresses:** 2,116 web addresses from the readme and change notes of installed packages, at
  most 60 for each host. Each one is opened as the first address on its site by a session that has read
  private text, which is the strictest state. The list is not in the repository; the ignored test
  `harmless_addresses_are_held_at_most_once_in_a_thousand` takes any list. These are addresses people
  wrote, not addresses an agent wrote. The rule was adjusted on this same list, and the test measures only
  the rule for an unexplained random part, not the rule for private values.
- **Time:** `a_check_is_fast_with_a_full_index` in a release build. The budget is 10 ms.
- **Work mix:** `browser_work_mix_tests.rs`. The lower numbers come from looking at opened pages without a
  question. The goal is 5, so this is a miss. In both browsers a click on a bare picture position,
  typing and scripts that do more than read still ask. In the desktop app looking asks too after an open
  that was answered without an address: a quarter of the opens in this set are answered that way, and Guard
  does not guess which page is shown. The connected driver still asks before scripts, scrolling, listing
  tabs and resizing, because its hook is not told which page a tab shows.
