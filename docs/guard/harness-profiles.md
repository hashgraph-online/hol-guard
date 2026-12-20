# Harness profiles and the mode label

Guard ships one profile (`guard.harness-profile.v1`) for each harness it can
place in its workspace box. A profile is data: how tool calls reach Guard,
where the harness keeps its state, which provider hosts it talks to, how to
turn off its own sandbox while Guard's box is in force, and the typed
arguments of its built-in tools. The profiles live in
`rust/crates/guard-command/src/harness_profiles/` and are compiled into the
runtime. No file on disk, setting or extension adds or changes one at run
time.

| Harness | Platforms | Delivery | Own sandbox | Switch while boxed |
| --- | --- | --- | --- | --- |
| claude-code | macOS, Linux, Windows | hook rewrite | yes | config key `sandbox.enabled` = `false` |
| codex | macOS, Linux, Windows | hook rewrite | yes | config key `sandbox_mode` = `danger-full-access` |
| cursor | macOS, Linux, Windows | hook rewrite | yes | launch flag `--sandbox` = `disabled` |
| devin | macOS, Linux | hook rewrite | not declared | none |
| grok | macOS, Linux | hook rewrite | not declared | none |
| omp | macOS, Linux | hook rewrite | no | none |
| opencode | macOS, Linux | hook rewrite | not declared | none |
| qoder | macOS, Linux | hook rewrite | not declared | none |
| zcode | macOS, Linux | hook rewrite | not declared | none |

The hook-only harnesses (devin, grok, opencode, qoder and zcode) name the
shell tool their hook rewrites into the box: `exec` for Devin, `bash` for
OpenCode and `Bash` for the rest. Their profiles declare no sandbox of their
own, so Guard never switches one off for them; a sandbox such a harness runs
stays on inside Guard's box. Their Windows routes keep the single review, so
Windows is not listed.

A profile that fails to parse, fails its bounds (`effect_bounds::check`) or
names another harness is left out, and its harness falls back to the review
model. Oh My Pi's other name, `pi`, has no profile of its own; callers pass
the canonical harness name.

## The mode label

`guard_command::enforcement_mode::resolve` is the one place a harness and
platform pair gets its mode. `hol-guard sandbox mode` and the protection
health report both call it, so they cannot disagree.

- **enforced**: the profile lists the platform and a direct delivery route,
  Guard's box runs on the host, the box self-check for the harness passed,
  the harness's own sandbox has a known switch, and the pair is in
  `ENFORCED_PAIRS`.
- **harness-contained**: Guard's box cannot run, and the harness's own
  sandbox is in force and verified.
- **advisory**: anything else. The review model applies as before.

Every reason a pair is not enforced comes back as a stable code:
`no_harness_profile`, `platform_not_in_profile`, `no_direct_delivery`,
`harness_sandbox_switch_unknown`, `box_unavailable`, `box_self_check_failed`,
`box_self_check_unrun` and `pair_not_qualified`.

`ENFORCED_PAIRS` is empty. It is not contained entry's default-on list
(`DEFAULT_ON_PAIRS`): a pair on by default reads `advisory` with `pair_not_qualified`
until it is listed here as well. A pair joins it only after its conformance run
passes: the escape suite, the compatibility corpus under the box-induced
failure target, and its live Gauntlet lane in enforced mode. The live-coverage
gaps the Gauntlet README names (GSB-T176) are open for every pair today, so
every harness reports advisory, and the reasons say why.

Guard has no probe yet that observes a harness's own sandbox in force, so the
resolver is never told one is verified and never reports harness-contained.
The rule is in place for when that probe exists.

```console
$ hol-guard sandbox mode --harness codex
codex        advisory           box_self_check_unrun, pair_not_qualified
```

`--json` prints the same rows with the platform, whether the box runs on this
host and the self-check each row read. The health report adds
`enforcement_mode` and `enforcement_reasons` to each harness row; Desktop
reads the mode from there.

The Gauntlet records the mode on every case's evidence, `advisory` unless the
lane or the case's own Guard home runs it under the box, so a reader can tell
an advisory pass from an enforced one.

## Results for the unverified harness items (PRD section 17)

Each result below is recorded in the harness's profile.

- **Oh My Pi's own sandbox.** Oh My Pi has none: its command-line help and
  configuration offer no sandbox option. The profile says `present: false`,
  so a boxed Oh My Pi session has nothing of its own to turn off.
- **Codex.** Codex has its own sandbox, chosen by `sandbox_mode` (or
  `--sandbox`). With Guard's box in force the profile sets
  `danger-full-access`, so the two sandboxes do not nest. The live Gauntlet
  lane already runs Codex with its own approvals and sandbox off.
- **Cursor.** The Cursor agent CLI takes `--sandbox <mode>`. The profile turns
  it off with `--sandbox disabled`, the setting the live lane uses.
- **Claude Code's own sandbox under Guard's box.** Still unverified. The
  profile names the switch (`sandbox.enabled` = `false`), but no live run has
  shown how Claude Code behaves with its sandbox on inside Guard's box. That
  needs a live session, so it stays open with GSB-T176.
- **Shell selection for desktop-application harnesses.** Still unverified for
  the same reason: it needs each desktop application running. None of them is
  in a profile yet.

## Spike: typed built-in tool decisions (GSB-T173)

Each profile lists its built-in tools with typed argument fields: which field
holds a path, content, a URL or a command. Guard's pre-tool path today finds
those fields by name across every harness. The profile lets it read exactly
the fields a harness declares instead.

Findings:

1. Every profiled harness has one shell tool, and its command is in a field
   named `command`. A command decision keyed on the profile changes nothing
   for these four harnesses.
2. File tools differ. Claude Code's `Read`, `Write` and `Edit` carry
   `file_path`; Oh My Pi's `read`, `write` and `edit` carry `path`; Codex
   edits through `apply_patch`, whose target paths sit inside the patch text,
   not in a field. A structural decision for Codex file edits must parse the
   patch, which the effect envelope does already.
3. A no-follow snapshot read for a path through a symbolic link or outside the
   workspace needs the path field, which the profile now supplies. Building
   that read is part of the implementation step.

Implementation is left to the effect envelope work rather than this profile
change: switching the pre-tool path to profile fields would change decisions
for every harness at once, and each change needs its own Gauntlet pair.

## Contributing a profile

See [Contribute a harness profile](extensions/harness-profile-contributing.md).
