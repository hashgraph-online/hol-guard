# Contribute a harness profile

A harness profile tells Guard how to place one agent harness in its workspace
box: how tool calls reach Guard, where the harness keeps its own state, which
provider hosts it needs, how to turn its own sandbox off while Guard's box is
in force, and the typed arguments of its built-in tools. For what Guard does
with a profile and how the mode label is decided, see
[Harness profiles and the mode label](../harness-profiles.md).

Profiles are compiled into Guard. A contributed profile lands as a pull
request that adds one file under
`rust/crates/guard-command/src/harness_profiles/` and one line to
`harness_profile_set.rs`. Nothing installs a profile at run time.

## A profile can only tighten

A profile describes the harness. It never grants anything:

- **State locations** are paths that belong to the harness and that Guard
  treats as the harness's own state. Listing one can only add protection;
  leaving one out removes none, because Guard's floor for its own home and the
  user's credential files covers every harness.
- **Provider hosts** are the hosts the harness needs for its own model calls.
  The bounds check refuses anything that is not a plain hostname with at least
  two labels, so a profile cannot name a wildcard or an address.
- **Host UI tools** are in-process tools that only show, read or label the
  harness's own state. Listing one lets Guard skip a review for exactly that
  tool name on exactly that in-process server. A tool that writes files, runs
  commands, reaches the network or changes anything outside the harness's own
  display does not belong here, and reviewers will refuse it.
- **The own-sandbox switch** may only turn the harness's sandbox off while
  Guard's box is in force. A profile that names no switch for a harness that
  has a sandbox keeps that harness advisory (`harness_sandbox_switch_unknown`).
- **Hook failure** (`hookFailure`) says what the harness does with a call when
  Guard's hook times out, crashes, answers with output it cannot read or is
  missing. Each mode is `fail-open`, `fail-closed` or `unknown`. Record
  `fail-closed` only from a measured session or the harness's own
  documentation; `unknown` counts as fail-open, and a harness that fails open
  stays capped below the Offered rung
  (`hook_fails_open_without_shim_or_envelope`) unless the shell shim or the
  session envelope is in force. Omitting the field reads as `unknown`.
- **Sandbox coexistence** (`ownSandbox.coexistence`) records how far the
  own-sandbox switch was checked. It adds no authority and removes no reason.
- **Publisher** stays `"verified": false`. Maintainers set it.

A profile never moves a harness to enforced on its own. Enforcement needs the
harness and platform pair to pass its conformance run and join
`ENFORCED_PAIRS`, which is a separate maintainer change.

## Write the profile

Start from an existing profile such as `codex.v1.json`:

```json
{
  "schemaVersion": "guard.harness-profile.v1",
  "id": "harness.example-agent",
  "harness": "example-agent",
  "publisher": { "name": "Example Org", "verified": false },
  "platforms": ["macos", "linux"],
  "delivery": ["hook-rewrite"],
  "stateLocations": ["{home}/.example-agent", "{workspace}/.example-agent"],
  "providerHosts": ["api.example.com"],
  "ownSandbox": { "present": false, "disableWhenGuardBoxed": null },
  "builtInTools": [
    { "name": "shell", "kind": "shell", "fields": { "command": ["command"] } }
  ],
  "hostUiTools": []
}
```

- `harness` is the name Guard's hook installer uses for the harness.
- `delivery` lists the routes the harness supports, best first:
  `session-envelope`, `shell-interposition`, `hook-rewrite` or
  `receipt-reissue`. A profile needs at least one route other than
  `receipt-reissue`; that route alone keeps the harness advisory
  (`no_direct_delivery`).
- State locations start with `{home}`, `{workspace}` or `{config}`.
- Each built-in tool names its kind and the argument fields that carry a
  path, content, URL or command.
- Use synthetic names in any example or fixture.

## Check it

Run the focused tests:

```bash
cargo test -p guard-command --lib -- harness_profile_set enforcement_mode
```

The profile-set tests parse every built-in profile, run its bounds check, and
confirm that each harness with its own sandbox names the switch that turns it
off. Then check what Guard reports for the harness:

```bash
hol-guard sandbox mode --harness example-agent
```

A new profile reports `advisory` with `pair_not_qualified` until a maintainer
qualifies the pair.

## Pull-request checklist

- One profile file, one line in `harness_profile_set.rs`, and the file named
  in `rust/build_support/command_source_inputs.v2.json`.
- `publisher.verified` is `false`.
- Each host UI tool is read-only or display-only, with the reason in the pull
  request.
- How you verified the own-sandbox switch: the harness's help text or
  documentation for the setting, without local paths or private details.
