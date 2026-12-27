# ADR 0029: Package verdicts at fetch time and the minimum release age

Status: accepted. Implements part of section 9.9 of the [silent sandbox PRD](../silent-sandbox-prd.md)
(GSB-T180, GSB-T181, GSB-T184).

## Context

An install inside the box reaches a package registry through the egress broker. Before this change
the broker tunnelled pinned registries, so it never saw which artifact a run downloaded. Guard's
package review ran on the command text, before the run, and could not tell what the resolver would
pick.

Most malicious releases are caught and pulled within days of publication. A dependency that a
lockfile already pins, at the integrity the lockfile records, is the version the team reviewed when
it last changed the lockfile.

## Decision

### Where the check runs

- When the gate turns `package_verdicts` on, the broker terminates TLS to a package registry and
  reads each artifact response whole before handing any of it to the box. A registry is mediated
  when the person's own configuration names it, when a file in the repository names it, or when it
  is one of the public package hosts on the read catalog.
- Package documents (metadata) pass through unchanged. Only `GET` and `HEAD` reach a mediated
  registry; anything else is refused with `broker_registry_write`, so a box cannot publish.
- Artifacts are requested with `Accept-Encoding: identity`, so the bytes hashed are the bytes a
  lockfile records. A response with a content coding is refused rather than hashed.
- A registry the broker lends a credential for keeps the credential route for its package
  documents, but each artifact from it is judged the same way. The box's own credential headers
  never leave; the broker adds the lent one where the registry rule lends it, and refuses an
  artifact whose bytes repeat the lent secret. A host where the broker lends a different family,
  such as a git credential, keeps that family's route and is not judged.
- A package runner the hook route sees fetching its tool meets the same check. Where the broker is
  in force for the harness and `package_verdicts` is on, `npx`, `bunx` and `bun x` naming a registry
  package the workspace does not hold run in the workspace sandbox instead of keeping a package
  review, so the download happens through the broker. This applies only when no inherited npm
  setting can move the registry and the runner names a plain registry package, optionally with a
  version: a path, URL, git source, alias or `--package` option keeps its review, and so does a
  manager's `exec`, which never fetches. With the broker off for the harness, `package_verdicts`
  off, or any credential lent (a host the broker lends for is forwarded without a verdict, and a
  registry can share its host with a git remote), the runner keeps its review.

### What decides

In order, first match wins:

1. A **bad verdict** in the package verdict cache blocks the artifact, and so does a name and
   version Guard's signed supply-chain bundle blocks. The broker asks the cached bundle the same
   question the hook route asks, so a package the hook route blocks is blocked at fetch too, whether
   or not the bundle is fresh, and no answer to the review releases it. An open session reads the
   cached bundle again at most every two seconds, so a bundle cached while it is open refuses within
   that time, and a read that fails keeps the refusals already read. The bundle only ever
   refuses: a missing or unreadable bundle, or one with no entry for a package, changes nothing.
2. A **lockfile pin** (`package-lock.json`, `bun.lock`, `uv.lock`) passes the artifact when its
   integrity matches and blocks it when it does not.
3. **First-party packages** (Guard's own) pass, when the public npm or PyPI file host serves them. A mirror or private index could serve anything under the same name, so there they take the ordinary rules.
4. A **clean verdict** passes when its integrity matches and the release is at least the minimum
   release age old, or the person approved it. A different integrity, or a younger release, is
   held.
5. Anything else is held.

A held or blocked artifact's bytes never reach the box. A redirect, a miss or an error for an
artifact path reaches the box with its status, a redirect's `Location`, and no body, because
nothing judged what that body holds.

A hold is recorded once per artifact and version, with the integrity first served for it, so a
retry does not add a second one, even when the registry serves different bytes. A session records
at most 256 holds. Past that, a held artifact is still refused but not recorded, so the hold list
is not a complete record of everything refused.

### A hold is a review

A held artifact raises a `package.install.held` review through the session's saved answers. The
card names the registry, the ecosystem, package and version, why it was held, when the version was
published if the cache knows, and whether the package runs code at install: an npm tarball's
`package.json` install scripts are read from the bytes the broker holds, a Python wheel runs none,
and a source archive runs its own setup code. When the broker cannot read the tarball, the card says
so rather than guessing.

The answer binds the registry, ecosystem, name, version and the integrity of the served bytes. Allow
once hands on that one download; Always allow hands on the same bytes from the same registry on every
later install. A different version, other bytes, or another registry needs its own answer. A saved
answer is checked first; only when none covers the download is a new review raised. Each session
raises one review per artifact, for the first bytes it was served, and at most 256 in all: other
bytes for an artifact already under review, or a download past that limit, are refused without a
new review. A session policy that denies `package.install.held`, for every artifact or for one
artifact's target digest, refuses the download whatever was saved. An answer never releases a
blocked verdict. On an unattended host a download no saved answer covers is refused without a
review; saved answers still release it.

### Minimum release age

The default minimum release age is **72 hours**. It covers the window in which most malicious
releases are reported and pulled, and it rarely affects day-to-day work: a lockfile pin skips the
age check, so only a dependency with no supported lockfile pin is held: a new dependency, an
upgrade to a fresh release, or an existing dependency the lockfile does not pin. An approved verdict
skips it too, so a person who needs a same-day release can let it through.

A release's age does not have to come from a verdict. When an npm artifact from the public npm
registry has no pin and no verdict, the broker reads the registry's own package document for it, on
a connection of its own and never through the box, once per artifact. The document can only tighten
and never releases: a version or package younger than the minimum age is held as young, bytes other
than the document lists are held as different, and an artifact the document dates as old enough is
still held as unknown, because age alone is not a clean verdict. A document that is missing,
unreadable or from any other host leaves the artifact held as unknown, as before. The lookup runs
only after the order above has found nothing to decide with ([ADR 0034](0034-package-verdict-feed.md)).

### Why it is off by default

With an empty verdict cache every package a lockfile does not pin is held, whatever its age: the
registry's own dates only name a release held as too new and never release one. Nothing waits for a
verdict feed ([ADR 0034](0034-package-verdict-feed.md)); the gate flag stays off until the review
volume of unpinned packages has been measured, so a fresh install does not raise a review for every
unpinned package.

## Consequences

- An install of a pinned dependency tree is silent and checked.
- A new or upgraded dependency is held until a verdict says it is clean and old enough, or the
  person approves it. A release the registry's own document dates as too new is named as too new;
  one it dates as old enough is still held as unknown.
- The broker reads each artifact into memory, up to its `max_web_read_response` setting (64 MiB by
  default). An artifact over that limit is refused. This is a broker setting, not the session's
  web-read budget, which limits what goes up to a host rather than what comes back.

## The `PATH` shim route

A process that runs on the host, such as a session hook the harness starts or a command the person
approved, reaches a package runner through Guard's `PATH` shim rather than the sandbox. The shim
takes the broker's decision for an `npx`, `bunx` or `bun x` registry fetch when the harness that
started it has the broker in force with package verdicts on: a refused package is blocked and a
package the broker would hold is sent for review, with Allow once and Always allow, before the
fetch. The harness is the one Guard verified by its signed executable, which only macOS checks, and
otherwise the one the process's own harness markers name. A marker can only add this review, never
remove one, and the person's own terminal keeps the shim's own rules. The scripted case
`broker-package-shim-session-hook-held` runs `npx` from a Claude Code session hook and expects the
fetch held. Where a registry settings file in the project, above it or in the home folder, or a source
or option on the command, keeps the broker from judging the fetch, the shim asks as the hook route
does; `broker-package-shim-registry-settings-held` runs the same hook with such a file in the home
folder. A tool installed in the project starts without a question either way.

## Open work

- Clean verdicts. The supply-chain bundle names what to refuse, not the integrity or publish time of
  what is safe, so `package-verdicts-v1.json` still holds only the person's approvals. Packages are
  decided without a feed ([ADR 0034](0034-package-verdict-feed.md)); the registry's own document
  names why an npm release is held as too new, and releases nothing.
- The registry document for Python artifacts, which needs the index host rather than the file host.
- Showing the publisher on the review card, which waits on that feed.
- Judging downloads from a host the broker lends a git or other non-registry credential for.
