# ADR 0034: Packages are decided without a verdict feed

Status: accepted (GSR-T053, closing GSB-T055, GSB-T056 and the feed half of GSB-T182). Builds on
[ADR 0029](0029-package-verdicts-at-fetch.md).

## Context

[ADR 0029](0029-package-verdicts-at-fetch.md) decides each package artifact the broker serves from
four sources, in order: a bad verdict or a supply-chain advisory, a lockfile pin, Guard's own
package names, and a clean verdict that is old enough. It left one source empty: nothing writes
clean verdicts. The supply-chain bundle names what to refuse, not what is safe, so
`package-verdicts-v1.json` in the Guard home holds only the person's own approvals.

The plan asked for the feed to be specified, with an owner and a date, or for the plan to say in
writing that packages are decided without it and what that leaves open.

## Decision

**Packages are decided without a clean-verdict feed.** Nothing in this release waits for one.

- "Too new" comes from the registry's own package document, read by the broker on its own
  connection (see the minimum release age section of ADR 0029). A release whose version or package
  is younger than the minimum age is held and named as too new. The document never releases an
  artifact: one it dates as old enough is still held as unknown, so the unpinned-held Gauntlet case
  stands as written. Only a lockfile pin, Guard's own names or a person's approval pass an artifact.
- "Flagged" comes from the signed supply-chain bundle, which already refuses by name and version
  on the hook route and at fetch.
- "Pinned" comes from the lockfile, and "first party" from Guard's own names on the public hosts.
- A person's approval is a clean verdict for that exact artifact. It is the only writer of
  `package-verdicts-v1.json`.

The verdict file keeps its schema (`guard.package-verdicts.v1`: a name, a version, and either
`clean` with an integrity, an optional publish time and the approval flag, or `bad` with a reason).
That schema is the interface a future feed would write to. A feed must not add a second reader:
the broker's decision path is the only consumer, and a feed record may only add a `bad` verdict or
a `clean` verdict for the exact integrity it names. It may never release an artifact an advisory,
a pin mismatch or a person's denial refuses.

**Owner and date.** The owner is the Guard maintainers who own the signed supply-chain bundle: a
feed of clean verdicts would be published and signed the same way, so one party answers for both
what is refused and what is vouched for. No delivery date is committed. The decision is revisited
when the rung 1 measurement of package reviews shows that metadata-dated releases still raise a
review often enough to be a friction family, and not before.

## What this leaves open

- **No publisher.** The review card cannot name a confirmed publisher, because the registry's
  document names an author the publisher can set for themselves. The card shows the author as
  unconfirmed, as ADR 0029 describes.
- **A long-lived malicious package.** A package that is old, listed with the integrity it was
  served with, and not yet in the advisory bundle passes silently once its version is older than
  the minimum age. The box still contains what it runs, and the advisory bundle still refuses it
  the moment it is listed. A clean-verdict feed would not close this either: it would vouch only
  for what it had scanned.
- **PyPI.** The registry document is read for npm only. A Python artifact with no pin and no
  verdict is held as unknown, as before.
- **Mirrors and private registries.** Their documents are not trusted for age, because a mirror
  could date anything. Only the public npm registry's host is read; a registry the broker lends a
  credential for is never read this way.

## The status page

`docs/guard/silent-sandbox.md` says which of the two applies. It now says packages are decided
without a feed, and names what stays open.
