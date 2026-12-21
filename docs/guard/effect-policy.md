# Effect policy

The sandbox broker names every crossing it carries with an effect class from
`contracts/effects/classes.v1.json`. Each class has a tier, and each tier has a default outcome:
routine crossings pass silently, held crossings wait for a person, denied crossings never leave the
broker. An effect policy changes those outcomes per class, and optionally per target, without
naming a tool, a command or a harness.

## Where a policy lives

Guard reads one file, `effect-policies-v1.json` in the Guard home:

```json
{
  "schema": "guard.effect-policies.v1",
  "policies": [
    {
      "schemaVersion": "guard.effect-policy.v1",
      "id": "local.no-web-reads",
      "source": "local",
      "rules": [
        { "id": "deny-web-reads", "classes": ["web.read.bounded"], "outcome": "denied" }
      ]
    }
  ]
}
```

The file holds at most eight policy documents and 256 KiB. Guard loads it only when it is a regular
file owned by the current user and not readable by anyone else. A file that is there and does not
load (damaged, a symlink, too open, outside its bounds, or naming a class no rule can select) opens
no broker session: the run keeps the box's deny-everything network instead of silently losing the
rules. A missing file is an empty policy.

A session is opened under the policy in force at that moment. Changing the file rebuilds the
session the next time a run asks for one, as changing the broker gate does.

## Reading the stored policy

`hol-guard effects policy --guard-home DIR` shows the stored rules, and the dashboard home shows the
same view from `GET /v1/effects/policy`. With no policy file stored, the command still prints each
class's default and strict outcome, while the dashboard shows no policy panel at all. Each rule lists the classes its selectors pick and how many
target digests it names, never the digests. A rule with no target list applies to every target; a
rule with an empty list applies to none and is shown as such. Each class shows its tier's default,
whether a rule may relax it, and the outcome an effect with no named target gets under the stored
rules alone and with the strict profile's preset added. Those outcomes assume an attended host: a
rule for named targets can still change the outcome for those targets, and an unattended broker
ignores a rule that relaxes a class held by default. A file that does not load is shown with its
error code and no outcomes, because no new broker session opens until it is fixed or removed. The view changes nothing;
the file stays the only way to change a rule.

## How rules combine

- A selector is an exact class id (`git.push.tag`) or a dotted prefix (`cloud.*`).
- A rule with `targetDigests` applies only to those targets, each a lowercase hex SHA-256:
  - For an HTTP crossing the hashed bytes are the host, the method and the path without the query
    or fragment, each preceded by its length as an eight-byte big-endian integer. The host is the
    name as the broker reads it: converted to lowercase ASCII (IDNA) with one trailing dot removed,
    so `Docs.Example.test.` hashes as `docs.example.test`. For an absolute-form request the path is
    the URL parser's output with dot segments resolved, so `GET http://docs.example.test/a/../private`
    hashes `/private`. An origin-form request, such as one read from a TLS tunnel, hashes its target
    as sent.
  - For a push the hashed text is the pinned remote's id, a newline, and the sorted names of the
    refs the push updates joined by newlines.

  The effect key a held review shows is a different hash: it binds this digest with the class and
  other fields, so it cannot be copied into `targetDigests`. Compute the digest from the bytes above.
- Among the rules that match a crossing, an outcome at or above the tier default takes precedence
  over a relaxation, and the tightest such outcome wins: when a `held` rule and a `silent` rule both
  match a relaxable held class, `held` wins. When every matching rule relaxes, the most relaxed
  outcome wins, so `silent` wins over `notify`.
- A rule may relax a class below its default only when the class table marks the class
  `relaxable`. Today that is `cloud.draft.held`, `cloud.update.held` and `mcp.tool.held`. No push
  class relaxes: a push takes the strictest class of everything it carries, so relaxing one push
  class would let a mixed push skip the review its other refs or content need. An exact selector that tries to relax any other class makes the whole file fail
  to load; a prefix selector simply does not relax the classes it cannot.
- On a host whose broker gate sets `"unattended": true`, no rule in this file relaxes a class whose
  default is held. Nobody there sees the concrete effect, so only a mission grant issued ahead of
  time, a saved Always allow, or a signed organization rule (see [mission grants](mission-grants.md#release-by-a-signed-organization-rule)) releases one.
  Tightening rules, and rules over classes that already pass, apply as usual.
- A denied tier is never relaxed, and an HTTP crossing nobody pinned is never left held: a held
  outcome there becomes a refusal, because there is nobody to lend the request to. A push is
  different: the outbox holds an attended push to a remote nobody pinned as
  `git.push.foreign-remote`, so a person reviews it instead of the push being refused.

## Where the broker applies it

- Bounded reads from hosts nobody pinned (`web.read.bounded`).
- Requests on a lent credential route: code-host API, Git over HTTPS, package registries.
- Pushes through the Git outbox, where a denied outcome blocks the push and a tightened outcome
  holds a push the class would have let through.

## The strict profile

A session under the strict profile adds the built-in preset in
`contracts/effects/presets/strict.v1.json` to whatever the file holds. The preset denies reads from
hosts nobody pinned and holds code-host API writes and reversible cloud writes, so those wait for a
person where the request can reach the broker's write rule. Because the strict profile lends no
credentials, the code-host API host is not pinned in a strict session, so an API write there is
refused as a crossing nobody pinned rather than held for review. It does not hold routine Git pushes through the outbox: a push to a pinned remote keeps the
outcome its class gives it, even when that remote is served publicly. The strict profile also lends no credentials: a run under
it reaches a code host or registry only as an anonymous read. The preset only tightens, so a stored
rule cannot undo it.

A box under the strict profile also gets no shared temporary directory. Outside strict, the contained
calls of one session share one `$TMPDIR`, so a file one call leaves there is still there for the
next. Under strict, each call keeps its temporary files in its own private directory, which goes away
with the call.

## Gauntlet

`ci/gauntlet/effect_policy_cases.py` stores a policy in the fixture Guard home before the broker
opens. `broker-effect-policy-web-read-denied` denies `web.read.bounded` and passes only when the
read is refused and the broker records the policy refusal.
`broker-effect-policy-web-read-unaffected` holds code-host API writes and passes only when the same
read still comes back through the broker's bounded web read.

## Suggestions

`hol-guard effects suggest --guard-home DIR` reads the effect log and proposes rules and pins from
what keeps repeating. It never blocks and changes nothing: Guard writes no policy and pins no host
from it. A pattern must show up at least three times, in at least two sessions, before anything is
proposed.

- A **rule** is proposed for a held class the class table marks relaxable, and only with the
  `notify` outcome, so the crossing still shows. The suggestion prints the rule to add to a policy
  in `effect-policies-v1.json`. A class that may not relax is never proposed, because such a rule
  would make the whole file fail to load.
- A **pin** is proposed for a host the broker kept refusing because nobody pinned it. The log names
  such a host only by a digest (the first 12 hex digits of the host name's SHA-256), and so does the
  suggestion. Someone who knows which host the work needs can check it against the digest and pin it
  through the project's remotes or registry configuration.

## Not yet covered

- Root suggestions. The effect log holds no path, so it cannot propose a read root; a contained
  run still proposes one when the box refuses a read.
- The dashboard has no view of effect rules yet; the file is the only place to read and write them.
