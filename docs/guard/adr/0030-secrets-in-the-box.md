# ADR 0030: Workspace secrets in the box

Status: accepted. Implements the "secrets in the box" slice of the
[silent sandbox PRD](../silent-sandbox-prd.md) (GSB-T190 to GSB-T195).

## Context

A contained run cannot read the workspace's `.env` or `.env.local`: the sandbox withholds them as
secret-class files. Development servers, test suites and SDK clients expect the values those files
hold, so a run that needs one fails, and the agent asks for a way around the box.

The egress broker already lends the person's Git and registry credentials without putting them in
the box. A placeholder stands in for the credential, and the broker substitutes the credential only
on the pinned route that needs it. Workspace variables can use the same idea.

## Decision

1. **The resident reads the files, never the box.** When an egress session opens, the resident reads
   `.env` and then `.env.local` from the workspace on the host. A later file overrides an earlier
   one. Each file is opened without following a link and must be a regular file with one link,
   owned by the person, under 64 KiB. Only the common subset of the dotenv syntax is read:
   `export`, single and double quotes, and a trailing comment after an unquoted value. A line
   outside that subset is skipped, not guessed. The files' digest is part of the session, so an
   edited file opens a new session.

2. **A bound variable is exchanged.** The broker gate may bind a variable name to one exact HTTPS
   host (`secret_destinations`). The box gets a random placeholder for that variable. The broker
   terminates TLS for that host on port 443 and replaces the placeholder with the value in request
   header values sent to that host. It does not replace the placeholder anywhere else. The value
   never enters the box.

3. **Any other variable is leased.** The box gets the value itself. The value is registered as a
   known secret for the session, so the broker refuses a request that carries it, in any of the
   encodings the known-secret filter checks, and stops a response that reflects it. The sink
   replaces each exact occurrence of a leased value in the run's output before that output is
   shown, captured or written to a log.

4. **The strict profile leases nothing.** Under the strict profile only bound variables reach the
   box, as placeholders.

5. **What is withheld, and why, is reported by name only.** A value shorter than the known-secret
   filter's minimum is withheld, because the broker could not recognise it on the way out. A
   variable bound to a host the session already lends a credential to is withheld, so a workspace
   value never replaces a lent credential. The sink is told each withheld name and its reason. No
   value is ever logged, audited, sent as telemetry or kept in a receipt.

6. **The box's own environment wins.** The sink adds workspace variables after it sets the broker's
   proxy and trust variables, and never replaces a variable that is already set. Guard's own
   `HOL_GUARD*` variables are never set from a workspace file.

7. **Injection is on whenever the broker gate is on.** No separate switch exists. A session without
   the broker gets nothing, as before.

## Relation to secret management

The [secret management backlog](../secret-management-todo.md) plans provider references, typed
delivery contracts and leases with expiry. None of those contracts exist yet, so this slice adds no
contract of its own and nothing that would duplicate one. Workspace files are a local source: when
the provider contracts land, an exchanged variable maps to destination-bound delivery and a leased
variable to environment delivery.

## Limits

- A pinned host the broker tunnels end to end is not terminated, so the broker cannot see a leased
  value sent there. Binding a variable to such a host makes the broker terminate that host instead.
- Output redaction replaces exact occurrences only. An encoded form of a leased value in the output
  is not redacted; the broker still refuses that form on the network.
- Interpolation (`${OTHER}`) and multi-line values are not expanded. They reach the box as written,
  or are skipped when a quote is left open.

## Tests

- Broker unit tests cover the parser, the file checks, the placeholder table, the gate's bindings
  and the route a bound host takes.
- `tests/secret_exchange.rs` runs the exchange end to end: the bound host receives the value, any
  other host receives the placeholder, a response that reflects the value is stopped, and a box that
  sends the value itself is refused.
- Runtime tests cover delivery decisions, the strict profile, the reply the sink parses, output
  redaction, and that no value appears in any debug form or withheld list.
