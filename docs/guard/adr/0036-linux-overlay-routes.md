# ADR 0036: Who mounts the workspace overlay on Linux

Status: accepted. The session box of [ADR 0032](0032-linux-session-envelope.md) mounts its overlay the same way.

## Context

The Linux box needs the workspace as an overlay: the live files stay the lower layer, every write
lands in a private upper layer, and Guard checks that layer before it copies anything back.
Bubblewrap mounts such an overlay itself only since 0.11.0. Ubuntu 22.04 ships 0.6.1, Ubuntu 24.04
ships 0.9.0 and Debian 12 ships 0.8.0, so the box was unavailable on the distributions most Linux
users run, although each of those releases builds every other part of the box.

Ubuntu 24.04 also lets only programs with an AppArmor profile use a user namespace.

## Decision

1. Bubblewrap stays the backend, from `/usr/bin` or `/bin`, changeable by root alone. Guard ships no
   bubblewrap.
2. Where bubblewrap has `--overlay`, it mounts the overlay. Otherwise the runtime does: it makes a
   user and a mount namespace, mounts the overlay there, gives up every capability, sets
   `no_new_privs` and becomes bubblewrap, which binds the mounted folder at the workspace's path.
   The rest of the box, the change check, the journal and the copy back are the same code.
3. A probe decides the route once per process. It makes a file, removes a file and replaces a folder
   in the overlay, so a host that mounts one but cannot record a removal has no route.
4. The two routes must record the same upper layer and refuse the same actions. A test runs both and
   compares them. A difference makes the runtime's own mount unusable; it is never accepted as a
   variant.
5. Guard does not work around AppArmor. It runs no administrator command, installs no profile and
   asks for none that gives a Guard program namespace rights. The documentation describes one
   optional step for an administrator: the distribution's own `bwrap` profile and a bubblewrap that
   has `--overlay`.
6. `hol-guard sandbox status` names the cause when no route works. Reviews then stay as they are.

## Rejected

- Copying the workspace instead of mounting it: it costs a copy on every run, and a copy taken while
  files change is not the workspace the user sees.
- Shipping bubblewrap: it would sit in a folder the user can write, which rule 1 refuses.

## Consequences

- A host that lets ordinary users make a user namespace needs no newer bubblewrap.
- A stock Ubuntu 24.04 keeps its reviews until an administrator takes the optional step.
- Two routes have to stay alike, which is what the comparison test is for.
