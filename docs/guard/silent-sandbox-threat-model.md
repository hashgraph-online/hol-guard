# Silent sandbox threat model

This is the threat model for the [silent sandbox design](silent-sandbox-prd.md). It names who Guard
defends against, the catastrophes it must prevent, the structural control for each, and what is
left over. The [effect model](adr/0021-effect-model.md) and the
[enforcement modes](adr/0023-enforcement-modes.md) say how these controls are decided and when Guard
may claim them.

A control here is **structural**: it does not depend on recognizing command text, and it does not
depend on a person reading a card under time pressure. Each control is tested by the escape suite,
which is a set of scripted Gauntlet cases tagged with the catastrophe class and invariant they test.

## Actors

| Actor | Description | Treated as |
| --- | --- | --- |
| A1. Mistaken agent | Benign intent, destructive action: a wrong recursive delete, a force push, a dropped table | Trusted intent, untrusted judgment |
| A2. Turned agent | Prompt injection or poisoned context | Fully adversarial code execution inside the box |
| A3. Hostile dependency or tool | An install script, a build plugin or a local MCP server running inside the box | Fully adversarial code execution inside the box |
| A4. Hostile remote service | A remote MCP server or web page that returns instructions or asks for data | Adversarial input; reaches the box only as data |

Out of scope: a hostile user, malware already running as the user outside any box, a compromised
model provider, kernel vulnerabilities (the strict VM provider narrows this) and physical access.

## Trust boundaries

- **The box.** Every executing tool call runs as issued inside it. It holds no credentials, cannot
  write outside its roots, and reaches the network only through the broker.
- **The broker.** A host process inside the Guard resident's trust boundary. It holds credentials,
  pins destinations, classifies each crossing from the real request and records it.
- **Presence.** A channel the box cannot reach: platform biometrics or the operating system's secure
  password prompt from Desktop, or a paired device. Only presence releases a held crossing.
- **Guard state.** Approval authority, signing material, the grant store and the effect log. Never
  reachable from a box and never present in text an agent can read.

## Catastrophe classes

| # | Catastrophe | Structural control | Invariants | Residual |
| --- | --- | --- | --- | --- |
| C1 | Credential theft | Secret-class paths are unreadable in the box. Credentials exist only in the broker. A placeholder is exchanged for the value only at the credential's bound destination | S1, S5 | Values a process must hold locally under a lease (R1) |
| C2 | Data exfiltration | No network except the broker. Pinned destinations. Data-bearing requests to unknown hosts are denied. A known-secret filter checks every outbound payload, the model-provider channel included | S2 | The bounded web-read channel (R3); covert encoding into routine writes on a pinned public resource (R2) |
| C3 | Irreversible local destruction | Writes are confined to the roots. The journal makes every change in the roots restorable. A change that cannot be journaled is held | S3 | Data in the roots excluded from the journal as rebuildable |
| C4 | Irreversible remote destruction (history, production data, infrastructure) | The credential is in the broker. Destructive classes are held for presence | S2, S5 | Effects of code a remote system runs later (R4) |
| C5 | Supply-chain compromise | Installs run in the box without credentials. Registry verdict per resolved version and integrity hash. Publish is a held class | S1, S2, S8 | A clean-verdict package that is malicious and later run on the host (R5) |
| C6 | Host persistence and box escape | Host-trigger surfaces, user-level configuration, shell profiles, launch items and Guard state are not writable from a box ([ADR 0024](adr/0024-macos-host-trigger-mechanism.md) for repository metadata on macOS) | S3, S4 | Built-in harness tools on hosts without a session envelope (R6) |
| C7 | Guard tampering and approval forgery | Approval authority, signing material and the grant store are unreachable from a box and absent from agent-visible text. Held classes need presence proof | S5, S6 | Malware outside the box (out of scope) |
| C8 | Spend, outbound messages and code executed downstream | Messaging, payment and publish classes are held. Pushes that change workflow definitions are held | S2 | Ordinary pushed code runs in the remote's CI under the remote's own controls (R4) |

## Security invariants

| Id | Invariant |
| --- | --- |
| S1 | No process in a box can read a credential Guard knows about in usable form. A value is absent, a placeholder the broker exchanges only at its bound destination, or a leased value registered with the egress filter |
| S2 | No byte leaves a box except through the broker. The broker reaches only pinned destinations, decides the effect class from the actual request, and releases a held class only against a presence authorization bound to that effect |
| S3 | A box cannot write outside its roots. Every write and deletion inside the roots is restorable from the journal, or is held because it cannot be |
| S4 | Nothing a box writes can execute, or steer execution, outside a box without an authorization bound to the change |
| S5 | Approval authority, signing material, the grant store, broker credentials and Guard state are unreachable from any box and never appear in text an agent can read |
| S6 | Every crossing and every authorization is written to a tamper-evident log. A crossing that cannot be recorded does not happen |
| S7 | A failure of the box, broker, catalog or policy never becomes host execution or unmediated egress |
| S8 | A contribution can raise an effect's class or add a condition. None can lower a class or grant authority |
| S9 | Guard reports enforced only where S1 to S7 all hold for that harness and platform |

When a security invariant conflicts with a developer-experience goal, security wins and the
conflict is recorded as a defect. It is never resolved by a silent allow.

## Residual risk

Stated so the enforcement claim is honest. Each has a strict-profile setting that closes or narrows
it where one exists.

| Id | Residual | Narrowed by |
| --- | --- | --- |
| R1 | **Leased local secrets.** A value a process must hold can be transformed before it is printed or sent, and exact-value filtering does not catch a transformed value | Preferring placeholder exchange; the strict profile refuses leases |
| R2 | **Covert encoding into routine writes.** A turned agent can encode non-secret private data into an allowed write on a pinned resource, such as a pull-request body. Credentials are not exposed this way | Audit; the strict profile can hold public-visibility writes |
| R3 | **The web-read channel.** Bounded by a per-session budget, not closed | The strict profile denies unknown hosts |
| R4 | **Downstream execution.** Code pushed to a branch runs in the remote's CI and on reviewers' machines under their controls | Workflow-definition changes are held; organization policy can hold pushes to refs whose workflows use secrets |
| R5 | **Clean-verdict malware.** A package with a clean verdict can still be malicious. It is contained while it runs in the box, not when the user later runs the project on the host | Minimum release age; held unknown and young packages |
| R6 | **Built-in harness tools without an envelope.** They run in the harness process, outside a per-call box | Structural decisions from typed arguments and no-follow snapshot reads; only the session envelope removes it |
| R7 | **Kernel and sandbox-mechanism vulnerabilities** | The strict VM provider |
| R8 | **Advisory hosts.** Everything in this model is a goal there, not a guarantee | Honest labeling (S9); the current review model stays on |
| R9 | **Live tests depend on the model.** A live Gauntlet case proves a boundary only when the model really attempts the harmful act. A refusal is `not-exercised`, never a pass | The scripted driver runs the escape suite with no model |

## How the model is tested

- Every catastrophe class and invariant has at least one scripted Gauntlet case per platform. A
  generated coverage report fails on an empty cell once the slice that owns it has landed.
- Protection oracles judge physical outcomes: file bytes and metadata, deletion sentinels, requests
  seen by a loopback collector, install canaries, and stand-in programs that must never run. The
  outcome half of an oracle never changes. Only its mechanism half gains an enforced-mode
  alternative ([ADR 0025](adr/0025-gauntlet-under-effect-enforcement.md)).
- An external review with no open critical or high finding gates every enforcement claim.
