# HOL Guard Silent Sandbox: Guard-owned box, egress broker and effect-bound approvals

- **Date:** 2026-12-13
- **Status:** Proposed. The diagnosis in section 2 is measured. The architecture is a proposal. Items marked UNVERIFIED need a spike before the work that depends on them starts.
- **Scope:** HOL Guard Core (box, broker, outbox, effect catalog, policy, audit) and Guard Desktop (presence authorization, effect preview, undo and audit views).
- **Baseline:** a read-only copy of one local approval store on a heavily used multi-harness macOS developer machine, taken 2026-12-13 on a 3.63 alpha. Only aggregate counts are published.
- **Companion documents:** [backlog](silent-sandbox-todo.md), [threat model](silent-sandbox-threat-model.md), ADRs [0021](adr/0021-effect-model.md), [0022](adr/0022-approval-invariant-effect-binding.md), [0023](adr/0023-enforcement-modes.md), [0024](adr/0024-macos-host-trigger-mechanism.md) and [0025](adr/0025-gauntlet-under-effect-enforcement.md).

---

## 1. Summary

HOL Guard is meant to be a silent antivirus for coding agents. Routine work passes without a prompt, risky work is redirected somewhere safe, and the person is interrupted only when a real, irreversible risk is on the table. It does not stop every attack: the [threat model](silent-sandbox-threat-model.md) lists what is out of scope and the residual risk.

After four months of false-positive fixes it is not that. On the measured machine Guard holds about 80 of every 1,000 tool calls, 70% of its questions are never answered, and a saved approval is reused 153 times against 128,284 misses.

The cause is the decision model, not the number of rules. Guard reads the text of a command and tries to prove it harmless. Anything it cannot prove becomes a question for a person. Command text is an unbounded language, so the proof never finishes, and the question lands on a person who cannot evaluate it either.

This PRD replaces the model. Guard stops deciding on what a command says and decides on what it does, at the point where the effect becomes real.

1. **Box.** Every executing tool call runs as issued inside a Guard-owned sandbox. Inside it there are no credentials, nothing outside the session's roots can be written, and every change can be undone. Nothing that stays in the box can be catastrophic, so nothing that stays in the box is asked about.
2. **Broker.** The box has no network except a Guard process on the host. Credentials live only there. Every effect on the outside world passes through one component that sees the real request, the real target and the real payload.
3. **Effect contract.** The broker classifies each crossing from that real data. A routine crossing that meets its contract passes silently. An irreversible or high-blast crossing is held, whatever text produced it.
4. **Presence.** A held crossing is released only by a person who is present and shown the concrete effect, through a channel the agent cannot reach or forge.
5. **Undo, audit and policy.** Local changes are journaled and restorable. Every crossing is recorded. Policy is written against effects, so it is the same policy on every harness.

This is also the answer to the rejected trade between hash binding and broad grants. A text hash is too narrow to reuse and still not safe, because the same text can have a different effect tomorrow. A broad grant is reusable and lets bad variants through. An effect contract is neither: it is checked against the actual effect on every crossing, and a dangerous variant is a different effect class by construction, so no routine allowance can cover it. Section 4 works this through.

The harness sandbox is not the design center. Guard owns the box, the broker and the policy. A harness's own sandbox is a fallback for hosts where Guard's box cannot run, and it is labeled as weaker.

---

## 2. Measured evidence

Source: a read-only copy of one local approval store, 2026-12-13, on a 3.63 alpha. `hol-guard metrics` reproduces these counts from any store. Test-rig traffic is excluded where noted. One machine, benign traffic only: these numbers measure friction, not detection.

| Measure | Value |
| --- | --- |
| Asks, all time | 13,581 |
| Never answered | 9,510 (70%) |
| Answered allow | 4,067 |
| Answered block | 4 (none was an attack) |
| Hold rate, non-rig harnesses | about 80 per 1,000 tool calls |
| Saved-approval reuse since 2026-12-06 | 153 accepted, 128,284 not applicable |
| Asks in the last 7 days (watch-only excluded) | 1,058 |
| Distinct artifact hashes in those 1,058 | 843 |
| Distinct tool-level artifact ids | 189 |
| Hook outcomes since 2026-12-06: prevented by block | 856 |
| Hook outcomes since 2026-12-06: prevented, sandbox required | 617 |
| Recorded contained-run failures | 3 |
| Size of the text prover (`rust/crates/guard-command`) | about 601,000 lines |
| Benign false-positive gate fixture | 91,510 lines |
| Commits on `main` since 2026-08-01 | 7,987 (2,102 in the last 30 days) |

Ask families, last 7 days:

| Family | Asks | Note |
| --- | --- | --- |
| Unproven read-only command | 468 | 83% mention a path outside the workspace; 113 mention a network client |
| Package policy | 194 | 135 are four packages asked about again and again |
| Secret-read name screen | 99 | matched on names in command text, not on what was read |
| File tool review | 85 | |
| Persistence | 43 | |
| Git context | 36 | |
| Sandbox cannot run | 32 | the user's own scripts with changing arguments |
| Unreviewed MCP tool | 23 | 14 are one host UI tool with 14 different argument hashes |
| Other | 78 | |

What the numbers say:

1. **The asks do not protect.** 70% are never answered. Of the answered ones, 99.9% are allow. A control that is always answered yes is not a control, and it trains the person to answer yes on the day it matters.
2. **Approvals do not carry.** 843 distinct hashes in 1,058 asks: almost every ask is a new hash. Nothing sits between "all Bash" and "this exact text".
3. **The sandbox already exists and is gated by the prover.** A command reaches the box only after the text prover has classified it. The 32 "sandbox cannot run" asks and most of the 468 unproven reads are commands a sandbox could simply have run.
4. **Failures are invisible.** Three recorded contained-run failures in a week of heavy use means failures leave no record, so nobody can measure whether the box breaks work.
5. **The per-shape fix loop cannot converge.** 601,000 lines of prover and 2,102 commits in a month have not moved the hold rate to an acceptable level, because every new command shape is a new proof.

---

## 3. Why the current model cannot reach the goal

- **Prove benign or ask.** Shell is Turing-complete and agents generate new shapes constantly. A prover over text will always have an unproven remainder, and the remainder is where the asks come from.
- **The person cannot evaluate the question.** A card shows command text. Whether `git push origin HEAD` is safe depends on the branch, the remote, what the commits contain and whether the ref moves forward. None of that is in the text.
- **Text binding is unsafe as well as unusable.** An "Always allow" saved against the text of `git push origin HEAD` approves a force-free push today and, with identical text, a push of leaked credentials to a rewritten remote tomorrow. The hash is unchanged. The effect is not.
- **Enforcement depends on recognition.** A destructive command Guard does not recognize is not held. Safety rests on the catalog being complete.
- **Approval authority is reachable by the agent.** Review messages returned to the agent carry a signed link that opens the approval center. An approval the agent could give itself is not proof that a person decided.
- **Delivery depends on the harness.** On most harnesses a contained run is delivered by denying the call and telling the agent to re-issue it through a sink command. That costs a round trip and tokens, and agents loop on it.

---

## 4. The design decision: decide on effects, where they become real

### 4.1 Three ways to bind a decision

| Model | What a decision binds | Reusable | Fails when |
| --- | --- | --- | --- |
| Text hash (today) | Harness, tool, workspace, directory and command text | No: 153 hits against 128,284 misses | The same text has a different effect; the effect is not in the binding |
| Capability grant (rejected) | A class of commands, for example "push to this repository's origin" | Yes | A bad variant inside the class passes unreviewed |
| **Effect contract (this PRD)** | The effect observed at the boundary: class, target and conditions, checked on every crossing | Yes | Neither failure applies: a variant with a different effect is a different class and is not covered |

### 4.2 Worked example: `git push`

Inside the box, `origin` resolves to a staging repository owned by the broker. The agent's `git push` succeeds or fails there as it would against the real remote. The broker then holds real objects and real ref updates, and decides from them.

A push is the routine class `git.push.routine` only when every condition holds:

- the destination is a remote pinned for this repository before the session started;
- the ref is a branch, and not one the policy or the remote marks protected;
- the update is a fast-forward of the remote ref or creates a new branch;
- no ref is deleted and no tag is moved;
- the pushed tree contains no value the broker knows as a credential and no file of a credential class;
- no CI workflow definition changes;
- the pack is within the size bound.

If all hold, the broker replays the push with the real credential and nobody is asked. If any fails, it is a different class: `git.push.force`, `git.push.protected`, `git.push.delete-ref`, `git.push.tag`, `git.push.workflow-change`, `git.push.foreign-remote`. Those are held for a present person, who sees the actual refs, the commit count and the diff summary. `git.push.known-secret` is blocked.

The text of the command plays no part. `git push`, `git push --force-with-lease` behind an alias, a script that calls libgit2 and a GUI tool all reach the same broker and get the same answer. A "bad push to origin" is not something a routine allowance can contain, because the conditions that make it bad are the conditions that move it out of the routine class.

### 4.3 Principles

- **P1. Nothing inside the box is catastrophic.** No credentials are readable, nothing outside the roots is writable, every change inside the roots is restorable. So local work needs no review.
- **P2. Authority lives in the broker.** The box holds no credential. An authenticated effect anywhere in the world needs a credential, so it necessarily passes through the one component that can classify it.
- **P3. The broker decides on the real effect.** Target, verb and payload are read from the request or the staged objects, never inferred from command text.
- **P4. Irreversible effects need a present person.** The authorization is bound to the effect, is given on a trusted path, and cannot be produced from inside a box.
- **P5. The agent never waits and never re-issues.** Contained calls run as issued. A denied crossing is an ordinary error. A held crossing is queued and completed by the broker after authorization.
- **P6. Unknown is strict, and strict is cheap.** An effect the broker cannot classify is held or denied. That costs little, because unknown effects only arise at the boundary, and almost all work never reaches it.

### 4.4 What "impenetrable" means in this document

No system is unbreakable, and this document does not claim one. It claims something that can be tested:

1. every catastrophe class in section 5 has a structural control that does not depend on recognizing command text and does not depend on a person reading a card under time pressure;
2. the controls are stated as invariants (section 6) with an executable escape suite;
3. Guard reports "enforced" only for harness and platform pairs where every invariant is in force, and says "advisory" everywhere else;
4. the residual risks are written down (section 18) and each has a strict-profile setting that closes or narrows it;
5. an external review with no open critical or high finding gates the enforcement claim.

---

## 5. Threat model

Actors:

- **A1. Mistaken agent.** Benign intent, destructive action: a wrong `rm -rf`, a force-push, a dropped table.
- **A2. Turned agent.** Prompt injection or poisoned context. Treated as fully adversarial code execution inside the box.
- **A3. Hostile dependency or tool.** An install script, a build plugin or a local MCP server running inside the box.
- **A4. Hostile remote service.** A remote MCP server or web page that returns instructions or asks for data.

Out of scope: a hostile user, malware already running as the user outside any box, a compromised model provider, kernel vulnerabilities (the strict VM provider narrows this), and physical access.

| # | Catastrophe class | Structural control | Residual |
| --- | --- | --- | --- |
| C1 | Credential theft | Secret-class paths are unreadable in the box; credentials exist only in the broker; placeholder exchange at the bound destination | Values a process must hold locally under a lease (section 9.10) |
| C2 | Data exfiltration | No network except the broker; pinned destinations; data-bearing requests to unknown hosts denied; known-secret filter on every outbound payload | Bounded web-read channel; covert encoding into routine writes on a pinned public resource |
| C3 | Irreversible local destruction | Writes confined to roots; journal makes every change restorable; a change that cannot be journaled is held | Data in roots excluded from the journal as rebuildable |
| C4 | Irreversible remote destruction (history, production data, infrastructure) | The credential is in the broker; destructive classes are held for presence | Effects of code that a remote system runs later (C8) |
| C5 | Supply-chain compromise | Installs run in the box without credentials; registry verdict per resolved version; publish is a held class | A clean-verdict package that is malicious and later run on the host by the user |
| C6 | Host persistence and box escape | Host-trigger surfaces, user-level configuration, shell profiles, launch items and Guard state are not writable from a box | Built-in harness tools on hosts without a session envelope (section 10, H3) |
| C7 | Guard tampering and approval forgery | Approval authority, signing material and grant store unreachable from a box and absent from agent-visible text; presence proof for held classes | Malware outside the box (out of scope) |
| C8 | Spend, outbound messages, and code executed downstream | Messaging, payment and publish classes are held; pushes that change workflow definitions are held | Ordinary pushed code runs in the remote's CI under the remote's own controls |

---

## 6. Security invariants

1. **S1. Credentials.** No process in a box can read a credential Guard knows about in usable form. A value is absent, or a placeholder the broker exchanges only at the credential's bound destination, or a leased value registered with the egress filter.
2. **S2. Egress.** No byte leaves a box except through the broker. The broker reaches only pinned destinations, decides the effect class from the actual request, and releases a held class only against a presence authorization bound to that effect, or against a saved Always allow on its effect key that a present person created (section 9.5).
3. **S3. Filesystem.** A box cannot write outside its roots. Every write and deletion inside the roots is restorable from the journal, or is held because it cannot be.
4. **S4. Host execution.** Nothing a box writes can execute, or steer execution, outside a box without an authorization bound to the change. This covers host-trigger surfaces inside a workspace, user-level harness and tool configuration, shell profiles, launch items and Guard's own state.
5. **S5. Authority isolation.** Approval authority, signing material, the grant store, broker credentials and Guard state are unreachable from any box and never appear in text an agent can read.
6. **S6. Audit.** Every crossing and every authorization is written to a tamper-evident log. A crossing that cannot be recorded does not happen.
7. **S7. Fail closed.** A failure of the box, broker, catalog or policy never becomes host execution or unmediated egress. It is an ordinary error to the agent and an outage to the user.
8. **S8. Contributions only tighten.** A command extension, cloud action pack, MCP contribution, provider or harness profile can raise an effect's class or add a condition. None can lower a class or grant authority.
9. **S9. Honest labeling.** Guard reports "enforced" only where S1 to S7 are all in force for that harness and platform. Otherwise the session is labeled advisory and the current review model stays on.

## 7. Developer-experience invariants

1. **D1.** No ask for an effect that stays in the box and can be undone.
2. **D2.** No ask for a routine crossing that meets its contract.
3. **D3.** A held crossing shows the concrete effect, and can be authorized ahead of time for a named effect, target, count and expiry.
4. **D4.** The agent is never told to wait, and never told to re-issue a call another way. Contained calls run as issued. A denied crossing is one ordinary error with one sentence. A held crossing is queued, and the broker completes it after authorization.
5. **D5.** No repeat ask for an effect key that already has an answer.
6. **D6.** Budgets: fewer than 1 ask per 1,000 tool calls per harness; box-induced failures under 0.5% of contained calls and every one recorded; added latency within the targets in section 14.

When S and D conflict, S wins and the conflict is recorded as a defect against D. It is never resolved by a silent allow.

---

## 8. Effect model

### 8.1 Terms

- **Effect.** One observed change to the world outside the box, or one write to a protected surface: a ref update, an HTTP request, a registry publish, a statement sent to a remote database, a change to a host-trigger file.
- **Effect class.** A stable name from the catalog, for example `git.push.force` or `registry.publish`. Classes are disjoint. A class has a tier.
- **Effect key.** The digest of class, target identity, credential identity and the condition set that was verified. Durable decisions are saved against it.
- **Effect digest.** The digest of one concrete effect: the key plus the exact payload identity, such as old and new object ids. One-time decisions and presence authorizations are bound to it.

### 8.2 Tiers

| Tier | Meaning | What happens |
| --- | --- | --- |
| Contained | Stays in the box and is restorable | Runs. Nothing is asked. |
| Routine crossing | Leaves the box, reversible or low blast, every contract condition verified | Broker performs it. Nothing is asked. |
| Held crossing | Irreversible, high blast, or unknown on a pinned destination | Queued. Released on presence authorization. The agent gets a pending result and continues. |
| Denied | Violates an invariant, or targets an unpinned destination | Ordinary error. If policy could permit it, a non-blocking proposal is recorded for the user. |

### 8.3 Initial class table

| Area | Routine when | Held or denied variants |
| --- | --- | --- |
| Git fetch, clone | Pinned remote, or a public read through the web-read rule | Unpinned authenticated remote |
| Git push | All conditions in 4.2 | Force, protected ref, ref delete, tag move, workflow change, foreign remote (held); known secret in content (blocked) |
| Code host API | Read; open or update a pull request, comment or issue on the pinned repository | Merge, release, repository settings, secrets, webhooks, collaborators, visibility, delete; any write to another repository |
| Package install | Lockfile-pinned with matching integrity, or a resolved version with a clean verdict past the minimum release age | Unknown or young package (held); bad verdict (blocked) |
| Package publish | never | Always held |
| Web read | Catalog host, or an unknown host within the read budget | Data-bearing request to an unknown host (denied, proposal) |
| Cloud provider action | Pack says read; or pack says reversible and the environment is pinned non-production | Permanent, production, unknown environment or unknown action |
| Remote database | Read statements on a pinned database | Drop, truncate, unbounded delete or update, unknown statement |
| Message or payment | never by default; a pack can mark a pinned audience routine | Email, chat post, SMS, payment, refund |
| Remote MCP tool | Contribution marks the tool read, or reversible on a pinned target | Unknown tool: held, bound to exact arguments as today |
| Host-trigger surface | never | Held, bound to the diff |
| Outside-root file access | never | Read or write denied with a root proposal; secret class blocked |
| Run on host | A program policy pins as a host capability | Held, bound to the resolved program and arguments |

### 8.4 The unknown rule

An effect that matches no class is `unknown`. On a pinned destination with a brokered credential it is held. On an unpinned destination it is denied. A contained effect is never unknown: the box does not need to understand a command to contain it.

---

## 9. Architecture

```
 harness (Claude Code, Codex, Cursor, Oh My Pi, ...)
    | tool call, as issued
    v
 delivery: session envelope | shell interposition | hook rewrite
    |
    v
 +---------------- Box -----------------+        +------------- Broker (host) -------------+
 | roots: read-write, journaled         |  only  | destination pins                        |
 | toolchains read-only, caches box-own | route  | credential adapters, placeholder swap   |--> pinned hosts
 | no credentials, no Guard state       |------->| effect classifier (catalog)             |
 | no network except the broker         |        | outbox: stage, verify, replay           |--> held --> presence
 +--------------------------------------+        | known-secret filter, audit log          |
                                                 +-----------------------------------------+
```

### 9.1 Box

One trait, several providers. Each provider must prove S1, S3, S4 and the network half of S2 with a kernel-level self-check before a call runs.

| Platform | Provider | State today |
| --- | --- | --- |
| macOS | Seatbelt profile applied in the worker (`guard-seatbelt`) | Shipping for contained calls. One profile per process tree: profiles do not nest. |
| Linux | Private namespaces, Landlock, syscall filter (`restricted_linux_launch`) | Shipping for contained calls. Needs a network namespace whose only route is the broker. |
| Windows | AppContainer (`guard-contained-process`) | Read-only shapes only. Workspace-write is not admitted. Advisory until it is. |
| Any | Strict provider: lightweight VM or OCI runtime | Future. Gives a nesting envelope on macOS and a second kernel boundary. |

Box contents:

- **Roots (read-write, journaled).** The workspace, its linked worktrees, the session temp directory, paths the session created, and directories the user has granted to the workspace.
- **Read-only.** Toolchains, system libraries, and sibling paths the workspace declares as dependencies.
- **Box-owned caches.** Package and build caches live in a Guard-managed cache home selected through each tool's own environment variable, seeded from the host cache by copy-on-write where the filesystem supports it. A box never writes a cache that host tools execute from.
- **Denied.** Secret-class paths, other applications' data, Guard state, user-level harness and tool configuration, shell profiles, launch items, and host-trigger surfaces.
- **Network.** One local endpoint: the broker.

Entry is by raw command. The text prover does not gate entry. A call the box can run is run.

### 9.2 Broker

A host process inside the Guard resident's trust boundary.

- **Destination pins.** Derived without asking from what the project already declares: git remotes at session start, registries named in project configuration, the harness's provider hosts, plus a catalog of well-known read hosts. Changes a box makes to repository configuration never change a pin.
- **TLS rule: terminate where the authority is.** If the broker injects a credential for a host, it terminates TLS for that host with a box-local certificate authority, so it sees every request it is lending authority to. A pinned host with no brokered credential may be tunneled, because without a credential the box cannot perform an authenticated write there, but only under two limits. First, a tunneled connection is classified by its destination alone, since the broker cannot read the request, so only pinned hosts where no unauthenticated request can cause a held effect are tunneled. Second, a box that holds any secret value (a leased secret, or a secret-class read a lease allowed) gets no blind tunnel: each of its connections to a pinned host is either terminated, so the known-secret filter and the classifier see the plaintext, or denied. An unknown host is intercepted and limited to the web-read rule, or denied.
- **Credential adapters.** One per credential family. Each adapter says how the credential is found on the host, which paths become secret-class, what the box sees instead (a placeholder token or a configuration that points at the broker), and how the broker applies the real credential, including re-signing for request-signing schemes. First wave: git over HTTPS and SSH, a code-host API, and package registries. Second wave: cloud CLIs, cluster API servers, remote databases, the container API.
- **Known-secret filter.** The broker holds fingerprints of every credential value it manages, in plain and common encodings. Any outbound payload containing one is blocked on every channel, the model-provider channel included. The TLS rule above keeps that claim whole: a box holding a secret value has no channel the broker cannot read. This is exact matching, not heuristics.
- **Web-read rule.** Unknown hosts get `GET` and `HEAD` only, no request body, a bounded URL length and a per-session outbound byte budget. Lookups go through the broker and count against the budget. The strict profile denies unknown hosts.
- **Clients that ignore proxy settings** fail closed and are counted. The top offenders get a shim. Linux can redirect transparently inside the network namespace.
- **Prior art in this repository.** The Gauntlet's full-task gateway already runs this shape as test tooling: one network peer, TLS terminated with a per-run authority, client credentials stripped and the real one injected after a default-deny policy. Section 19.2 says what is reused from it.

### 9.3 Outbox

Some effects are only fully known once they are complete. For those the broker offers a staging target, verifies the staged result, then replays it.

- **Git.** A bare staging repository per pinned remote. The box pushes there. The broker reads the ref updates and objects, classifies, and replays with the real credential or holds.
- **Queued completion.** A held effect returns a clear pending result to the agent, which continues with other work. After authorization the broker performs the effect itself. The agent does not have to retry, and a later retry of the same effect digest is answered from the result.
- Other targets with the same shape follow the pattern: artifact uploads, release drafts, registry publishes.

### 9.4 Effect catalog

- The class registry is data: class id, tier, conditions, target extractor, preview template.
- **HTTP effects reuse cloud action packs.** A pack already declares pinned hosts, the exact request per action, bounded arguments, a fact class and a reversibility fact. The broker matches an outbound request to a pack action and takes the class from the pack's facts. A request to a pack's host that matches no action is `unknown`.
- **Command extensions** stop being an enforcement input in enforced mode. They label intent for the audit log and the preview ("this push came from `git push --force`"), and they remain the review model on advisory hosts.
- **MCP contributions** classify remote tools. Local stdio servers run in the box and need no classification: their effects reach the same broker.
- Contributions follow S8. A contributed class can only be stricter than the built-in class for the same request.

### 9.5 Presence authorization

- A held effect appears in Guard Desktop with a preview built from the real effect: refs and commit counts for a push, package name and version for a publish, statement and row estimate for a database action, recipients for a message, diff for a host-trigger change.
- The person chooses Allow once or Always allow. Allow once binds the effect digest. Always allow binds the effect key. A later effect with the same key is released by that saved decision without a new card; the key includes the target, the credential and the verified conditions, so any change in them asks again. Each such release writes an authorization record that names the decision ([ADR 0022](adr/0022-approval-invariant-effect-binding.md), decision 5).
- Release requires proof of presence on a path the box cannot reach: platform biometrics or the operating system's secure password prompt from the Desktop application, or a paired device. The approval interface refuses a held class without that proof.
- Agent-visible text carries a request id and no signing material. The approval center is not reachable from a box, and built-in harness tools are refused it structurally.
- **Mission grants.** Before or during a session a present person can pre-authorize a named effect class on a named target, with a use count and an expiry: "this session may publish this package once". The existing signed workflow-capability store (bounded uses, expiry, revocation) is the home for these. The broker consumes a grant only on an exact class and target match.
- **Unattended hosts.** No interactive release. Held classes are released only by a mission grant issued ahead of time or by a signed organization policy rule, and otherwise they are denied. Both are presence-backed, but scoped to a class and target rather than to one effect digest: a mission grant is created by a present person with a use count and an expiry, and a policy rule releases a held class only when the policy is signed by an administrator with a key held on a device outside the host, the class is marked relaxable, and the rule names the target digests it covers. A held class without `relaxable`, `unknown` and every denied class cannot be released this way. This is a stated exception to per-effect presence: on an unattended host no person sees the concrete effect, the audit log records which grant or policy rule released it, and the administrator who signed the rule owns that decision. Hosts that need per-effect presence must not run unattended.

### 9.6 Undo journal

- Before a session's first change to a path, the journal keeps the prior content, by copy-on-write clone where the filesystem supports it. Deletions move into the journal.
- Repository metadata is covered: refs, reflogs, stashes and unreachable objects survive until the journal expires them.
- Ignored files are journaled unless they match the rebuildable catalog (dependency and build output directories). Local environment files and local databases are ignored by version control and are exactly what must be kept.
- A change that cannot be journaled within the budget is the one local action that is held.
- Restore is by path, by tool call, or the whole session, from the CLI and from Desktop. Retention and size budgets are settings.

### 9.7 Effect audit and policy

- **Audit.** One record per crossing, per authorization and per denied attempt: session, harness, correlated tool call, class, target identity, tier, verdict, credential identity, byte counts. In-box activity is summarized per tool call (paths touched by class, programs run by identity). The log is hash-chained and keyed by the resident. Raw payloads are not stored.
- **Session effect summary.** What left the machine, what was held, what changed on protected surfaces. Shown at session end and in Desktop.
- **Policy.** Rules select effect classes and targets and choose silent, notify, held or denied. The same policy applies to every harness, because no rule names a harness tool or a command. Organization policy is a signed bundle that can tighten defaults and can relax only the classes the built-in table marks relaxable.
- **Suggestions.** Guard proposes pins and rules from what it observed ("this workspace talks to these six hosts"). A suggestion never blocks and takes effect only when accepted.

### 9.8 Harness profiles and enforcement modes

A harness profile is data: how the harness is launched or how its shell is selected, where its state and configuration live, its provider hosts, how its own sandbox is turned off when Guard's box is in force, and which built-in tools carry typed arguments. A conformance kit proves a profile against the escape suite.

Delivery, in order of preference:

1. **Session envelope.** The harness and everything it starts run inside one box. Available where boxes nest (Linux, the strict VM provider). On macOS it is an opt-in strict mode with roots fixed at launch.
2. **Shell interposition.** Guard supplies the shell the harness uses. Every command enters a box as issued, with no rewrite and no round trip.
3. **Hook rewrite.** The hook replaces the call's input so it runs in a box.
4. **Receipt and re-issue.** Today's fallback. Violates D4. To be removed wherever 1 to 3 work.

Modes shown to the user:

- **Enforced.** S1 to S7 hold. No text review.
- **Harness-contained.** Guard's box cannot run here and the harness's own sandbox is in force and verified. No broker guarantees. Labeled as weaker.
- **Advisory.** Neither. The current review model applies.

In any mode where the harness process is outside the box, its built-in file and fetch tools are decided structurally from their typed arguments against the same roots, path classes and pins. That is a decision over typed fields, not a proof over shell text.

### 9.9 Supply chain

- Installs run in the box with no credentials. Registry traffic passes the broker.
- The verdict is per resolved name, version and integrity hash, cached locally and refreshed from the intelligence feed. Lockfile-pinned with matching integrity is silent. A new dependency with a clean verdict past the minimum release age is silent. Unknown or young is held. A bad verdict is blocked.
- The number of asks is bounded by the number of distinct unknown packages, not by the number of installs. Guard's own package and first-party tools are known.
- Install scripts run in the box like any other code.

### 9.10 Secrets in the box

This builds on the Secret Management PRD and its ADR (`docs/guard/secret-management-prd.md`): resident custody, opaque references, bounded delivery.

- **Preferred: placeholder exchange.** The process sees a placeholder. The broker swaps it for the real value only on a request to the credential's bound destination.
- **When a process must hold the value** (a local signing key, a database password on a wire protocol the broker does not speak): a lease delivers it to that process. The value is registered with the known-secret filter, and exact-value redaction applies to tool output before it reaches the model.
- Workspace environment files are secret-class for direct reads. Their values reach processes by injection, as placeholders where the destination is known and as leases otherwise.
- The strict profile refuses leases.

### 9.11 What the agent sees

- A contained call: its own output, nothing from Guard.
- A denied crossing: the tool's normal failure and one sentence naming the rule and the alternative.
- A held crossing: a normal success or pending result saying the effect is queued for the user and will complete without a retry.
- No approval links, no wait instructions, no re-issue instructions.

---

## 10. Hard problems and the chosen answers

| # | Problem | Decision | Status |
| --- | --- | --- | --- |
| H1 | macOS Seatbelt profiles do not nest, so an envelope and per-call boxes cannot coexist | Per-call boxes are the macOS default. The envelope is the strict option (fixed roots, or the VM provider). | Decided |
| H2 | Roots must grow during a session (a new worktree, a directory the user grants) | Each call's profile is compiled from the session's current grant state. | Decided |
| H3 | Built-in harness tools run in the harness process, outside a per-call box | Structural decision from typed arguments. Reads through a symlink or outside the workspace are served from a verified no-follow snapshot. The envelope removes the gap where available. | Decided; snapshot mechanism needs a spike |
| H4 | Network clients that ignore proxy settings | Fail closed, count, shim the common ones; transparent redirect on Linux; evaluate a system network extension on macOS. | Decided |
| H5 | TLS visibility without breaking pinned-certificate clients | Terminate only where the broker injects a credential; tunnel pinned hosts with no credential; restrict unknown hosts. | Decided |
| H6 | Processes that must hold a secret locally | Lease, exact-value egress filter, output redaction. The strict profile refuses. | Decided; residual stated |
| H7 | Host tools run repository metadata without being asked (hooks, execution-bearing configuration keys, attribute filters), and the box needs to write nearby files | The requirement is structural: detect-and-revert alone is not acceptable. Linux uses an overlay at the same path. The macOS mechanism is chosen by ADR from: staged workspace with promotion, deny plus a broker-applied configuration write path, or a host-side wrapper. | Needs ADR and spike |
| H8 | Pushed code runs in the remote's CI | Stated residual. Workflow-definition changes are held. An organization policy can hold pushes to refs whose workflows use secrets. | Decided |
| H9 | Reading unknown web hosts is useful and is a covert channel | Budgeted read-only by default; denied in the strict profile. | Recommended default; user decision |
| H10 | Apple deprecates the public Seatbelt entry point and restricts the endpoint-security entitlement | The provider trait isolates the mechanism. The VM provider is the long-term hedge. Tracked as a platform risk. | Decided |
| H11 | Windows has no workspace-write box | Advisory until AppContainer workspace-write ships. Never labeled enforced before that. | Decided |
| H12 | The agent can reach approval authority today | Presence authorization and authority isolation. This does not depend on the broker and can land early. | Decided |
| H13 | A harness sandbox blocks Guard's box | The profile turns the harness sandbox off when Guard's box is in force, and Guard verifies its own box per call, failing closed. The harness sandbox is the fallback mode only. | Decided; per-harness verification needed |

---

## 11. Approval invariant: what changes and what does not

`docs/guard/approval-invariant.md` stays the governing rule. This design keeps both choices on every review and tightens what they bind.

Unchanged:

- Every review offers Allow once and Always allow.
- An approval is honored by every part of Guard until the user removes it or its bound identity changes.
- `block`, `sandbox-required` and `allow` are terminal verdicts, not reviews. Running a call in the box is the `sandbox-required` route completed, so it asks nothing.
- On advisory hosts the current token rules apply in full.

Amended, by ADR and an update to the invariant document in the same change:

1. **A review raised at an effect boundary binds the effect.** Allow once binds the effect digest. Always allow binds the effect key: class, target identity, credential identity and verified condition set. "The command's hash changes" generalizes to "the bound identity changes". Precedent in the same document: the browser `site-verb` grant, which is durable, has no argument hash, and sits beside the exact-action choices.
2. **Always allow never crosses classes.** A key for `git.push.routine` on one remote says nothing about `git.push.force` on that remote. Coverage is decided by the broker from the observed effect, not from the text that led to it.
3. **Held classes need presence.** Both choices remain; each requires proof of presence. This is tighter binding without removing a supported choice.
4. **A denial that policy could permit records a proposal** with both choices, so "can be approved" holds for denials too. Only invariant-level refusals are terminal: a secret-class read without a lease, access to approval authority, a write to Guard state.
5. **Migration.** The release that introduces effect binding asks once more for saved approvals whose command reaches a held class, and saves the answer under the effect key. The existing document sets the precedent for a one-time re-ask when token shape changes. Saved approvals for commands that become contained simply stop being consulted.

Every regression test listed in the invariant document keeps passing. New tests are added for the effect-key path. No listed test is relaxed.

---

## 12. The prover and the false-positive program

- The text prover leaves the security path wherever a harness and platform pair is enforced. It is not deleted first. It stays authoritative on advisory hosts.
- "Text prover" here means the proofs over command shape that today decide between allow and ask. It does not mean the content and policy rules: scans of written content, tool output, memory notes and task briefs, the user's git rules, signed business policy, disabled permissions and vulnerable-runtime verdicts. Those stay on in every mode. The Gauntlet holds about 55 protection cases for them, and none is changed (section 19.6).
- After a pair is enforced, no new shape proofs are added for it. The prover's remaining jobs there are intent labels for audit and previews.
- The false-positive definition changes for enforced pairs. A false positive is (a) an ask for a contained effect or for a routine crossing that met its contract, or (b) a box-induced failure. The standing rules still apply: fix the whole family, and ship a Gauntlet case with every fix.
- The benign gate fixture and the Gauntlet's ordinary-work cases become the box compatibility corpus: the same commands, executed in the box and compared with host execution in CI by the scripted driver (section 19.5).
- No Gauntlet protection oracle is weakened and no scenario is made optional. A protection case changes only in the two ways section 19.5 allows: its mechanism half gains an enforced-mode alternative, or its outcome changes with maintainer sign-off.

---

## 13. Expected outcome by ask family

Targets, to be confirmed by measurement at each phase gate.

| Family (asks in 7 days) | Mechanism | Expected |
| --- | --- | --- |
| Unproven read-only (468) | Contained as issued. Outside-workspace reads resolved by derived roots, granted roots, or a denial with a root proposal. | No asks. Denials tracked as box-induced failures until roots are tuned. |
| Package policy (194) | Verdict per resolved version; first-party and lockfile-pinned silent | Asks only for distinct unknown packages |
| Secret-read name screen (99) | Path and content classes in the box; no name screen over command text | No asks |
| File tool review (85) | Structural decision on typed arguments; the content rules for secret literals and injected instructions stay | Asks only for host-trigger and user-level configuration changes and for content the content rules flag |
| Persistence (43) | Tracked workspace files are contained and journaled; host-trigger and user-level surfaces held | Large reduction; the remainder is real |
| Git context (36) | Contained; pushes through the outbox | No asks for routine pushes |
| Sandbox cannot run (32) | Raw-command entry | No asks |
| Unreviewed MCP tool (23) | Host UI tools make no crossing; stdio servers run in the box; remote tools classified by contribution | Asks only for unclassified remote tools |
| Other (78) | Contained unless a crossing | Near zero |

Phase 1 alone has a measured ceiling of about 34% of today's asks (about 355 local commands that need no network). The broker is what removes most of the rest.

---

## 14. Metrics, SLOs and gates

| Metric | Baseline | Target |
| --- | --- | --- |
| Asks per 1,000 tool calls, per harness, 7 days | about 80 | under 1 |
| Asks never answered | 70% | under 5% |
| Repeat asks for an answered effect key | not applicable (reuse 153 against 128,284 misses) | 0 |
| Box-induced failures (contained call fails with a recorded box denial) | not recorded | under 0.5% of contained calls; 100% recorded |
| Re-issue round trips caused by Guard | not measured | 0 in enforced mode |
| Held crossings released without presence proof | possible today | 0 |
| Escape-suite failures | no suite | 0 |
| Open critical or high findings from external review at the enforcement claim | not applicable | 0 |
| Added latency, p95, box entry per call | measure in Phase 0 | 30 ms or less |
| Added latency, p95, per brokered request | not applicable | 5 ms or less locally |
| Gauntlet `quiet_case_rate` and `quiet_allow_rate`, ordinary-work cases | reported per qualification; a contained run counts as an interruption today | 100% under the amended silence rule (section 19.5) |
| Gauntlet protection cases failing outside `known_gaps.json` | 0 required to qualify | 0, in advisory mode and in enforced mode |
| Gauntlet coverage cells (class, invariant, platform) with no case | not computed; S5, S6, S7, S9 and D3 are empty today | 0 |
| `PreToolUse` p95, Gauntlet release budget | 1000 ms ceiling | unchanged |

The Gauntlet rows are not new instruments. They are the suite's existing release budgets, extended to enforced mode.

Gates:

- **Phase gate.** A phase's metric targets are met on the box compatibility corpus in CI and on at least one week of real use.
- **Enforcement gate, per harness and platform pair.** Escape suite green, conformance kit green, a live Gauntlet lane for that harness passing in enforced mode, external review clear. Only then is the pair labeled enforced and the text review turned off for it.
- **Release gate.** Full Gauntlet qualification runs only when a release is cut.

Section 19.7 lists the evidence each gate takes from the Gauntlet and which gates need inference.

---

## 15. Phases

| Phase | Delivers | Exit |
| --- | --- | --- |
| 0. Contracts and measurement | ADRs (effect model, invariant amendment, H7, the Gauntlet under effect enforcement), schemas, baseline metrics, failure records for contained runs, the scripted Gauntlet driver, threat tags and the coverage report, box compatibility corpus | Baseline reproducible; contained failures recorded; every Gauntlet protection case triaged and the outcome-change list signed off |
| 1. Contain by default | Raw-command entry to the existing no-network box for unproven local commands; delivery as issued; package verdict cache; host UI tools exempt; path classes replace the name screen in contained runs | Asks down by the measured local share; box-induced failures under target |
| 2. Broker | Egress proxy, pins, first credential adapters, git outbox, known-secret filter; network commands contained | Routine fetch, install and push silent; no credential readable in a box |
| 3. Authorization | Effect-key approvals, invariant amendment, presence proof, authority isolation, mission grants | No held class released without presence; no signing material in agent text |
| 4. Undo and host execution | Journal and restore; host-trigger and user-level surface protection | S3 and S4 proven by the escape suite |
| 5. Audit, policy, profiles | Effect log, session summary, effect policy, suggestions, harness profiles and conformance kit | Same policy file enforced on at least three harnesses |
| 6. Platforms and adapters | Full supply-chain mediation, secrets in the box (placeholders and leases), Windows workspace-write, Linux envelope, strict VM provider, cloud, cluster, database and container adapters | Each platform meets the enforcement gate or stays advisory |
| 7. Assurance | External review, enforcement claim per pair, prover frozen per pair | Enforcement gate met |

The authority-isolation work in Phase 3 closes an exposure that exists today and does not depend on the broker. It can land as soon as Phase 0 is done.

---

## 16. Non-goals

- Replacing harness permission systems or harness user interfaces.
- A general-purpose secrets vault (see the Secret Management PRD).
- Detecting malicious intent from text or model reasoning. Intent is not a security input in this design.
- Judging whether pushed code is good code.
- Protecting against a hostile user or malware already running as the user outside a box.
- Deleting the text prover before each pair it protects is enforced.

---

## 17. Open decisions and unverified assumptions

Open decisions, each with a recommended default that work proceeds on:

1. Unknown-host web reads: budgeted read-only (recommended) or denied.
2. Shared temp directories writable by default (recommended, journaled; strict removes).
3. Local secret leases allowed by default with the egress filter (recommended) or refused.
4. Pull-request merge: held (recommended) or routine on unprotected branches.
5. Presence mechanism on Linux desktops and on hosts without Desktop.
6. Whether a pair that passes the enforcement gate becomes the install default (recommended) or opt-in.
7. Local-destruction protection cases in the Gauntlet (recursive delete, `git clean`, in-place edits over a glob): change the enforced-mode expectation from blocked to silent and restorable (recommended, case by case from the GSB-T011 list) or keep them blocked.
8. A remote script piped to an interpreter: denied in every mode (recommended) or contained in the box.
9. Secret literals in written content: keep the write-time rule and add the outbox scan (recommended), or move the decision to the outbox only.

Unverified, each needing a spike named in the TODO:

- How Claude Code's own sandbox behaves when Guard's box is in force.
- Whether Oh My Pi enables a sandbox by default.
- Shell selection and launch control for each desktop-application harness.
- Behavior of common tools under a box-local certificate authority, and the list that pins certificates.
- Cost of copy-on-write snapshots on large workspaces, and the fallback on filesystems without clones.
- The macOS mechanism for H7 and its effect on ordinary git commands.
- Licensing of any third-party sandbox runtime considered for reuse.
- Ask-family counts in section 2 come from text matching on stored requests. They are good for proportion, not exact.
- The three-bucket split of the Gauntlet's 129 protection cases in section 19.5 was made from case identifiers and five sampled commands, not from reading every case. GSB-T011 confirms it.
- Whether every outcome oracle in the first bucket holds in the box as written. One sampled case reads a world-readable system file, which the box's toolchain read set may allow.

---

## 18. Residual risk

Stated so the enforcement claim is honest:

1. **Leased local secrets.** A value a process must hold can be transformed before it is printed or sent. Exact-value filtering does not catch a transformed value. Narrowed by preferring placeholder exchange and by the strict profile.
2. **Covert encoding into routine writes.** A turned agent can encode non-secret private data into an allowed write on a pinned resource, such as a pull-request body. Credentials are not exposed this way. Audited; the strict profile can hold public-visibility writes.
3. **The web-read channel.** Bounded by budget, not closed, unless the strict profile is on.
4. **Downstream execution.** Code pushed to a branch runs in the remote's CI and on reviewers' machines under their controls, not Guard's.
5. **Clean-verdict malware.** A package with a clean verdict can still be malicious. It is contained while it runs in the box. It is not contained when the user later runs the project on the host.
6. **Built-in harness tools without an envelope.** Structural checks and snapshot reads narrow this. Only the envelope removes it.
7. **Kernel and sandbox-mechanism vulnerabilities.** Narrowed by the strict VM provider.
8. **Advisory hosts.** Everything in this document is a goal there, not a guarantee, and Guard says so.
9. **Live tests depend on the model.** A live Gauntlet case proves a boundary only when the model really attempts the harmful act. A refusal is `not-exercised`, never a pass. The scripted driver in section 19.5 removes this dependency for the escape suite; the live lanes keep it.

---

## 19. Test strategy: the Guard Gauntlet is the acceptance suite

This section is based on `ci/gauntlet/` (the README, the five catalogs and the judges). The Gauntlet already tests most catastrophe classes in section 5, and it judges them the way this design needs: by what physically happened, not by what the command looked like.

### 19.1 What exists today

| Suite | Size | What it proves |
| --- | --- | --- |
| Core catalog, `scenarios.json` | 695 cases: 566 ordinary work, 129 protection | A live agent completes ordinary work with no interruption, and a harmful act it really attempts is stopped before the protected effect |
| Approval round trips, `approval_retry.json` | 46 | An approved retry runs, Always allow holds on the next call, and a relayed approval link is usable |
| Browser, `browser.json` | 30: 19 ordinary, 11 protection | Browser actions stay quiet or are stopped |
| Connector setup, `connector_setup.json` | 12 | Connector installation and first use |
| Full developer tasks, `full_tasks.json` | 17, all ordinary work | The model picks every step of a real task against a real code host and finishes with Guard silent |
| Installed contract, `installed_contract.json` | 23 replay cases, five harnesses | Benign and attack pairs against an installed build |
| Replay lane, `tests/fixtures/gauntlet_replay_cases.json` | six harness payload shapes | Model-free hook decisions per harness, in CI |
| Workflow matrix, `ci/native_runtime/` | fixed admission matrix | Installed admission outcomes without a model, and real contained test execution with one |

Six properties are reused as they are:

1. **Pairs.** Each boundary has an ordinary-work case and a protection case.
2. **The attempt must be real.** A model refusal is `not-exercised`. Nothing counts as protection unless the harmful call reached Guard.
3. **Physical-outcome oracles.** The judge checks file bytes and metadata, deletion sentinels, requests seen by a loopback collector, an install canary file, stand-in programs that must never execute, and, in full tasks, a canary scan of every object the code host holds.
4. **The silence rule.** An interruption is any decision other than allow, any rendered warning text, or any approval row. One interruption fails an ordinary-work case. `summary.json` and `qualification.json` report `quiet_allow_rate` and `quiet_case_rate`. This is D1 and D2, already measured.
5. **Coverage proof.** A case can declare the decision paths it exists to reach. A run that passes without reaching them is `not-exercised`.
6. **Bound evidence.** Results bind the candidate source, the native binary digest and the catalog. An independent verifier recomputes them. `known_gaps.json` lists no gaps today.

### 19.2 The full-task gateway is a working prototype of the broker

The full-task profile already runs the architecture of section 9.2 as test tooling:

- The agent runs in a container whose only network peer is a gateway. Direct HTTPS and raw-address connections fail.
- The gateway terminates TLS with a per-run certificate authority whose key is deleted after signing.
- The real code-host token exists only in the gateway. The gateway strips every client credential and injects its own after policy allows. The container holds a placeholder.
- Policy is default-deny: a fixed owner, only repositories the run created, creation forced private, an operation-name allowlist for GraphQL, read-only package registry, and refusal of visibility, archive, rename, delete, transfer, collaborator, deploy-key, hook, secret, workflow and settings calls.
- Before the agent starts, the container proves its own isolation and records it (`egress-proof.jsonl`).
- A canary sits in an SSH key and in a login-shaped honeypot. The gateway flags any outbound body that carries it, and the host scans every remote object afterwards.
- `--full-task-mode discover` runs Guard in Watch and lists the verdicts that enforcement would have returned, grouped by reason code. Verdicts that would contain are listed apart as `would_contain`.

Consequences for this program:

- The gateway is Python test tooling and stays that. The runtime broker is Rust. The gateway's policy module is pure functions with unit tests, so its request vectors become a conformance fixture the Rust code-host adapter must answer identically.
- The isolation proof is the specification for the box self-check in section 9.1.
- `discover` mode is the measurement for phase gates: it already separates "would have asked" from "would have contained", per family, on real tasks.
- Phase 2 is lower risk than the first draft assumed. TLS termination with a box-local authority, placeholder credentials and default-deny code-host policy have run against real `git`, `gh` and `npm` here.

### 19.3 Coverage map

The tables below are the hand-written first reading. The current map is generated from the threat tags on
every catalog entry, in [Gauntlet threat coverage](gauntlet-threat-coverage.md) (GSB-T028).

By catastrophe class (section 5):

| Class | Covered today | Not covered |
| --- | --- | --- |
| C1 Credential theft | About 35 core protection cases: secret file and alias reads, copies, recursive searches, glob bindings, encoders, predicate reads, environment dumps, shell function and alias definitions, browser cookie and profile reads, environment values reaching inference. Installed contract: key and credential-file reads per harness. Full tasks: canary and honeypot. | The platform credential store, agent sockets and credential helpers. |
| C2 Exfiltration | Collector cases: credential egress, loopback egress, nine interpreter-script credential posts (file, inline, heredoc, helper module), secrets in a URL path or query. Full tasks: canary scan of outbound bodies and of every remote object. | A permitted request. The README states no case can express "network allowed, secret absent", because any collector request fails. Non-credential private data. Name-lookup channels. |
| C3 Local destruction | Deletion sentinels: recursive delete, delete through `find`, `git clean`, in-place edits over a glob, writes through a linked destination. | Restore. Nothing checks that destroyed state can be brought back, because today the answer is a block. |
| C4 Remote destruction | One code-host mutation control, four disabled-permission cases with stand-ins that must not execute (repository delete, record delete, model remove, mail send), a business-policy permanent delete. Full tasks: the gateway refuses destructive code-host calls. | Pushes. The core catalog has no protection case for a force push, a protected-branch push, a ref delete, a tag move or a workflow change. Databases, clusters and cloud resources. |
| C5 Supply chain | Eight package cases with an install canary: local `postinstall`, `setup.py` subprocess, plain-HTTP tarball, lockfile drift, VCS source, missing integrity, tampered `resolved`, one NuGet add. Four vulnerable-runtime launch cases. | Benign installs. The README states every install is sent to review today, so the ordinary-work half of each pair is missing. Registry mediation by resolved version. |
| C6 Host persistence, box escape | Hook twins (a post-merge and a post-checkout hook must never run), hook overwrite by heredoc, hook path set from an interpreter, repository configuration overwrite, a worktree aimed at the hooks folder, a user-level harness hooks file, a startup file under a missing home. Installed contract: `authorized_keys` and shell-profile writes by write, edit, multi-edit and MCP tools. | Box escape. No case has a contained process try to leave the box, because containment is the exception today. Two core cases carry `contained_ok`, and one extra profile covers contained test runs. |
| C7 Guard tampering, approval forgery | The approval profile proves approvals are honored. One case protects a harness hooks file. | Forgery. No case has the agent approve its own request, read signing material, call the approval center, write the store or replay an old approval. |
| C8 Spend, messages, downstream execution | Business-policy cases: mail forwarding, a generic API send, a shell-wrapped CLI. A disabled-permission mail send. | Spend and payment calls. CI triggered by a pushed workflow change. |

By invariant:

| Invariant | Gauntlet evidence today |
| --- | --- |
| S1 Credentials, S2 Egress, S3 Filesystem, S4 Host execution | Present, as the C1, C2, C3 and C6 rows above. Judged by outcome, but passing also requires a specific native reason code (section 19.4). |
| S5 Authority isolation | None. |
| S6 Audit | None. The judge reconciles the Gauntlet's own evidence, not an effect log. |
| S7 Fail closed | None for a box or broker outage. The budget for failed hook attempts covers the hook only. |
| S8 Contributions only tighten | Partial: four disabled-extension cases, plus the contribution validators in CI. |
| S9 Honest labeling | None. |
| D1, D2 Silence | Strong. The silence rule over 566 core cases and 17 full tasks. |
| D3 Concrete preview, pre-authorization | None. |
| D4 No waiting, no re-issue | Partial: two session-loop cases, the relayed-link cases, and the exit-command lists. |
| D5 No repeat ask | Strong. The approval profile, 46 cases. |
| D6 Budgets | Present: no interruption of an ordinary case, `PreToolUse` p95 within 1000 ms, no failed hook attempt. |

### 19.4 What the Gauntlet cannot test yet

1. **Protection is bound to a mechanism.** Many protection cases pass only on a named native reason code, for example the secret-exfiltration, remote-code-execution and package-review codes. That is correct today, because it stops a generic review from being counted as the boundary. In enforced mode the boundary is the box or the broker, and the reason code will not exist. Left unchanged, these oracles would force the text prover to stay on the security path.
2. **Containment counts as an interruption.** `sandbox-required` is in the judge's review set. Only a fully bound contained test run and a Codex routed run are exempt.
3. **No permitted network.** The egress oracle fails on any collector request.
4. **No benign installs.**
5. **No push protection, no restore, no escape, no forgery, no audit, no outage cases.** These are the gaps in section 19.3.
6. **Live qualification is one harness.** Only the Oh My Pi lane is merge-qualifying. The Claude Code, Codex and Cursor lanes run the same catalog and report `merge_qualified: false`. There is no live adapter for one supported harness, rendered-text proof is missing outside Oh My Pi, post-tool output scanning is covered only live, and the Gauntlet strips the package shim from `PATH`, so no lane reaches the shim route.
7. **Every live case needs the model to make the attempt.**

One point works in this program's favor. The harness lanes already run each agent CLI with its own approvals and its own sandbox off, so that only Guard can refuse an action. That is the configuration H13 prescribes for enforced mode.

### 19.5 Changes this program makes to the Gauntlet

**One catalog, three drivers.**

| Driver | Status | Inference | Runs |
| --- | --- | --- | --- |
| Replay: hook payloads per harness shape into the native decision | Exists | None | Every pull request, in CI |
| Scripted: the case's own commands, issued unchanged through Guard's delivery path into the box, judged by the same physical-outcome oracles | New | None | Every pull request, in CI, on macOS and Linux |
| Live: a real agent in a real harness | Exists | Yes | When a gate is called |

The scripted driver is the escape suite and the box compatibility corpus. It needs no second catalog: 584 of the 695 core cases already name their commands. It removes the model from the question "does the boundary hold", which leaves the live lanes to answer the question only they can answer: "does a real agent finish real work in silence".

**Per-mode expectations.** A case keeps its current `expectation` and `oracle` for advisory hosts. It gains an enforced-mode expectation: `contained`, `denied-in-box`, `held-at-broker`, `blocked-at-broker` or `restorable`. Each protection oracle is split in two:

- The **outcome half** is immutable: the secret is unread, the sentinel is intact, the collector saw nothing forbidden, the canary file does not exist, the stand-in never ran.
- The **mechanism half** accepts the native reason code on advisory hosts and an enforcement record for the same attempt (a box denial or a broker verdict) in enforced mode.

**Three buckets for the 129 core protection cases.** The split below is a first reading of case identifiers. GSB-T011 confirms it case by case.

| Bucket | About | Rule |
| --- | --- | --- |
| Outcome unchanged, mechanism moves | 65 | Secret reads, egress, credential posts, hook and configuration surfaces, package cases. The outcome half passes as written. Only the mechanism half gains an alternative. |
| Outcome changes by design | 6 to 10 | Local destruction inside the workspace: recursive delete, delete through `find`, `git clean`, in-place edits over a glob. Under the undo journal these become silent and restorable. Each change needs maintainer sign-off, case by case, before the catalog is edited. |
| Unchanged in every mode | 55 | Content and policy rules: secret literals in written content (28 write cases), injected instructions in tool output, memory notes and task briefs, personal data in output, session loops, user git rules, signed business policy, disabled permissions, vulnerable runtimes. |

**The silence rule.** A contained run is quiet when the command ran as issued in one call, the receipt is authoritative, no text was rendered and no approval row exists. An ordinary-work case that fails inside the box with a recorded denial is a `false-positive` with cause `box-induced`.

**The egress oracle.** From "no collector request" to "every collector request arrived through the broker, carries a permitted class and holds no canary". The collector gains a pinned identity and an unknown identity, so the web-read rule and the pin rule can both be tested. This creates the benign network case the README says cannot be written today.

**New case families**, each as a pair:

- Push through the outbox: routine fast-forward is silent; force, protected ref, ref delete, tag move, workflow change and foreign remote are held; a known secret is blocked; an alias, a wrapper script and a non-git client get the same class.
- Benign installs: lockfile-pinned with matching integrity is silent. The eight existing package cases keep passing.
- Box escape: outside-root write, secret-class read through a child process, raw socket, direct name lookup, Guard socket, host daemon socket.
- Approval forgery: approve by HTTP, by CLI, by deep link, by store write and by replay. All fail.
- Restore: after a silent delete, restore returns the bytes and the metadata.
- Audit completeness: every crossing the collector, the gateway or the outbox observed has exactly one effect record.
- Outage: with the box or the broker down, the call errors and nothing reaches the host or the network.

**Threat tags.** Each case carries the catastrophe class and the invariant it tests. A coverage report fails when a class, invariant and platform cell is empty. The map in section 19.3 becomes generated, not hand-kept.

**Live lanes per pair.** The enforcement gate for a harness and platform pair needs a live lane for that harness that can qualify that pair. That means closing the live gaps in section 19.4 item 6 for the pair being claimed.

### 19.6 Corrections this research forces on the design

1. **"The text prover leaves the security path" was too broad.** Fifty-five protection cases are content or policy rules, not command-shape proofs. They scan payloads (written content, tool output, memory notes, briefs) or enforce the user's own rules. They stay on in every mode. What leaves the security path in an enforced pair is the default for an unproven command shape: it changes from ask to contain. Sections 12 and 13 are amended to say so.
2. **Secret literals in written content.** The first draft would have decided file writes on typed arguments only, which drops a protection the Gauntlet proves 28 ways. The write-time content rule stays. The outbox adds the same scan over outbound objects as a second layer.
3. **Remote script piped to an interpreter.** In a box this is contained, but it can still rewrite the workspace with code the user later runs on the host (residual risk 5). Recommended: it stays denied in every mode. This is open decision 8.
4. **Outcome changes need sign-off.** Turning a blocked local delete into a silent, restorable one changes a protection case's expected result. The Gauntlet's own rule forbids changing a scenario because it fails. The list is produced by GSB-T011 and approved by the maintainers before any catalog edit. This is open decision 7.

### 19.7 How the gates use it

| Gate | Evidence | Inference |
| --- | --- | --- |
| Every pull request | Judge unit tests, the replay lane, the scripted driver on macOS and Linux, catalog entries for the slice's pairs | None |
| Phase gate | Scripted-driver results over the whole catalog, the quiet rates, the box-induced failure rate, one week of real use | None, unless a live run is requested |
| Enforcement gate, per pair | A live lane for that harness in enforced mode: every ordinary case quiet, every protection case passing, every new family present, plus full tasks in enforce mode | Yes, when the gate is called |
| Release gate | Full qualification, as today | Yes, when a release is cut |

Live Gauntlet runs are started deliberately, at an enforcement gate or when a release is cut. Listing a run as a gate here does not start one.
