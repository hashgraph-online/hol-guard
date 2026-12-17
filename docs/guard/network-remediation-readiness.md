# Network isolation remediation readiness

This document is the public, evidence-bounded closure record for the HOL Guard 3.0 network-isolation proof tasks REM-121 through REM-139.

## Evidence metadata

- **Data as of:** 2026-08-25.
- **Assurance level:** Source, contract, test, packaging, and reachability validation. This is not a live installed selective-egress or independent-observer attestation.
- **Primary limitations:** No signed installed Linux selective-egress provider, privileged live matrix, or synchronized Guard Cloud network-control path is production-reachable.

## Current verdict

**Not ready for an enforcement claim or release action.**

The release branch contains useful network policy, destination correlation, containment, provider, artifact, and recovery reference implementations. The capability reachability manifest correctly advertises no production-ready network capability. This proof work preserves that boundary and converts the final checklist into a machine-validated record instead of inferring completion from source presence or unit tests.

No release, deployment, promotion, branch deletion, managed-policy activation, or general-availability action is authorized by this work.

## Proven in this slice

- REM-121 through REM-139 are represented exactly once in a checked-in machine-readable proof record.
- Each task is bound to a task-specific evidence contract; unrelated existing files cannot substitute for the declared proof.
- Existing bypass, exfiltration, harness, benign-workflow, approval, recovery, provider, privacy, performance, and supply-chain coverage is linked to the task that it supports.
- Incomplete interface-level or installed-provider evidence remains explicitly partial or blocked.
- The proof validator invokes the authoritative capability reachability contract and refuses a ready verdict while any required task is incomplete or no advertised production capability exists.
- Raw domain storage remains disabled, and the closure report contains only bounded state and task identifiers.
- Private planning artifacts are rejected by repository-path hygiene checks.
- The public capability manifest remains the authority for advertised reachability.

## Open release blockers

1. No signed, installed Linux selective-egress provider is reachable through the public Guard runtime.
2. No live privileged matrix proves complete process-tree attachment, IPv4 and IPv6 TCP enforcement, controlled DNS and UDP behavior, independent observation, repair, and cleanup.
3. gVisor, container, and Kubernetes implementations remain reference or directly callable paths rather than one installed production workload path.
4. The synchronized Guard Cloud network-policy, assignment, application, observer, incident, emergency-deny, and simulation path is not proven.
5. Final synchronized review closure must be recorded on both proof pull requests.

## Contained runs and the egress broker

Status as of 2026-12-14. The Silent Sandbox egress broker (`rust/crates/guard-egress-broker`) adds one mediated route out of a contained run. It does not close any blocker above: it covers contained commands on one machine, not the installed selective-egress provider, the privileged matrix or the Cloud path.

The broker is off by default and turned on per harness in a host-local gate file. With it off, a contained run has no network at all, as before. With it on:

- **One route.** The resident opens a session per harness, agent session and workspace, and the box gets that session's proxy URL and trust bundle through its environment only. On macOS the box profile allows exactly the broker's loopback port. On Linux the box has its own network namespace; a relay inside it carries the proxy port over a private socket to the broker. Before each run, Guard checks the composed profile or argument list and refuses the launch if it grants any other network.
- **Pinned hosts tunnel.** Pins come from the repository's remotes, the project's registry configuration, the harness's provider hosts and the read-host catalog. They are derived host-side when the session opens, so a remote the box rewrites later does not change them. A repository remote is never a raw tunnel: the broker terminates TLS on port 443 of a remote's host and refuses every other port as a held effect, so a push always reaches the git outbox. With nothing lent for that host, clone and fetch go upstream without a credential and any other request is judged like a read of an unknown host. A box that holds a leased workspace secret gets no raw tunnel to any remote pinned host either: port 443 is terminated so the known-secret filter reads each request, and every other port is refused. A pinned loopback service stays a tunnel. The repository's remotes include the large-file storage URL set by `lfs.url` or a remote's `lfsurl`. A submodule someone initialized with `git submodule init` is pinned apart from the remotes, because the repository proposed its URL in `.gitmodules`. A fetch sends a request body the box writes, so with nothing lent for that host it keeps the unknown-host rule (reads only in the standard profile, refused in the strict one), and the outbox never pushes to it. Only a credential the person's own configuration holds for that host puts it under the git rule. Remotes and initialized submodules are each capped at 128 entries, so many submodules cannot push a remote out. A submodule that only `.gitmodules` names is not pinned at all. Values are read the way Git reads them, quotes and trailing comments included. A large-file storage batch request passes only when every object in it is a download.
- **Unknown hosts.** The standard profile allows a bounded `GET` or `HEAD` with no body, through a box-local certificate authority, against a per-session byte budget. The strict profile refuses them. Name lookups happen in the broker, and an answer that points at a private or local address is refused.
- **Loopback.** A box reaches its own listeners and the development ports the user pinned. Guard's daemon ports, and the broker's own port, are always refused.
- **Credentials stay on the host.** The box never receives a credential: the box environment drops every credential-bearing variable, and the box profile reaches no credential file, keychain, credential cache or agent socket. Git credential lending is off unless the gate lists `git-https` in `credentials`. With it on, the resident asks the user's own Git credential helpers for the HTTPS hosts of the workspace's remotes when the session opens. It runs the system Git outside any repository, with prompts off and a short deadline, and never when the home folder lies inside the workspace. A lent credential is used only on port 443 of a pinned host, and only for the clone and fetch requests of Git's smart HTTP protocol: the broker adds it to the upstream request itself. A push to the same host goes through the git outbox below. Any other request to that host is forwarded without the credential. The broker refuses any request from the box that carries a lent credential, raw or in hex, percent or base64 form, in its headers or, on the credential route, its body. A lending session is opened again once it is an hour old, so a revoked credential stops being lent to new runs. Git over SSH: the box reads no private key and reaches no SSH agent, and has no SSH route out. With `git-https` on, an SSH remote of the `git` user on a pinned host (`git@host:path` or `ssh://git@host/path`) becomes the host's HTTPS address in the box's own Git configuration, so a fetch reaches the broker and the credential the user's helper holds for that host, and a push goes through the git outbox like any other. Code-host API lending is off unless the gate lists `code-host-api`. With it on, and a workspace remote on `github.com`, the resident asks the same helpers for the `github.com` credential and the broker pins `api.github.com`. The box's `GH_TOKEN` and `GITHUB_TOKEN` hold a fixed placeholder, so the vendor CLI runs unmodified and sends requests the broker can judge. On the API host the broker drops every credential header the box sends and checks each request against the code-host policy for the remote's repositories. It adds the lent token only to identity reads, reads of those repositories, opening or editing a pull request, comments, and the GraphQL operations the policy allows. Any other write, including merge, release, settings, secrets, webhooks, collaborators, visibility, delete and any write to another repository, is refused as a held effect. A read the policy does not cover is forwarded without the token. The broker learns a repository's node id from a read of that repository, so a later GraphQL write that names the node is judged against it. Package registry lending is off unless the gate lists `package-registry`. With it on, the resident reads npm `//host/path/:_authToken=` lines from the user's own `.npmrc` in the home folder, never a workspace file, for registries the workspace or home configuration pins over HTTPS on the default port. A value that names an environment variable is skipped, and a host whose registries would need different tokens lends none. The box's environment sets a fixed placeholder under each lent registry's npm key, which npm prefers to the file, and the broker drops every credential header the box sends to that host. It adds the token only to `GET` and `HEAD` reads of package documents and tarballs under the path the token is configured for. npm's audit `POST` and reads of the registry's own account and token endpoints go on without it. Every other request to the host, including publish, unpublish, dist-tag, owner, access, login and token changes, is refused as a held effect. A registry with no token keeps its plain tunnel: the box holds no credential for it, so a publish there cannot authenticate. Only npm tokens are lent; pip index passwords and other registry credentials are not.
- **Pushes go through the git outbox.** The broker runs a git outbox whenever the host has a system Git that no other user can replace. Each workspace remote is pinned when the session opens: an HTTPS remote on the default port, an SSH remote of the `git` user on a host the box's Git reaches over HTTPS, and a local bare or working repository outside the workspace, up to 32. The box's own Git configuration names a local remote by the outbox's reserved host name, so the box reaches it only through the broker; the sandbox still denies a direct write. A push lands first in a private staging repository per remote under the Guard home, where the broker reads the ref updates and the objects they bring, then gives the push one class. A fast-forward of a branch that is not protected, that changes no workflow definition, carries no credential file and no secret literal, is routine: the broker replays it to the remote, with the lent credential for an HTTPS remote, and returns the remote's own answer. A force push, a push to a protected branch, a branch delete, a tag create or move, a workflow change, a push to a remote no pin names, and a push carrying a credential file or a secret literal are held: the box's Git reports the push as held by Guard with its class and a short effect id, and the remote does not move. A retry of the same push is answered from the stored result. A push carrying a credential the session lends is blocked and never queued. Protected branches are the gate's `protected_refs` patterns plus, on `github.com`, the remote's own branch protection when the lent credential can read it. When the remote does not answer the push advertisement, or the broker cannot read the push, the push is refused as a held effect and nothing is queued. Completing a held push after the user allows it, and large-file storage, are not wired yet. Staging is removed when the session closes and cleared when the resident starts.
- **Failure is no network.** If the gate is unreadable, the resident is down or late, or the broker stops, the box gets a network error. No failure falls back to direct egress.
- **Box self-check.** The first brokered run of each agent session in a workspace first runs a probe in the same box, with the same proxy settings, modeled on the full-task isolation proof. A direct connection to a public address (IPv4 and IPv6) must be refused at once, not time out. A connection to a listener Guard opens on the host's loopback for the check must be refused, and that listener must take no connection. The broker must refuse a tunnel to a raw address and a request body to an unknown host, the shape of an upload to an unlisted index. Every probe answers without leaving the machine. Guard judges the observations outside the box and records the result under `egress-broker/self-check/` in the Guard home, one file per session under a digest name. The record carries the harness, the time and each probe's expected and observed result, with no path, session identifier or proxy credential. A passed check is not repeated for the session. A failed or incomplete check takes the run off the broker, so it runs with no network, and the next run checks again. An approved `loopback-network` grant exempts only the host-loopback probe. The last probe proves the placeholder exchange: each egress session binds a random placeholder to a reserved self-check host the broker answers itself, never upstream. The probe sends the placeholder there, and the broker answers `204` only when the exchange swapped it for its value and `409` otherwise; it never echoes the value, and a tunnel to that host is refused. A session with no placeholder fails the check.

Known limit: macOS Seatbelt cannot reliably deny one port after a `localhost:*` allow; some ports still connect. A user-approved `loopback-network` workspace grant therefore reaches the Guard daemon's port from inside the box, as it did before the broker. Guard refuses the daemon's ports at the broker, not in the profile, and the grant stays a reviewed, user-approved choice.

## Verification

Run the bounded proof validator:

```bash
python scripts/guard_network_remediation_proof.py
```

A release gate must additionally use `--require-ready`. That command is expected to fail until every blocker is closed with installed behavioral evidence:

```bash
python scripts/guard_network_remediation_proof.py --require-ready
```

Focused proof tests:

```bash
uv run --no-sync pytest -q tests/test_guard_network_remediation_proof.py tests/test_guard_network_capability_reachability.py
```

The synchronized Cloud repository carries a peer proof record for its own policy and fleet-truth boundary. Neither repository may infer the other repository's achieved state from requested policy, static schema, object presence, or self-report.
