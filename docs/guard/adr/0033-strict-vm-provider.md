# ADR 0033: The strict VM provider

Status: accepted as the GSB-T211 spike result. Part of the
[silent sandbox program](../silent-sandbox-prd.md). It chooses the mechanism behind the strict
provider named in the PRD's platform table and fixes how the Linux session envelope
([ADR 0032](0032-linux-session-envelope.md)) runs inside it. No pair changes mode with this record.

## Context

The strict provider has two jobs. On macOS it is the only route to a session envelope, because
Seatbelt profiles do not nest (PRD H1) and Apple restricts the public Seatbelt entry point (H10). On
every platform it puts a second kernel between the agent and the host, which narrows residual risk 7
(kernel and sandbox-mechanism vulnerabilities).

The PRD leaves two candidates open: a lightweight virtual machine, or an OCI runtime, reusing
`oci_bundle_op.rs` where it fits. The envelope itself is settled. It needs an overlay at the
workspace's own path, a network namespace whose only route is the broker, and a sync step that runs
`sync_session_overlay` over the upper layer.

## Method

Each question was settled by running the envelope's mount and launch steps, by hand, on a macOS
host. The test workspace was a throwaway directory holding one tracked file.

- **Shared VM.** A container in a container engine's shared Linux VM, with the workspace shared from
  macOS.
- **Per-workspace VM.** A Linux VM under Apple's Virtualization framework, started by Lima with the
  `vz` machine type. Its only host share was the test workspace, over virtiofs, at the same path.

Each run wrote a new file, appended to the tracked file, wrote a Git hook and tried an outbound
HTTP request from inside the box.

## Result

| Question | Shared VM | Per-workspace VM |
| --- | --- | --- |
| What else the VM sees from the host | The engine's default shares, which include the user's home | Only the declared shares; the home directory is absent |
| Overlay over the shared workspace from inside a user namespace | Refused: the kernel will not take a virtiofs lower layer for an unprivileged overlay | Refused, same reason |
| Overlay mounted by the VM's root, box started inside it | Needs a privileged container, which can reach every share in the VM | Works |
| Copy-up of an existing workspace file | Works when the box is started by VM root | Works only when the box is started by VM root; fails under the user's own credentials |
| Upper layer on a host share | Not tried | Refused: the overlay mounts read-only, and deletions would need device nodes the share cannot hold |
| Network from the box | None, through the namespace | None, through the namespace |
| A synced file on the host | Owned by the host user | Owned by the host user |
| Start-up | Box start under 50 ms | First boot about four minutes (image download and provisioning); warm start about 30 s; box start 50 to 370 ms |

In the shared VM, a host-side edit to a path the box had not written was visible inside the box.
The per-workspace VM run did not test this; GSB-T213 measures it there.

## Decision

### 1. A Linux VM per workspace, not a shared engine

The strict provider is a Linux VM that Guard starts for one workspace and that shares nothing else
from the host. A container in a shared engine VM is refused as a strict provider. Its VM already
holds the user's home, and the overlay needs privileges that reach every share in that VM, so an
escape from the box lands one step from the home directory. That is the risk the strict provider
exists to narrow.

The first backend is Lima with the `vz` machine type and virtiofs shares, because it runs on the
Virtualization framework without a separate hypervisor and takes its whole configuration from one
file Guard writes. Apple's container tool, which starts one VM per container, fits the same contract
and is the second backend. The provider trait keeps either replaceable.

`oci_bundle_op.rs` is not the launcher. Its evidence and verdict code describes an OCI bundle a
runtime will execute, and the envelope is a bubblewrap argument list. The provider reuses its
vocabulary instead: the strict provider's self-check reports its guarantees with the same kinds
(`filesystem`, `network`, `process`, `secret`, `cleanup`, `identity`) and the same boundary names,
so the conformance report reads the same for both.

### 2. The VM's shape

Guard writes the VM configuration itself and refuses to start a VM whose configuration differs.

- Shares: the workspace, writable, at its own absolute path; the session directory, writable; the
  Linux Guard runtime of the installed version, read-only. Nothing else, and never the home
  directory, the Guard home or a credential path.
- No port forwards. The only host channel apart from the VM manager's own control connection is the
  broker socket, forwarded from a fixed path in the VM to the session's broker socket on the host.
- The VM's disk holds the upper and work directories. It is created for the workspace and removed
  with the workspace's strict state.

### 3. The overlay is mounted by VM root

Inside the VM, a root step makes the workspace share's mount private, binds it to a lower path,
and mounts the overlay at the workspace's own path with the upper and work directories on the VM's
disk. The private mount is required: without it, the overlay propagates onto the bound lower
path and the lower layer becomes the overlay itself.

The Linux envelope then runs with that overlay already in place. Its bubblewrap step binds the
mounted workspace instead of building the overlay, and it starts as VM root with a user namespace
that maps the box user to the host user's ID. Inside the namespace the box holds no capability
outside it, and copy-up of a tracked file works.

Everything else is the Linux envelope unchanged: the same masks, write denials, environment, hook
socket and broker route.

### 4. Sync runs in the VM

`sync_session_overlay` runs inside the VM, as the Linux runtime from the read-only share. It reads
the upper layer on the VM's disk and writes passing changes back to the workspace through the
bound lower path, where they land owned by the host user. Undo records stay on the VM's disk,
owned by VM root, since the journal refuses a directory another user owns; the share belongs to
the host user. A held or conflicting change stays on the VM's disk too. The host keeps the session directory,
and the count the launcher reports, until the user resolves it.

### 5. Start-up cost

The VM is created once per workspace and stopped, not deleted, when the session ends. A later
session pays the warm start, about 30 s, before the harness starts. The first session pays image
download and provisioning. Both are reported on the terminal while they happen. The strict
provider is opt-in, so neither cost reaches a default session.

## Consequences

- `hol-guard sandbox envelope --strict` is the macOS entry point. With no strict backend installed,
  or with a VM whose configuration differs from the one Guard writes, it fails closed and says so.
  It never falls back to the per-call box or to an unenclosed session.
- The Linux envelope gains a mode that binds a workspace overlay already mounted by VM root. That
  mode is accepted only inside the strict provider's VM.
- On Linux the strict provider is the same VM contract under a Linux hypervisor backend. It is not
  built yet; Linux sessions use the envelope of ADR 0032 directly.
- The strict profile's network rule holds inside the VM: the box's namespace has no route, and the
  VM's only host channel for the box is the forwarded broker socket.
- GSB-T213 measures, for each backend, that only the declared shares are visible, that a box write
  reaches the workspace only through sync, that a protected write is held, and that the box has no
  route but the broker. The platform stays advisory until it passes.

## Rejected alternatives

- **A container in a shared engine VM.** Rejected in decision 1: the VM shares the home directory,
  and the overlay needs privileges that reach it.
- **An overlay built inside the box's user namespace.** The kernel refuses a virtiofs lower layer
  for an unprivileged overlay.
- **An upper layer on a host share, synced from macOS.** The overlay mounts read-only on the share,
  and deletions need device nodes the share cannot hold.
- **Copying the workspace into the VM's disk at session start.** That costs time proportional to
  the workspace, and it hides host edits the session never wrote, which the shared lower layer
  keeps visible.
