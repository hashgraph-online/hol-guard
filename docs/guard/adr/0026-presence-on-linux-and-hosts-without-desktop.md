# ADR 0026: Presence on Linux desktops and on hosts without Guard Desktop

Status: proposed. Answers GSB-T126 of the [silent sandbox program](../silent-sandbox-prd.md)
(section 9.5). The live spike on Linux is outstanding; see [What is still open](#what-is-still-open).

## Context

A held effect (a force push, a publish, a production write) is released only with proof that a
person is present, on a path the box cannot reach. The resident verifies that proof and Guard
Desktop collects it, as [ADR 0003](0003-desktop-shell-and-tray-ownership.md) assigns.

The resident side is platform-neutral and already landed:

- A **device** is an ECDSA P-256 public key pinned in the store (`guard_presence_devices`). The
  private half never reaches the resident, a box or an agent.
- A **challenge** names one request, one purpose and one subject (the effect digest for Allow once,
  the effect key for Always allow), carries a nonce and lives for five minutes.
- An **assertion** is accepted only when a pinned, unrevoked device signed an open challenge for
  that same request, purpose and subject. Accepting it spends the challenge in the transaction that
  saves the answer, so a replayed assertion finds nothing to answer.
- The first device is pinned behind the approval gate. Every later device needs an assertion from a
  device already pinned, signed for the new key.

What differs per platform is only **where the private key lives and what unlocks it**. On macOS,
Guard Desktop is to keep the key in the Secure Enclave with an access control that requires Touch ID
or the login password, and on Windows behind Windows Hello. This ADR covers the two cases those leave:
a Linux desktop, and a host where no Desktop runs at all (a server, a remote development machine,
a CI runner).

The requirement in both cases is the same:

1. The signing key is unusable to code running as the user without a step the person performs.
2. That step happens on a surface a box cannot draw, script or read.
3. The resident does not change: it verifies the same assertion against the same pinned key.

## Decision

### Linux desktops: Desktop key, unlocked through polkit

Guard Desktop on Linux generates the device key itself and stores it encrypted at rest, with the
wrapping key held by the session keyring (Secret Service). Before each signature, Desktop asks
polkit to authorize a Guard-specific action whose policy is `auth_self` with no retained
authorization (`auth_self`, never `auth_self_keep`). The session's polkit authentication agent
draws the password or fingerprint prompt (fprintd plugs in through PAM), outside Desktop's own
window and outside any box.

- The box cannot reach the session bus. A contained run has no D-Bus socket mounted, so it can
  neither call polkit nor read the keyring, and the control sockets are already unreachable
  (GSB-T121).
- A host process running as the user can call polkit, but each call produces a prompt the person
  must answer; nothing is cached between signatures.
- When no polkit agent is running (a bare window manager), Desktop shows that presence is
  unavailable. Held effects stay held; nothing falls back to the approval gate password alone.

This is weaker than a hardware-bound key: code running as the user outside the box could read the
encrypted key and wait for the keyring to be unlocked. That attacker is outside the box and out of
scope for the program (threat C7 names malware outside the box as out of scope). Where a TPM 2.0 is
present, a later change can seal the wrapping key to it; the resident needs no change for that.

### Hosts without Desktop: a paired device

A host with no Desktop pins a **paired device**: a phone, or another computer running Guard
Desktop, whose own platform protects the key (Secure Enclave, Android StrongBox or TEE, Windows
Hello, or the Linux path above). The host's resident never holds the private key.

- **Pairing** runs on the host, outside any box: `hol-guard presence pair` prints a one-time code
  and a short confirmation phrase. The paired device enters the code, shows the phrase and its own
  key fingerprint, and the person confirms that both screens match. The host pins the key through
  the same enrollment route as any device: the first one behind the approval gate, later ones with
  an assertion from a device already pinned. The command refuses to run from a box or an agent
  context, as the legacy approve command does today.
- **Answering** a held review: the resident publishes the challenge to the paired device through
  the cloud relay, the person reviews the preview on the device and confirms with the device's own
  biometrics or passcode, and the signed assertion travels back the same way. The relay carries a
  request id, a preview and a challenge in one direction and an assertion in the other. It holds no
  key, and a relay that forges, replays or reorders messages produces nothing the resident accepts:
  the signature is checked against the pinned key and the challenge is single-use.
- **Fully unattended hosts** (CI runners, scheduled jobs) have no person to ask. They use only what
  GSB-T125 allows: a mission grant issued ahead of time by a present person, or a signed
  organization policy rule over a relaxable class that names its target digests. Anything else that
  is held is denied, and the audit record names the grant or rule that released an effect.

### What does not change

- Every review still offers Allow once and Always allow ([approval invariant](../approval-invariant.md)).
  Allow once binds the effect digest and Always allow the effect key, on every platform.
- No route releases a held class without an assertion. A host with no pinned device cannot answer
  a held review at all.
- Agent-visible text carries a request id only once a device is pinned (GSB-T120).

## Alternatives considered

| Alternative | Why not |
| --- | --- |
| The approval gate password alone on Linux and headless hosts | Typed into the same terminal or browser session the agent drives; no proof the person is present at the moment of release. |
| `sudo` or `pkexec` as the presence step | Caches credentials by default, and a box-adjacent process can ride an open cache. `auth_self` without retention gives one prompt per release. |
| A TOTP code typed into the approval center | Shared secret on the host; the code passes through a surface the agent can read and replay inside the window. |
| WebAuthn in the local approval center | The page is served from the resident to a browser the agent may control; ties presence to a browser profile instead of a device the resident pins. Kept as an option for the paired-device client, not for the host. |
| Releasing through the relay without a device signature | Moves the trust to the relay operator. The design requires the resident to verify a key it pinned. |

## What is still open

- **Linux spike.** Not yet run. It must show, on a current GNOME and KDE session and one bare window
  manager: the polkit action prompts on every signature with `auth_self`; a contained run cannot
  reach the session bus or the keyring; fprintd works through the same prompt; and Desktop reports
  presence as unavailable when no agent is running. Results go into this ADR before it is accepted.
- **Paired-device client.** The pairing command, the relay message shapes and the mobile client are
  not built. The resident's enrollment and verification routes they use are.
- **TPM sealing** of the Linux wrapping key, as a hardening step with no resident change.

## Consequences

- One verifier for every platform: the resident's assertion check does not branch on where the key
  lives.
- Linux presence depends on a running polkit agent. Hosts without one need a paired device.
- Headless and remote hosts can release held effects only through a paired device, a mission grant
  or a signed policy rule; there is no password-only path.
