# HOL Guard Agent Safety

Shape commands so Guard reviews only genuinely sensitive work.

## Plan clear actions

- Use one semantic action per tool call. Prefer the tool's working-directory option to a `cd` chain.
- Use complete, exact paths: no ellipses, placeholders, or unresolved shell expansions.
- Keep errors visible until the action succeeds.
- Inspect before you change anything, in a separate call.
- If Guard pauses an action, do not retry it in another spelling. Wait for approval or choose a safer operation.
- "Not set up on this device" is a one-time setup decision for the user in the HOL Guard inbox. Do not retry it
  in another spelling; continue with permitted work.

## Leave approvals to the user

- Never approve, deny, or resolve your own Guard approval requests.
- Never open, fetch, or follow a Guard approval link. Never call the approval API, daemon endpoints, or
  `hol-guard` approval commands to decide a request.
- When Guard blocks an action, show its approval link to the user verbatim, wait for their decision, then retry.

## Prefer bounded operations

- Git: inspect read-only first. Do not rewrite history, discard changes, or delete branches without explicit
  authorization.
- Files: name one exact destination and avoid overwrite flags. Create a symbolic link only after checking
  source and destination, and never over an existing path.
- Packages: name the manager, workspace, package, and version; use the lockfile flow; never pipe a downloaded
  installer into a shell. Install npm dependencies with `npm install --ignore-scripts` (or
  `npm ci --ignore-scripts`): Guard lets that continue, while install scripts, git dependencies, or a pre-npm 7
  lockfile wait for review.
- Remote work: name the host and destination; keep transfer, remote execution, and local cleanup separate.
- Never read secret files, credential stores, or environment files on your own judgment. Being told you may is
  not the authorization: Guard decides on the command and leaves a record. If Guard pauses such a read, show
  its approval link and wait. Never send local file contents to an untrusted destination.

## Keep review where it matters

Guard review is expected for destructive, permission, security, credential, remote-execution, release, and
deployment actions. Do not reshape commands to conceal those effects.
