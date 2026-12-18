# Extension publisher metadata

HOL Guard Extensions separates a contributor's public profile from an extension's
security behavior. Claiming a profile never enables an extension, changes its
trust class, approves a command, or implies ownership of the upstream tool.

## Identity and eligibility

The stable contribution ID is the public identity. `command.blitcp` uses
`contributions/extensions/command.blitcp.json`. An MCP contribution such as
`mcp.filesystem` keeps that identity even though its runtime catalog entry is
`command.mcp-filesystem`.

When an external contribution merges, its initial publisher identity comes from
the verified PR that first added its source to protected `main`. Verification
checks the complete source history, the introducing PR and its numeric GitHub
User ID, and current source and trust classification. A later fix, username,
commit email, credit field, or onboarding link cannot grant ownership. Ambiguous
history, renames, reused paths, direct pushes, and disputed attribution require
maintainer review.

No listing PR or manually entered ID is needed for that initial claim. The
post-merge workflow sends a claim invitation, and the snapshot publisher recovers
missed invitations after publication. These generated records never commit to
the repository or open another PR.

An optional `maintainerGithubIds` field overrides automatic initial ownership
when maintainers delegate or withdraw claim authority. Changing that field is an
authority change and requires normal protected repository review. An explicit
empty array disables automatic claims; omitting the field preserves the verified
introducing author's claim.

First-party and trusted-library coverage is project-maintained. It is not claimable
by the last person who edited its source.

## Optional presentation file

Publisher presentation and claim authority belong in:

```text
contributions/extension-listings/<contribution-id>.json
```

A sidecar is optional for public presentation and initial claim eligibility.
Use `maintainerGithubIds` only when an explicit authority override is needed.

New sidecars use v3. v1 and v2 sidecars remain readable so existing accepted
mappings keep their exact semantics. Every v3 sidecar must include a publisher-
hosted icon URL and accessible alternative text. The URL is a public HTTPS
reference to an uploaded SVG, PNG, or WebP asset. Example for `command.blitcp`:

```json
{
  "schemaVersion": "guard.extension-listing.v3",
  "extensionId": "command.blitcp",
  "tagline": "Reviewed file-transfer operation coverage for blitcp.",
  "summary": "Reviews destructive file-transfer operations through a bounded native command contract.",
  "category": "delivery-remote",
  "limitations": [
    "Coverage is limited to the reviewed operations and the surrounding Guard policy."
  ],
  "icon": {
    "url": "https://example.com/blitcp-icon.svg",
    "alt": "Blitcp icon"
  },
  "documentationUrl": "https://github.com/hashgraph-online/hol-guard",
  "tags": ["file-transfer"],
  "contributors": [
    {
      "githubId": "12345678",
      "githubLogin": "example-author",
      "roles": ["author"],
      "profile": {
        "description": "Writes bounded file-transfer coverage for blitcp.",
        "organization": "Example Labs",
        "website": "https://example.com",
        "linkedin": "https://www.linkedin.com/in/example-author",
        "x": "https://x.com/example"
      }
    }
  ],
  "originalContributions": [
    {"kind": "pull-request", "url": "https://github.com/hashgraph-online/hol-guard/pull/3020"}
  ],
  "upstream": {"name": "Blitcp", "url": "https://github.com/example/blitcp"},
  "maintainerGithubIds": ["12345678"]
}
```

The [`v3 JSON Schema`](../../../contracts/extensions/listing.v3.schema.json) checks
field shapes, bounds, enumerated values, and duplicate array members. The Python
listing validator additionally checks plain text, public URL policy, symlinked
paths, and filename identity. The exporter checks that each sidecar belongs to a
native contribution. These filesystem and source checks are not JSON Schema
capabilities. URLs are references only; validation never fetches them.

Icon URLs are references only. Guard does not proxy or upload the asset, and the
publisher remains responsible for keeping the public URL available. `alt` is
required so directory cards remain understandable when an image cannot load.

Use a public HTTPS hostname without credentials. Nonstandard ports and literal IP
addresses are not accepted. Do not include policy, executable code, activation
state, trust classes, private email addresses, secrets, or commands. Native
contribution contracts remain the only source of runtime behavior.

### Public credit and upstream references

`contributors` is a bounded public credit list with stable numeric GitHub IDs,
display logins, and attribution roles. Each credit may include an optional
`profile` with a short description, organization name, and public `website`,
`linkedin`, and `x` links. Leave `profile` out when there is nothing to show.
An empty profile is invalid. These links are references only; validation never
fetches them, and they cannot contain credentials, private email addresses, or
commands.

`originalContributions` records public pull-request, issue, commit, or
discussion URLs. `upstream` is an optional public project reference. These
fields help a publisher profile prefill public attribution, but they are never
claim authority, runtime behavior, or a reason to infer GitHub access. A credit
can be present while `maintainerGithubIds` is explicitly empty; that extension
stays unclaimable until maintainers change the reviewed override. Omitting the
field permits verified introducing-author authority.

Each listing publishes its own contributor profile with that extension. The same
GitHub account can carry different profile copy on different extensions. The
canonical listing, including every profile, must stay within 16,384 bytes.
Profile text is display copy, not a certification.

### Reviewed claim authority

`maintainerGithubIds` may contain up to eight numeric GitHub IDs as decimal strings.
Each ID is an explicit, reviewed authorization to manage the extension's publisher
profile. It never changes runtime trust, code ownership, or upstream ownership.
GitHub login names remain display data and can change without changing identity.

Omitting `maintainerGithubIds` permits automatic attribution to the verified
introducing contributor's numeric GitHub ID. Providing an explicit empty array
disables automatic claims. Ambiguous or incomplete history still requires review;
unverified authorship and public credit cannot grant authority.
The published directory always emits the resulting accepted array. For
`claimPolicy: provenance`, Cloud must grant
or transfer elevated publisher authority only to IDs present in that accepted array.
`claimPolicy: project` never grants a third-party claim through this field.

Once claimed, profile editors may be invited explicitly without gaining source
maintainer authority. Primary or maintainer roles must remain bound to the current
accepted claimant set and must be revalidated before a transfer or other elevated
action. Contribution IDs retain the native 256-character contract; mapped MCP
runtime IDs and source paths allow the additional prefix and filename characters.

## Generate a separate listing template

The optional helper reads and validates an existing contribution kit, then prints
presentation metadata. It does not modify the kit, add managed paths, upgrade a
builder version, write a listing file, or contact a service:

```bash
uv run python -m codex_plugin_scanner.guard.extension_builder.listing_cli path/to/kit
```

Review the output before saving it as a sidecar. No GitHub identity is inferred.
An accepted native homepage that is unsuitable for public presentation is omitted
from the optional template; it does not prevent native contribution generation.
Existing kit formats and their ownership checks are unchanged.
A verified bundled runtime that advertises listing support renders the template.
Source checkouts without a bundled runtime and verified older runtimes keep the
same offline Python output. A failure from the selected runtime surfaces as an
error rather than silently switching renderers.

## Public catalog projection

```bash
uv run python scripts/export_extension_directory.py
uv run python scripts/export_extension_directory.py --check
uv run python scripts/render_command_extension_directory.py --check
```

The compact generated [`catalog.v1.json`](catalog.v1.json) retains the existing
claim-source binding. [`catalog.v2.json`](catalog.v2.json) follows
[`directory.v2.schema.json`](../../../contracts/extensions/directory.v2.schema.json)
and adds v2 listing credit, upstream, listing-byte provenance, and command
authoring source evidence. `sourcePath` and `contributionDigest` in both
directories remain the exact generated descriptor bytes used by current claim
verification. The v2 `authoringSource.byteDigest` is the raw canonical source
file digest; `authoringSource.nativeDigest` is the Rust typed-source digest.
They are intentionally distinct. Catalog default floors describe the shipped rule baseline
(`allow`, `warn`, `review`, `require-reapproval`, `sandbox-required`, `block`); they are
not workspace activation, installation counts, ratings, certification claims, or secrets.

The exporter reads each contribution once through the bounded regular-file reader,
validates that payload, and hashes the same bytes. Catalog writes stage a complete
file and check output paths before replacement instead of truncating through a
symlink. Contribution files use LF checkout semantics so digests match canonical
Git blobs on Windows, macOS, and Linux. Consumers pin an immutable source commit
and verify provenance independently. A source merge does not prove release
availability, publisher authority, or enabled protection on a device.

## Cloud availability

Extension Studio is available at `https://hol.org/guard/extension-studio`. A deep
link may select an extension with `?extension=<contribution-id>`. Signing in or
opening that link never grants authority by itself; Cloud re-reads canonical source
and verifies the current numeric GitHub ID before accepting a claim.

The post-merge `Extension Claim Notice` workflow runs only after a pull request is
merged into the repository's default branch and only for native contribution or
publisher-listing changes. It compares the merged source with the pull request's
recorded pre-merge base revision, verifies both ancestry and canonical-branch
membership, and revalidates current claim authority. Reviewed explicit
`maintainerGithubIds` control delegation and revocation. When that optional field
is absent, verified introducing history establishes the original contributor's
numeric identity. The earliest canonical authored-source or descriptor introduction
wins; later publication, source-format migrations, and fix PRs cannot replace it.

Snapshot publication recovers missing invitations, including extensions omitted
from an existing trusted notice. It refreshes that notice under the same per-PR
lock rather than posting a duplicate. GitHub API failures stop publication visibly:
the previous verified snapshot remains available, and the failed run must be
retried rather than replacing accepted authority with incomplete results.

Rename-affected contributions and publisher listings are never invited
automatically. After maintainers review the renamed identity and claimant mapping,
they can use the manual backfill with `allow_renames` enabled. This keeps rename
handling behind an explicit maintainer decision instead of treating a new filename
as a new source of authority.

Notices are idempotent on each merged PR and can be backfilled with the workflow's
manual `pr_number` input. A removed, non-canonical, malformed, or authority-free
contribution produces no claim invitation. The notice is only an onboarding link; the
publisher profile remains separate from runtime trust, activation, security
certification, and upstream ownership.
