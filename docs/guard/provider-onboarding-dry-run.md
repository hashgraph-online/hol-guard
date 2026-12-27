# Provider onboarding dry run (BP-T154)

This records the first dry run of the provider integration contract against real, publicly
documented reputation APIs. Two providers were tried: the URLhaus host lookup and the Safe
Browsing v4 threat match lookup. Both manifests were drafted, turned into recorded responses with
`hol-guard extensions generate --provider --from manifest`, and checked with
`hol-guard extensions validate --provider` (BP-T150 to BP-T152) on HOL Guard 3.62.0a53.

## How the suites ran

BP-T150 to BP-T152 are written against the testkit provider. For a contributed manifest the same
suites run as the conformance checks of `hol-guard extensions validate --provider`, against the
manifest's recorded responses:

| Suite | Conformance check | What it ran for each manifest |
| --- | --- | --- |
| Acceptance (BP-T150) | `compile`, `recordings` | The manifest compiles, and every recorded answer reads as its declared outcome: each mapped verdict, an unlisted verdict, a refused key, rate limiting, a server error, an oversized answer and a malformed answer. |
| Privacy (BP-T151) | `share-set` | The request built from the manifest carries exactly the facts in `shares`. The never-shared origin rules do not depend on the manifest; BP-T151 covers them once. |
| Outage (BP-T152) | `no-added-prompt`, `bounded-prompt` | With the provider answering `ok`, `unknown` or failing, the benign browser corpus decides exactly as it does with no provider. With `caution` for everything, the reviews it causes stay inside the noise caps. |

Connect, verify and disconnect go through the daemon's routes, which do not depend on the manifest;
BP-T150 covers them once against the testkit provider, so the dry run did not repeat them.

Neither manifest is checked in. Both name the providers' real hosts, and fixtures in this
repository use invented hosts only.

## Result

Both manifests pass all five conformance checks (compile, recordings, share-set, no-added-prompt,
bounded-prompt), but only after the changes below. In each case the manifest that passed no longer
describes the request the provider actually accepts, so neither provider could be connected as
written. Every gap is listed with the change it should become.

| # | Gap | Hit by | Proposal |
| --- | --- | --- | --- |
| 1 | The request body is always JSON. URLhaus accepts only a form-encoded body. | URLhaus | Contract change: an optional `request.encoding` from the closed list `json`, `form`. A form body keeps the flat `(field, fact)` shape. |
| 2 | The request body is a flat object. Safe Browsing nests the URL inside `threatInfo.threatEntries[]` with fixed client and threat-type literals. The compiler answers `provider_integration_json_invalid`, which does not say why. | Safe Browsing | Contract change: allow literal objects and arrays in the body template, bounded in depth and size, with facts only at the leaves. Name the refusal (`provider_integration_request_body_nested`) until then. |
| 3 | The only host-shaped fact is `target.origin`, which carries the scheme and port. URLhaus looks up a bare host. | URLhaus | Contract change: a `target.host` fact derived from the origin. It shares nothing the origin does not already share. |
| 4 | Request paths cannot end in `/` and cannot hold `:`. URLhaus paths end in `/`, and Safe Browsing uses a custom-method segment (`threatMatches:find`). | Both | Contract change: allow one trailing `/`, and `:` inside a segment but not as its first byte. Keep the no-query, no-template, no-escape rules. |
| 5 | A verdict the response does not hold reads `unknown`. Safe Browsing answers `{}` when nothing matches, so a clean answer can never read `ok`. | Safe Browsing | Contract change: an opt-in `verdict.absent: "ok"`, honored only for a 2xx answer that parsed as a JSON object. `ok` never loosens a decision, so this only changes what the card can show. |
| 6 | The verdict pointer reads one position. Safe Browsing can return several matches, and the first one may be the weakest. | Safe Browsing | Contract change: a pointer that ends in `/*/<field>` takes the strongest mapped verdict across a bounded array. |
| 7 | Auth header names must be lowercase. Both providers document mixed-case names (`Auth-Key`, `X-Goog-Api-Key`), and the compiler answers `provider_integration_auth_header_invalid`. | Both | Tooling: say in the error and in the contributor guide that header names are written in lowercase. HTTP header names are case-insensitive, so no contract change is needed. |
| 8 | A reason-code pointer must hold an array of strings. URLhaus gives one string per match, so a real danger answer reads with no reason code. | URLhaus | Contract change: a reason-code pointer that holds a single string reads as a one-item list. |
| 9 | The drafted recordings build an object for a numeric pointer segment (`{"0": {...}}`) and an array for every reason code, so they do not look like the provider's real answers. A contributor who replaces them with real answers then fails the recordings check on gap 8. | URLhaus | Tooling: draft an array for a numeric segment, and draft the reason code in the shape the pointer will read. |

Seven gaps are contract changes and two are tooling fixes. No gap needs an adapter: each one fits
as a bounded, closed-list change to the declarative contract, so the first adapter proposal can wait for a provider whose answer cannot be described
by a pointer and a map.

## What worked as designed

- The key stays in a header. Safe Browsing also accepts its key in a header, so the header-only
  rule did not block it. A provider that accepts its key only in the query string stays out of
  scope on purpose.
- The closed capability and fact lists were enough to express an origin lookup for each provider:
  both map to `browser.origin-reputation` and share `target.origin` only. Safe Browsing can also
  list a single path on an otherwise clean origin, which an origin-only lookup does not see. Sharing
  the full URL would close that, but it shares the path of every page the agent opens, so it stays a
  deliberate limit rather than a gap.
- `ttlSeconds` is optional, so a provider with no cache hint still compiles.
- The drafted recordings covered every mapped verdict, an unlisted verdict, a refused key, rate
  limiting, a server error, an oversized answer and a malformed answer.

## Tooling notes

- Outside a checkout, `hol-guard extensions validate --provider` needs `--gate-rows` pointing at
  `tests/fixtures/benign_false_positive_gate.json`; without it the run stops with `gate_not_found`.
