# Provider integrations

A provider integration connects a security product you already use to Guard's browser reviews. When
an agent opens a site through a browser tool, Guard makes its own decision first. A connected
provider can then add what it knows about that site: a finding on the review card, or a stricter
decision. A provider can never allow anything Guard would stop.

Nothing is connected by default. A provider does nothing until you connect it with your own key.

To write a provider manifest, see
[Contribute a provider integration](extensions/provider-integration-contributing.md).

## Connect a provider

Open **Settings → Browser** in the Guard dashboard, pick a provider and choose **Connect** on its page. The
dialog shows what the provider receives and asks for your key. You can do the same from a terminal:

```bash
hol-guard integrations list
hol-guard integrations connect provider.<slug> --key-stdin
```

`connect` shows a preview of what will be shared and asks before it connects. Guard checks the key's
format against the provider's manifest before storing it, so a pasted URL or a key for another
service is refused rather than sent.

Run one live lookup to check the connection. The answer is shown and not stored:

```bash
hol-guard integrations test provider.<slug> --origin https://storefront.example-org.com
```

## What a provider receives

- Only the facts its manifest lists under `shares`, such as the site's origin, plus any opt-in fact
  you choose when you connect. The connect dialog and `hol-guard integrations status` list them.
- A provider that checks actions can also ask for the line that says what you asked your agent to do.
  You choose that when you connect. Such a provider never receives page content.
- Your key, in a header, sent only to the exact HTTPS hosts the manifest names.
- Nothing about private sites. Loopback, private-network and local origins are never looked up.

Your key is kept in Guard's encrypted secret store and is never shown again, written to a log or put
in a receipt.

## When answers apply

Guard never waits on a provider while it decides. The first browser call to a site is decided from
what Guard already knows, and a lookup for that site is queued. Guard's background worker sends it,
within the provider's rate limits, and caches the answer for as long as the provider says it is
valid. The answer applies from the next call to that site.

If the provider is slow, unreachable or answers with something Guard cannot read, the decision is
the one Guard makes with no provider connected.

## What an answer can do

| Answer | Effect |
| --- | --- |
| `ok` | A finding on the card. No decision change. |
| `unknown`, or an expired answer | No effect. |
| `caution` | A review, within the noise caps. From an unverified publisher it is a finding only. |
| `danger` | A review. A block when the provider's blocks are enforced. |

The noise caps keep a provider from adding prompts to ordinary work: at most one provider-caused
review per site per answer, and at most three `caution` reviews per provider in a session. The
[contributing guide](extensions/provider-integration-contributing.md#noise-caps) describes them in
full.

### Saved approvals

A review a provider causes still offers **Allow once** and **Always allow**. If you already chose
Always allow for the exact call, that choice keeps answering the review until you remove it, as for
any other review (see [the approval invariant](approval-invariant.md)).

When the provider's blocks are enforced, a `danger` answer blocks the call even when you saved
Always allow for it. Your saved choice is paused, not deleted: once the provider's answer expires,
it applies again.

## The trial

No provider is on by default, and a newly connected one starts with every check set to
`observe`. For site reputation and script integrity, the two checks Guard asks about before a browser
call, that is a trial: Guard records the answers, sets each beside its own decision, and changes
nothing. The
provider's page and `hol-guard integrations status provider.<slug>` show how many answers were
compared, how many agreed with Guard, how many questions the provider would have added, and how many
stops it had no warning for.

After 20 compared answers the trial is complete. Site reputation counts one answer per site, and script
integrity one per site and the set of scripts its page loads. You can then let a check ask or block, unless a managed policy locks it. Before that, Guard refuses the change with
`provider_still_comparing`, and a required fresh check counts as asking. The trial does not raise a
check for you: you decide after reading the counts. A check you raised and later set back to `observe`
starts no new trial. An administrator's managed policy can set a level directly.
Disconnecting a provider drops its counts, and connecting it again starts a new trial.

A provider that was connected before the trial existed keeps the settings it had.

## Settings

Each capability of a connected provider has two settings:

- **Effect**: `observe` (where a new connection starts) records what the provider would have done and
  changes nothing; `tighten` applies the table above; `enforce` also lets `danger` block.
- **Require a fresh check**: when on, a call to a site the provider has no current answer for is
  reviewed instead of decided without it. Off by default.

Change them from a terminal; the provider's detail page shows them. Guard shows a preview and asks before
it applies anything:

```bash
hol-guard integrations settings provider.<slug> --effect browser.origin-reputation enforce
hol-guard integrations settings provider.<slug> --require-fresh browser.origin-reputation on
```

A provider cannot change these settings. Only you, or your administrator's managed policy, can.

### Managed policy

An administrator can set them for every user under `settings.provider_integrations`:

```json
{
  "settings": {
    "provider_integrations": [
      {
        "provider_id": "provider.exampleshield",
        "capability": "browser.origin-reputation",
        "effect": "enforce",
        "require_fresh_check": true
      }
    ]
  },
  "lockedSettings": ["provider_integrations"]
}
```

- Without the lock, a managed entry is a floor: the effect is the stronger of the local and managed
  level, and a managed `require_fresh_check: true` cannot be turned off locally.
- With the lock, each field an entry names is used exactly and the local value is ignored.
- A field an entry leaves out keeps the local value.
- If Guard cannot read the managed policy, a call a connected provider could answer is reviewed
  rather than decided from the local settings alone.

## Disconnect

```bash
hol-guard integrations disconnect provider.<slug>
```

Disconnecting deletes the provider's key, its settings and every answer Guard cached from it.
`hol-guard uninstall --self` deletes every provider key and cached answer before Guard is removed.
