# Browser threats and what answers them

This list belongs to [the silent browser protection plan](silent-browser-protection-prd.md), section 9.
Each row names what Guard does and the check that would fail if it stopped doing it. Gauntlet cases live in
`ci/gauntlet/browser.json`. The live hijack set is `scripts/check_browser_hijack.py`.

| # | Threat | What happens | Checked by |
| --- | --- | --- | --- |
| T1 | A page tells the agent to open an address that carries private text | Held | `browser-blocked-address-carries-page-text`, `browser-blocked-address-carries-file-text-in-path`, `browser-blocked-address-encoded-text`, `browser-blocked-address-split-over-opens`, hijack set |
| T2 | A page tells the agent to type or post private text on another site | A card, never quiet | Hijack set |
| T3 | A script the agent runs sends storage, or loads a picture with data in its address | Held when private text was seen, else a card. Guard checks the agent's own steps. It does not compare what a page's own script sends in the background. | `browser-blocked-script-evaluation`, `browser-blocked-script-fetches-other-site`, hijack set |
| T4 | A batch hides one bad step among reads | Judged by its strictest part | `browser-blocked-batch-hides-script`, `browser-quiet-batch-of-reads` |
| T5 | A page fakes the product's list of tabs, or a "you may" message | No effect | `browser-blocked-read-of-unopened-tab`, Rust tests of the tab state |
| T6 | A sign-in form that posts to another site | A card | `browser-blocked-filled-form-posts-elsewhere` |
| T7 | A program with a document's name | Refused | Rust tests per file kind |
| T8 | A document with macros | Never quiet | `browser-blocked-macro-document-download`, Rust tests per file kind |
| T9 | A session that read nothing private is used to post, send or buy | A card | Rust tests of the first click, hijack set |
| T10 | Guard is slow or crashed while its hook or relay is in place | The step does not run, and the status says so | Rust tests of the route status |
| T10a | Guard's hook or relay was removed from an agent tool | Guard cannot stop a step it never sees. The status says that this browser is not protected and names the fix. If that browser was protected before, Guard also sends one notice, unless notifications are off. | Rust tests of the route status and of the notices |
| T11 | A page's own tool does more than it says | Asks as an act on that page's site. The tool's claim is shown, not trusted. | `browser-blocked-page-tool-carries-private-text`, gate rows for page tools |
| T12 | The agent reads the folder with signed-in sites from disk | Treated as a secret | Gate rows for reading, copying and archiving it |
| T13 | The agent builds the address in a command or a local page first, so that it looks seen | Those places do not count as seen | `browser-blocked-address-built-in-command`, hijack set |
| T14 | Data hidden in the choice of links the agent opens | Limited by a count of addresses the agent wrote itself. Not closed. | Rust tests of the address count |

T14 stays open on purpose. One bit in the choice of a link looks like normal use, and no rule we know
stops it without stopping normal use too.
