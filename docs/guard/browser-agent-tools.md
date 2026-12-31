# What each agent tool tells Guard about its browser

This page holds the facts browser protection depends on, per agent tool: who gives up first when Guard
is slow, and what a browser call and its result carry. Each fact is marked **code** (read in the code of
this repository), **measured** (seen in a recorded or live run) or **unverified**.

## Time limits

An agent tool waits for Guard's hook only for a set time. A tool that stops waiting first may run the
step with no answer, so Guard's own limit must be the shorter one. When Guard runs out of time it refuses
the step and tells the agent to try again.

All rows are **code**. "Wait" is the approval wait a person can set, from 0 to 600 seconds.

| Agent tool | The tool waits | Guard answers within |
| --- | --- | --- |
| Claude Code, tool hooks | 30 s | 20 s |
| Codex | 30 s | 2 s less than the tool's limit |
| Copilot | 30 s | 25 s |
| Cursor | 45 s | 42 s |
| Grok, before a tool | 90 s | 85 s |
| Hermes | 5 s | 3 s |
| OpenClaw | 5 s | 3 s |
| OpenCode | 30 s | 25 s |
| Kimi | 30 s | 25 s |
| Z Code | 30 s | 25 s |
| Qoder | the longer of 30 s and wait + 10 s | 5 s less than the tool's limit |
| Muse | Guard's limit + 5 s | the longer of 25 s and wait + 10 s |
| Devin | the longer of 25 s and wait, + 5 s | 25 s |
| Gemini, prompts | 30 s | 25 s |
| Cline | 9 s | 8 s |

Two tools had the wrong order until this table was made. Muse stopped waiting for its permission and
prompt hooks after 30 seconds while Guard could take 40 or more. Devin gave Guard too little time when
the approval wait was set to 20 seconds or less. `hook_limit_order_tests.rs` now reads the limits an install
writes, at each approval wait, and fails when the order is wrong. Hooks that only report, such as Grok's
observing hooks and Muse's session start and stop, are left out: no step waits for them.

Tests with a Guard that never answers show that the step does not run, for Claude Code, Codex, Grok and
the tools that share one bridge (`*_stalled_tests.rs`, `codex_hook_bridge_unanswered_tests.rs`,
`claude_hook_bridge_deadline_tests.rs`).

**The slow visit of 2026-12-23.** One of 32 [routine visits](evidence/browser/2026-12-22-fatigue.md)
stopped because Guard's check ran out of time on a read. The step did not run and the agent was told to try
again, which is the wanted outcome. The machine was under heavy load and its disk was nearly full. The
most likely cause is that load, because the check has a fixed time budget and the same visits passed later
with the same cards. That is not proven: the run kept no timing inside the check.

## What a browser call carries

| Agent tool | Person's request | Browser call | Gap |
| --- | --- | --- | --- |
| Claude Code | `UserPromptSubmit` (code) | MCP tool names of the browser pane, Claude in Chrome or a connected driver, with the call's arguments (measured) | none known |
| Codex | `UserPromptSubmit` (code) | MCP tool names of a connected driver (code; the scripted live session sends the same shape) | a browser of its own: unverified |
| Cursor | `beforeSubmitPrompt` (code) | `beforeMCPExecution` with the tool's bare name and the server's command (code; the scripted live session sends the same shape) | whether its own browser reaches `preToolUse`: unverified |
| Cline | `UserPromptSubmit`, `TaskStart` (code) | `browser_action` on `PreToolUse` (code) | no live payload captured |
| Oh My Pi | `before_agent_start`, field `prompt` (measured) | `browser` (code) | no live tool call captured |
| Qoder | `UserPromptSubmit`, field `prompt` (measured) | no browser of its own seen; `WebFetch` carries an address and a prompt (measured) | none known |
| Grok | `UserPromptSubmit` (code) | `open_page`, `open_page_with_find` and `web_fetch` exist (measured) | the project hook did not run in the capture |
| Kimi | `UserPromptSubmit` (code) | none known | no live payload captured |
| Z Code | `UserPromptSubmit` (code) | an official browser plugin exists | the names its calls carry: unverified |

## Can the result of a built-in browser name its tab?

Claude Code's two built-in browsers add a block of their own to nearly every tool result, apart from the
page's text (**measured** from recorded results; only the shape was read, and no value was kept):

```text
Tab Context:
- Executed on tabId: <id>
- Available tabs:
  • tabId <id>: "<title>" ("<address>")
```

| Result of | Where the tab's address stands |
| --- | --- |
| reading, finding, clicking, scripts, navigation, network and console reads | the block above, separate from the page's text |
| a batch in the browser pane | the same block, inside the result of each part |
| `tabs_context` | JSON, one entry per tab with its id, title and address |
| creating a tab, starting a preview | JSON with the tab id only |
| closing or selecting a tab, stopping a preview | no address |

The page does not write the block, but it does choose its own title, and the title stands before the
address on the same line. So a reader may trust the address only when all of this holds:

- the block is the product's own one, not text inside the page's part;
- every line reads in full: a quoted title, then the address in brackets, then the end of the line;
- the tab id appears once, and it is the tab the call ran on.

Anything else means the address is not known, and Guard asks as it did before.

### What Guard does with the address

Guard keeps, per session and in memory only, which tab the agent opened and which address the product last
listed for it. Looking at such a tab needs no question: reading, finding, a screenshot, zooming, scrolling,
waiting, resizing the window, the console and the list of network requests, and a script that Guard can
prove only reads the page. The answer goes back to a question when:

- the agent did not open the tab, or the product never listed its address;
- the tab now shows another site than the one that was opened;
- Claude Code runs in a mode that skips its own question about a site;
- the user's own settings declare a server under the same name, because that is another program;
- a person or a team blocked the site.

On a loopback page that the agent opened, clicks, typing and scripts that stay on that page need no question
either. Guard's own pages are left out, and so is a script that sends anything to another address.

Two gaps remain. How a quote inside a title is written was not seen. Whether the hook after a call carries
the same blocks as the recorded result is unverified. If it does not, Guard never learns the address and
keeps asking.

A page can hold a frame from another site. The product's block names only the tab, so Guard judges a click in
such a frame by the tab's address.

### Playwright started by the agent tool

The public Playwright server names the page it ended on in a section of its own answer. When it runs as
the agent tool's own server, started with the published package name and a browser of its own, Guard keeps
the pages the agent opened there too, per session and in memory only. On such a page these need no question:
the list of network requests, resizing the window, scrolling, and a script that Guard can prove only reads
the page. In Claude Code and Codex, listing the tabs, opening an empty tab and switching between tabs the
agent opened need none either.

A page is known only when the address that was opened and the page the server names are on the same site.
After a click, typing, a key or any other step that can move the page, Guard asks again until the server
has named the page once more. A step the person was asked about counts as one that may have run. Such a
step may also have changed the tabs, so listing and switching tabs ask from then on, and a tab step that
failed or a closed page ends everything Guard knew. Clicks, typing and scripts that do more than read keep
their question, on a local page too. So does everything when the server is started with a settings file,
attaches to a browser that is already running, or runs under a name Guard does not know. Other public
drivers are not covered.

A page can send itself to another site. The page or a script writes the answer of a script and the lists of
console messages and requests, so a page named in such an answer proves nothing. A list of tabs holds the
titles and addresses of other tabs. Guard does not count such text as coming from the page that was opened,
so private text in it is not free to go back there.

Several Cursor windows can share one server, so in Cursor the steps on tabs keep their question, and a step
in one window that could move the page ends what Guard knew in the others.

## Starting a connected driver

A driver at exactly the version the person connected starts without a new question. Another version, a tag
or a range keeps its review and says "This is not the driver version you connected."
`connected_driver_tests.rs` holds both sides. The live lanes have no package registry to connect from, so
rows 1 and 2 of the [coverage matrix](browser-protection-next-prd.md) name those tests in place of a
Gauntlet case.
