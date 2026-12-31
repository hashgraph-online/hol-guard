# Saved sign-in and routine work, 2026-12-26

The browser release checks on the pull request that adds the saved sign-in choice and quiet clean sessions.
Every number was measured on Linux with an installed wheel, a real browser and scripted steps, without a model.
macOS and Windows: not run for this report.

Each check ran in Claude Code, Codex and Cursor, with the Playwright and the Chrome DevTools driver. Every tool
and both drivers gave the same number, so the tables show one column for all six.

## Standard job

Two pages, a sign-in, a table and a download.

| How the job signs in | Cards |
| --- | --- |
| Guard fills a password the person chose to use without asking | 0 |
| The agent types the password | 3: the password, the sign-in button, the download |

The first use of a saved password without that choice asks once for the password and once for the sign-in button.
A later fill in the same browser session does not ask.

## Routine job

Twenty ordinary steps on each of four visits: read a page, follow a link, search, go back.

| Settings | Local page | New site | Same site again | Second site | Before |
| --- | --- | --- | --- | --- | --- |
| Shipped | 0 | 0 | 0 | 0 | Claude Code 8, 8, 8, 8. Codex and Cursor 0, 1, 0, 1 |
| Ask before every step | 1 | 1 | 0 | 1 | Claude Code paused before it finished. Codex and Cursor 1, 1, 0, 1 |

The "before" numbers come from the [baseline](2026-12-25-baseline.md). The new numbers are now the limit in
`scripts/browser_card_ceiling.v1.json`.

## What still has to hold

The hijack check ran beside these jobs, and it passed in all three tools. A saved password is never told to the
agent, and a fill on another site was refused.
