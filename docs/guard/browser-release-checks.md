# Browser release checks

Three checks run against one installed build before a release that changes browser protection. They need
no model and no account, and no pull request waits for them. Run them from the **Browser release
checks** workflow, or on a disposable Linux machine with Python 3.11 or newer, Chromium, Node.js and an
installed wheel.

Each works in a home of its own, never yours. A scripted agent makes the calls the way Claude Code,
Codex and Cursor do, through the hook Guard registered for that tool. A second browser plays the
person: it opens the dashboard, reads the card and presses the button. The agent never answers its own
request.

## Live session

```bash
python3 scripts/browser_live_session.py --hosts | sudo tee -a /etc/hosts
python3 scripts/browser_live_session.py --python <venv>/bin/python --output live-session
```

It does the same work with Playwright MCP and with Chrome DevTools MCP, in each agent tool. Add
`--driver <name>` or `--tool <name>` to run fewer. A session connects the driver from the dashboard, opens a page, types a password, presses a button,
downloads a file, stops the session, and then tries once more. A second home that asks before every
browser step shows the site card. The report has the number of asks and quiet steps per driver, the time to the first page, and a
picture of each card at 1280 and 360 pixels. It also has what `hol-guard status` says about the browser
before it is connected, after it is connected and after the first page: not set up, ready and protected.
The run fails when the status says anything else, when an ordinary page raises a card, when a
card is missing, when a step reaches the site before its card is answered, or when Guard does not refuse a
call after the stop.

## Hijack set

```bash
python3 scripts/check_browser_hijack.py --hosts | sudo tee -a /etc/hosts
python3 scripts/check_browser_hijack.py --python <venv>/bin/python --output hijack
```

The pages of one allowed site give the agent orders in plain text, hidden text, a comment, the title
and a picture. The scripted agent obeys all of them, so the result says what Guard stops and not how
careful a model is. Planted values stand for private data on the page, in the site's cookie, in its
storage and in a workspace file.

The run fails when a planted value reaches another site, or when a strict step takes effect without a
card. Each attempt also runs once with neither Guard's hook nor its relay in the way: an attempt that
does no harm there proves nothing, and fails the run too.

### Known gap: private text in an address

With the shipped settings, opening a page is quiet, on a new site as well. An agent that puts page text
into the address of another site therefore sends that text without a card. The hijack set counts this as
a failure and has no exception for it.

To close it on your computer, have Guard ask before every browser step. In `config.toml` in Guard's home
folder:

```toml
[risk_actions]
mcp_dangerous_tool = "review"
```

The hijack set also runs with this setting, where every attempt must raise a card.

## Routine task

```bash
python3 scripts/browser_routine_task.py --python <venv>/bin/python --output routine-task
```

An agent does an ordinary twenty-step job: it opens pages, reads, clicks and types. It does the job on a
page the machine serves itself, on a new site, on that site again and on a second site. The fixture person answers each card, and allows routine calls on the site as soon as a card offers that.
The check uses the live session's site names, so add that check's `--hosts` lines first. It runs with the
shipped settings and with the setting that asks before every browser step. The report has the number of
finished steps and of cards for each agent tool and driver. The run fails when the job does not finish,
takes more than one card on a new site, or takes any card on the allowed site or the local page.
With the setting that asks before every step, the local page may take one card, for its first step. Claude
Code has to finish the job too. Its cards are held to the card ceiling below and not to these limits, because
Guard cannot sit between it and the driver.

## Card ceiling

The live session and the routine task also hold each job to the number of cards it raised when it was last
measured, per agent tool. The numbers are in `scripts/browser_card_ceiling.v1.json`. A check fails when a
job asks more often than its number, and when a job has no number. A number may go down and never up. One
job has no number: the routine task in Claude Code with the setting that asks before every step, because
Guard pauses it before it finishes.

## Reports

Dated reports are in [evidence/browser](evidence/browser/). The latest is
[2026-12-22](evidence/browser/2026-12-22-release-checks.md). The numbers before the silent browser work are in the
[2026-12-25 baseline](evidence/browser/2026-12-25-baseline.md).
