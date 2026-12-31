# Browser protection

Coding agents drive browsers through MCP tools such as Playwright MCP and Chrome DevTools MCP. HOL Guard
reviews those tool calls the same way it reviews shell commands: it reads what the call does, which site
it acts on and which browser profile it runs in, then lets it run, asks you, or blocks it.

New here? Read [How Guard protects browser use](how-guard-protects-browser-use.md) first. To find out what
a card means, [look it up by its headline](browser-card-troubleshooting.md).

This page explains what you see and how to change it. The design is in
[browser-protection-prd.md](browser-protection-prd.md), and the remaining work is tracked in
[browser-protection-todo.md](browser-protection-todo.md).

## What Guard looks at

For each browser call Guard works out:

- **The action.** Guard sorts each call into an intent: navigating, reading the page, interacting
  (click, type, select, scroll), transferring a file (upload or download), or a privileged action
  (running a script, reading cookies or storage, attaching over the debugging protocol).
- **The site.** The origin the call acts on, such as `https://shop.example.test`. A navigation is
  decided on where it goes, before it runs. A call with no URL of its own is decided on the page the
  driver last reported. When that page is unknown, the call is reviewed.
- **The browser profile.** Guard calls this the posture. It decides how much a call can reach:

  | Posture | What it means |
  | --- | --- |
  | `isolated` | A throwaway browser with no saved sign-ins |
  | `dedicated` | A separate automation profile |
  | `shared` | Your own browser profile, signed in to your accounts |
  | `remote-debugging` | A browser attached over its remote debugging port |
  | `unknown` | Guard could not tell, and treats it like `shared` |

- **Sensitive surfaces.** These are cookies, storage, auth headers, script evaluation, uploads,
  downloads, the clipboard, network interception, and password or payment fields.

## Three kinds of answer

Every browser action falls into one of these classes:

| Class | What happens | Typical actions |
| --- | --- | --- |
| Quiet | Runs with no card and no notice | An action covered by a grant or a saved allow. A routine action on a local development page in an `isolated` or `dedicated` profile. Looking at a page the agent opened in a browser built into its AI tool. An ordinary step in a throwaway browser while the session has [read nothing private](#ordinary-steps-before-anything-private). |
| Held | Does not run. The agent is told why and what to do instead, and nobody is interrupted. | Text from one place on its way to another in an address or a search. A script on a page when the browser has its own reading tool. |
| One card | Asks once and offers a choice that covers the rest of the task | The first routine action on a new site. The first action after the agent moves to another site. The first routine action in a shared profile. A tool Guard does not recognise. |
| Protect | Reviewed or blocked every time | Sensitive surfaces, file transfer, privileged actions, Guard's own pages and debugging ports, and a site you blocked. |

A routine browser task should cost at most one card per site. If Guard asks more often than that, or
asks about something that should have been quiet, please report it (see
[Report a prompt that should not have asked](#report-a-prompt-that-should-not-have-asked)).

### Private text on its way out

Guard remembers what the agent read in a session: pages, files, command output, cookies, storage and
saved passwords. When a value from there is about to leave for a site it does not belong to, the step
does not run. A value is an email address, an identifier, a long number, a path in your home folder or
a stretch of copied text. Guard also finds it reversed, encoded, split over parts of an address or split
over several addresses. Words from your own request, package names, versions, dates and public ids are not
private, and text from public pages you fetch without a sign-in is not either. A page is not public when its
name is an internal one, or when the name leads to an address inside a private network, such as a company
site that only answers there.

Two more kinds of address are held: one with a random part that nothing in the session gave, on a site
the session has not used, and more than 15 addresses the agent wrote itself on one unfamiliar site. A
random part is a long run of mixed letters and digits, or a name with a short random ending such as
`ticket-page-4f1b`. Plain names, versions, dates and ticket numbers are not random.

- In an address, a search or a page script, the step is held quietly. When the agent tries the same step
  again, you get a card.
- In typed text, a form or an upload, you get a card at once, because copying from one site to another is
  often the job.
- After three holds in one session you get one card that says a page may be steering the agent.
- **Allow once** lets that step run. **Always allow** also covers text from that place to that site, or
  the agent's own addresses on that site.

The memory lives in Guard's running process only. What was read is kept as keyed fingerprints. To notice
text sent in pieces, Guard also keeps the last few short parts of what the agent sent to each site, as they
were written, and your own requests. None of it is written to disk, and it is gone when Guard stops. After
a restart Guard treats every open session as one that has read something private.

This check has limits:

- A few plain words can still leave.
- A picture of a page has no text Guard can compare.
- Text sent to a local service (`localhost` or another loopback address) is not compared. A service on this
  computer can pass it on, so do not rely on this check there.
- For a tool the page itself offers, Guard also joins the short values of one call, in every order for up to
  five values and in every pair for more. A value cut into three or more pieces, sent out of order among more
  than five short values, is not put back together.
- For an upload named by its path, Guard compares the file's name, not what is in the file. The upload itself
  still gets its own review, as described above.
- A page inside a company network that is reached over a proxy or has a public address looks public to Guard.
- A web fetch tool may follow a redirect to a page inside your network. Guard sees that only when the tool
  reports the address it ended on.
- Guard compares the first 512 KiB of one answer. After a longer one it also holds an address with a long
  piece of text on a site the session has not used, unless your own request names that site.
- Some drivers save a page's text to a file and the agent reads that file. Guard then treats the text as
  a file's, so taking an identifier from it back to the same site can be held once.
- When a very long session fills the memory, the oldest half of the place with the most text is forgotten.
- Guard checks the agent's own steps, and page loads in the browsers Guard runs. A request a page's own
  script sends in the background is not compared.
- Cursor names a browser server only by the command that starts it. When Cursor reaches one by its web
  address, Guard cannot tell that the call is a browser step, and does not compare what it sends.

### Ordinary steps before anything private

An agent that has read nothing of yours has nothing of yours to give away. So in one case Guard lets an
ordinary step on a new site run without a card. All of this has to be true:

- Guard's own process started the browser, it is a throwaway one, and it was given no saved sign-in, no
  settings file and no start script.
- Guard saw the agent's session begin.
- The session has not read a signed-in page, your own browser, a cookie, site storage, a file that holds
  secrets, a page inside your network or an answer of another connected service.
- The step is a click on a control that the page itself named in the last `browser_snapshot`, or plain text
  typed into an ordinary field. The name of the control must not say that it sends, pays, deletes, signs in,
  installs or accepts anything.

An ordinary file of your project and the output of a command do not end this. Their text is remembered as
private, so typing it on the new site still asks.

After Guard types a [saved password](#save-a-secret-for-one-site), ordinary clicks stay quiet on that same
site and ask on every other one. After a restart of Guard, or when a session is resumed, every site asks
again as before.

When your own request names a site, the card says so, and an ordinary click there needs no card even after
the session read something private. Typing there still asks. Only your request counts. A page, a file or an
email address that names the site changes nothing.

### Files that come and go

A download usually asks. It is quiet when the agent clicked a control on a site you allowed, the file comes
from that same site within a few seconds, and Guard has read the file and found a plain document: text, a
table, a picture, or a PDF or office file with no script or macro in it. On macOS and Windows the
file must also carry the system's download mark. Each click covers one file. Programs, scripts, installers, disk images, archives,
documents with macros and files whose content does not match their name always ask.

An upload asks. For a site where you want agents to hand in files, choose **Always allow uploads on this
site** on the card. That answer covers ordinary files of the project, up to 5 MB each, in a browser that is
not your own. Guard reads every file again on every upload. A file that holds a password or a key, is named
like one, is packed, is an office file or lies outside the project still asks.

### Pictures of a local page

`playwright screenshot` and `playwright pdf` run quietly for a page on this computer when they start through
`npx`, `bunx`, `pnpm exec` or the project's own installed copy, and the picture is saved in the project. A
page on the internet, a file address and a saved sign-in ask.

## The approval card

A browser card says who wants to do what, and where. For example: "Claude Code wants to type into a
form on shop.example.test". It also names the browser posture and shows what exactly will happen, such
as the field name, a masked preview of the text, or the first lines of a script.

The choices are:

- **Allow once** runs this exact call one time.
- **Always allow** keeps allowing this exact call until you remove the choice.

  These two are always the main choices. See [approval-invariant.md](approval-invariant.md).
- **More choices** lets you allow more than this one call. Only the choices that fit this call
  appear:

  | Choice | Covers | Durations |
  | --- | --- | --- |
  | This kind of action on this site | One routine action type (for example typing) by this driver on this origin | 15 minutes, 1 hour, 5 hours |
  | All routine actions on this site | Every routine action by this driver on this origin | 15 minutes, 1 hour, 5 hours |
  | All routine actions on this site group | Every routine action on the registrable domain, for example every `*.example.test` origin | 15 minutes, 1 hour, 5 hours |
  | This session on this site | Routine actions on this origin for this agent session only. Offered for shared profiles. From a card about opening or reading a page, it covers opening and reading only. From a card about handing a task to the tool's own agent, it covers further tasks on that site, but not a task that names another site or a high-stakes step such as placing an order. Guard reads the words of the task, not the steps the other agent then takes, so that agent can still leave the site or do more than the task says. | Session (at most 5 hours) |
  | Always allow this action on this site | One routine verb, for example click, on this origin, with no time limit. Offered in `isolated` and `dedicated` profiles, and in your own browser once you let the agent use it. | Until you remove it |
  | Your own browser, this session | Lets the agent work in your own browser. It names no site, so each site still asks once. | Until the agent session ends (at most 8 hours) |
  | Your own browser, always | The same, for this agent and this browser setup. | Until you remove it |

- **Block on this site** stops every browser call on this origin until you forget the block.
- **Deny** refuses this call. Deny is never hidden.

A site grant covers routine actions only, and only for the AI tool you gave it to. The same AI tool
can reach one browser by more than one route, for example through Guard's MCP relay and through its
own hook. A grant you gave on one route also answers the same action on the same site on another
route, when every part of the grant (site, session, kind of action and profile) is equal. Another AI
tool never uses it. It never covers a sensitive
surface, a file transfer, a privileged action, or a password or payment field. A grant also never
follows the agent to another site: the first action on the new site asks again. If the driver's
tools change, for example after an update that changes a tool's schema, every grant made for the old
version ends.

When the agent sends several calls on the same site in quick succession, the queue folds them into one
card with a step list. A grant you pick there also settles the other steps it covers.

### Shared and remote-debugging profiles

A browser that holds your sign-ins can reach your accounts. For `shared`, `remote-debugging` and
`unknown` sessions Guard never opens the approval page on its own, because the agent could interact
with it in that same browser. The request waits in the Guard app and approval queue, and the agent's
reply carries the link for you to open yourself. If you have not set up an approval password, authenticator or Pulse, the card asks
you to do so.

A browser counts as your own when the agent attaches to it by a debugging port, through the browser's
own remote-debugging prompt, or through a browser extension. There Guard asks in two steps:

1. The first call asks whether the agent may use your own browser. You can answer for this session or
   for good, or allow only the site on the card.
2. After that, each site asks once. "Always allow" for a routine action on that site keeps it quiet in
   later sessions too, for as long as the agent may use your own browser. If you allowed the browser for
   one session only, the site choice counts again once you allow the browser again.

Listing the open pages shows the address of every one of them, so neither answer covers it. It asks on
its own card.

No site choice covers the actions that matter most, such as paying, publishing, deleting, typing a
password or running a script. They ask, unless you chose "Always allow" for that exact action. Guard cannot see you close a browser it did not start, so the session answer ends with
the agent's session or after 8 hours, whichever comes first.

Some setups carry a token that skips the browser's own permission prompt. The card then says "This
setup skips the browser's own permission prompt". Guard tells this from the name of the setting. It
never reads or keeps the token.

### Browsers Guard sees less of

- **A browser in the cloud.** The card, the terminal and the Browser area say "This browser runs at
  Browserbase, not on this computer." It counts as a browser with sign-ins, and an approval for a
  site does not cover typing a secret there.
- **Tools that click on a picture of the screen.** The card says "Guard cannot see which site this
  click lands on" and names no site. Each click asks on its own unless an exact saved approval
  already covers that step.
- **Browsers built into an AI tool.** Guard knows the tools of Claude in Chrome and of the Claude
  desktop app's browser pane. Where the product asks you about a site itself, Guard does not ask
  again to open a named address there, or to look at the page the agent opened: reading,
  screenshots, scrolling, waiting, the console and network lists, and a script that only reads the
  page. On a local development page the agent opened, clicking and typing are quiet too, and so is a
  script that presses a button there, fills in a fixed text or asks for one fixed path of that same
  app. A script that sends a form itself, puts text of the page into a field, or adds anything to
  its request asks first. Such a path normally stays in the app, but a base address set by the page or
  a redirect can take the request to another site, so Guard lets it carry nothing the script read.
  Emptying the console or network list, a keyboard shortcut of the browser and closing one of your tabs
  still ask. Guard learns which page a tab shows from the product's own list of tabs, never from the
  page. A page that moves on its own can be looked at under its old address until the product lists its
  tabs again. That list comes with most answers. After a batch without one, the next look at another
  site than a local page asks. It still asks when the tab is one of yours, when Guard knows that the
  page has moved to another site, when Guard does not know the address, if you blocked the site in
  Guard, or if you chose a stricter setting. If the product runs in a mode that skips its own question,
  Guard asks too, except on a local development page the agent opened. On other sites a click or typed text asks once, and the card
  can cover ordinary clicks there. Deleting, sending, paying and signing in ask every time.
- **Firefox and WebKit.** The Browser area says "Protocol protection: not available for this
  browser." Guard checks the tool calls only.

### What you asked for

Where the AI tool tells Guard about your last request, the card shows one line of it after "You
asked:". The line is shortened and stays on this device. Guard hides what it recognizes as a password or
key, but it can miss one, so do not rely on it to clean a request. Guard
stops showing it after seven days. Tools that do not pass the request show no line. A call that only Guard's MCP relay sees
has none either.

## The Browser area

Open **Extensions → Browser** (`/extensions/browser`) in the Guard dashboard. The Extensions header
holds a **Browser** link beside an **Extensions** link, and both pages show the same links, so either
one is a click from the other. The page uses the same full-width layout as the Extensions list. It shows:

- **Live activity.** What each agent is doing in a browser right now, and the button that ends it.
  See [Watch and stop a session](#watch-and-stop-a-session).
- **Sessions.** Active agent browser sessions and their posture.
- **Sites.** The sites you allowed, the sites that still ask, and the sites you blocked. You can
  block a site that asks, or forget an allowed or blocked site.
- **Grants.** Live grants with their remaining time, and under **Advanced** when each one last
  answered a call. You can revoke any of them. A grant that nothing used for 30 days shows **Not used
  for N days. Remove?**. Guard never sends a card about it and never removes it for you.
- **Recent sessions.** One line per agent session of the last 30 days, such as "Visited 4 sites, typed
  on 2, 1 download, 0 blocked". See [Recent sessions](#recent-sessions).
- **Forget this device.** Removes every live grant, the recent sessions, and every connected provider
  with its key. Blocked sites stay, because removing a block would let an agent back onto that site.
  Saved browser passwords stay too: remove them with `hol-guard browser secret remove`.
- **Connected drivers.** Each browser driver an AI tool starts, with **Protocol protection: on**,
  **off** or **not available** and the reason. See [Protocol protection](#protocol-protection).
- **Tools Guard does not know yet.** Tools a connected driver has that its Guard profile does not
  list, and how often each one asked. Guard asks about every such tool because it cannot tell what
  the tool does. **Anonymized report** holds driver names, tool names and counts, with no sites and
  no arguments. Guard sends nothing; copy the report into a public issue if you want the tools added.
  The section is hidden when there is nothing to list.
- **Held by Guard.** The newest 50 steps Guard did not run without asking you, each with the reason and
  the two places it names. **Review and allow** opens the step, where you can allow it once or always.
  **This was wrong** saves a report on this computer, with every value of the step replaced by a
  placeholder. Saving a report allows nothing, and Guard sends it nowhere.
- **Expired asks.** Browser cards that expired before anyone answered. **Ask again** puts a card
  back in the approval queue as pending. Guard does this once per card; it never allows the action.
  A card that a newer card for the same action replaced is not listed, and the list shows the newest
  50. Each site's ask count also says how many of its cards expired with no answer; a card asked
  again that expires again is counted once.

When a browser card is held, the agent is told to wait, and that if the review expires unanswered it
should ask you to open HOL Guard, where this page lists recent expired cards.

Setup lives in **Settings → Browser**, which the **Browser settings** link in the page header opens:
the browser driver profiles Guard has installed and the connected site-reputation providers.

The header also carries the two ways to add to the catalog, the same ones the Extensions page offers:
**Contribute a driver profile** opens the
[browser driver contribution guide](extensions/browser-driver-contributing.md), and **Sponsor an
extension** opens the same sponsor flow as the Extensions page. Sponsoring buys placement and a
disclosure label only; it never changes a Guard decision.

The **Simple**, **Advanced** and **Developer** densities show the same data at different depths:
Advanced adds selectors and expiry details, and Developer adds identities and digests. Changing
density never changes a setting.

Every change shows a preview first and asks you to confirm, and the confirmation is valid once.
Forgetting a site removes its block and every grant on it. A site that is already blocked or already
forgotten is left as it is.

### Watch and stop a session

**Live activity** has one row per agent session that used a browser. It names the agent, which
browser it uses, the sites it reads, the sites it acts on, its last 20 steps and the approvals still
waiting. A step is a verb such as "Opened" or "Clicked or typed", a site and a time. Guard never keeps page
content or typed text for this list.

**Stop** ends browser use for that session. Guard drops the connection of a browser started through
[Protocol protection](#protocol-protection), refuses every later browser call of the session with one
plain line, and removes its session grants. It cannot be undone: start a new session to use a browser
again. **Pause** refuses the calls until you choose **Continue**.

Guard also pauses a session on its own. When one session asks for more than five different browser
approvals in ten minutes, the next one is not another card. The page shows that the session is paused,
with three choices: **Continue**, **Stop the session**, or **Block the site** that caused most of the
asks. Repeating a call that already waits for an answer does not count again. Change the number under
**Settings → Browser → Too many asks**, or with `browser_ask_cap` (1 to 100, default 5) in Guard's own
settings file or in a managed policy. Guard ignores the key in a project file.

What this does not cover:

- A browser driven by shell commands, such as a Playwright script, has no browser session to stop.
- A browser call that names no session cannot be paused or stopped on its own.
- When Guard's fast path is not running, the approval past the limit can still appear as a site card.
  The session is paused from the next call.
- Watch files no approvals, so nothing counts toward the limit there. Stop and Pause still hold in Watch.

### Recent sessions

Guard keeps a short record of each browser session on this computer for 30 days: the agent, the kind of
browser, the first and last time, and how often each step happened on each site. It keeps no page
address beyond the site, no page text, no file name and nothing that was typed. Guard sends none of it.

**History as text** holds the 100 latest sessions for you to copy, and **Forget this history** removes
all of it. Guard keeps at most 2,000 sessions, and at most 500 different steps in each. A session driven by shell commands, such as a Playwright script, has no record.

### When a session ends

When the AI tool closes a browser driver that runs through Guard:

- the grants you gave for that session only are removed. If Guard is killed first, they stay listed
  until they expire, but no later session can use them;
- the connection between the driver and the browser is closed, and nothing listens on its port;
- a browser Guard started is closed, and Guard removes its temporary profile;
- Guard writes the folder that holds the session's downloads to the driver's log. The files stay.

A browser you started yourself stays open.

### Browser rules for a team or this computer

These keys make browser protection stricter, or name sites that need no card. Set them in Guard's own
settings file (`config.toml` in Guard's home folder) or in a managed policy. The first five are also
under **Settings → Browser → Browser rules**. Guard ignores all of them in a project file.

| Key | Default | What it does |
| --- | --- | --- |
| `browser_own_browser_allowed` | `true` | `false` refuses every call that drives the user's own browser. |
| `browser_high_stakes_always_ask` | `false` | Asks for each high-stakes step, such as paying, sending or deleting, even where you chose **Always allow**. |
| `browser_site_bound_passwords` | `false` | Refuses a password the agent types itself. A [password saved for the site](#save-a-secret-for-one-site) still works. |
| `browser_relay_required` | `false` | Refuses the user's own browser unless [protocol protection](#protocol-protection) covers it. |
| `browser_pinned_drivers_only` | `false` | Refuses a driver whose launch does not name one exact version. |
| `browser_read_sites` | empty | Opening and reading these sites needs no card. |
| `browser_act_sites` | empty | Reading and routine steps, such as clicking a link or typing in a search box, need no card on these sites. High-stakes steps still ask. |
| `browser_blocked_sites` | empty | Refuses every call on these sites. |
| `browser_ask_cap` | `5` | Pauses a session that asks for more approvals than this in ten minutes. |

A site is a host name, such as `docs.example.com`, and covers its subdomains. The read and act lists hold
up to 200 sites each. They apply to browsers started for the agent, never to the user's own browser,
and only to pages opened over HTTPS.

When a managed policy and the settings file both set a key:

- a switch takes the stricter of the two;
- blocked sites from both apply;
- a managed read or act list replaces the one in the settings file.

If the managed policy locks a switch or the blocked sites, you can still save a stricter value of your
own: turn a protection on, or block more sites.

A refusal here beats every saved approval and grant, and it shows no card. It names the setting instead.

What these rules do not cover:

- With `browser_pinned_drivers_only`, a driver started as a plain program, from a version tag, from a
  remote address, or built into the AI tool counts as not pinned.
- `browser_site_bound_passwords` works from what the tool says about the field. A tool that types without
  naming a password field is not recognized.
- If Guard cannot tell which site or browser a call is for, the call gets its ordinary review.
- In Watch, Guard records what a rule would have stopped and stops nothing.

## Connect a browser driver

When an agent needs browser tools that are not connected yet, Guard connects them for you from a
link. You do not edit MCP settings by hand.

1. In Claude Code or Codex, ask the agent for browser work, or ask it to set up browser tools. If
   no browser driver is connected to that AI tool, Guard hands the agent a link to the connect page,
   and the agent passes it on to you. Cursor's prompt hook cannot hand the agent a note, so in
   Cursor run `hol-guard browser connect <driver> --harness cursor` for the link. You can also open
   the page yourself from **Connect a driver** under **Browser sessions** in the Browser area.
2. The page (`/extensions/browser/connect/<driver>/<ai-tool>`) shows the exact change: the settings
   file, the server name and the entry Guard adds. When you open the page from the Browser area,
   you can switch between **Claude Code**, **Codex** and **Cursor** at the top of the page. A page
   opened from an agent's link stays on the AI tool the link names; for another AI tool, ask for a
   new link or open the page from the Browser area.
3. Press **Connect**. Guard writes that one entry and keeps the other settings. Codex's TOML file
   keeps its comments and layout. Cursor's JSON file is written out again with its key order,
   indentation and line endings, but inline objects and arrays become multiline and blank lines
   between entries are dropped. For Claude Code, Guard runs Claude Code's own `claude mcp`
   commands, so Claude Code writes its own file and its other entries stay as they were. A copy of the previous file is kept in Guard's
   backups.
4. Restart the AI tool or start a new agent session. A session that is already running does not load
   new MCP servers.

| Driver              | Entry Guard adds                                  |
| ------------------- | ------------------------------------------------- |
| Playwright MCP      | `npx -y @playwright/mcp@0.0.86 --isolated`         |
| Chrome DevTools MCP | `npx -y chrome-devtools-mcp@1.14.0 --isolated`     |

| AI tool     | Settings file                                                  |
| ----------- | -------------------------------------------------------------- |
| Claude Code | `~/.claude.json` (or `$CLAUDE_CONFIG_DIR/.claude.json`)        |
| Codex       | `~/.codex/config.toml` (or `$CODEX_HOME/config.toml`)          |
| Cursor      | `~/.cursor/mcp.json`                                           |

Both drivers start with `--isolated`, so each session gets a fresh browser profile and the agent
never reaches the browser you are signed in to.

Each entry names one exact driver version. When you press **Connect**, Guard also records that
package and version, with the registry's integrity value, in its package policy store. When the AI
tool then starts the driver, Guard's package policy allows that exact version without asking, as
long as the only finding about it is that Guard has no intelligence on it yet or that Guard Cloud
rates it low or medium from package signals (a browser driver starts processes, which earns a medium
rating). A published advisory, a malware or KEV match, a high rating, or another package in the same
launch still asks.

A floating tag such as `@latest`, a bare package name, a range, or any other version starts whatever
the registry hands out that day, so Guard keeps asking about it, and the card says first: "This is not
the driver version you connected." When the driver is already connected through an entry like that,
`hol-guard browser connect`, `hol-guard browser doctor` and the connect page say so. Where Guard can
change that entry for you, the Browser area shows "Pin this driver": one confirmation replaces the
package word with the exact version, leaves the rest of the entry alone and records the version. Each
confirmation changes one entry. An entry that already runs through Guard's relay, or that another
entry's pinned version stands in the way of, is changed by hand: put in the exact version Guard shows,
then connect again so Guard records it.

The card that holds such a start can offer three answers. "Pin and allow" makes that same change and
then allows this start once. The held start still runs the newest version that one time; later starts
use the pinned one, so restart the AI tool afterwards. If anything in the entry changed since the card
was shown, Guard pins nothing and allows nothing. The answer appears only when exactly one of your
entries has the start command on the card. Guard does not offer to pin an entry of yours on Windows,
or on a disk that cannot replace a file in one step: change the version by hand there. "Allow once"
leaves the entry
as it is, and "Always allow this entry as it is" remembers the start command, which can then run a
newer version than the one you checked. Blocking and wider choices stay under "More choices". Guard moves the
pinned version forward in its own releases, after the newer driver has been out for at least a week.
An entry you connected earlier keeps the version it names and the version Guard recorded for it, so
it goes on starting without a prompt; the connect page reports it as not on the current version.

If Guard's store does not exist yet when you connect (Guard has never run in that home), the entry is
still written but no version is recorded, and the first launch asks as before.

Guard writes nothing when:

- the driver is already connected and turned on, under any server name. The page says so. An entry
  that runs the driver but is turned off (`enabled = false` in Codex) is reported, and Guard leaves
  turning it back on to you.
- the file would grow past the size Guard changes safely.
- the file already has a different entry with the same server name, or Guard cannot read the file.
  The page shows the problem and the entry it would have added.
- the file changed after you opened the preview, or changed while Guard was writing it. Press
  **Review again** to see the new preview. If the file changed in the moment Guard wrote it and
  Guard could not put the other version back, it keeps that version beside the file and names it.

Each confirmation is valid once. The connect routes refuse requests from agent shells, so an agent
cannot connect a driver for itself. A link opens only the connect page, connects only the driver and
AI tool it names, and expires like any other Guard dashboard link. To connect a different pair, ask
the agent for a new link or open the page from the Browser area.

### Protocol protection

A browser driver talks to the browser over the DevTools protocol. With protocol protection on, Guard
relays the driver's protocol traffic as well as checking the agent's tool calls. Setup messages are
handled separately from individual calls. When a command is outside the approved call's scope, Guard
makes a separate decision. If it blocks the command, the driver gets an error.

It is on by default for the two drivers in the table above, when all of these are true:

- the AI tool starts the driver through Guard's MCP relay. `hol-guard install <ai-tool>` sets that up
  for Codex, Cursor, Copilot, Cline, Hermes and OpenCode. Run it after you connect a driver, then
  restart the AI tool.
- the entry starts exactly the version and options Guard connects, through `npx`.
- Google Chrome is installed in its standard place.

Guard also checks where pages go. A link, a timer, a script, a redirect, a form or a popup that leads to
another site is held before the page loads, and you get a card for that site. The held load fails at
once rather than waiting for your answer, so after you allow it the agent has to open the page again.
After you allow a site, the agent can open and read its pages for the rest of the session. Clicking and
typing there still ask.

Most drivers' clicks and typing name no address, so on their own Guard cannot say which site they act
on. Once Guard's MCP relay has decided a call in the session, it checks which page is open first. The
card for the first click then names the site, and "Routine calls on <site>" covers the later ones there.
Until you restart the AI tool after `hol-guard install`, the relay is not in use, and each click or
typing asks without naming a site.

For this read list a site is wider than an origin: it is the registrable domain with its scheme. After you
allow `https://docs.example.com`, the agent can also open and read `https://www.example.com` without a
card. A page on another registrable domain still gets a card. An IP address or a single-label host is
kept as its exact origin.

Chrome DevTools MCP can act in a tab other than the selected one, by the tab's number. Guard knows the
site of the selected tab only, so an allowed site does not cover a call that names another tab. That
call asks. When the agent selects the tab first, Guard reads its site and an allowed site counts again.

For browsers Guard starts, it uses a fresh Chrome profile. On normal disconnect, Guard closes that
browser and tries to remove the profile. If cleanup fails, the folder can remain on disk. Guard does
not start, close, or remove the profile of a browser you supply yourself.

The Browser area shows one of three states for each connected driver:

| State         | What it means                                                                                                            |
| ------------- | ------------------------------------------------------------------------------------------------------------------------ |
| On            | The next start of this driver goes through Guard.                                                                        |
| Off           | The driver may start its own browser or connect to an existing one. Guard checks its tool calls only. |
| Not available | Guard cannot sit between this AI tool or browser and the driver. Today that is a server Claude Code starts from a plugin or a project file, and Firefox and WebKit in any tool. |

If Chrome is missing, or Guard cannot open its local listener or create the profile folder, the driver
starts its own throwaway browser as it did before. Guard writes the reason to the MCP server's log and
still decides each browser tool call. A driver you point at your own browser is different: with
`HOL_GUARD_BROWSER_RELAY=managed` it starts through Guard or it does not start.

**To turn it off,** set `HOL_GUARD_BROWSER_RELAY=off` in the `env` of that driver's entry and restart
the AI tool. Guard goes back to checking the tool calls only. Remove the line to turn it on again.

Known limits:

- The page reads the settings file, so it says what the next start does. If Chrome then fails to start,
  the driver reports a connection error, and the page still shows the state from the settings.
- On reconnect, a Guard-started browser starts with a new profile, without the old tabs.
- Driver tools that change the browser itself, such as clipboard access or a Lighthouse audit, can be
  held even after you allow the call.
- Going back to a page the browser kept in memory, or a page that replaces itself with inline data, is
  not held.

## From the terminal

```bash
hol-guard browser status
```

```bash
hol-guard browser asks
```

```bash
hol-guard browser sites list
```

```bash
hol-guard browser sites block https://shop.example.test
```

```bash
hol-guard browser sites forget example.test
```

There is no command that allows a site. `hol-guard browser sites allow SITE` only says where to do
it: on the site's approval card, the next time Guard asks. A command the agent could run for itself
must never be able to allow what Guard asks you about.

```bash
hol-guard browser grants list
```

```bash
hol-guard browser grants revoke <decision-id>
```

```bash
hol-guard browser stop <session>
```

```bash
hol-guard browser stop --all
```

```bash
hol-guard browser state
```

```bash
hol-guard browser state --forget
```

```bash
hol-guard browser forget-device
```

`browser asks` lists the browser calls that wait for your answer: the card's headline, the site and the
class. A call is `routine` when it is one plain step, such as opening a page or a click, on a site Guard
can name, and the card has nothing else to point out. Every other call is `strict`. The Desktop app reads
the same list with `--json`: a notification can answer a routine card, and a strict one opens the full
card. The command only lists; it cannot answer.

`browser state` prints the [recent sessions](#recent-sessions) as text, and `--forget` removes them.
`browser forget-device` does what **Forget this device** does in the Browser area.

```bash
hol-guard browser weekly-note off
```

`browser weekly-note` takes `on`, `off` or `seen`. `seen` closes the note that is showing; `off` stops
Guard from writing one.

`browser stop` ends browser use for one session, or for all of them. `hol-guard browser status` lists the
sessions. There is no command that continues a paused session: do that in the Browser area.

A site is an origin (`https://shop.example.test`) or a registrable domain (`example.test`). Commands
that change something show the preview and ask before applying; `--yes` skips the question and
`--json` prints machine-readable output.

To get a connect link from the terminal:

```bash
hol-guard browser connect playwright --harness claude-code
```

It prints the change and a link to confirm it in the dashboard. Nothing is written from the terminal.
`--json` prints the same preview as JSON with the link in `confirm_url`. The driver is `playwright`,
`chrome-devtools` or a profile id such as `browser.playwright-mcp`, and `--harness` is
`claude-code`, `codex` or `cursor`.

The link is signed by the Guard service for this Guard home, whether you started it with
`hol-guard daemon ensure` or through the desktop app. When no link can be made, the command says why
instead, and `--json` puts the same reason in `confirm_link_error` (`code` and `message`):

| Code                           | What to do                                                                                         |
| ------------------------------ | -------------------------------------------------------------------------------------------------- |
| `guard_service_not_found`      | Start Guard (`hol-guard daemon ensure` or the desktop app), or pass the app's `--guard-home`.      |
| `guard_service_key_unreadable` | Run the command as the user that runs Guard, or run `hol-guard daemon repair`.                     |
| `guard_service_unverified`     | The recorded service did not prove its identity. Run `hol-guard daemon ensure` or restart the app. |
| `confirm_link_unsigned`        | Update HOL Guard, then run the command again.                                                      |

Each message names the Guard home it checked, and its `hol-guard daemon` command carries that home as
`--guard-home`, so the recovery acts on the same Guard as the connect command.

Playwright MCP can also be connected without a link from **Connect a driver** under **Browser
sessions** in the Browser area. Other drivers need the link from this command.

After you confirm, the connect page lists what Guard changed under **What Guard changed**: the settings
file and the entry, the copy of the earlier file, and the driver version Guard recorded.

If the AI tool was not restarted after connect, it still runs the server it had before. Guard finds
it, keeps asking about its browser calls, and says "Restart <tool> to finish connecting" in the Browser
area and in the text the agent gets back.

### Save a secret for one site

```bash
hol-guard browser secret add shop-login --site https://shop.example.test
hol-guard browser secret list
hol-guard browser secret remove shop-login
```

You can do the same under **Saved passwords** in the Browser area.

`add` asks for the value and keeps it in the system keychain, together with the site it belongs to.
It never shows the value again. An agent that has to sign in types `{{guard:shop-login}}` into the
password field, and Guard puts the real value in on its way to the browser. The agent's transcript
holds the placeholder only.

- The page must be on exactly the site you named. On any other site the fill is refused and nothing is
  typed.
- **Agents may sign in here without asking** is on when you save a password in the Browser area or type
  it at this command. The first fill on that site is then quiet, together with a user name. The third
  try within ten minutes asks, and so does a site with two saved passwords.
- To be asked first, clear that choice in the form, or add `--ask-first` to the command. A value piped in
  with `--value-stdin`, and every password saved before this choice existed, also asks the first time.
  The card names the secret and the site. After you allow it, later fills on that site are quiet.
- A step that also types other text, or that submits the form, is decided like any other step.
- It works in a browser Guard started, because Guard has to be on the connection to the browser. In
  any other browser Guard never puts the value in. The fill is refused, or, where Guard sees only the
  agent's hook, it is reviewed like any typing and at most the placeholder is typed.
- Guard types it only into a password field, and removes the value from what the browser sends back.
  A script on the page can still read the field, as it can when you type there yourself.
- While a filled password field is on the page, Guard holds a screenshot when the page shows the value,
  or has a canvas, a video or a large embedded image that Guard cannot read.

### Check a connection

```bash
hol-guard browser doctor
```

For each AI tool with a browser driver entry, the command checks that the entry starts the driver,
pins an exact version, runs with `--isolated`, that Guard's hooks are installed in the tool, that the
tool was restarted after connect, and that Guard's approval center is running. Each failed check
prints the fix under it, and the command exits 1. `--harness claude-code|codex|cursor` checks one AI
tool, and `--json` prints the checks as JSON. The command only reads.

The entry Guard adds runs with `--isolated`: the agent gets its own browser with an empty, temporary
profile and does not see your signed-in Chrome tabs, cookies or saved logins. Guard does not change a
browser entry that is already in the settings file, and it reports such an entry as already
connected. Check any existing entry for a persistent profile such as `--user-data-dir`, or for a
missing `--isolated`, before you rely on it.

To see what Guard would decide for a call without running it:

```bash
hol-guard browser explain --driver browser.playwright-mcp --tool browser_click --args '{"element":"Submit"}'
```

## Find out why Guard asked

To see why a browser card appeared, run:

```bash
hol-guard browser why last
```

Use a request id from the approval card instead of `last` to pick one card; `last` is the newest
browser review. The answer names the rule's action and the facts Guard used, such as the driver, the
intent and the site, with the stored field each one came from. For every reason it says, in plain
words, why that reason applies and the smallest grant or setup change that would have kept it quiet.
Some reasons, such as a password field, have no quiet path and say so. Add `--json` for the same
answer as JSON. Nothing is written or sent.

The command also explains a step Guard held without asking, a web fetch included. It says what would
have gone where, that nobody was interrupted, and where to allow the step. A step Guard made safe, by
typing a saved password itself, has no review to explain. The **Browser area** counts those steps in
the weekly note.

## Report a prompt that should not have asked

If a card appeared for a routine task that should have been quiet, or asked more than once for the same
site in one task:

1. Run `hol-guard browser report-prompt <request-id>` with the request id from the approval card.
   A held step works too: use its **This was wrong** button, or the request id `browser why` prints.
   For a held web fetch or web search, use the button: the command reads browser steps only.
   It prints an anonymized case for a public issue: every argument value is a placeholder and every
   site is synthetic. Nothing is written or sent.
2. Run `hol-guard browser explain` with the same driver, tool and arguments, and note the result.
3. Open an issue with that case and the explain output. Check that no real site name, account or
   path is left; use synthetic ones such as `example.test`.

A scheduled job in the public repository also compares each built-in driver profile with the tools of
the driver's reviewed release and its newest release. The job fails when a tool was added, renamed or
removed, so a profile does not go out of date unnoticed. A new tool keeps asking until a reviewed
profile lists it.

Do not quiet it with a broad allow rule. A site grant or "Always allow this action on this site"
covers the task without opening sensitive surfaces.

## Providers

Site-reputation providers can add findings to a browser card, for example that a site is new or known
to be risky. Connect and manage them from **Settings → Browser**; the retired
`/extensions/integrations` address opens it. Each provider has its own page under `/extensions/provider.<slug>`,
which shows how often it caused a review and the reasons you stopped being asked about.

A provider can only make Guard more careful. A `caution` from an unverified publisher is a finding
only, and noise caps limit how many reviews a provider can add. To quiet a provider that asks too
often, set its effect to `observe` on its page or from a terminal, or disconnect it:

```bash
hol-guard integrations disconnect provider.<slug>
```

See [provider-integrations.md](provider-integrations.md) for every setting.

## Related

- [Automatic approval pages](approval-browser-policy.md): stop Guard from opening a browser tab for
  an approval.
- [Approval invariant](approval-invariant.md): how Allow once and Always allow are honored. Site
  grants are offered only for actions a site grant can cover; sensitive actions are asked every time.
- Design records: [CDP relay](adr/0017-browser-cdp-relay.md),
  [provider integration authority](adr/0018-provider-integration-authority.md) and
  [browser driver identity](adr/0019-browser-driver-identity.md).
- [Browser release checks](browser-release-checks.md): the live session and the hijack set that run
  against an installed build.
- Contributing: [browser driver profiles](extensions/browser-driver-contributing.md) and
  [provider integrations](extensions/provider-integration-contributing.md).
