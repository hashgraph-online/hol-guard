# How Guard protects browser use

AI agents can open websites, click and type for you. HOL Guard checks each browser step before it
runs. Every step falls into one of four classes.

## 1. Quiet

Guard lets the step run and shows nothing.

- A routine step on a site you already allowed for this task.
- A routine step on your own local development page, in a browser that holds no sign-ins.
- Opening or reading a site on the read list, in a throwaway browser.
- Looking at a page the agent opened itself, in a browser built into your AI tool, when that tool asks
  you about new sites.
- An ordinary click or a plain search on a new site, in a throwaway browser that Guard started, while the
  agent has read nothing of yours.
- Signing in with a password you saved in Guard for that site, unless you chose to be asked first.
- A plain document the agent downloads from a site you allowed.

Guard sometimes makes a step safe instead of asking about it. It types a saved password itself, so the
agent never sees it. It checks a downloaded file before the agent can open it.

## 2. Held

The step does not run, and nobody is interrupted. The agent is told why, and what it can do instead.

- Text from one place on its way to another site, in an address, a search or a script. That can be a
  line of a file, a value from a page you are signed in to, or a cookie.
- An address the agent wrote itself, on a site it has not used yet, with a long random part Guard cannot
  explain.
- A script on a page, when the browser has a tool that reads the page.

If the agent tries the same step again, Guard asks you. After three held steps in one session, Guard
pauses it and shows one card, because a page may be steering the agent.

The Browser area lists every held step. There you can allow it once, always allow it, or choose **This
was wrong** to keep a report on this computer.

## 3. Asks once

Guard shows one card. Your answer can cover the rest of the task, so the next routine step on that site
is quiet.

- The first routine step on a new site.
- The first time an agent wants to use your own browser, where you are signed in.
- A browser tool Guard does not know yet.

A normal task should cost about one card per site.

## 4. Asks every time, or stops

Some steps can cost you money, share a secret or change something you cannot undo. Permission for a site
does not cover them.

- Paying, publishing, deleting or sending something.
- Using a tool a page offers to agents, unless you always allowed that tool on that site.
- Typing a password, a one-time code or payment details.
- Reading or changing cookies and site storage.
- Running a script that does more than read the page, uploading a file or giving a site your camera.
- Anything on a site you or your administrator blocked. Guard stops this one without asking. In Watch
  mode it only records it.

## Reading a card

Every card has the same parts:

| Part | What it tells you |
| --- | --- |
| The headline | Which agent wants to do what, and on which site |
| "You asked" | Your own last request, where the AI tool passes it on. Compare it with the headline. |
| "If you allow" | What happens next if you say yes |
| **Allow once** | Runs this one step |
| **Always allow** | Keeps allowing exactly this step until you remove the choice |
| **More choices** | Covers routine steps on this site for a while |
| **Deny** | Stops the step. The agent is told, and can try something else. |

If the headline does not fit what you asked for, choose **Deny**. A page can carry hidden text that
tells an agent what to do, and a mismatch is how you notice it.

## When a site needs you

Some sign-ins need a code from your phone, a passkey or a puzzle. Guard then hands the browser to you.
While it is yours, the agent gets no text, picture or key press from the page. Your turn ends when you
give the browser back, when Guard sees that the sign-in is done, or after ten minutes.

## What Guard does not do

- It does not judge whether a website tells the truth.
- It does not see steps in a browser that no protected agent controls, such as your own clicks.
- For a tool that clicks on a picture of the screen, it cannot tell which site the click lands on. The
  card says so.
- It cannot stop every word. One common word, or a yes or no hidden in which link the agent opens, looks
  like normal use. Guard limits how many addresses an agent can write itself, which limits how much can
  leave this way.
- It does not check what a page sends by itself, without the agent.
- For a browser built into an AI tool, it sees the agent's steps but not the traffic. If a page moves by
  itself after a check, Guard notices at the next step.
- It cannot read the text in a screenshot. After a picture of a private page, Guard is stricter about
  the addresses the agent writes, but it cannot compare them with the picture.
- It cannot tell a frame of another site apart from the page around it.
- It cannot make the AI model harder to fool. Its checks work the same when the model is fooled.

## Changing your mind

Open the Browser area in Guard to see what each agent may do, stop a running session, or remove a
choice. From a terminal:

```bash
hol-guard browser status
hol-guard browser stop <session>
hol-guard browser stop --all
hol-guard browser grants list
hol-guard browser grants revoke <decision-id>
```

## Read more

- [Look up a card by its headline](browser-card-troubleshooting.md)
- [Browser protection in detail](browser-protection.md)
