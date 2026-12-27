# How Guard protects browser use

AI agents can open websites, click and type for you. HOL Guard checks each browser step before it
runs. Every step falls into one of three classes.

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

## 2. Asks once

Guard shows one card. Your answer can cover the rest of the task, so the next routine step on that site
is quiet.

- The first routine step on a new site.
- The first time an agent wants to use your own browser, where you are signed in.
- A browser tool Guard does not know yet.

A normal task should cost about one card per site.

## 3. Asks every time, or stops

Some steps can cost you money, share a secret or change something you cannot undo. Permission for a site
does not cover them.

- Paying, publishing, deleting or sending something.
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

## What Guard does not do

- It does not judge whether a website tells the truth.
- It does not see steps in a browser that no protected agent controls, such as your own clicks.
- For a tool that clicks on a picture of the screen, it cannot tell which site the click lands on. The
  card says so.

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
