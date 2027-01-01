# Tool output and usage

This page answers three questions: does Guard change what your AI app sees from its tools, how do you get the raw output, and how much did each app actually use.

## What Guard does to tool output

Guard never shortens, summarizes or rewrites tool output to save tokens. After a tool runs, Guard's hook scans the output for secrets, such as an API key or a private key, and decides one of these:

- **Pass it on unchanged.** This is what happens to almost all output.
- **Block it** when it contains a secret, or when the scan cannot finish in time.
- **Keep only the first part** when the output is too big to scan in full (over 5 MB of text, or nested too deeply). Guard scans the first 1 MB and blocks the output if that part holds a secret.

How much of a block or a cut the model sees depends on the app. Pi, Oh My Pi and the Cline plugin let Guard replace the result, so the model gets Guard's message, or the scanned first 1 MB, in place of the output. In Claude Code, Codex, Cline's native hooks and the other apps, Guard's hook runs after the tool has already returned. Guard adds its message, for example "HOL Guard blocked this output because it contains sensitive content.", but the app can still pass the output itself to the model. [Harness support](../harness-support.md) and the [Cline protection contract](../cline-local-protection-contract.md) cover each app's limits.

CIGAR adds to a prompt and takes nothing away: when it is on, each prompt you send gets the few parts of your project that match it, with the file and lines each part came from. CIGAR itself leaves your prompt, the chat and tool output as they are.

In Codex, the first prompt after the app shortened a chat to a summary gets one more thing: the agent's own closing answers from before the summary. Codex's summary keeps your messages and drops the agent's answers, so a finding from an earlier job would be lost. Guard reads the answers from the session file Codex names in its hook, takes only those of turns that changed no file, hands back at most 4,000 characters, and keeps no copy.

Never trimmed to save tokens, in any version:

- command, test and build output;
- file reads;
- search results;
- diffs;
- anything an MCP server returns.

## Getting the raw output

Guard does not keep a copy of output it blocks or cuts. The tool has already run by then, so running the command again repeats whatever it did. Rerun it yourself, in a terminal outside the AI app, only when it is safe to repeat, such as a read, a search or a test run. For a long output, send it to a file and open the file.

## Why Guard does not trim output to save money

Guard tested it. On 2026-11-05 a long six-step coding task was run five times per arm with and without a trial hook that trimmed test output, collapsed repeated diffs, capped search results and dropped repeated file reads. The trial hook was never shipped.

| Harness | Model | Paid per run, without | Paid per run, with trial hook | Change |
|---|---|---|---|---|
| Codex | gpt-6-luna, medium reasoning | $0.0518 | $0.0559 | +7.9% |
| Claude Code | claude-haiku-4-5 | $2.7878 | $2.7399 | -1.7% |

The hook cut the tool output the model saw (13% on Codex, 30% on Claude Code), but the bill hardly moved. Providers bill input they have already seen, a cached prefix, at a fraction of the full input price. Most of a long session's cost comes from how many model requests it makes and the fixed context each request re-reads, and a tool hook changes neither. On Claude Code only one run in five passed in each arm, so that row is not a clean comparison. The full table, prices and method are in the [long-task benchmark](../../benchmarks/cigar-long-task.md).

## What `hol-guard context lean` does to the bill

`hol-guard context lean on` makes Codex sum up the older turns of a long chat once it passes a size. Guard measured a size of 60,000 tokens on 2026-12-22 with Codex (gpt-6-luna, medium reasoning) in nine pairs of long chats, the same tasks in the same order with and without the limit. Each chat held 36 or 39 tasks. In five pairs Guard's hooks and context assistance were on; in four pairs Guard was off.

| Chats | Paid, no limit | Paid, 60,000 limit | Change | Smallest and largest change in one chat |
|---|---|---|---|---|
| With Guard, 5 pairs | $1.05 | $0.59 | -44% | -19%, -54% |
| Without Guard, 4 pairs | $1.06 | $0.55 | -48% | -33%, -62% |

What it cost in quality: with the limit Codex passed 179 of 236 checked tasks, without it 192. A gap that size can come from chance, but it can also be real. Three of the chats with Guard also asked for facts stated once, early in the chat. Codex used 29 of those 30 facts with the limit and all 30 without it. Those were facts the user had stated. What only the agent had found out was lost more often: a later job that needed such a finding passed 9 of 28 times after a summary. With the agent's earlier answers handed back by Guard, the same chats passed it 25 of 28 times. This is one job on one benchmark, measured on 2026-12-23.

Expect less on real work. The chats in the first table were long, and many of their tasks had nothing to do with each other. A chat that never reaches the size does not change at all. A smaller limit is not better: 45,000 saved 2 to 3 points more, and an earlier test at 30,000 barely changed the bill, because Codex summed up often and read files again at full price each time.

Your size can be larger than the one measured here. These chats went on with about 30,000 tokens after a summary. Real chats with long instructions or many tools go on with more, and at 60,000 they would be summed up again after a few requests. So [Guard leaves room above your own chats](runtime-controls.md#codex-summary-size). For larger sizes there is less evidence: one round of long chats at 90,000 tokens cost about as little as the same round at 60,000, and sizes above that were only worked out from the token counts of one developer's chats, where 100,000 to 150,000 came out best.

### What it does on Claude Code

`hol-guard context lean on --app claude-code` was measured on 2026-12-27 with Claude Code (Claude Haiku 4.5) in long chats of 36 tasks each. Every chat was run with the same tasks in the same order without Guard and with Guard plus the 48,000 token size. "Tokens" counts everything sent and received, cached or not.

| Setup | Chats | Tokens | Paid | Tasks right, no Guard | Tasks right, this setup |
|---|---|---|---|---|---|
| Guard and the size | 6 | -63% | -45% | 136 of 216 | 166 of 216 |
| Guard, the size and `--no-subagents` | 3 | -72% | -57% | 66 of 108 | 82 of 108 |

The second row was measured in three of the six chats, against the same chats without Guard. In those three the first setup alone saved 62% of the tokens. Single chats ranged from -54% to -68% with the first setup and from -68% to -76% with the second.

What these numbers do not show:

- These were long chats with many separate tasks. A chat that never reaches the size gets no notes and no summary, and saves only what Guard's hooks save by themselves.
- Only Haiku was measured. More tasks came out right here, but a larger model may gain less or nothing.
- No task in the test used a sub-agent, with or without the option. What losing them costs on work that needs them was not measured.
- The measured setup used separate hook scripts, not the version in Guard.

The version in Guard was measured by itself on 2026-12-30, in two more chats of 36 tasks. It saved 68% of the tokens (67% and 70%) and 54% of what was paid, with 54 of 72 tasks right against 39 without Guard. Two chats show the direction, not an exact rate.

With `--no-workflows`, the same two chats saved 71% of the tokens (70% and 72%) and 56% of what was paid, with 54 of 72 tasks right. Sub-agents were available, but no task used one, and no task needed a workflow.

The first version of it did worse: its notes left too little room for your own messages. In three chats it saved 64% of the tokens and 46% of what was paid, but got 67 of 108 tasks right against 71 without Guard, and in the last of them only 21 of 36 against 29. Mostly tasks that needed a rule or fact from early in the chat went wrong. The messages now get all the room the current job leaves. The cause was found on the same set of tasks, so your own chats can come out differently.

### A long list of jobs in one message

A chat that works through a long list by itself loses more. On 2026-12-23 Codex got one message asking it to do all 75 jobs listed in a file, in four chats for each setup. The size here was 70,000. The limit halved the bill again, but fewer jobs came out right:

| Setup | Paid per chat | Jobs right | Jobs right that needed an earlier rule or fact |
|---|---|---|---|
| With Guard, no limit | $0.63 | 234 of 300 | 36 of 40 |
| With Guard, 70,000 limit | $0.32 | 205 of 300 | 25 of 40 |
| Without Guard, no limit | $0.61 | 212 of 300 | 36 of 40 |
| Without Guard, 70,000 limit | $0.30 | 203 of 300 | 30 of 40 |

The jobs in the last column needed a rule or a fact the file had given earlier. They are part of the total, and they fell furthest for their number: from 90% right to 63% with Guard and to 75% without it. The other jobs fell from 76% to 69% with Guard and from 68% to 67% without it.

Those rules stood in a file. Codex keeps your own messages through a summary, but not what it read. Put a rule that has to hold for the whole chat into your message or into `AGENTS.md`, and leave the limit off for a long list whose later jobs build on earlier ones.

[Runtime controls](runtime-controls.md) describes the command.

## Seeing what each app used

`hol-guard context usage` prints, for today and the last 7 days, what Codex and Claude Code used on this computer. The dashboard's CIGAR **Usage** tab shows the same numbers. Add `--json` for the full data.

```text
$ hol-guard context usage
Model usage from each tool's own records on this computer, today and over the last 7 days.

Codex: 1 session
                                       Today         Last 7 days
  Input at full price                 54,600              54,600
  Input read from cache            2,164,800           2,164,800
  Input written to cache                   0                   0
  Output                              16,800              16,800
  Model requests                          12                  12
  Chat summaries                           1                   1
  After a summary, each request sent again what its chat went on with: about 32,000 tokens, at most 8% of all input.
  That part holds the summary, the messages the app kept, your instruction files, and the skills and tools it loads. A new chat starts without the summary.

Claude Code: no sessions in the last 7 days.

Guard does not read usage records from Copilot, Cursor, Gemini, OpenCode or Pi, so they are not counted here.
```

Each row comes from the app's own usage record, not from an estimate:

- **Codex:** the `token_usage_record` entries in each session file under `~/.codex/sessions` (or `$CODEX_HOME/sessions`).
- **Claude Code:** the usage on each reply in each session transcript under `~/.claude/projects` (or `$CLAUDE_CONFIG_DIR/projects`). A reply Claude Code writes twice is counted once.

The two lines under a table show up once a chat was summed up. They count, for each request after a summary, the size of the first request that followed that summary, or the whole request when it is smaller. The records do not say what a request was made of, so the share is an upper limit. The app sends that part with every request until the next summary. When it is a large share, shorter instruction files, fewer skills and tools, or a new chat for a new job bring it down. Summing up earlier does not, because the chat still goes on with that part. Helper agents that Claude Code writes into the same transcript are left out.

| Row | Meaning |
|---|---|
| Input at full price | Input the app reported as not read from the cache. This includes input sent again after the cache expired. |
| Input read from cache | Input the app reported as read from the provider's cache, billed at a fraction of the full price. |
| Input written to cache | Input stored for later reuse. Claude Code bills it above the full price; Codex reports none. |
| Output | Tokens the model wrote. |
| Model requests | Calls to the model. One prompt can make many. |
| Chat summaries | Times the app shortened the chat so it could keep going. |

The numbers count with CIGAR on or off, and Guard sends them nowhere. Guard keeps a local cache, `context-usage-meter.json` in the Guard home, holding for each session file of the last 7 days: its full path, how far Guard has read it, its per-day totals, its model and folder name, and, for Claude Code, the last 16 characters of up to 1024 reply ids so a reply written twice is counted once. Later counts then read only what was added. The first count reads every session from the last week and can take a minute on a long history.

Guard does not read usage records from Copilot, Cursor, Gemini, OpenCode or Pi. Their usage is left out rather than guessed.

## What CIGAR saved

Below the usage numbers, `hol-guard context usage` and the **Usage** tab estimate how many tokens CIGAR saved over the last 7 days. The dashboard draws it as one bar: the solid part is what the helped sessions used, the striped part is the estimated saving.

```text
CIGAR saved about 1,900,000 tokens in the last 7 days. This is an estimate.
  It handed 18 prompts about 14,300 tokens of code.
  Of 31 files it showed, the agent opened 6 again anyway.
  How: the lowest saving Guard measured on ordinary work (Claude Code 21%, Codex 23%), counted for a few model requests per prompt at most.
```

Guard cannot run the same work again without CIGAR, so the saving is an estimate, and every place that shows it says so. It is built from:

- **Measured:** each session where CIGAR added project code to a Codex or Claude Code prompt, how many prompts it helped, how much code it added (counted as characters ÷ 4), which files that code came from, and which of those files a later tool call in the session named anyway. Tokens used come from the app's own session record, read the same way as the usage numbers above.
- **Estimated:** for each session, the smaller of two numbers. Real savings vary with the task.
  - **By share:** used × rate ÷ (1 − rate). The rate is the lowest share of tokens saved for that app in Guard's own tests of ordinary work: 23% for Codex, 21% for Claude Code.
  - **By prompt:** helped prompts × 2 model requests for Codex or 4 for Claude Code, each at the session's average size. CIGAR saves the agent its first searches, so a prompt the agent works on for hours does not save more than a short one. Prompts that got a hint and no code do not count; a diff or a changed definition shown in the note is code.

An app Guard has not tested gets no estimate. Its sessions still count toward the measured facts.

Only sessions where CIGAR showed at least one project file count. Pi and Oh My Pi are left out because they can drop added context before the agent reads it. When Guard cannot read a helped session's own record, the session still counts toward the measured facts but not toward the estimate. The dashboard and the command say how many sessions the estimate covers.

Guard keeps this record as `context-savings.json` in the Guard home: for each helped session from the last 7 days (at most 256), the app, the session id, the path to the app's own session record, the time of the first and last helped prompt, the prompt count, how much code was added and up to 64 file paths relative to the project. It reads a session record only when the path is a `.jsonl` file under the app's usual session folder, after following links. Nothing in it leaves this computer.
