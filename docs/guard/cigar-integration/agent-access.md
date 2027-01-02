# Paired MCP context access

Context assistance is optional and off by default. It runs on CIGAR's built-in engine, the official `hol-cigar` Rust crate compiled into Guard's native runtime. There is no CIGAR download, Python package or Python process to verify, and the Python version Guard runs on does not affect it.

## Connect an app

1. In CIGAR, enable **Context for AI apps** and start the verified runtime. Open **Projects & AI apps** and add a project. Leave files private unless you want to share specific files.
2. In the app’s MCP settings, add a local stdio server. Set the command to `hol-guard` and the arguments to `mcp serve --stdio`. If you use a separate Guard installation, include `--guard-home` and its path.
3. Ask the app to call `get_context_status`. Leave that session open. In **Connect another app**, choose **Check for apps**. A configured server can still be inactive, for example when the app does not trust the current project. Check the app’s server status if no code appears.
4. Match the code, choose the app and project, and expand the file count to review the paths. Check the shared note permissions and any saved access before choosing **Connect**. If you see an unexpected request, choose **Turn down**.
5. Call `get_context_status` again in the same session to refresh discovery. A paired connection can use `get_guard_context` and `explain_guard_context` for its granted sources. Choose **Disconnect** to stop access.

Pairing authenticates the MCP process holding the private credential. You choose the app label. Guard cannot verify which app launched the process. A terminal tool and a desktop app need independent connections, even if they share a provider account. Native status reports `identity_binding: human_paired_mcp_process` and `harness_route_qualification: not_established`.

## Ask your Cluster from the apps you use, in the alpha

Open **Clusters** and choose **Connect my apps**. If you already have a Cluster, open it first and choose **Connect my apps** there. Guard uses that Cluster, or creates one if you have none, adds itself to the settings of each app you chose, and turns on shared notes in a **Guard Cluster** folder in your home folder. It backs up each settings file before changing it. If you protect Guard with a password, it asks for it before anything changes. An app whose settings can’t be changed safely is left alone and named.

Start a new conversation in one of those apps and say “Ask my Cluster:” followed by your question. If the app was already open, restart it first. The app may ask you to allow the tool.

This works on a Mac for now. Codex and Oh My Pi can ask and answer. Claude Code, Cursor, Gemini CLI, Grok and Muse Code can ask. An app gets two tools:

- `ask_cluster` sends one question to the apps you allowed to answer.
- `read_cluster_answer` waits for the answers to that question.

These two tools need no connection code because you turned them on for one Cluster. They give no access to project notes. The app supplies only the text of the question. Guard doesn’t send a question that appears to contain a password or key. It can’t choose who receives it, attach a file or reach another device. The answering apps run without tools, and each sends the question to its own AI provider. Answers are marked as untrusted suggestions. Guard tells your app that `ask_cluster` sends text outside this computer, so an app that honors this can ask you before each question. Guard can’t recognize every secret, so read the question before you allow it.

Any program running as you that can start Guard’s MCP server can use these tools while asking is on. Guard accepts up to 30 questions an hour and one at a time. Questions asked this way are labeled **Asked from one of your apps**, because Guard can’t verify which app started the process.

To turn this off, open the Cluster and choose **Stop apps from asking**. It also ends when you remove an answering app’s project access, leave the Cluster or connect asking to another Cluster.

## Connect from a Cluster in the alpha

With Clusters enabled, open your Cluster and choose **Add an agent**. You can save an app while it is closed. **Saved on this device** means Guard remembers the app. It still needs your permission to read a project.

1. Choose **Set up a project**. If Guard offers **Turn on project notes**, review the device settings first. This starts built-in CIGAR, allows paired sessions of the same app to share context and saves evidence locally. It leaves your file settings unchanged. Choose a folder and decide separately whether the app can read approved notes or suggest changes.
2. For an existing project, choose **Connect**. On a Mac, use **Check setup** when offered. Review the file and command before adding Guard across projects. If you use custom settings, follow the manual instructions and check for an existing `hol-guard` entry before adding one. After setup, restart the app. Choose **Copy message**, paste it into a new conversation and keep that conversation open.
3. Paste the full code from that conversation into Guard. Review the project, files and permissions under the matching code. If they match, choose **Code matches** to connect. If no code matches, leave the requests unapproved.
4. Choose **Copy follow-up** and send it in the same conversation to refresh the tools. To end access, open **Manage access** for the project and choose **Disconnect** beside that session. This leaves the app configuration in place. Choose **Connect another conversation** to pair again.

When Guard restarts, open **Manage** for the saved app. If you chose to save the folder path in this browser and see the folder under recent projects, choose **Review access**. Otherwise choose the folder again. Approve the permissions and pair the new conversation with a fresh code. **Remove from recent projects** forgets the shortcut.

To stop the app from starting Guard in future projects, check setup again and choose **Review removal** if available. This changes the app settings across projects on this Mac. Disconnect existing conversations separately. For a manual setup, follow **Undo this setup** and remove only the server you added. Restart the app.

If you allowed suggestions, expand **Try a note** and paste **Copy note request** into the same conversation. This asks the app to read matching project context and propose a greeting. Choose **Review suggestions** under the connection. Open the suggestion to check the text before accepting or rejecting it. If it hasn’t arrived, choose **Refresh proposals**.

Approval saves the note locally. After approving a new suggestion here, choose **Draft a Cluster message** to bring just that note into the Cluster’s **Context** tab. Guard checks that the approved version is still available. Choose a verified recipient and a sending project, review the text and approve the send separately. The message comes from your device or the work name you select. Approving a note gives no app permission to send it.

If there’s no verified recipient, the draft stays on this screen only. Set up messaging before starting a new exchange.

### If you joined manually and can’t send notes

Open the same Cluster on both devices and choose **Set up messaging** under **Context**. If prompted, connect this device with Guard Cloud. Review any registration cost before agreeing. Choose **Continue to contact cards** after connecting.

Exchange the two private contact cards within ten minutes. Each card contains a messaging address. Use **Check cards** on both devices, then compare every group of characters in person or on a trusted call. Stop if they differ.

Choose **Codes match · Approve** on each device. Exchange the approvals privately, then choose **Connect this device** on both screens. Check both recipient lists. If either card expires or the membership changes, cancel and exchange new cards. This setup preserves existing connections and doesn’t send a note or grant access to a project.

### If a connection code doesn’t appear

- In Muse Code, check the project and server permissions. An untrusted project can withhold Guard even when `muse mcp list --user` lists it. Only open a project you trust.
- In Grok CLI, run `grok mcp doctor hol-guard` to check that Guard starts. Run `grok mcp list-tools hol-guard` to look for `get_context_status`. A successful handshake alone doesn’t grant access.
- If your app is missing, choose **Show all apps**. Connect the app that will use the project and check its code in that app.
- In Oh My Pi, run `/mcp list` before adding Guard. Paste the setup command inside Oh My Pi. Run `/mcp test hol-guard` and look for `get_context_status`. If Guard connects but that tool is missing, turn on project notes and restart Oh My Pi. The tool list alone does not grant access.
- In Gemini CLI, check `gemini mcp list`. A saved entry marked **Disconnected** cannot provide a code. Check the server settings and project permissions before retrying.

Each app uses a separate project entry, even for the same folder. Sending from Guard needs its own entry. For two apps and a sender you can choose three slots when turning on project notes, or adjust **Active workspaces** under **Custom limits** in CIGAR. Increasing the limit can use more memory. It doesn’t grant another app access.

## Authority and privacy

The host generates a public connection code and a separate random 256-bit private credential. Only the authenticated native application IPC returns that credential to the MCP process. It is held privately in that process, and only its digest is retained in the native session table. No HTTP route creates a session or returns its credential. MCP tool arguments, prompts, argv, environment, browser payloads, operator lists, SDK context and diagnostics do not carry the credential. Debug formatting redacts it.

Only an existing proof-protected operator grant can bind a pending connection to an app/workspace scope. Reads and access-reduction routes cannot authorize. The native backend derives the scope from that authenticated session on every call; there are no caller-selected app, workspace, source, scope or runtime fields in context tools. Nested tool arguments are validated in Rust, including when FastMCP would otherwise convert or discard extra function arguments.

Each connection can explain only snapshots it prepared. A replacement connection cannot reuse the preceding connection's retained snapshots, even if the owner later gives it the same app scope. Current source, workspace policy, effective feature flags, runtime generation, lease and snapshot checks still apply. Context is supporting data and gives no command approval or execution confirmation. Logical scopes are not OS isolation between hostile processes running as the same user.

## Review a note from an app in Clusters

In the alpha, enable Clusters under Settings → Experimental. In the Cluster, open **Manage** for the app, open its project access, and choose **Review suggestions**. Open the suggestion to inspect it. Approving it adds it to that app’s project. Each app has its own notes even when two apps use the same folder.

Choose **Draft a Cluster message** to open the approved note in Guard’s message editor. You can edit the message before sending to a verified recipient. Without a recipient, Guard shows the unsent note and lets you discard it. On the receiving device, open **Context** to preview the note and start a reply.

## Limits and recovery

There are at most eight pending/active native sessions. Pairing requests expire after five minutes. Approved sessions expire after one hour in ordinary graph mode or five minutes with separately enabled independent sharing, and are rechecked after context work. Ordinary graph mode permits one active connection per app scope. Shared mode permits independent paired connections and prepares their SDK clients during human pairing, refusing capacity before reporting authorization. The SDK's separate eight-client budget includes operator views and the optional private execution client. Scope and snapshot authority is memory only, including when evidence persistence is enabled. Turning off, reconfiguration, idle shutdown, explicit revoke/clear and runtime loss remove effective access; no connection credentials or authority are restored after restart.

Restart the MCP connection and pair its fresh code after an expired or lost authority. An uncertain session-creation response is not blindly retried. Explicit connection status polling does not keep an idle SDK runtime alive. Protection's connection metadata refresh does not drain SDK evidence or renew the idle timer. Revoke remains available independently of permission expansion.

Native context requests have a separate two-job limit in addition to the SDK actor's queue. Capacity exhaustion returns a bound `native_context_assistance_busy` refusal without scheduling the request. Context transport failures do not change the shared hook/approval health circuit. Stop and availability discovery remain independent of this context lane. Retry a refused read deliberately after checking status; do not assume that an interrupted mutation succeeded or repeat an unknown session-creation result.

The native runtime owns the context tools end to end: one `hol-guard-runtime context-mcp` process per MCP connection holds their names, descriptions, schemas, the pairing session and every result, and keeps a resident lease for the connection's life so the memory-only pairing survives between calls. The Python MCP server only carries JSON lines between the client and that process and never sees the credential. If the process is lost after it may have begun pairing, it is not replaced. `hol-guard context` (or `hol-guard ctx` for short) works the same way through `hol-guard-runtime context`. The three general context tools and conditional `explain_guard_action` use one registry across direct calls and discovery. The action tool requires native policy/decision facts and resolves a recent authenticated native decision within the granted scope. See [native decision context](native-decision-context.md) for its limits and distinction from executable-byte validation. Discovery follows native availability. Cached calls still enter the backend and are refused when assistance is disabled, expired or revoked. The original six Guard MCP tools retain their handlers and behavior.

The FastMCP integration is verified against locked MCP Python SDK 1.30.0 and its [tagged official source](https://github.com/modelcontextprotocol/python-sdk/blob/v1.30.0/src/mcp/server/fastmcp/server.py). It overrides the public list/call handlers, advertises `tools.listChanged`, hands the original tool arguments to the runtime for validation and uses text output explicitly for Guard's JSON text envelope. Earlier 1.28.1 observations used a development host below the declared dependency floor; the later locked environment satisfies all applicable Guard base requirements. This version-specific check does not qualify future SDK changes automatically.

The packaged browser pairing/proof flow is verified on the local macOS candidate in [earlier installed evidence](evidence/receipts.json). Native decision [installed browser/MCP acceptance](evidence/receipts.json) includes real native review creation, cited decision context, retained selection verification and enabled approval choices. The current `95657b30` package additionally passes 69 installed backend/executor/SDK cases, an independent-client concurrency scenario and three browser journeys covering source/review/history, sharing, execution and persistence/restart. Its capacity error stays visible across automatic status polls, uses bounded recovery guidance and makes no automatic pairing retry. [Pairing evidence](evidence/receipts.json) records the exact scope and the browser's separately injected capacity reply. The [full goal](EXECUTION_GOAL.md) still requires interactive application MCP delivery and remaining sustained-resource, uncertainty and platform checks.
