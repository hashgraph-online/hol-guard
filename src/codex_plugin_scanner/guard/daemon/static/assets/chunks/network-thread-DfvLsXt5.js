import { r as reactExports, n as harnessDisplayName, j as jsxRuntimeExports, A as ActionButton, s as ask, S as SettingsSaveProofModal, G as fetchSettings, l as listContextWorkspaces, x as listContextAgentSessions, C as ContextAssistanceApiError } from "../guard-dashboard.js";
import { l as localName, p as projectSessions } from "./network-workspace-CA_u32MF.js";
import { c as connectorStatus, C as CloudConnector, W as WakeInstructions } from "./network-cloud-connector-BvTOGJe5.js";
import "./connect-guard-cloud-button-BZCDXaan.js";
import "./app-catalog-QSejsdJy.js";
import "./index-CESzA_6P.js";
import "./api-Cg5mW65z.js";
function useTranscript(network, busy) {
  const [thread, setThread] = reactExports.useState();
  const [readFailed, setReadFailed] = reactExports.useState(false);
  const [revision, refresh] = reactExports.useState(0);
  reactExports.useEffect(() => {
    if (busy) return;
    const controller = new AbortController();
    let timer;
    async function read() {
      try {
        const data = await ask(
          "workspace",
          { action: "cluster_thread", network_id: network },
          void 0,
          controller.signal
        );
        if (controller.signal.aborted) return;
        const current = data.thread;
        setThread(current);
        setReadFailed(false);
        timer = window.setTimeout(read, current?.next && !current.ended ? 3e3 : 15e3);
      } catch {
        if (!controller.signal.aborted) {
          setReadFailed(true);
          timer = window.setTimeout(read, 5e3);
        }
      }
    }
    void read();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [network, busy, revision]);
  return { thread, setThread, readFailed, refresh };
}
const name = (app) => localName(app, harnessDisplayName(app));
const replyNote = (app, text) => `Cluster reply from ${app}
${text}`;
const fitsSharedNote = (app, text) => new TextEncoder().encode(`Shared by ${app}
${text}`).length <= 4096;
function Transcript({
  thread,
  network,
  busy,
  stop,
  followUp
}) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 whitespace-pre-wrap break-words", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { children: "You" }),
      " ",
      thread.message
    ] }),
    thread.note && /* @__PURE__ */ jsxRuntimeExports.jsxs("blockquote", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("strong", { children: [
        "Note from ",
        name(thread.note.from)
      ] }),
      " ",
      thread.note.text
    ] }),
    thread.replies.map((r, i) => /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { children: name(r.app) }),
        " ",
        r.text
      ] }),
      thread.folders?.[i] && /* @__PURE__ */ jsxRuntimeExports.jsx(SaveReply, { network, thread: thread.thread_id, folder: thread.folders[i], followUp, ...r })
    ] }, thread.thread_id + r.app)),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
      !thread.next && "Everyone replied",
      thread.next && thread.ended && "Conversation ended before " + name(thread.next) + " replied.",
      thread.next && !thread.ended && !thread.requested && "Waiting for " + name(thread.next),
      thread.next && !thread.ended && thread.requested && name(thread.next) + " received the task."
    ] }),
    thread.next && !thread.ended && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 rounded-lg bg-slate-50 p-3", children: [
      !thread.requested && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Queued on this device until ",
        name(thread.next),
        " checks in. Keep Guard open."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", disabled: busy, onClick: () => void stop(), children: "Stop waiting" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs", children: "Stops future pickups and replies. Work already started may continue." })
    ] })
  ] });
}
function SaveReply({
  network,
  thread,
  app,
  text,
  folder,
  followUp
}) {
  const [gate, setGate] = reactExports.useState();
  const [state, setState] = reactExports.useState("idle");
  const title = "Save to " + name(app) + "’s memory";
  async function save(proof) {
    if (state === "saving") return;
    setState("saving");
    try {
      if (!proof) {
        const config = (await fetchSettings()).settings.approval_gate;
        if (config?.enabled) {
          setGate(config);
          setState("idle");
          return;
        }
      }
      const result = await ask(
        "workspace-grant",
        {
          action: "save_cluster_reply",
          network_id: network,
          thread_id: thread,
          app,
          text
        },
        proof
      );
      if (result.saved !== true) throw new Error();
      setState("saved");
    } catch {
      setState("failed");
    } finally {
      if (proof) setGate(void 0);
    }
  }
  if (new TextEncoder().encode(replyNote(app, text)).length > 4096)
    return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "This reply is too long to save as one note." });
  const reuse = followUp && fitsSharedNote(app, replyNote(app, text)) && /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { variant: "outline", disabled: state === "saving" || !!gate, onClick: () => followUp(app, text), children: [
    "Follow up on ",
    name(app),
    "’s reply"
  ] });
  if (state === "saved") return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
      "Saved to ",
      name(app),
      "’s memory"
    ] }),
    reuse
  ] });
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer py-2 font-medium text-blue-700", children: title }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Open the project notes for ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { className: "break-all", children: folder }),
        " and save this reply. Other chats with access to this project can read it. No files will be added."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", disabled: state === "saving" || !!gate, onClick: () => void save(), children: state === "saving" ? "Saving…" : "Save reply" })
    ] }),
    reuse,
    state === "failed" && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Couldn’t save this reply. Check access to the original project and try again." }),
    gate && /* @__PURE__ */ jsxRuntimeExports.jsx(
      SettingsSaveProofModal,
      {
        open: true,
        mode: "verify-save",
        gate,
        title,
        detail: "Other chats with access to this project can read the saved reply.",
        confirmLabel: "Save reply",
        pending: state === "saving",
        error: null,
        onCancel: () => setGate(void 0),
        onConfirm: (credentials) => void save(credentials)
      }
    )
  ] });
}
function ThreadRecipients({ projects, sessions, recipients, change }) {
  const order = recipients.map((p) => p.scope_id);
  const replyOrder = (p) => {
    const index = order.indexOf(p.scope_id);
    return index < 0 ? order.length : index;
  };
  const team = ["grok-bot", "muse-cloud", "codex"].flatMap((app) => projects.filter((p) => p.app === app));
  const folders = [...new Set(projects.map((p) => p.workspace))];
  const folderName = (path) => path.split(path.startsWith("/") ? "/" : /[\\/]/).filter(Boolean).pop() || path;
  function projectLabel(path) {
    const label = folderName(path);
    return folders.some((other) => other !== path && folderName(other) === label) ? path : label;
  }
  const multiple = new Set(projects.map((p) => p.app)).size < projects.length;
  function toggle({ app, scope_id }) {
    const next = recipients.slice();
    const index = next.findIndex((p) => p.app === app);
    if (index < 0) next.push({ app, scope_id });
    else if (next[index].scope_id === scope_id) next.splice(index, 1);
    else next[index] = { app, scope_id };
    change(next);
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    team.length === 3 && new Set(team.map((p) => p.app)).size === 3 && !order.length && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", onClick: () => change(team), children: "Ask Grok Bot, Muse and Codex" }),
    folders.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { className: "text-sm text-slate-600", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer break-all py-1", children: folders.length === 1 ? /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
        "Project · ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: folderName(folders[0]) })
      ] }) : "Show project folders" }),
      folders.map((folder) => /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { className: "block break-all", children: folder }, folder))
    ] }),
    multiple && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm", children: "Choose one project per app. Picking another switches projects." }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex flex-wrap gap-2", children: [...projects].sort((a, b) => replyOrder(a) - replyOrder(b)).map((p) => {
      const id = p.scope_id;
      const index = order.indexOf(id);
      return /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "label",
        {
          className: `flex min-h-11 min-w-0 cursor-pointer items-center gap-2 rounded-xl border px-3 py-2 text-sm ${index >= 0 ? "border-blue-400 bg-blue-50 text-blue-900" : "border-slate-200"}`,
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              "input",
              {
                type: "checkbox",
                checked: index >= 0,
                onChange: () => toggle(p)
              }
            ),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "min-w-0 break-words", children: [
              index >= 0 && index + 1 + ". ",
              sessions.get(id) === "start:codex" ? "Start Codex" : name(p.app),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: folders.length === 1 ? "sr-only" : "break-all", children: [
                " · ",
                /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: projectLabel(p.workspace) })
              ] })
            ] })
          ]
        },
        id
      );
    }) })
  ] });
}
const cloud = (p) => p?.app === "grok-bot" || p?.app === "muse-cloud";
function useWaitingBots(network, device, selected, sessions) {
  const bots = selected.filter(cloud);
  const key = JSON.stringify([network, device, ...bots.map((p) => [p.scope_id, sessions.get(p.scope_id)])]);
  const [checkResult, setCheckResult] = reactExports.useState();
  reactExports.useEffect(() => {
    if (!bots.length) {
      setCheckResult(void 0);
      return;
    }
    const controller = new AbortController();
    let timer;
    async function check() {
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(5e3)]);
      const observedAt = performance.now();
      const started = Date.now();
      const rows = await listContextAgentSessions(signal).catch(() => null);
      const live = rows && projectSessions(rows, started).ids;
      const chats = /* @__PURE__ */ new Map();
      const active = await Promise.all(
        bots.map(async (p) => {
          if (!live || !rows) return "unknown";
          try {
            const { review: _privateReview, ...status } = await connectorStatus(network, device, p, signal);
            const session = rows.find((s) => s.session_id === status.session_id && s.expires_in_seconds * 1e3 > Date.now() - started);
            chats.set(p.scope_id, { status, session, observedAt });
            if (status.state !== "open" || !session || live.get(p.scope_id) !== status.session_id || status.session_id !== sessions.get(p.scope_id))
              return "disconnected";
            if (status.waiting) return "ready";
            return status.personal ? "starting" : "idle";
          } catch {
            return "unknown";
          }
        })
      );
      if (controller.signal.aborted) return;
      setCheckResult({ key, states: active, chats });
      timer = window.setTimeout(check, 2e3);
    }
    void check();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [network, device, key]);
  const states = checkResult?.key === key ? checkResult.states : [];
  return {
    snapshots: checkResult?.key === key ? checkResult.chats : void 0,
    checking: bots.length > 0 && !states.length || states.includes("starting"),
    missing: bots.filter((_, i) => states[i] === "idle"),
    disconnected: bots.filter((_, i) => states[i] === "disconnected"),
    retrying: bots.filter((_, i) => states[i] === "unknown")
  };
}
function useProjects(nativeSetup, canStart) {
  const [failed, setFailed] = reactExports.useState(false);
  const [revision, reload] = reactExports.useState(0);
  const [approval, setApproval] = reactExports.useState();
  const [sessions, setSessions] = reactExports.useState(/* @__PURE__ */ new Map());
  const [projects, setProjects] = reactExports.useState([]);
  reactExports.useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let request = 0;
    let timer;
    async function refresh() {
      window.clearTimeout(timer);
      const started = Date.now();
      const current = ++request;
      try {
        const [all, active, settings] = await Promise.all([
          listContextWorkspaces(signal),
          listContextAgentSessions(signal),
          nativeSetup ? fetchSettings() : void 0
        ]);
        if (signal.aborted || current !== request) return;
        setApproval(settings?.settings.approval_gate ?? null);
        setFailed(false);
        const { ids, next } = projectSessions(active, started);
        timer = window.setTimeout(refresh, next);
        for (const project of all) {
          if (canStart && project.app === "codex" && !ids.has(project.scope_id)) {
            ids.set(project.scope_id, "start:codex");
          }
        }
        setSessions(ids);
        setProjects(
          all.filter(
            (p) => !p.revoked && p.network_context_admission && p.sharing?.notes.propose && (ids.get(p.scope_id) || nativeSetup && cloud(p))
          )
        );
      } catch {
        if (!signal.aborted && current === request) {
          setFailed(true);
          setApproval(void 0);
          timer = window.setTimeout(refresh, 5e3);
        }
      }
    }
    void refresh();
    window.addEventListener("focus", refresh);
    return () => {
      controller.abort();
      window.removeEventListener("focus", refresh);
      window.clearTimeout(timer);
    };
  }, [revision, nativeSetup, canStart]);
  return {
    projects,
    failed,
    retry: () => reload((v) => v + 1),
    sessions,
    connection: nativeSetup ? { approval, refresh: () => reload((v) => v + 1) } : void 0
  };
}
function OverviewConversation({
  network,
  device,
  apps,
  nativeSetup,
  canStart,
  rosterReady
}) {
  const { projects: all, sessions, connection, failed, retry } = useProjects(nativeSetup, canStart);
  const projects = all.filter((p) => apps.includes(p.app));
  const [choices, setChoices] = reactExports.useState([]);
  const order = choices.map((p) => p.scope_id);
  const [message, setMessage] = reactExports.useState("");
  const composer = reactExports.useRef(null);
  const [attachment, setAttachment] = reactExports.useState();
  const [brief, setBrief] = reactExports.useState("");
  const [writing, setWriting] = reactExports.useState(false);
  const [briefGate, setBriefGate] = reactExports.useState();
  const [notes, setNotes] = reactExports.useState([]);
  const [loadingNote, setLoadingNote] = reactExports.useState(false);
  const [noteError, setNoteError] = reactExports.useState("");
  const [busy, setBusy] = reactExports.useState(false);
  const [error, setError] = reactExports.useState("");
  const { thread, setThread, readFailed, refresh } = useTranscript(network, busy || apps.length < 2);
  const [gate, setGate] = reactExports.useState();
  const selected = choices.map(({ scope_id, app }) => projects.find((p) => p.scope_id === scope_id && p.app === app));
  const chats = selected.filter(cloud);
  const recipients = JSON.stringify(order.map((id) => [id, sessions.get(id)]));
  const { missing, disconnected, retrying, checking, snapshots } = useWaitingBots(network, device, selected, sessions);
  const reachable = !checking && !disconnected.length && !retrying.length;
  const source = selected.find((p) => p && p.scope_id === attachment?.scope_id);
  const valid = rosterReady && !failed && !readFailed && selected.length >= 2 && selected.every(Boolean) && new Set(selected.map((p) => p?.app)).size === selected.length && reachable && selected.every((p) => p && sessions.get(p.scope_id)) && !writing && !loadingNote && (!attachment || !!source);
  const localProject = selected.find((p) => p?.app === "codex");
  const previous = thread?.participants?.map(
    (app, i) => projects.find((p) => p.app === app && p.scope_id === thread.follow_up_scopes?.[i])
  );
  const followUp = thread && !thread.next && !busy && !failed && !readFailed && !order.length && !loadingNote && !writing && !attachment && !message && !brief && previous && previous.length >= 2 && previous.every((p) => p !== void 0) ? (app, text) => {
    const source2 = previous.find((p) => p.app === app);
    if (source2) void attach(source2, { reply: { projects: previous, text } });
  } : void 0;
  async function attach(project, { draft, proof, reply } = {}) {
    setLoadingNote(true);
    setAttachment(void 0);
    setNoteError("");
    try {
      if (draft) {
        if (!proof) {
          const config = (await fetchSettings()).settings.approval_gate;
          if (config?.enabled) {
            setBriefGate(config);
            return;
          }
        }
        await ask(
          "workspace-grant",
          {
            action: "save_cluster_brief",
            network_id: network,
            device_ref: device,
            scope_id: project.scope_id,
            text: draft
          },
          proof
        );
      }
      const signal = AbortSignal.timeout(12e3);
      const result = await ask(
        "workspace",
        { action: "cluster_notes", scope_id: project.scope_id },
        void 0,
        signal
      );
      if (!Array.isArray(result.notes) || !result.revision) throw new Error();
      const choices2 = result.notes.filter(
        (note) => typeof note?.id === "string" && typeof note.text === "string" && fitsSharedNote(project.app, note.text)
      ).map((note) => ({
        scope_id: project.scope_id,
        revision: result.revision,
        note_id: note.id,
        text: note.text
      })).reverse();
      const expected = reply ? replyNote(project.app, reply.text) : draft;
      const chosen = expected ? choices2.find((note) => note.text === expected) : choices2[0];
      if (!chosen) throw new Error();
      if (reply) {
        setChoices(reply.projects);
        requestAnimationFrame(() => composer.current?.focus());
      }
      setNotes(choices2);
      setAttachment(chosen);
      if (draft) connection?.refresh();
      setBrief("");
      setWriting(false);
    } catch {
      if (reply) setNoteError("Save that reply in its original project first, then try again.");
      else if (draft) setNoteError("Guard couldn’t confirm the saved brief. Your draft is still here.");
      else setNoteError("No current approved note is available. Check the project’s notes and refresh.");
    } finally {
      if (proof) setBriefGate(void 0);
      setLoadingNote(false);
    }
  }
  async function stop() {
    if (busy || !thread?.next || thread.ended) return;
    setBusy(true);
    try {
      const result = await ask("workspace-access", {
        action: "stop_cluster_thread",
        network_id: network,
        thread_id: thread.thread_id
      });
      if (result.stopped !== true) throw new Error();
      setThread({ ...thread, ended: true });
      setError("");
    } catch {
      setError("Couldn’t confirm the stop. Refresh to check progress.");
    } finally {
      setBusy(false);
    }
  }
  async function send(proof) {
    if (proof && (!valid || gate?.recipients !== recipients)) {
      setGate(void 0);
      setError("A connection changed. Check who will receive this message and try again.");
      return;
    }
    if (!valid || busy || !message.trim()) return;
    setBusy(true);
    setError("");
    try {
      if (!proof) {
        const config = (await fetchSettings()).settings.approval_gate;
        if (config?.enabled) {
          setGate({ config, recipients });
          return;
        }
      }
      setGate(void 0);
      const result = await ask(
        "workspace-grant",
        {
          action: "start_cluster_thread",
          network_id: network,
          device_ref: device,
          message,
          attachment,
          participants: selected.map((p) => {
            const id = sessions.get(p.scope_id);
            return [id, p.scope_id];
          })
        },
        proof
      );
      setThread(result.thread);
      setMessage("");
      setAttachment(void 0);
      setNotes([]);
      setNoteError("");
      setChoices([]);
    } catch (cause) {
      if (attachment && cause instanceof ContextAssistanceApiError && cause.code.endsWith("context_stale")) {
        setNoteError("The saved notes changed. Remove the note and choose it again. Your draft is still here.");
      } else {
        setError("Guard couldn’t confirm delivery. Check the conversation before sending again.");
      }
    } finally {
      setBusy(false);
    }
  }
  const composing = projects.length >= 2 || !!message || !!order.length || !!brief;
  if (!composing && !thread && !(failed && apps.length >= 2)) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-label": "Group conversation", className: "space-y-3 rounded-xl bg-white p-4", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h4", { className: "font-semibold", children: thread ? "Latest conversation" : "Ask your agents" }),
    connection && thread?.requested && !thread.ended && projects.filter((p) => cloud(p) && p.app === thread.next).map((p) => /* @__PURE__ */ jsxRuntimeExports.jsx(
      CloudConnector,
      {
        reviewThread: thread.thread_id,
        scope: p,
        name: name(p.app),
        network,
        device,
        gate: connection.approval ?? null,
        disabled: busy || connection.approval === void 0
      },
      thread.thread_id + p.scope_id
    )),
    thread && /* @__PURE__ */ jsxRuntimeExports.jsx(Transcript, { thread, network, busy, stop, followUp }),
    error && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "alert", children: [
      error,
      " ",
      /* @__PURE__ */ jsxRuntimeExports.jsx("button", { onClick: () => refresh((v) => v + 1), children: "Refresh" })
    ] }),
    failed && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "alert", children: [
      "Couldn’t check project access. ",
      /* @__PURE__ */ jsxRuntimeExports.jsx("button", { onClick: retry, children: "Try again" })
    ] }),
    readFailed && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Checking the conversation again…" }),
    composing && thread !== void 0 && (!thread?.next || thread.ended) && /* @__PURE__ */ jsxRuntimeExports.jsxs("fieldset", { disabled: busy || !!gate || loadingNote, className: "space-y-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("legend", { children: "Choose who replies, in order" }),
      writing && !localProject && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { role: "alert", children: [
        "The project for this brief is unavailable. Reconnect it or copy your draft before discarding it.",
        /* @__PURE__ */ jsxRuntimeExports.jsx("textarea", { className: "w-full", "aria-label": "Unsent brief", value: brief, readOnly: true }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", onClick: () => {
          setWriting(false);
          setBrief("");
          setNoteError("");
        }, children: "Discard brief" })
      ] }),
      selected.includes(void 0) && !(writing && !localProject) && /* @__PURE__ */ jsxRuntimeExports.jsx(
        ActionButton,
        {
          variant: "outline",
          onClick: () => {
            setChoices(choices.filter((_, i) => selected[i]));
            if (!source) {
              setAttachment(void 0);
              setNotes([]);
            }
            setNoteError("");
          },
          children: "Remove unavailable agents"
        }
      ),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ThreadRecipients, { projects, sessions, recipients: choices, change: (next) => {
        const changed = next.find((p) => p.app === "codex")?.scope_id !== choices.find((p) => p.app === "codex")?.scope_id;
        if (writing && changed && brief.trim()) {
          if (localProject) setNoteError("Save or cancel your brief before changing its project.");
          return;
        }
        if (attachment && !next.some((p) => p.scope_id === attachment.scope_id)) {
          setAttachment(void 0);
          setNotes([]);
        }
        if (changed) {
          setWriting(false);
          setBrief("");
        }
        setNoteError("");
        setChoices(next);
      } }),
      localProject && !attachment && (!writing ? /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", onClick: () => setWriting(true), children: "Write a brief" }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 rounded-lg bg-slate-50 p-3", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { children: [
          "Brief for Codex",
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "textarea",
            {
              rows: 3,
              className: "w-full rounded-lg border p-3",
              value: brief,
              maxLength: 4096,
              onChange: (event) => setBrief(event.target.value),
              placeholder: "What should the team know?"
            }
          )
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
          "Save to Codex’s memory for ",
          /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { className: "break-all", children: localProject.workspace }),
          ". Chats with access to this project can read it. The other agents receive it only when you send."
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          ActionButton,
          {
            disabled: !brief.trim() || !fitsSharedNote("codex", brief.trim()),
            onClick: () => void attach(localProject, { draft: brief.trim() }),
            children: "Save and preview"
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          ActionButton,
          {
            variant: "quiet",
            onClick: () => {
              setWriting(false);
              setBrief("");
              setNoteError("");
            },
            children: "Cancel"
          }
        )
      ] })),
      !writing && selected.map(
        (p) => p && !!p.sharing?.notes.documents && !attachment && /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { variant: "outline", onClick: () => void attach(p), children: [
          "Choose a note from ",
          name(p.app)
        ] }, p.scope_id)
      ),
      loadingNote && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Opening note…" }),
      noteError && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: noteError }),
      attachment && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 rounded-lg bg-slate-50 p-3", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("strong", { children: source ? "Note from " + name(source.app) : "Source disconnected" }),
        notes.length > 1 && /* @__PURE__ */ jsxRuntimeExports.jsx(
          "select",
          {
            className: "block w-full rounded-lg border p-2",
            "aria-label": "Saved note",
            value: attachment.note_id,
            onChange: (e) => setAttachment(notes.find((note) => note.note_id === e.target.value)),
            children: notes.map((note) => /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: note.note_id, children: note.text.slice(0, 80) }, note.note_id))
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsx("blockquote", { className: "whitespace-pre-wrap break-words", children: attachment.text }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Each agent saves this note when it reads it. Other chats with project access can see it." }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          ActionButton,
          {
            variant: "quiet",
            onClick: () => {
              setAttachment(void 0);
              setNotes([]);
              setNoteError("");
            },
            children: "Remove note"
          }
        )
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(
        "textarea",
        {
          ref: composer,
          "aria-label": "Message to agents",
          className: "w-full rounded-lg border p-3 [field-sizing:content] min-h-24 max-h-64",
          rows: 3,
          maxLength: 4096,
          value: message,
          onChange: (e) => setMessage(e.target.value),
          placeholder: "What should they work on together?"
        }
      ),
      order.some((id) => sessions.get(id) === "start:codex") && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Guard starts a read-only Codex chat on your account. Your plan’s limits apply." }),
      checking && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Checking connections…" }),
      retrying.map((p) => /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
        "Checking ",
        name(p.app),
        " again…"
      ] }, p.scope_id)),
      connection && chats.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-2 sm:grid-cols-2", children: [
        chats.some((p) => !sessions.has(p.scope_id) || disconnected.includes(p)) && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-sm sm:col-span-2", children: [
          "Guard uses Mac Accessibility to open each chat, send a code and read the reply.",
          " ",
          chats.some((p) => p.app === "grok-bot") && "Grok Bot opens Main Bot. ",
          "Your request stays here until you press Send."
        ] }),
        chats.map((p) => /* @__PURE__ */ jsxRuntimeExports.jsx(
          CloudConnector,
          {
            scope: p,
            name: name(p.app),
            network,
            device,
            gate: connection.approval ?? null,
            disabled: connection.approval === void 0,
            onChange: connection.refresh,
            inline: snapshots?.get(p.scope_id) ?? null
          },
          p.scope_id
        ))
      ] }),
      !connection && disconnected.map((p) => /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Reconnect ",
        name(p.app),
        " below."
      ] }, p.scope_id)),
      missing.map((p) => /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-lg bg-amber-50 p-3", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
          "Waiting for ",
          name(p.app),
          " to check in"
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("summary", { className: "cursor-pointer py-2", children: [
            "Ask ",
            name(p.app),
            " to check now"
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Send the pairing message in the same private chat." }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(WakeInstructions, { app: p.app })
        ] })
      ] }, p.scope_id)),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-sm", children: [
        "Everyone selected gets your request, attached note and shared replies.",
        " ",
        chats.length > 0 && "Cloud providers can see what you share. ",
        "Guard encrypts the latest conversation on this device."
      ] }),
      reachable && missing.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Queue only if these bots already check Guard for tasks. This won’t wake them. Closing Guard or losing a connection ends the wait." }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs(
        ActionButton,
        {
          disabled: !valid || !message.trim() || new TextEncoder().encode(message).length > 4096,
          onClick: () => void send(),
          children: [
            !reachable && "Waiting for connections",
            reachable && (missing.length ? "Queue for next check-in" : "Send")
          ]
        }
      )
    ] }),
    briefGate && localProject && /* @__PURE__ */ jsxRuntimeExports.jsx(
      SettingsSaveProofModal,
      {
        open: true,
        mode: "verify-save",
        gate: briefGate,
        title: "Save to Codex’s memory",
        detail: localProject.workspace,
        confirmLabel: "Save and preview",
        pending: loadingNote,
        error: null,
        onCancel: () => setBriefGate(void 0),
        onConfirm: (proof) => void attach(localProject, { draft: brief.trim(), proof })
      }
    ),
    gate && /* @__PURE__ */ jsxRuntimeExports.jsx(
      SettingsSaveProofModal,
      {
        open: true,
        mode: "verify-save",
        gate: gate.config,
        title: missing.length ? "Queue for next check-in" : "Send to agents",
        detail: selected.map((p) => p && name(p.app)).join(" → "),
        confirmLabel: missing.length ? "Queue" : "Send",
        pending: busy,
        error: null,
        onCancel: () => setGate(void 0),
        onConfirm: (credentials) => void send(credentials)
      }
    )
  ] });
}
export {
  OverviewConversation as default
};
