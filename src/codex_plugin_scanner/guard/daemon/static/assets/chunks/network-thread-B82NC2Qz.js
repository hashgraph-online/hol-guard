const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/chunks/network-project-setup-DlwHoWKl.js","assets/guard-dashboard.js","assets/index.css","assets/chunks/index-BJ6lLwqS.js","assets/chunks/workspace-model-BB4u2Iu2.js","assets/chunks/project-files-picker-R_sNhhKC.js","assets/chunks/network-workspace-Drd2daLM.js","assets/chunks/connect-guard-cloud-button-tEhII144.js","assets/chunks/app-catalog-QSejsdJy.js","assets/chunks/api-Cg5mW65z.js","assets/chunks/network-cloud-connector-Zxenv9SH.js"])))=>i.map(i=>d[i]);
import { r as reactExports, n as ask, j as jsxRuntimeExports, A as ActionButton, m as harnessDisplayName, ab as reactDomExports, S as SettingsSaveProofModal, x as fetchSettings, h4 as ensureGuardOverlayRoot, C as ContextAssistanceApiError, y as withLocalProtectionDeadline, N as submitAgentNetworkHookEffect, O as AgentNetworkContextApprovalStaleError, _ as __vitePreload, l as listContextWorkspaces, h5 as contextAgentAvailability, K as listContextAgentSessions, B as BrandHero, E as HiMiniCheck, h6 as HiOutlineClipboard } from "../guard-dashboard.js";
import { r as recipientLabels, I as InboxChecks, l as localName, s as sha256, u as useExpired, m as matchesNetwork, a as ambiguousLabels, b as setupClusterTeam, c as readProjectStatus, p as projectSessions, d as appList, f as focusNetworkName, e as useAppAsk, g as useAskingApps } from "./network-workspace-Drd2daLM.js";
import { i as isCigarProofError, e as cigarSetupReason } from "./index-BJ6lLwqS.js";
import { R as ReleaseNotes } from "./release-notes-DW1Gu6gC.js";
import { c as connectorStatus, C as CloudConnector } from "./network-cloud-connector-Zxenv9SH.js";
import "./connect-guard-cloud-button-tEhII144.js";
import "./app-catalog-QSejsdJy.js";
import "./api-Cg5mW65z.js";
import "./workspace-model-BB4u2Iu2.js";
function revision(data) {
  if (typeof data.revision !== "string" || !data.revision) throw new Error("Draft unavailable");
  return data.revision;
}
const saving = /* @__PURE__ */ new Map();
function useThreadDraft(network, device, composer, waiting, prompt = "What should they work on together?") {
  const [uncertain, setUncertain] = reactExports.useState(false);
  const [message, display] = reactExports.useState("");
  const [offer, setOffer] = reactExports.useState("");
  const [state, setState] = reactExports.useState("loading");
  const [attempt, retry] = reactExports.useState(0);
  const scope = JSON.stringify([network, device]);
  const current = reactExports.useRef(void 0);
  const sequence = reactExports.useRef(0);
  const request = { action: "cluster_draft", network_id: network, device_ref: device };
  reactExports.useEffect(() => {
    if (waiting || current.current) return;
    const controller = new AbortController();
    void Promise.resolve(saving.get(scope)).then(() => ask("workspace-access", {
      action: "cluster_draft",
      network_id: network,
      device_ref: device
    }, void 0, controller.signal)).then((data) => {
      if (controller.signal.aborted) return;
      if (typeof data.message !== "string") throw new Error("Draft unavailable");
      current.current = { revision: revision(data), message: data.message };
      setOffer(data.message);
      setUncertain(data.unconfirmed === true);
      setState("idle");
    }).catch(() => {
      if (!controller.signal.aborted) setState("failed");
    });
    return () => controller.abort();
  }, [network, device, attempt, scope, waiting]);
  reactExports.useEffect(() => {
    if (state !== "saving" && !(state === "failed" && current.current)) return;
    function warn(event) {
      event.preventDefault();
      event.returnValue = true;
    }
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [state]);
  function flush(text) {
    const id = ++sequence.current;
    const save = Promise.resolve(saving.get(scope)).then(async () => {
      const last = current.current;
      if (!last) throw new Error("Draft unavailable");
      if (last.message === text || id !== sequence.current) return last.revision;
      const data = await ask("workspace-access", {
        ...request,
        update: { revision: last.revision, message: text }
      });
      current.current = { revision: revision(data), message: text };
      return current.current.revision;
    });
    void save.then(() => {
      if (id === sequence.current) setState(text ? "saved" : "idle");
    }, () => {
      if (id === sequence.current) setState("failed");
    });
    return track(save);
  }
  function track(operation) {
    const complete = operation.then(() => {
    }, () => {
    }).finally(() => {
      if (saving.get(scope) === complete) saving.delete(scope);
    });
    saving.set(scope, complete);
    return operation;
  }
  function change(text) {
    display(text);
    if (!current.current) return;
    setState("saving");
    void flush(text);
  }
  function sent() {
    display("");
    current.current = void 0;
    reload();
  }
  function reload() {
    setState("loading");
    retry((n) => n + 1);
  }
  async function discard() {
    setState("saving");
    try {
      await flush("");
      setOffer("");
      setState("idle");
    } catch {
      setState("failed");
    }
  }
  let notice;
  if (offer) notice = /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: uncertain ? "No reply was saved. Check with your agents before sending again." : "Unsent request on this device" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "line-clamp-2 break-words text-sm text-slate-600", children: offer }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap gap-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: state === "saving", onClick: () => {
        display(offer);
        setOffer("");
        setState("saved");
      }, children: uncertain ? "Use the same question" : "Resume draft" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", disabled: state === "saving", onClick: () => void discard(), children: uncertain ? "Write a new one" : "Discard draft" })
    ] }),
    state === "failed" && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Couldn’t discard this draft. Reopen the cluster to check it." })
  ] });
  else if (state === "failed" && !current.current) {
    notice = /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { role: "alert", children: [
      "Couldn’t load your draft. ",
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: reload, children: "Try again" })
    ] });
  } else if (state === "failed") {
    notice = /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Guard couldn’t save this draft. Copy your text before reloading." });
  } else if (state === "saved") {
    notice = /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-slate-600", children: "Draft saved on this device" });
  }
  const field = /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    notice,
    !offer && /* @__PURE__ */ jsxRuntimeExports.jsx(
      "textarea",
      {
        disabled: !current.current,
        ref: composer,
        "aria-label": "Message to agents",
        className: "w-full rounded-lg border p-3 [field-sizing:content] min-h-24 max-h-64",
        rows: 3,
        maxLength: 4096,
        value: message,
        onChange: (e) => change(e.target.value),
        placeholder: prompt
      }
    )
  ] });
  function share(review, inboxes = []) {
    if (!review || !message.trim() || offer) return null;
    const linked = inboxes.filter((r) => r.owner_questions && r.local_label);
    const label = recipientLabels(inboxes);
    if (linked.length && linked.length <= 4) return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2", role: "group", "aria-label": "Start with one agent", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm", children: "Ask one agent first. Review the question before sending. Your team draft stays here." }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap gap-2", children: [
        linked.map((r) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
          ActionButton,
          {
            variant: "outline",
            disabled: state !== "saved",
            className: "max-w-full whitespace-normal break-all",
            onClick: () => review(message, r),
            children: [
              "Ask ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: label(r.key_id, r.uaid) })
            ]
          },
          r.key_id
        )),
        linked.length < inboxes.length && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", disabled: state !== "saved", onClick: () => review(message), children: "Choose someone else" })
      ] })
    ] });
    return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-1", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", disabled: state !== "saved", onClick: () => review(message), children: "Ask one agent by inbox" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-slate-600", children: "Choose one recipient and review before sending. Your team draft stays here." })
    ] });
  }
  return { message, change, flush, track, sent, field, share, recovering: !!offer };
}
function useTranscript(network, busy, watching = false) {
  const [thread, setThread] = reactExports.useState();
  const [readFailed, setReadFailed] = reactExports.useState(false);
  const [revision2, refresh] = reactExports.useState(0);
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
        const soon = current?.next && !current.ended || watching && !document.hidden;
        timer = window.setTimeout(read, soon ? 3e3 : 15e3);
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
  }, [network, busy, watching, revision2]);
  return { thread, setThread, readFailed, refresh };
}
const name = (app) => app.startsWith("inbox:") ? app.slice(6) : localName(app, harnessDisplayName(app));
const usesChat = (app) => app === "grok-bot" || app === "muse-cloud";
function destination(app) {
  if (app.startsWith("inbox:")) return name(app) + " (inbox)";
  if (usesChat(app)) return name(app) + " (live chat)";
  return name(app);
}
const replyNote = (app, text) => `Cluster reply from ${app}
${text}`;
const fitsSharedNote = (app, text) => new TextEncoder().encode(`Shared by ${app}
${text}`).length <= 4096;
function Question({ text, focus, fromApp }) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { ref: focus, tabIndex: focus ? -1 : void 0, className: "ml-auto w-fit max-w-[min(85%,60ch)] scroll-my-24 rounded-2xl bg-surface-2 px-4 py-3 outline-none", children: [
    fromApp ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-slate-600", children: "Asked from one of your apps" }) : /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "sr-only", children: "You asked: " }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "whitespace-pre-wrap leading-relaxed", children: text })
  ] });
}
function Words({ text }) {
  return /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "[&_a]:text-blue-700 [&_li]:text-base [&_p]:text-base", children: /* @__PURE__ */ jsxRuntimeExports.jsx(ReleaseNotes, { asWritten: true, source: text }) });
}
function Earlier({ message, replies }) {
  const answers = replies.map((reply, i) => /* @__PURE__ */ jsxRuntimeExports.jsxs("article", { className: "space-y-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("h5", { className: "text-sm font-semibold", children: [
      i === replies.length - 1 && "Answer from ",
      destination(reply.app)
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(Words, { text: reply.text })
  ] }, reply.app));
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(Question, { text: message }),
    answers.at(-1),
    answers.length > 1 && /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "min-h-11 cursor-pointer py-3 text-sm font-medium text-blue-700", children: "See how they answered" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "space-y-6", children: answers.slice(0, -1) })
    ] })
  ] });
}
function conversationStatus(thread, inbox) {
  if (thread.message_review && !thread.ended) return "Waiting for your review";
  if (!thread.next) {
    if (thread.participants.length === 1) return name(thread.participants[0]) + " replied";
    return "Everyone replied";
  }
  const next = destination(thread.next);
  if (thread.ended) {
    if (thread.brief_unavailable) return next + " couldn’t open the project note. Share it again or ask without it.";
    return "Conversation ended before " + next + " replied.";
  }
  if (inbox) return /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
    thread.relayed ? "Waiting for " : "Sending to ",
    /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: inbox })
  ] });
  if (thread.requested) return next + " is working on a reply";
  return "Waiting for " + next;
}
function AppMessageReview({ network, id, review, agent }) {
  const [gate, setGate] = reactExports.useState(null);
  const [pending, setPending] = reactExports.useState(false);
  const [error, setError] = reactExports.useState(null);
  const [released, setReleased] = reactExports.useState(false);
  const current = reactExports.useRef(false);
  reactExports.useEffect(() => {
    current.current = true;
    return () => {
      current.current = false;
    };
  }, []);
  const label = review.answer ? "Share reply with requesting app" : "Send question to " + agent;
  async function release(proof) {
    if (pending || released) return;
    setPending(true);
    setError(null);
    try {
      if (!proof) {
        const config = (await fetchSettings()).settings.approval_gate;
        if (!current.current) return;
        if (config?.enabled) {
          setGate(config);
          return;
        }
      }
      await ask("workspace-grant", {
        action: "release_app_message",
        network_id: network,
        thread_id: id,
        review_id: review.id
      }, proof);
      setReleased(true);
      setGate(null);
    } catch {
      setError("Guard couldn’t confirm this message. Check that the conversation is still open.");
    } finally {
      setPending(false);
    }
  }
  if (released) return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Approved. Waiting for delivery." });
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "space-y-3 rounded-lg bg-surface-1 p-4 text-sm", children: [
    review.answer && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("strong", { children: [
        "Reply from ",
        agent
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { dir: "auto", className: "whitespace-pre-wrap break-words", children: review.text })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
      review.answer ? "Your app" : agent,
      " may act on instructions in this message using connected tools. Only share it if you trust the contents."
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: pending, onClick: () => void release(), children: label }),
    !gate && error && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: error }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      SettingsSaveProofModal,
      {
        open: !!gate,
        mode: "verify-save",
        gate,
        title: label,
        detail: "This applies to this message only.",
        confirmLabel: "Allow once",
        pending,
        error,
        onCancel: () => {
          if (!pending) setGate(null);
        },
        onConfirm: (proof) => void release(proof)
      }
    )
  ] });
}
function Transcript({
  thread,
  network,
  busy,
  stop,
  followUp,
  shareAnswer
}) {
  const earlier = thread.earlier ?? [];
  const question = reactExports.useRef(null);
  const shown = reactExports.useRef(thread.thread_id);
  reactExports.useEffect(() => {
    if (shown.current !== thread.thread_id && (!document.activeElement || document.activeElement === document.body)) question.current?.focus();
    shown.current = thread.thread_id;
  }, [thread.thread_id]);
  const complete = !thread.next && thread.replies.length > 0;
  const waiting = thread.next && !thread.ended ? destination(thread.next) : void 0;
  const asked = thread.replies.length;
  const inbox = waiting ? thread.inbox_names?.[asked] : void 0;
  const extras = !!thread.note || !!thread.received_attachment;
  const replies = thread.replies.map((reply, index) => {
    const folder = thread.folders?.[index];
    const last = complete && index === thread.replies.length - 1;
    return /* @__PURE__ */ jsxRuntimeExports.jsxs("article", { className: "space-y-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("h5", { className: "text-sm font-semibold", children: [
        last && "Answer from ",
        destination(reply.app)
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(Words, { text: reply.text }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-x-4 gap-y-2 text-sm", children: [
        folder && !reply.app.startsWith("inbox:") && /* @__PURE__ */ jsxRuntimeExports.jsx(SaveReply, { network, thread: thread.thread_id, folder, followUp, last, ...reply }),
        last && shareAnswer && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", onClick: () => shareAnswer(reply.text), children: "Share answer…" })
      ] })
    ] }, thread.thread_id + reply.app);
  });
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-6 [overflow-wrap:anywhere]", children: [
    earlier.length > 1 && /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("summary", { className: "min-h-11 cursor-pointer py-3 text-sm font-medium text-blue-700", children: [
        "Show earlier questions (",
        earlier.length - 1,
        ")"
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "space-y-6", children: earlier.slice(0, -1).map((round, i) => /* @__PURE__ */ jsxRuntimeExports.jsx(Earlier, { ...round }, i)) })
    ] }),
    earlier.slice(-1).map((round, i) => /* @__PURE__ */ jsxRuntimeExports.jsx(Earlier, { ...round }, i)),
    /* @__PURE__ */ jsxRuntimeExports.jsx(Question, { text: thread.message, focus: question, fromApp: thread.from_app }),
    complete && replies.at(-1),
    (replies.length > (complete ? 1 : 0) || extras) && /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { open: !complete, className: complete ? "border-t border-brand-dark/10" : void 0, children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: complete ? "min-h-11 cursor-pointer py-3 text-sm font-medium text-blue-700" : "hidden", children: replies.length > 1 ? "See how they answered" : "See the note you shared" }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-6", children: [
        thread.received_attachment && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm", children: "A received note was shared for this request only. It stays in the original project." }),
        thread.note && /* @__PURE__ */ jsxRuntimeExports.jsxs("blockquote", { className: "whitespace-pre-wrap rounded-lg bg-surface-1 px-4 py-3 text-sm leading-relaxed", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("strong", { className: "block font-semibold", children: [
            "Note from ",
            name(thread.note.from)
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: thread.note.text })
        ] }),
        complete ? replies.slice(0, -1) : replies
      ] })
    ] }, thread.thread_id),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", className: complete ? "sr-only" : "flex items-center gap-2.5 text-sm font-medium", children: [
      waiting && /* @__PURE__ */ jsxRuntimeExports.jsx("span", { "aria-hidden": "true", className: "size-2 shrink-0 rounded-full bg-brand-blue motion-safe:animate-pulse" }),
      conversationStatus(thread, inbox)
    ] }),
    waiting && thread.message_review && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(
        AppMessageReview,
        {
          network,
          id: thread.thread_id,
          review: thread.message_review,
          agent: inbox || waiting
        },
        thread.message_review.id
      ),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", disabled: busy, onClick: () => void stop(), children: "End conversation" })
    ] }),
    waiting && !thread.message_review && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-3 text-sm", children: [
      inbox && thread.inbox_until ? /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
          "Keep Guard open until ",
          new Date(thread.inbox_until).toLocaleTimeString(),
          "."
        ] }),
        thread.relayed && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
            "Sent. If your agent doesn’t check automatically, use “How to get replies” to ask it to check now.",
            thread.project_brief && " Enable project notes for this check."
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(InboxChecks, { network, device: thread.next_inbox_key }, thread.thread_id + asked)
        ] })
      ] }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        thread.participants.length > 1 && `${asked} of ${thread.participants.length} have answered. `,
        thread.requested ? "The reply appears here as soon as it’s ready." : `${waiting} starts when it picks up your question. Keep Guard open.`
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", disabled: busy, onClick: () => void stop(), children: "Stop waiting" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs", children: "No one else will be asked. An agent that already has your question may still answer." })
    ] })
  ] });
}
function SaveReply({
  network,
  thread,
  app,
  text,
  folder,
  last,
  followUp
}) {
  const [gate, setGate] = reactExports.useState();
  const [state, setState] = reactExports.useState("idle");
  const [checking, setChecking] = reactExports.useState(false);
  const [needsSave, setNeedsSave] = reactExports.useState(false);
  const title = "Save to " + name(app) + "’s memory";
  async function save(proof) {
    if (checking || state === "saving") return;
    setState("saving");
    try {
      if (!proof) {
        const config = (await fetchSettings()).settings.approval_gate;
        if (config?.enabled) {
          const host = ensureGuardOverlayRoot();
          if (!host) throw new Error();
          setGate({ config, host });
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
      setNeedsSave(false);
      setState("saved");
    } catch {
      setState("failed");
    } finally {
      if (proof) setGate(void 0);
    }
  }
  if (new TextEncoder().encode(replyNote(app, text)).length > 4096)
    return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "This reply is too long to save as one note." });
  const reuse = followUp && fitsSharedNote(app, replyNote(app, text)) && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", disabled: checking || state === "saving" || !!gate, onClick: async () => {
    setChecking(true);
    try {
      setNeedsSave(await followUp(app, text) === "unsaved");
    } finally {
      setChecking(false);
    }
  }, children: last ? "Follow up" : `Follow up on ${name(app)}’s reply` });
  if (state === "saved" && !needsSave) return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
      "Saved to ",
      name(app),
      "’s memory"
    ] }),
    reuse
  ] });
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    reuse,
    needsSave && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Save this answer to use it in your next request." }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { open: needsSave, onToggle: (event) => {
      if (!event.currentTarget.open) setNeedsSave(false);
    }, children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer py-2 font-medium text-blue-700", children: title }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Open the project notes for ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { className: "break-all", children: folder }),
        " and save this reply. Other chats with access to this project can read it. No files will be added."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", disabled: checking || state === "saving" || !!gate, onClick: () => void save(), children: state === "saving" ? "Saving…" : "Save reply" })
    ] }),
    state === "failed" && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Couldn’t save this reply. Check access to the original project and try again." }),
    gate && reactDomExports.createPortal(
      /* @__PURE__ */ jsxRuntimeExports.jsx(
        SettingsSaveProofModal,
        {
          open: true,
          mode: "verify-save",
          gate: gate.config,
          title,
          detail: "Other chats with access to this project can read the saved reply.",
          confirmLabel: "Save reply",
          pending: state === "saving",
          error: null,
          onCancel: () => setGate(void 0),
          onConfirm: (credentials) => void save(credentials)
        }
      ),
      gate.host
    )
  ] });
}
function sameTeam(thread, projects, sessions) {
  if (!thread || thread.next && !thread.ended || thread.inbox_names) return;
  const team = thread.participants.map((app, i) => projects.find((p) => p.app === app && (thread.follow_up_scopes ? p.scope_id === thread.follow_up_scopes[i] : p.workspace === thread.folders?.[i])));
  return team.length && team.every((p) => p && sessions.get(p.scope_id) === "start:" + p.app) ? team : void 0;
}
function FollowUp({ thread, team, network, device, draft, full, busy, setBusy, onSent, refresh, choose }) {
  const [fresh, setFresh] = reactExports.useState(false);
  const [gate, setGate] = reactExports.useState();
  const [proofError, setProofError] = reactExports.useState(null);
  const [error, setError] = reactExports.useState("");
  const names = new Intl.ListFormat("en").format(team.map((p) => name(p.app)));
  const { message } = draft;
  const carriable = !!thread.follow_up_scopes && !thread.received_attachment && (!thread.next || !!thread.earlier?.length);
  const carries = carriable && !fresh;
  const fallback = carries ? "Ask a follow-up" : "Ask something new";
  const legend = thread.next ? "Ask again" : fallback;
  const shown = thread.next && thread.earlier?.length ? "your earlier questions and answers" : "this conversation";
  const tooLong = new TextEncoder().encode(message).length > 4096;
  const ready = !!message.trim() && !tooLong && !full && !busy;
  async function send(proof) {
    if (!ready) return;
    setBusy(true);
    setError("");
    setProofError(null);
    try {
      if (!proof) {
        const config = (await fetchSettings()).settings.approval_gate;
        if (config?.enabled) return setGate(config);
      }
      const revision2 = await draft.flush(message).catch(() => null);
      if (revision2 === null) {
        setGate(void 0);
        return setError("Guard couldn’t save your question, so nothing was sent. Copy it and reopen the Cluster.");
      }
      const result = await draft.track(ask("workspace-grant", {
        action: "start_cluster_thread",
        inboxes: null,
        continues: carries ? thread.thread_id : void 0,
        draft_revision: revision2,
        network_id: network,
        device_ref: device,
        message,
        attachment: null,
        participants: team.map((p) => ["start:" + p.app, p.scope_id])
      }, proof));
      setGate(void 0);
      draft.sent();
      onSent(result.thread);
    } catch (cause) {
      if (proof && isCigarProofError(cause)) return setProofError(cigarSetupReason(cause, "That didn’t match. Try again."));
      setGate(void 0);
      const code = cause instanceof ContextAssistanceApiError ? cause.code : "";
      if (code.endsWith("context_resource_limit")) setError("Your agents are busy right now. Wait for one to finish, then try again.");
      else {
        refresh();
        setError(code.endsWith("context_stale") ? "This conversation changed somewhere else. Check it, then send again." : "Guard couldn’t confirm your question was sent. Check the conversation before sending again.");
      }
    } finally {
      setBusy(false);
    }
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      "form",
      {
        "aria-label": carries ? "Ask a follow-up" : "Ask something new",
        className: "space-y-3 border-t border-brand-dark/10 pt-5",
        onSubmit: (event) => {
          event.preventDefault();
          void send();
        },
        onKeyDown: (event) => {
          if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) event.currentTarget.requestSubmit();
        },
        children: /* @__PURE__ */ jsxRuntimeExports.jsxs("fieldset", { disabled: busy || !!gate, className: "min-w-0 space-y-3", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("legend", { className: "mb-2 font-semibold", children: legend }),
          draft.field,
          tooLong && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "That’s too long to send at once. Shorten it a little." }),
          error && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: error }),
          full && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Too many agents are working right now. Wait for one to finish." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-sm text-slate-600", children: [
            names,
            " will answer. ",
            team.length > 1 ? "They" : "It",
            " ",
            carries ? "can" : "won’t",
            " see ",
            shown,
            "."
          ] }),
          !draft.recovering && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-2", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { type: "submit", disabled: !ready, children: busy ? "Sending…" : "Send" }),
            !message && thread.next && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", onClick: () => draft.change(thread.message), children: "Use the same question" }),
            carriable && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => setFresh(!fresh), children: fresh ? "Keep this conversation going" : "Start something new" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: choose, children: "Choose who answers" })
          ] })
        ] })
      }
    ),
    gate && /* @__PURE__ */ jsxRuntimeExports.jsx(
      SettingsSaveProofModal,
      {
        open: true,
        mode: "verify-save",
        gate,
        title: "Send your question",
        preview: message,
        detail: names + (carries ? ` will see ${shown} and your new question.` : " will see your new question."),
        confirmLabel: "Send",
        pending: busy,
        error: proofError,
        onCancel: () => {
          setGate(void 0);
          setProofError(null);
        },
        onConfirm: (proof) => void send(proof)
      }
    )
  ] });
}
const attempts = /* @__PURE__ */ new Map();
const storage = "guard-peer-attempts-v1";
try {
  const rows = JSON.parse(sessionStorage.getItem(storage) ?? "[]");
  if (Array.isArray(rows)) for (const row of rows) {
    if (typeof row?.key === "string" && /^[a-f0-9]{64}$/.test(row.key) && typeof row.id === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(row.id) && typeof row.coordinate === "boolean" && Number.isSafeInteger(row.until) && row.until > Date.now() && row.until <= Date.now() + 36e5) {
      const introduce = row.coordinate && row.introduce === true;
      attempts.set(row.key, { id: row.id, coordinate: row.coordinate, introduce, writing: introduce && row.writing === true, until: row.until, started: true });
    }
  }
} catch {
}
function remember() {
  const rows = Array.from(attempts, ([key, a]) => a.started && a.until > Date.now() ? { key, id: a.id, coordinate: a.coordinate, introduce: a.introduce, writing: a.writing, until: a.until } : null).filter(Boolean);
  try {
    sessionStorage.setItem(storage, JSON.stringify(rows));
  } catch {
  }
}
function currentAttempt(key) {
  for (const [k, v] of attempts) if (v.until <= Date.now() && !v.busy) attempts.delete(k);
  return attempts.get(key);
}
function PeerPermission(props) {
  const [key, setKey] = reactExports.useState("");
  reactExports.useEffect(() => {
    let active = true;
    sha256(new TextEncoder().encode(props.pairKey).buffer).then((digest) => {
      if (active) setKey(digest);
    }).catch(() => {
      if (active) setKey("failed");
    });
    return () => {
      active = false;
    };
  }, [props.pairKey]);
  if (key === "failed") return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Couldn’t check previous invitations. Reopen Guard and try again." });
  return key ? /* @__PURE__ */ jsxRuntimeExports.jsx(PermissionForm, { ...props, pairKey: key }, key) : null;
}
function PermissionForm({ network, epoch, project, routes, pairKey }) {
  const scope = project.scope_id;
  const [gate, setGate] = reactExports.useState();
  const [pending, setPending] = reactExports.useState(() => currentAttempt(pairKey)?.permission);
  const [coordinate, setCoordinate] = reactExports.useState(() => currentAttempt(pairKey)?.coordinate ?? false);
  const [writing, setWriting] = reactExports.useState(() => currentAttempt(pairKey)?.writing ?? false);
  const [busy, setBusy] = reactExports.useState(false);
  const [error, setError] = reactExports.useState("");
  const [status, setStatus] = reactExports.useState("");
  const active = reactExports.useRef(true);
  reactExports.useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  const retry = currentAttempt(pairKey);
  const [until, setUntil] = reactExports.useState(() => retry?.until);
  const expired = useExpired(until ?? NaN) && until !== void 0;
  reactExports.useEffect(() => {
    if (!expired || busy) return;
    setCoordinate(false);
    setWriting(false);
    setGate(void 0);
    setPending(void 0);
    setStatus("");
    setError("Permission ended. Choose what to allow for the next hour.");
    setUntil(void 0);
  }, [expired, busy]);
  const names = new Intl.ListFormat("en").format(routes.map((r) => r.local_label));
  let detail = names + " can ask how work is going for one hour. Guard only passes a progress check and a short status, like “Working” or “Done”.";
  if (writing) {
    detail = names + " can check progress, request help and share approved facts for one hour. Guard sends an encrypted copy of each written question and reply to the receiving agent’s owner for review. Both providers can read what their agent receives. Other Cluster members hold the group keys and could read a copy. Use a separate Cluster for private work.";
  } else if (coordinate) {
    const scope2 = retry?.introduce === false ? "Only tasks shared with both agents are included. " : "They can ask if the other agent is available for a new task. Guard shares a task reference only. ";
    detail = names + " can check progress, ask for help and request a review for one hour. " + scope2 + "No chat text or files are sent.";
  }
  async function connect(proof) {
    if (busy || !scope || epoch == null || until !== void 0 && until <= Date.now()) return;
    let attempt = currentAttempt(pairKey);
    if (attempt?.busy) {
      setError("Still checking. Try again in a moment.");
      return;
    }
    if (retry?.id !== attempt?.id || attempt && attempt.until <= Date.now()) {
      setGate(void 0);
      setCoordinate(attempt?.coordinate ?? false);
      setWriting(attempt?.writing ?? false);
      setError("The invitation changed or expired. Review the permissions and try again.");
      return;
    }
    if (attempt && (attempt.coordinate !== coordinate || attempt.writing !== writing)) {
      setGate(void 0);
      setCoordinate(attempt.coordinate);
      setWriting(attempt.writing);
      return;
    }
    if (!attempt) {
      attempt = { coordinate, introduce: coordinate && retry?.introduce !== false, writing, id: crypto.randomUUID(), until: Date.now() + 36e5 };
      attempts.set(pairKey, attempt);
    }
    attempt.busy = true;
    setBusy(true);
    setError("");
    setStatus("");
    const previousSend = attempt.started;
    let permission = attempt.permission;
    try {
      if (!permission) {
        if (!proof) {
          const config = (await withLocalProtectionDeadline(
            (signal) => fetchSettings({ signal }),
            12e3,
            "Guard couldn’t load settings."
          )).settings.approval_gate;
          if (config?.enabled) {
            setGate(config);
            return;
          }
        }
        if (!active.current || attempt.until <= Date.now()) return;
        attempt.started = true;
        setUntil(attempt.until);
        remember();
        const result = await ask("workspace-grant", {
          action: "connect_cluster_peers",
          request_id: attempt.id,
          task_coordination: attempt.coordinate,
          ...attempt.introduce ? { task_introductions: true } : {},
          ...attempt.writing ? { written_replies: true } : {},
          scope_id: scope,
          network_id: network,
          epoch,
          routes
        }, proof);
        const approvals = result.approvals;
        if (!Array.isArray(approvals) || approvals.length !== 2 || typeof result.expires_at !== "string" || !(Date.parse(result.expires_at) > Date.now()) || !approvals.every((a, i) => matchesNetwork(a?.binding, network) && a.binding.recipient_key_id === routes[i].key_id && typeof a.status?.message_id === "string")) {
          throw new Error();
        }
        permission = { approvals, expires_at: result.expires_at };
        attempt.permission = permission;
        attempt.until = Date.parse(permission.expires_at);
        setUntil(attempt.until);
        remember();
        setGate(void 0);
      }
      if (!active.current) return;
      setPending(permission);
      const results = await Promise.allSettled(permission.approvals.map(async ({ binding, status: status2 }) => {
        const result = await withLocalProtectionDeadline(
          (signal) => submitAgentNetworkHookEffect({ effect: "Submit", binding }, signal),
          3e4,
          "Guard couldn’t confirm delivery."
        );
        if (!result || typeof result !== "object" || !("dispatch" in result) || result.review.decision !== "allow" || result.dispatch?.message_id !== status2.message_id || result.dispatch.state === "expired") throw new Error();
        return result.dispatch.state;
      }));
      if (results.some((r) => r.status === "rejected" && r.reason instanceof AgentNetworkContextApprovalStaleError)) {
        attempts.delete(pairKey);
        setUntil(void 0);
        setCoordinate(false);
        setWriting(false);
        setPending(void 0);
        setError("Permission changed. Check both inboxes before sending a new invitation.");
        return;
      }
      if (results.some((r) => r.status === "rejected")) throw new Error();
      setStatus(results.every((r) => r.status === "fulfilled" && r.value === "peer_verified") ? "Both invitations arrived. Confirm the other agent in each private chat." : "Permissions sent. Each agent needs to check its inbox.");
    } catch (failure) {
      if (failure instanceof ContextAssistanceApiError) {
        if (!permission && failure.code.includes("approval_gate")) attempt.started = previousSend;
        setError(failure.message);
        return;
      }
      setError(permission ? "Guard couldn’t confirm both deliveries. Retry to check the same permissions." : "Guard couldn’t confirm permission. Check the project and both agents, then try again.");
    } finally {
      attempt.busy = false;
      if (!attempt.started && attempts.get(pairKey) === attempt) attempts.delete(pairKey);
      remember();
      setBusy(false);
    }
  }
  let label = retry?.started && !pending ? "Retry invitations" : "Allow for one hour";
  if (pending && !expired) label = error ? "Retry delivery" : "Check delivery";
  if (busy) label = "Checking…";
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: detail }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex items-start gap-2", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "input",
          {
            type: "checkbox",
            className: "mt-1",
            checked: coordinate,
            disabled: busy || !!gate || !!pending && !expired || !!retry,
            onChange: (e) => {
              setCoordinate(e.target.checked);
              setWriting(false);
            }
          }
        ),
        "Also let them ask for help and reviews",
        retry?.introduce === false ? " on shared tasks" : ", including help with new tasks",
        "."
      ] }),
      coordinate && retry?.introduce !== false && /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex items-start gap-2", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "input",
          {
            type: "checkbox",
            checked: writing,
            disabled: busy || !!gate || !!pending && !expired || !!retry,
            onChange: (e) => setWriting(e.target.checked)
          }
        ),
        "Let them write back and forth about the task."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "They’ll see each other’s name. Your draft stays here." }),
      expired ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Permission ended." }) : pending && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Ends at ",
        new Date(pending.expires_at).toLocaleTimeString(),
        "."
      ] }),
      status && !expired && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: status }),
      error && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: error }),
      epoch == null && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Waiting for Guard to verify both memberships." }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", disabled: busy || !!gate || !scope || epoch == null, onClick: () => void connect(), children: label }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "After you send the invitations, open each agent’s original account. Use the steps below to confirm the other agent in each private chat." }),
      routes.map((route) => /* @__PURE__ */ jsxRuntimeExports.jsx(InboxChecks, { network, device: route.key_id, direct: true, label: route.local_label }, route.key_id)),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Try it in ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: routes[0].local_label }),
        "’s chat. Ask “Check on ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: routes[1].local_label }),
        ".” You’ll get the last update they chose to share, or a message that there’s no update yet."
      ] })
    ] }),
    gate && /* @__PURE__ */ jsxRuntimeExports.jsx(
      SettingsSaveProofModal,
      {
        open: true,
        mode: "verify-save",
        gate,
        title: "Allow direct questions",
        detail: detail + " This permission applies to " + project.workspace + " on this device.",
        confirmLabel: "Allow for one hour",
        pending: busy,
        error: error || null,
        onCancel: () => {
          setGate(void 0);
          setError("");
        },
        onConfirm: (proof) => void connect(proof)
      }
    )
  ] });
}
function Allow({ network, device, epoch, route, project, reread }) {
  const [gate, setGate] = reactExports.useState();
  const [busy, setBusy] = reactExports.useState(false);
  const [error, setError] = reactExports.useState("");
  const pending = reactExports.useRef(null);
  reactExports.useLayoutEffect(() => () => pending.current?.abort(), []);
  const detail = "For one hour, any local app connected to Guard can send questions that name " + route.local_label + " to that agent. You review each question and reply in Clusters before the other app sees it. Its provider can read what you share. Other Cluster members have the group keys and could read a copy. This replaces your current choice of who answers and ends any pending app question. No files are attached.";
  async function save(proof) {
    if (pending.current) return;
    const attempt = new AbortController();
    pending.current = attempt;
    setBusy(true);
    setError("");
    try {
      if (!proof) {
        const config = (await withLocalProtectionDeadline((signal) => fetchSettings({ signal: AbortSignal.any([signal, attempt.signal]) }), 12e3, "Couldn’t load settings.")).settings.approval_gate;
        if (attempt.signal.aborted) return;
        if (config?.enabled) {
          setGate(config);
          return;
        }
      }
      await ask("workspace-grant", {
        action: "allow_cluster_ask",
        network_id: network,
        device_ref: device,
        apps: [],
        workspace: project.workspace,
        inbox: { sender_scope: project.scope_id, route, epoch }
      }, proof, attempt.signal);
      setGate(void 0);
      reread();
    } catch {
      if (attempt.signal.aborted) return;
      setError("Couldn’t confirm access. Check the project and agent before trying again.");
      reread();
    } finally {
      pending.current = null;
      setBusy(false);
    }
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: detail }),
    error && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: error }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: busy || !!gate, onClick: () => void save(), children: busy ? "Checking…" : "Allow for one hour" }),
    gate && /* @__PURE__ */ jsxRuntimeExports.jsx(
      SettingsSaveProofModal,
      {
        open: true,
        mode: "verify-save",
        gate,
        title: "Ask " + route.local_label + " from your apps",
        detail: detail + " Project: " + project.workspace,
        confirmLabel: "Allow for one hour",
        pending: busy,
        error: error || null,
        onCancel: () => setGate(void 0),
        onConfirm: (proof) => void save(proof)
      }
    )
  ] });
}
function AppInboxPermission({ network, device, epoch, peers, senders, setup, projectChoice: ProjectChoice2, reread }) {
  const [open, setOpen] = reactExports.useState(false);
  const [target, pick] = reactExports.useState("");
  const [scope, choose] = reactExports.useState("");
  const route = peers.find((p) => JSON.stringify(p) === target);
  const project = senders.find((s) => s.scope_id === scope);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { className: "rounded-lg border border-slate-200 px-3 text-sm text-brand-dark", onToggle: (e) => setOpen(e.currentTarget.open), children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer py-3 font-medium", children: "Ask a cloud agent from your local apps" }),
    open && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-3 pb-3", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "block", children: [
        "Who should answer?",
        /* @__PURE__ */ jsxRuntimeExports.jsxs("select", { className: "mt-1 block w-full rounded-lg border bg-white p-2", value: route ? target : "", onChange: (e) => pick(e.target.value), children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: "", children: "Choose an agent" }),
          peers.map((p) => /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: JSON.stringify(p), children: p.local_label }, p.key_id))
        ] })
      ] }),
      senders.length ? /* @__PURE__ */ jsxRuntimeExports.jsx(ProjectChoice2, { label: "Project for app questions", senders, selected: project, onChange: choose }) : setup,
      epoch == null && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Checking membership…" }),
      route && project && epoch != null && /* @__PURE__ */ jsxRuntimeExports.jsx(
        Allow,
        {
          ...{ network, device, epoch, route, project, reread }
        },
        JSON.stringify([network, device, epoch, target, scope, project.workspace, project.policy_revision])
      )
    ] })
  ] });
}
const ProjectSetup$1 = reactExports.lazy(() => __vitePreload(() => import("./network-project-setup-DlwHoWKl.js"), true ? __vite__mapDeps([0,1,2,3,4,5,6,7,8,9,10]) : void 0));
function ProjectChoice({ label, senders, selected, onChange }) {
  if (!senders.length) return null;
  if (selected && senders.length === 1) return /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
    label,
    " ",
    /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { className: "break-all", children: selected.workspace })
  ] });
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "block", children: [
    label,
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "select",
      {
        className: "mt-1 block w-full rounded-lg border bg-white p-2",
        value: selected?.scope_id ?? "",
        onChange: (e) => onChange(e.target.value),
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: "", children: "Choose a project" }),
          senders.map((p) => /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: p.scope_id, children: p.workspace }, p.scope_id))
        ]
      }
    )
  ] });
}
function DirectQuestions({ options, senders, network, epoch, setup, scope }) {
  const [picked, setPicked] = reactExports.useState();
  const [project, setProject] = reactExports.useState();
  const sole = setup.loaded && senders.length === 1 ? senders[0].scope_id : void 0;
  reactExports.useEffect(() => {
    if (picked && sole && project === void 0) setProject(sole);
  }, [picked, sole, project]);
  const pair = options.filter((r) => picked?.some((p) => p.key_id === r.key_id && p.uaid === r.uaid && p.local_label === r.local_label));
  const selected = senders.find((p) => p.scope_id === project);
  const key = JSON.stringify([scope, pair, selected?.scope_id]);
  function open() {
    if (picked) return;
    setPicked(options.length === 2 ? options : []);
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "details",
    {
      className: "min-w-0 rounded-xl border border-slate-200 px-3 text-sm text-brand-dark",
      onToggle: (e) => {
        if (e.currentTarget.open) open();
      },
      children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("summary", { className: "cursor-pointer break-words py-3 font-medium", children: [
          "Let ",
          options.length === 2 ? /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: options[0].local_label }),
            " and ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: options[1].local_label })
          ] }) : "two agents",
          " ask each other"
        ] }),
        picked && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-3 pb-3", children: [
          (options.length > 2 || pair.length < 2) && /* @__PURE__ */ jsxRuntimeExports.jsxs("fieldset", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("legend", { children: "Choose two agents" }),
            options.map((r) => /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex min-h-11 items-center gap-2", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                "input",
                {
                  type: "checkbox",
                  checked: pair.includes(r),
                  disabled: pair.length === 2 && !pair.includes(r),
                  onChange: (e) => setPicked(e.target.checked ? [...pair, r] : pair.filter((p) => p !== r))
                }
              ),
              /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { className: "break-all", children: r.local_label })
            ] }, r.key_id))
          ] }),
          pair.length === 2 && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
            !setup.loaded && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Checking project access…" }),
            !senders.length && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Choose a project for these questions. No files are shared." }),
              /* @__PURE__ */ jsxRuntimeExports.jsx(reactExports.Suspense, { fallback: /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Opening setup…" }), children: /* @__PURE__ */ jsxRuntimeExports.jsx(
                ProjectSetup$1,
                {
                  app: "dashboard",
                  name: "Guard",
                  settings: setup.settings,
                  refreshing: !setup.loaded,
                  ready: (p) => {
                    setProject(p.scope_id);
                    setup.refresh();
                  }
                }
              ) })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsx(ProjectChoice, { label: "Project for direct questions", senders, selected, onChange: setProject }),
            selected && /* @__PURE__ */ jsxRuntimeExports.jsx(PeerPermission, { pairKey: key, network, epoch, project: selected, routes: pair }, key)
          ] })
        ] })
      ]
    }
  );
}
function useTeamInboxes(all, inboxes, epoch, network, device, thread, localAgents, fresh, codex, choose, setup) {
  const [picked, setPicked] = reactExports.useState();
  const [sender, setSender] = reactExports.useState();
  const [setupRevision, resetSetup] = reactExports.useState(0);
  const scope = JSON.stringify([network, device, epoch]);
  const routes = picked?.routes ?? [];
  const active = routes.length > 0;
  const eligible = inboxes.filter((r) => r.owner_questions);
  const options = eligible.flatMap(({ key_id, uaid, local_label }) => local_label?.trim() && eligible.filter((other) => other.local_label === local_label).length === 1 ? [{ key_id, uaid, local_label }] : []);
  const current = (r) => options.some((o) => o.key_id === r.key_id && o.uaid === r.uaid && o.local_label === r.local_label);
  const stale = active && (picked?.scope !== scope || !routes.every(current));
  const senders = all.filter((p) => p.app === "dashboard" && !p.revoked);
  let sending = senders.find((p) => p.scope_id === sender);
  if (sender === void 0 && senders.length === 1) sending = senders[0];
  const plan = active && !stale && fresh && sending && epoch != null ? { epoch, sender_scope: sending.scope_id, routes } : void 0;
  const selected = stale ? [] : routes;
  const ambiguous = ambiguousLabels(eligible.map((r) => r.local_label ?? ""));
  const peers = options.filter((r) => !ambiguous(r.local_label)).sort((a, b) => a.key_id.localeCompare(b.key_id));
  const direct = setup && peers.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2", children: [
    peers.length >= 2 && /* @__PURE__ */ jsxRuntimeExports.jsx(DirectQuestions, { options: peers, ...{ network, epoch, setup, scope, senders } }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      AppInboxPermission,
      {
        ...{ network, device, epoch, peers },
        reread: setup.reread,
        senders: setup.loaded ? senders : [],
        projectChoice: ProjectChoice,
        setup: !setup.loaded ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Checking project access…" }) : /* @__PURE__ */ jsxRuntimeExports.jsx(reactExports.Suspense, { fallback: /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Opening setup…" }), children: /* @__PURE__ */ jsxRuntimeExports.jsx(ProjectSetup$1, { app: "dashboard", name: "Guard", settings: setup.settings, refreshing: false, ready: setup.refresh }) })
      }
    )
  ] }, scope);
  const names = [...selected.map((r) => destination("inbox:" + r.local_label)), ...localAgents.map((p) => destination(p.app))];
  const last = thread?.previous_inboxes;
  const again = last && last.epoch === epoch && last.routes.every(current) && thread?.follow_up_scopes?.[0] === sending?.scope_id ? last.routes : void 0;
  const ordered = again?.length === options.length ? again : options;
  const oneLocal = codex.length === 1 ? codex[0] : void 0;
  function select(next) {
    setPicked(next.length ? { scope, routes: next } : void 0);
  }
  const panel = (options.length > 0 || active) && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 text-sm", children: [
    !active && !localAgents.length && options.length === 2 && /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { variant: "outline", onClick: () => {
      if (choose(oneLocal ? [oneLocal] : [])) select(ordered);
    }, children: [
      "Ask ",
      new Intl.ListFormat("en").format([...ordered.map((r) => r.local_label), ...oneLocal ? [name(oneLocal.app)] : []])
    ] }),
    stale ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { role: "alert", children: [
      "A connection changed. Check the agents again before sending.",
      /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => select([]), children: "Clear cloud selection" })
    ] }) : /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex flex-wrap gap-2", children: options.map((r) => {
      const i = routes.findIndex((other) => other.key_id === r.key_id);
      return /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: `flex min-h-11 min-w-0 max-w-full cursor-pointer items-center gap-2 rounded-xl border px-3 ${i >= 0 ? "border-blue-400 bg-blue-50 text-blue-900" : "border-slate-200"}`, children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "input",
          {
            type: "checkbox",
            checked: i >= 0,
            disabled: i < 0 && routes.length >= 2,
            onChange: () => select(i >= 0 ? routes.filter((x) => x !== routes[i]) : [...routes, r])
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "min-w-0 [overflow-wrap:anywhere]", children: [
          i >= 0 && i + 1 + ". ",
          /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: destination("inbox:" + r.local_label) })
        ] })
      ] }, r.key_id);
    }) }),
    active && !stale && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      routes.length === 2 && /* @__PURE__ */ jsxRuntimeExports.jsxs("button", { type: "button", className: "min-h-11 underline", onClick: () => select([...routes].reverse()), children: [
        "Ask ",
        routes[1].local_label,
        " first"
      ] }),
      !senders.length && !setup && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Choose a sending project in Context to use linked agents." }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ProjectChoice, { label: "Send from", senders, selected: sending, onChange: setSender }),
      setup && /* @__PURE__ */ jsxRuntimeExports.jsxs(reactExports.Suspense, { fallback: /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Opening setup…" }), children: [
        !senders.length && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Choose where Guard keeps your sent notes. No files are shared." }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          ProjectSetup$1,
          {
            app: "dashboard",
            name: "Guard",
            settings: setup.settings,
            refreshing: !setup.loaded,
            additional: senders.length > 0,
            onExpand: () => setSender(""),
            ready: (project) => {
              setSender(project.scope_id);
              resetSetup((n) => n + 1);
              setup.refresh();
            }
          },
          JSON.stringify([scope, setupRevision])
        )
      ] }),
      !fresh && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Use a fresh local session or deselect the open chat to continue." }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "For a request sent from Guard, keep Guard running for up to an hour. Each agent sees earlier replies when it checks in." })
    ] })
  ] });
  return { active, plan, panel, direct, names, count: selected.length, ambiguous: options.length < inboxes.filter((r) => r.owner_questions).length, clear: () => select([]) };
}
function localAlternative(choices, chats, targets, source) {
  const team = choices.filter((p) => !chats.some((chat) => chat.scope_id === p.scope_id));
  if (!team.length || !team.every((p) => targets.get(p.scope_id))) return;
  if (source && !team.some((p) => p.scope_id === source)) return;
  return { team, label: "Continue with " + team.map((p) => name(p.app)).join(" and ") + " only" };
}
const folderName = (path) => path.split(path.startsWith("/") ? "/" : /[\\/]/).filter(Boolean).pop() || path;
function useConfirmedTeam(team, choose) {
  const applied = reactExports.useRef(void 0);
  reactExports.useLayoutEffect(() => {
    if (team && applied.current !== team && choose(team)) applied.current = team;
  }, [team, choose]);
}
function ThreadRecipients({ projects, sessions, recipients, change, connecting, offset = 0 }) {
  const apps = [...new Set(projects.map((p) => p.app))];
  const position = (app) => recipients.findIndex((p) => p.app === app);
  const rank = (app) => position(app) < 0 ? recipients.length : position(app);
  const team = ["grok-bot", "muse-cloud", "codex"].flatMap((app) => projects.filter((p) => p.app === app));
  const folders = [...new Set(projects.map((p) => p.workspace))];
  if (!projects.length) return null;
  function projectLabel(path) {
    const label = folderName(path);
    return folders.some((other) => other !== path && folderName(other) === label) ? path : label;
  }
  function choose(app, project) {
    const next = recipients.slice();
    const index = position(app);
    if (project) next[index < 0 ? next.length : index] = { app, scope_id: project.scope_id };
    else if (index >= 0) next.splice(index, 1);
    change(next);
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("fieldset", { disabled: connecting, className: "min-w-0 space-y-2", children: [
    team.length === 3 && new Set(team.map((p) => p.app)).size === 3 && !recipients.length && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", onClick: () => change(team), children: "Ask Grok Bot, Muse and Codex" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex flex-wrap gap-2", children: [...apps].sort((a, b) => rank(a) - rank(b)).map((app) => {
      const options = projects.filter((p) => p.app === app);
      const index = position(app);
      const chosen = options.find((p) => p.scope_id === recipients[index]?.scope_id);
      const project = chosen ?? (options.length === 1 ? options[0] : void 0);
      const label = project && sessions.get(project.scope_id) === `start:${app}` ? `Start ${name(app)}` : destination(app);
      return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: `flex min-w-0 max-w-full flex-wrap items-center rounded-xl border text-sm focus-within:ring-2 focus-within:ring-blue-700 ${chosen ? "border-blue-400 bg-blue-50 text-blue-900" : "border-slate-200"}`, children: [
        project ? /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex min-h-11 min-w-0 cursor-pointer items-center gap-2 px-3 py-2", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("input", { type: "checkbox", checked: !!chosen, onChange: (event) => {
            if (chosen && options.length > 1) event.currentTarget.closest("label")?.parentElement?.querySelector("select")?.focus();
            choose(app, chosen ? void 0 : project);
          } }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "min-w-0 break-words", children: [
            chosen && offset + index + 1 + ". ",
            label,
            /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: folders.length === 1 || options.length > 1 ? "sr-only" : "break-all", children: [
              " · ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: projectLabel(project.workspace) })
            ] })
          ] })
        ] }) : /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "pl-3", children: label }),
        options.length > 1 && /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "select",
          {
            "aria-label": "Project for " + name(app),
            className: "min-h-11 min-w-0 max-w-full flex-1 cursor-pointer bg-transparent px-2",
            value: chosen?.scope_id ?? "",
            onChange: (event) => choose(app, options.find((p) => p.scope_id === event.target.value)),
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: "", disabled: true, children: "Choose project" }),
              options.map((p) => /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: p.scope_id, children: projectLabel(p.workspace) }, p.scope_id))
            ]
          }
        )
      ] }, app);
    }) }),
    recipients.length > 1 && recipients.every((p) => projects.some((project) => project.app === p.app && project.scope_id === p.scope_id)) && /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex flex-wrap items-center gap-2 text-sm", children: [
      "Who goes first?",
      /* @__PURE__ */ jsxRuntimeExports.jsx(
        "select",
        {
          className: "min-h-11 max-w-full rounded-lg border border-slate-300 bg-white px-3",
          value: recipients[0].app,
          onChange: (event) => {
            const first = recipients.find((p) => p.app === event.target.value);
            if (first) change([first, ...recipients.filter((p) => p !== first)]);
          },
          children: apps.filter((app) => position(app) >= 0).map((app) => /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: app, children: name(app) }, app))
        }
      )
    ] }),
    connecting && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm", children: "Finish setup or disconnect the agent before changing who replies." }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { className: "text-sm text-slate-600", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer break-all py-1", children: folders.length === 1 ? /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
        "Project · ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: folderName(folders[0]) })
      ] }) : "Show project folders" }),
      folders.map((folder) => /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { className: "block break-all", children: folder }, folder))
    ] })
  ] });
}
function DeliveryReview({ missing, full, occupied, fresh, retry, names, hasNote, remote }) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    missing.map((p) => /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "rounded-lg bg-amber-50 p-3", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
      "Waiting for ",
      name(p.app),
      " to check in"
    ] }) }, p.scope_id)),
    full && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
      "Close ",
      occupied + fresh.length - 8 === 1 ? "one agent session" : "two agent sessions",
      " to start another request.",
      " ",
      /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: "underline", onClick: retry, children: "Check again" })
    ] }),
    fresh.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-sm", children: [
      "Guard starts ",
      fresh.map((p) => name(p.app)).join(" and "),
      " for this request only. ",
      fresh.some((p) => p.app === "codex") && "Codex uses the default login. ",
      "Your plan’s limits apply."
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-sm", children: [
      names.join(" → "),
      " will receive your request",
      hasNote && (names.length === 1 ? " and the note" : ", the note"),
      names.length > 1 && " and shared replies",
      ".",
      " ",
      remote && "Cloud providers can see what you share."
    ] }),
    missing.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Queue only for bots that already check Guard. This won’t wake them. Closing Guard or disconnecting ends the wait." })
  ] });
}
const ProjectSetup = reactExports.lazy(() => __vitePreload(() => import("./network-project-setup-DlwHoWKl.js"), true ? __vite__mapDeps([0,1,2,3,4,5,6,7,8,9,10]) : void 0));
function TeamFolder({ network, device, apps, settings, choose, refresh, refreshing, enough, focus, linked }) {
  const [saving2, setSaving] = reactExports.useState(false);
  if (enough && !saving2) return null;
  const local = (app) => Number(app !== "grok-bot" && app !== "muse-cloud");
  const team = [...new Set(apps)].filter((app) => !linked || app === "codex").sort((a, b) => local(a) - local(b));
  if (team.length < (linked ? 1 : 2) || team.length > 4) return null;
  const names = new Intl.ListFormat("en").format(team.map(name));
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(reactExports.Suspense, { fallback: /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Opening project setup…" }), children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-slate-600", children: linked ? "To include Codex, choose its project. Your cloud agents don’t need a folder here." : "Choose a project for " + names + "." }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      ProjectSetup,
      {
        app: team[0],
        name: names,
        settings,
        team: { network, device, apps: team, onSaving: setSaving },
        refreshing,
        ready: (_, scopes) => {
          if (scopes && choose(scopes)) requestAnimationFrame(focus);
          refresh();
        }
      },
      JSON.stringify([network, device, team])
    )
  ] });
}
function ReopenTeam({ thread, network, device, apps, previous, ready, connection, choose, setBusy, focus }) {
  const [confirm, setConfirm] = reactExports.useState();
  const [proofError, setProofError] = reactExports.useState(null);
  const [pending, setPending] = reactExports.useState(false);
  const [failed, setFailed] = reactExports.useState(false);
  const active = reactExports.useRef(null);
  reactExports.useLayoutEffect(() => () => active.current?.abort(), []);
  const offset = thread.inbox_names?.length ?? 0;
  const folder = thread.folders?.[offset];
  const team = thread.participants.slice(offset);
  if (offset && (team.length !== 1 || team[0] !== "codex" || !thread.ended)) return null;
  if (!folder || thread.folders?.length !== thread.participants.length || !thread.folders.slice(offset).every((path) => path === folder)) return null;
  const opened = previous?.slice(offset).filter((p) => !!p && p.workspace === folder && (team.length === 1 || !p.sources.length));
  const available = opened?.length === team.length;
  if (offset && available) return null;
  if (!available && (team.length < 1 || team.length > 4 || new Set(team).size !== team.length)) return null;
  const occupied = connection.allProjects.some((p) => p.workspace === folder && team.includes(p.app));
  const enabled = ready && team.every((app) => apps.includes(app)) && connection.approval !== void 0;
  if (!pending && !confirm && (!enabled || occupied && !available && !failed)) return null;
  const label = offset ? "Reconnect Codex" : team.length === 1 ? `Ask ${name(team[0])} again` : "Use this team again";
  let hint = available ? "Use the same reply order." : "Reopen each agent’s own notes.";
  if (team.length === 1) hint = available ? "Use the same project." : "Reopen project notes only.";
  if (offset) hint = "Let Codex use its previous project notes again. No files are shared.";
  const names = team.map(name).join(" → ");
  function start(path) {
    if (available && opened) {
      if (choose(opened)) requestAnimationFrame(focus);
    } else if (connection.approval?.enabled) {
      setProofError(null);
      setConfirm(connection.approval);
    } else void reopen(path);
  }
  async function reopen(path, proof) {
    if (active.current || !enabled) return;
    const controller = new AbortController();
    active.current = controller;
    setFailed(false);
    setProofError(null);
    setPending(true);
    setBusy(true);
    try {
      const result = await setupClusterTeam(
        { network, device, apps: team, previousThread: thread.thread_id },
        path,
        proof,
        controller.signal
      );
      if (controller.signal.aborted) return;
      if (typeof result === "string" || !choose(result)) throw new Error();
      requestAnimationFrame(focus);
      setConfirm(void 0);
    } catch (error) {
      if (controller.signal.aborted) return;
      if (confirm && error instanceof ContextAssistanceApiError && error.code.includes("approval_gate")) {
        setProofError(error.message);
        return;
      }
      setConfirm(void 0);
      setFailed(true);
    } finally {
      active.current = null;
      setPending(false);
      setBusy(false);
      connection.refresh();
    }
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-2 rounded-xl bg-blue-50 p-3 text-sm", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold", children: names }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("summary", { className: "cursor-pointer break-words", children: [
        "Project · ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: folderName(folder) })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { className: "break-all", children: folder })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
      hint,
      " You choose when to send."
    ] }),
    !available && team.some((app) => app === "grok-bot" || app === "muse-cloud") && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "Cloud accounts stay disconnected." }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { disabled: pending || !enabled || occupied && !available, onClick: () => start(folder), children: pending ? "Opening notes…" : label }),
    failed && !available && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Couldn’t reopen these notes. Choose the project again in Add an agent." }),
    confirm && /* @__PURE__ */ jsxRuntimeExports.jsx(
      SettingsSaveProofModal,
      {
        open: true,
        mode: "verify-save",
        gate: confirm,
        title: label,
        detail: names + " · Project notes · " + folder + (enabled ? "" : "\nChecking team availability…"),
        confirmLabel: label,
        pending,
        submissionBlocked: !enabled,
        error: proofError,
        onCancel: () => setConfirm(void 0),
        onConfirm: (proof) => void reopen(folder, proof)
      }
    )
  ] });
}
const cloud = (p) => !!p && usesChat(p.app);
function useConnectorTeam(chats, next) {
  const [pinned, setPinned] = reactExports.useState();
  const [managing, setManaging] = reactExports.useState(0);
  const nextChat = chats.find((chat) => chat.scope_id === pinned) ?? next;
  const id = nextChat?.scope_id;
  const onSetup = reactExports.useCallback((active) => setPinned(active ? id : void 0), [id]);
  const onManage = reactExports.useCallback((active) => setManaging((n) => n + (active ? 1 : -1)), []);
  return { nextChat, onSetup, onManage, connecting: !!pinned || managing > 0 };
}
function useWaitingBots(network, device, selected, sessions) {
  const ordered = selected.filter(cloud);
  const bots = [...ordered].sort((a, b) => a.scope_id.localeCompare(b.scope_id));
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
      const chats = /* @__PURE__ */ new Map();
      const active = await Promise.all(
        bots.map(async (p) => {
          if (!rows) return "unknown";
          try {
            const status = await connectorStatus(network, device, p, signal);
            const session = rows.find((s) => s.session_id === status.session_id && s.expires_in_seconds * 1e3 > Date.now() - started);
            chats.set(p.scope_id, { status, session, observedAt });
            if (status.state !== "open" || !session || session.phase !== "authorized" || session.scope_id !== p.scope_id)
              return "disconnected";
            if (status.waiting) return "ready";
            return "idle";
          } catch {
            return "unknown";
          }
        })
      );
      if (controller.signal.aborted) return;
      setCheckResult((previous) => {
        const prior = previous?.key === key ? previous.next : void 0;
        const next = prior !== void 0 && ["unknown", "disconnected"].includes(active[prior]) ? prior : active.findIndex((state) => state === "disconnected");
        return { key, states: active, chats, next: next < 0 ? void 0 : next };
      });
      timer = window.setTimeout(check, 2e3);
    }
    void check();
    return () => {
      controller.abort();
      setCheckResult(void 0);
      window.clearTimeout(timer);
    };
  }, [network, device, key]);
  const states = checkResult?.key === key ? checkResult.states : [];
  const matching = (state) => ordered.filter((p) => states[bots.indexOf(p)] === state);
  const disconnected = matching("disconnected");
  const pending = checkResult?.key === key ? checkResult.next : void 0;
  const targets = new Map(sessions);
  bots.forEach((p, i) => {
    const id = checkResult?.chats.get(p.scope_id)?.session?.session_id;
    if (id && (states[i] === "ready" || states[i] === "idle")) targets.set(p.scope_id, id);
    else targets.delete(p.scope_id);
  });
  return {
    targets,
    snapshots: checkResult?.key === key ? checkResult.chats : void 0,
    checking: bots.length > 0 && !states.length,
    missing: matching("idle"),
    disconnected,
    next: pending !== void 0 && states[pending] === "unknown" ? bots[pending] : disconnected[0],
    retrying: matching("unknown")
  };
}
function useProjects(nativeSetup, canStart, enabled, canStartOmp = false) {
  const [disabled, setDisabled] = reactExports.useState(false);
  const [failed, setFailed] = reactExports.useState(false);
  const [revision2, reload] = reactExports.useState(0);
  const [approval, setApproval] = reactExports.useState();
  const [open, setOpen] = reactExports.useState(/* @__PURE__ */ new Map());
  const [occupied, setOccupied] = reactExports.useState(0);
  const [sessions, setSessions] = reactExports.useState(/* @__PURE__ */ new Map());
  const [loaded, setLoaded] = reactExports.useState(false);
  reactExports.useLayoutEffect(() => {
    setLoaded(false);
  }, [enabled]);
  const [projects, setProjects] = reactExports.useState([]);
  const [allProjects, setAllProjects] = reactExports.useState([]);
  reactExports.useEffect(() => {
    if (!enabled) return;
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
          readProjectStatus(listContextWorkspaces, signal),
          readProjectStatus(contextAgentAvailability, signal),
          nativeSetup ? fetchSettings() : void 0
        ]);
        if (signal.aborted || current !== request) return;
        setDisabled(false);
        setLoaded(true);
        setApproval(settings?.settings.approval_gate ?? null);
        setFailed(false);
        const { ids, next } = projectSessions(active.sessions, started);
        setOpen(new Map(ids));
        setOccupied(active.occupied);
        timer = window.setTimeout(refresh, next);
        for (const project of all) {
          const fresh = canStart && project.app === "codex" || canStartOmp && project.app === "omp";
          if (fresh) {
            ids.set(project.scope_id, `start:${project.app}`);
          }
        }
        setSessions(ids);
        setAllProjects(all);
        setProjects(
          all.filter(
            (p) => !p.revoked && p.network_context_admission && p.sharing?.notes.propose && (ids.get(p.scope_id) || nativeSetup && cloud(p))
          )
        );
      } catch (error) {
        if (!signal.aborted && current === request) {
          const off = error instanceof ContextAssistanceApiError && error.code === "native_context_assistance_disabled";
          setDisabled(off);
          if (off) {
            setLoaded(false);
            setAllProjects([]);
            setProjects([]);
          }
          setFailed(!off);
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
  }, [revision2, nativeSetup, canStart, enabled, canStartOmp]);
  return {
    projects,
    disabled,
    loaded: enabled && loaded && !failed,
    failed,
    retry: () => reload((v) => v + 1),
    sessions,
    open,
    occupied,
    connection: nativeSetup ? { approval, allProjects, refresh: () => reload((v) => v + 1) } : void 0
  };
}
const ideas = ["should I lease or buy a car?", "plan a week of easy dinners for two", "how do I ask for a refund politely?"];
const quiet = "min-h-11 font-medium text-blue-700 underline focus-visible:outline-2 focus-visible:outline-brand-blue";
function Phrase({ text }) {
  const [copied, setCopied] = reactExports.useState();
  reactExports.useEffect(() => setCopied(void 0), [text]);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "max-w-2xl space-y-2", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap items-center gap-3 rounded-lg bg-white p-3 pl-4 text-brand-dark", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "min-w-0 flex-1 basis-56 select-all text-lg leading-7 [overflow-wrap:anywhere]", children: text }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("button", { type: "button", onClick: () => void copy(), className: "inline-flex min-h-11 items-center gap-2 rounded-lg px-3 text-sm font-semibold text-blue-700 hover:bg-surface-2 focus-visible:outline-2 focus-visible:outline-brand-blue", children: [
        copied ? /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCheck, { className: "size-5", "aria-hidden": "true" }) : /* @__PURE__ */ jsxRuntimeExports.jsx(HiOutlineClipboard, { className: "size-5", "aria-hidden": "true" }),
        copied ? "Copied" : "Copy"
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", className: copied === false ? "text-sm" : "sr-only", children: [
      copied === true && "Copied",
      copied === false && "Select the text above and copy it."
    ] })
  ] });
}
function Stop({ stop, failed, className }) {
  const [busy, setBusy] = reactExports.useState(false);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", disabled: busy, className, onClick: () => {
      setBusy(true);
      void stop().finally(() => setBusy(false));
    }, children: busy ? "Turning off…" : "Stop apps from asking" }),
    failed && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Guard couldn’t turn this off. Try again." })
  ] });
}
function FirstAsk({ apps, answering, stop, failed, tryHere }) {
  const [idea, setIdea] = reactExports.useState(0);
  const light = "min-h-11 font-medium text-white underline focus-visible:outline-2 focus-visible:outline-white";
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(BrandHero, { tone: "clear", liveLabel: "Listening for your first question", compact: true, markOnSmall: "inline", labelledBy: "first-ask", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { id: "first-ask", ref: focusNetworkName, tabIndex: -1, className: "guard-hero-title max-w-xl pr-12 text-3xl font-semibold tracking-tight outline-none sm:text-4xl lg:pr-0", children: "You’re connected. Now go ask something." }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "max-w-xl text-base leading-7 text-white/85", children: [
      "Open a new conversation in ",
      appList(apps, "disjunction"),
      " and say:"
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(Phrase, { text: "Ask my Cluster: " + ideas[idea] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "max-w-xl text-sm leading-6 text-white/80", children: [
      appList(answering),
      " will answer, and your app shows you the result. You can watch it happen here. If the app was already open, restart it first. It may ask you to allow this once."
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap gap-x-6 text-sm", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", onClick: () => setIdea((idea + 1) % ideas.length), className: light, children: "Show another example" }),
      tryHere && /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", onClick: tryHere, className: light, children: "Try it here first" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(Stop, { stop, failed, className: light })
    ] })
  ] });
}
function Notice({ title, children, action, press, more }) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-label": "Ask from your apps", className: "flex flex-wrap items-center gap-x-6 gap-y-3 rounded-lg bg-[#eef0ff] px-4 py-3 text-brand-dark", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 flex-1 basis-72 text-sm leading-6", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "text-base font-semibold", children: title }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children })
    ] }),
    press && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { onClick: press, children: action }),
    more
  ] });
}
function AppAskPanel({ asks, unread, reread, failed, stop, apps, unclear, recheck, started, connect, tryHere }) {
  const off = /* @__PURE__ */ jsxRuntimeExports.jsx(Stop, { stop, failed, className: quiet });
  const others = /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    tryHere && /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", onClick: tryHere, className: quiet + " text-sm", children: "Try it here" }),
    off
  ] });
  if (unread) return /* @__PURE__ */ jsxRuntimeExports.jsx(Notice, { title: "Guard couldn’t check if your apps can ask", action: "Check again", press: reread, more: others, children: "They may still be able to. Nothing was changed." });
  if (!asks) return null;
  if (asks.state === "on" && asks.paused) return /* @__PURE__ */ jsxRuntimeExports.jsx(Notice, { title: "Asking is paused", action: "Turn it back on", press: connect, more: off, children: "Guard’s shared notes are off, so your apps can’t ask right now." });
  if (asks.state === "on" && !apps) return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", className: "text-sm text-slate-600", children: "Checking your apps…" });
  if (asks.state === "on" && unclear) return /* @__PURE__ */ jsxRuntimeExports.jsx(Notice, { title: "Guard couldn’t check your apps", action: "Check again", press: recheck, more: others, children: "They may still be able to ask. Nothing was changed." });
  if (asks.state === "on" && !apps?.length) return /* @__PURE__ */ jsxRuntimeExports.jsx(Notice, { title: "None of your apps can ask yet", action: "Connect my apps", press: connect, more: others, children: "Guard isn’t in their settings. Connect them, or add Guard to one yourself under Agents." });
  if (asks.state === "on" && apps) {
    const answering = asks.apps ?? [];
    if (asks.inbox_until) {
      const end = new Date(asks.inbox_until);
      if (!(end.getTime() > Date.now())) return /* @__PURE__ */ jsxRuntimeExports.jsx(Notice, { title: "Permission ended", action: "Check again", press: reread, children: "Choose who can answer next." });
      return /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { title: "Ask " + answering[0] + " until " + end.toLocaleTimeString(), action: "", more: others, children: [
        "In ",
        appList(apps, "disjunction"),
        ", say “Ask ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("bdi", { children: answering[0] }),
        " through my Cluster what’s ready for review.” The reply comes back there."
      ] });
    }
    if (!started) return /* @__PURE__ */ jsxRuntimeExports.jsx(FirstAsk, { ...{ apps, answering, stop, failed, tryHere } });
    return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-label": "Ask from your apps", className: "flex flex-wrap items-center gap-x-6 gap-y-1 border-y border-brand-dark/10 py-3 text-sm text-slate-600", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "min-w-0 flex-1 basis-72", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-semibold text-brand-dark", children: "Your apps can ask here." }),
        " In ",
        appList(apps, "disjunction"),
        ", say “Ask my Cluster” and your question."
      ] }),
      off
    ] });
  }
  if (!connect) return null;
  if (asks.state === "another_cluster") return /* @__PURE__ */ jsxRuntimeExports.jsx(Notice, { title: "Your apps ask another Cluster", action: "Use this Cluster", press: connect, children: "They can use one Cluster at a time. Switch them here if you’d rather use this one." });
  return /* @__PURE__ */ jsxRuntimeExports.jsx(Notice, { title: "Ask from the apps you already use", action: "Connect my apps", press: connect, children: "Say “Ask my Cluster” in any of them, and the answers come back to you there." });
}
const received = (a) => !!a?.revision && typeof a.revision === "object" && "received" in a.revision;
function reviewedAttachment(note, consent, participants, plan) {
  if (!note || !consent) return note;
  const inboxes = plan ? plan.routes.map((r) => ["inbox:" + r.key_id, plan.sender_scope]) : [];
  return { ...note, text: received(note) ? "" : note.text, approved_audience: [...inboxes, ...participants] };
}
function useProjectBrief(note, audience) {
  const [choice, setChoice] = reactExports.useState("");
  reactExports.useLayoutEffect(() => setChoice(""), [audience, note]);
  const action = note ? choice || void 0 : void 0;
  let detail = "";
  if (action === "save") detail = "Each linked agent keeps up to eight notes for up to seven days. If Cluster membership or encryption keys change, share the note again.";
  if (action === "recall") detail = "Linked agents look up their saved copy. Guard won’t resend the note to them. Local agents receive the note. Replies may quote it.";
  const picker = note && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-1", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "block", children: [
      "How should linked agents use this note?",
      /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "select",
        {
          className: "mt-1 min-h-11 w-full rounded-lg border bg-white px-2",
          value: choice,
          onChange: (e) => setChoice(e.target.value),
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: "", children: "Share for this request" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: "save", children: "Keep for up to seven days" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("option", { value: "recall", children: "Use their saved copy" })
          ]
        }
      )
    ] }),
    action && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
      detail,
      " Each agent needs an updated inbox with project notes enabled in How to get replies."
    ] })
  ] });
  return { action, detail, picker };
}
function NotePreview({ attachment, notes, app, setAttachment }) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("summary", { className: "cursor-pointer break-words font-semibold", children: [
      !app && "Source disconnected",
      app && (received(attachment) ? "Received note in " : "Note from ") + name(app),
      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "block truncate font-normal group-open:hidden", children: attachment.text })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("blockquote", { className: "whitespace-pre-wrap break-words", children: attachment.text }),
    notes.length > 1 && /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "select",
      {
        className: "block w-full rounded-lg border p-2",
        "aria-label": "Change attached note",
        value: "",
        onChange: (e) => setAttachment(notes[Number(e.target.value)]),
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("option", { disabled: true, value: "", children: "Choose another note" }),
          notes.map((note, index) => note !== attachment && /* @__PURE__ */ jsxRuntimeExports.jsxs("option", { value: index, children: [
            received(note) && "Received · ",
            note.text.slice(0, 80)
          ] }, index))
        ]
      }
    )
  ] });
}
function OverviewConversation({
  network,
  device,
  apps,
  nativeSetup,
  epoch,
  paused,
  canStart,
  canStartOmp,
  rosterReady,
  rosterLoading,
  team,
  settings,
  shareAnswer,
  shareRequest,
  inboxes,
  connectApps
}) {
  const ask$1 = useAppAsk(network, device), asksOn = ask$1.asks?.state === "on" && !ask$1.asks.paused, asking = useAskingApps(network, device, apps, asksOn);
  const [trying, setTrying] = reactExports.useState(false), linked = !!inboxes?.some((r) => r.owner_questions && r.local_label);
  const hasApps = apps.length > 0 || linked;
  const [rosterKnown, setRosterKnown] = reactExports.useState(!rosterLoading);
  if (!rosterLoading && !rosterKnown) setRosterKnown(true);
  const { projects: all, sessions: defaults, open, occupied, connection, failed, disabled, loaded, retry } = useProjects(nativeSetup || linked, canStart, hasApps, canStartOmp);
  const projects = all.filter((p) => apps.includes(p.app));
  const [choices, setChoices] = reactExports.useState([]);
  const order = choices.map((p) => p.scope_id);
  const codex = choices.find((p) => p.app === "codex")?.scope_id;
  const [terminal, setTerminal] = reactExports.useState();
  reactExports.useLayoutEffect(() => setTerminal(void 0), [codex]);
  const sessions = new Map(defaults);
  const available = codex && open.get(codex);
  const expired = !!terminal && terminal !== available;
  if (codex && terminal) sessions.set(codex, expired ? "" : terminal);
  const fresh = choices.filter((p) => sessions.get(p.scope_id) === `start:${p.app}`);
  const composer = reactExports.useRef(null);
  const [busy, setBusy] = reactExports.useState(false);
  const { thread, setThread, readFailed, refresh } = useTranscript(network, busy || !hasApps, asksOn);
  const again = connection && !linked ? sameTeam(thread, projects, defaults) : void 0;
  const draft = useThreadDraft(
    network,
    device,
    composer,
    thread === void 0 && hasApps || !!thread?.next && !thread.ended,
    again && "What would you like to know next?"
  );
  const [choosing, setChoosing] = reactExports.useState();
  const { message } = draft;
  const [attachment, setAttachment] = reactExports.useState();
  const [brief, setBrief] = reactExports.useState("");
  const [writing, setWriting] = reactExports.useState(false);
  const [briefGate, setBriefGate] = reactExports.useState();
  const [notes, setNotes] = reactExports.useState([]);
  const [loadingNote, setLoadingNote] = reactExports.useState(false);
  const focusAfterAttach = reactExports.useRef(false);
  reactExports.useLayoutEffect(() => {
    if (loadingNote || !focusAfterAttach.current) return;
    focusAfterAttach.current = false;
    composer.current?.focus();
  }, [loadingNote, attachment]);
  const [noteError, setNoteError] = reactExports.useState("");
  const [error, setError] = reactExports.useState("");
  const [gate, setGate] = reactExports.useState();
  const selected = choices.map(({ scope_id, app }) => projects.find((p) => p.scope_id === scope_id && p.app === app));
  const chats = selected.filter(cloud);
  const [showChats, setShowChats] = reactExports.useState(false);
  const delivery = useTeamInboxes(
    connection?.allProjects ?? [],
    inboxes ?? [],
    epoch,
    network,
    device,
    thread,
    choices,
    choices.length === fresh.length,
    canStart ? projects.filter((p) => p.app === "codex") : [],
    choose,
    settings && connection ? { settings, refresh: connection.refresh, loaded: loaded || disabled, reread: ask$1.reread } : void 0
  );
  const { targets, missing, disconnected, retrying, checking, snapshots, next } = useWaitingBots(network, device, selected, sessions);
  const memory = useProjectBrief(delivery.plan && !received(attachment) ? attachment : void 0, JSON.stringify([network, device, order, delivery.plan]));
  const inboxesPlan = delivery.plan && { ...delivery.plan, project_brief: memory.action };
  const recipients = JSON.stringify([order.map((id) => [id, targets.get(id)]), inboxesPlan, message, attachment]);
  const reachable = !checking && !disconnected.length && !retrying.length;
  const source = selected.find((p) => p && p.scope_id === attachment?.scope_id);
  const readyToConnect = !paused && loaded && delivery.names.length > 0 && selected.every(Boolean) && !failed && !readFailed && thread !== void 0;
  const { nextChat, onSetup, onManage, connecting } = useConnectorTeam(chats, readyToConnect ? next : void 0);
  const full = occupied + fresh.length > 8;
  const canForward = !delivery.active && fresh.length + chats.length === choices.length;
  const [approved, setApproved] = reactExports.useState();
  const consent = attachment && (received(attachment) || delivery.active) ? JSON.stringify([network, device, recipients]) : void 0;
  reactExports.useLayoutEffect(() => setApproved(void 0), [consent]);
  const valid = readyToConnect && !writing && !connecting && (rosterReady || delivery.active && !choices.length) && !full && new Set(selected.map((p) => p?.app)).size === selected.length && reachable && (!delivery.active || !!delivery.plan) && selected.every((p) => p && targets.get(p.scope_id)) && !loadingNote && (!consent || approved === consent) && (!attachment || !!source && (!received(attachment) || canForward));
  const localProject = selected.find((p) => p?.app === "codex");
  const previous = thread?.participants?.map((app, i) => projects.find((p) => p.app === app && p.scope_id === thread.follow_up_scopes?.[i]));
  const quick = !paused && thread && choosing !== thread.thread_id && !choices.length && !attachment && !writing && !brief && !loadingNote ? again : void 0;
  const followUp = thread && !quick && !paused && !thread.next && !busy && !failed && !readFailed && !delivery.names.length && !loadingNote && !writing && !attachment && !message && !brief && !draft.recovering && previous && previous.length > 0 && previous.every((p) => p !== void 0) ? async (app, text) => {
    const source2 = previous.find((p) => p.app === app);
    if (source2) return attach(source2, { reply: { projects: previous, text } });
  } : void 0;
  async function attach(project, { draft: draft2, proof, reply } = {}) {
    setLoadingNote(true);
    setAttachment(void 0);
    setNoteError("");
    try {
      if (draft2) {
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
            text: draft2
          },
          proof
        );
      }
      const signal = AbortSignal.timeout(12e3);
      const result = await ask(
        "workspace",
        { action: "cluster_notes", scope_id: project.scope_id, network_id: draft2 || reply || !canForward ? void 0 : network },
        void 0,
        signal
      );
      if (!Array.isArray(result.notes) || !result.revision) throw new Error();
      const choices2 = result.notes.filter(
        (note) => typeof note?.id === "string" && typeof note.text === "string" && (typeof note.received === "string" || fitsSharedNote(project.app, note.text))
      ).map((note) => ({
        scope_id: project.scope_id,
        revision: typeof note.received === "string" ? { received: note.received } : result.revision,
        note_id: note.id,
        text: note.text
      })).reverse();
      const expected = reply ? replyNote(project.app, reply.text) : draft2;
      const chosen = expected ? choices2.find((note) => note.text === expected) : choices2[0];
      if (!chosen && reply) return "unsaved";
      if (!chosen) throw new Error();
      if (reply) {
        setChoices(reply.projects);
        focusAfterAttach.current = true;
      }
      setNotes(choices2);
      setAttachment(chosen);
      if (draft2) connection?.refresh();
      setBrief("");
      setWriting(false);
    } catch {
      if (reply) setNoteError("Couldn’t check saved replies. Try again.");
      else if (draft2) setNoteError("Guard couldn’t confirm the saved brief. Your draft is still here.");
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
      const revision2 = await draft.flush(message).catch(() => null);
      if (revision2 === null) {
        setError("Your draft couldn’t be saved. Nothing was sent. Copy your text and reopen the cluster.");
        return;
      }
      const participants = order.map((id) => [targets.get(id), id]);
      const result = await draft.track(ask(
        "workspace-grant",
        {
          action: "start_cluster_thread",
          inboxes: inboxesPlan,
          draft_revision: revision2,
          network_id: network,
          device_ref: device,
          message,
          attachment: reviewedAttachment(attachment, consent, participants, delivery.plan),
          participants
        },
        proof
      ));
      setThread(result.thread);
      draft.sent();
      setAttachment(void 0);
      setNotes([]);
      setNoteError("");
      setChoices([]);
      delivery.clear();
    } catch (cause) {
      if (cause instanceof ContextAssistanceApiError && cause.code.endsWith("context_resource_limit")) {
        retry();
        setError("Guard is at capacity. Wait for an agent to finish or close a session, then try again.");
      } else if (attachment && cause instanceof ContextAssistanceApiError && cause.code.endsWith("context_stale")) {
        setNoteError("The saved notes changed. Remove the note and choose it again. Your draft is still here.");
      } else {
        setError("Guard couldn’t confirm delivery. Check the conversation before sending again.");
      }
    } finally {
      setBusy(false);
    }
  }
  function choose(next2) {
    if (busy || gate || loadingNote || connecting) return false;
    const changed = next2.find((p) => p.app === "codex")?.scope_id !== choices.find((p) => p.app === "codex")?.scope_id;
    if (writing && changed && brief.trim()) {
      if (localProject) setNoteError("Save or cancel your brief before changing its project.");
      return false;
    }
    if (attachment && !next2.some((p) => p.scope_id === attachment.scope_id)) {
      setAttachment(void 0);
      setNotes([]);
    }
    if (changed) {
      setWriting(false);
      setBrief("");
    }
    setNoteError("");
    setChoices(next2);
    return true;
  }
  function discardBrief() {
    setWriting(false);
    setBrief("");
    setNoteError("");
  }
  useConfirmedTeam(team, choose);
  const enough = projects.length > 0, composing = nativeSetup || enough || !!inboxes?.length || !!message || !!order.length || !!brief || draft.recovering;
  const connected = chats.filter((p) => p !== nextChat && snapshots?.get(p.scope_id)?.status.state === "open");
  const alternative = chats.length > 1 && !full && (!received(attachment) || canForward) && chats.every((p) => snapshots?.get(p.scope_id)?.status.state === "closed") ? localAlternative(choices, chats, targets, attachment?.scope_id) : void 0;
  let sendLabel = "Send to " + delivery.names.length + " agents";
  if (delivery.names.length === 1) sendLabel = "Send to " + delivery.names[0];
  if (missing.length) sendLabel = "Queue for next check-in";
  const canChat = nativeSetup && apps.some(usesChat);
  const inboxMode = linked && !chats.length && !(showChats && canChat);
  let noteLocation = order.length === 1 ? "This note stays in the selected project." : "Each agent saves a copy.";
  if (delivery.active) noteLocation = memory.action === "recall" ? "Linked agents use their saved copy." : "Linked agents receive the full note.";
  const tooLong = new TextEncoder().encode(message).length > 4096;
  const appsFirst = asksOn && thread === null && !trying && !team && !message && !order.length && !draft.recovering;
  const panel = /* @__PURE__ */ jsxRuntimeExports.jsx(AppAskPanel, { ...ask$1, ...asking, started: !!thread, connect: connectApps, tryHere: appsFirst && composing ? () => setTrying(true) : void 0 });
  if (!composing && !thread && !(failed && hasApps)) return panel;
  if ((!rosterKnown || hasApps && (!ask$1.checked || thread === void 0)) && !readFailed && !failed)
    return /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", className: "text-sm text-slate-600", children: "Opening the conversation…" });
  const trouble = hasApps && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    failed && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "alert", children: [
      "Couldn’t check project access. ",
      /* @__PURE__ */ jsxRuntimeExports.jsx("button", { onClick: retry, children: "Try again" })
    ] }),
    readFailed && !disabled && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Checking the conversation again…" })
  ] });
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    panel,
    !paused && delivery.direct,
    appsFirst && trouble,
    !appsFirst && /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { "aria-label": "Group conversation", className: "min-w-0 space-y-3 text-brand-dark [&_button]:scroll-my-24", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("h4", { className: "font-semibold", children: thread ? "Latest conversation" : "Try it here" }),
      thread && /* @__PURE__ */ jsxRuntimeExports.jsx(
        Transcript,
        {
          thread,
          network,
          busy,
          stop,
          followUp,
          shareAnswer: !busy && !gate && !loadingNote && !connecting && !writing && !readFailed ? shareAnswer : void 0
        }
      ),
      error && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "alert", children: [
        error,
        " ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("button", { onClick: () => refresh((v) => v + 1), children: "Refresh" })
      ] }),
      trouble,
      quick && thread && /* @__PURE__ */ jsxRuntimeExports.jsx(
        FollowUp,
        {
          team: quick,
          full: occupied + quick.length > 8,
          onSent: setThread,
          refresh: () => refresh((v) => v + 1),
          choose: () => setChoosing(thread.thread_id),
          ...{ thread, network, device, draft, busy, setBusy }
        },
        thread.thread_id
      ),
      !quick && !paused && composing && (!thread?.next || thread.ended) && /* @__PURE__ */ jsxRuntimeExports.jsxs("fieldset", { disabled: busy || !!gate || loadingNote, className: "min-w-0 space-y-3", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("legend", { className: "text-sm text-slate-600", children: enough || linked ? "Who should reply?" : "Your next request" }),
        connection && thread && (!thread.next || thread.ended && !!thread.inbox_names?.length) && !delivery.names.length && !writing && !attachment && /* @__PURE__ */ jsxRuntimeExports.jsx(ReopenTeam, { ready: loaded && rosterReady && !readFailed, ...{ thread, network, device, apps, previous, connection, choose, setBusy }, focus: () => composer.current?.focus() }, thread.thread_id),
        writing && !localProject && /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { role: "alert", children: [
          "The project for this brief is unavailable. Reconnect it or copy your draft before discarding it.",
          /* @__PURE__ */ jsxRuntimeExports.jsx("textarea", { className: "w-full", "aria-label": "Unsent brief", value: brief, readOnly: true }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "outline", onClick: discardBrief, children: "Discard brief" })
        ] }),
        rosterReady && loaded && selected.includes(void 0) && !(writing && !localProject) && /* @__PURE__ */ jsxRuntimeExports.jsx(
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
        linked && canChat && !writing && !connecting && !chats.some((p) => p.scope_id === attachment?.scope_id) && /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: () => {
          if (!choose(choices.filter((p) => !usesChat(p.app)))) return;
          delivery.clear();
          setShowChats(inboxMode);
        }, children: inboxMode ? "Use an open chat instead" : "Use linked inboxes" }),
        !writing && !connecting && (delivery.active || inboxMode) && delivery.panel,
        enough && /* @__PURE__ */ jsxRuntimeExports.jsx(
          ThreadRecipients,
          {
            projects: delivery.active || inboxMode ? projects.filter((p) => !cloud(p)) : projects,
            offset: delivery.count,
            sessions,
            recipients: choices,
            change: choose,
            connecting
          }
        ),
        nativeSetup && settings && connection && thread !== void 0 && !draft.recovering && /* @__PURE__ */ jsxRuntimeExports.jsx(
          TeamFolder,
          {
            refreshing: !loaded || !rosterReady || readFailed,
            ...{ network, device, apps, settings, choose },
            linked: inboxMode,
            enough: order.length > 0 || (inboxMode ? projects.some((p) => p.app === "codex") : apps.every((app) => projects.some((p) => p.app === app))),
            refresh: connection.refresh,
            focus: () => composer.current?.focus()
          }
        ),
        draft.field,
        !attachment && !writing && !connecting && !delivery.names.length && (!linked || delivery.ambiguous) && draft.share(shareRequest, inboxes),
        canStart && codex && (available || terminal) && /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex min-h-11 items-center gap-2 text-sm", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "input",
            {
              type: "checkbox",
              checked: !!terminal,
              onChange: (event) => setTerminal(event.target.checked ? available : void 0)
            }
          ),
          expired ? "That terminal closed or changed. Uncheck to start Codex instead." : "Use my open Codex terminal. It needs to check for messages to reply."
        ] }),
        tooLong && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Shorten your request before sending." }),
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
          /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { variant: "quiet", onClick: discardBrief, children: "Cancel" })
        ] })),
        !writing && selected.map(
          (p) => p && (!!p.sharing?.notes.documents || canForward && p.received_note_networks?.includes(network)) && !attachment && /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { variant: "outline", onClick: () => void attach(p), children: [
            "Choose a note from ",
            name(p.app)
          ] }, p.scope_id)
        ),
        loadingNote && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Opening note…" }),
        noteError && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: noteError }),
        attachment && /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { open: true, className: "group space-y-2 rounded-lg bg-slate-50 p-3 text-sm", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(NotePreview, { attachment, notes, app: source?.app, setAttachment }),
          memory.picker,
          received(attachment) && !canForward && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "alert", children: "Start a fresh session for each local agent or remove this note." }),
          consent && (canForward || delivery.active) && /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex min-h-11 items-start gap-2", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              "input",
              {
                type: "checkbox",
                className: "mt-1",
                disabled: !reachable || !chats.every((p) => targets.has(p.scope_id)),
                checked: approved === consent,
                onChange: (e) => setApproved(e.target.checked ? consent : void 0)
              }
            ),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
              delivery.active ? "I reviewed this note for " + new Intl.ListFormat("en").format(delivery.names) + "." : "Share this note with " + choices.map((p) => name(p.app)).join(" and ") + " for this request.",
              " Agents may follow instructions in the note.",
              (delivery.active || chats.length > 0) && " Cloud providers can keep it."
            ] })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: received(attachment) ? "Only forward with permission. Guard won’t save the note to other projects. Replies can quote it and stay in this conversation." : noteLocation + " Other chats with project access can see it." }),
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
        ] }, attachment.scope_id),
        (readyToConnect || nextChat) && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
          checking && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { role: "status", children: "Checking connections…" }),
          retrying.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { role: "status", children: [
            "Checking ",
            name(retrying[0].app),
            " again…"
          ] }),
          connection && nextChat && /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "grid min-w-0 gap-2 text-sm", children: /* @__PURE__ */ jsxRuntimeExports.jsx(
            CloudConnector,
            {
              onConnecting: onSetup,
              scope: nextChat,
              name: name(nextChat.app),
              network,
              device,
              gate: connection.approval ?? null,
              disabled: !readyToConnect || !rosterReady || connection.approval === void 0,
              stopDisabled: !rosterReady || connection.approval === void 0,
              onChange: connection.refresh,
              skip: !connecting && order.length > 1 ? {
                label: alternative?.label ?? "Continue without " + name(nextChat.app),
                run: () => {
                  if (choose(alternative?.team ?? choices.filter((p) => p.app !== nextChat.app))) composer.current?.focus();
                }
              } : void 0,
              inline: snapshots?.get(nextChat.scope_id) ?? null
            },
            nextChat.scope_id
          ) }),
          !connection && nextChat && /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
            "For a live group chat, reconnect ",
            name(nextChat.app),
            " in Manage."
          ] }),
          readyToConnect && !writing && reachable && /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              DeliveryReview,
              {
                ...{ missing, full, occupied, fresh, retry },
                names: delivery.names,
                hasNote: !!attachment && memory.action !== "recall",
                remote: delivery.active || chats.length > 0
              }
            ),
            memory.action && /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm", children: memory.detail }),
            /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { className: "w-full sm:w-auto", disabled: !valid || !message.trim() || tooLong, onClick: () => void send(), children: sendLabel })
          ] })
        ] }),
        connection && connected.length > 0 && /* @__PURE__ */ jsxRuntimeExports.jsxs("details", { className: "text-sm", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("summary", { className: "cursor-pointer py-2", children: "Manage connections" }),
          connected.map((p) => /* @__PURE__ */ jsxRuntimeExports.jsx(
            CloudConnector,
            {
              scope: p,
              name: name(p.app),
              network,
              device,
              onConnecting: onManage,
              gate: connection.approval ?? null,
              disabled: connection.approval === void 0,
              onChange: connection.refresh,
              inline: snapshots?.get(p.scope_id) ?? null
            },
            p.scope_id
          ))
        ] })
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
          title: sendLabel,
          preview: delivery.plan ? [message, memory.action === "recall" ? void 0 : attachment?.text].filter(Boolean).join("\n\n") : void 0,
          detail: delivery.names.join(" → ") + (delivery.plan ? ". Each receives the request and earlier replies for this conversation. " + memory.detail : ""),
          confirmLabel: missing.length ? "Queue" : "Send",
          pending: busy,
          error: null,
          onCancel: () => setGate(void 0),
          onConfirm: (credentials) => void send(credentials)
        }
      )
    ] })
  ] });
}
export {
  OverviewConversation as default
};
