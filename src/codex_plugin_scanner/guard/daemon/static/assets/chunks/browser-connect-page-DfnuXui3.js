import { r as reactExports, gJ as previewBrowserConnect, gK as confirmBrowserConnect, j as jsxRuntimeExports, gL as BrowserConnectError, gM as dashboardSessionScope, gN as readGuardToken, fl as CONNECT_HARNESSES, fk as browserConnectPath, ai as HiMiniCheckCircle, aS as HiMiniExclamationTriangle, aF as HiMiniShieldCheck } from "../guard-dashboard.js";
import { P as PinDriverLink } from "./pin-driver-link-CXZ8uKhb.js";
function connectLinkBound() {
  return dashboardSessionScope(readGuardToken())?.kind === "connect";
}
const BUTTON = "inline-flex min-h-11 items-center justify-center rounded-xl px-4 text-sm font-semibold focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand-blue disabled:cursor-not-allowed disabled:opacity-60";
const PRIMARY = `${BUTTON} bg-brand-blue text-white hover:bg-brand-dark`;
const SECONDARY = `${BUTTON} border border-brand-dark/15 bg-white text-brand-dark hover:bg-slate-50`;
function connectFailureMessage(error) {
  if (error instanceof BrowserConnectError) {
    if (error.code === "settings_changed") {
      return "The settings file changed after this preview, so nothing was written. Review the change again.";
    }
    if (error.code === "browser_proof_invalid") {
      return "This confirmation expired or was already used. Review the change again.";
    }
    if (error.code === "driver_unknown" || error.code === "harness_unknown" || error.code === "invalid_request") {
      return "This link names a driver or AI tool Guard cannot connect. Ask the agent for a new link.";
    }
    if (error.status === 401 || error.status === 403) {
      return "This link has expired, or it was made for a different driver or AI tool. Ask the agent for a new one, or run hol-guard browser connect again.";
    }
    if (error.message && error.message !== error.code) return error.message;
  }
  return "HOL Guard could not read the AI tool's settings. Try again.";
}
function Heading(props) {
  const driver = props.preview?.driverLabel ?? "a browser driver";
  const harness = props.preview?.harnessLabel ?? CONNECT_HARNESSES.find((h) => h.id === props.target.harness)?.label ?? props.target.harness;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("header", { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm font-semibold text-brand-blue", children: "Browser driver" }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("h1", { id: "browser-connect-heading", className: "mt-1 text-2xl font-semibold tracking-tight text-balance text-brand-dark", children: [
      "Connect ",
      driver,
      " to ",
      harness
    ] })
  ] });
}
function HarnessSwitch(props) {
  if (props.bound) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsx("nav", { "aria-label": "AI tool", className: "mt-5 flex flex-wrap gap-2", children: CONNECT_HARNESSES.map((harness) => {
    const current = harness.id === props.target.harness;
    return /* @__PURE__ */ jsxRuntimeExports.jsx(
      "button",
      {
        type: "button",
        "aria-current": current ? "page" : void 0,
        disabled: props.disabled,
        className: `${BUTTON} min-h-9 rounded-full px-3.5 ${current ? "bg-brand-dark text-white" : "border border-brand-dark/15 bg-white text-brand-dark hover:bg-slate-50"}`,
        onClick: () => {
          if (!current) props.onNavigate(browserConnectPath({ ...props.target, harness: harness.id }));
        },
        children: harness.label
      },
      harness.id
    );
  }) });
}
function Fact(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-1 py-3 sm:grid-cols-[10rem_1fr] sm:gap-4", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("dt", { className: "text-sm font-medium text-brand-dark/70", children: props.label }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("dd", { className: "min-w-0 text-sm text-brand-dark", children: props.children })
  ] });
}
function ChangeFacts(props) {
  const { preview } = props;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("dl", { className: "mt-6 divide-y divide-brand-dark/10 border-y border-brand-dark/10", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs(Fact, { label: "Settings file", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "break-all font-mono text-[0.8125rem]", children: preview.settingsPath }),
      preview.action === "create_file" ? /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "ml-2 text-brand-dark/70", children: "(new file)" }) : null
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(Fact, { label: "Server name", children: /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono text-[0.8125rem]", children: preview.serverName }) }),
    preview.pin ? /* @__PURE__ */ jsxRuntimeExports.jsx(Fact, { label: "Version", children: /* @__PURE__ */ jsxRuntimeExports.jsx(PinFact, { pin: preview.pin }) }) : null,
    preview.pinnedEntry ? null : /* @__PURE__ */ jsxRuntimeExports.jsx(Fact, { label: "Browser profile", children: preview.isolatedProfile ? /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "inline-flex items-start gap-1.5", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniShieldCheck, { "aria-hidden": true, className: "mt-0.5 size-4 shrink-0 text-brand-green-text" }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "Isolated. Each session starts a fresh browser, so the agent never reaches your signed-in profile." })
    ] }) : "Uses the driver's default profile." })
  ] });
}
function PinFact(props) {
  const { pin } = props;
  const published = pin.publishedAt ? new Date(pin.publishedAt) : null;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono text-[0.8125rem]", children: pin.version }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "ml-2 text-brand-dark/70", children: pin.shipped ? "(the version this Guard release ships)" : "(chosen by hand)" }),
    published && !Number.isNaN(published.getTime()) ? /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "block text-brand-dark/70", children: [
      "Published ",
      published.toISOString().slice(0, 10)
    ] }) : null,
    pin.samePublisher === true && !pin.shipped ? /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "block text-brand-dark/70", children: "Same publisher as the version Guard ships." }) : null
  ] });
}
function confirmLabel(preview, repin, busy) {
  if (busy) return repin ? "Pinning…" : "Connecting…";
  if (repin) return `Pin version ${preview.pin?.version ?? ""}`.trim();
  return `Connect ${preview.driverLabel}`;
}
function PinWarnings(props) {
  const warnings = props.preview.pin?.warnings ?? [];
  if (warnings.length === 0) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { tone: "attention", role: "status", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold", children: "Check this version before you connect it." }),
    warnings.map((warning) => /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: warning }, warning))
  ] });
}
function changeSentence(preview) {
  const settings = `${preview.harnessLabel}'s settings`;
  if (preview.pinnedEntry) {
    return `Guard changes only the package version in your ${preview.pinnedEntry.name} entry in ${settings}, and records that version.`;
  }
  if (preview.action === "repin") {
    return `Guard changes the version its ${preview.driverLabel} entry starts in ${settings}, and records the new version.`;
  }
  return `Guard adds one MCP server entry to ${settings}.`;
}
function PinnedChange(props) {
  const { name, from, to } = props.entry;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("figure", { className: "mt-6", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("figcaption", { className: "text-sm font-medium text-brand-dark", children: [
      "The one change in ",
      name
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("pre", { className: "mt-2 overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-[0.8125rem] leading-6 text-slate-100", children: `- ${from}
+ ${to}` })
  ] });
}
function EntryPreview(props) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("figure", { className: "mt-6", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("figcaption", { className: "text-sm font-medium text-brand-dark", children: props.caption }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("pre", { className: "mt-2 overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-[0.8125rem] leading-6 text-slate-100", children: JSON.stringify({ [props.preview.serverName]: props.preview.entry }, null, 2) })
  ] });
}
function Notice(props) {
  const Icon = props.tone === "safe" ? HiMiniCheckCircle : HiMiniExclamationTriangle;
  const colors = props.tone === "safe" ? "border-emerald-200 bg-emerald-50 text-emerald-900" : "border-amber-200 bg-amber-50 text-amber-900";
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { role: props.role, className: `mt-6 flex gap-3 rounded-xl border px-4 py-3 text-sm leading-6 ${colors}`, children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(Icon, { "aria-hidden": true, className: "mt-1 size-4 shrink-0" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "min-w-0", children: props.children })
  ] });
}
function BrowserConnectPage(props) {
  const { target, onNavigate } = props;
  const [bound] = reactExports.useState(() => props.bound ?? connectLinkBound());
  const { driver, harness, version } = target;
  const [page, setPage] = reactExports.useState({ kind: "loading" });
  const [busy, setBusy] = reactExports.useState(false);
  const [error, setError] = reactExports.useState(null);
  const [confirmFailed, setConfirmFailed] = reactExports.useState(false);
  const latest = reactExports.useRef(0);
  const load = reactExports.useCallback(async () => {
    const request = ++latest.current;
    setPage({ kind: "loading" });
    setError(null);
    setConfirmFailed(false);
    try {
      const preview2 = await previewBrowserConnect({ driver, harness, version });
      if (request === latest.current) setPage({ kind: "ready", preview: preview2 });
    } catch (caught) {
      if (request === latest.current) setPage({ kind: "failed", message: connectFailureMessage(caught) });
    }
  }, [driver, harness, version]);
  reactExports.useEffect(() => {
    void load();
  }, [load]);
  const confirm = reactExports.useCallback(async (preview2) => {
    setBusy(true);
    setError(null);
    try {
      const { driverRecorded, wrote } = await confirmBrowserConnect(preview2, version);
      setPage({ kind: "connected", preview: preview2, driverRecorded, wrote });
    } catch (caught) {
      setError(connectFailureMessage(caught));
      setConfirmFailed(true);
    } finally {
      setBusy(false);
    }
  }, [version]);
  const preview = page.kind === "ready" || page.kind === "connected" ? page.preview : null;
  const cancel = reactExports.useCallback(() => {
    if (bound) setPage({ kind: "cancelled" });
    else onNavigate("/extensions");
  }, [bound, onNavigate]);
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "mx-auto w-full max-w-2xl pt-6", "aria-labelledby": "browser-connect-heading", "aria-busy": page.kind === "loading" || busy, children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(Heading, { target, preview }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(HarnessSwitch, { target, disabled: busy, bound, onNavigate }),
    page.kind === "loading" ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-6 text-base text-brand-dark/80", children: "Reading the AI tool's settings." }) : null,
    page.kind === "failed" ? /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(Notice, { tone: "attention", role: "alert", children: page.message }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: `${PRIMARY} mt-6`, onClick: () => {
        void load();
      }, children: "Try again" })
    ] }) : null,
    page.kind === "connected" ? /* @__PURE__ */ jsxRuntimeExports.jsx(ConnectedBody, { preview: page.preview, driverRecorded: page.driverRecorded, wrote: page.wrote }) : null,
    page.kind === "cancelled" ? /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { tone: "safe", role: "status", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold", children: "Cancelled. Nothing was written." }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: "You can close this tab. To connect later, ask the agent for a new link." })
    ] }) : null,
    page.kind === "ready" ? /* @__PURE__ */ jsxRuntimeExports.jsx(ReadyBody, { preview: page.preview, busy, error, confirmFailed, onConfirm: confirm, onReload: load, onCancel: cancel }) : null
  ] });
}
function ConnectedBody(props) {
  const { preview } = props;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { tone: "safe", role: "status", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "font-semibold", children: [
        preview.driverLabel,
        " is connected to ",
        preview.harnessLabel,
        "."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: preview.restartNote })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-4 text-sm leading-6 text-brand-dark/75", children: [
      "Guard reviews the agent's browser actions like any other action.",
      " ",
      preview.recordsOnly ? "The settings file was not changed." : "A copy of the previous settings file is kept in Guard's backups."
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(WroteList, { lines: props.wrote }),
    props.driverRecorded ? null : /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { tone: "attention", role: "status", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold", children: "Guard could not record this version yet." }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Until it does, Guard asks each time ",
        preview.harnessLabel,
        " starts ",
        preview.driverLabel,
        ". Open this link again to record it."
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(OtherEntries, { preview })
  ] });
}
function OtherEntries(props) {
  const { floatingEntries, pinNote, unrecordedNote } = props.preview;
  if (floatingEntries.length === 0 && !unrecordedNote) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { tone: "attention", role: "status", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold", children: "Guard leaves your other entries for this driver as they are." }),
    floatingEntries.length > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
      floatingEntries.join(", "),
      ": ",
      pinNote
    ] }) : null,
    unrecordedNote ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: unrecordedNote }) : null
  ] });
}
function ReadyBody(props) {
  const { preview } = props;
  if (preview.action === "already_connected" && !preview.recordsOnly && preview.floatingEntries.length > 0) {
    return /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { tone: "attention", role: "status", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "font-semibold", children: [
        "Connected as ",
        preview.floatingEntries.join(", "),
        ", but not on the version Guard connects."
      ] }),
      preview.pinNote && !preview.pinOffer ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: preview.pinNote }) : null,
      preview.pinOffer ? /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
          "The ",
          preview.pinOffer.entry,
          " entry can start any newer version. Pinning changes only the version in it."
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "my-3", children: /* @__PURE__ */ jsxRuntimeExports.jsx(PinDriverLink, { className: PRIMARY, driver: preview.driverId, harness: preview.harness, version: preview.pinOffer.version, children: "Pin this driver" }) })
      ] }) : null,
      preview.unrecordedNote ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: preview.unrecordedNote }) : null,
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Settings file: ",
        preview.settingsPath
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: preview.restartNote })
    ] });
  }
  if (preview.action === "already_connected" && preview.recordsOnly) {
    return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { tone: "attention", role: "status", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "font-semibold", children: [
          "Connected",
          preview.connectedAs.length ? ` as ${preview.connectedAs.join(", ")}` : "",
          ", but Guard has not recorded this version yet."
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
          "Until it does, Guard asks each time ",
          preview.harnessLabel,
          " starts ",
          preview.driverLabel,
          ". Recording it changes no settings."
        ] })
      ] }),
      preview.pin ? /* @__PURE__ */ jsxRuntimeExports.jsx("dl", { className: "mt-6 border-y border-brand-dark/10", children: /* @__PURE__ */ jsxRuntimeExports.jsx(Fact, { label: "Version", children: /* @__PURE__ */ jsxRuntimeExports.jsx(PinFact, { pin: preview.pin }) }) }) : null,
      /* @__PURE__ */ jsxRuntimeExports.jsx(PinWarnings, { preview }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(OtherEntries, { preview }),
      props.error ? /* @__PURE__ */ jsxRuntimeExports.jsx(Notice, { tone: "attention", role: "alert", children: props.error }) : null,
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 flex flex-col-reverse gap-3 sm:flex-row", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: SECONDARY, disabled: props.busy, onClick: props.onCancel, children: "Cancel" }),
        props.confirmFailed ? /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: PRIMARY, disabled: props.busy, onClick: () => {
          void props.onReload();
        }, children: "Review again" }) : /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: PRIMARY, disabled: props.busy || preview.challenge === null, onClick: () => {
          void props.onConfirm(preview);
        }, children: props.busy ? "Recording…" : "Record this version" })
      ] })
    ] });
  }
  if (preview.action === "already_connected" && preview.unrecordedNote) {
    return /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { tone: "attention", role: "status", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "font-semibold", children: [
        "Connected",
        preview.connectedAs.length ? ` as ${preview.connectedAs.join(", ")}` : "",
        ", but Guard has not recorded version ",
        preview.unrecordedVersion,
        "."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: preview.unrecordedNote })
    ] });
  }
  if (preview.action === "already_connected") {
    return /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { tone: "safe", role: "status", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "font-semibold", children: [
        "Already connected",
        preview.connectedAs.length ? ` as ${preview.connectedAs.join(", ")}` : "",
        "."
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
        "Nothing needs to change. ",
        preview.restartNote
      ] })
    ] });
  }
  if (preview.action === "conflict" || preview.action === "unreadable") {
    return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs(Notice, { tone: "attention", role: "alert", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold", children: "Guard cannot add this entry without changing other settings." }),
        preview.problem ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { children: preview.problem }) : null
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(ChangeFacts, { preview }),
      /* @__PURE__ */ jsxRuntimeExports.jsx(EntryPreview, { preview, caption: "The entry Guard would have added" })
    ] });
  }
  const repin = preview.action === "repin";
  const pinned = preview.pinnedEntry;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
    /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-6 max-w-prose text-base leading-7 text-brand-dark/80", children: [
      changeSentence(preview),
      " ",
      "Other settings stay as they are, and Guard keeps a copy of the old file."
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(ChangeFacts, { preview }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(PinWarnings, { preview }),
    /* @__PURE__ */ jsxRuntimeExports.jsx(OtherEntries, { preview }),
    pinned ? /* @__PURE__ */ jsxRuntimeExports.jsx(PinnedChange, { entry: pinned }) : null,
    pinned ? null : /* @__PURE__ */ jsxRuntimeExports.jsx(EntryPreview, { preview, caption: repin ? "Entry after the change" : "Entry to add" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-6 text-sm leading-6 text-brand-dark/75", children: preview.restartNote }),
    props.error ? /* @__PURE__ */ jsxRuntimeExports.jsx(Notice, { tone: "attention", role: "alert", children: props.error }) : null,
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 flex flex-col-reverse gap-3 sm:flex-row", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: SECONDARY, disabled: props.busy, onClick: props.onCancel, children: "Cancel" }),
      props.confirmFailed ? /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: PRIMARY, disabled: props.busy, onClick: () => {
        void props.onReload();
      }, children: "Review again" }) : /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: PRIMARY, disabled: props.busy || preview.challenge === null, onClick: () => {
        void props.onConfirm(preview);
      }, children: confirmLabel(preview, repin, props.busy) })
    ] })
  ] });
}
function WroteList(props) {
  if (props.lines.length === 0) return null;
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-4", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "text-sm font-semibold text-brand-dark", children: "What Guard changed" }),
    /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-2 list-disc space-y-1 pl-5 text-sm leading-6 text-brand-dark/80", children: props.lines.map((line) => /* @__PURE__ */ jsxRuntimeExports.jsx("li", { className: "break-words", children: line }, line)) })
  ] });
}
export {
  BrowserConnectPage,
  ConnectedBody,
  ReadyBody,
  WroteList,
  connectFailureMessage,
  connectLinkBound
};
