import { j as jsxRuntimeExports, cC as WorkspacePageHeader, A as ActionButton, H as HiMiniPlus, as as Badge, K as HiMiniLockClosed, G as HiMiniCheckCircle, S as SectionLabel, ad as HiMiniShieldCheck, an as HiMiniCloud, r as reactExports, a0 as HiMiniClipboardDocument } from "../guard-dashboard.js";
const REFERENCES = [
  { reference: "guard-secret://native/production/api-token", sink: "Environment", state: "Ready" },
  { reference: "guard-secret://native/ci/signing-key", sink: "Standard input", state: "Ready" }
];
function CopyReferenceButton({ value }) {
  const [copied, setCopied] = reactExports.useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsxs(
    "button",
    {
      type: "button",
      onClick: copy,
      className: "inline-flex min-h-11 items-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark transition hover:bg-surface-1",
      "aria-label": `Copy ${value}`,
      children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniClipboardDocument, { className: "h-4 w-4", "aria-hidden": "true" }),
        copied ? "Copied" : "Copy reference"
      ]
    }
  );
}
function VaultWorkspace({ onNavigate }) {
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-8 pb-12", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      WorkspacePageHeader,
      {
        title: "Vault",
        description: "Store small credentials in the device's secure store and give agents opaque references instead of secret values.",
        actions: /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { type: "button", onClick: () => onNavigate("/settings?section=maintenance"), children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPlus, { className: "h-4 w-4", "aria-hidden": "true" }),
          "Set up a secret"
        ] })
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx("section", { className: "rounded-2xl bg-gradient-to-br from-brand-dark via-[#4b4f88] to-brand-blue p-6 text-white shadow-sm sm:p-8", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-8 lg:flex-row lg:items-end lg:justify-between", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "max-w-2xl space-y-4", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: "info", children: "Native vault" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "text-2xl font-semibold tracking-tight sm:text-3xl", children: "Your secrets stay on this device." }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "max-w-xl text-sm leading-6 text-white/75", children: "Guard keeps values in the operating system's secure store. Agents request a reviewed reference and receive a bounded sink, never a value in conversation, logs, or command arguments." })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-3 rounded-xl border border-white/20 bg-white/10 px-4 py-3 text-sm", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniLockClosed, { className: "h-5 w-5 text-white", "aria-hidden": "true" }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold", children: "Secure store available" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs text-white/65", children: "Keychain, Secret Service, or Credential Manager" })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCheckCircle, { className: "ml-2 h-5 w-5 text-[#b8d8ff]", "aria-hidden": "true" })
      ] })
    ] }) }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-6 xl:grid-cols-[1.15fr_0.85fr]", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-brand-dark/10 bg-white p-6 sm:p-7", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mb-5 flex items-start justify-between gap-4", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Native storage" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-xl font-semibold text-brand-dark", children: "Device vault" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 max-w-xl text-sm leading-6 text-slate-500", children: "First-party storage is enabled by default. Values are scoped to this Guard installation and are not included in receipts or telemetry." })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniShieldCheck, { className: "h-7 w-7 text-brand-blue", "aria-hidden": "true" })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("dl", { className: "divide-y divide-brand-dark/10 border-y border-brand-dark/10", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center justify-between gap-4 py-4 text-sm", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("dt", { className: "text-slate-500", children: "Backend" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("dd", { className: "font-semibold text-brand-dark", children: "Native operating-system store" })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center justify-between gap-4 py-4 text-sm", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("dt", { className: "text-slate-500", children: "Values exposed to agents" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("dd", { className: "font-semibold text-brand-dark", children: "Only through reviewed sinks" })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center justify-between gap-4 py-4 text-sm", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("dt", { className: "text-slate-500", children: "Direct agent text and arguments" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("dd", { className: "font-semibold text-emerald-700", children: "Blocked" })
          ] })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-5 flex flex-wrap gap-3", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(ActionButton, { type: "button", onClick: () => onNavigate("/settings?section=maintenance"), children: "Open native setup" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "button",
            {
              type: "button",
              onClick: () => onNavigate("/settings?section=maintenance"),
              className: "min-h-11 rounded-lg border border-brand-dark/15 px-4 text-sm font-semibold text-brand-dark transition hover:bg-surface-1",
              children: "Manage device data"
            }
          )
        ] })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-brand-dark/10 bg-surface-1 p-6 sm:p-7", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Provider connections" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-xl font-semibold text-brand-dark", children: "Bring your vault later" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm leading-6 text-slate-500", children: "External providers will appear here after a local administrator enables a reviewed connection. Sponsorship and placement never change Guard policy." }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 space-y-3", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-3 rounded-xl border border-brand-dark/10 bg-white p-4", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "flex h-10 w-10 items-center justify-center rounded-lg bg-brand-attention-bg text-brand-attention", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCloud, { className: "h-5 w-5", "aria-hidden": "true" }) }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 flex-1", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold text-brand-dark", children: "External providers" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs leading-5 text-slate-500", children: "Opt-in, typed, bounded, and unavailable by default." })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "rounded-full bg-slate-100 px-2.5 py-1 text-[11px] font-semibold text-slate-500", children: "Coming later" })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs leading-5 text-slate-500", children: "The same reference, approval, sink, outage, and rotation rules will apply to every provider." })
        ] })
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-brand-dark/10 bg-white p-6 sm:p-7", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mb-5 flex items-end justify-between gap-4", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "References" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-xl font-semibold text-brand-dark", children: "Saved secret references" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-slate-500", children: "Only labels, permitted sinks, and availability are shown here." })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "font-mono text-xs font-semibold tabular-nums text-slate-400", children: [
          REFERENCES.length,
          " references"
        ] })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "overflow-hidden rounded-xl border border-brand-dark/10", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "hidden grid-cols-[minmax(0,1fr)_160px_100px_140px] gap-4 bg-surface-1 px-4 py-3 text-xs font-semibold text-slate-500 md:grid", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "Reference" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "Permitted sink" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { children: "State" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", {})
        ] }),
        REFERENCES.map((item) => /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-3 border-t border-brand-dark/10 px-4 py-4 md:grid-cols-[minmax(0,1fr)_160px_100px_140px] md:items-center md:gap-4", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "truncate font-mono text-xs font-semibold text-brand-dark", children: item.reference }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-xs text-slate-500 md:hidden", children: [
              item.sink,
              " · ",
              item.state
            ] })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "hidden text-sm text-slate-500 md:block", children: item.sink }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "hidden text-sm font-semibold text-emerald-700 md:block", children: item.state }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(CopyReferenceButton, { value: item.reference })
        ] }, item.reference))
      ] })
    ] })
  ] });
}
export {
  VaultWorkspace
};
