import { r as reactExports, j as jsxRuntimeExports, cC as WorkspacePageHeader, A as ActionButton, H as HiMiniPlus, as as Badge, aj as HiMiniSparkles, K as HiMiniLockClosed, S as SectionLabel, ad as HiMiniShieldCheck, an as HiMiniCloud, cK as HiMiniTrash, ak as HiMiniXMark, y as HiMiniCheck, cL as HiMiniInformationCircle, a0 as HiMiniClipboardDocument } from "../guard-dashboard.js";
const STORAGE_KEY = "hol-guard-vault-references";
const readReferences = () => {
  try {
    const value = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    return Array.isArray(value) ? value.filter(
      (item) => item && typeof item.id === "string" && typeof item.name === "string"
    ) : [];
  } catch {
    return [];
  }
};
const referenceFor = (item) => {
  const encodeSegment = (value) => encodeURIComponent(value).replace(
    /[!'()*~]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`
  );
  return `guard-secret://native/${encodeSegment(item.scope)}/${encodeSegment(item.name)}#${encodeSegment(item.field)}`;
};
const segmentPattern = /^[A-Za-z0-9._-]+$/;
const validSegment = (value, allowLatest = true) => value.length > 0 && new TextEncoder().encode(value).length <= 63 && value !== "." && value !== ".." && segmentPattern.test(value) && (allowLatest || value !== "latest");
function VaultWorkspace({
  onNavigate: _onNavigate
}) {
  const [references, setReferences] = reactExports.useState([]);
  const [open, setOpen] = reactExports.useState(false);
  const [scope, setScope] = reactExports.useState("default");
  const [name, setName] = reactExports.useState("");
  const [field, setField] = reactExports.useState("value");
  const [copied, setCopied] = reactExports.useState(false);
  const [copyError, setCopyError] = reactExports.useState(false);
  const [saved, setSaved] = reactExports.useState(false);
  const [storageError, setStorageError] = reactExports.useState(false);
  const openerRef = reactExports.useRef(null);
  const dialogRef = reactExports.useRef(null);
  reactExports.useEffect(() => setReferences(readReferences()), []);
  const draft = reactExports.useMemo(
    () => ({
      scope: scope.trim() || "default",
      name: name.trim(),
      field: field.trim() || "value"
    }),
    [scope, name, field]
  );
  const reference = referenceFor(draft);
  const validDraft = validSegment(draft.scope) && validSegment(draft.name, false) && validSegment(draft.field, false);
  const command = `hol-guard secrets set '${reference}' --value-stdin --json`;
  const closeDialog = () => {
    setOpen(false);
    openerRef.current?.focus();
  };
  reactExports.useEffect(() => {
    if (!open) return;
    const focusable = () => Array.from(
      dialogRef.current?.querySelectorAll(
        "button:not([disabled]), input:not([disabled])"
      ) ?? []
    );
    (dialogRef.current?.querySelector(
      "input[autofocus], input:not([disabled])"
    ) ?? focusable()[0])?.focus();
    const onKeyDown = (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        closeDialog();
        return;
      }
      if (event.key !== "Tab") return;
      const elements = focusable();
      if (!elements.length) return;
      const first = elements[0];
      const last = elements[elements.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [open]);
  const start = () => {
    openerRef.current = document.activeElement;
    setName("");
    setScope("default");
    setField("value");
    setCopied(false);
    setCopyError(false);
    setSaved(false);
    setStorageError(false);
    setOpen(true);
  };
  const saveReference = () => {
    if (!validDraft) return;
    const item = {
      id: crypto.randomUUID(),
      ...draft,
      createdAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    const current = readReferences();
    const next = [
      ...current.filter((entry) => referenceFor(entry) !== referenceFor(item)),
      item
    ];
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      setStorageError(true);
      return;
    }
    setStorageError(false);
    setReferences(next);
    setSaved(true);
  };
  const remove = (id) => {
    const next = readReferences().filter((item) => item.id !== id);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      setStorageError(true);
      return;
    }
    setStorageError(false);
    setReferences(next);
  };
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-8 pb-12", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      WorkspacePageHeader,
      {
        eyebrow: "Secure access",
        title: "Vault",
        description: "Keep credentials on this device and give agents reviewed references instead of secret values.",
        actions: /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { type: "button", onClick: start, children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPlus, { className: "h-4 w-4", "aria-hidden": "true" }),
          " Add secret"
        ] })
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "relative overflow-hidden rounded-3xl bg-gradient-to-br from-brand-dark via-[#40477f] to-brand-blue p-6 text-white shadow-lg sm:p-9", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "pointer-events-none absolute -right-16 -top-20 h-64 w-64 rounded-full bg-white/10 blur-3xl" }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "relative flex flex-col gap-8 lg:flex-row lg:items-end lg:justify-between", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "max-w-2xl space-y-4", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-2", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: "info", children: "Native vault" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs text-white/60", children: "Private by default" })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "text-3xl font-semibold tracking-tight sm:text-4xl", children: "Credentials with a clear boundary." }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "max-w-xl text-sm leading-6 text-white/75", children: "Guard stores values in the operating system secure store. Agents receive a bounded sink only after review, so values stay out of prompts, logs, and command arguments." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs(
            "button",
            {
              type: "button",
              onClick: start,
              className: "inline-flex min-h-11 items-center gap-2 rounded-xl bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-white/90",
              children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniSparkles, { className: "h-4 w-4", "aria-hidden": "true" }),
                " Set up your first secret"
              ]
            }
          )
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex max-w-sm items-center gap-3 rounded-2xl border border-white/20 bg-white/10 px-4 py-3", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniLockClosed, { className: "h-6 w-6 shrink-0", "aria-hidden": "true" }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold", children: "Secure store checked on save" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs text-white/65", children: "Guard verifies native-store availability when it saves a value." })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { children: "Local" })
        ] })
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-6 xl:grid-cols-[1.1fr_0.9fr]", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-brand-dark/10 bg-white p-6 shadow-sm sm:p-7", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mb-5 flex items-start justify-between", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "How it works" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-xl font-semibold text-brand-dark", children: "A safer path for every integration" })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniShieldCheck,
            {
              className: "h-7 w-7 text-brand-blue",
              "aria-hidden": "true"
            }
          )
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "grid gap-4 sm:grid-cols-3", children: [
          ["01", "Name a reference", "Choose a stable name."],
          ["02", "Save once", "Guard writes it to the secure store."],
          ["03", "Review delivery", "Agents use an approved sink."]
        ].map(([number, title, text]) => /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl bg-surface-1 p-4", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-mono text-xs font-semibold text-brand-blue", children: number }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-3 text-sm font-semibold text-brand-dark", children: title }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs leading-5 text-slate-500", children: text })
        ] }, number)) })
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-brand-dark/10 bg-surface-1 p-6 sm:p-7", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Provider connections" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-xl font-semibold text-brand-dark", children: "Bring your vault later" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm leading-6 text-slate-500", children: "External providers will appear here after a local administrator enables a reviewed connection." }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 flex items-center gap-3 rounded-xl border border-brand-dark/10 bg-white p-4", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "flex h-10 w-10 items-center justify-center rounded-lg bg-brand-attention-bg text-brand-attention", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCloud, { className: "h-5 w-5", "aria-hidden": "true" }) }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold text-brand-dark", children: "External providers" }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs text-slate-500", children: "Opt-in, typed, bounded, and unavailable by default." })
          ] })
        ] })
      ] })
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "rounded-2xl border border-brand-dark/10 bg-white p-6 shadow-sm sm:p-7", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mb-5 flex items-end justify-between", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "References" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-xl font-semibold text-brand-dark", children: "Saved secret references" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-slate-500", children: "Only safe metadata appears here. Secret values never enter this dashboard." }),
          storageError ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-3 text-xs text-red-700", role: "alert", children: "Guard could not update the saved references. Try again." }) : null
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { children: references.length ? `${references.length} saved` : "No references" })
      ] }),
      references.length ? /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "grid gap-3 md:grid-cols-2", children: references.map((item) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "div",
        {
          className: "flex items-center gap-3 rounded-xl border border-brand-dark/10 p-4",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "flex h-10 w-10 items-center justify-center rounded-lg bg-emerald-50 text-emerald-700", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniLockClosed, { className: "h-5 w-5", "aria-hidden": "true" }) }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 flex-1", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "truncate text-sm font-semibold text-brand-dark", children: item.name }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-xs text-slate-500", children: [
                item.scope,
                " · ",
                item.field,
                " · native"
              ] })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              "button",
              {
                type: "button",
                onClick: () => remove(item.id),
                className: "rounded-lg p-2 text-slate-400 hover:bg-red-50 hover:text-red-600",
                "aria-label": `Remove ${item.name}`,
                children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniTrash, { className: "h-4 w-4", "aria-hidden": "true" })
              }
            )
          ]
        },
        item.id
      )) }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col items-center gap-3 rounded-xl border border-dashed border-brand-dark/15 px-6 py-12 text-center", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          HiMiniLockClosed,
          {
            className: "h-8 w-8 text-slate-400",
            "aria-hidden": "true"
          }
        ),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold text-brand-dark", children: "Your vault is ready for its first reference" }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "max-w-lg text-sm leading-6 text-slate-500", children: "Add a secret to get a copy-ready setup command. Only reference metadata appears here." }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "button",
          {
            type: "button",
            onClick: start,
            className: "mt-2 inline-flex min-h-10 items-center gap-2 rounded-lg bg-brand-dark px-4 py-2 text-sm font-semibold text-white hover:bg-brand-blue",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPlus, { className: "h-4 w-4", "aria-hidden": "true" }),
              " Add your first secret"
            ]
          }
        )
      ] })
    ] }),
    open ? /* @__PURE__ */ jsxRuntimeExports.jsx(
      "div",
      {
        className: "fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/50 p-4 backdrop-blur-sm sm:items-center",
        role: "presentation",
        onMouseDown: (event) => {
          if (event.target === event.currentTarget) closeDialog();
        },
        children: /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "div",
          {
            ref: dialogRef,
            role: "dialog",
            "aria-modal": "true",
            "aria-labelledby": "vault-dialog-title",
            className: "w-full max-w-xl rounded-2xl bg-white p-6 shadow-2xl sm:p-8",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start justify-between", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs font-semibold uppercase tracking-[0.18em] text-brand-blue", children: "Native vault" }),
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "h2",
                    {
                      id: "vault-dialog-title",
                      className: "mt-2 text-2xl font-semibold text-brand-dark",
                      children: "Add a secret reference"
                    }
                  ),
                  /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 text-sm leading-6 text-slate-500", children: "Save the value through Guard's existing CLI, then confirm here. The browser never holds it." })
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "button",
                  {
                    type: "button",
                    onClick: closeDialog,
                    className: "rounded-lg p-2 text-slate-400 hover:bg-slate-100",
                    "aria-label": "Close dialog",
                    children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniXMark, { className: "h-5 w-5", "aria-hidden": "true" })
                  }
                )
              ] }),
              saved ? /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "div",
                {
                  className: "mt-6 rounded-xl border border-emerald-200 bg-emerald-50 p-4",
                  role: "status",
                  children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-2 text-sm font-semibold text-emerald-800", children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCheck, { className: "h-5 w-5", "aria-hidden": "true" }),
                      " Secret reference saved"
                    ] }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-sm text-emerald-700", children: "Only this label is remembered. The value remains in the native secure store." }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "button",
                      {
                        type: "button",
                        onClick: closeDialog,
                        className: "mt-4 rounded-lg bg-emerald-700 px-4 py-2 text-sm font-semibold text-white",
                        children: "Done"
                      }
                    )
                  ]
                }
              ) : /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 grid gap-4 sm:grid-cols-2", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "text-sm font-medium text-brand-dark", children: [
                    "Reference name",
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "input",
                      {
                        autoFocus: true,
                        value: name,
                        onChange: (event) => setName(event.target.value),
                        placeholder: "github-token",
                        className: "mt-2 w-full rounded-xl border border-slate-200 px-3 py-2.5 text-sm"
                      }
                    )
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "text-sm font-medium text-brand-dark", children: [
                    "Scope",
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "input",
                      {
                        value: scope,
                        onChange: (event) => setScope(event.target.value),
                        placeholder: "my-project",
                        className: "mt-2 w-full rounded-xl border border-slate-200 px-3 py-2.5 text-sm"
                      }
                    )
                  ] })
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "mt-4 block text-sm font-medium text-brand-dark", children: [
                  "Field",
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "input",
                    {
                      value: field,
                      onChange: (event) => setField(event.target.value),
                      placeholder: "value",
                      className: "mt-2 w-full rounded-xl border border-slate-200 px-3 py-2.5 text-sm"
                    }
                  )
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-5 rounded-xl bg-surface-1 p-4", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start gap-2", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      HiMiniInformationCircle,
                      {
                        className: "h-4 w-4 shrink-0 text-brand-blue",
                        "aria-hidden": "true"
                      }
                    ),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs leading-5 text-slate-600", children: "Run this in a terminal. Guard prompts for the value without echoing it, and it is never sent to the dashboard." })
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "mt-3 block overflow-x-auto rounded-lg border border-brand-dark/10 bg-white p-3 font-mono text-[11px] leading-5 text-brand-dark", children: command }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs(
                    "button",
                    {
                      type: "button",
                      onClick: async () => {
                        setCopyError(false);
                        try {
                          if (!navigator.clipboard) throw new Error("unavailable");
                          await navigator.clipboard.writeText(command);
                          setCopied(true);
                        } catch {
                          setCopyError(true);
                        }
                      },
                      disabled: !validDraft,
                      className: "mt-3 inline-flex min-h-10 items-center gap-2 rounded-lg border border-brand-dark/15 px-3 py-2 text-sm font-semibold text-brand-dark disabled:opacity-50",
                      children: [
                        /* @__PURE__ */ jsxRuntimeExports.jsx(
                          HiMiniClipboardDocument,
                          {
                            className: "h-4 w-4",
                            "aria-hidden": "true"
                          }
                        ),
                        copied ? "Copied" : "Copy command"
                      ]
                    }
                  ),
                  copyError ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 text-xs text-red-700", role: "alert", children: "Copy is unavailable. Select the command above and copy it manually." }) : null
                ] }),
                draft.name && !validDraft ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-3 text-xs text-red-700", role: "alert", children: "Use letters, numbers, periods, underscores, or hyphens. Each segment must be 63 bytes or fewer. Name and field cannot be “latest”." }) : null,
                storageError ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-3 text-xs text-red-700", role: "alert", children: "Guard could not save this metadata. Check browser storage and try again." }) : null,
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 flex justify-end gap-3", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "button",
                    {
                      type: "button",
                      onClick: closeDialog,
                      className: "min-h-10 rounded-lg px-4 py-2 text-sm font-semibold text-slate-600",
                      children: "Cancel"
                    }
                  ),
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "button",
                    {
                      type: "button",
                      onClick: saveReference,
                      disabled: !validDraft,
                      className: "min-h-10 rounded-lg bg-brand-dark px-4 py-2 text-sm font-semibold text-white disabled:opacity-50",
                      children: "I saved it"
                    }
                  )
                ] })
              ] })
            ]
          }
        )
      }
    ) : null
  ] });
}
export {
  VaultWorkspace
};
