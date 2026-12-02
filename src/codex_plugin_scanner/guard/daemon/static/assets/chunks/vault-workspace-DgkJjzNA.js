import { r as reactExports, j as jsxRuntimeExports, cC as WorkspacePageHeader, A as ActionButton, H as HiMiniPlus, cK as HiMiniKey, S as SectionLabel, ak as HiMiniXMark, G as HiMiniCheckCircle, cL as HiMiniInformationCircle, as as Badge, h as HiMiniMagnifyingGlass, K as HiMiniLockClosed, cM as HiMiniTrash, bv as HiMiniArrowTopRightOnSquare, an as HiMiniCloud, ad as HiMiniShieldCheck, b as HiMiniCommandLine, a0 as HiMiniClipboardDocument } from "../guard-dashboard.js";
import { B as BrandHero, b as BrandHeroBadge, a as BrandHeroFacts } from "./brand-hero-COty1p6U.js";
const STORAGE_KEY = "hol-guard-vault-references";
const segmentPattern = /^[A-Za-z0-9._-]+$/;
const validSegment = (value, allowLatest = true) => value.length > 0 && new TextEncoder().encode(value).length <= 63 && value !== "." && value !== ".." && segmentPattern.test(value) && (allowLatest || value !== "latest");
const encodeSegment = (value) => encodeURIComponent(value).replace(
  /[!'()*~]/g,
  (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`
);
const referenceFor = (item) => `guard-secret://native/${encodeSegment(item.scope)}/${encodeSegment(item.name)}#${encodeSegment(item.field)}`;
const readReferences = () => {
  try {
    const value = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    return Array.isArray(value) ? value.filter(
      (item) => item && typeof item.id === "string" && typeof item.name === "string" && typeof item.scope === "string" && typeof item.field === "string" && typeof item.createdAt === "string"
    ) : [];
  } catch {
    return [];
  }
};
const formatDate = (value) => {
  const date = new Date(value);
  return Number.isNaN(date.valueOf()) ? "Recently added" : new Intl.DateTimeFormat(void 0, {
    month: "short",
    day: "numeric",
    year: "numeric"
  }).format(date);
};
function VaultWorkspace({
  onNavigate
}) {
  const [references, setReferences] = reactExports.useState([]);
  const [open, setOpen] = reactExports.useState(false);
  const [scope, setScope] = reactExports.useState("default");
  const [name, setName] = reactExports.useState("");
  const [field, setField] = reactExports.useState("value");
  const [query, setQuery] = reactExports.useState("");
  const [copied, setCopied] = reactExports.useState(false);
  const [copyError, setCopyError] = reactExports.useState(false);
  const [saved, setSaved] = reactExports.useState(false);
  const [storageError, setStorageError] = reactExports.useState(false);
  const [importCopied, setImportCopied] = reactExports.useState(false);
  const [importCopyError, setImportCopyError] = reactExports.useState(false);
  const openerRef = reactExports.useRef(null);
  const headerActionRef = reactExports.useRef(null);
  const dialogRef = reactExports.useRef(null);
  const doneButtonRef = reactExports.useRef(null);
  reactExports.useEffect(() => setReferences(readReferences()), []);
  const draft = reactExports.useMemo(
    () => ({
      scope: scope.trim() || "default",
      name: name.trim(),
      field: field.trim() || "value"
    }),
    [scope, name, field]
  );
  const validDraft = validSegment(draft.scope) && validSegment(draft.name, false) && validSegment(draft.field, false);
  const reference = referenceFor(draft);
  const command = `hol-guard secrets set '${reference}' --value-stdin --json`;
  const importCommand = "hol-guard secrets import-env --file '/path/to/.env' --scope default --json";
  const filteredReferences = reactExports.useMemo(() => {
    const needle = query.trim().toLowerCase();
    return needle ? references.filter(
      (item) => [item.name, item.scope, item.field].some(
        (value) => value.toLowerCase().includes(needle)
      )
    ) : references;
  }, [query, references]);
  const closeDialog = () => {
    setOpen(false);
    const opener = openerRef.current;
    if (opener?.isConnected) {
      opener.focus();
    } else {
      headerActionRef.current?.focus();
    }
  };
  reactExports.useEffect(() => {
    setCopied(false);
    setCopyError(false);
  }, [command]);
  reactExports.useEffect(() => {
    if (!open) return;
    if (saved) {
      doneButtonRef.current?.focus();
    } else {
      const initialFocusable = () => Array.from(
        dialogRef.current?.querySelectorAll(
          "button:not([disabled]), input:not([disabled])"
        ) ?? []
      );
      (dialogRef.current?.querySelector(
        "input[autofocus], input:not([disabled])"
      ) ?? initialFocusable()[0])?.focus();
    }
    const focusable = () => Array.from(
      dialogRef.current?.querySelectorAll(
        "button:not([disabled]), input:not([disabled])"
      ) ?? []
    );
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
  }, [open, saved]);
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
    const next = [
      ...readReferences().filter((entry) => referenceFor(entry) !== reference),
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
  return /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 space-y-7 pb-12", children: [
    /* @__PURE__ */ jsxRuntimeExports.jsx(
      WorkspacePageHeader,
      {
        eyebrow: "Secure access",
        title: "Vault",
        description: "Store API keys and tokens in your computer's keychain, so agents work with a name instead of the key itself.",
        actions: /* @__PURE__ */ jsxRuntimeExports.jsxs(ActionButton, { ref: headerActionRef, type: "button", onClick: start, children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPlus, { className: "h-4 w-4", "aria-hidden": "true" }),
          " Add secret"
        ] })
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      BrandHero,
      {
        tone: "setup",
        liveLabel: "Local secure store",
        compact: true,
        markOnSmall: "inline",
        ariaLabel: "Vault setup",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(BrandHeroBadge, { tone: "setup", children: "Native vault · private by default" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "max-w-2xl text-balance text-3xl font-semibold tracking-tight sm:text-4xl", children: "Keep API keys where your agents can't read them." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "max-w-2xl text-sm leading-6 text-white/75 sm:text-base", children: [
            "Coding agents can open ",
            /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: ".env" }),
            " ",
            "files, read pasted chat messages, and see command arguments. Vault moves each key into your operating system's keychain and gives it a name, so the key itself stays out of your projects and conversations."
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-wrap gap-3", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs(
              "button",
              {
                type: "button",
                onClick: start,
                className: "inline-flex min-h-11 items-center gap-2 rounded-lg bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-white/90 focus:outline-none focus:ring-2 focus:ring-white/70",
                children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniKey, { className: "h-4 w-4", "aria-hidden": "true" }),
                  " Add a secret"
                ]
              }
            ),
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              "a",
              {
                href: "#how-it-works",
                className: "inline-flex min-h-11 items-center rounded-lg border border-white/25 px-4 py-2.5 text-sm font-semibold text-white hover:bg-white/10",
                children: "See how it works"
              }
            )
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            BrandHeroFacts,
            {
              facts: [
                `${references.length} saved reference${references.length === 1 ? "" : "s"}`,
                "Stored in your OS keychain",
                "Values never shown on this page"
              ]
            }
          )
        ]
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsx("section", { className: "overflow-hidden rounded-2xl border border-brand-blue/20 bg-brand-blue/[0.04]", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-5 p-5 sm:p-7", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Quick import" }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("h2", { className: "text-xl font-semibold tracking-tight text-brand-dark", children: [
        "Bring in a local ",
        /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono text-brand-blue", children: ".env" }),
        " file"
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "max-w-3xl text-sm leading-6 text-slate-600", children: "Run this on the same computer as Guard. The native command reads the file and writes each value straight to the secure store. The dashboard never receives the file contents." }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-3 sm:flex-row sm:items-center", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "min-w-0 flex-1 overflow-x-auto rounded-lg border border-brand-dark/10 bg-white px-3 py-2.5 font-mono text-xs text-slate-700", children: importCommand }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(
          "button",
          {
            type: "button",
            onClick: async () => {
              setImportCopyError(false);
              try {
                await navigator.clipboard.writeText(importCommand);
                setImportCopied(true);
                window.setTimeout(() => setImportCopied(false), 1800);
              } catch {
                setImportCopied(false);
                setImportCopyError(true);
              }
            },
            className: "inline-flex min-h-11 shrink-0 items-center justify-center rounded-lg border border-brand-dark/15 bg-white px-3 text-sm font-semibold text-brand-dark hover:bg-surface-1",
            children: importCopied ? "Copied" : "Copy command"
          }
        )
      ] }),
      importCopyError ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs text-red-700", role: "alert", children: "Copy unavailable. Select the command manually." }) : null,
      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs leading-5 text-slate-500", children: "Values never enter the command, clipboard, prompts, dashboard state, or network requests." })
    ] }) }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "section",
      {
        "aria-labelledby": "vault-why-title",
        className: "rounded-2xl border border-brand-dark/10 bg-white p-5 sm:p-7",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Why set it up" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "h2",
            {
              id: "vault-why-title",
              className: "mt-2 max-w-2xl text-balance text-2xl font-semibold tracking-tight text-brand-dark",
              children: "A key an agent can read is a key it can leak."
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 max-w-2xl text-sm leading-6 text-slate-500", children: "Agents copy what they read into logs, commits, and tool calls. The safest key is one that never enters their context." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 grid gap-6 border-t border-brand-dark/10 pt-6 md:grid-cols-2 md:gap-10", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "text-sm font-semibold text-brand-dark", children: "Without Vault" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-3 space-y-3", children: [
                "Keys sit in .env files that any agent in the project can open.",
                "A key pasted into chat stays in the transcript.",
                "Keys passed as command arguments show up in shell history and process lists."
              ].map((text) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "li",
                {
                  className: "flex gap-3 text-sm leading-6 text-slate-600",
                  children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      HiMiniXMark,
                      {
                        className: "mt-1 h-4 w-4 shrink-0 text-slate-400",
                        "aria-hidden": "true"
                      }
                    ),
                    text
                  ]
                },
                text
              )) })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "text-sm font-semibold text-brand-dark", children: "With Vault" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { className: "mt-3 space-y-3", children: [
                "The key lives in macOS Keychain, Windows Credential Manager, or Linux Secret Service.",
                "Guard asks for the value in your terminal with hidden input. This dashboard never receives it.",
                "Projects and agents refer to the key by its guard-secret:// name, which never contains the value."
              ].map((text) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "li",
                {
                  className: "flex gap-3 text-sm leading-6 text-slate-600",
                  children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      HiMiniCheckCircle,
                      {
                        className: "mt-1 h-4 w-4 shrink-0 text-brand-blue",
                        "aria-hidden": "true"
                      }
                    ),
                    text
                  ]
                },
                text
              )) })
            ] })
          ] })
        ]
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs(
      "section",
      {
        id: "how-it-works",
        className: "rounded-2xl border border-brand-dark/10 bg-white p-5 sm:p-7",
        children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-6 lg:flex-row lg:items-start lg:justify-between", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "max-w-xl", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "How it works" }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-2xl font-semibold tracking-tight text-brand-dark", children: "Move a key into Vault in three steps." }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 text-sm leading-6 text-slate-500", children: "This page only remembers the name. The value goes straight from your terminal into the keychain." })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsx("ol", { className: "grid gap-4 sm:grid-cols-3 lg:max-w-2xl", children: [
              [
                "01",
                "Name it",
                "Pick a name such as github-token. Use the scope to group keys by project."
              ],
              [
                "02",
                "Save the value",
                "Run the command Guard gives you. It asks for the key without echoing it and writes it to the keychain."
              ],
              [
                "03",
                "Use the name",
                "Put the guard-secret:// name in project settings or prompts instead of the key."
              ]
            ].map(([number, title, text]) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { className: "border-l border-brand-dark/15 pl-4", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-mono text-xs font-semibold text-brand-blue", children: number }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 text-sm font-semibold text-brand-dark", children: title }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs leading-5 text-slate-500", children: text })
            ] }, number)) })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-6 flex items-start gap-3 rounded-xl bg-surface-1 p-4 text-sm leading-6 text-slate-600", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx(
              HiMiniInformationCircle,
              {
                className: "mt-0.5 h-5 w-5 shrink-0 text-brand-attention",
                "aria-hidden": "true"
              }
            ),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-semibold text-brand-dark", children: "Available now:" }),
              " ",
              "saving, replacing, and deleting keys in the keychain.",
              " ",
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "font-semibold text-brand-dark", children: "Coming next:" }),
              " ",
              "running a command with a saved key filled in after you approve it, so the agent gets the result but never the key."
            ] })
          ] })
        ]
      }
    ),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "overflow-hidden rounded-2xl border border-brand-dark/10 bg-white", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-4 border-b border-brand-dark/10 p-5 sm:flex-row sm:items-end sm:justify-between sm:p-7", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "References" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-2xl font-semibold tracking-tight text-brand-dark", children: "Saved secret references" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 max-w-xl text-sm leading-6 text-slate-500", children: "Each name points to a value in your keychain. The values themselves never reach this dashboard." })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { children: references.length ? `${references.length} saved` : "Empty" })
      ] }),
      references.length ? /* @__PURE__ */ jsxRuntimeExports.jsxs(jsxRuntimeExports.Fragment, { children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "border-b border-brand-dark/10 bg-surface-1/60 p-4 sm:px-7", children: /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "relative block max-w-md", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            HiMiniMagnifyingGlass,
            {
              className: "pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400",
              "aria-hidden": "true"
            }
          ),
          /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "sr-only", children: "Filter references" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx(
            "input",
            {
              value: query,
              onChange: (event) => setQuery(event.target.value),
              placeholder: "Filter by name, scope, or field",
              className: "min-h-11 w-full rounded-lg border border-brand-dark/15 bg-white pl-9 pr-3 text-sm text-brand-dark outline-none placeholder:text-slate-400 focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/20"
            }
          )
        ] }) }),
        /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "divide-y divide-brand-dark/10", children: filteredReferences.length ? filteredReferences.map((item) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "div",
          {
            className: "flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center sm:px-7",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-surface-1 text-brand-blue", children: /* @__PURE__ */ jsxRuntimeExports.jsx(
                HiMiniLockClosed,
                {
                  className: "h-5 w-5",
                  "aria-hidden": "true"
                }
              ) }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 flex-1", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "truncate font-mono text-sm font-semibold text-brand-dark", children: item.name }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 truncate text-xs text-slate-500", children: [
                  item.scope,
                  " · ",
                  item.field,
                  " · added",
                  " ",
                  formatDate(item.createdAt)
                ] })
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "max-w-full truncate rounded-md bg-surface-1 px-2 py-1 font-mono text-[11px] text-slate-500 sm:max-w-[300px]", children: referenceFor(item) }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs(
                "button",
                {
                  type: "button",
                  onClick: () => remove(item.id),
                  className: "inline-flex min-h-10 items-center justify-center gap-2 rounded-lg px-3 text-sm font-semibold text-brand-dark/60 hover:bg-red-50 hover:text-red-700",
                  "aria-label": `Remove ${item.name}`,
                  children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniTrash, { className: "h-4 w-4", "aria-hidden": "true" }),
                    " ",
                    "Remove"
                  ]
                }
              )
            ]
          },
          item.id
        )) : /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "px-5 py-10 text-center text-sm text-slate-500", children: [
          "No references match “",
          query,
          "”."
        ] }) })
      ] }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-5 p-5 sm:grid-cols-[auto_1fr] sm:items-center sm:p-8", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex h-16 w-16 items-center justify-center rounded-2xl border border-dashed border-brand-dark/25 bg-surface-1 text-brand-blue", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniKey, { className: "h-8 w-8", "aria-hidden": "true" }) }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "text-lg font-semibold text-brand-dark", children: "No keys in Vault yet." }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 max-w-xl text-sm leading-6 text-slate-500", children: "Start with the key your agents need most, such as a GitHub or cloud API token. Name it here, save the value in your terminal, then confirm." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs(
            "button",
            {
              type: "button",
              onClick: start,
              className: "mt-4 inline-flex min-h-11 items-center gap-2 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark",
              children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPlus, { className: "h-4 w-4", "aria-hidden": "true" }),
                " Add first reference"
              ]
            }
          )
        ] })
      ] }),
      storageError ? /* @__PURE__ */ jsxRuntimeExports.jsx(
        "p",
        {
          className: "border-t border-red-200 bg-red-50 px-5 py-3 text-sm text-red-800 sm:px-7",
          role: "alert",
          children: "Guard could not update the saved references. Try again."
        }
      ) : null
    ] }),
    /* @__PURE__ */ jsxRuntimeExports.jsxs("section", { className: "overflow-hidden rounded-2xl border border-brand-dark/10 bg-white", children: [
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col gap-4 border-b border-brand-dark/10 p-5 sm:flex-row sm:items-end sm:justify-between sm:p-7", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
          /* @__PURE__ */ jsxRuntimeExports.jsx(SectionLabel, { children: "Provider connections" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { className: "mt-2 text-2xl font-semibold tracking-tight text-brand-dark", children: "Plan a trusted vault connection." }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 max-w-2xl text-sm leading-6 text-slate-500", children: "External provider connections are not available yet. When they ship, they will stay off until a local administrator enables a reviewed connection." })
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs(
          "button",
          {
            type: "button",
            onClick: () => onNavigate("/extensions/integrations"),
            className: "inline-flex min-h-11 shrink-0 items-center justify-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-surface-1 focus:outline-none focus:ring-2 focus:ring-brand-blue/30",
            children: [
              "Browse provider integrations",
              /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowTopRightOnSquare, { className: "h-4 w-4", "aria-hidden": "true" })
            ]
          }
        )
      ] }),
      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-4 p-5 sm:grid-cols-2 sm:p-7", children: [
        /* @__PURE__ */ jsxRuntimeExports.jsxs("article", { className: "rounded-xl border border-brand-dark/10 bg-surface-1/60 p-5", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start justify-between gap-4", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "flex h-10 w-10 items-center justify-center rounded-lg bg-white text-brand-blue", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCloud, { className: "h-5 w-5", "aria-hidden": "true" }) }),
            /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { tone: "warning", children: "Not yet available" })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "mt-5 text-base font-semibold text-brand-dark", children: "External vault providers" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 text-sm leading-6 text-slate-500", children: "Browse provider contributions and review their declared scope, connection model, and bounded read capability." }),
          /* @__PURE__ */ jsxRuntimeExports.jsxs(
            "button",
            {
              type: "button",
              onClick: () => onNavigate("/extensions/integrations"),
              className: "mt-5 inline-flex min-h-10 items-center gap-2 rounded-lg px-3 text-sm font-semibold text-brand-blue hover:bg-white hover:text-brand-dark",
              children: [
                "Open provider catalog",
                /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowTopRightOnSquare, { className: "h-4 w-4", "aria-hidden": "true" })
              ]
            }
          )
        ] }),
        /* @__PURE__ */ jsxRuntimeExports.jsxs("article", { className: "rounded-xl border border-dashed border-brand-dark/20 bg-white p-5", children: [
          /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start justify-between gap-4", children: [
            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "flex h-10 w-10 items-center justify-center rounded-lg bg-surface-1 text-brand-blue", children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniShieldCheck, { className: "h-5 w-5", "aria-hidden": "true" }) }),
            /* @__PURE__ */ jsxRuntimeExports.jsx(Badge, { children: "Contribution guide" })
          ] }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("h3", { className: "mt-5 text-base font-semibold text-brand-dark", children: "Build an integration" }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 text-sm leading-6 text-slate-500", children: "Provider authors can ship a typed manifest, synthetic conformance fixture, and setup guide without handling agent prompts." }),
          /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-5 text-xs font-semibold uppercase tracking-[0.12em] text-slate-400", children: "Disabled by default · resident delivery only" })
        ] })
      ] })
    ] }),
    open ? /* @__PURE__ */ jsxRuntimeExports.jsx(
      "div",
      {
        className: "fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/60 p-3 backdrop-blur-sm sm:items-center sm:p-6",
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
            className: "max-h-[min(760px,calc(100vh-24px))] w-full max-w-2xl overflow-y-auto rounded-2xl bg-white shadow-2xl",
            children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "border-b border-brand-dark/10 px-5 py-5 sm:px-7", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start justify-between gap-4", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-xs font-semibold uppercase tracking-[0.14em] text-brand-blue", children: "Native vault setup" }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "h2",
                      {
                        id: "vault-dialog-title",
                        className: "mt-2 text-2xl font-semibold tracking-tight text-brand-dark",
                        children: "Add a secret reference"
                      }
                    ),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-2 text-sm leading-6 text-slate-500", children: "Create the label here, then let Guard prompt for the value in your terminal." })
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "button",
                    {
                      type: "button",
                      onClick: closeDialog,
                      className: "rounded-lg p-2 text-slate-400 hover:bg-surface-1 hover:text-brand-dark",
                      "aria-label": "Close dialog",
                      children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniXMark, { className: "h-5 w-5", "aria-hidden": "true" })
                    }
                  )
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "ol",
                  {
                    className: "mt-5 grid grid-cols-3 gap-2 text-xs font-semibold text-slate-400",
                    "aria-label": "Setup steps",
                    children: ["Name reference", "Save value", "Confirm"].map(
                      (step, index) => /* @__PURE__ */ jsxRuntimeExports.jsxs(
                        "li",
                        {
                          className: `border-t-2 pt-2 ${index === 0 ? "border-brand-blue text-brand-dark" : saved && index === 2 ? "border-emerald-500 text-emerald-700" : "border-brand-dark/15"}`,
                          children: [
                            /* @__PURE__ */ jsxRuntimeExports.jsxs("span", { className: "font-mono", children: [
                              "0",
                              index + 1
                            ] }),
                            " ",
                            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "ml-1 hidden sm:inline", children: step })
                          ]
                        },
                        step
                      )
                    )
                  }
                )
              ] }),
              saved ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-4 px-5 py-7 sm:px-7", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs(
                  "div",
                  {
                    className: "flex items-start gap-3 rounded-xl border border-emerald-200 bg-emerald-50 p-4",
                    role: "status",
                    children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx(
                        HiMiniCheckCircle,
                        {
                          className: "mt-0.5 h-6 w-6 shrink-0 text-emerald-700",
                          "aria-hidden": "true"
                        }
                      ),
                      /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                        /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-semibold text-emerald-900", children: "Reference saved" }),
                        /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "mt-1 text-sm leading-6 text-emerald-800", children: [
                          "Guard will use",
                          " ",
                          /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "font-mono", children: reference }),
                          " as the reviewed handle. The value stays in the native store."
                        ] })
                      ] })
                    ]
                  }
                ),
                /* @__PURE__ */ jsxRuntimeExports.jsx("div", { className: "flex justify-end", children: /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "button",
                  {
                    ref: doneButtonRef,
                    type: "button",
                    onClick: closeDialog,
                    className: "min-h-11 rounded-lg bg-brand-dark px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-blue",
                    children: "Done"
                  }
                ) })
              ] }) : /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "space-y-6 px-5 py-6 sm:px-7", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "grid gap-4 sm:grid-cols-2", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "text-sm font-semibold text-brand-dark", children: [
                    "Reference name",
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "input",
                      {
                        autoFocus: true,
                        value: name,
                        onChange: (event) => setName(event.target.value),
                        placeholder: "github-token",
                        className: "mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/20"
                      }
                    )
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "text-sm font-semibold text-brand-dark", children: [
                    "Scope",
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "input",
                      {
                        value: scope,
                        onChange: (event) => setScope(event.target.value),
                        placeholder: "my-project",
                        className: "mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/20"
                      }
                    )
                  ] })
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "block text-sm font-semibold text-brand-dark", children: [
                  "Field",
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "input",
                    {
                      value: field,
                      onChange: (event) => setField(event.target.value),
                      placeholder: "value",
                      className: "mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/20"
                    }
                  )
                ] }),
                draft.name && !validDraft ? /* @__PURE__ */ jsxRuntimeExports.jsx(
                  "p",
                  {
                    className: "-mt-3 text-xs leading-5 text-red-700",
                    role: "alert",
                    children: "Use letters, numbers, periods, underscores, or hyphens. Each segment must be 63 bytes or fewer. Name and field cannot be “latest”."
                  }
                ) : null,
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "rounded-xl border border-brand-dark/10 bg-surface-1 p-4 sm:p-5", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-start gap-3", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      HiMiniCommandLine,
                      {
                        className: "mt-0.5 h-5 w-5 shrink-0 text-brand-blue",
                        "aria-hidden": "true"
                      }
                    ),
                    /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm font-semibold text-brand-dark", children: "Run the native setup command" }),
                      /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "mt-1 text-xs leading-5 text-slate-600", children: "Guard prompts for the value without echoing it. Nothing secret is copied into this page." })
                    ] })
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsx("code", { className: "mt-4 block overflow-x-auto rounded-lg border border-brand-dark/10 bg-white p-3 font-mono text-[11px] leading-5 text-brand-dark", children: command }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "mt-3 flex flex-wrap items-center gap-3", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsxs(
                      "button",
                      {
                        type: "button",
                        disabled: !validDraft,
                        onClick: async () => {
                          setCopyError(false);
                          try {
                            if (!navigator.clipboard)
                              throw new Error("unavailable");
                            await navigator.clipboard.writeText(command);
                            setCopied(true);
                          } catch {
                            setCopyError(true);
                          }
                        },
                        className: "inline-flex min-h-11 items-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-3 py-2 text-sm font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-50",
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
                    copyError ? /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "text-xs text-red-700", role: "alert", children: "Copy unavailable. Select the command manually." }) : null
                  ] })
                ] }),
                storageError ? /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "text-sm text-red-700", role: "alert", children: "Guard could not save this metadata. Check browser storage and try again." }) : null,
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex flex-col-reverse gap-3 border-t border-brand-dark/10 pt-5 sm:flex-row sm:items-center sm:justify-between", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "text-xs text-slate-500", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      HiMiniInformationCircle,
                      {
                        className: "mr-1 inline h-4 w-4",
                        "aria-hidden": "true"
                      }
                    ),
                    "Save the value in your terminal, then confirm here."
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex justify-end gap-3", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "button",
                      {
                        type: "button",
                        onClick: closeDialog,
                        className: "min-h-11 rounded-lg px-4 py-2.5 text-sm font-semibold text-slate-600 hover:bg-surface-1",
                        children: "Cancel"
                      }
                    ),
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "button",
                      {
                        type: "button",
                        onClick: saveReference,
                        disabled: !validDraft,
                        className: "min-h-11 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-50",
                        children: "I saved the value"
                      }
                    )
                  ] })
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
