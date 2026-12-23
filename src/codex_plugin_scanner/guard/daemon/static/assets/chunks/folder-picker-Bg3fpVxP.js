import { c6 as isGuardDemoMode, c3 as ContextAssistanceApiError, q as fetchWithGuardAuth, r as reactExports, aT as useFocusTrap, j as jsxRuntimeExports, aO as HiMiniXMark, c as HiMiniCircleStack, gG as HiMiniArrowUturnLeft, a2 as HiMiniChevronRight, ac as HiMiniPencilSquare, g as HiMiniMagnifyingGlass, c8 as HiMiniCodeBracketSquare, b as HiMiniFolder, ad as HiMiniDocumentText, e as HiMiniComputerDesktop, d8 as HiMiniHome } from "../guard-dashboard.js";
const control = "inline-flex min-h-11 items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-sm font-semibold transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 motion-reduce:transition-none";
const versionButton = control + " border border-slate-200 bg-white text-brand-dark hover:border-slate-300 hover:bg-slate-50";
const versionPrimary = control + " border border-transparent bg-brand-blue text-white shadow-sm shadow-brand-blue/20 hover:bg-brand-blue/90";
const versionQuiet = control + " text-brand-dark/80 hover:bg-brand-dark/[0.05] hover:text-brand-dark";
const versionField = "mt-1.5 min-h-11 w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm text-brand-dark transition-colors hover:border-brand-blue/40 focus:border-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20 disabled:cursor-not-allowed disabled:bg-slate-50";
const versionList = "divide-y divide-brand-dark/[0.07] overflow-hidden rounded-2xl border border-brand-dark/10 bg-white";
const versionHeading = "text-base font-semibold tracking-[-0.01em] text-brand-dark";
const versionLead = "mt-1 max-w-[62ch] text-sm leading-6 text-brand-dark/70";
function installationLabel(qualification) {
  if (qualification === "guard_builtin") return "built into Guard, no Python needed";
  if (qualification === "guard_qualified") return "checked on this computer";
  return "local development build";
}
const runtimeHostLabel = (python) => python === null ? "Built into Guard" : "Python " + python.join(".");
const OS = { darwin: "macOS", linux: "Linux", windows: "Windows", win32: "Windows" };
const ARCH = { arm64: "Apple silicon", aarch64: "Arm", x86_64: "Intel", amd64: "Intel", x64: "Intel" };
function platformLabel(platform) {
  if (!platform) return "Unknown computer";
  const [os, arch = ""] = platform.split("-");
  const name = OS[os];
  if (!name) return platform;
  const arm = arch === "arm64" || arch === "aarch64";
  const chip = arm && os !== "darwin" ? "Arm" : ARCH[arch];
  return chip ? name + " · " + chip : name;
}
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value) => typeof value === "string";
const list = (value, max, item) => {
  if (!Array.isArray(value) || value.length > max || !value.every(item)) invalid();
  return value;
};
const place = (row) => object(row) && text(row.label) && text(row.path);
const size = (value) => Number.isSafeInteger(value) && value >= 0;
function invalid() {
  throw new ContextAssistanceApiError("folder_payload_invalid", "Guard returned an unexpected folder list. Try again.");
}
const MESSAGES = {
  folder_not_found: "That folder does not exist or was moved.",
  folder_not_absolute: "Type a full path, starting from the top of your drive.",
  folder_not_directory: "That is a file, not a folder.",
  folder_denied: "Your computer does not let Guard open that folder.",
  folder_unreadable: "Guard could not open that folder."
};
async function browse(input, signal) {
  if (isGuardDemoMode()) throw new ContextAssistanceApiError("demo_unavailable", "Browsing folders needs Guard running on this computer.");
  const timeout = AbortSignal.timeout(1e4);
  const response = await fetchWithGuardAuth("/v1/context-assistance/folders", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    body: JSON.stringify(input)
  });
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const code = object(body) && text(body.code) && /^[a-z0-9_]{1,80}$/.test(body.code) ? body.code : "folder_unavailable";
    throw new ContextAssistanceApiError(code, MESSAGES[code] ?? (response.status === 404 ? "This Guard version cannot browse folders yet. Update Guard, then try again." : "Guard could not open that folder."));
  }
  if (!object(body) || body.schema !== "guard-context-folders.v1") invalid();
  return body;
}
async function listFolders(path, hidden, signal) {
  const body = await browse({ mode: "folders", ...path ? { path } : {}, hidden }, signal);
  if (!text(body.path) || !text(body.name) || !(body.parent === null || text(body.parent)) || typeof body.project !== "boolean" || !text(body.home) || !text(body.separator) || typeof body.truncated !== "boolean") invalid();
  return {
    path: body.path,
    name: body.name,
    parent: body.parent,
    project: body.project,
    home: body.home,
    separator: body.separator,
    truncated: body.truncated,
    places: list(body.places, 32, place),
    roots: list(body.roots, 26, place),
    entries: list(body.entries, 400, (row) => object(row) && text(row.name) && text(row.path) && typeof row.project === "boolean")
  };
}
async function listProjectFiles(workspace, path, signal) {
  const body = await browse({ mode: "files", workspace, path }, signal);
  if (!text(body.workspace) || !text(body.path) || !size(body.max_file_bytes) || typeof body.truncated !== "boolean") invalid();
  return {
    workspace: body.workspace,
    path: body.path,
    maxFileBytes: body.max_file_bytes,
    truncated: body.truncated,
    entries: list(body.entries, 400, (row) => object(row) && text(row.name) && text(row.relative)),
    files: list(body.files, 400, (row) => object(row) && text(row.name) && text(row.relative) && size(row.size) && typeof row.available === "boolean" && (row.reason === null || ["too_large", "not_text", "empty"].includes(String(row.reason)))),
    suggested: list(body.suggested, 8, (row) => object(row) && text(row.relative) && size(row.size))
  };
}
function folderCrumbs(path, separator) {
  const windows = separator === "\\";
  const parts = path.split(windows ? /[\\/]/ : "/").filter(Boolean);
  const crumbs = [];
  let current = windows ? "" : "/";
  if (!windows) crumbs.push({ label: "/", path: "/" });
  const network = windows && /^[\\/]{2}[^\\/]/.test(path) && parts.length >= 2;
  if (network) {
    current = `\\\\${parts[0]}\\${parts[1]}\\`;
    crumbs.push({ label: `\\\\${parts[0]}\\${parts[1]}`, path: current });
  }
  parts.slice(network ? 2 : 0).forEach((part, index) => {
    if (windows && !network && index === 0) current = part + "\\";
    else current = current.endsWith(separator) ? current + part : current + separator + part;
    crumbs.push({ label: part, path: current });
  });
  return crumbs;
}
function formatFileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}
const PLACE_ICONS = { Home: HiMiniHome, Desktop: HiMiniComputerDesktop, Documents: HiMiniDocumentText };
const placeIcon = (place2) => PLACE_ICONS[place2.label] ?? HiMiniFolder;
const rowClass = "group flex min-h-11 w-full items-center gap-3 rounded-xl px-3 text-left text-sm text-brand-dark transition-colors duration-150 hover:bg-brand-blue/[0.06] focus-visible:bg-brand-blue/[0.08] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 motion-reduce:transition-none";
const placeClass = "flex min-h-10 w-auto shrink-0 items-center gap-2.5 rounded-lg px-2.5 text-left text-sm text-brand-dark/75 transition-colors hover:bg-brand-dark/[0.05] hover:text-brand-dark focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 data-[current=true]:bg-brand-blue/10 data-[current=true]:font-semibold data-[current=true]:text-brand-blue sm:w-full";
function folderChoiceBlock(listing) {
  if (listing.parent === null) return "This is the top of the drive. Open the project folder you want inside it.";
  if (listing.path === listing.home) return "This is your whole home folder. Open the one project you want CIGAR to read.";
  return null;
}
function FolderPickerDialog({ open, initialPath, onCancel, onChoose }) {
  const id = reactExports.useId();
  const dialog = reactExports.useRef(null);
  const filterRef = reactExports.useRef(null);
  const listRef = reactExports.useRef(null);
  const request = reactExports.useRef(null);
  const [listing, setListing] = reactExports.useState(null);
  const [loading, setLoading] = reactExports.useState(false);
  const [error, setError] = reactExports.useState(null);
  const [filter, setFilter] = reactExports.useState("");
  const [hidden, setHidden] = reactExports.useState(false);
  const [typing, setTyping] = reactExports.useState(false);
  const [typed, setTyped] = reactExports.useState("");
  const [direction, setDirection] = reactExports.useState("jump");
  useFocusTrap(open, dialog);
  const go = reactExports.useCallback((path, nextDirection, showHidden = hidden) => {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setError(null);
    void listFolders(path, showHidden, controller.signal).then((value) => {
      if (controller.signal.aborted) return;
      setListing(value);
      setFilter("");
      setTyping(false);
      setDirection(nextDirection);
      requestAnimationFrame(() => filterRef.current?.focus());
    }).catch((cause) => {
      if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : "Guard could not open that folder.");
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
  }, [hidden]);
  reactExports.useEffect(() => {
    if (!open) return;
    setListing(null);
    go(initialPath, "jump");
    return () => request.current?.abort();
  }, [open]);
  reactExports.useEffect(() => {
    if (!open) return;
    const close = (event) => {
      if (event.key === "Escape" && !event.defaultPrevented) onCancel();
    };
    document.addEventListener("keydown", close);
    return () => document.removeEventListener("keydown", close);
  }, [open, onCancel]);
  if (!open) return null;
  const query = filter.trim().toLowerCase();
  const entries = (listing?.entries ?? []).filter((entry) => !query || entry.name.toLowerCase().includes(query));
  const block = listing ? folderChoiceBlock(listing) : null;
  const crumbs = listing ? folderCrumbs(listing.path, listing.separator) : [];
  const places = listing ? [...listing.places, ...listing.roots] : [];
  const up = () => {
    if (listing?.parent) go(listing.parent, "out");
  };
  const choose = () => {
    if (listing && !block) onChoose(listing.path);
  };
  function focusRow(offset, from) {
    const rows = Array.from(listRef.current?.querySelectorAll("[data-row]") ?? []);
    if (!rows.length) return;
    const at = from ? rows.indexOf(from) : -1;
    rows[Math.min(rows.length - 1, Math.max(0, at + offset))]?.focus();
  }
  function onFilterKey(event) {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusRow(1);
    } else if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) {
      event.preventDefault();
      choose();
    } else if (event.key === "Enter" && entries.length === 1) {
      event.preventDefault();
      go(entries[0].path, "in");
    } else if (event.key === "Backspace" && !filter) {
      event.preventDefault();
      up();
    }
  }
  function onRowKey(event) {
    const target = event.target;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusRow(1, target.closest("[data-row]"));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      const rows = listRef.current?.querySelectorAll("[data-row]");
      if (rows && rows[0] === target.closest("[data-row]")) filterRef.current?.focus();
      else focusRow(-1, target.closest("[data-row]"));
    } else if (event.key === "Backspace" || event.key === "ArrowLeft" && event.altKey) {
      event.preventDefault();
      up();
    }
  }
  return /* @__PURE__ */ jsxRuntimeExports.jsx(
    "div",
    {
      className: "fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/40 backdrop-blur-[2px] sm:items-center sm:p-6",
      onMouseDown: (event) => {
        if (event.target === event.currentTarget) onCancel();
      },
      children: /* @__PURE__ */ jsxRuntimeExports.jsxs(
        "div",
        {
          ref: dialog,
          role: "dialog",
          "aria-modal": "true",
          "aria-labelledby": `${id}-title`,
          "aria-describedby": `${id}-lead`,
          className: "cigar-picker flex h-[min(92dvh,40rem)] w-full max-w-3xl flex-col overflow-hidden rounded-t-3xl bg-white shadow-[0_24px_60px_-12px_rgb(15_23_42/0.35)] sm:rounded-3xl",
          children: [
            /* @__PURE__ */ jsxRuntimeExports.jsxs("header", { className: "flex items-start gap-3 border-b border-brand-dark/[0.07] px-5 pb-4 pt-5 sm:px-6", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0 flex-1", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx("h2", { id: `${id}-title`, className: "text-lg font-semibold tracking-[-0.02em] text-brand-dark", children: "Choose a project folder" }),
                /* @__PURE__ */ jsxRuntimeExports.jsx("p", { id: `${id}-lead`, className: "mt-0.5 text-sm text-brand-dark/65", children: "Open folders until you reach your project, then use it. CIGAR only reads what you pick next." })
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsx(
                "button",
                {
                  type: "button",
                  className: "flex size-10 shrink-0 items-center justify-center rounded-full text-brand-dark/60 hover:bg-brand-dark/[0.06] hover:text-brand-dark focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40",
                  onClick: onCancel,
                  "aria-label": "Close",
                  children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniXMark, { "aria-hidden": "true", className: "size-5" })
                }
              )
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex min-h-0 flex-1 flex-col sm:flex-row", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsx("nav", { "aria-label": "Places", className: "flex shrink-0 gap-1 overflow-x-auto border-b border-brand-dark/[0.07] px-4 py-2 sm:w-48 sm:flex-col sm:overflow-y-auto sm:border-b-0 sm:border-r sm:bg-surface-1/60 sm:p-3", children: places.map((item) => {
                const Icon = item.kind ? placeIcon(item) : HiMiniCircleStack;
                return /* @__PURE__ */ jsxRuntimeExports.jsxs(
                  "button",
                  {
                    type: "button",
                    className: placeClass,
                    "data-current": listing?.path === item.path,
                    onClick: () => go(item.path, "jump"),
                    children: [
                      /* @__PURE__ */ jsxRuntimeExports.jsx(Icon, { "aria-hidden": "true", className: "size-4 shrink-0 opacity-70" }),
                      /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "truncate", children: item.label })
                    ]
                  },
                  item.path
                );
              }) }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex min-h-0 min-w-0 flex-1 flex-col", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-1.5 px-4 pt-3 sm:px-5", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "button",
                    {
                      type: "button",
                      className: "flex size-9 shrink-0 items-center justify-center rounded-lg text-brand-dark/70 hover:bg-brand-dark/[0.06] disabled:opacity-35 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40",
                      disabled: !listing?.parent || loading,
                      onClick: up,
                      "aria-label": "Go up one folder",
                      children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniArrowUturnLeft, { "aria-hidden": "true", className: "size-4" })
                    }
                  ),
                  typing ? /* @__PURE__ */ jsxRuntimeExports.jsxs("form", { className: "flex min-w-0 flex-1", onSubmit: (event) => {
                    event.preventDefault();
                    if (typed.trim()) go(typed.trim(), "jump");
                  }, children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx("label", { htmlFor: `${id}-path`, className: "sr-only", children: "Folder path" }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "input",
                      {
                        id: `${id}-path`,
                        autoFocus: true,
                        value: typed,
                        onChange: (event) => setTyped(event.target.value),
                        spellCheck: false,
                        autoComplete: "off",
                        onKeyDown: (event) => {
                          if (event.key === "Escape") {
                            event.preventDefault();
                            setTyping(false);
                          }
                        },
                        className: "min-h-9 w-full rounded-lg border border-brand-blue/40 bg-white px-3 font-mono text-sm text-brand-dark focus:outline-none focus:ring-2 focus:ring-brand-blue/25"
                      }
                    )
                  ] }) : /* @__PURE__ */ jsxRuntimeExports.jsx("ol", { "aria-label": "Current folder", className: "flex min-w-0 flex-1 items-center overflow-x-auto text-sm [scrollbar-width:none]", children: crumbs.map((crumb, index) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { className: "flex shrink-0 items-center", children: [
                    index > 0 ? /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniChevronRight, { "aria-hidden": "true", className: "size-3.5 text-brand-dark/30" }) : null,
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "button",
                      {
                        type: "button",
                        onClick: () => go(crumb.path, "out"),
                        "aria-current": index === crumbs.length - 1 ? "location" : void 0,
                        className: "max-w-[12rem] truncate rounded-md px-1.5 py-1 text-brand-dark/65 hover:bg-brand-dark/[0.05] hover:text-brand-dark aria-[current=location]:font-semibold aria-[current=location]:text-brand-dark focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40",
                        children: crumb.label
                      }
                    )
                  ] }, crumb.path)) }),
                  /* @__PURE__ */ jsxRuntimeExports.jsx(
                    "button",
                    {
                      type: "button",
                      className: "flex size-9 shrink-0 items-center justify-center rounded-lg text-brand-dark/60 hover:bg-brand-dark/[0.06] aria-pressed:bg-brand-blue/10 aria-pressed:text-brand-blue focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40",
                      "aria-pressed": typing,
                      "aria-label": "Type a path",
                      onClick: () => {
                        setTyped(listing?.path ?? "");
                        setTyping((value) => !value);
                      },
                      children: /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniPencilSquare, { "aria-hidden": "true", className: "size-4" })
                    }
                  )
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex items-center gap-3 px-4 pb-2 pt-2.5 sm:px-5", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "relative min-w-0 flex-1", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "sr-only", children: "Filter folders" }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniMagnifyingGlass, { "aria-hidden": "true", className: "pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-brand-dark/40" }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "input",
                      {
                        ref: filterRef,
                        value: filter,
                        onChange: (event) => setFilter(event.target.value),
                        onKeyDown: onFilterKey,
                        placeholder: listing ? `Search in ${listing.name}` : "Search",
                        autoComplete: "off",
                        spellCheck: false,
                        className: "min-h-10 w-full rounded-xl border border-brand-dark/10 bg-surface-1/70 pl-9 pr-3 text-sm text-brand-dark placeholder:text-brand-dark/45 focus:border-brand-blue focus:bg-white focus:outline-none focus:ring-2 focus:ring-brand-blue/20"
                      }
                    )
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("label", { className: "flex shrink-0 cursor-pointer items-center gap-2 text-xs text-brand-dark/65", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx(
                      "input",
                      {
                        type: "checkbox",
                        className: "size-4 accent-brand-blue",
                        checked: hidden,
                        onChange: (event) => {
                          setHidden(event.target.checked);
                          go(listing?.path ?? null, "jump", event.target.checked);
                        }
                      }
                    ),
                    "Hidden folders"
                  ] })
                ] }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "relative min-h-0 flex-1 overflow-y-auto px-2 pb-2 sm:px-3", "aria-busy": loading, children: [
                  error ? /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { role: "alert", className: "mx-2 mt-2 rounded-xl bg-red-50 px-4 py-3 text-sm text-red-800", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "font-medium", children: error }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: "mt-1.5 text-sm font-semibold text-red-900 underline underline-offset-2", onClick: () => go(null, "jump"), children: "Go to your home folder" })
                  ] }) : null,
                  !listing && loading ? /* @__PURE__ */ jsxRuntimeExports.jsx("ul", { "aria-hidden": "true", className: "space-y-1 p-1", children: Array.from({ length: 7 }, (_, index) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { className: "flex h-11 items-center gap-3 px-3", children: [
                    /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "size-5 rounded-md bg-brand-dark/[0.07] motion-safe:animate-pulse" }),
                    /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "h-3 rounded bg-brand-dark/[0.07] motion-safe:animate-pulse", style: { width: `${30 + index * 17 % 45}%` } })
                  ] }, index)) }) : null,
                  listing ? /* @__PURE__ */ jsxRuntimeExports.jsxs(
                    "ul",
                    {
                      ref: listRef,
                      onKeyDown: onRowKey,
                      "data-direction": direction,
                      "aria-label": `Folders in ${listing.name}`,
                      className: "cigar-picker-list space-y-0.5 p-1",
                      children: [
                        entries.map((entry) => /* @__PURE__ */ jsxRuntimeExports.jsxs("li", { className: "flex items-center gap-1", children: [
                          /* @__PURE__ */ jsxRuntimeExports.jsxs("button", { type: "button", "data-row": "", className: rowClass, onClick: () => go(entry.path, "in"), "aria-label": `Open ${entry.name}${entry.project ? ", project" : ""}`, children: [
                            entry.project ? /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCodeBracketSquare, { "aria-hidden": "true", className: "size-5 shrink-0 text-brand-blue" }) : /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniFolder, { "aria-hidden": "true", className: "size-5 shrink-0 text-brand-dark/35" }),
                            /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "min-w-0 flex-1 truncate", children: entry.name }),
                            entry.project ? /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "rounded-full bg-brand-blue/10 px-2 py-0.5 text-xs font-semibold text-brand-blue", children: "Project" }) : null,
                            /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniChevronRight, { "aria-hidden": "true", className: "size-4 shrink-0 text-brand-dark/25 transition-transform group-hover:translate-x-0.5 motion-reduce:transition-none" })
                          ] }),
                          entry.project ? /* @__PURE__ */ jsxRuntimeExports.jsx(
                            "button",
                            {
                              type: "button",
                              disabled: loading,
                              className: "min-h-9 shrink-0 rounded-lg px-3 text-xs font-semibold text-brand-blue hover:bg-brand-blue/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40 disabled:opacity-50",
                              onClick: () => onChoose(entry.path),
                              "aria-label": `Use ${entry.name}`,
                              children: "Use"
                            }
                          ) : null
                        ] }, entry.path)),
                        !entries.length && !loading ? /* @__PURE__ */ jsxRuntimeExports.jsx("li", { className: "px-3 py-10 text-center text-sm text-brand-dark/55", children: query ? `No folder here matches “${filter.trim()}”.` : "No folders inside this one." }) : null,
                        listing.truncated ? /* @__PURE__ */ jsxRuntimeExports.jsx("li", { className: "px-3 py-2 text-xs text-brand-dark/55", children: "Showing the first 400 folders. Search or type a path to find others." }) : null
                      ]
                    },
                    listing.path
                  ) : null
                ] })
              ] })
            ] }),
            /* @__PURE__ */ jsxRuntimeExports.jsxs("footer", { className: "flex flex-col gap-3 border-t border-brand-dark/[0.07] bg-surface-1/50 px-5 py-4 sm:flex-row sm:items-center sm:px-6", children: [
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex min-w-0 flex-1 items-center gap-3", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx("span", { "aria-hidden": "true", className: "flex size-9 shrink-0 items-center justify-center rounded-xl bg-brand-blue/10 text-brand-blue", children: listing?.project ? /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniCodeBracketSquare, { className: "size-5" }) : /* @__PURE__ */ jsxRuntimeExports.jsx(HiMiniFolder, { className: "size-5" }) }),
                /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "min-w-0", role: "status", children: [
                  /* @__PURE__ */ jsxRuntimeExports.jsxs("p", { className: "truncate text-sm font-semibold text-brand-dark", children: [
                    listing?.name ?? "Loading…",
                    listing?.project ? /* @__PURE__ */ jsxRuntimeExports.jsx("span", { className: "ml-2 text-xs font-medium text-brand-blue", children: "Looks like a project" }) : null
                  ] }),
                  /* @__PURE__ */ jsxRuntimeExports.jsx("p", { className: "truncate text-xs text-brand-dark/55", children: block ?? listing?.path ?? "" })
                ] })
              ] }),
              /* @__PURE__ */ jsxRuntimeExports.jsxs("div", { className: "flex gap-2 sm:shrink-0", children: [
                /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: versionButton + " flex-1 sm:flex-none", onClick: onCancel, children: "Cancel" }),
                /* @__PURE__ */ jsxRuntimeExports.jsx("button", { type: "button", className: versionPrimary + " flex-1 sm:flex-none", disabled: !listing || !!block || loading, onClick: choose, children: "Use this folder" })
              ] })
            ] })
          ]
        }
      )
    }
  );
}
export {
  FolderPickerDialog as F,
  versionButton as a,
  versionPrimary as b,
  versionField as c,
  versionHeading as d,
  versionLead as e,
  formatFileSize as f,
  versionList as g,
  installationLabel as i,
  listProjectFiles as l,
  platformLabel as p,
  runtimeHostLabel as r,
  versionQuiet as v
};
