import { useEffect, useMemo, useRef, useState } from "react";
import {
  HiMiniCheckCircle,
  HiMiniClipboardDocument,
  HiMiniCloud,
  HiMiniCommandLine,
  HiMiniInformationCircle,
  HiMiniKey,
  HiMiniLockClosed,
  HiMiniMagnifyingGlass,
  HiMiniPlus,
  HiMiniShieldCheck,
  HiMiniTrash,
  HiMiniXMark,
} from "react-icons/hi2";
import {
  ActionButton,
  Badge,
  SectionLabel,
} from "./approval-center-primitives";
import { BrandHero, BrandHeroBadge, BrandHeroFacts } from "./brand-hero";
import { WorkspacePageHeader } from "./workspace-page-header";

type VaultWorkspaceProps = { onNavigate: (pathname: string) => void };
type SecretReference = {
  id: string;
  name: string;
  scope: string;
  field: string;
  createdAt: string;
};
const STORAGE_KEY = "hol-guard-vault-references";
const segmentPattern = /^[A-Za-z0-9._-]+$/;
const validSegment = (value: string, allowLatest = true) =>
  value.length > 0 &&
  new TextEncoder().encode(value).length <= 63 &&
  value !== "." &&
  value !== ".." &&
  segmentPattern.test(value) &&
  (allowLatest || value !== "latest");
const encodeSegment = (value: string) =>
  encodeURIComponent(value).replace(
    /[!'()*~]/g,
    (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
  );
const referenceFor = (
  item: Pick<SecretReference, "scope" | "name" | "field">,
) =>
  `guard-secret://native/${encodeSegment(item.scope)}/${encodeSegment(item.name)}#${encodeSegment(item.field)}`;
const readReferences = (): SecretReference[] => {
  try {
    const value = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    return Array.isArray(value)
      ? value.filter(
          (item): item is SecretReference =>
            item &&
            typeof item.id === "string" &&
            typeof item.name === "string" &&
            typeof item.scope === "string" &&
            typeof item.field === "string" &&
            typeof item.createdAt === "string",
        )
      : [];
  } catch {
    return [];
  }
};
const formatDate = (value: string) => {
  const date = new Date(value);
  return Number.isNaN(date.valueOf())
    ? "Recently added"
    : new Intl.DateTimeFormat(undefined, {
        month: "short",
        day: "numeric",
        year: "numeric",
      }).format(date);
};

export function VaultWorkspace({
  onNavigate: _onNavigate,
}: VaultWorkspaceProps) {
  const [references, setReferences] = useState<SecretReference[]>([]);
  const [open, setOpen] = useState(false);
  const [scope, setScope] = useState("default");
  const [name, setName] = useState("");
  const [field, setField] = useState("value");
  const [query, setQuery] = useState("");
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const [saved, setSaved] = useState(false);
  const [storageError, setStorageError] = useState(false);
  const [importCopied, setImportCopied] = useState(false);
  const [importCopyError, setImportCopyError] = useState(false);
  const openerRef = useRef<HTMLElement | null>(null);
  const headerActionRef = useRef<HTMLButtonElement | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const doneButtonRef = useRef<HTMLButtonElement | null>(null);
  useEffect(() => setReferences(readReferences()), []);
  const draft = useMemo(
    () => ({
      scope: scope.trim() || "default",
      name: name.trim(),
      field: field.trim() || "value",
    }),
    [scope, name, field],
  );
  const validDraft =
    validSegment(draft.scope) &&
    validSegment(draft.name, false) &&
    validSegment(draft.field, false);
  const reference = referenceFor(draft);
  const command = `hol-guard secrets set '${reference}' --value-stdin --json`;
  const importCommand = "hol-guard secrets import-env --file '/path/to/.env' --scope default --json";
  const filteredReferences = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return needle
      ? references.filter((item) =>
          [item.name, item.scope, item.field].some((value) =>
            value.toLowerCase().includes(needle),
          ),
        )
      : references;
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
  useEffect(() => {
    setCopied(false);
    setCopyError(false);
  }, [command]);
  useEffect(() => {
    if (!open) return;
    if (saved) {
      doneButtonRef.current?.focus();
    } else {
      const initialFocusable = () =>
        Array.from(
          dialogRef.current?.querySelectorAll<HTMLElement>(
            "button:not([disabled]), input:not([disabled])",
          ) ?? [],
        );
      (
        dialogRef.current?.querySelector<HTMLElement>(
          "input[autofocus], input:not([disabled])",
        ) ?? initialFocusable()[0]
      )?.focus();
    }
    const focusable = () =>
      Array.from(
        dialogRef.current?.querySelectorAll<HTMLElement>(
          "button:not([disabled]), input:not([disabled])",
        ) ?? [],
      );
    const onKeyDown = (event: KeyboardEvent) => {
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
    openerRef.current = document.activeElement as HTMLElement | null;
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
    const item: SecretReference = {
      id: crypto.randomUUID(),
      ...draft,
      createdAt: new Date().toISOString(),
    };
    const next = [
      ...readReferences().filter((entry) => referenceFor(entry) !== reference),
      item,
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
  const remove = (id: string) => {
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

  return (
    <div className="min-w-0 space-y-7 pb-12">
      <WorkspacePageHeader
        eyebrow="Secure access"
        title="Vault"
        description="Keep credentials on this device and share reviewed references with agents."
        actions={
          <ActionButton ref={headerActionRef} type="button" onClick={start}>
            <HiMiniPlus className="h-4 w-4" aria-hidden="true" /> Add secret
          </ActionButton>
        }
      />
      <BrandHero
        tone="setup"
        liveLabel="Local secure store"
        compact
        markOnSmall="inline"
        ariaLabel="Vault setup"
      >
        <BrandHeroBadge tone="setup">
          Native vault · private by default
        </BrandHeroBadge>
        <h2 className="max-w-2xl text-3xl font-semibold tracking-tight sm:text-4xl">
          Store credentials locally. Share only references.
        </h2>
        <p className="max-w-2xl text-sm leading-6 text-white/75 sm:text-base">
          Guard keeps values in the operating system secure store. Agents
          receive a bounded reference only after review.
        </p>
        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            onClick={start}
            className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-white/90 focus:outline-none focus:ring-2 focus:ring-white/70"
          >
            <HiMiniKey className="h-4 w-4" aria-hidden="true" /> Add a secret
          </button>
          <a
            href="#how-it-works"
            className="inline-flex min-h-11 items-center rounded-lg border border-white/25 px-4 py-2.5 text-sm font-semibold text-white hover:bg-white/10"
          >
            See how it works
          </a>
        </div>
        <BrandHeroFacts
          facts={[
            `${references.length} saved reference${references.length === 1 ? "" : "s"}`,
            "Values stay on this device",
            "Review before delivery",
          ]}
        />
      </BrandHero>
      <section className="overflow-hidden rounded-2xl border border-brand-blue/20 bg-brand-blue/[0.04]">
        <div className="flex flex-col gap-5 p-5 sm:p-7 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex items-start gap-3">
            <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-white text-brand-blue shadow-sm">
              <HiMiniCommandLine className="h-5 w-5" aria-hidden="true" />
            </span>
            <div>
              <SectionLabel>Quick import</SectionLabel>
              <h2 className="mt-2 text-xl font-semibold tracking-tight text-brand-dark">
                Bring in a local <code className="font-mono text-brand-blue">.env</code> file
              </h2>
              <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-600">
                Run this on the same computer as Guard. The native command reads the file and writes each value straight to the secure store. The dashboard never receives the file contents.
              </p>
              <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center">
                <code className="min-w-0 flex-1 overflow-x-auto rounded-lg border border-brand-dark/10 bg-white px-3 py-2.5 font-mono text-xs text-slate-700">
                  {importCommand}
                </code>
                <button
                  type="button"
                  onClick={async () => {
                    setImportCopyError(false);
                    try {
                      await navigator.clipboard.writeText(importCommand);
                      setImportCopied(true);
                      window.setTimeout(() => setImportCopied(false), 1800);
                    } catch {
                      setImportCopied(false);
                      setImportCopyError(true);
                    }
                  }}
                  className="inline-flex min-h-11 shrink-0 items-center justify-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-3 text-sm font-semibold text-brand-dark hover:bg-surface-1"
                >
                  <HiMiniClipboardDocument className="h-4 w-4" aria-hidden="true" />
                  {importCopied ? "Copied" : "Copy command"}
                </button>
              </div>
              {importCopyError ? (
                <p className="mt-2 text-xs text-red-700" role="alert">
                  Copy unavailable. Select the command manually.
                </p>
              ) : null}
              <p className="mt-3 flex items-start gap-2 text-xs leading-5 text-slate-500">
                <HiMiniInformationCircle className="mt-0.5 h-4 w-4 shrink-0 text-brand-blue" aria-hidden="true" />
                Use a path you choose locally. Values are never placed in the command, clipboard, prompts, or network requests.
              </p>
            </div>
          </div>
        </div>
      </section>
      <div className="grid gap-3 sm:grid-cols-3">
        {[
          [
            "Saved references",
            String(references.length),
            "Safe metadata only",
            HiMiniLockClosed,
          ],
          [
            "Storage boundary",
            "Native",
            "Checked when saving",
            HiMiniShieldCheck,
          ],
          [
            "Delivery",
            "Reviewed",
            "Agents receive a bounded sink",
            HiMiniCheckCircle,
          ],
        ].map(([label, value, detail, Icon]) => (
          <div
            key={String(label)}
            className="flex items-start gap-3 rounded-xl border border-brand-dark/10 bg-white p-4"
          >
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-surface-1 text-brand-blue">
              <Icon className="h-5 w-5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <p className="text-xs font-semibold uppercase tracking-[0.12em] text-slate-400">
                {label}
              </p>
              <p className="mt-1 text-lg font-semibold text-brand-dark">
                {value}
              </p>
              <p className="text-xs text-slate-500">{detail}</p>
            </div>
          </div>
        ))}
      </div>
      <section
        id="how-it-works"
        className="rounded-2xl border border-brand-dark/10 bg-white p-5 sm:p-7"
      >
        <div className="flex flex-col gap-6 lg:flex-row lg:items-start lg:justify-between">
          <div className="max-w-xl">
            <SectionLabel>How it works</SectionLabel>
            <h2 className="mt-2 text-2xl font-semibold tracking-tight text-brand-dark">
              Three steps, from file to reviewed reference.
            </h2>
            <p className="mt-2 text-sm leading-6 text-slate-500">
              The dashboard remembers labels only. Guard reads local values and
              keeps delivery behind review.
            </p>
          </div>
          <div className="grid gap-4 sm:grid-cols-3 lg:max-w-2xl">
            {[
              ["01", "Name", "Choose a stable reference."],
              ["02", "Save", "Run Guard's hidden prompt."],
              ["03", "Review", "Deliver only after approval."],
            ].map(([number, title, text]) => (
              <div key={number} className="border-l border-brand-dark/15 pl-4">
                <span className="font-mono text-xs font-semibold text-brand-blue">
                  {number}
                </span>
                <p className="mt-2 text-sm font-semibold text-brand-dark">
                  {title}
                </p>
                <p className="mt-1 text-xs leading-5 text-slate-500">{text}</p>
              </div>
            ))}
          </div>
        </div>
      </section>
      <section className="overflow-hidden rounded-2xl border border-brand-dark/10 bg-white">
        <div className="flex flex-col gap-4 border-b border-brand-dark/10 p-5 sm:flex-row sm:items-end sm:justify-between sm:p-7">
          <div>
            <SectionLabel>References</SectionLabel>
            <h2 className="mt-2 text-2xl font-semibold tracking-tight text-brand-dark">
              Saved secret references
            </h2>
            <p className="mt-2 max-w-xl text-sm leading-6 text-slate-500">
              These labels point to values in the native store. Secret values
              never enter this dashboard.
            </p>
          </div>
          <Badge>
            {references.length ? `${references.length} saved` : "Empty"}
          </Badge>
        </div>
        {references.length ? (
          <>
            <div className="border-b border-brand-dark/10 bg-surface-1/60 p-4 sm:px-7">
              <label className="relative block max-w-md">
                <HiMiniMagnifyingGlass
                  className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
                  aria-hidden="true"
                />
                <span className="sr-only">Filter references</span>
                <input
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Filter by name, scope, or field"
                  className="min-h-11 w-full rounded-lg border border-brand-dark/15 bg-white pl-9 pr-3 text-sm text-brand-dark outline-none placeholder:text-slate-400 focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/20"
                />
              </label>
            </div>
            <div className="divide-y divide-brand-dark/10">
              {filteredReferences.length ? (
                filteredReferences.map((item) => (
                  <div
                    key={item.id}
                    className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center sm:px-7"
                  >
                    <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-surface-1 text-brand-blue">
                      <HiMiniLockClosed
                        className="h-5 w-5"
                        aria-hidden="true"
                      />
                    </span>
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-mono text-sm font-semibold text-brand-dark">
                        {item.name}
                      </p>
                      <p className="mt-1 truncate text-xs text-slate-500">
                        {item.scope} · {item.field} · added{" "}
                        {formatDate(item.createdAt)}
                      </p>
                    </div>
                    <code className="max-w-full truncate rounded-md bg-surface-1 px-2 py-1 font-mono text-[11px] text-slate-500 sm:max-w-[300px]">
                      {referenceFor(item)}
                    </code>
                    <button
                      type="button"
                      onClick={() => remove(item.id)}
                      className="inline-flex min-h-10 items-center justify-center gap-2 rounded-lg px-3 text-sm font-semibold text-brand-dark/60 hover:bg-red-50 hover:text-red-700"
                      aria-label={`Remove ${item.name}`}
                    >
                      <HiMiniTrash className="h-4 w-4" aria-hidden="true" />{" "}
                      Remove
                    </button>
                  </div>
                ))
              ) : (
                <p className="px-5 py-10 text-center text-sm text-slate-500">
                  No references match “{query}”.
                </p>
              )}
            </div>
          </>
        ) : (
          <div className="grid gap-5 p-5 sm:grid-cols-[auto_1fr] sm:items-center sm:p-8">
            <div className="flex h-16 w-16 items-center justify-center rounded-2xl border border-dashed border-brand-dark/25 bg-surface-1 text-brand-blue">
              <HiMiniKey className="h-8 w-8" aria-hidden="true" />
            </div>
            <div>
              <h3 className="text-lg font-semibold text-brand-dark">
                Start with one safe reference.
              </h3>
              <p className="mt-1 max-w-xl text-sm leading-6 text-slate-500">
                Give the label a name, run the native prompt, then confirm it
                here. Add more references whenever an integration needs them.
              </p>
              <button
                type="button"
                onClick={start}
                className="mt-4 inline-flex min-h-11 items-center gap-2 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark"
              >
                <HiMiniPlus className="h-4 w-4" aria-hidden="true" /> Add first
                reference
              </button>
            </div>
          </div>
        )}
        {storageError ? (
          <p
            className="border-t border-red-200 bg-red-50 px-5 py-3 text-sm text-red-800 sm:px-7"
            role="alert"
          >
            Guard could not update the saved references. Try again.
          </p>
        ) : null}
      </section>
      <section className="flex flex-col gap-4 rounded-2xl border border-dashed border-brand-dark/20 bg-surface-1/70 p-5 sm:flex-row sm:items-center sm:justify-between sm:p-6">
        <div className="flex items-start gap-3">
          <HiMiniCloud
            className="mt-0.5 h-5 w-5 shrink-0 text-brand-attention"
            aria-hidden="true"
          />
          <div>
            <h2 className="text-sm font-semibold text-brand-dark">
              External provider connections
            </h2>
            <p className="mt-1 max-w-2xl text-sm leading-6 text-slate-500">
              Optional connections can be enabled by a local administrator after
              review. They remain unavailable by default.
            </p>
          </div>
        </div>
        <Badge tone="warning">Coming later</Badge>
      </section>
      {open ? (
        <div
          className="fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/60 p-3 backdrop-blur-sm sm:items-center sm:p-6"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) closeDialog();
          }}
        >
          <div
            ref={dialogRef}
            role="dialog"
            aria-modal="true"
            aria-labelledby="vault-dialog-title"
            className="max-h-[min(760px,calc(100vh-24px))] w-full max-w-2xl overflow-y-auto rounded-2xl bg-white shadow-2xl"
          >
            <div className="border-b border-brand-dark/10 px-5 py-5 sm:px-7">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <p className="text-xs font-semibold uppercase tracking-[0.14em] text-brand-blue">
                    Native vault setup
                  </p>
                  <h2
                    id="vault-dialog-title"
                    className="mt-2 text-2xl font-semibold tracking-tight text-brand-dark"
                  >
                    Add a secret reference
                  </h2>
                  <p className="mt-2 text-sm leading-6 text-slate-500">
                    Create the label here, then let Guard prompt for the value
                    in your terminal.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={closeDialog}
                  className="rounded-lg p-2 text-slate-400 hover:bg-surface-1 hover:text-brand-dark"
                  aria-label="Close dialog"
                >
                  <HiMiniXMark className="h-5 w-5" aria-hidden="true" />
                </button>
              </div>
              <ol
                className="mt-5 grid grid-cols-3 gap-2 text-xs font-semibold text-slate-400"
                aria-label="Setup steps"
              >
                {["Name reference", "Save value", "Confirm"].map(
                  (step, index) => (
                    <li
                      key={step}
                      className={`border-t-2 pt-2 ${index === 0 ? "border-brand-blue text-brand-dark" : saved && index === 2 ? "border-emerald-500 text-emerald-700" : "border-brand-dark/15"}`}
                    >
                      <span className="font-mono">0{index + 1}</span>{" "}
                      <span className="ml-1 hidden sm:inline">{step}</span>
                    </li>
                  ),
                )}
              </ol>
            </div>
            {saved ? (
              <div className="space-y-4 px-5 py-7 sm:px-7">
                <div
                  className="flex items-start gap-3 rounded-xl border border-emerald-200 bg-emerald-50 p-4"
                  role="status"
                >
                  <HiMiniCheckCircle
                    className="mt-0.5 h-6 w-6 shrink-0 text-emerald-700"
                    aria-hidden="true"
                  />
                  <div>
                    <p className="font-semibold text-emerald-900">
                      Reference saved
                    </p>
                    <p className="mt-1 text-sm leading-6 text-emerald-800">
                      Guard will use{" "}
                      <code className="font-mono">{reference}</code> as the
                      reviewed handle. The value stays in the native store.
                    </p>
                  </div>
                </div>
                <div className="flex justify-end">
                  <button
                    ref={doneButtonRef}
                    type="button"
                    onClick={closeDialog}
                    className="min-h-11 rounded-lg bg-brand-dark px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-blue"
                  >
                    Done
                  </button>
                </div>
              </div>
            ) : (
              <div className="space-y-6 px-5 py-6 sm:px-7">
                <div className="grid gap-4 sm:grid-cols-2">
                  <label className="text-sm font-semibold text-brand-dark">
                    Reference name
                    <input
                      autoFocus
                      value={name}
                      onChange={(event) => setName(event.target.value)}
                      placeholder="github-token"
                      className="mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/20"
                    />
                  </label>
                  <label className="text-sm font-semibold text-brand-dark">
                    Scope
                    <input
                      value={scope}
                      onChange={(event) => setScope(event.target.value)}
                      placeholder="my-project"
                      className="mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/20"
                    />
                  </label>
                </div>
                <label className="block text-sm font-semibold text-brand-dark">
                  Field
                  <input
                    value={field}
                    onChange={(event) => setField(event.target.value)}
                    placeholder="value"
                    className="mt-2 min-h-11 w-full rounded-lg border border-brand-dark/15 px-3 text-sm font-normal outline-none focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/20"
                  />
                </label>
                {draft.name && !validDraft ? (
                  <p
                    className="-mt-3 text-xs leading-5 text-red-700"
                    role="alert"
                  >
                    Use letters, numbers, periods, underscores, or hyphens. Each
                    segment must be 63 bytes or fewer. Name and field cannot be
                    “latest”.
                  </p>
                ) : null}
                <div className="rounded-xl border border-brand-dark/10 bg-surface-1 p-4 sm:p-5">
                  <div className="flex items-start gap-3">
                    <HiMiniCommandLine
                      className="mt-0.5 h-5 w-5 shrink-0 text-brand-blue"
                      aria-hidden="true"
                    />
                    <div>
                      <p className="text-sm font-semibold text-brand-dark">
                        Run the native setup command
                      </p>
                      <p className="mt-1 text-xs leading-5 text-slate-600">
                        Guard prompts for the value without echoing it. Nothing
                        secret is copied into this page.
                      </p>
                    </div>
                  </div>
                  <code className="mt-4 block overflow-x-auto rounded-lg border border-brand-dark/10 bg-white p-3 font-mono text-[11px] leading-5 text-brand-dark">
                    {command}
                  </code>
                  <div className="mt-3 flex flex-wrap items-center gap-3">
                    <button
                      type="button"
                      disabled={!validDraft}
                      onClick={async () => {
                        setCopyError(false);
                        try {
                          if (!navigator.clipboard)
                            throw new Error("unavailable");
                          await navigator.clipboard.writeText(command);
                          setCopied(true);
                        } catch {
                          setCopyError(true);
                        }
                      }}
                      className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-3 py-2 text-sm font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-50"
                    >
                      <HiMiniClipboardDocument
                        className="h-4 w-4"
                        aria-hidden="true"
                      />
                      {copied ? "Copied" : "Copy command"}
                    </button>
                    {copyError ? (
                      <span className="text-xs text-red-700" role="alert">
                        Copy unavailable. Select the command manually.
                      </span>
                    ) : null}
                  </div>
                </div>
                {storageError ? (
                  <p className="text-sm text-red-700" role="alert">
                    Guard could not save this metadata. Check browser storage
                    and try again.
                  </p>
                ) : null}
                <div className="flex flex-col-reverse gap-3 border-t border-brand-dark/10 pt-5 sm:flex-row sm:items-center sm:justify-between">
                  <p className="text-xs text-slate-500">
                    <HiMiniInformationCircle
                      className="mr-1 inline h-4 w-4"
                      aria-hidden="true"
                    />
                    Save the value in your terminal, then confirm here.
                  </p>
                  <div className="flex justify-end gap-3">
                    <button
                      type="button"
                      onClick={closeDialog}
                      className="min-h-11 rounded-lg px-4 py-2.5 text-sm font-semibold text-slate-600 hover:bg-surface-1"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={saveReference}
                      disabled={!validDraft}
                      className="min-h-11 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark disabled:opacity-50"
                    >
                      I saved the value
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
