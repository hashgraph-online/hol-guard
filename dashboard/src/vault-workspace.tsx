import { useEffect, useMemo, useRef, useState } from "react";
import {
  HiMiniCheckCircle,
  HiMiniClipboardDocument,
  HiMiniCloud,
  HiMiniArrowTopRightOnSquare,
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
  onNavigate,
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
        description="Store API keys and tokens in your computer's keychain, so agents work with a name instead of the key itself."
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
        <h2 className="max-w-2xl text-balance text-3xl font-semibold tracking-tight sm:text-4xl">
          Keep API keys where your agents can't read them.
        </h2>
        <p className="max-w-2xl text-sm leading-6 text-white/75 sm:text-base">
          Coding agents can open <code className="font-mono">.env</code>{" "}
          files, read pasted chat messages, and see command arguments. Vault
          moves each key into your operating system's keychain and gives it a
          name, so the key itself stays out of your projects and
          conversations.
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
            "Stored in your OS keychain",
            "Values never shown on this page",
          ]}
        />
      </BrandHero>
      <section className="overflow-hidden rounded-2xl border border-brand-blue/20 bg-brand-blue/[0.04]">
        <div className="flex flex-col gap-5 p-5 sm:p-7">
          <SectionLabel>Quick import</SectionLabel>
          <h2 className="text-xl font-semibold tracking-tight text-brand-dark">
            Bring in a local <code className="font-mono text-brand-blue">.env</code> file
          </h2>
          <p className="max-w-3xl text-sm leading-6 text-slate-600">
            Run this on the same computer as Guard. The native command reads the file and writes each value straight to the secure store. The dashboard never receives the file contents.
          </p>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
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
              className="inline-flex min-h-11 shrink-0 items-center justify-center rounded-lg border border-brand-dark/15 bg-white px-3 text-sm font-semibold text-brand-dark hover:bg-surface-1"
            >
              {importCopied ? "Copied" : "Copy command"}
            </button>
          </div>
          {importCopyError ? (
            <p className="text-xs text-red-700" role="alert">
              Copy unavailable. Select the command manually.
            </p>
          ) : null}
          <p className="text-xs leading-5 text-slate-500">
            Values never enter the command, clipboard, prompts, dashboard state, or network requests.
          </p>
        </div>
      </section>
      <section
        aria-labelledby="vault-why-title"
        className="rounded-2xl border border-brand-dark/10 bg-white p-5 sm:p-7"
      >
        <SectionLabel>Why set it up</SectionLabel>
        <h2
          id="vault-why-title"
          className="mt-2 max-w-2xl text-balance text-2xl font-semibold tracking-tight text-brand-dark"
        >
          A key an agent can read is a key it can leak.
        </h2>
        <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">
          Agents copy what they read into logs, commits, and tool calls. The
          safest key is one that never enters their context.
        </p>
        <div className="mt-6 grid gap-6 border-t border-brand-dark/10 pt-6 md:grid-cols-2 md:gap-10">
          <div>
            <h3 className="text-sm font-semibold text-brand-dark">
              Without Vault
            </h3>
            <ul className="mt-3 space-y-3">
              {[
                "Keys sit in .env files that any agent in the project can open.",
                "A key pasted into chat stays in the transcript.",
                "Keys passed as command arguments show up in shell history and process lists.",
              ].map((text) => (
                <li
                  key={text}
                  className="flex gap-3 text-sm leading-6 text-slate-600"
                >
                  <HiMiniXMark
                    className="mt-1 h-4 w-4 shrink-0 text-slate-400"
                    aria-hidden="true"
                  />
                  {text}
                </li>
              ))}
            </ul>
          </div>
          <div>
            <h3 className="text-sm font-semibold text-brand-dark">
              With Vault
            </h3>
            <ul className="mt-3 space-y-3">
              {[
                "The key lives in macOS Keychain, Windows Credential Manager, or Linux Secret Service.",
                "Guard asks for the value in your terminal with hidden input. This dashboard never receives it.",
                "Projects and agents refer to the key by its guard-secret:// name, which never contains the value.",
              ].map((text) => (
                <li
                  key={text}
                  className="flex gap-3 text-sm leading-6 text-slate-600"
                >
                  <HiMiniCheckCircle
                    className="mt-1 h-4 w-4 shrink-0 text-brand-blue"
                    aria-hidden="true"
                  />
                  {text}
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>
      <section
        id="how-it-works"
        className="rounded-2xl border border-brand-dark/10 bg-white p-5 sm:p-7"
      >
        <div className="flex flex-col gap-6 lg:flex-row lg:items-start lg:justify-between">
          <div className="max-w-xl">
            <SectionLabel>How it works</SectionLabel>
            <h2 className="mt-2 text-2xl font-semibold tracking-tight text-brand-dark">
              Move a key into Vault in three steps.
            </h2>
            <p className="mt-2 text-sm leading-6 text-slate-500">
              This page only remembers the name. The value goes straight from
              your terminal into the keychain.
            </p>
          </div>
          <ol className="grid gap-4 sm:grid-cols-3 lg:max-w-2xl">
            {[
              [
                "01",
                "Name it",
                "Pick a name such as github-token. Use the scope to group keys by project.",
              ],
              [
                "02",
                "Save the value",
                "Run the command Guard gives you. It asks for the key without echoing it and writes it to the keychain.",
              ],
              [
                "03",
                "Use the name",
                "Put the guard-secret:// name in project settings or prompts instead of the key.",
              ],
            ].map(([number, title, text]) => (
              <li key={number} className="border-l border-brand-dark/15 pl-4">
                <span className="font-mono text-xs font-semibold text-brand-blue">
                  {number}
                </span>
                <p className="mt-2 text-sm font-semibold text-brand-dark">
                  {title}
                </p>
                <p className="mt-1 text-xs leading-5 text-slate-500">{text}</p>
              </li>
            ))}
          </ol>
        </div>
        <div className="mt-6 flex items-start gap-3 rounded-xl bg-surface-1 p-4 text-sm leading-6 text-slate-600">
          <HiMiniInformationCircle
            className="mt-0.5 h-5 w-5 shrink-0 text-brand-attention"
            aria-hidden="true"
          />
          <p>
            <span className="font-semibold text-brand-dark">
              Available now:
            </span>{" "}
            saving, replacing, and deleting keys in the keychain.{" "}
            <span className="font-semibold text-brand-dark">
              Coming next:
            </span>{" "}
            running a command with a saved key filled in after you approve it,
            so the agent gets the result but never the key.
          </p>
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
              Each name points to a value in your keychain. The values
              themselves never reach this dashboard.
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
                No keys in Vault yet.
              </h3>
              <p className="mt-1 max-w-xl text-sm leading-6 text-slate-500">
                Start with the key your agents need most, such as a GitHub or
                cloud API token. Name it here, save the value in your terminal,
                then confirm.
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
      <section className="overflow-hidden rounded-2xl border border-brand-dark/10 bg-white">
        <div className="flex flex-col gap-4 border-b border-brand-dark/10 p-5 sm:flex-row sm:items-end sm:justify-between sm:p-7">
          <div>
            <SectionLabel>Provider connections</SectionLabel>
            <h2 className="mt-2 text-2xl font-semibold tracking-tight text-brand-dark">
              Plan a trusted vault connection.
            </h2>
            <p className="mt-2 max-w-2xl text-sm leading-6 text-slate-500">
              External provider connections are not available yet. When they
              ship, they will stay off until a local administrator enables a
              reviewed connection.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate("/extensions/integrations")}
            className="inline-flex min-h-11 shrink-0 items-center justify-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-surface-1 focus:outline-none focus:ring-2 focus:ring-brand-blue/30"
          >
            Browse provider integrations
            <HiMiniArrowTopRightOnSquare className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
        <div className="grid gap-4 p-5 sm:grid-cols-2 sm:p-7">
          <article className="rounded-xl border border-brand-dark/10 bg-surface-1/60 p-5">
            <div className="flex items-start justify-between gap-4">
              <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-white text-brand-blue">
                <HiMiniCloud className="h-5 w-5" aria-hidden="true" />
              </span>
              <Badge tone="warning">Not yet available</Badge>
            </div>
            <h3 className="mt-5 text-base font-semibold text-brand-dark">
              External vault providers
            </h3>
            <p className="mt-2 text-sm leading-6 text-slate-500">
              Browse provider contributions and review their declared scope,
              connection model, and bounded read capability.
            </p>
            <button
              type="button"
              onClick={() => onNavigate("/extensions/integrations")}
              className="mt-5 inline-flex min-h-10 items-center gap-2 rounded-lg px-3 text-sm font-semibold text-brand-blue hover:bg-white hover:text-brand-dark"
            >
              Open provider catalog
              <HiMiniArrowTopRightOnSquare className="h-4 w-4" aria-hidden="true" />
            </button>
          </article>
          <article className="rounded-xl border border-dashed border-brand-dark/20 bg-white p-5">
            <div className="flex items-start justify-between gap-4">
              <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-surface-1 text-brand-blue">
                <HiMiniShieldCheck className="h-5 w-5" aria-hidden="true" />
              </span>
              <Badge>Contribution guide</Badge>
            </div>
            <h3 className="mt-5 text-base font-semibold text-brand-dark">
              Build an integration
            </h3>
            <p className="mt-2 text-sm leading-6 text-slate-500">
              Provider authors can ship a typed manifest, synthetic conformance
              fixture, and setup guide without handling agent prompts.
            </p>
            <p className="mt-5 text-xs font-semibold uppercase tracking-[0.12em] text-slate-400">
              Disabled by default · resident delivery only
            </p>
          </article>
        </div>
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
