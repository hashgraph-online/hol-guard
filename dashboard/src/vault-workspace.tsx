import { useEffect, useMemo, useRef, useState } from "react";
import {
  HiMiniCheck,
  HiMiniClipboardDocument,
  HiMiniCloud,
  HiMiniInformationCircle,
  HiMiniLockClosed,
  HiMiniPlus,
  HiMiniShieldCheck,
  HiMiniSparkles,
  HiMiniTrash,
  HiMiniXMark,
} from "react-icons/hi2";
import {
  ActionButton,
  Badge,
  SectionLabel,
} from "./approval-center-primitives";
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
const readReferences = (): SecretReference[] => {
  try {
    const value = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "[]");
    return Array.isArray(value)
      ? value.filter(
          (item): item is SecretReference =>
            item &&
            typeof item.id === "string" &&
            typeof item.name === "string",
        )
      : [];
  } catch {
    return [];
  }
};
const referenceFor = (
  item: Pick<SecretReference, "scope" | "name" | "field">,
) => {
  const encodeSegment = (value: string) =>
    encodeURIComponent(value).replace(/[!'()*~]/g, (character) =>
      `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  return `guard-secret://native/${encodeSegment(item.scope)}/${encodeSegment(item.name)}#${encodeSegment(item.field)}`;
};
const segmentPattern = /^[A-Za-z0-9._-]+$/;
const validSegment = (value: string, allowLatest = true) =>
  value.length > 0 &&
  new TextEncoder().encode(value).length <= 63 &&
  value !== "." &&
  value !== ".." &&
  segmentPattern.test(value) &&
  (allowLatest || value !== "latest");

export function VaultWorkspace({
  onNavigate: _onNavigate,
}: VaultWorkspaceProps) {
  const [references, setReferences] = useState<SecretReference[]>([]);
  const [open, setOpen] = useState(false);
  const [scope, setScope] = useState("default");
  const [name, setName] = useState("");
  const [field, setField] = useState("value");
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const [saved, setSaved] = useState(false);
  const [storageError, setStorageError] = useState(false);
  const openerRef = useRef<HTMLElement | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => setReferences(readReferences()), []);
  const draft = useMemo(
    () => ({
      scope: scope.trim() || "default",
      name: name.trim(),
      field: field.trim() || "value",
    }),
    [scope, name, field],
  );
  const reference = referenceFor(draft);
  const validDraft =
    validSegment(draft.scope) &&
    validSegment(draft.name, false) &&
    validSegment(draft.field, false);
  const command = `hol-guard secrets set '${reference}' --value-stdin --json`;
  const closeDialog = () => {
    setOpen(false);
    openerRef.current?.focus();
  };
  useEffect(() => {
    if (!open) return;
    const focusable = () =>
      Array.from(
        dialogRef.current?.querySelectorAll<HTMLElement>(
          'button:not([disabled]), input:not([disabled])',
        ) ?? [],
      );
    (dialogRef.current?.querySelector<HTMLElement>(
      'input[autofocus], input:not([disabled])',
    ) ?? focusable()[0])?.focus();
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
  }, [open]);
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
    const item = {
      id: crypto.randomUUID(),
      ...draft,
      createdAt: new Date().toISOString(),
    };
    const current = readReferences();
    const next = [
      ...current.filter((entry) => referenceFor(entry) !== referenceFor(item)),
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
    <div className="space-y-8 pb-12">
      <WorkspacePageHeader
        eyebrow="Secure access"
        title="Vault"
        description="Keep credentials on this device and give agents reviewed references instead of secret values."
        actions={
          <ActionButton type="button" onClick={start}>
            <HiMiniPlus className="h-4 w-4" aria-hidden="true" /> Add secret
          </ActionButton>
        }
      />
      <section className="relative overflow-hidden rounded-3xl bg-gradient-to-br from-brand-dark via-[#40477f] to-brand-blue p-6 text-white shadow-lg sm:p-9">
        <div className="pointer-events-none absolute -right-16 -top-20 h-64 w-64 rounded-full bg-white/10 blur-3xl" />
        <div className="relative flex flex-col gap-8 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-2xl space-y-4">
            <div className="flex items-center gap-2">
              <Badge tone="info">Native vault</Badge>
              <span className="text-xs text-white/60">Private by default</span>
            </div>
            <h2 className="text-3xl font-semibold tracking-tight sm:text-4xl">
              Credentials with a clear boundary.
            </h2>
            <p className="max-w-xl text-sm leading-6 text-white/75">
              Guard stores values in the operating system secure store. Agents
              receive a bounded sink only after review, so values stay out of
              prompts, logs, and command arguments.
            </p>
            <button
              type="button"
              onClick={start}
              className="inline-flex min-h-11 items-center gap-2 rounded-xl bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-white/90"
            >
              <HiMiniSparkles className="h-4 w-4" aria-hidden="true" /> Set up
              your first secret
            </button>
          </div>
          <div className="flex max-w-sm items-center gap-3 rounded-2xl border border-white/20 bg-white/10 px-4 py-3">
            <HiMiniLockClosed className="h-6 w-6 shrink-0" aria-hidden="true" />
            <div>
              <p className="font-semibold">Secure store checked on save</p>
              <p className="text-xs text-white/65">
                Guard verifies native-store availability when it saves a value.
              </p>
            </div>
            <Badge>Local</Badge>
          </div>
        </div>
      </section>
      <div className="grid gap-6 xl:grid-cols-[1.1fr_0.9fr]">
        <section className="rounded-2xl border border-brand-dark/10 bg-white p-6 shadow-sm sm:p-7">
          <div className="mb-5 flex items-start justify-between">
            <div>
              <SectionLabel>How it works</SectionLabel>
              <h2 className="mt-2 text-xl font-semibold text-brand-dark">
                A safer path for every integration
              </h2>
            </div>
            <HiMiniShieldCheck
              className="h-7 w-7 text-brand-blue"
              aria-hidden="true"
            />
          </div>
          <div className="grid gap-4 sm:grid-cols-3">
            {[
              ["01", "Name a reference", "Choose a stable name."],
              ["02", "Save once", "Guard writes it to the secure store."],
              ["03", "Review delivery", "Agents use an approved sink."],
            ].map(([number, title, text]) => (
              <div key={number} className="rounded-xl bg-surface-1 p-4">
                <span className="font-mono text-xs font-semibold text-brand-blue">
                  {number}
                </span>
                <p className="mt-3 text-sm font-semibold text-brand-dark">
                  {title}
                </p>
                <p className="mt-1 text-xs leading-5 text-slate-500">{text}</p>
              </div>
            ))}
          </div>
        </section>
        <section className="rounded-2xl border border-brand-dark/10 bg-surface-1 p-6 sm:p-7">
          <SectionLabel>Provider connections</SectionLabel>
          <h2 className="mt-2 text-xl font-semibold text-brand-dark">
            Bring your vault later
          </h2>
          <p className="mt-1 text-sm leading-6 text-slate-500">
            External providers will appear here after a local administrator
            enables a reviewed connection.
          </p>
          <div className="mt-6 flex items-center gap-3 rounded-xl border border-brand-dark/10 bg-white p-4">
            <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-brand-attention-bg text-brand-attention">
              <HiMiniCloud className="h-5 w-5" aria-hidden="true" />
            </span>
            <div>
              <p className="font-semibold text-brand-dark">
                External providers
              </p>
              <p className="text-xs text-slate-500">
                Opt-in, typed, bounded, and unavailable by default.
              </p>
            </div>
          </div>
        </section>
      </div>
      <section className="rounded-2xl border border-brand-dark/10 bg-white p-6 shadow-sm sm:p-7">
        <div className="mb-5 flex items-end justify-between">
          <div>
            <SectionLabel>References</SectionLabel>
            <h2 className="mt-2 text-xl font-semibold text-brand-dark">
              Saved secret references
            </h2>
            <p className="mt-1 text-sm text-slate-500">
              Only safe metadata appears here. Secret values never enter this
              dashboard.
            </p>
            {storageError ? (
              <p className="mt-3 text-xs text-red-700" role="alert">
                Guard could not update the saved references. Try again.
              </p>
            ) : null}
          </div>
          <Badge>
            {references.length ? `${references.length} saved` : "No references"}
          </Badge>
        </div>
        {references.length ? (
          <div className="grid gap-3 md:grid-cols-2">
            {references.map((item) => (
              <div
                key={item.id}
                className="flex items-center gap-3 rounded-xl border border-brand-dark/10 p-4"
              >
                <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-emerald-50 text-emerald-700">
                  <HiMiniLockClosed className="h-5 w-5" aria-hidden="true" />
                </span>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-sm font-semibold text-brand-dark">
                    {item.name}
                  </p>
                  <p className="text-xs text-slate-500">
                    {item.scope} · {item.field} · native
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => remove(item.id)}
                  className="rounded-lg p-2 text-slate-400 hover:bg-red-50 hover:text-red-600"
                  aria-label={`Remove ${item.name}`}
                >
                  <HiMiniTrash className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>
        ) : (
          <div className="flex flex-col items-center gap-3 rounded-xl border border-dashed border-brand-dark/15 px-6 py-12 text-center">
            <HiMiniLockClosed
              className="h-8 w-8 text-slate-400"
              aria-hidden="true"
            />
            <p className="font-semibold text-brand-dark">
              Your vault is ready for its first reference
            </p>
            <p className="max-w-lg text-sm leading-6 text-slate-500">
              Add a secret to get a copy-ready setup command. Only reference
              metadata appears here.
            </p>
            <button
              type="button"
              onClick={start}
              className="mt-2 inline-flex min-h-10 items-center gap-2 rounded-lg bg-brand-dark px-4 py-2 text-sm font-semibold text-white hover:bg-brand-blue"
            >
              <HiMiniPlus className="h-4 w-4" aria-hidden="true" /> Add your
              first secret
            </button>
          </div>
        )}
      </section>
      {open ? (
        <div
          className="fixed inset-0 z-50 flex items-end justify-center bg-brand-dark/50 p-4 backdrop-blur-sm sm:items-center"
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
            className="w-full max-w-xl rounded-2xl bg-white p-6 shadow-2xl sm:p-8"
          >
            <div className="flex items-start justify-between">
              <div>
                <p className="text-xs font-semibold uppercase tracking-[0.18em] text-brand-blue">
                  Native vault
                </p>
                <h2
                  id="vault-dialog-title"
                  className="mt-2 text-2xl font-semibold text-brand-dark"
                >
                  Add a secret reference
                </h2>
                <p className="mt-2 text-sm leading-6 text-slate-500">
                  Save the value through Guard's existing CLI, then confirm
                  here. The browser never holds it.
                </p>
              </div>
              <button
                type="button"
                onClick={closeDialog}
                className="rounded-lg p-2 text-slate-400 hover:bg-slate-100"
                aria-label="Close dialog"
              >
                <HiMiniXMark className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>
            {saved ? (
              <div
                className="mt-6 rounded-xl border border-emerald-200 bg-emerald-50 p-4"
                role="status"
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-emerald-800">
                  <HiMiniCheck className="h-5 w-5" aria-hidden="true" /> Secret
                  reference saved
                </div>
                <p className="mt-1 text-sm text-emerald-700">
                  Only this label is remembered. The value remains in the native
                  secure store.
                </p>
                <button
                  type="button"
                  onClick={closeDialog}
                  className="mt-4 rounded-lg bg-emerald-700 px-4 py-2 text-sm font-semibold text-white"
                >
                  Done
                </button>
              </div>
            ) : (
              <>
                <div className="mt-6 grid gap-4 sm:grid-cols-2">
                  <label className="text-sm font-medium text-brand-dark">
                    Reference name
                    <input
                      autoFocus
                      value={name}
                      onChange={(event) => setName(event.target.value)}
                      placeholder="github-token"
                      className="mt-2 w-full rounded-xl border border-slate-200 px-3 py-2.5 text-sm"
                    />
                  </label>
                  <label className="text-sm font-medium text-brand-dark">
                    Scope
                    <input
                      value={scope}
                      onChange={(event) => setScope(event.target.value)}
                      placeholder="my-project"
                      className="mt-2 w-full rounded-xl border border-slate-200 px-3 py-2.5 text-sm"
                    />
                  </label>
                </div>
                <label className="mt-4 block text-sm font-medium text-brand-dark">
                  Field
                  <input
                    value={field}
                    onChange={(event) => setField(event.target.value)}
                    placeholder="value"
                    className="mt-2 w-full rounded-xl border border-slate-200 px-3 py-2.5 text-sm"
                  />
                </label>
                <div className="mt-5 rounded-xl bg-surface-1 p-4">
                  <div className="flex items-start gap-2">
                    <HiMiniInformationCircle
                      className="h-4 w-4 shrink-0 text-brand-blue"
                      aria-hidden="true"
                    />
                    <p className="text-xs leading-5 text-slate-600">
                      Run this in a terminal. Guard prompts for the value
                      without echoing it, and it is never sent to the dashboard.
                    </p>
                  </div>
                  <code className="mt-3 block overflow-x-auto rounded-lg border border-brand-dark/10 bg-white p-3 font-mono text-[11px] leading-5 text-brand-dark">
                    {command}
                  </code>
                  <button
                    type="button"
                    onClick={async () => {
                      setCopyError(false);
                      try {
                        if (!navigator.clipboard) throw new Error("unavailable");
                        await navigator.clipboard.writeText(command);
                        setCopied(true);
                      } catch {
                        setCopyError(true);
                      }
                    }}
                    disabled={!validDraft}
                    className="mt-3 inline-flex min-h-10 items-center gap-2 rounded-lg border border-brand-dark/15 px-3 py-2 text-sm font-semibold text-brand-dark disabled:opacity-50"
                  >
                    <HiMiniClipboardDocument
                      className="h-4 w-4"
                      aria-hidden="true"
                    />
                    {copied ? "Copied" : "Copy command"}
                  </button>
                  {copyError ? (
                    <p className="mt-2 text-xs text-red-700" role="alert">
                      Copy is unavailable. Select the command above and copy it manually.
                    </p>
                  ) : null}
                </div>
                {draft.name && !validDraft ? (
                  <p className="mt-3 text-xs text-red-700" role="alert">
                    Use letters, numbers, periods, underscores, or hyphens. Each segment must be 63 bytes or fewer. Name and field cannot be “latest”.
                  </p>
                ) : null}
                {storageError ? (
                  <p className="mt-3 text-xs text-red-700" role="alert">
                    Guard could not save this metadata. Check browser storage and try again.
                  </p>
                ) : null}
                <div className="mt-6 flex justify-end gap-3">
                  <button
                    type="button"
                    onClick={closeDialog}
                    className="min-h-10 rounded-lg px-4 py-2 text-sm font-semibold text-slate-600"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={saveReference}
                    disabled={!validDraft}
                    className="min-h-10 rounded-lg bg-brand-dark px-4 py-2 text-sm font-semibold text-white disabled:opacity-50"
                  >
                    I saved it
                  </button>
                </div>
              </>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
