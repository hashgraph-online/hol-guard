import { useMemo, useState } from "react";
import {
  HiMiniArrowPath,
  HiMiniArrowUpTray,
  HiMiniClipboardDocument,
  HiMiniGlobeAlt,
  HiMiniKey,
  HiMiniLockClosed,
  HiMiniMagnifyingGlass,
  HiMiniShieldCheck,
  HiMiniTrash,
} from "react-icons/hi2";
import { Badge } from "../approval-center-primitives";
import { EgressPolicyEditor } from "./egress-policy-editor";
import {
  backendDisplayName,
  type VaultBackendId,
  type VaultReferenceRecord,
  type VaultVerifyState,
} from "./types";

type ReferencesSectionProps = {
  references: ReadonlyArray<VaultReferenceRecord>;
  backend: VaultBackendId;
  loading: boolean;
  loadError: string | null;
  actionError: string | null;
  verifyStates: Record<string, VaultVerifyState | "checking">;
  deletingId: string | null;
  savingPolicyId: string | null;
  onRefresh: () => void;
  onOpenImport: () => void;
  onVerify: (item: VaultReferenceRecord) => void;
  onDelete: (item: VaultReferenceRecord) => void;
  onUpdatePolicy: (
    item: VaultReferenceRecord,
    allowedHosts: string[],
    allowDirectEnv: boolean,
  ) => Promise<boolean>;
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

export function VaultReferencesSection({
  references,
  backend,
  loading,
  loadError,
  actionError,
  verifyStates,
  deletingId,
  savingPolicyId,
  onRefresh,
  onOpenImport,
  onVerify,
  onDelete,
  onUpdatePolicy,
}: ReferencesSectionProps) {
  const [query, setQuery] = useState("");
  const [scopeFilter, setScopeFilter] = useState<string>("all");
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [editingPolicyId, setEditingPolicyId] = useState<string | null>(null);

  const storeName = backendDisplayName(backend);

  const scopes = useMemo(
    () => Array.from(new Set(references.map((item) => item.scope))).sort(),
    [references],
  );

  const filteredReferences = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return references.filter((item) => {
      if (scopeFilter !== "all" && item.scope !== scopeFilter) return false;
      if (!needle) return true;
      return [item.name, item.scope, item.field, item.reference].some((value) =>
        value.toLowerCase().includes(needle),
      );
    });
  }, [query, references, scopeFilter]);

  return (
    <section
      aria-labelledby="vault-references-title"
      className="overflow-hidden rounded-2xl border border-brand-dark/10 bg-white"
    >
      <div className="flex flex-col gap-4 border-b border-brand-dark/10 p-5 sm:flex-row sm:items-end sm:justify-between sm:p-7">
        <div>
          <h2
            id="vault-references-title"
            className="text-2xl font-semibold tracking-tight text-brand-dark"
          >
            Saved secret references
          </h2>
          <p className="mt-2 max-w-[68ch] text-sm leading-6 text-brand-dark/75">
            Each name points to an AES-256-GCM envelope in {storeName}. The
            values themselves never return to this dashboard.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <Badge>
            {references.length ? `${references.length} saved` : "Empty"}
          </Badge>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-50"
          >
            <HiMiniArrowPath
              className={`h-4 w-4 ${loading ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            Refresh
          </button>
        </div>
      </div>

      {loadError ? (
        <div
          role="alert"
          className="border-b border-brand-dark/10 bg-surface-1 px-5 py-3.5 text-sm text-brand-dark sm:px-7"
        >
          {loadError}
        </div>
      ) : null}

      {actionError ? (
        <div
          role="alert"
          className="border-b border-red-200 bg-red-50 px-5 py-3.5 text-sm text-red-800 sm:px-7"
        >
          {actionError}
        </div>
      ) : null}

      {references.length ? (
        <>
          <div className="flex flex-col gap-3 border-b border-brand-dark/10 bg-surface-1/60 p-4 sm:flex-row sm:items-center sm:justify-between sm:px-7">
            <label className="relative block w-full max-w-md">
              <HiMiniMagnifyingGlass
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-brand-dark/45"
                aria-hidden="true"
              />
              <span className="sr-only">Filter references</span>
              <input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Filter by name, scope, or reference"
                className="min-h-11 w-full rounded-lg border border-brand-dark/15 bg-white pl-9 pr-3 text-sm text-brand-dark outline-none placeholder:text-brand-dark/45 focus:border-brand-blue focus:ring-2 focus:ring-brand-blue/25"
              />
            </label>
            {scopes.length > 1 ? (
              <div
                className="flex flex-wrap gap-1.5"
                role="group"
                aria-label="Filter by scope"
              >
                <button
                  type="button"
                  onClick={() => setScopeFilter("all")}
                  className={`min-h-9 rounded-full px-3 text-xs font-semibold ${
                    scopeFilter === "all"
                      ? "bg-brand-blue text-white"
                      : "bg-white text-brand-dark/75 ring-1 ring-brand-dark/15 hover:bg-surface-2"
                  }`}
                >
                  All scopes
                </button>
                {scopes.map((scopeName) => (
                  <button
                    key={scopeName}
                    type="button"
                    onClick={() => setScopeFilter(scopeName)}
                    className={`min-h-9 rounded-full px-3 font-mono text-xs font-semibold ${
                      scopeFilter === scopeName
                        ? "bg-brand-blue text-white"
                        : "bg-white text-brand-dark/75 ring-1 ring-brand-dark/15 hover:bg-surface-2"
                    }`}
                  >
                    {scopeName}
                  </button>
                ))}
              </div>
            ) : null}
          </div>

          <div className="divide-y divide-brand-dark/10">
            {filteredReferences.length ? (
              filteredReferences.map((item) => {
                const verifyState = verifyStates[item.id];
                const confirmingDelete = confirmDeleteId === item.id;
                return (
                  <div
                    key={item.id}
                    className="flex flex-col gap-3 px-5 py-4 sm:px-7 lg:flex-row lg:items-center"
                  >
                    <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-surface-1 text-brand-blue">
                      <HiMiniLockClosed
                        className="h-5 w-5"
                        aria-hidden="true"
                      />
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <p className="truncate font-mono text-sm font-semibold text-brand-dark">
                          {item.name}
                        </p>
                        <Badge tone="default">
                          {item.source === "env-import"
                            ? "Imported from .env"
                            : "Terminal setup"}
                        </Badge>
                        {verifyState === "available" ? (
                          <Badge tone="success">Verified in {storeName}</Badge>
                        ) : verifyState === "missing" ? (
                          <Badge tone="warning">Missing in {storeName}</Badge>
                        ) : verifyState === "unavailable" ? (
                          <Badge tone="destructive">
                            Keychain unavailable
                          </Badge>
                        ) : null}
                      </div>
                      <p className="mt-1 truncate text-xs text-brand-dark/65">
                        {item.scope} · {item.field} · updated{" "}
                        {formatDate(item.updated_at)}
                      </p>
                      <code className="mt-1.5 block max-w-full truncate rounded-md bg-surface-1 px-2 py-1 font-mono text-[11px] text-brand-dark/75">
                        {item.reference}
                      </code>
                      {item.allowed_hosts && item.allowed_hosts.length > 0 ? (
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          <span className="text-[11px] font-medium text-brand-dark/60">
                            Allowed egress:
                          </span>
                          {item.allowed_hosts.map((host) => (
                            <span
                              key={host}
                              className="rounded-full border border-brand-blue/25 bg-brand-blue/[0.05] px-2 py-0.5 font-mono text-[11px] text-brand-dark"
                            >
                              {host}
                            </span>
                          ))}
                        </div>
                      ) : null}
                      {editingPolicyId === item.id ? (
                        <EgressPolicyEditor
                          secretName={item.name}
                          initialHosts={item.allowed_hosts ?? []}
                          initialAllowDirectEnv={Boolean(item.allow_direct_env)}
                          saving={savingPolicyId === item.id}
                          onCancel={() => setEditingPolicyId(null)}
                          onSave={async (nextHosts, allowDirectEnv) => {
                            const ok = await onUpdatePolicy(
                              item,
                              nextHosts,
                              allowDirectEnv,
                            );
                            if (ok) setEditingPolicyId(null);
                          }}
                        />
                      ) : null}
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() =>
                          setEditingPolicyId((cur) =>
                            cur === item.id ? null : item.id,
                          )
                        }
                        className="inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1"
                      >
                        <HiMiniGlobeAlt
                          className="h-4 w-4 text-brand-blue"
                          aria-hidden="true"
                        />
                        Egress
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          try {
                            await navigator.clipboard?.writeText(
                              item.reference,
                            );
                            setCopiedId(item.id);
                            setTimeout(
                              () =>
                                setCopiedId((current) =>
                                  current === item.id ? null : current,
                                ),
                              2_000,
                            );
                          } catch {
                            setCopiedId(null);
                          }
                        }}
                        className="inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1"
                      >
                        <HiMiniClipboardDocument
                          className="h-4 w-4"
                          aria-hidden="true"
                        />
                        {copiedId === item.id ? "Copied" : "Copy ref"}
                      </button>
                      <button
                        type="button"
                        disabled={verifyState === "checking"}
                        onClick={() => onVerify(item)}
                        className="inline-flex min-h-10 items-center gap-1.5 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-50"
                      >
                        <HiMiniShieldCheck
                          className="h-4 w-4 text-brand-blue"
                          aria-hidden="true"
                        />
                        {verifyState === "checking" ? "Checking…" : "Verify"}
                      </button>
                      {confirmingDelete ? (
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={deletingId === item.id}
                            onClick={() => {
                              setConfirmDeleteId(null);
                              onDelete(item);
                            }}
                            className="inline-flex min-h-10 items-center gap-1.5 rounded-lg bg-red-700 px-3 text-xs font-semibold text-white hover:bg-red-800 disabled:opacity-50"
                          >
                            {deletingId === item.id
                              ? "Deleting…"
                              : "Confirm delete"}
                          </button>
                          <button
                            type="button"
                            disabled={deletingId === item.id}
                            onClick={() => setConfirmDeleteId(null)}
                            className="inline-flex min-h-10 items-center rounded-lg px-2.5 text-xs font-semibold text-brand-dark/70 hover:bg-surface-1"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(item.id)}
                          className="inline-flex min-h-10 items-center gap-1.5 rounded-lg px-3 text-xs font-semibold text-brand-dark/65 hover:bg-red-50 hover:text-red-700"
                          aria-label={`Remove ${item.name}`}
                        >
                          <HiMiniTrash className="h-4 w-4" aria-hidden="true" />
                          Delete
                        </button>
                      )}
                    </div>
                  </div>
                );
              })
            ) : (
              <p className="px-5 py-10 text-center text-sm text-brand-dark/65">
                No references match “{query}”.
              </p>
            )}
          </div>
        </>
      ) : (
        <div className="flex flex-col items-start gap-4 p-5 sm:flex-row sm:items-center sm:gap-5 sm:p-8">
          <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-dashed border-brand-dark/25 bg-surface-1 text-brand-blue">
            <HiMiniKey className="h-6 w-6" aria-hidden="true" />
          </div>
          <div className="min-w-0 flex-1">
            <h3 className="text-base font-semibold text-brand-dark">
              No keys in Vault yet.
            </h3>
            <p className="mt-1 max-w-[68ch] text-sm leading-6 text-brand-dark/75">
              Import a project <code className="font-mono">.env</code> file to
              seal its keys into {storeName} in seconds.
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenImport}
            className="inline-flex min-h-11 shrink-0 items-center gap-2 rounded-lg bg-brand-blue px-4 py-2.5 text-sm font-semibold text-white hover:bg-brand-dark"
          >
            <HiMiniArrowUpTray className="h-4 w-4" aria-hidden="true" />
            Import .env file
          </button>
        </div>
      )}
    </section>
  );
}
