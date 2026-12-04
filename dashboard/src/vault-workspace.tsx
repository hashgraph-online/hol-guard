import { useCallback, useEffect, useRef, useState } from "react";
import {
  HiMiniArrowTopRightOnSquare,
  HiMiniArrowUpTray,
  HiMiniCheckCircle,
  HiMiniCloud,
  HiMiniInformationCircle,
  HiMiniKey,
  HiMiniPlus,
  HiMiniShieldCheck,
  HiMiniXMark,
} from "react-icons/hi2";
import { ActionButton, Badge } from "./approval-center-primitives";
import { BrandHero, BrandHeroBadge, BrandHeroFacts } from "./brand-hero";
import {
  deleteVaultReference,
  fetchVaultReferences,
  VaultApiError,
  verifyVaultReference,
} from "./vault/api";
import { EnvImportDialog } from "./vault/env-import-dialog";
import { ManualReferenceDialog } from "./vault/manual-reference-dialog";
import { VaultReferencesSection } from "./vault/references-section";
import { SecurityBoundaryFigure } from "./vault/security-boundary-figure";
import {
  backendDisplayName,
  type VaultBackendId,
  type VaultReferenceRecord,
  type VaultVerifyState,
} from "./vault/types";
import { WorkspacePageHeader } from "./workspace-page-header";

type VaultWorkspaceProps = { onNavigate: (pathname: string) => void };

export function VaultWorkspace({ onNavigate }: VaultWorkspaceProps) {
  const [references, setReferences] = useState<VaultReferenceRecord[]>([]);
  const [backend, setBackend] = useState<VaultBackendId>("unavailable");
  const [backendAvailable, setBackendAvailable] = useState<boolean | null>(
    null,
  );
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [manualOpen, setManualOpen] = useState(false);
  const [verifyStates, setVerifyStates] = useState<
    Record<string, VaultVerifyState | "checking">
  >({});
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const importTriggerRef = useRef<HTMLButtonElement | null>(null);
  const openerRef = useRef<HTMLElement | null>(null);

  const refresh = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setLoadError(null);
    try {
      const data = await fetchVaultReferences(signal);
      setReferences(data.references);
      setBackend(data.backend);
      setBackendAvailable(data.backend_available);
    } catch (error) {
      if (signal?.aborted) return;
      setBackendAvailable(null);
      setLoadError(
        error instanceof VaultApiError
          ? error.message
          : "Vault status is unavailable. Check that your local Guard daemon is running.",
      );
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal);
    return () => controller.abort();
  }, [refresh]);

  const openImport = () => {
    openerRef.current = document.activeElement as HTMLElement | null;
    setImportOpen(true);
  };

  const openManual = () => {
    openerRef.current = document.activeElement as HTMLElement | null;
    setManualOpen(true);
  };

  const restoreFocus = () => {
    const opener = openerRef.current;
    if (opener?.isConnected) {
      opener.focus();
    } else {
      importTriggerRef.current?.focus();
    }
  };

  const handleVerify = async (item: VaultReferenceRecord) => {
    setActionError(null);
    setVerifyStates((prev) => ({ ...prev, [item.id]: "checking" }));
    try {
      const answer = await verifyVaultReference(item.reference);
      setVerifyStates((prev) => ({ ...prev, [item.id]: answer.state }));
    } catch (error) {
      setVerifyStates((prev) => ({ ...prev, [item.id]: "unavailable" }));
      setActionError(
        error instanceof VaultApiError
          ? error.message
          : "Guard could not verify this entry in your OS keychain.",
      );
    }
  };

  const handleDelete = async (item: VaultReferenceRecord) => {
    setActionError(null);
    setDeletingId(item.id);
    try {
      const answer = await deleteVaultReference(item.reference);
      setReferences(answer.references);
      setVerifyStates((prev) => {
        const next = { ...prev };
        delete next[item.id];
        return next;
      });
    } catch (error) {
      setActionError(
        error instanceof VaultApiError
          ? error.message
          : "Guard could not remove this secret from your OS keychain.",
      );
    } finally {
      setDeletingId(null);
    }
  };

  const storeName = backendDisplayName(backend);

  return (
    <div className="min-w-0 space-y-8 pb-12">
      <WorkspacePageHeader
        title="Vault"
        description="Import .env files or individual API keys into your computer's keychain so agents work with a guard-secret:// name instead of the key itself."
        actions={
          <div className="flex flex-wrap gap-2.5">
            <ActionButton
              ref={importTriggerRef}
              type="button"
              onClick={openImport}
            >
              <HiMiniArrowUpTray className="h-4 w-4" aria-hidden="true" />
              Import .env file
            </ActionButton>
            <button
              type="button"
              onClick={openManual}
              className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-surface-1 focus:outline-none focus:ring-2 focus:ring-brand-blue/40 focus:ring-offset-2"
            >
              <HiMiniPlus className="h-4 w-4" aria-hidden="true" />
              Add via terminal
            </button>
          </div>
        }
      />

      <BrandHero
        tone={references.length > 0 ? "clear" : "setup"}
        liveLabel={
          backendAvailable === true
            ? `${storeName} ready`
            : "Local secure store"
        }
        compact
        markOnSmall="inline"
        ariaLabel="Vault setup"
      >
        <BrandHeroBadge tone={references.length > 0 ? "clear" : "setup"}>
          Native vault · private by default
        </BrandHeroBadge>
        <h2 className="max-w-2xl text-balance text-3xl font-semibold tracking-tight sm:text-4xl">
          Keep API keys where your agents can&apos;t read them.
        </h2>
        <p className="max-w-2xl text-sm leading-6 text-white/80 sm:text-base">
          Coding agents can open <code className="font-mono">.env</code> files,
          read pasted chat messages, and see command arguments. Import your{" "}
          <code className="font-mono">.env</code> file into {storeName} in one
          guided local step so every key stays sealed on your device.
        </p>
        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            onClick={openImport}
            className="inline-flex min-h-11 items-center gap-2 rounded-lg bg-white px-4 py-2.5 text-sm font-semibold text-brand-dark hover:bg-white/90 focus:outline-none focus:ring-2 focus:ring-white/70"
          >
            <HiMiniArrowUpTray className="h-4 w-4" aria-hidden="true" />
            Import .env file
          </button>
          <button
            type="button"
            onClick={openManual}
            className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-white/25 px-4 py-2.5 text-sm font-semibold text-white hover:bg-white/10"
          >
            <HiMiniKey className="h-4 w-4" aria-hidden="true" />
            Add single secret
          </button>
        </div>
        <BrandHeroFacts
          facts={[
            `${references.length} saved reference${references.length === 1 ? "" : "s"}`,
            `Stored in ${storeName}`,
            "Values never shown on this page",
          ]}
        />
      </BrandHero>

      <VaultReferencesSection
        references={references}
        backend={backend}
        loading={loading}
        loadError={loadError}
        actionError={actionError}
        verifyStates={verifyStates}
        deletingId={deletingId}
        onRefresh={() => void refresh()}
        onOpenImport={openImport}
        onOpenManual={openManual}
        onVerify={(item) => void handleVerify(item)}
        onDelete={(item) => void handleDelete(item)}
      />

      <SecurityBoundaryFigure
        backend={backend}
        backendAvailable={backendAvailable}
      />

      <section
        aria-labelledby="vault-why-title"
        className="rounded-2xl border border-brand-dark/10 bg-white p-5 sm:p-7"
      >
        <h2
          id="vault-why-title"
          className="max-w-2xl text-balance text-2xl font-semibold tracking-tight text-brand-dark"
        >
          Why set it up: a key an agent can read is a key it can leak.
        </h2>
        <p className="mt-2 max-w-[68ch] text-sm leading-6 text-brand-dark/75">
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
                  className="flex gap-3 text-sm leading-6 text-brand-dark/75"
                >
                  <HiMiniXMark
                    className="mt-1 h-4 w-4 shrink-0 text-brand-dark/45"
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
                "Keys live in macOS Keychain, Windows Credential Manager, or Linux Secret Service inside an AES-256-GCM envelope.",
                "Import a .env file locally over 127.0.0.1 — or pipe single values from your terminal — with zero values shown or persisted in the browser.",
                "Projects and agents refer to keys by their guard-secret:// name, which never contains the value.",
              ].map((text) => (
                <li
                  key={text}
                  className="flex gap-3 text-sm leading-6 text-brand-dark/75"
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
        <div className="mt-6 flex items-start gap-3 rounded-xl bg-surface-1 p-4 text-sm leading-6 text-brand-dark/80">
          <HiMiniInformationCircle
            className="mt-0.5 h-5 w-5 shrink-0 text-brand-attention"
            aria-hidden="true"
          />
          <p>
            <span className="font-semibold text-brand-dark">
              Available now:
            </span>{" "}
            importing <code className="font-mono">.env</code> files locally,
            saving, verifying, replacing, and deleting keys in your OS keychain.{" "}
            <span className="font-semibold text-brand-dark">Coming next:</span>{" "}
            running a command with a saved key filled in after you approve it,
            so the agent gets the result but never the key.
          </p>
        </div>
      </section>

      <section
        aria-labelledby="vault-providers-title"
        className="overflow-hidden rounded-2xl border border-brand-dark/10 bg-white"
      >
        <div className="flex flex-col gap-4 border-b border-brand-dark/10 p-5 sm:flex-row sm:items-end sm:justify-between sm:p-7">
          <div>
            <h2
              id="vault-providers-title"
              className="text-2xl font-semibold tracking-tight text-brand-dark"
            >
              Provider connections
            </h2>
            <p className="mt-2 max-w-[68ch] text-sm leading-6 text-brand-dark/75">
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
            <HiMiniArrowTopRightOnSquare
              className="h-4 w-4 opacity-60"
              aria-hidden="true"
            />
          </button>
        </div>
        <div className="divide-y divide-brand-dark/10 md:grid md:grid-cols-2 md:divide-x md:divide-y-0">
          <article className="p-5 sm:p-7">
            <div className="flex items-start justify-between gap-4">
              <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-surface-1 text-brand-blue">
                <HiMiniCloud className="h-5 w-5" aria-hidden="true" />
              </span>
              <Badge tone="warning">Not yet available</Badge>
            </div>
            <h3 className="mt-4 text-base font-semibold text-brand-dark">
              External vault providers
            </h3>
            <p className="mt-1.5 text-sm leading-6 text-brand-dark/75">
              Browse provider contributions and review their declared scope,
              connection model, and bounded read capability.
            </p>
            <button
              type="button"
              onClick={() => onNavigate("/extensions/integrations")}
              className="mt-4 inline-flex min-h-10 items-center gap-2 rounded-lg px-2 text-sm font-semibold text-brand-blue hover:bg-surface-1 hover:text-brand-dark"
            >
              Open provider catalog
              <HiMiniArrowTopRightOnSquare
                className="h-4 w-4 opacity-60"
                aria-hidden="true"
              />
            </button>
          </article>
          <article className="p-5 sm:p-7">
            <div className="flex items-start justify-between gap-4">
              <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-surface-1 text-brand-blue">
                <HiMiniShieldCheck className="h-5 w-5" aria-hidden="true" />
              </span>
              <Badge>Contribution guide</Badge>
            </div>
            <h3 className="mt-4 text-base font-semibold text-brand-dark">
              Build an integration
            </h3>
            <p className="mt-1.5 text-sm leading-6 text-brand-dark/75">
              Provider authors can ship a typed manifest, synthetic conformance
              fixture, and setup guide without handling agent prompts.
            </p>
            <p className="mt-4 text-xs font-semibold text-brand-dark/55">
              Disabled by default · resident delivery only
            </p>
          </article>
        </div>
      </section>

      <EnvImportDialog
        open={importOpen}
        backend={backend}
        existingReferences={references}
        onClose={() => {
          setImportOpen(false);
          restoreFocus();
        }}
        onImported={(next) => setReferences(next)}
      />

      <ManualReferenceDialog
        open={manualOpen}
        onClose={() => {
          setManualOpen(false);
          restoreFocus();
        }}
        onRegistered={(next) => setReferences(next)}
      />
    </div>
  );
}
