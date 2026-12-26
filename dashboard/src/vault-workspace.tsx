import { useCallback, useEffect, useRef, useState } from "react";
import {
  HiMiniArrowUpTray,
  HiMiniKey,
} from "react-icons/hi2";
import {
  deleteVaultReference,
  fetchVaultReferences,
  updateVaultReferencePolicy,
  VaultApiError,
  verifyVaultReference,
} from "./vault/api";
import { EnvImportDialog } from "./vault/env-import-dialog";
import { ManualReferenceDialog } from "./vault/manual-reference-dialog";
import { VaultReferencesSection } from "./vault/references-section";
import { VaultEducation } from "./vault/vault-education";
import { BrandHero, BrandHeroBadge, BrandHeroFacts } from "./brand-hero";
import {
  backendDisplayName,
  type VaultBackendId,
  type VaultReferenceRecord,
  type VaultVerifyState,
} from "./vault/types";
import { useGuardAwayNoticeShown, useGuardReturnCount } from "./guard-away-context";
import { createAnswerOrder } from "./use-automatic-retry";
import { keepLoading } from "./use-panel-load";
import { WorkspacePageHeader } from "./workspace-page-header";

type VaultWorkspaceProps = { onNavigate: (pathname: string) => void };

export function VaultWorkspace({ onNavigate: _onNavigate }: VaultWorkspaceProps) {
  const [references, setReferences] = useState<VaultReferenceRecord[]>([]);
  const [backend, setBackend] = useState<VaultBackendId>("unavailable");
  const [backendAvailable, setBackendAvailable] = useState<boolean | null>(
    null,
  );
  const guardReturns = useGuardReturnCount();
  const guardAwayNoticeShown = useGuardAwayNoticeShown();
  const answerOrderRef = useRef(createAnswerOrder());
  const [reloads, setReloads] = useState(0);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [manualOpen, setManualOpen] = useState(false);
  const [verifyStates, setVerifyStates] = useState<
    Record<string, VaultVerifyState | "checking">
  >({});
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [savingPolicyId, setSavingPolicyId] = useState<string | null>(null);

  const importTriggerRef = useRef<HTMLButtonElement | null>(null);
  const openerRef = useRef<HTMLElement | null>(null);

  // A change brings its own list back, so a read that began before it is dropped.
  const applyChange = useCallback((next: VaultReferenceRecord[]) => {
    answerOrderRef.current.begin()();
    setReferences(next);
  }, []);

  const refresh = useCallback(() => {
    setLoading(true);
    setReloads((value) => value + 1);
  }, []);

  // Reads until Guard answers, and again when Guard is back after an outage.
  useEffect(() => keepLoading({
    load: fetchVaultReferences,
    order: answerOrderRef.current,
    onLoaded: (data) => {
      setReferences(data.references);
      setBackend(data.backend);
      setBackendAvailable(data.backend_available);
      setLoading(false);
    },
    onFailing: (reason) => {
      setLoadError(reason);
      if (reason === null) return;
      setBackendAvailable(null);
      setLoading(false);
    },
  }), [guardReturns, reloads]);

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
      applyChange(answer.references);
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

  const handleUpdatePolicy = async (
    item: VaultReferenceRecord,
    allowedHosts: string[],
    allowDirectEnv: boolean,
  ): Promise<boolean> => {
    setActionError(null);
    setSavingPolicyId(item.id);
    try {
      const answer = await updateVaultReferencePolicy(
        item.reference,
        allowedHosts,
        allowDirectEnv,
      );
      applyChange(answer.references);
      return true;
    } catch (error) {
      setActionError(
        error instanceof VaultApiError
          ? error.message
          : "Guard could not save the allowed egress hosts for this secret.",
      );
      return false;
    } finally {
      setSavingPolicyId(null);
    }
  };

  const storeName = backendDisplayName(backend);

  return (
    <div className="min-w-0 space-y-8 pb-12">
      <WorkspacePageHeader
        title="Vault"
        description="Seal API keys into your computer's keychain. Agents work with value-free references, never the keys."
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
          <code className="font-mono">.env</code> file into {storeName} so every
          key stays sealed on your device.
        </p>
        <div className="flex flex-wrap gap-3">
          <button
            ref={importTriggerRef}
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
            `Stored in ${storeName}`,
            "Values never shown on this page",
          ]}
        />
      </BrandHero>

      <VaultReferencesSection
        references={references}
        backend={backend}
        loading={loading}
        loadError={guardAwayNoticeShown || loadError === null ? null : `${loadError} This page keeps trying on its own.`}
        actionError={actionError}
        verifyStates={verifyStates}
        deletingId={deletingId}
        savingPolicyId={savingPolicyId}
        onRefresh={refresh}
        onOpenImport={openImport}
        onVerify={(item) => void handleVerify(item)}
        onDelete={(item) => void handleDelete(item)}
        onUpdatePolicy={handleUpdatePolicy}
      />

      <VaultEducation backend={backend} backendAvailable={backendAvailable} />

      <EnvImportDialog
        open={importOpen}
        backend={backend}
        existingReferences={references}
        onClose={() => {
          setImportOpen(false);
          restoreFocus();
        }}
        onImported={applyChange}
      />

      <ManualReferenceDialog
        open={manualOpen}
        backend={backend}
        existingReferences={references}
        onClose={() => {
          setManualOpen(false);
          restoreFocus();
        }}
        onRegistered={applyChange}
      />
    </div>
  );
}
