import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  canonicalExtensionId,
  DEFAULT_EXTENSION_DETAIL_URL_STATE,
  extensionDetailHref,
  readExtensionDetailUrlState,
  type ExtensionDetailUrlState,
} from "../extension-control-center-model";
import { guardIsUnreachable } from "../home-runtime-error";
import { parseProtectionRoute, localCliHref, addCustomExtensionHref, type ProtectionRoute } from "../local-cli-links";
import { addCustomExtensionPrefillHref, connectorSetupLinkFromSearch } from "./custom-extension-profile";
import { AddCustomExtensionWorkspace, LocalCliDetail, useLocalCliCatalog } from "./local-clis-panel";
import {
  acknowledgeDegradedExtensionControlAuthority,
  applyExtensionMutation,
  ExtensionControlApiError,
  fetchEffectiveExtensionControls,
  previewExtensionMutation,
  recoverExtensionControlAuthority,
  type EffectiveExtensionControls,
  type ExtensionCatalogSummary,
} from "../extension-controls-api";
import { CATALOG_PREPARATION_FAILED, loadCatalogReadModel, type CatalogReadModel } from "../extension-catalog-v2";
import { CatalogExtensionDetail } from "./catalog-extension-detail";
import { CATALOG_PREPARATION_DEGRADED_MESSAGE, PROTECTION_DATA_UNSETTLED_MESSAGE, PROTECTION_SAVE_UNSETTLED_MESSAGE, loadConsistentProtectionData, reusableCatalogModel } from "./consistent-protection-load";
import { buildExtensionMutation, randomToken } from "./extension-mutation";

export { buildExtensionMutation };
import type { GuardRuntimeSnapshot } from "../guard-types";
import { PAGE_READ_LIMIT_MS } from "../page-read";
import { createAnswerOrder } from "../use-automatic-retry";
import { useResolvedApprovalGate } from "../use-resolved-approval-gate";
import { protectionCenterLoadError } from "./copy/protection-copy";
import { ProtectionAuthorityNotice } from "./components/protection-authority-notice";
import { effectiveStatusKey } from "./effective-status-key";
import { ExtensionsOverview } from "./extensions-overview";
import { pushExtensionHistory, replaceExtensionHistory } from "./extension-navigation";
import {
  ExtensionsLoadError,
  RefreshWhileShown,
  ExtensionsLoadingState,
  ExtensionsNotFound,
} from "./protection-workspace-states";
import { deriveProtectionStatus } from "./model/protection-presentation";
import { ReviewModal, type ProtectionPendingChange } from "./protection-change-review";
import { isRetryableProtectionChangeError, isStaleProtectionDataError, protectionChangeErrorMessage } from "./protection-change-error";
type LoadState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; catalog: CatalogReadModel; effective: EffectiveExtensionControls; unsettled: boolean };
type RouteState = { route: ProtectionRoute; detail: ExtensionDetailUrlState };

// Long enough for a transport retry or a busy cache to clear, short enough
// that the review dialog still reads as one save in progress.
const RETRY_PREPARATION_DELAY_MS = 1_200;

const DEFAULT_AUTHORITY_RECOVERY_COMMAND = "hol-guard command controls recover-authority";

export function currentExtensionRouteState(): RouteState {
  return {
    route: parseProtectionRoute(window.location.pathname),
    detail: readExtensionDetailUrlState(window.location.search),
  };
}

export function requiresExtensionRecoveryApproval(error: unknown): boolean {
  return error instanceof ExtensionControlApiError &&
    (error.code === "approval_required" || error.code?.startsWith("approval_gate_") === true);
}

/**
 * Never surface a raw protocol code for authority actions. Every failure gets
 * a plain-language cause and a next step so the operator is never stuck.
 */
export function authorityActionErrorMessage(
  error: unknown,
  recoveryCommand?: string,
  recoveryShell?: "powershell",
): string {
  const command = recoveryCommand ?? DEFAULT_AUTHORITY_RECOVERY_COMMAND;
  const terminalName = recoveryShell === "powershell" ? "PowerShell" : "your terminal";
  if (error instanceof ExtensionControlApiError) {
    if (error.code === "authority_not_recoverable") {
      return `Guard could not start this repair because the protection state changed underneath it. Guard reloaded the latest status. If protection still needs attention, run \`${command}\` in ${terminalName}.`;
    }
    if (error.code === "authority_recovery_failed" || error.code === "authority_recovery_incomplete") {
      return `Guard started the repair but could not verify a fully protected state. Protection stays fail-safe. Try again, or run \`${command}\` in ${terminalName}.`;
    }
    if (error.code === "authority_not_degraded") {
      return "The limited state already changed. Guard reloaded the latest status.";
    }
    if (requiresExtensionRecoveryApproval(error)) {
      return "Guard needs your approval password to continue. Enter it and try again.";
    }
  }
  return error instanceof Error && error.message && !/^authority_|^approval_/.test(error.message)
    ? error.message
    : `Guard could not complete this action. Local protection continues. Try again, or run \`${command}\` in ${terminalName}.`;
}

export function ProtectionCenterWorkspace(props: {
  runtime?: GuardRuntimeSnapshot | null;
  onRefreshRuntime: () => Promise<GuardRuntimeSnapshot | null>;
  onNavigate: (path: string) => void;
}) {
  const [state, setState] = useState<LoadState>({ kind: "loading" });
  const [routeState, setRouteState] = useState<RouteState>(() => currentExtensionRouteState());
  const [pending, setPending] = useState<ProtectionPendingChange | null>(null);
  const [busy, setBusy] = useState(false);
  const [mutationError, setMutationError] = useState<string | null>(null);
  const [recoveryBusy, setRecoveryBusy] = useState(false);
  const [recoveryError, setRecoveryError] = useState<string | null>(null);
  const [recoveryStatus, setRecoveryStatus] = useState<string | null>(null);
  const recoveryCommand = state.kind === "ready" ? state.effective.terminal_commands?.recover_authority : undefined;
  const recoveryShell = state.kind === "ready" ? state.effective.terminal_commands?.shell : undefined;
  const recoveryTerminal = recoveryShell === "powershell" ? "PowerShell" : "your terminal";
  const { resolvedApprovalGate, resolveApprovalGate, refreshApprovalGate } = useResolvedApprovalGate(null);
  const aliasRedirected = useRef<string | null>(null);
  const overviewKeepAlive = useRef(false);
  const loadInFlightRef = useRef<Promise<EffectiveExtensionControls | null> | null>(null);
  const loadStartedAtRef = useRef(0);
  const answerOrderRef = useRef(createAnswerOrder());
  const unsettledRef = useRef(false);
  const catalogRef = useRef<CatalogReadModel | null>(null);
  const refreshInFlightRef = useRef<Promise<void> | null>(null);
  const localClis = useLocalCliCatalog();
  const startLoad = useCallback((): Promise<EffectiveExtensionControls | null> => {
    const mayShow = answerOrderRef.current.begin();
    const startedAt = Date.now();
    loadStartedAtRef.current = startedAt;
    const request = (async (): Promise<EffectiveExtensionControls | null> => {
      // Whatever is on screen stays mounted while a read is in flight: loaded data,
      // so an applied change's confirmation toast survives the reload, and the
      // error card, which runs the automatic retries.
      try {
        const { catalog: fresh, effective, consistent } = await loadConsistentProtectionData(loadCatalogReadModel, fetchEffectiveExtensionControls);
        // A read that hung and was replaced may still answer after the newer one.
        if (!mayShow()) return effective;
        // An unchanged catalog keeps its model (and loaded details); effective state always refreshes.
        const previous = catalogRef.current;
        const catalog = reusableCatalogModel(previous, fresh);
        catalogRef.current = catalog;
        // A pair that never agreed still renders. The daemon refuses a mutation
        // carrying the wrong catalog digest, so the list is shown with a notice
        // rather than withheld behind a retry the user cannot win.
        unsettledRef.current = !consistent;
        setState({ kind: "ready", catalog, effective, unsettled: !consistent });
        return effective;
      } catch (error) {
        // A hung read that was replaced says nothing about the newer one.
        if (loadStartedAtRef.current !== startedAt) return null;
        // A failed refresh after an authority action must not unmount the page
        // (and with it the mapped action error); only an initial load may fall
        // back to the full-page error state.
        setState((current) => (current.kind === "ready" ? current : { kind: "error", message: error instanceof Error ? error.message : "Extensions are unavailable" }));
        return null;
      }
    })();
    loadInFlightRef.current = request;
    void request.then(
      () => { if (loadInFlightRef.current === request) loadInFlightRef.current = null; },
      () => { if (loadInFlightRef.current === request) loadInFlightRef.current = null; },
    );
    return request;
  }, []);
  // Callers share a read already in flight. One that must see state newer
  // than an event it just observed (a refusal on stale grounds) asks for a
  // fresh read: a read that started before that event cannot vouch for it, so
  // it waits that read out and then joins or starts one that began after.
  const load = useCallback(async (options: { fresh?: boolean } = {}): Promise<EffectiveExtensionControls | null> => {
    const inFlight = loadInFlightRef.current;
    if (inFlight === null) return startLoad();
    if (!options.fresh) return inFlight;
    await inFlight;
    return loadInFlightRef.current ?? startLoad();
  }, [startLoad]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => {
    const onPopState = () => {
      const next = currentExtensionRouteState();
      if (next.route.kind === "add-custom") void localClis.discover();
      setRouteState(next);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, [localClis.discover]);
  useEffect(() => {
    if (routeState.route.kind !== "add-custom") return;
    void localClis.discover();
  }, [localClis.discover, routeState.route.kind]);

  const catalogExtensions = useMemo(() => state.kind === "ready" ? state.catalog.extensions : [], [state]);
  const requestedExtensionId = routeState.route.kind === "detail" ? routeState.route.extensionId : null;
  const canonicalSelected = useMemo(() => canonicalExtensionId(catalogExtensions, requestedExtensionId), [catalogExtensions, requestedExtensionId]);
  const selectedExtension = useMemo(() => catalogExtensions.find((item) => item.extension_id === canonicalSelected) ?? null, [catalogExtensions, canonicalSelected]);

  useEffect(() => {
    if (state.kind !== "ready" || routeState.route.kind !== "detail" || !canonicalSelected) return;
    if (routeState.route.extensionId === canonicalSelected) return;
    const key = `${routeState.route.extensionId}->${canonicalSelected}`;
    if (aliasRedirected.current === key) return;
    aliasRedirected.current = key;
    replaceExtensionHistory(extensionDetailHref(canonicalSelected, routeState.detail));
    setRouteState({ route: { kind: "detail", extensionId: canonicalSelected }, detail: routeState.detail });
  }, [canonicalSelected, routeState, state]);

  const openExtension = useCallback((extension: ExtensionCatalogSummary) => {
    pushExtensionHistory(extensionDetailHref(extension.extension_id, DEFAULT_EXTENSION_DETAIL_URL_STATE));
    setRouteState({ route: { kind: "detail", extensionId: extension.extension_id }, detail: DEFAULT_EXTENSION_DETAIL_URL_STATE });
    window.scrollTo({ top: 0, behavior: "auto" });
  }, []);

  const closeExtension = useCallback(() => {
    pushExtensionHistory("/extensions");
    setRouteState({ route: { kind: "overview" }, detail: DEFAULT_EXTENSION_DETAIL_URL_STATE });
    window.scrollTo({ top: 0, behavior: "auto" });
  }, []);
  const updateExtensionDetailState = useCallback((detail: ExtensionDetailUrlState) => {
    if (!canonicalSelected) return;
    pushExtensionHistory(extensionDetailHref(canonicalSelected, detail));
    setRouteState({ route: { kind: "detail", extensionId: canonicalSelected }, detail });
  }, [canonicalSelected]);

  const openLocalCliDetail = useCallback((cliId: string) => {
    pushExtensionHistory(localCliHref(cliId));
    setRouteState({ route: { kind: "local-cli", cliId }, detail: DEFAULT_EXTENSION_DETAIL_URL_STATE });
    window.scrollTo({ top: 0, behavior: "auto" });
  }, []);
  const openAddCustom = useCallback((command?: string) => {
    void localClis.discover();
    pushExtensionHistory(addCustomExtensionPrefillHref(addCustomExtensionHref(), typeof command === "string" ? command : undefined));
    setRouteState({ route: { kind: "add-custom" }, detail: DEFAULT_EXTENSION_DETAIL_URL_STATE });
    window.scrollTo({ top: 0, behavior: "auto" });
  }, [localClis.discover]);
  const handleCustomExtensionAdded = useCallback((cliId: string) => {
    void localClis.load();
    openLocalCliDetail(cliId);
  }, [localClis.load, openLocalCliDetail]);

  const addingCustom = routeState.route.kind === "add-custom";
  const localClisMissing = localClis.data === null && localClis.error !== null;
  // The list on screen refreshes by itself, so an outage needs no browser wording and no step.
  const localClisNotice = localClis.error !== null && guardIsUnreachable(localClis.error)
    ? "Guard is not answering. This list updates on its own when Guard is back."
    : localClis.error;
  const retryLocalClis = useCallback(() => localClis.recover(addingCustom), [addingCustom, localClis.recover]);
  const refreshLocalClis = useCallback(() => localClis.recover(false), [localClis.recover]);
  const retryLoad = useCallback(() => {
    if (Date.now() - loadStartedAtRef.current >= PAGE_READ_LIMIT_MS) loadInFlightRef.current = null;
    // One outage fails both reads, so one card brings both back.
    return Promise.all([load(), localClisMissing ? retryLocalClis() : null]);
  }, [load, localClisMissing, retryLocalClis]);
  const refreshProtection = useCallback((): Promise<void> => {
    if (refreshInFlightRef.current !== null) return refreshInFlightRef.current;
    const request = (async () => {
      const [refreshed] = await Promise.all([load(), props.onRefreshRuntime()]);
      if (refreshed === null) {
        throw new Error("Protection status could not be refreshed.");
      }
    })();
    refreshInFlightRef.current = request;
    void request.then(
      () => { if (refreshInFlightRef.current === request) refreshInFlightRef.current = null; },
      () => { if (refreshInFlightRef.current === request) refreshInFlightRef.current = null; },
    );
    return request;
  }, [load, props.onRefreshRuntime]);
  const handleCancelPending = useCallback(() => {
    if (!busy) setPending(null);
  }, [busy]);

  const requestChange = useCallback((change: ProtectionPendingChange) => {
    setMutationError(null);
    void resolveApprovalGate({ failClosed: true })
      .then(() => setPending(change))
      .catch(() => setMutationError("Guard could not load local approval settings. Check the local connection and try again."));
  }, [resolveApprovalGate]);

  const handleRequestExtensionChange = useCallback((extension: ExtensionCatalogSummary, enabled: boolean) => {
    requestChange({ extension: { extension_id: extension.extension_id, name: extension.name }, enabled });
  }, [requestChange]);

  const confirm = useCallback(async (credentials: { approval_password?: string; approval_totp_code?: string }) => {
    if (state.kind !== "ready" || !pending) return;
    // A split catalog/controls pair builds a payload the daemon is certain to
    // refuse, so the save is held back rather than sent to fail.
    if (state.unsettled) {
      setMutationError(PROTECTION_SAVE_UNSETTLED_MESSAGE);
      return;
    }
    setBusy(true);
    setMutationError(null);
    const submit = async () => {
      const payload = buildExtensionMutation(state, pending);
      Object.assign(payload, credentials);
      payload.session_nonce = randomToken();
      const preview = await previewExtensionMutation(payload);
      if (typeof preview.proof_id !== "string") throw new Error("Guard did not issue a one-use proof for this protection change.");
      payload.proof_id = preview.proof_id;
      await applyExtensionMutation(payload);
    };
    try {
      try {
        await submit();
      } catch (error) {
        if (!isRetryableProtectionChangeError(error)) throw error;
        // Preparation failed before the daemon committed anything, so a second
        // attempt is the same save, not a second change. Each proof is one-use,
        // so this rebuilds the payload rather than replaying the first one.
        await new Promise((resolve) => setTimeout(resolve, RETRY_PREPARATION_DELAY_MS));
        await submit();
      }
      setPending(null);
      await load();
    } catch (error) {
      // A refusal on stale catalog or revision grounds leaves the page holding
      // data the daemon has already moved past. Reload it here, so the sentence
      // the operator reads is true by the time they read it and their next
      // attempt is made against current data. The change itself is never
      // replayed: what they approved was approved against the old catalog.
      if (isStaleProtectionDataError(error)) {
        const reloaded = (await load({ fresh: true })) !== null;
        setMutationError(
          reloaded && unsettledRef.current
            ? PROTECTION_SAVE_UNSETTLED_MESSAGE
            : protectionChangeErrorMessage(error, recoveryCommand, recoveryShell, { reloaded }),
        );
        return;
      }
      setMutationError(protectionChangeErrorMessage(error, recoveryCommand, recoveryShell));
    } finally {
      setBusy(false);
    }
  }, [load, pending, recoveryCommand, recoveryShell, state]);

  const runAuthorityAction = useCallback(async (kind: "repair" | "acknowledge", credentials: { approval_password?: string; approval_totp_code?: string }) => {
    const startHealth = state.kind === "ready" ? state.effective.health : null;
    setRecoveryBusy(true);
    setRecoveryError(null);
    setRecoveryStatus(null);
    try {
      const effective = kind === "acknowledge"
        ? await acknowledgeDegradedExtensionControlAuthority(credentials)
        : await recoverExtensionControlAuthority(credentials);
      if (kind === "acknowledge") {
        if (effective.health !== "degraded-acknowledged") throw new Error("Guard could not confirm the limited state.");
        setRecoveryStatus("The limited state is acknowledged. Guard remains fail-safe until trusted protection can be restored.");
      } else {
        if (effective.health !== "protected") throw new Error("Guard could not verify repaired protection.");
        setRecoveryStatus("Local protection repaired and verified.");
      }
      if (state.kind === "ready") setState({ ...state, effective });
    } catch (error) {
      const fresh = await load();
      const wanted = kind === "acknowledge" ? "degraded-acknowledged" : "protected";
      if (fresh && fresh.health === wanted) {
        setRecoveryError(null);
        setRecoveryStatus(kind === "acknowledge"
          ? "The limited state is acknowledged. Guard remains fail-safe until trusted protection can be restored."
          : "Local protection repaired and verified.");
      } else if (fresh && startHealth !== null && fresh.health !== startHealth) {
        setRecoveryError(null);
        setRecoveryStatus("The protection state changed during the attempt. This page now shows the latest status.");
      } else {
        setRecoveryStatus(null);
        setRecoveryError(authorityActionErrorMessage(
          error,
          recoveryCommand,
          recoveryShell,
        ));
      }
    } finally {
      setRecoveryBusy(false);
    }
  }, [load, state]);

  const handleAuthorityAction = useCallback((
    kind: "repair" | "acknowledge",
    credentials: { approval_password?: string; approval_totp_code?: string },
  ) => {
    void runAuthorityAction(kind, credentials);
  }, [runAuthorityAction]);

  const approvalSettingsError = `Guard could not load the local approval settings yet and keeps trying. You can also run \`${recoveryCommand ?? DEFAULT_AUTHORITY_RECOVERY_COMMAND}\` in ${recoveryTerminal}.`;
  // Runs by itself while the notice is shown, so it stays silent: it reloads the page's
  // data only when something changed, and leaves the result of a repair on screen.
  const handleCheckAgain = useCallback(async (): Promise<void> => {
    if (state.kind !== "ready") return;
    const shown = effectiveStatusKey(state.effective);
    void refreshApprovalGate({ failClosed: true }).then(
      () => setRecoveryError((current) => (current === approvalSettingsError ? null : current)),
      () => undefined,
    );
    const effective = await fetchEffectiveExtensionControls();
    if (effectiveStatusKey(effective) !== shown) await refreshProtection();
  }, [approvalSettingsError, refreshApprovalGate, refreshProtection, state]);

  const handleOpenApprovalSettings = useCallback(() => {
    props.onNavigate("/settings?section=approval&returnTo=extensions");
  }, [props.onNavigate]);

  const authorityNeedsAttention = state.kind === "ready" && state.effective.health !== "protected";
  useEffect(() => {
    if (!authorityNeedsAttention) return;
    void resolveApprovalGate({ failClosed: true }).catch(() => setRecoveryError(approvalSettingsError));
  }, [approvalSettingsError, authorityNeedsAttention, resolveApprovalGate]);

  const showOverview = state.kind === "ready" && routeState.route.kind === "overview";
  if (showOverview) overviewKeepAlive.current = true;
  const keepOverviewMounted = state.kind === "ready" && (showOverview || overviewKeepAlive.current);
  const localCliRoute = routeState.route.kind === "local-cli" ? routeState.route : null;
  const selectedLocalCli = localCliRoute
    ? localClis.data?.items.find((item) => item.cli_id === localCliRoute.cliId) ?? null
    : null;
  const showLocalCli = localCliRoute !== null;
  // Read per route change: the link applies only while this connector's page is the one opened.
  const setupLink = useMemo(
    () => (localCliRoute ? connectorSetupLinkFromSearch(window.location.search) : null),
    [localCliRoute],
  );
  const showDetail = routeState.route.kind === "detail" && selectedExtension !== null;
  const showNotFound = routeState.route.kind === "invalid"
    || (routeState.route.kind === "detail" && selectedExtension === null && state.kind === "ready")
    || (showLocalCli && localClis.data !== null && selectedLocalCli === null);

  const handlePrimaryStatusAction = useCallback(() => {
    requestChange({ globalLockdown: false });
  }, [requestChange]);

  const loadError = state.kind === "error" ? protectionCenterLoadError(state.message) : null;
  const status = state.kind === "ready" ? deriveProtectionStatus(state.effective) : null;
  const healthBroken = state.kind === "ready" && state.effective.health !== "protected";
  const dataUnsettled = state.kind === "ready" && state.unsettled;
  // The daemon could not prepare its verified catalog, so this page is reading
  // the catalog the daemon already holds. Everything on it still works, so the
  // reader gets a notice rather than a page they cannot get past.
  const catalogDegraded = state.kind === "ready" && state.catalog.degraded === CATALOG_PREPARATION_FAILED;

  return (
    <div className="w-full" data-testid="extensions-workspace">
      {state.kind === "loading" ? <ExtensionsLoadingState label="Loading Extensions" /> : null}
      {state.kind === "error" && loadError ? (
        <ExtensionsLoadError
          title={loadError.title}
          detail={loadError.detail}
          reference={loadError.reference}
          onRetry={retryLoad}
        />
      ) : null}
      {state.kind === "ready" && healthBroken ? (
        <ProtectionAuthorityNotice
          effective={state.effective}
          busy={recoveryBusy}
          error={recoveryError}
          status={recoveryStatus}
          approvalGate={resolvedApprovalGate}
          onAction={handleAuthorityAction}
          onCheckAgain={handleCheckAgain}
          onOpenApprovalSettings={handleOpenApprovalSettings}
        />
      ) : null}
      {catalogDegraded ? (
        <p
          role="status"
          data-testid="catalog-preparation-degraded"
          className="mb-3 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-900"
        >
          {CATALOG_PREPARATION_DEGRADED_MESSAGE}
        </p>
      ) : null}
      {dataUnsettled ? (
        <p
          role="status"
          data-testid="protection-data-unsettled"
          className="mb-3 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-900"
        >
          {PROTECTION_DATA_UNSETTLED_MESSAGE}
        </p>
      ) : null}
      {state.kind === "ready" && recoveryStatus && !healthBroken && !showOverview ? (
        <p role="status" className="mb-3 text-sm font-medium text-emerald-800">{recoveryStatus}</p>
      ) : null}
      {keepOverviewMounted && state.kind === "ready" && status ? (
        <ExtensionsOverview
          catalogExtensions={catalogExtensions}
          readModel={state.catalog}
          effective={state.effective}
          localCliItems={localClis.data?.items ?? []}
          seededItems={localClis.data?.seeded_items ?? []}
          hostInventory={localClis.data?.host_inventory}
          localCliError={localClisNotice}
          localCliNotice={localClis.discoveryNotice}
          mutationError={mutationError && !pending ? mutationError : null}
          recoveryStatus={recoveryStatus}
          healthBroken={healthBroken}
          status={status}
          active={showOverview}
          onPrimaryStatusAction={handlePrimaryStatusAction}
          onRefresh={refreshProtection}
          onReloadConnections={localClis.load}
          onOpenExtension={openExtension}
          onOpenLocalCli={openLocalCliDetail}
          onAddCustom={openAddCustom}
        />
      ) : null}
      {(showLocalCli || addingCustom) && localClisMissing && state.kind !== "error" ? (
        <ExtensionsLoadError
          title="Custom extension unavailable"
          detail={localClis.error ?? ""}
          onRetry={retryLocalClis}
        />
      ) : null}
      {localClis.error && localClis.data && !localClis.discovering ? <RefreshWhileShown run={refreshLocalClis} /> : null}
      {showLocalCli && localClis.error && localClis.data ? (
        <p role="alert" className="mb-3 text-sm font-medium text-rose-800">{localClisNotice}</p>
      ) : null}
      {(showLocalCli || routeState.route.kind === "add-custom") && localClis.discoveryNotice && localClis.data ? (
        <p role="status" className="mb-3 rounded-xl border border-brand-blue/20 bg-brand-blue/5 p-3 text-sm text-brand-dark">
          {localClis.discoveryNotice}
        </p>
      ) : null}
      {showLocalCli && !localClis.data && !localClis.error && state.kind === "ready" ? (
        <ExtensionsLoadingState label="Loading custom extension" />
      ) : null}
      {addingCustom && state.kind === "ready" && !localClisMissing ? (
        <AddCustomExtensionWorkspace
          items={localClis.data?.items ?? []}
          revision={localClis.data?.revision ?? 0}
          discovering={localClis.discovering || !localClis.catalogReady}
          onBack={closeExtension}
          onAdded={handleCustomExtensionAdded}
          onConfigured={localClis.discover}
        />
      ) : null}
      {showLocalCli && selectedLocalCli && localClis.data ? (
        <LocalCliDetail
          item={selectedLocalCli}
          revision={localClis.data.revision}
          continuity={localClis.data.cloud}
          nativePublication={localClis.data.native_publication}
          setupLink={setupLink}
          onBack={closeExtension}
          onRefresh={localClis.load}
        />
      ) : null}
      {showDetail && selectedExtension && state.kind === "ready" ? (
        <CatalogExtensionDetail
          readModel={state.catalog}
          summary={selectedExtension}
          effective={state.effective}
          catalogDigest={state.catalog.catalog_digest}
          runtime={props.runtime}
          urlState={routeState.detail}
          onUrlState={updateExtensionDetailState}
          onBack={closeExtension}
          onRefresh={refreshProtection}
          onRequestExtensionChange={handleRequestExtensionChange}
        />
      ) : null}
      {showNotFound ? (
        <ExtensionsNotFound
          title={showLocalCli ? "Custom extension not found" : "Extension not found"}
          detail={showLocalCli
            ? "This link does not match a CLI Guard has seen on this device."
            : "This link does not match an extension in the current Guard catalog."}
          onBack={closeExtension}
        />
      ) : null}
      {pending ? (
        <ReviewModal
          change={pending}
          busy={busy}
          error={mutationError}
          approvalGate={resolvedApprovalGate}
          onCancel={handleCancelPending}
          onConfirm={confirm}
        />
      ) : null}
    </div>
  );
}
