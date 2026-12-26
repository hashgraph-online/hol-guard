import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { HiMiniArrowPath, HiMiniCheckCircle, HiMiniChevronDown, HiMiniChevronUp, HiMiniExclamationTriangle, HiMiniInformationCircle, HiMiniNoSymbol } from "react-icons/hi2";
import { ActionButton, Badge, EmptyState, SectionLabel } from "./approval-center-primitives";
import { harnessDisplayName, isWatchOnlyObservation, requestResolutionBlockReason } from "./approval-center-utils";
import { oneTimeRetryWindowMinutes, retryCannotReuseApproval, retryCannotReuseApprovalHint } from "./approval-retry-guidance";
import { GuardRequestResolutionError, guardAwareHref } from "./guard-api";
import { ApprovalPasswordModal } from "./approval-center-review-cards";
import {
  approvalDecisionContractKey,
  approvalDecisionSubjectKey,
  advancedScopeChoicesForRequest,
  buildDecisionPayload,
  normalizeDecisionScope,
  recommendedScopeForAction,
  scopeChoicesForRequest,
  standardScopeChoicesForRequest,
  taskCapabilityExplanation,
} from "./approval-scopes";
import { ApprovalGateRecommendationNotice, approvalGateNeedsSetup } from "./approval-proof-inline";
import { ConsolidatedEvidenceAlert } from "./consolidated-evidence-alert";
import { plainEnglishRequestTitle } from "./evidence/plain-english";
import type { DecisionScope, GuardApprovalGatePublicConfig, GuardApprovalRequest } from "./guard-types";
import { guardActionPresentation } from "./guard-action";
import { buildEvidenceItems, buildTopAlertItems } from "./review-evidence";
import { explainMcpCall } from "./mcp-call/explain-mcp-call";
import { simpleMcpChoiceApplies } from "./mcp-call/mcp-decision-choice";
import { browserAlwaysAllowLabel } from "./mcp-call/browser-card";
import { useLaunchPin } from "./browser-connect/use-launch-pin";
import { ReviewDecisionControls } from "./review-decision-controls";
import { decisionButtonLabels, resolvedActionCopy } from "./review-decision-labels";
import { buildWhatWouldHappen, PrimaryActionCard } from "./review-states";
import { browserGatePromptShown } from "./browser-call/browser-gate-prompt";
import type { ReviewViewModel, ReviewWorkspaceProps } from "./review-workspace";
import { BusinessReviewSummaryPanel } from "./business-review-summary-panel";
import { ApprovalExtensionCoverageCard } from "./approval-extension-coverage-card";
import { ApprovalExtensionRecommendationCard } from "./approval-extension-recommendation-card";
import { RuntimeUpgradeCard } from "./runtime-upgrade-card";
import { useReviewDecisionResolve } from "./use-review-decision-resolve";
import { useBrowserSiteDeny, useTemporaryMcpGrant } from "./use-temporary-mcp-grant";
import { BrowserSiteDenyControls, TemporaryMcpApprovalControls } from "./temporary-mcp-approval-controls";
import { ReviewDecisionSignIn } from "./review-decision-sign-in";
import { ContextReviewPanel } from "./context-assistance/review-panel";
import { ReviewLastTimeCard } from "./review-last-time-card";

const commonScopeValues = new Set<DecisionScope>(["artifact", "workspace"]);

export function ReviewDecisionCard(props: {
  detail: ReviewViewModel | null;
  detailError?: string | null;
  detailLoading?: boolean;
  onRetryDetail?: () => void;
  onResolve: ReviewWorkspaceProps["onResolve"];
  onGoHome: () => void;
  approvalGate: GuardApprovalGatePublicConfig | null;
}) {
  const detail = props.detail;
  const item = detail?.item ?? null;
  const resolutionBlockReason = item ? requestResolutionBlockReason(item) : null;
  const [allowScope, setAllowScope] = useState<DecisionScope>("artifact");
  const [blockScope, setBlockScope] = useState<DecisionScope>("artifact");
  const [showConsequences, setShowConsequences] = useState(false);
  const [showEvidence, setShowEvidence] = useState(false);
  const [extensionDialogActive, setExtensionDialogActive] = useState(false);
  const [rememberExactAction, setRememberExactAction] = useState(false);
  const allowButtonRef = useRef<HTMLButtonElement>(null);
  const availableScopeChoices = useMemo(
    () => (item ? standardScopeChoicesForRequest(item, "allow") : []),
    [item]
  );
  const commonScopeOptions = useMemo(
    () => availableScopeChoices.filter((choice) => commonScopeValues.has(choice.value)),
    [availableScopeChoices]
  );
  const broaderScopeOptions = useMemo(
    () => availableScopeChoices.filter((choice) => !commonScopeValues.has(choice.value)),
    [availableScopeChoices]
  );
  const advancedScopeOptions = useMemo(
    () => (item ? advancedScopeChoicesForRequest(item, "allow") : []),
    [item]
  );
  const blockScopeOptions = useMemo(() => (item ? scopeChoicesForRequest(item, "block") : []), [item]);
  const taskCapabilityCopy = item ? taskCapabilityExplanation(item) : null;
  const watchOnlyObservation = item !== null && isWatchOnlyObservation(item);
  const hasAllowScope = availableScopeChoices.length + advancedScopeOptions.length > 0;
  const canSubmitAllow = hasAllowScope && (item === null || !retryCannotReuseApproval(item) ||
    (allowScope === "artifact" && rememberExactAction && item.exact_action_persistence_eligible === true));
  const decisionContractKey = item ? approvalDecisionContractKey(item) : null;
  const decisionSubjectKey = item ? approvalDecisionSubjectKey(item) : null;
  // A bounded grant rides on the exact-call allow only, never on a remembered or broader scope.
  const grantSuppressed = rememberExactAction || watchOnlyObservation || allowScope !== "artifact";
  const grant = useTemporaryMcpGrant(item, decisionSubjectKey, grantSuppressed);
  // The site grant is filed only when the card names it; otherwise Always saves the exact call.
  const siteAlwaysFields = item && browserAlwaysAllowLabel(item) !== null ? grant.alwaysFields : null;
  const launchPin = useLaunchPin(item, { allowScope, rememberExactAction, onResolve: props.onResolve });
  const siteDeny = useBrowserSiteDeny(item, decisionSubjectKey, blockScope === "artifact" && !watchOnlyObservation);

  useEffect(() => {
    if (item) {
      // The two plain choices are "just this once" and "always allow this call", both on the exact call.
      // A broader recommended scope would leave neither card selected, so it never starts selected here.
      setAllowScope(simpleMcpChoiceApplies(item) ? "artifact" : (recommendedScopeForAction(item, "allow") ?? "artifact"));
      setBlockScope(recommendedScopeForAction(item, "block") ?? "artifact");
      setRememberExactAction(false);
    }
  }, [decisionSubjectKey]);

  useEffect(() => {
    if (!item) return;
    setAllowScope((current) =>
      normalizeDecisionScope(item, "allow", current) ?? recommendedScopeForAction(item, "allow") ?? "artifact"
    );
    setBlockScope((current) =>
      normalizeDecisionScope(item, "block", current) ?? recommendedScopeForAction(item, "block") ?? "artifact"
    );
    if (item.exact_action_persistence_eligible !== true) {
      setRememberExactAction(false);
    }
  }, [decisionContractKey]);

  const {
    approvalGate,
    approvalPassword,
    approvalTotpCode,
    errorMessage,
    freshCodeRequired,
    handleAllow,
    handleApprovalPasswordChange,
    handleApprovalTotpCodeChange,
    handleBlock,
    handleModalCancel,
    handleModalSubmit,
    handleRetryLastAction,
    handleSignInRecheck,
    handleUseCooldownChange,
    pendingAction,
    resolved,
    setResolved,
    signInReason,
    submitting,
    useCooldown,
  } = useReviewDecisionResolve({
    item,
    approvalGate: props.approvalGate,
    onResolve: launchPin.onResolve,
    resolutionBlockReason,
    allowScope,
    blockScope,
    setAllowScope,
    availableScopeChoices,
    blockScopeOptions,
    hasAllowScope,
    canSubmitAllow,
    watchOnlyObservation,
    rememberExactAction: rememberExactAction && siteAlwaysFields === null,
    allowGrantFields: (rememberExactAction && siteAlwaysFields) || grant.fields, blockGrantFields: siteDeny.fields,
    extensionDialogActive,
    decisionContractKey,
    decisionSubjectKey,
  });

  const handleToggleConsequences = useCallback(() => {
    setShowConsequences((visible) => !visible);
  }, []);
  const handleToggleEvidence = useCallback(() => {
    setShowEvidence((visible) => !visible);
  }, []);
  const reviewedRequestId = item?.request_id ?? null;
  const handleExtensionApproved = useCallback(
    (message: string) => {
      if (reviewedRequestId === null) return;
      setResolved({ requestId: reviewedRequestId, action: "allow", persistedExactAction: false, message });
    },
    [reviewedRequestId],
  );

  if (!detail || !item) {
    if (props.detailError) {
      return <section role="alert" className="rounded-xl border border-brand-attention/30 bg-brand-attention/[0.06] p-5">
        <h3 className="text-lg font-semibold text-brand-dark">Request details are unavailable</h3>
        <p className="mt-2 text-sm leading-relaxed text-brand-dark/80">{props.detailError}</p>
        {props.onRetryDetail && <ActionButton className="mt-4" variant="outline" onClick={props.onRetryDetail}>
          Refresh request
        </ActionButton>}
      </section>;
    }
    if (props.detailLoading) {
      return <div aria-busy="true" aria-live="polite" className="p-5 text-sm text-brand-dark/80">
        Loading request details…
      </div>;
    }
    return (
      <EmptyState
        title="Select an action"
        body="Choose an action or Watch-only finding to review."
        tone="teach"
      />
    );
  }

  const nativeDisplayOnly = item.native_business_review_display_only === true;
  const versionBoundScript = item.artifact_type === "native_bash_request";
  const plainTitle = nativeDisplayOnly ? item.artifact_name : plainEnglishRequestTitle(item);
  const mcpCall = nativeDisplayOnly ? null : explainMcpCall(item);
  const harnessName = mcpCall?.requester ?? harnessDisplayName(item.harness);
  const whatWouldHappen = nativeDisplayOnly ? null : buildWhatWouldHappen(item);
  const topAlertItems = nativeDisplayOnly ? [] : buildTopAlertItems(item);
  const evidenceItems = nativeDisplayOnly ? [] : buildEvidenceItems(item);
  const actionPresentation = guardActionPresentation(item.policy_action);
  let sectionLabel = "Paused action";
  let badgeLabel = actionPresentation.label;
  if (nativeDisplayOnly) {
    sectionLabel = "Saved request";
    badgeLabel = "Read-only";
  } else if (watchOnlyObservation) {
    sectionLabel = "Watch-only finding";
    badgeLabel = "Would have stopped";
  }
  const simpleMcp = simpleMcpChoiceApplies(item);
  const {
    persistExactAllow,
    allowLabel: scopeAllowButtonLabel,
    blockLabel: scopeBlockButtonLabel,
  } = decisionButtonLabels({ item, allowScope, blockScope, rememberExactAction, watchOnlyObservation, simpleMcp });
  const resolvedAllowButtonLabel = launchPin.allowLabel ?? grant.allowLabel ?? scopeAllowButtonLabel;
  const resolvedBlockButtonLabel = siteDeny.blockLabel ?? scopeBlockButtonLabel;
  return (
    <div className="min-w-0 space-y-5">
      {resolved && (
        <div
          className={`guard-fade-in flex items-center gap-3 rounded-xl border px-4 py-3 transition-all ${
            resolved.action === "allow"
              ? "border-brand-green/25 bg-brand-green-bg/30"
              : "border-brand-attention/25 bg-brand-attention/[0.04]"
          }`}
          role="status"
          aria-live="polite"
        >
          <HiMiniCheckCircle
            className={`h-5 w-5 shrink-0 ${resolved.action === "allow" ? "text-brand-green" : "text-brand-attention"}`}
            aria-hidden="true"
          />
          <p className={`text-sm font-medium ${resolved.action === "allow" ? "text-brand-green-text" : "text-brand-attention"}`}>
            {resolved.message ?? resolvedActionCopy(item, resolved.action, resolved.persistedExactAction)}
          </p>
        </div>
      )}

      <div className="rounded-xl border border-slate-100 p-4 sm:p-5">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            {!nativeDisplayOnly && <SectionLabel>{sectionLabel}</SectionLabel>}
            <h2 className={`${nativeDisplayOnly ? "" : "mt-2 "}text-lg font-semibold text-brand-dark`}>{plainTitle}</h2>
            {/* An MCP headline already names the app that asked. */}
            {mcpCall === null && (
              <p className="mt-1 text-sm text-muted-foreground">From {harnessName}</p>
            )}
          </div>
          <Badge tone={item.native_business_review_display_only || watchOnlyObservation ? "info" : actionPresentation.tone}>
            {badgeLabel}
          </Badge>
        </div>

        {!nativeDisplayOnly && <PrimaryActionCard item={item} approvalGate={approvalGate} />}
        {nativeDisplayOnly && <BusinessReviewSummaryPanel key={`business-summary:${item.request_id}`} requestId={item.request_id} />}
        {resolved === null && retryCannotReuseApproval(item) && !rememberExactAction ? (
          <p className="mt-4 text-sm leading-6 text-brand-dark">
            {retryCannotReuseApprovalHint(item, harnessName)}
          </p>
        ) : null}
        {/* An MCP card says this itself, next to what the approval covers. */}
        {mcpCall === null && item.scope_restrictions?.includes("provider_account_unverified_once_only") ? (
          <p className="mt-4 text-sm leading-6 text-brand-dark">
            Guard cannot verify this provider account. Approval applies once to this exact call; remembered approvals are unavailable.
          </p>
        ) : null}

        {resolutionBlockReason !== null && (
          <div className="mt-5 rounded-xl border border-brand-attention/30 bg-brand-attention/[0.06] p-4" role="alert">
            <div className="flex items-start gap-3">
              <HiMiniExclamationTriangle
                className="mt-0.5 h-5 w-5 shrink-0 text-brand-attention"
                aria-hidden="true"
              />
              <div>
                <p className="text-sm font-semibold text-brand-attention">
                  {item.native_business_review_display_only ? "Review is not connected yet" : "This decision cannot be overridden"}
                </p>
                <p className="mt-1 text-sm text-brand-dark">{resolutionBlockReason}</p>
                {item.superseded_by_request_id ? (
                  <a className="mt-3 inline-flex min-h-11 items-center font-semibold text-brand-blue underline"
                    href={guardAwareHref(`/requests/${encodeURIComponent(item.superseded_by_request_id)}`)}>
                    Open the fresh review
                  </a>
                ) : null}
              </div>
            </div>
          </div>
        )}

        {topAlertItems.length > 0 && (
          <div className="mt-5 rounded-xl border border-slate-100 bg-slate-50/50 p-4">
            <ConsolidatedEvidenceAlert key={`top-alerts:${item.request_id}`} items={topAlertItems} />
          </div>
        )}

        {whatWouldHappen && (
          <div className="mt-5">
            <button
              type="button"
              onClick={handleToggleConsequences}
              className="flex items-center gap-2 text-sm font-medium text-brand-blue focus:outline-none focus:ring-2 focus:ring-brand-blue/20 rounded-lg px-2 py-1 -ml-2"
              aria-expanded={showConsequences}
            >
              <HiMiniInformationCircle className="h-4 w-4" aria-hidden="true" />
              {watchOnlyObservation ? "What Protected mode would do" : "What would happen without Guard?"}
              {showConsequences ? (
                <HiMiniChevronUp className="h-3 w-3" aria-hidden="true" />
              ) : (
                <HiMiniChevronDown className="h-3 w-3" aria-hidden="true" />
              )}
            </button>
            {showConsequences && (
              <div className="mt-3 rounded-xl border border-slate-200/70 bg-slate-50 p-4">
                <p className="text-sm text-brand-dark">{whatWouldHappen}</p>
              </div>
            )}
          </div>
        )}

        {resolved === null && <RuntimeUpgradeCard key={`runtime-upgrade:${item.request_id}`} requestId={item.request_id} advice={item.runtime_upgrade} />}

        {resolutionBlockReason === null && resolved === null && signInReason === null && !watchOnlyObservation && (
          <ApprovalExtensionRecommendationCard
            key={`extension-recommendation:${item.request_id}`}
            item={item}
            approvalGate={approvalGate}
            allowScope={allowScope}
            persistExactAction={persistExactAllow}
            disabled={!canSubmitAllow || submitting !== null || pendingAction !== null}
            onResolve={props.onResolve}
            onApproved={handleExtensionApproved}
            onDialogActiveChange={setExtensionDialogActive}
          />
        )}

        {resolutionBlockReason === null && resolved === null && !watchOnlyObservation && (
          <ApprovalExtensionCoverageCard
            coverage={item.extension_coverage}
            linkedPatterns={
              item.extension_recommendation?.permissions.map((permission) => ({
                extension_id: permission.extension_id,
                rule_id: permission.rule_id,
              })) ?? []
            }
          />
        )}

        {resolutionBlockReason === null && resolved === null && (
          <ReviewDecisionControls
            simpleMcp={simpleMcp} alwaysAllowLabel={browserAlwaysAllowLabel(item)} pin={launchPin.choice}
            commonScopeOptions={commonScopeOptions}
            broaderScopeOptions={broaderScopeOptions}
            advancedScopeOptions={advancedScopeOptions}
            blockScopeOptions={blockScopeOptions}
            hasAllowScope={hasAllowScope}
            taskCapabilityCopy={taskCapabilityCopy}
            exactActionPersistenceEligible={item.exact_action_persistence_eligible === true}
            versionBoundScript={versionBoundScript}
            rememberExactAction={rememberExactAction}
            oneTimeRetryBlocked={retryCannotReuseApproval(item)}
            retryWindowMinutes={oneTimeRetryWindowMinutes(item)}
            allowScope={allowScope}
            blockScope={blockScope}
            onAllowScopeChange={setAllowScope}
            onBlockScopeChange={setBlockScope}
            onRememberExactActionChange={setRememberExactAction}
          />
        )}
        {resolutionBlockReason === null && resolved === null && grant.options !== null && !grantSuppressed && (
          <TemporaryMcpApprovalControls options={grant.options} target={grant.target} duration={grant.duration} onTargetChange={grant.setTarget} onDurationChange={grant.setDuration} />
        )}
        {resolutionBlockReason === null && resolved === null && siteDeny.options !== null && <BrowserSiteDenyControls options={siteDeny.options} target={siteDeny.target} duration={siteDeny.duration} onTargetChange={siteDeny.setTarget} onDurationChange={siteDeny.setDuration} />}
        {errorMessage && (
          <div className="guard-fade-in mt-4 rounded-xl border border-brand-purple/25 bg-brand-purple/[0.05] p-4">
            <div className="flex items-start gap-3">
              <HiMiniExclamationTriangle className="mt-0.5 h-4 w-4 shrink-0 text-brand-purple" aria-hidden="true" />
              <div className="flex-1">
                <p className="text-sm text-brand-purple">{errorMessage}</p>
                <button
                  type="button"
                  onClick={handleRetryLastAction}
                  className="mt-2 inline-flex min-h-9 items-center rounded-lg border border-slate-200 bg-white px-3 text-sm font-medium text-brand-dark transition-colors hover:bg-slate-50"
                >
                  Retry
                </button>
              </div>
            </div>
          </div>
        )}

        {resolutionBlockReason === null && resolved === null && signInReason !== null && <ReviewDecisionSignIn requestId={item.request_id} reason={signInReason} onRecheck={handleSignInRecheck} />}
        {resolutionBlockReason === null && resolved === null && signInReason === null && <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2">
          {hasAllowScope && <ActionButton
            ref={allowButtonRef}
            variant="success"
            onClick={handleAllow}
            disabled={!canSubmitAllow || submitting !== null || pendingAction !== null}
          >
            {submitting === "allow" ? (
              <span className="flex items-center gap-2">
                <HiMiniArrowPath className="h-4 w-4 animate-spin" aria-hidden="true" />
                Approving...
              </span>
            ) : (
              <span className="flex items-center gap-2">
                <HiMiniCheckCircle className="h-4 w-4" aria-hidden="true" />
                {resolvedAllowButtonLabel}
              </span>
            )}
          </ActionButton>}
          <ActionButton
            variant="outline"
            onClick={handleBlock}
            disabled={blockScopeOptions.length === 0 || submitting !== null || pendingAction !== null}
          >
            {submitting === "block" ? (
              <span className="flex items-center gap-2">
                <HiMiniArrowPath className="h-4 w-4 animate-spin" aria-hidden="true" />
                Blocking...
              </span>
            ) : (
              <span className="flex items-center gap-2">
                <HiMiniNoSymbol className="h-4 w-4" aria-hidden="true" />
                {resolvedBlockButtonLabel}
              </span>
            )}
          </ActionButton>
        </div>}
        {resolutionBlockReason === null && resolved === null && approvalGateNeedsSetup(approvalGate) && !browserGatePromptShown(item, approvalGate) && (
          <ApprovalGateRecommendationNotice />
        )}
      </div>

      {evidenceItems.length > 0 && (
        <div className="rounded-xl border border-slate-100 p-4 sm:p-5">
          <button
            type="button"
            onClick={handleToggleEvidence}
            className="flex w-full items-center justify-between text-left focus:outline-none focus:ring-2 focus:ring-brand-blue/20 rounded-lg px-2 py-1 -ml-2"
            aria-expanded={showEvidence}
          >
            <SectionLabel>Review details</SectionLabel>
            {showEvidence ? (
              <HiMiniChevronUp className="h-4 w-4 text-slate-400" aria-hidden="true" />
            ) : (
              <HiMiniChevronDown className="h-4 w-4 text-slate-400" aria-hidden="true" />
            )}
          </button>
          {showEvidence && (
            <div className="mt-4">
              <ConsolidatedEvidenceAlert key={`evidence:${item.request_id}`} items={evidenceItems} />
            </div>
          )}
        </div>
      )}

      {mcpCall === null ? (
        <ContextReviewPanel key={`context-review:${item.request_id}:${decisionSubjectKey}`} item={item} />
      ) : (
        // The MCP card answers the question on its own; extra context is there for anyone who wants it.
        <details className="rounded-xl border border-slate-100 px-4 py-3 sm:px-5">
          <summary className="cursor-pointer select-none text-sm font-medium text-brand-dark/80">
            Prepare more context for this decision
          </summary>
          <div className="mt-3">
            <ContextReviewPanel key={`mcp-context-review:${item.request_id}:${decisionSubjectKey}`} item={item} />
          </div>
        </details>
      )}
      <ReviewLastTimeCard detail={detail} />

      {pendingAction !== null && approvalGate !== null && (
        <ApprovalPasswordModal
          gate={approvalGate}
          approvalPassword={approvalPassword}
          approvalTotpCode={approvalTotpCode}
          useCooldown={useCooldown}
          onApprovalPasswordChange={handleApprovalPasswordChange}
          onApprovalTotpCodeChange={handleApprovalTotpCodeChange}
          onUseCooldownChange={handleUseCooldownChange}
          onSubmit={handleModalSubmit}
          busy={submitting !== null}
          requireFreshTotp={freshCodeRequired}
          onCancel={handleModalCancel}
          submitLabel={pendingAction === "allow" ? resolvedAllowButtonLabel : resolvedBlockButtonLabel}
        />
      )}
    </div>
  );
}
