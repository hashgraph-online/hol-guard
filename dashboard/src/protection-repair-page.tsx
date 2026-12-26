import { useCallback, useEffect, useRef, useState } from "react";

import { ApprovalProofModal } from "./approval-proof-modal";
import {
  ExtensionControlApiError,
  fetchEffectiveExtensionControls,
  recoverExtensionControlAuthority,
} from "./extension-controls-api";
import { protectionCenterLoadError } from "./protection-center/copy/protection-copy";
import { ExtensionsLoadError } from "./protection-center/protection-workspace-states";
import { PAGE_READ_LIMIT_MS, readUntilAnswered } from "./page-read";
import { createAnswerOrder, withDeadline } from "./use-automatic-retry";
import { fetchResolvedApprovalGate } from "./use-resolved-approval-gate";
import { fetchSettings } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";

export const PROTECTION_REPAIR_ROUTE = "/protection/repair";

export type ProtectionRepairAction = "repair" | "setup" | "home" | "extensions";

export type ProtectionRepairView = {
  title: string;
  body: string;
  action: ProtectionRepairAction;
  actionLabel: string;
};

const REPAIRABLE_HEALTH = new Set(["tampered", "recovery-required"]);

export function protectionRepairView(health: string, gateReady: boolean): ProtectionRepairView {
  if (health === "protected") {
    return {
      title: "Trusted settings are protected",
      body: "Trusted settings pass their integrity check. Retry the blocked action. If it still fails, open Home to check Guard.",
      action: "home",
      actionLabel: "Back to Home",
    };
  }
  if (REPAIRABLE_HEALTH.has(health)) {
    if (!gateReady) {
      return {
        title: "Trusted protection needs repair",
        body: "Trusted protection settings need repair, and local approval is not set up yet. Set up approval, then return here and press Repair protection.",
        action: "setup",
        actionLabel: "Set up approval",
      };
    }
    return {
      title: "Trusted protection needs repair",
      body: "Trusted protection settings need repair before this action can run. Press Repair protection, approve it, then retry the blocked action.",
      action: "repair",
      actionLabel: "Repair protection",
    };
  }
  return {
    title: "Protection does not need this repair",
    body: "This page rebuilds trusted protection settings after they fail a check. Open Extensions to see the current state.",
    action: "extensions",
    actionLabel: "Open Extensions",
  };
}

type ReadyState = {
  kind: "ready";
  health: string;
  gateReady: boolean;
  approvalGate: GuardApprovalGatePublicConfig | null;
};

type PageState =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | ReadyState;

function repairFailureMessage(error: unknown): string {
  if (error instanceof ExtensionControlApiError) {
    if (error.code === "authority_not_recoverable") {
      return "These protection settings do not need this repair. Retry the blocked action.";
    }
    if (error.status === 423 || (error.code ?? "").includes("approval")) {
      return "Approval did not succeed. Check the password and authenticator code, then press Repair protection again.";
    }
  }
  return "Repair did not complete. Press Repair protection and try again.";
}

export function ProtectionRepairPage(props: {
  /** Guard does not answer, so nothing read earlier may be shown as its state now. */
  guardAway?: boolean;
  /** Changes when Guard is back, and the state is then read again. */
  refreshKey?: number;
  onNavigate: (pathname: string) => void;
}) {
  const [page, setPage] = useState<PageState>({ kind: "loading" });
  const [proofOpen, setProofOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const answerOrderRef = useRef(createAnswerOrder());
  const openReadsRef = useRef(new Set<AbortController>());

  // What was read before an outage stays unconfirmed until a read that began after it has answered.
  const guardAway = props.guardAway === true;
  const [unconfirmed, setUnconfirmed] = useState(guardAway);
  const awayRef = useRef(guardAway);
  const outagesRef = useRef(0);
  useEffect(() => {
    awayRef.current = guardAway;
    if (!guardAway) return;
    outagesRef.current += 1;
    setUnconfirmed(true);
  }, [guardAway]);

  // Read by answers that arrive later, which must not close an approval somebody is typing.
  const proofOpenRef = useRef(proofOpen);
  proofOpenRef.current = proofOpen;
  const unconfirmedRef = useRef(unconfirmed);
  unconfirmedRef.current = unconfirmed;

  // What is on screen stays there during a retry, so the page never flashes back to loading.
  const load = useCallback(async (): Promise<boolean> => {
    const mayShow = answerOrderRef.current.begin();
    const outages = outagesRef.current;
    const request = new AbortController();
    openReadsRef.current.add(request);
    const readsNow = () => !awayRef.current && outages === outagesRef.current;
    try {
      const [effective, gate] = await withDeadline(Promise.all([
        fetchEffectiveExtensionControls(request.signal),
        fetchResolvedApprovalGate(() => fetchSettings({ signal: request.signal })),
      ]), PAGE_READ_LIMIT_MS);
      if (!mayShow() || !readsNow()) return false;
      setUnconfirmed(false);
      const gateReady = Boolean(gate?.configured && gate.enabled);
      // An approval that is no longer on screen must not count as open in the next outage.
      if (protectionRepairView(effective.health, gateReady).action !== "repair") setProofOpen(false);
      setPage({
        kind: "ready",
        health: effective.health,
        gateReady,
        approvalGate: gate,
      });
      return true;
    } catch (caught) {
      if (!mayShow()) return false;
      const message = caught instanceof Error ? caught.message : "";
      // The error card reads again on its own, so an old state is never left without another try.
      const oldStateHolds = proofOpenRef.current || (readsNow() && !unconfirmedRef.current);
      setPage((current) => (current.kind === "ready" && oldStateHolds ? current : { kind: "error", message }));
      return false;
    } finally {
      // Whatever did not answer in time is cancelled, so retries never pile up open requests.
      request.abort();
      openReadsRef.current.delete(request);
    }
  }, []);

  useEffect(() => {
    const openReads = openReadsRef.current;
    return () => openReads.forEach((request) => request.abort());
  }, []);

  useEffect(() => {
    void load();
  }, [load, props.refreshKey]);

  // The error card retries by itself. A page kept for an open approval has no card, so it does so here.
  const keepsChecking = page.kind === "ready" && unconfirmed && !guardAway;
  useEffect(() => (keepsChecking ? readUntilAnswered(load) : undefined), [keepsChecking, load]);

  const confirmRepair = useCallback(async (credentials: {
    approval_password?: string;
    approval_totp_code?: string;
  }) => {
    setBusy(true);
    setError(null);
    try {
      const effective = await recoverExtensionControlAuthority(credentials);
      if (effective.health !== "protected") {
        setError("Guard could not verify repaired protection. Press Repair protection and try again.");
        return;
      }
      // A load that started before this result would bring the old state back.
      answerOrderRef.current.begin()();
      setProofOpen(false);
      setUnconfirmed(false);
      setPage({
        kind: "ready",
        health: "protected",
        gateReady: true,
        approvalGate: page.kind === "ready" ? page.approvalGate : null,
      });
    } catch (caught) {
      setError(repairFailureMessage(caught));
    } finally {
      setBusy(false);
    }
  }, [page]);

  // A repair somebody is approving keeps its dialog, which then waits as well.
  const unknownNow = (guardAway || unconfirmed) && !proofOpen && !busy;
  if (page.kind === "loading" || (unknownNow && page.kind === "ready") || guardAway && page.kind === "error") {
    return (
      <section className="mx-auto w-full max-w-prose pt-6" aria-busy={!guardAway} aria-labelledby="protection-repair-heading">
        <h1 id="protection-repair-heading" className="text-2xl font-semibold text-brand-dark">Repair protection</h1>
        <p className="mt-3 text-base leading-7 text-brand-dark/80">
          {guardAway ? "Guard checks your trusted settings as soon as it answers." : "Checking protection status."}
        </p>
      </section>
    );
  }

  if (page.kind === "error") {
    // Only a Guard that does not answer needs restart advice. Any other answer says what is wrong.
    const { detail, reference } = protectionCenterLoadError(page.message);
    return (
      <section className="mx-auto w-full max-w-prose pt-6" aria-label="Repair protection">
        <ExtensionsLoadError title="Guard could not check protection" detail={detail} reference={reference} onRetry={load} />
      </section>
    );
  }

  const view = protectionRepairView(page.health, page.gateReady);
  const buttonDisabled = busy;

  return (
    <section className="mx-auto w-full max-w-prose pt-6" aria-labelledby="protection-repair-heading">
      <h1 id="protection-repair-heading" className="text-2xl font-semibold text-balance text-brand-dark">{view.title}</h1>
      <p className="mt-3 max-w-prose text-base leading-7 text-brand-dark/80">{view.body}</p>
      <button
        type="button"
        className="mt-6 inline-flex min-h-11 w-full items-center justify-center rounded-xl bg-brand-blue px-4 text-sm font-semibold text-white hover:bg-brand-dark focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand-blue disabled:cursor-not-allowed disabled:opacity-60 sm:w-auto"
        disabled={buttonDisabled}
        aria-busy={busy}
        onClick={() => {
          if (view.action === "repair") {
            setProofOpen(true);
            return;
          }
          if (view.action === "setup") {
            props.onNavigate("/settings");
            return;
          }
          if (view.action === "extensions") {
            props.onNavigate("/extensions");
            return;
          }
          props.onNavigate("/");
        }}
      >{busy ? "Repairing…" : view.actionLabel}</button>
      {error ? <p role="alert" className="mt-4 rounded-xl border border-red-200 bg-red-50 px-3 py-2 text-sm leading-6 text-red-800">{error}</p> : null}
      {proofOpen && view.action === "repair" ? (
        <ApprovalProofModal
          title="Repair protection"
          detail="Rebuilding the trusted settings needs your approval password. Guard verifies the repair before protection changes unlock again."
          confirmLabel="Repair protection"
          approvalGate={page.approvalGate}
          requireFreshTotp={page.approvalGate?.totp_enabled === true}
          busy={busy}
          busyLabel="Repairing…"
          waitingFor={guardAway || unconfirmed ? "Guard is not answering. You can go on here as soon as it is back." : null}
          error={error}
          onCancel={() => { if (!busy) setProofOpen(false); }}
          onConfirm={(credentials) => { void confirmRepair(credentials); }}
        />
      ) : null}
    </section>
  );
}
