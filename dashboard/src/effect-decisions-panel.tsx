import { useEffect, useId, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { ApprovalProofFieldInputs, buildApprovalProofCredentials, isApprovalProofSubmitDisabled } from "./approval-proof-inline";
import type { EffectDecision } from "./effect-review-api";
import { fetchEffectDecisions, needsFreshCode, removeEffectDecision } from "./effect-review-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";

const CHOICE_LABEL: Record<EffectDecision["choice"], string> = {
  "allow-once": "Allow once, not used yet",
  "always-allow": "Always allow",
};

function DecisionRow(props: {
  decision: EffectDecision;
  approvalGate: GuardApprovalGatePublicConfig | null;
  remove: typeof removeEffectDecision;
  onRemoved: () => void;
}) {
  const { decision } = props;
  const id = useId();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [busy, setBusy] = useState(false);
  const [freshCode, setFreshCode] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const gate = props.approvalGate;
  async function submit() {
    if (busy) return;
    const proof = buildApprovalProofCredentials(gate, { approvalPassword: password, approvalTotpCode: totp }, freshCode);
    setPassword("");
    setTotp("");
    setBusy(true);
    setMessage(null);
    try {
      await props.remove({ decisionId: decision.decisionId, ...proof });
      props.onRemoved();
    } catch (error) {
      if (needsFreshCode(error)) setFreshCode(true);
      setMessage(error instanceof Error ? error.message : "Guard could not remove this answer. It still applies.");
    } finally {
      setBusy(false);
    }
  }
  const disabled = isApprovalProofSubmitDisabled(gate, { approvalPassword: password, approvalTotpCode: totp },
    busy, freshCode, true);
  return (
    <li className="space-y-2 rounded-lg border border-slate-200 p-3 text-sm" aria-labelledby={`${id}-label`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p id={`${id}-label`} className="text-brand-dark">
          <span className="font-semibold">{CHOICE_LABEL[decision.choice]}</span>{" "}
          <span className="font-mono text-xs">{decision.effectClass}</span>{" "}
          <span className="font-mono text-xs text-brand-dark/70">target {decision.effectKey.slice(0, 12)}</span>
        </p>
        {open ? null : <ActionButton variant="outline" onClick={() => setOpen(true)}>Remove</ActionButton>}
      </div>
      {open ? <>
        <ApprovalProofFieldInputs
          approvalGate={gate}
          approvalPassword={password}
          approvalTotpCode={totp}
          onApprovalPasswordChange={(event) => setPassword(event.target.value)}
          onApprovalTotpCodeChange={(event) => setTotp(event.target.value)}
          requireFreshTotp={freshCode}
          requireGate
        />
        <ActionButton variant="danger" onClick={() => void submit()} disabled={disabled}>
          {busy ? "Removing…" : "Remove saved answer"}
        </ActionButton>
      </> : null}
      {message ? <p role="status" aria-live="polite" className="text-brand-dark">{message}</p> : null}
    </li>
  );
}

/** Saved effect answers, each removable with local approval proof. Renders nothing while there are none. */
export function EffectDecisionsPanel(props: {
  approvalGate?: GuardApprovalGatePublicConfig | null;
  load?: typeof fetchEffectDecisions;
  remove?: typeof removeEffectDecision;
  initial?: EffectDecision[];
  /** Changes whenever a review is answered, so a new saved answer shows up. */
  refreshKey?: number;
}) {
  const [decisions, setDecisions] = useState<EffectDecision[]>(props.initial ?? []);
  const [error, setError] = useState<string | null>(null);
  const [generation, setGeneration] = useState(0);
  const load = props.load ?? fetchEffectDecisions;
  useEffect(() => {
    let alive = true;
    load().then((next) => {
      if (!alive) return;
      setDecisions(next);
      setError(null);
    }, (failure: unknown) => {
      if (alive) setError(failure instanceof Error ? failure.message : "Saved effect answers could not be loaded.");
    });
    return () => {
      alive = false;
    };
  }, [load, generation, props.refreshKey]);
  if (decisions.length === 0 && error == null) return null;
  return (
    <section className="space-y-3" aria-labelledby="effect-decisions-title">
      <h2 id="effect-decisions-title" className="text-lg font-semibold text-brand-dark">Saved effect answers</h2>
      <p className="max-w-prose text-sm leading-6 text-brand-dark/75">
        Guard lets these effects through without asking. Remove one and Guard asks again next time.
      </p>
      {error ? <div role="alert" className="flex flex-wrap items-center gap-3 text-sm text-brand-dark">
        <span>{error}</span>
        <ActionButton variant="outline" onClick={() => setGeneration((value) => value + 1)}>Try again</ActionButton>
      </div> : null}
      <ul className="space-y-2">
        {decisions.map((decision) => (
          <DecisionRow
            key={decision.decisionId}
            decision={decision}
            approvalGate={props.approvalGate ?? null}
            remove={props.remove ?? removeEffectDecision}
            onRemoved={() => setGeneration((value) => value + 1)}
          />
        ))}
      </ul>
    </section>
  );
}
