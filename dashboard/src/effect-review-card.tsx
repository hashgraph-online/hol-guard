import { useCallback, useEffect, useId, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { ApprovalProofFieldInputs, buildApprovalProofCredentials, isApprovalProofSubmitDisabled } from "./approval-proof-inline";
import type { EffectChoice, EffectReview } from "./effect-review-api";
import { answerEffectReview, fetchEffectReviews, openEffectChallenge } from "./effect-review-api";
import type { PresenceSigner } from "./presence-bridge";
import { presenceSigner } from "./presence-bridge";
import type { GuardApprovalGatePublicConfig } from "./guard-types";

const DESKTOP_ONLY =
  "Held effects are answered in HOL Guard Desktop, which checks it is you before Guard releases anything. Open Desktop to answer this one.";

const CHOICE_COPY: Record<EffectChoice, { label: string; detail: string }> = {
  "allow-once": {
    label: "Allow once",
    detail: "Lets this exact effect through one time. A different payload asks again.",
  },
  "always-allow": {
    label: "Always allow",
    detail: "Lets this kind of effect on this target through until you remove it. It never covers a stricter kind.",
  },
};

function reviewHeading(review: EffectReview): string {
  return review.kind === "held" ? "Waiting for your answer" : "Guard refused this effect";
}

function reviewSummary(review: EffectReview): string {
  if (review.kind === "proposal") {
    return "Your policy could permit this. Nothing is waiting; your answer applies the next time the agent tries it.";
  }
  if (review.migrated) {
    return "You approved the command that leads here before Guard bound answers to effects. Answer once more and Guard saves it for this effect.";
  }
  return "The agent's work stays in the sandbox until you answer. Nothing has left this machine.";
}

export function EffectReviewCard(props: {
  review: EffectReview;
  approvalGate?: GuardApprovalGatePublicConfig | null;
  answer?: typeof answerEffectReview;
  challenge?: typeof openEffectChallenge;
  signer?: PresenceSigner | null;
  onAnswered?: (reviewId: string) => void;
}) {
  const { review } = props;
  const signer = props.signer === undefined ? presenceSigner() : props.signer;
  const unsignable = review.presenceRequired && signer == null;
  const id = useId();
  const [choice, setChoice] = useState<EffectChoice>(review.preselected);
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [answered, setAnswered] = useState(false);
  const gate = props.approvalGate ?? null;
  async function submit() {
    if (busy || answered || unsignable) return;
    const proof = buildApprovalProofCredentials(gate, { approvalPassword: password, approvalTotpCode: totp }, review.presenceRequired);
    setPassword("");
    setTotp("");
    setBusy(true);
    setMessage(null);
    try {
      let presence: unknown;
      if (review.presenceRequired && signer != null) {
        const challenge = await (props.challenge ?? openEffectChallenge)({ reviewId: review.reviewId, choice });
        presence = await signer(challenge);
      }
      const result = await (props.answer ?? answerEffectReview)({ reviewId: review.reviewId, choice, ...proof, presence });
      setAnswered(true);
      if (review.kind === "proposal") setMessage("Saved. The next attempt goes through.");
      else if (result.released) setMessage("Saved and released.");
      else setMessage("Saved. Guard releases it on the agent's next attempt.");
      props.onAnswered?.(review.reviewId);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Guard could not save this answer. Nothing was released.");
    } finally {
      setBusy(false);
    }
  }
  const disabled = answered || unsignable || isApprovalProofSubmitDisabled(gate, { approvalPassword: password, approvalTotpCode: totp },
    busy, review.presenceRequired, true);
  return (
    <article className="space-y-4 rounded-xl border border-slate-200 bg-white p-5" aria-labelledby={`${id}-title`} aria-busy={busy}>
      <header className="space-y-1">
        <p className="text-xs font-semibold uppercase tracking-wide text-brand-dark/70">{reviewHeading(review)}</p>
        <h3 id={`${id}-title`} className="text-base font-semibold text-brand-dark">
          {review.preview.operation} <span className="font-mono text-sm">{review.preview.destination}</span>
        </h3>
        <p className="max-w-prose text-sm leading-6 text-brand-dark/75">{reviewSummary(review)}</p>
      </header>
      {review.preview.items.length > 0 ? (
        <div className="space-y-1">
          <p className="text-sm font-semibold text-brand-dark">What it would do</p>
          <ul className="max-h-60 space-y-1 overflow-auto rounded-lg bg-slate-50 p-3 font-mono text-xs text-brand-dark">
            {review.preview.items.map((item, index) => <li key={`${index}-${item}`} className="break-all">{item}</li>)}
          </ul>
        </div>
      ) : null}
      <p className="text-xs text-brand-dark/70">
        Kind <span className="font-mono">{review.effectClass}</span>
      </p>
      <fieldset className="space-y-2" disabled={busy || answered}>
        <legend className="text-sm font-semibold text-brand-dark">Your answer</legend>
        {review.choices.map((option) => (
          <label key={option} className="flex cursor-pointer items-start gap-3 rounded-lg border border-slate-200 p-3 text-sm has-[:checked]:border-brand-blue">
            <input
              type="radio"
              name={`${id}-choice`}
              value={option}
              checked={choice === option}
              onChange={() => setChoice(option)}
              className="mt-1"
            />
            <span>
              <span className="block font-semibold text-brand-dark">{CHOICE_COPY[option].label}</span>
              <span className="block text-brand-dark/75">{CHOICE_COPY[option].detail}</span>
            </span>
          </label>
        ))}
      </fieldset>
      {answered ? null : unsignable ? <p className="max-w-prose text-sm leading-6 text-brand-dark">{DESKTOP_ONLY}</p> : <>
        <ApprovalProofFieldInputs
          approvalGate={gate}
          approvalPassword={password}
          approvalTotpCode={totp}
          onApprovalPasswordChange={(event) => setPassword(event.target.value)}
          onApprovalTotpCodeChange={(event) => setTotp(event.target.value)}
          requireFreshTotp={review.presenceRequired}
          requireGate
        />
        <ActionButton onClick={() => void submit()} disabled={disabled}>
          {busy ? "Saving answer…" : `Save: ${CHOICE_COPY[choice].label}`}
        </ActionButton>
      </>}
      {message ? <p role="status" aria-live="polite" className="text-sm leading-6 text-brand-dark">{message}</p> : null}
    </article>
  );
}

/** Pending effect reviews. Renders nothing while there are none. */
export function EffectReviewsPanel(props: {
  approvalGate?: GuardApprovalGatePublicConfig | null;
  load?: typeof fetchEffectReviews;
  answer?: typeof answerEffectReview;
  challenge?: typeof openEffectChallenge;
  signer?: PresenceSigner | null;
  initial?: EffectReview[];
}) {
  const [reviews, setReviews] = useState<EffectReview[]>(props.initial ?? []);
  const [error, setError] = useState<string | null>(null);
  const load = props.load ?? fetchEffectReviews;
  const refresh = useCallback(async () => {
    try {
      setReviews(await load());
      setError(null);
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : "Effect reviews could not be loaded.");
    }
  }, [load]);
  useEffect(() => {
    void refresh();
  }, [refresh]);
  if (reviews.length === 0 && error == null) return null;
  return (
    <section className="space-y-3" aria-labelledby="effect-reviews-title">
      <h2 id="effect-reviews-title" className="text-lg font-semibold text-brand-dark">Effects waiting for you</h2>
      {error ? <p role="alert" className="text-sm text-brand-dark">{error}</p> : null}
      {reviews.map((review) => (
        <EffectReviewCard
          key={review.reviewId}
          review={review}
          approvalGate={props.approvalGate}
          answer={props.answer}
          challenge={props.challenge}
          signer={props.signer}
        />
      ))}
    </section>
  );
}
