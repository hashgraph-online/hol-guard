import { useEffect, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import type { EffectOutcome, EffectPolicyRule, EffectPolicyView } from "./effect-policy-api";
import { fetchEffectPolicy } from "./effect-policy-api";

const SAID: Record<EffectOutcome, string> = {
  silent: "pass silently",
  notify: "pass and show a notice",
  held: "wait for you",
  denied: "are refused",
};

/** One rule as a sentence, e.g. "git.push.routine: pass silently, for 2 named targets." */
export function ruleSentence(rule: EffectPolicyRule): string {
  const scope = rule.targets === 0 ? "for any target" : `for ${rule.targets} named target${rule.targets === 1 ? "" : "s"}`;
  return `${rule.classes.join(", ")}: ${SAID[rule.outcome]}, ${scope}.`;
}

/** The stored effect policy, read only. Renders nothing while no policy is stored. */
export function EffectPolicyPanel(props: { load?: typeof fetchEffectPolicy; initial?: EffectPolicyView }) {
  const [view, setView] = useState<EffectPolicyView | null>(props.initial ?? null);
  const [error, setError] = useState<string | null>(null);
  const [generation, setGeneration] = useState(0);
  const load = props.load ?? fetchEffectPolicy;
  useEffect(() => {
    let alive = true;
    load().then((next) => {
      if (!alive) return;
      setView(next);
      setError(null);
    }, (failure: unknown) => {
      if (alive) setError(failure instanceof Error ? failure.message : "The effect policy could not be loaded.");
    });
    return () => {
      alive = false;
    };
  }, [load, generation]);
  if (error == null && (view == null || view.state === "none")) return null;
  const changed = view?.classes.filter((item) => item.outcome != null && item.outcome !== item.default) ?? [];
  return (
    <section className="space-y-3" aria-labelledby="effect-policy-title">
      <h2 id="effect-policy-title" className="text-lg font-semibold text-brand-dark">Your effect rules</h2>
      <p className="max-w-prose text-sm leading-6 text-brand-dark/75">
        Rules from <code className="font-mono text-xs">effect-policies-v1.json</code> in the Guard home. Edit that file to
        change them; <code className="font-mono text-xs">hol-guard effects policy</code> prints the same view.
      </p>
      {error ? <div role="alert" className="flex flex-wrap items-center gap-3 text-sm text-brand-dark">
        <span>{error}</span>
        <ActionButton variant="outline" onClick={() => setGeneration((value) => value + 1)}>Try again</ActionButton>
      </div> : null}
      {view?.state === "invalid" ? (
        <p role="alert" className="max-w-prose text-sm leading-6 text-brand-dark">
          The policy file does not load ({view.error ?? "unknown error"}). Sandboxed sessions get no network until you fix or
          remove it.
        </p>
      ) : null}
      {view?.policies.map((policy) => (
        <div key={policy.id} className="space-y-1 rounded-lg border border-slate-200 p-3 text-sm">
          <p className="font-semibold text-brand-dark">
            {policy.id} <span className="font-normal text-brand-dark/70">({policy.source})</span>
          </p>
          <ul className="space-y-1">
            {policy.rules.map((rule) => <li key={rule.id} className="text-brand-dark/85">{ruleSentence(rule)}</li>)}
          </ul>
        </div>
      ))}
      {changed.length > 0 ? (
        <p className="max-w-prose text-sm leading-6 text-brand-dark/85">
          Changed from the defaults for any target: {changed.map((item) => `${item.id} (${SAID[item.outcome ?? item.default]})`).join(", ")}.
        </p>
      ) : null}
    </section>
  );
}
