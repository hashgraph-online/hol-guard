import { useState } from "react";
import type { EffectOutcome, EffectPolicyRule, EffectPolicyView } from "./effect-policy-api";
import { fetchEffectPolicy } from "./effect-policy-api";
import { PanelTrouble } from "./panel-trouble";
import { usePanelLoad } from "./use-panel-load";

const SAID: Record<EffectOutcome, string> = {
  silent: "pass silently",
  notify: "pass and show a notice",
  held: "wait for you",
  denied: "are refused",
};

/** One rule as a sentence, e.g. "git.push.routine: pass silently, for 2 named targets." */
export function ruleSentence(rule: EffectPolicyRule): string {
  const scope = rule.targets == null
    ? "for any target"
    : rule.targets === 0
      ? "for no target, so the rule never applies"
      : `for ${rule.targets} named target${rule.targets === 1 ? "" : "s"}`;
  const same = rule.selects.length === rule.classes.length && rule.selects.every((item, index) => item === rule.classes[index]);
  const picked = same ? "" : rule.selects.length === 0 ? " (selects no class)" : ` (selects ${rule.selects.join(", ")})`;
  return `${rule.classes.join(", ")}${picked}: ${SAID[rule.outcome]}, ${scope}.`;
}

/** The stored effect policy, read only. Renders nothing while no policy is stored. */
export function EffectPolicyPanel(props: { load?: typeof fetchEffectPolicy; initial?: EffectPolicyView; refreshKey?: number }) {
  const [view, setView] = useState<EffectPolicyView | null>(props.initial ?? null);
  const { failing } = usePanelLoad(props.load ?? fetchEffectPolicy, setView, { refreshKey: props.refreshKey });
  if (failing == null && (view == null || view.state === "none")) return null;
  const changed = view?.classes.filter((item) => item.outcome != null && item.outcome !== item.default) ?? [];
  return (
    <section className="space-y-3" aria-labelledby="effect-policy-title">
      <h2 id="effect-policy-title" className="text-lg font-semibold text-brand-dark">Your effect rules</h2>
      <p className="max-w-prose text-sm leading-6 text-brand-dark/75">
        Rules from <code className="font-mono text-xs">effect-policies-v1.json</code> in the Guard home. Edit that file to
        change them; <code className="font-mono text-xs">hol-guard effects policy</code> prints the same view.
      </p>
      {failing != null ? <PanelTrouble what="Your effect rules" reason={failing} /> : null}
      {view?.state === "invalid" ? (
        <p role="alert" className="max-w-prose text-sm leading-6 text-brand-dark">
          The policy file does not load ({view.error ?? "unknown error"}). No new sandbox network session can open until you
          fix or remove it.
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
          Changed from the defaults for effects with no named target: {changed.map((item) => `${item.id} (${SAID[item.outcome ?? item.default]})`).join(", ")}.
        </p>
      ) : null}
      {view != null && view.state !== "invalid" && view.classes.length > 0 ? (
        <details className="text-sm text-brand-dark/85">
          <summary className="cursor-pointer font-medium text-brand-dark">Every class, with and without the strict preset</summary>
          <p className="mt-2 max-w-prose">
            Outcomes are for an effect with no named target while someone can answer. A rule for named targets can still
            change those targets, and an unattended host ignores a rule that relaxes a class held by default.
          </p>
          <div className="mt-2 overflow-x-auto">
            <table className="min-w-full text-left text-xs">
              <thead>
                <tr className="text-brand-dark/70">
                  <th scope="col" className="py-1 pr-3 font-medium">Class</th>
                  <th scope="col" className="py-1 pr-3 font-medium">Default</th>
                  <th scope="col" className="py-1 pr-3 font-medium">Rules may relax it</th>
                  <th scope="col" className="py-1 pr-3 font-medium">With your rules</th>
                  <th scope="col" className="py-1 font-medium">With the strict preset</th>
                </tr>
              </thead>
              <tbody>
                {view.classes.map((item) => (
                  <tr key={item.id} className="border-t border-slate-100">
                    <td className="py-1 pr-3 font-mono">{item.id}</td>
                    <td className="py-1 pr-3">{item.default}</td>
                    <td className="py-1 pr-3">{item.relaxable ? "yes" : "no"}</td>
                    <td className="py-1 pr-3">{item.outcome ?? "none"}</td>
                    <td className="py-1">{item.strict ?? "none"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      ) : null}
    </section>
  );
}
