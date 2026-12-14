import {
  browserSiteDenyDurationLabel,
  browserSiteDenyTargetLabel,
  type BrowserSiteDenyPick,
} from "./browser-site-deny";
import type { GuardBrowserSiteDeny, GuardBrowserSiteDenyDuration } from "./guard-types";

type Props = {
  options: GuardBrowserSiteDeny;
  target: BrowserSiteDenyPick;
  duration: GuardBrowserSiteDenyDuration;
  onTargetChange: (target: BrowserSiteDenyPick) => void;
  onDurationChange: (duration: GuardBrowserSiteDenyDuration) => void;
};

const NOTE =
  "A site block stops every browser action there, from any driver, before any grant or saved allow. Remove it with hol-guard browser sites forget.";

function choiceClass(selected: boolean): string {
  return `flex min-h-11 cursor-pointer items-start gap-3 rounded-lg border px-4 py-3 transition-colors focus-within:ring-2 focus-within:ring-brand-purple/30 ${
    selected ? "border-brand-purple bg-brand-purple/[0.05]" : "border-slate-200/70 bg-white hover:bg-slate-50"
  }`;
}

/** "Block on this site", under More choices: the plain block of this one call stays the default. */
export function BrowserSiteDenyControls(props: Props) {
  const targets: BrowserSiteDenyPick[] = ["none", ...props.options.allowed_targets];
  return (
    <details className="mt-4 rounded-xl border border-slate-100 px-4 py-3" open={props.target !== "none"}>
      <summary className="cursor-pointer select-none text-sm font-medium text-brand-dark/80">
        More choices: block on this site
      </summary>
      <fieldset className="mt-3" aria-describedby="browser-site-deny-note">
        <legend className="text-xs font-semibold uppercase tracking-[0.16em] text-brand-purple">
          What should Block stop?
        </legend>
        <div className="mt-2 grid grid-cols-1 gap-2">
          {targets.map((target) => (
            <label key={target} className={choiceClass(props.target === target)}>
              <input
                className="mt-0.5 h-4 w-4 shrink-0 accent-brand-purple"
                type="radio"
                name="browser-site-deny-target"
                value={target}
                checked={props.target === target}
                onChange={() => props.onTargetChange(target)}
              />
              <span className="text-sm font-medium text-brand-dark">
                {browserSiteDenyTargetLabel(target, props.options)}
              </span>
            </label>
          ))}
        </div>
      </fieldset>
      {props.target !== "none" && (
        <fieldset className="mt-3">
          <legend className="text-xs font-semibold uppercase tracking-[0.16em] text-brand-purple">
            How long?
          </legend>
          <div className="mt-2 grid grid-cols-2 gap-2">
            {props.options.allowed_durations.map((duration) => (
              <label key={duration} className={choiceClass(props.duration === duration)}>
                <input
                  className="mt-0.5 h-4 w-4 shrink-0 accent-brand-purple"
                  type="radio"
                  name="browser-site-deny-duration"
                  value={duration}
                  checked={props.duration === duration}
                  onChange={() => props.onDurationChange(duration)}
                />
                <span className="text-sm font-medium text-brand-dark">{browserSiteDenyDurationLabel(duration)}</span>
              </label>
            ))}
          </div>
        </fieldset>
      )}
      <p id="browser-site-deny-note" className="mt-3 text-xs leading-5 text-brand-dark/70">
        {NOTE}
      </p>
    </details>
  );
}
