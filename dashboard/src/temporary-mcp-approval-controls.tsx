import type { GuardTemporaryMcpGrantDuration, GuardTemporaryMcpGrantTarget } from "./guard-types";
import {
  browserCapabilityLabel,
  browserCategoryReadsOnly,
  DELEGATION_CATEGORY,
  temporaryMcpDurationLabel,
  temporaryMcpDurationsFor,
  temporaryMcpExpiryLabel,
  temporaryMcpSummary,
  temporaryMcpTargetLabel,
  type TemporaryMcpApprovalOptions,
} from "./temporary-mcp-approval";

export { BrowserSiteDenyControls } from "./browser-site-deny-controls";

type Props = {
  options: TemporaryMcpApprovalOptions;
  target: GuardTemporaryMcpGrantTarget;
  duration: GuardTemporaryMcpGrantDuration;
  onTargetChange: (target: GuardTemporaryMcpGrantTarget) => void;
  onDurationChange: (duration: GuardTemporaryMcpGrantDuration) => void;
};

const EXCLUSION_COPY =
  "Privileged browser access, file transfer, secrets, command execution, destructive actions, and new sites in your own browser still require review.";

const DELEGATION_EXCLUSION_COPY =
  "Scripts in the page, file transfer, secrets, command execution, destructive actions, and your own browser still require review.";

function targetDescription(target: GuardTemporaryMcpGrantTarget, category: string): string {
  const capability = browserCapabilityLabel(category);
  switch (target) {
    case "exact":
      return "Only the current tool call.";
    case "category":
      return `${capability} calls from this exact server.`;
    case "site-category":
      return `${capability} calls on this site from this browser driver, whichever of its tools makes them.`;
    case "site":
      return "Routine calls on this site from this browser driver. High-risk calls stay blocked.";
    case "site-group":
      return "Routine calls on this site and the sites grouped with it, from this browser driver.";
    case "own-browser-session":
      return "This agent may use your own browser until its session ends, or for 8 hours. Each new site still asks once.";
    case "own-browser":
      return "This agent tool may use your own browser until you remove it. Each new site still asks once a session.";
    case "session-site":
      if (browserCategoryReadsOnly(category)) {
        return "Opening and reading this site in the current browser session only. Clicking and typing there ask first.";
      }
      if (category === DELEGATION_CATEGORY) {
        return "Handing work on this site to the browser tool's own agent, in this browser session only. Work that names another site or an important step still asks.";
      }
      return "Routine calls on this site in the current browser session only.";
    case "site-verb":
      return "This one action on this site, from this browser driver in this kind of browser profile, until you remove it. Secrets, payments and every other action still ask.";
    default:
      return "Eligible routine browser calls from this exact server. High-risk calls stay blocked.";
  }
}

function expiryNote(
  target: GuardTemporaryMcpGrantTarget,
  duration: GuardTemporaryMcpGrantDuration,
  expiry: string | null,
): string | null {
  if (duration === "always") return "Stays until you remove it in Guard. A new driver version asks again.";
  if (expiry === null) return null;
  if (duration === "session" && target === "own-browser-session") {
    return `Covers this agent session only and ends by ${expiry} at the latest. The Guard service sets the final expiry.`;
  }
  if (duration === "session") {
    return `Covers this browser session only and ends by ${expiry} at the latest. The Guard service sets the final expiry.`;
  }
  return `Expires around ${expiry}. The Guard service sets the final expiry.`;
}

export function TemporaryMcpApprovalControls(props: Props) {
  const expiry = expiryNote(props.target, props.duration, temporaryMcpExpiryLabel(props.duration, undefined, props.target));
  const lasting = temporaryMcpDurationsFor(props.options, props.target);
  // "Once" stays on the card for a target that has only a longer choice: it files no grant.
  const durations = lasting.includes("once") || !props.options.allowed_durations.includes("once")
    ? lasting
    : (["once", ...lasting] as const);
  const durationColumns = durations.length > 4 ? "sm:grid-cols-5" : "sm:grid-cols-4";
  const descriptionId = "temporary-mcp-boundary";
  return (
    <div className="mt-6 space-y-5">
      <fieldset aria-describedby={descriptionId}>
        <legend className="text-xs font-semibold uppercase tracking-[0.16em] text-brand-blue">
          How long should this choice last?
        </legend>
        <div className={`mt-2 grid grid-cols-2 gap-2 ${durationColumns}`}>
          {durations.map((duration) => (
            <label
              key={duration}
              className={`flex min-h-11 cursor-pointer items-center justify-center rounded-lg border px-3 text-sm font-medium transition-colors focus-within:ring-2 focus-within:ring-brand-blue/30 ${
                props.duration === duration
                  ? "border-brand-blue bg-brand-blue/[0.06] text-brand-dark"
                  : "border-slate-200/70 bg-white text-brand-dark hover:bg-slate-50"
              }`}
            >
              <input
                className="sr-only"
                type="radio"
                name="temporary-mcp-duration"
                value={duration}
                checked={props.duration === duration}
                onChange={() => props.onDurationChange(duration)}
              />
              {temporaryMcpDurationLabel(duration)}
            </label>
          ))}
        </div>
      </fieldset>

      <fieldset aria-describedby={descriptionId}>
        <legend className="text-xs font-semibold uppercase tracking-[0.16em] text-brand-blue">
          What should it cover?
        </legend>
        <div className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2">
          {props.options.allowed_targets.map((target) => (
            <label
              key={target}
              className={`flex min-h-11 cursor-pointer items-start gap-3 rounded-lg border px-4 py-3 transition-colors focus-within:ring-2 focus-within:ring-brand-blue/30 ${
                props.target === target
                  ? "border-brand-blue bg-brand-blue/[0.06]"
                  : "border-slate-200/70 bg-white hover:bg-slate-50"
              }`}
            >
              <input
                className="mt-0.5 h-4 w-4 shrink-0 accent-brand-blue"
                type="radio"
                name="temporary-mcp-target"
                value={target}
                checked={props.target === target}
                onChange={() => props.onTargetChange(target)}
              />
              <span>
                <span className="block text-sm font-medium text-brand-dark">
                  {temporaryMcpTargetLabel(target, props.options)}
                </span>
                <span className="mt-0.5 block text-xs text-muted-foreground">
                  {targetDescription(target, props.options.category)}
                </span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>

      <div className="border-y border-slate-200/70 py-3" aria-live="polite">
        <p className="text-sm font-semibold text-brand-dark">
          {temporaryMcpSummary(props.options, props.target, props.duration)}
        </p>
        {expiry !== null && <p className="mt-1 text-xs text-muted-foreground">{expiry}</p>}
      </div>
      <p id={descriptionId} className="text-xs leading-5 text-brand-dark/70">
        {props.options.category === DELEGATION_CATEGORY ? DELEGATION_EXCLUSION_COPY : EXCLUSION_COPY}
      </p>
    </div>
  );
}
