import { type BrowserBurst, useBrowserBurst } from "./browser-burst";

/** The count line on a burst card and its queue row: steps on one site, or unknown tools on one driver. */
export function burstCountText(burst: BrowserBurst): string {
  return burst.kind === "tools" ? `${burst.count} waiting calls to this MCP server` : `${burst.count} steps on this site`;
}

/** PRD 5.8 item 8: the step list on a card that covers a burst. */
export function BrowserBurstSteps({ requestId }: { requestId: string }) {
  const burst = useBrowserBurst(requestId);
  if (burst === null) return null;
  return (
    <div
      data-browser-burst={burst.count}
      className={
        burst.kind === "tools"
          ? "mt-3 rounded-2xl border border-slate-200 bg-white px-4 py-2.5 shadow-sm"
          : "border-t border-slate-100 px-4 py-2.5 sm:px-5"
      }
    >
      <p className="text-sm font-medium text-brand-dark">{burstCountText(burst)}</p>
      <ol className="mt-1.5 list-decimal space-y-0.5 pl-5 text-sm text-brand-dark/80">
        {burst.steps.map((step) => (
          <li key={step.requestId} className="break-words">
            {step.text}
          </li>
        ))}
      </ol>
      <p className="mt-1.5 text-xs text-muted-foreground">
        {burst.kind === "tools"
          ? "Your choice answers the first call. Each other call stays waiting for its own answer."
          : "Your choice answers the first step. A grant also clears the steps it covers; the others stay waiting."}
      </p>
    </div>
  );
}
