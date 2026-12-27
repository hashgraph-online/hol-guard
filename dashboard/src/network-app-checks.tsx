import { ActionButton, Badge } from "./approval-center-primitives";
import type { localAppStatus } from "./network-app-status";
import type { AgentNetworkLocalStatus } from "./guard-api";

export type LocalApps = ReturnType<typeof localAppStatus>;

function sessionCount(count: number) {
  if (!count) return "No managed session";
  return count === 1 ? "1 managed session" : count + " managed sessions";
}

export function localName(harness: string, label: string) {
  if (harness === "grok-bot") return "Grok Bot";
  if (harness === "muse-cloud") return "Muse";
  if (harness === "muse") return "Muse Code";
  if (harness === "grok") return "Grok CLI";
  return label;
}

export type AppChecks = { apps?: LocalApps; onCheck: (harness: string) => void };

export function DesktopAppHints({ apps, onReview }: {
  apps: AgentNetworkLocalStatus["desktop_apps"];
  onReview?: () => void;
}) {
  if (!Array.isArray(apps)) return null;
  const names: string[] = [];
  if (apps.includes("muse")) names.push("Muse");
  if (apps.includes("grok_bot")) names.push("Grok Bot");
  if (!names.length) return null;
  return <section aria-label="Desktop apps" className="mb-4 space-y-2 rounded-2xl border border-slate-200 bg-white p-5 text-sm">
    <h3 className="font-semibold text-brand-dark">Desktop apps found on this Mac</h3>
    <ul className="flex flex-wrap gap-2">
      {names.map(name => <li key={name} className="rounded-lg bg-slate-100 px-2 py-1 font-medium">{name}</li>)}
    </ul>
    <p>Guard can’t connect these desktop apps yet. Terminal tools have separate permissions.</p>
    {onReview ? <>
      <p>Review incoming notes in this Cluster. Nothing is sent to these apps. If you share a note yourself, the app provider may read it.</p>
      <ActionButton variant="quiet" type="button" onClick={onReview}>View in Guard</ActionButton>
    </> : <p>Choose a Cluster and open Shared context to review incoming notes in Guard.</p>}
  </section>;
}

export function NetworkAppChecks({ apps, onCheck, sessions }: AppChecks & { sessions?: { harness: string }[] }) {
  if (!apps?.length) return null;
  return <section aria-label="Local app checks" className="mb-4 space-y-2 rounded-2xl border border-slate-200 bg-white p-5 text-sm">
    <h3 className="font-semibold text-brand-dark">Apps on this device</h3>
    <p>These checks cover local tools. Sessions listed by Swarm still need permission to share messages.</p>
    {apps.some(app => app.harness === "muse" || app.harness === "grok") && <p>Muse and Grok Bot need separate connections from their terminal tools.</p>}
    <ul className="divide-y divide-slate-100">
      {apps.map(({ harness, name: label, status }) => {
        const name = localName(harness, label);
        const count = sessions?.filter(session => session.harness === harness).length;
        return <li key={harness} className="flex flex-wrap items-center gap-2 py-2">
          <span className="min-w-24 flex-1 font-medium">{name}
            {count !== undefined && <span className="block text-xs font-normal text-slate-600">
              {sessionCount(count)}
            </span>}
          </span>
          <Badge tone={status === "Protected" ? "success" : "warning"}>{status}</Badge>
          <ActionButton variant="quiet" aria-label={`Check ${name} setup`}
            onClick={() => onCheck(harness)}>View setup</ActionButton>
        </li>;
      })}
    </ul>
  </section>;
}
