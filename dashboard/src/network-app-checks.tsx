import { ActionButton, Badge } from "./approval-center-primitives";
import type { localAppStatus } from "./network-app-status";

export type LocalApps = ReturnType<typeof localAppStatus>;

function localName(harness: string, label: string) {
  if (harness === "muse") return "Muse Code";
  if (harness === "grok") return "Grok CLI";
  return label;
}

export function NetworkAppChecks({ apps, navigate }: { apps?: LocalApps; navigate: (path: string) => void }) {
  if (!apps?.length) return null;
  return <section aria-label="Local app checks" className="mb-4 space-y-2 rounded-2xl border border-slate-200 bg-white p-5 text-sm">
    <h3 className="font-semibold text-brand-dark">Apps on this device</h3>
    <p>Protection checks cover local tools. They don’t start a session or share messages.</p>
    {apps.some(app => app.harness === "muse" || app.harness === "grok") && <p>Muse and Grok Bot need separate connections from their terminal tools.</p>}
    <ul className="divide-y divide-slate-100">
      {apps.map(({ harness, name: label, protectedApp }) => {
        const name = localName(harness, label);
        return <li key={harness} className="flex flex-wrap items-center gap-2 py-2">
          <span className="flex-1 font-medium">{name}</span>
          <Badge tone={protectedApp ? "success" : "warning"}>{protectedApp ? "Protected" : "Check setup"}</Badge>
          <ActionButton variant="quiet" aria-label={`Check ${name} setup`}
            onClick={() => navigate("/apps/" + encodeURIComponent(harness))}>View setup</ActionButton>
        </li>;
      })}
    </ul>
  </section>;
}
