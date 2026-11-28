import {
  HiMiniCloud,
  HiMiniLockClosed,
  HiMiniPlus,
  HiMiniShieldCheck,
} from "react-icons/hi2";

import { ActionButton, Badge, SectionLabel } from "./approval-center-primitives";
import { WorkspacePageHeader } from "./workspace-page-header";

type VaultWorkspaceProps = {
  onNavigate: (pathname: string) => void;
};

export function VaultWorkspace({ onNavigate }: VaultWorkspaceProps) {
  return (
    <div className="space-y-8 pb-12">
      <WorkspacePageHeader
        title="Vault"
        description="Store small credentials in the device's secure store and give agents opaque references instead of secret values."
        actions={
          <ActionButton type="button" onClick={() => onNavigate("/settings?section=maintenance")}>
            <HiMiniPlus className="h-4 w-4" aria-hidden="true" />
            Set up a secret
          </ActionButton>
        }
      />

      <section className="rounded-2xl bg-gradient-to-br from-brand-dark via-[#4b4f88] to-brand-blue p-6 text-white shadow-sm sm:p-8">
        <div className="flex flex-col gap-8 lg:flex-row lg:items-end lg:justify-between">
          <div className="max-w-2xl space-y-4">
            <Badge tone="info">Native vault</Badge>
            <h2 className="text-2xl font-semibold tracking-tight sm:text-3xl">Your secrets stay on this device.</h2>
            <p className="max-w-xl text-sm leading-6 text-white/75">
              Guard keeps values in the operating system's secure store. Agents request a reviewed reference and
              receive a bounded sink, never a value in conversation, logs, or command arguments.
            </p>
          </div>
          <div className="flex items-center gap-3 rounded-xl border border-white/20 bg-white/10 px-4 py-3 text-sm">
            <HiMiniLockClosed className="h-5 w-5 text-white" aria-hidden="true" />
            <div>
              <p className="font-semibold">Secure store status unknown</p>
              <p className="text-xs text-white/65">The dashboard never guesses native-store availability</p>
            </div>
            <Badge>Unknown</Badge>
          </div>
        </div>
      </section>

      <div className="grid gap-6 xl:grid-cols-[1.15fr_0.85fr]">
        <section className="rounded-2xl border border-brand-dark/10 bg-white p-6 sm:p-7">
          <div className="mb-5 flex items-start justify-between gap-4">
            <div>
              <SectionLabel>Native storage</SectionLabel>
              <h2 className="mt-2 text-xl font-semibold text-brand-dark">Device vault</h2>
              <p className="mt-1 max-w-xl text-sm leading-6 text-slate-500">
                First-party storage is enabled by default. This screen shows the policy and setup path without
                inventing an inventory when the daemon has not supplied metadata.
              </p>
            </div>
            <HiMiniShieldCheck className="h-7 w-7 text-brand-blue" aria-hidden="true" />
          </div>
          <dl className="divide-y divide-brand-dark/10 border-y border-brand-dark/10">
            <div className="flex items-center justify-between gap-4 py-4 text-sm">
              <dt className="text-slate-500">Backend</dt>
              <dd className="font-semibold text-brand-dark">Native operating-system store</dd>
            </div>
            <div className="flex items-center justify-between gap-4 py-4 text-sm">
              <dt className="text-slate-500">Values exposed to agents</dt>
              <dd className="font-semibold text-brand-dark">Only through reviewed sinks</dd>
            </div>
            <div className="flex items-center justify-between gap-4 py-4 text-sm">
              <dt className="text-slate-500">Direct agent text and arguments</dt>
              <dd className="font-semibold text-emerald-700">Blocked</dd>
            </div>
          </dl>
          <div className="mt-5 flex flex-wrap gap-3">
            <ActionButton type="button" onClick={() => onNavigate("/settings?section=maintenance")}>
              Open native setup
            </ActionButton>
            <button
              type="button"
              onClick={() => onNavigate("/settings?section=maintenance")}
              className="min-h-11 rounded-lg border border-brand-dark/15 px-4 text-sm font-semibold text-brand-dark transition hover:bg-surface-1"
            >
              Manage device data
            </button>
          </div>
        </section>

        <section className="rounded-2xl border border-brand-dark/10 bg-surface-1 p-6 sm:p-7">
          <SectionLabel>Provider connections</SectionLabel>
          <h2 className="mt-2 text-xl font-semibold text-brand-dark">Bring your vault later</h2>
          <p className="mt-1 text-sm leading-6 text-slate-500">
            External providers will appear here after a local administrator enables a reviewed connection. Sponsorship
            and placement never change Guard policy.
          </p>
          <div className="mt-6 space-y-3">
            <div className="flex items-center gap-3 rounded-xl border border-brand-dark/10 bg-white p-4">
              <span className="flex h-10 w-10 items-center justify-center rounded-lg bg-brand-attention-bg text-brand-attention">
                <HiMiniCloud className="h-5 w-5" aria-hidden="true" />
              </span>
              <div className="min-w-0 flex-1">
                <p className="font-semibold text-brand-dark">External providers</p>
                <p className="text-xs leading-5 text-slate-500">Opt-in, typed, bounded, and unavailable by default.</p>
              </div>
              <span className="rounded-full bg-slate-100 px-2.5 py-1 text-[11px] font-semibold text-slate-500">Coming later</span>
            </div>
            <p className="text-xs leading-5 text-slate-500">
              The same reference, approval, sink, outage, and rotation rules will apply to every provider.
            </p>
          </div>
        </section>
      </div>

      <section className="rounded-2xl border border-brand-dark/10 bg-white p-6 sm:p-7">
        <div className="mb-5 flex items-end justify-between gap-4">
          <div>
            <SectionLabel>References</SectionLabel>
            <h2 className="mt-2 text-xl font-semibold text-brand-dark">Saved secret references</h2>
            <p className="mt-1 text-sm text-slate-500">Only daemon-supplied labels, permitted sinks, and availability appear here.</p>
          </div>
          <Badge>Metadata pending</Badge>
        </div>
        <div className="overflow-hidden rounded-xl border border-brand-dark/10">
          <div className="flex flex-col items-center gap-3 px-6 py-12 text-center">
            <HiMiniLockClosed className="h-8 w-8 text-slate-400" aria-hidden="true" />
            <p className="font-semibold text-brand-dark">No secret inventory is exposed yet</p>
            <p className="max-w-lg text-sm leading-6 text-slate-500">
              Guard will add opaque references here when the authenticated daemon metadata surface is available.
              Secret values will remain outside the dashboard.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
