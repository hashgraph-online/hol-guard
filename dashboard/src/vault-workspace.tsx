import { useState } from "react";
import {
  HiMiniCheckCircle,
  HiMiniClipboardDocument,
  HiMiniCloud,
  HiMiniKey,
  HiMiniLockClosed,
  HiMiniPlus,
  HiMiniShieldCheck,
} from "react-icons/hi2";

import { ActionButton, Badge, SectionLabel } from "./approval-center-primitives";
import { WorkspacePageHeader } from "./workspace-page-header";

type VaultWorkspaceProps = {
  onNavigate: (pathname: string) => void;
};

const REFERENCES = [
  { reference: "guard-secret://native/production/api-token", sink: "Environment", state: "Ready" },
  { reference: "guard-secret://native/ci/signing-key", sink: "Standard input", state: "Ready" },
];

function CopyReferenceButton({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  }

  return (
    <button
      type="button"
      onClick={copy}
      className="inline-flex min-h-11 items-center gap-2 rounded-lg border border-brand-dark/15 bg-white px-3 text-xs font-semibold text-brand-dark transition hover:bg-surface-1"
      aria-label={`Copy ${value}`}
    >
      <HiMiniClipboardDocument className="h-4 w-4" aria-hidden="true" />
      {copied ? "Copied" : "Copy reference"}
    </button>
  );
}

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
              <p className="font-semibold">Secure store available</p>
              <p className="text-xs text-white/65">Keychain, Secret Service, or Credential Manager</p>
            </div>
            <HiMiniCheckCircle className="ml-2 h-5 w-5 text-[#b8d8ff]" aria-hidden="true" />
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
                First-party storage is enabled by default. Values are scoped to this Guard installation and are not
                included in receipts or telemetry.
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
            <p className="mt-1 text-sm text-slate-500">Only labels, permitted sinks, and availability are shown here.</p>
          </div>
          <span className="font-mono text-xs font-semibold tabular-nums text-slate-400">{REFERENCES.length} references</span>
        </div>
        <div className="overflow-hidden rounded-xl border border-brand-dark/10">
          <div className="hidden grid-cols-[minmax(0,1fr)_160px_100px_140px] gap-4 bg-surface-1 px-4 py-3 text-xs font-semibold text-slate-500 md:grid">
            <span>Reference</span><span>Permitted sink</span><span>State</span><span />
          </div>
          {REFERENCES.map((item) => (
            <div key={item.reference} className="grid gap-3 border-t border-brand-dark/10 px-4 py-4 md:grid-cols-[minmax(0,1fr)_160px_100px_140px] md:items-center md:gap-4">
              <div className="min-w-0">
                <p className="truncate font-mono text-xs font-semibold text-brand-dark">{item.reference}</p>
                <p className="mt-1 text-xs text-slate-500 md:hidden">{item.sink} · {item.state}</p>
              </div>
              <span className="hidden text-sm text-slate-500 md:block">{item.sink}</span>
              <span className="hidden text-sm font-semibold text-emerald-700 md:block">{item.state}</span>
              <CopyReferenceButton value={item.reference} />
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
