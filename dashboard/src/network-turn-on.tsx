import { useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { BrandHero, BrandHeroFacts } from "./brand-hero";
import { gateProofUpdate } from "./fleet-app-protection";
import { fetchSettings, updateSettings } from "./guard-api";
import type { GuardSettings, GuardSettingsPayload } from "./guard-types";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";

export type SaveSettings = (write: () => Promise<GuardSettingsPayload>) => Promise<GuardSettingsPayload>;

/** Turns Clusters on right here. Saving swaps this page for Clusters itself. */
export function NetworkTurnOn({ joining, save, onNavigate }: {
  joining?: boolean; save: SaveSettings; onNavigate: (path: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [asking, setAsking] = useState<GuardSettings | null>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  async function turnOn(proof?: SettingsSaveProofCredentials) {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const settings = proof && asking ? asking : (await fetchSettings()).settings;
      if (settings.managed_locked_settings?.includes("experimental_agent_networks_enabled")) {
        throw new Error("Your organization manages this setting, so Clusters can’t be turned on here.");
      }
      if (settings.approval_gate?.enabled && !proof) {
        if (mounted.current) setAsking(settings);
        return;
      }
      await save(() => updateSettings({
        experimental_agent_networks_enabled: true,
        ...(proof ? { approval_gate: gateProofUpdate(settings.approval_gate, proof) } : {}),
      }));
      if (mounted.current) setAsking(null);
    } catch (cause) {
      const plain = cause instanceof Error && !(cause instanceof TypeError) && cause.message.trim();
      if (mounted.current) setError(plain || "Guard didn’t answer. Try again in a minute.");
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  return <section className="space-y-4 pb-12">
    <h1 className="text-2xl font-semibold tracking-tight text-brand-dark">Clusters</h1>
    <BrandHero tone="setup" liveLabel="Off" compact markOnSmall="inline" labelledBy="clusters-on">
      <h2 id="clusters-on" className="guard-hero-title max-w-xl pr-12 text-3xl font-semibold tracking-tight sm:text-4xl lg:pr-0">
        {joining ? "Turn on Clusters to use your invite." : "Put your AI apps in one conversation."}
      </h2>
      <p className="max-w-xl text-base leading-7 text-white/85">{joining
        ? "You’ll check who invited you before you join."
        : "Ask one question and let the AI apps on this computer answer it together. Invite other people when you’re ready."}</p>
      {error && !asking && <p role="alert" className="max-w-2xl rounded-lg bg-white p-3 text-sm leading-6 text-brand-dark">{error}</p>}
      <div className="guard-hero-ctas flex flex-wrap gap-3">
        <ActionButton data-primary="true" disabled={busy} onClick={() => void turnOn()}>{busy && !asking ? "Turning on…" : "Turn on Clusters"}</ActionButton>
      </div>
      <BrandHeroFacts facts={["Early version, still changing", "Nothing is shared until you choose", "Turn it off anytime in Settings"]} />
    </BrandHero>
    <button type="button" onClick={() => onNavigate("/settings?section=experimental" + (joining ? "&returnTo=cluster-join" : ""))}
      className="min-h-11 text-sm font-medium text-blue-700 underline focus-visible:outline-2 focus-visible:outline-brand-blue">See this in Settings</button>
    <SettingsSaveProofModal open={asking !== null} mode="verify-save" gate={asking?.approval_gate ?? null} title="Turn on Clusters" confirmLabel="Turn on"
      detail="AI apps on this computer can then work together in conversations you start." error={error} pending={busy}
      onCancel={() => { if (!busy) { setAsking(null); setError(null); } }} onConfirm={credentials => void turnOn(credentials)} />
  </section>;
}
