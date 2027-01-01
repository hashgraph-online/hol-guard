import { ActionButton } from "./approval-center-primitives";
import type { AgentNetworkLocalStatus } from "./guard-api";

type LocalNetwork = NonNullable<AgentNetworkLocalStatus["local_networks"]>[number];

export const emptyAgentForm = { agent_id: "", display_name: "", provider: "api", fingerprint_sha256: "", capability_digest: "", public_key: "" };
export type AgentForm = typeof emptyAgentForm;

const fields: readonly (readonly [keyof AgentForm, string, string])[] = [
  ["display_name", "Display name", "The name people will see"],
  ["agent_id", "Agent id", "The agent’s own identifier"],
  ["provider", "Provider", "For example, api"],
  ["fingerprint_sha256", "Fingerprint sha256", "64 hexadecimal characters"],
  ["capability_digest", "Capability digest", "From the agent’s setup output"],
  ["public_key", "Public key", "base64url"],
];

export function ManualPairing({ open, toggle, busy, form, setForm, networks, label, network, fixed, choose, ready, submit }: {
  open: boolean; toggle: () => void; busy: boolean;
  form: AgentForm; setForm: (update: (form: AgentForm) => AgentForm) => void;
  networks: LocalNetwork[]; label: (network: LocalNetwork) => string;
  network?: string; fixed: boolean; choose: (id: string) => void;
  ready: boolean; submit: () => void;
}) {
  const input = "mt-1 block min-h-11 w-full min-w-0 rounded-lg border border-brand-dark/25 bg-white px-3 text-base font-normal text-brand-dark sm:text-sm";
  return <div className="pt-1">
    <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
      <p className="max-w-xl text-sm leading-6 text-slate-600">Does your agent run outside this device? Pair it with its public key.</p>
      <ActionButton variant="outline" aria-expanded={open} disabled={busy} onClick={toggle}>
        {open ? "Close manual pairing" : "Pair manually"}
      </ActionButton>
    </div>
    {open && <fieldset disabled={busy} className="mt-4 min-w-0">
      <legend className="text-sm font-semibold text-brand-dark">Pair an external agent by public key</legend>
      <p className="mt-1 text-sm leading-6 text-slate-600">This saves the agent’s identity on this device only. Keep private keys with the agent.</p>
      <div className="mt-4 grid gap-4 sm:grid-cols-2">
        <label className="text-sm font-medium text-brand-dark sm:col-span-2">Destination Cluster
          <select disabled={fixed} className={input} value={network ?? ""} onChange={event => choose(event.target.value)}>
            <option value="">Choose a Cluster</option>
            {networks.map(item => <option key={item.network_id} value={item.network_id}>{label(item)}</option>)}
          </select>
        </label>
        {fields.map(([key, name, hint]) => <label key={key} className="text-sm font-medium text-brand-dark">{name}
          <input aria-label={name} autoComplete="off" spellCheck={false} placeholder={hint} value={form[key]} className={input}
            onChange={event => { const { value } = event.target; setForm(current => ({ ...current, [key]: value })); }} />
        </label>)}
      </div>
      <div className="mt-4">
        <ActionButton disabled={!ready || Object.values(form).some(value => !value.trim())} onClick={submit}>
          {busy ? "Registering…" : "Register securely"}
        </ActionButton>
      </div>
    </fieldset>}
  </div>;
}
