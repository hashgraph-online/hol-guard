import { useState } from "react";
import { HiMiniGlobeAlt, HiMiniPlus, HiMiniXMark } from "react-icons/hi2";

const HOST_PRESETS: ReadonlyArray<[RegExp, string]> = [
  [/^OPENAI_/i, "api.openai.com"],
  [/^ANTHROPIC_/i, "api.anthropic.com"],
  [/^STRIPE_/i, "api.stripe.com"],
  [/^(GITHUB|GH)_/i, "api.github.com"],
  [/^OPENROUTER_/i, "openrouter.ai"],
  [/^SLACK_/i, "slack.com"],
  [/^RESEND_/i, "api.resend.com"],
  [/^DISCORD_/i, "discord.com"],
  [/^CLOUDFLARE_|^CF_/i, "api.cloudflare.com"],
  [/^POSTHOG_/i, "us.i.posthog.com"],
  [/^LINEAR_/i, "api.linear.app"],
  [/^VERCEL_/i, "api.vercel.com"],
];

export function suggestHostsForKey(name: string): string[] {
  const matches: string[] = [];
  for (const [pattern, host] of HOST_PRESETS) {
    if (pattern.test(name) && !matches.includes(host)) {
      matches.push(host);
    }
  }
  return matches;
}

type EgressPolicyEditorProps = {
  secretName: string;
  initialHosts: ReadonlyArray<string>;
  initialAllowDirectEnv: boolean;
  saving: boolean;
  onSave: (hosts: string[], allowDirectEnv: boolean) => void;
  onCancel: () => void;
};

export function EgressPolicyEditor({
  secretName,
  initialHosts,
  initialAllowDirectEnv,
  saving,
  onSave,
  onCancel,
}: EgressPolicyEditorProps) {
  const [hosts, setHosts] = useState<string[]>(() => [...initialHosts]);
  const [allowDirectEnv, setAllowDirectEnv] = useState(initialAllowDirectEnv);
  const [draft, setDraft] = useState("");
  const suggestions = suggestHostsForKey(secretName).filter(
    (h) => !hosts.includes(h),
  );

  const addHost = (raw: string) => {
    const cleaned = raw
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .replace(/\/.*$/, "");
    if (!cleaned || hosts.includes(cleaned)) {
      setDraft("");
      return;
    }
    setHosts((prev) => [...prev, cleaned]);
    setDraft("");
  };

  return (
    <div className="mt-3 rounded-xl border border-brand-blue/25 bg-surface-1/80 p-3.5 text-xs">
      <div className="flex items-start gap-2">
        <HiMiniGlobeAlt
          className="mt-0.5 h-4 w-4 shrink-0 text-brand-blue"
          aria-hidden="true"
        />
        <div className="min-w-0 flex-1 space-y-2.5">
          <p className="leading-5 text-brand-dark/80">
            <strong className="font-semibold text-brand-dark">
              Allowed egress hosts:
            </strong>{" "}
            only these HTTPS hosts can receive this secret via{" "}
            <code className="font-mono">hol-guard secrets run</code>. Requests
            to any other host return <code className="font-mono">403</code>.
          </p>

          {hosts.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {hosts.map((host) => (
                <span
                  key={host}
                  className="inline-flex items-center gap-1 rounded-full border border-brand-blue/30 bg-white px-2.5 py-1 font-mono text-[11px] font-medium text-brand-dark"
                >
                  {host}
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() =>
                      setHosts((prev) => prev.filter((item) => item !== host))
                    }
                    className="rounded-full p-0.5 text-brand-dark/50 hover:text-red-700"
                    aria-label={`Remove ${host}`}
                  >
                    <HiMiniXMark className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </span>
              ))}
            </div>
          ) : null}

          <div className="flex flex-wrap items-center gap-2">
            <input
              value={draft}
              disabled={saving}
              onChange={(event) => setDraft(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") {
                  event.preventDefault();
                  addHost(draft);
                }
              }}
              placeholder="api.openai.com"
              aria-label={`Add allowed host for ${secretName}`}
              spellCheck={false}
              className="min-h-9 min-w-[180px] flex-1 rounded-lg border border-brand-dark/15 bg-white px-2.5 font-mono text-xs text-brand-dark outline-none focus:border-brand-blue"
            />
            <button
              type="button"
              disabled={saving || !draft.trim()}
              onClick={() => addHost(draft)}
              className="inline-flex min-h-9 items-center gap-1 rounded-lg border border-brand-dark/15 bg-white px-3 font-semibold text-brand-dark hover:bg-surface-1 disabled:opacity-40"
            >
              <HiMiniPlus className="h-3.5 w-3.5" aria-hidden="true" />
              Add host
            </button>
          </div>

          {suggestions.length > 0 ? (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-brand-dark/60">Suggested:</span>
              {suggestions.map((host) => (
                <button
                  key={host}
                  type="button"
                  disabled={saving}
                  onClick={() => addHost(host)}
                  className="inline-flex min-h-7 items-center gap-1 rounded-full border border-dashed border-brand-blue/40 bg-white px-2.5 font-mono text-[11px] font-medium text-brand-blue hover:bg-brand-blue/[0.05]"
                >
                  + {host}
                </button>
              ))}
            </div>
          ) : null}

          <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-brand-dark/10 bg-white px-2.5 py-2 text-[11px] leading-4 text-brand-dark/75">
            <input
              type="checkbox"
              checked={allowDirectEnv}
              disabled={saving}
              onChange={(event) => setAllowDirectEnv(event.target.checked)}
              className="mt-0.5 h-3.5 w-3.5 shrink-0 rounded border-brand-dark/30 text-brand-blue focus:ring-brand-blue"
            />
            <span>
              <strong className="font-semibold text-brand-dark">
                Allow direct env injection
              </strong>{" "}
              (only when no egress hosts are listed, e.g. for{" "}
              <code className="font-mono">DATABASE_URL</code> with{" "}
              <code className="font-mono">--direct-env</code>).
            </span>
          </label>

          <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={saving}
              onClick={onCancel}
              className="min-h-9 rounded-lg px-3 font-semibold text-brand-dark/70 hover:bg-white disabled:opacity-40"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={saving}
              onClick={() => onSave(hosts, allowDirectEnv)}
              className="min-h-9 rounded-lg bg-brand-blue px-3.5 font-semibold text-white hover:bg-brand-dark disabled:opacity-45"
            >
              {saving ? "Saving…" : "Save hosts"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
