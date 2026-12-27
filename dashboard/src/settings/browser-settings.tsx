import { useEffect, useId, useState, type ChangeEvent } from "react";
import { HiMiniChevronRight, HiMiniCommandLine, HiMiniGlobeAlt } from "react-icons/hi2";

import { BrowserProtectionApiError, fetchBrowserDrivers, type BrowserDriverRow } from "../browser-area/browser-area-api";
import { BROWSER_AREA_HREF, browserErrorMessage } from "../browser-area/browser-area-model";
import { ACTION, IconTile } from "../browser-area/browser-area-rows";
import { followExtensionsLink } from "../integrations/integrations-route";
import { ProviderListPanel } from "../integrations/integrations-workspace";
import { SettingsFormSection, SettingsToggleRow } from "./settings-row-primitives";

/** One installed driver profile. The ids and digests sit behind a disclosure so the row stays plain. */
export function BrowserDriversView(props: { drivers: BrowserDriverRow[] }) {
  if (props.drivers.length === 0) return <p className="py-3 text-sm text-brand-dark/80">No driver profile is installed.</p>;
  return (
    <>
      {props.drivers.map((driver) => (
        <div key={driver.id} className="flex flex-wrap items-start gap-x-4 gap-y-2 py-3">
          <IconTile icon={HiMiniCommandLine} tone={driver.publisherVerified ? "safe" : "neutral"} small />
          <div className="min-w-0 flex-1 basis-56">
            <p className="font-medium text-brand-dark">{driver.name}</p>
            <p className="text-sm text-brand-dark/70">
              {driver.publisherVerified ? `Verified publisher: ${driver.publisherName}` : `Published by ${driver.publisherName || "an unknown publisher"}`} ·{" "}
              {driver.toolCount} {driver.toolCount === 1 ? "tool" : "tools"}
            </p>
            <details className="mt-1 text-xs text-brand-dark/70">
              <summary className="inline-flex min-h-8 cursor-pointer items-center font-medium text-brand-blue">Profile details</summary>
              <dl className="mt-1 grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[max-content_1fr]">
                {(
                  [
                    ["Trust", driver.trustClass],
                    ["Assumed profile", driver.profileModeDefault],
                    ["Profile id", driver.id],
                    ["Profile digest", driver.profileDigest ?? "none"],
                  ] as const
                ).map(([term, value]) => (
                  <div key={term} className="contents">
                    <dt className="font-medium">{term}</dt>
                    <dd className="break-all font-mono">{value}</dd>
                  </div>
                ))}
              </dl>
            </details>
          </div>
        </div>
      ))}
    </>
  );
}

type DriversLoad = { kind: "loading" } | { kind: "error"; code: string } | { kind: "ready"; drivers: BrowserDriverRow[] };

function BrowserDrivers() {
  const [load, setLoad] = useState<DriversLoad>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    setLoad({ kind: "loading" });
    fetchBrowserDrivers().then(
      (drivers) => live && setLoad({ kind: "ready", drivers }),
      (error: unknown) => live && setLoad({ kind: "error", code: error instanceof BrowserProtectionApiError ? error.code : "browser_request_failed" }),
    );
    return () => {
      live = false;
    };
  }, [attempt]);
  if (load.kind === "loading") return <p className="py-3 text-sm text-brand-dark/70">Loading driver profiles</p>;
  if (load.kind === "error") {
    return (
      <div role="alert" className="flex flex-wrap items-center justify-between gap-3 py-3">
        <p className="min-w-0 flex-1 basis-56 text-sm text-brand-dark/80">{browserErrorMessage(load.code)}</p>
        <button type="button" className={ACTION} onClick={() => setAttempt((value) => value + 1)}>
          Try again
        </button>
      </div>
    );
  }
  return <BrowserDriversView drivers={load.drivers} />;
}

/** Where daily browser protection lives. The tab only holds setup; sessions, grants and sites stay on that page. */
export function BrowserSettingsLink() {
  return (
    <a
      href={BROWSER_AREA_HREF}
      onClick={(event) => followExtensionsLink(event, BROWSER_AREA_HREF)}
      className="flex min-h-11 items-center gap-3 rounded-xl border border-brand-dark/10 bg-white px-4 py-3 text-sm hover:bg-slate-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40"
    >
      <IconTile icon={HiMiniGlobeAlt} small />
      <span className="min-w-0 flex-1">
        <span className="block font-semibold text-brand-dark">Live browser sessions, grants and sites</span>
        <span className="block text-brand-dark/70">Open Browser in Extensions to see what agents are doing and what Guard remembers.</span>
      </span>
      <HiMiniChevronRight className="size-4 text-brand-dark/50" aria-hidden="true" />
    </a>
  );
}

/** The limit Guard uses when nobody set one. */
export const DEFAULT_BROWSER_ASK_CAP = 5;

export type BrowserAskLimit = {
  /** The person's own limit, or undefined while the default applies. */
  value: number | undefined;
  locked: boolean;
  onChange: (event: ChangeEvent<HTMLInputElement>) => void;
};

/** How many different browser approvals one agent session may ask for in ten minutes before Guard pauses it. */
export function BrowserAskLimitField(props: BrowserAskLimit) {
  const hint = useId();
  return (
    <label className="block py-3">
      <span className="text-sm font-medium text-brand-dark">Approvals per session in ten minutes</span>
      <input
        type="number"
        min={1}
        max={100}
        value={props.value ?? DEFAULT_BROWSER_ASK_CAP}
        disabled={props.locked}
        aria-describedby={hint}
        onChange={props.onChange}
        className="mt-2 block min-h-11 w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm disabled:cursor-not-allowed disabled:opacity-60 sm:max-w-40"
      />
      <span id={hint} className="mt-2 block text-sm text-brand-dark/70">
        {props.locked ? "Your organization sets this limit." : `From 1 to 100. Guard uses ${DEFAULT_BROWSER_ASK_CAP} unless you change it.`}
      </span>
    </label>
  );
}

const BROWSER_RULES = [
  {
    key: "browser_own_browser_allowed",
    byDefault: true,
    label: "Let agents use your own browser",
    description: "Off keeps agents to browsers that hold none of your sign-ins.",
  },
  {
    key: "browser_high_stakes_always_ask",
    byDefault: false,
    label: "Ask every time for high-stakes steps",
    description: "Paying, sending and deleting ask each time, even where you chose Always allow.",
  },
  {
    key: "browser_site_bound_passwords",
    byDefault: false,
    label: "Only type saved passwords",
    description: "Guard refuses a password an agent types itself. One saved for the site still works.",
  },
  {
    key: "browser_relay_required",
    byDefault: false,
    label: "Require protocol protection for your own browser",
    description: "Guard refuses your own browser unless it can watch the connection to it.",
  },
  {
    key: "browser_pinned_drivers_only",
    byDefault: false,
    label: "Only exact driver versions",
    description: "Guard refuses a browser driver whose setup does not name one exact version.",
  },
] as const;

export type BrowserRuleKey = (typeof BROWSER_RULES)[number]["key"];

export type BrowserRules = {
  /** The saved choices. A key is absent while its default applies. */
  values: Partial<Record<BrowserRuleKey, boolean>>;
  locked: (key: BrowserRuleKey) => boolean;
  onChange: (key: BrowserRuleKey, value: boolean) => void;
};

/** One switch per stricter browser rule. A rule the organization locked says so and cannot be changed. */
export function BrowserRulesFields(props: BrowserRules) {
  return (
    <>
      {BROWSER_RULES.map((rule) => {
        const locked = props.locked(rule.key);
        return (
          <SettingsToggleRow
            key={rule.key}
            label={rule.label}
            description={locked ? `${rule.description} Your organization sets this.` : rule.description}
            checked={props.values[rule.key] ?? rule.byDefault}
            disabled={locked}
            onChange={(value) => props.onChange(rule.key, value)}
          />
        );
      })}
    </>
  );
}

/** Settings > Browser: the setup behind browser protection. Providers add checks; driver profiles say which tools Guard knows. */
export function BrowserSettings(props: { askLimit?: BrowserAskLimit; rules?: BrowserRules }) {
  return (
    <div className="flex min-h-0 flex-1 flex-col space-y-6">
      <BrowserSettingsLink />
      {props.askLimit === undefined ? null : (
        <SettingsFormSection
          title="Too many asks"
          description="When one agent session asks for more browser approvals than this, Guard pauses it and asks you once what to do."
        >
          <BrowserAskLimitField {...props.askLimit} />
        </SettingsFormSection>
      )}
      {props.rules === undefined ? null : (
        <SettingsFormSection title="Browser rules" description="Limits that hold for every agent on this computer.">
          <BrowserRulesFields {...props.rules} />
        </SettingsFormSection>
      )}
      <SettingsFormSection
        title="Security providers"
        description="Connect a security provider to add its checks to browser actions. Guard sends a provider only the facts its page lists."
      >
        <ProviderListPanel />
      </SettingsFormSection>
      <SettingsFormSection
        title="Driver profiles"
        description="The browser tools Guard knows how to read. A tool without a profile is reviewed more carefully."
      >
        <BrowserDrivers />
      </SettingsFormSection>
    </div>
  );
}
