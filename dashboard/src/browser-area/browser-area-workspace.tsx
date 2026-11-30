import { useCallback, useEffect, useState } from "react";
import { HiMiniArrowLeft } from "react-icons/hi2";

import { followExtensionsLink } from "../integrations/integrations-route";
import { fetchProviderList, type ProviderSummary } from "../integrations/provider-integrations-api";
import { ExtensionsLoadError, ExtensionsLoadingState } from "../protection-center/protection-workspace-states";
import { BrowserProtectionApiError, fetchBrowserArea, type BrowserAreaData } from "./browser-area-api";
import { BrowserChangePanel, useBrowserChange, type ChangeRequest } from "./browser-area-change";
import { BROWSER_AREA_DENSITIES, browserErrorMessage, densityLabel, siteSections, type BrowserAreaDensity } from "./browser-area-model";
import { DriversSection, GrantsSection, ProvidersSection, SessionsSection, SitesSection } from "./browser-area-sections";

type Load = { kind: "loading" } | { kind: "error"; code: string } | { kind: "ready"; data: BrowserAreaData; providers: ProviderSummary[] | null };

/** Providers are optional on this page: a provider list failure never hides the browser state. */
async function readArea(): Promise<{ data: BrowserAreaData; providers: ProviderSummary[] | null }> {
  const [data, providers] = await Promise.all([fetchBrowserArea(), fetchProviderList().catch(() => null)]);
  return { data, providers };
}

function DensityPicker(props: { density: BrowserAreaDensity; onSelect: (density: BrowserAreaDensity) => void }) {
  return (
    <fieldset className="flex flex-wrap items-center gap-2">
      <legend className="sr-only">How much detail to show</legend>
      {BROWSER_AREA_DENSITIES.map((density) => (
        <label
          key={density}
          className={`inline-flex min-h-11 cursor-pointer items-center rounded-lg border px-4 text-sm font-medium ${
            props.density === density ? "border-brand-blue bg-brand-blue/[0.06] text-brand-blue" : "border-slate-200/70 bg-white text-brand-dark"
          } focus-within:ring-2 focus-within:ring-brand-blue/40`}
        >
          <input type="radio" name="browser-density" value={density} checked={props.density === density} onChange={() => props.onSelect(density)} className="sr-only" />
          {densityLabel(density)}
        </label>
      ))}
    </fieldset>
  );
}

/**
 * The Browser area of the Protection Center: live sessions and their profile posture, what Guard
 * remembers per site, live grants, installed driver profiles and connected providers. Every change
 * goes through a daemon preview and a one-use proof; the density only changes what is shown.
 */
export function BrowserAreaWorkspace() {
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [density, setDensity] = useState<BrowserAreaDensity>("simple");
  const reload = useCallback(() => setAttempt((value) => value + 1), []);
  const change = useBrowserChange(reload);

  useEffect(() => {
    let live = true;
    readArea().then(
      (value) => live && setLoad({ kind: "ready", ...value }),
      (error: unknown) => live && setLoad({ kind: "error", code: error instanceof BrowserProtectionApiError ? error.code : "browser_request_failed" }),
    );
    return () => {
      live = false;
    };
  }, [attempt]);

  const { start } = change;
  const onChange = useCallback((request: ChangeRequest) => void start(request), [start]);

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <a
        href="/extensions"
        onClick={(event) => followExtensionsLink(event, "/extensions")}
        className="inline-flex min-h-11 items-center gap-1.5 text-sm font-medium text-brand-blue"
      >
        <HiMiniArrowLeft className="size-4" aria-hidden="true" />
        Extensions
      </a>
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold text-brand-dark">Browser</h1>
          <p className="mt-1 text-sm text-brand-dark/70">What agents do in a browser, and what Guard remembers for each site.</p>
        </div>
        <DensityPicker density={density} onSelect={setDensity} />
      </header>
      <BrowserChangePanel change={change} />
      {load.kind === "loading" ? (
        <ExtensionsLoadingState label="Loading browser protection" />
      ) : load.kind === "error" ? (
        <ExtensionsLoadError title="Guard could not load browser protection" detail={browserErrorMessage(load.code)} reference={load.code} onRetry={reload} />
      ) : (
        <>
          <SessionsSection sessions={load.data.sessions} density={density} />
          <SitesSection
            sections={siteSections(load.data)}
            promptCounts={load.data.promptCounts}
            density={density}
            busy={change.busy}
            onChange={onChange}
          />
          <GrantsSection grants={load.data.grants} density={density} busy={change.busy} onChange={onChange} />
          <DriversSection drivers={load.data.drivers} density={density} />
          <ProvidersSection providers={load.providers} />
        </>
      )}
    </div>
  );
}
