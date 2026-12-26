import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { HiMiniArrowLeft, HiMiniArrowTopRightOnSquare, HiMiniCheckBadge, HiMiniChevronRight, HiMiniShieldCheck } from "react-icons/hi2";

import { BROWSER_SETTINGS_HREF } from "../browser-area/browser-area-model";
import { IconTile } from "../browser-area/browser-area-rows";

import { guardIsUnreachable } from "../home-runtime-error";
import { usePageRead } from "../page-read";
import { fetchDiscoveryPlacements } from "../protection-center/discovery-family";
import { sponsoredCardLabel } from "../protection-center/extensions-discover-model";
import { useDiscoveryFeed } from "../protection-center/extensions-discovery-feed";
import { joinProviderPlacements, sponsoredProviderIds } from "../protection-center/provider-placements";
import { EXTENSION_CHIP_CLASS, EXTENSION_PANEL_CLASS, EXTENSION_ROW_CLASS } from "../protection-center/protection-surface";
import { ExtensionsLoadError, ExtensionsLoadingState, ExtensionsNotFound } from "../protection-center/protection-workspace-states";
import {
  capabilityChecks,
  capabilityLabel,
  effectLabel,
  factDescription,
  factIsOptIn,
  providerErrorMessage,
  providerStateLabel,
} from "./integrations-copy";
import { ProviderConnectDialog } from "./provider-connect-dialog";
import { ProviderNoiseSection } from "./provider-noise-section";
import { ProviderTrialSection } from "./provider-trial-section";
import { ProviderQuietedSection } from "./provider-quieted-section";
import { followExtensionsLink, navigateExtensions, providerHref, redirectToBrowserSettings, type IntegrationsRoute } from "./integrations-route";
import {
  fetchProviderDetail,
  fetchProviderList,
  ProviderIntegrationApiError,
  safeHttpsUrl,
  type ProviderDetail,
  type ProviderState,
  type ProviderSummary,
} from "./provider-integrations-api";

const NO_SPONSORS: ReadonlySet<string> = new Set();

type Load<T> = { kind: "loading" } | { kind: "error"; code: string; unreachable: boolean } | { kind: "ready"; value: T };

/**
 * Reads once on mount. `restart` starts over from the loading state. `refresh` reads again and keeps
 * what is on screen until the answer arrives, and if the read fails, so a focused control or an open
 * dialog is not unmounted underneath the person using it. `again` is for the error card's retries.
 */
function useLoad<T>(read: (signal: AbortSignal) => Promise<T>) {
  const [state, setState] = useState<Load<T>>({ kind: "loading" });
  const showLoading = useCallback(() => setState({ kind: "loading" }), []);
  const { fresh, again } = usePageRead(read, showLoading, (answer) => {
    if ("value" in answer) {
      setState({ kind: "ready", value: answer.value });
      return;
    }
    const code = answer.error instanceof ProviderIntegrationApiError ? answer.error.code : "provider_request_failed";
    const unreachable = answer.error instanceof Error && guardIsUnreachable(answer.error.message);
    // A failed refresh keeps the page that is already shown: swapping it for the error card
    // would remove the control that just regained focus, or an open dialog and what it holds.
    setState((current) => (current.kind === "ready" ? current : { kind: "error", code, unreachable }));
  });
  const restart = useCallback(() => {
    showLoading();
    void fresh();
  }, [fresh, showLoading]);
  return { state, restart, refresh: fresh, again };
}

function BackLink(props: { href: string; label: string }) {
  return (
    <a
      href={props.href}
      onClick={(event) => followExtensionsLink(event, props.href)}
      className="inline-flex min-h-11 items-center gap-1.5 text-sm font-medium text-brand-blue"
    >
      <HiMiniArrowLeft className="size-4" aria-hidden="true" />
      {props.label}
    </a>
  );
}

const STATE_TONE: Record<ProviderState, string> = {
  connected: "guard-extensions-tone-safe",
  not_connected: "",
  key_invalid: "guard-extensions-tone-danger",
  disabled: "guard-extensions-tone-attention",
};

export function ProviderStateChip(props: { state: ProviderState }) {
  return <span className={`${EXTENSION_CHIP_CLASS} ${STATE_TONE[props.state]}`}>{providerStateLabel(props.state)}</span>;
}

/** Marks the loopback provider a live test run serves, so nobody mistakes it for a real integration. */
export function FixtureChip(props: { fixture: boolean }) {
  if (!props.fixture) return null;
  return (
    <span className={`${EXTENSION_CHIP_CLASS} guard-extensions-tone-attention`} title="Served by a local test run. Not a real provider.">
      Test fixture
    </span>
  );
}

export function VerificationLabel(props: { verified: boolean; publisher?: string }) {
  if (props.verified) {
    return (
      <span className="inline-flex items-center gap-1 text-sm text-brand-dark/80">
        <HiMiniCheckBadge className="size-4 text-brand-blue" aria-hidden="true" />
        {props.publisher ? `Verified publisher: ${props.publisher}` : "Verified publisher"}
      </span>
    );
  }
  return (
    <span className="text-sm text-brand-dark/70">
      {props.publisher ? `Published by ${props.publisher}. HOL has not verified this publisher.` : "Unverified publisher"}
    </span>
  );
}

/** A provider with a live paid placement. The label changes its place in the list, never what Guard does. */
function SponsoredChip(props: { sponsored: boolean }) {
  if (!props.sponsored) return null;
  return (
    <span className="guard-sponsor-label" data-sponsored-label title="Paid placement. Nothing connects until you add your own key.">
      {sponsoredCardLabel(false)}
    </span>
  );
}

/** Sponsored providers lead; the rest keep the order Guard ships them in. */
export function orderProviders(providers: readonly ProviderSummary[], sponsoredIds: ReadonlySet<string>): ProviderSummary[] {
  return [...providers.filter((p) => sponsoredIds.has(p.id)), ...providers.filter((p) => !sponsoredIds.has(p.id))];
}

/**
 * The provider rows of Settings > Browser: one ruled row per provider, a sponsored label only when
 * a live placement names it, and the provider's own page one click away.
 */
export function ProviderListView(props: { providers: ProviderSummary[]; sponsoredIds?: ReadonlySet<string> }) {
  const sponsoredIds = props.sponsoredIds ?? NO_SPONSORS;
  if (props.providers.length === 0) {
    return <p className="py-3 text-sm text-brand-dark/80">No provider integrations ship with this version of Guard yet.</p>;
  }
  return (
    <>
      {orderProviders(props.providers, sponsoredIds).map((provider) => (
        <a
          key={provider.id}
          href={providerHref(provider.id)}
          onClick={(event) => followExtensionsLink(event, providerHref(provider.id))}
          className="flex min-h-11 flex-wrap items-center gap-x-4 gap-y-2 py-3 hover:bg-slate-50/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/40"
        >
          <IconTile icon={HiMiniShieldCheck} tone={provider.state === "connected" ? "safe" : "neutral"} small />
          <span className="min-w-0 flex-1 basis-56">
            <span className="block font-medium text-brand-dark">{provider.name}</span>
            <span className="block text-sm text-brand-dark/70">{provider.summary}</span>
            <span className="mt-0.5 block text-xs text-brand-dark/60">{provider.capabilities.map(capabilityLabel).join(", ")}</span>
          </span>
          <span className="flex items-center gap-2">
            <SponsoredChip sponsored={sponsoredIds.has(provider.id)} />
            <FixtureChip fixture={provider.fixture} />
            <ProviderStateChip state={provider.state} />
            <HiMiniChevronRight className="size-4 text-brand-dark/50" aria-hidden="true" />
          </span>
        </a>
      ))}
    </>
  );
}

function ExternalLink(props: { href: string | null; label: string }) {
  const href = safeHttpsUrl(props.href);
  if (!href) return null;
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center gap-1 text-sm font-medium text-brand-blue">
      {props.label}
      <HiMiniArrowTopRightOnSquare className="size-4" aria-hidden="true" />
    </a>
  );
}

export function ProviderDetailView(props: { detail: ProviderDetail; onConnect: () => void; onChanged?: () => void }) {
  const { detail } = props;
  const { summary } = detail;
  const optInNote = (fact: string) =>
    !factIsOptIn(fact) ? "" : detail.enabledOptInFacts.includes(fact) ? " (you turned this on)" : " (only if you turn it on)";
  const connectLabel = summary.state === "connected" ? "Replace key" : "Connect";
  return (
    <div className="w-full space-y-4" data-testid="provider-detail-view">
      <BackLink href={BROWSER_SETTINGS_HREF} label="Browser settings" />
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold text-brand-dark">{summary.name}</h1>
          <p className="mt-1 text-sm text-brand-dark/70">{summary.summary}</p>
          <div className="mt-2">
            <VerificationLabel verified={summary.verified} publisher={detail.publisherName} />
          </div>
        </div>
        <div className="flex items-center gap-3">
          <FixtureChip fixture={summary.fixture} />
          <ProviderStateChip state={summary.state} />
          <button
            type="button"
            onClick={props.onConnect}
            className="min-h-11 rounded-xl bg-brand-blue px-4 text-sm font-semibold text-white"
          >
            {connectLabel}
          </button>
        </div>
      </header>
      <section aria-labelledby="provider-checks" className={EXTENSION_PANEL_CLASS}>
        <h2 id="provider-checks" className="text-base font-semibold text-brand-dark">What it checks</h2>
        <ul className="mt-3 space-y-3">
          {detail.settings.map((setting) => (
            <li key={setting.capability}>
              <p className="font-medium text-brand-dark">{capabilityLabel(setting.capability)}</p>
              {capabilityChecks(setting.capability) ? (
                <p className="text-sm text-brand-dark/70">{capabilityChecks(setting.capability)}</p>
              ) : null}
              {summary.state === "connected" ? (
                <p className="mt-1 text-xs text-brand-dark/60">
                  {effectLabel(setting.effect)}
                  {setting.requireFreshCheck ? " · waits for a fresh check" : ""}
                </p>
              ) : null}
            </li>
          ))}
        </ul>
      </section>
      {summary.state === "connected" ? <ProviderTrialSection comparisons={detail.comparisons} /> : null}
      {summary.state === "connected" ? <ProviderNoiseSection noise={detail.noise} /> : null}
      <ProviderQuietedSection
        providerId={summary.id}
        providerName={summary.name}
        reasons={detail.quietedReasons}
        onChanged={props.onChanged ?? (() => undefined)}
      />
      <section aria-labelledby="provider-shares" className={EXTENSION_PANEL_CLASS}>
        <h2 id="provider-shares" className="text-base font-semibold text-brand-dark">What leaves this device</h2>
        <p className="mt-1 text-sm text-brand-dark/70">Each lookup sends only these facts. Page contents and form data stay here. Your API key goes only to the provider's hosts, to authenticate each lookup.</p>
        <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-brand-dark">
          {detail.shares.map((fact) => (
            <li key={fact}>
              {factDescription(fact)}
              {optInNote(fact)}
            </li>
          ))}
        </ul>
        <p className="mt-3 text-sm text-brand-dark/70">
          Guard calls only {detail.hosts.length === 1 ? "this host" : "these hosts"}:{" "}
          <span className="font-mono break-all">{detail.hosts.join(", ")}</span>
        </p>
      </section>
      <section aria-labelledby="provider-publisher" className={EXTENSION_PANEL_CLASS}>
        <h2 id="provider-publisher" className="text-base font-semibold text-brand-dark">Publisher and terms</h2>
        <p className="mt-1 text-sm text-brand-dark/80">{detail.publisherName}</p>
        <div className="mt-2 flex flex-wrap gap-x-4">
          <ExternalLink href={detail.publisherUrl} label="Publisher site" />
          <ExternalLink href={detail.privacyUrl} label="Privacy policy" />
          <ExternalLink href={detail.termsUrl} label="Terms" />
        </div>
      </section>
    </div>
  );
}

/** The provider list with its own load and error states, for Settings > Browser. */
export function ProviderListPanel() {
  const { state, again } = useLoad(fetchProviderList);
  // The paid label comes only from a live placement in the discovery feed, never from a manifest.
  const feed = useDiscoveryFeed(true, fetchDiscoveryPlacements);
  const placements = feed.status === "ready" ? feed.projection?.snapshot.placements ?? [] : [];
  const providers = state.kind === "ready" ? state.value : [];
  const sponsored = useMemo(() => sponsoredProviderIds(joinProviderPlacements(placements, providers, Date.now())), [placements, providers]);
  if (state.kind === "loading") return <ExtensionsLoadingState label="Loading providers" />;
  if (state.kind === "error") {
    return <ExtensionsLoadError title="Providers unavailable" detail={providerErrorMessage(state.code)} unreachable={state.unreachable} onRetry={again} />;
  }
  return <ProviderListView providers={state.value} sponsoredIds={sponsored} />;
}

/** The old Integrations page lives in Settings now; send the person there and keep the URL honest. */
function MovedToBrowserSettings() {
  useEffect(() => redirectToBrowserSettings(), []);
  return <ExtensionsLoadingState label="Opening Browser settings" />;
}

function ProviderDetailPage(props: { providerId: string }) {
  const read = useCallback((signal: AbortSignal) => fetchProviderDetail(props.providerId, signal), [props.providerId]);
  const { state, restart, refresh, again } = useLoad(read);
  const [connecting, setConnecting] = useState(false);
  const connectingRef = useRef(false);
  const openConnect = (open: boolean) => {
    connectingRef.current = open;
    setConnecting(open);
  };
  // A reload unmounts the page, so an Undo that finishes while the connection dialog is open must
  // not reload and discard what the person typed. Closing the dialog reloads instead.
  const reloadAfterUndo = useCallback(() => {
    if (!connectingRef.current) restart();
  }, [restart]);
  if (state.kind === "loading") return <ExtensionsLoadingState label="Loading provider" />;
  if (state.kind === "error" && state.code === "provider_not_found") {
    return (
      <ExtensionsNotFound
        title="Provider not found"
        detail={providerErrorMessage(state.code)}
        onBack={() => navigateExtensions(BROWSER_SETTINGS_HREF)}
      />
    );
  }
  if (state.kind === "error") {
    return <ExtensionsLoadError title="Provider unavailable" detail={providerErrorMessage(state.code)} unreachable={state.unreachable} onRetry={again} />;
  }
  return (
    <>
      <ProviderDetailView detail={state.value} onConnect={() => openConnect(true)} onChanged={reloadAfterUndo} />
      {connecting ? (
        <ProviderConnectDialog
          providerId={props.providerId}
          name={state.value.summary.name}
          obtainUrl={state.value.obtainUrl}
          onClose={() => {
            openConnect(false);
            // Refresh in place: reloading from the loading state would unmount the Connect button
            // and drop the focus the dialog hands back when it closes.
            void refresh();
          }}
        />
      ) : null}
    </>
  );
}

export function IntegrationsWorkspace(props: { route: IntegrationsRoute }) {
  return props.route.kind === "integrations" ? (
    <MovedToBrowserSettings />
  ) : (
    <ProviderDetailPage key={props.route.providerId} providerId={props.route.providerId} />
  );
}
