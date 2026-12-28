import { useCallback, useState } from "react";

import { guardIsUnreachable } from "../home-runtime-error";
import { usePageRead } from "../page-read";
import { WorkspacePageHeader } from "../workspace-page-header";
import {
  BROWSER_DRIVER_CONTRIBUTE_HREF,
  ExtensionPromoteActions,
  ExtensionsAreaNav,
} from "../protection-center/extensions-area";
import { ExtensionsLoadError, ExtensionsLoadingState, RefreshWhileShown } from "../protection-center/protection-workspace-states";
import { BrowserProtectionApiError, fetchBrowserArea, type BrowserAreaData } from "./browser-area-api";
import { BrowserHero, BrowserSettingsAction, DensityControl } from "./browser-area-chrome";
import { BrowserChangePanel, useBrowserChange, type ChangeRequest } from "./browser-area-change";
import { browserErrorMessage, browserHeroSummary, siteSections, type BrowserAreaDensity } from "./browser-area-model";
import { withRouteStatus } from "./browser-area-routes";
import { PasswordsSection } from "./browser-area-passwords-section";
import { SignedInSection } from "./browser-area-signed-in-section";
import { WeeklyNoteSection } from "./browser-area-weekly-note-section";
import { RoutesSection } from "./browser-area-routes-section";
import { ConnectionsSection } from "./browser-area-connections-section";
import { HoldsSection } from "./browser-area-holds-section";
import { AskAgainStatus, ExpiredAsksSection, useAskAgain } from "./browser-area-asks";
import { ForgetDeviceSection, HistorySection } from "./browser-area-history-section";
import { GrantsSection, SessionsSection } from "./browser-area-live-sections";
import { LiveStripSection, useLiveStrip } from "./browser-area-live-strip";
import { UnlistedToolsSection } from "./browser-area-unlisted-section";
import { SitesSection } from "./browser-area-site-sections";

type Load = { kind: "loading" } | { kind: "error"; code: string; unreachable: boolean } | { kind: "ready"; data: BrowserAreaData };

/**
 * The Browser page of the Protection Center, for daily use: live activity with Pause and Stop,
 * sessions and their profile posture, live grants, and what Guard remembers per site. Setup
 * (providers, driver profiles, the ask limit) is in Settings > Browser. Pause, Continue and Stop
 * act at once; every other change goes through a daemon preview and a one-use proof. The density
 * only changes what is shown.
 */
export function BrowserAreaWorkspace() {
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [density, setDensity] = useState<BrowserAreaDensity>("simple");
  const showLoading = useCallback(() => setLoad({ kind: "loading" }), []);
  // What is on screen stays there when a later read fails, and is read again until it is up to date.
  const [behind, setBehind] = useState(false);
  const { fresh, again } = usePageRead(fetchBrowserArea, showLoading, (answer) => {
    if ("value" in answer) {
      setBehind(false);
      setLoad({ kind: "ready", data: answer.value });
      return;
    }
    const { error } = answer;
    setBehind(true);
    setLoad((current) => (current.kind === "ready" ? current : {
      kind: "error",
      code: error instanceof BrowserProtectionApiError ? error.code : "browser_request_failed",
      unreachable: error instanceof Error && guardIsUnreachable(error.message),
    }));
  });
  const reload = useCallback(() => { void fresh(); }, [fresh]);
  const change = useBrowserChange(reload);
  const asks = useAskAgain(reload);
  const strip = useLiveStrip(reload);

  const { start } = change;
  const onChange = useCallback((request: ChangeRequest) => void start(request), [start]);

  return (
    <div className="w-full space-y-6" data-testid="browser-area-workspace">
      <WorkspacePageHeader
        eyebrow="On this device"
        title="Browser"
        description="What agents do in a browser, and what Guard remembers for each site."
        navigation={<ExtensionsAreaNav active="browser" />}
        actions={
          <>
            <BrowserSettingsAction />
            <ExtensionPromoteActions
              contributeHref={BROWSER_DRIVER_CONTRIBUTE_HREF}
              contributeLabel="Contribute a driver profile"
            />
          </>
        }
      />
      <BrowserChangePanel change={change} />
      <AskAgainStatus announcement={asks.announcement} />
      <LiveStripSection state={strip} busy={change.busy} onChange={onChange} />
      {load.kind === "loading" ? (
        <ExtensionsLoadingState label="Loading browser protection" />
      ) : load.kind === "error" ? (
        <ExtensionsLoadError title="Guard could not load browser protection" detail={browserErrorMessage(load.code)} reference={load.code} unreachable={load.unreachable} onRetry={again} />
      ) : (
        <>
          {behind ? (
            <>
              <RefreshWhileShown run={again} />
              <p role="status" className="text-sm text-brand-dark/75">Guard could not refresh this page yet. It keeps trying on its own.</p>
            </>
          ) : null}
          <BrowserHero summary={withRouteStatus(browserHeroSummary(load.data), load.data.routes)} />
          <div className="flex justify-end">
            <DensityControl density={density} onSelect={setDensity} />
          </div>
          <div className="space-y-10">
            <WeeklyNoteSection revision={load.data} />
            <RoutesSection read={load.data.routes} density={density} />
            <SessionsSection sessions={load.data.sessions} density={density} />
            <ConnectionsSection
              connections={load.data.connections}
              loadError={load.data.connectionsError}
              density={density}
            />
            <UnlistedToolsSection tools={load.data.unlistedTools} status={load.data.unlistedStatus} />
            <HoldsSection holds={load.data.holds} density={density} loadError={load.data.holdsError} onRetry={reload} />
            <ExpiredAsksSection
              asks={load.data.expiredAsks}
              density={density}
              state={asks}
              loadError={load.data.expiredAsksError}
              onRetry={reload}
            />
            <GrantsSection grants={load.data.grants} density={density} busy={change.busy} onChange={onChange} />
            <PasswordsSection passwords={load.data.passwords} loadError={load.data.passwordsError} onChanged={reload} />
            <SignedInSection revision={load.data} />
            <SitesSection
              sections={siteSections(load.data)}
              promptCounts={load.data.promptCounts}
              density={density}
              busy={change.busy}
              onChange={onChange}
            />
            {load.data.history === null && load.data.historyError === null ? null : (
              <>
                <HistorySection history={load.data.history} loadError={load.data.historyError} busy={change.busy} onChange={onChange} />
                <ForgetDeviceSection busy={change.busy} onChange={onChange} />
              </>
            )}
          </div>
        </>
      )}
    </div>
  );
}
