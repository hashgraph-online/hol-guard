import { HiMiniArrowTopRightOnSquare } from "react-icons/hi2";

import { BROWSER_AREA_HREF } from "../browser-area/browser-area-model";
import { navigateExtensions } from "../integrations/integrations-route";
import { advertiseUrl } from "./extensions-discover-model";

/**
 * The Extensions page and the Browser page are two areas of one section. Both headers show the
 * same tabs, so either area is one click from the other, and both end their header with the same
 * contribute and sponsor actions, so neither is a dead end.
 */
export type ExtensionsArea = "extensions" | "browser";

export const EXTENSIONS_AREA_TABS: Array<{ value: ExtensionsArea; label: string; id: string }> = [
  { value: "extensions", label: "Extensions", id: "extensions-area-tab-extensions" },
  { value: "browser", label: "Browser", id: "extensions-area-tab-browser" },
];

const EXTENSIONS_AREA_HREFS: Record<ExtensionsArea, string> = {
  extensions: "/extensions",
  browser: BROWSER_AREA_HREF,
};

/** Switch area in place. Choosing the area that is already open does nothing. */
export function openExtensionsArea(area: ExtensionsArea, current: ExtensionsArea): void {
  if (area !== current) navigateExtensions(EXTENSIONS_AREA_HREFS[area]);
}

const EXTENSION_DOCS = "https://github.com/hashgraph-online/hol-guard/blob/main/docs/guard/extensions";

/** The guide to contributing a command extension. */
export const COMMAND_EXTENSION_CONTRIBUTE_HREF = `${EXTENSION_DOCS}/contributing.md`;

/** How to contribute a browser driver profile. */
export const BROWSER_DRIVER_CONTRIBUTE_HREF = `${EXTENSION_DOCS}/browser-driver-contributing.md`;

/**
 * The two ways to add to the catalog: contribute one for free, or sponsor a placement. Sponsoring
 * is the same flow everywhere, so the placement does not change with the area.
 */
export function ExtensionPromoteActions(props: { contributeHref: string; contributeLabel: string }) {
  return (
    <>
      <a
        className="guard-extensions-chip gap-1.5"
        data-testid="contribute-extension-action"
        href={props.contributeHref}
        target="_blank"
        rel="noopener noreferrer"
        referrerPolicy="no-referrer"
      >
        {props.contributeLabel}
        <HiMiniArrowTopRightOnSquare className="size-3.5" aria-hidden="true" />
        <span className="sr-only">(opens in a new tab)</span>
      </a>
      <a
        className="guard-extensions-chip gap-1.5"
        data-testid="sponsor-extension-action"
        href={advertiseUrl("extensions_header")}
        target="_blank"
        rel="noopener noreferrer"
        referrerPolicy="no-referrer"
      >
        Sponsor an extension
        <HiMiniArrowTopRightOnSquare className="size-3.5" aria-hidden="true" />
        <span className="sr-only">(opens in a new tab)</span>
      </a>
    </>
  );
}
