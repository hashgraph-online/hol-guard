import { HiMiniArrowTopRightOnSquare } from "react-icons/hi2";

import { BROWSER_AREA_HREF } from "../browser-area/browser-area-model";
import { followExtensionsLink } from "../integrations/integrations-route";
import { advertiseUrl } from "./extensions-discover-model";

/**
 * The Extensions page and the Browser page are two areas of one section. Both headers show the
 * same navigation, so either area is one click from the other, and both end their header with the
 * same contribute and sponsor actions, so neither is a dead end.
 */
export type ExtensionsArea = "extensions" | "browser";

export const EXTENSIONS_AREAS: Array<{ value: ExtensionsArea; label: string; href: string; id: string }> = [
  { value: "extensions", label: "Extensions", href: "/extensions", id: "extensions-area-link-extensions" },
  { value: "browser", label: "Browser", href: BROWSER_AREA_HREF, id: "extensions-area-link-browser" },
];

type ClickLike = Parameters<typeof followExtensionsLink>[0];

function isPlainClick(event: ClickLike): boolean {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}

/**
 * Links between the areas. They are real links, so a modified click, a middle click and "open in new
 * tab" keep their browser behavior; a plain click switches area in place. Following the link to the
 * area that is already open does nothing.
 */
export function ExtensionsAreaNav(props: { active: ExtensionsArea }) {
  return (
    <nav
      aria-label="Extensions areas"
      data-testid="extensions-area-nav"
      className="flex w-max gap-1 rounded-lg border border-slate-200 bg-slate-50 p-0.5"
    >
      {EXTENSIONS_AREAS.map((area) => {
        const active = props.active === area.value;
        return (
          <a
            key={area.value}
            id={area.id}
            href={area.href}
            aria-current={active ? "page" : undefined}
            onClick={(event) => {
              if (!active) return followExtensionsLink(event, area.href);
              if (isPlainClick(event)) event.preventDefault();
            }}
            className={`whitespace-nowrap rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
              active ? "bg-white text-brand-dark shadow-sm" : "text-slate-500 hover:text-brand-dark"
            }`}
          >
            {area.label}
          </a>
        );
      })}
    </nav>
  );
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
