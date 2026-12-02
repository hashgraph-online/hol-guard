import { HiMiniGlobeAlt } from "react-icons/hi2";

import { BROWSER_AREA_HREF } from "../browser-area/browser-area-model";
import { followExtensionsLink } from "./integrations-route";

/** The Extensions header's way into the Browser area. Providers and driver profiles live in Settings > Browser. */
export function BrowserAreaHeaderLink() {
  return (
    <a
      className="guard-extensions-chip inline-flex items-center gap-1.5"
      data-testid="browser-area-action"
      href={BROWSER_AREA_HREF}
      onClick={(event) => followExtensionsLink(event, BROWSER_AREA_HREF)}
    >
      <HiMiniGlobeAlt className="size-4" aria-hidden="true" />
      Browser
    </a>
  );
}
