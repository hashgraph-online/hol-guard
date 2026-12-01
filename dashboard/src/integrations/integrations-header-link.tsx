import { BROWSER_AREA_HREF } from "../browser-area/browser-area-model";
import { followExtensionsLink, INTEGRATIONS_HREF } from "./integrations-route";

/** The Extensions header's way into the Integrations page. */
export function IntegrationsHeaderLink() {
  return (
    <a
      className="guard-extensions-chip"
      data-testid="integrations-action"
      href={INTEGRATIONS_HREF}
      onClick={(event) => followExtensionsLink(event, INTEGRATIONS_HREF)}
    >
      Integrations
    </a>
  );
}

/** The Extensions header's way into the Browser area. */
export function BrowserAreaHeaderLink() {
  return (
    <a
      className="guard-extensions-chip"
      data-testid="browser-area-action"
      href={BROWSER_AREA_HREF}
      onClick={(event) => followExtensionsLink(event, BROWSER_AREA_HREF)}
    >
      Browser
    </a>
  );
}
