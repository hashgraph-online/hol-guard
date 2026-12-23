import { useEffect, useState, type ComponentProps } from "react";

import { isBrowserAreaPath } from "../browser-area/browser-area-model";
import { BrowserAreaWorkspace } from "../browser-area/browser-area-workspace";
import { ProtectionCenterWorkspace } from "../protection-center/protection-center-workspace";
import { parseIntegrationsRoute } from "./integrations-route";
import { IntegrationsWorkspace } from "./integrations-workspace";

/**
 * `/extensions` routes: the Browser area for `/extensions/browser`, a provider's page for
 * `/extensions/provider.<slug>`, a redirect to Settings > Browser for the retired
 * `/extensions/integrations`, and the Protection Center for everything else.
 */
export function ExtensionsRouteSwitch(props: ComponentProps<typeof ProtectionCenterWorkspace>) {
  const [path, setPath] = useState(() => window.location.pathname);
  useEffect(() => {
    const onPopState = () => setPath(window.location.pathname);
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);
  if (isBrowserAreaPath(path)) return <BrowserAreaWorkspace />;
  const route = parseIntegrationsRoute(path);
  return route ? <IntegrationsWorkspace route={route} /> : <ProtectionCenterWorkspace {...props} />;
}
