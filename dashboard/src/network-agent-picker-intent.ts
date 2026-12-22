import { useLayoutEffect, useState, type RefObject } from "react";

const PICKER_INTENT = "add-local-agent";

export function useClusterAgentPicker(
  route: string,
  isCluster: boolean,
  canFocus: boolean,
  workspace: RefObject<HTMLDivElement | null>,
  navigate: (path: string) => void,
  showAgents: (route: string) => void,
): (target: string) => void {
  const [focusRoute, setFocusRoute] = useState<string | null>(null);
  useLayoutEffect(() => {
    if (!isCluster || typeof window === "undefined") return;
    const url = new URL(window.location.href);
    if (url.pathname !== route || url.searchParams.get(PICKER_INTENT) !== "1") return;
    url.searchParams.delete(PICKER_INTENT);
    window.history.replaceState(window.history.state, "", url);
    showAgents(route);
    setFocusRoute(route);
  }, [isCluster, route, showAgents]);

  useLayoutEffect(() => {
    if (focusRoute === null) return;
    if (focusRoute !== route) {
      // The new route may already have supplied its own picker intent.
      setFocusRoute(pending => pending === focusRoute ? null : pending);
      return;
    }
    if (!canFocus) return;
    const heading = workspace.current?.querySelector<HTMLElement>("[data-local-agent-title], [data-enrollment-title]");
    if (!heading) return;
    heading.focus();
    setFocusRoute(null);
  }, [canFocus, focusRoute, route, workspace]);

  return target => {
    if (target !== route) {
      // Navigation may load a newer dashboard document. Carry only UI intent
      // to the selected Cluster, never a registration action or its data.
      navigate(`${target}?${PICKER_INTENT}=1`);
      return;
    }
    showAgents(route);
    setFocusRoute(route);
  };
}
