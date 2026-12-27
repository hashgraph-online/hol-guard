import { useCallback, useLayoutEffect, useState, type RefObject } from "react";
import { focusAfterRender } from "./network-start";

const PICKER_INTENT = "add-local-agent";

export function useClusterAgentPicker(
  route: string,
  isCluster: boolean,
  canFocus: boolean,
  workspace: RefObject<HTMLDivElement | null>,
  navigate: (path: string) => void,
  showAgents: (route: string, app?: string) => void,
): (target: string, app?: string) => void {
  const [focus, setFocus] = useState<{ route: string; app?: string } | null>(null);
  useLayoutEffect(() => {
    if (!isCluster || typeof window === "undefined") return;
    const url = new URL(window.location.href);
    if (url.pathname !== route || url.searchParams.get(PICKER_INTENT) !== "1") return;
    url.searchParams.delete(PICKER_INTENT);
    window.history.replaceState(window.history.state, "", url);
    showAgents(route);
    setFocus({ route });
  }, [isCluster, route, showAgents]);

  useLayoutEffect(() => {
    if (focus === null) return;
    if (focus.route !== route) {
      // The new route may already have supplied its own picker intent.
      setFocus(pending => pending === focus ? null : pending);
      return;
    }
    if (!canFocus) return;
    const target = focus.app && Array.from(workspace.current?.querySelectorAll<HTMLElement>("[data-local-app]") ?? [])
      .find(node => node.dataset.localApp === focus.app);
    const heading = target || workspace.current?.querySelector<HTMLElement>("[data-local-agent-title], [data-enrollment-title]");
    if (!heading) return;
    return focusAfterRender(heading, document.activeElement, () => setFocus(null));
  }, [canFocus, focus, route, workspace]);

  return useCallback((target: string, app?: string) => {
    if (target !== route) {
      // Navigation may load a newer dashboard document. Carry only UI intent
      // to the selected Cluster, never a registration action or its data.
      navigate(`${target}?${PICKER_INTENT}=1`);
      return;
    }
    showAgents(route, app);
    setFocus({ route, app });
  }, [navigate, route, showAgents]);
}
