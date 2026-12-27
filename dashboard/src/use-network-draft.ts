import { useLayoutEffect } from "react";

// dashboard-build probes beforeunload before replacing a stale tab. Keep
// drafts in their original component, never in browser storage.
export function useNetworkDraft(dirty: boolean) {
  useLayoutEffect(() => {
    if (!dirty) return;
    function protect(event: BeforeUnloadEvent) {
      event.preventDefault();
      event.returnValue = "";
    }
    window.addEventListener("beforeunload", protect);
    return () => window.removeEventListener("beforeunload", protect);
  }, [dirty]);
}
