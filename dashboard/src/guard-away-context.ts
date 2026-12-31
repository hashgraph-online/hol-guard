import { createContext, useContext } from "react";

export const GuardAwayContext = createContext(false);

/** Whether a notice above the page already says that Guard is away, so the page must not say it again. */
export function useGuardAwayNoticeShown(): boolean {
  return useContext(GuardAwayContext);
}

export const GuardReturnsContext = createContext(0);

/** Changes each time Guard comes back, so a page can read again what it showed before the outage. */
export function useGuardReturnCount(): number {
  return useContext(GuardReturnsContext);
}
