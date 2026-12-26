import { createContext, useContext } from "react";

export const GuardAwayContext = createContext(false);

/** Whether a notice above the page already says that Guard is away, so the page must not say it again. */
export function useGuardAwayNoticeShown(): boolean {
  return useContext(GuardAwayContext);
}
