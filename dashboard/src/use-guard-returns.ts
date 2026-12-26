import { useEffect, useRef, useState } from "react";

type Reach = "loading" | "error" | "ready";

/** Counts the times Guard answered again after it could not be reached. */
export function createReturnCounter() {
  let away = false;
  let returns = 0;
  return (reach: Reach): number => {
    if (reach === "error") away = true;
    if (reach === "ready" && away) {
      away = false;
      returns += 1;
    }
    return returns;
  };
}

/** Changes each time Guard comes back, so data that failed to load while it was away is read again. */
export function useGuardReturns(reach: Reach): number {
  const [returns, setReturns] = useState(0);
  const counter = useRef<ReturnType<typeof createReturnCounter> | null>(null);
  counter.current ??= createReturnCounter();
  useEffect(() => {
    if (counter.current) setReturns(counter.current(reach));
  }, [reach]);
  return returns;
}
