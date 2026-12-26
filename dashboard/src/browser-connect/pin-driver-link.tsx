import type { ReactNode } from "react";

import { commitDashboardLocation } from "../dashboard-location";
import { guardAwareHref } from "../guard-api";
import { browserConnectPath } from "./browser-connect-api";

/** Opens the connect page on one exact version, where the person sees the one change and confirms it. */
export function PinDriverLink(props: { driver: string; harness: string; version: string; className: string; children: ReactNode }) {
  const path = browserConnectPath({ driver: props.driver, harness: props.harness, version: props.version });
  return (
    <a
      className={props.className}
      href={typeof window === "undefined" ? path : guardAwareHref(path)}
      onClick={(event) => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
        event.preventDefault();
        commitDashboardLocation(guardAwareHref(path));
      }}
    >
      {props.children}
    </a>
  );
}
