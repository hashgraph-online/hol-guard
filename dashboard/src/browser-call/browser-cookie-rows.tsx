import { HiMiniCircleStack } from "react-icons/hi2";
import type { McpFact } from "../mcp-call/mcp-call-types";
import { CardRow } from "./browser-call-parts";

const COOKIE_KEYS = new Set(["browser_cookie_names", "browser_cookie_sites"]);

/** The cookies and the sites a cookie step touches, read from the explanation's facts. */
export function BrowserCookieRows({ facts }: { facts: McpFact[] }) {
  const rows = facts.filter((fact) => fact.key !== undefined && COOKIE_KEYS.has(fact.key));
  return (
    <>
      {rows.map((fact) => (
        <div key={fact.key} data-browser-fact={fact.key}>
          <CardRow icon={HiMiniCircleStack} label={fact.label}>
            <span className="break-words text-brand-dark">{fact.value}</span>
          </CardRow>
        </div>
      ))}
    </>
  );
}
