import type { IconType } from "react-icons";
import { HiMiniCircleStack, HiMiniCodeBracket, HiMiniDocument, HiMiniGlobeAlt } from "react-icons/hi2";
import type { McpFact } from "../mcp-call/mcp-call-types";
import { escapeBidi } from "../mcp-call/mcp-input";
import { CardRow } from "./browser-call-parts";

/** The explanation facts the browser card shows as rows, with the icon each one takes. */
const FACT_ICONS: Record<string, IconType> = {
  browser_local_file: HiMiniDocument,
  browser_local_code: HiMiniCodeBracket,
  browser_local_page: HiMiniGlobeAlt,
  browser_cookie_names: HiMiniCircleStack,
  browser_cookie_sites: HiMiniCircleStack,
};

/**
 * A local target as the browser reads it: a line break stays a break, marked so it is never mistaken
 * for wrapping, and every other control character shows as its escape, so code after a comment or a
 * hidden character in a path cannot hide on one visual line.
 */
export function visibleControls(text: string): string {
  return text.replace(/\r\n|[\u0000-\u001f\u007f-\u009f]/g, (ch) =>
    ch === "\n" || ch === "\r" || ch === "\r\n" ?"↵\n" : `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

/**
 * What a navigation with no web site opens (a local file, code it runs, a page in the address) and
 * the cookies and sites a cookie step touches, read from the explanation's facts.
 */
export function BrowserCookieRows({ facts }: { facts: McpFact[] }) {
  const rows = facts.filter((fact) => fact.key !== undefined && Object.hasOwn(FACT_ICONS, fact.key));
  return (
    <>
      {rows.map((fact) => {
        const local = fact.key?.startsWith("browser_local_") === true;
        return (
          <div key={`${fact.key}:${fact.label}`} data-browser-fact={fact.key}>
            <CardRow icon={FACT_ICONS[fact.key as string]} label={fact.label}>
              <span
                className={
                  local ? "whitespace-pre-wrap break-all font-mono text-[13px] text-brand-dark" : "break-words text-brand-dark"
                }
              >
                {local ? visibleControls(escapeBidi(fact.value)) : escapeBidi(fact.value)}
              </span>
            </CardRow>
          </div>
        );
      })}
    </>
  );
}
