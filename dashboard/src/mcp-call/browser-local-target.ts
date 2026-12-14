import { driverArguments } from "../browser-call/browser-files";
import type { McpFact } from "./mcp-call-types";
import { recordOf } from "./mcp-input";

/**
 * What a browser navigation opens when it has no web origin.
 *
 * Core's card names a site only for web pages, so a step that opens a file
 * on this computer, or a page written into the address, used to show no
 * target at all. A `file:` URL is read with the browser's own URL parser and
 * shown decoded, so `.%65nv` reads as `.env` and `file:/notes` and
 * `file:///notes` show the same path. Tabs and line breaks are removed first,
 * as a browser does. A long path keeps its start and its file name.
 */

/**
 * The navigation URL argument names the driver profiles and core read.
 * Profiles differ in order (`targetUrl` before `url` for harness builtins), so
 * the card names an address only when every named key agrees on it.
 */
const URL_KEYS = ["targetUrl", "url", "uri", "href", "link"] as const;
const SHOWN_MAX = 160;
/** A remote file's host gets its own share of the shown text, so a long host cannot push out the file name. */
const HOST_MAX = 48;
const SCHEME = /^([a-z][a-z0-9+.-]*):/i;

function directUrl(input: Record<string, unknown> | null): string | null {
  const values = new Set<string>();
  let raw: string | null = null;
  for (const key of URL_KEYS) {
    const value = input?.[key];
    if (typeof value !== "string") continue;
    values.add(value.trim());
    raw ??= value;
  }
  // Two keys naming different addresses (an empty one included) leave it open which one
  // the driver loads, so the card names neither rather than the wrong one.
  if (values.size !== 1) return null;
  const [only] = values;
  return only.length > 0 ? raw : null;
}

/** CDP commands that take a destination; `Page.reload` and `Page.navigateToHistoryEntry` take none. */
const CDP_DESTINATION = new Set(["Page.navigate", "Target.createTarget"]);

/**
 * The URL Core projects: a Cline call's wrapped `arguments` when present, else the step's own keys.
 * A CDP call names its destination in `params.url`, and only for the commands that load a page.
 */
function urlOf(input: Record<string, unknown> | null, harness: string | null, mcpServer: string | null): string | null {
  const args = driverArguments(input, harness, mcpServer);
  if (typeof args?.method === "string") {
    const params = recordOf(args.params);
    return CDP_DESTINATION.has(args.method) && params !== null ? directUrl({ url: params.url }) : null;
  }
  return directUrl(args);
}

/** The URL as a browser reads it: outer controls and spaces trimmed, tabs and line breaks removed. */
function browserText(raw: string): string {
  let text = raw.replace(/[\t\n\r]/g, "").replace(/^[\u0000- ]+|[\u0000- ]+$/g, "");
  while (/^view-source:/i.test(text)) text = text.slice("view-source:".length);
  return text;
}

/** Decodes each valid UTF-8 escape run; a stray or malformed `%` stays literal without stopping the rest. */
function decoded(text: string): string {
  return text.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    let out = "";
    let at = 0;
    while (at < run.length) {
      let took = 0;
      for (let bytes = 4; bytes >= 1 && took === 0; bytes--) {
        const size = 3 * bytes;
        if (at + size > run.length) continue;
        try {
          out += decodeURIComponent(run.slice(at, at + size));
          took = size;
        } catch {
          // Not a whole UTF-8 character at this length; try a shorter one.
        }
      }
      if (took === 0) {
        out += run.slice(at, at + 3);
        took = 3;
      }
      at += took;
    }
    return out;
  });
}

/** Shortens from the middle, so the start of a path and its file name stay visible. */
function clipped(text: string, max = SHOWN_MAX): string {
  if (text.length <= max) return text;
  const half = Math.floor((max - 1) / 2);
  return `${text.slice(0, half)}…${text.slice(text.length - half)}`;
}

function localFile(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "file:") return null;
    const path = decoded(parsed.pathname) || "/";
    const host = parsed.hostname.toLowerCase();
    if (host === "" || host === "localhost") return clipped(path);
    // Each part is shortened on its own, so the file name and the start of the host both stay visible.
    return `${clipped(path, SHOWN_MAX - HOST_MAX - 4)} on ${clipped(host, HOST_MAX)}`;
  } catch {
    return null;
  }
}

export function localTargetFacts(
  verb: string,
  input: Record<string, unknown> | null,
  origin: string | null,
  harness: string | null = null,
  mcpServer: string | null = null,
): McpFact[] {
  if (verb !== "navigate" || origin !== null) return [];
  const raw = urlOf(input, harness, mcpServer);
  if (raw === null) return [];
  const url = browserText(raw);
  const scheme = SCHEME.exec(url)?.[1]?.toLowerCase();
  if (scheme === "file") {
    const path = localFile(url);
    return path === null ? [] : [{ label: "Local file", value: path, key: "browser_local_file", kind: "text" }];
  }
  if (scheme === "javascript") {
    const code = decoded(url.slice(scheme.length + 1)).trim();
    return [{ label: "Runs code", value: clipped(code.length > 0 ? code : "(empty)"), key: "browser_local_code", kind: "text" }];
  }
  if (scheme === "data") {
    return [{ label: "Browser page", value: "A page written into the address (data: URL)", key: "browser_local_page", kind: "text" }];
  }
  if (scheme === undefined) return [];
  if (scheme === "http" || scheme === "https") {
    // Core showed no site, so it could not read one safely; the raw address is not proof of a site.
    return [{ label: "Unconfirmed address", value: clipped(url), key: "browser_local_page", kind: "text" }];
  }
  return [{ label: "Browser page", value: clipped(url), key: "browser_local_page", kind: "text" }];
}
