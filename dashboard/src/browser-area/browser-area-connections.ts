import { BrowserProtectionApiError } from "./browser-area-api";

/** Mirrors `protocol_protection.state` in `browser_driver_connect_protocol.rs`. */
export type ProtocolProtectionState = "on" | "off" | "not_available";

/** One browser driver an AI tool starts, and whether Guard checks the commands it sends the browser. */
export type BrowserConnectionRow = {
  driver: string;
  harness: string;
  harnessLabel: string;
  settingsPath: string | null;
  protection: ProtocolProtectionState | "unknown";
  /** The browser itself, Firefox or WebKit, is what protocol protection cannot cover. */
  otherBrowser?: boolean;
  reason: string;
};

type Json = Record<string, unknown>;

function isRecord(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function text(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

const STATES: readonly ProtocolProtectionState[] = ["on", "off", "not_available"];

/**
 * The drivers AI tools start. A row with no protection state is an AI tool that
 * does not start the driver, or a Core that does not report the state yet.
 */
export function normalizeConnections(payload: unknown): BrowserConnectionRow[] {
  if (!isRecord(payload) || !Array.isArray(payload.connections)) {
    throw new BrowserProtectionApiError("browser_answer_invalid", 200);
  }
  return payload.connections.flatMap((row: unknown): BrowserConnectionRow[] => {
    if (!isRecord(row)) return [];
    const driver = text(row.driver);
    const harness = text(row.harness);
    if (driver === null || harness === null) return [];
    const harnessLabel = text(row.harness_label) ?? harness;
    if (row.action === "unreadable") {
      return [{ driver, harness, harnessLabel, settingsPath: null, protection: "unknown", reason: "" }];
    }
    if (!isRecord(row.protocol_protection)) return [];
    const { state, reason } = row.protocol_protection;
    const protection = STATES.find((candidate) => candidate === state);
    if (protection === undefined) return [];
    return [{
      driver,
      harness,
      harnessLabel,
      settingsPath: text(row.settings_path),
      protection,
      otherBrowser: row.protocol_protection.missing_for === "browser",
      reason: text(reason) ?? "",
    }];
  });
}

const DRIVER_NAMES: Record<string, string> = {
  "browser.playwright-mcp": "Playwright MCP",
  "browser.chrome-devtools-mcp": "Chrome DevTools MCP",
};

export function connectionDriverName(driver: string): string {
  return DRIVER_NAMES[driver] ?? driver;
}

export function protectionLabel(state: ProtocolProtectionState, otherBrowser = false): string {
  if (state === "on") return "Protocol protection: on";
  if (state === "off") return "Protocol protection: off";
  return otherBrowser ? "Protocol protection: not available for this browser" : "Protocol protection: not available";
}
