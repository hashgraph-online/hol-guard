import type { GuardBrowserCallFactsV1, GuardBrowserCardV1, GuardBrowserPermissionV1, GuardBrowserScriptTouchV1 } from "../guard-types";
import { recordOf } from "../mcp-call/mcp-input";

export const SCRIPT_TOUCHES: Record<GuardBrowserScriptTouchV1, string> = {
  cookies: "Cookies",
  storage: "Saved site data",
  request: "Sends requests",
  form_submit: "Sends a form",
  file_input: "File picker",
  clipboard: "Clipboard",
};

/** Plain name of each permission, and whether it reaches a device or is unknown to Guard. */
export const PERMISSIONS: Record<GuardBrowserPermissionV1, { label: string; strict: boolean }> = {
  camera: { label: "Camera", strict: true },
  microphone: { label: "Microphone", strict: true },
  screen_capture: { label: "Screen recording", strict: true },
  usb: { label: "USB devices", strict: true },
  serial: { label: "Serial devices", strict: true },
  hid: { label: "Input devices", strict: true },
  bluetooth: { label: "Bluetooth devices", strict: true },
  location: { label: "Location", strict: false },
  notifications: { label: "Notifications", strict: false },
  clipboard_read: { label: "Read the clipboard", strict: false },
  clipboard_write: { label: "Write the clipboard", strict: false },
  other: { label: "A permission Guard can't name", strict: true },
};

function known<T extends string>(value: unknown, names: Record<T, unknown>): T[] {
  if (!Array.isArray(value)) return [];
  return value.filter((entry): entry is T => typeof entry === "string" && Object.hasOwn(names, entry));
}

/**
 * What Core read from the call. A permission or script name this version does not know still
 * shows: a permission as one Guard can't name, a script as `unlisted`.
 */
export function parseCallFacts(detail: Record<string, unknown>): Pick<GuardBrowserCardV1["detail"], "facts"> {
  const facts = recordOf(detail.facts);
  if (facts === null) return {};
  const parsed: GuardBrowserCallFactsV1 = {};
  if (Array.isArray(facts.script_touches)) {
    parsed.script_touches = known(facts.script_touches, SCRIPT_TOUCHES);
    if (parsed.script_touches.length < facts.script_touches.length) parsed.script_unlisted = true;
    if (facts.script_partial === true) parsed.script_partial = true;
  }
  if (Array.isArray(facts.permissions) && facts.permissions.length > 0) {
    const permissions = known(facts.permissions, PERMISSIONS);
    parsed.permissions =
      permissions.length < facts.permissions.length && !permissions.includes("other")
        ? [...permissions, "other"]
        : permissions;
  }
  const file = recordOf(facts.sign_in_file);
  if (file !== null && (file.use === "save" || file.use === "load")) {
    const named = recordOf(file.file);
    const sites = file.sites;
    parsed.sign_in_file = {
      use: file.use,
      ...(named !== null && typeof named.name === "string" && named.name !== ""
        ? {
            file: {
              name: named.name,
              ...(named.strict === "secret_shaped" || named.strict === "outside_workspace" ? { strict: named.strict } : {}),
            },
          }
        : {}),
      ...(typeof sites === "number" && Number.isSafeInteger(sites) && sites >= 0 ? { sites } : {}),
    };
  }
  const pageTool = recordOf(facts.page_tool);
  if (pageTool !== null) {
    parsed.page_tool = typeof pageTool.name === "string" && pageTool.name !== "" ? { name: pageTool.name } : {};
  }
  return Object.keys(parsed).length === 0 ? {} : { facts: parsed };
}
