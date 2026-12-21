import type {
  GuardBrowserAddressClassV1,
  GuardBrowserCardV1,
  GuardBrowserProfileLineV1,
  GuardBrowserSiteAddressFlagV1,
  GuardBrowserSurfaceV1,
  GuardBrowserVerbV1,
} from "../guard-types";
import { parseProviderFindings } from "../browser-call/browser-provider-finding-model";
import type { McpCallBody } from "./composio-calls";
import { THOUGHT_CAPTION } from "./composio-calls";
import { durableSiteGrantFields, parseTemporaryMcpApproval } from "../temporary-mcp-approval";
import type { McpConsequence, McpFact } from "./mcp-call-types";
import type { McpEffectKind } from "./mcp-effects";
import { codeOf, textOf } from "./mcp-input";
import { driverArguments, parseCardFiles } from "../browser-call/browser-files";
import { MASKED_VALUE, maskProseSecrets, maskScriptSecrets } from "./script-mask";
import { cookieFacts } from "./browser-cookie-scope";
import { browserStepConsequence, parseBrowserStep } from "./browser-step";
import { localTargetFacts } from "./browser-local-target";

/**
 * A browser review drawn from Core's native card (`BrowserCardV1`). Core built
 * the card from the browser driver profile that lists the tool, so nothing
 * here reads meaning from a tool or server name. A call without a card is
 * shown as an ordinary MCP tool, never as a guessed browser step.
 */

const VERBS: Record<GuardBrowserVerbV1, { title: string; effect: McpEffectKind }> = {
  navigate: { title: "Open a web page", effect: "act-as-you" },
  read: { title: "Read the page", effect: "read" },
  click: { title: "Click on the page", effect: "act-as-you" },
  type: { title: "Type on the page", effect: "act-as-you" },
  key: { title: "Press a key", effect: "act-as-you" },
  select: { title: "Choose an option", effect: "act-as-you" },
  scroll: { title: "Move around the page", effect: "act-as-you" },
  screenshot: { title: "Take a picture of the page", effect: "read" },
  upload: { title: "Upload a file to a website", effect: "send" },
  download: { title: "Download a file", effect: "write" },
  evaluate: { title: "Run code on the page", effect: "run-code" },
  // Cookies carry sign-ins, so whoever reads them can act as you on the site.
  cookie_read: { title: "Read the site's cookies", effect: "act-as-you" },
  cookie_write: { title: "Change the site's cookies", effect: "act-as-you" },
  storage_read: { title: "Read the site's stored data", effect: "read" },
  storage_write: { title: "Change the site's stored data", effect: "act-as-you" },
  intercept: { title: "Watch or change network traffic", effect: "act-as-you" },
  permission: { title: "Change site permissions", effect: "act-as-you" },
  tab_control: { title: "Manage browser tabs", effect: "act-as-you" },
  attach: { title: "Attach to a browser", effect: "act-as-you" },
  extension_manage: { title: "Change browser extensions", effect: "run-code" },
  profile_manage: { title: "Change browser profiles", effect: "act-as-you" },
  authenticator_manage: { title: "Use a passkey or security key", effect: "act-as-you" },
  app_install: { title: "Install an app", effect: "run-code" },
  record: { title: "Record the screen", effect: "read" },
  emulate: { title: "Pretend to be another device or place", effect: "act-as-you" },
  delegate: { title: "Hand browser work to another agent", effect: "unknown" },
  delegate_read: { title: "Ask another agent to read the page", effect: "read" },
  other: { title: "Control the browser", effect: "unknown" },
};

const PROFILES: Record<GuardBrowserProfileLineV1, string> = {
  shared: "Your own browser profile",
  dedicated: "A separate automation profile",
  isolated: "A throwaway browser",
  "remote-debugging": "A browser attached over remote debugging",
  unknown: "A browser Guard could not identify",
};

const SURFACES: Record<GuardBrowserSurfaceV1, string> = {
  cookies: "Cookies",
  storage: "Site storage",
  auth_headers: "Sign-in headers",
  cdp: "Browser debugging protocol",
  script_eval: "Runs page code",
  upload: "File upload",
  download: "File download",
  clipboard: "Clipboard",
  network_intercept: "Network traffic",
  password_field: "Password field",
};

const ADDRESS_FLAGS: Record<GuardBrowserSiteAddressFlagV1, string> = {
  international: "Uses international letters. Check the spelling",
  mixed_script: "Mixes letters from different alphabets, as fake sites do",
  ip_address: "A bare IP address, not a site name",
  local_network: "On a private network, not the public web",
  right_to_left_override: "Hid characters that reverse text direction. Guard removed them",
  sign_in_details: "Carried sign-in details. Guard removed them",
};

const ADDRESS_CLASSES: Record<GuardBrowserAddressClassV1, string> = {
  local_file: "A file on this computer",
  inline_data: "A page held inside the address itself",
  script: "Code that runs in the open page",
  browser_settings: "The browser's own settings or internal page",
};

export function browserAddressClassLabel(addressClass: GuardBrowserAddressClassV1): string {
  return ADDRESS_CLASSES[addressClass];
}

/** A plain host name (letters, digits, dots, hyphens), or null. */
function hostOrNull(value: unknown): string | null {
  return typeof value === "string" && /^[a-z0-9.-]{1,253}$/i.test(value) ? value.toLowerCase() : null;
}

export function browserAddressFlagLabel(flag: GuardBrowserSiteAddressFlagV1): string {
  return ADDRESS_FLAGS[flag];
}

const INPUT_NOUNS = { text: "text", key: "keys", file: "file path", script: "code", instruction: "instruction" } as const;
const INPUT_FACT_LABELS = {
  text: "What it types",
  key: "What it types",
  file: "File",
  script: "Code",
  instruction: "Instruction",
} as const;
/** Argument names the shipped driver profiles read a delegated instruction from. */
export const INSTRUCTION_KEYS = ["action", "task", "prompt", "instruction", "query"] as const;
const INSTRUCTION_CHARS = 240;
const CODE_KEYS = ["function", "script", "expression", "code", "text"];
const BASIS = "Read from Guard's browser driver profile for this tool.";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringOrNull(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value : null;
}

function lengthOrNull(value: unknown): number | null {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value : null;
}

/**
 * The page address under the site, kept only when it extends the shown origin and holds no control
 * or direction-control character.
 */
function addressOrNull(value: unknown, origin: string | null): string | null {
  if (typeof value !== "string" || origin === null || !value.startsWith(origin)) return null;
  const rest = value.slice(origin.length);
  if (rest !== "" && !/^[/?#]/.test(rest)) return null;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(value)) return null;
  return rest === "" || rest === "/" ? null : value;
}

/**
 * The longest card line kept: a full-length host name (253 characters) inside Core's longest
 * template, with room to spare. A real long host must never drop the line.
 */
const MAX_CARD_LINE = 400;

/** A line of Core's card text, kept only when it starts as Core writes it and holds no control character. */
function cardLineOrNull(value: unknown, prefix: string): string | null {
  if (typeof value !== "string" || !value.startsWith(prefix) || value.length > MAX_CARD_LINE) return null;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(value)) return null;
  return value;
}

/** The card Core attached, or null when the value is not a well-formed card. */
export function parseBrowserCard(value: unknown): GuardBrowserCardV1 | null {
  if (!isRecord(value) || typeof value.headline !== "string" || value.headline.trim().length === 0) return null;
  const verb = value.verb;
  if (typeof verb !== "string" || !(verb in VERBS)) return null;
  const profile = value.profile_line;
  if (typeof profile !== "string" || !(profile in PROFILES)) return null;
  const site = isRecord(value.site) ? value.site : {};
  const detail = isRecord(value.detail) ? value.detail : {};
  const inputKind = detail.input_kind;
  const chips = Array.isArray(value.risk_chips)
    ? value.risk_chips.filter((chip): chip is GuardBrowserSurfaceV1 => typeof chip === "string" && Object.hasOwn(SURFACES, chip))
    : [];
  return {
    headline: value.headline.trim(),
    verb: verb as GuardBrowserVerbV1,
    site: {
      origin: stringOrNull(site.origin),
      first_visit_in_task: site.first_visit_in_task === true,
      left_granted_site: site.left_granted_site === true,
      registrable_domain: hostOrNull(site.registrable_domain),
      looks_like: hostOrNull(site.looks_like),
      address_class:
        typeof site.address_class === "string" && Object.hasOwn(ADDRESS_CLASSES, site.address_class)
          ? (site.address_class as GuardBrowserAddressClassV1)
          : null,
      address: addressOrNull(site.address, stringOrNull(site.origin)),
      address_flags: Array.isArray(site.address_flags)
        ? [...new Set(site.address_flags.filter((flag): flag is GuardBrowserSiteAddressFlagV1 =>
            typeof flag === "string" && Object.hasOwn(ADDRESS_FLAGS, flag)))]
        : [],
    },
    profile_line: profile as GuardBrowserProfileLineV1,
    detail: {
      element_preview: stringOrNull(detail.element_preview),
      input_kind: typeof inputKind === "string" && inputKind in INPUT_NOUNS ? (inputKind as keyof typeof INPUT_NOUNS) : null,
      input_length: lengthOrNull(detail.input_length),
      input_masked: detail.input_masked === true,
      ...parseCardFiles(detail),
    },
    risk_chips: [...new Set(chips)],
    provider_findings: parseProviderFindings(value.provider_findings),
    more_provider_findings: lengthOrNull(value.more_provider_findings) ?? 0,
    choices: Array.isArray(value.choices) ? value.choices.filter((choice): choice is string => typeof choice === "string") : [],
    steps: [],
    step: parseBrowserStep(value.step),
    if_you_allow: cardLineOrNull(value.if_you_allow, "If you allow: "),
    always_allow_label: cardLineOrNull(value.always_allow_label, "Always allow "),
  };
}

/** The scoped Always allow label Core wrote for a browser review, or null when there is none. */
/**
 * The scoped Always allow label, shown only when the Always choice files the durable site grant
 * that label names. Without that offer Always saves the exact call, so the label would overstate it.
 */
export function browserAlwaysAllowLabel(item: { browser_card?: unknown; temporary_mcp_approval?: unknown }): string | null {
  const label = parseBrowserCard(item.browser_card)?.always_allow_label ?? null;
  if (label === null) return null;
  return durableSiteGrantFields(parseTemporaryMcpApproval(item.temporary_mcp_approval) ?? null) === null ? null : label;
}

export function browserSurfaceLabel(surface: GuardBrowserSurfaceV1): string {
  return SURFACES[surface];
}

export function browserProfileLabel(profile: GuardBrowserProfileLineV1): string {
  return PROFILES[profile];
}

/** What the input is, never what it says: the card has no typed text. */
export function browserInputSummary(card: GuardBrowserCardV1): string | null {
  const { input_kind: kind, input_length: length, input_masked: masked } = card.detail;
  if (kind === null) return null;
  const size = length === null ? null : `${length} ${length === 1 ? "character" : "characters"}`;
  if (masked && kind === "script") return size === null ? "Code · secret values hidden" : `${size} of code · secret values hidden`;
  if (masked) return size === null ? "Hidden" : `Hidden · ${size}`;
  return size === null ? INPUT_NOUNS[kind] : `${size} of ${INPUT_NOUNS[kind]}`;
}

/**
 * The plain-language instruction a delegated tool hands to its own agent.
 * Key-shaped values are hidden before the text is shortened, so a cut never
 * leaves part of a key on the card. Core read the instruction from the field
 * the driver's profile names and reports its length, not the field. So the card
 * shows text only when a known field has exactly that length and no other
 * field does; otherwise only the length is shown.
 * When a call fills more than one known field, each is shown on its own line
 * under its field name, so none can stand in for another.
 */
function instructionText(input: Record<string, unknown> | null, length: number | null): string | null {
  if (input === null) return null;
  const filled = INSTRUCTION_KEYS.flatMap((key) => {
    const value = input[key];
    return typeof value === "string" ? [{ key, value }] : [];
  });
  if (length !== null) {
    const matches = Object.keys(input).filter((key) => {
      const value = input[key];
      return typeof value === "string" && Array.from(value).length === length;
    });
    if (matches.length === 0 || matches.some((key) => !filled.some((field) => field.key === key))) return null;
  }
  const fields = filled.flatMap(({ key, value }) => {
    const text = textOf(maskProseSecrets(value), INSTRUCTION_CHARS);
    return text === null ? [] : [{ key, text }];
  });
  if (fields.length === 0) return null;
  if (fields.length === 1) return fields[0].text;
  return fields.map(({ key, text }) => `${key}: ${text}`).join("\n");
}

/**
 * Every code field the call carries. The driver may run any of them, so a
 * harmless decoy in one field must not hide the code in another: when more
 * than one holds code, each is shown under its field name.
 */
function scriptText(input: Record<string, unknown> | null): string | null {
  if (input === null) return null;
  const fields = CODE_KEYS.flatMap((key) => {
    const text = codeOf(input[key]);
    return text === null ? [] : [{ key, text }];
  });
  if (fields.length === 0) return null;
  if (fields.length === 1) return fields[0].text;
  return fields.map(({ key, text }) => `// ${key}\n${text}`).join("\n\n");
}

export { MASKED_VALUE, maskScriptSecrets };

const ACT_AS_YOU = "Where you are signed in, it can do what you can, like buy, post or change settings.";

/**
 * What approving lets happen, from the verb Core read in the driver profile.
 * Unlike a tool read by its name, Guard knows what a profiled browser step
 * does, so the note says it plainly and is worded for the site it acts on.
 */
/**
 * An upload whose files look like keys or sign-in data. The card leads with that,
 * because a sent key works for whoever receives it and cannot be called back.
 */
export function browserSecretUploadConsequence(site: string | null): McpConsequence {
  return {
    tone: "danger",
    text: `Sends what looks like a key or sign-in file to ${site ?? "the page"}. Whoever receives it may be able to sign in as you, and it cannot be taken back once sent.`,
  };
}

/** Why a password entry's site may not be the one the person meant. */
export type BrowserPasswordSiteDoubt = "left-granted-site" | "first-visit" | null;

const PASSWORD_DOUBT_WHERE: Record<Exclude<BrowserPasswordSiteDoubt, null>, string> = {
  "left-granted-site": "outside the site you allowed",
  "first-visit": "a site this task only just reached",
};

/**
 * Typing into a password field. A look-alike sign-in page is the usual way an agent is tricked into
 * handing over a password, so the card leads with whose site receives it, and turns red when the
 * agent left the site the person allowed or reached the site only partway through the task.
 */
export function browserPasswordEntryConsequence(site: string | null, doubt: BrowserPasswordSiteDoubt): McpConsequence {
  const on = site ?? "this page";
  if (doubt) {
    return {
      tone: "danger",
      text: `Types into a password field on ${on}, ${PASSWORD_DOUBT_WHERE[doubt]}. If this is not the site you meant, whoever runs it gets what is typed and can sign in as you.`,
    };
  }
  return { tone: "care", text: `Types into a password field on ${on}. What is typed goes to that site.` };
}

export function browserConsequence(
  verb: GuardBrowserVerbV1,
  site: string | null,
  hasCode = true,
  inputShown = true,
  runsCode = false,
  signInHeaders = false,
): McpConsequence {
  const on = site ?? "the page";
  switch (verb) {
    case "navigate":
      // A `javascript:` address runs code in the open page instead of opening a new one.
      if (runsCode) {
        return {
          tone: "danger",
          text: `Runs code from the address in ${on}. Page code can read what you see there and act as you. ${ACT_AS_YOU}`,
        };
      }
      // A visit carries the user's sign-in, but opening a page does not itself buy, post or change settings.
      return {
        tone: "care",
        text: `Opens ${site ?? "a page"} in the browser. Where you are signed in, the site sees the visit as you.`,
      };
    case "read":
    case "screenshot":
      return { tone: "calm", text: `Lets the agent see ${on}, including anything private shown there.` };
    case "cookie_read":
      if (signInHeaders) {
        return {
          tone: "danger",
          text: `Reads the cookies or the sign-in headers the browser sends to ${site ?? "the site"}. Either can hold your sign-in, so the agent could act as you there.`,
        };
      }
      return {
        tone: "danger",
        text: `Reads the cookies for ${site ?? "the site"}. Cookies can hold your sign-in, so the agent could act as you there.`,
      };
    case "storage_read":
      return { tone: "care", text: `Reads data ${site ?? "the site"} keeps in the browser, which can include sign-in tokens.` };
    case "cookie_write":
    case "storage_write":
      return {
        tone: "care",
        text: `Changes what ${site ?? "the site"} keeps in the browser. That can sign you in or out, or change how the site treats you.`,
      };
    case "evaluate":
      return {
        tone: "danger",
        text: hasCode
          ? inputShown
            ? `Runs code on ${on}. Page code can read what you see there and act as you, so check the code below.`
            : `Runs code on ${on}. Page code can read what you see there and act as you, so check the code below. Guard hid some values in it, so what runs can differ from what is shown.`
          : inputShown
            ? `Runs code on ${on}. Page code can read what you see there and act as you. Guard could not show this code, so check the exact input before you allow it.`
            : `Runs code on ${on}. Page code can read what you see there and act as you. Guard could not show this code, so allow it only if you know what the agent is running.`,
      };
    case "upload":
      return { tone: "danger", text: `Sends a file from this computer to ${on}. Once sent, it may not be possible to take back.` };
    case "download":
      return { tone: "care", text: `Saves a file from ${on} onto this computer.` };
    case "intercept":
      return { tone: "danger", text: "Watches or changes the browser's network traffic, which can include your sign-in headers." };
    case "permission":
      return { tone: "care", text: `Changes what ${site ?? "the site"} may use, such as camera, location or notifications.` };
    case "attach":
      return { tone: "care", text: `Takes control of a running browser. ${ACT_AS_YOU}` };
    case "extension_manage":
      return { tone: "danger", text: `Adds, removes or changes a browser extension. Extensions can read every site you visit. ${ACT_AS_YOU}` };
    case "profile_manage":
      return { tone: "care", text: "Changes a browser profile, which holds your sign-ins, saved data and settings." };
    case "authenticator_manage":
      return { tone: "danger", text: `Uses or changes a passkey or security key, which can sign you in to ${site ?? "the site"}.` };
    case "app_install":
      return { tone: "danger", text: `Installs an app from ${on} onto the computer the browser runs on.` };
    case "record":
      return {
        tone: "care",
        text: `Records the browser, starting on ${on}, as video, a trace or a memory snapshot. A recording can cover every page open in this browser, so anything private on any of them can end up in that file.`,
      };
    case "emulate":
      return { tone: "care", text: `Makes the browser pretend to be another device or place, so ${site ?? "the site"} may treat you differently.` };
    case "delegate":
      return {
        tone: "care",
        text: `Hands browser work to another agent${site === null ? "" : ` on ${site}`}. Guard cannot see each step this tool will take.`,
      };
    case "delegate_read":
      return {
        tone: "care",
        text: `Asks another agent to read ${on} and report back. It can see anything private on the page, and Guard cannot see each step it takes.`,
      };
    case "other":
      return { tone: "care", text: "Guard knows this step controls the browser but not exactly how. Check the details below." };
    default:
      return { tone: "care", text: `Works on ${on} as if it were you. ${ACT_AS_YOU}` };
  }
}

function fact(label: string, value: string | null, key: string, kind: McpFact["kind"] = "text"): McpFact[] {
  return value !== null && value.length > 0 ? [{ label, value, key, kind }] : [];
}

/** The site without its scheme, as the card names it. */
export function browserSiteLabel(origin: string | null): string | null {
  if (origin === null) return null;
  const host = origin.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/\/+$/, "");
  return host.length > 0 ? host : null;
}

export function explainBrowserCard(
  card: GuardBrowserCardV1,
  context: { connector: string; input: Record<string, unknown> | null; inputUnread?: boolean; harness?: string | null; mcpServer?: string | null },
): McpCallBody {
  const signInHeaders = card.verb === "cookie_read" && card.risk_chips.includes("auth_headers");
  const { effect } = VERBS[card.verb];
  const title = signInHeaders ? "Read the site's cookies or sign-in headers" : VERBS[card.verb].title;
  const { input } = context;
  const harness = context.harness ?? null;
  const mcpServer = context.mcpServer ?? null;
  const instruction = (card.verb === "delegate" || card.verb === "delegate_read") && !card.detail.input_masked
    ? instructionText(driverArguments(input, harness, mcpServer), card.detail.input_length)
    : null;
  const facts = [
    ...fact("Web page", card.site.origin, "browser_site", "url"),
    ...localTargetFacts(card.verb, input, card.site.origin, harness, mcpServer),
    ...fact(card.step ? "The agent calls it" : "On", card.detail.element_preview, "browser_element"),
    ...cookieFacts(card.verb, input, card.site.origin, context.inputUnread === true, harness, mcpServer),
    ...(instruction !== null
      ? fact(INPUT_FACT_LABELS.instruction, instruction, "browser_instruction")
      : fact(INPUT_FACT_LABELS[card.detail.input_kind ?? "text"], browserInputSummary(card), "browser_input")),
    ...fact("Browser", PROFILES[card.profile_line], "browser_profile"),
    ...fact("Touches", card.risk_chips.map((chip) => SURFACES[chip]).join(", "), "browser_surfaces"),
  ];
  const script = card.verb === "evaluate" ? scriptText(input) : null;
  const code = script !== null && card.detail.input_masked ? maskScriptSecrets(script) : script;
  const thought = textOf(input?.thought, 300);
  const site = browserSiteLabel(card.site.origin);
  const rowTitle = card.verb === "navigate" && site !== null ? `Open ${site}` : title;
  return {
    headline: card.headline,
    title,
    aside: null,
    effect,
    effectBasis: BASIS,
    consequence: card.step
      ? browserStepConsequence(card.step, site)
      : browserConsequence(
        card.verb,
        site,
        code !== null,
        !card.detail.input_masked,
        card.risk_chips.includes("script_eval"),
        signInHeaders,
      ),
    facts,
    steps: [],
    quotes: thought !== null ? { caption: THOUGHT_CAPTION, items: [thought] } : null,
    code: code !== null ? { label: "Code", text: code } : null,
    queueTitle: `${context.connector} · ${rowTitle}`,
    queueDetail: card.verb === "navigate" ? null : (facts[0]?.value ?? null),
  };
}
