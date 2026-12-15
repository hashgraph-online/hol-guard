import type { GuardBrowserCardStepV1, GuardBrowserStepKindV1 } from "../guard-types";
import type { McpConsequence } from "./mcp-call-types";

/** What each high-stakes step does, as the card's note says it (PRD B3). */
const STEP_TEXT: Record<GuardBrowserStepKindV1, string> = {
  pay: "pays for something or sends payment details",
  delete: "deletes something you may not be able to get back",
  send: "sends or publishes something other people will see",
  sign_in: "signs you in",
  grant_access: "gives another app access to your account",
  security_setting: "changes a security setting, such as a password or second factor",
  install: "installs software",
};

const MAX_NAME_CHARS = 80;

/** The card's high-stakes step, or null for a routine step or an unknown kind. */
export function parseBrowserStep(value: unknown): GuardBrowserCardStepV1 | null {
  if (typeof value !== "object" || value === null) return null;
  const record = value as Record<string, unknown>;
  const kind = record.kind;
  if (typeof kind !== "string" || !Object.hasOwn(STEP_TEXT, kind)) return null;
  const name = typeof record.agent_named === "string" ? record.agent_named.trim() : "";
  return {
    kind: kind as GuardBrowserStepKindV1,
    agent_named: name.length > 0 ? [...name].slice(0, MAX_NAME_CHARS).join("") : null,
  };
}

/**
 * The note for a high-stakes step. Guard reads the element name from the agent's call, not from
 * the page, so the name is quoted as the agent's description.
 */
export function browserStepConsequence(step: GuardBrowserCardStepV1, site: string | null): McpConsequence {
  const on = site ?? "the site";
  const said = step.agent_named !== null
    ? ` The agent describes this button as "${step.agent_named}". Guard did not check that against the page.`
    : "";
  return {
    tone: "danger",
    text: `This step on ${on} ${STEP_TEXT[step.kind]}. A site grant never covers it, so Guard asks each time.${said}`,
  };
}
