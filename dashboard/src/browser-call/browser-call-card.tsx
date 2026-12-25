import { isWatchOnlyObservation } from "../approval-center-utils";
import type {
  GuardApprovalGatePublicConfig,
  GuardApprovalRequest,
  GuardBrowserCardV1,
  GuardBrowserSecretKindV1,
  GuardBrowserSurfaceV1,
} from "../guard-types";
import { McpAppMark } from "../mcp-call/mcp-app-mark";
import { actingApp, mcpMarkName } from "../mcp-call/mcp-brand";
import { CodePanel, McpCallFooter, mcpCallReason, subtitleOf } from "../mcp-call/mcp-call-card";
import { ConsequenceNote, EffectPill } from "../mcp-call/mcp-call-parts";
import type { McpCallExplanation } from "../mcp-call/mcp-call-types";
import { BrowserBurstSteps } from "./browser-burst-steps";
import { BrowserCookieRows } from "./browser-cookie-rows";
import { BrowserGatePrompt, browserGateNeedsSetup } from "./browser-gate-prompt";
import { browserSecretUploadConsequence, browserSiteLabel } from "../mcp-call/browser-card";
import { type BrowserSecretSiteDoubt, browserSecretEntryConsequence } from "../mcp-call/browser-secret";
import { type BrowserFiles, browserFiles } from "./browser-files";
import { BrowserInputPreview } from "./browser-input-preview";
import { BrowserProfileLine } from "./browser-profile-line";
import { BrowserProviderFindings } from "./browser-provider-findings";
import { BrowserRiskChips } from "./browser-risk-chips";
import { BrowserCallFactsRows } from "./browser-call-facts-rows";
import { BrowserSecretRow } from "./browser-secret-row";
import { BrowserSiteLine } from "./browser-site-line";

/** A masked step's typed text stays off the whole card, the exact input included. */
const MASKED_INPUT_NOTE = "This step types into a hidden field, so Guard does not show its input.";
/** A masked script keeps its code on the card; only secret-shaped values are hidden. */
const MASKED_SCRIPT_NOTE =
  "Guard hid values in this script that look like keys or card numbers. A hidden value can also be a path, part of a web address or encoded code, and a long script may be cut short, so what runs can differ from what is shown.";

/** Why the footer leaves the exact input out, or undefined when it shows it. */
function withheldNote(card: GuardBrowserCardV1): string | undefined {
  if (!card.detail.input_masked) return undefined;
  if (card.detail.input_kind === "script") return MASKED_SCRIPT_NOTE;
  return MASKED_INPUT_NOTE;
}

/**
 * A browser step, drawn from Core's native card (PRD 5.8 items 1 to 5 and 7).
 * The page heading already says Core's headline, so the card names the step and
 * then the site, the browser, the element and input, and what the
 * step can reach. The decision choices sit below the card, unchanged.
 */
/** The chip the file row already covers, if the card shows one. */
function listedChip(files: BrowserFiles | null): GuardBrowserSurfaceV1 | null {
  if (files === null) return null;
  if (files.direction === "sends") return "upload";
  return "download";
}

/**
 * True when an upload sends a file that looks like a key or sign-in data, shown or past the shown ones.
 * Guard's own count of strict files past the shown ones also covers files outside the workspace, so
 * only the files it lists decide this; the overflow line names both kinds.
 */
function sendsSecret(files: BrowserFiles | null): boolean {
  if (files?.direction !== "sends") return false;
  const pastShown = !files.core && files.moreSensitive > 0;
  return pastShown || files.files.some((file) => file.looksSensitive);
}

/** The secret this step moves. An older Core marks only the password field. */
function movedSecret(card: GuardBrowserCardV1): GuardBrowserSecretKindV1 | null {
  if (card.secret) return card.secret.kind;
  return card.verb === "type" && card.risk_chips.includes("password_field") ? "password" : null;
}

/** Why the site receiving a secret may not be the one the person meant, if there is a reason. */
function secretSiteDoubt(card: GuardBrowserCardV1): BrowserSecretSiteDoubt {
  if (card.site.left_granted_site) return "left-granted-site";
  if (card.site.first_visit_in_task) return "first-visit";
  return null;
}

/** The note that leads the card: a key-file upload or a typed secret replaces the generic one. */
function leadNote(card: GuardBrowserCardV1, files: BrowserFiles | null, explanation: McpCallExplanation): McpCallExplanation {
  const site = browserSiteLabel(card.site.origin);
  if (sendsSecret(files)) return { ...explanation, consequence: browserSecretUploadConsequence(site) };
  const secret = movedSecret(card);
  // A high-stakes step, such as paying, already leads with what it does.
  if (secret !== null && !card.step) {
    const receiver = card.site.registrable_domain ?? site;
    return { ...explanation, consequence: browserSecretEntryConsequence(secret, receiver, secretSiteDoubt(card)) };
  }
  return explanation;
}

export function BrowserCallCard(props: {
  item: GuardApprovalRequest;
  card: GuardBrowserCardV1;
  explanation: McpCallExplanation;
  approvalGate?: GuardApprovalGatePublicConfig | null;
}) {
  const { item, card, explanation } = props;
  const files = browserFiles(item, card);
  // The file row already says a file moves, so its matching chip would say it twice.
  const listed = listedChip(files);
  const chips = card.risk_chips.filter((chip) => chip !== listed);
  const note = leadNote(card, files, explanation);
  return (
    <section
      aria-label="What the agent is asking to do"
      data-browser-card={card.verb}
      className="mt-5 rounded-2xl border border-slate-200 bg-white"
    >
      <div className="grid grid-cols-[auto_minmax(0,1fr)] items-start gap-x-3 gap-y-2 p-4 sm:grid-cols-[auto_minmax(0,1fr)_auto] sm:p-5">
        <McpAppMark name={mcpMarkName(explanation)} size="md" />
        <div className="min-w-0">
          <h3 className="break-words text-base font-semibold leading-snug text-brand-dark">{explanation.title}</h3>
          <p className="mt-0.5 break-words text-sm text-brand-dark/70">
            {subtitleOf(explanation, actingApp(explanation))}
          </p>
        </div>
        <div className="col-start-2 row-start-2 sm:col-start-3 sm:row-start-1">
          <EffectPill effect={explanation.effect} />
        </div>
      </div>

      {isWatchOnlyObservation(item) && (
        <p className="mx-4 mb-3 text-sm font-medium text-brand-dark sm:mx-5">
          Watch let this call through. Guard would have stopped it.
        </p>
      )}
      <ConsequenceNote explanation={note} />

      {card.user_request && (
        <p data-browser-user-request className="border-t border-slate-100 px-4 py-2.5 text-sm text-brand-dark break-words sm:px-5">
          {card.user_request}
        </p>
      )}
      <div className="border-t border-slate-100 px-4 py-2.5 sm:px-5">
        <BrowserSiteLine site={card.site} firstSecret={card.secret?.first_here === true} unseen={card.site_unseen} />
        <BrowserCookieRows facts={explanation.facts} />
        <BrowserProfileLine profile={card.profile_line} skipsPrompt={card.skips_browser_prompt === true} runsAt={card.runs_at ?? null} />
        {card.secret && <BrowserSecretRow secret={card.secret} />}
        <BrowserCallFactsRows facts={card.detail.facts} />
        <BrowserInputPreview
          card={card}
          files={files}
          instruction={explanation.facts.find((fact) => fact.key === "browser_instruction")?.value ?? null}
        />
        <BrowserRiskChips chips={chips} />
      </div>
      {card.if_you_allow && (
        <p data-browser-if-you-allow className="border-t border-slate-100 px-4 py-2.5 text-sm text-brand-dark break-words sm:px-5">
          {card.if_you_allow}
        </p>
      )}
      {browserGateNeedsSetup(card.profile_line, props.approvalGate) && <BrowserGatePrompt />}
      <BrowserBurstSteps requestId={item.request_id} />
      <BrowserProviderFindings findings={card.provider_findings} more={card.more_provider_findings} />

      {explanation.code !== null && explanation.code.collapsed !== true && (
        <div className="mx-4 mb-4 sm:mx-5">
          <CodePanel requestId={item.request_id} code={explanation.code} />
        </div>
      )}
      {explanation.code !== null && explanation.code.collapsed === true && (
        <details className="border-t border-slate-100 px-4 py-3 sm:px-5">
          <summary className="cursor-pointer select-none text-sm font-medium text-brand-dark/80 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-blue/30">
            See the code it runs
          </summary>
          <div className="mt-3">
            <CodePanel requestId={item.request_id} code={explanation.code} />
          </div>
        </details>
      )}

      <McpCallFooter
        item={item}
        explanation={explanation}
        reason={mcpCallReason(item, explanation)}
        withheldInput={withheldNote(card)}
      />
    </section>
  );
}
