import { HiMiniWindow } from "react-icons/hi2";
import type { GuardBrowserProfileLineV1 } from "../guard-types";
import { runsAtText } from "./browser-runs-at";
import { browserProfileLabel } from "../mcp-call/browser-card";
import { CardRow, Flag } from "./browser-call-parts";

/** What else the browser can reach, said once beside the profile. */
const REACH: Record<GuardBrowserProfileLineV1, string | null> = {
  shared: "Your signed-in sites and saved data are reachable.",
  "remote-debugging": "Anything attached to this browser can drive it.",
  unknown: "Guard treats it as your own profile.",
  dedicated: null,
  isolated: null,
};

/** Which browser the step runs in. A profile that holds your sign-ins is flagged. */
export function BrowserProfileLine({
  profile,
  skipsPrompt = false,
  runsAt = null,
}: {
  profile: GuardBrowserProfileLineV1;
  /** The agent's setup turns off the browser's own permission prompt. */
  skipsPrompt?: boolean;
  /** Who runs the browser, when it does not run on this computer. */
  runsAt?: string | null;
}) {
  const reach = REACH[profile];
  return (
    <CardRow icon={HiMiniWindow} label="Browser">
      <span className="text-brand-dark">{browserProfileLabel(profile)}</span>
      {runsAt !== null && (
        <span data-browser-runs-at className="mt-1 block text-brand-dark/75">
          {runsAtText(runsAt)}
        </span>
      )}
      {reach !== null && (
        <span className="mt-1.5">
          <Flag tone="attention">{reach}</Flag>
        </span>
      )}
      {skipsPrompt && (
        <span data-browser-skips-prompt className="mt-1.5">
          <Flag tone="attention">This setup skips the browser's own permission prompt</Flag>
        </span>
      )}
    </CardRow>
  );
}
