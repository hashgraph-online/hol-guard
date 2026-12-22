import { HiMiniKey } from "react-icons/hi2";
import type { GuardBrowserCardSecretV1 } from "../guard-types";
import { browserSecretSummary } from "../mcp-call/browser-secret";
import { CardRow } from "./browser-call-parts";

/** The kind of secret the step moves and the name it is saved under. The value is never on the card. */
export function BrowserSecretRow({ secret }: { secret: GuardBrowserCardSecretV1 }) {
  return (
    <CardRow icon={HiMiniKey} label="Secret">
      <span data-browser-secret={secret.kind} className="break-words text-brand-dark">
        {browserSecretSummary(secret)}
      </span>
      {secret.saved.length > 0 && (
        <span className="mt-0.5 text-xs text-muted-foreground">
          Guard types it from this device, in a browser Guard started. The agent sees only the name.
        </span>
      )}
    </CardRow>
  );
}
