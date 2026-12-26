import { ActionButton } from "./approval-center-primitives";
import { ConnectGuardCloudButton } from "./connect-guard-cloud-button";
import { AgentNetworkEnrollmentConflictError, NetworkAccessError, NetworkAuthorizationUnavailable, NetworkConsentRequired, NetworkSelectionChanged } from "./network-enrollment-api";
import type { SavedConfirmation } from "./network-enrollment-receipts";

export function enrollmentError(reason: unknown, uncertain: boolean) {
  if (reason instanceof NetworkConsentRequired) {
    return "Choose Clusters when you connect Guard Cloud. You’ll confirm any fee separately.";
  } else if (reason instanceof NetworkAuthorizationUnavailable) {
    return "Guard Cloud couldn’t finish connecting this device. Try again in a moment. Your local Cluster is still available.";
  } else if (reason instanceof NetworkAccessError) {
    return reason.message;
  } else if (reason instanceof NetworkSelectionChanged) {
    return "Check your Cloud workspace and the selected agent. Guard could not verify this registration.";
  } else if (reason instanceof AgentNetworkEnrollmentConflictError) {
    return "Broker rejected this confirmation. Check the saved registration before starting over.";
  } else {
    return uncertain ? "Guard could not confirm the outcome. Retry this saved registration to check it safely."
      : "Guard could not complete this request. Try again.";
  }
}

export function credits(fee: number) {
  return `${fee} ${fee === 1 ? "credit" : "credits"}`;
}

export function secondaryLabel(preview: boolean, recovery: boolean) {
  if (preview) return "Edit details";
  if (recovery) return "Check saved registration";
  return "Refresh agents";
}

export function actionLabel({ busy, registered, replacement, hasAgents, saved, link, preview, fee }: {
  busy: boolean; registered: boolean; replacement?: string; hasAgents: boolean;
  saved?: SavedConfirmation; link: boolean; preview: boolean; fee?: number | null;
}) {
  if (busy) return "Working…";
  if (registered && replacement !== undefined) return hasAgents ? "Connect replacement agent" : "Refresh agents";
  if (registered) return "Connect agent";
  if (saved?.runtime_id) return "Check registration";
  if (saved?.quote_id === null) return "Check link status";
  if (saved) return "Retry saved registration";
  if (link) return preview ? "Link and connect for free" : "Review existing identity";
  if (fee != null) return `Register for ${credits(fee)}`;
  return "Get registration quote";
}

export function EnrollmentSignIn({ finish, back, offer }: { finish: () => void; back?: () => void; offer: boolean }) {
  return <div className="mt-3 space-y-3 text-sm">
      <p>Sign in with Guard Cloud to connect this device. You’ll review any registration fee before you pay.</p>
      <ConnectGuardCloudButton networkEnrollment label="Continue with Guard Cloud" onConnected={finish} />
      {back && <ActionButton variant="quiet" onClick={back}>Back to local apps</ActionButton>}
      {offer && <div>
        <ActionButton variant="quiet" onClick={finish}>I’m already signed in</ActionButton>
      </div>}
    </div>;
}
