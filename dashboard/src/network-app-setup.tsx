import { useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { fetchWithGuardAuth } from "./guard-api";
import type { GuardApprovalGatePublicConfig } from "./guard-types";
import { SettingsSaveProofModal, type SettingsSaveProofCredentials } from "./settings-save-proof-modal";

type Review = {
  id: string; file: string; command: string; create: boolean; removing: boolean;
  refreshOnly: boolean; enableRefresh: boolean;
};

export function ClusterAppSetup({ app, name, network, device, gate, disabled, children }: {
  children: React.ReactNode;
  app: string; name: string; network: string; device: string;
  gate: GuardApprovalGatePublicConfig | null; disabled: boolean;
}) {
  const [review, setReview] = useState<Review>();
  const [proof, setProof] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [removable, setRemovable] = useState(false);
  const confirm = review?.removing ? "Remove Guard" : review?.refreshOnly ? "Update settings" : "Add Guard";
  const title = review?.refreshOnly ? "Update Codex settings" : confirm + (review?.removing ? " from " : " to ") + name;
  async function check(plan?: Review, credentials?: SettingsSaveProofCredentials, removing = plan?.removing ?? false) {
    if (busy || disabled) return;
    setBusy(true);
    setRemovable(false);
    setMessage("");
    try {
      const response = await fetchWithGuardAuth("/v1/agent-network/app-setup", {
        method: "POST", headers: { "Content-Type": "application/json" }, signal: AbortSignal.timeout(20_000),
        body: JSON.stringify({
          network_id: network, device_ref: device, app,
          ...(plan ? { action: removing ? "remove" : "apply", review_id: plan.id }
            : { action: removing ? "preview_remove" : "preview" }),
          approval_password: credentials?.currentPassword, approval_totp_code: credentials?.totpCode,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        if (plan && data?.state === "approval_failed") {
          setMessage("Approval failed. Nothing changed. Check your approval details, then check setup again.");
          return;
        }
        if (plan && data?.error === "app_setup_unavailable") {
          setMessage("This review is no longer valid. Check setup again to review the current settings.");
          return;
        }
        throw new Error();
      }
      if (!plan && data.state === "review" && typeof data.command === "string" && typeof data.file === "string"
        && typeof data.review_id === "string" && typeof data.create === "boolean" && data.removing === removing) {
        const enableRefresh = data.enabling_refresh === true;
        setReview({ id: data.review_id, file: data.file, command: data.command, create: data.create, removing,
          refreshOnly: enableRefresh && data.adding_server === false, enableRefresh });
      } else if (plan && removing && data.state === "removed") {
        setMessage("Removed Guard from " + name + " settings. Restart the app. Disconnect any open conversations separately.");
      } else if (!removing && (data.state === "configured" || (plan && data.state === "saved"))) {
        setRemovable(data.removable === true || data.state === "saved");
        setMessage("Guard is in your settings. " + (children ? "Restart " + name + " and ask for the code below to connect a conversation." : "Choose Connect another conversation to pair again.")
          + (["claude-code", "gemini", "muse"].includes(app) ? " " + name + " may skip tools in an untrusted folder. Only use a folder you trust." : ""));
      } else if (data.state === "check_settings") {
        setMessage("Check the existing settings in " + name + ". Leave the current entry in place until you’ve reviewed it.");
      } else throw new Error();
    } catch {
      setMessage(plan ? "Guard couldn’t confirm this change. Check setup again before retrying."
        : "Guard couldn’t check this Mac’s settings. Check the app’s settings directly or use the manual steps below.");
    } finally {
      if (plan) setReview(undefined);
      setProof(false);
      setBusy(false);
    }
  }
  return <div className="space-y-2 text-sm">
    {review ? <>
      {review.removing ? <p>Remove the hol-guard server from {name} for all projects on this Mac? Open conversations keep their access until you disconnect them or access expires.</p>
        : !review.refreshOnly && <p>Add Guard to {name} for all projects on this Mac? {name} can start Guard, check its status and request policy changes. Project notes and files need separate permission.</p>}
      {review.enableRefresh && <p>Let Codex refresh its connected tools as they change. Guard’s project tools can then appear after you connect a conversation. This applies to all Codex projects on this Mac. Restart Codex after saving.</p>}
      {(app === "grok" || app === "muse") && <p>This changes the command-line app only. The desktop app stays separate.</p>}
      {app === "omp" && <p>This changes the default Oh My Pi profile. For another profile, cancel and use the manual steps inside that profile.</p>}
      <p className="break-all">{review.create ? "Create" : "Back up and update"} <code>~/{review.file}</code></p>
      {!review.refreshOnly && <details><summary className="cursor-pointer py-2">{review.removing ? "Which command will be removed?" : "What will run?"}</summary>
        <code className="break-all">"{review.command}" mcp serve --stdio</code>
      </details>}
      <ActionButton disabled={disabled || busy} onClick={() => gate?.enabled ? setProof(true) : void check(review)}>{title}</ActionButton>
      <ActionButton variant="quiet" disabled={busy} onClick={() => { setRemovable(review.removing); setReview(undefined); }}>{review.removing ? "Cancel removal" : "Cancel setup"}</ActionButton>
      {proof && <SettingsSaveProofModal open mode="verify-save" gate={gate} title={title}
        detail={"Update ~/" + review.file + " for all projects on this Mac."} confirmLabel={confirm} pending={busy} error={null}
        onCancel={() => setProof(false)} onConfirm={credentials => void check(review, credentials)} />}
    </> : <ActionButton disabled={disabled || busy} onClick={() => void check()}>{busy ? "Checking…" : "Check " + name + " setup on this Mac"}</ActionButton>}
    {message && <p role="status">{message}</p>}
    {removable && <ActionButton variant="quiet" disabled={disabled || busy} onClick={() => void check(undefined, undefined, true)}>Review removal from {name}</ActionButton>}
    {!review && !busy && children}
  </div>;
}
