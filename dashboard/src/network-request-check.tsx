import { useEffect, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import type { AgentNetworkJoinRequest } from "./guard-api";
import { sha256 } from "./network-digest";

export function InviteCheck({ checking, waiting, disabled, onCheck }: {
  checking: boolean;
  waiting: boolean | "more";
  disabled: boolean;
  onCheck: () => void;
}) {
  let label = "Check for invite";
  if (checking) label = "Checking…";
  else if (waiting === "more") label = "Keep checking";
  return <div className="mb-4">
    <ActionButton variant="outline" disabled={disabled} onClick={onCheck}>{label}</ActionButton>
    {waiting && !checking && <p role="status" className="mt-2 text-sm">{waiting === "more"
      ? "Your invite may be further down the list. Keep checking to continue."
      : "No invite yet. Check again after the owner approves your request."}</p>}
  </div>;
}

export function RequestCheck({ request, onConfirm, verified, disabled }: {
  request: AgentNetworkJoinRequest;
  onConfirm?: (checked: boolean) => void;
  verified?: boolean;
  disabled?: boolean;
}) {
  const input = JSON.stringify(["guard-cluster-request/v1", request.key_package, request.relay_uaid ?? null]);
  const [result, setResult] = useState<{ input: string; code: string }>();
  useEffect(() => {
    let current = true;
    void sha256(new TextEncoder().encode(input).buffer).then(
      digest => { if (current) setResult({ input, code: digest.match(/.{4}/g)!.join(" ") }); },
      () => { if (current) setResult({ input, code: "" }); },
    );
    return () => { current = false; };
  }, [input]);
  if (result?.input !== input) return <p role="status">Checking this request…</p>;
  if (!result.code) return <p role="alert">Guard couldn’t check this request. Use Guard Desktop to try again.</p>;
  return <div className="my-3 rounded-lg bg-surface-2 p-3 text-sm text-brand-dark">
    <p>Call the {onConfirm ? "member" : "owner"} using a number you already trust. Compare every group below. If any differ, stop.</p>
    <code data-testid="request-code" className="my-2 block text-xs">{result.code}</code>
    {onConfirm && <label className="flex items-start gap-2">
      <input type="checkbox" className="mt-1" checked={verified} disabled={disabled} onChange={event => onConfirm(event.target.checked)} />
      The full request code matches.
    </label>}
  </div>;
}
