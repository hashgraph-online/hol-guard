import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import type { AgentNetworkJoinRequest } from "./guard-api";
import { previewClusterInvite, readInvite } from "./network-enrollment-api";
import { sha256 } from "./network-digest";

export function OwnerCode({ fingerprint }: { fingerprint: string }) {
  return <code className="my-3 block rounded-lg bg-white p-3 text-sm leading-6 text-slate-900">
    <span className="block max-w-[20ch]">{fingerprint.match(/.{4}/g)?.join(" ")}</span>
  </code>;
}

export function OwnerCheck({ received, name, expiresAt, fingerprint, confirmed, disabled, onConfirm }: {
  received: boolean; name: string; expiresAt: number; fingerprint: string;
  confirmed: boolean; disabled: boolean; onConfirm: (checked: boolean) => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    // The check button disappears on delivery. Leave manual entry focus alone.
    if (received) heading.current?.focus();
  }, [received]);
  return <div className="rounded-lg bg-surface-2 p-4 text-sm text-slate-700">
    <h3 ref={heading} tabIndex={-1} className="text-lg font-semibold text-brand-dark">Check the owner’s code</h3>
    <p className="mt-1">Unverified Cluster · <bdi className="break-all font-semibold">{name}</bdi></p>
    <p>Expires {new Date(expiresAt).toLocaleString()}</p>
    <p className="mt-3">Call the owner on a number you trust. Ask them to read their code aloud. If any group differs, stop and discard the invite.</p>
    <OwnerCode fingerprint={fingerprint} />
    <label className="flex min-h-11 items-center gap-3 font-medium text-brand-dark">
      <input type="checkbox" checked={confirmed} disabled={disabled}
        onChange={event => onConfirm(event.target.checked)} />
      Every group matches the owner’s code.
    </label>
  </div>;
}

export function InviteCheck({ keyPackage, address, onReceive }: {
  keyPackage: string;
  address: string;
  onReceive: (text: string) => void;
}) {
  const [attempt, retry] = useState(0);
  const [phase, setPhase] = useState<"waiting" | "checking" | "paused" | "failed">("waiting");

  // A manual paste or discarded request must win over an in-flight preview.
  useLayoutEffect(() => {
    const controller = new AbortController();
    const deadline = Date.now() + 10 * 60_000;
    let timer: number;
    async function check() {
      if (controller.signal.aborted) return;
      if (Date.now() >= deadline) return setPhase("paused");
      if (document.hidden) {
        timer = window.setTimeout(check, 5000);
        return;
      }
      setPhase("checking");
      try {
        const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(20_000)]);
        const result = await previewClusterInvite(keyPackage, address, signal);
        if (controller.signal.aborted) return;
        if (document.hidden) {
          setPhase("waiting");
          timer = window.setTimeout(check, 5000);
          return;
        }
        if (result.invite) {
          const text = JSON.stringify(result.invite);
          if (!readInvite(text)) throw new Error("Invalid invitation");
          onReceive(text);
          return;
        }
        setPhase("waiting");
        timer = window.setTimeout(check, result.more ? 5000 : 15000);
      } catch {
        if (!controller.signal.aborted) setPhase("failed");
      }
    }
    timer = window.setTimeout(check, attempt ? 0 : 5000);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [keyPackage, address, attempt, onReceive]);

  const stopped = phase === "failed" || phase === "paused";
  return <div className="mb-4 flex flex-wrap items-center gap-2 text-sm">
    <p role="status">{phase === "failed" ? "Guard couldn’t check for an invite. Try again or paste it below."
      : phase === "paused" ? "Still waiting? Resume checking or paste the invite below."
      : "Guard checks for your invite automatically. You’ll review it before joining."}</p>
    <ActionButton variant="outline" disabled={phase === "checking"} onClick={() => retry(n => n + 1)}>
      {stopped ? "Resume checking" : "Check for invite"}
    </ActionButton>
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
