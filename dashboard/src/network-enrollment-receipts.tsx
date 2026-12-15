import { useEffect, useRef, useState } from "react";
import { ActionButton } from "./approval-center-primitives";
import { checkEarlierEnrollment, type AgentNetworkEnrollmentConfirmation } from "./network-enrollment-api";

export const runtimeIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const confirmationKey = "guard-network-enrollment-confirmation-v2";
const parkedKey = confirmationKey + "-parked";

function olderReference() {
  try {
    const receipt = JSON.parse(sessionStorage.getItem("guard-network-enrollment-confirmation-v1") ?? "{}");
    if (typeof receipt.runtime_id === "string" && runtimeIdPattern.test(receipt.runtime_id)) return { runtime: receipt.runtime_id };
    if (typeof receipt.quote_id === "string" && runtimeIdPattern.test(receipt.quote_id)) return { quote: receipt.quote_id };
  } catch { /* A damaged receipt must never trigger a purchase. */ }
}

export function EarlierReceipt() {
  const [legacy] = useState(olderReference);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const generation = useRef(0);
  useEffect(() => {
    const clear = () => { generation.current++; setMessage(""); setBusy(false); };
    window.addEventListener("blur", clear);
    return () => { generation.current++; window.removeEventListener("blur", clear); };
  }, []);
  if (!legacy) return null;
  async function check(id: string) {
    const current = ++generation.current;
    setBusy(true);
    setMessage("");
    try {
      const result = await checkEarlierEnrollment(id);
      if (current !== generation.current) return;
      if (result.runtime_id !== id || !["pending", "registered", "failed"].includes(result.registration)) throw new Error();
      setMessage("Earlier registration is " + result.registration + ".");
    } catch {
      if (current === generation.current) setMessage("Could not verify this receipt. Connect the original owner’s Cloud account and try again.");
    } finally {
      if (current === generation.current) setBusy(false);
    }
  }
  const runtime = legacy.runtime;
  return <details className="mt-3 text-sm"><summary>Earlier registration saved on this device</summary>
    <p>Check this reference with the original Broker account before paying again.</p>
    <code className="break-all">{runtime ? "Registration ID " + runtime : "Quote ID " + legacy.quote}</code>
    {runtime && <ActionButton type="button" variant="quiet" disabled={busy} onClick={() => void check(runtime)}>Check earlier registration</ActionButton>}
    {message && <p role="status">{message}</p>}
  </details>;
}

export function receiptSlot(other = false) {
  const swapped = sessionStorage.getItem(confirmationKey + "-slot") === "second";
  return swapped !== other ? parkedKey : confirmationKey;
}

export function switchReceipt() {
  try {
    // One atomic pointer change. Neither receipt is copied or overwritten.
    sessionStorage.setItem(confirmationKey + "-slot", receiptSlot() === confirmationKey ? "second" : "first");
    return true;
  } catch {
    return false;
  }
}

export type SavedConfirmation = AgentNetworkEnrollmentConfirmation & { runtime_id?: string };

export function validEnrollmentName(name: string): boolean {
  return name.length >= 1 && name.length <= 120 && !/\p{Cc}/u.test(name);
}

export function loadConfirmation(): SavedConfirmation | undefined {
  try {
    const { intent_id, display_name, declared_provider, quote_id, accepted_fee_credits, runtime_id } = JSON.parse(
      window.sessionStorage.getItem(receiptSlot()) ?? "{}",
    );
    if (typeof intent_id === "string" && /^[a-f0-9]{64}$/.test(intent_id)
      && typeof display_name === "string" && validEnrollmentName(display_name.trim())
      && typeof declared_provider === "string" && /^[a-z][a-z0-9_-]{0,31}$/.test(declared_provider)
      && ((typeof quote_id === "string" && runtimeIdPattern.test(quote_id))
        || (quote_id === null && accepted_fee_credits === 0))
      && Number.isInteger(accepted_fee_credits) && accepted_fee_credits >= 0 && accepted_fee_credits <= 2147483647) {
      const confirmation: SavedConfirmation = { intent_id, display_name, declared_provider, quote_id, accepted_fee_credits };
      if (typeof runtime_id === "string" && runtimeIdPattern.test(runtime_id)) confirmation.runtime_id = runtime_id;
      return confirmation;
    }
  } catch {
    // A tab without storage can still recover while the form remains open.
  }
}

export function saveConfirmation(confirmation?: SavedConfirmation): boolean {
  try {
    if (confirmation) window.sessionStorage.setItem(receiptSlot(), JSON.stringify(confirmation));
    else window.sessionStorage.removeItem(receiptSlot());
    return true;
  } catch {
    return false;
  }
}
