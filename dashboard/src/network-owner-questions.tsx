import { useId } from "react";
import { ActionButton } from "./approval-center-primitives";
import { CopyValue, useExpired } from "./network-transfer";
import { noteByteLimit } from "./network-note-draft";
import type { InboxConfirmation } from "./guard-api";

type Question = boolean | "owner";

export function disclosureFor(question: Question) {
  if (question === "owner") return "owner-question-v1" as const;
  return question ? "question-v1" as const : undefined;
}

function isCheck(text: string) {
  return /^Connection check [0-9]{8}$/.test(text);
}

export function describeSend(question: Question, text: string) {
  if (!question) return "this note";
  if (question === "owner") return "this question for an automatic reply";
  return isCheck(text) ? "this connection check" : "this question and request one reply";
}

export function TrustQuestions({ disabled, checked, onChange }: {
  disabled: boolean; checked: boolean; onChange: (checked: boolean) => void;
}) {
  return <div className="my-3 space-y-2 text-sm">
    <label className="block">
      <input type="checkbox" disabled={disabled} checked={checked} onChange={event => onChange(event.target.checked)} />
      {" "}Let this agent answer questions I choose on this device
    </label>
    <p>Choose this only for your own agent. Your provider can read each selected question and your agent may use its connected tools. Remove the device to stop access.</p>
  </div>;
}

export function CloudConfirmation({ name, invite, resume = false }: { name: string; invite: InboxConfirmation; resume?: boolean }) {
  const confirmationId = useId();
  const deadline = Date.parse(invite.expires_at);
  const expired = useExpired(deadline);
  if (expired) return null;
  const content = <div className="my-3 space-y-2 text-sm">
    <p>Paste this confirmation into the same private chat with <bdi>{name}</bdi> before {new Date(deadline).toLocaleTimeString()}. If your agent already joined, you’re done.</p>
    <CopyValue id={resume ? "saved-cloud-confirmation-" + confirmationId : "cloud-owner-confirmation"} label="Setup confirmation" value={
      "Finish my Guard invitation with your saved join_request. Use these owner-confirmed details for the join step. " +
      JSON.stringify({ action: "join", network_id: invite.network_id,
        confirmed_owner_fingerprint_sha256: invite.owner_fingerprint_sha256 })
    } />
  </div>;
  if (!resume) return <><p role="status">Invite queued.</p>{content}</>;
  return <details className="w-full">
    <summary className="cursor-pointer py-2 font-medium text-blue-700">Finish connecting <bdi>{name}</bdi></summary>
    {content}
  </details>;
}

export type QuotedReply = { digest: string; sender: string; expires: string; text: string; epoch?: number | null };

export function QuestionFields({ id, text, setText, question, setQuestion, fits, size, canAsk, clearError, quote, quoteValid, removeQuote }: {
  quote?: QuotedReply; quoteValid: boolean; removeQuote: () => void;
  id: string; text: string; setText: (value: string) => void;
  question: Question; setQuestion: (value: Question) => void;
  fits: boolean; size: number; canAsk: boolean; clearError: () => void;
}) {
  const checking = !quote && question && isCheck(text);
  const expiry = quote ? "Expires with the reply on " + new Date(quote.expires).toLocaleString() : "Expires in 24 hours";
  return <>
    {quote && <div className="min-w-0 rounded-lg bg-surface-2 p-3 text-sm sm:col-span-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <strong>Reply included with your question</strong>
        <ActionButton variant="quiet" onClick={removeQuote}>Remove reply</ActionButton>
      </div>
      {quoteValid ? <blockquote className="max-h-48 overflow-auto whitespace-pre-wrap break-words">{quote.text}</blockquote>
        : <p role="alert">This reply is unavailable. Remove it to continue with your own question.</p>}
    </div>}
    <label className="grid gap-1 text-sm font-medium text-brand-dark sm:col-span-2" htmlFor={`${id}-note`}>
      {question ? "Question" : "Context"}
      <textarea id={`${id}-note`} value={text} rows={5} maxLength={noteByteLimit} aria-invalid={!fits}
        aria-describedby={`${id}-privacy ${id}-limit`} onChange={(event) => {
          if (question === "owner") setQuestion(true);
          setText(event.target.value);
        }}
        className="resize-y rounded-lg border border-slate-300 bg-white p-3 text-sm" />
      <span id={`${id}-limit`} className="text-xs font-normal text-slate-600">
        {fits ? `${expiry} · ${size.toLocaleString()} of 32,768 bytes` : "This note is too large after encoding. Shorten it or split it into notes."}
      </span>
    </label>
    {!quote && <label className="text-sm sm:col-span-2">
      <input type="checkbox" checked={!!question} onChange={event => setQuestion(event.target.checked)} /> Ask for a reply
      {checking && <span className="block">The scheduled agent can return this number on its next check.</span>}
    </label>}
    {question && !checking && <div className="text-sm sm:col-span-2">
      {canAsk && quoteValid && text.trim() && <label className="block">
        <input type="checkbox" checked={question === "owner"}
          onChange={event => setQuestion(event.target.checked ? "owner" : true)} /> {quote ? "I reviewed the reply. Let my linked agent answer this question automatically." : "Let my linked agent answer automatically"}
      </label>}
      <p>{question === "owner"
        ? "Only send a question you wrote and trust. Your provider can read it and the agent may use its connected tools. Your agent can reply on its next scheduled check."
        : "A person will need to review this question before replying."}</p>
    </div>}
    {!text && !quote && <details className="text-sm sm:col-span-2">
      <summary>Test this connection</summary>
      <ActionButton variant="quiet" onClick={() => {
        clearError();
        document.getElementById(id + "-note")?.focus();
        // Draw 27 bits and reject values outside the eight-digit range.
        let number: number;
        do {
          number = crypto.getRandomValues(new Uint32Array(1))[0] >>> 5;
        } while (number >= 100_000_000);
        setText("Connection check " + String(number).padStart(8, "0"));
        setQuestion(true);
      }}>Draft a connection check</ActionButton>
      <p className="mt-1 text-sm text-slate-600">Send a random number and check that the same number comes back.</p>
    </details>}
  </>;
}
