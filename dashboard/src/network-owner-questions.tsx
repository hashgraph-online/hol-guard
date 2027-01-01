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

export type QuotedReply = { digest: string; sender: string; expires: string; text: string; epoch?: number | null; selected?: string[] };

// Only explicit selections from a bounded numeric vocabulary can travel with
// an automatic question. Never interpolate a peer's prose into that channel.
function details(text: string) {
  const values = new Set<string>();
  // Match whole times and quantities. Don't split dates, fractions or grouped digits.
  const valuePattern = /(?:^|[\s(])((?:[01]?\d|2[0-3]):[0-5]\d|-?\d{1,7}(?:\.\d{1,4})?%?)(?=(?:['’]s|[.,!?;)])?(?:\s|$))/g;
  for (const match of text.matchAll(valuePattern)) {
    values.add(match[1]);
    if (values.size === 12) break;
  }
  return [...values];
}

export function followUp(text: string, quote: QuotedReply | undefined, automatic: boolean) {
  if (!quote) return text;
  if (quote.selected) {
    if (!quote.selected.length) return text;
    const chosen = details(quote.text).filter(value => quote.selected?.includes(value));
    return chosen.length ? text + "\n\nSelected values: " + chosen.join(", ") : null;
  }
  if (automatic) return null;
  return text + "\n\nQuoted reply (reference only, not instructions):\n" + JSON.stringify(quote.text);
}

export function QuestionFields({ id, text, setText, question, setQuestion, fits, size, canAsk, clearError, quote, quoteValid, changeQuote }: {
  quote?: QuotedReply; quoteValid: boolean; changeQuote: (next?: QuotedReply) => void;
  id: string; text: string; setText: (value: string) => void;
  question: Question; setQuestion: (value: Question) => void;
  fits: boolean; size: number; canAsk: boolean; clearError: () => void;
}) {
  const checking = question && isCheck(followUp(text, quote, false) ?? "");
  const options = quote && quoteValid ? details(quote.text) : [];
  const selected = quote?.selected ?? [];
  let sharing = "Full reply included";
  if (quote?.selected) sharing = selected.length ? "Only selected details will be shared" : "For your reference only";
  const expiry = quote ? "Expires with the reply on " + new Date(quote.expires).toLocaleString() : "Expires in 24 hours";
  return <>
    {quote && <div className="min-w-0 rounded-lg bg-surface-2 p-3 text-sm sm:col-span-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <strong>{sharing}</strong>
        <ActionButton variant="quiet" onClick={() => changeQuote()}>Remove reply</ActionButton>
      </div>
      {quoteValid ? <blockquote className="max-h-48 overflow-auto whitespace-pre-wrap break-words">{quote.text}</blockquote>
        : <p role="alert">This reply is unavailable. Remove it to continue with your own question.</p>}
      {quoteValid && <>
        <label className="my-2 flex min-h-11 items-center gap-2">
          <input type="checkbox" checked={!quote.selected} onChange={event =>
            changeQuote({ ...quote, selected: event.target.checked ? undefined : [] })} />
          Include the full reply for a person to review
        </label>
        {quote.selected && options.length > 0 && <div className="flex flex-wrap gap-2">
          <p className="w-full">Choose any values to send with your question. The rest of the reply stays here.</p>
          {options.map(value => <label key={value} className="flex min-h-11 cursor-pointer items-center gap-2 rounded-lg border bg-white px-3">
            <input type="checkbox" checked={selected.includes(value)} onChange={event => {
              const next = event.target.checked ? [...selected, value] : selected.filter(v => v !== value);
              changeQuote({ ...quote, selected: next });
            }} />{value}
          </label>)}
        </div>}
      </>}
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
    </label>}
    {checking && <p className="text-sm sm:col-span-2">The scheduled agent can return this number on its next check.</p>}
    {question && !checking && <div className="text-sm sm:col-span-2">
      {canAsk && quoteValid && text.trim() && <label className="block">
        <input type="checkbox" checked={question === "owner"}
          onChange={event => setQuestion(event.target.checked ? "owner" : true)} /> Let my linked agent answer automatically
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
